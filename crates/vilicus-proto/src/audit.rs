//! The audit log (`doc/architecture.md` section 14; Story 6.1): the shape of an entry, and the protocols
//! of the writer's two sockets, `audit/append.sock` for the Core and `audit/admin/admin.sock` for root
//! (spine AD-55).
//!
//! An entry has no field for a value: what the action was given is there as one hash, and whom or what it
//! was about as opaque identifiers. The one exception is an [`AuditDestination`], a server that the instance admin
//! let the Core reach: it is of no member, and nobody could say afterwards what a hash of it
//! stood for (D189, D192). The writer stores the canonical encoding of an [`AuditRecord`] and
//! hashes those bytes into its chain; another kind of record, or another request, is another variant.
//!
//! [`AuditRequest::Read`] is the one request that gives entries back: those that concern one member
//! ([`AuditEntry::concerns`]), which the writer tells apart by their fields before any of them leaves it (Story 11.10).
//!
//! No request changes or removes an entry. An answer [`AuditReply::Recorded`] means that the entry is on
//! disk; until it comes the entry may or may not be there, and it is sent again **as it was**: the writer
//! knows it by its id, and answers with the place it has.

use core::net::IpAddr;
use core::time::Duration;

use vilicus_types::{
    ActionName, AuditFlaw, ClientFacingError, ErrorCode, Id, InstanceName, MessageKey, Principal,
    RetryClass, SHA256_LEN, Taint, Tier, UtcMillis,
};

use crate::audit_sink::batch;
use crate::message::{Message, Request, RequestBody};
use crate::swap::AcceptedSwap;
use crate::value::Cbor;
use crate::wire::{self, DecodeError, Fields, Wire};

/// The protocol a `Hello` on the append socket names.
pub const AUDIT_PROTOCOL: &str = "vilicus.audit";

/// The protocol a `Hello` on the writer's administration socket names.
pub const AUDIT_ADMIN_PROTOCOL: &str = "vilicus.audit_admin";

/// Bytes of an [`AuditHash`].
pub const AUDIT_HASH_LEN: usize = 36;

/// How long the writer goes on with one [`AuditAdminRequest::Check`]: whoever asks waits for longer.
/// `[ASSUMPTION]`
pub const AUDIT_CHECK_TIME: Duration = Duration::from_secs(2);

/// How long a check keeps an entry waiting at a time: the Core waits for longer. `[ASSUMPTION]`
pub const AUDIT_CHECK_HOLD: Duration = Duration::from_millis(50);

/// How long the writer looks for entries before it answers one [`AuditRequest::Read`]: whoever asks waits for longer,
/// and asks again when the page is not full. It holds an entry back as a check does ([`AUDIT_CHECK_HOLD`]).
/// `[ASSUMPTION]`
pub const AUDIT_READ_TIME: Duration = Duration::from_millis(500);

/// Most entries of one answer to an [`AuditRequest::Read`]. `[ASSUMPTION]`
pub const AUDIT_READ_MAX: u16 = 25;

/// Every message of the append socket after the handshake.
pub type AuditMessage = Message<AuditRequest, AuditReply>;

/// Every message of the administration socket after the handshake.
pub type AuditAdminMessage = Message<AuditAdminRequest, AuditAdminReply>;

/// What stands for an action's parameters: an HMAC-SHA-256 under a key of the Core, over the id of the entry
/// and the SHA-256 of their canonical encoding (D176). The audit writer cannot check it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParametersHash(pub [u8; SHA256_LEN]);

impl ParametersHash {
    /// In place of the hash where the Core had no key to make it: the entry says nothing of the parameters.
    pub const NONE: Self = Self([0; SHA256_LEN]);
}

impl Wire for ParametersHash {
    fn to_cbor(&self) -> Cbor {
        Cbor::Bytes(self.0.to_vec())
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        wire::fixed_bytes(value, "ParametersHash").map(Self)
    }
}

/// The hash of a record of the log, as the writer stores it: format version, algorithm and tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditHash(pub [u8; AUDIT_HASH_LEN]);

impl Wire for AuditHash {
    fn to_cbor(&self) -> Cbor {
        Cbor::Bytes(self.0.to_vec())
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        wire::fixed_bytes(value, "AuditHash").map(Self)
    }
}

/// How an action ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditOutcome {
    /// It was carried out.
    Done,
    /// It was refused, for this reason, and had no effect.
    Refused(ErrorCode),
    /// It failed, for this reason.
    Failed(ErrorCode),
    /// Nobody knows whether it had its effect.
    Unknown,
}

impl Wire for AuditOutcome {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Done => Cbor::from("done"),
            Self::Refused(code) => wire::tagged("refused", code.to_cbor()),
            Self::Failed(code) => wire::tagged("failed", code.to_cbor()),
            Self::Unknown => Cbor::from("unknown"),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "AuditOutcome";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "done" => read.no_payload(TYPE).map(|()| Self::Done),
            "refused" => ErrorCode::from_cbor(read.payload(TYPE)?).map(Self::Refused),
            "failed" => ErrorCode::from_cbor(read.payload(TYPE)?).map(Self::Failed),
            "unknown" => read.no_payload(TYPE).map(|()| Self::Unknown),
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// The identifiers of what an action was about, at most [`AuditIdentifiers::MAX`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditIdentifiers(Vec<Id>);

impl AuditIdentifiers {
    /// How many an entry may carry: an action on more is one on their container.
    pub const MAX: usize = 64;

    /// These identifiers; `None` when there are too many.
    pub fn new(identifiers: Vec<Id>) -> Option<Self> {
        (identifiers.len() <= Self::MAX).then_some(Self(identifiers))
    }

    /// The identifiers, in the order given.
    pub fn as_slice(&self) -> &[Id] {
        &self.0
    }
}

impl Wire for AuditIdentifiers {
    fn to_cbor(&self) -> Cbor {
        self.0.to_cbor()
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        Self::new(Vec::from_cbor(value)?).ok_or(DecodeError::Invalid {
            type_name: "AuditIdentifiers",
            reason: "too many",
        })
    }
}

/// The server of a private destination or of the remote audit sink, for the entry of its naming and of its removal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditDestination {
    /// Its DNS name.
    pub host: InstanceName,
    /// The port.
    pub port: u16,
    /// The range its addresses must fall in: its first address and its length. A removal has none, nor has a sink.
    pub range: Option<(IpAddr, u8)>,
}

impl Wire for AuditDestination {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("host", self.host.as_str().to_owned().to_cbor()),
            ("port", self.port.to_cbor()),
        ];
        if let Some((first, length)) = self.range {
            fields.push(("range", format!("{first}/{length}").to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const NAME: &str = "AuditDestination";
        let invalid = |reason| DecodeError::Invalid {
            type_name: NAME,
            reason,
        };
        let mut fields = Fields::open(value, NAME)?;
        let host: String = fields.required("host")?;
        let port = fields.required("port")?;
        let range: Option<String> = fields.optional("range")?;
        fields.finish()?;
        let range = range.map(|text| {
            let (first, length) = text.split_once('/')?;
            let range: (IpAddr, u8) = (first.parse().ok()?, length.parse().ok()?);
            // The one text of a range: another one would not be encoded as it was.
            (format!("{}/{}", range.0, range.1) == text).then_some(range)
        });
        Ok(Self {
            host: InstanceName::new(&host).ok_or(invalid("no DNS name"))?,
            port,
            range: match range {
                None => None,
                Some(range) => Some(range.ok_or(invalid("no range"))?),
            },
        })
    }
}

/// One entry of the audit log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    /// The entry's own id, which makes sending it twice recording it once.
    pub id: Id,
    /// When, on the Core's wall clock.
    pub at: UtcMillis,
    /// The kind of principal that acted.
    pub principal: Principal,
    /// The member who acted, or for whom it was done.
    pub member: Option<Id>,
    /// The assistant that acted.
    pub assistant: Option<Id>,
    /// The task the action belongs to.
    pub task: Option<Id>,
    /// The id of the capability token presented, never the token.
    pub capability_token: Option<Id>,
    /// The action.
    pub action: ActionName,
    /// Its tier.
    pub tier: Tier,
    /// What it was about.
    pub identifiers: AuditIdentifiers,
    /// What stands for its parameters.
    pub parameters: ParametersHash,
    /// The private destination or the audit sink it named or took back, which no other action has.
    pub destination: Option<AuditDestination>,
    /// For the acknowledgement of a clock jump by an adult, whether a delay that was held up is for a change of their
    /// own.
    pub own_delay: Option<bool>,
    /// For the acknowledgement of swap that is not encrypted, what root accepted.
    pub accepted_swap: Option<AcceptedSwap>,
    /// The taint it was decided under.
    pub taint: Taint,
    /// How it ended.
    pub outcome: AuditOutcome,
}

/// What was done to the instance as a whole, and how somebody tried to come in who did not show who they are. An entry
/// of these that names no member is of everybody. Of any other, nobody is told that it is there: a new action is not
/// shown until it is known whom it is about.
pub const OF_THE_INSTANCE: [&str; 29] = [
    "administrator.check_passkey",
    "administrator.check_refused",
    "administrator.code",
    "administrator.code_kept",
    "administrator.create",
    "administrator.open_recovery",
    "administrator.pass_over_check",
    "administrator.pass_over_sign_in",
    "administrator.recover",
    "administrator.signed_in",
    "audit.acknowledge",
    "audit.compare_sink",
    "audit.loss",
    "audit.open_sink_records",
    "audit.verify",
    "bootstrap.finish",
    "bootstrap.name",
    "bootstrap.open",
    "bootstrap.restart",
    "bootstrap.token",
    "clock.acknowledge",
    "clock.state",
    "instance.create",
    "instance.listen",
    "instance.name",
    "instance.status",
    "kill_switch.trigger",
    "member.login",
    "socket.connect",
];

/// What the instance admin decides for the whole household: each of these has the member who did it, and is of everybody
/// all the same, as every adult is told of it.
pub const OF_THE_HOUSEHOLD: [&str; 4] = [
    "instance.name_private_destination",
    "instance.remove_private_destination",
    "instance.remove_audit_sink",
    "instance.set_audit_sink",
];

/// What one member does to all of them: that it happened is for everybody to read, and not by whom. Every adult is alerted
/// of that.
pub const DONE_TO_EVERYBODY: [&str; 2] = ["kill_switch.resume", "kill_switch.trigger"];

/// The commands of root whose entry names, first of its identifiers, a member who reads it beside the one that it has: of
/// a suspension the suspended one, and of the check of somebody who was added the adult who added them.
pub const READ_BY_THE_FIRST_NAMED: [&str; 3] = [
    "member.added_signed_in",
    "member.sign_added_out",
    "member.suspend",
];

impl AuditEntry {
    /// The message that asks for this entry to be recorded. Its call id is the entry's own.
    pub fn message(self, request_id: Id) -> AuditMessage {
        Message::Request(Request {
            request_id,
            call_id: Some(self.id.into()),
            body: AuditRequest::Append(Box::new(self)),
        })
    }

    /// Whether `member` may read this entry in their view of the log (Story 11.10): it has them as its member, it is one
    /// of [`OF_THE_HOUSEHOLD`] or [`DONE_TO_EVERYBODY`], or it has no member and is one of [`OF_THE_INSTANCE`], of root at the host or of somebody
    /// who showed no account. One of [`READ_BY_THE_FIRST_NAMED`] is of two members.
    ///
    /// Every other entry without a member is given to nobody. A rule, an event or an AI process that was refused may have
    /// acted on the data of one member, and a command of root may have been about one, which the entry does not say.
    pub fn concerns(&self, member: Id) -> bool {
        let is_of = |actions: &[&str]| actions.contains(&self.action.as_str());
        if self.principal == Principal::Cli
            && is_of(&READ_BY_THE_FIRST_NAMED)
            && self.identifiers.as_slice().first() == Some(&member)
        {
            return true;
        }
        match self.member {
            Some(theirs) => {
                theirs == member || is_of(&OF_THE_HOUSEHOLD) || is_of(&DONE_TO_EVERYBODY)
            }
            None => {
                matches!(self.principal, Principal::Cli | Principal::Member)
                    && is_of(&OF_THE_INSTANCE)
            }
        }
    }
}

impl Wire for AuditEntry {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("id", self.id.to_cbor()),
            ("at", self.at.to_cbor()),
            ("principal", self.principal.to_cbor()),
            ("action", self.action.to_cbor()),
            ("tier", self.tier.to_cbor()),
            ("identifiers", self.identifiers.to_cbor()),
            ("parameters", self.parameters.to_cbor()),
            ("taint", self.taint.to_cbor()),
            ("outcome", self.outcome.to_cbor()),
        ];
        for (name, id) in [
            ("member", &self.member),
            ("assistant", &self.assistant),
            ("task", &self.task),
            ("capability_token", &self.capability_token),
        ] {
            if let Some(id) = id {
                fields.push((name, id.to_cbor()));
            }
        }
        if let Some(destination) = &self.destination {
            fields.push(("destination", destination.to_cbor()));
        }
        if let Some(own_delay) = self.own_delay {
            fields.push(("own_delay", own_delay.to_cbor()));
        }
        if let Some(accepted) = &self.accepted_swap {
            fields.push(("accepted_swap", accepted.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "AuditEntry")?;
        let entry = Self {
            id: fields.required("id")?,
            at: fields.required("at")?,
            principal: fields.required("principal")?,
            member: fields.optional("member")?,
            assistant: fields.optional("assistant")?,
            task: fields.optional("task")?,
            capability_token: fields.optional("capability_token")?,
            action: fields.required("action")?,
            tier: fields.required("tier")?,
            identifiers: fields.required("identifiers")?,
            parameters: fields.required("parameters")?,
            destination: fields.optional("destination")?,
            own_delay: fields.optional("own_delay")?,
            accepted_swap: fields.optional("accepted_swap")?,
            taint: fields.required("taint")?,
            outcome: fields.required("outcome")?,
        };
        fields.finish()?;
        Ok(entry)
    }
}

/// The first record of a log, which the writer makes with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditOpening {
    /// The log's own random id, so that no entry of one log is one of another.
    pub log: Id,
    /// When, on the writer's wall clock.
    pub opened_at: UtcMillis,
}

impl Wire for AuditOpening {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("log", self.log.to_cbor()),
            ("opened_at", self.opened_at.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "AuditOpening")?;
        let opening = Self {
            log: fields.required("log")?,
            opened_at: fields.required("opened_at")?,
        };
        fields.finish()?;
        Ok(opening)
    }
}

/// What one place of the chain holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditRecord {
    /// The start of the log, at sequence number 0 and nowhere else.
    Opening(AuditOpening),
    /// An entry.
    Entry(Box<AuditEntry>),
}

impl Wire for AuditRecord {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Opening(opening) => wire::tagged("opening", opening.to_cbor()),
            Self::Entry(entry) => wire::tagged("entry", entry.to_cbor()),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "AuditRecord";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "opening" => AuditOpening::from_cbor(read.payload(TYPE)?).map(Self::Opening),
            "entry" => {
                AuditEntry::from_cbor(read.payload(TYPE)?).map(|entry| Self::Entry(Box::new(entry)))
            }
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// What the Core asks of the writer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditRequest {
    /// Record this entry after the last one.
    Append(Box<AuditEntry>),
    /// Open the log if it is not, and say which one takes entries, or why none does: asked before something
    /// that must not happen without its entry. `Ping` is answered by a writer without a log, too.
    Check,
    /// As [`Check`](Self::Check), and say where the log ends and whether its chain still has this place, the last
    /// one the Core was given (R68).
    Compare(Option<AuditPosition>),
    /// Check the chain for a bounded time, from after this place on, or from its beginning: the weekly check of the
    /// Core (D195). It is told how the chain stands, and nothing of an entry.
    CheckChain(Option<AuditPosition>),
    /// Give the entries that concern one member, for a bounded time, the last one first.
    Read(AuditReading),
}

/// Which entries are read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditReading {
    /// Those that concern this member ([`AuditEntry::concerns`]).
    pub member: Id,
    /// Those before this sequence number, as [`AuditPage::reached`] gave it; `None` begins with the last one.
    pub before: Option<u64>,
    /// How many at most: from one to [`AUDIT_READ_MAX`].
    pub most: u16,
}

impl Wire for AuditReading {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("member", self.member.to_cbor()),
            ("most", self.most.to_cbor()),
        ];
        if let Some(before) = self.before {
            fields.push(("before", before.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "AuditReading";
        let invalid = |reason| DecodeError::Invalid {
            type_name: TYPE,
            reason,
        };
        let mut fields = Fields::open(value, TYPE)?;
        let reading = Self {
            member: fields.required("member")?,
            before: fields.optional("before")?,
            most: fields.required("most")?,
        };
        fields.finish()?;
        if reading
            .before
            .is_some_and(|before| before > AUDIT_SEQUENCE_MAX)
        {
            return Err(invalid("a sequence number no log can have"));
        }
        if !(1..=AUDIT_READ_MAX).contains(&reading.most) {
            return Err(invalid("no such number of entries"));
        }
        Ok(reading)
    }
}

impl RequestBody for AuditRequest {
    fn writes(&self) -> bool {
        match self {
            Self::Append(_) => true,
            Self::Check | Self::Compare(_) | Self::CheckChain(_) | Self::Read(_) => false,
        }
    }
}

impl AuditRequest {
    /// The message that asks for [`Check`](Self::Check).
    pub fn check(request_id: Id) -> AuditMessage {
        Message::Request(Request {
            request_id,
            call_id: None,
            body: Self::Check,
        })
    }

    /// The message that asks for [`Compare`](Self::Compare).
    pub fn compare(request_id: Id, seen: Option<AuditPosition>) -> AuditMessage {
        Message::Request(Request {
            request_id,
            call_id: None,
            body: Self::Compare(seen),
        })
    }

    /// The message that asks for [`CheckChain`](Self::CheckChain).
    pub fn check_chain(request_id: Id, after: Option<AuditPosition>) -> AuditMessage {
        Message::Request(Request {
            request_id,
            call_id: None,
            body: Self::CheckChain(after),
        })
    }

    /// The message that asks for [`Read`](Self::Read).
    pub fn read(request_id: Id, reading: AuditReading) -> AuditMessage {
        Message::Request(Request {
            request_id,
            call_id: None,
            body: Self::Read(reading),
        })
    }
}

impl Wire for AuditRequest {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Append(entry) => wire::tagged("append", entry.to_cbor()),
            Self::Check => Cbor::from("check"),
            Self::Compare(seen) => {
                let seen = seen.iter().map(|seen| ("seen", seen.to_cbor()));
                wire::tagged("compare", wire::record(seen))
            }
            Self::CheckChain(after) => {
                let after = after.iter().map(|after| ("after", after.to_cbor()));
                wire::tagged("check_chain", wire::record(after))
            }
            Self::Read(reading) => wire::tagged("read", reading.to_cbor()),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "AuditRequest";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "append" => AuditEntry::from_cbor(read.payload(TYPE)?)
                .map(|entry| Self::Append(Box::new(entry))),
            "check" => read.no_payload(TYPE).map(|()| Self::Check),
            "compare" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let seen = fields.optional("seen")?;
                fields.finish()?;
                Ok(Self::Compare(seen))
            }
            "check_chain" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let after = fields.optional("after")?;
                fields.finish()?;
                Ok(Self::CheckChain(after))
            }
            "read" => AuditReading::from_cbor(read.payload(TYPE)?).map(Self::Read),
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// The highest sequence number there can be: the files that hold one, the log and `core.db`, have signed numbers.
/// A peer that sends a higher one is refused here, before anything has to be written of it.
pub const AUDIT_SEQUENCE_MAX: u64 = i64::MAX as u64;

pub(crate) fn sequence(
    fields: &mut Fields<'_>,
    type_name: &'static str,
) -> Result<u64, DecodeError> {
    let sequence = fields.required("sequence")?;
    if sequence > AUDIT_SEQUENCE_MAX {
        return Err(DecodeError::Invalid {
            type_name,
            reason: "a sequence number no log can have",
        });
    }
    Ok(sequence)
}

/// A place of the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditPosition {
    /// Its sequence number: how many entries the log held with it, the opening not counted. At most
    /// [`AUDIT_SEQUENCE_MAX`].
    pub sequence: u64,
    /// Its hash, which covers every record up to it.
    pub hash: AuditHash,
}

impl Wire for AuditPosition {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("sequence", self.sequence.to_cbor()),
            ("hash", self.hash.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "AuditPosition")?;
        let position = Self {
            sequence: sequence(&mut fields, "AuditPosition")?,
            hash: fields.required("hash")?,
        };
        fields.finish()?;
        Ok(position)
    }
}

/// Where an entry is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditReceipt {
    /// The [`AuditOpening::log`] of the log that has it: another one than last time is another log.
    pub log: Id,
    /// Its place there.
    pub position: AuditPosition,
}

impl Wire for AuditReceipt {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("log", self.log.to_cbor()),
            ("position", self.position.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "AuditReceipt")?;
        let receipt = Self {
            log: fields.required("log")?,
            position: fields.required("position")?,
        };
        fields.finish()?;
        Ok(receipt)
    }
}

/// The log beside the place the Core gave ([`AuditRequest::Compare`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditCompared {
    /// The [`AuditOpening::log`] of the log.
    pub log: Id,
    /// Its last record.
    pub end: AuditPosition,
    /// Its chain has the place that was given, with what was added since or not; true when none was.
    pub has_seen: bool,
}

impl Wire for AuditCompared {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("log", self.log.to_cbor()),
            ("end", self.end.to_cbor()),
            ("has_seen", self.has_seen.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "AuditCompared")?;
        let compared = Self {
            log: fields.required("log")?,
            end: fields.required("end")?,
            has_seen: fields.required("has_seen")?,
        };
        fields.finish()?;
        Ok(compared)
    }
}

/// Some of the entries that concern a member ([`AuditRequest::Read`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditPage {
    /// The [`AuditOpening::log`] of the log.
    pub log: Id,
    /// Its last record, as the reading of this page began.
    pub end: AuditPosition,
    /// The entries, the last one first, at most as many as were asked for.
    pub entries: Vec<AuditEntry>,
    /// Every entry from this sequence number on was looked at: the next page is before it. 0 when that is all of
    /// them. The page may have fewer entries than it could, or none, before that: the time of the step was over.
    pub reached: u64,
}

impl Wire for AuditPage {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("log", self.log.to_cbor()),
            ("end", self.end.to_cbor()),
            ("entries", self.entries.to_cbor()),
            ("reached", self.reached.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "AuditPage";
        let mut fields = Fields::open(value, TYPE)?;
        let page = Self {
            log: fields.required("log")?,
            end: fields.required("end")?,
            entries: fields.required("entries")?,
            reached: fields.required("reached")?,
        };
        fields.finish()?;
        if page.entries.len() > usize::from(AUDIT_READ_MAX) || page.reached > AUDIT_SEQUENCE_MAX {
            return Err(DecodeError::Invalid {
                type_name: TYPE,
                reason: "more than was asked for",
            });
        }
        Ok(page)
    }
}

/// The writer's answer to the Core.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditReply {
    /// The entry is on disk, at this place: since now, or since the first time it was sent.
    Recorded(AuditReceipt),
    /// The log of this id is open under its key, and its end is where the writer left it. The next entry may
    /// still not be taken: a disk can fail or be full at any moment.
    Ready(Id),
    /// The log is open, as for [`Ready`](Self::Ready), and this is how it stands.
    Compared(AuditCompared),
    /// The chain holds up to this place, and goes on: ask for the next step.
    CheckedTo(AuditPosition),
    /// The check of the chain ended, with this.
    Found(AuditFinding),
    /// To [`AuditRequest::Read`].
    Read(AuditPage),
}

impl Wire for AuditReply {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Recorded(receipt) => wire::tagged("recorded", receipt.to_cbor()),
            Self::Ready(log) => wire::tagged("ready", log.to_cbor()),
            Self::Compared(compared) => wire::tagged("compared", compared.to_cbor()),
            Self::Read(page) => wire::tagged("read", page.to_cbor()),
            Self::CheckedTo(place) => wire::tagged("checked_to", place.to_cbor()),
            Self::Found(finding) => wire::tagged("found", finding.to_cbor()),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "AuditReply";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "recorded" => AuditReceipt::from_cbor(read.payload(TYPE)?).map(Self::Recorded),
            "ready" => Id::from_cbor(read.payload(TYPE)?).map(Self::Ready),
            "compared" => AuditCompared::from_cbor(read.payload(TYPE)?).map(Self::Compared),
            "read" => AuditPage::from_cbor(read.payload(TYPE)?).map(Self::Read),
            "checked_to" => AuditPosition::from_cbor(read.payload(TYPE)?).map(Self::CheckedTo),
            "found" => AuditFinding::from_cbor(read.payload(TYPE)?).map(Self::Found),
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// What the check of a whole chain found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditFinding {
    /// Every record up to `head` holds. That the end was cut, or the file is an older copy of itself, does
    /// not show in it (R68).
    Whole {
        /// The [`AuditOpening::log`] of the log.
        log: Id,
        /// Its last record when the check reached it.
        head: AuditPosition,
    },
    /// As [`Whole`](Self::Whole), and [`AuditCheckStep::noted`] is no place of the chain: the note was mistyped, or
    /// this is not the log it was taken from any more.
    NotAsNoted {
        /// The [`AuditOpening::log`] of the log.
        log: Id,
        /// Its last record when the check reached it.
        head: AuditPosition,
    },
    /// Every record before `sequence` holds, and this one does not. None after it was looked at.
    Broken {
        /// The earliest record that does not hold. For [`AuditFlaw::Rewritten`] it, or one before it, is
        /// another one than its writer had there.
        sequence: u64,
        /// Why.
        flaw: AuditFlaw,
    },
}

impl Wire for AuditFinding {
    fn to_cbor(&self) -> Cbor {
        let chain = |log: &Id, head: &AuditPosition| {
            wire::record([("log", log.to_cbor()), ("head", head.to_cbor())])
        };
        match self {
            Self::Whole { log, head } => wire::tagged("whole", chain(log, head)),
            Self::NotAsNoted { log, head } => wire::tagged("not_as_noted", chain(log, head)),
            Self::Broken { sequence, flaw } => wire::tagged(
                "broken",
                wire::record([("sequence", sequence.to_cbor()), ("flaw", flaw.to_cbor())]),
            ),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "AuditFinding";
        let read = wire::variant(value, TYPE)?;
        let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
        let finding = match read.name {
            "whole" => Self::Whole {
                log: fields.required("log")?,
                head: fields.required("head")?,
            },
            "not_as_noted" => Self::NotAsNoted {
                log: fields.required("log")?,
                head: fields.required("head")?,
            },
            "broken" => Self::Broken {
                sequence: sequence(&mut fields, TYPE)?,
                flaw: fields.required("flaw")?,
            },
            _ => return Err(read.unknown(TYPE)),
        };
        fields.finish()?;
        Ok(finding)
    }
}

/// One step of the check of the whole chain. The writer keeps nothing between two: whoever asks gives back
/// where the last one ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuditCheckStep {
    /// The [`AuditAdminReply::CheckedTo`] of the step before; `None` begins at the opening.
    pub after: Option<AuditPosition>,
    /// A place a human noted, which the chain must still have. The same in every step of a check.
    pub noted: Option<AuditPosition>,
}

impl Wire for AuditCheckStep {
    fn to_cbor(&self) -> Cbor {
        let place =
            |name, place: &Option<AuditPosition>| place.map(|place| (name, place.to_cbor()));
        wire::record(
            [place("after", &self.after), place("noted", &self.noted)]
                .into_iter()
                .flatten(),
        )
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "AuditCheckStep")?;
        let step = Self {
            after: fields.optional("after")?,
            noted: fields.optional("noted")?,
        };
        fields.finish()?;
        Ok(step)
    }
}

/// What root asks of the writer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditAdminRequest {
    /// Say which log is open and where it ends.
    Status,
    /// Check the chain, for a bounded time.
    Check(AuditCheckStep),
    /// Say which of these places the log has, at most
    /// [`SINK_BATCH_MAX`](crate::audit_sink::SINK_BATCH_MAX): those the remote audit sink was sent.
    Has(Vec<AuditPosition>),
}

impl RequestBody for AuditAdminRequest {
    fn writes(&self) -> bool {
        match self {
            Self::Status | Self::Check(_) | Self::Has(_) => false,
        }
    }
}

impl AuditAdminRequest {
    /// The message that asks this.
    pub fn message(self, request_id: Id) -> AuditAdminMessage {
        Message::Request(Request {
            request_id,
            call_id: None,
            body: self,
        })
    }
}

impl Wire for AuditAdminRequest {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Status => Cbor::from("status"),
            Self::Check(step) => wire::tagged("check", step.to_cbor()),
            Self::Has(places) => wire::tagged("has", places.to_cbor()),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "AuditAdminRequest";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "status" => read.no_payload(TYPE).map(|()| Self::Status),
            "check" => AuditCheckStep::from_cbor(read.payload(TYPE)?).map(Self::Check),
            "has" => {
                let places = Vec::from_cbor(read.payload(TYPE)?)?;
                batch(places, TYPE).map(Self::Has)
            }
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// The writer's answer to root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditAdminReply {
    /// The log is open.
    Status {
        /// How it began.
        opening: AuditOpening,
        /// Its last place.
        head: AuditPosition,
    },
    /// The chain holds up to this place, and goes on: ask for the next step.
    CheckedTo(AuditPosition),
    /// The check ended, with this.
    Found(AuditFinding),
    /// Which places the log has.
    Has {
        /// The log that was looked at.
        log: Id,
        /// Whether it has each of the places, in their order: its hash covers every record up to it.
        has: Vec<bool>,
    },
}

impl Wire for AuditAdminReply {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Status { opening, head } => wire::tagged(
                "status",
                wire::record([("opening", opening.to_cbor()), ("head", head.to_cbor())]),
            ),
            Self::CheckedTo(place) => wire::tagged("checked_to", place.to_cbor()),
            Self::Found(finding) => wire::tagged("found", finding.to_cbor()),
            Self::Has { log, has } => wire::tagged(
                "has",
                wire::record([("log", log.to_cbor()), ("has", has.to_cbor())]),
            ),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "AuditAdminReply";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "status" => {
                let mut fields = Fields::open(read.payload(TYPE)?, "AuditAdminReply.status")?;
                let status = Self::Status {
                    opening: fields.required("opening")?,
                    head: fields.required("head")?,
                };
                fields.finish()?;
                Ok(status)
            }
            "checked_to" => AuditPosition::from_cbor(read.payload(TYPE)?).map(Self::CheckedTo),
            "found" => AuditFinding::from_cbor(read.payload(TYPE)?).map(Self::Found),
            "has" => {
                let mut fields = Fields::open(read.payload(TYPE)?, "AuditAdminReply.has")?;
                let (log, has) = (fields.required("log")?, fields.required("has")?);
                fields.finish()?;
                Ok(Self::Has { log, has })
            }
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// Why the writer did not answer with what it was asked for. Whatever the retry class, an entry that was not
/// recorded is still owed to the log: one that is not retryable waits for a human, and is never dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditError {
    /// It has no audit key.
    NoKey,
    /// There is no log, and nobody allowed a new one. The writer looks again at each request, so an entry sent
    /// again is recorded once root acted.
    NoLog,
    /// The log does not open under the key, or its chain does not hold. A human looks at it first.
    Damaged,
    /// The entry could not be written now, as on a full disk. Sent again as it was, it is recorded once
    /// even if this attempt reached the disk.
    NotRecorded,
    /// Another entry has this id.
    Conflict,
    /// The call id of the request is not the entry's id.
    CallIdMismatch,
    /// The log could not be read now, so its chain is neither known to hold nor to be broken.
    NotChecked,
}

impl AuditError {
    /// Every error, in declaration order.
    pub const ALL: &'static [Self] = &[
        Self::NoKey,
        Self::NoLog,
        Self::Damaged,
        Self::NotRecorded,
        Self::Conflict,
        Self::CallIdMismatch,
        Self::NotChecked,
    ];
}

impl ClientFacingError for AuditError {
    fn code(&self) -> ErrorCode {
        ErrorCode::from_static(match self {
            Self::NoKey => "audit.no_key",
            Self::NoLog => "audit.no_log",
            Self::Damaged => "audit.damaged",
            Self::NotRecorded => "audit.not_recorded",
            Self::Conflict => "audit.conflict",
            Self::CallIdMismatch => "audit.call_id_mismatch",
            Self::NotChecked => "audit.not_checked",
        })
    }

    fn message_key(&self) -> MessageKey {
        MessageKey::from_static(match self {
            Self::NoKey => "error.audit.no_key",
            Self::NoLog => "error.audit.no_log",
            Self::Damaged => "error.audit.damaged",
            Self::NotRecorded => "error.audit.not_recorded",
            Self::Conflict => "error.audit.conflict",
            Self::CallIdMismatch => "error.audit.call_id_mismatch",
            Self::NotChecked => "error.audit.not_checked",
        })
    }

    fn retry_class(&self) -> RetryClass {
        match self {
            Self::NotRecorded | Self::NoLog | Self::NotChecked => RetryClass::Retryable,
            Self::NoKey | Self::Damaged | Self::Conflict | Self::CallIdMismatch => {
                RetryClass::NotRetryable
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_sink::SINK_BATCH_MAX;
    use crate::canonical::CanonicalBytes;
    use crate::wire::tests::with_entries;
    use crate::wire::{decode, encode};

    fn id(last: u8) -> Id {
        Id::new_v7(UtcMillis::UNIX_EPOCH, [last; 10]).expect("an id")
    }

    fn entry() -> AuditEntry {
        AuditEntry {
            id: id(1),
            at: UtcMillis::from_millis(1_700_000_000_123).expect("an instant"),
            principal: Principal::AiTask,
            member: Some(id(2)),
            assistant: Some(id(3)),
            task: Some(id(4)),
            capability_token: Some(id(5)),
            action: ActionName::from_static("tasks.create"),
            tier: Tier::ReversibleWrite,
            identifiers: AuditIdentifiers::new(vec![id(6), id(7)]).expect("two"),
            parameters: ParametersHash([0xab; SHA256_LEN]),
            destination: Some(destination("fd00::/8")),
            own_delay: Some(true),
            accepted_swap: Some(AcceptedSwap {
                hibernation: true,
                unbounded: true,
                devices: 1,
                files: 0,
            }),
            taint: Taint::External,
            outcome: AuditOutcome::Refused(ErrorCode::from_static("policy.denied")),
        }
    }

    fn destination(range: &str) -> AuditDestination {
        let (first, length) = range.split_once('/').expect("a range");
        AuditDestination {
            host: InstanceName::new("push.home.arpa").expect("a name"),
            port: 8443,
            range: Some((first.parse().expect("one"), length.parse().expect("one"))),
        }
    }

    fn position() -> AuditPosition {
        AuditPosition {
            sequence: 7,
            hash: AuditHash([9; AUDIT_HASH_LEN]),
        }
    }

    fn opening() -> AuditOpening {
        AuditOpening {
            log: id(8),
            opened_at: UtcMillis::UNIX_EPOCH,
        }
    }

    fn round_trips<T: Wire + PartialEq + core::fmt::Debug>(value: &T) {
        let bytes = encode(value).expect("in the profile");
        assert_eq!(decode::<T>(&bytes).as_ref(), Ok(value));
    }

    /// A name that is none, and a range in another text than its own, are not in an entry.
    #[test]
    fn a_destination_is_a_name_and_a_range() {
        for range in ["10.0.0.0/24", "10.0.0.7/32", "fd00::/8"] {
            round_trips(&destination(range));
        }
        round_trips(&AuditDestination {
            range: None,
            ..destination("fd00::/8")
        });
        let given = |host: &str, range: &str| {
            AuditDestination::from_cbor(&wire::record([
                ("host", host.to_owned().to_cbor()),
                ("port", 443_u16.to_cbor()),
                ("range", range.to_owned().to_cbor()),
            ]))
        };
        assert!(given("push.home.arpa", "10.0.0.0/24").is_ok());
        for (host, range) in [
            ("Call 01 23", "10.0.0.0/24"),
            ("10.0.0.1", "10.0.0.0/24"),
            ("push.home.arpa", ""),
            ("push.home.arpa", "10.0.0.0"),
            ("push.home.arpa", "10.0.0.0/024"),
            ("push.home.arpa", "FD00::/8"),
            ("push.home.arpa", "10.0.0.0/24 and more"),
        ] {
            assert!(given(host, range).is_err(), "{host} {range}");
        }
    }

    #[test]
    fn every_message_and_record_round_trips() {
        let bare = AuditEntry {
            member: None,
            assistant: None,
            task: None,
            capability_token: None,
            identifiers: AuditIdentifiers::default(),
            destination: None,
            own_delay: None,
            accepted_swap: None,
            ..entry()
        };
        for one in [entry(), bare] {
            round_trips(&one.clone().message(id(9)));
            round_trips(&AuditRecord::Entry(Box::new(one)));
        }
        for outcome in [
            AuditOutcome::Done,
            AuditOutcome::Refused(ErrorCode::from_static("a.b")),
            AuditOutcome::Failed(ErrorCode::from_static("a.b")),
            AuditOutcome::Unknown,
        ] {
            round_trips(&outcome);
        }
        round_trips(&AuditRecord::Opening(opening()));
        round_trips(&AuditReply::Recorded(AuditReceipt {
            log: opening().log,
            position: position(),
        }));
        round_trips(&AuditRequest::check(id(9)));
        round_trips(&AuditReply::Ready(opening().log));
        for (seen, has_seen) in [(None, true), (Some(position()), false)] {
            round_trips(&AuditRequest::compare(id(9), seen));
            round_trips(&AuditRequest::check_chain(id(9), seen));
            round_trips(&AuditReply::Compared(AuditCompared {
                log: opening().log,
                end: position(),
                has_seen,
            }));
        }
        round_trips(&AuditAdminRequest::Status.message(id(9)));
        round_trips(&AuditAdminReply::Status {
            opening: opening(),
            head: position(),
        });
        let places = [None, Some(position())];
        for (after, noted) in places
            .iter()
            .flat_map(|one| places.map(|other| (*one, other)))
        {
            let step = AuditCheckStep { after, noted };
            round_trips(&AuditAdminRequest::Check(step).message(id(9)));
        }
        round_trips(&AuditAdminReply::CheckedTo(position()));
        round_trips(&AuditReply::CheckedTo(position()));
        for count in [0, 2, SINK_BATCH_MAX] {
            round_trips(&AuditAdminRequest::Has(vec![position(); count]).message(id(9)));
        }
        let too_many = AuditAdminRequest::Has(vec![position(); SINK_BATCH_MAX + 1]);
        assert!(AuditAdminRequest::from_cbor(&too_many.to_cbor()).is_err());
        round_trips(&AuditAdminReply::Has {
            log: id(1),
            has: vec![true, false],
        });
        let broken = AuditFlaw::ALL.iter().map(|flaw| AuditFinding::Broken {
            sequence: 7,
            flaw: *flaw,
        });
        let whole = AuditFinding::Whole {
            log: opening().log,
            head: position(),
        };
        let not_as_noted = AuditFinding::NotAsNoted {
            log: opening().log,
            head: position(),
        };
        for finding in broken.chain([whole, not_as_noted]) {
            round_trips(&AuditAdminReply::Found(finding));
            round_trips(&AuditReply::Found(finding));
        }
    }

    fn reading(before: Option<u64>, most: u16) -> AuditReading {
        AuditReading {
            member: id(2),
            before,
            most,
        }
    }

    fn page(entries: usize) -> AuditPage {
        AuditPage {
            log: opening().log,
            end: position(),
            entries: vec![entry(); entries],
            reached: 3,
        }
    }

    /// Whoever asks for more than one page at once, or gives more, is refused.
    #[test]
    fn a_reading_is_bounded_on_both_sides() {
        let most = usize::from(AUDIT_READ_MAX);
        for (before, count) in [(None, 1), (Some(9), AUDIT_READ_MAX)] {
            round_trips(&AuditRequest::read(id(9), reading(before, count)));
        }
        for count in [0, 1, most] {
            round_trips(&AuditReply::Read(page(count)));
        }
        for count in [0, AUDIT_READ_MAX + 1, u16::MAX] {
            assert!(AuditReading::from_cbor(&reading(None, count).to_cbor()).is_err());
        }
        assert!(AuditPage::from_cbor(&page(most + 1).to_cbor()).is_err());
        for (sequence, is_read) in [(AUDIT_SEQUENCE_MAX, true), (AUDIT_SEQUENCE_MAX + 1, false)] {
            let asked = AuditReading::from_cbor(&reading(Some(sequence), 1).to_cbor());
            let given = AuditPage {
                reached: sequence,
                ..page(1)
            };
            let given = AuditPage::from_cbor(&given.to_cbor());
            assert_eq!([asked.is_ok(), given.is_ok()], [is_read; 2]);
        }
    }

    /// Story 11.10, AC2: whom an entry concerns, for every principal, with and without a member and a server.
    #[test]
    fn an_entry_concerns_its_member_or_everybody_or_nobody() {
        let (own, other) = (id(2), id(3));
        let of = |principal: Principal, action: &'static str, member: Option<Id>| {
            let entry = AuditEntry {
                principal,
                member,
                action: ActionName::from_static(action),
                // What an entry says beside that gives nobody a part in it, where something was sent least of all.
                assistant: Some(own),
                task: Some(own),
                identifiers: AuditIdentifiers::new(vec![own]).expect("one"),
                destination: Some(destination("fd00::/8")),
                ..entry()
            };
            entry.concerns(own)
        };
        for principal in Principal::ALL {
            assert!(of(*principal, "tasks.create", Some(own)), "{principal}");
            assert!(!of(*principal, "tasks.create", Some(other)), "{principal}");
            assert!(!of(*principal, "tasks.create", None), "{principal}");
            let is_told = matches!(principal, Principal::Cli | Principal::Member);
            for action in OF_THE_INSTANCE {
                assert_eq!(
                    of(*principal, action, None),
                    is_told,
                    "{principal}, {action}"
                );
                assert_eq!(
                    of(*principal, action, Some(other)),
                    DONE_TO_EVERYBODY.contains(&action),
                    "{principal}, {action}"
                );
            }
            for action in OF_THE_HOUSEHOLD.into_iter().chain(DONE_TO_EVERYBODY) {
                assert!(of(*principal, action, Some(other)), "{principal}, {action}");
            }
        }
    }

    /// Story 11.10, D208: a suspension is known to the member it was about, and to the adult whose passphrase it was.
    /// Nobody else reads it, nor the adult whose passphrase was typed wrong.
    #[test]
    fn a_suspension_concerns_whom_it_was_about() {
        let (about, by, other) = (id(2), id(3), id(4));
        let of = |principal: Principal, action: &'static str, member, named: Vec<Id>| {
            let entry = AuditEntry {
                principal,
                member,
                action: ActionName::from_static(action),
                identifiers: AuditIdentifiers::new(named).expect("few"),
                ..entry()
            };
            [about, by, other].map(|reader| entry.concerns(reader))
        };
        let (suspend, cli) = ("member.suspend", Principal::Cli);
        assert_eq!(of(cli, suspend, Some(by), vec![about]), [true, true, false]);
        assert_eq!(
            of(cli, suspend, None, vec![about, by]),
            [true, false, false]
        );
        assert_eq!(of(cli, suspend, None, vec![about]), [true, false, false]);
        assert_eq!(of(cli, suspend, None, vec![]), [false; 3]);
        // Of the check of somebody who was added, which is about them: the adult who added them is named.
        let check = "member.added_signed_in";
        assert_eq!(of(cli, check, Some(about), vec![by]), [true, true, false]);
        assert_eq!(of(cli, check, Some(about), vec![]), [true, false, false]);
        assert_eq!(of(cli, "member.find", None, vec![about]), [false; 3]);
        // A dead letter is named too, and is no member.
        assert_eq!(of(cli, "events.replay", None, vec![about]), [false; 3]);
        for principal in Principal::ALL.iter().filter(|one| **one != cli) {
            assert_eq!(
                of(*principal, suspend, None, vec![about]),
                [false; 3],
                "{principal}"
            );
        }
    }

    /// The Core keeps the places it is given in `core.db`, with everything else it saves: a number that has no place
    /// there is refused on every way in.
    #[test]
    fn a_sequence_number_no_log_can_have_is_refused() {
        fn read<T: Wire>(value: &T) -> bool {
            let bytes = encode(value).expect("in the profile");
            decode::<T>(&bytes).is_ok()
        }
        for (sequence, is_read) in [
            (AUDIT_SEQUENCE_MAX, true),
            (AUDIT_SEQUENCE_MAX + 1, false),
            (u64::MAX, false),
        ] {
            let log = opening().log;
            let place = AuditPosition {
                sequence,
                ..position()
            };
            let recorded = AuditReply::Recorded(AuditReceipt {
                log,
                position: place,
            });
            let compared = AuditReply::Compared(AuditCompared {
                log,
                end: place,
                has_seen: true,
            });
            assert_eq!([read(&recorded), read(&compared)], [is_read; 2]);
            assert_eq!(read(&AuditRequest::Compare(Some(place))), is_read);
            assert_eq!(read(&AuditAdminReply::CheckedTo(place)), is_read);
            assert_eq!(read(&AuditReply::CheckedTo(place)), is_read);
            let broken = AuditFinding::Broken {
                sequence,
                flaw: AuditFlaw::ALL[0],
            };
            assert_eq!(read(&broken), is_read);
            assert_eq!(read(&AuditFinding::Whole { log, head: place }), is_read);
        }
    }

    /// AC4: the fields of architecture section 14 and no other. The values an action was given have no
    /// place: the one field that stands for them takes a hash.
    #[test]
    fn an_entry_has_the_fields_of_the_design_and_refuses_another() {
        let Cbor::Map(map) = entry().to_cbor() else {
            panic!("a record is a map");
        };
        let fields: Vec<(Cbor, Cbor)> = map
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        let mut names: Vec<&str> = fields
            .iter()
            .map(|(key, _)| match key {
                Cbor::Text(name) => name.as_str(),
                other => panic!("{other:?}"),
            })
            .collect();
        names.sort_unstable();
        let mut designed = [
            "id",
            "at",
            "principal",
            "member",
            "assistant",
            "task",
            "capability_token",
            "action",
            "tier",
            "identifiers",
            "parameters",
            "destination",
            "own_delay",
            "accepted_swap",
            "taint",
            "outcome",
        ];
        designed.sort_unstable();
        assert_eq!(names, designed);

        let title = (Cbor::from("title"), Cbor::from("Buy a present"));
        let with_value = with_entries(fields.iter().cloned().chain([title]));
        assert!(AuditEntry::from_cbor(&with_value).is_err());
        for (field, value) in [
            ("parameters", Cbor::from("Buy a present")),
            ("parameters", Cbor::Bytes(vec![0; SHA256_LEN - 1])),
            ("parameters", Cbor::Bytes(vec![0; SHA256_LEN + 1])),
            ("action", Cbor::from("Buy a present")),
            ("identifiers", Cbor::Array(vec![Cbor::from("a present")])),
            ("destination", Cbor::from("a present")),
            ("own_delay", Cbor::from("a present")),
            ("accepted_swap", Cbor::from("a present")),
            ("outcome", wire::tagged("refused", Cbor::from("Not today"))),
            ("outcome", wire::tagged("done", Cbor::from("a.b"))),
        ] {
            let changed = with_entries(fields.iter().cloned().map(|(key, old)| {
                let is_it = key == Cbor::from(field);
                (key, if is_it { value.clone() } else { old })
            }));
            assert!(AuditEntry::from_cbor(&changed).is_err(), "{field}");
        }
    }

    #[test]
    fn identifiers_are_bounded_on_both_sides() {
        let most = vec![id(1); AuditIdentifiers::MAX];
        let bounded = AuditIdentifiers::new(most.clone()).expect("the bound itself");
        assert_eq!(bounded.as_slice(), most);
        round_trips(&bounded);
        let more = vec![id(1); AuditIdentifiers::MAX + 1];
        assert_eq!(AuditIdentifiers::new(more.clone()), None);
        assert!(AuditIdentifiers::from_cbor(&more.to_cbor()).is_err());
    }

    /// AC3: what the append socket understands is one request.
    #[test]
    fn no_request_changes_or_removes_an_entry() {
        for name in ["update", "delete", "truncate", "replace", "flush"] {
            let asked = wire::tagged(name, entry().to_cbor());
            assert!(AuditRequest::from_cbor(&asked).is_err(), "{name}");
            assert!(AuditRequest::from_cbor(&Cbor::from(name)).is_err());
            assert!(AuditAdminRequest::from_cbor(&asked).is_err(), "{name}");
            assert!(AuditAdminRequest::from_cbor(&Cbor::from(name)).is_err());
        }
    }

    #[test]
    fn an_append_carries_the_id_of_its_entry_as_its_call_id() {
        let Message::Request(request) = entry().message(id(9)) else {
            panic!("a request");
        };
        assert_eq!(request.call_id, Some(entry().id.into()));
        assert_eq!(request.request_id, id(9));
    }

    /// The bytes the chain covers, against an encoding written out by hand: the keys in dCBOR's order.
    #[test]
    fn a_stored_record_is_its_canonical_encoding() {
        let bytes = CanonicalBytes::encode(&AuditRecord::Opening(opening())).expect("encoded");
        let mut expected = vec![0xa1, 0x67];
        expected.extend_from_slice(b"opening");
        expected.extend_from_slice(&[0xa2, 0x63]);
        expected.extend_from_slice(b"log");
        expected.push(0x50);
        expected.extend_from_slice(&id(8).to_bytes());
        expected.push(0x69);
        expected.extend_from_slice(b"opened_at");
        expected.push(0x00);
        assert_eq!(bytes.as_bytes(), expected);
    }

    #[test]
    fn every_error_has_a_code_of_its_own_and_those_tried_again_may_be_retried() {
        let codes: std::collections::HashSet<_> = AuditError::ALL
            .iter()
            .map(ClientFacingError::code)
            .collect();
        assert_eq!(codes.len(), AuditError::ALL.len());
        for error in AuditError::ALL {
            let is_retryable = error.retry_class() == RetryClass::Retryable;
            let is_tried_again = matches!(
                error,
                AuditError::NotRecorded | AuditError::NoLog | AuditError::NotChecked
            );
            assert_eq!(is_retryable, is_tried_again);
        }
    }
}
