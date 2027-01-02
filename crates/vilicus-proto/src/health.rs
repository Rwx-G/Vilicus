//! How the instance is, for `vilicus status` (PRD FR-3, D195; Story 11.1).
//!
//! It says what root has to see to, and holds nothing else: no secret, no push topic or token, no path, and no id of a
//! member. The setup code and the names of the members are there only when root reads them at a terminal and the
//! command has its entry in the audit log ([`InstanceHealth::entry`]).

use vilicus_types::{
    ActionName, AuditFlaw, AvailabilityState, Id, ModuleName, SuspensionCause, UtcMillis,
};

use crate::admin::{SetupStatus, SinkDifference};
use crate::client::CertificateFinding;
use crate::value::Cbor;
use crate::wire::{self, DecodeError, Fields, Wire};

/// An enum whose values are told by their words alone.
macro_rules! words {
    ($(#[$meta:meta])* $name:ident { $($(#[$of:meta])* $value:ident => $word:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name {
            $($(#[$of])* $value,)+
        }

        impl $name {
            /// Each of them.
            pub const ALL: &'static [Self] = &[$(Self::$value,)+];

            /// Its word.
            pub const fn word(self) -> &'static str {
                match self {
                    $(Self::$value => $word,)+
                }
            }
        }

        impl Wire for $name {
            fn to_cbor(&self) -> Cbor {
                Cbor::from(self.word())
            }

            fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
                const TYPE: &str = stringify!($name);
                let read = wire::variant(value, TYPE)?;
                let word = match read.name {
                    $($word => Self::$value,)+
                    _ => return Err(read.unknown(TYPE)),
                };
                read.no_payload(TYPE).map(|()| word)
            }
        }
    };
}

/// How the instance is, as far as the Core knows. It says of each part whether it was looked at: what was not is never
/// told as well.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceHealth {
    /// The wall clock of the host, as the Core reads it.
    pub now: UtcMillis,
    /// What became of the entry of this very command, which says whether the audit log takes entries now.
    pub entry: EntryState,
    /// What `core.db` did with the questions for it. But for [`CoreDbState::Answers`], `setup` or `kept` is missing.
    pub core_db: CoreDbState,
    /// The Core started so lately that what it did not hear or check yet may still come by itself.
    pub is_starting: bool,
    /// `wrappers.db`; `None` when nobody could say in time.
    pub wrappers: Option<WrappersState>,
    /// The kill switch holds, as the memory of the Core has it. [`KeptHealth::kill_switch_since`] says whether it is
    /// stored.
    pub is_stopped: bool,
    /// Whether the end of the audit log was compared with the last entry known of it.
    pub log_end: LogEnd,
    /// The Gateway.
    pub gateway: GatewayHealth,
    /// Where the setup stands.
    pub setup: Option<SetupStatus>,
    /// What is awaited of the first member; `None` when nothing is, when the setup did not come so far, or when
    /// `core.db` does not answer.
    pub first_member: Option<FirstMember>,
    /// What `core.db` has.
    pub kept: Option<KeptHealth>,
    /// How the egress proxy answers the checks of the Core; `None` when it has none to watch.
    pub egress: Option<EgressHealth>,
    /// The module files that are open or could not be.
    pub files: Vec<FileHealth>,
    /// The events that a consumer kept failing; `None` when nobody could say.
    pub dead_letters: Option<DeadLetters>,
}

impl Wire for InstanceHealth {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("now", self.now.to_cbor()),
            ("entry", self.entry.to_cbor()),
            ("core_db", self.core_db.to_cbor()),
            ("is_starting", self.is_starting.to_cbor()),
            ("is_stopped", self.is_stopped.to_cbor()),
            ("log_end", self.log_end.to_cbor()),
            ("gateway", self.gateway.to_cbor()),
            ("files", self.files.to_cbor()),
        ];
        if let Some(wrappers) = &self.wrappers {
            fields.push(("wrappers", wrappers.to_cbor()));
        }
        if let Some(setup) = &self.setup {
            fields.push(("setup", setup.to_cbor()));
        }
        if let Some(first_member) = &self.first_member {
            fields.push(("first_member", first_member.to_cbor()));
        }
        if let Some(kept) = &self.kept {
            fields.push(("kept", kept.to_cbor()));
        }
        if let Some(egress) = &self.egress {
            fields.push(("egress", egress.to_cbor()));
        }
        if let Some(dead_letters) = &self.dead_letters {
            fields.push(("dead_letters", dead_letters.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "InstanceHealth")?;
        let read = Self {
            now: fields.required("now")?,
            entry: fields.required("entry")?,
            core_db: fields.required("core_db")?,
            is_starting: fields.required("is_starting")?,
            is_stopped: fields.required("is_stopped")?,
            wrappers: fields.optional("wrappers")?,
            log_end: fields.required("log_end")?,
            gateway: fields.required("gateway")?,
            setup: fields.optional("setup")?,
            first_member: fields.optional("first_member")?,
            kept: fields.optional("kept")?,
            egress: fields.optional("egress")?,
            files: fields.required("files")?,
            dead_letters: fields.optional("dead_letters")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

words! {
    /// What became of the audit entry of a command.
    EntryState {
        /// The audit log has it.
        InLog => "in_log",
        /// It waits in the spool, on the disk: the audit writer does not record now.
        Waits => "waits",
        /// Neither is known to have it. No answer but this one is given then, and it leaves out the setup code and
        /// the names.
        Unrecorded => "unrecorded",
    }
}

words! {
    /// What `core.db` did with what it was asked.
    CoreDbState {
        /// It is not open.
        NotOpen => "not_open",
        /// It answered all of it.
        Answers => "answers",
        /// It did not in time.
        Late => "late",
        /// It could not be read.
        Unreadable => "unreadable",
    }
}

words! {
    /// What a look at `wrappers.db` found, without any key: whether its records are those the Core wrote shows at the
    /// unlock of a member.
    WrappersState {
        /// It opens.
        Opens => "opens",
        /// There is none, and there never was one.
        NoneYet => "none_yet",
        /// There is none, and `core.db` knows that there was one: nobody can unlock.
        Missing => "missing",
        /// It is not a file that the Core wrote: nobody can unlock.
        Refused => "refused",
        /// It is an earlier one than `core.db` knows: nobody can unlock.
        Older => "older",
        /// The host gives nothing of it.
        Unreadable => "unreadable",
    }
}

words! {
    /// What is awaited of the first member of an instance.
    FirstMember {
        /// Their enrollment is the next step of the setup. One that was left before its last step left nothing behind.
        Due => "due",
        /// The same, and root has a token for them that no browser brought yet.
        TokenWaits => "token_waits",
        /// A browser brought it, and made no passkey yet.
        TokenInUse => "token_in_use",
        /// A passkey was made with it, and the page goes on.
        Enrolling => "enrolling",
        /// They are a member, whom root had enrolled, and nobody said yet that it is the person who was named (D200).
        Unchecked => "unchecked",
        /// Whether anything is could not be said now, although `core.db` answers.
        NotKnown => "not_known",
        /// Their enrollment was cut as their keys were written, and `wrappers.db` cannot be read to say whether it has
        /// them.
        Unsettled => "unsettled",
        /// The files have a household that `core.db` does not know.
        OtherHousehold => "other_household",
    }
}

words! {
    /// How far the addition of an adult is who enrolled (D212).
    AdditionStage {
        /// The delay in which an adult may refuse them lasts.
        Delay => "delay",
        /// It goes on, since the alerts do not reach an adult.
        Unreached => "unreached",
        /// It goes on, since an adult is suspended, who cannot refuse them.
        AdultSuspended => "adult_suspended",
        /// They are suspended.
        Suspended => "suspended",
        /// No adult answers for them since a suspension.
        Orphaned => "orphaned",
        /// It is over, and nobody checked who they are.
        Unchecked => "unchecked",
        /// They are admitted at the next unlock of an adult.
        Due => "due",
        /// An adult refused them, and their keys go at the next unlock of an adult.
        KeysLeft => "keys_left",
    }
}

words! {
    /// Whether the audit log still had its last entry when the Core last connected to its writer.
    LogEnd {
        /// The two were compared.
        Compared => "compared",
        /// Not yet.
        NotYet => "not_yet",
        /// Not for so long that the instance admin was told.
        Unchecked => "unchecked",
    }
}

words! {
    /// What an unlock found of the counter of `wrappers.db`, beside the copy that `core.db` keeps.
    CounterFinding {
        /// `core.db` is an older copy.
        CoreDbBehind => "core_db_behind",
        /// `core.db` was new, so an older `wrappers.db` would not have been found.
        Unchecked => "unchecked",
        /// The last write of `wrappers.db` is not there.
        WriteMissing => "write_missing",
    }
}

/// The Gateway, as the Core knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GatewayHealth {
    /// The Core has no socket for it.
    NoSocket,
    /// It did not say lately that it takes its clients.
    Silent,
    /// It did.
    Alive {
        /// The certificate of the instance; `None` when the Gateway does not know the name of the instance.
        certificate: Option<CertificateHealth>,
    },
}

impl Wire for GatewayHealth {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::NoSocket => Cbor::from("no_socket"),
            Self::Silent => Cbor::from("silent"),
            Self::Alive { certificate } => {
                let certificate = certificate.as_ref();
                let certificate = certificate.map(|found| ("certificate", found.to_cbor()));
                wire::tagged("alive", wire::record(certificate))
            }
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "GatewayHealth";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "no_socket" => read.no_payload(TYPE).map(|()| Self::NoSocket),
            "silent" => read.no_payload(TYPE).map(|()| Self::Silent),
            "alive" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let certificate = fields.optional("certificate")?;
                fields.finish().map(|()| Self::Alive { certificate })
            }
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// What the Gateway has for the name of the instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateHealth {
    /// What a browser finds.
    pub finding: CertificateFinding,
    /// When it ends, as far as that is known.
    pub ends: Option<UtcMillis>,
    /// That is within the lead time of the settings, or over.
    pub is_near: bool,
}

impl Wire for CertificateHealth {
    fn to_cbor(&self) -> Cbor {
        let always = [
            ("finding", self.finding.to_cbor()),
            ("is_near", self.is_near.to_cbor()),
        ];
        let ends = self.ends.map(|ends| ("ends", ends.to_cbor()));
        wire::record(always.into_iter().chain(ends))
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "CertificateHealth")?;
        let read = Self {
            finding: fields.required("finding")?,
            ends: fields.optional("ends")?,
            is_near: fields.required("is_near")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// Something that was found once, and that nothing takes back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CounterFound {
    /// What.
    pub finding: CounterFinding,
    /// When.
    pub at: UtcMillis,
}

impl Wire for CounterFound {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("finding", self.finding.to_cbor()),
            ("at", self.at.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "CounterFound")?;
        let read = Self {
            finding: fields.required("finding")?,
            at: fields.required("at")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// What `core.db` says of the instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeptHealth {
    /// When the kill switch was triggered last, while it holds. It holds over a restart then.
    pub kill_switch_since: Option<UtcMillis>,
    /// The suspension of the security delays, while it lasts.
    pub suspension: Option<SuspendedDelays>,
    /// The audit log lost its last entries, and nobody acknowledged it.
    pub is_log_cut: bool,
    /// Another audit log took the place of the last one, and nobody acknowledged it.
    pub is_log_replaced: bool,
    /// What the last check of the audit chain found; `None` before the first one.
    pub check: Option<ChainCheck>,
    /// The chain was never checked, although the Core had the time to.
    pub is_first_check_late: bool,
    /// What the unlocks found of `wrappers.db` lately.
    pub counter_findings: Vec<CounterFound>,
    /// The log is not what the remote audit sink was sent, though its chain may be whole, and nobody explained or
    /// acknowledged it.
    pub not_as_sent: Option<SinkDifference>,
    /// The remote audit sink, if there is one.
    pub audit_sink: Option<SinkHealth>,
    /// Who is not reached by the alerts of the instance outside the browser.
    pub unreached: Vec<Unreached>,
    /// The members.
    pub members: Vec<MemberHealth>,
    /// The adults who were added and are not admitted.
    pub additions: Vec<AdditionHealth>,
}

impl Wire for KeptHealth {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("is_log_cut", self.is_log_cut.to_cbor()),
            ("is_log_replaced", self.is_log_replaced.to_cbor()),
            ("is_first_check_late", self.is_first_check_late.to_cbor()),
            ("counter_findings", self.counter_findings.to_cbor()),
            ("unreached", self.unreached.to_cbor()),
            ("members", self.members.to_cbor()),
            ("additions", self.additions.to_cbor()),
        ];
        if let Some(since) = &self.kill_switch_since {
            fields.push(("kill_switch_since", since.to_cbor()));
        }
        if let Some(suspension) = &self.suspension {
            fields.push(("suspension", suspension.to_cbor()));
        }
        if let Some(check) = &self.check {
            fields.push(("check", check.to_cbor()));
        }
        if let Some(not_as_sent) = &self.not_as_sent {
            fields.push(("not_as_sent", not_as_sent.to_cbor()));
        }
        if let Some(audit_sink) = &self.audit_sink {
            fields.push(("audit_sink", audit_sink.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "KeptHealth")?;
        let read = Self {
            kill_switch_since: fields.optional("kill_switch_since")?,
            suspension: fields.optional("suspension")?,
            is_log_cut: fields.required("is_log_cut")?,
            is_log_replaced: fields.required("is_log_replaced")?,
            check: fields.optional("check")?,
            is_first_check_late: fields.required("is_first_check_late")?,
            counter_findings: fields.required("counter_findings")?,
            not_as_sent: fields.optional("not_as_sent")?,
            audit_sink: fields.optional("audit_sink")?,
            unreached: fields.required("unreached")?,
            members: fields.required("members")?,
            additions: fields.required("additions")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// Whether the remote audit sink takes its records. It says nothing of where the sink is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SinkHealth {
    /// When it was set.
    pub set_at: UtcMillis,
    /// When it last said that it took a record.
    pub taken_at: Option<UtcMillis>,
    /// Since when it takes none.
    pub failing_since: Option<UtcMillis>,
    /// That lasts so long that every adult was told.
    pub is_told: bool,
}

impl Wire for SinkHealth {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("set_at", self.set_at.to_cbor()),
            ("is_told", self.is_told.to_cbor()),
        ];
        if let Some(taken_at) = &self.taken_at {
            fields.push(("taken_at", taken_at.to_cbor()));
        }
        if let Some(failing_since) = &self.failing_since {
            fields.push(("failing_since", failing_since.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "SinkHealth")?;
        let read = Self {
            set_at: fields.required("set_at")?,
            taken_at: fields.optional("taken_at")?,
            failing_since: fields.optional("failing_since")?,
            is_told: fields.required("is_told")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// Security delays that do not end until somebody acknowledges why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuspendedDelays {
    /// Why.
    pub cause: SuspensionCause,
    /// Since when, on the clock that was in doubt.
    pub since: UtcMillis,
}

impl Wire for SuspendedDelays {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("cause", self.cause.to_cbor()),
            ("since", self.since.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "SuspendedDelays")?;
        let read = Self {
            cause: fields.required("cause")?,
            since: fields.required("since")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// The last check of the audit chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainCheck {
    /// When.
    pub at: UtcMillis,
    /// What it found.
    pub result: ChainResult,
    /// The log lost its last entries after it.
    pub is_cut_since: bool,
    /// Another log took the place of the one it was about.
    pub is_replaced_since: bool,
}

impl Wire for ChainCheck {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("at", self.at.to_cbor()),
            ("result", self.result.to_cbor()),
            ("is_cut_since", self.is_cut_since.to_cbor()),
            ("is_replaced_since", self.is_replaced_since.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "ChainCheck")?;
        let read = Self {
            at: fields.required("at")?,
            result: fields.required("result")?,
            is_cut_since: fields.required("is_cut_since")?,
            is_replaced_since: fields.required("is_replaced_since")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// How the audit chain stood.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainResult {
    /// Whole, with so many entries.
    Whole {
        /// How many.
        entries: u64,
    },
    /// Broken.
    Broken {
        /// The number of the earliest entry that did not hold.
        sequence: u64,
        /// Why.
        flaw: AuditFlaw,
    },
}

impl Wire for ChainResult {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Whole { entries } => {
                wire::tagged("whole", wire::record([("entries", entries.to_cbor())]))
            }
            Self::Broken { sequence, flaw } => wire::tagged(
                "broken",
                wire::record([("sequence", sequence.to_cbor()), ("flaw", flaw.to_cbor())]),
            ),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "ChainResult";
        let read = wire::variant(value, TYPE)?;
        let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
        let result = match read.name {
            "whole" => Self::Whole {
                entries: fields.required("entries")?,
            },
            "broken" => Self::Broken {
                sequence: fields.required("sequence")?,
                flaw: fields.required("flaw")?,
            },
            _ => return Err(read.unknown(TYPE)),
        };
        fields.finish()?;
        Ok(result)
    }
}

/// Somebody whom no alert reaches outside the browser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unreached {
    /// It is the instance admin, who is no member.
    pub is_instance_admin: bool,
    /// The name of the member, where names are shown.
    pub name: Option<String>,
    /// Since when each push to them fails; `None` when they have no destination.
    pub since: Option<UtcMillis>,
}

impl Wire for Unreached {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![("is_instance_admin", self.is_instance_admin.to_cbor())];
        if let Some(name) = &self.name {
            fields.push(("name", name.to_cbor()));
        }
        if let Some(since) = &self.since {
            fields.push(("since", since.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "Unreached")?;
        let read = Self {
            is_instance_admin: fields.required("is_instance_admin")?,
            name: fields.optional("name")?,
            since: fields.optional("since")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// An adult who was added and is not admitted to the household.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdditionHealth {
    /// Their name, where names are shown.
    pub name: Option<String>,
    /// How far it is.
    pub stage: AdditionStage,
    /// When that ends, for a stage that does by itself.
    pub ends_at: Option<UtcMillis>,
    /// Whether root said that they are the person who was named.
    pub is_checked: bool,
}

impl Wire for AdditionHealth {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("stage", self.stage.to_cbor()),
            ("is_checked", self.is_checked.to_cbor()),
        ];
        if let Some(name) = &self.name {
            fields.push(("name", name.to_cbor()));
        }
        if let Some(ends_at) = &self.ends_at {
            fields.push(("ends_at", ends_at.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "AdditionHealth")?;
        let read = Self {
            name: fields.optional("name")?,
            stage: fields.required("stage")?,
            ends_at: fields.optional("ends_at")?,
            is_checked: fields.required("is_checked")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// A member, by what says nothing of their data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberHealth {
    /// Their name, where names are shown.
    pub name: Option<String>,
    /// Their partition is unlocked.
    pub is_unlocked: bool,
    /// They are suspended.
    pub is_suspended: bool,
    /// A browser was paired for them, and nobody said yet that it is the one in front of them (D206).
    pub has_unchecked_browser: bool,
}

impl Wire for MemberHealth {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("is_unlocked", self.is_unlocked.to_cbor()),
            ("is_suspended", self.is_suspended.to_cbor()),
            (
                "has_unchecked_browser",
                self.has_unchecked_browser.to_cbor(),
            ),
        ];
        if let Some(name) = &self.name {
            fields.push(("name", name.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "MemberHealth")?;
        let read = Self {
            name: fields.optional("name")?,
            is_unlocked: fields.required("is_unlocked")?,
            is_suspended: fields.required("is_suspended")?,
            has_unchecked_browser: fields.required("has_unchecked_browser")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// How the egress proxy answers the checks of the Core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EgressHealth {
    /// How many checks failed since the last one that passed.
    pub failed: u64,
    /// They are so many that the instance admin was told.
    pub is_told: bool,
    /// One passed or failed since the Core started.
    pub is_checked: bool,
}

impl Wire for EgressHealth {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("failed", self.failed.to_cbor()),
            ("is_told", self.is_told.to_cbor()),
            ("is_checked", self.is_checked.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "EgressHealth")?;
        let read = Self {
            failed: fields.required("failed")?,
            is_told: fields.required("is_told")?,
            is_checked: fields.required("is_checked")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// A module file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileHealth {
    /// The module.
    pub module: ModuleName,
    /// Whose partition it is in.
    pub partition: PartitionKind,
    /// Its state.
    pub state: AvailabilityState,
}

impl Wire for FileHealth {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("module", self.module.to_cbor()),
            ("partition", self.partition.to_cbor()),
            ("state", self.state.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "FileHealth")?;
        let read = Self {
            module: fields.required("module")?,
            partition: fields.required("partition")?,
            state: fields.required("state")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

words! {
    /// The partition of a file, without the id of a member.
    PartitionKind {
        /// That of the household.
        Household => "household",
        /// That of the home.
        Home => "home",
        /// That of a member.
        Member => "member",
    }
}

/// The events that wait for a replay, in the module files that are open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeadLetters {
    /// The oldest of them, that one first.
    pub oldest: Vec<DeadLetterHealth>,
    /// How many there are.
    pub count: u64,
    /// How many files that are open gave no answer.
    pub unasked: u64,
    /// How many files are not in use, though their partition is not locked, so that nobody looked at them.
    pub unused: u64,
}

impl Wire for DeadLetters {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("oldest", self.oldest.to_cbor()),
            ("count", self.count.to_cbor()),
            ("unasked", self.unasked.to_cbor()),
            ("unused", self.unused.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "DeadLetters")?;
        let read = Self {
            oldest: fields.required("oldest")?,
            count: fields.required("count")?,
            unasked: fields.required("unasked")?,
            unused: fields.required("unused")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// An event that a consumer kept failing. Nothing of what it says is here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeadLetterHealth {
    /// What a replay names it by. It has the time of the last failure in it, so it is there only where that is.
    pub id: Option<Id>,
    /// The module that emitted the event.
    pub module: ModuleName,
    /// Whose partition it is in.
    pub partition: PartitionKind,
    /// The consumer, with its module.
    pub consumer: ActionName,
    /// When it failed last, where that is shown. An event is delivered as its partition opens, so this is about when a
    /// member unlocked.
    pub failed_at: Option<UtcMillis>,
}

impl Wire for DeadLetterHealth {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("module", self.module.to_cbor()),
            ("partition", self.partition.to_cbor()),
            ("consumer", self.consumer.to_cbor()),
        ];
        if let Some(id) = &self.id {
            fields.push(("id", id.to_cbor()));
        }
        if let Some(failed_at) = &self.failed_at {
            fields.push(("failed_at", failed_at.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "DeadLetterHealth")?;
        let read = Self {
            id: fields.optional("id")?,
            module: fields.required("module")?,
            partition: fields.required("partition")?,
            consumer: fields.required("consumer")?,
            failed_at: fields.optional("failed_at")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use vilicus_types::Id;

    use super::*;
    use crate::wire::{decode, encode};

    fn at(millis: i64) -> UtcMillis {
        UtcMillis::from_millis(millis).expect("in range")
    }

    fn kept() -> KeptHealth {
        KeptHealth {
            kill_switch_since: Some(at(11)),
            suspension: Some(SuspendedDelays {
                cause: SuspensionCause::ClockJump,
                since: at(2),
            }),
            is_log_cut: true,
            is_log_replaced: false,
            check: Some(ChainCheck {
                at: at(3),
                result: ChainResult::Whole { entries: 4 },
                is_cut_since: false,
                is_replaced_since: true,
            }),
            is_first_check_late: true,
            counter_findings: CounterFinding::ALL
                .iter()
                .map(|finding| CounterFound {
                    finding: *finding,
                    at: at(6),
                })
                .collect(),
            not_as_sent: Some(SinkDifference {
                log: Id::new_v7(at(7), [7; 10]).expect("an id"),
                sequence: 4,
                found_at: at(7),
            }),
            audit_sink: Some(SinkHealth {
                set_at: at(8),
                taken_at: Some(at(9)),
                failing_since: Some(at(10)),
                is_told: true,
            }),
            unreached: vec![Unreached {
                is_instance_admin: false,
                name: Some("Ella".to_owned()),
                since: Some(at(5)),
            }],
            members: vec![MemberHealth {
                name: Some("Ella".to_owned()),
                is_unlocked: true,
                is_suspended: false,
                has_unchecked_browser: true,
            }],
            additions: AdditionStage::ALL
                .iter()
                .map(|stage| AdditionHealth {
                    name: Some("No\u{e9}".to_owned()),
                    stage: *stage,
                    ends_at: matches!(stage, AdditionStage::Delay).then(|| at(9)),
                    is_checked: false,
                })
                .collect(),
        }
    }

    pub(crate) fn full() -> InstanceHealth {
        InstanceHealth {
            now: at(1),
            entry: EntryState::InLog,
            core_db: CoreDbState::Answers,
            is_starting: true,
            is_stopped: true,
            wrappers: Some(WrappersState::Opens),
            log_end: LogEnd::Compared,
            gateway: GatewayHealth::Alive {
                certificate: Some(CertificateHealth {
                    finding: CertificateFinding::Expired,
                    ends: Some(at(6)),
                    is_near: true,
                }),
            },
            setup: Some(SetupStatus::Closed),
            first_member: None,
            kept: Some(kept()),
            egress: Some(EgressHealth {
                failed: 3,
                is_told: true,
                is_checked: true,
            }),
            files: vec![FileHealth {
                module: ModuleName::from_static("tasks"),
                partition: PartitionKind::Member,
                state: AvailabilityState::FailedMigration,
            }],
            dead_letters: Some(DeadLetters {
                oldest: vec![
                    DeadLetterHealth {
                        id: Some(Id::parse("017f22e2-79b0-7cc3-98c4-dc0c0c073900").expect("an id")),
                        module: ModuleName::from_static("notes"),
                        partition: PartitionKind::Household,
                        consumer: ActionName::from_static("tasks.react"),
                        failed_at: Some(at(9)),
                    },
                    DeadLetterHealth {
                        id: None,
                        module: ModuleName::from_static("notes"),
                        partition: PartitionKind::Member,
                        consumer: ActionName::from_static("tasks.react"),
                        failed_at: None,
                    },
                ],
                count: 3,
                unasked: 1,
                unused: 2,
            }),
        }
    }

    fn round_trips(health: &InstanceHealth) {
        let bytes = encode(health).expect("in the profile");
        assert_eq!(decode::<InstanceHealth>(&bytes).as_ref(), Ok(health));
    }

    #[test]
    fn what_is_known_and_what_is_not_round_trips() {
        round_trips(&full());
        for entry in EntryState::ALL {
            round_trips(&InstanceHealth {
                entry: *entry,
                is_stopped: false,
                wrappers: None,
                setup: None,
                kept: None,
                egress: None,
                files: vec![],
                dead_letters: None,
                ..full()
            });
        }
        for core_db in CoreDbState::ALL {
            round_trips(&InstanceHealth {
                core_db: *core_db,
                ..full()
            });
        }
        for wrappers in WrappersState::ALL {
            round_trips(&InstanceHealth {
                wrappers: Some(*wrappers),
                ..full()
            });
        }
        for first_member in FirstMember::ALL {
            round_trips(&InstanceHealth {
                first_member: Some(*first_member),
                ..full()
            });
        }
        for log_end in LogEnd::ALL {
            round_trips(&InstanceHealth {
                log_end: *log_end,
                ..full()
            });
        }
        let not_dated = CertificateHealth {
            finding: CertificateFinding::BehindProxy,
            ends: None,
            is_near: false,
        };
        for gateway in [
            GatewayHealth::NoSocket,
            GatewayHealth::Silent,
            GatewayHealth::Alive { certificate: None },
            GatewayHealth::Alive {
                certificate: Some(not_dated),
            },
        ] {
            round_trips(&InstanceHealth { gateway, ..full() });
        }
        for flaw in AuditFlaw::ALL {
            let mut kept = kept();
            kept.kill_switch_since = None;
            kept.suspension = None;
            kept.not_as_sent = None;
            kept.audit_sink = Some(SinkHealth {
                set_at: at(8),
                taken_at: None,
                failing_since: None,
                is_told: false,
            });
            kept.check = Some(ChainCheck {
                at: at(3),
                result: ChainResult::Broken {
                    sequence: 9,
                    flaw: *flaw,
                },
                is_cut_since: true,
                is_replaced_since: false,
            });
            kept.unreached = vec![Unreached {
                is_instance_admin: true,
                name: None,
                since: None,
            }];
            kept.members[0].name = None;
            round_trips(&InstanceHealth {
                kept: Some(kept),
                ..full()
            });
        }
        for partition in PartitionKind::ALL {
            let mut health = full();
            health.files[0].partition = *partition;
            round_trips(&health);
        }
    }
}
