//! What the host's CLI asks of the Core over the administration socket, and what the Core answers
//! (spine AD-55, PRD FR-3). A story that builds a command adds its messages here.

use core::fmt;

use vilicus_types::{DeadlineKind, Id, InstanceName, SHA256_LEN, SuspensionCause, UtcMillis};

use crate::audit::{AuditFinding, AuditReceipt, sequence};
use crate::audit_sink::{SinkNote, batch};
use crate::client::{NewMember, RetypedGroups, ShownSecret};
use crate::exposure::{Exposure, ListenEnd, Listening};
use crate::gateway::ListenerAddress;
use crate::health::InstanceHealth;
use crate::message::RequestBody;
use crate::one_time_token::OneTimeToken;
use crate::pairing::{PairingCode, PairingNumber};
use crate::swap::AcceptedSwap;
use crate::value::Cbor;
use crate::wire::{self, ByteString, DecodeError, Fields, Wire};

/// A command of the CLI, or one step of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminRequest {
    /// Where the setup stands.
    Status,
    /// How the instance is (Story 11.1). It is answered whatever becomes of its audit entry, and without `core.db`.
    Health {
        /// Root reads the answer at a terminal: the setup code and the names of the members are for nobody else.
        is_at_terminal: bool,
    },
    /// Make another bootstrap token. The one before is good for nothing any more, and whoever sets the instance up
    /// with it has to begin with the new one.
    BootstrapToken,
    /// Begin the setup again at the address of the host: the instance forgets the name that was given to it and where
    /// its certificate comes from (Story 8.3).
    BootstrapRestart,
    /// Begin to finish the setup, once the instance has its administrator and the Gateway was started again: whoever is
    /// signed in signs in again, and is shown a number (Story 8.4).
    FinishBegin,
    /// Make the admin recovery code: the browser of the operator shows this number.
    FinishNumber {
        /// Its digits.
        number: String,
    },
    /// The passkey of the administrator cannot be checked in another window: the number of a browser that is signed in
    /// is taken from now on (D196).
    FinishPassOver,
    /// The operator says that the page of the check refused their passkey: it is not passed over in this run (D196).
    FinishRefused,
    /// Whether the administrator signed in since [`Self::FinishBegin`], with a key of a browser that is paired with them.
    /// If they did, the setup waits for that no more.
    FinishSignedIn,
    /// Go on without that sign-in, while nobody is signed in as the administrator.
    FinishWithoutSignIn,
    /// The operator wrote the code down. It is good from then on.
    FinishCopied {
        /// The groups that were asked for.
        groups: RetypedGroups,
    },
    /// Make an admin token, for who has the admin recovery code, which comes with this as its secret (Story 8.5).
    Recover,
    /// Who has this name, before a command that is for one member asks for their passphrase (Story 9.4).
    FindMember {
        /// As root typed it.
        name: String,
    },
    /// Unlock a member's data, or set another end to their window. Their own passphrase comes with this as its secret.
    Unlock {
        /// The [`FoundMember::id`] the operator was shown.
        member: Id,
        /// For how long, from now on.
        minutes: u16,
    },
    /// Whether the first member can be enrolled now: asked before anything is asked of the operator (Story 9.2).
    MayEnrollFirst,
    /// Make an enrollment token for the first member, for who has the admin recovery code, which comes with this as its
    /// secret. An enrollment that is under way is over then, and leaves nothing.
    EnrollFirst(NewMember),
    /// End every session of the first member, once root had the Gateway started again: they sign in once more, and show
    /// by it that the passkey which is stored is theirs.
    FirstMemberSignOut,
    /// Root saw the person they named signed in as the first member: whether that member has a session, which ends the wait
    /// for this check. The Core does not know who opened it.
    FirstMemberSignedIn,
    /// Make a pairing code for a further browser of a member (Story 9.7). Their own passphrase comes with this as its
    /// secret. A pairing that is under way is over then.
    BeginPairing {
        /// The [`FoundMember::id`] the operator was shown.
        member: Id,
    },
    /// The browser in front of the member shows this number. If the key that came with the code has it, that browser is
    /// paired.
    ConfirmPairing {
        /// The number.
        number: PairingNumber,
    },
    /// No browser is to be paired with the code any more.
    EndPairing,
    /// Whether a browser was paired while nobody said yet that it is the one in front of its member.
    DeviceToCheck,
    /// End every session of that browser, once root had the Gateway started again: its member signs in there once more.
    PairedSignOut {
        /// The member whose browser it is, as [`AdminReply::DeviceToCheck`] says or the operator named them.
        member: Id,
    },
    /// Root saw the member signed in in the browser they paired: whether the key that was paired has a session, which ends
    /// the wait for this check. The Core does not know who opened it.
    PairedSignedIn {
        /// The member whose browser it is, as [`AdminReply::DeviceToCheck`] says or the operator named them.
        member: Id,
    },
    /// The member cannot sign in there: take away the key that was paired, whosever it is.
    RemovePaired {
        /// The member whose browser it is, as [`AdminReply::DeviceToCheck`] says or the operator named them.
        member: Id,
    },
    /// Make the token of a re-enrollment for a member who lost every passkey (Story 9.12). Their own passphrase comes with
    /// this as its secret. The re-enrollment that is under way, whosever it is, is over then, and changed nothing.
    BeginReenrollment {
        /// The [`FoundMember::id`] the operator was shown.
        member: Id,
    },
    /// How far it is.
    Reenrollment,
    /// Nobody is to go on with it.
    EndReenrollment,
    /// Who may add another adult, asked before anything is asked of the operator (Story 9.5).
    MayAddAdult,
    /// Make an enrollment token for another adult, on the word of one there is, whose passphrase comes with this as its
    /// secret. Root by themselves gets none.
    AddAdult {
        /// Whose passphrase it is.
        by: Id,
        /// Whom they add.
        new: NewMember,
    },
    /// End the addition that is under way. Its token enrolls nobody then.
    CancelAddition,
    /// Who was added and waits, and who may refuse them, asked before anything is asked of the operator (Story 9.6).
    MayRefuseAdult,
    /// Refuse an adult who was added, on the word of one of the household, whose passphrase comes with this as its secret.
    RefuseAdult {
        /// Whose passphrase it is.
        by: Id,
        /// Who is refused.
        member: Id,
    },
    /// As [`Self::FirstMemberSignOut`], for one of [`AdultsWhoAdd::unchecked`].
    AddedMemberSignOut {
        /// Who that is. There may be two, and each is checked by themselves.
        member: Id,
    },
    /// As [`Self::FirstMemberSignedIn`], for the same one.
    AddedMemberSignedIn {
        /// Who the operator sees signed in.
        member: Id,
    },
    /// Who is a member, for a command that is about one of them. Root is at a terminal: the names are for nobody else.
    Members,
    /// Suspend a member (Story 9.10). The passphrase of the member `by` comes with this as its secret.
    SuspendMember(MemberToSuspend),
    /// Trigger the kill switch (Story 10.9).
    KillSwitch,
    /// Whether the security delays are suspended, and which are pending.
    ClockState,
    /// Ends one suspension of the security delays, as the instance admin.
    ClockAcknowledge {
        /// The [`Suspension::id`] the operator was shown.
        suspension: i64,
        /// The [`Suspension::last_doubt`] that came with it: refused if the clocks came in doubt, or
        /// the Core was restarted, since.
        last_doubt: u64,
    },
    /// Keep what a check of the audit chain found, which the CLI had the audit writer make: the Core has
    /// no part in it, and is told so that it can say how the chain stands and record that it was checked.
    AuditChecked {
        /// `None` when the chain could not be checked.
        finding: Option<AuditFinding>,
    },
    /// Whether the audit log lost entries, and nobody acknowledged it yet.
    AuditLossState,
    /// The instance admin knows of the losses they were shown, and is not to be told of them again.
    AuditLossAcknowledge {
        /// The [`AuditLoss::mark`] of each. What the log lost since is not acknowledged by it.
        marks: Vec<u64>,
    },
    /// Open these records from the copy of the remote audit sink, at most
    /// [`SINK_BATCH_MAX`](crate::audit_sink::SINK_BATCH_MAX): the Core alone has the key.
    OpenSinkRecords {
        /// Whether this goes on with a comparison whose first request has its entry in the audit log. Without it a long
        /// file would fill the log, where nobody can remove anything.
        goes_on: bool,
        /// Each as it was sent, or anything else.
        records: Vec<ByteString>,
    },
    /// The comparison with the remote audit sink found that the log is not what the sink was sent, though its chain
    /// holds.
    AuditSinkDiffers {
        /// The log that the first record without its place names.
        log: Id,
        /// The entry it names.
        sequence: u64,
    },
    /// The comparison with the remote audit sink found every place in the log, and nothing in the file that needs an
    /// explanation.
    AuditSinkHolds {
        /// The log, whose chain is whole, and its last entry.
        end: AuditReceipt,
        /// The earliest entry that a record of the file names.
        first: u64,
        /// The latest.
        last: u64,
    },
    /// The instance admin knows of this difference with the remote audit sink.
    AuditSinkAcknowledge {
        /// As they were shown it. One that was found since is not acknowledged by it.
        difference: SinkDifference,
    },
    /// Deliver the event of this dead letter to its consumer once more (Story 11.5).
    EventReplay {
        /// The id of the dead letter, as [`DeadLetterHealth::id`](crate::health::DeadLetterHealth::id) has it.
        dead_letter: Id,
    },
    /// Root has the Gateway listen there (Story 11.2). The CLI writes that once the Core said that it may, which records
    /// it and tells every adult.
    Listen {
        /// Where.
        exposure: Exposure,
        /// Root acknowledged that an address of it is public.
        is_acknowledged: bool,
    },
    /// A change of where the Gateway listens ended.
    ListenEnded {
        /// How.
        end: ListenEnd,
        /// Where it listens now; `None` when it could not be looked at, and when nothing was begun.
        listening: Option<Listening>,
    },
    /// Root acknowledged that the memory of Vilicus can reach swap of this host that is not encrypted (Story 11.4). The CLI
    /// kept that before the Core could start.
    SwapAcknowledged {
        /// What they accepted.
        accepted: AcceptedSwap,
    },
}

impl RequestBody for AdminRequest {
    fn writes(&self) -> bool {
        match self {
            Self::Status
            | Self::MayEnrollFirst
            | Self::MayAddAdult
            | Self::MayRefuseAdult
            | Self::Members
            | Self::Health { .. }
            | Self::FindMember { .. }
            | Self::ClockState
            | Self::AuditLossState
            | Self::OpenSinkRecords { .. }
            | Self::Reenrollment
            | Self::DeviceToCheck => false,
            Self::BootstrapToken
            | Self::FinishBegin
            | Self::FinishNumber { .. }
            | Self::FinishPassOver
            | Self::FinishRefused
            | Self::FinishSignedIn
            | Self::FinishWithoutSignIn
            | Self::FinishCopied { .. }
            | Self::BootstrapRestart
            | Self::Recover
            | Self::Unlock { .. }
            | Self::EnrollFirst(_)
            | Self::SuspendMember(_)
            | Self::KillSwitch
            | Self::FirstMemberSignOut
            | Self::FirstMemberSignedIn
            | Self::BeginPairing { .. }
            | Self::ConfirmPairing { .. }
            | Self::EndPairing
            | Self::PairedSignOut { .. }
            | Self::PairedSignedIn { .. }
            | Self::RemovePaired { .. }
            | Self::BeginReenrollment { .. }
            | Self::EndReenrollment
            | Self::AddAdult { .. }
            | Self::CancelAddition
            | Self::RefuseAdult { .. }
            | Self::AddedMemberSignOut { .. }
            | Self::AddedMemberSignedIn { .. }
            | Self::ClockAcknowledge { .. }
            | Self::AuditChecked { .. }
            | Self::AuditLossAcknowledge { .. }
            | Self::AuditSinkDiffers { .. }
            | Self::AuditSinkHolds { .. }
            | Self::AuditSinkAcknowledge { .. }
            | Self::EventReplay { .. }
            | Self::Listen { .. }
            | Self::ListenEnded { .. }
            | Self::SwapAcknowledged { .. } => true,
        }
    }

    fn carries_secret(&self) -> bool {
        matches!(
            self,
            Self::Recover
                | Self::EnrollFirst(_)
                | Self::AddAdult { .. }
                | Self::Unlock { .. }
                | Self::SuspendMember(_)
                | Self::RefuseAdult { .. }
                | Self::BeginPairing { .. }
                | Self::BeginReenrollment { .. }
        )
    }
}

impl Wire for AdminRequest {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Status => Cbor::from("status"),
            Self::Health { is_at_terminal } => wire::tagged(
                "health",
                wire::record([("is_at_terminal", is_at_terminal.to_cbor())]),
            ),
            Self::BootstrapToken => Cbor::from("bootstrap_token"),
            Self::BootstrapRestart => Cbor::from("bootstrap_restart"),
            Self::FinishBegin => Cbor::from("finish_begin"),
            Self::FinishNumber { number } => wire::tagged(
                "finish_number",
                wire::record([("number", number.to_cbor())]),
            ),
            Self::FinishPassOver => Cbor::from("finish_pass_over"),
            Self::FinishRefused => Cbor::from("finish_refused"),
            Self::FinishSignedIn => Cbor::from("finish_signed_in"),
            Self::FinishWithoutSignIn => Cbor::from("finish_without_sign_in"),
            Self::FinishCopied { groups } => wire::tagged("finish_copied", groups.to_cbor()),
            Self::Recover => Cbor::from("recover"),
            Self::FindMember { name } => {
                wire::tagged("find_member", wire::record([("name", name.to_cbor())]))
            }
            Self::Unlock { member, minutes } => wire::tagged(
                "unlock",
                wire::record([("member", member.to_cbor()), ("minutes", minutes.to_cbor())]),
            ),
            Self::MayEnrollFirst => Cbor::from("may_enroll_first"),
            Self::EnrollFirst(new) => wire::tagged("enroll_first", new.to_cbor()),
            Self::FirstMemberSignOut => Cbor::from("first_member_sign_out"),
            Self::FirstMemberSignedIn => Cbor::from("first_member_signed_in"),
            Self::BeginPairing { member } => wire::tagged(
                "begin_pairing",
                wire::record([("member", member.to_cbor())]),
            ),
            Self::ConfirmPairing { number } => wire::tagged(
                "confirm_pairing",
                wire::record([("number", number.to_cbor())]),
            ),
            Self::BeginReenrollment { member } => wire::tagged(
                "begin_reenrollment",
                wire::record([("member", member.to_cbor())]),
            ),
            Self::Reenrollment => Cbor::from("reenrollment"),
            Self::EndReenrollment => Cbor::from("end_reenrollment"),
            Self::EndPairing => Cbor::from("end_pairing"),
            Self::DeviceToCheck => Cbor::from("device_to_check"),
            Self::PairedSignOut { member } => wire::tagged(
                "paired_sign_out",
                wire::record([("member", member.to_cbor())]),
            ),
            Self::PairedSignedIn { member } => wire::tagged(
                "paired_signed_in",
                wire::record([("member", member.to_cbor())]),
            ),
            Self::RemovePaired { member } => wire::tagged(
                "remove_paired",
                wire::record([("member", member.to_cbor())]),
            ),
            Self::MayAddAdult => Cbor::from("may_add_adult"),
            Self::AddAdult { by, new } => wire::tagged(
                "add_adult",
                wire::record([("by", by.to_cbor()), ("new", new.to_cbor())]),
            ),
            Self::CancelAddition => Cbor::from("cancel_addition"),
            Self::MayRefuseAdult => Cbor::from("may_refuse_adult"),
            Self::RefuseAdult { by, member } => wire::tagged(
                "refuse_adult",
                wire::record([("by", by.to_cbor()), ("member", member.to_cbor())]),
            ),
            Self::AddedMemberSignOut { member } => wire::tagged(
                "added_member_sign_out",
                wire::record([("member", member.to_cbor())]),
            ),
            Self::AddedMemberSignedIn { member } => wire::tagged(
                "added_member_signed_in",
                wire::record([("member", member.to_cbor())]),
            ),
            Self::Members => Cbor::from("members"),
            Self::SuspendMember(asked) => wire::tagged("suspend_member", asked.to_cbor()),
            Self::KillSwitch => Cbor::from("kill_switch"),
            Self::ClockState => Cbor::from("clock_state"),
            Self::ClockAcknowledge {
                suspension,
                last_doubt,
            } => wire::tagged(
                "clock_acknowledge",
                wire::record([
                    ("suspension", suspension.to_cbor()),
                    ("last_doubt", last_doubt.to_cbor()),
                ]),
            ),
            Self::AuditChecked { finding } => {
                let finding = finding.map(|finding| ("finding", finding.to_cbor()));
                wire::tagged("audit_checked", wire::record(finding))
            }
            Self::AuditLossState => Cbor::from("audit_loss_state"),
            Self::AuditLossAcknowledge { marks } => wire::tagged(
                "audit_loss_acknowledge",
                wire::record([("marks", marks.to_cbor())]),
            ),
            Self::OpenSinkRecords { goes_on, records } => wire::tagged(
                "open_sink_records",
                wire::record([
                    ("goes_on", goes_on.to_cbor()),
                    ("records", records.to_cbor()),
                ]),
            ),
            Self::AuditSinkDiffers { log, sequence } => wire::tagged(
                "audit_sink_differs",
                wire::record([("log", log.to_cbor()), ("sequence", sequence.to_cbor())]),
            ),
            Self::AuditSinkHolds { end, first, last } => wire::tagged(
                "audit_sink_holds",
                wire::record([
                    ("end", end.to_cbor()),
                    ("first", first.to_cbor()),
                    ("last", last.to_cbor()),
                ]),
            ),
            Self::AuditSinkAcknowledge { difference } => {
                wire::tagged("audit_sink_acknowledge", difference.to_cbor())
            }
            Self::EventReplay { dead_letter } => wire::tagged(
                "event_replay",
                wire::record([("dead_letter", dead_letter.to_cbor())]),
            ),
            Self::Listen {
                exposure,
                is_acknowledged,
            } => wire::tagged(
                "listen",
                wire::record([
                    ("exposure", exposure.to_cbor()),
                    ("is_acknowledged", is_acknowledged.to_cbor()),
                ]),
            ),
            Self::ListenEnded { end, listening } => {
                let listening = listening.map(|listening| ("listening", listening.to_cbor()));
                let fields = [("end", end.to_cbor())].into_iter().chain(listening);
                wire::tagged("listen_ended", wire::record(fields))
            }
            Self::SwapAcknowledged { accepted } => {
                wire::tagged("swap_acknowledged", accepted.to_cbor())
            }
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "AdminRequest";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "status" => read.no_payload(TYPE).map(|()| Self::Status),
            "health" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let is_at_terminal = fields.required("is_at_terminal")?;
                fields.finish()?;
                Ok(Self::Health { is_at_terminal })
            }
            "bootstrap_token" => read.no_payload(TYPE).map(|()| Self::BootstrapToken),
            "bootstrap_restart" => read.no_payload(TYPE).map(|()| Self::BootstrapRestart),
            "finish_begin" => read.no_payload(TYPE).map(|()| Self::FinishBegin),
            "finish_number" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let number = fields.required("number")?;
                fields.finish()?;
                Ok(Self::FinishNumber { number })
            }
            "finish_pass_over" => read.no_payload(TYPE).map(|()| Self::FinishPassOver),
            "finish_refused" => read.no_payload(TYPE).map(|()| Self::FinishRefused),
            "finish_signed_in" => read.no_payload(TYPE).map(|()| Self::FinishSignedIn),
            "finish_without_sign_in" => read.no_payload(TYPE).map(|()| Self::FinishWithoutSignIn),
            "finish_copied" => RetypedGroups::from_cbor(read.payload(TYPE)?)
                .map(|groups| Self::FinishCopied { groups }),
            "recover" => read.no_payload(TYPE).map(|()| Self::Recover),
            "find_member" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let name = fields.required("name")?;
                fields.finish()?;
                Ok(Self::FindMember { name })
            }
            "unlock" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::Unlock {
                    member: fields.required("member")?,
                    minutes: fields.required("minutes")?,
                };
                fields.finish()?;
                Ok(request)
            }
            "may_enroll_first" => read.no_payload(TYPE).map(|()| Self::MayEnrollFirst),
            "enroll_first" => NewMember::from_cbor(read.payload(TYPE)?).map(Self::EnrollFirst),
            "first_member_sign_out" => read.no_payload(TYPE).map(|()| Self::FirstMemberSignOut),
            "first_member_signed_in" => read.no_payload(TYPE).map(|()| Self::FirstMemberSignedIn),
            "begin_pairing" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let member = fields.required("member")?;
                fields.finish()?;
                Ok(Self::BeginPairing { member })
            }
            "confirm_pairing" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let number = fields.required("number")?;
                fields.finish()?;
                Ok(Self::ConfirmPairing { number })
            }
            "begin_reenrollment" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let member = fields.required("member")?;
                fields.finish()?;
                Ok(Self::BeginReenrollment { member })
            }
            "reenrollment" => read.no_payload(TYPE).map(|()| Self::Reenrollment),
            "end_reenrollment" => read.no_payload(TYPE).map(|()| Self::EndReenrollment),
            "end_pairing" => read.no_payload(TYPE).map(|()| Self::EndPairing),
            "device_to_check" => read.no_payload(TYPE).map(|()| Self::DeviceToCheck),
            "paired_sign_out" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let member = fields.required("member")?;
                fields.finish()?;
                Ok(Self::PairedSignOut { member })
            }
            "paired_signed_in" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let member = fields.required("member")?;
                fields.finish()?;
                Ok(Self::PairedSignedIn { member })
            }
            "remove_paired" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let member = fields.required("member")?;
                fields.finish()?;
                Ok(Self::RemovePaired { member })
            }
            "may_add_adult" => read.no_payload(TYPE).map(|()| Self::MayAddAdult),
            "add_adult" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::AddAdult {
                    by: fields.required("by")?,
                    new: fields.required("new")?,
                };
                fields.finish()?;
                Ok(request)
            }
            "cancel_addition" => read.no_payload(TYPE).map(|()| Self::CancelAddition),
            "may_refuse_adult" => read.no_payload(TYPE).map(|()| Self::MayRefuseAdult),
            "refuse_adult" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::RefuseAdult {
                    by: fields.required("by")?,
                    member: fields.required("member")?,
                };
                fields.finish()?;
                Ok(request)
            }
            "added_member_sign_out" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let member = fields.required("member")?;
                fields.finish()?;
                Ok(Self::AddedMemberSignOut { member })
            }
            "added_member_signed_in" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let member = fields.required("member")?;
                fields.finish()?;
                Ok(Self::AddedMemberSignedIn { member })
            }
            "members" => read.no_payload(TYPE).map(|()| Self::Members),
            "kill_switch" => read.no_payload(TYPE).map(|()| Self::KillSwitch),
            "suspend_member" => {
                MemberToSuspend::from_cbor(read.payload(TYPE)?).map(Self::SuspendMember)
            }
            "clock_state" => read.no_payload(TYPE).map(|()| Self::ClockState),
            "clock_acknowledge" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::ClockAcknowledge {
                    suspension: fields.required("suspension")?,
                    last_doubt: fields.required("last_doubt")?,
                };
                fields.finish()?;
                Ok(request)
            }
            "audit_checked" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let finding = fields.optional("finding")?;
                fields.finish()?;
                Ok(Self::AuditChecked { finding })
            }
            "audit_loss_state" => read.no_payload(TYPE).map(|()| Self::AuditLossState),
            "audit_loss_acknowledge" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let marks = fields.required("marks")?;
                fields.finish()?;
                Ok(Self::AuditLossAcknowledge { marks })
            }
            "open_sink_records" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let goes_on = fields.required("goes_on")?;
                let records = batch(fields.required("records")?, TYPE)?;
                fields.finish()?;
                Ok(Self::OpenSinkRecords { goes_on, records })
            }
            "audit_sink_differs" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let log = fields.required("log")?;
                let sequence = sequence(&mut fields, TYPE)?;
                fields.finish()?;
                Ok(Self::AuditSinkDiffers { log, sequence })
            }
            "audit_sink_holds" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::AuditSinkHolds {
                    end: fields.required("end")?,
                    first: fields.required("first")?,
                    last: fields.required("last")?,
                };
                fields.finish()?;
                Ok(request)
            }
            "audit_sink_acknowledge" => SinkDifference::from_cbor(read.payload(TYPE)?)
                .map(|difference| Self::AuditSinkAcknowledge { difference }),
            "event_replay" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let dead_letter = fields.required("dead_letter")?;
                fields.finish()?;
                Ok(Self::EventReplay { dead_letter })
            }
            "listen" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::Listen {
                    exposure: fields.required("exposure")?,
                    is_acknowledged: fields.required("is_acknowledged")?,
                };
                fields.finish()?;
                Ok(request)
            }
            "listen_ended" => {
                let mut fields = Fields::open(read.payload(TYPE)?, "ListenEnded")?;
                let request = Self::ListenEnded {
                    end: fields.required("end")?,
                    listening: fields.optional("listening")?,
                };
                fields.finish()?;
                Ok(request)
            }
            "swap_acknowledged" => {
                let accepted = AcceptedSwap::from_cbor(read.payload(TYPE)?)?;
                Ok(Self::SwapAcknowledged { accepted })
            }
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// What an [`AdminRequest`] gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminReply {
    /// To [`AdminRequest::Status`].
    Status(SetupStatus),
    /// To [`AdminRequest::Health`].
    Health(Box<InstanceHealth>),
    /// To [`AdminRequest::BootstrapToken`]: the token is made.
    BootstrapToken(PendingSetup),
    /// To [`AdminRequest::BootstrapRestart`]: the name is forgotten. The setup page at the address is there again once
    /// the units of Vilicus are started again.
    BootstrapRestarted,
    /// To [`AdminRequest::FinishBegin`].
    FinishBegun,
    /// To [`AdminRequest::FinishNumber`]: the one message that carries the code, to root on this host.
    AdminCode(ShownSecret),
    /// To [`AdminRequest::FinishPassOver`].
    CheckPassedOver,
    /// To [`AdminRequest::FinishRefused`].
    CheckClosed,
    /// To [`AdminRequest::FinishWithoutSignIn`].
    SignInPassedOver,
    /// To [`AdminRequest::FinishSignedIn`], [`AdminRequest::FirstMemberSignedIn`], [`AdminRequest::AddedMemberSignedIn`]
    /// and [`AdminRequest::PairedSignedIn`]: whether they did.
    SignedIn(bool),
    /// To [`AdminRequest::FinishCopied`]: what stands for the code is stored.
    AdminCodeKept,
    /// To [`AdminRequest::Recover`] and [`AdminRequest::EnrollFirst`]: the code is right, and the token waits.
    AdminToken(AdminToken),
    /// To the same: it is not, or was not looked at.
    AdminCodeRefused(WrongCodes),
    /// To [`AdminRequest::FindMember`].
    MemberFound(FoundMember),
    /// To [`AdminRequest::Unlock`]: they are unlocked.
    Unlocked {
        /// When their window ends, unless they lock before.
        until: UtcMillis,
    },
    /// To [`AdminRequest::MayEnrollFirst`]: it can. What keeps it from that is a refusal.
    FirstMemberDue(HostEnrollment),
    /// To [`AdminRequest::FirstMemberSignOut`]: they have no session.
    FirstMemberSignedOut,
    /// To [`AdminRequest::BeginPairing`]: the passphrase was right, and the code waits for a browser.
    PairingBegun(PendingPairing),
    /// To [`AdminRequest::ConfirmPairing`]: the browser is paired.
    DevicePaired(PairedCounts),
    /// To [`AdminRequest::EndPairing`]: none is under way.
    PairingEnded,
    /// To [`AdminRequest::DeviceToCheck`]: whose browser waits to be checked, if one does.
    DeviceToCheck {
        /// Its member.
        member: Option<FoundMember>,
    },
    /// To [`AdminRequest::PairedSignOut`]: it has no session.
    PairedSignedOut,
    /// To [`AdminRequest::RemovePaired`]: it is no device of anybody.
    PairedRemoved,
    /// To [`AdminRequest::BeginReenrollment`]: the passphrase was right, and the token waits for a browser.
    ReenrollmentBegun(AdminToken),
    /// To [`AdminRequest::Reenrollment`]. One that was completed has a browser that waits for its check
    /// ([`Self::DeviceToCheck`]).
    Reenrollment(HostEnrollment),
    /// To [`AdminRequest::EndReenrollment`]: none is under way.
    ReenrollmentEnded,
    /// To [`AdminRequest::MayAddAdult`]: who can add one. What keeps everybody from it is a refusal, but for an addition that
    /// is under way, or that nobody checked.
    AdultsWhoAdd(AdultsWhoAdd),
    /// To [`AdminRequest::AddAdult`]: the passphrase is right, and the token waits.
    AdditionBegun {
        /// Who is added.
        member: Id,
        /// What enrolls them.
        token: AdminToken,
    },
    /// To [`AdminRequest::CancelAddition`]: it is over.
    AdditionCancelled,
    /// To [`AdminRequest::AddedMemberSignOut`]: they have no session.
    AddedMemberSignedOut,
    /// To [`AdminRequest::MayRefuseAdult`].
    AdultsWhoWait(AdultsWhoWait),
    /// To [`AdminRequest::RefuseAdult`]: they are refused.
    AdultRefused {
        /// Whether their keys are gone. Otherwise they go at the next unlock of an adult.
        are_keys_gone: bool,
    },
    /// To [`AdminRequest::Members`], in the order they were enrolled.
    Members(Vec<HostMember>),
    /// To [`AdminRequest::SuspendMember`]: they are, and nothing of theirs is unlocked.
    MemberSuspended,
    /// To [`AdminRequest::KillSwitch`]: no assistant may do anything any more, and nobody has anything unlocked.
    KillSwitchTriggered,
    /// To [`AdminRequest::ClockState`].
    ClockState(ClockState),
    /// To [`AdminRequest::ClockAcknowledge`]: it is done.
    ClockAcknowledged {
        /// The security delays still pending with their new ends; `None` when they could not be read
        /// once the suspension had ended.
        delays: Option<Vec<PendingDelay>>,
    },
    /// To [`AdminRequest::AuditChecked`]: it is kept.
    AuditCheckKept,
    /// To [`AdminRequest::AuditLossState`].
    AuditLossState {
        /// One at most for each kind; none when no loss waits to be acknowledged.
        losses: Vec<AuditLoss>,
        /// The log is not what the remote audit sink was sent.
        not_as_sent: Option<SinkDifference>,
    },
    /// To [`AdminRequest::AuditLossAcknowledge`]: it is done.
    AuditLossAcknowledged {
        /// A loss that was not shown waits for an acknowledgement of its own.
        is_lost_again: bool,
    },
    /// To [`AdminRequest::AuditSinkHolds`]: it is kept.
    AuditSinkHeld {
        /// A difference that was found before, and that this file says nothing of.
        waits: Option<SinkDifference>,
    },
    /// To [`AdminRequest::AuditSinkAcknowledge`]: it is done.
    AuditSinkAcknowledged,
    /// To [`AdminRequest::Listen`]: it may.
    MayListen,
    /// To [`AdminRequest::ListenEnded`]: it is kept.
    ListenEndKept,
    /// To [`AdminRequest::SwapAcknowledged`]: it is kept.
    SwapAcknowledgementKept,
    /// To [`AdminRequest::OpenSinkRecords`].
    SinkRecordsOpened {
        /// What the records say that this instance made, each with the number it had in the request, from 0.
        opened: Vec<OpenedSinkRecord>,
        /// The last record that the sink said it took.
        last_taken: Option<Id>,
        /// The wall clock of the Core.
        now: UtcMillis,
    },
    /// To [`AdminRequest::EventReplay`]: the consumer has the event, and the dead letter is marked.
    EventReplayed,
}

/// Who may add another adult.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdultsWhoAdd {
    /// Each of them, in the order they were enrolled.
    pub adults: Vec<Adult>,
    /// How far the addition is that is under way, if one is.
    pub stands: HostEnrollment,
    /// Those who were added and whom nobody checked yet, in the order they were added. Nobody is added before that. Who is
    /// suspended is none of them: they are checked once that is lifted, so there may be two.
    pub unchecked: Vec<Adult>,
}

impl Wire for AdultsWhoAdd {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("adults", self.adults.to_cbor()),
            ("stands", self.stands.to_cbor()),
            ("unchecked", self.unchecked.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "AdultsWhoAdd")?;
        let read = Self {
            adults: fields.required("adults")?,
            stands: fields.required("stands")?,
            unchecked: fields.required("unchecked")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// The adults who were added and wait.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdultsWhoWait {
    /// Each of them, in the order they were added.
    pub waiting: Vec<Adult>,
    /// The adults of the household, each of whom may refuse one.
    pub adults: Vec<Adult>,
}

impl Wire for AdultsWhoWait {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("waiting", self.waiting.to_cbor()),
            ("adults", self.adults.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "AdultsWhoWait")?;
        let read = Self {
            waiting: fields.required("waiting")?,
            adults: fields.required("adults")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

/// An adult of the household, for root to say which.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adult {
    /// Their id.
    pub id: Id,
    /// The name the others know them by.
    pub name: String,
}

impl Wire for Adult {
    fn to_cbor(&self) -> Cbor {
        wire::record([("id", self.id.to_cbor()), ("name", self.name.to_cbor())])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "Adult")?;
        let adult = Self {
            id: fields.required("id")?,
            name: fields.required("name")?,
        };
        fields.finish()?;
        Ok(adult)
    }
}

/// A place that the remote audit sink was sent and that the audit log had not when it was compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SinkDifference {
    /// The log that the record names.
    pub log: Id,
    /// The number of the entry it names.
    pub sequence: u64,
    /// When the Core was told.
    pub found_at: UtcMillis,
}

impl Wire for SinkDifference {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("log", self.log.to_cbor()),
            ("sequence", self.sequence.to_cbor()),
            ("found_at", self.found_at.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "SinkDifference";
        let mut fields = Fields::open(value, TYPE)?;
        let difference = Self {
            log: fields.required("log")?,
            sequence: sequence(&mut fields, TYPE)?,
            found_at: fields.required("found_at")?,
        };
        fields.finish()?;
        Ok(difference)
    }
}

/// A record that opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenedSinkRecord {
    /// Its number in the request, from 0.
    pub number: u16,
    /// What it says.
    pub note: SinkNote,
}

impl Wire for OpenedSinkRecord {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("number", self.number.to_cbor()),
            ("note", self.note.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "OpenedSinkRecord")?;
        let one = Self {
            number: fields.required("number")?,
            note: fields.required("note")?,
        };
        fields.finish()?;
        Ok(one)
    }
}

impl Wire for AdminReply {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Status(status) => wire::tagged("status", status.to_cbor()),
            Self::Health(health) => wire::tagged("health", health.to_cbor()),
            Self::BootstrapToken(setup) => wire::tagged("bootstrap_token", setup.to_cbor()),
            Self::BootstrapRestarted => Cbor::from("bootstrap_restarted"),
            Self::FinishBegun => Cbor::from("finish_begun"),
            Self::AdminCode(code) => wire::tagged("admin_code", code.to_cbor()),
            Self::CheckPassedOver => Cbor::from("check_passed_over"),
            Self::CheckClosed => Cbor::from("check_closed"),
            Self::SignInPassedOver => Cbor::from("sign_in_passed_over"),
            Self::SignedIn(is_signed_in) => wire::tagged("signed_in", is_signed_in.to_cbor()),
            Self::AdminCodeKept => Cbor::from("admin_code_kept"),
            Self::AdminToken(token) => wire::tagged("admin_token", token.to_cbor()),
            Self::AdminCodeRefused(wrong) => wire::tagged("admin_code_refused", wrong.to_cbor()),
            Self::MemberFound(found) => wire::tagged("member_found", found.to_cbor()),
            Self::Unlocked { until } => {
                wire::tagged("unlocked", wire::record([("until", until.to_cbor())]))
            }
            Self::FirstMemberDue(stands) => wire::tagged("first_member_due", stands.to_cbor()),
            Self::FirstMemberSignedOut => Cbor::from("first_member_signed_out"),
            Self::PairingBegun(pending) => wire::tagged("pairing_begun", pending.to_cbor()),
            Self::DevicePaired(counts) => wire::tagged("device_paired", counts.to_cbor()),
            Self::PairingEnded => Cbor::from("pairing_ended"),
            Self::DeviceToCheck { member } => {
                let member = member.as_ref().map(|member| ("member", member.to_cbor()));
                wire::tagged("device_to_check", wire::record(member))
            }
            Self::PairedSignedOut => Cbor::from("paired_signed_out"),
            Self::ReenrollmentBegun(token) => wire::tagged("reenrollment_begun", token.to_cbor()),
            Self::Reenrollment(stands) => wire::tagged("reenrollment", stands.to_cbor()),
            Self::ReenrollmentEnded => Cbor::from("reenrollment_ended"),
            Self::PairedRemoved => Cbor::from("paired_removed"),
            Self::AdultsWhoAdd(adults) => wire::tagged("adults_who_add", adults.to_cbor()),
            Self::AdditionBegun { member, token } => wire::tagged(
                "addition_begun",
                wire::record([("member", member.to_cbor()), ("token", token.to_cbor())]),
            ),
            Self::AdditionCancelled => Cbor::from("addition_cancelled"),
            Self::AddedMemberSignedOut => Cbor::from("added_member_signed_out"),
            Self::AdultsWhoWait(adults) => wire::tagged("adults_who_wait", adults.to_cbor()),
            Self::AdultRefused { are_keys_gone } => {
                wire::tagged("adult_refused", are_keys_gone.to_cbor())
            }
            Self::Members(members) => wire::tagged("members", members.to_cbor()),
            Self::MemberSuspended => Cbor::from("member_suspended"),
            Self::KillSwitchTriggered => Cbor::from("kill_switch_triggered"),
            Self::ClockState(state) => wire::tagged("clock_state", state.to_cbor()),
            Self::ClockAcknowledged { delays } => {
                let delays = delays.as_ref().map(|delays| ("delays", delays.to_cbor()));
                wire::tagged("clock_acknowledged", wire::record(delays))
            }
            Self::AuditCheckKept => Cbor::from("audit_check_kept"),
            Self::AuditLossState {
                losses,
                not_as_sent,
            } => {
                let not_as_sent = not_as_sent.map(|one| ("not_as_sent", one.to_cbor()));
                let losses = [("losses", losses.to_cbor())];
                wire::tagged(
                    "audit_loss_state",
                    wire::record(losses.into_iter().chain(not_as_sent)),
                )
            }
            Self::AuditSinkHeld { waits } => {
                let waits = waits.map(|one| ("waits", one.to_cbor()));
                wire::tagged("audit_sink_held", wire::record(waits))
            }
            Self::AuditSinkAcknowledged => Cbor::from("audit_sink_acknowledged"),
            Self::EventReplayed => Cbor::from("event_replayed"),
            Self::MayListen => Cbor::from("may_listen"),
            Self::ListenEndKept => Cbor::from("listen_end_kept"),
            Self::SwapAcknowledgementKept => Cbor::from("swap_acknowledgement_kept"),
            Self::AuditLossAcknowledged { is_lost_again } => wire::tagged(
                "audit_loss_acknowledged",
                wire::record([("is_lost_again", is_lost_again.to_cbor())]),
            ),
            Self::SinkRecordsOpened {
                opened,
                last_taken,
                now,
            } => {
                let last_taken = last_taken.map(|last| ("last_taken", last.to_cbor()));
                let opened = [("opened", opened.to_cbor()), ("now", now.to_cbor())];
                wire::tagged(
                    "sink_records_opened",
                    wire::record(opened.into_iter().chain(last_taken)),
                )
            }
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "AdminReply";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "status" => SetupStatus::from_cbor(read.payload(TYPE)?).map(Self::Status),
            "health" => InstanceHealth::from_cbor(read.payload(TYPE)?)
                .map(|health| Self::Health(Box::new(health))),
            "bootstrap_token" => {
                PendingSetup::from_cbor(read.payload(TYPE)?).map(Self::BootstrapToken)
            }
            "bootstrap_restarted" => read.no_payload(TYPE).map(|()| Self::BootstrapRestarted),
            "finish_begun" => read.no_payload(TYPE).map(|()| Self::FinishBegun),
            "admin_code" => ShownSecret::from_cbor(read.payload(TYPE)?).map(Self::AdminCode),
            "check_passed_over" => read.no_payload(TYPE).map(|()| Self::CheckPassedOver),
            "check_closed" => read.no_payload(TYPE).map(|()| Self::CheckClosed),
            "sign_in_passed_over" => read.no_payload(TYPE).map(|()| Self::SignInPassedOver),
            "signed_in" => bool::from_cbor(read.payload(TYPE)?).map(Self::SignedIn),
            "admin_code_kept" => read.no_payload(TYPE).map(|()| Self::AdminCodeKept),
            "admin_token" => AdminToken::from_cbor(read.payload(TYPE)?).map(Self::AdminToken),
            "admin_code_refused" => {
                WrongCodes::from_cbor(read.payload(TYPE)?).map(Self::AdminCodeRefused)
            }
            "member_found" => FoundMember::from_cbor(read.payload(TYPE)?).map(Self::MemberFound),
            "unlocked" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let until = fields.required("until")?;
                fields.finish()?;
                Ok(Self::Unlocked { until })
            }
            "first_member_due" => {
                HostEnrollment::from_cbor(read.payload(TYPE)?).map(Self::FirstMemberDue)
            }
            "first_member_signed_out" => read.no_payload(TYPE).map(|()| Self::FirstMemberSignedOut),
            "pairing_begun" => {
                PendingPairing::from_cbor(read.payload(TYPE)?).map(Self::PairingBegun)
            }
            "device_paired" => PairedCounts::from_cbor(read.payload(TYPE)?).map(Self::DevicePaired),
            "pairing_ended" => read.no_payload(TYPE).map(|()| Self::PairingEnded),
            "device_to_check" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let member = fields.optional("member")?;
                fields.finish()?;
                Ok(Self::DeviceToCheck { member })
            }
            "paired_signed_out" => read.no_payload(TYPE).map(|()| Self::PairedSignedOut),
            "reenrollment_begun" => {
                AdminToken::from_cbor(read.payload(TYPE)?).map(Self::ReenrollmentBegun)
            }
            "reenrollment" => {
                HostEnrollment::from_cbor(read.payload(TYPE)?).map(Self::Reenrollment)
            }
            "reenrollment_ended" => read.no_payload(TYPE).map(|()| Self::ReenrollmentEnded),
            "paired_removed" => read.no_payload(TYPE).map(|()| Self::PairedRemoved),
            "adults_who_add" => {
                AdultsWhoAdd::from_cbor(read.payload(TYPE)?).map(Self::AdultsWhoAdd)
            }
            "addition_begun" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let reply = Self::AdditionBegun {
                    member: fields.required("member")?,
                    token: fields.required("token")?,
                };
                fields.finish()?;
                Ok(reply)
            }
            "addition_cancelled" => read.no_payload(TYPE).map(|()| Self::AdditionCancelled),
            "added_member_signed_out" => read.no_payload(TYPE).map(|()| Self::AddedMemberSignedOut),
            "adults_who_wait" => {
                AdultsWhoWait::from_cbor(read.payload(TYPE)?).map(Self::AdultsWhoWait)
            }
            "adult_refused" => bool::from_cbor(read.payload(TYPE)?)
                .map(|are_keys_gone| Self::AdultRefused { are_keys_gone }),
            "members" => Vec::from_cbor(read.payload(TYPE)?).map(Self::Members),
            "member_suspended" => read.no_payload(TYPE).map(|()| Self::MemberSuspended),
            "kill_switch_triggered" => read.no_payload(TYPE).map(|()| Self::KillSwitchTriggered),
            "clock_state" => ClockState::from_cbor(read.payload(TYPE)?).map(Self::ClockState),
            "audit_check_kept" => read.no_payload(TYPE).map(|()| Self::AuditCheckKept),
            "audit_loss_state" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let reply = Self::AuditLossState {
                    losses: fields.required("losses")?,
                    not_as_sent: fields.optional("not_as_sent")?,
                };
                fields.finish()?;
                Ok(reply)
            }
            "audit_sink_held" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let waits = fields.optional("waits")?;
                fields.finish()?;
                Ok(Self::AuditSinkHeld { waits })
            }
            "audit_sink_acknowledged" => {
                read.no_payload(TYPE).map(|()| Self::AuditSinkAcknowledged)
            }
            "event_replayed" => read.no_payload(TYPE).map(|()| Self::EventReplayed),
            "may_listen" => read.no_payload(TYPE).map(|()| Self::MayListen),
            "listen_end_kept" => read.no_payload(TYPE).map(|()| Self::ListenEndKept),
            "swap_acknowledgement_kept" => read
                .no_payload(TYPE)
                .map(|()| Self::SwapAcknowledgementKept),
            "audit_loss_acknowledged" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let is_lost_again = fields.required("is_lost_again")?;
                fields.finish()?;
                Ok(Self::AuditLossAcknowledged { is_lost_again })
            }
            "sink_records_opened" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let reply = Self::SinkRecordsOpened {
                    opened: fields.required("opened")?,
                    last_taken: fields.optional("last_taken")?,
                    now: fields.required("now")?,
                };
                fields.finish()?;
                Ok(reply)
            }
            "clock_acknowledged" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let delays = fields.optional("delays")?;
                fields.finish()?;
                Ok(Self::ClockAcknowledged { delays })
            }
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// A token that lets one browser make the administrator another passkey, or the first member or an added one theirs, for
/// root on this host.
/// A member whom root named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundMember {
    /// Their id.
    pub id: Id,
    /// Their name as it is stored.
    pub name: String,
    /// When their unlock window ends, if they are unlocked.
    pub unlocked_until: Option<UtcMillis>,
    /// How long the household proposes that a window lasts.
    pub proposed_minutes: u16,
}

impl Wire for FoundMember {
    fn to_cbor(&self) -> Cbor {
        let until = self.unlocked_until.as_ref();
        let until = until.map(|until| ("unlocked_until", until.to_cbor()));
        let fields = [
            ("id", self.id.to_cbor()),
            ("name", self.name.to_cbor()),
            ("proposed_minutes", self.proposed_minutes.to_cbor()),
        ];
        wire::record(fields.into_iter().chain(until))
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "FoundMember")?;
        let found = Self {
            id: fields.required("id")?,
            name: fields.required("name")?,
            unlocked_until: fields.optional("unlocked_until")?,
            proposed_minutes: fields.required("proposed_minutes")?,
        };
        fields.finish()?;
        Ok(found)
    }
}

/// A token that lets one browser make the administrator another passkey, or the first member or an added one
/// theirs, for root on this host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminToken {
    /// What is typed into the page.
    pub token: OneTimeToken,
    /// How long it is good for.
    pub seconds_left: u64,
}

impl Wire for AdminToken {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("token", self.token.to_cbor()),
            ("seconds_left", self.seconds_left.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "AdminToken")?;
        let token = Self {
            token: fields.required("token")?,
            seconds_left: fields.required("seconds_left")?,
        };
        fields.finish()?;
        Ok(token)
    }
}

/// A pairing code that waits, for root on this host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingPairing {
    /// What is typed into the page of the browser.
    pub code: PairingCode,
    /// How long it is good for.
    pub seconds_left: u64,
}

impl Wire for PendingPairing {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("code", self.code.to_cbor()),
            ("seconds_left", self.seconds_left.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "PendingPairing")?;
        let pending = Self {
            code: fields.required("code")?,
            seconds_left: fields.required("seconds_left")?,
        };
        fields.finish()?;
        Ok(pending)
    }
}

/// How many ways in the member of a new device has now, that one included. One more than they know of is that of somebody
/// else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairedCounts {
    /// Their passkeys.
    pub passkeys: u32,
    /// The devices they are paired with.
    pub devices: u32,
}

impl Wire for PairedCounts {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("passkeys", self.passkeys.to_cbor()),
            ("devices", self.devices.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "PairedCounts")?;
        let counts = Self {
            passkeys: fields.required("passkeys")?,
            devices: fields.required("devices")?,
        };
        fields.finish()?;
        Ok(counts)
    }
}

/// A member, as root is told of them at a terminal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostMember {
    /// Who.
    pub id: Id,
    /// The name they chose.
    pub name: String,
    /// Whether they are suspended.
    pub is_suspended: bool,
    /// Whether they are one of the adults whose passphrase counts for another member: they have a passkey and are admitted
    /// to the household, and are not suspended.
    pub is_adult: bool,
}

impl Wire for HostMember {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("id", self.id.to_cbor()),
            ("name", self.name.to_cbor()),
            ("is_suspended", self.is_suspended.to_cbor()),
            ("is_adult", self.is_adult.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "HostMember")?;
        let member = Self {
            id: fields.required("id")?,
            name: fields.required("name")?,
            is_suspended: fields.required("is_suspended")?,
            is_adult: fields.required("is_adult")?,
        };
        fields.finish()?;
        Ok(member)
    }
}

/// Who is to be suspended, and by whose word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberToSuspend {
    /// Who.
    pub member: Id,
    /// Whose passphrase comes with it: another adult's, or their own.
    pub by: Id,
    /// The operator was told that no adult is left who could lift it, and goes on. Without that word such a suspension
    /// is refused.
    pub leaves_nobody: bool,
}

impl Wire for MemberToSuspend {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("member", self.member.to_cbor()),
            ("by", self.by.to_cbor()),
            ("leaves_nobody", self.leaves_nobody.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "MemberToSuspend")?;
        let asked = Self {
            member: fields.required("member")?,
            by: fields.required("by")?,
            leaves_nobody: fields.required("leaves_nobody")?,
        };
        fields.finish()?;
        Ok(asked)
    }
}

/// How often the admin recovery code was typed wrong, one after the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WrongCodes {
    /// Whether this one was looked at. If not, it came too soon after the last one, and may be right.
    pub was_checked: bool,
    /// How many were wrong since a right one, or since the Core started.
    pub count: u64,
    /// How long no other one is looked at.
    pub seconds_to_wait: u64,
}

impl Wire for WrongCodes {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("was_checked", self.was_checked.to_cbor()),
            ("count", self.count.to_cbor()),
            ("seconds_to_wait", self.seconds_to_wait.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "WrongCodes")?;
        let wrong = Self {
            was_checked: fields.required("was_checked")?,
            count: fields.required("count")?,
            seconds_to_wait: fields.required("seconds_to_wait")?,
        };
        fields.finish()?;
        Ok(wrong)
    }
}

/// The admin token that was made last, of which nothing came yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdminTokenStatus {
    /// When it was made.
    pub made_at: UtcMillis,
    /// Where it stands.
    pub state: AdminTokenState,
}

impl Wire for AdminTokenStatus {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("made_at", self.made_at.to_cbor()),
            ("state", self.state.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "AdminTokenStatus")?;
        let status = Self {
            made_at: fields.required("made_at")?,
            state: fields.required("state")?,
        };
        fields.finish()?;
        Ok(status)
    }
}

/// Where an admin token stands that made no passkey.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminTokenState {
    /// No browser took it yet.
    Waiting,
    /// A browser took it, and may make a passkey still.
    InUse,
    /// It is good for nothing any more.
    Over,
}

impl Wire for AdminTokenState {
    fn to_cbor(&self) -> Cbor {
        Cbor::from(match self {
            Self::Waiting => "waiting",
            Self::InUse => "in_use",
            Self::Over => "over",
        })
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "AdminTokenState";
        let read = wire::variant(value, TYPE)?;
        let state = match read.name {
            "waiting" => Self::Waiting,
            "in_use" => Self::InUse,
            "over" => Self::Over,
            _ => return Err(read.unknown(TYPE)),
        };
        read.no_payload(TYPE).map(|()| state)
    }
}

/// How far the enrollment has come that root began, of the first member, of one who is added or of one who lost their
/// passkeys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostEnrollment {
    /// There is no token, or it is over with what was begun with it.
    Nothing,
    /// The token waits: no browser brought it.
    Waiting,
    /// A browser brought it, and made no passkey yet.
    InUse,
    /// The passkey is made, and the page goes on.
    Enrolling,
}

impl Wire for HostEnrollment {
    fn to_cbor(&self) -> Cbor {
        Cbor::from(match self {
            Self::Nothing => "nothing",
            Self::Waiting => "waiting",
            Self::InUse => "in_use",
            Self::Enrolling => "enrolling",
        })
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "HostEnrollment";
        let read = wire::variant(value, TYPE)?;
        let stands = match read.name {
            "nothing" => Self::Nothing,
            "waiting" => Self::Waiting,
            "in_use" => Self::InUse,
            "enrolling" => Self::Enrolling,
            _ => return Err(read.unknown(TYPE)),
        };
        read.no_payload(TYPE).map(|()| stands)
    }
}

/// Whether the instance has its first administrator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetupStatus {
    /// It has: nobody takes the setup any more.
    Done(AdministratorStatus),
    /// Its bootstrap ended, and it has none: its `core.db` is not the one that had them.
    Closed,
    /// It has none yet.
    Pending(PendingSetup),
}

impl Wire for SetupStatus {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Done(administrator) => wire::tagged("done", administrator.to_cbor()),
            Self::Closed => Cbor::from("closed"),
            Self::Pending(setup) => wire::tagged("pending", setup.to_cbor()),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "SetupStatus";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "done" => AdministratorStatus::from_cbor(read.payload(TYPE)?).map(Self::Done),
            "closed" => read.no_payload(TYPE).map(|()| Self::Closed),
            "pending" => PendingSetup::from_cbor(read.payload(TYPE)?).map(Self::Pending),
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// The administrator of the instance, for whoever is at the host to compare with what they did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdministratorStatus {
    /// When their first passkey was stored.
    pub made_at: UtcMillis,
    /// The wall clock of the host, as the Core reads it.
    pub now: UtcMillis,
    /// The name of the instance.
    pub name: Option<InstanceName>,
    /// What the setup still waits for; `None` once it is finished.
    pub open: Option<OpenStep>,
    /// Their passkeys, in the order they were registered in.
    pub passkeys: Vec<PasskeyStatus>,
    /// When they came back with their recovery code, until the next code is made. The one before is good until then.
    pub recovered_at: Option<UtcMillis>,
    /// When they asked for another code, until it is made. The one before is good until then.
    pub replacing_at: Option<UtcMillis>,
    /// When they came back with their recovery code, until they confirmed again where they are alerted.
    pub destination_again_at: Option<UtcMillis>,
    /// When their recovery code was made without their passkey having been checked, until the next one is (D196).
    pub check_passed_over_at: Option<UtcMillis>,
    /// When the operator last said that the page of the check refused their passkey, since the Core started and until a
    /// check succeeded.
    pub check_refused_at: Option<UtcMillis>,
    /// When the check of the run that goes on last refused a passkey. Anybody who reaches the instance can cause that.
    pub check_refusal_seen_at: Option<UtcMillis>,
    /// Since when their sign-in with their own browser is awaited, which the last run ends with (D196).
    pub sign_in_due_at: Option<UtcMillis>,
    /// When root went on without that sign-in, until the next code.
    pub sign_in_passed_over_at: Option<UtcMillis>,
    /// Whether somebody is signed in as the administrator now.
    pub is_signed_in: bool,
    /// The admin token that was made since the Core started, if no passkey came of it.
    pub token: Option<AdminTokenStatus>,
}

impl Wire for AdministratorStatus {
    fn to_cbor(&self) -> Cbor {
        let open = self.open.as_ref().map(|open| ("open", open.to_cbor()));
        let fields = [
            ("made_at", self.made_at.to_cbor()),
            ("now", self.now.to_cbor()),
            ("passkeys", self.passkeys.to_cbor()),
        ];
        let name = self.name.as_ref().map(|name| ("name", name.to_cbor()));
        let recovered_at = self.recovered_at.as_ref();
        let recovered_at = recovered_at.map(|at| ("recovered_at", at.to_cbor()));
        let replacing_at = self.replacing_at.as_ref();
        let replacing_at = replacing_at.map(|at| ("replacing_at", at.to_cbor()));
        let destination_again_at = self.destination_again_at.as_ref();
        let destination_again_at =
            destination_again_at.map(|at| ("destination_again_at", at.to_cbor()));
        let passed_over_at = self.check_passed_over_at.as_ref();
        let passed_over_at = passed_over_at.map(|at| ("check_passed_over_at", at.to_cbor()));
        let refused_at = self.check_refused_at.as_ref();
        let refused_at = refused_at.map(|at| ("check_refused_at", at.to_cbor()));
        let seen_at = self.check_refusal_seen_at.as_ref();
        let seen_at = seen_at.map(|at| ("check_refusal_seen_at", at.to_cbor()));
        let sign_in_due_at = self.sign_in_due_at.as_ref();
        let sign_in_due_at = sign_in_due_at.map(|at| ("sign_in_due_at", at.to_cbor()));
        let without_at = self.sign_in_passed_over_at.as_ref();
        let without_at = without_at.map(|at| ("sign_in_passed_over_at", at.to_cbor()));
        let signed_in = [("is_signed_in", self.is_signed_in.to_cbor())];
        let token = self.token.as_ref().map(|token| ("token", token.to_cbor()));
        let when_there = open
            .into_iter()
            .chain(name)
            .chain(recovered_at)
            .chain(replacing_at)
            .chain(destination_again_at)
            .chain(passed_over_at)
            .chain(refused_at)
            .chain(seen_at)
            .chain(sign_in_due_at)
            .chain(without_at)
            .chain(signed_in)
            .chain(token);
        wire::record(fields.into_iter().chain(when_there))
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "AdministratorStatus")?;
        let status = Self {
            made_at: fields.required("made_at")?,
            now: fields.required("now")?,
            name: fields.optional("name")?,
            open: fields.optional("open")?,
            passkeys: fields.required("passkeys")?,
            recovered_at: fields.optional("recovered_at")?,
            replacing_at: fields.optional("replacing_at")?,
            destination_again_at: fields.optional("destination_again_at")?,
            check_passed_over_at: fields.optional("check_passed_over_at")?,
            check_refused_at: fields.optional("check_refused_at")?,
            check_refusal_seen_at: fields.optional("check_refusal_seen_at")?,
            sign_in_due_at: fields.optional("sign_in_due_at")?,
            sign_in_passed_over_at: fields.optional("sign_in_passed_over_at")?,
            is_signed_in: fields.required("is_signed_in")?,
            token: fields.optional("token")?,
        };
        fields.finish()?;
        Ok(status)
    }
}

/// What a setup waits for once the instance has its administrator, in the order of the steps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenStep {
    /// The admin recovery code, which root has made at the host.
    RecoveryCode,
    /// The sign-in of the administrator with their own browser, which the command at the host waits for (D196).
    SignIn,
    /// The out-of-browser destination, in the browser.
    Destination,
    /// The backup secret, in the browser.
    BackupSecret,
    /// After a recovery, the destination there is, or another, in the browser. It is the last one, since a server that is
    /// away can keep it open for days.
    DestinationAgain,
}

impl Wire for OpenStep {
    fn to_cbor(&self) -> Cbor {
        Cbor::from(match self {
            Self::RecoveryCode => "recovery_code",
            Self::SignIn => "sign_in",
            Self::Destination => "destination",
            Self::BackupSecret => "backup_secret",
            Self::DestinationAgain => "destination_again",
        })
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "OpenStep";
        let read = wire::variant(value, TYPE)?;
        let step = match read.name {
            "recovery_code" => Self::RecoveryCode,
            "sign_in" => Self::SignIn,
            "destination" => Self::Destination,
            "backup_secret" => Self::BackupSecret,
            "destination_again" => Self::DestinationAgain,
            _ => return Err(read.unknown(TYPE)),
        };
        read.no_payload(TYPE).map(|()| step)
    }
}

/// A passkey, by what its holder can remember.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasskeyStatus {
    /// When it was registered.
    pub registered_at: UtcMillis,
    /// When it was last used to sign in.
    pub signed_in_at: Option<UtcMillis>,
}

impl Wire for PasskeyStatus {
    fn to_cbor(&self) -> Cbor {
        let signed_in_at = self.signed_in_at.as_ref();
        let signed_in_at = signed_in_at.map(|at| ("signed_in_at", at.to_cbor()));
        let registered_at = [("registered_at", self.registered_at.to_cbor())];
        wire::record(registered_at.into_iter().chain(signed_in_at))
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "PasskeyStatus")?;
        let status = Self {
            registered_at: fields.required("registered_at")?,
            signed_in_at: fields.optional("signed_in_at")?,
        };
        fields.finish()?;
        Ok(status)
    }
}

/// A setup that is not over, for whoever is at the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingSetup {
    /// Where the bootstrap token stands.
    pub token: TokenStatus,
    /// Where the setup page is; `None` when the Gateway serves none now.
    pub page: Option<SetupPage>,
    /// The name of the instance, once it has it: the setup goes on there, and nowhere else.
    pub name: Option<InstanceName>,
}

impl Wire for PendingSetup {
    fn to_cbor(&self) -> Cbor {
        let page = self.page.as_ref().map(|page| ("page", page.to_cbor()));
        let name = self.name.as_ref().map(|name| ("name", name.to_cbor()));
        let fields = [("token", self.token.to_cbor())].into_iter();
        wire::record(fields.chain(page).chain(name))
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "PendingSetup")?;
        let setup = Self {
            token: fields.required("token")?,
            page: fields.optional("page")?,
            name: fields.optional("name")?,
        };
        fields.finish()?;
        Ok(setup)
    }
}

/// Where the bootstrap token of a setup stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenStatus {
    /// It waits to be typed into the setup page. It is the one message that carries it, to root on this host.
    Waiting {
        /// The token.
        token: OneTimeToken,
        /// How long it can still be used, in seconds.
        seconds_left: u64,
    },
    /// The same, for whoever may not be shown it.
    Unshown {
        /// How long it can still be used, in seconds.
        seconds_left: u64,
    },
    /// It was used, and the browser that did sets the instance up.
    InUse {
        /// When it was used, on the clock of the host.
        since: UtcMillis,
    },
    /// There is none: the last one was used and its setup left, or nobody used it in time.
    None,
}

impl Wire for TokenStatus {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Waiting {
                token,
                seconds_left,
            } => wire::tagged(
                "waiting",
                wire::record([
                    ("token", token.to_cbor()),
                    ("seconds_left", seconds_left.to_cbor()),
                ]),
            ),
            Self::Unshown { seconds_left } => wire::tagged(
                "unshown",
                wire::record([("seconds_left", seconds_left.to_cbor())]),
            ),
            Self::InUse { since } => {
                wire::tagged("in_use", wire::record([("since", since.to_cbor())]))
            }
            Self::None => Cbor::from("none"),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "TokenStatus";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "waiting" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let waiting = Self::Waiting {
                    token: fields.required("token")?,
                    seconds_left: fields.required("seconds_left")?,
                };
                fields.finish().map(|()| waiting)
            }
            "unshown" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let seconds_left = fields.required("seconds_left")?;
                fields.finish().map(|()| Self::Unshown { seconds_left })
            }
            "in_use" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let since = fields.required("since")?;
                fields.finish().map(|()| Self::InUse { since })
            }
            "none" => read.no_payload(TYPE).map(|()| Self::None),
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// Where the setup page is, and how to know that it is this host's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetupPage {
    /// Where the Gateway serves it, the addresses another device can open first.
    pub places: Vec<ListenerAddress>,
    /// That of its certificate.
    pub fingerprint: Fingerprint,
}

impl Wire for SetupPage {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("places", self.places.to_cbor()),
            ("fingerprint", self.fingerprint.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "SetupPage")?;
        let page = Self {
            places: fields.required("places")?,
            fingerprint: fields.required("fingerprint")?,
        };
        fields.finish()?;
        Ok(page)
    }
}

/// The SHA-256 of a certificate, which is printed as browsers show it.
///
/// ```
/// use vilicus_proto::admin::Fingerprint;
///
/// assert!(Fingerprint([0xa7; 32]).to_string().starts_with("A7:A7:A7:"));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fingerprint(pub [u8; SHA256_LEN]);

impl fmt::Display for Fingerprint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, byte) in self.0.iter().enumerate() {
            let separator = if index == 0 { "" } else { ":" };
            write!(formatter, "{separator}{byte:02X}")?;
        }
        Ok(())
    }
}

impl Wire for Fingerprint {
    fn to_cbor(&self) -> Cbor {
        Cbor::Bytes(self.0.to_vec())
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        wire::fixed_bytes::<SHA256_LEN>(value, "a fingerprint").map(Self)
    }
}

/// The clocks of the Core and the security delays that count on them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClockState {
    /// The wall clock of the host, as the Core reads it.
    pub now: UtcMillis,
    /// The suspension that lasts, if one does.
    pub suspension: Option<Suspension>,
    /// The security delays that are not over, the oldest first.
    pub delays: Vec<PendingDelay>,
}

impl Wire for ClockState {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("now", self.now.to_cbor()),
            ("delays", self.delays.to_cbor()),
        ];
        if let Some(suspension) = &self.suspension {
            fields.push(("suspension", suspension.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "ClockState")?;
        let state = Self {
            now: fields.required("now")?,
            suspension: fields.optional("suspension")?,
            delays: fields.required("delays")?,
        };
        fields.finish()?;
        Ok(state)
    }
}

/// A suspension of the security delays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suspension {
    /// What names it, for [`AdminRequest::ClockAcknowledge`].
    pub id: i64,
    /// Why.
    pub cause: SuspensionCause,
    /// When it began, on the clock that was in doubt.
    pub since: UtcMillis,
    /// What the clock showed before it moved, or would show without that; absent when the Core saw no such time.
    pub before: Option<UtcMillis>,
    /// What it showed after.
    pub after: UtcMillis,
    /// Whether the Core ran as it moved, and the difference of the two is how far.
    pub is_measured: bool,
    /// Names the last time the clocks came in doubt, which a later one during the same suspension
    /// changes. For [`AdminRequest::ClockAcknowledge`], and for nobody to read.
    pub last_doubt: u64,
}

impl Wire for Suspension {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("id", self.id.to_cbor()),
            ("cause", self.cause.to_cbor()),
            ("since", self.since.to_cbor()),
            ("after", self.after.to_cbor()),
            ("is_measured", self.is_measured.to_cbor()),
            ("last_doubt", self.last_doubt.to_cbor()),
        ];
        if let Some(before) = self.before {
            fields.push(("before", before.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "Suspension")?;
        let suspension = Self {
            id: fields.required("id")?,
            cause: fields.required("cause")?,
            since: fields.required("since")?,
            before: fields.optional("before")?,
            after: fields.required("after")?,
            is_measured: fields.required("is_measured")?,
            last_doubt: fields.required("last_doubt")?,
        };
        fields.finish()?;
        Ok(suspension)
    }
}

/// A security delay that is not over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingDelay {
    /// What it is for.
    pub kind: DeadlineKind,
    /// When it ends on the wall clock, at the earliest.
    pub ends_at: UtcMillis,
}

impl Wire for PendingDelay {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("kind", self.kind.to_cbor()),
            ("ends_at", self.ends_at.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "PendingDelay")?;
        let delay = Self {
            kind: fields.required("kind")?,
            ends_at: fields.required("ends_at")?,
        };
        fields.finish()?;
        Ok(delay)
    }
}

/// Entries that the audit log had and lost: its last entry was not the one the Core knew any more, or another log took
/// its place. Of several losses of its kind since the last acknowledgement, this is the largest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditLoss {
    /// Names what is shown here, which a further loss changes. For [`AdminRequest::AuditLossAcknowledge`], and for
    /// nobody to read.
    pub mark: u64,
    /// The kind: another log took the place of the one that had the entries.
    pub is_replaced: bool,
    /// How many entries the log had; `None` when that is not known.
    pub entries_before: Option<u64>,
    /// How many it had after the loss; not fewer when an older copy grew, and then how many are gone is not known.
    pub entries_now: u64,
    /// How many losses of this kind the Core saw since the last acknowledgement.
    pub times: u64,
    /// When it saw the first of them.
    pub first_seen_at: UtcMillis,
    /// When it saw the last.
    pub last_seen_at: UtcMillis,
}

impl Wire for AuditLoss {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("mark", self.mark.to_cbor()),
            ("is_replaced", self.is_replaced.to_cbor()),
            ("entries_now", self.entries_now.to_cbor()),
            ("times", self.times.to_cbor()),
            ("first_seen_at", self.first_seen_at.to_cbor()),
            ("last_seen_at", self.last_seen_at.to_cbor()),
        ];
        if let Some(entries_before) = &self.entries_before {
            fields.push(("entries_before", entries_before.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "AuditLoss")?;
        let loss = Self {
            mark: fields.required("mark")?,
            is_replaced: fields.required("is_replaced")?,
            entries_before: fields.optional("entries_before")?,
            entries_now: fields.required("entries_now")?,
            times: fields.required("times")?,
            first_seen_at: fields.required("first_seen_at")?,
            last_seen_at: fields.required("last_seen_at")?,
        };
        fields.finish()?;
        Ok(loss)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AUDIT_HASH_LEN, AUDIT_SEQUENCE_MAX, AuditHash, AuditPosition};
    use crate::audit_sink::SINK_BATCH_MAX;
    use crate::client::sample;
    use crate::wire::{decode, encode};

    fn difference() -> SinkDifference {
        SinkDifference {
            log: Id::new_v7(UtcMillis::UNIX_EPOCH, [6; 10]).expect("an id"),
            sequence: 7,
            found_at: UtcMillis::UNIX_EPOCH,
        }
    }

    fn delays() -> Vec<PendingDelay> {
        let ends_at = UtcMillis::from_millis(1_700_000_000_000).expect("in range");
        DeadlineKind::ALL
            .iter()
            .map(|kind| PendingDelay {
                kind: *kind,
                ends_at,
            })
            .collect()
    }

    #[test]
    fn every_request_round_trips_and_those_that_change_something_write() {
        let acknowledge = AdminRequest::ClockAcknowledge {
            suspension: 7,
            last_doubt: 8,
        };
        let broken = AuditFinding::Broken {
            sequence: 9,
            flaw: vilicus_types::AuditFlaw::Hash,
        };
        let checked =
            [None, Some(broken)].map(|finding| (AdminRequest::AuditChecked { finding }, true));
        for (request, writes) in [
            (AdminRequest::Status, false),
            (
                AdminRequest::Health {
                    is_at_terminal: true,
                },
                false,
            ),
            (
                AdminRequest::Health {
                    is_at_terminal: false,
                },
                false,
            ),
            (AdminRequest::BootstrapToken, true),
            (AdminRequest::BootstrapRestart, true),
            (AdminRequest::FinishBegin, true),
            (
                AdminRequest::FinishNumber {
                    number: "004217".to_owned(),
                },
                true,
            ),
            (
                AdminRequest::FinishCopied {
                    groups: sample::retyped_groups(),
                },
                true,
            ),
            (AdminRequest::FinishPassOver, true),
            (AdminRequest::FinishRefused, true),
            (AdminRequest::FinishSignedIn, true),
            (AdminRequest::FinishWithoutSignIn, true),
            (AdminRequest::Recover, true),
            (
                AdminRequest::FindMember {
                    name: "Ella".to_owned(),
                },
                false,
            ),
            (
                AdminRequest::Unlock {
                    member: difference().log,
                    minutes: 60,
                },
                true,
            ),
            (AdminRequest::MayEnrollFirst, false),
            (AdminRequest::EnrollFirst(sample::new_member()), true),
            (AdminRequest::FirstMemberSignOut, true),
            (AdminRequest::FirstMemberSignedIn, true),
            (
                AdminRequest::BeginPairing {
                    member: difference().log,
                },
                true,
            ),
            (
                AdminRequest::ConfirmPairing {
                    number: PairingNumber::of(&[7; SHA256_LEN]),
                },
                true,
            ),
            (
                AdminRequest::BeginReenrollment {
                    member: difference().log,
                },
                true,
            ),
            (AdminRequest::Reenrollment, false),
            (AdminRequest::EndReenrollment, true),
            (AdminRequest::EndPairing, true),
            (AdminRequest::DeviceToCheck, false),
            (
                AdminRequest::PairedSignOut {
                    member: difference().log,
                },
                true,
            ),
            (
                AdminRequest::PairedSignedIn {
                    member: difference().log,
                },
                true,
            ),
            (
                AdminRequest::RemovePaired {
                    member: difference().log,
                },
                true,
            ),
            (AdminRequest::MayAddAdult, false),
            (
                AdminRequest::AddAdult {
                    by: sample::member(),
                    new: sample::new_member(),
                },
                true,
            ),
            (AdminRequest::CancelAddition, true),
            (AdminRequest::MayRefuseAdult, false),
            (
                AdminRequest::RefuseAdult {
                    by: sample::member(),
                    member: sample::member(),
                },
                true,
            ),
            (
                AdminRequest::AddedMemberSignOut {
                    member: sample::member(),
                },
                true,
            ),
            (
                AdminRequest::AddedMemberSignedIn {
                    member: sample::member(),
                },
                true,
            ),
            (AdminRequest::Members, false),
            (AdminRequest::KillSwitch, true),
            (
                AdminRequest::SuspendMember(MemberToSuspend {
                    member: difference().log,
                    by: difference().log,
                    leaves_nobody: true,
                }),
                true,
            ),
            (AdminRequest::ClockState, false),
            (acknowledge, true),
            (AdminRequest::AuditLossState, false),
            (
                AdminRequest::AuditLossAcknowledge { marks: vec![6, 7] },
                true,
            ),
            (
                AdminRequest::OpenSinkRecords {
                    goes_on: true,
                    records: vec![ByteString(vec![1; 500]); SINK_BATCH_MAX],
                },
                false,
            ),
            (
                AdminRequest::AuditSinkDiffers {
                    log: difference().log,
                    sequence: 7,
                },
                true,
            ),
            (
                AdminRequest::AuditSinkHolds {
                    end: AuditReceipt {
                        log: difference().log,
                        position: AuditPosition {
                            sequence: 9,
                            hash: AuditHash([1; AUDIT_HASH_LEN]),
                        },
                    },
                    first: 3,
                    last: 8,
                },
                true,
            ),
            (
                AdminRequest::AuditSinkAcknowledge {
                    difference: difference(),
                },
                true,
            ),
            (
                AdminRequest::EventReplay {
                    dead_letter: Id::parse("017f22e2-79b0-7cc3-98c4-dc0c0c073900").expect("an id"),
                },
                true,
            ),
            (
                AdminRequest::Listen {
                    exposure: Exposure {
                        addresses: vec![[10, 0, 0, 1].into()],
                        overlay: None,
                    },
                    is_acknowledged: true,
                },
                true,
            ),
            (
                AdminRequest::SwapAcknowledged {
                    accepted: AcceptedSwap {
                        hibernation: true,
                        unbounded: false,
                        devices: 1,
                        files: 2,
                    },
                },
                true,
            ),
        ]
        .into_iter()
        .chain(ListenEnd::ALL.map(|end| {
            let listening = (end != ListenEnd::Refused).then_some(Listening {
                is_public: end == ListenEnd::InDoubt,
                has_overlay: end == ListenEnd::Held,
            });
            (AdminRequest::ListenEnded { end, listening }, true)
        }))
        .chain(checked)
        {
            let bytes = encode(&request).expect("in the profile");
            assert_eq!(decode::<AdminRequest>(&bytes), Ok(request.clone()));
            assert_eq!(request.writes(), writes);
            let takes_secret = matches!(
                request,
                AdminRequest::Recover
                    | AdminRequest::EnrollFirst(_)
                    | AdminRequest::BeginPairing { .. }
                    | AdminRequest::BeginReenrollment { .. }
                    | AdminRequest::AddAdult { .. }
                    | AdminRequest::RefuseAdult { .. }
                    | AdminRequest::Unlock { .. }
                    | AdminRequest::SuspendMember(_)
            );
            assert_eq!(request.carries_secret(), takes_secret);
        }
    }

    /// What the operator types of the code is in no log.
    #[test]
    fn the_groups_of_a_code_are_in_no_debug_form() {
        let groups = sample::retyped_groups();
        let first = groups.groups[0].clone();
        let shown = format!("{:?}", AdminRequest::FinishCopied { groups });
        assert!(!shown.contains(&first), "{shown}");
        let shown = format!("{:?}", AdminReply::AdminCode(sample::shown_secret()));
        assert!(!shown.contains(&first), "{shown}");
    }

    #[test]
    fn a_request_has_no_more_records_than_it_may() {
        let request = AdminRequest::OpenSinkRecords {
            goes_on: false,
            records: vec![ByteString(Vec::new()); SINK_BATCH_MAX + 1],
        };
        assert!(AdminRequest::from_cbor(&request.to_cbor()).is_err());
        let sequence = AUDIT_SEQUENCE_MAX + 1;
        let difference = SinkDifference {
            sequence,
            ..difference()
        };
        for request in [
            AdminRequest::AuditSinkDiffers {
                log: difference.log,
                sequence,
            },
            AdminRequest::AuditSinkAcknowledge { difference },
        ] {
            assert!(AdminRequest::from_cbor(&request.to_cbor()).is_err());
        }
    }

    #[test]
    fn every_reply_round_trips() {
        let note = SinkNote {
            record: Id::new_v7(UtcMillis::UNIX_EPOCH, [4; 10]).expect("an id"),
            taken: None,
            at: UtcMillis::UNIX_EPOCH,
            end: None,
        };
        let suspensions = SuspensionCause::ALL.iter().map(|cause| Suspension {
            id: 3,
            cause: *cause,
            since: UtcMillis::UNIX_EPOCH,
            before: (*cause == SuspensionCause::ClockJump).then_some(UtcMillis::UNIX_EPOCH),
            after: UtcMillis::UNIX_EPOCH,
            is_measured: *cause == SuspensionCause::ClockJump,
            last_doubt: 5,
        });
        let states = suspensions.map(Some).chain([None]).map(|suspension| {
            AdminReply::ClockState(ClockState {
                now: UtcMillis::UNIX_EPOCH,
                suspension,
                delays: delays(),
            })
        });
        let acknowledged = [None, Some(Vec::new()), Some(delays())]
            .map(|delays| AdminReply::ClockAcknowledged { delays });
        let loss = AuditLoss {
            mark: 1,
            is_replaced: false,
            entries_before: Some(2),
            entries_now: 3,
            times: 4,
            first_seen_at: UtcMillis::UNIX_EPOCH,
            last_seen_at: UtcMillis::from_millis(5).expect("in range"),
        };
        let found = [None, Some(UtcMillis::UNIX_EPOCH)].map(|unlocked_until| {
            AdminReply::MemberFound(FoundMember {
                id: difference().log,
                name: "Ella".to_owned(),
                unlocked_until,
                proposed_minutes: 720,
            })
        });
        let kept = [
            AdminReply::Unlocked {
                until: UtcMillis::UNIX_EPOCH,
            },
            AdminReply::AuditCheckKept,
            AdminReply::AuditLossState {
                losses: Vec::new(),
                not_as_sent: None,
            },
            AdminReply::AuditSinkHeld { waits: None },
            AdminReply::AuditSinkHeld {
                waits: Some(difference()),
            },
            AdminReply::AuditSinkAcknowledged,
            AdminReply::EventReplayed,
            AdminReply::MayListen,
            AdminReply::ListenEndKept,
            AdminReply::SwapAcknowledgementKept,
            AdminReply::AuditLossState {
                losses: vec![
                    loss,
                    AuditLoss {
                        is_replaced: true,
                        entries_before: None,
                        ..loss
                    },
                ],
                not_as_sent: Some(difference()),
            },
            AdminReply::AuditLossAcknowledged {
                is_lost_again: false,
            },
            AdminReply::AuditLossAcknowledged {
                is_lost_again: true,
            },
            AdminReply::SinkRecordsOpened {
                opened: Vec::new(),
                last_taken: None,
                now: UtcMillis::UNIX_EPOCH,
            },
            AdminReply::SinkRecordsOpened {
                opened: vec![OpenedSinkRecord { number: 3, note }],
                last_taken: Some(note.record),
                now: UtcMillis::UNIX_EPOCH,
            },
        ];
        let page = SetupPage {
            places: vec![ListenerAddress {
                address: [10, 0, 0, 1].into(),
                port: 8444,
            }],
            fingerprint: Fingerprint([9; SHA256_LEN]),
        };
        let tokens = [
            TokenStatus::Waiting {
                token: OneTimeToken::from_bytes([3; 16]),
                seconds_left: 900,
            },
            TokenStatus::Unshown { seconds_left: 900 },
            TokenStatus::InUse {
                since: UtcMillis::UNIX_EPOCH,
            },
            TokenStatus::None,
        ];
        let setups = tokens.into_iter().flat_map(|token| {
            [None, Some(page.clone())].map(|page| PendingSetup {
                token: token.clone(),
                name: match page {
                    None => InstanceName::new("home.example.org"),
                    Some(_) => None,
                },
                page,
            })
        });
        let open = [
            None,
            Some(OpenStep::RecoveryCode),
            Some(OpenStep::SignIn),
            Some(OpenStep::Destination),
            Some(OpenStep::BackupSecret),
            Some(OpenStep::DestinationAgain),
        ];
        let administrators = open.into_iter().map(|open| AdministratorStatus {
            made_at: UtcMillis::UNIX_EPOCH,
            now: UtcMillis::from_millis(9).expect("in range"),
            name: open.and_then(|_| InstanceName::new("home.example.org")),
            open,
            passkeys: [None, UtcMillis::from_millis(7).ok()]
                .map(|signed_in_at| PasskeyStatus {
                    registered_at: UtcMillis::UNIX_EPOCH,
                    signed_in_at,
                })
                .to_vec(),
            recovered_at: open.map(|_| UtcMillis::UNIX_EPOCH),
            replacing_at: open.map(|_| UtcMillis::UNIX_EPOCH),
            destination_again_at: open.map(|_| UtcMillis::UNIX_EPOCH),
            check_passed_over_at: open.map(|_| UtcMillis::UNIX_EPOCH),
            check_refused_at: open.map(|_| UtcMillis::UNIX_EPOCH),
            check_refusal_seen_at: open.map(|_| UtcMillis::UNIX_EPOCH),
            sign_in_due_at: open.map(|_| UtcMillis::UNIX_EPOCH),
            sign_in_passed_over_at: open.map(|_| UtcMillis::UNIX_EPOCH),
            is_signed_in: open.is_some(),
            token: open.map(|step| AdminTokenStatus {
                made_at: UtcMillis::UNIX_EPOCH,
                state: match step {
                    OpenStep::RecoveryCode => AdminTokenState::Waiting,
                    OpenStep::Destination => AdminTokenState::InUse,
                    OpenStep::SignIn | OpenStep::BackupSecret | OpenStep::DestinationAgain => {
                        AdminTokenState::Over
                    }
                },
            }),
        });
        let refused = [true, false].map(|was_checked| {
            AdminReply::AdminCodeRefused(WrongCodes {
                was_checked,
                count: 3,
                seconds_to_wait: 4,
            })
        });
        let setups: Vec<AdminReply> = setups
            .flat_map(|setup| {
                [
                    AdminReply::Status(SetupStatus::Pending(setup.clone())),
                    AdminReply::BootstrapToken(setup),
                ]
            })
            .chain(administrators.map(|status| AdminReply::Status(SetupStatus::Done(status))))
            .chain([
                AdminReply::Status(SetupStatus::Closed),
                AdminReply::Health(Box::new(crate::health::tests::full())),
                AdminReply::BootstrapRestarted,
                AdminReply::FinishBegun,
                AdminReply::AdminCode(sample::shown_secret()),
                AdminReply::AdminCodeKept,
                AdminReply::CheckPassedOver,
                AdminReply::CheckClosed,
                AdminReply::SignInPassedOver,
                AdminReply::SignedIn(true),
                AdminReply::SignedIn(false),
                AdminReply::FirstMemberDue(HostEnrollment::Nothing),
                AdminReply::FirstMemberDue(HostEnrollment::Waiting),
                AdminReply::FirstMemberDue(HostEnrollment::InUse),
                AdminReply::FirstMemberDue(HostEnrollment::Enrolling),
                AdminReply::FirstMemberSignedOut,
                AdminReply::PairingBegun(PendingPairing {
                    code: PairingCode::of(1_234_567_890).expect("a code"),
                    seconds_left: 120,
                }),
                AdminReply::DevicePaired(PairedCounts {
                    passkeys: 1,
                    devices: 2,
                }),
                AdminReply::ReenrollmentBegun(AdminToken {
                    token: OneTimeToken::from_bytes([9; 16]),
                    seconds_left: 900,
                }),
                AdminReply::Reenrollment(HostEnrollment::Enrolling),
                AdminReply::ReenrollmentEnded,
                AdminReply::PairingEnded,
                AdminReply::DeviceToCheck { member: None },
                AdminReply::DeviceToCheck {
                    member: Some(FoundMember {
                        id: difference().log,
                        name: "Ella".to_owned(),
                        unlocked_until: None,
                        proposed_minutes: 60,
                    }),
                },
                AdminReply::PairedSignedOut,
                AdminReply::PairedRemoved,
                AdminReply::AdultsWhoAdd(AdultsWhoAdd {
                    adults: vec![Adult {
                        id: sample::member(),
                        name: "Ella".to_owned(),
                    }],
                    stands: HostEnrollment::InUse,
                    unchecked: vec![Adult {
                        id: difference().log,
                        name: "Noe".to_owned(),
                    }],
                }),
                AdminReply::AdditionBegun {
                    member: sample::member(),
                    token: AdminToken {
                        token: OneTimeToken::from_bytes([7; 16]),
                        seconds_left: 900,
                    },
                },
                AdminReply::AdditionCancelled,
                AdminReply::AdultsWhoWait(AdultsWhoWait {
                    waiting: vec![Adult {
                        id: sample::member(),
                        name: "No\u{e9}".to_owned(),
                    }],
                    adults: Vec::new(),
                }),
                AdminReply::AdultRefused {
                    are_keys_gone: true,
                },
                AdminReply::AdultRefused {
                    are_keys_gone: false,
                },
                AdminReply::AddedMemberSignedOut,
                AdminReply::Members(vec![HostMember {
                    id: difference().log,
                    name: "Ella".to_owned(),
                    is_suspended: false,
                    is_adult: true,
                }]),
                AdminReply::MemberSuspended,
                AdminReply::KillSwitchTriggered,
                AdminReply::AdminToken(AdminToken {
                    token: OneTimeToken::from_bytes([3; 16]),
                    seconds_left: 900,
                }),
            ])
            .chain(refused)
            .collect();
        let replies = states.chain(acknowledged).chain(kept).chain(found);
        for reply in replies.chain(setups) {
            let bytes = encode(&reply).expect("in the profile");
            assert_eq!(decode::<AdminReply>(&bytes), Ok(reply));
        }
    }
}
