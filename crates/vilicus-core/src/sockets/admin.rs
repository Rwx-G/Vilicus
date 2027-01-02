//! What the administration socket serves: the commands of the host's CLI (PRD FR-3, spine AD-55).
//!
//! Whoever is served here is root on the host ([`Peer::Root`](super::Peer::Root)), and acts as the
//! instance admin. That is all the socket says of them: a command that acts for a member carries that
//! member's passphrase, which the Core verifies (AD-8).
//!
//! Each request leaves one entry in the audit log, with the command and how it ended, refusals included
//! (AD-17). It runs in a task of its own, which goes on to its entry when the CLI leaves. `vilicus status` alone is
//! answered without one when none can be recorded ([`health`]). The entry of a replay is in the file of the module whose
//! event it is ([`replay`]).

use std::sync::Arc;

use vilicus_crypto::SecretText;
use vilicus_proto::SocketKind;
use vilicus_proto::admin::{
    AdminReply, AdminRequest, Adult, AdultsWhoWait, AuditLoss, ClockState, FoundMember,
    OpenedSinkRecord, PendingDelay, PendingSetup, SinkDifference, Suspension,
};
use vilicus_proto::audit::{AuditError, AuditOutcome};
use vilicus_proto::client::ApiError;
use vilicus_proto::exposure::{ListenEnd, Listening};
use vilicus_proto::message::{ADMIN_PROTOCOL, FIRST_VERSION, ProtocolVersion, Request};
use vilicus_storage::{Acknowledger, AuditDifferenceRow, MemberRow, SuspensionId};
use vilicus_types::{
    ActionName, ClientError, ClientFacingError, ErrorCode, Id, MessageKey, RetryClass, Tier,
};

use health::Parts;

use super::connection::{Connection, Service};
use crate::alert::AdultsAlert;
use crate::audit::{Audited, Event, Kept, OwedEntry, Standing, Trail, Unrecorded, outcome, watch};
use crate::bootstrap::name::NameSetup;
use crate::bootstrap::{self, NoToken};
use crate::core_db::{CoreDb, CoreDbError, Opening};
use crate::deadlines::Deadline;
use crate::passkeys::access::adding::CannotAdd;
use crate::passkeys::access::finishing::CannotFinish;
use crate::passkeys::access::from_host::{CannotEnroll, NotDue};
use crate::passkeys::access::kill_switch::{Triggered, TriggeredBy};
use crate::passkeys::access::pairing::CannotPair;
use crate::passkeys::access::recovery::{CannotRecover, Redeemed};
use crate::passkeys::access::reenrolling::CannotReenroll;
use crate::passkeys::access::suspending::CannotSuspend;
use crate::passkeys::access::unlocking::{Named, NotUnlocked};

mod files;
pub(crate) mod health;
mod replay;

/// Why a command was refused. Nothing changed, but for those that say it was done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdminRefused {
    /// `core.db` is not open.
    CoreDbNotOpen,
    /// The writer of `core.db` has too much to do.
    Busy,
    /// `core.db` could not be read or written.
    CoreDbFailed,
    /// That suspension does not last: none does, or another one.
    NotSuspended,
    /// The clocks came in doubt again, or the Core was restarted, since the operator was shown them.
    DoubtedAgain,
    /// No loss of the audit log waits to be acknowledged.
    NothingLost,
    /// The audit log lost entries again since the operator was shown its loss, and the Core does not know them apart.
    LostAgain,
    /// The instance has its first administrator already, and takes no bootstrap token any more.
    SetupDone,
    /// The host gave no random number for a token.
    NoToken,
    /// The instance has no administrator yet.
    NoAdministrator,
    /// The administrator has their recovery code already.
    HasAdminCode,
    /// They have none yet, so none is good.
    NeverHadCode,
    /// What was typed as the admin recovery code is none, by its form alone. It was not looked at.
    CodeMistyped,
    /// The command came without what it needs, or with a secret that it does not take.
    NoSecret,
    /// No member has that name, or that id any more.
    NoSuchMember,
    /// More than one member has that name, and nobody guesses which was meant.
    SeveralMembers,
    /// That is not their passphrase, and the next one waits.
    WrongPassphrase,
    /// The wait after a wrong passphrase at this host is not over. It was not looked at.
    PassphraseTooSoon,
    /// Another unlock of the same member runs, here or in a browser.
    UnlockInFlight,
    /// Other members unlock, and it did not get its turn in time.
    UnlockBusy,
    /// The member was locked while their passphrase was looked at, which wins.
    LockedMeanwhile,
    /// Nobody may be unlocked for that long.
    WindowRefused,
    /// The keys of the member are not what the Core wrote, so no passphrase helps.
    KeysRefused,
    /// The setup is not being finished: nobody began, or the Core was started again since.
    FinishNotBegun,
    /// Nothing that counts shows that number.
    OtherNumber,
    /// The check refused the passkey of the operator, as they say, and is not passed over in this run of the command.
    CheckRefused,
    /// Somebody is signed in as the administrator, so root does not go on without their sign-in.
    SomebodySignedIn,
    /// What was typed is not what the code has there. Nothing is stored, and the code still waits.
    CodeNotCopied,
    /// No code could be made, or what stands for it. The one that was shown is good for nothing.
    NoAdminCode,
    /// An address where the Gateway is to listen is public, and root did not acknowledge it.
    PublicAddress,
    /// The instance has a member, and the first one is enrolled from the host alone.
    HasMember,
    /// It has one whom root had enrolled, and nobody checked yet who they are.
    FirstUnchecked,
    /// The setup waits for something else than its first member.
    SetupOpen,
    /// The data directory has a household that `core.db` does not know.
    OtherHousehold,
    /// No member can have that name.
    NameRefused,
    /// Nobody is the only member.
    NoFirstMember,
    /// No pairing is under way, or it is over.
    NoPairing,
    /// No browser brought the pairing code yet.
    NoBrowser,
    /// The key that came with the pairing code has another number.
    OtherPairingNumber,
    /// It has, and that was the last number that was looked at.
    PairingNumbersUsed,
    /// A browser was paired, and nobody said yet that it is the one in front of its member.
    DeviceUnchecked,
    /// No browser waits for that.
    NothingToCheck,
    /// The household has no member who could add an adult.
    NoMember,
    /// Nobody checked yet who the adult is who was added last.
    AddedUnchecked,
    /// An adult is being added.
    AdditionUnderWay,
    /// No adult is being added, or waits to be checked.
    NoAddition,
    /// Whoever is to add an adult is no member.
    NotAMember,
    /// They were added themselves, and have no key of the household yet.
    NotAdmitted,
    /// Another member has that name.
    NameTaken,
    /// Whoever adds an adult was locked before the token was made.
    AdultLocked,
    /// The instance admin gets back in with the recovery code of the administration (FR-5).
    AdministratorsOwnWay,
    /// The member is suspended, or the one whose passphrase was typed is.
    MemberSuspended,
    /// No adult would be left who could lift it, and the operator was not told so.
    LastAdult,
    /// Everything is stopped, and that could not be stored: it lasts until the Core ends.
    KillSwitchNotKept,
    /// The entry of the command could not be recorded now, and it did not run without it.
    NotRecorded,
    /// No file has that dead letter, and every one was looked at.
    DeadLetterUnknown,
    /// No file that is open has that dead letter, or its consumer cannot be given it, and a partition is locked.
    DeadLetterLocked,
    /// No file that answered has that dead letter, and one did not, or is not in use.
    DeadLetterNotLookedAt,
    /// That dead letter was replayed.
    AlreadyReplayed,
    /// No module of this version consumes that event under the name of the dead letter.
    NoConsumer,
    /// The file of the consumer, or one that it reads, is not in use.
    ConsumerNotReady,
    /// The event does not decode, so that no consumer can be given it.
    EventMalformed,
    /// The consumer failed on the event again, and what it did was rolled back.
    ReplayFailed,
    /// The event was delivered, and the dead letter does not say so: another replay notes it, and delivers nothing.
    ReplayNotNoted,
    /// Nobody knows whether the event was delivered. Another replay delivers it if it was not.
    ReplayUnknown,
    /// It was done, and its audit entry is not known to be recorded yet. A file of the Core or the spool has it, and
    /// it is sent again.
    DoneUnrecorded,
    /// It was done, and the audit log has another entry under the id of its own, which is never recorded.
    DoneConflict,
}

impl From<Unrecorded> for AdminRefused {
    fn from(_: Unrecorded) -> Self {
        Self::NotRecorded
    }
}

impl From<NoToken> for AdminRefused {
    fn from(why: NoToken) -> Self {
        match why {
            NoToken::Unknown => Self::CoreDbNotOpen,
            NoToken::Ended => Self::SetupDone,
            NoToken::NotDrawn => Self::NoToken,
        }
    }
}

impl From<CannotFinish> for AdminRefused {
    fn from(why: CannotFinish) -> Self {
        match why {
            CannotFinish::Unavailable => Self::CoreDbFailed,
            CannotFinish::NoAdministrator => Self::NoAdministrator,
            CannotFinish::HasCode => Self::HasAdminCode,
            CannotFinish::NotBegun => Self::FinishNotBegun,
            CannotFinish::OtherNumber => Self::OtherNumber,
            CannotFinish::CheckRefused => Self::CheckRefused,
            CannotFinish::NotCopied => Self::CodeNotCopied,
            CannotFinish::NoCode => Self::NoAdminCode,
        }
    }
}

impl From<CannotRecover> for AdminRefused {
    fn from(why: CannotRecover) -> Self {
        match why {
            CannotRecover::Unavailable => Self::CoreDbFailed,
            CannotRecover::NoAdministrator => Self::NoAdministrator,
            CannotRecover::NoCode => Self::NeverHadCode,
            CannotRecover::Mistyped => Self::CodeMistyped,
            CannotRecover::Busy => Self::Busy,
            CannotRecover::NoToken => Self::NoToken,
        }
    }
}

/// Of what the passphrase of a member at the host tells.
impl From<ApiError> for AdminRefused {
    fn from(error: ApiError) -> Self {
        match error {
            ApiError::NotFound => Self::NoSuchMember,
            ApiError::PassphraseRefused => Self::WrongPassphrase,
            ApiError::UnlockTooSoon => Self::PassphraseTooSoon,
            ApiError::UnlockInFlight => Self::UnlockInFlight,
            ApiError::Busy => Self::UnlockBusy,
            ApiError::LockedMeanwhile => Self::LockedMeanwhile,
            ApiError::UnlockWindowRefused => Self::WindowRefused,
            ApiError::KeysRefused => Self::KeysRefused,
            _ => Self::CoreDbFailed,
        }
    }
}

impl From<NotUnlocked> for AdminRefused {
    fn from(why: NotUnlocked) -> Self {
        match why {
            NotUnlocked::Suspended => Self::MemberSuspended,
            NotUnlocked::Other(error) => error.into(),
        }
    }
}

impl From<CannotReenroll> for AdminRefused {
    fn from(why: CannotReenroll) -> Self {
        match why {
            CannotReenroll::NotUnlocked(why) => why.into(),
            CannotReenroll::Administrator => Self::AdministratorsOwnWay,
            CannotReenroll::FirstUnchecked => Self::FirstUnchecked,
            CannotReenroll::AddedUnchecked => Self::AddedUnchecked,
            CannotReenroll::NoToken => Self::NoToken,
        }
    }
}

impl From<CannotEnroll> for AdminRefused {
    fn from(why: CannotEnroll) -> Self {
        match why {
            CannotEnroll::NotDue(NotDue::Unavailable) => Self::CoreDbFailed,
            CannotEnroll::NotDue(NotDue::NoAdministrator) => Self::NoAdministrator,
            CannotEnroll::NotDue(NotDue::OpenStep) => Self::SetupOpen,
            CannotEnroll::NotDue(NotDue::HasMember) => Self::HasMember,
            CannotEnroll::NotDue(NotDue::Unchecked) => Self::FirstUnchecked,
            CannotEnroll::NotDue(NotDue::OtherHousehold) => Self::OtherHousehold,
            CannotEnroll::Name => Self::NameRefused,
            CannotEnroll::Code(why) => why.into(),
        }
    }
}

impl From<CannotPair> for AdminRefused {
    fn from(why: CannotPair) -> Self {
        match why {
            CannotPair::Unavailable => Self::CoreDbFailed,
            CannotPair::NotBegun => Self::NoPairing,
            CannotPair::NoBrowser => Self::NoBrowser,
            CannotPair::OtherNumber => Self::OtherPairingNumber,
            CannotPair::NumbersUsed => Self::PairingNumbersUsed,
        }
    }
}

impl From<CannotAdd> for AdminRefused {
    fn from(why: CannotAdd) -> Self {
        match why {
            CannotAdd::Unavailable => Self::CoreDbFailed,
            CannotAdd::Busy => Self::Busy,
            CannotAdd::NoMember => Self::NoMember,
            CannotAdd::FirstUnchecked => Self::FirstUnchecked,
            CannotAdd::AddedUnchecked => Self::AddedUnchecked,
            CannotAdd::UnderWay => Self::AdditionUnderWay,
            CannotAdd::NotUnderWay | CannotAdd::NotWaiting => Self::NoAddition,
            CannotAdd::NotAMember => Self::NotAMember,
            CannotAdd::NotAdmitted => Self::NotAdmitted,
            CannotAdd::Suspended => Self::MemberSuspended,
            CannotAdd::Name => Self::NameRefused,
            CannotAdd::NameTaken => Self::NameTaken,
            CannotAdd::Passphrase => Self::WrongPassphrase,
            CannotAdd::TooSoon => Self::PassphraseTooSoon,
            CannotAdd::KeysRefused => Self::KeysRefused,
            CannotAdd::Locked => Self::AdultLocked,
            CannotAdd::NoToken => Self::NoToken,
        }
    }
}

impl From<CannotSuspend> for AdminRefused {
    fn from(why: CannotSuspend) -> Self {
        match why {
            CannotSuspend::Unavailable => Self::CoreDbFailed,
            CannotSuspend::NoSuchMember => Self::NoSuchMember,
            CannotSuspend::Suspended => Self::MemberSuspended,
            CannotSuspend::LastAdult => Self::LastAdult,
            CannotSuspend::Passphrase => Self::WrongPassphrase,
            CannotSuspend::TooSoon => Self::PassphraseTooSoon,
            CannotSuspend::Busy => Self::Busy,
            CannotSuspend::Keys => Self::KeysRefused,
        }
    }
}

impl From<CoreDbError> for AdminRefused {
    fn from(error: CoreDbError) -> Self {
        match error {
            CoreDbError::NotSuspended => Self::NotSuspended,
            CoreDbError::DoubtedAgain => Self::DoubtedAgain,
            CoreDbError::NothingLost => Self::NothingLost,
            CoreDbError::LostAgain => Self::LostAgain,
            CoreDbError::Busy => Self::Busy,
            CoreDbError::Closed => Self::CoreDbNotOpen,
            _ => Self::CoreDbFailed,
        }
    }
}

impl ClientFacingError for AdminRefused {
    fn code(&self) -> ErrorCode {
        ErrorCode::from_static(match self {
            Self::CoreDbNotOpen => "admin.core_db_not_open",
            Self::Busy => "admin.busy",
            Self::CoreDbFailed => "admin.core_db_failed",
            Self::NotSuspended => "admin.not_suspended",
            Self::DoubtedAgain => "admin.doubted_again",
            Self::NothingLost => "admin.nothing_lost",
            Self::LostAgain => "admin.lost_again",
            Self::SetupDone => "admin.setup_done",
            Self::NoToken => "admin.no_token",
            Self::NoAdministrator => "admin.no_administrator",
            Self::HasAdminCode => "admin.has_code",
            Self::NeverHadCode => "admin.never_had_code",
            Self::CodeMistyped => "admin.code_mistyped",
            Self::NoSecret => "admin.no_secret",
            Self::NoSuchMember => "admin.no_such_member",
            Self::SeveralMembers => "admin.several_members",
            Self::WrongPassphrase => "admin.wrong_passphrase",
            Self::PassphraseTooSoon => "admin.passphrase_too_soon",
            Self::UnlockInFlight => "admin.unlock_in_flight",
            Self::UnlockBusy => "admin.unlock_busy",
            Self::LockedMeanwhile => "admin.locked_meanwhile",
            Self::WindowRefused => "admin.window_refused",
            Self::KeysRefused => "admin.keys_refused",
            Self::FinishNotBegun => "admin.finish_not_begun",
            Self::OtherNumber => "admin.other_number",
            Self::CheckRefused => "admin.check_refused",
            Self::SomebodySignedIn => "admin.somebody_signed_in",
            Self::CodeNotCopied => "admin.code_not_copied",
            Self::NoAdminCode => "admin.no_code",
            Self::PublicAddress => "admin.public_address",
            Self::HasMember => "admin.has_member",
            Self::FirstUnchecked => "admin.first_unchecked",
            Self::SetupOpen => "admin.setup_open",
            Self::OtherHousehold => "admin.other_household",
            Self::NameRefused => "admin.name_refused",
            Self::NoFirstMember => "admin.no_first_member",
            Self::NoPairing => "admin.no_pairing",
            Self::NoBrowser => "admin.no_browser_yet",
            Self::OtherPairingNumber => "admin.other_pairing_number",
            Self::PairingNumbersUsed => "admin.pairing_numbers_used",
            Self::DeviceUnchecked => "admin.device_unchecked",
            Self::NothingToCheck => "admin.nothing_to_check",
            Self::NoMember => "admin.no_member",
            Self::AddedUnchecked => "admin.added_unchecked",
            Self::AdditionUnderWay => "admin.addition_under_way",
            Self::NoAddition => "admin.no_addition",
            Self::NotAMember => "admin.not_a_member",
            Self::NotAdmitted => "admin.not_admitted",
            Self::NameTaken => "admin.name_taken",
            Self::AdultLocked => "admin.adult_locked",
            Self::AdministratorsOwnWay => "admin.administrators_own_way",
            Self::MemberSuspended => "admin.member_suspended",
            Self::LastAdult => "admin.last_adult",
            Self::KillSwitchNotKept => "admin.kill_switch_not_kept",
            Self::NotRecorded => "admin.not_recorded",
            Self::DeadLetterUnknown => "admin.dead_letter_unknown",
            Self::DeadLetterLocked => "admin.dead_letter_locked",
            Self::DeadLetterNotLookedAt => "admin.dead_letter_not_looked_at",
            Self::AlreadyReplayed => "admin.already_replayed",
            Self::NoConsumer => "admin.no_consumer",
            Self::ConsumerNotReady => "admin.consumer_not_ready",
            Self::EventMalformed => "admin.event_malformed",
            Self::ReplayFailed => "admin.replay_failed",
            Self::ReplayNotNoted => "admin.replay_not_noted",
            Self::ReplayUnknown => "admin.replay_unknown",
            Self::DoneUnrecorded => "admin.done_unrecorded",
            Self::DoneConflict => "admin.done_conflict",
        })
    }

    fn message_key(&self) -> MessageKey {
        MessageKey::from_static(match self {
            Self::CoreDbNotOpen => "error.admin.core_db_not_open",
            Self::Busy => "error.admin.busy",
            Self::CoreDbFailed => "error.admin.core_db_failed",
            Self::NotSuspended => "error.admin.not_suspended",
            Self::DoubtedAgain => "error.admin.doubted_again",
            Self::NothingLost => "error.admin.nothing_lost",
            Self::LostAgain => "error.admin.lost_again",
            Self::SetupDone => "error.admin.setup_done",
            Self::NoToken => "error.admin.no_token",
            Self::NoAdministrator => "error.admin.no_administrator",
            Self::HasAdminCode => "error.admin.has_code",
            Self::NeverHadCode => "error.admin.never_had_code",
            Self::CodeMistyped => "error.admin.code_mistyped",
            Self::NoSecret => "error.admin.no_secret",
            Self::NoSuchMember => "error.admin.no_such_member",
            Self::SeveralMembers => "error.admin.several_members",
            Self::WrongPassphrase => "error.admin.wrong_passphrase",
            Self::PassphraseTooSoon => "error.admin.passphrase_too_soon",
            Self::UnlockInFlight => "error.admin.unlock_in_flight",
            Self::UnlockBusy => "error.admin.unlock_busy",
            Self::LockedMeanwhile => "error.admin.locked_meanwhile",
            Self::WindowRefused => "error.admin.window_refused",
            Self::KeysRefused => "error.admin.keys_refused",
            Self::FinishNotBegun => "error.admin.finish_not_begun",
            Self::OtherNumber => "error.admin.other_number",
            Self::CheckRefused => "error.admin.check_refused",
            Self::SomebodySignedIn => "error.admin.somebody_signed_in",
            Self::CodeNotCopied => "error.admin.code_not_copied",
            Self::NoAdminCode => "error.admin.no_code",
            Self::PublicAddress => "error.admin.public_address",
            Self::HasMember => "error.admin.has_member",
            Self::FirstUnchecked => "error.admin.first_unchecked",
            Self::SetupOpen => "error.admin.setup_open",
            Self::OtherHousehold => "error.admin.other_household",
            Self::NameRefused => "error.admin.name_refused",
            Self::NoFirstMember => "error.admin.no_first_member",
            Self::NoPairing => "error.admin.no_pairing",
            Self::NoBrowser => "error.admin.no_browser_yet",
            Self::OtherPairingNumber => "error.admin.other_pairing_number",
            Self::PairingNumbersUsed => "error.admin.pairing_numbers_used",
            Self::DeviceUnchecked => "error.admin.device_unchecked",
            Self::NothingToCheck => "error.admin.nothing_to_check",
            Self::NoMember => "error.admin.no_member",
            Self::AddedUnchecked => "error.admin.added_unchecked",
            Self::AdditionUnderWay => "error.admin.addition_under_way",
            Self::NoAddition => "error.admin.no_addition",
            Self::NotAMember => "error.admin.not_a_member",
            Self::NotAdmitted => "error.admin.not_admitted",
            Self::NameTaken => "error.admin.name_taken",
            Self::AdultLocked => "error.admin.adult_locked",
            Self::AdministratorsOwnWay => "error.admin.administrators_own_way",
            Self::MemberSuspended => "error.admin.member_suspended",
            Self::LastAdult => "error.admin.last_adult",
            Self::KillSwitchNotKept => "error.admin.kill_switch_not_kept",
            Self::NotRecorded => "error.admin.not_recorded",
            Self::DeadLetterUnknown => "error.admin.dead_letter_unknown",
            Self::DeadLetterLocked => "error.admin.dead_letter_locked",
            Self::DeadLetterNotLookedAt => "error.admin.dead_letter_not_looked_at",
            Self::AlreadyReplayed => "error.admin.already_replayed",
            Self::NoConsumer => "error.admin.no_consumer",
            Self::ConsumerNotReady => "error.admin.consumer_not_ready",
            Self::EventMalformed => "error.admin.event_malformed",
            Self::ReplayFailed => "error.admin.replay_failed",
            Self::ReplayNotNoted => "error.admin.replay_not_noted",
            Self::ReplayUnknown => "error.admin.replay_unknown",
            Self::DoneUnrecorded => "error.admin.done_unrecorded",
            Self::DoneConflict => "error.admin.done_conflict",
        })
    }

    fn retry_class(&self) -> RetryClass {
        match self {
            Self::CoreDbNotOpen
            | Self::Busy
            | Self::CoreDbFailed
            | Self::NoToken
            | Self::NoAdminCode
            | Self::DeadLetterLocked
            | Self::DeadLetterNotLookedAt
            | Self::ConsumerNotReady
            | Self::ReplayFailed
            | Self::ReplayNotNoted
            | Self::PassphraseTooSoon
            | Self::AdultLocked
            | Self::UnlockInFlight
            | Self::UnlockBusy
            | Self::KillSwitchNotKept
            | Self::NoBrowser
            | Self::NotRecorded => RetryClass::Retryable,
            Self::ReplayUnknown => RetryClass::UnknownOutcome,
            Self::NotSuspended
            | Self::DoubtedAgain
            | Self::NothingLost
            | Self::LostAgain
            | Self::SetupDone
            | Self::NoAdministrator
            | Self::HasAdminCode
            | Self::NeverHadCode
            | Self::CodeMistyped
            | Self::NoSecret
            | Self::NoSuchMember
            | Self::SeveralMembers
            | Self::WrongPassphrase
            | Self::LockedMeanwhile
            | Self::WindowRefused
            | Self::KeysRefused
            | Self::FinishNotBegun
            | Self::OtherNumber
            | Self::CheckRefused
            | Self::SomebodySignedIn
            | Self::CodeNotCopied
            | Self::DeadLetterUnknown
            | Self::AlreadyReplayed
            | Self::NoConsumer
            | Self::EventMalformed
            | Self::PublicAddress
            | Self::HasMember
            | Self::FirstUnchecked
            | Self::SetupOpen
            | Self::OtherHousehold
            | Self::NameRefused
            | Self::NoFirstMember
            | Self::NoPairing
            | Self::OtherPairingNumber
            | Self::PairingNumbersUsed
            | Self::DeviceUnchecked
            | Self::NothingToCheck
            | Self::NoMember
            | Self::AddedUnchecked
            | Self::AdditionUnderWay
            | Self::NoAddition
            | Self::NotAMember
            | Self::NotAdmitted
            | Self::NameTaken
            | Self::AdministratorsOwnWay
            | Self::MemberSuspended
            | Self::LastAdult
            | Self::DoneUnrecorded
            | Self::DoneConflict => RetryClass::NotRetryable,
        }
    }
}

/// The service of the administration socket.
#[derive(Clone)]
pub(crate) struct AdminService {
    core_db: Arc<Opening>,
    trail: Trail,
    names: NameSetup,
    parts: Parts,
    started: std::time::Instant,
    /// Why `wrappers.db` is not as it should be, as the log had it last; empty when it is.
    wrappers_told: Arc<std::sync::Mutex<String>>,
}

/// What a request gave, and its audit entry when the change it made keeps it in `core.db`.
type Answered = (AdminReply, Option<OwedEntry>);

impl AdminService {
    /// The service over what `core_db` holds once it is open, whose commands `trail` records, of the instance
    /// that `names` sets up.
    pub(crate) fn new(core_db: Arc<Opening>, trail: Trail, names: NameSetup) -> Self {
        Self {
            core_db,
            trail,
            names,
            parts: Parts::default(),
            started: std::time::Instant::now(),
            wrappers_told: Arc::default(),
        }
    }

    /// Reads again how the bootstrap stands, which this Core may not have done since `core.db` is open.
    async fn look_at_the_bootstrap(&self) -> Result<(), AdminRefused> {
        let looked = self.names.bootstrap.look().await;
        looked.map_err(|_| AdminRefused::CoreDbFailed)
    }

    /// Where the setup stands; `None` once the bootstrap ended.
    async fn pending_setup(&self) -> Result<Option<PendingSetup>, AdminRefused> {
        let name = self.names.access.instance_name().await;
        let name = name.map_err(|_| AdminRefused::CoreDbFailed)?;
        let token = self.names.bootstrap.status()?;
        Ok(token.map(|token| PendingSetup {
            token,
            page: self.names.setup.page(),
            name,
        }))
    }

    /// Answers `request`, which carries no secret, once its entry is recorded.
    #[cfg(test)]
    pub(crate) async fn answer(&self, request: AdminRequest) -> Result<AdminReply, AdminRefused> {
        self.answer_to(request, None).await
    }

    /// Answers `request`, which came with `secret` if it carries one, once its entry is recorded.
    pub(crate) async fn answer_to(
        &self,
        request: AdminRequest,
        secret: Option<SecretText>,
    ) -> Result<AdminReply, AdminRefused> {
        // Before anything that can wait or fail: it stops everything even where `core.db` is not open.
        if matches!(request, AdminRequest::KillSwitch) {
            let access = &self.names.access;
            return match access.trigger_kill_switch(TriggeredBy::Host).await {
                Triggered::Recorded => Ok(AdminReply::KillSwitchTriggered),
                Triggered::Unrecorded => Err(AdminRefused::DoneUnrecorded),
                Triggered::NotKept => Err(AdminRefused::KillSwitchNotKept),
            };
        }
        let (audited, standing) = audited(&request).ok_or(AdminRefused::NotRecorded)?;
        let (about, adder) = self.subjects(&request).await;
        let audited = audited.about(about);
        if let Some(is_at_terminal) = health::asked_at_terminal(&request) {
            let health = self.health(is_at_terminal, &audited, standing).await;
            return Ok(AdminReply::Health(Box::new(health)));
        }
        if let AdminRequest::EventReplay { dead_letter } = request {
            return self.replay(dead_letter, &audited, standing).await;
        }
        let about = match &request {
            AdminRequest::SuspendMember(asked) => Some(*asked),
            _ => None,
        };
        let goes_on = matches!(request, AdminRequest::OpenSinkRecords { goes_on: true, .. });
        // What is done is known to who added them, too.
        let done = match adder {
            Some(adder) => audited.clone().naming(adder),
            None => audited.clone(),
        };
        let answered = self.run(request, secret, &done, standing).await;
        let outcome = match answered {
            // The comparison has its entry.
            Ok((reply, None)) if goes_on => return Ok(reply),
            Ok((reply, Some(owed))) => {
                let kept = match self.trail.append(&owed, standing).await {
                    Ok(kept) => kept,
                    // Sent again it is refused again: `core.db` keeps it, and the instance admin is told.
                    Err(Unrecorded::Refused(AuditError::Conflict)) => {
                        return Err(AdminRefused::DoneConflict);
                    }
                    Err(_) => {
                        self.trail.owes_core_entry();
                        return Err(AdminRefused::DoneUnrecorded);
                    }
                };
                if let Some(core_db) = self.core_db.get()
                    && core_db.entry_recorded(owed.entry().id).await.is_err()
                {
                    // It is sent again, and recorded once.
                    self.trail.owes_core_entry();
                }
                return match (kept, standing) {
                    (Kept::Spooled, Standing::Ordinary) => Err(AdminRefused::DoneUnrecorded),
                    (Kept::Spooled, Standing::Emergency) | (Kept::InLog, _) => Ok(reply),
                };
            }
            Ok((AdminReply::AdminCodeRefused(wrong), None)) => {
                outcome::refused(if wrong.was_checked {
                    "admin.wrong_code"
                } else {
                    "admin.code_too_soon"
                })
            }
            Ok((_, None)) => AuditOutcome::Done,
            Err(refused) => outcome::of_command(refused),
        };
        let audited = match &answered {
            Ok((
                AdminReply::MemberFound(found)
                | AdminReply::DeviceToCheck {
                    member: Some(found),
                },
                _,
            )) => done.about(Some(found.id)),
            Ok(_) => done,
            Err(_) => audited,
        };
        let audited = &audited;
        let event = match about {
            // It did not come to its end, so nothing shows whose passphrase it was.
            Some(asked) => Event::CommandAbout {
                about: asked.member,
                by: asked.by,
                is_theirs: false,
                audited,
                standing,
                outcome,
            },
            None => Event::Command {
                audited,
                standing,
                outcome,
            },
        };
        let recorded = self.trail.record(event).await;
        // A refusal is one whether or not its entry is recorded, which the log says.
        let (reply, _) = answered?;
        recorded?;
        Ok(reply)
    }

    /// Whom `request` is about, whatever comes of it, and who added them if it is the check of somebody who was added. Of a
    /// search that is known once it found them, and so it is of the question whose browser waits for its check. A command about a member that is not here has an entry that nobody is shown.
    ///
    /// An addition and a refusal are about the adult whose passphrase is typed for them: of the one nobody else is a member
    /// yet, and of the other nobody else stays one.
    async fn subjects(&self, request: &AdminRequest) -> (Option<Id>, Option<Id>) {
        let access = &self.names.access;
        let about = match request {
            AdminRequest::Unlock { member, .. } => Some(*member),
            AdminRequest::AddAdult { by, .. } | AdminRequest::RefuseAdult { by, .. } => Some(*by),
            AdminRequest::CancelAddition => access.adder_under_way(),
            AdminRequest::EndReenrollment => access.reenrollment_under_way(),
            AdminRequest::BeginPairing { member }
            | AdminRequest::BeginReenrollment { member }
            | AdminRequest::PairedSignOut { member }
            | AdminRequest::PairedSignedIn { member }
            | AdminRequest::RemovePaired { member } => Some(*member),
            AdminRequest::ConfirmPairing { .. } | AdminRequest::EndPairing => {
                access.pairing_under_way()
            }
            AdminRequest::AddedMemberSignOut { member }
            | AdminRequest::AddedMemberSignedIn { member } => {
                return (Some(*member), access.adder_of(*member).await);
            }
            AdminRequest::FirstMemberSignOut | AdminRequest::FirstMemberSignedIn => {
                access.unchecked_member().await.ok().flatten()
            }
            _ => None,
        };
        (about, None)
    }

    async fn run(
        &self,
        request: AdminRequest,
        secret: Option<SecretText>,
        audited: &Audited,
        standing: Standing,
    ) -> Result<Answered, AdminRefused> {
        // First: without it there is no spool either, and the writer is not what the operator has to see to.
        let core_db: &CoreDb = self.core_db.get().ok_or(AdminRefused::CoreDbNotOpen)?;
        // What a check of the log found is kept whatever the log and the spool take: a broken chain is when it
        // matters. So is how a change of where Vilicus listens ended, and what root acknowledged of the swap. Its entry stays in `core.db` when the spool has no
        // room for it.
        let is_result = matches!(
            request,
            AdminRequest::AuditChecked { .. }
                | AdminRequest::AuditSinkDiffers { .. }
                | AdminRequest::AuditSinkHolds { .. }
                | AdminRequest::ListenEnded { .. }
                | AdminRequest::SwapAcknowledged { .. }
        );
        if !is_result {
            self.trail.ready(audited.tier(), standing).await?;
        }
        match request {
            AdminRequest::Status => {
                let status = self.setup_status().await?;
                Ok((AdminReply::Status(status), None))
            }
            // Answered before, whatever this refuses.
            AdminRequest::Health { .. }
            | AdminRequest::EventReplay { .. }
            | AdminRequest::KillSwitch => Err(AdminRefused::NotRecorded),
            AdminRequest::BootstrapToken => {
                self.look_at_the_bootstrap().await?;
                self.pending_setup().await?.ok_or(AdminRefused::SetupDone)?;
                let token = bootstrap::draw()?;
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                // Its entry first: the token is in memory alone, and a crash after it leaves none.
                core_db.owe(owed.clone()).await?;
                self.names.bootstrap.wait_for(token).await?;
                let setup = self.pending_setup().await?;
                let setup = setup.ok_or(AdminRefused::SetupDone)?;
                Ok((AdminReply::BootstrapToken(setup), Some(owed)))
            }
            AdminRequest::BootstrapRestart => {
                self.look_at_the_bootstrap().await?;
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                self.names.restart(owed.clone()).await?;
                Ok((AdminReply::BootstrapRestarted, Some(owed)))
            }
            AdminRequest::FinishBegin => {
                self.names.access.begin_to_finish().await?;
                Ok((AdminReply::FinishBegun, None))
            }
            AdminRequest::FinishNumber { number } => {
                let code = self.names.access.admin_code(&number)?;
                Ok((AdminReply::AdminCode(code), None))
            }
            AdminRequest::FinishPassOver => {
                self.names.access.pass_over_check()?;
                Ok((AdminReply::CheckPassedOver, None))
            }
            AdminRequest::FinishRefused => {
                self.names.access.check_was_refused();
                Ok((AdminReply::CheckClosed, None))
            }
            AdminRequest::FinishSignedIn => {
                if !self.names.access.is_signed_in().await? {
                    return Ok((AdminReply::SignedIn(false), None));
                }
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                let access = &self.names.access;
                let has_ended = access.end_sign_in(false, owed.clone()).await?;
                Ok((AdminReply::SignedIn(true), has_ended.then_some(owed)))
            }
            AdminRequest::FinishWithoutSignIn => {
                // Going on would give the role to whoever that is.
                if self.names.access.is_signed_in().await? {
                    return Err(AdminRefused::SomebodySignedIn);
                }
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                let access = &self.names.access;
                let has_ended = access.end_sign_in(true, owed.clone()).await?;
                let ended = has_ended.then_some((AdminReply::SignInPassedOver, Some(owed)));
                ended.ok_or(AdminRefused::FinishNotBegun)
            }
            AdminRequest::FinishCopied { groups } => {
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                let kept = self.names.access.keep_admin_code(&groups, owed.clone());
                kept.await?;
                Ok((AdminReply::AdminCodeKept, Some(owed)))
            }
            AdminRequest::Recover => {
                let typed = secret.ok_or(AdminRefused::NoSecret)?;
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                let redeemed = self.names.access.redeem(typed, owed.clone()).await?;
                Ok(answered(redeemed, owed))
            }
            AdminRequest::MayEnrollFirst => {
                let due = self.names.access.first_member_due(None).await;
                due.map_err(CannotEnroll::from)?;
                let stands = self.names.access.host_enrollment();
                Ok((AdminReply::FirstMemberDue(stands), None))
            }
            AdminRequest::FirstMemberSignOut => {
                let signed_out = self.names.access.sign_first_member_out().await;
                match signed_out.map_err(CannotEnroll::from)? {
                    true => Ok((AdminReply::FirstMemberSignedOut, None)),
                    false => Err(AdminRefused::NoFirstMember),
                }
            }
            AdminRequest::FirstMemberSignedIn => {
                let signed_in = self.names.access.is_first_member_signed_in().await;
                let signed_in = signed_in.map_err(CannotEnroll::from)?;
                if !signed_in.ok_or(AdminRefused::NoFirstMember)? {
                    return Ok((AdminReply::SignedIn(false), None));
                }
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                let checked = self.names.access.first_member_is_checked(owed.clone());
                match checked.await.map_err(CannotEnroll::from)? {
                    true => Ok((AdminReply::SignedIn(true), Some(owed))),
                    false => Err(AdminRefused::NoFirstMember),
                }
            }
            AdminRequest::EnrollFirst(new) => {
                let typed = secret.ok_or(AdminRefused::NoSecret)?;
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                let access = &self.names.access;
                let redeemed = access.enroll_first(new, typed, owed.clone()).await?;
                Ok(answered(redeemed, owed))
            }
            AdminRequest::MayAddAdult => {
                let adults = self.names.access.may_add_adult().await?;
                Ok((AdminReply::AdultsWhoAdd(adults), None))
            }
            AdminRequest::AddAdult { by, new } => {
                let passphrase = secret.ok_or(AdminRefused::NoSecret)?;
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                let access = &self.names.access;
                let (member, token) = access.add_adult(by, new, passphrase, owed.clone()).await?;
                Ok((AdminReply::AdditionBegun { member, token }, Some(owed)))
            }
            AdminRequest::CancelAddition => {
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                self.names.access.cancel_addition(owed.clone()).await?;
                Ok((AdminReply::AdditionCancelled, Some(owed)))
            }
            AdminRequest::MayRefuseAdult => {
                let (waiting, adults) = self.names.access.may_refuse_adult().await?;
                let named = |rows: Vec<MemberRow>| {
                    let named = rows.into_iter().map(|row| Adult {
                        id: row.id,
                        name: row.name,
                    });
                    named.collect()
                };
                let reply = AdminReply::AdultsWhoWait(AdultsWhoWait {
                    waiting: named(waiting),
                    adults: named(adults),
                });
                Ok((reply, None))
            }
            AdminRequest::RefuseAdult { by, member } => {
                let passphrase = secret.ok_or(AdminRefused::NoSecret)?;
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                let access = &self.names.access;
                let refused = access.refuse_at_host(by, member, passphrase, owed.clone());
                let are_keys_gone = refused.await?;
                Ok((AdminReply::AdultRefused { are_keys_gone }, Some(owed)))
            }
            AdminRequest::AddedMemberSignOut { member } => {
                self.names.access.sign_added_member_out(member).await?;
                Ok((AdminReply::AddedMemberSignedOut, None))
            }
            AdminRequest::AddedMemberSignedIn { member } => {
                if !self.names.access.is_added_member_signed_in(member).await? {
                    return Ok((AdminReply::SignedIn(false), None));
                }
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                let access = &self.names.access;
                access.added_member_is_checked(member, owed.clone()).await?;
                Ok((AdminReply::SignedIn(true), Some(owed)))
            }
            AdminRequest::Members => {
                let members = self.names.access.members_at_host().await?;
                Ok((AdminReply::Members(members), None))
            }
            AdminRequest::SuspendMember(asked) => {
                let passphrase = secret.ok_or(AdminRefused::NoSecret)?;
                let owed = self.trail.made(Event::CommandAbout {
                    about: asked.member,
                    by: asked.by,
                    is_theirs: true,
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                let access = &self.names.access;
                let suspended = access.suspend_member(asked, passphrase, owed.clone());
                suspended.await?;
                Ok((AdminReply::MemberSuspended, Some(owed)))
            }
            AdminRequest::FindMember { name } => {
                let mut found = self.names.access.members_named(&name).await?;
                let first = found.pop().ok_or(AdminRefused::NoSuchMember)?;
                let found = match &*found {
                    [] => first,
                    _ => return Err(AdminRefused::SeveralMembers),
                };
                let found = self.found(found).await?;
                Ok((AdminReply::MemberFound(found), None))
            }
            AdminRequest::Unlock { member, minutes } => {
                let typed = secret.ok_or(AdminRefused::NoSecret)?;
                let access = &self.names.access;
                let until = access.unlock_at_host(member, typed, minutes).await?;
                // The window is stored with an entry of the member. This one says that it was done at the host.
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                });
                let owed = owed.map_err(|_| AdminRefused::DoneUnrecorded)?;
                let kept = core_db.owe(owed.clone()).await;
                kept.map_err(|_| AdminRefused::DoneUnrecorded)?;
                Ok((AdminReply::Unlocked { until }, Some(owed)))
            }
            AdminRequest::BeginPairing { member } => {
                let typed = secret.ok_or(AdminRefused::NoSecret)?;
                if self.names.access.device_to_check().await?.is_some() {
                    return Err(AdminRefused::DeviceUnchecked);
                }
                let begun = self.names.access.begin_pairing(member, typed).await;
                let pending = begun.map_err(|why| match why {
                    // Whatever ended the ways in of the member, no code waits.
                    NotUnlocked::Other(ApiError::LockedMeanwhile) => AdminRefused::NoPairing,
                    why => why.into(),
                })?;
                Ok((AdminReply::PairingBegun(pending), None))
            }
            // This and the end of it name no pairing. That is safe while one command at a time asks for them: the CLI holds
            // the lock of the commands of the setup. Another way in has to name the pairing it means.
            AdminRequest::ConfirmPairing { number } => {
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                let confirmed = self.names.access.confirm_pairing(number, owed.clone());
                Ok((AdminReply::DevicePaired(confirmed.await?), Some(owed)))
            }
            AdminRequest::EndPairing => {
                self.names.access.end_pairing();
                Ok((AdminReply::PairingEnded, None))
            }
            AdminRequest::BeginReenrollment { member } => {
                let typed = secret.ok_or(AdminRefused::NoSecret)?;
                // What is under way may be the one before, whose browser came back and was not checked.
                if self.names.access.device_to_check().await?.is_some() {
                    return Err(AdminRefused::DeviceUnchecked);
                }
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                let access = &self.names.access;
                let begun = access.begin_reenrollment(member, typed, owed.clone());
                Ok((AdminReply::ReenrollmentBegun(begun.await?), Some(owed)))
            }
            AdminRequest::Reenrollment => {
                let stands = self.names.access.reenrollment_stands();
                Ok((AdminReply::Reenrollment(stands), None))
            }
            AdminRequest::EndReenrollment => {
                self.names.access.end_reenrollment();
                Ok((AdminReply::ReenrollmentEnded, None))
            }
            AdminRequest::DeviceToCheck => {
                let member = self.names.access.device_to_check().await?;
                let member = match member {
                    Some(member) => Some(self.found(member).await?),
                    None => None,
                };
                Ok((AdminReply::DeviceToCheck { member }, None))
            }
            AdminRequest::PairedSignOut { member } => {
                match self.names.access.sign_paired_out(member).await? {
                    true => Ok((AdminReply::PairedSignedOut, None)),
                    false => Err(AdminRefused::NothingToCheck),
                }
            }
            AdminRequest::PairedSignedIn { member } => {
                let paired = self.names.access.is_paired_signed_in(member).await?;
                let (device, is_signed_in) = paired.ok_or(AdminRefused::NothingToCheck)?;
                if !is_signed_in {
                    return Ok((AdminReply::SignedIn(false), None));
                }
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                let checked = self.names.access.paired_is_checked(device, owed.clone());
                match checked.await? {
                    true => Ok((AdminReply::SignedIn(true), Some(owed))),
                    false => Err(AdminRefused::NothingToCheck),
                }
            }
            AdminRequest::RemovePaired { member } => {
                match self.names.access.remove_paired(member).await? {
                    true => Ok((AdminReply::PairedRemoved, None)),
                    false => Err(AdminRefused::NothingToCheck),
                }
            }
            AdminRequest::ClockState => {
                let state = core_db.clock_state().await?;
                let last_doubt = state.last_doubt;
                let reply = AdminReply::ClockState(ClockState {
                    now: state.now,
                    suspension: state.suspension.map(|row| Suspension {
                        id: row.id.as_i64(),
                        cause: row.cause,
                        since: row.suspended_at,
                        before: row.moved.before,
                        after: row.moved.after,
                        is_measured: row.moved.is_measured,
                        last_doubt,
                    }),
                    delays: pending(&state.deadlines),
                });
                Ok((reply, None))
            }
            AdminRequest::ClockAcknowledge {
                suspension,
                last_doubt,
            } => {
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                let id = SuspensionId::from_i64(suspension);
                let by = Acknowledger::InstanceAdmin;
                let deadlines = core_db
                    .acknowledge_suspension(id, last_doubt, by, owed.clone())
                    .await?;
                let reply = AdminReply::ClockAcknowledged {
                    delays: deadlines.as_deref().map(pending),
                };
                Ok((reply, Some(owed)))
            }
            AdminRequest::AuditChecked { finding } => {
                let outcome = watch::outcome_of(finding.as_ref());
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome,
                })?;
                let found = finding.as_ref().and_then(watch::result_of);
                core_db.note_audit_check(found, owed.clone()).await?;
                Ok((AdminReply::AuditCheckKept, Some(owed)))
            }
            AdminRequest::AuditLossState => {
                let rows = core_db.show_audit_losses().await?.into_iter();
                let losses = rows.map(|row| AuditLoss {
                    mark: row.mark,
                    is_replaced: row.is_replaced,
                    entries_before: row.entries_before,
                    entries_now: row.entries_now,
                    times: u64::from(row.times),
                    first_seen_at: row.first_seen_at,
                    last_seen_at: row.last_seen_at,
                });
                let losses = losses.collect();
                let not_as_sent = core_db.audit_standing().await?.not_as_sent.map(told);
                let reply = AdminReply::AuditLossState {
                    losses,
                    not_as_sent,
                };
                Ok((reply, None))
            }
            AdminRequest::AuditLossAcknowledge { marks } => {
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                let is_lost_again = core_db
                    .acknowledge_audit_losses(marks, owed.clone())
                    .await?;
                let reply = AdminReply::AuditLossAcknowledged { is_lost_again };
                Ok((reply, Some(owed)))
            }
            AdminRequest::AuditSinkDiffers { log, sequence } => {
                let differs = ErrorCode::from_static("audit.sink_differs");
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Failed(differs),
                })?;
                // Unlike a note, a record is typed by nobody: a difference is how the log stands.
                let kept = core_db.note_audit_difference(log, sequence, owed.clone());
                kept.await?;
                Ok((AdminReply::AuditCheckKept, Some(owed)))
            }
            AdminRequest::AuditSinkHolds { end, first, last } => {
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                let kept = core_db.note_audit_as_sent(end, (first, last), owed.clone());
                let waits = kept.await?.map(told);
                Ok((AdminReply::AuditSinkHeld { waits }, Some(owed)))
            }
            AdminRequest::AuditSinkAcknowledge { difference } => {
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                let shown = AuditDifferenceRow {
                    found_at: difference.found_at,
                    log: difference.log,
                    sequence: difference.sequence,
                };
                let done = core_db.acknowledge_audit_difference(shown, owed.clone());
                done.await?;
                Ok((AdminReply::AuditSinkAcknowledged, Some(owed)))
            }
            AdminRequest::Listen {
                exposure,
                is_acknowledged,
            } => {
                let is_public = exposure.public().next().is_some();
                if is_public && !is_acknowledged {
                    return Err(AdminRefused::PublicAddress);
                }
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                let has_overlay = exposure.overlay.is_some();
                if is_public || has_overlay {
                    let changing = move |at| AdultsAlert::ExposureChanging {
                        is_public,
                        has_overlay,
                        at,
                    };
                    core_db.tell_adults(changing, owed.clone()).await?;
                } else {
                    // Of this one the adults are told once it holds, and never that it is private before it is.
                    core_db.owe(owed.clone()).await?;
                }
                Ok((AdminReply::MayListen, Some(owed)))
            }
            AdminRequest::ListenEnded { end, listening } => {
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: outcome::of_exposure(end, listening),
                })?;
                if end == ListenEnd::Refused {
                    core_db.owe(owed.clone()).await?;
                } else {
                    let changed = move |at| match listening {
                        Some(Listening {
                            is_public,
                            has_overlay,
                        }) => AdultsAlert::ExposureChanged {
                            is_as_asked: end == ListenEnd::Held,
                            is_public,
                            has_overlay,
                            at,
                        },
                        None => AdultsAlert::ExposureUnknown { at },
                    };
                    core_db.tell_adults(changed, owed.clone()).await?;
                }
                Ok((AdminReply::ListenEndKept, Some(owed)))
            }
            AdminRequest::SwapAcknowledged { .. } => {
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Done,
                })?;
                core_db.owe(owed.clone()).await?;
                Ok((AdminReply::SwapAcknowledgementKept, Some(owed)))
            }
            AdminRequest::OpenSinkRecords { records, .. } => {
                let seal = core_db.sink_seal();
                let opened = (0..).zip(&records).filter_map(|(number, record)| {
                    let note = seal.open(&record.0)?;
                    Some(OpenedSinkRecord { number, note })
                });
                let opened = opened.collect();
                let sink = core_db.audit_sink().await?;
                let last_taken = sink.and_then(|sink| sink.taken).map(|(record, _)| record);
                let reply = AdminReply::SinkRecordsOpened {
                    opened,
                    last_taken,
                    now: core_db.now().await?,
                };
                Ok((reply, None))
            }
        }
    }
}

/// What root is told of the admin recovery code they typed. A token has its entry `owed` in `core.db`.
fn answered(redeemed: Redeemed, owed: OwedEntry) -> Answered {
    match redeemed {
        Redeemed::Token(token) => (AdminReply::AdminToken(token), Some(owed)),
        Redeemed::Refused(wrong) => (AdminReply::AdminCodeRefused(wrong), None),
    }
}

impl AdminService {
    /// What root is told of a member.
    async fn found(&self, member: Named) -> Result<FoundMember, AdminRefused> {
        Ok(FoundMember {
            id: member.id,
            name: member.name,
            unlocked_until: member.unlocked_until,
            proposed_minutes: self.names.access.proposed_minutes().await?,
        })
    }

    /// Answers `request` in a task of its own.
    async fn to_its_end(
        &self,
        request: AdminRequest,
        secret: Option<SecretText>,
    ) -> Result<AdminReply, ClientError> {
        let (service, running) = (self.clone(), self.trail.begin());
        let answering = tokio::spawn(async move {
            let _running = running;
            service.answer_to(request, secret).await
        });
        // It ends otherwise only with the runtime, or by a panic, which aborts (D131).
        let answer = answering.await.unwrap_or(Err(AdminRefused::CoreDbFailed));
        answer.map_err(|refused| refused.to_client_error())
    }
}

/// What the entry of `request` says, and whether the command is of the emergency set. A secret that comes with
/// a command is no part of its request.
fn audited(request: &AdminRequest) -> Option<(Audited, Standing)> {
    use Standing::{Emergency, Ordinary};
    let (action, tier, standing) = match request {
        AdminRequest::Status | AdminRequest::Health { .. } => {
            ("instance.status", Tier::Read, Ordinary)
        }
        AdminRequest::BootstrapToken => ("bootstrap.token", Tier::HumanOnly, Ordinary),
        AdminRequest::BootstrapRestart => ("bootstrap.restart", Tier::HumanOnly, Ordinary),
        AdminRequest::FinishBegin => ("bootstrap.finish", Tier::HumanOnly, Ordinary),
        AdminRequest::FinishNumber { .. } => ("administrator.code", Tier::HumanOnly, Ordinary),
        AdminRequest::FinishPassOver => {
            ("administrator.pass_over_check", Tier::HumanOnly, Ordinary)
        }
        AdminRequest::FinishRefused => ("administrator.check_refused", Tier::HumanOnly, Ordinary),
        AdminRequest::FinishSignedIn => ("administrator.signed_in", Tier::HumanOnly, Ordinary),
        AdminRequest::FinishWithoutSignIn => {
            ("administrator.pass_over_sign_in", Tier::HumanOnly, Ordinary)
        }
        AdminRequest::FinishCopied { .. } => ("administrator.code_kept", Tier::HumanOnly, Ordinary),
        AdminRequest::Recover => ("administrator.recover", Tier::HumanOnly, Ordinary),
        // As in a browser, a member unlocks while the audit writer is away (architecture.md, section 17).
        AdminRequest::FindMember { .. } => ("member.find", Tier::Read, Emergency),
        AdminRequest::Unlock { .. } => ("member.unlock_at_host", Tier::HumanOnly, Emergency),
        AdminRequest::MayEnrollFirst => ("member.may_enroll_first", Tier::Read, Ordinary),
        AdminRequest::EnrollFirst(_) => ("member.enroll_first", Tier::HumanOnly, Ordinary),
        AdminRequest::FirstMemberSignOut => ("member.sign_first_out", Tier::HumanOnly, Ordinary),
        AdminRequest::FirstMemberSignedIn => ("member.first_signed_in", Tier::HumanOnly, Ordinary),
        AdminRequest::BeginPairing { .. } => ("device.pair", Tier::HumanOnly, Ordinary),
        AdminRequest::ConfirmPairing { .. } => {
            ("device.confirm_pairing", Tier::HumanOnly, Ordinary)
        }
        AdminRequest::EndPairing => ("device.end_pairing", Tier::HumanOnly, Ordinary),
        AdminRequest::BeginReenrollment { .. } => {
            ("member.begin_reenrollment", Tier::HumanOnly, Ordinary)
        }
        AdminRequest::Reenrollment => ("member.reenrollment", Tier::Read, Ordinary),
        AdminRequest::EndReenrollment => ("member.end_reenrollment", Tier::HumanOnly, Ordinary),
        AdminRequest::DeviceToCheck => ("device.to_check", Tier::Read, Ordinary),
        AdminRequest::PairedSignOut { .. } => ("device.sign_paired_out", Tier::HumanOnly, Ordinary),
        AdminRequest::PairedSignedIn { .. } => {
            ("device.paired_signed_in", Tier::HumanOnly, Ordinary)
        }
        // The removal of a device is of the set of section 17.
        AdminRequest::RemovePaired { .. } => ("device.remove_paired", Tier::HumanOnly, Emergency),
        AdminRequest::MayAddAdult => ("member.may_add_adult", Tier::Read, Ordinary),
        AdminRequest::AddAdult { .. } => ("member.add_adult", Tier::HumanOnly, Ordinary),
        AdminRequest::CancelAddition => ("member.cancel_addition", Tier::HumanOnly, Ordinary),
        AdminRequest::MayRefuseAdult => ("member.may_refuse_adult", Tier::Read, Ordinary),
        AdminRequest::RefuseAdult { .. } => ("member.refuse_adult", Tier::HumanOnly, Ordinary),
        AdminRequest::AddedMemberSignOut { .. } => {
            ("member.sign_added_out", Tier::HumanOnly, Ordinary)
        }
        AdminRequest::AddedMemberSignedIn { .. } => {
            ("member.added_signed_in", Tier::HumanOnly, Ordinary)
        }
        AdminRequest::Members => ("member.list", Tier::Read, Ordinary),
        // The set of section 17 is closed, and does not name it (D208).
        AdminRequest::SuspendMember(_) => ("member.suspend", Tier::HumanOnly, Ordinary),
        AdminRequest::KillSwitch => ("kill_switch.trigger", Tier::HumanOnly, Emergency),
        AdminRequest::ClockState => ("clock.state", Tier::Read, Ordinary),
        AdminRequest::ClockAcknowledge { .. } => ("clock.acknowledge", Tier::HumanOnly, Ordinary),
        AdminRequest::AuditChecked { .. } => ("audit.verify", Tier::Read, Ordinary),
        AdminRequest::AuditLossState => ("audit.loss", Tier::Read, Ordinary),
        AdminRequest::AuditLossAcknowledge { .. } | AdminRequest::AuditSinkAcknowledge { .. } => {
            ("audit.acknowledge", Tier::HumanOnly, Ordinary)
        }
        AdminRequest::Listen { .. } | AdminRequest::ListenEnded { .. } => {
            ("instance.listen", Tier::HumanOnly, Ordinary)
        }
        AdminRequest::SwapAcknowledged { .. } => {
            ("host.acknowledge_swap", Tier::HumanOnly, Ordinary)
        }
        AdminRequest::OpenSinkRecords { .. } => ("audit.open_sink_records", Tier::Read, Ordinary),
        AdminRequest::EventReplay { .. } => ("events.replay", Tier::HumanOnly, Ordinary),
        AdminRequest::AuditSinkDiffers { .. } | AdminRequest::AuditSinkHolds { .. } => {
            ("audit.compare_sink", Tier::Read, Ordinary)
        }
    };
    let action = ActionName::from_static(action);
    let audited = match request {
        AdminRequest::FinishCopied { .. } => Audited::new(action, tier, &AdminRequest::FinishBegin),
        AdminRequest::SwapAcknowledged { accepted } => {
            Audited::new(action, tier, request).map(|audited| audited.with_accepted_swap(*accepted))
        }
        // Whoever reads the log could try names against the hash, and what was typed may be a passphrase by mistake.
        AdminRequest::FindMember { .. } => Audited::new(action, tier, &AdminRequest::Status),
        // Nor whose name was typed, which the hash of a guess would show.
        AdminRequest::EnrollFirst(_) => Audited::new(action, tier, &AdminRequest::MayEnrollFirst),
        // Whose passphrase it was to be, and no name.
        AdminRequest::AddAdult { by, .. } => Audited::new(action, tier, by),
        _ => Audited::new(action, tier, request),
    };
    let mut audited = audited.ok()?;
    if let AdminRequest::EventReplay { dead_letter } = request {
        audited = audited.naming(*dead_letter);
    }
    Some((audited, standing))
}

fn told(difference: AuditDifferenceRow) -> SinkDifference {
    SinkDifference {
        log: difference.log,
        sequence: difference.sequence,
        found_at: difference.found_at,
    }
}

/// The security delays among `deadlines` that are not over.
fn pending(deadlines: &[Deadline]) -> Vec<PendingDelay> {
    deadlines
        .iter()
        .filter(|deadline| deadline.kind.is_security_delay() && !deadline.is_over)
        .map(|deadline| PendingDelay {
            kind: deadline.kind,
            ends_at: deadline.ends_at,
        })
        .collect()
}

impl Service for AdminService {
    type Request = AdminRequest;
    type Reply = AdminReply;
    const PROTOCOL: &'static str = ADMIN_PROTOCOL;
    const VERSIONS: &'static [ProtocolVersion] = &[FIRST_VERSION];
    const KIND: SocketKind = SocketKind::Control;

    async fn handle(
        &self,
        _: &Arc<Connection>,
        request: Request<AdminRequest>,
    ) -> Result<AdminReply, ClientError> {
        self.to_its_end(request.body, None).await
    }

    async fn handle_with_secret(
        &self,
        _: &Arc<Connection>,
        request: Request<AdminRequest>,
        secret: SecretText,
    ) -> Result<AdminReply, ClientError> {
        self.to_its_end(request.body, Some(secret)).await
    }
}

/// Every refusal, for the test that the CLI has words for each.
#[cfg(test)]
pub(super) const ALL_REFUSED: [AdminRefused; 67] = [
    AdminRefused::KillSwitchNotKept,
    AdminRefused::NoMember,
    AdminRefused::AddedUnchecked,
    AdminRefused::AdditionUnderWay,
    AdminRefused::NoAddition,
    AdminRefused::NotAMember,
    AdminRefused::NotAdmitted,
    AdminRefused::NameTaken,
    AdminRefused::AdultLocked,
    AdminRefused::DeviceUnchecked,
    AdminRefused::NothingToCheck,
    AdminRefused::NoPairing,
    AdminRefused::NoBrowser,
    AdminRefused::OtherPairingNumber,
    AdminRefused::PairingNumbersUsed,
    AdminRefused::SeveralMembers,
    AdminRefused::NoSuchMember,
    AdminRefused::WrongPassphrase,
    AdminRefused::PassphraseTooSoon,
    AdminRefused::UnlockInFlight,
    AdminRefused::UnlockBusy,
    AdminRefused::LockedMeanwhile,
    AdminRefused::WindowRefused,
    AdminRefused::KeysRefused,
    AdminRefused::NoAdministrator,
    AdminRefused::NeverHadCode,
    AdminRefused::CodeMistyped,
    AdminRefused::NoSecret,
    AdminRefused::HasAdminCode,
    AdminRefused::FinishNotBegun,
    AdminRefused::OtherNumber,
    AdminRefused::CheckRefused,
    AdminRefused::SomebodySignedIn,
    AdminRefused::CodeNotCopied,
    AdminRefused::NoAdminCode,
    AdminRefused::CoreDbNotOpen,
    AdminRefused::Busy,
    AdminRefused::CoreDbFailed,
    AdminRefused::NotSuspended,
    AdminRefused::DoubtedAgain,
    AdminRefused::NothingLost,
    AdminRefused::LostAgain,
    AdminRefused::SetupDone,
    AdminRefused::NoToken,
    AdminRefused::DeadLetterUnknown,
    AdminRefused::DeadLetterLocked,
    AdminRefused::DeadLetterNotLookedAt,
    AdminRefused::AlreadyReplayed,
    AdminRefused::NoConsumer,
    AdminRefused::ConsumerNotReady,
    AdminRefused::EventMalformed,
    AdminRefused::ReplayFailed,
    AdminRefused::ReplayNotNoted,
    AdminRefused::ReplayUnknown,
    AdminRefused::PublicAddress,
    AdminRefused::HasMember,
    AdminRefused::FirstUnchecked,
    AdminRefused::SetupOpen,
    AdminRefused::OtherHousehold,
    AdminRefused::NameRefused,
    AdminRefused::NoFirstMember,
    AdminRefused::AdministratorsOwnWay,
    AdminRefused::MemberSuspended,
    AdminRefused::LastAdult,
    AdminRefused::NotRecorded,
    AdminRefused::DoneUnrecorded,
    AdminRefused::DoneConflict,
];

#[cfg(test)]
mod tests;
