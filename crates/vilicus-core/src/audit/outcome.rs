//! The outcome an entry states, from the closed errors of the Core: a code for each, never their text,
//! which may name what a client sent. The compiler refuses an error that has no code here.

use vilicus_module_api::WriteError;
use vilicus_proto::audit::AuditOutcome;
use vilicus_proto::egress::EgressRefusalReason;
use vilicus_proto::exposure::{ListenEnd, Listening};
use vilicus_types::{ClientFacingError, ErrorCode};

use crate::alert::Intruder;
use crate::availability::Fault;
use crate::boundary::HandlerError;
use crate::keys::KeyError;
use crate::member_keys::MemberKeyRefused;
use crate::record::RecordError;
use crate::recovery::RecoveryRefused;
use crate::sockets::admin::AdminRefused;
use crate::unlock::UnlockRefused;

pub(crate) const fn refused(code: &'static str) -> AuditOutcome {
    AuditOutcome::Refused(ErrorCode::from_static(code))
}

pub(crate) const fn failed(code: &'static str) -> AuditOutcome {
    AuditOutcome::Failed(ErrorCode::from_static(code))
}

/// Of a delivery whose event does not decode.
pub(crate) const MALFORMED_EVENT: AuditOutcome = failed("event.malformed");

/// Of a notification that waits for the next one.
pub(crate) const NOTIFICATION_CAP: AuditOutcome = refused("notification.cap");

/// Of a connection that the egress proxy did not open.
pub(crate) fn of_egress(reason: EgressRefusalReason) -> AuditOutcome {
    refused(match reason {
        EgressRefusalReason::NotAllowed => "egress.not_allowed",
        EgressRefusalReason::Address => "egress.address_refused",
    })
}

/// Of a command of the CLI that gave no result.
pub(crate) fn of_command(error: AdminRefused) -> AuditOutcome {
    match error {
        AdminRefused::CoreDbFailed
        | AdminRefused::NoAdminCode
        | AdminRefused::KillSwitchNotKept
        | AdminRefused::EventMalformed
        | AdminRefused::ReplayFailed
        | AdminRefused::ReplayNotNoted => AuditOutcome::Failed(error.code()),
        AdminRefused::ReplayUnknown => AuditOutcome::Unknown,
        AdminRefused::CoreDbNotOpen
        | AdminRefused::Busy
        | AdminRefused::NotSuspended
        | AdminRefused::DoubtedAgain
        | AdminRefused::NotRecorded
        | AdminRefused::DoneUnrecorded
        | AdminRefused::NothingLost
        | AdminRefused::LostAgain
        | AdminRefused::SetupDone
        | AdminRefused::NoToken
        | AdminRefused::NoAdministrator
        | AdminRefused::HasAdminCode
        | AdminRefused::NeverHadCode
        | AdminRefused::CodeMistyped
        | AdminRefused::NoSecret
        | AdminRefused::NoSuchMember
        | AdminRefused::SeveralMembers
        | AdminRefused::WrongPassphrase
        | AdminRefused::PassphraseTooSoon
        | AdminRefused::UnlockInFlight
        | AdminRefused::UnlockBusy
        | AdminRefused::NoPairing
        | AdminRefused::NoBrowser
        | AdminRefused::OtherPairingNumber
        | AdminRefused::PairingNumbersUsed
        | AdminRefused::DeviceUnchecked
        | AdminRefused::NothingToCheck
        | AdminRefused::LockedMeanwhile
        | AdminRefused::WindowRefused
        | AdminRefused::KeysRefused
        | AdminRefused::FinishNotBegun
        | AdminRefused::OtherNumber
        | AdminRefused::CheckRefused
        | AdminRefused::SomebodySignedIn
        | AdminRefused::CodeNotCopied
        | AdminRefused::DeadLetterUnknown
        | AdminRefused::DeadLetterLocked
        | AdminRefused::DeadLetterNotLookedAt
        | AdminRefused::AlreadyReplayed
        | AdminRefused::NoConsumer
        | AdminRefused::ConsumerNotReady
        | AdminRefused::PublicAddress
        | AdminRefused::HasMember
        | AdminRefused::FirstUnchecked
        | AdminRefused::SetupOpen
        | AdminRefused::OtherHousehold
        | AdminRefused::NameRefused
        | AdminRefused::NoFirstMember
        | AdminRefused::NoMember
        | AdminRefused::AddedUnchecked
        | AdminRefused::AdditionUnderWay
        | AdminRefused::NoAddition
        | AdminRefused::NotAMember
        | AdminRefused::NotAdmitted
        | AdminRefused::NameTaken
        | AdminRefused::AdultLocked
        | AdminRefused::AdministratorsOwnWay
        | AdminRefused::MemberSuspended
        | AdminRefused::LastAdult
        | AdminRefused::DoneConflict => AuditOutcome::Refused(error.code()),
    }
}

/// Of the end of a change of where the Gateway listens. One that nobody could look at is in doubt, whatever the CLI makes
/// of it.
pub(crate) const fn of_exposure(end: ListenEnd, listening: Option<Listening>) -> AuditOutcome {
    match (end, listening) {
        (ListenEnd::Refused, _) => refused("exposure.refused_on_host"),
        (ListenEnd::Held, Some(_)) => AuditOutcome::Done,
        (ListenEnd::PutBack, Some(_)) => failed("exposure.put_back"),
        (ListenEnd::InDoubt, _) | (_, None) => failed("exposure.in_doubt"),
    }
}

/// Of a connection to a socket of the Core.
pub(crate) fn of_intruder(intruder: Intruder) -> AuditOutcome {
    refused(match intruder {
        Intruder::OtherUnit => "socket.other_unit",
        Intruder::OtherUnitDeclared => "socket.other_unit_declared",
        Intruder::NotRoot => "socket.not_root",
    })
}

/// Of a call that did not commit.
pub(crate) fn of_call(error: &HandlerError) -> AuditOutcome {
    match error {
        HandlerError::Unavailable(unavailable) => AuditOutcome::Refused(unavailable.code()),
        HandlerError::WrongFile => failed("call.wrong_file"),
        HandlerError::UnregisteredModule(_) => failed("call.unregistered_module"),
        HandlerError::UnknownHandler => refused("call.unknown_handler"),
        HandlerError::Refused(error) => of_record(error),
        HandlerError::Faulted { fault, .. } => failed(match fault {
            Fault::Panicked => "module.panicked",
            Fault::TimeBudget => "module.time_budget",
        }),
    }
}

fn of_record(error: &RecordError) -> AuditOutcome {
    refused(match error {
        RecordError::UnknownTable { .. } => "record.unknown_table",
        RecordError::UnknownColumn { .. } => "record.unknown_column",
        RecordError::DuplicateColumn { .. } => "record.duplicate_column",
        RecordError::MissingColumn { .. } => "record.missing_column",
        RecordError::IdChanged { .. } => "record.id_changed",
        RecordError::EmptyUpdate { .. } => "record.empty_update",
        RecordError::Invalid { .. } => "record.invalid",
        RecordError::InvalidEnvelope { .. } => "record.invalid_envelope",
        RecordError::UnconfirmedLabel { .. } => "record.unconfirmed_label",
        RecordError::UnknownVocabulary { .. } => "record.unknown_vocabulary",
        RecordError::InvalidLabel { .. } => "record.invalid_label",
        RecordError::RecordNotFound { .. } => "record.not_found",
        RecordError::StaleRevision { .. } => "record.stale_revision",
        RecordError::MissingInputs { .. } => "record.missing_inputs",
        RecordError::TooManyInputs { .. } => "record.too_many_inputs",
        RecordError::UnknownInput { .. } => "record.unknown_input",
        RecordError::UndeclaredDataType { .. } => "record.undeclared_data_type",
        RecordError::DataTypesBelowInputs { .. } => "record.data_types_below_inputs",
        RecordError::InconsistentCall => "call.inconsistent",
        RecordError::InvalidEffect => "record.invalid_effect",
        RecordError::EffectConflict => "record.effect_conflict",
        RecordError::CallIdReused => "call.id_reused",
        RecordError::TaskOver => "call.task_over",
        RecordError::NeedsApproval => "approval.needed",
        RecordError::UnknownTopic => "event.unknown_topic",
        RecordError::ForeignTopic => "event.foreign_topic",
        RecordError::UnchangedRecord => "record.unchanged",
        RecordError::PayloadTooLong => "event.payload_too_long",
        RecordError::InvalidLink => "record.invalid_link",
        RecordError::NotInConsumer => "event.not_in_consumer",
        RecordError::NotRead => "record.not_read",
        RecordError::UnknownQuery => "query.unknown",
        RecordError::QueryNotAllowed { .. } => "query.not_allowed",
        RecordError::Unavailable(unavailable) => return AuditOutcome::Refused(unavailable.code()),
        RecordError::Aborted(WriteError::NotDeclared) => "tool.not_declared",
        RecordError::Aborted(_) => "module.aborted",
        RecordError::InvalidJournal => return failed("storage.invalid_journal"),
        RecordError::InvalidEvent => return failed("storage.invalid_event"),
        RecordError::NoAuditEntry => return failed("audit.not_made"),
        RecordError::Storage(_) => return failed("storage.failed"),
    })
}

/// Of an unlock.
pub(crate) fn of_unlock<T>(unlock: &Result<T, UnlockRefused>) -> AuditOutcome {
    let Err(error) = unlock else {
        return AuditOutcome::Done;
    };
    refused(match error {
        UnlockRefused::NoFirstFactor => "unlock.no_first_factor",
        UnlockRefused::FirstFactorOfAnotherMember => "unlock.first_factor_of_another_member",
        UnlockRefused::InFlight => "unlock.in_flight",
        UnlockRefused::Backoff => "unlock.backoff",
        UnlockRefused::PassphraseTooLong
        | UnlockRefused::PassphraseCombiningRun
        | UnlockRefused::PassphraseCharacter => "unlock.passphrase_unusable",
        UnlockRefused::NoPassphraseWrapper => "unlock.no_passphrase_wrapper",
        UnlockRefused::NotAPassphraseWrapper => "unlock.not_a_passphrase_wrapper",
        UnlockRefused::Cost(_) => "unlock.cost",
        UnlockRefused::Busy => "unlock.busy",
        UnlockRefused::WrongPassphrase => "unlock.wrong_passphrase",
        UnlockRefused::Crypto(_) => return failed("unlock.crypto"),
        UnlockRefused::Keys(error) => return of_keys(error),
    })
}

/// Of a household key that a member did not receive at their unlock.
pub(crate) fn of_household_key(refused: &MemberKeyRefused) -> AuditOutcome {
    match refused {
        MemberKeyRefused::Tampering { .. }
        | MemberKeyRefused::NoHouseholdAccess
        | MemberKeyRefused::HouseholdKeyNotWrapped => failed("household_key.refused"),
        _ => failed("household_key.failed"),
    }
}

/// Of the use of a recovery secret.
pub(crate) fn of_recovery<T>(recovery: &Result<T, RecoveryRefused>) -> AuditOutcome {
    let Err(error) = recovery else {
        return AuditOutcome::Done;
    };
    refused(match error {
        RecoveryRefused::NoRecoveryWrapper => "recovery.no_wrapper",
        RecoveryRefused::NotARecoveryWrapper => "recovery.not_a_recovery_wrapper",
        RecoveryRefused::Cost(_) => "recovery.cost",
        RecoveryRefused::InFlight => "recovery.in_flight",
        RecoveryRefused::StaleDek => "recovery.stale_key",
        RecoveryRefused::Busy => "recovery.busy",
        RecoveryRefused::WrongSecret => "recovery.wrong_secret",
        RecoveryRefused::Crypto(_) => return failed("recovery.crypto"),
        RecoveryRefused::Keys(error) => return of_keys(error),
    })
}

/// `wrappers.db` refused; whether it shows tampering is told to every adult.
fn of_keys(error: &KeyError) -> AuditOutcome {
    if error.alert().is_some() {
        failed("wrappers.refused")
    } else {
        failed("wrappers.failed")
    }
}
