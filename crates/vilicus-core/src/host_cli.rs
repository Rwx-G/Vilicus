//! What the host's CLI (`vilicus <noun> <verb>`) takes of this crate, and all it takes (PRD FR-3; Story
//! 5.6): a way to ask its operator, a way to ask the running Core and the audit writer (Story 6.4), and the
//! messages in between.
//!
//! The CLI is a process of its own, run by root. It opens no file of the instance, holds no key and
//! derives none: what it is asked goes to the Core over the administration socket, a passphrase included,
//! and the Core decides (AD-8). The chain of the audit log is the audit writer's to check, which has its key.

pub use vilicus_crypto::{KeyMemoryError, PromptError, SecretText, Terminal, harden_process};
pub use vilicus_proto::admin::{
    AdminReply, AdminRequest, AdminToken, AdminTokenState, AdminTokenStatus, AdministratorStatus,
    Adult, AdultsWhoAdd, AdultsWhoWait, AuditLoss, ClockState, Fingerprint, FoundMember,
    HostEnrollment, HostMember, MemberToSuspend, OpenStep, OpenedSinkRecord, PairedCounts,
    PasskeyStatus, PendingDelay, PendingPairing, PendingSetup, SetupPage, SetupStatus,
    SinkDifference, Suspension, TokenStatus, WrongCodes,
};
pub use vilicus_proto::audit::{
    AUDIT_HASH_LEN, AUDIT_SEQUENCE_MAX, AuditAdminReply, AuditAdminRequest, AuditCheckStep,
    AuditFinding, AuditHash, AuditPosition, AuditReceipt,
};
#[cfg(any(test, feature = "testing"))]
pub use vilicus_proto::audit_sink::SinkRecord;
pub use vilicus_proto::audit_sink::{
    SINK_BATCH_MAX, SINK_RECORD_EVERY, SINK_RECORD_MAX, SinkNote, is_sink_record,
};
pub use vilicus_proto::client::{
    CertificateFinding, NewMember, ReadyCertificate, RetypedGroups, ShownSecret,
};
pub use vilicus_proto::exposure::{Exposure, ListenEnd, Listening, OverlayAddress};
pub use vilicus_proto::gateway::{ListenerAddress, MAX_SETUP_ADDRESSES};
pub use vilicus_proto::health::{
    AdditionHealth, AdditionStage, CertificateHealth, ChainCheck, ChainResult, CoreDbState,
    CounterFinding, CounterFound, DeadLetterHealth, DeadLetters, EgressHealth, EntryState,
    FileHealth, FirstMember, GatewayHealth, InstanceHealth, KeptHealth, LogEnd, MemberHealth,
    PartitionKind, SinkHealth, SuspendedDelays, Unreached, WrappersState,
};
pub use vilicus_proto::one_time_token::OneTimeToken;
pub use vilicus_proto::pairing::{PairingCode, PairingNumber};
pub use vilicus_proto::swap::AcceptedSwap;
pub use vilicus_proto::wire::ByteString;
#[cfg(any(test, feature = "testing"))]
pub use vilicus_proto::wire::{decode, encode};
pub use vilicus_types::{
    ActionName, AuditFlaw, AvailabilityState, ClientError, DeadlineKind, ErrorCode, Id,
    InstanceName, InterfaceName, Language, MessageKey, ModuleName, PAIRING_CODE_LIFETIME,
    PAIRING_NUMBER_WAIT, RetryClass, SuspensionCause, UNLOCK_WINDOW_MAX, UtcMillis,
    is_private_address, is_shared_address,
};

pub use crate::audit::watch::UNCHECKED;
pub use crate::bootstrap::TOKEN_COMMAND;
pub use crate::bootstrap::administrator::FINISH_COMMAND;
pub use crate::bootstrap::name::{RESTART_COMMAND, SWAP_ACCEPTED_FILE};
pub use crate::passkeys::access::adding::ADD_COMMAND;
pub use crate::passkeys::access::from_host::{ENROLL_FIRST_COMMAND, ENROLLMENT_PAGE, member_name};
pub use crate::passkeys::access::pairing::{PAIR_COMMAND, PAIRING_PAGE};
pub use crate::passkeys::access::recovery::{RECOVER_COMMAND, RECOVERY_PAGE};
pub use crate::passkeys::access::reenrolling::{REENROLL_COMMAND, REENROLLMENT_PAGE};
pub use crate::sockets::{AdminClient, AskError, ControlGroup, PeerUnit, Server, UnitCgroups};
pub use crate::unlock::characters::shown_at_terminal;
