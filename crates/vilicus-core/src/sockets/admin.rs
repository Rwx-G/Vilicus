//! What the administration socket serves: the commands of the host's CLI (PRD FR-3, spine AD-55).
//!
//! Whoever is served here is root on the host ([`Peer::Root`](super::Peer::Root)), and acts as the
//! instance admin. That is all the socket says of them: a command that acts for a member carries that
//! member's passphrase, which the Core verifies (AD-8).

use std::sync::Arc;

use vilicus_proto::SocketKind;
use vilicus_proto::admin::{AdminReply, AdminRequest, ClockState, PendingDelay, Suspension};
use vilicus_proto::message::{ADMIN_PROTOCOL, FIRST_VERSION, ProtocolVersion, Request};
use vilicus_storage::{Acknowledger, SuspensionId};
use vilicus_types::{ClientError, ClientFacingError, ErrorCode, MessageKey, RetryClass};

use super::connection::{Connection, Service};
use crate::core_db::{CoreDb, CoreDbError, Opening};
use crate::deadlines::Deadline;

/// Why a command was refused. Nothing changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AdminRefused {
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
}

impl From<CoreDbError> for AdminRefused {
    fn from(error: CoreDbError) -> Self {
        match error {
            CoreDbError::NotSuspended => Self::NotSuspended,
            CoreDbError::DoubtedAgain => Self::DoubtedAgain,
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
        })
    }

    fn message_key(&self) -> MessageKey {
        MessageKey::from_static(match self {
            Self::CoreDbNotOpen => "error.admin.core_db_not_open",
            Self::Busy => "error.admin.busy",
            Self::CoreDbFailed => "error.admin.core_db_failed",
            Self::NotSuspended => "error.admin.not_suspended",
            Self::DoubtedAgain => "error.admin.doubted_again",
        })
    }

    fn retry_class(&self) -> RetryClass {
        match self {
            Self::CoreDbNotOpen | Self::Busy | Self::CoreDbFailed => RetryClass::Retryable,
            Self::NotSuspended | Self::DoubtedAgain => RetryClass::NotRetryable,
        }
    }
}

/// The service of the administration socket.
pub(crate) struct AdminService {
    core_db: Arc<Opening>,
}

impl AdminService {
    /// The service over what `core_db` holds once it is open.
    pub(crate) fn new(core_db: Arc<Opening>) -> Self {
        Self { core_db }
    }

    async fn answer(&self, request: AdminRequest) -> Result<AdminReply, AdminRefused> {
        let core_db: &CoreDb = self.core_db.get().ok_or(AdminRefused::CoreDbNotOpen)?;
        match request {
            AdminRequest::ClockState => {
                let state = core_db.clock_state().await?;
                let last_doubt = state.last_doubt;
                Ok(AdminReply::ClockState(ClockState {
                    now: state.now,
                    suspension: state.suspension.map(|row| Suspension {
                        id: row.id.as_i64(),
                        cause: row.cause,
                        since: row.suspended_at,
                        last_doubt,
                    }),
                    delays: pending(&state.deadlines),
                }))
            }
            AdminRequest::ClockAcknowledge {
                suspension,
                last_doubt,
            } => {
                let id = SuspensionId::from_i64(suspension);
                let deadlines = core_db
                    .acknowledge_suspension(id, last_doubt, Acknowledger::InstanceAdmin)
                    .await?;
                Ok(AdminReply::ClockAcknowledged {
                    delays: deadlines.as_deref().map(pending),
                })
            }
        }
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
        self.answer(request.body)
            .await
            .map_err(|refused| refused.to_client_error())
    }
}

/// The service of the peer sockets a release gate has the Core open: the handshake and `Ping`, which every
/// socket has. The peers' own commands come with their stories.
#[cfg(feature = "testing")]
pub(crate) struct PeerGreeting;

#[cfg(feature = "testing")]
mod no_command {
    use vilicus_proto::Cbor;
    use vilicus_proto::message::RequestBody;
    use vilicus_proto::wire::{self, DecodeError, Wire};

    /// The commands of a socket that has none. No value of this type exists, so every request is
    /// refused as it is decoded.
    pub(crate) enum NoCommand {}

    impl Wire for NoCommand {
        fn to_cbor(&self) -> Cbor {
            match *self {}
        }

        fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
            const TYPE: &str = "NoCommand";
            Err(wire::variant(value, TYPE)?.unknown(TYPE))
        }
    }

    impl RequestBody for NoCommand {
        fn writes(&self) -> bool {
            match *self {}
        }
    }
}

#[cfg(feature = "testing")]
impl Service for PeerGreeting {
    type Request = no_command::NoCommand;
    type Reply = no_command::NoCommand;
    const PROTOCOL: &'static str = vilicus_proto::message::PEER_PROTOCOL;
    const VERSIONS: &'static [ProtocolVersion] = &[FIRST_VERSION];
    const KIND: SocketKind = SocketKind::Control;

    async fn handle(
        &self,
        _: &Arc<Connection>,
        request: Request<no_command::NoCommand>,
    ) -> Result<no_command::NoCommand, ClientError> {
        match request.body {}
    }
}

/// Every refusal, for the test that the CLI has words for each.
#[cfg(test)]
pub(super) const ALL_REFUSED: [AdminRefused; 5] = [
    AdminRefused::CoreDbNotOpen,
    AdminRefused::Busy,
    AdminRefused::CoreDbFailed,
    AdminRefused::NotSuspended,
    AdminRefused::DoubtedAgain,
];

#[cfg(test)]
mod tests;
