//! What the administration socket serves: the commands of the host's CLI (PRD FR-3, spine AD-55).
//!
//! Whoever is served here is root on the host ([`Peer::Root`](super::Peer::Root)), and acts as the
//! instance admin. That is all the socket says of them: a command that acts for a member carries that
//! member's passphrase, which the Core verifies (AD-8).
//!
//! Each request leaves one entry in the audit log, with the command and how it ended, refusals included
//! (AD-17). It runs in a task of its own, which goes on to its entry when the CLI leaves.

use std::sync::Arc;

use vilicus_proto::SocketKind;
use vilicus_proto::admin::{
    AdminReply, AdminRequest, AuditLoss, ClockState, OpenedSinkRecord, PendingDelay, PendingSetup,
    SetupStatus, Suspension,
};
use vilicus_proto::audit::{AuditError, AuditFinding, AuditOutcome};
use vilicus_proto::message::{ADMIN_PROTOCOL, FIRST_VERSION, ProtocolVersion, Request};
use vilicus_storage::{Acknowledger, AuditCheckResult, SuspensionId};
use vilicus_types::{
    ActionName, ClientError, ClientFacingError, ErrorCode, MessageKey, RetryClass, Tier,
};

use super::connection::{Connection, Service};
use crate::audit::{Audited, Event, Kept, OwedEntry, Standing, Trail, Unrecorded, outcome};
use crate::bootstrap::name::NameSetup;
use crate::bootstrap::{self, NoToken};
use crate::core_db::{CoreDb, CoreDbError, Opening};
use crate::deadlines::Deadline;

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
    /// The entry of the command could not be recorded now, and it did not run without it.
    NotRecorded,
    /// It was done, and its audit entry is not known to be recorded yet. `core.db` or the spool has it, and it
    /// is sent again.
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
            Self::NotRecorded => "admin.not_recorded",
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
            Self::NotRecorded => "error.admin.not_recorded",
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
            | Self::NotRecorded => RetryClass::Retryable,
            Self::NotSuspended
            | Self::DoubtedAgain
            | Self::NothingLost
            | Self::LostAgain
            | Self::SetupDone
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

    /// Answers `request` once its entry is recorded.
    pub(crate) async fn answer(&self, request: AdminRequest) -> Result<AdminReply, AdminRefused> {
        let (audited, standing) = audited(&request).ok_or(AdminRefused::NotRecorded)?;
        let goes_on = matches!(request, AdminRequest::OpenSinkRecords { goes_on: true, .. });
        let answered = self.run(request, &audited, standing).await;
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
            Ok((_, None)) => AuditOutcome::Done,
            Err(refused) => outcome::of_command(refused),
        };
        let audited = &audited;
        let event = Event::Command {
            audited,
            standing,
            outcome,
        };
        let recorded = self.trail.record(event).await;
        // A refusal is one whether or not its entry is recorded, which the log says.
        let (reply, _) = answered?;
        recorded?;
        Ok(reply)
    }

    async fn run(
        &self,
        request: AdminRequest,
        audited: &Audited,
        standing: Standing,
    ) -> Result<Answered, AdminRefused> {
        // First: without it there is no spool either, and the writer is not what the operator has to see to.
        let core_db: &CoreDb = self.core_db.get().ok_or(AdminRefused::CoreDbNotOpen)?;
        // What a check of the log found is kept whatever the log and the spool take: a broken chain is when it
        // matters. Its entry stays in `core.db` when the spool has no room for it.
        let is_result = matches!(
            request,
            AdminRequest::AuditChecked { .. } | AdminRequest::AuditSinkDiffers { .. }
        );
        if !is_result {
            self.trail.ready(audited.tier(), standing).await?;
        }
        match request {
            AdminRequest::Status => {
                self.look_at_the_bootstrap().await?;
                let status = self
                    .pending_setup()
                    .await?
                    .map_or(SetupStatus::Done, SetupStatus::Pending);
                Ok((AdminReply::Status(status), None))
            }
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
                let outcome = match &finding {
                    Some(AuditFinding::Whole { .. }) => AuditOutcome::Done,
                    Some(AuditFinding::NotAsNoted { .. }) => {
                        AuditOutcome::Failed(ErrorCode::from_static("audit.note_differs"))
                    }
                    Some(AuditFinding::Broken { flaw, .. })
                        if flaw.is_against_an_earlier_place() =>
                    {
                        AuditOutcome::Failed(ErrorCode::from_static("audit.chain_changed"))
                    }
                    Some(AuditFinding::Broken { .. }) => {
                        AuditOutcome::Failed(ErrorCode::from_static("audit.chain_broken"))
                    }
                    None => AuditOutcome::Failed(AuditError::NotChecked.code()),
                };
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome,
                })?;
                let found = match finding {
                    Some(AuditFinding::Whole { log, head }) => Some(AuditCheckResult::Whole {
                        log,
                        sequence: head.sequence,
                        hash: head.hash.0.to_vec(),
                    }),
                    Some(AuditFinding::Broken { sequence, flaw }) => {
                        Some(AuditCheckResult::Broken { sequence, flaw })
                    }
                    // A note may be mistyped, so it says nothing of how the chain stands.
                    Some(AuditFinding::NotAsNoted { .. }) | None => None,
                };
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
                Ok((AdminReply::AuditLossState { losses }, None))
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
            AdminRequest::AuditSinkDiffers { sequence } => {
                let differs = ErrorCode::from_static("audit.sink_differs");
                let owed = self.trail.made(Event::Command {
                    audited,
                    standing,
                    outcome: AuditOutcome::Failed(differs),
                })?;
                // Unlike a note, a record is typed by nobody: a difference is how the log stands.
                let found = AuditCheckResult::NotAsSent { sequence };
                core_db.note_audit_check(Some(found), owed.clone()).await?;
                Ok((AdminReply::AuditCheckKept, Some(owed)))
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
                Ok((AdminReply::SinkRecordsOpened { opened, last_taken }, None))
            }
        }
    }
}

/// What the entry of `request` says, and whether the command is of the emergency set. A secret that comes with
/// a command is no part of its request.
fn audited(request: &AdminRequest) -> Option<(Audited, Standing)> {
    use Standing::Ordinary;
    let (action, tier, standing) = match request {
        AdminRequest::Status => ("instance.status", Tier::Read, Ordinary),
        AdminRequest::BootstrapToken => ("bootstrap.token", Tier::HumanOnly, Ordinary),
        AdminRequest::BootstrapRestart => ("bootstrap.restart", Tier::HumanOnly, Ordinary),
        AdminRequest::ClockState => ("clock.state", Tier::Read, Ordinary),
        AdminRequest::ClockAcknowledge { .. } => ("clock.acknowledge", Tier::HumanOnly, Ordinary),
        AdminRequest::AuditChecked { .. } => ("audit.verify", Tier::Read, Ordinary),
        AdminRequest::AuditLossState => ("audit.loss", Tier::Read, Ordinary),
        AdminRequest::AuditLossAcknowledge { .. } => {
            ("audit.acknowledge", Tier::HumanOnly, Ordinary)
        }
        AdminRequest::OpenSinkRecords { .. } => ("audit.open_sink_records", Tier::Read, Ordinary),
        AdminRequest::AuditSinkDiffers { .. } => ("audit.compare_sink", Tier::Read, Ordinary),
    };
    let audited = Audited::new(ActionName::from_static(action), tier, request).ok()?;
    Some((audited, standing))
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
        let (service, running) = (self.clone(), self.trail.begin());
        let answering = tokio::spawn(async move {
            let _running = running;
            service.answer(request.body).await
        });
        // It ends otherwise only with the runtime, or by a panic, which aborts (D131).
        let answer = answering.await.unwrap_or(Err(AdminRefused::CoreDbFailed));
        answer.map_err(|refused| refused.to_client_error())
    }
}

/// Every refusal, for the test that the CLI has words for each.
#[cfg(test)]
pub(super) const ALL_REFUSED: [AdminRefused; 12] = [
    AdminRefused::CoreDbNotOpen,
    AdminRefused::Busy,
    AdminRefused::CoreDbFailed,
    AdminRefused::NotSuspended,
    AdminRefused::DoubtedAgain,
    AdminRefused::NothingLost,
    AdminRefused::LostAgain,
    AdminRefused::SetupDone,
    AdminRefused::NoToken,
    AdminRefused::NotRecorded,
    AdminRefused::DoneUnrecorded,
    AdminRefused::DoneConflict,
];

#[cfg(test)]
mod tests;
