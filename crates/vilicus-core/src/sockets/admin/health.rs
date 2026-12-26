//! The answer to `vilicus status` (PRD FR-3; Story 11.1, D195).
//!
//! It is needed most when something does not work, so it is refused for nothing: the Core answers without `core.db`, and
//! when neither the audit log nor the spool takes the entry of the command. That is the one answer without a recorded
//! entry. It is given to root alone, changes nothing, and has then neither the setup code nor a name in it. Both are
//! left out as well when root does not read at a terminal: what a script writes ends in a file or in a mail.
//!
//! Every wait has an end, and what `core.db` does not say in time is missing in the answer.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::time::{Instant, timeout_at};
use vilicus_proto::admin::{AdminRequest, SetupStatus, TokenStatus};
use vilicus_proto::audit::AuditOutcome;
use vilicus_proto::health::{
    ChainCheck, ChainResult, EntryState, FileHealth, InstanceHealth, KeptHealth, PartitionKind,
    SinkHealth, SuspendedDelays, Unreached,
};
use vilicus_storage::{AlertRecipient, AuditCheckResult, AuditCheckRow, AuditWatchRow, CoreTables};
use vilicus_types::{AvailabilityState, Partition, UtcMillis};

use super::{AdminRefused, AdminService, told};
use crate::alert::{Alert, InstanceAdminAlert, queue};
use crate::audit::{Audited, Event, Kept, Standing};
use crate::availability::ModuleStates;
use crate::clock::{Clocks as _, HostClocks};
use crate::egress::ProxyHealth;
use crate::push::{self, DestinationState};

/// How long `core.db` may take for all that is asked of it. `[ASSUMPTION]`. The CLI waits for longer.
const LOOK: Duration = Duration::from_secs(3);

/// What the Core knows of its parts beside `core.db`.
#[derive(Clone, Default)]
pub(crate) struct Parts {
    pub(crate) files: Option<Arc<ModuleStates>>,
    /// Set once the Core watches the proxy.
    pub(crate) proxy: Arc<OnceLock<Arc<ProxyHealth>>>,
}

impl AdminService {
    /// The same service, which tells of `parts` too.
    pub(crate) fn with_parts(self, parts: Parts) -> Self {
        Self { parts, ..self }
    }

    /// How the instance is, whatever becomes of the entry of the command.
    pub(super) async fn health(
        &self,
        is_at_terminal: bool,
        audited: &Audited,
        standing: Standing,
    ) -> InstanceHealth {
        let looking = tokio::spawn({
            let service = self.clone();
            async move { service.look().await }
        });
        let recorded = self.trail.record(Event::Command {
            audited,
            standing,
            outcome: AuditOutcome::Done,
        });
        let entry = match recorded.await {
            Ok(Kept::InLog) => EntryState::InLog,
            Ok(Kept::Spooled) => EntryState::Waits,
            Err(_) => EntryState::Unrecorded,
        };
        // It ends otherwise only with the runtime, or by a panic, which aborts (D131).
        let (setup, kept) = looking.await.unwrap_or_default();
        let files = self.parts.files.as_ref().map(|files| files.known());
        let health = InstanceHealth {
            now: HostClocks::default().read().wall,
            entry,
            is_core_db_open: self.core_db.get().is_some(),
            setup,
            kept,
            egress: self.parts.proxy.get().map(|proxy| proxy.now()),
            files: files.map_or_else(Vec::new, not_serving),
        };
        if is_at_terminal && entry != EntryState::Unrecorded {
            health
        } else {
            without_secrets(health)
        }
    }

    /// What `core.db` says, as far as it does in time.
    async fn look(&self) -> (Option<SetupStatus>, Option<KeptHealth>) {
        let until = Instant::now() + LOOK;
        let Some(core_db) = self.core_db.get() else {
            return (None, None);
        };
        let kept = timeout_at(until, core_db.health()).await;
        let setup = timeout_at(until, self.setup_status()).await;
        (
            setup.ok().and_then(Result::ok),
            kept.ok().and_then(Result::ok),
        )
    }

    /// Where the setup stands.
    pub(super) async fn setup_status(&self) -> Result<SetupStatus, AdminRefused> {
        self.look_at_the_bootstrap().await?;
        if let Some(setup) = self.pending_setup().await? {
            return Ok(SetupStatus::Pending(setup));
        }
        let administrator = self.names.access.administrator().await;
        let administrator = administrator.map_err(|_| AdminRefused::CoreDbFailed)?;
        Ok(administrator.map_or(SetupStatus::Closed, SetupStatus::Done))
    }
}

/// `health` without the setup code and without a name.
pub(super) fn without_secrets(mut health: InstanceHealth) -> InstanceHealth {
    if let Some(SetupStatus::Pending(setup)) = &mut health.setup
        && let TokenStatus::Waiting { seconds_left, .. } = setup.token
    {
        setup.token = TokenStatus::Unshown { seconds_left };
    }
    if let Some(kept) = &mut health.kept {
        kept.unreached.iter_mut().for_each(|one| one.name = None);
        kept.members.iter_mut().for_each(|one| one.name = None);
    }
    health
}

/// The files that a module cannot use, but for those that are locked: nobody knows more of them before their partition is
/// unlocked.
pub(super) fn not_serving(
    files: Vec<(vilicus_types::ModuleName, Partition, AvailabilityState)>,
) -> Vec<FileHealth> {
    let serves = |state| matches!(state, AvailabilityState::Ready | AvailabilityState::Locked);
    files
        .into_iter()
        .filter(|(_, _, state)| !serves(*state))
        .map(|(module, partition, state)| FileHealth {
            module,
            partition: match partition {
                Partition::Household => PartitionKind::Household,
                Partition::Home => PartitionKind::Home,
                Partition::Member(_) => PartitionKind::Member,
            },
            state,
        })
        .collect()
}

fn chain_check(check: AuditCheckRow, watch: Option<&AuditWatchRow>) -> ChainCheck {
    ChainCheck {
        at: check.checked_at,
        result: match check.result {
            AuditCheckResult::Whole { sequence, .. } => ChainResult::Whole { entries: sequence },
            AuditCheckResult::Broken { sequence, flaw } => ChainResult::Broken { sequence, flaw },
        },
        is_cut_since: watch.is_some_and(|watch| watch.is_cut_since),
        is_replaced_since: watch.is_some_and(|watch| watch.is_replaced_since),
    }
}

/// What `core.db` says of the instance at `now`. The alerts are asked only for what the Core also learns the end of
/// ([`crate::alert::Over`]): any other one stays in the list long after it was seen to.
pub(crate) fn kept(tables: &CoreTables<'_>, now: UtcMillis) -> vilicus_storage::Result<KeptHealth> {
    let losses = tables.audit_losses()?;
    let watch = tables.audit_watch()?;
    let alerts = queue::all(tables)?.into_iter();
    let lasting: Vec<Alert> = alerts
        .filter(|one| one.over_at.is_none())
        .map(|one| one.alert)
        .collect();
    let certificate_ends = lasting.iter().filter_map(|alert| match alert {
        Alert::InstanceAdmin(InstanceAdminAlert::CertificateExpiring { not_after }) => {
            Some(*not_after)
        }
        _ => None,
    });
    let audit_sink = tables.audit_sink()?.map(|row| SinkHealth {
        set_at: row.set_at,
        taken_at: row.taken.map(|(_, at)| at),
        failing_since: row.failing_since,
        is_told: row.is_told,
    });
    let administrator = tables.administrator()?;
    let has_had_destination = administrator.is_some_and(|one| one.destination_at.is_some());
    let unreached = push::reached(tables, now)?.into_iter().filter_map(|one| {
        let is_instance_admin = one.recipient == AlertRecipient::InstanceAdmin;
        let since = match one.state {
            DestinationState::Failing { since } => Some(since.wall),
            // Before the first one the setup says what is to do.
            DestinationState::Missing if is_instance_admin && has_had_destination => None,
            DestinationState::Missing if one.is_too_long => None,
            DestinationState::Missing | DestinationState::Working => return None,
        };
        Some(Unreached {
            is_instance_admin,
            // `core.db` has no name of a member before Epic 9.
            name: None,
            since,
        })
    });
    Ok(KeptHealth {
        suspension: tables.open_suspension()?.map(|row| SuspendedDelays {
            cause: row.cause,
            since: row.suspended_at,
        }),
        is_log_cut: losses.iter().any(|loss| !loss.is_replaced),
        is_log_replaced: losses.iter().any(|loss| loss.is_replaced),
        check: tables
            .audit_check()?
            .map(|check| chain_check(check, watch.as_ref())),
        is_check_late: watch.is_some_and(|watch| watch.is_unchecked_told),
        not_as_sent: tables.audit_difference()?.map(told),
        audit_sink,
        unreached: unreached.collect(),
        certificate_ends: certificate_ends.max(),
        is_gateway_shut: lasting.contains(&InstanceAdminAlert::GatewaySocketMissing.into()),
        // There are none before Epic 9.
        members: Vec::new(),
    })
}

/// The request of `vilicus status`, if `request` is that: whether root is at a terminal.
pub(super) fn asked_at_terminal(request: &AdminRequest) -> Option<bool> {
    match request {
        AdminRequest::Health { is_at_terminal } => Some(*is_at_terminal),
        _ => None,
    }
}
