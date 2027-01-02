//! The answer to `vilicus status` (PRD FR-3; Story 11.1, D195).
//!
//! It is needed most when something does not work, so it is refused for nothing: the Core answers without `core.db`, and
//! when neither the audit log nor the spool takes the entry of the command. That is the one answer without a recorded
//! entry. It is given to root alone, changes nothing, and has then neither the setup code nor a name in it. Both are
//! left out as well when root does not read at a terminal: what a script writes ends in a file or in a mail.
//!
//! Every wait has an end, and the answer says of each part whether it was looked at: what was not, or not lately, is
//! never told as well. What the Core tells the household in alerts is asked here where it is known, and not in the list of
//! the alerts, which has room for some of them alone.

use std::collections::HashSet;
use std::sync::{Arc, OnceLock, PoisonError};
use std::time::Duration;

use tokio::time::{Instant, timeout_at};
use vilicus_proto::admin::{AdminRequest, SetupStatus, TokenStatus};
use vilicus_proto::audit::AuditOutcome;
use vilicus_proto::health::{
    AdditionHealth, AdditionStage, ChainCheck, ChainResult, CoreDbState, CounterFinding,
    CounterFound, DeadLetterHealth, DeadLetters, EntryState, FileHealth, FirstMember,
    InstanceHealth, KeptHealth, MemberHealth, PartitionKind, SinkHealth, SuspendedDelays,
    Unreached, WrappersState,
};
use vilicus_storage::{
    AlertRecipient, AuditCheckResult, AuditCheckRow, AuditWatchRow, CoreTables, MemberRow,
};
use vilicus_types::{
    ActionName, AvailabilityState, ClientFacingError as _, Id, ModuleName, Partition, UtcMillis,
};

use super::files::ask_each;
use super::{AdminRefused, AdminService, told};
use crate::audit::{Audited, Event, Kept, Standing, watch};
use crate::availability::ModuleStates;
use crate::clock::{Clocks as _, HostClocks};
use crate::core_db::{CoreDbError, wrappers_state};
use crate::egress::ProxyHealth;
use crate::gateway::SILENT_AFTER;
use crate::log;
use crate::passkeys::access::admitting::{self, standing};
use crate::push::{self, DestinationState};

/// How long `core.db` may take for all that is asked of it. `[ASSUMPTION]`. The CLI waits for longer.
const LOOK: Duration = Duration::from_secs(3);

/// How long what was found once is told: nothing says that somebody saw to it. `[ASSUMPTION]`.
const TOLD_FOR: Duration = Duration::from_secs(14 * 24 * 60 * 60);

/// What the Core knows of its parts beside `core.db`.
#[derive(Clone, Default)]
pub(crate) struct Parts {
    pub(crate) files: Option<Arc<ModuleStates>>,
    /// Set once the Core watches the proxy.
    pub(crate) proxy: Arc<OnceLock<Arc<ProxyHealth>>>,
}

/// What the files of the data directory say.
#[derive(Default)]
struct Looked {
    /// `None` when it is not open.
    core_db: Option<CoreDbState>,
    setup: Option<SetupStatus>,
    first_member: Option<FirstMember>,
    kept: Option<KeptHealth>,
    wrappers: Option<WrappersState>,
    dead_letters: Option<DeadLetters>,
}

/// How many dead letters are told, the oldest first. `[ASSUMPTION]`.
const TOLD_LETTERS: usize = 20;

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
        let is_stopped = || self.names.access.tokens().stopped().is_some();
        let was_stopped = is_stopped();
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
        let looked = looking.await.unwrap_or_default();
        let files = self.parts.files.as_ref().map(|files| files.known());
        let now = HostClocks::default().read().wall;
        let health = InstanceHealth {
            now,
            entry,
            core_db: looked.core_db.unwrap_or(CoreDbState::NotOpen),
            is_starting: self.started.elapsed() < SILENT_AFTER,
            // Both before and after `core.db` was looked at: what was triggered or lifted meanwhile would be told as one
            // that is not stored.
            is_stopped: was_stopped && is_stopped(),
            wrappers: looked.wrappers,
            log_end: self.trail.log_end(),
            gateway: self.names.setup.health(std::time::Instant::now(), now),
            setup: looked.setup,
            first_member: looked.first_member,
            kept: looked.kept,
            egress: self.parts.proxy.get().map(|proxy| proxy.now()),
            files: files.map_or_else(Vec::new, not_serving),
            dead_letters: looked.dead_letters,
        };
        if is_at_terminal && entry != EntryState::Unrecorded {
            health
        } else {
            without_secrets(health)
        }
    }

    /// What `core.db` and `wrappers.db` say, as far as they do in time.
    async fn look(&self) -> Looked {
        let until = Instant::now() + LOOK;
        let core_db = self.core_db.get();
        // First, and in a task of its own: a disk that hangs keeps it, and nothing of what `core.db` has.
        let service = self.clone();
        let wrappers = tokio::spawn(async move { service.look_at_wrappers().await });
        let service = self.clone();
        let dead_letters = tokio::spawn(async move { service.dead_letters(until).await });
        let mut looked = Looked::default();
        if let Some(core_db) = core_db {
            let household = self.names.access.household().clone();
            let is_unlocked = move |member| household.left(member).is_some();
            let kept = core_db.health(self.started.elapsed(), is_unlocked);
            let kept = timeout_at(until, kept).await;
            let setup = timeout_at(until, self.setup_status()).await;
            let first_member = timeout_at(until, self.names.access.first_member()).await;
            // It is no fault of the file when the jobs before these took the time.
            let is_late = matches!(kept, Err(_) | Ok(Err(CoreDbError::Busy)))
                || matches!(setup, Err(_) | Ok(Err(AdminRefused::Busy)));
            // The CLI sends root to the journal for why.
            if let Ok(Err(error)) = &kept {
                log::line(format_args!("status: {error}"));
            }
            if let Ok(Err(refused)) = &setup {
                log::line(format_args!("status: the setup: {}", refused.code()));
            }
            looked.kept = kept.ok().and_then(Result::ok);
            looked.setup = setup.ok().and_then(Result::ok);
            looked.core_db = Some(if is_late {
                CoreDbState::Late
            } else if looked.kept.is_none() || looked.setup.is_none() {
                CoreDbState::Unreadable
            } else {
                CoreDbState::Answers
            });
            // `None` says that nothing is awaited.
            looked.first_member = match first_member {
                Ok(Ok(first_member)) => first_member,
                _ if looked.core_db == Some(CoreDbState::Answers) => Some(FirstMember::NotKnown),
                _ => None,
            };
        }
        let wrappers = timeout_at(until, wrappers).await;
        looked.wrappers = wrappers.ok().and_then(Result::ok).flatten();
        // It ends by itself at that time.
        looked.dead_letters = dead_letters.await.ok().flatten();
        looked
    }

    /// The events that wait for a replay in the files that are open, as far as those say it until `until`; `None` before the
    /// Core has any.
    async fn dead_letters(&self, until: Instant) -> Option<DeadLetters> {
        let execution = self.names.access.household().execution()?;
        let limit = u32::try_from(TOLD_LETTERS).unwrap_or(u32::MAX);
        let asked = ask_each(&execution, until, move |file| {
            file.handle.waiting_dead_letters(limit)
        });
        let mut told = DeadLetters {
            oldest: Vec::new(),
            count: 0,
            unasked: 0,
            unused: 0,
        };
        let mut looked_at = HashSet::new();
        for one in asked.await {
            looked_at.insert((one.module.clone(), one.writers.partition()));
            let (letters, count) = match one.answer {
                Some(Ok(answer)) => answer,
                Some(Err(error)) => {
                    log::line(format_args!("status: {}: {error}", one.module));
                    told.unasked += 1;
                    continue;
                }
                None => {
                    told.unasked += 1;
                    continue;
                }
            };
            told.count += count;
            let partition = kind_of(one.writers.partition());
            told.oldest.extend(letters.into_iter().filter_map(|letter| {
                Some(DeadLetterHealth {
                    id: Some(letter.id),
                    module: one.module.clone(),
                    partition,
                    // One of no form that a consumer can have is counted, and not repeated.
                    consumer: ActionName::parse(&letter.consumer).ok()?,
                    failed_at: Some(letter.failed_at),
                })
            }));
        }
        let files = execution.states().known().into_iter();
        let is_unused =
            |(module, partition, state): &(ModuleName, Partition, AvailabilityState)| {
                *state != AvailabilityState::Locked
                    && !looked_at.contains(&(module.clone(), *partition))
            };
        told.unused = u64::try_from(files.filter(is_unused).count()).unwrap_or(u64::MAX);
        told.oldest
            .sort_by_key(|letter| (letter.failed_at, letter.id.map(Id::to_bytes)));
        told.oldest.truncate(TOLD_LETTERS);
        Some(told)
    }

    /// How `wrappers.db` is. The CLI sends root to the journal for why, which has it once, until it changes.
    async fn look_at_wrappers(&self) -> Option<WrappersState> {
        let data = self.names.bootstrap.data();
        let (state, why) = wrappers_state(data, self.core_db.get()).await?;
        let why = why.map_or_else(String::new, |why| why.to_string());
        let told = self.wrappers_told.lock();
        let mut told = told.unwrap_or_else(PoisonError::into_inner);
        if *told != why {
            if !why.is_empty() {
                log::line(format_args!("status: wrappers.db: {why}"));
            }
            *told = why;
        }
        Some(state)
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
        kept.additions.iter_mut().for_each(|one| one.name = None);
    }
    // When a dead letter failed is when its partition was opened, and its id has that time too.
    let letters = health.dead_letters.iter_mut();
    for letter in letters.flat_map(|letters| &mut letters.oldest) {
        letter.id = None;
        letter.failed_at = None;
    }
    health
}

/// Whose `partition` is, without saying which member.
fn kind_of(partition: Partition) -> PartitionKind {
    match partition {
        Partition::Household => PartitionKind::Household,
        Partition::Home => PartitionKind::Home,
        Partition::Member(_) => PartitionKind::Member,
    }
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
            partition: kind_of(partition),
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

/// What the unlocks found of `wrappers.db` lately, as of `now`.
fn counter_findings(
    tables: &CoreTables<'_>,
    now: UtcMillis,
) -> vilicus_storage::Result<Vec<CounterFound>> {
    let found = tables.counter_findings()?.into_iter();
    let is_lately =
        |at: UtcMillis| u128::from(now.as_millis().abs_diff(at.as_millis())) < TOLD_FOR.as_millis();
    let found = found
        .filter(|(_, at)| is_lately(*at))
        .flat_map(|(word, at)| {
            let is_it = move |one: &&CounterFinding| one.word() == word;
            let finding = CounterFinding::ALL.iter().find(is_it).copied();
            finding.map(|finding| CounterFound { finding, at })
        });
    Ok(found.collect())
}

/// The adults who were added and are not admitted, by the names of `members`. One who did not enroll yet is seen
/// to by the command that added them.
fn additions(
    tables: &CoreTables<'_>,
    members: &[MemberRow],
) -> vilicus_storage::Result<Vec<AdditionHealth>> {
    let mut told = Vec::new();
    for row in tables.additions()? {
        let Some(standing) = standing(tables, &row)? else {
            continue;
        };
        let (stage, ends_at) = match standing {
            admitting::Standing::Suspended => (AdditionStage::Suspended, None),
            admitting::Standing::Orphaned => (AdditionStage::Orphaned, None),
            admitting::Standing::Delay { ends_at } => (AdditionStage::Delay, Some(ends_at)),
            admitting::Standing::Unreached { ends_at } => (AdditionStage::Unreached, Some(ends_at)),
            admitting::Standing::AdultSuspended { ends_at } => {
                (AdditionStage::AdultSuspended, Some(ends_at))
            }
            admitting::Standing::Unchecked => (AdditionStage::Unchecked, None),
            admitting::Standing::Due => (AdditionStage::Due, None),
            admitting::Standing::Refused => (AdditionStage::KeysLeft, None),
        };
        let member = members.iter().find(|member| member.id == row.member);
        told.push(AdditionHealth {
            name: member.map(|member| member.name.clone()),
            stage,
            ends_at,
            is_checked: row.is_checked,
        });
    }
    Ok(told)
}

/// What `core.db` says of the instance at `now`, to a Core that runs for `running` and knows who `is_unlocked`.
pub(crate) fn kept(
    tables: &CoreTables<'_>,
    now: UtcMillis,
    running: Duration,
    is_unlocked: &dyn Fn(Id) -> bool,
) -> vilicus_storage::Result<KeptHealth> {
    let losses = tables.audit_losses()?;
    let watch = tables.audit_watch()?;
    let audit_sink = tables.audit_sink()?.map(|row| SinkHealth {
        set_at: row.set_at,
        taken_at: row.taken.map(|(_, at)| at),
        failing_since: row.failing_since.map(|since| since.wall),
        is_told: row.is_told,
    });
    let members = tables.members()?;
    let name_of = |recipient| match recipient {
        AlertRecipient::Member(id) => {
            let row = members.iter().find(|row| row.id == id);
            row.map(|row| row.name.clone())
        }
        AlertRecipient::InstanceAdmin => None,
    };
    let to_check = tables.unchecked_devices()?;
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
            name: name_of(one.recipient),
            since,
        })
    });
    let suspended = tables.suspended_members()?;
    Ok(KeptHealth {
        kill_switch_since: tables.kill_switch()?.map(|row| row.triggered_at),
        suspension: tables.open_suspension()?.map(|row| SuspendedDelays {
            cause: row.cause,
            since: row.suspended_at,
        }),
        is_log_cut: losses.iter().any(|loss| !loss.is_replaced),
        is_log_replaced: losses.iter().any(|loss| loss.is_replaced),
        check: tables
            .audit_check()?
            .map(|check| chain_check(check, watch.as_ref())),
        is_first_check_late: watch::is_first_check_late(tables, now, running)?,
        counter_findings: counter_findings(tables, now)?,
        not_as_sent: tables.audit_difference()?.map(told),
        audit_sink,
        unreached: unreached.collect(),
        additions: additions(tables, &members)?,
        members: members
            .iter()
            .map(|row| MemberHealth {
                name: Some(row.name.clone()),
                is_unlocked: is_unlocked(row.id),
                is_suspended: suspended.contains(&row.id),
                has_unchecked_browser: to_check.iter().any(|device| device.member == row.id),
            })
            .collect(),
    })
}

/// The request of `vilicus status`, if `request` is that: whether root is at a terminal.
pub(super) fn asked_at_terminal(request: &AdminRequest) -> Option<bool> {
    match request {
        AdminRequest::Health { is_at_terminal } => Some(*is_at_terminal),
        _ => None,
    }
}
