//! `vilicus events replay` (PRD FR-24, spine AD-29; Story 11.5, D205): one more delivery of an event that a consumer kept
//! failing, asked by root.
//!
//! The dead letter is in the file of the module that emitted the event, and the effect goes to the file of its consumer,
//! so no transaction has both (AD-10). The consumer runs first, once, and records the event in `_consumed` with its effect;
//! the dead letter is marked after, with the audit entry of the command. A crash between the two leaves an event that was
//! delivered with a dead letter that still waits: another replay finds the event consumed, runs nothing, and marks it.
//! Two replays at the same time meet on the thread of the consumer's file, one after the other, with the same end.
//!
//! What fails leaves the dead letter as it was, and the event with it: an attempt of root counts for nothing.
//!
//! Nothing here says, logs or records any of the event: its payload goes from one file to the consumer.

use std::sync::Arc;
use std::time::Duration;

use tokio::time::{Instant, timeout};
use vilicus_module_api::{Consumer, ModuleDeclaration};
use vilicus_proto::admin::AdminReply;
use vilicus_proto::audit::{AuditError, AuditOutcome};
use vilicus_storage::{Error, EventRow};
use vilicus_types::{AvailabilityState, HANDLER_TIME_BUDGET, Id, ModuleName};

use super::files::ask_each;
use super::{AdminRefused, AdminService};
use crate::audit::{Audited, Event, Kept, OwedEntry, Standing, Unrecorded, outcome};
use crate::bus::{Attempt, Attempting, FailureCause};
use crate::execution::{Execution, OpenFile, PartitionWriters};
use crate::log;
use crate::record::{RecordError, record_replayed};
use crate::registry::Registry;

/// How long the files may take to say whether they have the dead letter. `[ASSUMPTION]`.
const FIND: Duration = Duration::from_secs(3);

/// How long the consumer may take, with a call before it on its thread. The CLI waits for longer than all of this takes.
const CONSUME: Duration = HANDLER_TIME_BUDGET.saturating_mul(2);

/// How long the mark may take. `[ASSUMPTION]`.
const MARK: Duration = HANDLER_TIME_BUDGET;

/// A dead letter that waits, with its event.
struct Letter {
    /// The writers of its partition.
    writers: Arc<PartitionWriters>,
    /// The module that emitted the event.
    module: ModuleName,
    /// `<module>.<consumer>`.
    consumer: String,
    event: EventRow,
}

/// What a file says of a dead letter.
enum Has {
    Nothing,
    Replayed,
    /// It cannot be read, or its event cannot.
    Unreadable(Error),
    Waiting(String, Box<EventRow>),
}

impl AdminService {
    /// Delivers the event of `dead_letter` once more, and answers once the entry of the command is recorded.
    pub(super) async fn replay(
        &self,
        dead_letter: Id,
        audited: &Audited,
        standing: Standing,
    ) -> Result<AdminReply, AdminRefused> {
        let refused = match self.replayed(dead_letter, audited, standing).await {
            Ok((writers, module, owed)) => {
                return self.tell(&writers, &module, &owed, standing).await;
            }
            Err(refused) => refused,
        };
        let event = Event::Command {
            audited,
            standing,
            outcome: outcome::of_command(refused),
        };
        // A refusal is one whether or not its entry is recorded, which the log says.
        let _ = self.trail.record(event).await;
        Err(refused)
    }

    /// Has the audit log take `owed`, which the file of `module` has.
    async fn tell(
        &self,
        writers: &PartitionWriters,
        module: &ModuleName,
        owed: &OwedEntry,
        standing: Standing,
    ) -> Result<AdminReply, AdminRefused> {
        match self.trail.append(owed, standing).await {
            Ok(kept) => {
                if let Some(writer) = writers.writer(module) {
                    writer.recorded(owed.entry().id);
                }
                match kept {
                    Kept::InLog => Ok(AdminReply::EventReplayed),
                    Kept::Spooled => Err(AdminRefused::DoneUnrecorded),
                }
            }
            Err(Unrecorded::Refused(AuditError::Conflict)) => Err(AdminRefused::DoneConflict),
            Err(_) => {
                writers.owe_entries();
                Err(AdminRefused::DoneUnrecorded)
            }
        }
    }

    /// Delivers the event and marks the dead letter: the file of that module has the entry then.
    async fn replayed(
        &self,
        dead_letter: Id,
        audited: &Audited,
        standing: Standing,
    ) -> Result<(Arc<PartitionWriters>, ModuleName, OwedEntry), AdminRefused> {
        self.trail.ready(audited.tier(), standing).await?;
        let execution = self.names.access.household().execution();
        let execution = execution.ok_or(AdminRefused::DeadLetterNotLookedAt)?;
        let letter = self.find(&execution, dead_letter).await?;
        let Letter {
            writers,
            module,
            consumer,
            event,
        } = letter;
        let registry = execution.handlers().registry();
        let (emitter, receiver) =
            receiver(&registry, &module, &event, &consumer).ok_or(AdminRefused::NoConsumer)?;
        self.deliver(&execution, &writers, emitter, receiver, event, CONSUME)
            .await?;
        let owed = self.trail.made(Event::Command {
            audited,
            standing,
            outcome: AuditOutcome::Done,
        });
        let owed = owed.map_err(|_| AdminRefused::ReplayNotNoted)?;
        mark(&writers, &module, dead_letter, &owed, MARK).await?;
        Ok((writers, module, owed))
    }

    /// The dead letter `id` and its event, from whichever file that is open has it.
    async fn find(&self, execution: &Execution, id: Id) -> Result<Letter, AdminRefused> {
        let asked = ask_each(execution, Instant::now() + FIND, move |file| {
            match file.handle.dead_letter(id) {
                Ok(None) => Has::Nothing,
                Ok(Some(letter)) if letter.replayed_at.is_some() => Has::Replayed,
                Ok(Some(letter)) => match file.handle.outbox_event(letter.event) {
                    Ok(event) => Has::Waiting(letter.consumer, Box::new(event)),
                    Err(error) => Has::Unreadable(error),
                },
                Err(error) => Has::Unreadable(error),
            }
        });
        let mut is_all_known = true;
        for one in asked.await {
            match one.answer {
                Some(Has::Nothing) => {}
                Some(Has::Replayed) => return Err(AdminRefused::AlreadyReplayed),
                Some(Has::Waiting(consumer, event)) => {
                    return Ok(Letter {
                        writers: one.writers,
                        module: one.module,
                        consumer,
                        event: *event,
                    });
                }
                // The dead letter or its event: another file would not have it as well.
                Some(Has::Unreadable(Error::MalformedCoreRow { .. })) => {
                    return Err(AdminRefused::EventMalformed);
                }
                Some(Has::Unreadable(error)) => {
                    log::line(format_args!("{}: a dead letter: {error}", one.module));
                    is_all_known = false;
                }
                None => is_all_known = false,
            }
        }
        let files = execution.states().known();
        let is_closed = |state| matches!(state, AvailabilityState::Locked);
        let is_one_closed = files.iter().any(|(_, _, state)| is_closed(*state));
        // Nothing outside a locked partition says what is in it: neither that it has this one, nor that it has not.
        if is_one_closed || self.is_somebody_locked().await? {
            return Err(AdminRefused::DeadLetterLocked);
        }
        let is_in_use = |state| matches!(state, AvailabilityState::Ready);
        is_all_known &= files.iter().all(|(_, _, state)| is_in_use(*state));
        Err(if is_all_known {
            AdminRefused::DeadLetterUnknown
        } else {
            AdminRefused::DeadLetterNotLookedAt
        })
    }

    /// Whether there is a member whose partition is not open.
    async fn is_somebody_locked(&self) -> Result<bool, AdminRefused> {
        let core_db = self.core_db.get().ok_or(AdminRefused::CoreDbNotOpen)?;
        let household = self.names.access.household().clone();
        let is_unlocked = move |member| household.left(member).is_some();
        let kept = core_db.health(self.started.elapsed(), is_unlocked).await?;
        Ok(kept.members.iter().any(|member| !member.is_unlocked))
    }

    /// Has `consumer` of `module` take `event` of `emitter`, unless it has, and waits for that no longer than `within`.
    async fn deliver(
        &self,
        execution: &Execution,
        writers: &Arc<PartitionWriters>,
        emitter: &'static ModuleDeclaration,
        (module, consumer): (&'static ModuleDeclaration, &'static Consumer),
        event: EventRow,
        within: Duration,
    ) -> Result<(), AdminRefused> {
        let name = ModuleName::from_static(module.name);
        let not_ready = |state| match state {
            AvailabilityState::Locked => AdminRefused::DeadLetterLocked,
            _ => AdminRefused::ConsumerNotReady,
        };
        let state = execution.states().state(&name, writers.partition());
        if writers.writer(&name).is_none() {
            return Err(not_ready(state));
        }
        let mut code = execution.handlers();
        let mut stamper = self.names.access.household().stamper();
        let job = move |file: &OpenFile<'_>| {
            let mut alerts = Vec::new();
            let mut attempting = Attempting {
                emitter,
                boundary: &file.boundary,
                stamper: &mut *stamper,
                alerts: &mut alerts,
            };
            let attempt = attempting.consume(file.handle, module, consumer, &event, &mut code);
            (attempt, alerts)
        };
        let (its, raised) = (Arc::clone(writers), Arc::clone(execution.alerts()));
        // A task of its own: the consumer runs to its end when nobody waits for it any more, and what it leaves is told
        // then too. That its module is faulted is told once.
        let consumed = tokio::spawn(async move {
            let writer = its.writer(&name)?;
            let mut consumed = writer.run(job).await.ok()?;
            for alert in consumed.value.1.drain(..) {
                raised.raise(alert);
            }
            // The reaction has an entry of its own, in the file of the consumer.
            its.owe_entries();
            Some(consumed)
        });
        let Ok(consumed) = timeout(within, consumed).await else {
            return Err(AdminRefused::ReplayUnknown);
        };
        // It was not begun: the file closed, or its queue is full. The task ends otherwise only with the runtime, or by a
        // panic, which aborts (D131).
        let consumed = consumed.ok().flatten();
        let consumed = consumed.ok_or(AdminRefused::ConsumerNotReady)?;
        let is_in_doubt = consumed.timing.commits.is_one_in_doubt;
        let (attempt, _) = consumed.value;
        match attempt {
            Attempt::Done(_) => Ok(()),
            _ if is_in_doubt => Err(AdminRefused::ReplayUnknown),
            Attempt::NotReady(state) => Err(not_ready(state)),
            Attempt::Failed(FailureCause::Malformed) => Err(AdminRefused::EventMalformed),
            Attempt::Failed(_) => Err(AdminRefused::ReplayFailed),
        }
    }
}

/// The module that emitted `event`, and the consumer that `name` names among those of its topic.
fn receiver(
    registry: &Registry,
    emitter: &ModuleName,
    event: &EventRow,
    name: &str,
) -> Option<(
    &'static ModuleDeclaration,
    (&'static ModuleDeclaration, &'static Consumer),
)> {
    let emitter = registry.module(emitter)?;
    let receivers = registry.receivers(emitter, &event.topic).into_iter();
    let is_it = |(module, consumer): &(&'static ModuleDeclaration, &'static Consumer)| {
        name == format!("{}.{}", module.name, consumer.name)
    };
    let mut receivers = receivers.filter(is_it);
    receivers.next().map(|receiver| (emitter, receiver))
}

/// Records in the file of `module` that `dead_letter` was replayed, with the entry of the command. The event was
/// delivered by now, and nobody waits for longer than `within`.
async fn mark(
    writers: &Arc<PartitionWriters>,
    module: &ModuleName,
    dead_letter: Id,
    owed: &OwedEntry,
    within: Duration,
) -> Result<(), AdminRefused> {
    let (of, name, its) = (Arc::clone(writers), module.clone(), owed.clone());
    let mut marking = tokio::spawn(async move {
        let writer = of.writer(&name)?;
        let marked = writer.run(move |file| record_replayed(file.handle, dead_letter, &its));
        marked.await.ok()
    });
    let Ok(marked) = timeout(within, &mut marking).await else {
        // The file has the entry once it is marked, and nobody else sends it then.
        let of = Arc::clone(writers);
        tokio::spawn(async move {
            if marking.await.is_ok() {
                of.owe_entries();
            }
        });
        return Err(AdminRefused::ReplayUnknown);
    };
    let marked = marked.ok().flatten().ok_or(AdminRefused::ReplayNotNoted)?;
    match marked.value {
        Ok(()) => Ok(()),
        // Another replay, which ran at the same time, did.
        Err(RecordError::Storage(Error::OutboxRowNotPending)) => Err(AdminRefused::AlreadyReplayed),
        Err(error) => {
            log::line(format_args!("{module}: a replay is not noted: {error}"));
            Err(if marked.timing.commits.is_one_in_doubt {
                AdminRefused::ReplayUnknown
            } else {
                AdminRefused::ReplayNotNoted
            })
        }
    }
}

#[cfg(test)]
mod tests;
