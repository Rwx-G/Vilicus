//! One action, from its write to its audit entry (AD-9, AD-17, D136; Stories 5.1 and 6.2).
//!
//! An action runs in a task of its own. So once its write is asked for, it goes on to the acknowledgement
//! of its audit entry even when whoever asked for it left, and the end of the process waits for it. The
//! order is held here and nowhere else: the outcome is given out once the entry is in the audit log. There is
//! no way through `Execution::act` without an entry: the call's own is part of what a committed call gives,
//! and that of a refusal is made here, whatever refused.
//!
//! While the audit writer records nothing, an action is begun or not by its tier ([`Trail::ready`]). No call of
//! module code is of the emergency set.

use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use tokio::runtime::Handle;
use vilicus_proto::audit::AuditOutcome;
use vilicus_types::{ClientFacingError, ErrorCode, MessageKey, ModuleName, RetryClass, Tier};

use super::partition::Partitions;
use super::{
    ActionLatencies, ActionLatency, ActionTimer, Execution, OpenFile, PartitionWriters, WriterError,
};
use crate::alert::Alerts;
use crate::audit::{Audited, Event, Kept, OwedEntry, Standing, Trail, Unrecorded, outcome};
use crate::availability::{ModuleStates, ModuleUnavailable};
use crate::boundary::HandlerError;
use crate::log;
use crate::record::{Call, CallResult, Invocation, RecordError};

/// Why an action had no effect.
#[derive(Debug)]
#[non_exhaustive]
pub enum Refusal {
    /// The Core is stopping: nothing ran.
    Stopping,
    /// The module's file has no writer: nothing ran.
    NotOpen,
    /// The module cannot serve now: nothing ran.
    Unavailable(ModuleUnavailable),
    /// The entry of the action could not be recorded now: nothing ran, and it may be tried again.
    Audit(Unrecorded),
    /// The file's writer did not take the call: nothing ran.
    Writer(WriterError),
    /// The call was refused or failed, and was rolled back.
    Call(HandlerError),
}

impl Refusal {
    /// How the action's audit entry says it ended.
    fn outcome(&self) -> AuditOutcome {
        match self {
            Self::Stopping => outcome::refused("core.stopping"),
            Self::NotOpen => outcome::refused("module.not_open"),
            Self::Unavailable(unavailable) => AuditOutcome::Refused(unavailable.code()),
            Self::Audit(error) => AuditOutcome::Refused(error.code()),
            Self::Writer(WriterError::Closed) => outcome::refused("module.closed"),
            Self::Writer(WriterError::Busy) => outcome::refused("module.busy"),
            Self::Writer(WriterError::Panicked) => AuditOutcome::Unknown,
            Self::Call(error) => outcome::of_call(error),
        }
    }
}

/// What whoever asked is told: what the audit log says, with whether asking again helps.
impl ClientFacingError for Refusal {
    fn code(&self) -> ErrorCode {
        match self.outcome() {
            AuditOutcome::Refused(code) | AuditOutcome::Failed(code) => code,
            // A refusal is neither, but for a writer that panicked, which ends the process.
            AuditOutcome::Done | AuditOutcome::Unknown => {
                ErrorCode::from_static("call.unknown_outcome")
            }
        }
    }

    fn message_key(&self) -> MessageKey {
        MessageKey::parse(&format!("error.{}", self.code()))
            .unwrap_or(MessageKey::from_static("error.call.refused"))
    }

    fn retry_class(&self) -> RetryClass {
        match self {
            Self::Stopping | Self::NotOpen => RetryClass::Retryable,
            Self::Unavailable(unavailable)
            | Self::Call(
                HandlerError::Unavailable(unavailable)
                | HandlerError::Refused(RecordError::Unavailable(unavailable)),
            ) => unavailable.retry_class(),
            Self::Audit(error) => error.retry_class(),
            Self::Writer(WriterError::Closed | WriterError::Busy) => RetryClass::Retryable,
            Self::Writer(WriterError::Panicked) => RetryClass::UnknownOutcome,
            Self::Call(_) => RetryClass::NotRetryable,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopping => formatter.write_str("the Core is stopping"),
            Self::NotOpen => formatter.write_str("the module's file is not open"),
            Self::Unavailable(error) => write!(formatter, "{error}"),
            Self::Audit(error) => write!(formatter, "{error}"),
            Self::Writer(error) => write!(formatter, "{error}"),
            Self::Call(error) => write!(formatter, "{error}"),
        }
    }
}

/// Why an action is not answered with what its call gave.
#[derive(Debug)]
#[non_exhaustive]
pub enum ActionError<T> {
    /// It had no effect, and the audit log says so, or will once the writer is back.
    Refused(Refusal),
    /// It ended, and its audit entry is not known to be recorded. What a read gave is not to leave the Core then
    /// (D172, point 4): the outcome is here to tell a call that was done, not to be answered with.
    Unaudited {
        /// How it ended: it alone says whether a write is committed. The entry of a committed one is in its
        /// file or in the spool, and is sent again.
        outcome: Result<CallResult<T>, Refusal>,
        /// Why the entry is not recorded.
        error: Unrecorded,
    },
    /// Nobody knows whether it had its effect: the Core panicked in it, gave an error after it committed, lost
    /// the disk as it committed, or ended without waiting for it any longer. The same call asked again tells. The Core process aborts on a
    /// panic before this is returned (D131).
    Unknown,
}

impl<T> fmt::Display for ActionError<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => write!(formatter, "{refusal}"),
            Self::Unaudited {
                outcome: Ok(_),
                error,
            } => write!(
                formatter,
                "the action was done, and is not to be asked for again. Its audit entry is not known to be recorded, \
                 and may be all the same: {error}"
            ),
            Self::Unaudited {
                outcome: Err(refusal),
                error,
            } => write!(
                formatter,
                "the action was not done: {refusal}. Its audit entry is not known to be recorded: {error}"
            ),
            Self::Unknown => formatter.write_str("nobody knows how the action ended"),
        }
    }
}

impl<T: fmt::Debug> std::error::Error for ActionError<T> {}

/// Whether an action of `tier` is done only once its entry is in the log: the spool is not enough.
fn needs_the_log(tier: Tier) -> bool {
    match tier {
        Tier::Read | Tier::ReversibleWrite => false,
        Tier::Irreversible | Tier::HumanOnly => true,
    }
}

/// What an action needs of the execution model, for whoever makes actions of its own accord.
#[derive(Clone)]
pub(crate) struct Actions {
    pub(super) runtime: Handle,
    pub(super) partitions: Arc<Partitions>,
    pub(super) states: Arc<ModuleStates>,
    pub(super) latencies: Arc<ActionLatencies>,
    pub(super) trail: Trail,
    pub(super) alerts: Arc<Alerts>,
}

impl Execution {
    /// The one way to an action, for the pipeline.
    pub(crate) fn actions(&self) -> Actions {
        Actions {
            runtime: self.runtime.clone(),
            partitions: Arc::clone(&self.partitions),
            states: Arc::clone(&self.states),
            latencies: Arc::clone(&self.latencies),
            trail: self.trail.clone(),
            alerts: Arc::clone(&self.alerts),
        }
    }

    /// [`Actions::act`], for the tests and the gates alone: a product build has no other way to an action than the pipeline
    /// ([`crate::pipeline`]).
    #[cfg(any(test, feature = "testing"))]
    pub async fn act<T: Send + 'static>(
        &self,
        action: ActionTimer,
        writers: &Arc<PartitionWriters>,
        module: &ModuleName,
        asked: (Call, Invocation),
        job: impl FnOnce(&OpenFile<'_>, &Call, &Invocation) -> Result<CallResult<T>, HandlerError>
        + Send
        + 'static,
    ) -> Result<(CallResult<T>, ActionLatency), ActionError<T>> {
        self.actions()
            .act(action, writers, module, asked, job)
            .await
    }
}

impl Execution {
    /// Records that a call was refused, as `why` says, before [`Actions::act`] was asked for it, and returns once its
    /// entry is where it will stay. It goes on when its caller goes away.
    pub(crate) async fn record_refusal(
        &self,
        call: Call,
        audited: Audited,
        why: &impl ClientFacingError,
    ) {
        let (running, _) = self.partitions.begin_action();
        let (trail, outcome) = (self.trail.clone(), AuditOutcome::Refused(why.code()));
        let recording = self.runtime.spawn(async move {
            let _running = running;
            let event = Event::Call {
                call: &call,
                audited: &audited,
                changes: &[],
                outcome,
            };
            // Said by the log when it fails.
            let _ = trail.record(event).await;
        });
        let _ = recording.await;
    }
}

impl Actions {
    /// Runs `job`, which makes the call it is given on the writer of `module`'s file, has the audit log take
    /// the action's entry, records the action's latency from `action`, and returns what the call gave. The
    /// action goes on when the caller stops waiting. Refused at once, with an entry, when the Core stops or
    /// the module cannot serve, and nothing ran then. The end of the process waits for the entry, not for
    /// the answer to reach a client, who asks again with the same call id.
    ///
    /// A module that the action faulted has its alert raised, whether or not anybody waits for the answer.
    ///
    /// The tier is the word of whoever makes the invocation, and `job` is held to it by what it calls
    /// ([`Handlers::call_tool`](crate::handlers::Handlers::call_tool)).
    pub(crate) async fn act<T: Send + 'static>(
        &self,
        action: ActionTimer,
        writers: &Arc<PartitionWriters>,
        module: &ModuleName,
        (call, invocation): (Call, Invocation),
        job: impl FnOnce(&OpenFile<'_>, &Call, &Invocation) -> Result<CallResult<T>, HandlerError>
        + Send
        + 'static,
    ) -> Result<(CallResult<T>, ActionLatency), ActionError<T>> {
        let (running, is_stopping) = self.partitions.begin_action();
        let state = self.states.state(module, writers.partition());
        let refused = if is_stopping {
            Some(Refusal::Stopping)
        } else if writers.writer(module).is_none() {
            Some(Refusal::NotOpen)
        } else {
            ModuleUnavailable::of(module.clone(), writers.partition(), state)
                .map(Refusal::Unavailable)
        };
        let (latencies, trail) = (Arc::clone(&self.latencies), self.trail.clone());
        let alerts = Arc::clone(&self.alerts);
        let (writers, module) = (Arc::clone(writers), module.clone());
        let acting = async move {
            let _running = running;
            let asked = Arc::new((call, invocation));
            if let Some(refusal) = refused {
                return Err(refuse(&trail, &asked, refusal).await);
            }
            let tier = asked.1.audited.tier();
            if let Err(error) = trail.ready(tier, Standing::Ordinary).await {
                return Err(refuse(&trail, &asked, Refusal::Audit(error)).await);
            }
            let Some(writer) = writers.writer(&module) else {
                return Err(refuse(&trail, &asked, Refusal::NotOpen).await);
            };
            let made = Arc::clone(&asked);
            let written = match writer.run(move |file| job(file, &made.0, &made.1)).await {
                Ok(written) => written,
                Err(error) => return Err(refuse(&trail, &asked, Refusal::Writer(error)).await),
            };
            let result = match written.value {
                Ok(result) => result,
                Err(error) if written.timing.commits.count > 0 => {
                    // The call left its entry with what it committed: that of a refusal would deny it.
                    log::line(format_args!(
                        "{module}: an action committed and gave an error, which is not its outcome: {error}"
                    ));
                    writers.owe_entries();
                    writer.has_mail();
                    return Err(ActionError::Unknown);
                }
                Err(error) if written.timing.commits.is_one_in_doubt => {
                    // Its entry is beside what it wrote, or neither is there: an entry of its own could be
                    // false.
                    log::line(format_args!(
                        "{module}: nobody knows whether an action is committed: {error}"
                    ));
                    writer.has_mail();
                    return Err(ActionError::Unknown);
                }
                Err(mut error) => {
                    // Here and not where the answer is given: nobody may wait for that any more.
                    if let HandlerError::Faulted { alert, .. } = &mut error
                        && let Some(alert) = alert.take()
                    {
                        alerts.raise(*alert);
                    }
                    return Err(refuse(&trail, &asked, Refusal::Call(error)).await);
                }
            };
            if matches!(&result, CallResult::Committed(outcome) if outcome.left_mail) {
                writer.has_mail();
            }
            let appending = Instant::now();
            if let Some(owed) = owed_by(&result) {
                let recorded = match owed {
                    Ok(owed) => {
                        let kept = trail.append(owed, Standing::Ordinary).await;
                        kept.map(|kept| (owed.entry().id, kept))
                    }
                    Err(error) => Err(error),
                };
                let error = match recorded {
                    Ok((entry, kept)) => {
                        writer.recorded(entry);
                        let is_short = kept == Kept::Spooled && needs_the_log(tier);
                        is_short.then_some(Unrecorded::Away)
                    }
                    Err(error) => {
                        writers.owe_entries();
                        Some(error)
                    }
                };
                if let Some(error) = error {
                    let outcome = Ok(result);
                    return Err(ActionError::Unaudited { outcome, error });
                }
            }
            let latency = action.acknowledged(written.timing, appending.elapsed(), &latencies);
            Ok((result, latency))
        };
        self.runtime
            .spawn(acting)
            .await
            .unwrap_or(Err(ActionError::Unknown))
    }
}

/// The entry of a call that did not fail, unless the log has it.
fn owed_by<T>(result: &CallResult<T>) -> Option<Result<&OwedEntry, Unrecorded>> {
    match result {
        CallResult::Committed(outcome) => Some(Ok(&outcome.entry)),
        // The entry of the call it repeats: this one did nothing.
        CallResult::Deduplicated(earlier) => {
            let entry = earlier.entry.as_ref()?;
            Some(entry.as_ref().map_err(|error| *error))
        }
        CallResult::AlreadyConsumed => None,
    }
}

/// Records that the action was refused, and gives what it is answered with.
async fn refuse<T>(
    trail: &Trail,
    (call, invocation): &(Call, Invocation),
    refusal: Refusal,
) -> ActionError<T> {
    let event = Event::Call {
        call,
        audited: &invocation.audited,
        changes: &[],
        outcome: refusal.outcome(),
    };
    match (trail.record(event).await, refusal) {
        (_, Refusal::Writer(WriterError::Panicked)) => ActionError::Unknown,
        (Ok(_), refusal) => ActionError::Refused(refusal),
        (Err(error), refusal) => ActionError::Unaudited {
            outcome: Err(refusal),
            error,
        },
    }
}
