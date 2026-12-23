//! One action, from its write to its audit entry (AD-9, D136; Story 5.1, AC6 and review M4).
//!
//! An action runs in a task of its own. So once its write is asked for, it goes on to the append of
//! its audit entry even when whoever asked for it left, and the end of the process waits for it. The
//! order is held here and nowhere else: the outcome is given out once the entry is acknowledged.

use std::fmt;
use std::sync::Arc;

use vilicus_types::ModuleName;

use super::{
    ActionLatency, ActionTimer, Execution, OpenFile, PartitionWriters, PoolError, WriterError,
};
use crate::availability::ModuleUnavailable;
use crate::log;

/// Why an action is not answered with its outcome.
#[derive(Debug)]
#[non_exhaustive]
pub enum ActionError<T, E> {
    /// The Core is stopping: nothing ran.
    Stopping,
    /// The module's file has no writer: nothing ran.
    NotOpen,
    /// The module cannot serve now: nothing ran.
    Unavailable(ModuleUnavailable),
    /// The writer gave no result.
    Writer(WriterError),
    /// The call ran and its audit entry was refused.
    Unaudited {
        /// What the call gave: it alone says whether a write is committed.
        outcome: T,
        /// Why the entry was refused.
        error: E,
    },
    /// The Core panicked in the action's task. The Core process aborts before this is returned
    /// (D131).
    Panicked,
}

impl<T, E: fmt::Display> fmt::Display for ActionError<T, E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopping => write!(formatter, "{}", PoolError::Stopping),
            Self::NotOpen => formatter.write_str("the module's file is not open"),
            Self::Unavailable(error) => write!(formatter, "{error}"),
            Self::Writer(error) => write!(formatter, "{error}"),
            Self::Unaudited { error, .. } => {
                write!(
                    formatter,
                    "the call ran, its audit entry was refused: {error}"
                )
            }
            Self::Panicked => formatter.write_str("the action panicked"),
        }
    }
}

impl<T: fmt::Debug, E: fmt::Debug + fmt::Display> std::error::Error for ActionError<T, E> {}

impl Execution {
    /// Runs `job` on the writer of `module`'s file, then `append`, which takes the outcome and gives
    /// it back, once the audit writer acknowledged its entry or with why it was refused, records the
    /// action's latency from `action`, and returns the outcome. The action goes on when the caller
    /// stops waiting. Refused at once when the Core stops or the module cannot serve, and nothing
    /// ran then. The end of the process waits for the entry, not for the answer to reach a client,
    /// who asks again with the same call id.
    pub async fn act<T, E, F>(
        &self,
        action: ActionTimer,
        writers: &Arc<PartitionWriters>,
        module: &ModuleName,
        job: impl FnOnce(&OpenFile<'_>) -> T + Send + 'static,
        append: impl FnOnce(T) -> F + Send + 'static,
    ) -> Result<(T, ActionLatency), ActionError<T, E>>
    where
        T: Send + 'static,
        E: Send + 'static,
        F: Future<Output = Result<T, (T, E)>> + Send,
    {
        let Some(running) = self.partitions.begin_action() else {
            return Err(ActionError::Stopping);
        };
        let partition = writers.partition();
        let state = self.states.state(module, partition);
        if writers.writer(module).is_none() {
            return Err(ActionError::NotOpen);
        }
        if let Some(refused) = ModuleUnavailable::of(module.clone(), partition, state) {
            return Err(ActionError::Unavailable(refused));
        }
        let latencies = Arc::clone(&self.latencies);
        let writers = Arc::clone(writers);
        let module = module.clone();
        self.runtime
            .spawn(async move {
                let _running = running;
                let writer = writers.writer(&module).ok_or(ActionError::NotOpen)?;
                let written = writer.run(job).await.map_err(ActionError::Writer)?;
                let acknowledged = action.written(written).acknowledged(append, &latencies);
                acknowledged.await.map_err(|(outcome, error)| {
                    log::line(format_args!(
                        "{module}: a call ran and its audit entry was refused"
                    ));
                    ActionError::Unaudited { outcome, error }
                })
            })
            .await
            .unwrap_or_else(|error| {
                Err(if error.is_panic() {
                    ActionError::Panicked
                } else {
                    ActionError::Stopping
                })
            })
    }
}
