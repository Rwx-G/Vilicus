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
use crate::log;

/// Why an action is not answered with its outcome.
#[derive(Debug)]
#[non_exhaustive]
pub enum ActionError<E> {
    /// The Core is stopping: nothing ran.
    Stopping,
    /// The module's file has no writer: nothing ran.
    NotOpen,
    /// The writer gave no result.
    Writer(WriterError),
    /// The audit entry was refused. The write is committed all the same, so the caller must not
    /// say that nothing was done.
    Unaudited(E),
    /// The Core panicked in the action's task. The Core process aborts before this is returned
    /// (D131).
    Panicked,
}

impl<E: fmt::Display> fmt::Display for ActionError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stopping => write!(formatter, "{}", PoolError::Stopping),
            Self::NotOpen => formatter.write_str("the module's file is not open"),
            Self::Writer(error) => write!(formatter, "{error}"),
            Self::Unaudited(error) => {
                write!(
                    formatter,
                    "the write is committed, its audit entry is not: {error}"
                )
            }
            Self::Panicked => formatter.write_str("the action panicked"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for ActionError<E> {}

impl Execution {
    /// Runs `job` on the writer of `module`'s file, then `append`, which takes the outcome and gives
    /// it back once the audit writer acknowledged its entry, records the action's latency from
    /// `action`, and returns the outcome. The action goes on when the caller stops waiting. Refused
    /// once the Core stops.
    pub async fn act<T, E, F>(
        &self,
        action: ActionTimer,
        writers: &Arc<PartitionWriters>,
        module: &ModuleName,
        job: impl FnOnce(&OpenFile<'_>) -> T + Send + 'static,
        append: impl FnOnce(T) -> F + Send + 'static,
    ) -> Result<(T, ActionLatency), ActionError<E>>
    where
        T: Send + 'static,
        E: Send + 'static,
        F: Future<Output = Result<T, E>> + Send,
    {
        let Some(running) = self.partitions.begin_action() else {
            return Err(ActionError::Stopping);
        };
        let latencies = Arc::clone(&self.latencies);
        let writers = Arc::clone(writers);
        let module = module.clone();
        self.runtime
            .spawn(async move {
                let _running = running;
                let writer = writers.writer(&module).ok_or(ActionError::NotOpen)?;
                let written = writer.run(job).await.map_err(ActionError::Writer)?;
                let acknowledged = action.written(written).acknowledged(append, &latencies);
                acknowledged.await.map_err(|error| {
                    log::line(format_args!(
                        "{module}: a write is committed and its audit entry was refused"
                    ));
                    ActionError::Unaudited(error)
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
