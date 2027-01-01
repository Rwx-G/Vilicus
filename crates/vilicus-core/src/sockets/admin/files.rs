//! What a command asks of the module files that are open, each on its writer thread.

use std::sync::Arc;

use tokio::time::{Instant, timeout_at};
use vilicus_types::ModuleName;

use crate::execution::{Execution, OpenFile, PartitionWriters};

/// What one file that is open gave.
pub(super) struct Asked<T> {
    /// The writers of its partition.
    pub(super) writers: Arc<PartitionWriters>,
    /// Its module.
    pub(super) module: ModuleName,
    /// `None` when it gave no answer in time.
    pub(super) answer: Option<T>,
}

/// Runs `question` on every module file of `execution` that is open, all at the same time, so that one whose writer
/// hangs takes nothing from the others.
pub(super) async fn ask_each<T: Send + 'static>(
    execution: &Execution,
    until: Instant,
    question: impl Fn(&OpenFile<'_>) -> T + Clone + Send + Sync + 'static,
) -> Vec<Asked<T>> {
    let mut asking = Vec::new();
    for writers in execution.open_writers() {
        let modules = writers.each().map(|writer| writer.file().module().clone());
        for module in modules.collect::<Vec<_>>() {
            let (writers, question) = (Arc::clone(&writers), question.clone());
            let (of, its) = (Arc::clone(&writers), module.clone());
            let answer = tokio::spawn(async move {
                let writer = of.writer(&its)?;
                let asked = writer.run(move |file| question(file));
                let answer = timeout_at(until, asked).await.ok()?;
                Some(answer.ok()?.value)
            });
            asking.push((writers, module, answer));
        }
    }
    let mut answers = Vec::new();
    for (writers, module, answer) in asking {
        // It ends otherwise only with the runtime, or by a panic, which aborts (D131).
        let answer = answer.await.ok().flatten();
        answers.push(Asked {
            writers,
            module,
            answer,
        });
    }
    answers
}
