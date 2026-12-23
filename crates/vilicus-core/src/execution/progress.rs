//! What still runs: the end of the process waits for it, and tells an orderly end from another.

use std::sync::Arc;

use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};

/// How many pieces of work of one kind are in progress.
#[derive(Clone, Debug)]
pub(super) struct Progress(Arc<watch::Sender<usize>>);

impl Progress {
    pub(super) fn new() -> Self {
        Self(Arc::new(watch::Sender::new(0)))
    }

    /// One more, until what is returned is dropped.
    pub(super) fn begin(&self) -> InProgress {
        self.0.send_modify(|count| *count += 1);
        InProgress(self.clone())
    }

    pub(super) fn count(&self) -> usize {
        *self.0.borrow()
    }

    /// Waits until nothing is in progress; false when something still is at `deadline`.
    pub(super) async fn none(&self, deadline: Instant) -> bool {
        let mut count = self.0.subscribe();
        // The sender is `self`'s, so the wait ends only by its condition or by the deadline.
        timeout_at(deadline, count.wait_for(|count| *count == 0))
            .await
            .is_ok()
    }
}

/// One piece of work in progress.
#[derive(Debug)]
pub(super) struct InProgress(Progress);

impl Drop for InProgress {
    fn drop(&mut self) {
        self.0.0.send_modify(|count| *count -= 1);
    }
}
