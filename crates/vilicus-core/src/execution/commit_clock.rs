//! The time the current thread spent in `COMMIT`, which a writer thread reports beside the time of
//! the whole write (Story 5.1, AC6).

use std::cell::Cell;
use std::time::Duration;

use vilicus_storage::CommitError;

use super::Commits;

thread_local! {
    static COMMITS: Cell<Commits> = const { Cell::new(Commits::NONE) };
}

/// Counts one `COMMIT` of this thread that took `duration` and ended as `committed`.
pub(crate) fn record(duration: Duration, committed: &Result<(), CommitError>) {
    COMMITS.with(|commits| commits.set(commits.get().and(duration, committed)));
}

/// The commits of this thread since the last call.
pub(crate) fn take() -> Commits {
    COMMITS.with(|commits| commits.replace(Commits::NONE))
}
