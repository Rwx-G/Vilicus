//! The Core with a security delay that waits, for the release gate on `vilicus clock acknowledge`
//! (Story 5.6): no command of this version starts one. It runs on the installed paths, under the shipped
//! unit; the delay stays in `core.db` for the shipped Core, which the gate starts next.

use std::sync::Arc;

use vilicus_core::core_db::CorePaths;
use vilicus_core::deadlines::StartDeadline;
use vilicus_core::execution::Execution;
use vilicus_core::process::{StartError, run_with};
use vilicus_types::{Id, UtcMillis};

use crate::registry::HANDLERS;

/// Runs the Core until SIGTERM, with the veto delay of one change pending.
pub(crate) fn run() -> Result<(), StartError> {
    run_with(HANDLERS, CorePaths::installed(), None, start)
}

async fn start(execution: Arc<Execution>) {
    let change = Id::new_v7(UtcMillis::UNIX_EPOCH, [0x5a; 10]).expect("after the epoch");
    let core_db = execution.core_db().expect("the gate made core.db");
    let started = core_db
        .start_deadline(StartDeadline::AdultVeto { change, by: change })
        .await;
    println!("a delay is pending: {}", started.is_ok());
}
