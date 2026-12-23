//! The Core with peer sockets, for the release gate on who may talk to it (Story 5.3). It asks the units
//! helper for a unit's cgroup, as the product does.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use vilicus_core::process::{StartError, run_with_peers};
use vilicus_core::sockets::{ControlGroup, PeerUnit, UnitCgroups, UnitsHelper, units_helper};

use crate::registry::HANDLERS;

/// While this file exists no question is asked, so that the gate has the time to give the pid
/// of a client to another process.
const HOLD: &str = "/run/vilicus-gate/hold";

/// Runs the Core with a socket for each of `units` until SIGTERM.
pub(crate) fn run(units: &[&str]) -> Result<(), StartError> {
    let units = units
        .iter()
        .map(|unit| PeerUnit::parse(unit).expect("a unit name"))
        .collect();
    run_with_peers(HANDLERS, units, Arc::new(Held(units_helper())))
}

/// The helper, asked once [`HOLD`] is gone.
struct Held(UnitsHelper);

impl UnitCgroups for Held {
    fn control_group<'a>(&'a self, unit: &'a PeerUnit) -> ControlGroup<'a> {
        Box::pin(async move {
            // It holds a worker of the runtime: the testbed has nowhere else to wait, and the gate asks
            // nothing else of the Core meanwhile.
            while Path::new(HOLD).exists() {
                std::thread::sleep(Duration::from_millis(10));
            }
            self.0.control_group(unit).await
        })
    }
}
