//! The Core with peer sockets, for the release gate on who may talk to it (Story 5.3), and the Core that
//! starts and stops the doubles of a plugin and of an AI process (Story 10.1). It asks the units helper, as the
//! product does.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use vilicus_core::instances::{AiRole, Instance};
use vilicus_core::process::{StartError, run_with_instances, run_with_peers};
use vilicus_core::sockets::{ControlGroup, PeerUnit, UnitCgroups, UnitsHelper, units_helper};

use vilicus_types::Id;

use crate::registry::HANDLERS;

/// The member of the AI process double.
const MEMBER: &str = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f";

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

/// Runs the Core, which has systemd start the plugin `plugin` and an AI process and stop them once the file
/// `until` exists, until SIGTERM.
pub(crate) fn run_instances(until: &str, plugin: &str) -> Result<(), StartError> {
    let plugin = Instance::plugin(plugin).expect("a name of a plugin");
    let member: Id = MEMBER.parse().expect("an id");
    let ai = Instance::ai(AiRole::Planner, member, "double").expect("a name of a provider");
    run_with_instances(HANDLERS, vec![plugin, ai], until.into())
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
