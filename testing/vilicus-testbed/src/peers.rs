//! The Core with peer sockets, for the release gate on who may talk to it (Story 5.3), and the Core that
//! starts and stops the doubles of a plugin and of an AI process (Story 10.1). It asks the units helper, as the
//! product does.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use vilicus_core::execution::Execution;
use vilicus_core::instances::{AiProcess, AiRole, Instance, Provider};
use vilicus_core::pipeline::Issuer;
use vilicus_core::process::{StartError, run_with_instances, run_with_peers};
use vilicus_core::sockets::{ControlGroup, PeerUnit, UnitCgroups, UnitsHelper, units_helper};
use vilicus_core::tokens::{self, Grant, Reach};
use vilicus_mod_reference::REFERENCE;
use vilicus_types::{ActionName, Id, ModuleName};

use crate::registry::HANDLERS;
use crate::replay;

/// The member both doubles act for.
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
    let member: Id = MEMBER.parse().expect("an id");
    // Nothing installed it, so it has no id of its own.
    let plugin = Instance::plugin(plugin, member).expect("a name of a plugin");
    let ai = Instance::ai(AiProcess {
        role: AiRole::Planner,
        member,
        provider: Provider::parse("double").expect("a name of a provider"),
    });
    let ai = ai.expect("a name of an instance");
    run_with_instances(
        HANDLERS,
        vec![plugin, ai],
        OneTool,
        |execution| async move { open_the_household(&execution).await },
        until.into(),
    )
}

/// Opens the shared partition with new files, for as long as the Core runs: the instance of the gate has no member who
/// unlocks it.
async fn open_the_household(execution: &Execution) {
    // Of this service alone, and gone with it.
    let directory = std::env::temp_dir().join("vilicus-gate-files");
    if directory.exists() {
        std::fs::remove_dir_all(&directory).expect("removed");
    }
    std::fs::create_dir(&directory).expect("made");
    replay::open(execution, &replay::new_files(&directory)).await;
}

/// Gives both doubles, as they connect, a token for one tool of the reference module: its other tool is for them to be
/// refused.
struct OneTool;

impl Issuer for OneTool {
    fn connected(&self, held: tokens::Held) {
        let member: Id = MEMBER.parse().expect("an id");
        let grant = Grant {
            // No task has an id here but the member's.
            task: member,
            member,
            modules: vec![ModuleName::from_static(REFERENCE.name)],
            partitions: vec![Reach::Household],
            actions: vec![ActionName::from_static("reference.list_items")],
        };
        // A connection that ended already has no use for one.
        let _ = held.issue(grant);
    }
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
