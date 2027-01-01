//! The Core with peer sockets, for the release gate on who may talk to it (Story 5.3), and the Core that
//! starts and stops the doubles of a plugin and of an AI process (Story 10.1). It asks the units helper, as the
//! product does.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use vilicus_core::instances::{AiProcess, AiRole, Instance, Provider};
use vilicus_core::process::{StartError, run_with_instances, run_with_peers};
use vilicus_core::sockets::{
    ControlGroup, PeerUnit, Tools, UnitCgroups, UnitsHelper, units_helper,
};
use vilicus_core::tokens::{self, Caller, Grant, Reach};
use vilicus_proto::mcp::{Arguments, Fault, Object, Tool};
use vilicus_types::{ActionName, ClientError, Id};

use crate::registry::HANDLERS;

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
    let plugin = Instance::plugin(plugin).expect("a name of a plugin");
    let member: Id = MEMBER.parse().expect("an id");
    let ai = Instance::ai(AiProcess {
        role: AiRole::Planner,
        member,
        provider: Provider::parse("double").expect("a name of a provider"),
    });
    let ai = ai.expect("a name of an instance");
    run_with_instances(HANDLERS, vec![plugin, ai], Arc::new(Repeat), until.into())
}

/// The one tool of both doubles, each of which is given a capability token as it connects (Story 10.2). No tool of a
/// module is served before the pipeline holds a call to the scope of its token (Story 10.3).
struct Repeat;

/// Its arguments, a closed type as those of every tool.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Repeated {
    text: String,
}

impl Tools for Repeat {
    fn connected(&self, held: tokens::Held) {
        let member: Id = MEMBER.parse().expect("an id");
        let grant = Grant {
            // No task has an id here but the member's.
            task: member,
            member,
            modules: Vec::new(),
            partitions: vec![Reach::Own],
            actions: vec![ActionName::from_static("double.repeat")],
        };
        // A connection that ended already has no use for one.
        let _ = held.issue(grant);
    }

    fn list(&self, _: &Caller) -> Vec<Tool> {
        vec![Tool {
            name: "repeat",
            description: "Gives the text back.",
            input_schema: serde_json::json!({
                "type": "object",
                "properties": { "text": { "type": "string" } },
                "required": ["text"],
                "additionalProperties": false,
            }),
        }]
    }

    async fn call(
        &self,
        _: &Caller,
        name: &str,
        arguments: Arguments,
    ) -> Result<Result<Object, ClientError>, Fault> {
        if name != "repeat" {
            return Err(Fault::InvalidParams);
        }
        let Repeated { text } = arguments.read()?;
        Ok(Ok([("text".to_owned(), text.into())].into_iter().collect()))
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
