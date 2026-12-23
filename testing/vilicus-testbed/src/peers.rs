//! The Core with peer sockets, for the release gate on who may talk to it (Story 5.3). The gate asks
//! systemd for a unit's cgroup with `systemctl`, which the product does not.

use std::io;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use vilicus_core::process::{StartError, run_with_peers};
use vilicus_core::sockets::{ControlGroup, PeerUnit, UnitCgroups};

use crate::registry::HANDLERS;

/// While this file exists systemd's answer is held back, so that the gate has the time to give the pid
/// of a client to another process.
const HOLD: &str = "/run/vilicus-gate/hold";

/// Runs the Core with a socket for each of `units` until SIGTERM.
pub(crate) fn run(units: &[&str]) -> Result<(), StartError> {
    let units = units
        .iter()
        .map(|unit| PeerUnit::parse(unit).expect("a unit name"))
        .collect();
    run_with_peers(HANDLERS, units, Arc::new(Systemctl))
}

struct Systemctl;

impl UnitCgroups for Systemctl {
    fn control_group<'a>(&'a self, unit: &'a PeerUnit) -> ControlGroup<'a> {
        let unit = unit.to_string();
        Box::pin(async move {
            // It holds a worker of the runtime: the testbed has nowhere else to wait, and the gate asks
            // nothing else of the Core meanwhile.
            std::thread::spawn(move || {
                while Path::new(HOLD).exists() {
                    std::thread::sleep(Duration::from_millis(10));
                }
                control_group(&unit)
            })
            .join()
            .expect("asked")
        })
    }
}

fn control_group(unit: &str) -> io::Result<String> {
    let output = Command::new("systemctl")
        .args(["show", "--property=ControlGroup", "--value", unit])
        .output()?;
    if !output.status.success() {
        return Err(io::ErrorKind::Other.into());
    }
    let text = String::from_utf8(output.stdout).map_err(|_| io::ErrorKind::InvalidData)?;
    Ok(text.trim_end_matches('\n').to_owned())
}
