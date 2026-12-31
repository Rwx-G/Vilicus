//! Where the CLI learns the cgroup of the Core's unit: systemd, through its own program (AD-24).
//!
//! The Core asks the units helper instead (D166), which serves the Core's user alone. The CLI is root
//! already, and must not depend on what the Core's user may have changed.

use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;

use vilicus_core::host_cli::{ControlGroup, PeerUnit, UnitCgroups};

use super::program::{Program, Words};

const PROGRAM: &str = "/usr/bin/systemctl";

/// How long it may take. The client of the Core waits for longer.
const BOUND: Duration = Duration::from_secs(4);

/// Longest answer: the kernel's longest path and the end of the line. It fits a pipe, so the program
/// never waits for a reader.
const MAX_ANSWER_LEN: u64 = 4096 + 1;

/// The systemd of this host.
pub(crate) struct Systemctl;

impl UnitCgroups for Systemctl {
    /// It blocks, in a runtime that has nothing else to do.
    fn control_group<'a>(&'a self, unit: &'a PeerUnit) -> ControlGroup<'a> {
        Box::pin(async { control_group(Path::new(PROGRAM), unit.as_str(), BOUND) })
    }
}

/// What `program` says the cgroup of `unit` is: a path, or nothing while it has none.
fn control_group(program: &Path, unit: &str, bound: Duration) -> io::Result<String> {
    let mut said = String::new();
    let status = Program {
        path: program,
        bound,
        words: Words::Dropped,
        variables: &[],
    }
    .run(
        &["show", "--property=ControlGroup", "--value", "--", unit],
        &mut |_| Ok(()),
        &mut |output| {
            output
                .take(MAX_ANSWER_LEN)
                .read_to_string(&mut said)
                .map(drop)
        },
    )?;
    match said.strip_suffix('\n') {
        Some(path) if status.success() && !path.contains(char::is_control) => Ok(path.to_owned()),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// What a unit does, as systemd says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UnitState {
    Runs,
    /// It is not ready yet, or waits to be started again.
    Starts,
    Stops,
    Failed,
    Stopped,
    /// The host has no such unit.
    Missing,
}

/// What each of `units`, services without their kind, does.
pub(super) fn states<const N: usize>(units: &[&str; N]) -> io::Result<[UnitState; N]> {
    states_of(Path::new(PROGRAM), units, BOUND)
}

fn states_of<const N: usize>(
    program: &Path,
    units: &[&str; N],
    bound: Duration,
) -> io::Result<[UnitState; N]> {
    let mut said = String::new();
    let names = units.map(|unit| format!("{unit}.service"));
    let program = Program {
        path: program,
        bound,
        words: Words::Dropped,
        variables: &[],
    };
    let mut arguments = vec!["show", "--property=Id,LoadState,ActiveState", "--"];
    arguments.extend(names.iter().map(String::as_str));
    let status = program.run(&arguments, &mut |_| Ok(()), &mut |output| {
        let mut output = output.take(MAX_ANSWER_LEN);
        output.read_to_string(&mut said).map(drop)
    })?;
    let malformed = || io::Error::from(io::ErrorKind::InvalidData);
    if !status.success() {
        return Err(malformed());
    }
    let mut states = [UnitState::Missing; N];
    for (state, name) in states.iter_mut().zip(&names) {
        *state = state_in(&said, name).ok_or_else(malformed)?;
    }
    Ok(states)
}

/// The state of the unit `name` in what systemd said: for each unit its properties, and an empty line between two.
fn state_in(said: &str, name: &str) -> Option<UnitState> {
    let id = format!("Id={name}");
    let of_unit = said
        .split("\n\n")
        .find(|unit| unit.lines().any(|line| line == id))?;
    let value = |key: &str| of_unit.lines().find_map(|line| line.strip_prefix(key));
    if value("LoadState=")? == "not-found" {
        return Some(UnitState::Missing);
    }
    Some(match value("ActiveState=")? {
        "active" | "reloading" | "refreshing" => UnitState::Runs,
        "activating" => UnitState::Starts,
        "deactivating" => UnitState::Stops,
        "failed" => UnitState::Failed,
        "inactive" | "maintenance" => UnitState::Stopped,
        _ => return None,
    })
}

/// How long the Gateway may take to end and to be there again. Its unit bounds both.
const RESTART_BOUND: Duration = Duration::from_secs(180);

/// Has systemd start the Gateway again, and waits until it says that it is ready.
pub(super) fn restart_gateway() -> io::Result<()> {
    restart(Path::new(PROGRAM), RESTART_BOUND)
}

fn restart(program: &Path, bound: Duration) -> io::Result<()> {
    let program = Program {
        path: program,
        bound,
        words: Words::Shown,
        variables: &[],
    };
    // Not `reload-or-restart`: what was taken over ends with its process.
    let arguments = ["restart", "--", "vilicus-gateway.service"];
    let status = program.run(&arguments, &mut |_| Ok(()), &mut |_| Ok(()))?;
    status
        .success()
        .then_some(())
        .ok_or(io::ErrorKind::Other.into())
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::super::program::tests::with_script;
    use super::*;

    fn said(label: &str, script: &str, bound: Duration) -> io::Result<String> {
        with_script(label, script, |program| {
            control_group(program, "vilicus-core.service", bound)
        })
    }

    #[test]
    fn the_answer_of_systemd_is_taken_as_it_is() {
        let long = Duration::from_secs(30);
        let path = r"/system.slice/vilicus-core.service";
        let script = format!("echo '{path}'");
        assert_eq!(said("path", &script, long).expect("said"), path);
        assert_eq!(said("none", "echo", long).expect("said"), "");
        let expected = "show --property=ControlGroup --value -- vilicus-core.service";
        assert_eq!(
            said("arguments", "echo \"$*\"", long).expect("said"),
            expected
        );
        assert_eq!(
            said("nothing-inherited", "env | grep -c HOME", long).ok(),
            None
        );
    }

    /// Story 11.1, AC1: each unit has its own state, in whatever order systemd tells them, and an answer that leaves one
    /// out is none.
    #[test]
    fn the_state_of_each_unit_is_told() {
        let long = Duration::from_secs(30);
        let units = ["a", "b", "c"];
        let of = |label, script: &str| {
            with_script(label, script, |program| states_of(program, &units, long))
        };
        let unit = |name: &str, load: &str, active: &str| {
            format!("printf 'LoadState={load}\\nActiveState={active}\\nId={name}.service\\n\\n'\n")
        };
        for (word, state) in [
            ("active", UnitState::Runs),
            ("reloading", UnitState::Runs),
            ("activating", UnitState::Starts),
            ("deactivating", UnitState::Stops),
            ("failed", UnitState::Failed),
            ("inactive", UnitState::Stopped),
        ] {
            let script = unit("c", "loaded", word)
                + &unit("a", "not-found", "inactive")
                + &unit("b", "loaded", "active");
            let states = of(word, &script).expect("told");
            assert_eq!(states, [UnitState::Missing, UnitState::Runs, state]);
        }
        let two = unit("a", "loaded", "active") + &unit("b", "loaded", "active");
        for (label, script) in [
            ("one-is-missing", two.clone()),
            (
                "no-such-state",
                two.clone() + &unit("c", "loaded", "asleep"),
            ),
            ("it-failed", two + &unit("c", "loaded", "active") + "exit 1"),
        ] {
            assert!(of(label, &script).is_err(), "{label}");
        }
        let late = with_script("states-late", "exec sleep 60", |program| {
            states_of(program, &units, Duration::from_millis(200))
        });
        assert_eq!(late.expect_err("late").kind(), io::ErrorKind::TimedOut);
    }

    /// Story 8.4, AC11.
    #[test]
    fn the_gateway_is_another_process_afterwards() {
        let long = Duration::from_secs(30);
        let run =
            |label, script: &str| with_script(label, script, |program| restart(program, long));
        run(
            "restart",
            "test \"$*\" = 'restart -- vilicus-gateway.service'",
        )
        .expect("restarted");
        assert!(run("not-restarted", "exit 1").is_err());
    }

    #[test]
    fn anything_else_is_an_error() {
        let long = Duration::from_secs(30);
        for (label, script) in [
            ("failed", "echo /a; exit 1"),
            ("no-line", "printf /a"),
            ("control", "printf '/a\\033[2J\\n'"),
            ("two-lines", "echo /a; echo /b"),
            ("too-long", "printf '%05000d\\n' 0"),
        ] {
            assert!(said(label, script, long).is_err(), "{label}");
        }
        let began = Instant::now();
        let late = said("late", "exec sleep 60", Duration::from_millis(200));
        assert_eq!(late.expect_err("late").kind(), io::ErrorKind::TimedOut);
        assert!(began.elapsed() < long);
    }
}
