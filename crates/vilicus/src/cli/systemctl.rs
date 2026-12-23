//! Where the CLI learns the cgroup of the Core's unit: systemd, through its own program (AD-24).
//!
//! The Core asks the units helper instead (D166), which serves the Core's user alone. The CLI is root
//! already, and must not depend on what the Core's user may have changed.

use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use vilicus_core::host_cli::{ControlGroup, PeerUnit, UnitCgroups};

const PROGRAM: &str = "/usr/bin/systemctl";

/// How long it may take. The client of the Core waits for longer.
const BOUND: Duration = Duration::from_secs(4);

/// Time between two looks at whether it ended.
const LOOK_AGAIN: Duration = Duration::from_millis(5);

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
    let deadline = Instant::now() + bound;
    let mut child = Command::new(program)
        .args(["show", "--property=ControlGroup", "--value", "--", unit])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Err(io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(LOOK_AGAIN);
    };
    let mut said = String::new();
    if let Some(output) = child.stdout.take() {
        output.take(MAX_ANSWER_LEN).read_to_string(&mut said)?;
    }
    match said.strip_suffix('\n') {
        Some(path) if status.success() && !path.contains(char::is_control) => Ok(path.to_owned()),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use super::*;

    /// A program in the place of systemd's, which runs `script`.
    fn program(label: &str, script: &str) -> PathBuf {
        let name = format!("vilicus-systemctl-{label}-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).expect("written");
        let mode = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(&path, mode).expect("set");
        path
    }

    fn said(label: &str, script: &str, bound: Duration) -> io::Result<String> {
        let program = program(label, script);
        // The kernel refuses to run a file another test's child still has open for writing.
        let said = loop {
            match control_group(&program, "vilicus-core.service", bound) {
                Err(error) if error.kind() == io::ErrorKind::ExecutableFileBusy => {}
                said => break said,
            }
        };
        std::fs::remove_file(program).expect("removed");
        said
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
