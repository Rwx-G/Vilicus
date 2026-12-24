//! The one program the helper runs, with the arguments written here and one name [`crate::request`] let
//! through.

use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::request::{Change, Instance, Unit};

/// Longest cgroup path taken from systemd, which is the longest path of the kernel.
pub(crate) const MAX_PATH_LEN: usize = 4096;

/// Longest output that is read: the longest path, with the names of both properties and a state.
const MAX_OUTPUT_LEN: usize = MAX_PATH_LEN + 256;

/// Time between two looks at a program that closed its output and did not end yet.
const LOOK_AGAIN: Duration = Duration::from_millis(5);

/// What systemd says of a unit.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct State {
    /// The path of its cgroup, empty while it has none.
    pub(crate) control_group: String,
    /// Whether it is up. A unit has its cgroup also while it starts and while it ends.
    pub(crate) is_active: bool,
}

/// The state of `unit`; `None` when `program` does not say it within `bound`.
pub(crate) fn state(program: &Path, unit: &Unit, bound: Duration) -> Option<State> {
    let arguments = ["show", "--property=ActiveState", "--property=ControlGroup"];
    parse(&run(program, &arguments, unit.name(), bound)?)
}

/// Has systemd queue `change` for `instance`; whether `program` said so within `bound`. If it did not,
/// systemd may have queued it all the same. Nobody waits for the unit: a stop lasts as long as the unit's own
/// time limit, which is above any bound here.
///
/// A start must not undo what the operator asked for. By default systemd cancels every job in the way of a new
/// one, so a start would cancel the stop of the Core that the templates depend on: `--job-mode=fail` has it
/// refuse instead, a stop of the instance itself in progress included. A stop keeps the default: it brings in
/// no unit but the instance, and cancels nothing but its start.
pub(crate) fn queue(program: &Path, change: Change, instance: &Instance, bound: Duration) -> bool {
    let mode = match change {
        Change::Start => "--job-mode=fail",
        Change::Stop => "--job-mode=replace",
    };
    let arguments = [
        change.verb(),
        mode,
        "--no-block",
        "--no-ask-password",
        "--quiet",
    ];
    run(program, &arguments, instance.name(), bound).is_some()
}

/// What `program` writes, run with `arguments` and then the name `unit`; `None` unless it ends with success
/// within `bound`. It is killed at that bound.
fn run(program: &Path, arguments: &[&str], unit: &str, bound: Duration) -> Option<Vec<u8>> {
    let deadline = Instant::now() + bound;
    let mut child = Command::new(program)
        .args(arguments)
        .args(["--", unit])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let output = output(&mut child, deadline);
    let succeeded = ended_well(&mut child, deadline);
    output.filter(|_| succeeded)
}

/// What `child` writes until it closes its output, cut after [`MAX_OUTPUT_LEN`] and one byte.
fn output(child: &mut Child, deadline: Instant) -> Option<Vec<u8>> {
    let stdout = child.stdout.take()?;
    let (sender, whole) = mpsc::channel();
    // Without a thread there is no output, and the child is killed.
    let reader = std::thread::Builder::new().spawn(move || {
        let mut read = Vec::new();
        let limit = MAX_OUTPUT_LEN as u64 + 1;
        let result = stdout.take(limit).read_to_end(&mut read).map(|_| read);
        let _ = sender.send(result);
    });
    reader.ok()?;
    let left = deadline.saturating_duration_since(Instant::now());
    whole.recv_timeout(left).ok()?.ok()
}

/// Whether `child` ends by itself by `deadline`, with success. It is gone when this returns.
fn ended_well(child: &mut Child, deadline: Instant) -> bool {
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(None) => std::thread::sleep(LOOK_AGAIN),
            Ok(Some(status)) => return status.success(),
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    false
}

/// The state in `output`, which has one line for each property, in an order of systemd's.
fn parse(output: &[u8]) -> Option<State> {
    let lines = str::from_utf8(output).ok()?.strip_suffix('\n')?;
    let (first, second) = lines.split_once('\n')?;
    let of = |name: &str| {
        let value = |line: &'_ str| line.strip_prefix(name).map(str::to_owned);
        value(first).or_else(|| value(second))
    };
    let (state, path) = (of("ActiveState=")?, of("ControlGroup=")?);
    let is_state = !state.is_empty() && state.bytes().all(|byte| byte.is_ascii_lowercase());
    let is_path = path.starts_with('/') && !path.contains(char::is_control);
    (is_state && path.len() <= MAX_PATH_LEN && (path.is_empty() || is_path)).then_some(State {
        control_group: path,
        is_active: matches!(state.as_str(), "active" | "reloading" | "refreshing"),
    })
}
