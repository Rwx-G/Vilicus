//! The one program the helper runs.

use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::request::Unit;

/// Longest cgroup path taken from systemd, which is the longest path of the kernel.
pub(crate) const MAX_PATH_LEN: usize = 4096;

/// Time between two looks at a program that closed its output and did not end yet.
const LOOK_AGAIN: Duration = Duration::from_millis(5);

/// The `ControlGroup` property of `unit`, empty while it has none; `None` when `program` does not say it
/// within `bound`. The program is killed then.
pub(crate) fn control_group(program: &Path, unit: &Unit, bound: Duration) -> Option<String> {
    let deadline = Instant::now() + bound;
    let mut child = Command::new(program)
        .args(["show", "--property=ControlGroup", "--value", "--"])
        .arg(unit.name())
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let output = output(&mut child, deadline);
    let succeeded = ended_well(&mut child, deadline);
    path(&output.filter(|_| succeeded)?)
}

/// What `child` writes until it closes its output, cut after one byte too many.
fn output(child: &mut Child, deadline: Instant) -> Option<Vec<u8>> {
    let stdout = child.stdout.take()?;
    let (sender, whole) = mpsc::channel();
    // Without a thread there is no output, and the child is killed.
    let reader = std::thread::Builder::new().spawn(move || {
        let mut read = Vec::new();
        // One more for the end of the line, and one to see that it is too long.
        let limit = MAX_PATH_LEN as u64 + 2;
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

/// The path on the one line of `output`, or no text.
fn path(output: &[u8]) -> Option<String> {
    let line = str::from_utf8(output).ok()?.strip_suffix('\n')?;
    let is_path = line.starts_with('/') && !line.contains(char::is_control);
    (line.len() <= MAX_PATH_LEN && (line.is_empty() || is_path)).then(|| line.to_owned())
}
