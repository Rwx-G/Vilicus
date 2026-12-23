//! Story 5.1: SIGTERM during a call of module code. The keys are wiped at once, the call commits,
//! its file closes with an empty write-ahead log, and the Core ends with status 0.

use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};

#[test]
fn a_call_running_at_sigterm_commits_after_the_keys_are_wiped() {
    let directory = std::env::temp_dir().join(format!("testbed-stop-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("scratch directory");
    let mut core = Command::new(env!("CARGO_BIN_EXE_vilicus-testbed"))
        .args(["core", "--stop-during-a-call"])
        .arg(&directory)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("started");
    let mut lines = BufReader::new(core.stdout.take().expect("piped")).lines();
    let mut line = || lines.next().expect("a line").expect("UTF-8");
    assert_eq!(line(), "the call runs");
    let sent = Command::new("sh")
        .args(["-c", &format!("kill -TERM {}", core.id())])
        .status()
        .expect("sh");
    assert!(sent.success());
    assert_eq!(line(), "committed: true, keys wiped: true");
    let status = core.wait().expect("ended");
    let mut messages = String::new();
    let mut stderr = core.stderr.take().expect("piped");
    stderr.read_to_string(&mut messages).expect("UTF-8");
    assert_eq!(status.code(), Some(0), "{messages}");
    assert!(messages.ends_with("vilicus core: stopped\n"), "{messages}");
    // A file that did not close in order would say so, and leave its log behind.
    assert_eq!(messages.lines().count(), 3, "{messages}");
    for entry in std::fs::read_dir(&directory).expect("read") {
        let entry = entry.expect("an entry");
        let name = entry.file_name().into_string().expect("UTF-8");
        let length = entry.metadata().expect("metadata").len();
        assert!(!name.ends_with("-wal") || length == 0, "{name}: {length}");
    }
    std::fs::remove_dir_all(&directory).expect("remove the scratch directory");
}
