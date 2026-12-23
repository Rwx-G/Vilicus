//! Story 5.1, AC3: a Core whose main loop hangs, or whose runtime workers all do, stops its
//! keep-alives. The release gate `testbed-hung-core-is-restarted` (`ci/release_gates.toml`) then
//! sees systemd restart it.

use std::io::ErrorKind;
use std::os::unix::net::UnixDatagram;
use std::process::{Command, Stdio};
use std::time::Duration;

const LONG: Duration = Duration::from_secs(30);

/// The `WatchdogSec=` given: the Core's tick is then a tenth of a second.
const WATCHDOG: Duration = Duration::from_secs(1);

fn keep_alives_stop(hang: &str) {
    let path = std::env::temp_dir().join(format!("testbed-{hang}-{}", std::process::id()));
    let systemd = UnixDatagram::bind(&path).expect("bound");
    let mut core = Command::new(env!("CARGO_BIN_EXE_vilicus-testbed"))
        .args(["core", "--hang", hang])
        .env("NOTIFY_SOCKET", &path)
        .env("WATCHDOG_USEC", WATCHDOG.as_micros().to_string())
        .stderr(Stdio::null())
        .spawn()
        .expect("started");
    let told = |bound| {
        let mut buffer = [0; 64];
        systemd.set_read_timeout(Some(bound)).expect("timeout");
        let length = systemd.recv(&mut buffer)?;
        Ok::<_, std::io::Error>(String::from_utf8_lossy(&buffer[..length]).into_owned())
    };
    assert_eq!(told(LONG).expect("told"), "READY=1\n");
    assert_eq!(told(LONG).expect("told"), "WATCHDOG=1\n");
    // The turns before the hang, then silence for longer than the watchdog.
    let mut after = 0;
    let silence = loop {
        match told(3 * WATCHDOG) {
            Ok(state) => assert_eq!(state, "WATCHDOG=1\n"),
            Err(error) => break error,
        }
        after += 1;
        assert!(after < 10, "the keep-alives go on");
    };
    assert_eq!(silence.kind(), ErrorKind::WouldBlock);
    assert!(core.try_wait().expect("status").is_none(), "it hangs");
    core.kill().expect("killed");
    core.wait().expect("ended");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn a_hung_main_loop_stops_the_keep_alives() {
    keep_alives_stop("main-loop");
}

#[test]
fn hung_workers_stop_the_keep_alives() {
    keep_alives_stop("workers");
}
