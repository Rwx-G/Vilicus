//! A client that keeps the thread of a caller's socket waiting (`vilicus_peer::thread`).

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::time::Duration;

use vilicus_proto::egress::{EgressReply, EgressRequest};

use super::harness::{Harness, OTHER_PLUGIN, PLUGIN, data};
use super::{PUBLIC, eventually};

/// Passes TCP connections over the socket, whose last close waits so many seconds for data their other end
/// never takes (`SO_LINGER`). Several, each on a connection of its own: it is the last to close the one it does
/// not let go in time. Those closes wait in threads.
const PASS_LINGERING: &str = r#"
import array, socket, struct, sys, threading
listener = socket.create_server(("127.0.0.1", 0))
senders = []
for _ in range(12):
    sender = socket.create_connection(listener.getsockname())
    senders.append((sender, listener.accept()[0]))
    sender.setblocking(False)
    try:
        while True:
            sender.send(b"a" * 65536)
    except BlockingIOError:
        pass
    sender.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, int(sys.argv[2])))
for sender, _ in senders:
    passed = array.array("i", [sender.fileno()])
    # A refused client can be closed before it wrote: nothing was passed then, and another one tries.
    for _ in range(50):
        client = socket.socket(socket.AF_UNIX)
        client.connect(sys.argv[1])
        try:
            client.sendmsg([b"a"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, passed)])
            break
        except (BrokenPipeError, ConnectionResetError):
            client.close()
    threading.Thread(target=sender.close, daemon=True).start()
print("passed", flush=True)
sys.stdin.read()
"#;

/// Anybody who reaches the socket can do it, since a refused client is closed too. The proxy tells it, and
/// goes on serving the others: the end of the Core's connection would end their tunnels.
#[test]
fn a_caller_a_stranger_cuts_off_is_told_and_the_others_are_served() {
    is_told(
        "a_caller_a_stranger_cuts_off_is_told_and_the_others_are_served",
        600,
    );
}

/// None of the waits is as long as one that is told.
#[test]
fn a_caller_cut_off_by_many_short_waits_is_told() {
    is_told("a_caller_cut_off_by_many_short_waits_is_told", 3);
}

/// `name` is the test's own, and each close waits for `seconds`.
fn is_told(name: &str, seconds: u32) {
    const ALONE: &str = "VILICUS_EGRESS_STUCK_ALONE";
    // In a process of its own: a child another test starts would hold copies of these descriptors.
    if std::env::var_os(ALONE).is_none() {
        let name = format!("proxy::tests::stuck::{name}");
        let status = Command::new(std::env::current_exe().expect("this test"))
            .args(["--exact", &name, "--nocapture"])
            .env(ALONE, "1")
            .status();
        assert!(status.expect("run").success());
        return;
    }
    let (harness, mut core) = Harness::ruled();
    harness.resolver.script("allowed.test", PUBLIC);
    let mut other = harness.tunnel(OTHER_PLUGIN, "allowed.test:443");
    let mut stranger = Command::new("python3")
        .args(["-c", PASS_LINGERING])
        .arg(harness.socket(PLUGIN))
        .arg(seconds.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("started");
    let mut said = String::new();
    BufReader::new(stranger.stdout.take().expect("piped"))
        .read_line(&mut said)
        .expect("a line");
    assert_eq!(said, "passed\n");
    // Long enough for a read or a close that waits for nobody.
    std::thread::sleep(Duration::from_secs(5));
    eventually("told", || {
        match core
            .ask(EgressRequest::Health)
            .expect("the connection stays")
        {
            Ok(reply) => assert_eq!(reply, EgressReply::Healthy),
            Err(error) => return error.code.as_str() == "egress.caller_stuck",
        }
        false
    });
    other.echo(&data(b"still there"));
    harness.tunnel(OTHER_PLUGIN, "allowed.test:443");
    let _ = stranger.kill();
    let _ = stranger.wait();
}
