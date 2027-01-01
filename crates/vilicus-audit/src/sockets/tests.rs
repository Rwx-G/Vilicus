//! Story 6.1, AC1, AC3 and AC6: who is served on each socket, what is answered, and the end of the writer.
//! The clients are of this process, whose unit the test names; other units and users are the gate's
//! (`ci/vm/gates/audit_writer.sh`).

use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream as Socket;
use std::time::Instant;

use tokio::runtime::Runtime;
use vilicus_peer::ControlGroup;
use vilicus_proto::audit::{
    AuditAdminMessage, AuditAdminReply, AuditCheckStep, AuditEntry, AuditFinding, AuditMessage,
    AuditPosition, AuditReading, AuditReply,
};
use vilicus_proto::message::Hello;
use vilicus_types::RetryClass;

use super::*;
use crate::store::tests::{begun, directory, entry, id, request};

/// Says that the Core's unit has the cgroup `/core.service`.
struct Helper;

impl UnitCgroups for Helper {
    fn control_group<'a>(&'a self, unit: &'a PeerUnit) -> ControlGroup<'a> {
        assert_eq!(unit.as_str(), CORE_UNIT);
        Box::pin(async { Ok("/core.service".to_owned()) })
    }
}

/// A writer that serves, in a runtime of its own.
struct Running {
    runtime: Runtime,
    directory: PathBuf,
    cgroups: PathBuf,
    stop: Stop,
    served: tokio::task::JoinHandle<io::Result<()>>,
    store: Arc<Mutex<Store>>,
    writer: Arc<Writer>,
}

const WAITS: Waits = Waits {
    answer: Duration::from_secs(2),
    again: Duration::from_millis(10),
};

/// Serves with `pid` as the one process of the Core's unit, and `admin` as the user of root.
fn running(label: &str, pid: u32, admin: u32, last_entries: Duration) -> Running {
    let (_, store) = begun(label);
    let store = Arc::new(Mutex::new(store));
    let cgroups = directory("cgroups");
    fs::create_dir(cgroups.join("core.service")).expect("made");
    fs::write(
        cgroups.join("core.service/cgroup.procs"),
        format!("{pid}\n"),
    )
    .expect("written");
    let directory = directory("run");
    let stop = Stop::default();
    let writer = Writer::new(
        Arc::clone(&store),
        Arc::new(Helper),
        cgroups.clone(),
        WAITS,
        admin,
        stop.clone(),
    )
    .expect("a writer");
    let writer = Arc::new(writer);
    let runtime = Runtime::new().expect("a runtime");
    let served = {
        let _entered = runtime.enter();
        let sockets = Sockets::listen(&directory).expect("listening");
        runtime.spawn(Arc::clone(&writer).serve(sockets, last_entries))
    };
    Running {
        runtime,
        directory,
        cgroups,
        stop,
        served,
        store,
        writer,
    }
}

/// Of a file made here: `/proc/self` is root's once the process is hardened.
fn own_uid() -> u32 {
    MetadataExt::uid(&fs::metadata(directory("uid")).expect("found"))
}

const LONG: Duration = Duration::from_secs(20);

fn for_core(label: &str) -> Running {
    running(label, std::process::id(), own_uid(), LONG)
}

struct Client(Socket);

impl Client {
    fn connect(running: &Running, socket: &str) -> io::Result<Self> {
        let stream = Socket::connect(running.directory.join(socket))?;
        stream.set_read_timeout(Some(LONG))?;
        Ok(Self(stream))
    }

    fn hello(mut self, protocol: &str, unit: &str) -> (Self, Option<HelloReply>) {
        self.send(&Hello {
            protocol: protocol.to_owned(),
            versions: vec![FIRST_VERSION],
            unit: unit.to_owned(),
            build: "test".to_owned(),
        });
        let reply = self.receive();
        (self, reply)
    }

    /// Of the Core, let in.
    fn core(running: &Running) -> Self {
        let client = Self::connect(running, "append.sock").expect("connected");
        let (client, reply) = client.hello(AUDIT_PROTOCOL, CORE_UNIT);
        assert_eq!(reply, Some(HelloReply::Accepted(FIRST_VERSION)));
        client
    }

    fn send(&mut self, message: &impl Wire) {
        // One that was refused is closed already.
        let _ = frame::write_message(&mut self.0, KIND, message);
    }

    /// The next message; `None` once the writer closed the connection.
    fn receive<T: Wire>(&mut self) -> Option<T> {
        match frame::read_message(&mut self.0, KIND) {
            Ok(message) => Some(message),
            Err(frame::FrameError::Io(error)) if error.kind() != io::ErrorKind::WouldBlock => None,
            Err(error) => panic!("{error}"),
        }
    }

    fn append(&mut self, entry: AuditEntry) -> Option<Result<AuditPosition, String>> {
        self.send(&AuditMessage::Request(request(entry)));
        let Message::Response(response) = self.receive::<AuditMessage>()? else {
            panic!("no answer");
        };
        Some(match response.result {
            Ok(AuditReply::Recorded(receipt)) => Ok(receipt.position),
            Ok(other) => panic!("{other:?}"),
            Err(error) => Err(error.code.to_string()),
        })
    }
}

/// Whether the writer closed the connection before the client's own patience ended.
fn is_closed(client: &mut Client) -> bool {
    match client.0.read(&mut [0]) {
        Ok(count) => count == 0,
        Err(error) => error.kind() != io::ErrorKind::WouldBlock,
    }
}

#[test]
fn the_core_appends_and_root_sees_where_the_log_ends() {
    let running = for_core("serve");
    let mut core = Client::core(&running);
    let first = core.append(entry(1)).expect("answered").expect("recorded");
    let second = core.append(entry(2)).expect("answered").expect("recorded");
    assert_eq!((first.sequence, second.sequence), (1, 2));
    // Its connection was lost with the answer: it sends the entry again on another.
    drop(core);
    let mut core = Client::core(&running);
    assert_eq!(core.append(entry(2)), Some(Ok(second)));

    let admin = Client::connect(&running, "admin/admin.sock").expect("connected");
    let (mut admin, reply) = admin.hello(AUDIT_ADMIN_PROTOCOL, "cli");
    assert_eq!(reply, Some(HelloReply::Accepted(FIRST_VERSION)));
    admin.send(&AuditAdminRequest::Status.message(id(9)));
    let Some(AuditAdminMessage::Response(response)) = admin.receive() else {
        panic!("no answer");
    };
    let AuditAdminReply::Status { opening, head } = response.result.expect("open") else {
        panic!("no status");
    };
    assert_eq!((response.request_id, head), (id(9), second));

    // Story 6.4: the chain, on the same connection.
    let step = AuditCheckStep::default();
    admin.send(&AuditAdminRequest::Check(step).message(id(10)));
    let Some(AuditAdminMessage::Response(response)) = admin.receive() else {
        panic!("no answer");
    };
    let log = opening.log;
    let whole = AuditAdminReply::Found(AuditFinding::Whole { log, head });
    assert_eq!(response.result, Ok(whole));
}

/// Story 6.4: a check that goes on keeps what else root asks waiting, and not the Core: the writer has one
/// thread for each.
#[test]
fn root_is_answered_one_question_at_a_time() {
    let running = for_core("turns");
    let asking = |last| {
        let admin = Client::connect(&running, "admin/admin.sock").expect("connected");
        let (mut admin, _) = admin.hello(AUDIT_ADMIN_PROTOCOL, "cli");
        admin.send(&AuditAdminRequest::Check(AuditCheckStep::default()).message(id(last)));
        admin
    };
    let turn = running.runtime.block_on(running.writer.root_turn.acquire());
    let mut admin = asking(9);
    let wait = Duration::from_millis(300);
    admin.0.set_read_timeout(Some(wait)).expect("set");
    let waited = admin.0.read(&mut [0]).expect_err("no answer");
    assert_eq!(waited.kind(), io::ErrorKind::WouldBlock);
    let mut core = Client::core(&running);
    assert!(matches!(core.append(entry(1)), Some(Ok(_))));
    drop(turn);
    admin.0.set_read_timeout(Some(LONG)).expect("set");
    assert!(matches!(
        admin.receive(),
        Some(AuditAdminMessage::Response(_))
    ));
}

fn check_chain(core: &mut Client, last: u8, after: Option<AuditPosition>) {
    core.send(&AuditRequest::check_chain(id(last), after));
}

/// Story 11.1, AC7: the Core is told how the chain stands and up to where, and nothing of an entry.
#[test]
fn the_core_has_the_chain_checked() {
    let running = for_core("core-check");
    let mut core = Client::core(&running);
    let first = core.append(entry(1)).expect("answered").expect("recorded");
    let head = core.append(entry(2)).expect("answered").expect("recorded");
    core.send(&AuditRequest::check(id(8)));
    let Some(AuditMessage::Response(response)) = core.receive() else {
        panic!("no answer");
    };
    let Ok(AuditReply::Ready(log)) = response.result else {
        panic!("no log");
    };
    for after in [None, Some(first)] {
        check_chain(&mut core, 9, after);
        let Some(AuditMessage::Response(response)) = core.receive() else {
            panic!("no answer");
        };
        let whole = AuditReply::Found(AuditFinding::Whole { log, head });
        assert_eq!(response.result, Ok(whole));
    }
}

/// Story 11.1, AC7: with a check on each connection it can have, the Core keeps root waiting for one step.
#[test]
fn root_waits_for_one_step_of_the_core() {
    let running = for_core("core-turns");
    let writer = &running.writer;
    let turn = running.runtime.block_on(writer.root_turn.acquire());
    let mut asking: Vec<Client> = (0..CONNECTIONS).map(|_| Client::core(&running)).collect();
    let short = Duration::from_millis(300);
    for core in &mut asking {
        check_chain(core, 9, None);
        core.0.set_read_timeout(Some(short)).expect("set");
    }
    // They wait before root does.
    std::thread::sleep(short);
    let next = running.runtime.block_on(async {
        let next = writer.root_turn.acquire();
        drop(turn);
        tokio::time::timeout(LONG, next).await.expect("in turn")
    });
    let begun = Instant::now();
    let mut answered = 0;
    while answered == 0 {
        assert!(begun.elapsed() < LONG, "no step ended");
        for core in &mut asking {
            answered += u32::from(core.0.read(&mut [0; 512]).is_ok());
        }
    }
    assert_eq!(answered, 1);
    drop(next);
}

/// Story 11.10: while as many readings wait as the Core can have, one thread is left for the entries.
#[test]
fn entries_are_recorded_while_readings_wait() {
    let running = for_core("core-reads");
    let writer = &running.writer;
    let turn = running.runtime.block_on(writer.root_turn.acquire());
    let mut asking: Vec<Client> = (1..CONNECTIONS).map(|_| Client::core(&running)).collect();
    let reading = AuditReading {
        member: id(200),
        before: None,
        most: 1,
    };
    for core in &mut asking {
        core.send(&AuditRequest::read(id(9), reading));
    }
    std::thread::sleep(Duration::from_millis(300));
    let mut core = Client::core(&running);
    assert!(matches!(core.append(entry(1)), Some(Ok(_))));
    drop(turn);
    for core in &mut asking {
        let Some(AuditMessage::Response(response)) = core.receive() else {
            panic!("no answer");
        };
        let Ok(AuditReply::Read(page)) = response.result else {
            panic!("no page");
        };
        assert_eq!((page.entries, page.reached), (vec![entry(1)], 0));
    }
}

/// AC1: a process the kernel does not list in the Core's cgroup reads not even a refusal.
#[test]
fn a_process_of_another_unit_is_refused_on_the_append_socket() {
    let running = running("other-unit", 1, own_uid(), LONG);
    let client = Client::connect(&running, "append.sock").expect("connected");
    let (mut client, reply) = client.hello(AUDIT_PROTOCOL, CORE_UNIT);
    assert_eq!(reply, None);
    assert_eq!(client.append(entry(1)), None);
    assert_eq!(store_entries(&running.store), 0);
}

fn store_entries(store: &Mutex<Store>) -> u64 {
    let status = Request {
        request_id: id(1),
        call_id: None,
        body: AuditAdminRequest::Status,
    };
    match Store::administer(store, status).expect("open") {
        AuditAdminReply::Status { head, .. } => head.sequence,
        other => panic!("{other:?}"),
    }
}

/// AC1: any user but root, the Core's unit included.
#[test]
fn a_user_that_is_not_root_is_refused_on_the_admin_socket() {
    let running = running("other-user", std::process::id(), own_uid() + 1, LONG);
    let client = Client::connect(&running, "admin/admin.sock").expect("connected");
    let (_, reply) = client.hello(AUDIT_ADMIN_PROTOCOL, "cli");
    assert_eq!(reply, None);
}

/// AC1: the connection ends with the process that was verified, though a child of it holds the socket.
#[test]
fn a_connection_ends_with_the_process_that_made_it() {
    let mut hello = Vec::new();
    let of_core = Hello {
        protocol: AUDIT_PROTOCOL.to_owned(),
        versions: vec![FIRST_VERSION],
        unit: CORE_UNIT.to_owned(),
        build: "test".to_owned(),
    };
    frame::write_message(&mut hello, KIND, &of_core).expect("framed");
    let hello: String = hello.iter().map(|byte| format!("{byte:02x}")).collect();
    // The parent leaves once it was answered; the child then reads until the writer closes. A child has no alarm of
    // its parent's.
    let script = r#"use Socket; $| = 1; alarm 30; <STDIN>; socket(my $s, AF_UNIX, SOCK_STREAM, 0);
        connect($s, pack_sockaddr_un($ARGV[0])) or die; syswrite($s, pack("H*", $ARGV[1]));
        sysread($s, my $answer, 4096) or die; print "answered\n"; exit if fork; alarm 30;
        print sysread($s, $answer, 1) ? "read\n" : "closed\n""#;
    let running = running("child", 1, own_uid(), LONG);
    let mut parent = std::process::Command::new("perl")
        .args(["-e", script])
        .arg(running.directory.join("append.sock"))
        .arg(hello)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("perl");
    let procs = running.cgroups.join("core.service/cgroup.procs");
    fs::write(procs, format!("{}\n", parent.id())).expect("written");
    let began = Instant::now();
    io::Write::write_all(&mut parent.stdin.take().expect("piped"), b"go\n").expect("told");
    let mut said = String::new();
    let mut output = parent.stdout.take().expect("piped");
    output.read_to_string(&mut said).expect("read");
    assert_eq!(said, "answered\nclosed\n");
    assert!(began.elapsed() < LONG);
    parent.wait().expect("ended");
}

#[test]
fn each_socket_speaks_its_protocol_to_the_unit_it_expects() {
    let running = for_core("hello");
    let connect = |socket| Client::connect(&running, socket).expect("connected");
    let (_, reply) = connect("append.sock").hello(AUDIT_ADMIN_PROTOCOL, CORE_UNIT);
    let unknown = HelloReply::Refused(vilicus_proto::message::HelloRefusal::UnknownProtocol);
    assert_eq!(reply, Some(unknown));
    let (_, reply) = connect("admin/admin.sock").hello(AUDIT_PROTOCOL, "cli");
    assert_eq!(reply, Some(unknown));
    let (_, reply) = connect("append.sock").hello(AUDIT_PROTOCOL, "vilicus-gateway.service");
    assert_eq!(reply, None);
    // A request of the other socket is no message of this one.
    let mut core = Client::core(&running);
    core.send(&AuditAdminRequest::Status.message(id(9)));
    assert!(is_closed(&mut core));
}

#[test]
fn an_error_says_whether_to_send_the_entry_again() {
    let running = for_core("errors");
    let mut core = Client::core(&running);
    core.append(entry(1)).expect("answered").expect("recorded");
    let changed = AuditEntry {
        at: vilicus_types::UtcMillis::UNIX_EPOCH,
        ..entry(1)
    };
    let conflict = core.append(changed).expect("answered");
    assert_eq!(conflict, Err("audit.conflict".to_owned()));
    running.store.lock().expect("held").close();
    core.send(&AuditMessage::Request(request(entry(2))));
    let Some(AuditMessage::Response(response)) = core.receive() else {
        panic!("no answer");
    };
    let error = response.result.expect_err("closed");
    assert_eq!(error.retry_class, RetryClass::Retryable);
}

#[test]
fn a_frame_too_long_or_that_does_not_come_closes_the_connection() {
    let running = for_core("frames");
    let mut core = Client::core(&running);
    let too_long = (KIND.max_message_len() + 1).to_be_bytes();
    io::Write::write_all(&mut core.0, &too_long).expect("sent");
    assert!(is_closed(&mut core));
    let mut unfinished = Client::core(&running);
    io::Write::write_all(&mut unfinished.0, &[0, 0, 0, 9, 1]).expect("sent");
    let mut silent = Client::connect(&running, "append.sock").expect("connected");
    let began = Instant::now();
    assert!(is_closed(&mut unfinished));
    assert!(is_closed(&mut silent));
    assert!(began.elapsed() >= PATIENCE - Duration::from_secs(1));
}

/// A client that asks and never takes the answers does not hold the writer.
#[test]
fn an_answer_that_nobody_takes_closes_the_connection() {
    let running = for_core("untaken");
    let mut core = Client::core(&running);
    core.0.set_write_timeout(Some(LONG)).expect("set");
    let mut pings = Vec::new();
    for _ in 0..1024 {
        frame::write_message(&mut pings, KIND, &AuditMessage::Ping).expect("framed");
    }
    let began = Instant::now();
    // Both directions fill up, then the writer gives up its answer.
    let error = loop {
        if let Err(error) = io::Write::write_all(&mut core.0, &pings) {
            break error;
        }
    };
    // The end that closes with something left to read says so as a reset.
    let is_closed =
        [io::ErrorKind::BrokenPipe, io::ErrorKind::ConnectionReset].contains(&error.kind());
    assert!(is_closed, "{error}");
    assert!(began.elapsed() >= PATIENCE - Duration::from_secs(1));
}

/// A client past the places of the socket waits until one of them leaves.
#[test]
fn a_socket_serves_so_many_clients_at_once() {
    let running = for_core("places");
    let mut served: Vec<Client> = (0..CONNECTIONS).map(|_| Client::core(&running)).collect();
    let mut next = Client::connect(&running, "append.sock").expect("connected");
    next.send(&Hello {
        protocol: AUDIT_PROTOCOL.to_owned(),
        versions: vec![FIRST_VERSION],
        unit: CORE_UNIT.to_owned(),
        build: "test".to_owned(),
    });
    let short = Duration::from_millis(500);
    next.0.set_read_timeout(Some(short)).expect("set");
    let error = next.0.read(&mut [0]).expect_err("nobody answers");
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    served.pop();
    next.0.set_read_timeout(Some(LONG)).expect("set");
    assert_eq!(next.receive(), Some(HelloReply::Accepted(FIRST_VERSION)));
}

/// AC6: the word to stop closes the door and leaves the Core that is in.
#[test]
fn a_writer_that_stops_serves_the_core_it_has_until_it_leaves() {
    let running = for_core("stop");
    let mut core = Client::core(&running);
    running.stop.begin();
    let deadline = Instant::now() + LONG;
    for socket in ["append.sock", "admin/admin.sock"] {
        while Client::connect(&running, socket).is_ok() {
            assert!(Instant::now() < deadline, "{socket} still takes clients");
        }
    }
    let place = core.append(entry(1)).expect("served").expect("recorded");
    assert_eq!(place.sequence, 1);
    assert!(!running.served.is_finished());
    drop(core);
    let served = running.runtime.block_on(running.served);
    served.expect("ran").expect("served");
    assert!(Instant::now() < deadline, "it waited for its bound");
    assert_eq!(store_entries(&running.store), 1);
}

#[test]
fn a_core_that_does_not_leave_is_waited_for_no_longer_than_the_bound() {
    let bound = Duration::from_millis(300);
    let running = running("bound", std::process::id(), own_uid(), bound);
    let _core = Client::core(&running);
    let began = Instant::now();
    running.stop.begin();
    let served = running.runtime.block_on(running.served);
    served.expect("ran").expect("served");
    assert!(began.elapsed() >= bound && began.elapsed() < LONG);
}

/// The kernel refuses a user outside the group before the writer sees it.
#[test]
fn the_sockets_are_for_the_group_and_for_the_owner() {
    let running = for_core("modes");
    let mode = |name: &str| {
        let found = fs::metadata(running.directory.join(name)).expect("found");
        found.permissions().mode() & 0o777
    };
    assert_eq!(mode("append.sock"), APPEND_MODE);
    assert_eq!(mode("admin"), ADMIN_DIRECTORY_MODE);
    assert_eq!(mode("admin/admin.sock"), ADMIN_MODE);
}

/// AC6: longer than the Core may take to stop, and shorter than systemd waits for the writer.
#[test]
fn the_last_entries_have_longer_than_the_core_takes_to_stop() {
    let seconds = |unit: &str| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/systemd")
            .join(unit);
        let text = fs::read_to_string(path).expect("a unit file");
        let value = text
            .lines()
            .find_map(|line| line.strip_prefix("TimeoutStopSec="));
        Duration::from_secs(value.expect("a bound").trim().parse().expect("seconds"))
    };
    assert!(LAST_ENTRIES > seconds("vilicus-core.service"));
    assert!(LAST_ENTRIES < seconds("vilicus-audit.service"));
}
