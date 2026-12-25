//! Story 5.5, AC5: what the Core gives the egress proxy, and when it tells that the proxy does not work.
//! The proxy here is a thread of the test, which answers as the test says; the product proxy and the Core
//! meet in the release gate.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream as Socket};
use std::path::Path;
use std::sync::mpsc::{Receiver, Sender, channel};

use vilicus_proto::message::{FIRST_VERSION, Hello, HelloReply, Response};
use vilicus_proto::{SocketKind, frame};
use vilicus_storage::AlertRecipient;
use vilicus_types::{ClientError, ErrorCode, Id, MessageKey, RetryClass, UtcMillis};

use super::*;
use crate::push::tests::destination;
use crate::sockets::tests::{runtime, scratch};

const KIND: SocketKind = SocketKind::Control;

/// Far above what any step of these tests takes.
const LONG: Duration = Duration::from_secs(20);

const BOUNDS: Bounds = Bounds {
    every: Duration::from_millis(200),
    again: Duration::from_millis(10),
    answer: Duration::from_millis(400),
};

/// Checks so far apart that only the first is made.
const ONE_CHECK: Bounds = Bounds {
    every: Duration::from_secs(3600),
    ..BOUNDS
};

const ALONE: &str = "VILICUS_TEST_EGRESS_ALONE";

type Answer = fn(&EgressRequest) -> Option<Result<EgressReply, ClientError>>;

fn right(request: &EgressRequest) -> Option<Result<EgressReply, ClientError>> {
    Some(Ok(match request {
        EgressRequest::Configure(_) => EgressReply::Configured,
        EgressRequest::Health => EgressReply::Healthy,
    }))
}

/// Serves one client of `listener`, and tells `asked` each request. It leaves when `answer` gives none.
fn serve(listener: &UnixListener, asked: &Sender<EgressRequest>, answer: Answer) -> Option<()> {
    serve_as(listener, asked, answer, |id| id)
}

/// The same, for the request `answered` makes of the one asked.
fn serve_as(
    listener: &UnixListener,
    asked: &Sender<EgressRequest>,
    answer: Answer,
    answered: fn(Id) -> Id,
) -> Option<()> {
    let (mut client, _) = listener.accept().ok()?;
    let hello: Hello = frame::read_message(&mut client, KIND).ok()?;
    assert_eq!(
        (hello.protocol.as_str(), hello.unit.as_str()),
        (EGRESS_PROTOCOL, UNIT)
    );
    let accepted = HelloReply::Accepted(FIRST_VERSION);
    frame::write_message(&mut client, KIND, &accepted).ok()?;
    loop {
        let message: EgressMessage = frame::read_message(&mut client, KIND).ok()?;
        let Message::Request(request) = message else {
            panic!("the Core asks: {message:?}");
        };
        asked.send(request.body.clone()).ok()?;
        let result = answer(&request.body);
        let reply = EgressMessage::Response(Response {
            request_id: answered(request.request_id),
            result: result?,
        });
        frame::write_message(&mut client, KIND, &reply).ok()?;
    }
}

/// A proxy that serves one client after another, and what it was asked.
fn proxy(socket: &Path, answer: Answer) -> Receiver<EgressRequest> {
    let listener = UnixListener::bind(socket).expect("bound");
    let (asked, requests) = channel();
    std::thread::spawn(move || {
        loop {
            serve(&listener, &asked, answer);
        }
    });
    requests
}

struct Core {
    runtime: tokio::runtime::Runtime,
    alerts: Arc<Alerts>,
    socket: PathBuf,
    stop: Stop,
}

impl Core {
    fn new() -> Self {
        let directory = scratch();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).expect("set");
        Self {
            runtime: runtime(),
            alerts: Arc::default(),
            socket: directory.join("control.sock"),
            stop: Stop::default(),
        }
    }

    fn watch(&self, bounds: Bounds) -> EgressProxy {
        let (alerts, stop) = (Arc::clone(&self.alerts), self.stop.clone());
        EgressProxy::watch_at(
            self.socket.clone(),
            self.runtime.handle(),
            alerts,
            stop,
            bounds,
        )
        .expect("a thread")
    }

    fn is_told(&self) -> bool {
        self.alerts.raised() == [InstanceAdminAlert::EgressProxyAway.into()]
    }

    /// Waits until the alert is raised.
    fn told_after(&self) -> Duration {
        let start = std::time::Instant::now();
        while !self.is_told() {
            assert!(start.elapsed() < LONG, "no alert");
            std::thread::sleep(Duration::from_millis(5));
        }
        start.elapsed()
    }
}

/// What the Core may reach is what its destinations are, each once, and it knows when that is in force.
#[test]
fn the_core_reaches_the_servers_of_its_destinations() {
    let core = Core::new();
    let asked = proxy(&core.socket, right);
    let egress = core.watch(BOUNDS);
    let of = |host: &str, range: Option<&str>| PushDestinationRow {
        host: host.to_owned(),
        private_range: range.map(str::to_owned),
        ..destination(AlertRecipient::InstanceAdmin, false)
    };
    let destinations = [
        of("push.example.org", None),
        of("push.example.org", None),
        of("home.example.org", None),
        of("home.example.org", Some("10.0.0.0/24")),
        of("home.example.org", Some("10.0.1.0/24")),
        of("bad.example.org", Some("127.0.0.0/8")),
    ];
    for _ in 0..2 {
        assert!(core.runtime.block_on(egress.let_core_reach(&destinations)));
    }
    let last = || {
        let given = asked.try_iter().filter_map(|request| match request {
            EgressRequest::Configure(rules) => Some(rules.callers[0].clone()),
            EgressRequest::Health => None,
        });
        given.last()
    };
    let expected = EgressCaller {
        unit: UNIT.to_owned(),
        control_group: None,
        allow: vec![Destination {
            host: "push.example.org".to_owned(),
            port: 443,
        }],
        private: vec![PrivateDestination {
            host: "home.example.org".to_owned(),
            port: 443,
            range: "10.0.0.0/24".to_owned(),
        }],
    };
    assert_eq!(last(), Some(expected));
    assert!(core.runtime.block_on(egress.let_core_reach(&[])));
    assert_eq!(last().map(|core| core.allow), Some(vec![]));
}

/// The wait between two checks is the assumption of `doc/architecture.md` section 17.
#[test]
fn the_checks_are_those_of_the_architecture_document() {
    assert_eq!(Bounds::CORE.every, Duration::from_secs(30));
    assert_eq!(FAILURES, 3);
}

/// The Core gives its own entry and no permission, then asks for the health, again and again.
#[test]
fn the_rules_come_first_and_the_checks_follow() {
    let core = Core::new();
    let requests = proxy(&core.socket, right);
    let _egress = core.watch(BOUNDS);
    let first = requests.recv_timeout(LONG).expect("asked");
    let EgressRequest::Configure(rules) = first else {
        panic!("no rules: {first:?}");
    };
    assert_eq!(*rules, initial_rules());
    let [caller] = rules.callers.as_slice() else {
        panic!("one caller: {rules:?}");
    };
    assert_eq!((caller.unit.as_str(), &caller.control_group), (UNIT, &None));
    assert!(caller.allow.is_empty() && caller.private.is_empty());
    for _ in 0..=FAILURES {
        let next = requests.recv_timeout(LONG).expect("asked");
        assert_eq!(next, EgressRequest::Health);
    }
    assert!(core.alerts.raised().is_empty());
}

#[test]
fn changed_rules_are_given_at_once_on_the_same_connection() {
    let core = Core::new();
    let requests = proxy(&core.socket, right);
    let egress = core.watch(ONE_CHECK);
    let asked = || requests.recv_timeout(LONG).expect("asked");
    assert_eq!((asked(), asked()), {
        let rules = Box::new(initial_rules());
        (EgressRequest::Configure(rules), EgressRequest::Health)
    });
    let changed = EgressRules {
        blocked: vec!["10.8.0.0/24".to_owned()],
        ..initial_rules()
    };
    egress.set_rules(changed.clone());
    assert_eq!(asked(), EgressRequest::Configure(Box::new(changed)));
}

/// Three checks, the first at once, and once only for the whole time.
#[test]
fn an_absent_proxy_is_told_after_three_checks_and_once() {
    let core = Core::new();
    let _egress = core.watch(BOUNDS);
    let waited = core.told_after();
    assert!(
        waited >= BOUNDS.every * (FAILURES - 1) * 9 / 10,
        "{waited:?}"
    );
    std::thread::sleep(BOUNDS.every * (FAILURES + 1));
    assert_eq!(core.alerts.times_raised(), 1);
}

/// Every way of not working: it leaves, says nothing, refuses the rules, or gives a wrong answer.
#[test]
fn a_proxy_that_does_not_answer_well_is_told() {
    let refuses: Answer = |_| {
        Some(Err(ClientError {
            code: ErrorCode::from_static("egress.rules_refused"),
            message_key: MessageKey::from_static("error.egress.rules_refused"),
            retry_class: RetryClass::NotRetryable,
        }))
    };
    let is_ill: Answer =
        |request| (*request != EgressRequest::Health).then_some(Ok(EgressReply::Configured));
    let mistaken: Answer = |_| Some(Ok(EgressReply::Configured));
    let silent: Answer = |_| {
        std::thread::sleep(LONG);
        None
    };
    for (name, answer) in [
        ("refuses", refuses),
        ("is ill", is_ill),
        ("mistaken", mistaken),
        ("silent", silent),
        ("leaves", |_| None),
    ] {
        let core = Core::new();
        let requests = proxy(&core.socket, answer);
        let _egress = core.watch(BOUNDS);
        requests.recv_timeout(LONG).expect("asked");
        core.told_after();
        assert!(core.is_told(), "{name}");
    }
}

/// One of its callers is not served: the others keep their tunnels, which end with the connection.
#[test]
fn a_proxy_that_is_ill_in_part_is_told_and_keeps_its_rules() {
    let core = Core::new();
    let requests = proxy(&core.socket, |request| match request {
        EgressRequest::Configure(_) => right(request),
        EgressRequest::Health => Some(Err(ClientError {
            code: ErrorCode::from_static("egress.caller_stuck"),
            message_key: MessageKey::from_static("error.egress.caller_stuck"),
            retry_class: RetryClass::Retryable,
        })),
    });
    let _egress = core.watch(BOUNDS);
    let waited = core.told_after();
    assert!(
        waited >= BOUNDS.every * (FAILURES - 1) * 9 / 10,
        "{waited:?}"
    );
    std::thread::sleep(BOUNDS.every * (FAILURES + 1));
    assert_eq!(core.alerts.times_raised(), 1);
    let asked: Vec<_> = requests.try_iter().collect();
    let is_rules = |request: &&EgressRequest| matches!(request, EgressRequest::Configure(_));
    assert_eq!(asked.iter().filter(is_rules).count(), 1, "one connection");
    assert!(asked.len() > FAILURES as usize);
}

/// The right words, for another request.
#[test]
fn an_answer_to_another_request_is_none() {
    let core = Core::new();
    let listener = UnixListener::bind(&core.socket).expect("bound");
    let (asked, requests) = channel();
    std::thread::spawn(move || {
        loop {
            serve_as(&listener, &asked, right, |_| {
                Id::new_v7(UtcMillis::UNIX_EPOCH, [0xff; 10]).expect("an id")
            });
        }
    });
    let _egress = core.watch(BOUNDS);
    core.told_after();
    let asked: Vec<_> = requests.try_iter().collect();
    assert!(!asked.is_empty() && !asked.contains(&EgressRequest::Health));
}

/// Failures with a check that passed between them are not in a row.
#[test]
fn a_check_that_passes_begins_the_count_again() {
    let mut checks = Checks::new(Duration::ZERO);
    let error = io::Error::other("away");
    for _ in 0..2 {
        for _ in 1..FAILURES {
            assert!(!checks.failed(&error));
        }
        checks.passed();
    }
    for _ in 1..FAILURES {
        assert!(!checks.failed(&error));
    }
    assert!(checks.failed(&error));
}

/// A proxy that was started again has no rules: it gets them without waiting for the next check, and that
/// it was away once is nothing to tell.
#[test]
fn a_proxy_started_again_is_given_the_rules_again() {
    static LEAVES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
    let core = Core::new();
    let requests = proxy(&core.socket, |request| {
        let leaves = LEAVES.swap(false, std::sync::atomic::Ordering::SeqCst);
        if leaves { None } else { right(request) }
    });
    let _egress = core.watch(ONE_CHECK);
    for _ in 0..2 {
        let next = requests.recv_timeout(LONG).expect("asked");
        assert!(matches!(next, EgressRequest::Configure(_)), "{next:?}");
    }
    assert!(core.alerts.raised().is_empty());
}

/// What a proxy took is not in force once it left.
#[test]
fn the_reach_of_the_core_ends_with_the_proxy() {
    static LEAVES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let core = Core::new();
    let _requests = proxy(&core.socket, |request| {
        let leaves = LEAVES.load(std::sync::atomic::Ordering::SeqCst);
        if leaves { None } else { right(request) }
    });
    let rare = Bounds {
        again: LONG * 10,
        ..BOUNDS
    };
    let egress = core.watch(rare);
    assert!(core.runtime.block_on(egress.let_core_reach(&[])));
    LEAVES.store(true, std::sync::atomic::Ordering::SeqCst);
    let mut in_force = egress.in_force.clone();
    let none = in_force.wait_for(Option::is_none);
    let none = core
        .runtime
        .block_on(async { timeout(LONG, none).await.is_ok() });
    assert!(none);
}

/// One that takes the rules and leaves would have two lines each time.
#[test]
fn a_proxy_that_comes_and_goes_is_told_once() {
    let of_the_proxy = || {
        let lines = crate::log::captured::lines();
        lines
            .iter()
            .filter(|line| line.contains("egress: "))
            .count()
    };
    if std::env::var_os(ALONE).is_none() {
        // The log is one for all the tests of a process.
        let name = "egress::tests::a_proxy_that_comes_and_goes_is_told_once";
        let status = std::process::Command::new(std::env::current_exe().expect("this test"))
            .args(["--exact", name])
            .env(ALONE, "1")
            .status();
        assert!(status.expect("run").success());
        return;
    }
    let core = Core::new();
    let requests = proxy(&core.socket, |request| match request {
        EgressRequest::Configure(_) => right(request),
        EgressRequest::Health => None,
    });
    let _egress = core.watch(BOUNDS);
    let comes = (0..10).filter_map(|_| requests.recv_timeout(LONG).ok());
    assert_eq!(comes.count(), 10);
    assert_eq!(of_the_proxy(), 1);
}

/// Attempts between two checks are not failures of a check.
#[test]
fn only_a_check_that_is_due_counts() {
    let core = Core::new();
    let _egress = core.watch(ONE_CHECK);
    std::thread::sleep(BOUNDS.again * 20);
    assert!(core.alerts.raised().is_empty());
}

/// A directory others can write in: whoever listens there may be anybody, and is told nothing.
#[test]
fn nobody_is_given_the_rules_in_a_directory_others_can_write_in() {
    let core = Core::new();
    let directory = core.socket.parent().expect("one");
    fs::set_permissions(directory, fs::Permissions::from_mode(0o777)).expect("set");
    let requests = proxy(&core.socket, right);
    let _egress = core.watch(BOUNDS);
    core.told_after();
    assert!(requests.try_recv().is_err());
}

/// The connection ends with the word that the Core stops, and with it the rules in the proxy.
#[test]
fn the_connection_ends_as_the_core_stops() {
    let core = Core::new();
    let listener = UnixListener::bind(&core.socket).expect("bound");
    let _egress = core.watch(ONE_CHECK);
    let (client, _): (Socket, _) = listener.accept().expect("accepted");
    client.set_read_timeout(Some(LONG)).expect("set");
    let _: Hello = frame::read_message(&mut &client, KIND).expect("a hello");
    core.stop.begin();
    assert_eq!(
        io::Read::read(&mut &client, &mut [0; 8]).expect("closed"),
        0
    );
}
