//! Story 5.5, AC5: what the Core gives the egress proxy, and when it tells that the proxy does not work.
//! The proxy here is a thread of the test, which answers as the test says; the product proxy and the Core
//! meet in the release gate.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream as Socket};
use std::path::Path;
use std::sync::mpsc::{Receiver, Sender, channel};

use vilicus_proto::audit::AuditOutcome;
use vilicus_proto::egress::EgressRefusalReason;
use vilicus_proto::message::{FIRST_VERSION, Hello, HelloReply, Response};
use vilicus_proto::{SocketKind, frame};
use vilicus_storage::AlertRecipient;
use vilicus_types::{ClientError, ErrorCode, Id, MessageKey, Principal, RetryClass, UtcMillis};

use super::*;
use crate::audit::tests::{PATIENT, Writer, trail_to};
use crate::push::tests::{destination, private_destination};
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

pub(crate) fn right(request: &EgressRequest) -> Option<Result<EgressReply, ClientError>> {
    Some(Ok(match request {
        EgressRequest::Configure(_) => EgressReply::Configured,
        EgressRequest::Health => EgressReply::Healthy,
        EgressRequest::Refusals => EgressReply::Refused(vec![]),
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
pub(crate) fn proxy(socket: &Path, answer: Answer) -> Receiver<EgressRequest> {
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
    ended: Stop,
    writer: Writer,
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
            ended: Stop::default(),
            writer: Writer::new(),
        }
    }

    fn watch(&self, bounds: Bounds) -> EgressProxy {
        let (alerts, stop) = (Arc::clone(&self.alerts), self.stop.clone());
        let (trail, _) = trail_to(self.runtime.handle(), &self.writer, Arc::default(), PATIENT);
        EgressProxy::watch_at(
            self.socket.clone(),
            self.runtime.handle(),
            alerts,
            trail,
            (stop, self.ended.clone()),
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
    let of = |host: &str| PushDestinationRow {
        host: host.to_owned(),
        ..destination(AlertRecipient::InstanceAdmin, false)
    };
    let destinations = [
        of("push.example.org"),
        of("push.example.org"),
        of("home.example.org"),
        PushDestinationRow {
            // Of a server that was private, and is not named any more.
            token: None,
            ..of("bad.example.org")
        },
    ];
    // The second one is named and has no push server.
    let named = ["home.example.org", "sink.example.org"].map(private_destination);
    for _ in 0..2 {
        let reach = egress.let_core_reach(&destinations, &named);
        assert!(core.runtime.block_on(reach));
    }
    let last = || {
        let given = asked.try_iter().filter_map(|request| match request {
            EgressRequest::Configure(rules) => Some(rules.callers[0].clone()),
            EgressRequest::Health | EgressRequest::Refusals => None,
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
        private: ["home.example.org", "sink.example.org"]
            .map(|host| PrivateDestination {
                host: host.to_owned(),
                port: 443,
                range: "10.0.0.0/24".to_owned(),
            })
            .to_vec(),
    };
    assert_eq!(last(), Some(expected.clone()));
    // A smaller range alone is told to the proxy too, and so is one that is taken back beside the same public servers.
    let mut smaller = named.clone();
    smaller[1].range = "10.0.0.7/32".to_owned();
    let reach = egress.let_core_reach(&destinations, &smaller);
    assert!(core.runtime.block_on(reach));
    let mut private = expected.private;
    private[1].range = "10.0.0.7/32".to_owned();
    let given = last().expect("given");
    assert_eq!(
        (given.allow, given.private),
        (expected.allow.clone(), private.clone())
    );
    assert!(
        core.runtime
            .block_on(egress.let_core_reach(&destinations, &smaller[..1]))
    );
    let given = last().expect("given");
    assert_eq!(given.allow, expected.allow);
    assert_eq!(given.private, private[..1]);
    // Everything is taken back.
    assert!(core.runtime.block_on(egress.let_core_reach(&[], &[])));
    let last = last().expect("given");
    assert_eq!((last.allow, last.private), (vec![], vec![]));
}

/// Story 11.6: the remote audit sink is reached beside the rest, whichever of the two changed last, and as private when
/// it is named so.
#[test]
fn the_core_reaches_its_audit_sink_beside_the_rest() {
    let core = Core::new();
    let _asked = proxy(&core.socket, right);
    let egress = core.watch(BOUNDS);
    let at = |host: &str| Destination {
        host: host.to_owned(),
        port: 443,
    };
    let push = destination(AlertRecipient::InstanceAdmin, false);
    let of_push = at(&push.host);
    let allowed = || {
        let rules = egress.in_force.borrow().clone().expect("in force");
        rules.callers[0].allow.clone()
    };
    let wait = |sink| {
        let reach = egress.let_core_reach_sink(sink, None);
        assert!(core.runtime.block_on(reach));
    };
    let sink = at("sink.example.org");
    wait(Some(sink.clone()));
    assert_eq!(allowed(), std::slice::from_ref(&sink));
    let reach = egress.let_core_reach(std::slice::from_ref(&push), &[]);
    assert!(core.runtime.block_on(reach));
    assert_eq!(allowed(), [of_push.clone(), sink.clone()]);
    // One that is the push server too is there once: the proxy refuses rules that say a thing twice.
    wait(Some(of_push.clone()));
    assert_eq!(allowed(), std::slice::from_ref(&of_push));
    wait(Some(sink.clone()));
    let named = [private_destination("sink.example.org")];
    let reach = egress.let_core_reach(std::slice::from_ref(&push), &named);
    assert!(core.runtime.block_on(reach));
    assert_eq!(allowed(), std::slice::from_ref(&of_push));
    let reach = egress.let_core_reach(std::slice::from_ref(&push), &[]);
    assert!(core.runtime.block_on(reach));
    assert_eq!(allowed(), [of_push.clone(), sink]);
    wait(None);
    assert_eq!(allowed(), [of_push]);
}

/// A sink that was named private just before is private with the rules that allow it, and no rule says a thing twice.
#[test]
fn a_sink_and_what_is_private_come_into_force_at_once() {
    let core = Core::new();
    let _asked = proxy(&core.socket, right);
    let egress = core.watch(BOUNDS);
    let push = destination(AlertRecipient::InstanceAdmin, false);
    let reach = egress.let_core_reach(std::slice::from_ref(&push), &[]);
    assert!(core.runtime.block_on(reach));
    let sink = Destination {
        host: "sink.example.org".to_owned(),
        port: 443,
    };
    let named = [&sink.host, &push.host].map(|host| private_destination(host));
    let reach = egress.let_core_reach_sink(Some(sink), Some(&named));
    assert!(core.runtime.block_on(reach));
    let rules = egress.in_force.borrow().clone().expect("in force");
    let private = rules.callers[0].private.iter().map(|one| &one.host);
    assert!(private.eq(named.iter().map(|one| &one.host)));
    assert!(rules.callers[0].allow.is_empty(), "{rules:?}");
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
        for expected in [EgressRequest::Health, EgressRequest::Refusals] {
            let next = requests.recv_timeout(LONG).expect("asked");
            assert_eq!(next, expected);
        }
    }
    assert!(core.alerts.raised().is_empty());
}

#[test]
fn changed_rules_are_given_at_once_on_the_same_connection() {
    let core = Core::new();
    let requests = proxy(&core.socket, right);
    let egress = core.watch(ONE_CHECK);
    let asked = || requests.recv_timeout(LONG).expect("asked");
    let rules = EgressRequest::Configure(Box::new(initial_rules()));
    for expected in [rules, EgressRequest::Health, EgressRequest::Refusals] {
        assert_eq!(asked(), expected);
    }
    let changed = EgressRules {
        blocked: vec!["10.8.0.0/24".to_owned()],
        ..initial_rules()
    };
    egress.set_rules(changed.clone());
    // Whom it refused by the last ones is asked before they are gone.
    assert_eq!(asked(), EgressRequest::Refusals);
    assert_eq!(asked(), EgressRequest::Configure(Box::new(changed)));
}

/// Three checks, the first at once, and once only for the whole time.
#[test]
fn an_absent_proxy_is_told_after_three_checks_and_once() {
    let core = Core::new();
    let egress = core.watch(BOUNDS);
    let waited = core.told_after();
    assert!(
        waited >= BOUNDS.every * (FAILURES - 1) * 9 / 10,
        "{waited:?}"
    );
    std::thread::sleep(BOUNDS.every * (FAILURES + 1));
    assert_eq!(core.alerts.times_raised(), 1);
    // Story 11.1, AC4: `vilicus status` has it for as long as it lasts.
    let health = egress.health().now();
    assert!(
        health.is_told && health.failed >= u64::from(FAILURES),
        "{health:?}"
    );
    let _requests = proxy(&core.socket, right);
    let start = std::time::Instant::now();
    while egress.health().now().failed > 0 {
        assert!(start.elapsed() < LONG, "it answers");
        std::thread::sleep(Duration::from_millis(5));
    }
    let health = egress.health().now();
    assert!(health.is_checked && !health.is_told, "{health:?}");
}

/// Story 11.1: before the first check nothing is known, and one or two that fail are counted and not told.
#[test]
fn a_few_failures_of_the_proxy_are_counted_alone() {
    let health = ProxyHealth::default();
    let now = || {
        let now = health.now();
        (now.is_checked, now.failed, now.is_told)
    };
    assert_eq!(now(), (false, 0, false));
    for failed in 1..=FAILURES {
        health.checked(failed);
        assert_eq!(now(), (true, failed.into(), failed == FAILURES));
    }
    health.checked(0);
    assert_eq!(now(), (true, 0, false));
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
        EgressRequest::Refusals => right(request),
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
    let mut checks = Checks::new(Duration::ZERO, Arc::default());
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
    assert!(core.runtime.block_on(egress.let_core_reach(&[], &[])));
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
        EgressRequest::Health | EgressRequest::Refusals => None,
    });
    let _egress = core.watch(BOUNDS);
    let comes = (0..10).filter_map(|_| requests.recv_timeout(LONG).ok());
    assert_eq!(comes.count(), 10);
    assert_eq!(of_the_proxy(), 1);
}

/// Story 11.7, AC3: a refusal of a caller is in the audit log, once for each reason however often the proxy tells it,
/// and one of a unit that is no caller is not.
#[test]
fn whom_the_proxy_refuses_is_in_the_audit_log() {
    const PLUGIN: &str = "vilicus-plugin@a.service";
    let core = Core::new();
    let requests = proxy(&core.socket, |request| match request {
        EgressRequest::Refusals => {
            let refusal = |unit: &str, reason| EgressRefusal {
                unit: unit.to_owned(),
                reason,
            };
            Some(Ok(EgressReply::Refused(vec![
                refusal(
                    "vilicus-plugin@other.service",
                    EgressRefusalReason::NotAllowed,
                ),
                refusal(PLUGIN, EgressRefusalReason::NotAllowed),
                refusal(PLUGIN, EgressRefusalReason::Address),
                refusal(UNIT, EgressRefusalReason::Address),
            ])))
        }
        _ => right(request),
    });
    let egress = core.watch(BOUNDS);
    let mut rules = initial_rules();
    rules.callers.push(EgressCaller {
        unit: PLUGIN.to_owned(),
        control_group: Some(format!("/system.slice/{PLUGIN}")),
        allow: vec![],
        private: vec![],
    });
    egress.set_rules(rules);
    let entries = core.writer.wait_for(3);
    let mut told = 0;
    while told < 4 {
        let next = requests.recv_timeout(LONG).expect("asked");
        told += usize::from(next == EgressRequest::Refusals);
    }
    assert_eq!(core.writer.entries().len(), 3, "{entries:?}");
    for (principal, code) in [
        (Principal::Plugin, "egress.not_allowed"),
        (Principal::Plugin, "egress.address_refused"),
        (Principal::Event, "egress.address_refused"),
    ] {
        let outcome = AuditOutcome::Refused(ErrorCode::from_static(code));
        let is_it = |entry: &&vilicus_proto::audit::AuditEntry| {
            entry.action.as_str() == "egress.connect"
                && (entry.principal, &entry.outcome) == (principal, &outcome)
        };
        assert_eq!(
            entries.iter().filter(is_it).count(),
            1,
            "{principal:?} {code}"
        );
    }
}

/// Once the Core stops, its last entries are on their way, and a refusal adds none.
#[test]
fn a_refusal_during_the_stop_is_not_recorded() {
    let core = Core::new();
    let requests = proxy(&core.socket, |request| match request {
        EgressRequest::Refusals => Some(Ok(EgressReply::Refused(vec![EgressRefusal {
            unit: UNIT.to_owned(),
            reason: EgressRefusalReason::Address,
        }]))),
        _ => right(request),
    });
    core.stop.begin();
    let _egress = core.watch(BOUNDS);
    let mut told = 0;
    while told < 3 {
        let next = requests.recv_timeout(LONG).expect("asked");
        told += usize::from(next == EgressRequest::Refusals);
    }
    assert!(core.writer.entries().is_empty());
}

/// A caller that goes on asking has an entry an hour.
#[test]
fn a_refusal_is_recorded_again_after_an_hour() {
    let mut told = Told::default();
    let refusal = || EgressRefusal {
        unit: UNIT.to_owned(),
        reason: EgressRefusalReason::Address,
    };
    let start = Instant::now();
    assert!(told.is_new(refusal(), start));
    let almost = start + ENTRY_EVERY - Duration::from_secs(1);
    assert!(!told.is_new(refusal(), almost));
    assert!(told.is_new(refusal(), start + ENTRY_EVERY));
    assert!(!told.is_new(refusal(), start + ENTRY_EVERY));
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

/// The connection ends once the last record for the audit sink is away, and with it the rules in the proxy. Until then
/// the Core may reach what it may, also after the word that it stops.
#[test]
fn the_connection_ends_with_the_core() {
    let core = Core::new();
    let listener = UnixListener::bind(&core.socket).expect("bound");
    let _egress = core.watch(ONE_CHECK);
    let (client, _): (Socket, _) = listener.accept().expect("accepted");
    client.set_read_timeout(Some(LONG)).expect("set");
    let _: Hello = frame::read_message(&mut &client, KIND).expect("a hello");
    core.stop.begin();
    let accepted = HelloReply::Accepted(FIRST_VERSION);
    frame::write_message(&mut &client, KIND, &accepted).expect("written");
    let given: io::Result<EgressMessage> =
        frame::read_message(&mut &client, KIND).map_err(io::Error::other);
    assert!(matches!(given, Ok(Message::Request(_))), "it goes on");
    core.ended.begin();
    assert_eq!(
        io::Read::read(&mut &client, &mut [0; 8]).expect("closed"),
        0
    );
}
