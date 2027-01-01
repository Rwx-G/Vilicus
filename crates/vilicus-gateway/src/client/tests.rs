//! Story 7.1, AC5: the requests to the Core over its socket, against one that answers what each test says.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::runtime::{Builder, Runtime};
use vilicus_proto::client::{InstanceState, SessionState};
use vilicus_proto::gateway::{ListenerAddress, SessionRequest};
use vilicus_proto::session::{SESSION_SECRET_LEN, SessionSecret};
use vilicus_proto::wire::DecodeError;
use vilicus_proto::{Cbor, wire};
use vilicus_types::{ErrorCode, MessageKey, RetryClass};

use super::*;
use crate::test_support::{FakeCore, NOT_SET_UP, SOON, in_session, scratch, unit};

fn runtime() -> Runtime {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

const INSTANCE: GatewayReply = GatewayReply::Instance(InstanceState {
    bootstrap_complete: false,
    is_proxy_silent: None,
    is_unconfirmed: None,
});

/// What the client API asks.
const LOOK: Ask = Ask::read(GatewayRequest::Instance);

#[test]
fn requests_share_one_connection_that_names_the_unit() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = Core::at(fake.socket.clone(), ANSWER);
    runtime().block_on(async {
        for _ in 0..3 {
            let reply = core.ask(None, LOOK).await.expect("answered");
            assert_eq!(reply, INSTANCE);
        }
    });
    let hellos = fake.hellos.lock().expect("the hellos").clone();
    assert_eq!(hellos.len(), 1);
    assert_eq!(hellos[0].unit, UNIT);
    assert_eq!(fake.asked().len(), 3);
}

/// The Core was restarted: the connection that ended costs no request.
#[test]
fn a_connection_that_ended_is_made_again() {
    let count = AtomicUsize::new(0);
    // The second request ends the first connection.
    let fake = FakeCore::answering(move |_| {
        (count.fetch_add(1, Ordering::SeqCst) != 1).then_some(Ok(INSTANCE))
    });
    let core = Core::at(fake.socket.clone(), ANSWER);
    runtime().block_on(async {
        for _ in 0..2 {
            assert!(core.ask(None, LOOK).await.is_ok());
        }
    });
    assert_eq!(fake.hellos.lock().expect("the hellos").len(), 2);
}

#[test]
fn a_core_that_is_away_or_leaves_is_told_as_such() {
    let core = Core::at(scratch().join("none.sock"), ANSWER);
    let leaves = FakeCore::answering(|_| None);
    let leaving = Core::at(leaves.socket.clone(), ANSWER);
    runtime().block_on(async {
        // Nothing left for the first; the second may have served what it was asked.
        let error = core.ask(None, LOOK).await.expect_err("away");
        assert!(matches!(error, AskError::NotSent(_)), "{error}");
        let error = leaving.ask(None, LOOK).await.expect_err("away");
        assert!(matches!(error, AskError::Away(_)), "{error}");
    });
}

/// What the Core refuses is given as it is, and the connection serves the next request.
#[test]
fn a_refusal_is_given_as_it_is() {
    let refusal = ClientError {
        code: ErrorCode::from_static("test.refused"),
        message_key: MessageKey::from_static("error.test.refused"),
        retry_class: RetryClass::NotRetryable,
    };
    let said = refusal.clone();
    let fake = FakeCore::answering(move |_| Some(Err(said.clone())));
    let core = Core::at(fake.socket.clone(), ANSWER);
    runtime().block_on(async {
        for _ in 0..2 {
            match core.ask(None, LOOK).await {
                Err(AskError::Refused(refused)) => assert_eq!(refused, refusal),
                other => panic!("{other:?}"),
            }
        }
    });
    assert_eq!(fake.hellos.lock().expect("the hellos").len(), 1);
}

/// The connection of an answer that comes too late gets no other request, whichever request it was at.
#[test]
fn a_late_answer_ends_the_use_of_its_connection() {
    let late = Duration::from_millis(200);
    let count = AtomicUsize::new(0);
    let fake = FakeCore::answering(move |_| {
        if [0, 2].contains(&count.fetch_add(1, Ordering::SeqCst)) {
            std::thread::sleep(late * 3);
        }
        Some(Ok(INSTANCE))
    });
    let core = Core::at(fake.socket.clone(), late);
    runtime().block_on(async {
        for _ in 0..2 {
            let error = core.ask(None, LOOK).await.expect_err("late");
            assert!(matches!(error, AskError::Late), "{error}");
            assert!(core.ask(None, LOOK).await.is_ok());
        }
    });
    assert_eq!(fake.hellos.lock().expect("the hellos").len(), 3);
    // None was asked again on the connection of the late answer.
    assert_eq!(fake.asked().len(), 4);
}

/// What the Core of a test refuses the request `number` with.
fn numbered(number: usize) -> ClientError {
    let code = ["test.first", "test.second", "test.third"][number];
    ClientError {
        code: ErrorCode::from_static(code),
        message_key: MessageKey::from_static("error.test"),
        retry_class: RetryClass::NotRetryable,
    }
}

fn code(answer: Result<GatewayReply, AskError>) -> String {
    match answer {
        Err(AskError::Refused(refused)) => refused.code.as_str().to_owned(),
        other => panic!("{other:?}"),
    }
}

/// The Core may answer the second request before the first, over the same connection.
#[test]
fn each_request_gets_its_own_answer_whatever_the_order() {
    let begun = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&begun);
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let wait = std::sync::Mutex::new(wait);
    let fake = FakeCore::answering(move |_| {
        let number = count.fetch_add(1, Ordering::SeqCst);
        if number == 0 {
            let _ = wait.lock().expect("the wait").recv();
        }
        Some(Err(numbered(number)))
    });
    let core = Arc::new(Core::at(fake.socket.clone(), ANSWER));
    runtime().block_on(async {
        let slow = Arc::clone(&core);
        let first = tokio::spawn(async move { slow.ask(None, LOOK).await });
        reached(&begun, 1).await;
        for expected in ["test.second", "test.third"] {
            assert_eq!(code(core.ask(None, LOOK).await), expected);
        }
        assert!(!first.is_finished());
        go.send(()).expect("the Core waits");
        assert_eq!(code(first.await.expect("ran")), "test.first");
    });
    assert_eq!(fake.hellos.lock().expect("the hellos").len(), 1);
}

/// Waits until the Core began `count` answers. A request is known as asked before its answer begins, so one that is
/// asked later could begin first.
async fn reached(begun: &AtomicUsize, count: usize) {
    let all = async {
        while begun.load(Ordering::SeqCst) < count {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    timeout(SOON, all).await.expect("begun");
}

/// Waits until the Core was asked `count` times.
async fn asked(fake: &FakeCore, count: usize) {
    let all = async {
        while fake.asked().len() < count {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    timeout(SOON, all).await.expect("asked");
}

/// A client that leaves before its answer takes neither the connection nor the answers of the others, and
/// gives its place back once the Core answered.
#[test]
fn a_client_that_leaves_costs_nobody_else() {
    let now = AtomicUsize::new(0);
    let most = Arc::new(AtomicUsize::new(0));
    let highest = Arc::clone(&most);
    let fake = FakeCore::answering(move |_| {
        highest.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(100));
        now.fetch_sub(1, Ordering::SeqCst);
        Some(Ok(INSTANCE))
    });
    let core = Arc::new(Core::at(fake.socket.clone(), ANSWER));
    runtime().block_on(async {
        let one = Arc::clone(&core);
        let other = tokio::spawn(async move { one.ask(None, LOOK).await });
        for left in 0..REQUESTS_AT_ONCE * 2 {
            let one = Arc::clone(&core);
            let leaves = tokio::spawn(async move { one.ask(None, LOOK).await });
            asked(&fake, left + 1).await;
            leaves.abort();
        }
        assert!(other.await.expect("ran").is_ok());
        assert!(core.ask(None, LOOK).await.is_ok());
    });
    assert!(most.load(Ordering::SeqCst) < REQUESTS_AT_ONCE);
    assert_eq!(fake.hellos.lock().expect("the hellos").len(), 1);
}

/// The Core has no more requests at once than it takes; the question of the Gateway itself waits for no client.
#[test]
fn requests_at_once_are_bounded_and_the_gateway_has_its_place() {
    let now = Arc::new(AtomicUsize::new(0));
    let most = Arc::new(AtomicUsize::new(0));
    let (at_once, highest) = (Arc::clone(&now), Arc::clone(&most));
    let fake = FakeCore::answering(move |request| {
        if matches!(request, GatewayRequest::Listeners { .. }) {
            return Some(Ok(GatewayReply::Listeners(NOT_SET_UP)));
        }
        highest.fetch_max(at_once.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(200));
        at_once.fetch_sub(1, Ordering::SeqCst);
        Some(Ok(INSTANCE))
    });
    let core = Arc::new(Core::at(fake.socket.clone(), ANSWER));
    runtime().block_on(async {
        let clients: Vec<_> = (0..REQUESTS_AT_ONCE * 3)
            .map(|_| {
                let one = Arc::clone(&core);
                tokio::spawn(async move { one.ask(None, LOOK).await })
            })
            .collect();
        asked(&fake, REQUESTS_OF_CLIENTS).await;
        let question = GatewayRequest::Listeners {
            setup: Vec::new(),
            certificate: None,
        };
        assert!(core.ask(None, Ask::read(question)).await.is_ok());
        assert!(clients.iter().filter(|client| client.is_finished()).count() < REQUESTS_AT_ONCE);
        for client in clients {
            assert!(client.await.expect("ran").is_ok());
        }
    });
    assert_eq!(most.load(Ordering::SeqCst), REQUESTS_OF_CLIENTS);
}

/// One device that sends requests and leaves holds its own share of the places, and no more: another is served
/// meanwhile.
#[test]
fn one_address_has_its_share_of_the_places() {
    let begun = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&begun);
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let wait = std::sync::Mutex::new(wait);
    let fake = FakeCore::answering(move |_| {
        if counted.fetch_add(1, Ordering::SeqCst) < REQUESTS_OF_ONE_PEER {
            // Until the test is over with them.
            let _ = wait.lock().expect("the wait").recv();
        }
        Some(Ok(INSTANCE))
    });
    let core = Arc::new(Core::at(fake.socket.clone(), ANSWER));
    let [one, other] = [[10, 0, 0, 10], [10, 0, 0, 11]].map(|address| Some(address.into()));
    runtime().block_on(async {
        let of_one: Vec<_> = (0..REQUESTS_AT_ONCE * 2)
            .map(|_| {
                let core = Arc::clone(&core);
                tokio::spawn(async move { core.ask(one, LOOK).await })
            })
            .collect();
        reached(&begun, REQUESTS_OF_ONE_PEER).await;
        for left in &of_one {
            left.abort();
        }
        for _ in 0..2 {
            let served = timeout(SOON, core.ask(other, LOOK)).await;
            assert!(served.expect("served meanwhile").is_ok());
        }
        assert_eq!(fake.asked().len(), REQUESTS_OF_ONE_PEER + 2);
        for _ in 0..REQUESTS_OF_ONE_PEER {
            go.send(()).expect("the Core waits");
        }
        let again = timeout(SOON, core.ask(one, LOOK)).await;
        assert!(again.expect("a place is free again").is_ok());
    });
    let shares = core.peer.of_peers.of_holders.lock().expect("the shares");
    assert_eq!(shares.len(), 1, "who has no request is forgotten");
}

/// A request that gets no place in time, of its address or of all, did not leave: its outcome is not in doubt.
#[test]
fn a_request_without_a_place_was_not_sent() {
    let fake = FakeCore::new(NOT_SET_UP);
    let mut core = Core::at(fake.socket.clone(), ANSWER);
    let peer = Arc::get_mut(&mut core.peer).expect("not shared yet");
    peer.place = Duration::from_millis(50);
    let from = Some([10, 0, 0, 10].into());
    let share = core.peer.of_peers.of([10, 0, 0, 10].into());
    runtime().block_on(async {
        for (places, count) in [
            (&share, REQUESTS_OF_ONE_PEER),
            (&core.peer.of_clients, REQUESTS_OF_CLIENTS),
        ] {
            let held = places.try_acquire_many(count.try_into().expect("few"));
            let held = held.expect("all are free");
            let error = core.ask(from, LOOK).await.expect_err("no place");
            assert!(matches!(error, AskError::NotSent(_)), "{error}");
            drop(held);
            assert!(core.ask(from, LOOK).await.is_ok());
        }
    });
    assert_eq!(fake.asked().len(), 2);
}

/// Story 7.8: the question about the streams waits long, and in places that no client's request has or waits for.
#[test]
fn the_question_about_the_streams_has_its_places() {
    let fake = FakeCore::answering(|request| {
        Some(Ok(match request {
            GatewayRequest::Changes { .. } => GatewayReply::Changes(Vec::new()),
            _ => INSTANCE,
        }))
    });
    let mut core = Core::at(fake.socket.clone(), ANSWER);
    let peer = Arc::get_mut(&mut core.peer).expect("not shared yet");
    peer.place = Duration::from_millis(50);
    let question = || Ask::read(GatewayRequest::Changes { open: Vec::new() });
    runtime().block_on(async {
        let hold = |places: &Arc<Semaphore>, count: usize| {
            let held = Arc::clone(places).try_acquire_many_owned(count.try_into().expect("few"));
            held.expect("all are free")
        };
        let of_clients = hold(&core.peer.of_clients, REQUESTS_OF_CLIENTS);
        assert!(core.ask(None, question()).await.is_ok());
        drop(of_clients);
        let _of_changes = hold(&core.peer.of_changes, CHANGES_AT_ONCE);
        assert!(core.ask(None, LOOK).await.is_ok());
        // Nor has a step of the setup one of these.
        let of_setup = Ask::read(GatewayRequest::Setup(None));
        assert!(core.ask(None, of_setup).await.is_ok());
        let error = core.ask(None, question()).await.expect_err("no place");
        assert!(matches!(error, AskError::NotSent(_)), "{error}");
    });
}

/// Story 10.9: the kill switch waits for no other request, of its own address or of all, and has no place of theirs.
#[test]
fn the_kill_switch_has_its_places() {
    let fake = FakeCore::new(NOT_SET_UP);
    let mut core = Core::at(fake.socket.clone(), ANSWER);
    let peer = Arc::get_mut(&mut core.peer).expect("not shared yet");
    peer.place = Duration::from_millis(50);
    let address = [10, 0, 0, 10].into();
    let in_session = |request| {
        let ask = in_session(request, "POST", "/api", "");
        let call_id = request_id().expect("an id").into();
        Ask {
            request: ask,
            call_id: Some(call_id),
        }
    };
    let stop = || {
        let everything = vilicus_proto::client::KillSwitchScope::Everything;
        in_session(SessionRequest::TriggerKillSwitch(everything))
    };
    let is_sent = |error: &AskError| !matches!(error, AskError::NotSent(_));
    runtime().block_on(async {
        let hold = |places: &Arc<Semaphore>, count: usize| {
            let held = Arc::clone(places).try_acquire_many_owned(count.try_into().expect("few"));
            held.expect("all are free")
        };
        let share = core.peer.of_peers.of(address);
        let _of_one = hold(&share, REQUESTS_OF_ONE_PEER);
        let of_clients = hold(&core.peer.of_clients, REQUESTS_OF_CLIENTS);
        let answered = core.ask(Some(address), stop()).await;
        assert!(answered.as_ref().err().is_none_or(is_sent), "{answered:?}");
        let other = in_session(SessionRequest::Logout(
            vilicus_proto::client::LogoutScope::ThisSession,
        ));
        let error = core.ask(None, other).await.expect_err("no place");
        assert!(!is_sent(&error), "{error}");
        drop(of_clients);
        let _of_stops = hold(&core.peer.of_stops, STOPS_AT_ONCE);
        let error = core.ask(None, stop()).await.expect_err("no place");
        assert!(!is_sent(&error), "{error}");
    });
}

/// A request the Core never answers in time ends alone: those beside it get their answers, and the next ones go
/// over another connection.
#[test]
fn a_late_answer_leaves_the_others_theirs() {
    let count = AtomicUsize::new(0);
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let wait = std::sync::Mutex::new(wait);
    let fake = FakeCore::answering(move |_| {
        if count.fetch_add(1, Ordering::SeqCst) < 2 {
            let _ = wait.lock().expect("the wait").recv();
        }
        Some(Ok(INSTANCE))
    });
    let hasty = Core::at(fake.socket.clone(), Duration::from_millis(20));
    let patient = Core::at(fake.socket.clone(), ANSWER);
    runtime().block_on(async {
        let (connection, _) = hasty.peer.connection().await.expect("a connection");
        let shared = Arc::clone(&connection);
        let beside = tokio::spawn(async move { patient.peer.ask_on(&shared, &LOOK).await });
        asked(&fake, 1).await;
        let late = hasty.ask(None, LOOK).await;
        assert!(matches!(late, Err(AskError::Late)), "{late:?}");
        assert!(!beside.is_finished());
        for _ in 0..2 {
            go.send(()).expect("the Core waits");
        }
        let answer = beside.await.expect("ran").expect("answered");
        assert_eq!(answer, INSTANCE);
        assert_eq!(fake.hellos.lock().expect("the hellos").len(), 1);
        let (next, is_new) = hasty.peer.connection().await.expect("a connection");
        assert!(is_new && !Arc::ptr_eq(&next, &connection));
    });
}

/// Whatever the order of the answers and whoever gave up meanwhile, nobody gets that of another request.
#[test]
fn no_request_gets_the_answer_of_another() {
    const REQUESTS: u8 = 120;
    let member = |number: u8| {
        Id::new_v7(UtcMillis::UNIX_EPOCH, [number; 10]).expect("an instant after the epoch")
    };
    let fake = FakeCore::answering(move |request| {
        let GatewayRequest::InSession { signed, .. } = request else {
            return None;
        };
        let number = signed.session.as_bytes()[0];
        std::thread::sleep(Duration::from_millis((u64::from(number) * 7) % 13));
        Some(Ok(GatewayReply::Session(SessionState {
            member: member(number),
            ..crate::test_support::state()
        })))
    });
    let hasty = Core::at(fake.socket.clone(), Duration::from_millis(5)).peer;
    let patient = Core::at(fake.socket.clone(), ANSWER).peer;
    runtime().block_on(async {
        let (connection, _) = patient.connection().await.expect("a connection");
        let requests: Vec<_> = (0..REQUESTS)
            .map(|number| {
                let is_patient = number % 3 != 0;
                let peer = Arc::clone(if is_patient { &patient } else { &hasty });
                let connection = Arc::clone(&connection);
                tokio::spawn(async move {
                    let mut request = in_session(SessionRequest::State, "GET", "/", "");
                    if let GatewayRequest::InSession { signed, .. } = &mut request {
                        signed.session = SessionSecret::from_bytes([number; SESSION_SECRET_LEN]);
                    }
                    let ask = Ask::read(request);
                    (number, is_patient, peer.ask_on(&connection, &ask).await)
                })
            })
            .collect();
        for request in requests {
            let (number, is_patient, answer) = request.await.expect("ran");
            match answer {
                Ok(GatewayReply::Session(state)) => assert_eq!(state.member, member(number)),
                Err(AskError::Late) if !is_patient => {}
                other => panic!("{number}: {other:?}"),
            }
        }
    });
    assert_eq!(fake.hellos.lock().expect("the hellos").len(), 1);
}

/// The Gateway's unit and the socket it is given are those the Core has for it.
#[test]
fn the_socket_is_where_the_unit_mounts_it() {
    let unit = unit(UNIT);
    let directory = Path::new(CORE_SOCKET).parent().expect("a directory");
    let mount = format!("BindPaths=-/run/vilicus/peer/%n:{}", directory.display());
    assert!(unit.lines().any(|line| line == mount), "{mount}");
}

/// A question about so many addresses: the request of the Gateway that can be of any size.
fn about(addresses: u16) -> Ask {
    let setup = (0..addresses).map(|number| ListenerAddress {
        address: std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, number).into(),
        port: 8444,
    });
    Ask::read(GatewayRequest::Listeners {
        setup: setup.collect(),
        certificate: None,
    })
}

/// A request that the Core would refuse as a frame is not sent: that would end the connection, and with it every
/// request in progress on it.
#[test]
fn a_request_that_is_too_large_costs_nobody_else() {
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let wait = std::sync::Mutex::new(wait);
    let fake = FakeCore::answering(move |_| {
        let _ = wait.lock().expect("the wait").recv();
        Some(Ok(INSTANCE))
    });
    let core = Arc::new(Core::at(fake.socket.clone(), ANSWER));
    runtime().block_on(async {
        let beside = Arc::clone(&core);
        let beside = tokio::spawn(async move { beside.ask(None, LOOK).await });
        asked(&fake, 1).await;
        // The first has too many data items in few bytes, the second too many bytes as well.
        for addresses in [20_000, u16::MAX] {
            let error = core
                .ask(None, about(addresses))
                .await
                .expect_err("too large");
            assert!(matches!(error, AskError::TooLarge), "{error}");
        }
        drop(go);
        assert!(beside.await.expect("ran").is_ok());
        assert!(core.ask(None, LOOK).await.is_ok());
    });
    assert_eq!(fake.hellos.lock().expect("the hellos").len(), 1);
    assert_eq!(fake.asked().len(), 2);
}

/// A connection the Core took, and the end of the Core.
fn connected() -> (Arc<Connection>, UnixStream) {
    let (ours, core) = UnixStream::pair().expect("a pair");
    let (read, write) = ours.into_split();
    let waiting = Arc::new(Waiting(std::sync::Mutex::new(Some(HashMap::new()))));
    tokio::spawn(answers(read, Arc::clone(&waiting)));
    let connection = Connection {
        write: Mutex::new(write),
        waiting,
    };
    (Arc::new(connection), core)
}

/// Waits until a request waits for its answer.
async fn waits(connection: &Connection) {
    let waits = || {
        connection
            .waiting
            .with(|all| all.as_ref().map(HashMap::len))
    };
    while waits() != Some(1) {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// Whether a request may have been served is known by whether a byte of it left: only then is its outcome in doubt.
#[test]
fn a_request_is_in_doubt_once_a_byte_of_it_left() {
    let core = Core::at(scratch().join("none.sock"), ANSWER);
    let peer = Arc::clone(&core.peer);
    runtime().block_on(async {
        // It waits for the one before it, which leaves in part: nothing of it follows.
        let (connection, end) = connected();
        let write = connection.write.lock().await;
        let (one, on) = (Arc::clone(&peer), Arc::clone(&connection));
        let second = tokio::spawn(async move { one.ask_on(&on, &LOOK).await });
        waits(&connection).await;
        connection.waiting.end();
        drop(write);
        let error = second.await.expect("ran").expect_err("not sent");
        assert!(matches!(error, AskError::NotSent(_)), "{error}");
        let nothing = end.try_read(&mut [0; 1]).expect_err("nothing came");
        assert_eq!(nothing.kind(), io::ErrorKind::WouldBlock);

        // A Core that takes no byte any more, before the reader of the connection hears of it.
        let (connection, end) = connected();
        let end = end.into_std().expect("a socket");
        end.shutdown(std::net::Shutdown::Read).expect("shut");
        let error = peer.ask_on(&connection, &LOOK).await.expect_err("shut");
        assert!(matches!(error, AskError::NotSent(_)), "{error}");
        assert!(connection.waiting.has_ended());

        // More than the socket holds, and a Core that leaves in the middle.
        let (connection, end) = connected();
        let (one, on) = (Arc::clone(&peer), Arc::clone(&connection));
        let large = tokio::spawn(async move { one.ask_on(&on, &about(10_000)).await });
        end.readable().await.expect("some came");
        drop(end);
        let error = large.await.expect("ran").expect_err("ended");
        assert!(matches!(error, AskError::Away(_)), "{error}");
    });
}

/// More than a socket holds while nobody reads.
static LARGE: [u8; 1 << 20] = [0; 1 << 20];

/// One that runs out of time with a part of it sent may have been served, and nothing can follow it. One that ran
/// out of time before it had its turn left the connection to the others.
#[test]
fn a_request_late_in_part_is_in_doubt_and_ends_the_connection() {
    let short = Duration::from_millis(50);
    runtime().block_on(async {
        let (connection, _end) = connected();
        let write = connection.write.lock().await;
        let error = connection.send(&LARGE, short).await.expect_err("no turn");
        assert!(matches!(error, AskError::NotSent(_)), "{error}");
        assert!(!connection.waiting.has_ended());
        drop(write);

        // Those before it left whole, and nobody has read them: nothing of this one leaves either.
        let (full, _end) = connected();
        let write = full.write.lock().await;
        write.writable().await.expect("room");
        while write.try_write(&LARGE).is_ok() {}
        drop(write);
        let error = full.send(&LARGE, short).await.expect_err("no room");
        assert!(matches!(error, AskError::NotSent(_)), "{error}");
        assert!(!full.waiting.has_ended());

        let error = connection.send(&LARGE, short).await.expect_err("in part");
        assert!(matches!(error, AskError::Late), "{error}");
        assert!(connection.waiting.has_ended());
    });
}

/// Whoever waits for its turn after a message that left in part finds the connection ended: it has not its turn
/// before. Here the test holds back the end, for much longer than the message had.
#[test]
fn a_connection_ends_before_the_next_message_has_its_turn() {
    let short = Duration::from_millis(50);
    let runtime = Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    let (connection, end) = runtime.block_on(async { connected() });
    let sends = Arc::clone(&connection);
    let sent = runtime.spawn(async move { sends.send(&LARGE, short).await });
    runtime.block_on(end.readable()).expect("a part came");
    connection.waiting.with(|_| {
        std::thread::sleep(short * 6);
        assert!(
            connection.write.try_lock().is_err(),
            "the next one has its turn"
        );
    });
    let error = runtime.block_on(sent).expect("ran").expect_err("in part");
    assert!(matches!(error, AskError::Late), "{error}");
    assert!(connection.waiting.has_ended());
}

/// A call goes over another connection only when nothing of it left; a request that reads, also after that. One
/// that waited for its whole time does not wait again.
#[test]
fn a_call_is_sent_again_only_when_nothing_of_it_left() {
    let not_sent = AskError::NotSent(io::ErrorKind::BrokenPipe.into());
    let away = AskError::Away(io::ErrorKind::UnexpectedEof.into());
    for (error, of_a_call, of_a_reading) in [
        (not_sent, true, true),
        (away, false, true),
        (AskError::no_time(), false, false),
        (AskError::Late, false, false),
        (AskError::TooLarge, false, false),
        (AskError::OtherVersion, false, false),
        (AskError::Unaskable(String::new()), false, false),
    ] {
        assert_eq!(error.is_for_another_connection(true), of_a_call, "{error}");
        assert_eq!(
            error.is_for_another_connection(false),
            of_a_reading,
            "{error}"
        );
    }
}

/// A request of the Core that may change something: the Gateway has none of its own yet.
#[derive(Debug, PartialEq)]
struct Change(bool);

impl Wire for Change {
    fn to_cbor(&self) -> Cbor {
        self.0.to_cbor()
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        bool::from_cbor(value).map(Self)
    }
}

impl RequestBody for Change {
    fn writes(&self) -> bool {
        self.0
    }
}

/// AD-28: the id a client gave its call is the one the Core gets, and no call leaves without one.
#[test]
fn the_id_of_a_call_reaches_the_core() {
    let id = request_id().expect("an id");
    let call_id = CallId::parse("5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a").expect("a call id");
    let framed = request::<_, GatewayReply>(id, Change(true), Some(call_id)).expect("a call");
    let message = &framed[frame::LENGTH_PREFIX_LEN..];
    let Ok(Message::Request(sent)) = wire::decode::<Message<Change, GatewayReply>>(message) else {
        panic!("not a request");
    };
    assert_eq!((sent.call_id, sent.body), (Some(call_id), Change(true)));
    for (body, call_id) in [(Change(true), None), (Change(false), Some(call_id))] {
        let error = request::<_, GatewayReply>(id, body, call_id).expect_err("refused");
        assert!(matches!(error, AskError::Unaskable(_)), "{error}");
    }
}
