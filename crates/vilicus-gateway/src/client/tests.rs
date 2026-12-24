//! Story 7.1, AC5: the requests to the Core over its socket, against one that answers what each test says.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::runtime::{Builder, Runtime};
use vilicus_proto::gateway::InstanceState;
use vilicus_types::{ErrorCode, MessageKey, RetryClass};

use super::*;
use crate::test_support::{FakeCore, NOT_SET_UP, SOON, scratch, unit};

fn runtime() -> Runtime {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
}

const INSTANCE: GatewayReply = GatewayReply::Instance(InstanceState {
    bootstrap_complete: false,
});

#[test]
fn requests_share_one_connection_that_names_the_unit() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = Core::at(fake.socket.clone(), ANSWER);
    runtime().block_on(async {
        for _ in 0..3 {
            let reply = core
                .ask(None, GatewayRequest::Instance)
                .await
                .expect("answered");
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
            assert!(core.ask(None, GatewayRequest::Instance).await.is_ok());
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
        for core in [&core, &leaving] {
            let error = core
                .ask(None, GatewayRequest::Instance)
                .await
                .expect_err("away");
            assert!(matches!(error, AskError::Away(_)), "{error}");
        }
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
            match core.ask(None, GatewayRequest::Instance).await {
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
            let error = core
                .ask(None, GatewayRequest::Instance)
                .await
                .expect_err("late");
            assert!(matches!(error, AskError::Late), "{error}");
            assert!(core.ask(None, GatewayRequest::Instance).await.is_ok());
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
    let count = AtomicUsize::new(0);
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
        let first = tokio::spawn(async move { slow.ask(None, GatewayRequest::Instance).await });
        asked(&fake, 1).await;
        for expected in ["test.second", "test.third"] {
            assert_eq!(
                code(core.ask(None, GatewayRequest::Instance).await),
                expected
            );
        }
        assert!(!first.is_finished());
        go.send(()).expect("the Core waits");
        assert_eq!(code(first.await.expect("ran")), "test.first");
    });
    assert_eq!(fake.hellos.lock().expect("the hellos").len(), 1);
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
        let other = tokio::spawn(async move { one.ask(None, GatewayRequest::Instance).await });
        for left in 0..REQUESTS_AT_ONCE * 2 {
            let one = Arc::clone(&core);
            let leaves = tokio::spawn(async move { one.ask(None, GatewayRequest::Instance).await });
            asked(&fake, left + 1).await;
            leaves.abort();
        }
        assert!(other.await.expect("ran").is_ok());
        assert!(core.ask(None, GatewayRequest::Instance).await.is_ok());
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
                tokio::spawn(async move { one.ask(None, GatewayRequest::Instance).await })
            })
            .collect();
        asked(&fake, REQUESTS_AT_ONCE - 1).await;
        let question = GatewayRequest::Listeners { setup: Vec::new() };
        assert!(core.ask(None, question).await.is_ok());
        assert!(clients.iter().filter(|client| client.is_finished()).count() < REQUESTS_AT_ONCE);
        for client in clients {
            assert!(client.await.expect("ran").is_ok());
        }
    });
    assert_eq!(most.load(Ordering::SeqCst), REQUESTS_AT_ONCE - 1);
}

/// One device that sends requests and leaves holds its own share of the places, and no more: another is served
/// meanwhile.
#[test]
fn one_address_has_its_share_of_the_places() {
    let count = AtomicUsize::new(0);
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let wait = std::sync::Mutex::new(wait);
    let fake = FakeCore::answering(move |_| {
        if count.fetch_add(1, Ordering::SeqCst) < REQUESTS_OF_ONE_PEER {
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
                tokio::spawn(async move { core.ask(one, GatewayRequest::Instance).await })
            })
            .collect();
        asked(&fake, REQUESTS_OF_ONE_PEER).await;
        for left in &of_one {
            left.abort();
        }
        for _ in 0..2 {
            let served = timeout(SOON, core.ask(other, GatewayRequest::Instance)).await;
            assert!(served.expect("served meanwhile").is_ok());
        }
        assert_eq!(fake.asked().len(), REQUESTS_OF_ONE_PEER + 2);
        for _ in 0..REQUESTS_OF_ONE_PEER {
            go.send(()).expect("the Core waits");
        }
        let again = timeout(SOON, core.ask(one, GatewayRequest::Instance)).await;
        assert!(again.expect("a place is free again").is_ok());
    });
    let shares = core.0.of_peers.0.lock().expect("the shares");
    assert_eq!(shares.len(), 1, "who has no request is forgotten");
}

/// A request the Core never answers ends alone: those beside it get their answers, and the next ones go over
/// another connection.
#[test]
fn a_late_answer_leaves_the_others_theirs() {
    let count = AtomicUsize::new(0);
    let fake = FakeCore::answering(move |_| {
        let wait = [600, 300][count.fetch_add(1, Ordering::SeqCst).min(1)];
        std::thread::sleep(Duration::from_millis(wait));
        Some(Ok(INSTANCE))
    });
    let core = Arc::new(Core::at(fake.socket.clone(), Duration::from_millis(400)));
    runtime().block_on(async {
        let slow = Arc::clone(&core);
        let late = tokio::spawn(async move { slow.ask(None, GatewayRequest::Instance).await });
        asked(&fake, 1).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        // This one is answered after the first was given up.
        assert!(core.ask(None, GatewayRequest::Instance).await.is_ok());
        assert!(matches!(late.await.expect("ran"), Err(AskError::Late)));
    });
    assert_eq!(fake.hellos.lock().expect("the hellos").len(), 1);
}

/// The Gateway's unit and the socket it is given are those the Core has for it.
#[test]
fn the_socket_is_where_the_unit_mounts_it() {
    let unit = unit(UNIT);
    let directory = Path::new(CORE_SOCKET).parent().expect("a directory");
    let mount = format!(
        "BindPaths=/run/vilicus/core/peer/%n:{}",
        directory.display()
    );
    assert!(unit.lines().any(|line| line == mount), "{mount}");
}
