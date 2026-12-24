//! Story 7.1, AC5: the requests to the Core over its socket, against one that answers what each test says.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::runtime::{Builder, Runtime};
use vilicus_proto::gateway::InstanceState;
use vilicus_types::{ErrorCode, MessageKey, RetryClass};

use super::*;
use crate::test_support::{FakeCore, NOT_SET_UP, scratch, unit};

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
            let reply = core.ask(GatewayRequest::Instance).await.expect("answered");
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
            assert!(core.ask(GatewayRequest::Instance).await.is_ok());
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
            let error = core.ask(GatewayRequest::Instance).await.expect_err("away");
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
            match core.ask(GatewayRequest::Instance).await {
                Err(AskError::Refused(refused)) => assert_eq!(refused, refusal),
                other => panic!("{other:?}"),
            }
        }
    });
    assert_eq!(fake.hellos.lock().expect("the hellos").len(), 1);
}

/// An answer that comes too late is never read as that of the next request, whichever request the connection
/// was at.
#[test]
fn a_late_answer_closes_the_connection() {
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
            let error = core.ask(GatewayRequest::Instance).await.expect_err("late");
            assert!(matches!(error, AskError::Late), "{error}");
            assert!(core.ask(GatewayRequest::Instance).await.is_ok());
        }
    });
    assert_eq!(fake.hellos.lock().expect("the hellos").len(), 3);
    // None was asked again on the connection of the late answer.
    assert_eq!(fake.asked().len(), 4);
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
