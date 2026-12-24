//! Story 7.1, AC5: the routes, and what a client gets of each answer.

use std::path::PathBuf;
use std::time::Duration;

use tokio::runtime::Builder;
use vilicus_proto::gateway::{InstanceState, ListenerState};
use vilicus_proto::message::RequestBody;

use super::*;
use crate::test_support::{Answer, FakeCore, NOT_SET_UP, scratch};

/// The answer to `method` on `path`, with its body read as JSON.
fn ask(core: &Core, method: &Method, path: &str) -> (StatusCode, Value) {
    let response = Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(answer(core, None, method, path, false));
    let header = |name| response.headers().get(name).expect("there");
    assert_eq!(header(CONTENT_TYPE), "application/json");
    assert_eq!(header(CACHE_CONTROL), "no-store");
    assert_eq!(header(X_CONTENT_TYPE_OPTIONS), "nosniff");
    let body = serde_json::from_slice(response.body()).expect("JSON");
    (response.status(), body)
}

fn core(socket: PathBuf) -> Core {
    Core::at(socket, Duration::from_millis(300))
}

/// Every route is under the versioned prefix, none is the MCP server's, and one that only reads asks the
/// Core for nothing that writes.
#[test]
fn no_route_serves_mcp_and_all_are_versioned() {
    assert!(!ROUTES.is_empty());
    for route in ROUTES {
        let path = route.path;
        assert!(path.starts_with(PREFIX), "{path}");
        assert!(!path.to_ascii_lowercase().contains("mcp"), "{path}");
        assert_eq!(
            route.method == Method::GET,
            !(route.request)().writes(),
            "{path}"
        );
        let same = |other: &&Route| other.path == path && other.method == route.method;
        assert_eq!(ROUTES.iter().filter(same).count(), 1, "{path}");
    }
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    for path in [
        "/mcp",
        "/api/v1/mcp",
        "/sse",
        "/",
        "/api/v1/",
        "/api/v1/instance/",
    ] {
        for method in [Method::GET, Method::POST] {
            let (status, body) = ask(&core, &method, path);
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
            assert_eq!(body["code"], "gateway.not_found");
        }
    }
    assert!(fake.asked().is_empty(), "the Core was asked");
}

/// The JSON of the client is the typed answer of the Core.
#[test]
fn a_request_becomes_one_of_the_core_and_its_answer_json() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    for bootstrap_complete in [false, true] {
        fake.set(ListenerState {
            bootstrap_complete,
            temporary: None,
        });
        let (status, body) = ask(&core, &Method::GET, "/api/v1/instance");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({ "bootstrap_complete": bootstrap_complete }));
    }
    assert_eq!(
        fake.asked(),
        [GatewayRequest::Instance, GatewayRequest::Instance]
    );
}

#[test]
fn a_method_no_route_has_is_refused_and_the_others_named() {
    let core = core(scratch().join("none.sock"));
    let response = Builder::new_current_thread()
        .build()
        .expect("runtime")
        .block_on(answer(
            &core,
            None,
            &Method::DELETE,
            "/api/v1/instance",
            false,
        ));
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(response.headers()[ALLOW], "GET");
}

/// Each way the Core gives no answer has its status, its code and its retry class.
#[test]
fn what_goes_wrong_is_told_with_a_code_and_a_retry_class() {
    let (status, body) = ask(
        &core(scratch().join("none.sock")),
        &Method::GET,
        "/api/v1/instance",
    );
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        body,
        json!({
            "code": "gateway.core_unavailable",
            "message_key": "error.gateway.core_unavailable",
            "retry_class": "retryable",
        })
    );
    let refused = |retry_class| {
        Err(ClientError {
            code: ErrorCode::from_static("test.refused"),
            message_key: MessageKey::from_static("error.test.refused"),
            retry_class,
        })
    };
    let other = Ok(GatewayReply::Listeners(NOT_SET_UP));
    let cases: [(Answer, StatusCode, &str); 4] = [
        (
            refused(RetryClass::Retryable),
            StatusCode::SERVICE_UNAVAILABLE,
            "test.refused",
        ),
        (
            refused(RetryClass::NotRetryable),
            StatusCode::UNPROCESSABLE_ENTITY,
            "test.refused",
        ),
        (
            refused(RetryClass::UnknownOutcome),
            StatusCode::GATEWAY_TIMEOUT,
            "test.refused",
        ),
        (other, StatusCode::BAD_GATEWAY, "gateway.unexpected_reply"),
    ];
    for (answer, expected, code) in cases {
        let fake = FakeCore::answering(move |_| Some(answer.clone()));
        let (status, body) = ask(&core(fake.socket.clone()), &Method::GET, "/api/v1/instance");
        assert_eq!((status, &body["code"]), (expected, &json!(code)));
    }
}

/// The answer to each route is written only from the reply to its own request.
#[test]
fn a_reply_to_another_request_is_none() {
    let replies = [
        GatewayReply::Listeners(NOT_SET_UP),
        GatewayReply::Instance(InstanceState {
            bootstrap_complete: true,
        }),
    ];
    for route in ROUTES {
        let taken = replies
            .iter()
            .filter(|reply| (route.reply)(reply).is_some());
        assert_eq!(taken.count(), 1, "{}", route.path);
    }
}
