//! Story 7.1, AC5, and Story 7.2: the routes, and what a client gets of each answer.

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use hyper::header::COOKIE;
use serde_json::{Value, json};
use tokio::runtime::Builder;
use vilicus_proto::client::{Ask, InstanceState, Method as RouteMethod};
use vilicus_proto::gateway::{ExternalContent, GatewayReply, GatewayRequest, ListenerState};
use vilicus_types::{ClientError, ErrorCode, MessageKey, RetryClass};

use super::*;
use crate::log;
use crate::test_support::{Answer, FakeCore, NOT_SET_UP, scratch, session_cookie};

/// What the paths of version 1 of the API begin with.
const PREFIX: &str = "/api/v1/";

/// The answer to `method` on `path`, which may have a query.
fn response(core: &Core, method: &Method, path: &str, has_body: bool) -> Response<ClientJson> {
    let uri: Uri = path.parse().expect("a target");
    let headers = HeaderMap::from_iter([(COOKIE, session_cookie().parse().expect("a value"))]);
    let response = Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(answer(core, None, method, &uri, &headers, has_body, true));
    let header = |name| response.headers().get(name).expect("there");
    assert_eq!(header(CONTENT_TYPE), "application/json");
    assert_eq!(header(CACHE_CONTROL), "no-store");
    assert_eq!(header(X_CONTENT_TYPE_OPTIONS), "nosniff");
    assert_eq!(
        header(CONTENT_SECURITY_POLICY),
        "default-src 'none'; frame-ancestors 'none'"
    );
    let resource_policy = HeaderName::from_static("cross-origin-resource-policy");
    assert_eq!(header(resource_policy), "same-origin");
    response
}

/// The answer to `method` on `path`, with its body read as JSON.
fn ask(core: &Core, method: &Method, path: &str) -> (StatusCode, Value) {
    let response = response(core, method, path, false);
    let body = serde_json::from_str(response.body().as_str()).expect("JSON");
    (response.status(), body)
}

fn core(socket: PathBuf) -> Core {
    Core::at(socket, Duration::from_millis(300))
}

fn method_of(route: &Route) -> Method {
    Method::from_bytes(route.method.as_str().as_bytes()).expect("a method")
}

/// I24 (`doc/ai-safety.md`), of the table: every route is under the versioned prefix, none is the MCP
/// server's, and nothing else is answered.
#[test]
fn no_route_serves_mcp_and_all_are_versioned() {
    assert!(!ROUTES.is_empty());
    for route in ROUTES {
        let path = route.path;
        assert!(path.starts_with(PREFIX), "{path}");
        assert!(!path.to_ascii_lowercase().contains("mcp"), "{path}");
    }
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    for path in [
        "/mcp",
        "/api/v1/mcp",
        "/sse",
        "/messages",
        "/.well-known/oauth-protected-resource",
        "/",
        "/api/v1/",
        "/api/v1/instance/",
        "/api/v2/instance",
    ] {
        for method in [Method::GET, Method::POST, Method::DELETE] {
            let (status, body) = ask(&core, &method, path);
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
            assert_eq!(body["code"], "gateway.not_found");
        }
    }
    assert!(fake.asked().is_empty(), "the Core was asked");
}

/// What a client asks for with `route`: its path, and an id where it takes one.
fn target(route: &Route) -> String {
    match route.takes_id {
        true => format!("{}/017f22e2-79b0-7cc3-98c4-dc0c0c07398f", route.path),
        false => route.path.to_owned(),
    }
}

/// I24, of each route: a message of MCP, which is a body sent with POST, reaches the Core by none.
#[test]
fn no_route_takes_a_message_of_mcp() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    for route in ROUTES {
        let response = response(&core, &Method::POST, &target(route), true);
        assert!(
            response.status().is_client_error(),
            "{}: {}",
            route.path,
            response.status()
        );
    }
    assert!(fake.asked().is_empty(), "the Core was asked");
}

/// AC4: whoever calls a GET route has the Core asked for nothing that writes. That the Core then changes
/// nothing is a test of `vilicus-core`.
#[test]
fn a_get_asks_the_core_for_nothing_that_writes() {
    use vilicus_proto::message::RequestBody;
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    let mut called = 0;
    for route in ROUTES
        .iter()
        .filter(|route| route.method == RouteMethod::Get)
    {
        let (status, _) = ask(&core, &method_of(route), &target(route));
        // The Core of this test has no record.
        let expected = match route.takes_id {
            true => StatusCode::NOT_FOUND,
            false => StatusCode::OK,
        };
        assert_eq!(status, expected, "{}", route.path);
        called += 1;
    }
    let asked = fake.asked();
    assert_eq!(asked.len(), called);
    assert!(asked.iter().all(|request| !request.writes()));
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
    let refused = response(&core, &Method::DELETE, "/api/v1/instance", false);
    assert_eq!(refused.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(refused.headers()[ALLOW], "GET");
    let with_body = response(&core, &Method::GET, "/api/v1/instance", true);
    assert_eq!(with_body.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

/// What a client sends and no route declares is refused, a query as a field: `?setup=1` is not left out in silence.
#[test]
fn a_query_that_no_route_declares_is_refused() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    for route in ROUTES {
        for query in ["?", "?a=1", "?a=1&a=2"] {
            let target = target(route) + query;
            let (status, body) = ask(&core, &method_of(route), &target);
            assert_eq!(status, StatusCode::BAD_REQUEST, "{target}");
            assert_eq!(body["code"], "gateway.query_refused");
        }
    }
    assert!(fake.asked().is_empty(), "the Core was asked");
}

fn refused(code: &'static str, key: &'static str, retry_class: RetryClass) -> ClientError {
    ClientError {
        code: ErrorCode::from_static(code),
        message_key: MessageKey::from_static(key),
        retry_class,
    }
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
    let undeclared = |retry_class| Err(refused("test.refused", "error.test.refused", retry_class));
    let other = Ok(GatewayReply::Listeners(NOT_SET_UP));
    let cases: [(Answer, StatusCode, &str); 5] = [
        (
            Err(ApiError::Busy.to_client_error()),
            StatusCode::SERVICE_UNAVAILABLE,
            "core.busy",
        ),
        (
            Err(ApiError::NoAnswer.to_client_error()),
            StatusCode::SERVICE_UNAVAILABLE,
            "gateway.core_unavailable",
        ),
        (
            undeclared(RetryClass::NotRetryable),
            StatusCode::BAD_GATEWAY,
            "gateway.unexpected_reply",
        ),
        (
            undeclared(RetryClass::UnknownOutcome),
            StatusCode::SERVICE_UNAVAILABLE,
            "gateway.core_unavailable",
        ),
        (other, StatusCode::BAD_GATEWAY, "gateway.unexpected_reply"),
    ];
    for (answer, expected, code) in cases {
        let fake = FakeCore::answering(move |_| Some(answer.clone()));
        let (status, body) = ask(&core(fake.socket.clone()), &Method::GET, "/api/v1/instance");
        assert_eq!((status, &body["code"]), (expected, &json!(code)));
        assert!(!body.to_string().contains("test.refused"), "{body}");
    }
}

/// A request that changes something and got no answer may have been served: a client that sent it again
/// blindly would have it done twice. One of which nothing left was not, and one that reads has no outcome.
#[test]
fn the_outcome_is_unknown_only_of_a_change_that_may_have_been_served() {
    let core = core(scratch().join("none.sock"));
    let (reading, change) = (unanswered("/a/read", false), unanswered("/a/write", true));
    let not_sent = || AskError::NotSent(io::ErrorKind::NotFound.into());
    let away = || AskError::Away(io::ErrorKind::UnexpectedEof.into());
    let no_answer = || AskError::Refused(ApiError::NoAnswer.to_client_error());
    for (error, of_a_reading, of_a_change) in [
        (
            not_sent(),
            ApiError::CoreUnavailable,
            ApiError::CoreUnavailable,
        ),
        (away(), ApiError::CoreUnavailable, ApiError::OutcomeUnknown),
        (
            AskError::Late,
            ApiError::CoreUnavailable,
            ApiError::OutcomeUnknown,
        ),
        (no_answer(), ApiError::CoreUnavailable, ApiError::NoAnswer),
        (
            AskError::TooLarge,
            ApiError::BodyTooLarge,
            ApiError::BodyTooLarge,
        ),
    ] {
        assert_eq!(
            told(&core, &error, reading.path, false),
            of_a_reading,
            "{error}"
        );
        assert_eq!(
            told(&core, &error, change.path, true),
            of_a_change,
            "{error}"
        );
    }
}

/// What fails again each time is not told as worth another try, and the operator hears of it, seldom.
#[test]
fn a_fault_that_lasts_is_not_told_as_retryable() {
    let unsendable = || AskError::Refused(ApiError::Unsendable.to_client_error());
    let unaskable = || AskError::Unaskable("it cannot be asked".to_owned());
    for (error, path, of_a_change) in [
        (unsendable(), "/a/fault/unsendable", ApiError::Unsendable),
        (unaskable(), "/a/fault/unaskable", ApiError::UnexpectedReply),
        (
            AskError::OtherVersion,
            "/a/fault/version",
            ApiError::UnexpectedReply,
        ),
    ] {
        let core = core(scratch().join("none.sock"));
        for _ in 0..3 {
            assert_eq!(told(&core, &error, path, true), of_a_change);
            let of_a_reading = told(&core, &error, path, false);
            assert_eq!(
                of_a_reading.retry_class(),
                RetryClass::NotRetryable,
                "{path}"
            );
        }
        assert_eq!(log::captured::with(path).len(), 1, "{path}");
    }
}

/// A route whose answer the Core never gives.
const fn unanswered(path: &'static str, changes_state: bool) -> Route {
    Route {
        name: "unanswered",
        method: RouteMethod::Post,
        path,
        takes_id: false,
        changes_state,
        reads_content: false,
        ask: |_, _, _| Ok(Ask::read(GatewayRequest::Instance)),
        answer: |_, _| None,
    }
}

/// An answer to another request is no answer: what a call did is then unknown. Anybody may have it happen as often
/// as they like, so the operator is told seldom.
#[test]
fn another_answer_leaves_a_change_in_doubt_and_is_told_seldom() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    let runtime = Builder::new_current_thread().enable_all().build();
    runtime.expect("runtime").block_on(async {
        for (route, expected) in [
            (unanswered("/a/change", true), ApiError::OutcomeUnknown),
            (unanswered("/a/reading", false), ApiError::UnexpectedReply),
        ] {
            for _ in 0..3 {
                let headers = HeaderMap::new();
                let answer = answer_of(&core, None, (&route, None), &headers, false, true).await;
                assert_eq!(answer.map(|(json, _)| json), Err(expected));
            }
        }
    });
    let lines = log::captured::with("another answer than that to /a/");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("/a/change"), "{lines:?}");
}

/// The operator is told of a refusal the client API does not declare, seldom, and of no other.
#[test]
fn an_undeclared_refusal_is_told_seldom_and_a_declared_one_never() {
    let core = core(scratch().join("none.sock"));
    let undeclared = refused("test.told_seldom", "error.test", RetryClass::NotRetryable);
    for changes_state in [true, false, true] {
        let route = unanswered("/a/refused", changes_state);
        for error in ApiError::ALL {
            told(
                &core,
                &AskError::Refused(error.to_client_error()),
                route.path,
                route.changes_state,
            );
        }
        told(
            &core,
            &AskError::Refused(undeclared.clone()),
            route.path,
            route.changes_state,
        );
    }
    let lines = log::captured::with("test.told_seldom");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("; 0 more"), "{lines:?}");
}

/// The status and the retry class of an error do not say opposite things.
#[test]
fn a_status_goes_with_the_retry_class() {
    for error in ApiError::ALL {
        let status = status(*error);
        match error.retry_class() {
            RetryClass::Retryable => assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE),
            RetryClass::UnknownOutcome => assert_eq!(status, StatusCode::GATEWAY_TIMEOUT),
            RetryClass::NotRetryable => assert!(
                status.is_client_error() || status == StatusCode::BAD_GATEWAY,
                "{status}"
            ),
        }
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
        GatewayReply::ExternalContent(ExternalContent {
            html: String::new(),
            is_cut: false,
        }),
    ];
    for route in ROUTES {
        let taken = replies.iter().filter(|reply| {
            let links_of = |content: &ExternalContent| external::links_of(content, true);
            (route.answer)(reply, &links_of).is_some()
        });
        assert_eq!(taken.count(), 1, "{}", route.path);
    }
}
