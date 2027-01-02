//! Story 7.1, AC5, and Story 7.2: the routes, and what a client gets of each answer.

use std::io;
use std::path::PathBuf;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use hyper::Request;
use hyper::body::{Frame, SizeHint};
use hyper::header::{COOKIE, ORIGIN};
use serde_json::{Value, json};
use tokio::runtime::Builder;
use vilicus_proto::changes::{OpenedStream, STREAM_ID_LEN};
use vilicus_proto::client::{
    AlertList, AnotherPasskey, Asked, BY_ITSELF, Changed, CheckNumber, ClockStatus,
    DestinationNext, DeviceList, DeviceNonce, InstanceState, KillSwitchScope, KillSwitchStatus,
    LockScope, LoggedIn, LoginChallenge, LogoutScope, Made, MemberList, Method as RouteMethod,
    NamedDestinations, PassphraseNext, Profile, RecoveryStep, RemovedDevice, SessionId, SetupCode,
    SetupEnd, SetupMark, SetupState, ShownSecret, SinkStatus, StepUpPrompt, StepUpResult,
    UnseenAlerts,
};
use vilicus_proto::client::{ReenrollmentPasskey, ReenrollmentStep, sample, to_json};
use vilicus_proto::gateway::{
    CONTENT_TICKET_LEN, ContentTicket, ExternalContent, GatewayReply, GatewayRequest,
    ListenerState, Naming, NewHostEnrollment, NewReenrollment, NewSession, NewSetupSession,
    SessionChange, SessionRequest,
};
use vilicus_proto::wire::ByteString;
use vilicus_types::{ClientError, ErrorCode, MessageKey, RetryClass};

use super::*;
use crate::listener::Kind;
use crate::log;
use crate::test_support::{
    Answer, FakeCore, NOT_SET_UP, SIGNED, empty_audit_view, in_session, member, new_passkey,
    scratch, secret, session_cookie, state,
};

/// What the paths of version 1 of the API begin with.
const PREFIX: &str = "/api/v1/";

/// The host every request of these tests is for.
const HOST: &str = "10.0.0.10:8444";

/// The body of a request as hyper reads it: a piece at a time, and then its end or nothing more.
struct Sent {
    pieces: Vec<Bytes>,
    /// What the client said of its length.
    declared: u64,
    is_ended: bool,
}

impl Sent {
    fn whole(text: &str) -> Self {
        Self {
            pieces: vec![Bytes::copy_from_slice(text.as_bytes())],
            declared: text.len() as u64,
            is_ended: true,
        }
    }

    fn none() -> Self {
        Self {
            pieces: Vec::new(),
            declared: 0,
            is_ended: true,
        }
    }
}

impl Body for Sent {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        match self.pieces.pop() {
            Some(piece) => Poll::Ready(Some(Ok(Frame::data(piece)))),
            None if self.is_ended => Poll::Ready(None),
            None => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.pieces.is_empty() && self.is_ended
    }

    fn size_hint(&self) -> SizeHint {
        let mut hint = SizeHint::new();
        hint.set_lower(self.declared);
        hint
    }
}

/// The answer to `method` on `path`, which may have a query, with these headers.
fn answer_with(
    core: &Core,
    method: &Method,
    path: &str,
    headers: &[(HeaderName, &str)],
    body: Sent,
) -> Response<ClientJson> {
    let of_path = |route: &Route| route.path == path.split('?').next().unwrap_or(path);
    let is_by_token = ROUTES.iter().any(|route| route.by_token && of_path(route));
    let kind = if is_by_token {
        Kind::Https
    } else {
        Kind::Setup
    };
    answer_at(at(kind, 1), core, method, path, headers, body)
}

/// Where the client with this last byte in its address comes in. The setup listener has every route but those of a
/// recovery.
fn at(kind: Kind, client: u8) -> Entrance {
    Entrance {
        kind,
        address: [10, 0, 0, 10].into(),
        peer: [10, 0, 0, client].into(),
        has_frame: true,
        has_setup: kind == Kind::Setup,
        is_proxy_silent: false,
    }
}

fn answer_at(
    entrance: Entrance,
    core: &Core,
    method: &Method,
    path: &str,
    headers: &[(HeaderName, &str)],
    body: Sent,
) -> Response<ClientJson> {
    let mut request = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        request = request.header(name, *value);
    }
    let (head, ()) = request.body(()).expect("a request").into_parts();
    let host = HOST.parse().expect("an authority");
    let time = Duration::from_millis(200);
    let response = Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(answer(core, None, entrance, &host, &head, body, time))
        .map(|body| match body {
            Answered::Json(json) => json,
            Answered::Events(_) => panic!("a stream"),
        });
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

/// The headers of a request that a device signed.
fn signed() -> [(HeaderName, &'static str); 2] {
    SIGNED.map(|(name, value)| (HeaderName::from_static(name), value))
}

/// The answer to what a page of the instance asks, whose member is logged in.
fn response(core: &Core, method: &Method, path: &str, body: Sent) -> Response<ClientJson> {
    let (origin, cookie) = (format!("https://{HOST}"), session_cookie());
    let mut headers = vec![
        (ORIGIN, origin.as_str()),
        (COOKIE, cookie.as_str()),
        (CONTENT_TYPE, "application/json"),
    ];
    headers.extend(signed());
    answer_with(core, method, path, &headers, body)
}

fn read(response: &Response<ClientJson>) -> (StatusCode, Value) {
    let body = serde_json::from_str(response.body().as_str()).expect("JSON");
    (response.status(), body)
}

/// The answer to `method` on `path`, with its body read as JSON.
fn ask(core: &Core, method: &Method, path: &str) -> (StatusCode, Value) {
    read(&response(core, method, path, Sent::none()))
}

/// A call of the login, by its form alone.
fn login() -> String {
    let bytes = "AQID";
    json!({
        "call_id": "5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a",
        "body": {
            "token": bytes,
            "assertion": {
                "credential_id": bytes,
                "client_data": bytes,
                "authenticator_data": bytes,
                "signature": bytes,
                "user_handle": bytes,
            },
            "device": {
                "device": "017f22e2-79b0-7cc3-98c4-dc0c0c07398f",
                "token": bytes,
                "signature": bytes,
            },
        },
    })
    .to_string()
}

const LOGIN: &str = "/api/v1/login";
const CHANGES: &str = "/api/v1/changes";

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
    const MCP: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    for route in ROUTES {
        let response = response(&core, &Method::POST, &target(route), Sent::whole(MCP));
        assert!(
            response.status().is_client_error(),
            "{}: {}",
            route.path,
            response.status()
        );
    }
    assert!(fake.asked().is_empty(), "the Core was asked");
}

/// The routes but the one at the chosen name, which a server tests with its host.
fn at_the_address() -> impl Iterator<Item = &'static Route> {
    ROUTES.iter().filter(|route| !route.at_chosen_name)
}

/// AC4: whoever calls a GET route has the Core asked for nothing that writes. That the Core then changes
/// nothing is a test of `vilicus-core`.
#[test]
fn a_get_asks_the_core_for_nothing_that_writes() {
    use vilicus_proto::message::RequestBody;
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    let mut called = 0;
    // The answer of a stream is no JSON: `server/tests/streams.rs` has it.
    let is_read =
        |route: &&'static Route| route.method == RouteMethod::Get && route.path != CHANGES;
    for route in at_the_address().filter(is_read) {
        let (method, target) = (method_of(route), target(route));
        let (status, _) = if route.by_token {
            let cookie = format!("__Host-vilicus-setup={}", secret().to_text());
            let entrance = at(Kind::Https, 1);
            let refused = ask(&core, &method, &target).0;
            assert_eq!(
                refused,
                StatusCode::FORBIDDEN,
                "{} has no token",
                route.path
            );
            read(&from_page(
                entrance,
                &core,
                &method,
                &target,
                &cookie,
                Sent::none(),
            ))
        } else {
            ask(&core, &method, &target)
        };
        // The Core of this test has no record.
        let expected = match route.takes_id && route.needs_session {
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
            naming: Naming::Unnamed,
            chosen: None,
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
    let refused = response(&core, &Method::DELETE, "/api/v1/instance", Sent::none());
    assert_eq!(refused.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(refused.headers()[ALLOW], "GET");
    let with_body = response(&core, &Method::GET, "/api/v1/instance", Sent::whole("{}"));
    assert_eq!(with_body.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

/// What a client sends and no route declares is refused, a query as a field: `?setup=1` is not left out in silence.
#[test]
fn a_query_that_no_route_declares_is_refused() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    for route in at_the_address() {
        for query in ["?", "?a=1", "?a=1&a=2"] {
            let target = target(route) + query;
            let (status, body) = ask(&core, &method_of(route), &target);
            assert_eq!(status, StatusCode::BAD_REQUEST, "{target}");
            assert_eq!(body["code"], "gateway.query_refused");
        }
    }
    assert!(fake.asked().is_empty(), "the Core was asked");
}

/// Story 7.8: that a page asks by itself is for the Core to know, which reads it in the path that is signed. A route
/// that changes something does not take it.
#[test]
fn a_read_that_a_page_makes_by_itself_reaches_the_core_as_one() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    let marked = |route: &Route| format!("{}?{BY_ITSELF}", target(route));
    for route in at_the_address() {
        if route.needs_session && route.method == RouteMethod::Get {
            continue;
        }
        let (status, body) = ask(&core, &method_of(route), &marked(route));
        assert_eq!(status, StatusCode::BAD_REQUEST, "{}", route.path);
        assert_eq!(body["code"], "gateway.query_refused");
    }
    assert!(fake.asked().is_empty(), "the Core was asked");

    let path = format!("/api/v1/session?{BY_ITSELF}");
    assert_eq!(ask(&core, &Method::GET, &path).0, StatusCode::OK);
    let expected = in_session(SessionRequest::State, "GET", &path, "");
    assert_eq!(fake.asked(), [expected]);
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
        needs_session: false,
        of_setup: false,
        by_token: false,
        at_chosen_name: false,
        make: |_, _| Ok(Made::read(Asked::OfAnybody(GatewayRequest::Instance))),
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
                let (head, ()) = Request::new(()).into_parts();
                let (found, body) = ((&route, None), Sent::none());
                let answer = answer_of(
                    &core,
                    None,
                    at(Kind::Setup, 1),
                    found,
                    &head,
                    body,
                    Duration::ZERO,
                )
                .await;
                assert_eq!(answer.map(|told| told.json), Err(expected));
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
            RetryClass::Retryable => assert!(
                [
                    StatusCode::SERVICE_UNAVAILABLE,
                    StatusCode::REQUEST_TIMEOUT,
                    StatusCode::TOO_MANY_REQUESTS,
                ]
                .contains(&status),
                "{status}"
            ),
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
            is_proxy_silent: None,
            is_unconfirmed: None,
        }),
        GatewayReply::Setup(SetupState::NameNeeded),
        GatewayReply::SetupOpened(NewSetupSession {
            secret: secret(),
            state: SetupState::NameNeeded,
        }),
        GatewayReply::LoginChallenge(LoginChallenge {
            token: ByteString(Vec::new()),
            challenge: ByteString(Vec::new()),
            rp_id: String::new(),
            timeout_seconds: 1,
        }),
        GatewayReply::LoggedIn(NewSession {
            secret: secret(),
            told: LoggedIn {
                session: ByteString(Vec::new()),
                state: state(),
            },
        }),
        GatewayReply::DeviceNonce(DeviceNonce {
            token: ByteString(Vec::new()),
            nonce: ByteString(Vec::new()),
        }),
        GatewayReply::CheckChallenge(crate::test_support::login_challenge()),
        GatewayReply::PasskeyChecked(CheckNumber {
            number: "004217".to_owned(),
        }),
        GatewayReply::ProofChallenge(LoginChallenge {
            token: ByteString(Vec::new()),
            challenge: ByteString(Vec::new()),
            rp_id: String::new(),
            timeout_seconds: 1,
        }),
        GatewayReply::Proven(state()),
        GatewayReply::Session(state()),
        GatewayReply::SessionId(SessionId {
            session: ByteString(Vec::new()),
        }),
        GatewayReply::LoggedOut(LogoutScope::ThisSession),
        GatewayReply::StepUp(StepUpResult::Done),
        GatewayReply::PrivateDestinations(NamedDestinations {
            destinations: Vec::new(),
        }),
        GatewayReply::Members(MemberList {
            members: Vec::new(),
        }),
        GatewayReply::Devices(DeviceList {
            devices: Vec::new(),
        }),
        GatewayReply::DeviceRemoved(RemovedDevice { was_this: false }),
        GatewayReply::AuditSink(SinkStatus { sink: None }),
        GatewayReply::KillSwitch(KillSwitchStatus { in_force: None }),
        GatewayReply::KillSwitchTriggered(KillSwitchScope::Everything),
        // Of both routes of the audit log.
        GatewayReply::AuditLog(empty_audit_view()),
        GatewayReply::Clock(ClockStatus {
            now: vilicus_types::UtcMillis::UNIX_EPOCH,
            suspended: None,
        }),
        GatewayReply::Alerts(AlertList {
            alerts: Vec::new(),
            left_out: UnseenAlerts {
                all: 0,
                security: 0,
            },
            left_out_seen: 0,
            is_waiting: false,
            passkeys: 0,
            devices: 0,
        }),
        GatewayReply::UnseenAlerts(UnseenAlerts {
            all: 0,
            security: 0,
        }),
        // Of several routes, which ask for the confirmation of what they were given.
        GatewayReply::ToConfirm(StepUpPrompt {
            request_id: ByteString(Vec::new()),
            request: ByteString(Vec::new()),
            challenge: ByteString(Vec::new()),
            rp_id: String::new(),
            timeout_seconds: 1,
        }),
        GatewayReply::TicketedContent(TicketedContent {
            content: ExternalContent {
                member: member(),
                html: String::new(),
                is_cut: false,
            },
            ticket: ContentTicket::from_bytes([0; CONTENT_TICKET_LEN]),
        }),
        GatewayReply::SetupMark(SetupMark {
            mark: ByteString(Vec::new()),
        }),
        GatewayReply::SecretShown(ShownSecret {
            secret: String::new(),
            groups: Vec::new(),
        }),
        GatewayReply::BackupSecretKept(state()),
        GatewayReply::DestinationTaken(DestinationNext::Typed),
        GatewayReply::DestinationKept(state()),
        GatewayReply::Profile(Profile {
            passkeys: Vec::new(),
            devices: 1,
            destination: None,
        }),
        GatewayReply::PasskeyBegun(AnotherPasskey {
            registration: ByteString(Vec::new()),
            challenge: ByteString(Vec::new()),
            rp_id: String::new(),
            user_handle: ByteString(Vec::new()),
            algorithms: Vec::new(),
            held: Vec::new(),
            timeout_seconds: 1,
        }),
        GatewayReply::PassphraseTaken(PassphraseNext::RecoverySecret(ShownSecret {
            secret: String::new(),
            groups: Vec::new(),
        })),
        GatewayReply::AdministratorBegun(new_passkey()),
        GatewayReply::EnrollmentBegun(new_passkey()),
        GatewayReply::Enrolling(state()),
        GatewayReply::Unlocked(state()),
        GatewayReply::Locked(LockScope::OwnData),
        GatewayReply::AdministratorMade(SetupEnd::Ended),
        GatewayReply::RecoveryOpened(secret()),
        GatewayReply::RecoveryBegun(crate::test_support::new_passkey()),
        GatewayReply::Recovered(RecoveryStep::Recovered),
        GatewayReply::HostEnrollmentOpened(NewHostEnrollment {
            secret: secret(),
            named: vilicus_proto::client::NamedMember {
                member: vilicus_proto::client::NewMember {
                    name: String::new(),
                    language: vilicus_types::Language::French,
                },
                seconds_left: None,
            },
        }),
        GatewayReply::ReenrollmentOpened(NewReenrollment {
            secret: secret(),
            state: sample::reenrollment(ReenrollmentStep::Passphrase),
        }),
        GatewayReply::Reenrollment(sample::reenrollment(ReenrollmentStep::Done)),
        GatewayReply::ReenrollmentPasskey(ReenrollmentPasskey {
            asked: sample::another_passkey(),
            device: member(),
        }),
        GatewayReply::PairingOpened(vilicus_proto::client::PendingDevice { device: member() }),
        GatewayReply::Pairing(vilicus_proto::client::PairingState::Over),
        GatewayReply::StreamOpened(OpenedStream {
            stream: StreamId::from_bytes([0; STREAM_ID_LEN]),
            first: Changed {
                everything: true,
                records: Vec::new(),
            },
        }),
        GatewayReply::PendingAdditions(vilicus_proto::client::PendingAdditions {
            additions: Vec::new(),
        }),
        // For the streams that are open, and no answer of a route.
        GatewayReply::Changes(Vec::new()),
        // What goes to the origin of external content alone.
        GatewayReply::ExternalContent(ExternalContent {
            member: member(),
            html: String::new(),
            is_cut: false,
        }),
    ];
    for route in ROUTES {
        let taken = replies.iter().filter(|reply| {
            let links_of = |given: &TicketedContent| external::links_of(given, true);
            (route.answer)(reply, &links_of).is_some()
        });
        assert_eq!(taken.count(), 1, "{}", route.path);
    }
}

/// Story 7.6, AC1: the session of a login goes to the browser in the cookie, and nowhere else.
#[test]
fn a_login_gives_the_session_in_a_cookie_and_not_in_the_answer() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    let response = response(&core, &Method::POST, LOGIN, Sent::whole(&login()));
    let (status, body) = read(&response);
    assert_eq!(status, StatusCode::OK, "{body}");
    let expected = json!({
        "session": "BAQEBAQEBAQEBAQEBAQEBA",
        "state": {
            "member": member().to_string(),
            "account": { "kind": "administrator" },
            "proof_minutes": 15,
            "notices": [],
        },
    });
    assert_eq!(body, expected);
    let told: Vec<_> = response.headers().get_all(SET_COOKIE).iter().collect();
    let expected = cookie::told(SessionChange::Opens(&secret())).expect("told");
    assert_eq!(told, [&expected]);
    assert!(
        matches!(&fake.asked()[..], [GatewayRequest::Login(login)] if login.token.0 == [1, 2, 3])
    );
}

/// The session a browser shows goes to the Core with the request it came with, and a logout takes it back.
#[test]
fn a_request_of_who_is_logged_in_has_their_session() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    let shown = response(&core, &Method::GET, "/api/v1/session", Sent::none());
    assert_eq!(shown.status(), StatusCode::OK);
    assert!(!shown.headers().contains_key(SET_COOKIE));
    let logout =
        r#"{"call_id":"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a","body":{"kind":"this_session"}}"#;
    let ended = response(&core, &Method::POST, "/api/v1/logout", Sent::whole(logout));
    assert_eq!(read(&ended).0, StatusCode::OK);
    let expected = cookie::told(SessionChange::Ends).expect("told");
    assert_eq!(ended.headers()[SET_COOKIE], expected);
    let scope = SessionRequest::Logout(LogoutScope::ThisSession);
    let expected = [
        in_session(SessionRequest::State, "GET", "/api/v1/session", ""),
        in_session(scope, "POST", "/api/v1/logout", logout),
    ];
    assert_eq!(fake.asked(), expected);
}

/// Story 7.7, AC4: a request that says no device signed it is refused on each route of a session, before the Core is
/// asked and before its body is waited for.
#[test]
fn a_request_that_is_not_signed_is_refused_before_the_core_is_asked() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    let (origin, cookie) = (format!("https://{HOST}"), session_cookie());
    let mut refused = 0;
    for route in ROUTES.iter().filter(|route| route.needs_session) {
        for left_out in signed() {
            let mut headers = vec![
                (ORIGIN, origin.as_str()),
                (COOKIE, cookie.as_str()),
                (CONTENT_TYPE, "application/json"),
            ];
            headers.extend(signed().into_iter().filter(|one| *one != left_out));
            let never_sent = Sent {
                is_ended: false,
                ..Sent::none()
            };
            let (method, target) = (method_of(route), target(route));
            let answer = answer_with(&core, &method, &target, &headers, never_sent);
            let (status, body) = read(&answer);
            assert_eq!(status, StatusCode::FORBIDDEN, "{target}");
            assert_eq!(body["code"], "request.unsigned");
            refused += 1;
        }
    }
    assert!(refused > 0);
    assert!(fake.asked().is_empty(), "the Core was asked");
}

/// Without a cookie no route of a session asks the Core anything, nor waits for a body.
#[test]
fn who_is_not_logged_in_is_refused_before_the_core_is_asked() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    let origin = format!("https://{HOST}");
    let headers = [
        (ORIGIN, origin.as_str()),
        (CONTENT_TYPE, "application/json"),
    ];
    let mut of_session = 0;
    for route in ROUTES.iter().filter(|route| route.needs_session) {
        let never_sent = Sent {
            is_ended: false,
            ..Sent::none()
        };
        let answer = answer_with(
            &core,
            &method_of(route),
            &target(route),
            &headers,
            never_sent,
        );
        let (status, body) = read(&answer);
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "session.ended");
        of_session += 1;
    }
    assert!(of_session > 0);
    assert!(fake.asked().is_empty(), "the Core was asked");
}

/// What a page of another site makes a browser send reaches no route, whatever cookies go with it.
#[test]
fn a_request_of_another_site_reaches_no_route() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    let cookie = session_cookie();
    for route in at_the_address() {
        let headers = [
            (ORIGIN, "https://attacker.example"),
            (COOKIE, cookie.as_str()),
            (CONTENT_TYPE, "application/json"),
        ];
        let method = method_of(route);
        let answer = answer_with(
            &core,
            &method,
            &target(route),
            &headers,
            Sent::whole(&login()),
        );
        let (status, body) = read(&answer);
        assert_eq!(status, StatusCode::FORBIDDEN, "{}", route.path);
        assert_eq!(body["code"], "gateway.cross_site");
    }
    assert!(fake.asked().is_empty(), "the Core was asked");
}

/// AC4 of Story 7.6 (FR-10, D33): a step-up takes a passkey and nothing else. A code offered in its place, or beside
/// it, reaches no Core.
#[test]
fn a_totp_code_is_refused_as_the_factor_of_a_step_up() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    let path = "/api/v1/step-up";
    let assertion =
        &serde_json::from_str::<serde_json::Value>(&login()).expect("JSON")["body"]["assertion"];
    let call = |body: serde_json::Value| {
        json!({ "call_id": "5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a", "body": body }).to_string()
    };
    let passkey = json!({ "request_id": "AQID", "request_hash": "AQID", "assertion": assertion });
    let mut both = passkey.clone();
    both["totp"] = json!("123456");
    let code = json!({ "request_id": "AQID", "request_hash": "AQID", "totp": "123456" });
    for with_code in [code, both] {
        let answer = response(&core, &Method::POST, path, Sent::whole(&call(with_code)));
        let (status, body) = read(&answer);
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], "gateway.body_invalid");
    }
    assert!(fake.asked().is_empty(), "the Core was asked");
    // The passkey alone does.
    response(&core, &Method::POST, path, Sent::whole(&call(passkey)));
    assert_eq!(fake.asked().len(), 1);
}

/// A body is JSON, short, whole and in time, or nothing of it counts.
#[test]
fn a_body_that_is_not_as_it_must_be_is_refused_and_the_core_not_asked() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    let origin = format!("https://{HOST}");
    let send = |content_type: Option<&str>, body: Sent| {
        let mut headers = vec![(ORIGIN, origin.as_str())];
        headers.extend(content_type.map(|one| (CONTENT_TYPE, one)));
        let answer = answer_with(&core, &Method::POST, LOGIN, &headers, body);
        let (status, body) = read(&answer);
        (status, body["code"].as_str().unwrap_or_default().to_owned())
    };
    let refused = |status, code: &str| (status, code.to_owned());
    let json = Some("application/json");
    for other in [
        None,
        Some("text/plain"),
        Some("application/jsonx"),
        Some(""),
    ] {
        let expected = refused(StatusCode::UNSUPPORTED_MEDIA_TYPE, "gateway.body_not_json");
        assert_eq!(send(other, Sent::whole(&login())), expected, "{other:?}");
    }
    let too_large = refused(StatusCode::PAYLOAD_TOO_LARGE, "gateway.body_too_large");
    let declared = Sent {
        declared: BODY_LEN as u64 + 1,
        is_ended: false,
        ..Sent::none()
    };
    assert_eq!(send(json, declared), too_large);
    let undeclared = Sent {
        pieces: vec![Bytes::from(vec![b' '; BODY_LEN / 2 + 1]); 2],
        declared: 0,
        is_ended: false,
    };
    assert_eq!(send(json, undeclared), too_large);
    let slow = Sent {
        is_ended: false,
        ..Sent::whole("{")
    };
    let too_slow = refused(StatusCode::REQUEST_TIMEOUT, "gateway.body_too_slow");
    assert_eq!(send(json, slow), too_slow);
    let invalid = refused(StatusCode::BAD_REQUEST, "gateway.body_invalid");
    for wrong in ["{}", "", &login()[1..], &login().replace("token", "totp")] {
        assert_eq!(send(json, Sent::whole(wrong)), invalid, "{wrong}");
    }
    assert!(fake.asked().is_empty(), "the Core was asked");
    // In pieces, with the parameter some clients add, it is as good.
    let text = login();
    let (first, second) = text.split_at(40);
    let in_pieces = Sent {
        pieces: [second, first]
            .map(|piece| Bytes::copy_from_slice(piece.as_bytes()))
            .to_vec(),
        ..Sent::whole(&text)
    };
    let (status, _) = send(Some("Application/JSON; charset=utf-8"), in_pieces);
    assert_eq!(status, StatusCode::OK);
}

const OPEN_SETUP: &str = "/api/v1/setup/open";

/// A call with a setup code, by its form alone.
const SETUP_CODE: &str = "0000-0000-0000-0000-0000-0000-0000";

fn setup_code() -> String {
    json!({
        "call_id": "5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a",
        "body": { "code": SETUP_CODE },
    })
    .to_string()
}

/// The answer to a page of the instance that asks at `entrance`, whose browser has these cookies.
fn from_page(
    entrance: Entrance,
    core: &Core,
    method: &Method,
    path: &str,
    cookie: &str,
    body: Sent,
) -> Response<ClientJson> {
    let origin = format!("https://{HOST}");
    let headers = [
        (ORIGIN, origin.as_str()),
        (COOKIE, cookie),
        (CONTENT_TYPE, "application/json"),
    ];
    answer_at(entrance, core, method, path, &headers, body)
}

/// Story 8.2, AC3: the setup is on its own listener alone. Every other one answers as for a path that is none.
#[test]
fn the_setup_is_on_the_setup_listener_alone() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    let mut called = 0;
    for route in ROUTES.iter().filter(|route| route.of_setup) {
        for kind in Kind::ALL.into_iter().filter(|kind| *kind != Kind::Setup) {
            let body = Sent::whole(&setup_code());
            let answer = from_page(at(kind, 1), &core, &method_of(route), route.path, "", body);
            let (status, body) = read(&answer);
            assert_eq!(status, StatusCode::NOT_FOUND, "{kind:?} {}", route.path);
            assert_eq!(body["code"], "gateway.not_found");
            called += 1;
        }
    }
    assert!(called > 0);
    assert!(fake.asked().is_empty(), "the Core was asked");
}

/// Story 8.2: the session of the setup goes to the browser in a cookie of its own and comes back from that one alone.
#[test]
fn the_setup_has_a_cookie_of_its_own() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    let entrance = at(Kind::Setup, 1);
    let code = Sent::whole(&setup_code());
    let opened = from_page(entrance, &core, &Method::POST, OPEN_SETUP, "", code);
    assert_eq!(
        read(&opened),
        (StatusCode::OK, json!({ "kind": "name_needed" }))
    );
    let told = opened.headers()[SET_COOKIE].to_str().expect("text");
    let own = told.split(';').next().expect("a pair").to_owned();
    assert!(own.starts_with("__Host-vilicus-setup="), "{own}");

    let of_member = session_cookie();
    for (cookie, shown) in [("", None), (&*of_member, None), (&*own, Some(secret()))] {
        let path = "/api/v1/setup";
        let state = from_page(entrance, &core, &Method::GET, path, cookie, Sent::none());
        assert_eq!(state.status(), StatusCode::OK);
        assert_eq!(fake.asked().last(), Some(&GatewayRequest::Setup(shown)));
    }
    // And it is no session of a member.
    let path = "/api/v1/session";
    let refused = from_page(entrance, &core, &Method::GET, path, &own, Sent::none());
    assert_eq!(read(&refused).1["code"], "session.ended");
}

/// Story 8.2, AC5: past so many tries, an address is refused without the Core, and no other address is.
#[test]
fn the_tries_of_an_address_are_limited() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    let send = |client, path: &str, body: &str| {
        let (entrance, body) = (at(Kind::Setup, client), Sent::whole(body));
        from_page(entrance, &core, &Method::POST, path, "", body).status()
    };
    // What is no call, and what is no code, costs nothing, and the Core does not hear of it.
    let mistyped = setup_code().replace(SETUP_CODE, "0000");
    for body in ["{}", "", &mistyped] {
        for _ in 0..100 {
            assert_eq!(send(1, OPEN_SETUP, body), StatusCode::BAD_REQUEST, "{body}");
        }
    }
    assert!(fake.asked().is_empty());
    let mut taken = 0;
    while send(1, OPEN_SETUP, &setup_code()) == StatusCode::OK {
        taken += 1;
        assert!(taken < 100, "there is no limit");
    }
    let refused = send(1, OPEN_SETUP, &setup_code());
    assert_eq!(refused, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(fake.asked().len(), taken);
    let code = SetupCode {
        code: SETUP_CODE.to_owned(),
    };
    assert_eq!(fake.asked()[0], GatewayRequest::OpenSetup(code));
    assert_eq!(send(1, LOGIN, &login()), StatusCode::OK);
    assert_eq!(send(2, OPEN_SETUP, &setup_code()), StatusCode::OK);
}

const OPEN_RECOVERY: &str = "/api/v1/admin/recovery/open";
const OPEN_HOST_ENROLLMENT: &str = "/api/v1/enrollment/host/open";
const OPEN_REENROLLMENT: &str = "/api/v1/reenrollment/open";

/// An admin recovery code, by its form alone: 7 groups of 5 characters.
const RECOVERY_CODE: &str = "A0000-11111-22222-33333-44444-55555-66666";

/// Story 8.5; Story 9.2: the routes by a token are wherever the instance is served, whether one waits or not, and not
/// where it is set up, which has no administrator.
#[test]
fn a_token_is_taken_everywhere_but_at_the_setup() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    let mut called = 0;
    for route in ROUTES.iter().filter(|route| route.by_token) {
        for kind in Kind::ALL {
            let entrance = at(kind, 1);
            // Its form is refused before anything else is looked at.
            let body = Sent::whole("{}");
            let answer = from_page(entrance, &core, &method_of(route), route.path, "", body);
            let is_there = answer.status() != StatusCode::NOT_FOUND;
            assert_eq!(is_there, !entrance.has_setup, "{kind:?} {}", route.path);
            called += 1;
        }
    }
    assert!(called > 0);
    assert!(fake.asked().is_empty(), "the Core was asked");
}

/// Story 8.5, AC3: the admin recovery code is taken nowhere. The routes that take a token refuse it by its form, before
/// the Core hears of it, and it is no try.
#[test]
fn the_admin_recovery_code_goes_no_further_than_the_gateway() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    let body = setup_code().replace(SETUP_CODE, RECOVERY_CODE);
    for index in 0..100 {
        let sent = Sent::whole(&body);
        let entrance = at(Kind::Https, 1);
        let path = [OPEN_RECOVERY, OPEN_HOST_ENROLLMENT, OPEN_REENROLLMENT][index % 3];
        let answer = from_page(entrance, &core, &Method::POST, path, "", sent);
        let (status, told) = read(&answer);
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(told["code"], "setup.code_mistyped");
        assert!(!told.to_string().contains(RECOVERY_CODE));
    }
    assert!(fake.asked().is_empty(), "the Core was asked");
}

/// Story 8.5, AC5; Story 9.2, AC2: the tries of an address have a limit, which is not that of the setup, and which a
/// browser that brought its token does not meet, whoever else tries from there.
#[test]
fn the_tries_of_a_token_are_limited() {
    let next = json!({ "kind": "passkey_next" });
    let challenge = "/api/v1/admin/recovery/challenge";
    let begun = GatewayRequest::BeginRecovery(secret());
    tries_are_limited((OPEN_RECOVERY, next), (challenge, begun));
    let next = json!({ "member": { "name": "Ella", "language": "fr" } });
    let challenge = "/api/v1/enrollment/host/challenge";
    let begun = GatewayRequest::BeginHostEnrollment(secret());
    tries_are_limited((OPEN_HOST_ENROLLMENT, next), (challenge, begun));
    let next = sample::reenrollment(ReenrollmentStep::Passphrase);
    let next = serde_json::from_str(to_json(&next).as_str()).expect("JSON");
    let challenge = "/api/v1/reenrollment/challenge";
    let begun = GatewayRequest::BeginReenrollmentPasskey(secret());
    tries_are_limited((OPEN_REENROLLMENT, next), (challenge, begun));
}

const OPEN_PAIRING: &str = "/api/v1/pairing/open";

/// Story 9.7: a pairing code is no session. What is none of its form costs no try, and neither does it reach the Core: it
/// may be a passphrase. Past so many tries the address is refused, for the tokens too, and its page still learns what
/// became of its browser.
#[test]
fn the_tries_of_a_pairing_code_are_limited() {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    let send = |client, path: &str, body: &str| {
        let (entrance, body) = (at(Kind::Https, client), Sent::whole(body));
        from_page(entrance, &core, &Method::POST, path, "", body)
    };
    let with = |code: &str| {
        json!({ "call_id": "5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a", "body": {
            "code": code, "device_key": "BAQE", "device_proof": "AAAA",
        }})
        .to_string()
    };
    for _ in 0..100 {
        let refused = send(1, OPEN_PAIRING, &with("seven owls count quiet rivers"));
        let (status, told) = read(&refused);
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(told["code"], "pairing.code_mistyped");
    }
    assert!(fake.asked().is_empty(), "the Core was asked");
    let code = with("012-3456");
    let opened = send(1, OPEN_PAIRING, &code);
    assert_eq!(opened.status(), StatusCode::OK);
    assert!(!opened.headers().contains_key(SET_COOKIE));
    let mut taken = 1;
    while send(1, OPEN_PAIRING, &code).status() == StatusCode::OK {
        taken += 1;
        assert!(taken < 100, "there is no limit");
    }
    for (path, body) in [(OPEN_PAIRING, &code), (OPEN_RECOVERY, &setup_code())] {
        let refused = send(1, path, body);
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    }
    assert_eq!(fake.asked().len(), taken);
    assert_eq!(send(2, OPEN_PAIRING, &code).status(), StatusCode::OK);

    let device = read(&opened).1["device"]
        .as_str()
        .expect("an id")
        .to_owned();
    let path = format!("/api/v1/pairing/{device}");
    let entrance = at(Kind::Https, 1);
    let asked = from_page(entrance, &core, &Method::GET, &path, "", Sent::none());
    assert_eq!(read(&asked), (StatusCode::OK, json!({ "kind": "waiting" })));
    let is_asked = |asked: &GatewayRequest| matches!(asked, GatewayRequest::Pairing(_));
    assert!(fake.asked().last().is_some_and(is_asked));
}

/// A token is brought at `open`, which answers `next`, and what comes of it is asked for at `challenge`.
fn tries_are_limited(
    (open, next): (&str, serde_json::Value),
    (challenge, begins): (&str, GatewayRequest),
) {
    let fake = FakeCore::new(NOT_SET_UP);
    let core = core(fake.socket.clone());
    let send = |client, path: &str, cookie: &str, body: &str| {
        let (entrance, body) = (at(Kind::Https, client), Sent::whole(body));
        from_page(entrance, &core, &Method::POST, path, cookie, body)
    };
    let opened = send(1, open, "", &setup_code());
    assert_eq!(read(&opened), (StatusCode::OK, next));
    let told = opened.headers()[SET_COOKIE].to_str().expect("text");
    let own = told.split(';').next().expect("a pair").to_owned();
    assert!(own.starts_with("__Host-vilicus-setup="), "{own}");
    let mut taken = 1;
    while send(1, open, "", &setup_code()).status() == StatusCode::OK {
        taken += 1;
        assert!(taken < 100, "there is no limit");
    }
    // The other token has the same tries: whoever is refused one does not go on with the other.
    for path in [OPEN_RECOVERY, OPEN_HOST_ENROLLMENT, OPEN_REENROLLMENT] {
        let refused = send(1, path, "", &setup_code());
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    }
    assert_eq!(fake.asked().len(), taken);
    let elsewhere = send(2, open, "", &setup_code());
    assert_eq!(elsewhere.status(), StatusCode::OK);
    assert!(core.setup_tries.take([10, 0, 0, 1].into(), Instant::now()));

    let entrance = at(Kind::Https, 1);
    let begun = from_page(
        entrance,
        &core,
        &Method::POST,
        challenge,
        &own,
        Sent::none(),
    );
    assert_eq!(begun.status(), StatusCode::OK);
    let asked = fake.asked();
    assert_eq!(asked.last(), Some(&begins));
    // Without what the browser holds the Core is not asked.
    let begun = from_page(entrance, &core, &Method::POST, challenge, "", Sent::none());
    assert_eq!(read(&begun).1["code"], "setup.session_ended");
    assert_eq!(fake.asked().len(), asked.len());
}
