//! Story 7.5, AC1 and AC7: what the origin of external content says, whatever is asked and whatever is in it.

use std::collections::BTreeMap;

use hyper::header::COOKIE;
use hyper::{Method, Request, StatusCode};
use tokio::runtime::Builder;
use vilicus_proto::gateway::{CONTENT_TICKET_LEN, ExternalContent, TicketedContent};
use vilicus_types::{ClientFacingError, InstanceName};

use super::*;
use crate::listener::Kind;
use crate::test_support::{
    Answer, FakeCore, NOT_SET_UP, SOON, member, scratch, secret, session_cookie,
};

const NAME: &str = "vilicus.example.org";
const HOST: &str = "vilicus.example.org:8443";
const RECORD: &str =
    "/external-content/017f22e2-79b0-7cc3-98c4-dc0c0c07398f/BQUFBQUFBQUFBQUFBQUFBQ";

/// The ticket of [`RECORD`].
const TICKET: ContentTicket = ContentTicket::from_bytes([5; CONTENT_TICKET_LEN]);

/// The address of the record whose id ends with `last`, with that ticket.
fn ending(last: &str) -> String {
    RECORD.replace("98f/", &format!("98{last}/"))
}

fn of(html: &str) -> Answer {
    Ok(GatewayReply::ExternalContent(ExternalContent {
        member: member(),
        html: html.to_owned(),
        is_cut: false,
    }))
}

fn asked(core: &FakeCore, host: Option<&str>, method: &Method, target: &str) -> Response<Document> {
    asked_with(core, host, method, target, &session_cookie(), false)
}

fn asked_with(
    core: &FakeCore,
    host: Option<&str>,
    method: &Method,
    target: &str,
    cookie: &str,
    has_body: bool,
) -> Response<Document> {
    let naming = Naming::Named(InstanceName::new(NAME).expect("a name"));
    asked_of(core, &naming, host, method, target, cookie, has_body)
}

fn asked_of(
    core: &FakeCore,
    naming: &Naming,
    host: Option<&str>,
    method: &Method,
    target: &str,
    cookie: &str,
    has_body: bool,
) -> Response<Document> {
    let request = Request::builder().method(method).uri(target);
    let request = request.header(COOKIE, cookie).body(());
    let (head, ()) = request.expect("a request").into_parts();
    let host = host.map(|host| host.parse().expect("a host"));
    let entrance = Entrance {
        kind: Kind::Content,
        address: [10, 0, 0, 10].into(),
        peer: [10, 0, 0, 1].into(),
        has_frame: false,
        has_setup: false,
        is_proxy_silent: false,
    };
    let runtime = Builder::new_current_thread().enable_all().build();
    runtime.expect("runtime").block_on(async {
        let core = Core::at(core.socket.clone(), SOON);
        answer(
            &core,
            None,
            naming,
            entrance,
            host.as_ref(),
            &head,
            has_body,
        )
        .await
    })
}

fn headers_of(response: &Response<Document>) -> BTreeMap<String, String> {
    let headers = response.headers();
    let all: BTreeMap<String, String> = headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_str().expect("text").to_owned()))
        .collect();
    assert_eq!(all.len(), headers.len(), "one is given twice: {headers:?}");
    all
}

fn text(response: Response<Document>) -> String {
    String::from_utf8(response.into_body().into_bytes().to_vec()).expect("text")
}

/// The directives of a policy, by their names.
fn directives(policy: &str) -> BTreeMap<&str, &str> {
    let parts = policy
        .split("; ")
        .map(|one| one.split_once(' ').unwrap_or((one, "")));
    let all: BTreeMap<&str, &str> = parts.clone().collect();
    assert_eq!(all.len(), parts.count(), "one is given twice: {policy}");
    all
}

/// The headers written out by hand: the policy allows nothing, only the client on the same name may frame the
/// document, and nothing else is said.
#[test]
fn the_headers_are_these_and_no_other() {
    let core = FakeCore::answering(|_| Some(of("<p>a</p>")));
    let response = asked(&core, Some(HOST), &Method::GET, RECORD);
    assert_eq!(response.status(), StatusCode::OK);
    let mut headers = headers_of(&response);
    let policy = headers.remove("content-security-policy").expect("a policy");
    assert_eq!(
        headers,
        BTreeMap::from(
            [
                ("cache-control", "no-store"),
                ("content-type", "text/html; charset=utf-8"),
                ("cross-origin-resource-policy", "same-origin"),
                ("referrer-policy", "no-referrer"),
                ("x-content-type-options", "nosniff"),
                ("x-dns-prefetch-control", "off"),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
        )
    );
    let mut directives = directives(&policy);
    assert_eq!(directives.remove("sandbox"), Some(""));
    assert_eq!(
        directives.remove("frame-ancestors"),
        Some("https://vilicus.example.org")
    );
    for (name, value) in &directives {
        assert_eq!(*value, "'none'", "{name}");
    }
    // Each directive that fetches in CSP Level 3, and the two that are no part of `default-src`.
    for name in [
        "child-src",
        "connect-src",
        "default-src",
        "font-src",
        "frame-src",
        "img-src",
        "manifest-src",
        "media-src",
        "object-src",
        "script-src",
        "script-src-attr",
        "script-src-elem",
        "style-src",
        "style-src-attr",
        "style-src-elem",
        "worker-src",
        "base-uri",
        "form-action",
    ] {
        assert!(directives.contains_key(name), "{name}");
    }
}

/// AC7: whatever the content holds and whatever is asked, the head has the same headers, so no cookie and nothing of
/// the request, of the record or of the Core.
#[test]
fn no_content_and_no_refusal_adds_a_header() {
    let hostile = "<meta http-equiv=\"set-cookie\" content=\"a=b\">\r\nSet-Cookie: a=b\r\n\r\n";
    let core = FakeCore::answering(move |request| {
        Some(match request {
            GatewayRequest::FramedContent { id, .. } if id.to_string().ends_with('f') => {
                of(hostile)
            }
            GatewayRequest::FramedContent { id, .. } if id.to_string().ends_with('0') => {
                Ok(GatewayReply::Listeners(NOT_SET_UP))
            }
            _ => Err(ApiError::NotFound.to_client_error()),
        })
    });
    let good = asked(&core, Some(HOST), &Method::GET, RECORD);
    let expected = headers_of(&good);
    assert!(!expected.contains_key("set-cookie"));
    assert!(!text(good).contains("<meta http"));
    let (missing, wrong) = (ending("e"), ending("0"));
    let (record, _) = RECORD.rsplit_once('/').expect("a ticket");
    for (method, target, status) in [
        (Method::HEAD, RECORD, StatusCode::OK),
        (Method::GET, missing.as_str(), StatusCode::NOT_FOUND),
        (Method::GET, wrong.as_str(), StatusCode::BAD_GATEWAY),
        (Method::GET, "/", StatusCode::NOT_FOUND),
        (Method::GET, "/external-content", StatusCode::NOT_FOUND),
        (Method::GET, "/external-content/", StatusCode::NOT_FOUND),
        (Method::GET, "/external-content/../x", StatusCode::NOT_FOUND),
        (Method::GET, &RECORD.to_uppercase(), StatusCode::NOT_FOUND),
        (Method::GET, &format!("{RECORD}/"), StatusCode::NOT_FOUND),
        // Without a ticket, or with what is none.
        (Method::GET, record, StatusCode::NOT_FOUND),
        (Method::GET, &format!("{record}/"), StatusCode::NOT_FOUND),
        (Method::GET, &format!("{RECORD}A"), StatusCode::NOT_FOUND),
        (
            Method::GET,
            &RECORD[..RECORD.len() - 1],
            StatusCode::NOT_FOUND,
        ),
        (
            Method::GET,
            &format!("{RECORD}?a=b"),
            StatusCode::BAD_REQUEST,
        ),
        (Method::POST, RECORD, StatusCode::METHOD_NOT_ALLOWED),
        (Method::OPTIONS, RECORD, StatusCode::METHOD_NOT_ALLOWED),
    ] {
        let response = asked(&core, Some(HOST), &method, target);
        assert_eq!(response.status(), status, "{method} {target}");
        let mut headers = headers_of(&response);
        let allow = headers.remove("allow");
        assert_eq!(
            allow.as_deref(),
            (status == StatusCode::METHOD_NOT_ALLOWED).then_some("GET, HEAD")
        );
        assert_eq!(headers, expected, "{method} {target}");
        if status != StatusCode::OK {
            assert!(text(response).ends_with("<body></body></html>\n"));
        }
    }
}

/// A phone makes links of numbers and addresses by itself, which nobody was told of.
#[test]
fn a_browser_is_asked_to_make_no_links_of_its_own() {
    let core = FakeCore::answering(|_| Some(of("+15550100")));
    let document = text(asked(&core, Some(HOST), &Method::GET, RECORD));
    let (head, body) = document.split_once("</head>").expect("a head");
    assert!(body.contains("+15550100"));
    let (_, content) = head
        .split_once("<meta name=\"format-detection\" content=\"")
        .expect("asked");
    let (content, _) = content.split_once('"').expect("ended");
    for what in ["telephone", "date", "address", "email"] {
        assert!(
            content.split(", ").any(|one| one == format!("{what}=no")),
            "{what}"
        );
    }
}

/// D182: an id is no proof of a right. Who shows no session is told so and nothing of the record, and the Core hears of it
/// only with the session, which it decides by.
#[test]
fn content_is_asked_for_in_a_session_alone() {
    let core = FakeCore::answering(|_| Some(of("a")));
    let own = session_cookie();
    for cookie in ["", "a=b", &own[..own.len() - 1], &format!("{own}; {own}")] {
        let response = asked_with(&core, Some(HOST), &Method::GET, RECORD, cookie, false);
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{cookie}");
    }
    let with_body = asked_with(&core, Some(HOST), &Method::GET, RECORD, &own, true);
    assert_eq!(with_body.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(core.asked().is_empty());
    let response = asked(&core, Some(HOST), &Method::GET, RECORD);
    assert_eq!(response.status(), StatusCode::OK);
    let id = RECORD.split('/').nth(2).and_then(|id| Id::parse(id).ok());
    let id = id.expect("an id");
    let session = secret();
    assert_eq!(
        core.asked(),
        [GatewayRequest::FramedContent {
            session,
            id,
            ticket: TICKET
        }]
    );
}

/// The largest answers there can be: they fit in half of what the unit gives the process, all at once.
#[test]
fn large_answers_fit_in_the_memory_of_the_unit() {
    // Text that is longer as it is written, and links whose addresses are.
    let quotes = "\"".repeat(external::MAX_HTML_LEN);
    let link = format!("<a href=\"/{}\">\u{10ffff}</a>", "\u{e9}".repeat(500));
    let links = link.repeat(external::MAX_HTML_LEN / link.len());
    let mut largest = 0;
    for html in [quotes, links] {
        let given = TicketedContent {
            content: ExternalContent {
                member: member(),
                html,
                is_cut: false,
            },
            ticket: TICKET,
        };
        let document = Document::of(&external::read(&given.content.html)).into_bytes();
        let links = vilicus_proto::client::to_json(&external::links_of(&given, true));
        largest = largest.max(document.len()).max(links.as_str().len());
    }
    assert!(largest > external::MAX_HTML_LEN, "{largest}");
    let unit = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packaging/systemd/vilicus-gateway.service"
    );
    let unit = std::fs::read_to_string(unit).expect("readable");
    let max = unit.lines().find_map(|line| {
        let of_megabytes = line.strip_prefix("MemoryMax=")?.strip_suffix('M')?;
        of_megabytes.parse::<usize>().ok()
    });
    let max = max.expect("a limit") * 1024 * 1024;
    let together = largest * crate::client::LARGE_ANSWERS;
    assert!(together <= max / 2, "{together} bytes of {max}");
}

/// AC8: the origin is one name on one port. What reaches it by another is refused before the Core hears of it, and
/// may be framed by nobody.
#[test]
fn another_host_than_that_of_the_origin_is_refused() {
    let core = FakeCore::answering(|_| Some(of("a")));
    for host in [
        None,
        Some("vilicus.example.org"),
        Some("vilicus.example.org:443"),
        Some("vilicus.example.org:8080"),
        Some("192.0.2.10:8443"),
        Some("[2001:db8::1]:8443"),
        Some("*.example.org:8443"),
    ] {
        let response = asked(&core, host, &Method::GET, RECORD);
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{host:?}");
        let headers = headers_of(&response);
        let policy = directives(&headers["content-security-policy"]);
        assert_eq!(policy["frame-ancestors"], "'none'", "{host:?}");
    }
    assert!(core.asked().is_empty());
}

/// Story 7.6, AC10: a page of another site that has its own name lead here reads no content, whatever session its
/// browser shows, and the Core hears of none.
#[test]
fn content_is_served_under_the_name_of_the_instance_alone() {
    let core = FakeCore::answering(|_| Some(of("a")));
    let named = Naming::Named(InstanceName::new(NAME).expect("a name"));
    for (naming, host, status) in [
        (
            &named,
            "attacker.example:8443",
            StatusCode::MISDIRECTED_REQUEST,
        ),
        (&Naming::Unnamed, HOST, StatusCode::MISDIRECTED_REQUEST),
        (&Naming::Unread, HOST, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let cookie = session_cookie();
        let response = asked_of(
            &core,
            naming,
            Some(host),
            &Method::GET,
            RECORD,
            &cookie,
            false,
        );
        assert_eq!(response.status(), status, "{naming:?}");
        let headers = headers_of(&response);
        let policy = directives(&headers["content-security-policy"]);
        assert_eq!(policy["frame-ancestors"], "'none'", "{naming:?}");
        assert!(text(response).ends_with("<body></body></html>\n"));
    }
    assert!(core.asked().is_empty());
}

/// Without the Core there is no content, and a later try may do.
#[test]
fn content_without_the_core_is_refused() {
    let mut core = FakeCore::new(NOT_SET_UP);
    core.socket = scratch().join("none.sock");
    let response = asked(&core, Some(HOST), &Method::GET, RECORD);
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}
