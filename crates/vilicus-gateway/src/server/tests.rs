//! Story 7.1, AC4, AC5, AC6 and AC8, over real sockets: a Core that says what each test wants, and clients of
//! the loopback.

mod streams;

use std::cell::Cell;
use std::io::{Read, Write};
use std::net::TcpListener as StdListener;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Instant;

use tokio::runtime::{Builder, Runtime};
use vilicus_proto::client::{ApiError, CONTENT_PATH, ROUTES};
use vilicus_proto::gateway::{ContentTicket, ExternalContent, SessionRequest, TicketedContent};
use vilicus_proto::session::SessionSecret;
use vilicus_types::{ClientFacingError, Id, UtcMillis};

use super::*;
use crate::address::tests::ip;
use crate::client::{
    LARGE_ANSWERS, LARGE_ANSWERS_OF_ONE_MEMBER, LARGE_ANSWERS_OF_ONE_PEER, REQUESTS_AT_ONCE,
    REQUESTS_OF_CLIENTS, REQUESTS_OF_ONE_PEER,
};
use crate::pages;
use crate::test_support::{
    Certificate, FakeCore, Got, NOT_SET_UP, Offer, SOON, Says, answers, connect, exchange, get,
    get_of, loopback, member, one_loop_hangs, scratch, session_lines, session_lines_of, wait_until,
};

const INSTANCE: &str = "/api/v1/instance";

/// Limits that no test of something else meets, with a Core asked often.
const LIMITS: Limits = Limits {
    ask_again: Duration::from_millis(20),
    alive_again: Duration::from_millis(20),
    alive_soon: Duration::from_millis(20),
    ..Limits::GATEWAY
};

fn runtime() -> Runtime {
    Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime")
}

/// A Gateway at work, with a socket of each kind asked for, on the loopback.
struct Gateway {
    _runtime: Runtime,
    addresses: Vec<SocketAddr>,
    /// The sockets as systemd keeps them.
    _of_systemd: Vec<StdListener>,
}

impl Gateway {
    fn new(kinds: &[Kind], instance: Option<&Certificate>, core: PathBuf, limits: Limits) -> Self {
        let (runtime, sockets) = (runtime(), kinds.iter().map(|_| loopback()));
        let (sockets, addresses): (Vec<_>, Vec<_>) = sockets.unzip();
        let of_systemd = sockets.iter().map(|one| one.try_clone().expect("cloned"));
        let of_systemd = of_systemd.collect();
        let listeners = sockets.into_iter().zip(&addresses).zip(kinds);
        let listeners = listeners.map(|((socket, address), kind)| Listener {
            kind: *kind,
            address: *address,
            socket,
        });
        start(
            runtime.handle(),
            listeners.collect(),
            instance.map_or(Given::Nothing, Certificate::given),
            Core::at(core, SOON),
            limits,
        )
        .expect("started");
        Self {
            _runtime: runtime,
            addresses,
            _of_systemd: of_systemd,
        }
    }

    /// One that serves HTTPS alone, for a Core that is away.
    fn https(certificate: &Certificate, limits: Limits) -> Self {
        let nowhere = scratch().join("none.sock");
        Self::new(&[Kind::Https], Some(certificate), nowhere, limits)
    }

    fn tcp(&self) -> TcpStreamOfTest {
        let stream = std::net::TcpStream::connect(self.addresses[0]).expect("connected");
        stream.set_read_timeout(Some(SOON)).expect("a timeout");
        stream
    }
}

type TcpStreamOfTest = std::net::TcpStream;

fn fetch(address: SocketAddr, certificate: &Certificate) -> io::Result<Got> {
    get(
        &mut connect(address, certificate, Offer::default())?,
        INSTANCE,
    )
}

/// Whether the server ended `stream`: an end, or a reset.
fn is_ended(stream: &mut impl Read) -> bool {
    match stream.read(&mut [0; 64]) {
        Ok(count) => count == 0,
        Err(error) => !matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ),
    }
}

fn named(name: &str) -> Naming {
    Naming::Named(vilicus_types::InstanceName::new(name).expect("a name"))
}

fn with_temporary(certificate: &Certificate) -> ListenerState {
    ListenerState {
        bootstrap_complete: false,
        temporary: Some(certificate.temporary()),
        naming: Naming::Unnamed,
        chosen: None,
    }
}

/// AC5: from HTTPS to the Core and back.
#[test]
fn a_request_over_https_is_answered_by_the_core() {
    let certificate = Certificate::of_loopback();
    let core = FakeCore::new(NOT_SET_UP);
    let gateway = Gateway::new(
        &[Kind::Https],
        Some(&certificate),
        core.socket.clone(),
        LIMITS,
    );
    let got = fetch(gateway.addresses[0], &certificate).expect("answered");
    assert_eq!(got.status(), "200", "{}", got.head);
    assert_eq!(got.body, r#"{"bootstrap_complete":false}"#);
}

/// Story 7.3, AC1: each listener serves the client, and that of the setup alone lets it show no frame. The Core is
/// not asked for it, so it is there when the Core is not.
#[test]
fn every_listener_serves_the_client() {
    let (temporary, instance) = (Certificate::of_loopback(), Certificate::of_loopback());
    let core = FakeCore::new(ListenerState {
        naming: named("example.com"),
        ..with_temporary(&temporary)
    });
    let kinds = [Kind::Https, Kind::Overlay, Kind::Setup];
    let gateway = Gateway::new(&kinds, Some(&instance), core.socket.clone(), LIMITS);
    let [https, overlay, setup] = gateway.addresses[..] else {
        panic!("three listeners");
    };
    let proxy = Gateway::new(&[Kind::Proxy], None, scratch().join("none.sock"), LIMITS);
    wait_until("the certificate is served", || {
        connect(setup, &temporary, Offer::default()).is_ok()
    });
    let request = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
    let page = |address, certificate| {
        let mut stream = connect(address, certificate, Offer::default()).expect("connected");
        exchange(&mut stream, request).expect("answered")
    };
    let pages = [
        (page(https, &instance), true),
        (page(overlay, &instance), true),
        (page(setup, &temporary), false),
        (exchange(&mut proxy.tcp(), request).expect("answered"), true),
    ];
    for (page, has_frames) in pages {
        assert_eq!(page.status(), "200", "{}", page.head);
        assert!(page.body.starts_with("<!doctype html>"), "{}", page.body);
        assert!(
            page.head.contains("trusted-types lit-html"),
            "{}",
            page.head
        );
        let frames = "frame-src https://example.com:8443;";
        assert_eq!(page.head.contains(frames), has_frames, "{}", page.head);
        let len = format!("content-length: {}\r\n", page.body.len());
        assert!(page.head.contains(&len), "{}", page.head);
    }
    assert!(!core.asked().contains(&GatewayRequest::Instance));
}

/// The record that has external content in these tests.
const RECORD: &str = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f";

/// The ticket the Core of these tests gives for it.
const TICKET: &str = "BQUFBQUFBQUFBQUFBQUFBQ";

/// What the Core of these tests says it left something out of.
const LEFT_OUT: &str = "and more";

/// Whose session that is in these tests: of two that differ in the first bit alone, one member's.
fn member_of(session: &SessionSecret) -> Id {
    let member = session.as_bytes()[0] & 0x7f;
    Id::new_v7(UtcMillis::UNIX_EPOCH, [member; 10]).expect("an id")
}

/// A Core that has external content, and an answer to nothing else but whom to serve.
fn core_with_content(html: &str) -> FakeCore {
    let html = html.to_owned();
    let content = |member, html: &str| ExternalContent {
        member,
        html: html.to_owned(),
        is_cut: html.contains(LEFT_OUT),
    };
    FakeCore::answering(move |request| {
        Some(match request {
            GatewayRequest::Listeners { .. } => Ok(GatewayReply::Listeners(ListenerState {
                bootstrap_complete: true,
                naming: named("example.com"),
                ..NOT_SET_UP
            })),
            GatewayRequest::InSession {
                request: SessionRequest::ExternalContent(id),
                signed,
            } if id.to_string() == RECORD => Ok(GatewayReply::TicketedContent(TicketedContent {
                content: content(member_of(&signed.session), &html),
                ticket: ContentTicket::from_text(TICKET).expect("a ticket"),
            })),
            GatewayRequest::FramedContent { id, session, .. } if id.to_string() == RECORD => Ok(
                GatewayReply::ExternalContent(content(member_of(session), &html)),
            ),
            _ => Err(ApiError::NotFound.to_client_error()),
        })
    })
}

/// Story 7.5: external content is there on each of its listeners, with the same bytes, and on no other; and nothing
/// of the client and of the API is there. The setup listener has none of it.
#[test]
fn external_content_and_the_client_share_no_listener() {
    let certificate = Certificate::of_loopback();
    let core = core_with_content("<p>hello<script>alert(1)</script></p>");
    let content = format!("{CONTENT_PATH}/{RECORD}/{TICKET}");
    let mut paths: Vec<String> = ROUTES
        .iter()
        .map(|route| match route.takes_id {
            true => format!("{}/{RECORD}", route.path),
            false => route.path.to_owned(),
        })
        .collect();
    paths.extend(["/", "/index.html", "/favicon.ico"].map(str::to_owned));
    let served = pages::ASSETS.iter().map(|asset| asset.path.to_owned());
    paths.extend(served);
    let mut heads = Vec::new();
    let session = session_lines();
    for kind in Kind::ALL {
        if kind == Kind::Setup {
            continue;
        }
        let instance = (!kind.is_of_proxy()).then_some(&certificate);
        let gateway = Gateway::new(&[kind], instance, core.socket.clone(), LIMITS);
        let ask = |host: &str, path: &str| {
            let request = format!(
                "GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: text/html\r\n{session}\r\nConnection: close\r\n\r\n"
            );
            if kind.is_of_proxy() {
                exchange(&mut gateway.tcp(), &request).expect("answered")
            } else {
                let mut stream = connect(gateway.addresses[0], &certificate, Offer::default())
                    .expect("connected");
                exchange(&mut stream, &request).expect("answered")
            }
        };
        if kind.is_of_content() {
            let got = ask("example.com:8443", &content);
            assert_eq!(got.status(), "200", "{kind:?}");
            assert!(
                got.body.contains("<body><p>hello</p></body>"),
                "{}",
                got.body
            );
            let head = got.head.lines().filter(|line| !line.starts_with("date"));
            heads.push(head.map(str::to_owned).collect::<Vec<_>>());
            for path in &paths {
                let got = ask("example.com:8443", path);
                assert_eq!(got.status(), "404", "{kind:?} {path}");
                assert!(got.body.ends_with("<body></body></html>\n"), "{path}");
            }
            // The name without the port is the client's.
            assert_eq!(ask("example.com", &content).status(), "400", "{kind:?}");
        } else {
            let got = ask("example.com", &content);
            assert_eq!(got.status(), "404", "{kind:?}");
            assert!(!got.body.contains("hello"), "{}", got.body);
            // Nor by the name of the other origin.
            for path in paths.iter().chain([&content]) {
                let got = ask("example.com:8443", path);
                assert_eq!(got.status(), "400", "{kind:?} {path}");
            }
        }
    }
    assert_eq!(heads.len(), 3);
    // D180, point 7: the rule is of the name, and this port has the same certificate.
    let https_alone = "strict-transport-security: max-age=31536000";
    let is_held = heads[0].iter().filter(|line| *line == https_alone);
    assert_eq!(is_held.count(), 1, "{heads:?}");
    assert!(heads.iter().all(|head| *head == heads[0]), "{heads:?}");
}

/// AC3: the client is told where the links lead, which the content itself does not say.
#[test]
fn the_links_of_external_content_are_told_to_the_client() {
    let core = core_with_content(r#"<a href="https://example.org/a">here</a>"#);
    let gateway = Gateway::new(&[Kind::Proxy], None, core.socket.clone(), LIMITS);
    let route = ROUTES.iter().find(|route| route.name == "externalLinks");
    let path = route.expect("a route").path;
    let got = get_of(
        "example.com",
        &mut gateway.tcp(),
        &format!("{path}/{RECORD}"),
    )
    .expect("answered");
    assert_eq!(got.status(), "200");
    assert_eq!(
        got.body,
        concat!(
            r#"{"links":[{"shown":"here","address":"https://example.org/a"}],"#,
            r#""is_whole":true,"has_all_links":true}"#
        )
    );
    let without =
        format!("GET {path}/{RECORD} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n");
    let without = exchange(&mut gateway.tcp(), &without).expect("answered");
    assert_eq!(without.status(), "403", "{}", without.body);
    let other = RECORD.replace('0', "1");
    for (id, status) in [(other.as_str(), "404"), ("x", "404"), ("", "404")] {
        let got =
            get_of("example.com", &mut gateway.tcp(), &format!("{path}/{id}")).expect("answered");
        assert_eq!(got.status(), status, "{id}");
        assert!(got.body.contains("gateway.not_found"), "{}", got.body);
    }
}

/// What the Core left out is told as what the reader leaves out.
#[test]
fn what_the_core_left_out_is_told() {
    let links = "<a href=\"/a\">b</a>".repeat(501);
    for (html, is_whole, has_all_links) in [
        ("a", true, true),
        (LEFT_OUT, false, true),
        (links.as_str(), true, false),
    ] {
        let core = core_with_content(html);
        let gateway = Gateway::new(&[Kind::Proxy], None, core.socket.clone(), LIMITS);
        let got = get_of("example.com", &mut gateway.tcp(), &links_path()).expect("answered");
        let told = format!("\"is_whole\":{is_whole},\"has_all_links\":{has_all_links}");
        assert!(got.body.contains(&told), "{told}: {}", got.body);
    }
}

/// A client shows no frame where nothing of ours would fill it, and learns of it from its own origin: the listener
/// that counts is the one beside that it came by.
#[test]
fn a_client_is_told_whether_the_content_is_served_beside_it() {
    let certificate = Certificate::of_loopback();
    let core = core_with_content("a");
    for (kinds, has_frame) in [
        (&[Kind::Https][..], false),
        (&[Kind::Https, Kind::Content], true),
        (
            &[Kind::Https, Kind::OverlayContent, Kind::ProxyContent],
            false,
        ),
        (&[Kind::Overlay, Kind::Content], false),
        (&[Kind::Overlay, Kind::OverlayContent], true),
        (&[Kind::Proxy, Kind::Content], false),
        (&[Kind::Proxy, Kind::ProxyContent], true),
    ] {
        let gateway = Gateway::new(kinds, Some(&certificate), core.socket.clone(), LIMITS);
        let got = if kinds[0].is_of_proxy() {
            get_of("example.com", &mut gateway.tcp(), &links_path())
        } else {
            let stream = connect(gateway.addresses[0], &certificate, Offer::default());
            get_of(
                "example.com",
                &mut stream.expect("connected"),
                &links_path(),
            )
        };
        let got = got.expect("answered");
        let told = format!("\"frame_ticket\":\"{TICKET}\"");
        assert_eq!(
            got.body.contains(&told),
            has_frame,
            "{kinds:?}: {}",
            got.body
        );
        assert_eq!(got.body.contains("frame_ticket"), has_frame, "{}", got.body);
    }
    for kind in Kind::ALL {
        let of_content = kind.of_content();
        assert!(of_content.is_none_or(Kind::is_of_content), "{kind:?}");
        let has_client = !kind.is_of_content() && kind != Kind::Setup;
        assert_eq!(of_content.is_some(), has_client, "{kind:?}");
    }
}

/// The path of the links of that record.
fn links_path() -> String {
    let route = ROUTES.iter().find(|route| route.name == "externalLinks");
    format!("{}/{RECORD}", route.expect("a route").path)
}

/// The answers made of external content that wait for their clients have so many places and no more, whoever has them:
/// one member, one address or all. Other answers need none, and neither does a refusal of the Core.
#[test]
fn large_answers_have_so_many_places() {
    // In either form more than the kernel holds for a client that does not read.
    let link = format!("<a href=\"https://example.com/{}\">x</a>", "a".repeat(4000));
    let html = "\"".repeat(80_000) + &link.repeat(100);
    let fake = core_with_content(Box::leak(html.into_boxed_str()));
    let content = format!("{CONTENT_PATH}/{RECORD}/{TICKET}");
    let runtime = runtime();
    let (_tell, known) = watch::channel(Known {
        naming: Some(named("example.com")),
        ..Known::default()
    });
    // Each request of a member is in another session than the last (`member_of`).
    let turn = Cell::new(0);
    let session_of = |member: usize| {
        turn.set(turn.get() ^ 0x80);
        let secret =
            SessionSecret::from_bytes([u8::try_from(member).expect("few") | turn.get(); 16]);
        session_lines_of(&secret)
    };
    // Each way to external content, for one member, for one address and, behind a proxy, for all.
    for (kind, host, path) in [
        (Kind::ProxyContent, "example.com:8443", content),
        (Kind::Proxy, "example.com", links_path()),
    ] {
        let peer = Some(ip("10.0.0.1"));
        for (from, places, of_member) in [
            (None, LARGE_ANSWERS_OF_ONE_MEMBER, usize::MAX),
            (peer, LARGE_ANSWERS_OF_ONE_MEMBER, usize::MAX),
            (peer, LARGE_ANSWERS_OF_ONE_PEER, LARGE_ANSWERS_OF_ONE_MEMBER),
            (None, LARGE_ANSWERS, LARGE_ANSWERS_OF_ONE_MEMBER),
        ] {
            let core = Arc::new(Core::at(fake.socket.clone(), SOON));
            let ask = |path: &str, member: usize| {
                let session = session_of(member);
                let (mut ours, theirs) = UnixStream::pair().expect("a pair");
                theirs.set_nonblocking(true).expect("set");
                let (core, known) = (Arc::clone(&core), known.clone());
                let entrance = Entrance {
                    kind,
                    address: ip("10.0.0.10"),
                    peer: [10, 0, 0, 1].into(),
                    has_frame: true,
                    has_setup: false,
                    is_proxy_silent: false,
                };
                runtime.spawn(async move {
                    let theirs = tokio::net::UnixStream::from_std(theirs).expect("a stream");
                    let never = std::future::pending();
                    http::serve(entrance, known, theirs, from, core, LIMITS.http, never).await;
                });
                let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{session}\r\n\r\n");
                ours.write_all(request.as_bytes()).expect("sent");
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    ours.read_exact(&mut byte).expect("answered");
                    head.push(byte[0]);
                }
                (ours, String::from_utf8(head).expect("text"))
            };
            let mut open: Vec<_> = (0..places)
                .map(|asked| ask(&path, asked / of_member))
                .collect();
            // The first member has all of its places where it is alone, and one with none is refused otherwise.
            let next = if of_member == usize::MAX { 0 } else { places };
            let status = |path: &str| ask(path, next).1[9..12].to_owned();
            assert!(
                open.iter()
                    .all(|(_, head)| head.starts_with("HTTP/1.1 200 "))
            );
            assert_eq!(status(&path), "503", "{kind:?} {from:?}");
            assert_ne!(status("/"), "503", "{kind:?} {from:?}");
            // The Core judges first: what it refuses, as for a session that is none, needs no place.
            let unknown = path.replace(RECORD, "017f22e2-79b0-7cc3-98c4-dc0c0c073990");
            assert_eq!(status(&unknown), "404", "{kind:?} {from:?}");
            if next == 0 {
                let (_, of_another) = ask(&path, 1);
                assert_eq!(&of_another[9..12], "200", "{kind:?} {from:?}");
            }
            // One that is read whole gives its place back, though its connection stays.
            let (mut read, head) = open.pop().expect("one");
            let len = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "));
            let len: usize = len.and_then(|len| len.parse().ok()).expect("a length");
            read.read_exact(&mut vec![0; len]).expect("read");
            assert_eq!(status(&path), "200", "{kind:?} {from:?}");
        }
    }
}

/// The setup of an instance has no external content, and no name to have it under.
#[test]
fn a_setup_listener_has_no_external_content() {
    let temporary = Certificate::of_loopback();
    let state = with_temporary(&temporary);
    let core = FakeCore::answering(move |request| {
        Some(Ok(match request {
            GatewayRequest::Listeners { .. } => GatewayReply::Listeners(state.clone()),
            _ => GatewayReply::ExternalContent(ExternalContent {
                member: member(),
                html: "hello".to_owned(),
                is_cut: false,
            }),
        }))
    });
    let gateway = Gateway::new(&[Kind::Setup], None, core.socket.clone(), LIMITS);
    let address = gateway.addresses[0];
    wait_until("the certificate is served", || {
        connect(address, &temporary, Offer::default()).is_ok()
    });
    let mut stream = connect(address, &temporary, Offer::default()).expect("connected");
    let got = get(&mut stream, &format!("{CONTENT_PATH}/{RECORD}/{TICKET}")).expect("answered");
    assert_eq!(got.status(), "404");
}

/// D180, point 7: each kind of answer holds the browser to HTTPS, once, where the certificate is that of the
/// instance, and none does with the temporary one of the setup.
#[test]
fn https_is_asked_for_good_with_the_instance_certificate_alone() {
    let (temporary, instance) = (Certificate::of_loopback(), Certificate::of_loopback());
    let core = FakeCore::new(ListenerState {
        bootstrap_complete: true,
        naming: named("example.com"),
        ..with_temporary(&temporary)
    });
    let kinds = [Kind::Https, Kind::Overlay, Kind::Setup];
    let gateway = Gateway::new(&kinds, Some(&instance), core.socket.clone(), LIMITS);
    let [https, overlay, setup] = gateway.addresses[..] else {
        panic!("three listeners");
    };
    let proxy = Gateway::new(&[Kind::Proxy], None, core.socket.clone(), LIMITS);
    wait_until("the certificate is served", || {
        connect(setup, &temporary, Offer::default()).is_ok()
    });
    let own = "Host: example.com\r\n";
    let first = format!("GET / HTTP/1.1\r\n{own}Connection: close\r\n\r\n");
    let page = exchange(&mut proxy.tcp(), &first).expect("answered").body;
    let file = page.split('"').find(|part| part.starts_with("/assets/"));
    let file = file.expect("a file of the client");
    for (status, line, headers) in [
        ("200", "GET /", own),
        (
            "404",
            "GET /nothing",
            "Host: example.com\r\nAccept: text/html\r\n",
        ),
        ("200", &format!("GET {file}"), own),
        ("200", &format!("GET {INSTANCE}"), own),
        ("404", "GET /api/v1/nothing", own),
        ("405", "DELETE /", own),
        ("400", "GET /", ""),
        ("421", "GET /", "Host: other.example\r\n"),
    ] {
        let request = format!("{line} HTTP/1.1\r\n{headers}Connection: close\r\n\r\n");
        let over_tls = |address, certificate| {
            let mut stream = connect(address, certificate, Offer::default()).expect("connected");
            exchange(&mut stream, &request).expect("answered")
        };
        for (kind, got, expected) in [
            (Kind::Https, over_tls(https, &instance), 1),
            (Kind::Overlay, over_tls(overlay, &instance), 1),
            (Kind::Setup, over_tls(setup, &temporary), 0),
            (
                Kind::Proxy,
                exchange(&mut proxy.tcp(), &request).expect("answered"),
                1,
            ),
        ] {
            assert_eq!(got.status(), status, "{kind:?}, {line}: {}", got.head);
            let head = got.head.to_ascii_lowercase();
            let given = |what: &str| head.matches(what).count();
            assert_eq!(
                given("strict-transport-security"),
                expected,
                "{kind:?}, {line}: {head}"
            );
            let whole = "\r\nstrict-transport-security: max-age=31536000\r\n";
            assert_eq!(given(whole), expected, "{kind:?}, {line}: {head}");
        }
    }
}

/// A HEAD gets the head of the answer to a GET and no body (RFC 9110, 9.3.2), and what does not read is told what
/// does.
#[test]
fn a_page_is_there_for_a_head_and_refuses_what_does_not_read() {
    let proxy = Gateway::new(&[Kind::Proxy], None, scratch().join("none.sock"), LIMITS);
    let body = get(&mut proxy.tcp(), "/").expect("answered").body;
    let asked = |request: &str| {
        let mut stream = proxy.tcp();
        let head = format!("{request}Host: example.com\r\nConnection: close\r\n\r\n");
        stream.write_all(head.as_bytes()).expect("sent");
        let mut got = String::new();
        stream.read_to_string(&mut got).expect("answered");
        got.to_ascii_lowercase()
    };
    let head = asked("HEAD / HTTP/1.1\r\n");
    assert!(head.starts_with("http/1.1 200 "), "{head}");
    assert!(head.contains("content-type: text/html"), "{head}");
    let len = format!("content-length: {}\r\n", body.len());
    assert!(head.contains(&len), "{head}");
    assert!(head.ends_with("\r\n\r\n"), "{head}");
    let posted = asked("POST /?a=1 HTTP/1.1\r\nContent-Length: 0\r\n");
    assert!(posted.starts_with("http/1.1 405 "), "{posted}");
    assert!(posted.contains("\r\nallow: get, head\r\n"), "{posted}");
    let with_body = asked("GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n");
    assert!(with_body.contains("gateway.body_refused"), "{with_body}");
}

/// Several requests go one after the other over one connection.
#[test]
fn a_connection_serves_more_than_one_request() {
    let certificate = Certificate::of_loopback();
    let core = FakeCore::new(NOT_SET_UP);
    let gateway = Gateway::new(
        &[Kind::Https],
        Some(&certificate),
        core.socket.clone(),
        LIMITS,
    );
    let mut stream =
        connect(gateway.addresses[0], &certificate, Offer::default()).expect("connected");
    let one = format!("GET {INSTANCE} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    stream.write_all(one.as_bytes()).expect("written");
    let mut first = Vec::new();
    while !first.ends_with(b"}") {
        let mut byte = [0];
        stream.read_exact(&mut byte).expect("read");
        first.push(byte[0]);
    }
    assert_eq!(
        get(&mut stream, INSTANCE).expect("answered").status(),
        "200"
    );
}

/// AC4 and AC6: the setup listener has the temporary certificate of the Core, which was told where it
/// listens; 443 has none to serve and closes.
#[test]
fn a_new_instance_is_reached_with_the_temporary_certificate_alone() {
    let temporary = Certificate::of_loopback();
    let core = FakeCore::new(with_temporary(&temporary));
    let gateway = Gateway::new(
        &[Kind::Setup, Kind::Https],
        None,
        core.socket.clone(),
        LIMITS,
    );
    let [setup, https] = gateway.addresses[..] else {
        panic!("two listeners");
    };
    wait_until("the certificate is served", || {
        fetch(setup, &temporary).is_ok_and(|got| got.status() == "200")
    });
    assert!(fetch(https, &temporary).is_err());
    let asked = GatewayRequest::Listeners {
        setup: vec![ListenerAddress {
            address: setup.ip(),
            port: setup.port(),
        }],
        certificate: None,
    };
    assert!(core.asked().contains(&asked), "{:?}", core.asked());

    // The Core made another one.
    let next = Certificate::of_loopback();
    core.set(with_temporary(&next));
    wait_until("the next one is served", || fetch(setup, &next).is_ok());
    assert!(fetch(setup, &temporary).is_err());
}

/// AC6: with the instance certificate in place, the port of the setup refuses connections though systemd holds
/// its socket, those open are closed, and the Core is asked no more once the bootstrap completed.
#[test]
fn the_setup_listener_ends_with_the_instance_certificate() {
    let (temporary, instance) = (Certificate::of_loopback(), Certificate::of_loopback());
    let core = FakeCore::new(with_temporary(&temporary));
    let gateway = Gateway::new(
        &[Kind::Setup, Kind::Https],
        Some(&instance),
        core.socket.clone(),
        LIMITS,
    );
    let [setup, https] = gateway.addresses[..] else {
        panic!("two listeners");
    };
    wait_until("the certificate is served", || {
        fetch(setup, &temporary).is_ok()
    });
    let mut open = connect(setup, &temporary, Offer::default()).expect("connected");
    core.set(ListenerState {
        bootstrap_complete: true,
        temporary: None,
        naming: named("home.example.org"),
        chosen: None,
    });
    wait_until("the port refuses", || {
        std::net::TcpStream::connect(setup)
            .is_err_and(|error| error.kind() == io::ErrorKind::ConnectionRefused)
    });
    assert!(is_ended(&mut open));
    assert!(fetch(https, &instance).is_ok());

    std::thread::sleep(LIMITS.ask_again * 5);
    let asked = |core: &FakeCore| {
        let asked = core.asked();
        let is_question = |one: &&GatewayRequest| matches!(one, GatewayRequest::Listeners { .. });
        asked.iter().filter(is_question).count()
    };
    let before = asked(&core);
    std::thread::sleep(LIMITS.ask_again * 10);
    assert_eq!(asked(&core), before);
}

/// AC2: behind a reverse proxy, plain HTTP, and no certificate for anybody.
#[test]
fn the_listener_of_a_reverse_proxy_speaks_plain_http() {
    let instance = Certificate::of_loopback();
    let core = FakeCore::new(NOT_SET_UP);
    let gateway = Gateway::new(&[Kind::Proxy], Some(&instance), core.socket.clone(), LIMITS);
    let got = get(&mut gateway.tcp(), INSTANCE).expect("answered");
    assert_eq!(got.status(), "200");
    assert!(connect(gateway.addresses[0], &instance, Offer::default()).is_err());
}

/// Story 8.4, D190: until the instance has its administrator, whoever the proxy says is on the internet gets the page and
/// what it says, and nothing else. A proxy that says nothing of it is served, and the page tells the operator.
#[test]
fn nobody_from_the_internet_sets_the_instance_up_through_the_proxy() {
    let state = |bootstrap_complete, naming| ListenerState {
        bootstrap_complete,
        naming,
        ..NOT_SET_UP
    };
    let own = "home.example.org";
    let core = FakeCore::new(state(false, named(own)));
    let gateway = Gateway::new(&[Kind::Proxy], None, core.socket.clone(), LIMITS);
    let ask = |path: &str, forwarded: &str| {
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {own}\r\n{forwarded}Sec-Fetch-Site: same-origin\r\nConnection: close\r\n\r\n"
        );
        exchange(&mut gateway.tcp(), &request).expect("answered")
    };
    let setup = "/api/v1/setup";
    let outside = "X-Forwarded-For: 203.0.113.7\r\n";
    assert_eq!(ask("/", outside).status(), "200");
    for path in [INSTANCE, setup] {
        let got = ask(path, outside);
        assert_eq!(got.status(), "403", "{path}");
        assert!(got.body.contains("setup.from_outside"), "{}", got.body);
    }
    let asked = core.asked();
    let is_of_client = |one: &&GatewayRequest| !matches!(one, GatewayRequest::Listeners { .. });
    assert_eq!(asked.iter().find(is_of_client), None);
    let near = "X-Forwarded-For: 203.0.113.7, 192.168.1.7\r\n";
    assert_eq!(ask(setup, near).status(), "200");
    let silent = r#""is_proxy_silent":true"#;
    assert!(!ask(INSTANCE, near).body.contains(silent));
    assert!(ask(INSTANCE, "").body.contains(silent));
    assert_eq!(ask(setup, "").status(), "200");

    core.set(state(true, named(own)));
    wait_until("the setup is over", || {
        ask(INSTANCE, outside).status() == "200"
    });
    assert!(!ask(INSTANCE, "").body.contains(silent));

    // The header is that of a proxy: a client that comes by itself says nothing with it.
    let certificate = Certificate::of_loopback();
    let core = FakeCore::new(state(false, named(own)));
    let instance = Some(&certificate);
    let gateway = Gateway::new(&[Kind::Https], instance, core.socket.clone(), LIMITS);
    let request =
        format!("GET {INSTANCE} HTTP/1.1\r\nHost: {own}\r\n{outside}Connection: close\r\n\r\n");
    let mut stream = connect(gateway.addresses[0], &certificate, Offer::default()).expect("in");
    let got = exchange(&mut stream, &request).expect("answered");
    assert_eq!(got.status(), "200");
    assert!(!got.body.contains(silent));
}

/// D186: behind a reverse proxy the setup begins at the address as well, and its port refuses once the step ended.
#[test]
fn the_setup_listener_behind_a_reverse_proxy_ends_with_the_step() {
    let temporary = Certificate::of_loopback();
    let core = FakeCore::new(with_temporary(&temporary));
    let kinds = [Kind::Setup, Kind::Proxy];
    let gateway = Gateway::new(&kinds, None, core.socket.clone(), LIMITS);
    let setup = gateway.addresses[0];
    wait_until("the certificate is served", || {
        fetch(setup, &temporary).is_ok()
    });
    core.set(ListenerState {
        naming: named("home.example.org"),
        ..NOT_SET_UP
    });
    wait_until("the port refuses", || {
        std::net::TcpStream::connect(setup)
            .is_err_and(|error| error.kind() == io::ErrorKind::ConnectionRefused)
    });
}

/// What the Gateway said last that it has for a name.
fn reported(core: &FakeCore) -> Option<CertificateReport> {
    core.asked()
        .into_iter()
        .rev()
        .find_map(|request| match request {
            GatewayRequest::Listeners { certificate, .. } => Some(certificate),
            _ => None,
        })
        .flatten()
}

/// A Gateway whose Core has a name chosen and not checked, with the setup listener and one of `kind`.
fn with_a_chosen_name(
    kind: Kind,
    instance: Option<&Certificate>,
    temporary: &Certificate,
) -> (FakeCore, Gateway) {
    let core = FakeCore::new(ListenerState {
        chosen: vilicus_types::InstanceName::new("home.example.org"),
        ..with_temporary(temporary)
    });
    let kinds = [kind, Kind::Setup];
    let gateway = Gateway::new(&kinds, instance, core.socket.clone(), LIMITS);
    wait_until("the certificate is served", || {
        fetch(gateway.addresses[1], temporary).is_ok()
    });
    wait_until("the name is known", || reported(&core).is_some());
    (core, gateway)
}

/// AC2: the Core is told what there is for the name that was chosen, and of one that has its name, that one's.
#[test]
fn the_core_is_told_what_there_is_for_the_name() {
    let (temporary, instance) = (Certificate::of_loopback(), Certificate::of_loopback());
    for (kind, given, expected) in [
        (Kind::Https, None, CertificateFinding::Missing),
        (Kind::Https, Some(&instance), CertificateFinding::OtherName),
        (Kind::Proxy, None, CertificateFinding::BehindProxy),
    ] {
        let (core, _gateway) = with_a_chosen_name(kind, given, &temporary);
        let told = |name: &str| CertificateReport {
            name: vilicus_types::InstanceName::new(name).expect("a name"),
            finding: expected.clone(),
            ends: None,
        };
        assert_eq!(reported(&core), Some(told("home.example.org")));
        core.set(ListenerState {
            bootstrap_complete: true,
            naming: named("other.example.org"),
            ..NOT_SET_UP
        });
        let other = Some(told("other.example.org"));
        wait_until("the other is told", || reported(&core) == other);
    }
}

/// AC4, AC5: once the bootstrap ended, the end of the instance certificate goes on being told, seldom, and there is none
/// behind a proxy, where the Core is asked no more.
#[test]
fn the_end_of_the_instance_certificate_goes_on_being_told() {
    let instance = Certificate::that(&Says {
        names: &["home.example.org"],
        ..Says::default()
    });
    let questions = |core: &FakeCore| {
        let asked = core.asked();
        let is_question = |one: &&GatewayRequest| matches!(one, GatewayRequest::Listeners { .. });
        asked.iter().filter(is_question).count()
    };
    let limits = Limits {
        tell_again: Duration::from_millis(20),
        ..LIMITS
    };
    let started = |kind| {
        let core = FakeCore::new(ListenerState {
            bootstrap_complete: true,
            naming: named("home.example.org"),
            ..NOT_SET_UP
        });
        let gateway = Gateway::new(&[kind], Some(&instance), core.socket.clone(), limits);
        wait_until("the Core is told", || reported(&core).is_some());
        (core, gateway)
    };
    let (core, _gateway) = started(Kind::Https);
    let ends = reported(&core).and_then(|report| report.ends);
    assert!(ends.is_some());
    let before = questions(&core);
    wait_until("it is told again", || questions(&core) > before + 2);
    assert_eq!(reported(&core).and_then(|report| report.ends), ends);

    let (core, _gateway) = started(Kind::Proxy);
    assert_eq!(reported(&core).and_then(|report| report.ends), None);
    std::thread::sleep(limits.tell_again * 5);
    let before = questions(&core);
    std::thread::sleep(limits.tell_again * 10);
    assert_eq!(questions(&core), before);
}

/// AC2, D186: under the chosen name there is the mark, for the page of the setup at its address and for no other, and
/// nothing holds the browser to HTTPS. Every other request is for a host that is not this one's.
#[test]
fn the_chosen_name_has_the_mark_alone() {
    let (temporary, instance) = (Certificate::of_loopback(), Certificate::of_loopback());
    for kind in [Kind::Https, Kind::Overlay, Kind::Proxy] {
        let (core, gateway) = with_a_chosen_name(kind, Some(&instance), &temporary);
        let page = format!("https://{}", gateway.addresses[1]);
        let send = |line: &str, host: &str, more: &str| {
            let request =
                format!("{line} HTTP/1.1\r\nHost: {host}\r\n{more}Connection: close\r\n\r\n");
            let got = if kind == Kind::Proxy {
                exchange(&mut gateway.tcp(), &request)
            } else {
                connect(gateway.addresses[0], &instance, Offer::default())
                    .and_then(|mut stream| exchange(&mut stream, &request))
            };
            let got = got.expect("answered");
            assert!(!got.head.contains("strict-transport"), "{}", got.head);
            got
        };
        let mark = "GET /api/v1/setup/mark";
        let of_page = format!("Origin: {page}\r\nSec-Fetch-Site: cross-site\r\n");
        for host in ["home.example.org", "HOME.example.org:443"] {
            let got = send(mark, host, &of_page);
            assert_eq!(got.status(), "200", "{kind:?} {}", got.body);
            assert!(got.body.starts_with(r#"{"mark":""#), "{}", got.body);
            let allowed = format!("access-control-allow-origin: {page}\r\n");
            assert!(got.head.contains(&allowed), "{}", got.head);
            assert!(got.head.contains("vary: origin\r\n"), "{}", got.head);
            assert!(!got.head.contains("allow-credentials"), "{}", got.head);
        }
        let asked = core.asked();
        let count = |asked: &[GatewayRequest]| {
            let is_mark = |one: &&GatewayRequest| matches!(one, GatewayRequest::SetupMark(name) if name.as_str() == "home.example.org");
            asked.iter().filter(is_mark).count()
        };
        assert_eq!(count(&asked), 2);
        // Behind a proxy the page learns that this browser comes from the internet; another client says nothing with that.
        let outside = format!("{of_page}X-Forwarded-For: 203.0.113.7\r\n");
        if kind == Kind::Proxy {
            let got = send(mark, "home.example.org", &outside);
            assert!(got.body.contains("setup.from_outside"), "{}", got.body);
            assert!(
                got.head.contains("access-control-allow-origin"),
                "{}",
                got.head
            );
        }
        for origin in [
            String::new(),
            "Origin: null\r\n".to_owned(),
            "Origin: https://attacker.example\r\n".to_owned(),
            "Origin: https://home.example.org\r\n".to_owned(),
            format!("Origin: {page}0\r\n"),
            format!("Origin: http://{}\r\n", gateway.addresses[1]),
            format!("Origin: {page}\r\nOrigin: https://attacker.example\r\n"),
        ] {
            let got = send(mark, "home.example.org", &origin);
            assert_eq!(got.status(), "403", "{origin}");
            assert!(!got.head.contains("access-control"), "{}", got.head);
        }
        for (line, host) in [
            ("GET /", "home.example.org"),
            ("GET /api/v1/instance", "home.example.org"),
            ("GET /api/v1/setup", "home.example.org"),
            ("GET /api/v1/setup/mark?a=1", "home.example.org"),
            ("GET /api/v1/setup/mark", "other.example.org"),
            ("GET /api/v1/setup/mark", "home.example.org:444"),
            ("GET /api/v1/setup/mark", "www.home.example.org"),
            ("POST /api/v1/setup/mark", "home.example.org"),
        ] {
            assert_eq!(send(line, host, &of_page).status(), "421", "{line} {host}");
        }
        // It takes no body, and the listener of the setup, whose page asks it, does not have it.
        let with_body = format!("{of_page}Content-Length: 2\r\n");
        let got = send(mark, "home.example.org", &with_body);
        assert_ne!(got.status(), "200", "{kind:?}");
        let mut stream =
            connect(gateway.addresses[1], &temporary, Offer::default()).expect("connected");
        let request = format!(
            "{mark} HTTP/1.1\r\nHost: home.example.org\r\n{of_page}Connection: close\r\n\r\n"
        );
        let got = exchange(&mut stream, &request).expect("answered");
        assert_ne!(got.status(), "200", "{kind:?}");
        // At the address it is no route.
        assert_eq!(send(mark, "127.0.0.1", "").status(), "404", "{kind:?}");
        assert_eq!(count(&core.asked()), 2);

        // Named, the instance answers there as any page of its own, and the mark is gone.
        core.set(ListenerState {
            naming: named("home.example.org"),
            ..NOT_SET_UP
        });
        let status = |line: &str| {
            let request =
                format!("{line} HTTP/1.1\r\nHost: home.example.org\r\nConnection: close\r\n\r\n");
            let got = if kind == Kind::Proxy {
                exchange(&mut gateway.tcp(), &request)
            } else {
                connect(gateway.addresses[0], &instance, Offer::default())
                    .and_then(|mut stream| exchange(&mut stream, &request))
            };
            let got = got.expect("answered");
            (
                got.status().to_owned(),
                got.head.contains("strict-transport"),
            )
        };
        wait_until("it is named", || status("GET /").0 == "200");
        // Root can take the name back, so no browser is held to it yet.
        assert_eq!(status("GET /"), ("200".to_owned(), false));
        assert_eq!(status(mark), ("404".to_owned(), false));
        core.set(ListenerState {
            bootstrap_complete: true,
            naming: named("home.example.org"),
            ..NOT_SET_UP
        });
        wait_until("it is held to HTTPS", || status("GET /").1);
        assert_eq!(status(mark), ("404".to_owned(), true));
    }
}

/// AC11: the setup goes on under the name until the instance has its first administrator, and not after it.
#[test]
fn the_setup_goes_on_under_the_name_until_the_first_administrator() {
    let certificate = Certificate::of_loopback();
    let state = |bootstrap_complete, naming| ListenerState {
        bootstrap_complete,
        naming,
        ..NOT_SET_UP
    };
    let own = || named("example.com");
    let core = FakeCore::new(state(false, own()));
    let kinds = [Kind::Https];
    let gateway = Gateway::new(&kinds, Some(&certificate), core.socket.clone(), LIMITS);
    let status = |host: &str| {
        let mut stream = connect(gateway.addresses[0], &certificate, Offer::default());
        let got = get_of(host, stream.as_mut().expect("connected"), "/api/v1/setup");
        got.expect("answered").status().to_owned()
    };
    assert_eq!(status("example.com"), "200");
    core.set(state(true, own()));
    wait_until("the setup is over", || status("example.com") == "404");
    // Without a name it is on its own listener alone.
    let core = FakeCore::new(state(false, Naming::Unnamed));
    let gateway = Gateway::new(&kinds, Some(&certificate), core.socket.clone(), LIMITS);
    let mut stream = connect(gateway.addresses[0], &certificate, Offer::default());
    let got = get(stream.as_mut().expect("connected"), "/api/v1/setup");
    assert_eq!(got.expect("answered").status(), "404");
}

/// D186: the page of the setup may ask the chosen name, once there is one, and no other page may.
#[test]
fn the_page_of_the_setup_may_ask_the_chosen_name() {
    let (temporary, instance) = (Certificate::of_loopback(), Certificate::of_loopback());
    let (_core, gateway) = with_a_chosen_name(Kind::Https, Some(&instance), &temporary);
    for (address, certificate, expected) in [
        (
            gateway.addresses[1],
            &temporary,
            "connect-src 'self' https://home.example.org; ",
        ),
        (gateway.addresses[0], &instance, "connect-src 'self'; "),
    ] {
        let mut stream = connect(address, certificate, Offer::default()).expect("connected");
        let got = get(&mut stream, "/").expect("answered");
        assert!(got.head.contains(expected), "{}", got.head);
    }
}

/// A step of the setup is followed by a question to the Core at once, not at its next turn.
#[test]
fn a_step_of_the_setup_is_followed_at_once() {
    let temporary = Certificate::of_loopback();
    let core = FakeCore::new(with_temporary(&temporary));
    let limits = Limits {
        ask_again: SOON * 10,
        ..LIMITS
    };
    let gateway = Gateway::new(&[Kind::Setup], None, core.socket.clone(), limits);
    let address = gateway.addresses[0];
    wait_until("the certificate is served", || {
        fetch(address, &temporary).is_ok()
    });
    let questions = || {
        let is_one = |one: &GatewayRequest| matches!(one, GatewayRequest::Listeners { .. });
        core.asked().into_iter().filter(is_one).count()
    };
    let before = questions();
    let body = r#"{"call_id":"5a5a5a5a-5a5a-485a-9c5a-5a5a5a5a5a5a","body":{"code":"0000-0000-0000-0000-0000-0000-0000"}}"#;
    let request = format!(
        "POST /api/v1/setup/open HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://127.0.0.1\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = connect(address, &temporary, Offer::default()).expect("connected");
    let got = exchange(&mut stream, &request).expect("answered");
    assert_eq!(got.status(), "200", "{}", got.body);
    wait_until("the Core is asked again", || questions() > before);
}

/// D186: what was given wrong keeps the Gateway from starting, but for a Core that says that the setup goes on.
#[test]
fn only_a_core_that_says_so_has_the_setup_pending() {
    let pending = |core: &Core| runtime().block_on(is_setup_pending(core));
    for (state, expected) in [
        (NOT_SET_UP, true),
        (
            ListenerState {
                bootstrap_complete: true,
                ..NOT_SET_UP
            },
            false,
        ),
        (
            ListenerState {
                naming: named("home.example.org"),
                ..NOT_SET_UP
            },
            false,
        ),
        (
            ListenerState {
                naming: Naming::Unread,
                ..NOT_SET_UP
            },
            false,
        ),
    ] {
        let fake = FakeCore::new(state);
        assert_eq!(pending(&Core::at(fake.socket.clone(), SOON)), expected);
    }
    assert!(!pending(&Core::at(scratch().join("none.sock"), SOON)));
    let silent = FakeCore::answering(|_| None);
    assert!(!pending(&Core::at(silent.socket.clone(), SOON)));
}

/// A listener that nobody uses holds no place: there may be more of them than places.
#[test]
fn listeners_without_clients_hold_no_place() {
    let certificate = Certificate::of_loopback();
    let limits = Limits {
        connections: 1,
        ..LIMITS
    };
    let nowhere = scratch().join("none.sock");
    let gateway = Gateway::new(&[Kind::Https; 4], Some(&certificate), nowhere, limits);
    for address in &gateway.addresses {
        assert!(fetch(*address, &certificate).is_ok(), "{address}");
    }
}

/// The reverse proxy has one address for all the clients it speaks for.
#[test]
fn the_reverse_proxy_has_no_limit_of_one_peer() {
    let core = FakeCore::new(NOT_SET_UP);
    let limits = Limits {
        of_one_peer: 1,
        ..LIMITS
    };
    let gateway = Gateway::new(&[Kind::Proxy], None, core.socket.clone(), limits);
    let _open = [gateway.tcp(), gateway.tcp()];
    let got = get(&mut gateway.tcp(), INSTANCE).expect("answered");
    assert_eq!(got.status(), "200");
}

/// After the setup ended, a Gateway that starts again is passed the socket that is shut: it leaves it at that.
#[test]
fn a_listener_that_ended_before_is_left_and_told_once() {
    let runtime = runtime();
    let (socket, address) = loopback();
    listener::end(&socket).expect("ended");
    listener::end(&socket).expect("ended before");
    let nowhere = Core::at(scratch().join("none.sock"), SOON);
    let listeners = vec![Listener {
        kind: Kind::Setup,
        address,
        socket,
    }];
    start(runtime.handle(), listeners, Given::Nothing, nowhere, LIMITS).expect("started");
    let told = || log::captured::with(&address.to_string());
    wait_until("it is told", || !told().is_empty());
    std::thread::sleep(ACCEPT_AGAIN * 3);
    assert_eq!(
        told(),
        [format!(
            "vilicus gateway: the setup listener on {address} is closed\n"
        )]
    );
}

/// When the kernel has no descriptor left, the Gateway waits before it asks again, and tells it seldom.
#[test]
fn a_kernel_that_hands_over_nothing_is_not_asked_without_end() {
    let shared = shared(true, LIMITS);
    let asked = AtomicUsize::new(0);
    let next = || {
        asked.fetch_add(1, SeqCst);
        // EMFILE
        std::future::ready(Err(io::Error::from_raw_os_error(24)))
    };
    let address = SocketAddr::from(([10, 9, 8, 7], 443));
    let (asks, mut asked_if_alive) = mpsc::channel(1);
    let mut pulse = Pulse {
        listeners: vec![(Kind::Https, asks)],
    };
    runtime().block_on(async {
        let accepting = accept(Kind::Https, address, next, &shared, &mut asked_if_alive);
        let beating = async {
            sleep(ACCEPT_AGAIN / 2).await;
            assert!(!pulse.beat().await, "it takes nobody");
            std::future::pending::<()>().await;
        };
        let both = http::first(accepting, beating);
        assert!(timeout(ACCEPT_AGAIN * 5, both).await.is_err());
    });
    let asked = asked.into_inner();
    assert!((2..=6).contains(&asked), "{asked}");
    assert_eq!(log::captured::with("10.9.8.7:443").len(), 1);
}

/// Story 11.1: a listener is alive for as long as its loop answers, and takes clients while it has a place for them. That
/// of the setup may end; no other may.
#[test]
fn only_a_loop_that_answers_has_a_pulse() {
    let runtime = runtime();
    let few = Limits {
        connections: 1,
        ..LIMITS
    };
    let shared = shared(true, few);
    let (listener, address) = loopback();
    listener.set_nonblocking(true).expect("set");
    let (asks, asked) = mpsc::channel(1);
    let pulse_of = |kind, asks: &mpsc::Sender<Asker>| Pulse {
        listeners: vec![(kind, asks.clone())],
    };
    runtime.block_on(async {
        // Nobody reads what is asked: so is a loop that hangs.
        let mut pulse = pulse_of(Kind::Https, &asks);
        assert!(timeout(ACCEPT_AGAIN, pulse.beat()).await.is_err());

        let socket = TcpListener::from_std(listener).expect("a socket");
        let serving = tokio::spawn(listen(
            Kind::Https,
            address,
            socket,
            Arc::clone(&shared),
            asked,
        ));
        assert!(timeout(SOON, pulse.beat()).await.expect("it answers"));

        // One client has the one place, and the next waits for it.
        let clients = [(), ()].map(|()| std::net::TcpStream::connect(address).expect("connected"));
        let full = async { while pulse.beat().await {} };
        timeout(SOON, full).await.expect("it has no place left");
        drop(clients);
        let free = async { while !pulse.beat().await {} };
        timeout(SOON, free).await.expect("it has one again");

        serving.abort();
        assert!(serving.await.is_err());
        let ended = timeout(ACCEPT_AGAIN, pulse.beat()).await;
        assert!(ended.is_err(), "it takes nobody any more");
        let mut of_setup = pulse_of(Kind::Setup, &asks);
        assert!(of_setup.beat().await, "it is over in order");
        assert!(of_setup.listeners.is_empty());
    });
}

/// Story 11.1: the Core hears again and again that the Gateway is alive, with what it has for the name of the instance,
/// also of a certificate that no browser takes.
#[test]
fn the_core_hears_that_the_gateway_is_alive() {
    let certificate = Certificate::of_loopback();
    let core = FakeCore::new(NOT_SET_UP);
    let gateway = Gateway::new(
        &[Kind::Https],
        Some(&certificate),
        core.socket.clone(),
        LIMITS,
    );
    let words = || core.alive.lock().expect("the words").clone();
    wait_until("it says so twice", || words().len() > 1);
    assert_eq!(words()[0], None, "it knows no name yet");
    core.set(ListenerState {
        naming: named("other.example.org"),
        ..NOT_SET_UP
    });
    let of_the_name = || words().into_iter().flatten().next();
    wait_until("it knows the name", || of_the_name().is_some());
    let report = of_the_name().expect("one");
    assert_eq!(report.name.as_str(), "other.example.org");
    assert_eq!(report.finding, CertificateFinding::OtherName);
    drop(gateway);
}

/// The Core hears nothing while one loop hangs, whichever it is, though the others answer.
#[test]
fn the_core_hears_nothing_while_a_loop_hangs() {
    for hanging in 0..2 {
        let core = FakeCore::new(NOT_SET_UP);
        let words = || core.alive.lock().expect("the words").len();
        let runtime = runtime();
        let _entered = runtime.enter();
        let (pulse, asked) = one_loop_hangs(hanging);
        let (_tell, known) = watch::channel(Known::default());
        let has = Has {
            given: Given::Nothing,
            has_proxy: false,
        };
        let asks = Arc::new(Core::at(core.socket.clone(), SOON));
        runtime.spawn(say_alive(asks, pulse, Arc::new(has), known, LIMITS));
        // What must not happen is waited for a little.
        std::thread::sleep(10 * LIMITS.alive_soon);
        assert_eq!(words(), 0, "{hanging}");
        runtime.spawn(answers(asked));
        wait_until("it hears it once all answer", || words() > 0);
    }
}

/// Nor does it wait with a name that it learned: root who asks just after a start would be told that it knows none.
#[test]
fn the_core_hears_of_a_name_as_it_is_learned() {
    let certificate = Certificate::of_loopback();
    let core = FakeCore::new(NOT_SET_UP);
    let gateway = Gateway::new(
        &[Kind::Https],
        Some(&certificate),
        core.socket.clone(),
        Limits {
            alive_again: Duration::from_secs(3600),
            ..LIMITS
        },
    );
    let words = || core.alive.lock().expect("the words").clone();
    wait_until("it says that it serves", || words().len() == 1);
    core.set(ListenerState {
        naming: named("other.example.org"),
        ..NOT_SET_UP
    });
    wait_until("it says what it has for the name", || words().len() == 2);
    assert!(words()[0].is_none() && words()[1].is_some());
    drop(gateway);
}

/// What the Core said last holds, also that the bootstrap is not completed after all: a Core that was restarted
/// may know less.
#[test]
fn what_the_core_says_last_holds() {
    let (tell, known) = watch::channel(Known::default());
    let mut setup = Vec::new();
    for bootstrap_complete in [true, false, true] {
        let state = ListenerState {
            bootstrap_complete,
            temporary: None,
            naming: Naming::Unnamed,
            chosen: None,
        };
        learn(state, &mut setup, &tell).expect("learned");
        assert_eq!(known.borrow().bootstrap_complete, bootstrap_complete);
        // It had no setup listener that could end.
        assert!(!known.borrow().setup_has_ended);
    }
}

/// What every connection of the tests below shares, with no Core.
fn shared(bootstrap_complete: bool, limits: Limits) -> Arc<Shared> {
    let known = Known {
        bootstrap_complete,
        ..Known::default()
    };
    Arc::new(Shared {
        kinds: Vec::new(),
        core: Arc::new(Core::at(scratch().join("none.sock"), SOON)),
        instance: Some(Certificate::of_loopback().config()),
        known: watch::channel(known).1,
        places: places(limits.connections, limits.of_one_peer),
        not_accepted: Seldom::default(),
        limits,
    })
}

fn places(connections: usize, of_one_peer: usize) -> Arc<Places> {
    Arc::new(Places {
        all: Arc::new(Semaphore::new(connections)),
        of_peers: Mutex::default(),
        of_one_peer,
    })
}

/// AC4: whatever the socket unit let through, a public peer is closed until the bootstrap completed, and so is
/// one of the shared address space for ever.
#[test]
fn a_peer_the_listener_does_not_take_is_closed() {
    let runtime = runtime();
    let result = |kind, peer: &str, bootstrap_complete| {
        let shared = shared(bootstrap_complete, LIMITS);
        let (listener, address) = loopback();
        let mut client = std::net::TcpStream::connect(address).expect("connected");
        client
            .set_read_timeout(Some(Duration::from_millis(200)))
            .expect("a timeout");
        let (stream, _) = listener.accept().expect("accepted");
        stream.set_nonblocking(true).expect("set");
        let _entered = runtime.enter();
        let stream = TcpStream::from_std(stream).expect("a stream");
        let one = Arc::clone(&shared.places.all)
            .try_acquire_owned()
            .expect("one");
        let is_let_in = let_in(kind, stream, ip(peer), one, &shared).is_ok();
        // One let in waits for its handshake.
        assert_eq!(is_ended(&mut client), !is_let_in, "{kind:?} {peer}");
        is_let_in
    };
    assert!(!result(Kind::Https, "192.0.2.10", false));
    assert!(result(Kind::Https, "192.0.2.10", true));
    assert!(result(Kind::Https, "10.0.0.10", false));
    assert!(!result(Kind::Https, "100.64.0.7", true));
    assert!(result(Kind::Overlay, "100.64.0.7", false));
    // No temporary certificate is known here.
    assert!(!result(Kind::Setup, "10.0.0.10", false));
}

/// With the Core away the API says so, and private peers alone are served, as before the bootstrap.
#[test]
fn a_core_that_is_away_is_told_to_the_client() {
    let certificate = Certificate::of_loopback();
    let gateway = Gateway::https(&certificate, LIMITS);
    let got = fetch(gateway.addresses[0], &certificate).expect("answered");
    assert_eq!(got.status(), "503");
    assert!(
        got.body.contains("gateway.core_unavailable"),
        "{}",
        got.body
    );
    assert!(!Known::default().bootstrap_complete);
}

#[test]
fn a_peer_has_so_many_places_and_gives_them_back() {
    let places = places(8, 2);
    let place = |peer: &str| {
        let one = Arc::clone(&places.all).try_acquire_owned().expect("one");
        places.of(Some(ip(peer)), one)
    };
    let (first, second) = (place("fd00::1"), place("fd00::2"));
    assert!(first.is_some() && second.is_some());
    // The same network of 64 bits is one device's, for all anybody can tell.
    assert!(place("fd00::3").is_none());
    let other = place("fd00:0:0:1::1");
    assert!(other.is_some());
    assert!(place("10.0.0.1").is_some() && place("10.0.0.2").is_some());
    drop(first);
    assert!(place("fd00::3").is_some());
    drop((second, other));
    assert!(places.of_peers.lock().expect("the places").is_empty());
    assert_eq!(places.all.available_permits(), 8);
}

/// A peer with all its connections open gets no other until one ends.
#[test]
fn the_connections_of_one_peer_have_a_limit() {
    let certificate = Certificate::of_loopback();
    let limits = Limits {
        of_one_peer: 2,
        ..LIMITS
    };
    let gateway = Gateway::https(&certificate, limits);
    let connect = || connect(gateway.addresses[0], &certificate, Offer::default());
    let open = [connect().expect("first"), connect().expect("second")];
    assert!(connect().is_err());
    drop(open);
    wait_until("a place is given back", || connect().is_ok());
}

/// More connections than that wait to be accepted, and are served as others end.
#[test]
fn all_connections_together_have_a_limit() {
    let certificate = Certificate::of_loopback();
    let limits = Limits {
        connections: 1,
        ..LIMITS
    };
    let gateway = Gateway::https(&certificate, limits);
    let address = gateway.addresses[0];
    let open = connect(address, &certificate, Offer::default()).expect("the first");
    let (sender, waiting) = std::sync::mpsc::channel();
    let trusted = certificate.clone();
    std::thread::spawn(move || {
        let _ = sender.send(connect(address, &trusted, Offer::default()).is_ok());
    });
    assert!(waiting.recv_timeout(Duration::from_millis(300)).is_err());
    drop(open);
    assert_eq!(waiting.recv_timeout(SOON), Ok(true));
}

/// How long the server took to end a connection that `client` made.
fn ended_after(mut client: impl Read) -> Duration {
    let start = Instant::now();
    assert!(is_ended(&mut client));
    start.elapsed()
}

const SHORT: Duration = Duration::from_millis(300);

#[test]
fn a_client_that_ends_no_handshake_is_closed() {
    let limits = Limits {
        handshake: SHORT,
        ..LIMITS
    };
    let gateway = Gateway::https(&Certificate::of_loopback(), limits);
    assert!(ended_after(gateway.tcp()) < SOON);
}

fn with_http(change: impl Fn(&mut HttpLimits)) -> Limits {
    let mut limits = LIMITS;
    change(&mut limits.http);
    limits
}

/// A head that never ends, and a connection that asks for nothing.
#[test]
fn a_client_that_sends_no_whole_head_is_closed() {
    let certificate = Certificate::of_loopback();
    let gateway = Gateway::https(&certificate, with_http(|http| http.head = SHORT));
    for sent in ["", "GET / HTTP/1.1\r\nHost: exam"] {
        let stream = connect(gateway.addresses[0], &certificate, Offer::default());
        let mut stream = stream.expect("connected");
        stream.write_all(sent.as_bytes()).expect("written");
        let start = Instant::now();
        // It may be told so first.
        let _ = stream.read_to_end(&mut Vec::new());
        assert!(start.elapsed() < SOON, "{sent}");
    }
}

/// A connection ends after its life, though its client goes on asking.
#[test]
fn a_connection_ends_after_its_life() {
    let certificate = Certificate::of_loopback();
    let gateway = Gateway::https(&certificate, with_http(|http| http.life = SHORT));
    let stream = connect(gateway.addresses[0], &certificate, Offer::default());
    let mut stream = stream.expect("connected");
    let start = Instant::now();
    let one = format!("GET {INSTANCE} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    let mut buffer = [0; 4096];
    while stream.write_all(one.as_bytes()).is_ok() && stream.read(&mut buffer).is_ok_and(|n| n > 0)
    {
        assert!(start.elapsed() < SOON, "it never ends");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(start.elapsed() >= SHORT);
}

/// A Core that answers after `wait`.
fn slow_core(wait: Duration) -> FakeCore {
    FakeCore::answering(move |request| {
        Some(Ok(match request {
            GatewayRequest::Listeners { .. } => GatewayReply::Listeners(NOT_SET_UP),
            GatewayRequest::InSession { .. } | GatewayRequest::FramedContent { .. } => {
                panic!("nobody asks for it here")
            }
            GatewayRequest::Instance => {
                std::thread::sleep(wait);
                GatewayReply::Instance(vilicus_proto::client::InstanceState {
                    bootstrap_complete: false,
                    is_proxy_silent: None,
                    is_unconfirmed: None,
                })
            }
            other => panic!("{other:?}"),
        }))
    })
}

/// A connection whose life ends under an answer gives it first, and then no other; for so long, and no longer.
#[test]
fn the_answer_in_progress_ends_a_connection() {
    let wait = SHORT * 3;
    for (end, status) in [(SOON, Some("200")), (SHORT, None)] {
        let core = slow_core(wait);
        let limits = with_http(|http| {
            http.life = SHORT;
            http.end = end;
        });
        let gateway = Gateway::new(&[Kind::Proxy], None, core.socket.clone(), limits);
        let start = Instant::now();
        let request = format!("GET {INSTANCE} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        // The client did not ask that the connection end.
        let got = exchange(&mut gateway.tcp(), &request);
        assert_eq!(got.as_ref().ok().map(Got::status), status, "{got:?}");
        let took = start.elapsed();
        assert!(took >= SHORT && took < SOON, "{took:?}");
        assert_eq!(took >= wait, status.is_some(), "{took:?}");
    }
}

/// I24 (`doc/ai-safety.md`), over HTTP: what no table shows, a path answered before the routes are looked at,
/// whatever way it is written. It is a list of the names MCP servers go by, not a proof that there is no other.
/// That the socket of the MCP server is out of reach of this process is the matter of its unit.
#[test]
fn nothing_of_mcp_is_answered_over_http() {
    let core = FakeCore::new(NOT_SET_UP);
    let gateway = Gateway::new(&[Kind::Proxy], None, core.socket.clone(), LIMITS);
    let message = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    for target in [
        "/mcp",
        "/mcp/",
        "//mcp",
        "/%6dcp",
        "/MCP",
        "/sse",
        "/messages",
        "/api/v1/mcp",
        "/api/v1/instance/../mcp",
        "/api/v1/instance/mcp",
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-authorization-server",
        "http://127.0.0.1/mcp",
        "/assets/mcp",
        INSTANCE,
    ] {
        for (method, body) in [
            ("POST", message),
            ("DELETE", ""),
            ("OPTIONS", ""),
            ("GET", ""),
        ] {
            if (method, target) == ("GET", INSTANCE) {
                continue;
            }
            let request = format!(
                "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
                 Accept: application/json, text/event-stream\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let got = exchange(&mut gateway.tcp(), &request).expect("answered");
            let status = if target == INSTANCE { "405" } else { "404" };
            assert_eq!(got.status(), status, "{method} {target}");
            assert!(got.body.starts_with(r#"{"code":"gateway."#), "{}", got.body);
        }
    }
    assert!(!core.asked().contains(&GatewayRequest::Instance));
}

/// The connections of one device share its part of the requests to the Core; those of a reverse proxy, which has
/// one address for all its clients, do not.
#[test]
fn requests_of_one_device_have_their_share_and_those_of_a_proxy_do_not() {
    let certificate = Certificate::of_loopback();
    for (kind, expected) in [
        (Kind::Https, REQUESTS_OF_ONE_PEER),
        (Kind::Proxy, REQUESTS_OF_CLIENTS),
    ] {
        let now = AtomicUsize::new(0);
        let most = Arc::new(AtomicUsize::new(0));
        let highest = Arc::clone(&most);
        let core = FakeCore::answering(move |request| {
            Some(Ok(match request {
                GatewayRequest::Listeners { .. } => GatewayReply::Listeners(NOT_SET_UP),
                GatewayRequest::InSession { .. } | GatewayRequest::FramedContent { .. } => {
                    panic!("nobody asks for it here")
                }
                GatewayRequest::Instance => {
                    highest.fetch_max(now.fetch_add(1, SeqCst) + 1, SeqCst);
                    std::thread::sleep(SHORT);
                    now.fetch_sub(1, SeqCst);
                    GatewayReply::Instance(vilicus_proto::client::InstanceState {
                        bootstrap_complete: false,
                        is_proxy_silent: None,
                        is_unconfirmed: None,
                    })
                }
                other => panic!("{other:?}"),
            }))
        });
        let instance = (kind == Kind::Https).then_some(&certificate);
        let gateway = Gateway::new(&[kind], instance, core.socket.clone(), LIMITS);
        let address = gateway.addresses[0];
        std::thread::scope(|scope| {
            for _ in 0..REQUESTS_AT_ONCE * 2 {
                scope.spawn(|| match kind {
                    Kind::Proxy => get(&mut gateway.tcp(), INSTANCE)
                        .map(drop)
                        .expect("answered"),
                    _ => fetch(address, &certificate).map(drop).expect("answered"),
                });
            }
        });
        assert_eq!(most.load(SeqCst), expected, "{kind:?}");
    }
}

/// RFC 9112, 3.2: which host a request is for is said once.
#[test]
fn a_request_without_one_host_is_refused() {
    let core = FakeCore::new(NOT_SET_UP);
    let gateway = Gateway::new(&[Kind::Proxy], None, core.socket.clone(), LIMITS);
    for (hosts, status) in [
        ("", "400"),
        ("Host: example.com\r\nHost: example.com\r\n", "400"),
        ("Host:\r\n", "400"),
        ("Host: user@example.com\r\n", "400"),
        ("Host: example.com/path\r\n", "400"),
        ("Host: a:x\r\n", "400"),
        ("Host: a:99999\r\n", "400"),
        ("Host: a:+80\r\n", "400"),
        ("Host: :80\r\n", "400"),
        ("Host: a,b\r\n", "400"),
        ("Host: [::x]\r\n", "400"),
        ("Host: 127.0.0.1:8080\r\n", "200"),
        ("Host: [::1]:8080\r\n", "200"),
    ] {
        let request = format!("GET {INSTANCE} HTTP/1.1\r\n{hosts}Connection: close\r\n\r\n");
        let got = exchange(&mut gateway.tcp(), &request).expect("answered");
        assert_eq!(got.status(), status, "{hosts:?}");
        assert_eq!(got.body.contains("gateway.bad_host"), status == "400");
    }
    // A target that names a host names this one (RFC 9112, 3.2.2).
    for (target, status) in [
        ("http://127.0.0.1/api/v1/instance", "200"),
        ("http://attacker.example/api/v1/instance", "400"),
        ("http://127.0.0.1:81/api/v1/instance", "400"),
    ] {
        let request =
            format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        let got = exchange(&mut gateway.tcp(), &request).expect("answered");
        assert_eq!(got.status(), status, "{target}");
    }
    let questions = core.asked();
    let relayed = questions
        .iter()
        .filter(|asked| **asked == GatewayRequest::Instance);
    assert_eq!(relayed.count(), 3);
}

/// What is too long, or has a body, is refused before the Core hears of it.
#[test]
fn a_request_that_is_too_large_is_refused() {
    let certificate = Certificate::of_loopback();
    let core = FakeCore::new(NOT_SET_UP);
    let gateway = Gateway::new(
        &[Kind::Https],
        Some(&certificate),
        core.socket.clone(),
        LIMITS,
    );
    let http = LIMITS.http;
    let head = format!("GET {INSTANCE} HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    let (headers, long) = ("X-A: b\r\n".repeat(http.headers), "a".repeat(http.head_len));
    for (request, status) in [
        (format!("{head}{headers}\r\n"), "431"),
        (format!("{head}X-Long: {long}\r\n\r\n"), "431"),
        (
            format!("{head}Connection: close\r\nContent-Length: 2\r\n\r\n{{}}"),
            "413",
        ),
        (
            format!("{head}Connection: close\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
            "413",
        ),
        ("NOT HTTP\r\n\r\n".to_owned(), "400"),
    ] {
        let stream = connect(gateway.addresses[0], &certificate, Offer::default());
        let got = exchange(&mut stream.expect("connected"), &request).expect("answered");
        assert_eq!(got.status(), status, "{}", got.head);
    }
    assert!(!core.asked().contains(&GatewayRequest::Instance));
}

/// A problem with the Core is told once, not at each question, and again once it came back.
#[test]
fn what_the_core_does_not_say_is_told_once() {
    let refuses = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let still = Arc::clone(&refuses);
    let core = FakeCore::answering(move |_| {
        Some(if still.load(std::sync::atomic::Ordering::SeqCst) {
            Err(vilicus_types::ClientError {
                code: vilicus_types::ErrorCode::from_static("test.told_once"),
                message_key: vilicus_types::MessageKey::from_static("error.test"),
                retry_class: vilicus_types::RetryClass::Retryable,
            })
        } else {
            Ok(GatewayReply::Listeners(NOT_SET_UP))
        })
    });
    let (tell, _known) = watch::channel(Known::default());
    let asked = Arc::new(Core::at(core.socket.clone(), SOON));
    let runtime = runtime();
    let has = Arc::new(Has {
        given: Given::Nothing,
        has_proxy: false,
    });
    runtime.spawn(follow(
        asked,
        has,
        Vec::new(),
        tell,
        Limits {
            ask_again: Duration::from_millis(5),
            ..LIMITS
        },
    ));
    let after = |more: usize| {
        let before = core.asked().len();
        wait_until("it is asked", || core.asked().len() > before + more);
        log::captured::with("test.told_once").len()
    };
    assert_eq!(after(10), 1);
    refuses.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(after(2), 1);
    refuses.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(after(10), 2);
}

/// Story 7.6, AC10: on every listener, the proxy's included, a page or a route is given for the name of the
/// instance, or before it has one for the address it was reached at, and never for the name of another.
#[test]
fn a_request_for_another_name_is_refused_on_every_listener() {
    let certificate = Certificate::of_loopback();
    let name = "home.example.org";
    for kind in [Kind::Https, Kind::Setup, Kind::Overlay, Kind::Proxy] {
        let state = |naming: &Naming| ListenerState {
            naming: naming.clone(),
            ..with_temporary(&certificate)
        };
        let core = FakeCore::new(state(&Naming::Unread));
        let instance = Some(&certificate);
        let gateway = Gateway::new(&[kind], instance, core.socket.clone(), LIMITS);
        let address = gateway.addresses[0];
        let ask = |host: &str, path: &str| {
            let request =
                format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            let got = match kind {
                Kind::Proxy => exchange(&mut gateway.tcp(), &request),
                _ => connect(address, &certificate, Offer::default())
                    .and_then(|mut stream| exchange(&mut stream, &request)),
            };
            got.map(|got| (got.status().to_owned(), got.body))
        };
        // The setup listener closes what comes before it has its certificate.
        wait_until("it serves", || ask("127.0.0.1", "/").is_ok());
        let status = |host: &str, path: &str| ask(host, path).expect("answered").0;
        let is_refused = |host: &str| {
            for path in ["/", INSTANCE, "/api/v1/login", "/nothing"] {
                let (status, body) = ask(host, path).expect("answered");
                assert_eq!(status, "421", "{kind:?} {host} {path}");
                assert!(body.contains("gateway.other_host"), "{body}");
            }
        };
        let answers_for_its_address = || {
            for path in ["/", INSTANCE] {
                assert_eq!(status("127.0.0.1", path), "200", "{kind:?} {path}");
            }
        };
        // Before the instance is made, the Core has no name to read: it says at the address that it is not set up.
        answers_for_its_address();
        for host in ["attacker.example", name, "localhost"] {
            assert_eq!(status(host, INSTANCE), "503", "{kind:?} {host}");
        }
        core.set(state(&Naming::Unnamed));
        wait_until("it is known to have none", || {
            status(name, INSTANCE) == "421"
        });
        answers_for_its_address();
        for host in ["attacker.example", name, "localhost"] {
            is_refused(host);
        }
        core.set(state(&named(name)));
        wait_until("the name is known", || status(name, INSTANCE) == "200");
        assert_eq!(status(name, "/"), "200");
        is_refused("attacker.example");
        if kind != Kind::Setup {
            is_refused("127.0.0.1");
        }
        // The Core cannot read it any more: it is still the name.
        let before = core.asked().len();
        core.set(state(&Naming::Unread));
        wait_until("it is asked again", || core.asked().len() > before + 1);
        assert_eq!(status(name, INSTANCE), "200");
        is_refused("attacker.example");
    }
}

/// The name is asked for until there is one, also once the setup ended: an instance that was named after that would
/// go on answering for its address until the next start.
#[test]
fn the_name_is_asked_for_until_there_is_one() {
    let certificate = Certificate::of_loopback();
    let state = |naming| ListenerState {
        bootstrap_complete: true,
        temporary: None,
        naming,
        chosen: None,
    };
    let core = FakeCore::new(state(Naming::Unnamed));
    let instance = Some(&certificate);
    let gateway = Gateway::new(&[Kind::Https], instance, core.socket.clone(), LIMITS);
    let status = |host: &str| {
        let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        let mut stream = connect(gateway.addresses[0], &certificate, Offer::default());
        let got = exchange(stream.as_mut().expect("connected"), &request);
        got.expect("answered").status().to_owned()
    };
    assert_eq!(status("127.0.0.1"), "200");
    core.set(state(named("home.example.org")));
    wait_until("the name is known", || status("home.example.org") == "200");
    assert_eq!(status("127.0.0.1"), "421");
}

/// Without a Core nobody knows the name: the client is there to say so, and the API answers nothing.
#[test]
fn without_a_core_the_client_is_served_and_no_route() {
    let certificate = Certificate::of_loopback();
    let gateway = Gateway::https(&certificate, LIMITS);
    let ask = |path: &str| {
        let mut stream = connect(gateway.addresses[0], &certificate, Offer::default());
        get(stream.as_mut().expect("connected"), path).expect("answered")
    };
    assert_eq!(ask("/").status(), "200");
    let refused = ask(INSTANCE);
    assert_eq!(refused.status(), "503");
    assert!(refused.body.contains("gateway.core_unavailable"));
}
