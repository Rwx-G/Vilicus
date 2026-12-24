//! Story 7.1, AC4, AC5, AC6 and AC8, over real sockets: a Core that says what each test wants, and clients of
//! the loopback.

use std::io::{Read, Write};
use std::net::TcpListener as StdListener;
use std::path::PathBuf;
use std::time::Instant;

use tokio::runtime::{Builder, Runtime};

use super::*;
use crate::address::tests::ip;
use crate::test_support::{
    Certificate, FakeCore, Got, NOT_SET_UP, Offer, SOON, connect, exchange, get, loopback, scratch,
    wait_until,
};

const INSTANCE: &str = "/api/v1/instance";

/// Limits that no test of something else meets, with a Core asked often.
const LIMITS: Limits = Limits {
    ask_again: Duration::from_millis(20),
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
            instance.map(Certificate::config),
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

fn with_temporary(certificate: &Certificate) -> ListenerState {
    ListenerState {
        bootstrap_complete: false,
        temporary: Some(certificate.temporary()),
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
    let one = format!("GET {INSTANCE} HTTP/1.1\r\nHost: example.com\r\n\r\n");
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

/// What every connection of the tests below shares, with no Core.
fn shared(bootstrap_complete: bool, limits: Limits) -> Arc<Shared> {
    let known = Known {
        bootstrap_complete,
        ..Known::default()
    };
    Arc::new(Shared {
        core: Arc::new(Core::at(scratch().join("none.sock"), SOON)),
        instance: Some(Certificate::of_loopback().config()),
        known: watch::channel(known).1,
        places: places(limits.connections, limits.of_one_peer),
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
    let one = format!("GET {INSTANCE} HTTP/1.1\r\nHost: example.com\r\n\r\n");
    let mut buffer = [0; 4096];
    while stream.write_all(one.as_bytes()).is_ok() && stream.read(&mut buffer).is_ok_and(|n| n > 0)
    {
        assert!(start.elapsed() < SOON, "it never ends");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(start.elapsed() >= SHORT);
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
    let head = format!("GET {INSTANCE} HTTP/1.1\r\nHost: example.com\r\n");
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
    runtime.spawn(follow(asked, Vec::new(), tell, Duration::from_millis(5)));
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
