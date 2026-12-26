//! Story 8.1: whom the Core gives a push to, and how much of an answer it takes.

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::net::{UnixListener, UnixStream as Blocking};
use std::sync::mpsc::{Receiver, channel};
use std::time::Instant;

use rustls::pki_types::{PrivateKeyDer, PrivateSec1KeyDer};
use rustls::{ServerConfig, ServerConnection, Stream};
use vilicus_crypto::SetupCertificate;
use vilicus_types::UtcMillis;

use super::*;
use crate::audit::tests::LONG;
use crate::keys::tests::key_memory;
use crate::push::tests::destination;
use crate::record::tests::scratch_dir;
use crate::record::tests_call::ella;
use crate::sockets::tests::{own_user, runtime};

const ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
const OPEN: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";

const SHORT: Bounds = Bounds {
    open: Duration::from_millis(200),
    answer: Duration::from_millis(200),
    bytes: BYTES_MAX,
};
const PATIENT: Bounds = Bounds {
    open: LONG,
    answer: LONG,
    bytes: BYTES_MAX,
};

fn now() -> UtcMillis {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let millis = since.expect("after 1970").as_millis();
    UtcMillis::from_millis(i64::try_from(millis).expect("small")).expect("a time")
}

fn certificate() -> SetupCertificate {
    key_memory();
    SetupCertificate::issue(&[ADDRESS], now()).expect("issued")
}

fn pem(certificate: &SetupCertificate) -> String {
    let mut text = String::from("-----BEGIN CERTIFICATE-----\n");
    text.push_str(&base64(certificate.certificate()));
    text + "\n-----END CERTIFICATE-----\n"
}

/// Base64 with its padding, as PEM has it.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for three in bytes.chunks(3) {
        let bits = three
            .iter()
            .chain([0, 0].iter())
            .take(3)
            .fold(0_u32, |bits, byte| bits << 8 | u32::from(*byte));
        for place in 0..4 {
            let index = (bits >> (18 - 6 * place) & 63) as usize;
            let is_there = place <= three.len();
            text.push(if is_there {
                char::from(ALPHABET[index])
            } else {
                '='
            });
        }
    }
    text
}

fn tls_of(
    certificate: &SetupCertificate,
    version: &'static rustls::SupportedProtocolVersion,
) -> Arc<ServerConfig> {
    let key = certificate.with_private_key(<[u8]>::to_vec).expect("a key");
    let key = PrivateKeyDer::from(PrivateSec1KeyDer::from(key));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .expect("a version")
        .with_no_client_auth()
        .with_single_cert(vec![certificate.certificate().to_vec().into()], key);
    Arc::new(config.expect("a configuration"))
}

/// The proxy and what is behind it, which `serve` plays for each connection.
struct Way {
    servers: PushServers,
    runtime: tokio::runtime::Runtime,
}

impl Way {
    fn new(trusted: &str, bounds: Bounds, serve: impl Fn(Blocking) + Send + 'static) -> Self {
        let directory = scratch_dir("push-server");
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).expect("set");
        let (socket, authorities) = (directory.join("core.sock"), directory.join("ca.crt"));
        fs::write(&authorities, trusted).expect("written");
        let listener = UnixListener::bind(&socket).expect("bound");
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                serve(client);
            }
        });
        let runtime = runtime();
        let stop = crate::sockets::Stop::default();
        let trail = crate::audit::tests::recording(runtime.handle());
        let proxy = EgressProxy::watch(runtime.handle(), Arc::default(), trail, stop);
        let servers = PushServers::at(
            Arc::new(proxy.expect("a thread")),
            socket,
            authorities,
            bounds,
        );
        Self {
            servers: servers.expect("a thread"),
            runtime,
        }
    }

    fn push(&self, name: ServerName<'static>) -> Sent {
        let destination = destination(AlertRecipient::InstanceAdmin, false);
        let push = self.servers.publish(name, &destination, "text");
        self.runtime.block_on(push)
    }

    fn push_to_address(&self) -> Sent {
        self.push(ServerName::IpAddress(ADDRESS.into()))
    }
}

/// Reads up to the end of a head.
fn head(stream: &mut impl Read) -> Option<String> {
    let mut read = Vec::new();
    while !read.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte).ok()?;
        read.push(byte[0]);
    }
    String::from_utf8(read).ok()
}

/// A server with `certificate` that gives `answer` and tells what it was asked, the tunnel first.
fn server(
    certificate: &SetupCertificate,
    answer: &'static [u8],
) -> (impl Fn(Blocking) + Send + 'static, Receiver<String>) {
    server_behind(OPEN, certificate, answer)
}

/// [`server`], behind a proxy that says `greeting`.
fn server_behind(
    greeting: &'static [u8],
    certificate: &SetupCertificate,
    answer: &'static [u8],
) -> (impl Fn(Blocking) + Send + 'static, Receiver<String>) {
    let config = tls_of(certificate, &TLS13);
    let (asked, was_asked) = channel();
    let serve = move |mut client: Blocking| {
        let Some(tunnel) = head(&mut client) else {
            return;
        };
        let _ = asked.send(tunnel);
        client.write_all(greeting).expect("written");
        let mut tls = ServerConnection::new(Arc::clone(&config)).expect("a connection");
        let mut stream = Stream::new(&mut tls, &mut client);
        let Some(mut request) = head(&mut stream) else {
            return;
        };
        let mut body = [0; 4];
        stream.read_exact(&mut body).expect("a body");
        request.push_str(std::str::from_utf8(&body).expect("text"));
        let _ = asked.send(request);
        let _ = stream.write_all(answer);
        let _ = stream.flush();
        // Until the Core leaves.
        let _ = stream.read(&mut [0]);
    };
    (serve, was_asked)
}

#[test]
fn a_push_goes_to_a_server_with_a_certificate_the_host_trusts() {
    for (answer, expected) in [
        (b"HTTP/1.1 200 OK\r\nX: y\r\n\r\n{}".as_slice(), Sent::Taken),
        (b"HTTP/1.1 403 Forbidden\r\n\r\n", Sent::Refused),
    ] {
        let certificate = certificate();
        let (serve, asked) = server(&certificate, answer);
        let way = Way::new(&pem(&certificate), PATIENT, serve);
        assert_eq!(way.push_to_address(), expected);
        let tunnel = asked.recv_timeout(LONG).expect("asked");
        assert!(tunnel.starts_with("CONNECT one.example.org:443 HTTP/1.1\r\n"));
        let request = asked.recv_timeout(LONG).expect("asked");
        let to = destination(AlertRecipient::InstanceAdmin, false);
        assert_eq!(request, *ntfy::publish_request(&to, "text"));
    }
}

/// The Core takes a way out from the user alone whom systemd made the directory for.
#[test]
fn a_proxy_that_is_not_the_one_of_its_directory_is_told_nothing() {
    let certificate = certificate();
    let (serve, asked) = server(&certificate, b"HTTP/1.1 200 OK\r\n\r\n");
    let way = Way::new(&pem(&certificate), PATIENT, serve);
    let directory = way.servers.socket.parent().expect("a parent");
    let refuses = || {
        assert_eq!(way.push_to_address(), Sent::Refused);
        assert!(asked.try_recv().is_err());
    };
    // One others may write in.
    for mode in [0o775, 0o757] {
        fs::set_permissions(directory, fs::Permissions::from_mode(mode)).expect("set");
        refuses();
    }
    fs::set_permissions(directory, fs::Permissions::from_mode(0o755)).expect("set");
    // One of another user than who listens there: only root can set it up.
    if own_user() == 0 {
        chown(directory, Some(1), None).expect("given");
        refuses();
        chown(directory, Some(0), None).expect("taken back");
    }
    assert_eq!(way.push_to_address(), Sent::Taken);
}

/// Neither the topic nor the token is seen by a server that is not the one that is meant.
#[test]
fn a_server_without_the_right_certificate_is_told_nothing() {
    let right = certificate();
    let refused = |trusted: &str, name: ServerName<'static>| {
        let (serve, asked) = server(&right, b"HTTP/1.1 200 OK\r\n\r\n");
        let way = Way::new(trusted, PATIENT, serve);
        assert_eq!(way.push(name), Sent::Refused);
        drop(way);
        let asked: Vec<String> = asked.try_iter().collect();
        assert!(
            asked.iter().all(|one| one.starts_with("CONNECT")),
            "{asked:?}"
        );
    };
    let address = || ServerName::IpAddress(ADDRESS.into());
    refused(&pem(&certificate()), address());
    refused(
        &pem(&right),
        ServerName::try_from("one.example.org").expect("a name"),
    );
    refused("", address());
    refused(
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        address(),
    );
}

#[test]
fn a_proxy_that_refuses_or_speaks_otherwise_opens_nothing() {
    for answer in [
        b"HTTP/1.1 403 Forbidden\r\n\r\n".as_slice(),
        &[b'a'; 8 * 1024],
        b"HTTP/1.1 200 OK\r\n\r\nSSH-2.0-OpenSSH\r\n",
        b"",
    ] {
        let way = Way::new(&pem(&certificate()), PATIENT, move |mut client| {
            let _ = head(&mut client);
            let _ = client.write_all(answer);
        });
        assert_eq!(way.push_to_address(), Sent::Refused);
    }
    // The refusal counts, also where the server would answer.
    let certificate = certificate();
    let refusal = b"HTTP/1.1 403 Forbidden\r\n\r\n";
    let (serve, asked) = server_behind(refusal, &certificate, b"HTTP/1.1 200 OK\r\n\r\n");
    let way = Way::new(&pem(&certificate), PATIENT, serve);
    assert_eq!(way.push_to_address(), Sent::Refused);
    drop(way);
    assert!(asked.try_iter().all(|one| one.starts_with("CONNECT")));
}

/// Whoever is there says nothing at any step, and each has an end.
#[test]
fn each_wait_has_an_end() {
    let held = |greeting: &'static [u8]| {
        let (hold, held) = channel();
        let way = Way::new(&pem(&certificate()), SHORT, move |mut client| {
            let _ = client.write_all(greeting);
            let _ = hold.send(client);
        });
        let start = Instant::now();
        assert_eq!(way.push_to_address(), Sent::Refused);
        assert!(start.elapsed() >= SHORT.open);
        drop(held);
    };
    held(b"");
    held(OPEN);
    let certificate = certificate();
    let (serve, _asked) = server(&certificate, b"");
    let bounds = Bounds {
        answer: SHORT.answer,
        ..PATIENT
    };
    let way = Way::new(&pem(&certificate), bounds, serve);
    assert_eq!(way.push_to_address(), Sent::Unknown);
}

/// What a server says without end is not read without end, before the handshake or after it.
#[test]
fn what_a_server_says_is_bounded() {
    let certificate = certificate();
    let endless: &'static [u8] = vec![b'a'; 256 * 1024].leak();
    let (serve, _asked) = server(&certificate, endless);
    let way = Way::new(&pem(&certificate), PATIENT, serve);
    assert_eq!(way.push_to_address(), Sent::Unknown);

    // One that says what it should, and more than it may.
    let (serve, _asked) = server(&certificate, b"HTTP/1.1 200 OK\r\n\r\n");
    let little = Bounds {
        bytes: OPEN.len() + 100,
        ..PATIENT
    };
    let way = Way::new(&pem(&certificate), little, serve);
    assert_eq!(way.push_to_address(), Sent::Refused);

    // Records of a handshake message that never ends.
    let (told, written) = channel();
    let way = Way::new(&pem(&certificate), PATIENT, move |mut client| {
        let _ = client.write_all(OPEN);
        let mut count = 0;
        while client
            .write_all(&[22, 3, 3, 0, 4, 2, 0xff, 0xff, 0xff])
            .is_ok()
            && count < 1 << 20
        {
            count += 9;
        }
        let _ = told.send(count);
    });
    assert_eq!(way.push_to_address(), Sent::Refused);
    assert!(written.recv_timeout(LONG).expect("ended") < 1 << 20);
}

/// Who says too much and then waits is left at once: neither the bytes of a connection nor its time are used up.
#[test]
fn too_long_an_answer_is_not_waited_for() {
    const TOO_LONG: &[u8] = &[b'a'; 2 * ntfy::ANSWER_MAX];
    let start = Instant::now();
    let way = Way::new(&pem(&certificate()), PATIENT, |mut client| {
        let _ = head(&mut client);
        let _ = client.write_all(TOO_LONG);
        let _ = client.read(&mut [0]);
    });
    assert_eq!(way.push_to_address(), Sent::Refused);

    let certificate = certificate();
    let (serve, _asked) = server(&certificate, TOO_LONG);
    let way = Way::new(&pem(&certificate), PATIENT, serve);
    assert_eq!(way.push_to_address(), Sent::Unknown);
    assert!(start.elapsed() < LONG);
}

#[test]
fn a_server_that_speaks_an_older_tls_is_refused() {
    // TLS 1.2 is not compiled, so a hello of the server that takes it is written here.
    let mut hello = vec![22, 3, 3, 0, 42, 2, 0, 0, 38, 3, 3];
    hello.extend([7; 32]);
    hello.extend([0, 0xc0, 0x2b, 0]);
    let way = Way::new(&pem(&certificate()), PATIENT, move |mut client| {
        let _ = client.write_all(OPEN);
        let _ = client.write_all(&hello);
        let _ = client.read(&mut [0; 4096]);
    });
    assert_eq!(way.push_to_address(), Sent::Refused);
}

/// The log says what is wrong, in words of its own.
#[test]
fn a_failure_says_what_is_wrong() {
    let right = certificate();
    let failure =
        |trusted: &str, name: ServerName<'static>, serve: Box<dyn Fn(Blocking) + Send>| {
            let way = Way::new(trusted, PATIENT, serve);
            let to = destination(AlertRecipient::InstanceAdmin, false);
            let opened = way.servers.open(name, &to);
            let opened = way.runtime.block_on(async { timeout(LONG, opened).await });
            opened.expect("in time").map(drop)
        };
    let address = || ServerName::IpAddress(ADDRESS.into());
    let behind = |greeting: &'static [u8]| -> Box<dyn Fn(Blocking) + Send> {
        Box::new(server_behind(greeting, &right, b"").0)
    };
    let says = |answer: &'static [u8]| -> Box<dyn Fn(Blocking) + Send> {
        Box::new(move |mut client: Blocking| {
            let _ = head(&mut client);
            let _ = client.write_all(answer);
            // Until the Core leaves, but where the end is what is looked at.
            while !answer.is_empty() && matches!(client.read(&mut [0; 4096]), Ok(1..)) {}
        })
    };
    let trusted = pem(&right);
    let name = ServerName::try_from("one.example.org").expect("a name");
    let another = pem(&certificate());
    for (trusted, name, serve, expected) in [
        (&trusted, name, behind(OPEN), Failure::OtherName),
        (&another, address(), behind(OPEN), Failure::NotTrusted),
        (
            &String::new(),
            address(),
            behind(OPEN),
            Failure::NoAuthority,
        ),
        (
            &trusted,
            address(),
            behind(b"HTTP/1.1 403 Forbidden\r\n\r\n"),
            Failure::NoTunnel,
        ),
        (
            &trusted,
            address(),
            says(b"HTTP/1.1 200 OK\r\n\r\nSSH-2.0-OpenSSH\r\n"),
            Failure::NotTls,
        ),
        (
            &trusted,
            address(),
            says(&[b'a'; 8 * 1024]),
            Failure::NoProxy,
        ),
        (&trusted, address(), says(b""), Failure::Ended),
    ] {
        assert_eq!(failure(trusted, name, serve), Err(expected));
    }
}

/// A failure is said once, without where the destination is, nor a name in the certificate that its server shows.
#[test]
fn a_failure_is_said_once_and_says_no_place() {
    let other = certificate();
    let (serve, _asked) = server(&other, b"");
    let way = Way::new(&pem(&other), PATIENT, serve);
    let host = "said-once.example.org";
    let mut to = PushDestinationRow {
        host: host.to_owned(),
        topic: "said-once-topic".to_owned(),
        // No other test has the server of a member fail.
        ..destination(AlertRecipient::Member(ella()), false)
    };
    let said = || {
        let lines = log::captured::lines();
        for place in ["said-once", &ADDRESS.to_string()] {
            assert!(!lines.iter().any(|line| line.contains(place)), "{place}");
        }
        let expected = "push: the server of a destination of a member cannot be reached, and is tried again: \
                        its certificate is for another name";
        lines.iter().filter(|line| line.contains(expected)).count()
    };
    assert_eq!(
        way.runtime.block_on(way.servers.send(&to, "text")),
        Sent::Refused
    );
    assert_eq!(said(), 1);
    to.failing_since = Some(crate::push::tests::at_once(to.confirmed_at));
    assert_eq!(
        way.runtime.block_on(way.servers.send(&to, "text")),
        Sent::Refused
    );
    assert_eq!(said(), 1);
}
