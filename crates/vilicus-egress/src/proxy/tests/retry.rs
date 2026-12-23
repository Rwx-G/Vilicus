//! A server that asks for another ClientHello (`crate::handshake`), and a real one: the `openssl` program at
//! both ends, whose client offers a key share the server does not want.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

use super::harness::{Client, Harness, PLUGIN, hello};
use super::{PUBLIC, captured};
use crate::handshake::test_support::retry;

/// As long as `allowed.test`, so that it can take its place in a ClientHello.
const OTHER: &str = "another.test";

/// `sni.*`, after the first ClientHello.
#[test]
fn a_second_client_hello_for_another_host_ends_the_tunnel() {
    let (harness, _core) = Harness::ruled();
    harness.resolver.script("allowed.test", PUBLIC);
    // It came with the first.
    let (mut client, status, _) = harness.connect(PLUGIN, "allowed.test:443");
    assert_eq!(status, 200);
    let both = [hello("allowed.test"), hello(OTHER)].concat();
    client.0.write_all(&both).expect("sent");
    assert_eq!(client.rest().0, b"");
    assert_eq!(harness.received(), b"");
    // It comes later, and what the server says of the first does not matter.
    let mut client = harness.tunnel(PLUGIN, "allowed.test:443");
    client.echo(&hello("allowed.test"));
    client.0.write_all(&hello(OTHER)).expect("sent");
    assert_eq!(client.rest().0, b"");
    let allowed = hello("allowed.test");
    assert_eq!(harness.received(), [&allowed[..], &allowed[..]].concat());
}

/// Ended with the test.
struct Program(Child);

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn openssl(arguments: &[&str]) -> Command {
    let mut command = Command::new("openssl");
    command
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    command
}

/// A TLS server that wants P-256 and answers each line with the line reversed.
fn server(directory: &Path) -> (Program, SocketAddr) {
    let (key, certificate) = (directory.join("key"), directory.join("certificate"));
    let (key, certificate) = (
        key.to_str().expect("text"),
        certificate.to_str().expect("text"),
    );
    let made = openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
    ])
    .args([
        "-nodes",
        "-subj",
        "/CN=allowed.test",
        "-keyout",
        key,
        "-out",
        certificate,
    ])
    .status();
    assert!(made.expect("openssl").success());
    let mut server = openssl(&[
        "s_server",
        "-accept",
        "127.0.0.1:0",
        "-groups",
        "P-256",
        "-rev",
    ])
    .args(["-key", key, "-cert", certificate])
    .spawn()
    .expect("openssl");
    let output = BufReader::new(server.stdout.take().expect("piped"));
    let mut lines = output.lines().map(|line| line.expect("text"));
    let address = lines
        .find_map(|line| line.strip_prefix("ACCEPT ")?.parse().ok())
        .expect("an address");
    // It is not to wait for a reader.
    std::thread::spawn(move || lines.for_each(drop));
    (Program(server), address)
}

type Seen = Arc<Mutex<Vec<u8>>>;

/// Copies what `from` gives to `to`, as `change` makes it, and keeps it. At its end it calls `end`.
fn copy(
    mut from: impl Read + Send + 'static,
    mut to: impl Write + Send + 'static,
    change: impl Fn(&mut Vec<u8>, &[u8]) + Send + 'static,
    end: impl FnOnce() + Send + 'static,
) -> Seen {
    let seen = Seen::default();
    let kept = Arc::clone(&seen);
    std::thread::spawn(move || {
        let mut buffer = vec![0; 64 * 1024];
        while let Ok(count @ 1..) = from.read(&mut buffer) {
            let mut came = buffer[..count].to_vec();
            let mut kept = kept.lock().expect("kept");
            change(&mut came, &kept);
            kept.extend(&came);
            if to.write_all(&came).is_err() {
                break;
            }
        }
        end();
    });
    seen
}

fn holds(seen: &[u8], part: &[u8]) -> bool {
    seen.windows(part.len()).any(|window| window == part)
}

/// Whether the client's line came back, with what it said and heard and what reached the server.
fn exchange(second_name: Option<&'static str>) -> (bool, Vec<u8>, Vec<u8>, Vec<u8>) {
    let (harness, _core) = Harness::ruled();
    harness.resolver.script("allowed.test", PUBLIC);
    let (_server, address) = server(&harness.directory);

    // Between the proxy and the server.
    let way = TcpListener::bind("127.0.0.1:0").expect("bound");
    harness.is_served_by(way.local_addr().expect("an address"));
    let (sender, reached) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (proxy, _) = way.accept().expect("accepted");
        let server = TcpStream::connect(address).expect("connected");
        let twins = (proxy.try_clone(), server.try_clone());
        let _ = sender.send(copy(proxy, server, |_, _| {}, || {}));
        copy(
            twins.1.expect("cloned"),
            twins.0.expect("cloned"),
            |_, _| {},
            || {},
        );
    });

    // Between the client and the proxy.
    let (Client(tunnel), status, _) = harness.connect(PLUGIN, "allowed.test:443");
    assert_eq!(status, 200);
    let front = TcpListener::bind("127.0.0.1:0").expect("bound");
    let front_address = front.local_addr().expect("an address").to_string();
    let mut client = openssl(&["s_client", "-quiet", "-groups", "P-521:P-256"])
        .args(["-servername", "allowed.test", "-connect", &front_address])
        .spawn()
        .map(Program)
        .expect("openssl");
    let (stream, _) = front.accept().expect("accepted");
    let twins: (TcpStream, UnixStream) = (
        stream.try_clone().expect("cloned"),
        tunnel.try_clone().expect("cloned"),
    );
    let said = copy(
        stream,
        tunnel,
        move |came, before| {
            let name = b"allowed.test";
            let at = came.windows(name.len()).position(|window| window == name);
            if let (Some(at), Some(second), false) = (at, second_name, before.is_empty()) {
                came[at..at + name.len()].copy_from_slice(second.as_bytes());
            }
        },
        || {},
    );
    // The client hears that the proxy ended the tunnel.
    let hang_up = twins.0.try_clone().expect("cloned");
    let end = move || drop(hang_up.shutdown(Shutdown::Both));
    let heard = copy(twins.1, twins.0, |_, _| {}, end);
    let mut input = client.0.stdin.take().expect("piped");
    writeln!(input, "through the tunnel").expect("sent");
    let mut line = String::new();
    let output = client.0.stdout.take().expect("piped");
    BufReader::new(output).read_line(&mut line).expect("an end");
    let reached = reached.recv().expect("dialled");
    let bytes = |seen: &Seen| seen.lock().expect("kept").clone();
    let is_back = line == "lennut eht hguorht\n";
    (is_back, bytes(&said), bytes(&heard), bytes(&reached))
}

#[test]
fn a_real_second_client_hello_passes_for_its_host_only() {
    let retry = &retry()[5 + 4 + 2..][..32];
    let (is_back, said, heard, reached) = exchange(None);
    assert!(is_back);
    assert!(holds(&heard, retry), "the server asked again");
    assert_eq!(said, reached);

    let (is_back, said, heard, reached) = exchange(Some(OTHER));
    assert!(!is_back);
    assert!(holds(&heard, retry), "the server asked again");
    assert!(holds(&said, OTHER.as_bytes()));
    assert!(!holds(&reached, OTHER.as_bytes()));
    let reason = "decision=close-tunnel reason=\"SNI does not match the CONNECT host\"";
    assert!(!captured::with(reason).is_empty());
}
