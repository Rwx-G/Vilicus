//! The client against servers of this test, honest and hostile. The bounds of its waits are the
//! product's: a test that needs one to end takes that long.

use std::net::UdpSocket as Socket;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::runtime::{Builder, Runtime};

use super::message::tests::{
    A, AAAA, ASKED, CNAME, NXDOMAIN, SERVFAIL, TC, answer, record, wire_name,
};
use super::*;

fn runtime() -> Runtime {
    Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime")
}

const HOST: &str = "www.example.org";

fn is_v6(query: &[u8]) -> bool {
    query[query.len() - 3] == u8::try_from(AAAA).expect("a byte")
}

/// The queries that came, each with where it came from.
type Asked = Arc<Mutex<Vec<(SocketAddr, Vec<u8>)>>>;

/// A server on a port of this host, which sends what `say` gives for each query, and keeps the queries
/// and where they came from.
struct Server {
    address: SocketAddr,
    asked: Asked,
}

impl Server {
    fn new(say: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + 'static) -> Self {
        let socket = Socket::bind("127.0.0.1:0").expect("bound");
        let address = socket.local_addr().expect("an address");
        let asked = Asked::default();
        let kept = Arc::clone(&asked);
        std::thread::spawn(move || {
            let mut buffer = [0; 1024];
            while let Ok((length, from)) = socket.recv_from(&mut buffer) {
                let query = buffer[..length].to_vec();
                kept.lock().expect("kept").push((from, query.clone()));
                for message in say(&query) {
                    let _ = socket.send_to(&message, from);
                }
            }
        });
        Self { address, asked }
    }

    /// One that says 9.9.9.9 to the first family and nothing of the second.
    fn honest() -> Self {
        Self::new(|query| vec![honest(query)])
    }

    fn asked(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        self.asked.lock().expect("asked").clone()
    }
}

fn honest(query: &[u8]) -> Vec<u8> {
    let records = match is_v6(query) {
        true => vec![],
        false => vec![record(&ASKED, A, &[9, 9, 9, 9])],
    };
    answer(query, 0, &records)
}

fn client(servers: &[&Server]) -> DnsClient {
    DnsClient {
        servers: Servers::At(servers.iter().map(|server| server.address).collect()),
    }
}

fn resolve(servers: &[&Server]) -> Found {
    runtime().block_on(client(servers).resolve(HOST))
}

fn nine() -> Found {
    Ok(vec!["9.9.9.9".parse().expect("ip")])
}

#[test]
fn both_families_are_asked_for_and_given() {
    let server = Server::new(|query| {
        let records = match is_v6(query) {
            true => vec![record(&ASKED, AAAA, &[0x20; 16])],
            false => vec![
                record(&ASKED, CNAME, &wire_name("edge.test")),
                record(&wire_name("edge.test"), A, &[9, 9, 9, 9]),
            ],
        };
        vec![answer(query, 0, &records)]
    });
    let mut found = resolve(&[&server]).expect("addresses");
    found.sort();
    let expected: [IpAddr; 2] = [[9, 9, 9, 9].into(), [0x20; 16].into()];
    assert_eq!(found, expected);
}

/// The name as it was asked for, with no other tried after it.
#[test]
fn a_name_that_does_not_exist_is_asked_for_once_as_it_is() {
    let server = Server::new(|query| vec![answer(query, NXDOMAIN, &[])]);
    assert_eq!(resolve(&[&server]), Err(LookupError::NoAddress));
    let asked = server.asked();
    assert_eq!(asked.len(), 2, "one for each family");
    for (_, query) in asked {
        assert_eq!(query[12..query.len() - 4], wire_name(HOST));
    }
    let none = Server::new(|query| vec![answer(query, 0, &[])]);
    assert_eq!(resolve(&[&none]), Err(LookupError::NoAddress));
}

/// For the household's own names: what one family did not say is not taken for none.
#[test]
fn a_whole_answer_has_both_families() {
    let six = |query: &[u8]| answer(query, 0, &[record(&ASKED, AAAA, &[0x20; 16])]);
    let whole = |server: &Server| runtime().block_on(client(&[server]).resolve_whole(HOST));
    let of_both: Found = Ok(vec![[9, 9, 9, 9].into(), [0x20; 16].into()]);

    // One datagram is lost, and asked for again.
    let lost = AtomicUsize::new(0);
    let server = Server::new(move |query| match is_v6(query) {
        true => vec![six(query)],
        false if lost.fetch_add(1, Ordering::SeqCst) == 0 => vec![],
        false => vec![honest(query)],
    });
    assert_eq!(whole(&server), of_both);

    let never = Server::new(move |query| {
        if is_v6(query) {
            vec![six(query)]
        } else {
            vec![]
        }
    });
    assert_eq!(whole(&never), Err(LookupError::Failed));
    assert_eq!(resolve(&[&never]), Ok(vec![[0x20; 16].into()]));

    // That there is none is an answer.
    for code in [0, NXDOMAIN] {
        let none = Server::new(move |query| match is_v6(query) {
            true => vec![answer(query, code, &[])],
            false => vec![honest(query)],
        });
        assert_eq!(whole(&none), nine());
    }
}

/// Neither the ids nor the ports of many queries can be told from one another.
#[test]
fn each_query_has_a_port_and_an_id_of_its_own() {
    let server = Server::honest();
    let client = client(&[&server]);
    let runtime = runtime();
    for _ in 0..32 {
        assert_eq!(runtime.block_on(client.resolve(HOST)), nine());
    }
    let asked = server.asked();
    let distinct = |mut values: Vec<u16>| {
        values.sort_unstable();
        values.dedup();
        values.len()
    };
    let ids: Vec<_> = asked
        .iter()
        .map(|(_, query)| u16::from_be_bytes([query[0], query[1]]))
        .collect();
    let steps: Vec<_> = ids
        .windows(2)
        .map(|two| two[1].wrapping_sub(two[0]))
        .collect();
    assert!(distinct(ids) > 56, "of 64");
    assert!(distinct(steps) > 56, "they do not count up");
    assert!(distinct(asked.iter().map(|(from, _)| from.port()).collect()) > 32);
}

/// Forged answers come before the right one: with another id, for another name, of another type.
#[test]
fn an_answer_to_something_else_is_passed_over() {
    let server = Server::new(|query| {
        let forged = |change: fn(&mut Vec<u8>)| {
            let mut message = answer(query, 0, &[record(&ASKED, A, &[6, 6, 6, 6])]);
            change(&mut message);
            message
        };
        vec![
            forged(|message| message[0] ^= 1),
            forged(|message| message[13] = b'x'),
            forged(|message| message[2] = 1),
            b"short".to_vec(),
            honest(query),
        ]
    });
    assert_eq!(resolve(&[&server]), nine());
}

/// The kernel gives the socket nothing that another address sent, whatever it holds.
#[test]
fn an_answer_from_another_address_never_arrives() {
    let elsewhere = Socket::bind("127.0.0.1:0").expect("bound");
    let server = Socket::bind("127.0.0.1:0").expect("bound");
    let address = server.local_addr().expect("an address");
    std::thread::spawn(move || {
        let mut buffer = [0; 1024];
        while let Ok((length, from)) = server.recv_from(&mut buffer) {
            let query = &buffer[..length];
            let forged = answer(query, 0, &[record(&ASKED, A, &[6, 6, 6, 6])]);
            let _ = elsewhere.send_to(&forged, from);
            std::thread::sleep(Duration::from_millis(50));
            let _ = server.send_to(&honest(query), from);
        }
    });
    let client = DnsClient {
        servers: Servers::At(vec![address]),
    };
    assert_eq!(runtime().block_on(client.resolve(HOST)), nine());
}

/// A forger who floods one port gets no more guesses there than the bound, then the next begins anew.
#[test]
fn a_flood_of_strangers_moves_the_question_to_another_port() {
    let server = Server::new(|query| {
        let mut wrong = honest(query);
        wrong[0] ^= 1;
        let mut said = vec![wrong; MAX_STRANGERS];
        said.push(honest(query));
        said
    });
    assert_eq!(resolve(&[&server]), Err(LookupError::Failed));
    assert_eq!(server.asked().len(), 2 * ROUNDS);
}

#[test]
fn a_server_that_fails_leaves_the_question_to_the_next() {
    for wrong in [
        |query: &[u8]| answer(query, SERVFAIL, &[]),
        |query: &[u8]| answer(query, 0, &[record(&[0xc0, 0xff], A, &[9, 9, 9, 9])]),
        |query: &[u8]| {
            // Longer than a datagram may be.
            let mut long = honest(query);
            long.resize(MAX_DATAGRAM + 1, 0);
            long
        },
    ] {
        let (bad, good) = (
            Server::new(move |query| vec![wrong(query)]),
            Server::honest(),
        );
        assert_eq!(resolve(&[&bad, &good]), nine());
        assert_eq!(good.asked().len(), 2);
    }
    let silent = Server::new(|_| vec![]);
    let good = Server::honest();
    assert_eq!(resolve(&[&silent, &good]), nine());
}

/// The second family is not waited for as long as a server may take.
#[test]
fn a_family_without_an_answer_delays_the_other_a_little() {
    let server = Server::new(|query| match is_v6(query) {
        true => vec![],
        false => vec![honest(query)],
    });
    let start = Instant::now();
    assert_eq!(resolve(&[&server]), nine());
    assert!(start.elapsed() < ATTEMPT, "{:?}", start.elapsed());
}

/// A server that truncates every answer over UDP, and says over TCP what `say` gives: the bytes of the
/// connection.
fn truncating(say: impl Fn(&[u8]) -> Vec<u8> + Send + 'static) -> (Server, Arc<AtomicUsize>) {
    // Another test may have that port over TCP.
    let (udp, tcp) = std::iter::repeat_with(|| {
        let udp = Server::new(|query| vec![answer(query, TC, &[])]);
        let tcp = std::net::TcpListener::bind(udp.address);
        tcp.map(|tcp| (udp, tcp))
    })
    .take(100)
    .find_map(Result::ok)
    .expect("the same port");
    let count = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&count);
    std::thread::spawn(move || {
        for mut stream in tcp.incoming().flatten() {
            counted.fetch_add(1, Ordering::Relaxed);
            let mut length = [0; 2];
            stream.read_exact(&mut length).expect("a length");
            let mut query = vec![0; usize::from(u16::from_be_bytes(length))];
            stream.read_exact(&mut query).expect("a query");
            let _ = io::Write::write_all(&mut stream, &say(&query));
        }
    });
    (udp, count)
}

/// The bytes a server says for a query.
type Say = fn(&[u8]) -> Vec<u8>;

fn streamed(message: &[u8]) -> Vec<u8> {
    let length = u16::try_from(message.len()).expect("short");
    [&length.to_be_bytes(), message].concat()
}

#[test]
fn a_truncated_answer_is_asked_for_over_tcp() {
    let (server, count) = truncating(|query| streamed(&honest(query)));
    assert_eq!(resolve(&[&server]), nine());
    assert_eq!(count.load(Ordering::Relaxed), 2);
}

#[test]
fn a_hostile_answer_over_tcp_gives_nothing() {
    let cases: [Say; 6] = [
        |query| streamed(&answer(query, TC, &[])),
        |query| {
            let mut other = honest(query);
            other[0] ^= 1;
            streamed(&other)
        },
        // More than is read, and less than was said.
        |_| u16::MAX.to_be_bytes().to_vec(),
        |query| {
            let mut cut = streamed(&honest(query));
            cut.pop();
            cut
        },
        |_| vec![],
        // Right but for its length.
        |query| {
            let mut long = honest(query);
            long.resize(MAX_STREAMED + 1, 0);
            streamed(&long)
        },
    ];
    for say in cases {
        let (server, _) = truncating(say);
        assert_eq!(resolve(&[&server]), Err(LookupError::Failed));
    }
}

/// Dropped, a lookup leaves no socket behind: its port can be bound again.
#[test]
fn a_lookup_given_up_closes_its_sockets() {
    let silent = Server::new(|_| vec![]);
    let runtime = runtime();
    let client = client(&[&silent]);
    let given_up = Duration::from_millis(200);
    let ended = runtime.block_on(async { timeout(given_up, client.resolve(HOST)).await });
    assert!(ended.is_err());
    let asked = silent.asked();
    assert_eq!(asked.len(), 2);
    for (from, _) in asked {
        // Another test may have it now, and ends.
        let start = Instant::now();
        while let Err(error) = Socket::bind(("0.0.0.0", from.port())) {
            assert!(start.elapsed() < Duration::from_secs(20), "held: {error}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[test]
fn the_servers_are_those_of_the_file_beyond_the_host() {
    let text = "# nameserver 192.0.2.1\nsearch example.org\nnameserver 127.0.0.53\n\
                nameserver ::1\nnameserver 192.0.2.2\n  nameserver\t2001:db8::53 # x\n\
                nameserver fe80::1%eth0\nnameserver x\nnameserver 192.0.2.3\nnameserver 192.0.2.4\n";
    let found: Vec<_> = name_servers(text).iter().map(ToString::to_string).collect();
    assert_eq!(found, ["192.0.2.2:53", "[2001:db8::53]:53", "192.0.2.3:53"]);
    let directory = std::env::temp_dir().join(format!("vilicus-dns-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("made");
    let (one, two) = (directory.join("one"), directory.join("two"));
    let client = DnsClient {
        servers: Servers::Of(vec![one.clone(), two.clone()]),
    };
    assert!(client.servers().is_empty(), "no file");
    let resolved = runtime().block_on(client.resolve(HOST));
    assert_eq!(resolved, Err(LookupError::NoServer));
    std::fs::write(&one, "nameserver 127.0.0.53\n").expect("written");
    std::fs::write(&two, "nameserver 192.0.2.7\n").expect("written");
    let expected: SocketAddr = "192.0.2.7:53".parse().expect("an address");
    assert_eq!(client.servers(), [expected]);
}

#[test]
fn what_the_fuzz_target_runs_takes_any_bytes() {
    for data in [&b""[..], &[1], &[0xff; 700]] {
        read_answer(data);
    }
}
