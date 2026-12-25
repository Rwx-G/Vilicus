//! Story 7.8 over real sockets: the change stream of a session as its client gets it (AC1, AC2), and that the streams
//! take nothing from the requests beside them.

use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;

use vilicus_proto::changes::{HeldStream, MAX_STREAMS, OpenedStream, StreamId, StreamNews};
use vilicus_proto::client::{Changed, ChangedRecord};

use super::*;
use crate::changes::STREAMS_OF_ONE_PEER;
use crate::test_support::state;

const CHANGES: &str = "/api/v1/changes";
const STATE: &str = "/api/v1/session";

/// What the Core of a test does with the question of the streams.
#[derive(Default)]
struct Script {
    /// What it answers next, once there is something.
    answers: Mutex<VecDeque<Vec<StreamNews>>>,
    /// It leaves whenever it is asked.
    is_away: AtomicBool,
}

impl Script {
    fn say(&self, answer: Vec<StreamNews>) {
        self.answers.lock().expect("the script").push_back(answer);
    }
}

/// A Core that opens a stream for whoever asks, and answers the question about them as the script says. The request for
/// the session takes `wait`.
fn core_with_streams(wait: Duration) -> (FakeCore, Arc<Script>) {
    let script = Arc::<Script>::default();
    let (next, opened, questions) = (
        Arc::clone(&script),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
    );
    let core = FakeCore::answering(move |request| {
        Some(Ok(match request {
            GatewayRequest::Listeners { .. } => GatewayReply::Listeners(NOT_SET_UP),
            GatewayRequest::Changes { .. } => {
                let own = questions.fetch_add(1, SeqCst);
                loop {
                    if questions.load(SeqCst) != own + 1 {
                        break GatewayReply::Changes(Vec::new());
                    }
                    if next.is_away.load(SeqCst) {
                        return None;
                    }
                    if let Some(answer) = next.answers.lock().expect("the script").pop_front() {
                        break GatewayReply::Changes(answer);
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            GatewayRequest::InSession {
                request: SessionRequest::Changes,
                ..
            } => GatewayReply::StreamOpened(OpenedStream {
                stream: stream(opened.fetch_add(1, SeqCst)),
                first: Changed {
                    everything: true,
                    records: Vec::new(),
                },
            }),
            GatewayRequest::InSession { .. } => {
                std::thread::sleep(wait);
                GatewayReply::Session(state())
            }
            other => panic!("{other:?}"),
        }))
    });
    (core, script)
}

/// The stream that was opened as number `index`.
fn stream(index: usize) -> StreamId {
    StreamId::from_bytes([u8::try_from(index).expect("small"); 16])
}

fn proxy(core: &FakeCore, change: impl Fn(&mut HttpLimits)) -> Gateway {
    Gateway::new(&[Kind::Proxy], None, core.socket.clone(), with_http(change))
}

fn ask(client: &mut (impl Write + ?Sized), path: &str) {
    let lines = session_lines();
    let request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{lines}\r\n\r\n");
    client.write_all(request.as_bytes()).expect("written");
}

/// Reads until `end` is there, and gives all that came.
fn read_to(client: &mut (impl Read + ?Sized), end: &str) -> String {
    let (mut all, mut byte) = (Vec::new(), [0; 1]);
    while !all.ends_with(end.as_bytes()) {
        let count = client.read(&mut byte).expect("it comes in time");
        assert!(count > 0, "ended after {}", String::from_utf8_lossy(&all));
        all.extend_from_slice(&byte);
    }
    String::from_utf8(all).expect("text")
}

const FIRST: &str = "data: {\"everything\":true,\"records\":[]}\n\n";

/// The end of an answer that is sent in pieces.
const LAST: &str = "\r\n0\r\n\r\n";

/// Opens a stream, and gives the head of its answer.
fn open(client: &mut (impl Read + Write)) -> String {
    ask(client, CHANGES);
    read_to(client, FIRST)
}

fn questions(core: &FakeCore) -> Vec<Vec<HeldStream>> {
    let open = |request| match request {
        GatewayRequest::Changes { open } => Some(open),
        _ => None,
    };
    core.asked().into_iter().filter_map(open).collect()
}

fn wait_for_question(core: &FakeCore, open: &[HeldStream]) {
    wait_until("a question about these streams", || {
        questions(core).last().is_some_and(|last| last == open)
    });
}

const fn held(stream: StreamId, told: u64) -> HeldStream {
    HeldStream { stream, told }
}

fn news(stream: StreamId, number: u64, changed: Option<Changed>) -> Vec<StreamNews> {
    vec![StreamNews {
        stream,
        number,
        changed,
    }]
}

/// AC1 and AC2: the head and the first event come at once, then what the Core says, and the end leaves the connection
/// for the next request.
#[test]
fn a_stream_says_what_the_core_says_until_it_is_over() {
    let (core, script) = core_with_streams(Duration::ZERO);
    let gateway = proxy(&core, |_| {});
    let mut client = gateway.tcp();
    let head = open(&mut client).to_lowercase();
    assert!(head.starts_with("http/1.1 200 "), "{head}");
    for line in [
        "content-type: text/event-stream\r\n",
        "cache-control: no-store\r\n",
        "x-accel-buffering: no\r\n",
        "x-content-type-options: nosniff\r\n",
        "transfer-encoding: chunked\r\n",
    ] {
        assert!(head.contains(line), "{line} in {head}");
    }
    let (own, id) = (stream(0), member());
    wait_for_question(&core, &[held(own, 0)]);
    let changed = Changed {
        everything: false,
        records: vec![ChangedRecord { id, version: 3 }],
    };
    script.say(news(own, 3, Some(changed)));
    let told = read_to(&mut client, "\n\n");
    let expected =
        format!("{{\"everything\":false,\"records\":[{{\"id\":\"{id}\",\"version\":\"3\"}}]}}");
    assert!(told.ends_with(&format!("data: {expected}\n\n")), "{told}");
    // The Core learns that it was told.
    wait_for_question(&core, &[held(own, 3)]);
    // What is not of this stream is nobody's.
    script.say(news(stream(9), 1, None));
    wait_until("the question after it", || questions(&core).len() == 3);
    script.say(news(own, 3, None));
    assert_eq!(read_to(&mut client, LAST), "\r\n0\r\n\r\n");
    ask(&mut client, STATE);
    assert!(read_to(&mut client, "\r\n\r\n").starts_with("HTTP/1.1 200 "));
    // Nobody reads one, so nothing is asked.
    let count = questions(&core).len();
    std::thread::sleep(SHORT);
    assert_eq!(questions(&core).len(), count);
}

/// D186: the answer that stays open holds the browser to HTTPS as every other does, once the setup ended.
#[test]
fn a_stream_holds_the_browser_to_https() {
    let core = FakeCore::answering(|request| {
        Some(Ok(match request {
            GatewayRequest::Listeners { .. } => GatewayReply::Listeners(ListenerState {
                bootstrap_complete: true,
                naming: named("home.example.org"),
                ..NOT_SET_UP
            }),
            GatewayRequest::InSession { .. } => GatewayReply::StreamOpened(OpenedStream {
                stream: stream(0),
                first: Changed {
                    everything: true,
                    records: Vec::new(),
                },
            }),
            _ => GatewayReply::Changes(Vec::new()),
        }))
    });
    let gateway = proxy(&core, |_| {});
    let mut client = gateway.tcp();
    let lines = session_lines();
    let request = format!("GET {CHANGES} HTTP/1.1\r\nHost: home.example.org\r\n{lines}\r\n\r\n");
    client.write_all(request.as_bytes()).expect("written");
    let head = read_to(&mut client, FIRST).to_lowercase();
    assert!(
        head.contains("content-type: text/event-stream\r\n"),
        "{head}"
    );
    assert!(head.contains("\r\nstrict-transport-security: "), "{head}");
}

/// Another stream is asked about at once, beside the question that waits.
#[test]
fn a_stream_is_asked_about_as_it_opens() {
    let (core, _) = core_with_streams(Duration::ZERO);
    let gateway = proxy(&core, |_| {});
    let mut clients: Vec<_> = (0..5).map(|_| gateway.tcp()).collect();
    for (index, client) in clients.iter_mut().enumerate() {
        open(client);
        wait_until("a question about all of them", || {
            questions(&core).last().is_some_and(|last| {
                let mut asked: Vec<bool> = vec![false; index + 1];
                for held in last {
                    asked[(0..=index)
                        .find(|one| stream(*one) == held.stream)
                        .expect("one")] = true;
                }
                asked.iter().all(|is_asked| *is_asked)
            })
        });
    }
}

/// While the Core does not say what there is, nobody would hear of an end: the streams end, and are opened again.
#[test]
fn a_core_that_leaves_ends_every_stream() {
    let (core, script) = core_with_streams(Duration::ZERO);
    let gateway = proxy(&core, |_| {});
    let mut clients = [gateway.tcp(), gateway.tcp()];
    for client in &mut clients {
        open(client);
    }
    // Over the connection there was, and over each other.
    script.is_away.store(true, SeqCst);
    for client in &mut clients {
        read_to(client, LAST);
    }
    script.is_away.store(false, SeqCst);
    let mut client = gateway.tcp();
    open(&mut client);
    wait_for_question(&core, &[held(stream(2), 0)]);
}

/// The places of ordinary requests are theirs, however many streams there are and however long their question waits,
/// and the streams of one device leave places to the others.
#[test]
fn streams_take_no_place_of_a_request() {
    let wait = Duration::from_millis(200);
    let certificate = Certificate::of_loopback();
    let (core, _) = core_with_streams(wait);
    let kinds = [Kind::Proxy, Kind::Https];
    let gateway = Gateway::new(&kinds, Some(&certificate), core.socket.clone(), LIMITS);
    let to_https = || {
        let stream = connect(gateway.addresses[1], &certificate, Offer::default());
        stream.expect("connected")
    };
    let mut of_device: Vec<_> = (0..STREAMS_OF_ONE_PEER).map(|_| to_https()).collect();
    for client in &mut of_device {
        open(client);
    }
    let is_busy = |client: &mut dyn ReadWrite| {
        ask(client, CHANGES);
        let head = read_to(client, "\r\n\r\n");
        let body = read_to(client, "}");
        assert!(
            head.starts_with("HTTP/1.1 503 ") == body.contains("core.busy"),
            "{head}{body}"
        );
        head.starts_with("HTTP/1.1 503 ")
    };
    assert!(is_busy(&mut to_https()));
    // Those behind the proxy have no address, and share what is left.
    let rest = MAX_STREAMS - STREAMS_OF_ONE_PEER;
    let mut behind_proxy: Vec<_> = (0..rest).map(|_| gateway.tcp()).collect();
    for client in &mut behind_proxy {
        open(client);
    }
    assert!(is_busy(&mut gateway.tcp()));

    let mut others: Vec<_> = (0..REQUESTS_OF_CLIENTS).map(|_| gateway.tcp()).collect();
    let begun = Instant::now();
    for client in &mut others {
        ask(client, STATE);
    }
    for client in &mut others {
        let head = read_to(client, "\r\n\r\n");
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    }
    assert!(begun.elapsed() >= wait);
    let in_session = |request: &GatewayRequest| {
        matches!(
            request,
            GatewayRequest::InSession {
                request: SessionRequest::State,
                ..
            }
        )
    };
    assert_eq!(
        core.asked()
            .iter()
            .filter(|request| in_session(request))
            .count(),
        REQUESTS_OF_CLIENTS
    );

    // A client that leaves gives its place back.
    drop(of_device.pop());
    wait_until("a place", || !is_busy(&mut to_https()));
}

trait ReadWrite: Read + Write {}

impl<S: Read + Write> ReadWrite for S {}

/// A stream says now and then that it lives, and ends whole with the life of its connection.
#[test]
fn a_stream_gives_signs_of_life_and_ends_with_its_connection() {
    let (core, _) = core_with_streams(Duration::ZERO);
    let gateway = proxy(&core, |http| {
        http.sign_of_life = SHORT / 8;
        http.life = SHORT * 2;
        http.end = SOON * 6;
    });
    let mut client = gateway.tcp();
    let begun = Instant::now();
    open(&mut client);
    let rest = read_to(&mut client, LAST);
    let lasted = begun.elapsed();
    // At SOON the question would have failed, and that ends it too.
    assert!(lasted >= SHORT * 2 && lasted < SOON, "{lasted:?}");
    assert!(rest.matches("3\r\n:\n\n\r\n").count() >= 2, "{rest}");
    assert!(is_ended(&mut client));
}
