//! Story 7.5, AC1: what the browser tests are served is the external text of records, as it was stored.

use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use vilicus_proto::SocketKind;
use vilicus_proto::client::ApiError;
use vilicus_proto::frame::{read_message, write_message};
use vilicus_proto::gateway::{ContentTicket, GatewayMessage, GatewayReply, GatewayRequest};
use vilicus_proto::message::{
    FIRST_VERSION, Hello, HelloReply, Message, PEER_PROTOCOL, Request, Response,
};
use vilicus_proto::session::SessionSecret;
use vilicus_types::{ClientError, ClientFacingError, Id, UtcMillis};

/// The session of the browsers of the tests.
const OWN: [u8; 16] = [0x75; 16];

const KIND: SocketKind = SocketKind::Control;

fn ask(stream: &mut UnixStream, session: [u8; 16], id: Id) -> Result<GatewayReply, ClientError> {
    let request = GatewayRequest::FramedContent {
        session: SessionSecret::from_bytes(session),
        id,
        ticket: ContentTicket::from_bytes(id.to_bytes()),
    };
    let request = Request::read(id, request).expect("it reads");
    write_message(stream, KIND, &GatewayMessage::Request(request)).expect("asked");
    let Message::Response(Response { result, .. }) =
        read_message::<GatewayMessage>(stream, KIND).expect("an answer")
    else {
        panic!("no response");
    };
    result
}

#[test]
fn external_text_is_stored_as_such_and_served_by_its_id() {
    let directory =
        std::env::temp_dir().join(format!("vilicus-testbed-external-{}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).expect("made");
    let (contents, socket) = (directory.join("contents.json"), directory.join("core.sock"));
    let texts = json!({ "b": "<script>alert(1)</script>\u{e9}", "a": "x".repeat(8_000) });
    fs::write(&contents, texts.to_string()).expect("written");
    let created = Command::new(env!("CARGO_BIN_EXE_vilicus-testbed"))
        .args(["core", "--create-core-db"])
        .arg(&directory)
        .status();
    assert!(created.expect("started").success());
    let mut core = Command::new(env!("CARGO_BIN_EXE_vilicus-testbed"))
        .args(["core", "--external-content"])
        .args([&directory, &contents, &socket])
        .arg("vilicus.example.org")
        .stdout(Stdio::piped())
        .spawn()
        .expect("started");
    let mut lines = BufReader::new(core.stdout.take().expect("its output")).lines();
    let ids = lines.find_map(|line| line.ok().filter(|line| line.starts_with('{')));
    let ids: Value = serde_json::from_str(&ids.expect("the ids")).expect("JSON");
    let hello = Hello {
        protocol: PEER_PROTOCOL.to_owned(),
        versions: vec![FIRST_VERSION],
        unit: "vilicus-gateway.service".to_owned(),
        build: "test".to_owned(),
    };
    let mut stream = UnixStream::connect(&socket).expect("connected");
    write_message(&mut stream, KIND, &hello).expect("a hello");
    let reply: HelloReply = read_message(&mut stream, KIND).expect("greeted");
    assert_eq!(reply, HelloReply::Accepted(FIRST_VERSION));
    // One member has the session, whatever is asked for.
    let mut members = HashSet::new();
    for name in ["a", "b"] {
        let id = Id::parse(ids[name].as_str().expect("text")).expect("an id");
        let html = texts[name].as_str().expect("text").to_owned();
        let Ok(GatewayReply::ExternalContent(given)) = ask(&mut stream, OWN, id) else {
            panic!("no content of {name}");
        };
        assert_eq!((given.html, given.is_cut), (html, false), "{name}");
        members.insert(given.member);
        let refused = ApiError::NotFound.to_client_error();
        assert_eq!(ask(&mut stream, [1; 16], id), Err(refused), "{name}");
    }
    assert_eq!(members.len(), 1);
    let other = Id::new_v7(UtcMillis::UNIX_EPOCH, [1; 10]).expect("an id");
    let refused = ApiError::NotFound.to_client_error();
    assert_eq!(ask(&mut stream, OWN, other), Err(refused));
    core.kill().expect("killed");
    core.wait().expect("ended");
    let _ = fs::remove_dir_all(&directory);
}
