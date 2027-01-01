//! The plugin test double: a plugin executable that exercises the plugin protocol of the Core
//! (`doc/architecture-spine.md` AD-2 and AD-12) while no shipped plugin exists.
//!
//! A test double is a separate executable under `testing/`, never packaged and run only with
//! `vilicus-testbed` (`doc/prd.md` FR-109, D102). Without an argument and under its own name it exits with
//! status 0. Installed as `/usr/lib/vilicus/plugins/<name>`, where the unit template looks for a plugin, it is
//! the plugin of that name: it connects to the socket of its unit and stays, as `stay` does (Story 10.1). For
//! the release gates it also plays the processes that pass for a peer, or break the protocol:
//!
//! - `stay <socket> <unit>` connects as `unit`, prints `served` once the Core answered a `Ping`, and
//!   connects again when the connection ends;
//! - `once <socket> <unit> [admin]` prints `served`, or `refused` with its pid, and ends;
//! - `knock <socket>` connects and ends a second later, without a word;
//! - `leave-a-child <socket> <unit>` ends once served and leaves the connection to a child, which prints
//!   `the child saw the end` when the Core closes it;
//! - `break <socket> <unit>` sends, each on a connection of its own, first frames that are no `Hello`, a
//!   frame above the maximum, of which only the length exists, and a request of MCP as the first frame, without
//!   a frame, and after a `Hello`. It prints `<what>: closed` for each the Core closed without an answer to it,
//!   and `<what>: not refused` otherwise.
//!
//! Where the Core gives it a capability token, `stay` calls the tool it is for, another one and none with it, then the
//! first without, and prints what it is answered (Stories 10.2 and 10.3). Before that it calls the tool until its member is
//! unlocked, and after it asks for what an earlier run of it stored, prints whether there is anything, and stores it again
//! (Story 10.13).

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::Duration;

use vilicus_proto::capability_token::CapabilityToken;
use vilicus_proto::frame::{read_message, write_message};
use vilicus_proto::mcp::{Arguments, Object};
use vilicus_proto::message::{
    ADMIN_PROTOCOL, FIRST_VERSION, Hello, HelloReply, PEER_PROTOCOL, Request,
};
use vilicus_proto::plugin::{CallTool, PluginMessage, PluginReply, PluginRequest};
use vilicus_proto::plugin_state::{StateName, StateReply, StateRequest, StateValue};
use vilicus_proto::{FrameError, SocketKind};
use vilicus_types::{Id, UtcMillis};

const KIND: SocketKind = SocketKind::Control;

/// The name of this executable, and where its unit has the socket of the Core.
const OWN_NAME: &str = env!("CARGO_BIN_NAME");
const SOCKET: &str = "/run/vilicus/peer/core.sock";

/// The tool the testbed lets it call, and one that it does not.
const TOOL: &str = "reference.list_items";
const OTHER_TOOL: &str = "reference.add_item";

/// How often it asks again, a second apart: well within the calls its token is good for.
const CALLS_BEFORE_THE_UNLOCK: u32 = 30;

/// What it keeps in its state, which the gate looks for on the disk.
const KEPT: &[u8] = b"a-secret-of-the-double";

/// What an MCP client says first, as JSON-RPC 2.0.
const MCP: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match arguments[..] {
        [] => {
            let name = std::env::current_exe().ok();
            let name = name.as_deref().and_then(Path::file_name);
            if let Some(plugin) = name.and_then(|name| name.to_str())
                && plugin != OWN_NAME
            {
                stay(SOCKET, &format!("vilicus-plugin@{plugin}.service"));
            }
        }
        ["stay", socket, unit] => stay(socket, unit),
        ["once", socket, unit] => once(socket, unit, PEER_PROTOCOL),
        ["once", socket, unit, "admin"] => once(socket, unit, ADMIN_PROTOCOL),
        ["knock", socket] => knock(socket),
        ["break", socket, unit] => break_the_protocol(socket, unit),
        ["leave-a-child", socket, unit] => leave_a_child(socket, unit),
        ["wait-for-the-end"] => {
            let _ = io::stdin().read(&mut [0; 1]);
            println!("the child saw the end");
        }
        _ => return ExitCode::from(2),
    }
    ExitCode::SUCCESS
}

/// Connects as `unit` and has a `Ping` answered. A capability token may come before the answer.
fn served(
    socket: &str,
    unit: &str,
    protocol: &str,
) -> Result<(UnixStream, Option<CapabilityToken>), FrameError> {
    let mut stream = greeted(socket, unit, protocol)?;
    write_message(&mut stream, KIND, &PluginMessage::Ping)?;
    let mut given = None;
    loop {
        match read_message(&mut stream, KIND)? {
            PluginMessage::Token(token) => given = Some(token),
            PluginMessage::Pong => return Ok((stream, given)),
            other => panic!("{other:?}"),
        }
    }
}

/// What the Core answers to a call of `tool` with `token`, whose arguments are right.
fn call(
    stream: &mut UnixStream,
    tool: &str,
    token: Option<CapabilityToken>,
) -> Result<String, FrameError> {
    let id = |number| Id::new_v7(UtcMillis::UNIX_EPOCH, [number; 10]).expect("an id");
    let mut given = Object::new();
    given.insert("partition".to_owned(), "household".into());
    if tool == OTHER_TOOL {
        given.insert("title".to_owned(), "milk".into());
        given.insert("quantity".to_owned(), 1.into());
    }
    let body = CallTool {
        token,
        name: tool.to_owned(),
        arguments: Arguments::of(&given).expect("JSON"),
    };
    let request = PluginRequest::Call(body);
    let request = Request::write(id(1), id(2).into(), request).expect("a call writes");
    Ok(match answer(stream, request)? {
        Ok(PluginReply::Returned(returned)) => returned.as_json().to_owned(),
        Ok(other) => panic!("{other:?}"),
        Err(code) => code,
    })
}

/// What the Core answers to `request`, or the code of its refusal.
fn answer(
    stream: &mut UnixStream,
    request: Request<PluginRequest>,
) -> Result<Result<PluginReply, String>, FrameError> {
    write_message(stream, KIND, &PluginMessage::Request(request))?;
    match read_message(stream, KIND)? {
        PluginMessage::Response(response) => {
            Ok(response.result.map_err(|error| error.code.to_string()))
        }
        other => panic!("{other:?}"),
    }
}

/// Asks for what an earlier run stored, then stores it again. Gives a word on each.
fn state(stream: &mut UnixStream) -> Result<[String; 2], FrameError> {
    let id = |number| Id::new_v7(UtcMillis::UNIX_EPOCH, [number; 10]).expect("an id");
    let name = StateName::parse("kept").expect("a name");
    let get = PluginRequest::State(StateRequest::Get(name.clone()));
    let get = Request::read(id(3), get).expect("it reads");
    let found = match answer(stream, get)? {
        Ok(PluginReply::State(StateReply::Found(value))) if value.as_bytes() == KEPT => {
            "kept".to_owned()
        }
        Ok(PluginReply::State(StateReply::Absent)) => "absent".to_owned(),
        Ok(other) => panic!("{other:?}"),
        Err(code) => code,
    };
    let value = StateValue::new(KEPT.to_vec()).expect("short");
    let put = PluginRequest::State(StateRequest::Put { name, value });
    let put = Request::write(id(4), id(5).into(), put).expect("it writes");
    let stored = match answer(stream, put)? {
        Ok(PluginReply::State(StateReply::Stored)) => "stored".to_owned(),
        Ok(other) => panic!("{other:?}"),
        Err(code) => code,
    };
    Ok([found, stored])
}

/// Connects as `unit` and has its `Hello` accepted.
fn greeted(socket: &str, unit: &str, protocol: &str) -> Result<UnixStream, FrameError> {
    let mut stream = UnixStream::connect(socket).map_err(FrameError::Io)?;
    let hello = Hello {
        protocol: protocol.to_owned(),
        versions: vec![FIRST_VERSION],
        unit: unit.to_owned(),
        build: env!("CARGO_PKG_VERSION").to_owned(),
    };
    write_message(&mut stream, KIND, &hello)?;
    let reply: HelloReply = read_message(&mut stream, KIND)?;
    if reply != HelloReply::Accepted(FIRST_VERSION) {
        return Err(FrameError::Io(io::ErrorKind::PermissionDenied.into()));
    }
    Ok(stream)
}

fn break_the_protocol(socket: &str, unit: &str) {
    let ping = PluginMessage::Ping;
    let ping = vilicus_proto::wire::encode(&ping).expect("encoded");
    let too_large = (KIND.max_message_len() + 1).to_be_bytes();
    for (what, sent) in [
        ("another first frame", framed(&ping)),
        ("a frame too large", too_large.to_vec()),
        ("MCP in a frame", framed(MCP)),
        ("MCP without a frame", MCP.to_vec()),
    ] {
        let stream = UnixStream::connect(socket).expect("connected");
        tell_whether_closed(what, stream, &sent);
    }
    let mut stream = greeted(socket, unit, PEER_PROTOCOL).expect("a Hello accepted");
    // The Core gives a token as the connection begins, before it closes it.
    let given = read_message(&mut stream, KIND).expect("a token");
    assert!(matches!(given, PluginMessage::Token(_)), "{given:?}");
    tell_whether_closed("MCP after a Hello", stream, &framed(MCP));
}

fn framed(message: &[u8]) -> Vec<u8> {
    let length = u32::try_from(message.len()).expect("short").to_be_bytes();
    [&length, message].concat()
}

/// Sends `sent`: the Core must close the connection within seconds, after at most the word that it refuses a
/// `Hello`.
fn tell_whether_closed(what: &str, mut stream: UnixStream, sent: &[u8]) {
    stream
        .set_read_timeout(Some(Duration::from_secs(4)))
        .expect("set");
    let _ = stream.write_all(sent);
    let mut answered = Vec::new();
    let is_closed = match stream.read_to_end(&mut answered) {
        Ok(_) => true,
        Err(error) => error.kind() == io::ErrorKind::ConnectionReset,
    };
    let refusal = read_message::<HelloReply>(&mut answered.as_slice(), KIND);
    let is_refusal = answered.is_empty() || matches!(refusal, Ok(HelloReply::Refused(_)));
    let outcome = if is_closed && is_refusal {
        "closed"
    } else {
        "not refused"
    };
    println!("{what}: {outcome}");
}

fn stay(socket: &str, unit: &str) -> ! {
    loop {
        if let Ok((mut stream, given)) = served(socket, unit, PEER_PROTOCOL) {
            println!("served");
            let given = given.or_else(|| match read_message(&mut stream, KIND) {
                Ok(PluginMessage::Token(token)) => Some(token),
                _ => None,
            });
            if given.is_some() {
                if let Ok(answer) = call(&mut stream, TOOL, given.clone()) {
                    println!("before the unlock: {answer}");
                }
                for _ in 0..CALLS_BEFORE_THE_UNLOCK {
                    let answer = call(&mut stream, TOOL, given.clone());
                    if !answer.is_ok_and(|answer| answer == "module_unavailable") {
                        break;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                for (what, tool, token) in [
                    ("call", TOOL, given.clone()),
                    ("another tool", OTHER_TOOL, given.clone()),
                    ("no tool", "reference.none", given),
                    ("without a token", TOOL, None),
                ] {
                    if let Ok(answer) = call(&mut stream, tool, token) {
                        println!("{what}: {answer}");
                    }
                }
                if let Ok([found, stored]) = state(&mut stream) {
                    println!("state: {found}, then {stored}");
                }
                let _ = stream.read(&mut [0; 1]);
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The Core has the time to take the pidfd of this process, which is gone when it looks at it.
fn knock(socket: &str) {
    let _stream = UnixStream::connect(socket).expect("connected");
    std::thread::sleep(Duration::from_secs(1));
}

fn once(socket: &str, unit: &str, protocol: &str) {
    match served(socket, unit, protocol) {
        Ok(_) => println!("served"),
        Err(error) => println!("refused, pid {}: {error}", std::process::id()),
    }
}

fn leave_a_child(socket: &str, unit: &str) -> ! {
    // The Core makes the socket once this process runs.
    let stream = loop {
        match served(socket, unit, PEER_PROTOCOL) {
            Ok((stream, _)) => break stream,
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    let child = Command::new(std::env::current_exe().expect("this executable"))
        .arg("wait-for-the-end")
        .stdin(OwnedFd::from(stream))
        .spawn();
    std::process::exit(i32::from(child.is_err()));
}
