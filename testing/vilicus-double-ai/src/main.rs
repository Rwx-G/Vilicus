//! The AI process test double: an AI process that is to exercise the MCP interface of the Core
//! (`doc/architecture-spine.md` AD-12 and AD-15) without a model.
//!
//! A test double is a separate executable under `testing/`, never packaged and run only with
//! `vilicus-testbed` (`doc/prd.md` FR-109, D102). Without an argument it exits with status 0.
//!
//! `stay <socket>` runs as an instance of `vilicus-ai@.service` does: it connects to the socket of its unit, asks
//! the Core over MCP what it speaks and for its tools, and calls one, well and in each way that must be refused
//! (Story 10.1, AC3), with the capability token it is given first (Story 10.2). Before all
//! that it calls the tool until its member is unlocked (Story 10.3). It prints a line for each, then `served`, and stays connected until systemd stops it.
//! `once <socket>` asks for the tools alone, and prints `served` or `refused`.

#![forbid(unsafe_code)]

use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::time::Duration;

use serde_json::Value;
use vilicus_proto::{SocketKind, frame};

/// The tool the testbed lets it call.
const TOOL: &str = "reference.list_items";

/// Where the answer to a call has what the tool gives, and where it has the code of a refusal.
const RECORDS: &str = "/result/structuredContent/records";
const CODE: &str = "/result/structuredContent/code";

/// How often it asks again, a second apart: well within the calls its token is good for.
const CALLS_BEFORE_THE_UNLOCK: u32 = 30;

/// What each request says of its client.
const META: &str = r#""_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"vilicus-double-ai","version":"0"}}"#;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match arguments[..] {
        [] => ExitCode::SUCCESS,
        ["stay", socket] => stay(socket),
        ["once", socket] => once(socket),
        _ => ExitCode::from(2),
    }
}

/// `message` with the capability token `token`.
fn with_token(message: &str, token: &str) -> String {
    let field = format!(r#""_meta":{{"vilicus/capabilityToken":"{token}","#);
    message.replacen(r#""_meta":{"#, &field, 1)
}

fn request(method: &str, params: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":"a","method":"{method}","params":{{{META}{params}}}}}"#)
}

/// A call of `tool` in the shared partition, with the arguments `more` besides.
fn call(tool: &str, more: &str) -> String {
    let arguments = format!(r#"{{"partition":"household"{more}}}"#);
    request(
        "tools/call",
        &format!(r#","name":"{tool}","arguments":{arguments}"#),
    )
}

/// The answer to `message`; `None` when the Core closed the connection.
fn ask(stream: &mut UnixStream, message: &str) -> Option<Value> {
    frame::write_frame(stream, SocketKind::Control, message.as_bytes()).ok()?;
    receive(stream)
}

fn receive(stream: &mut UnixStream) -> Option<Value> {
    let message = frame::read_frame(stream, SocketKind::Control).ok()?;
    serde_json::from_slice(&message).ok()
}

fn stay(socket: &str) -> ! {
    // The Core makes the socket once this process runs.
    let mut stream = loop {
        match UnixStream::connect(socket) {
            Ok(stream) => break stream,
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    let given = receive(&mut stream);
    let token = given
        .as_ref()
        .and_then(|given| given.pointer("/params/token"));
    let token = token.and_then(Value::as_str).unwrap_or_default().to_owned();
    println!("a token: {} digits", token.len());
    let good = call(TOOL, "");
    let called = |stream: &mut UnixStream| ask(stream, &with_token(&good, &token));
    let first = called(&mut stream);
    tell("before the unlock", first, RECORDS);
    for _ in 0..CALLS_BEFORE_THE_UNLOCK {
        let answer = called(&mut stream);
        let code = answer.as_ref().and_then(|answer| answer.pointer(CODE));
        if code.and_then(Value::as_str) != Some("module_unavailable") {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    let version = request("server/discover", "");
    for (what, message, pointer) in [
        ("discover", version.clone(), "/result/supportedVersions/0"),
        (
            "another version",
            version.replace("2026-07-28", "2025-11-25"),
            "/error/code",
        ),
        ("tools", request("tools/list", ""), "/result/tools/0/name"),
        ("call", good.clone(), RECORDS),
        (
            "another tool",
            call("reference.add_item", r#","title":"milk","quantity":1"#),
            CODE,
        ),
        ("no tool", call("reference.none", ""), "/error/code"),
        (
            "an unknown argument",
            call(TOOL, r#","x":1"#),
            "/error/code",
        ),
        (
            "an argument twice",
            call(TOOL, r#","partition":"household""#),
            "/error/code",
        ),
        (
            "an unknown parameter",
            call(TOOL, "").replacen(r#""name""#, r#""x":1,"name""#, 1),
            "/error/code",
        ),
        (
            "an unknown method",
            request("resources/list", ""),
            "/error/code",
        ),
    ] {
        tell(
            what,
            ask(&mut stream, &with_token(&message, &token)),
            pointer,
        );
    }
    for (what, message) in [
        ("without a token", good.clone()),
        ("another token", with_token(&good, &"0".repeat(32))),
    ] {
        tell(what, ask(&mut stream, &message), "/error/data/code");
    }
    println!("served");
    loop {
        std::thread::park();
    }
}

/// Prints what `answer` has at `pointer`, or the code of the refusal that it is instead.
fn tell(what: &str, answer: Option<Value>, pointer: &str) {
    let at = |pointer| answer.as_ref().and_then(|answer| answer.pointer(pointer));
    let found = at(pointer).or_else(|| at(CODE));
    println!("{what}: {}", found.unwrap_or(&Value::Null));
}

fn once(socket: &str) -> ExitCode {
    let answer = UnixStream::connect(socket)
        .ok()
        .and_then(|mut stream| ask(&mut stream, &request("tools/list", "")));
    println!(
        "{}",
        if answer.is_some() {
            "served"
        } else {
            "refused"
        }
    );
    ExitCode::SUCCESS
}
