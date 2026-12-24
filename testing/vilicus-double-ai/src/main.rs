//! The AI process test double: an AI process that is to exercise the MCP interface of the Core
//! (`doc/architecture-spine.md` AD-12 and AD-15) without a model.
//!
//! A test double is a separate executable under `testing/`, never packaged and run only with
//! `vilicus-testbed` (`doc/prd.md` FR-109, D102). Without an argument it exits with status 0.
//!
//! `stay <socket>` runs as an instance of `vilicus-ai@.service` does: it connects to the socket of its unit, asks
//! the Core over MCP what it speaks and for its tools, and calls one, well and in each way that must be refused
//! (Story 10.1, AC3). It prints a line for each, then `served`, and stays connected until systemd stops it.
//! `once <socket>` asks for the tools alone, and prints `served` or `refused`.

#![forbid(unsafe_code)]

use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::time::Duration;

use serde_json::Value;
use vilicus_proto::{SocketKind, frame};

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

fn request(method: &str, params: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":"a","method":"{method}","params":{{{META}{params}}}}}"#)
}

fn call(arguments: &str) -> String {
    request(
        "tools/call",
        &format!(r#","name":"repeat","arguments":{arguments}"#),
    )
}

/// The answer to `message`; `None` when the Core closed the connection.
fn ask(stream: &mut UnixStream, message: &str) -> Option<Value> {
    frame::write_frame(stream, SocketKind::Control, message.as_bytes()).ok()?;
    let answer = frame::read_frame(stream, SocketKind::Control).ok()?;
    serde_json::from_slice(&answer).ok()
}

fn stay(socket: &str) -> ! {
    // The Core makes the socket once this process runs.
    let mut stream = loop {
        match UnixStream::connect(socket) {
            Ok(stream) => break stream,
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    let version = request("server/discover", "");
    for (what, message, pointer) in [
        ("discover", version.clone(), "/result/supportedVersions/0"),
        (
            "another version",
            version.replace("2026-07-28", "2025-11-25"),
            "/error/code",
        ),
        ("tools", request("tools/list", ""), "/result/tools/0/name"),
        (
            "call",
            call(r#"{"text":"milk"}"#),
            "/result/structuredContent/text",
        ),
        (
            "an unknown argument",
            call(r#"{"text":"milk","x":1}"#),
            "/error/code",
        ),
        (
            "an argument twice",
            call(r#"{"text":"milk","text":"bread"}"#),
            "/error/code",
        ),
        (
            "an unknown parameter",
            call(r#"{"text":"milk"},"x":1"#),
            "/error/code",
        ),
        (
            "an unknown method",
            request("resources/list", ""),
            "/error/code",
        ),
    ] {
        let answer = ask(&mut stream, &message);
        let found = answer.as_ref().and_then(|answer| answer.pointer(pointer));
        println!("{what}: {}", found.unwrap_or(&Value::Null));
    }
    println!("served");
    loop {
        std::thread::park();
    }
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
