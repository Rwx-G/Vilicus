//! The AI process test double: an AI process that is to exercise the MCP interface of the Core
//! (`doc/architecture-spine.md` AD-12 and AD-15) without a model.
//!
//! A test double is a separate executable under `testing/`, never packaged and run only with
//! `vilicus-testbed` (`doc/prd.md` FR-109, D102). Without an argument it exits with status 0.
//!
//! `stay <socket>` runs as an instance of `vilicus-ai@.service` does: it connects to the socket of its unit,
//! prints `connected`, prints `closed by the Core` when the connection ends, and stays until systemd stops it.
//! It sends nothing: an AI process speaks MCP, which neither the Core nor this double does yet (Story 10.1, AC3).
//! Its client of MCP goes where the end of the connection is waited for.

#![forbid(unsafe_code)]

use std::io::Read;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::time::Duration;

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match arguments[..] {
        [] => ExitCode::SUCCESS,
        ["stay", socket] => stay(socket),
        _ => ExitCode::from(2),
    }
}

fn stay(socket: &str) -> ! {
    // The Core makes the socket once this process runs.
    let mut stream = loop {
        match UnixStream::connect(socket) {
            Ok(stream) => break stream,
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    println!("connected");
    let _ = stream.read(&mut [0; 1]);
    println!("closed by the Core");
    loop {
        std::thread::park();
    }
}
