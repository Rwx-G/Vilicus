//! The plugin test double: a plugin executable that exercises the plugin protocol of the Core
//! (`doc/architecture-spine.md` AD-2 and AD-12) while no shipped plugin exists.
//!
//! A test double is a separate executable under `testing/`, never packaged and run only with
//! `vilicus-testbed` (`doc/prd.md` FR-109, D102). Without an argument it exits with status 0. For the
//! release gate of Story 5.3 it plays a peer of the Core, and the processes that pass for one:
//!
//! - `stay <socket> <unit>` connects as `unit`, prints `served` once the Core answered a `Ping`, and
//!   connects again when the connection ends;
//! - `once <socket> <unit> [admin]` prints `served`, or `refused` with its pid, and ends;
//! - `knock <socket>` connects and ends a second later, without a word;
//! - `leave-a-child <socket> <unit>` ends once served and leaves the connection to a child, which prints
//!   `the child saw the end` when the Core closes it.
//!
//! Story 10.1 gives it the behaviour of a plugin.

#![forbid(unsafe_code)]

use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, ExitCode};
use std::time::Duration;

use vilicus_proto::frame::{read_message, write_message};
use vilicus_proto::message::{
    ADMIN_PROTOCOL, FIRST_VERSION, Hello, HelloReply, Message, PEER_PROTOCOL, RequestBody,
};
use vilicus_proto::wire::{DecodeError, Wire};
use vilicus_proto::{Cbor, FrameError, SocketKind};

const KIND: SocketKind = SocketKind::Control;

/// The body of a request, which the stories of the peers define. The double sends none yet.
#[derive(Debug, PartialEq)]
struct Unspecified(Cbor);

impl Wire for Unspecified {
    fn to_cbor(&self) -> Cbor {
        self.0.clone()
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        Ok(Self(value.clone()))
    }
}

impl RequestBody for Unspecified {
    fn writes(&self) -> bool {
        false
    }
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match arguments[..] {
        [] => {}
        ["stay", socket, unit] => stay(socket, unit),
        ["once", socket, unit] => once(socket, unit, PEER_PROTOCOL),
        ["once", socket, unit, "admin"] => once(socket, unit, ADMIN_PROTOCOL),
        ["knock", socket] => knock(socket),
        ["leave-a-child", socket, unit] => leave_a_child(socket, unit),
        ["wait-for-the-end"] => {
            let _ = io::stdin().read(&mut [0; 1]);
            println!("the child saw the end");
        }
        _ => return ExitCode::from(2),
    }
    ExitCode::SUCCESS
}

/// Connects as `unit` and has a `Ping` answered.
fn served(socket: &str, unit: &str, protocol: &str) -> Result<UnixStream, FrameError> {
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
    write_message(&mut stream, KIND, &Message::<Unspecified, String>::Ping)?;
    let answer: Message<Unspecified, String> = read_message(&mut stream, KIND)?;
    assert_eq!(answer, Message::Pong);
    Ok(stream)
}

fn stay(socket: &str, unit: &str) {
    loop {
        if let Ok(mut stream) = served(socket, unit, PEER_PROTOCOL) {
            println!("served");
            let _ = stream.read(&mut [0; 1]);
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
    let stream = served(socket, unit, PEER_PROTOCOL).expect("served");
    let child = Command::new(std::env::current_exe().expect("this executable"))
        .arg("wait-for-the-end")
        .stdin(OwnedFd::from(stream))
        .spawn();
    std::process::exit(i32::from(child.is_err()));
}
