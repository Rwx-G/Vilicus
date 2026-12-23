//! The executable as systemd starts it: its command line, and what a caller it does not know is told.

use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

fn helper() -> Command {
    Command::new(env!("CARGO_BIN_EXE_vilicus-units"))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("UTF-8")
}

#[test]
fn any_other_command_line_is_refused_and_not_repeated() {
    let run = |arguments: &[&str]| -> Output {
        let mut command = helper();
        command.args(arguments).stdin(Stdio::null());
        command.output().expect("started")
    };
    for arguments in [
        &[][..],
        &["answer"],
        &["answer", "1-2-3", "SECRET"],
        &["answer-egress"],
        &["answer-audit"],
        &["filter-probe", "SECRET"],
        &["filter-witness", "SECRET"],
        &["SECRET"],
        &["cgroup", "SECRET"],
    ] {
        let output = run(arguments);
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        assert!(output.stdout.is_empty());
        let said = text(&output.stderr);
        assert!(said.starts_with("vilicus-units: started by"), "{said}");
        assert!(!said.contains("SECRET"));
    }
    let version = run(&["--version"]);
    assert!(version.status.success());
    let expected = format!("vilicus-units {}\n", env!("CARGO_PKG_VERSION"));
    assert_eq!(text(&version.stdout), expected);
}

/// No test host has the socket of the installed helper, so no caller owns it. The process succeeds all
/// the same, or systemd would keep a failed unit for each refusal.
#[test]
fn a_caller_that_does_not_own_the_socket_is_refused_before_it_asks() {
    for (command, served) in [
        ("answer", "Core"),
        ("answer-egress", "egress proxy"),
        ("answer-audit", "audit writer"),
    ] {
        let (mut caller, connection) = UnixStream::pair().expect("a pair");
        caller
            .set_read_timeout(Some(Duration::from_secs(20)))
            .expect("set");
        let output = helper()
            .args([command, "1-2-0"])
            .stdin(OwnedFd::from(connection))
            .output()
            .expect("started");
        assert_eq!(output.status.code(), Some(0));
        let mut answer = String::new();
        caller.read_to_string(&mut answer).expect("answered");
        assert_eq!(answer, "refused\n");
        let said = format!("vilicus-units: a caller that is not the {served}: refused\n");
        assert_eq!(text(&output.stderr), said);
    }
}
