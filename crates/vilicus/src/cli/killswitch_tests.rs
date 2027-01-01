//! Story 10.9: the kill switch at the host asks nothing, and says what it did and who resumes.

use vilicus_core::host_cli::{ClientError, ErrorCode, MessageKey};

use super::super::finish::tests::{Scripted, refused};
use super::*;

/// AC1: one request, no question and no secret.
#[test]
fn root_stops_everything_without_a_question() {
    let mut host = Scripted::new(&[], [Ok(AdminReply::KillSwitchTriggered)]);
    trigger(&mut host).expect("triggered");
    assert_eq!(host.asked(), [&AdminRequest::KillSwitch]);
    assert_eq!(host.questions(), "");
    let said = host.said();
    for words in ["Everything is stopped", "an adult signs in", "Root cannot"] {
        assert!(said.contains(words), "no {words} in {said}");
    }
}

/// What is done and recorded late is done. What could not be stored is no success, and says what it is.
#[test]
fn what_is_told_is_what_became_of_it() {
    let run = |code| {
        let mut host = Scripted::new(&[], [refused(code)]);
        let ended = trigger(&mut host).map_err(|failure| failure.to_string());
        (ended, host.said())
    };
    for code in DONE {
        let (ended, said) = run(code);
        assert_eq!(ended, Ok(()), "{code}");
        assert!(
            said.starts_with(STOPPED) && said.len() > STOPPED.len(),
            "{said}"
        );
    }
    let (ended, said) = run("admin.kill_switch_not_kept");
    let why = ended.expect_err("not kept");
    assert!(
        why.contains("until the Core stops") && why.contains("again"),
        "{why}"
    );
    assert_eq!(said, "");
}

/// Where nobody said that it is done, the operator hears what most likely holds, and what stops everything for sure.
#[test]
fn no_answer_is_told_with_what_to_do() {
    let unknown = |retry_class| {
        AskError::Refused(ClientError {
            code: ErrorCode::from_static("core.no_answer"),
            message_key: MessageKey::from_static("error.test"),
            retry_class,
        })
    };
    for (error, is_told) in [
        (AskError::NoAnswer, true),
        (unknown(RetryClass::UnknownOutcome), true),
        (unknown(RetryClass::Retryable), false),
        (AskError::NoPlace, false),
    ] {
        let mut host = Scripted::new(&[], [Err(Failure::Asked(Server::Core, error))]);
        let why = trigger(&mut host).expect_err("no answer").to_string();
        assert_eq!(
            why.contains("systemctl stop vilicus.target"),
            is_told,
            "{why}"
        );
        assert_eq!(host.said(), "");
    }
}

/// The documentation of the package has the command.
#[test]
fn the_documentation_has_the_command() {
    let readme = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/README.md");
    let readme = std::fs::read_to_string(readme).expect("the README of the package");
    assert!(readme.contains(&format!("sudo vilicus {KILLSWITCH}\n")));
}
