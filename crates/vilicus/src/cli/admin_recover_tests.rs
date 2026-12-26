//! Story 8.5, AC1: what the operator types and is told at the host, and where the code and the token are.

use vilicus_core::host_cli::{AdminTokenStatus, OneTimeToken, PendingSetup, TokenStatus};

use super::super::finish::tests::{
    Scripted, Seen, administrator, at, refused as refused_with, status_of,
};
use super::*;

const CODE: &str = "ACODE-11111-22222-33333-44444-55555-66666";

fn can_come_back() -> AdministratorStatus {
    administrator(None)
}

fn came_back(millis: i64) -> AdministratorStatus {
    AdministratorStatus {
        recovered_at: Some(at(millis)),
        ..administrator(Some(OpenStep::RecoveryCode))
    }
}

fn the_token() -> OneTimeToken {
    OneTimeToken::from_bytes([3; 16])
}

fn given() -> Result<AdminReply, Failure> {
    Ok(AdminReply::AdminToken(AdminToken {
        token: the_token(),
        seconds_left: 900,
    }))
}

fn wrong(was_checked: bool) -> Result<AdminReply, Failure> {
    Ok(AdminReply::AdminCodeRefused(WrongCodes {
        was_checked,
        count: 3,
        seconds_to_wait: 4,
    }))
}

fn told(host: &mut Scripted) -> String {
    recover(host).expect_err("not recovered").to_string()
}

/// The code goes to the Core alone, the Gateway is started again before the token is there, and the token is on the
/// terminal and not on standard output.
#[test]
fn the_right_code_gives_a_token_for_the_page() {
    let mut host = Scripted::new(
        &[Some(CODE), Some("")],
        [
            status_of(can_come_back()),
            given(),
            status_of(came_back(9_000)),
        ],
    );
    recover(&mut host).expect("recovered");
    let place = |what: &dyn Fn(&Seen) -> bool| host.seen.iter().position(what).expect("seen");
    let token = the_token().to_text();
    let held = place(&|seen| *seen == Seen::Held);
    let sent = place(&|seen| *seen == Seen::Secret(CODE.to_owned()));
    let restarted = place(&|seen| *seen == Seen::Restarted);
    let shown = place(&|seen| matches!(seen, Seen::Question(text) if text.contains(&token)));
    assert!(held < sent && sent < restarted && restarted < shown);
    let questions = host.questions();
    assert!(!questions.contains(CODE));
    for words in [
        "https://home.example.org/admin-recovery",
        "for 15 minutes",
        "never typed into a page",
        "that never opened this instance",
        "If you have no other, take the one you have",
        "reload it",
        "registered <1000>",
    ] {
        assert!(questions.contains(words), "no {words} in {questions}");
    }
    let said = host.said();
    assert!(!said.contains(CODE) && !said.contains(&token));
    assert!(said.contains("sudo vilicus bootstrap finish"), "{said}");
    assert_eq!(RECOVER_COMMAND, format!("vilicus {RECOVER}"));
}

/// A wrong code says how many were, and how long the next one waits. The Gateway goes on.
#[test]
fn a_wrong_code_is_told_with_its_wait() {
    for (was_checked, words) in [(true, "nothing locks for good"), (false, "may be right")] {
        let replies = [status_of(can_come_back()), wrong(was_checked)];
        let mut host = Scripted::new(&[Some(CODE)], replies);
        let told = told(&mut host);
        for words in [words, "3 wrong in a row", "4 seconds"] {
            assert!(told.contains(words), "no {words} in {told}");
        }
        assert!(!told.contains(CODE) && !host.has_restarted());
    }
    assert_eq!(seconds(1), "1 second");
}

/// The entry of a right code did not reach the audit log: there is no token, and it is not said that it was done.
#[test]
fn a_right_code_without_its_entry_gives_no_token() {
    for (code, way_out) in [
        (
            "admin.done_unrecorded",
            "sudo systemctl start vilicus-audit",
        ),
        ("admin.done_conflict", "journalctl -u vilicus-core"),
    ] {
        let replies = [status_of(can_come_back()), refused_with(code)];
        let mut host = Scripted::new(&[Some(CODE)], replies);
        let told = told(&mut host).to_lowercase();
        for words in [
            "the code is right and is still good",
            "no token",
            way_out,
            "run the command again",
        ] {
            assert!(told.contains(words), "no {words} in {told}");
        }
        assert!(!told.contains("it was done") && !host.has_restarted());
    }
}

/// A code that is none by its form is asked again, and not for ever.
#[test]
fn a_mistyped_code_is_asked_again() {
    let mistyped = || refused_with("admin.code_mistyped");
    let mut host = Scripted::new(
        &[Some("A"), Some(CODE), Some("")],
        [
            status_of(can_come_back()),
            mistyped(),
            given(),
            status_of(came_back(9_000)),
        ],
    );
    recover(&mut host).expect("recovered");
    let replies = [
        status_of(can_come_back()),
        mistyped(),
        mistyped(),
        mistyped(),
    ];
    let mut host = Scripted::new(&[Some("A"); 3], replies);
    assert!(told(&mut host).contains("begins with A"));
    assert!(!host.has_restarted());
}

/// Where no code can be good none is asked for, and each says why: a setup that is not finished or not begun, and a
/// `core.db` that knows no administrator. A setup that waits for its last steps has a code.
#[test]
fn no_code_is_asked_for_where_none_can_be_good() {
    let status = |status| Ok(AdminReply::Status(status));
    let not_finished = administrator(Some(OpenStep::RecoveryCode));
    for (reply, words) in [
        (status_of(not_finished), "made no admin recovery code yet"),
        (status(SetupStatus::Closed), "NO ADMINISTRATOR"),
        (
            status(SetupStatus::Pending(PendingSetup {
                token: TokenStatus::None,
                page: None,
                name: None,
            })),
            "one from before the setup was put back",
        ),
    ] {
        let mut host = Scripted::new(&[], [reply]);
        let told = told(&mut host);
        assert!(told.contains(words), "no {words} in {told}");
        assert_eq!(host.questions(), "");
    }
    for open in [Some(OpenStep::Destination), Some(OpenStep::BackupSecret)] {
        let replies = [status_of(administrator(open)), wrong(true)];
        let mut host = Scripted::new(&[Some(CODE)], replies);
        assert!(told(&mut host).contains("3 wrong"));
    }
    let unnamed = AdministratorStatus {
        name: None,
        ..can_come_back()
    };
    let mut host = Scripted::new(&[], [status_of(unnamed)]);
    assert!(told(&mut host).contains("no name"));
}

/// The operator goes on before the page is done, or the time of the token ends: nothing is said to be done. A recovery
/// of before is not taken for this one.
#[test]
fn a_passkey_that_is_not_stored_is_not_said_to_be() {
    for (state, words) in [
        (AdminTokenState::Waiting, "no browser brought it"),
        (AdminTokenState::InUse, "takes it back"),
        (AdminTokenState::Over, "The token is over"),
    ] {
        for before in [can_come_back(), came_back(8_000)] {
            let after = AdministratorStatus {
                token: Some(AdminTokenStatus {
                    made_at: at(9_000),
                    state,
                }),
                ..before.clone()
            };
            let mut host = Scripted::new(
                &[Some(CODE), Some("")],
                [status_of(before), given(), status_of(after)],
            );
            let told = told(&mut host);
            for words in [words, "nothing changed", "sudo vilicus admin recover"] {
                assert!(told.contains(words), "no {words} in {told}");
            }
            assert_eq!(host.said(), "");
        }
    }
}

/// The Gateway does not start: the token is not shown, and the code is said to be right.
#[test]
fn no_token_is_shown_beside_a_gateway_that_was_not_started_again() {
    let mut host = Scripted::new(&[Some(CODE)], [status_of(can_come_back()), given()]);
    host.is_gateway_gone = true;
    assert!(told(&mut host).starts_with("the code is right"));
    assert!(host.seen.contains(&Seen::NotRestarted));
    assert!(!host.questions().contains(&the_token().to_text()));
}

/// A command that is cut short at the code asks nothing of the Core, and a second one does not begin.
#[test]
fn a_command_that_is_cut_short_sends_no_code() {
    let mut cut = Scripted::new(&[None], [status_of(can_come_back())]);
    assert!(matches!(recover(&mut cut), Err(Failure::Prompt(_))));
    let mut second = Scripted::new(&[], [status_of(can_come_back())]);
    second.is_held = true;
    assert!(matches!(recover(&mut second), Err(Failure::Nothing(_))));
    for host in [&cut, &second] {
        assert_eq!(host.asked(), [&AdminRequest::Status]);
    }
    let mut full = Scripted::new(
        &[Some(CODE), Some("")],
        [
            status_of(can_come_back()),
            given(),
            status_of(came_back(9_000)),
        ],
    );
    full.is_full = true;
    assert!(told(&mut full).starts_with("a new passkey is stored, but"));
}
