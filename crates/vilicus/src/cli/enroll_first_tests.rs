//! Story 9.2, AC1, AC3 and AC4: what the operator is asked and told at the host, and where the code and the token are.

use vilicus_core::host_cli::{AdminToken, OneTimeToken, OpenStep, SetupStatus, WrongCodes};

use super::super::finish::tests::{Scripted, Seen, administrator, refused, status_of};
use super::*;

const CODE: &str = "ACODE-11111-22222-33333-44444-55555-66666";

fn due() -> Result<AdminReply, Failure> {
    Ok(AdminReply::FirstMemberDue)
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

fn ella() -> AdminRequest {
    AdminRequest::EnrollFirst(NewMember {
        name: "Ella".to_owned(),
        language: Language::French,
    })
}

fn told(host: &mut Scripted) -> String {
    enroll_first(host).expect_err("not enrolled").to_string()
}

/// The code goes to the Core alone, with whom it is for. The Gateway is started again before the token is there, and the
/// token is on the terminal and not on standard output.
#[test]
fn the_right_code_gives_a_token_for_the_page() {
    let mut host = Scripted::new(
        &[Some("Ella"), Some("FR"), Some(CODE), Some("")],
        [
            status_of(administrator(None)),
            due(),
            given(),
            refused("admin.has_member"),
        ],
    );
    enroll_first(&mut host).expect("enrolled");
    let place = |what: &dyn Fn(&Seen) -> bool| host.seen.iter().position(what).expect("seen");
    let token = the_token().to_text();
    let held = place(&|seen| *seen == Seen::Held);
    let sent = place(&|seen| *seen == Seen::Secret(CODE.to_owned()));
    let restarted = place(&|seen| *seen == Seen::Restarted);
    let shown = place(&|seen| matches!(seen, Seen::Question(text) if text.contains(&token)));
    assert!(held < sent && sent < restarted && restarted < shown);
    let due = &AdminRequest::MayEnrollFirst;
    assert_eq!(host.asked(), [&AdminRequest::Status, due, &ella(), due]);
    let questions = host.questions();
    assert!(!questions.contains(CODE));
    for words in [
        "https://home.example.org/enroll",
        "for 15 minutes",
        "never typed into a page",
        "Ella would be the first member, with the pages in French",
        "cannot be undone",
    ] {
        assert!(questions.contains(words), "no {words} in {questions}");
    }
    let said = host.said();
    assert!(!said.contains(CODE) && !said.contains(&token));
    assert!(said.contains("has its first member"), "{said}");
    let readme = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/README.md");
    let readme = std::fs::read_to_string(readme).expect("the README of the package");
    let section = "The first member from the host";
    assert!(said.contains(section) && readme.contains(&format!("\n### {section}\n")));
    assert!(readme.contains(&format!("sudo {ENROLL_FIRST_COMMAND}\n")));
    assert_eq!(ENROLL_FIRST_COMMAND, format!("vilicus {ENROLL_FIRST}"));
}

/// AC3: where nobody is to be enrolled nothing is asked for, and the reason is said.
#[test]
fn nothing_is_asked_for_where_nobody_is_to_be_enrolled() {
    for (code, words) in [
        ("admin.has_member", "has a member"),
        ("admin.setup_open", "waits for something else first"),
        (
            "admin.other_household",
            "a household that core.db does not know",
        ),
    ] {
        let replies = [status_of(administrator(None)), refused(code)];
        let mut host = Scripted::new(&[], replies);
        let told = told(&mut host);
        assert!(told.contains(words), "no {words} in {told}");
        assert_eq!(host.questions(), "");
        assert!(!host.has_restarted());
    }
    for status in [
        status_of(administrator(Some(OpenStep::RecoveryCode))),
        Ok(AdminReply::Status(SetupStatus::Closed)),
    ] {
        let mut host = Scripted::new(&[], [status]);
        told(&mut host);
        assert_eq!(host.asked(), [&AdminRequest::Status]);
        assert_eq!(host.questions(), "");
    }
}

/// AC4: a wrong code says how many were and how long the next one waits, and gives no token. So does a right one whose
/// entry the audit log does not have.
#[test]
fn a_code_that_gives_no_token_says_why() {
    let wrong = |was_checked| {
        Ok(AdminReply::AdminCodeRefused(WrongCodes {
            was_checked,
            count: 3,
            seconds_to_wait: 4,
        }))
    };
    for (reply, words) in [
        (wrong(true), "3 wrong in a row"),
        (wrong(false), "looked at in 4 seconds"),
        (refused("admin.done_unrecorded"), "no token can be shown"),
        (refused("admin.has_member"), "has a member"),
    ] {
        let replies = [status_of(administrator(None)), due(), reply];
        let mut host = Scripted::new(&[Some("Ella"), Some("fr"), Some(CODE)], replies);
        let told = told(&mut host);
        assert!(told.contains(words), "no {words} in {told}");
        assert!(!told.contains(CODE) && !host.has_restarted());
    }
}

/// A name or a language that is none is asked for again before the code is, and not for ever.
#[test]
fn whom_the_code_is_for_is_asked_until_it_can_be() {
    let long = "a".repeat(1000).leak();
    let mut host = Scripted::new(
        &[
            Some(""),
            Some(long),
            Some("Ella"),
            Some("de"),
            Some("fr"),
            None,
        ],
        [status_of(administrator(None)), due()],
    );
    assert!(matches!(enroll_first(&mut host), Err(Failure::Prompt(_))));
    assert!(host.questions().contains("Ella would be"));
    for typed in [[Some(""); 3], [Some("Ella"), Some("de"), Some("es")]] {
        let typed = [&typed[..], &[Some("it")]].concat();
        let replies = [status_of(administrator(None)), due()];
        let mut host = Scripted::new(&typed, replies);
        assert!(told(&mut host).starts_with("nobody was named"));
        assert!(!host.questions().contains("recovery code, which"));
    }
}

/// The operator goes on before the page is done: nobody is said to be a member. A Gateway that does not start is shown no
/// token.
#[test]
fn a_member_who_is_not_stored_is_not_said_to_be() {
    let typed = [Some("Ella"), Some("fr"), Some(CODE), Some("")];
    let replies = || [status_of(administrator(None)), due(), given(), due()];
    let mut host = Scripted::new(&typed, replies());
    let said = told(&mut host);
    for words in ["nobody is a member yet", "sudo vilicus member enroll-first"] {
        assert!(said.contains(words), "no {words} in {said}");
    }
    assert_eq!(host.said(), "");
    let mut host = Scripted::new(&typed, replies());
    host.is_gateway_gone = true;
    assert!(told(&mut host).starts_with("the code is right"));
    assert!(!host.questions().contains(&the_token().to_text()));
}
