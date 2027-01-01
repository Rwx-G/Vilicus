//! Story 9.2, AC1, AC3 and AC4: what the operator is asked and told at the host, and where the code and the token are.

use vilicus_core::host_cli::{AdminToken, OneTimeToken, OpenStep, SetupStatus, WrongCodes};

use super::super::finish::tests::{Scripted, Seen, administrator, refused, status_of};
use super::*;

const CODE: &str = "ACODE-11111-22222-33333-44444-55555-66666";

fn due() -> Result<AdminReply, Failure> {
    stands(HostEnrollment::Nothing)
}

fn stands(stands: HostEnrollment) -> Result<AdminReply, Failure> {
    Ok(AdminReply::FirstMemberDue(stands))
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
        &[
            Some("Ella"),
            Some("FR"),
            Some(CODE),
            Some(""),
            Some(""),
            Some("yes"),
            Some("yes"),
        ],
        [
            status_of(administrator(None)),
            due(),
            given(),
            due(),
            refused("admin.first_unchecked"),
            Ok(AdminReply::FirstMemberSignedOut),
            Ok(AdminReply::SignedIn(false)),
            Ok(AdminReply::SignedIn(true)),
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
    let may = &AdminRequest::MayEnrollFirst;
    let (out, signed_in) = (
        &AdminRequest::FirstMemberSignOut,
        &AdminRequest::FirstMemberSignedIn,
    );
    let status = &AdminRequest::Status;
    assert_eq!(
        host.asked(),
        [status, may, &ella(), may, may, out, signed_in, signed_in]
    );
    // It is started again before the sessions end, so that the Gateway of before opens none after.
    let last_restart = host.seen.iter().rposition(|seen| *seen == Seen::Restarted);
    let ended = place(&|seen| *seen == Seen::Asked(out.clone()));
    assert!(restarted < last_restart.expect("again") && last_restart < Some(ended));
    let questions = host.questions();
    assert!(!questions.contains(CODE));
    for words in [
        "https://home.example.org/enroll",
        "for 15 minutes",
        "never typed into a page",
        "Ella would be the first member, with the pages in French",
        "cannot be undone",
        "Nobody is a member yet",
        "restarted and signed them out",
        "In the same browser they made the passkey with",
        "nobody signed in as the first member since",
    ] {
        assert!(questions.contains(words), "no {words} in {questions}");
    }
    let said = host.said();
    assert!(!said.contains(CODE) && !said.contains(&token));
    assert!(
        said.starts_with("The first member of this instance is Ella"),
        "{said}"
    );
    let readme = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/README.md");
    let readme = std::fs::read_to_string(readme).expect("the README of the package");
    let section = "The first member from the host";
    let mut host = Scripted::new(
        &[Some("Ella"), Some("fr"), Some(CODE), Some("")],
        [
            status_of(administrator(None)),
            due(),
            given(),
            refused("admin.first_unchecked"),
        ],
    );
    host.starts_left = 2;
    let said = told(&mut host);
    assert!(said.contains("nobody checked"), "{said}");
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
    let typed = [Some("Ella"), Some("fr"), Some(CODE), Some("stop")];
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

/// What the command makes of `typed` once there is a member, with what it asked and what it says, while the Core says that
/// somebody signed in as them.
fn checked(typed: &[Option<&'static str>]) -> (Result<(), Failure>, Scripted) {
    checked_with(typed, Ok(AdminReply::SignedIn(true)))
}

/// The same with what the Core answers to the yes.
fn checked_with(
    typed: &[Option<&'static str>],
    answer: Result<AdminReply, Failure>,
) -> (Result<(), Failure>, Scripted) {
    let mut all = vec![Some("Ella"), Some("fr"), Some(CODE), Some("")];
    all.extend(typed);
    let mut host = Scripted::new(
        &all,
        [
            status_of(administrator(None)),
            due(),
            given(),
            refused("admin.first_unchecked"),
            Ok(AdminReply::FirstMemberSignedOut),
            answer,
        ],
    );
    (enroll_first(&mut host), host)
}

/// The page said that all is well, and the person cannot sign in: the member is somebody else's, as far as anybody knows,
/// also when the Core has a session of them. Before that the person makes sure of the browser and of the passkey.
#[test]
fn a_member_who_cannot_sign_in_may_be_somebody_else() {
    for typed in [[Some("no"), Some("no")], [Some("N"), Some(" No ")]] {
        let (ended, host) = checked(&typed);
        let said = ended.expect_err("an alarm").to_string();
        for words in [
            "MAY BE SOMEBODY ELSE THAN Ella",
            "Neither can be undone",
            "sudo apt purge vilicus",
        ] {
            assert!(said.contains(words), "no {words} in {said}");
        }
        assert!(!said.contains("no household"), "{said}");
        assert!(host.questions().contains("(\"Membre\" in French)"));
        assert_eq!(host.said(), "");
        assert!(!host.asked().contains(&&AdminRequest::FirstMemberSignedIn));
    }
}

/// Whoever took the token can sign in too, so the Core is asked after a yes alone, and nothing else that is typed ends the
/// command, well or not.
#[test]
fn nothing_but_yes_says_that_the_member_signed_in() {
    let others = ["", "", "", "non", "no, refused", "y", "oui", "stop"].map(Some);
    let (ended, host) = checked(&[&others[..], &[None]].concat());
    let said = ended.expect_err("nobody answered").to_string();
    assert!(said.contains("nobody checked that it is Ella"), "{said}");
    assert!(!host.asked().contains(&&AdminRequest::FirstMemberSignedIn));
    assert_eq!(host.said(), "");
    let (ended, host) = checked(&[&others[..], &[Some("no"), Some("Yes ")]].concat());
    ended.expect("they signed in at the second try");
    assert!(
        host.said()
            .starts_with("The first member of this instance is Ella")
    );
}

/// Each time the operator presses Enter too early, they are told where the token stands.
#[test]
fn the_operator_learns_where_the_token_stands() {
    let mut host = Scripted::new(
        &[
            Some("Ella"),
            Some("fr"),
            Some(CODE),
            Some(""),
            Some(""),
            Some(""),
            Some(""),
            Some("stop"),
        ],
        [
            status_of(administrator(None)),
            due(),
            given(),
            stands(HostEnrollment::Waiting),
            stands(HostEnrollment::InUse),
            stands(HostEnrollment::Enrolling),
            due(),
            due(),
        ],
    );
    told(&mut host);
    let questions = host.questions();
    let mut last = 0;
    for words in [
        "no browser brought it",
        "made no passkey yet",
        "the page goes on",
        "The token is over",
    ] {
        let at = questions.find(words);
        let at = at.unwrap_or_else(|| panic!("no {words} in {questions}"));
        assert!(at > last);
        last = at;
    }
}

/// A recovery code that is typed for the name, however it is typed, is not taken for one.
#[test]
fn a_code_is_no_name() {
    let without = "A1234567890123456789012345678901234";
    assert_eq!(member_name(CODE), None);
    assert_eq!(member_name(without), None);
    let mut host = Scripted::new(
        &[Some(without), None],
        [status_of(administrator(None)), due()],
    );
    told(&mut host);
    assert!(host.questions().contains("looks like a code"));
}

/// A command that was cut off before the check goes on there when it is run again, once the operator said so. It gives no
/// token, and says why to whoever does not want the check.
#[test]
fn a_member_whom_nobody_checked_is_checked_when_the_command_is_run_again() {
    let again = |typed: &[Option<&'static str>]| {
        let mut host = Scripted::new(
            typed,
            [
                status_of(administrator(None)),
                refused("admin.first_unchecked"),
                Ok(AdminReply::FirstMemberSignedOut),
                Ok(AdminReply::SignedIn(true)),
            ],
        );
        (enroll_first(&mut host), host)
    };
    for typed in [None, Some(""), Some("no")] {
        let (ended, host) = again(&[typed]);
        let said = ended.expect_err("there is a member").to_string();
        assert!(said.contains("nobody checked who they are"), "{said}");
        assert!(!host.has_restarted());
    }
    let (ended, host) = again(&[Some("yes"), Some("yes")]);
    ended.expect("checked");
    assert!(host.has_restarted() && host.seen.contains(&Seen::Held));
    assert!(!host.seen.contains(&Seen::Secret(CODE.to_owned())));
    assert!(host.said().contains("is the person you named"));
    let (ended, _) = again(&[Some("yes"), Some("no"), Some("no")]);
    let said = ended.expect_err("an alarm").to_string();
    assert!(said.contains("MAY BE SOMEBODY ELSE"), "{said}");
    assert!(!said.contains("no data"), "{said}");
}

/// The yes is stored although its entry is late, or refused by the audit log: that is said, and not that nobody checked.
/// Any other refusal leaves the check due.
#[test]
fn a_check_whose_entry_is_missing_is_done() {
    for (code, words) in [
        ("admin.done_unrecorded", "does not have it yet"),
        ("admin.done_conflict", "refused its entry"),
    ] {
        let (ended, host) = checked_with(&[Some("yes")], refused(code));
        ended.expect("it was done");
        let said = host.said();
        assert!(
            said.starts_with("The first member of this instance is Ella"),
            "{said}"
        );
        assert!(said.contains(words), "no {words} in {said}");
    }
    let (ended, host) = checked_with(&[Some("yes")], refused("admin.not_recorded"));
    let said = ended.expect_err("nothing was done").to_string();
    assert!(said.contains("nobody checked that it is Ella"), "{said}");
    assert_eq!(host.said(), "");
}
