//! Story 9.12, AC1: what is asked and told at the host as a member comes back, and where the passphrase and the token go.

use vilicus_core::host_cli::{Id, OneTimeToken};

use super::super::finish::tests::{Scripted, Seen, administrator, refused, status_of};
use super::*;

const PASSPHRASE: &str = "seven owls count quiet rivers";

fn ella() -> FoundMember {
    FoundMember {
        id: Id::parse("017f22e2-79b0-7cc3-98c4-dc0c0c07398f").expect("an id"),
        name: "Ella".to_owned(),
        unlocked_until: None,
        proposed_minutes: 720,
    }
}

fn found() -> Result<AdminReply, Failure> {
    Ok(AdminReply::MemberFound(ella()))
}

fn the_token() -> OneTimeToken {
    OneTimeToken::from_bytes([0x5a; 16])
}

fn begun() -> Result<AdminReply, Failure> {
    Ok(AdminReply::ReenrollmentBegun(AdminToken {
        token: the_token(),
        seconds_left: 900,
    }))
}

fn stands(stands: HostEnrollment) -> Result<AdminReply, Failure> {
    Ok(AdminReply::Reenrollment(stands))
}

fn to_check_is(member: Option<FoundMember>) -> Result<AdminReply, Failure> {
    Ok(AdminReply::DeviceToCheck { member })
}

fn signed_out() -> Result<AdminReply, Failure> {
    Ok(AdminReply::PairedSignedOut)
}

fn signed_in(is_seen: bool) -> Result<AdminReply, Failure> {
    Ok(AdminReply::SignedIn(is_seen))
}

fn ended() -> Result<AdminReply, Failure> {
    Ok(AdminReply::ReenrollmentEnded)
}

fn scripted(
    typed: &[Option<&'static str>],
    replies: impl IntoIterator<Item = Result<AdminReply, Failure>>,
) -> Scripted {
    let mut host = Scripted::new(typed, []);
    host.replies = replies.into_iter().collect();
    host.replies.reverse();
    host
}

fn told(host: &mut Scripted) -> String {
    reenroll(host).expect_err("not back").to_string()
}

/// What is typed up to where the token is shown and what comes then, with what the Core answers.
fn with_a_token(
    then: &[Option<&'static str>],
    answers: impl IntoIterator<Item = Result<AdminReply, Failure>>,
) -> Scripted {
    let typed: Vec<_> = [Some("Ella"), Some(PASSPHRASE)]
        .iter()
        .chain(then)
        .copied()
        .collect();
    let begin = [
        status_of(administrator(None)),
        to_check_is(None),
        found(),
        begun(),
    ];
    scripted(&typed, begin.into_iter().chain(answers))
}

/// The passphrase goes to the Core alone, with the member it is of, and the token is shown at the terminal alone. The
/// Gateway is started again before the page is opened, and before the sign-in at the end.
#[test]
fn a_member_comes_back_with_their_passphrase() {
    let mut host = scripted(
        &[
            Some("Ella"),
            Some("a wrong one"),
            Some(PASSPHRASE),
            Some(""),
            Some(""),
            Some("yes"),
        ],
        vec![
            status_of(administrator(None)),
            to_check_is(None),
            found(),
            refused("admin.wrong_passphrase"),
            begun(),
            stands(HostEnrollment::InUse),
            stands(HostEnrollment::Nothing),
            to_check_is(Some(ella())),
            signed_out(),
            signed_in(true),
        ],
    );
    reenroll(&mut host).expect("back");
    let place = |what: &dyn Fn(&Seen) -> bool| host.seen.iter().position(what).expect("seen");
    let token = the_token().to_text();
    let held = place(&|seen| *seen == Seen::Held);
    let restarted = place(&|seen| *seen == Seen::Restarted);
    let sent = place(&|seen| *seen == Seen::Secret(PASSPHRASE.to_owned()));
    let shown = place(&|seen| matches!(seen, Seen::Question(text) if text.contains(&token)));
    assert!(held < restarted && restarted < sent && sent < shown);
    let member = ella().id;
    let begin = AdminRequest::BeginReenrollment { member };
    assert_eq!(
        host.asked(),
        [
            &AdminRequest::Status,
            &AdminRequest::DeviceToCheck,
            &AdminRequest::FindMember {
                name: "Ella".to_owned()
            },
            &begin,
            &begin,
            &AdminRequest::Reenrollment,
            &AdminRequest::Reenrollment,
            &AdminRequest::DeviceToCheck,
            &AdminRequest::PairedSignOut { member },
            &AdminRequest::PairedSignedIn { member },
        ]
    );
    let questions = host.questions();
    assert!(!questions.contains(PASSPHRASE));
    for words in [
        "https://home.example.org/reenroll",
        "sudo vilicus admin recover",
        "Yours does not work for somebody else",
        "That is not the passphrase of Ella",
        "It works once, and for 15 minutes",
        "revoked that they do not choose to keep",
        "no right passphrase yet",
    ] {
        assert!(questions.contains(words), "no {words} in {questions}");
    }
    let restarts = host.seen.iter().filter(|seen| **seen == Seen::Restarted);
    assert_eq!(restarts.count(), 2);
    let said = host.said();
    assert!(said.contains("The browser of Ella is paired"), "{said}");
    assert!(!said.contains(&token) && !said.contains(PASSPHRASE));

    let readme = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/README.md");
    let readme = std::fs::read_to_string(readme).expect("the README of the package");
    assert!(readme.contains(&format!("\n## {}\n", REENROLLED.section)));
    assert!(readme.contains(&format!("sudo {REENROLL_COMMAND}\n")));
    assert_eq!(REENROLL_COMMAND, format!("vilicus {REENROLL}"));
}

/// Without the right passphrase there is no token, and a refusal of the Core ends the command as it is.
#[test]
fn without_their_passphrase_there_is_no_token() {
    let begin = || vec![status_of(administrator(None)), to_check_is(None), found()];
    let mut host = scripted(&[Some("Ella"), Some("")], begin());
    let none = told(&mut host);
    assert!(
        none.contains("nothing was typed") && none.contains(NOTHING),
        "{none}"
    );
    let mut replies = begin();
    replies.extend([
        refused("admin.wrong_passphrase"),
        refused("admin.passphrase_too_soon"),
        refused("admin.wrong_passphrase"),
    ]);
    let mut host = scripted(&[Some("Ella"), Some("a"), Some("b"), Some("c")], replies);
    let none = told(&mut host);
    assert!(
        none.contains("no right passphrase") && none.contains(REENROLL_COMMAND),
        "{none}"
    );
    for (code, words) in [
        ("admin.member_suspended", "suspended"),
        ("admin.administrators_own_way", "sudo vilicus admin recover"),
        ("admin.done_unrecorded", "no token is shown"),
    ] {
        let mut replies = begin();
        replies.push(refused(code));
        let mut host = scripted(&[Some("Ella"), Some(PASSPHRASE)], replies);
        let none = told(&mut host);
        assert!(none.contains(words), "{none}");
    }
    let mut host = scripted(&[Some("Ella")], begin());
    host.is_gateway_gone = true;
    assert!(told(&mut host).contains("could not be started again"));
}

/// However the command ends before the member came back, the token is taken back. One who came back just then is not said to
/// have changed nothing.
#[test]
fn a_command_that_ends_early_leaves_no_token() {
    for (typed, how_far) in [
        (Some("STOP"), HostEnrollment::Waiting),
        (None, HostEnrollment::Waiting),
    ] {
        for is_late in [false, true] {
            let asked = typed.map(|_| stands(how_far));
            let then = [ended(), to_check_is(is_late.then(ella))];
            let mut host = with_a_token(&[typed], asked.into_iter().chain(then));
            let told = told(&mut host);
            let asked = host.asked();
            assert!(asked.contains(&&AdminRequest::EndReenrollment));
            assert_eq!(asked.last(), Some(&&AdminRequest::DeviceToCheck));
            assert_eq!(
                told.contains("goes straight to that check"),
                is_late,
                "{told}"
            );
            assert!(host.said().is_empty());
        }
    }
    let over = [
        stands(HostEnrollment::Nothing),
        to_check_is(None),
        ended(),
        to_check_is(None),
    ];
    let mut host = with_a_token(&[Some("")], over);
    let told = told(&mut host);
    assert!(
        told.contains("the time is over") && told.contains(NOTHING),
        "{told}"
    );
}

/// A browser its member cannot sign in with is taken away, and the operator hears that its passkey is still there.
#[test]
fn a_browser_of_somebody_else_is_taken_away() {
    let done = [
        stands(HostEnrollment::Nothing),
        to_check_is(Some(ella())),
        signed_out(),
        Ok(AdminReply::PairedRemoved),
    ];
    let mut host = with_a_token(&[Some(""), Some("no"), Some("no")], done);
    let told = told(&mut host);
    for words in [
        "is taken away again",
        "still a passkey of theirs",
        "which revokes it",
    ] {
        assert!(told.contains(words), "no {words} in {told}");
    }
    let member = ella().id;
    let asked = host.asked();
    assert_eq!(asked.last(), Some(&&AdminRequest::RemovePaired { member }));
}

/// A check that was cut off is what the next command begins with.
#[test]
fn a_check_that_was_cut_off_comes_first() {
    let replies = vec![
        status_of(administrator(None)),
        to_check_is(Some(ella())),
        signed_out(),
        signed_in(true),
    ];
    let mut host = scripted(&[Some("yes"), Some("yes")], replies);
    reenroll(&mut host).expect("checked");
    let asked = host.asked();
    let begun = |asked: &&AdminRequest| matches!(asked, AdminRequest::BeginReenrollment { .. });
    assert!(!asked.iter().any(begun));
}
