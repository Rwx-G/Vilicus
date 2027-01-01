//! Story 9.4: what is asked and told at the host, in which order, and that nothing which was typed is repeated.

use vilicus_core::host_cli::PromptError;

use super::super::finish::tests::{Scripted, Seen, administrator, at, refused, status_of};
use super::*;

const PASSPHRASE: &str = "quartz umbrella ninety lantern";

const PROPOSED: u16 = 720;

fn ella(unlocked_until: Option<i64>) -> FoundMember {
    let AdminReply::MemberFound(found) = found(unlocked_until).expect("there") else {
        unreachable!()
    };
    found
}

fn found(unlocked_until: Option<i64>) -> Result<AdminReply, Failure> {
    let id = "019a9b4c-0000-7000-8000-000000000001".parse();
    Ok(AdminReply::MemberFound(FoundMember {
        id: id.expect("an id"),
        name: "Ella".to_owned(),
        unlocked_until: unlocked_until.map(at),
        proposed_minutes: PROPOSED,
    }))
}

fn unlocked() -> Result<AdminReply, Failure> {
    Ok(AdminReply::Unlocked { until: at(9_000) })
}

fn at_host<const N: usize>(
    word: &str,
    typed: &[Option<&'static str>],
    replies: [Result<AdminReply, Failure>; N],
) -> Scripted {
    let mut host = Scripted::new(typed, replies);
    host.words = vec![word.into()];
    host
}

/// AC1, AC2: the member is found first, then the length is asked for, then the passphrase, which goes with its own
/// request and shows nowhere.
#[test]
fn the_member_types_their_passphrase_once_they_were_found() {
    let typed = [Some("3"), Some(PASSPHRASE)];
    let mut host = at_host("Ella", &typed, [found(None), unlocked()]);
    unlock(&mut host).expect("unlocked");
    let name = "Ella".to_owned();
    assert_eq!(host.seen[0], Seen::Asked(AdminRequest::FindMember { name }));
    let member = ella(None).id;
    let request = AdminRequest::Unlock {
        member,
        minutes: 180,
    };
    assert_eq!(host.seen[3], Seen::Asked(request));
    assert_eq!(host.seen[4], Seen::Secret(PASSPHRASE.to_owned()));
    let questions = host.questions();
    for words in [
        "Ella is locked",
        "1 to 24",
        "Enter alone for 12 hours",
        "Ella types their own",
    ] {
        assert!(questions.contains(words), "no {words} in {questions}");
    }
    let said = host.said();
    assert!(said.contains("Unlocked until <9000>"), "{said}");
    // What a script keeps names nobody.
    assert!(!said.contains("Ella"));
    assert!(!questions.contains("quartz") && !said.contains("quartz"));
}

/// AC1: Enter alone takes what the household proposes, and who is unlocked already hears until when.
#[test]
fn the_length_that_the_household_proposes_is_taken_by_enter() {
    let typed = [Some(""), Some(PASSPHRASE)];
    let mut host = at_host("Ella", &typed, [found(Some(5_000)), unlocked()]);
    unlock(&mut host).expect("unlocked");
    let asked = host.asked();
    assert!(matches!(asked[1], AdminRequest::Unlock { minutes, .. } if *minutes == PROPOSED));
    let questions = host.questions();
    assert!(questions.contains("unlocked until <5000>"), "{questions}");
}

/// A length that is none is asked for again, some times, and the Core hears nothing of it.
#[test]
fn only_a_whole_number_of_hours_is_a_length() {
    for wrong in ["0", "25", "1.5", "-1", "65536", PASSPHRASE] {
        let typed = [Some(wrong); TRIES];
        let mut host = at_host("Ella", &typed, [found(None)]);
        assert!(
            matches!(unlock(&mut host), Err(Failure::Nothing(_))),
            "{wrong}"
        );
        assert_eq!(host.asked().len(), 1);
        let questions = host.questions();
        assert!(!questions.contains("quartz"));
        assert!(questions.contains("it can be read above"), "{questions}");
    }
    let typed = [Some("25"), Some("24"), Some(PASSPHRASE)];
    let mut host = at_host("Ella", &typed, [found(None), unlocked()]);
    unlock(&mut host).expect("unlocked");
    let asked = host.asked();
    assert!(matches!(asked[1], AdminRequest::Unlock { minutes, .. } if *minutes == 24 * 60));
}

/// A name that nobody has ends it before anything is asked, and is not repeated.
#[test]
fn a_name_that_nobody_has_asks_for_nothing() {
    let mut host = at_host(PASSPHRASE, &[], [refused("admin.no_such_member")]);
    let failure = unlock(&mut host).expect_err("nobody");
    assert_eq!((host.questions(), host.said()), Default::default());
    assert!(!failure.to_string().contains("quartz"));
    let mut host = Scripted::new(&[], []);
    unlock(&mut host).expect_err("no name");
    assert!(host.seen.is_empty());
}

/// Enter alone, and an input that ends, send nothing: it is no try.
#[test]
fn without_a_passphrase_nothing_is_sent() {
    for typed in [[Some(""), Some("")], [Some(""), None]] {
        let mut host = at_host("Ella", &typed, [found(None)]);
        let failure = unlock(&mut host).expect_err("nothing typed");
        let is_expected = matches!(
            failure,
            Failure::Nothing(_) | Failure::Prompt(PromptError::Closed)
        );
        assert!(is_expected, "{failure}");
        assert_eq!(host.asked().len(), 1);
    }
}

/// AC2: a refusal ends the command with a failure: the next try is another run.
#[test]
fn a_refusal_ends_it() {
    for code in ["admin.wrong_passphrase", "admin.passphrase_too_soon"] {
        let typed = [Some(""), Some(PASSPHRASE)];
        let mut host = at_host("Ella", &typed, [found(None), refused(code)]);
        let failure = unlock(&mut host).expect_err("refused");
        assert!(matches!(failure, Failure::Asked(Server::Core, _)));
        assert_eq!(failure.status(), 1);
        assert_eq!(host.said(), "");
    }
}

/// An answer to something else is no success, and one that could not be written says that it was done.
#[test]
fn what_was_done_is_told_as_it_is() {
    let other = || status_of(administrator(None));
    let mut host = at_host("Ella", &[], [other()]);
    assert!(matches!(unlock(&mut host), Err(Failure::OtherAnswer(_))));
    let typed = [Some(""), Some(PASSPHRASE)];
    let mut host = at_host("Ella", &typed, [found(None), other()]);
    assert!(matches!(unlock(&mut host), Err(Failure::OtherAnswer(_))));
    let mut host = at_host("Ella", &typed, [found(None), unlocked()]);
    host.is_full = true;
    let failure = unlock(&mut host).expect_err("not written");
    assert!(
        failure
            .to_string()
            .starts_with("the member is unlocked, but")
    );
}

/// A name that would not show as it is, or that would change the terminal, is shown as text.
#[test]
fn a_name_does_nothing_to_the_terminal() {
    let mut told = ella(None);
    told.name = "El\u{1b}[2Jla".to_owned();
    let found = Ok(AdminReply::MemberFound(told));
    let mut host = at_host("Ella", &[Some(""), None], [found]);
    unlock(&mut host).expect_err("cut");
    assert!(!host.questions().contains('\u{1b}'));
}

#[test]
fn a_length_is_told_in_hours_and_minutes() {
    let told = [
        (60, "1 hour"),
        (720, "12 hours"),
        (30, "30 min"),
        (90, "1 h 30 min"),
    ];
    for (minutes, text) in told {
        assert_eq!(length(minutes), text);
    }
}
