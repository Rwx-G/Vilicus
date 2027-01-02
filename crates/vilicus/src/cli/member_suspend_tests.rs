//! Story 9.10: what the operator is asked and told at the host, and where the passphrase goes.

use vilicus_core::host_cli::Id;

use super::super::finish::tests::{Scripted, Seen, refused};
use super::*;

const PASSPHRASE: &str = "quartz umbrella ninety lantern";

fn id(number: u8) -> Id {
    format!("01890a5d-ac96-774b-bcce-b302099a80{number:02x}")
        .parse()
        .expect("an id")
}

fn member(number: u8, name: &str) -> HostMember {
    HostMember {
        id: id(number),
        name: name.to_owned(),
        is_suspended: false,
        is_adult: true,
    }
}

fn household(members: &[HostMember]) -> Result<AdminReply, Failure> {
    Ok(AdminReply::Members(members.to_vec()))
}

fn asks(member: u8, by: u8, leaves_nobody: bool) -> AdminRequest {
    AdminRequest::SuspendMember(MemberToSuspend {
        member: id(member),
        by: id(by),
        leaves_nobody,
    })
}

/// The passphrase of another adult goes to the Core alone, after the operator read what it does and how it is lifted.
#[test]
fn a_member_is_suspended_with_another_adult() {
    let ella = HostMember {
        is_suspended: true,
        ..member(1, "Ella")
    };
    let members = [ella, member(2, "Noe"), member(3, "Lou")];
    let typed = [Some("2"), Some("1"), Some("yes"), Some(PASSPHRASE)];
    let replies = [household(&members), Ok(AdminReply::MemberSuspended)];
    let mut host = Scripted::new(&typed, replies);
    suspend(&mut host).expect("suspended");
    assert_eq!(host.asked(), [&AdminRequest::Members, &asks(3, 2, false)]);
    let place = |what: &dyn Fn(&Seen) -> bool| host.seen.iter().position(what).expect("seen");
    let told = place(&|seen| matches!(seen, Seen::Question(text) if text.contains("The way back")));
    let sent = place(&|seen| *seen == Seen::Secret(PASSPHRASE.to_owned()));
    assert!(told < sent);
    let (questions, said) = (host.questions(), host.said());
    for words in [
        "  1. Noe\n  2. Lou\n",
        "  2. Lou, who suspends their own account\n",
        "Their data, their passkeys and their keys stay",
        "another adult lifts it",
        "after a delay in which any adult can object",
        "cannot do that yet",
        "The passphrase of Noe, which is not shown",
    ] {
        assert!(questions.contains(words), "no {words} in {questions}");
    }
    // Whoever is suspended already neither is, nor may.
    assert!(!questions.contains("Ella") && !questions.contains("NOBODY"));
    assert!(said.starts_with("Lou is suspended"), "{said}");
    assert!(!said.contains(PASSPHRASE) && !questions.contains(PASSPHRASE));
}

/// The one adult can with their own passphrase, and reads first that nobody could lift it.
#[test]
fn the_last_adult_reads_that_nobody_could_lift_it() {
    let child = HostMember {
        is_adult: false,
        ..member(2, "Noe")
    };
    let members = [member(1, "Ella"), child];
    let replies = [household(&members), Ok(AdminReply::MemberSuspended)];
    let mut host = Scripted::new(&[Some("1"), Some("yes"), Some(PASSPHRASE)], replies);
    suspend(&mut host).expect("suspended");
    assert_eq!(host.asked()[1], &asks(1, 1, true));
    assert!(host.questions().contains("NOBODY COULD LIFT IT"));

    let mut host = Scripted::new(&[Some("1"), Some("no")], [household(&members)]);
    assert!(matches!(suspend(&mut host), Err(Failure::Declined)));
    assert_eq!(host.asked(), [&AdminRequest::Members]);
}

/// Whoever was added and is not admitted yet neither suspends nor lifts: their passphrase is not asked for, and the one adult
/// beside them is the last one.
#[test]
fn who_waits_for_the_household_is_suspended_by_an_adult() {
    let waits = HostMember {
        is_adult: false,
        ..member(2, "Noe")
    };
    let members = [member(1, "Ella"), waits];
    let replies = [household(&members), Ok(AdminReply::MemberSuspended)];
    let mut host = Scripted::new(&[Some("2"), Some("yes"), Some(PASSPHRASE)], replies);
    suspend(&mut host).expect("suspended");
    assert_eq!(host.asked()[1], &asks(2, 1, false));
    let questions = host.questions();
    assert!(questions.contains("The passphrase of Ella") && !questions.contains("NOBODY"));
    // It names what ends the addition for good, which a suspension does not.
    assert!(host.said().contains(&format!("`sudo vilicus {VETO}`")));
}

/// Nothing is sent where nobody is chosen, and nobody is asked where there is nobody.
#[test]
fn nobody_is_suspended_who_was_not_chosen() {
    let members = [member(1, "Ella"), member(2, "Noe")];
    let mut host = Scripted::new(&[Some("0"), Some("3"), Some("Ella")], [household(&members)]);
    assert!(matches!(suspend(&mut host), Err(Failure::Nothing(_))));
    assert_eq!(host.asked(), [&AdminRequest::Members]);
    let mut host = Scripted::new(&[], [household(&[])]);
    assert!(matches!(suspend(&mut host), Err(Failure::Nothing(_))));
    assert_eq!(host.questions(), "");
}

/// A refusal says why and that nothing changed. One whose entry alone is late is done, and says both.
#[test]
fn a_refusal_and_a_late_entry_say_what_became_of_it() {
    let run = |code| {
        let members = [member(1, "Ella"), member(2, "Noe")];
        let typed = [Some("1"), Some("1"), Some("yes"), Some(PASSPHRASE)];
        let mut host = Scripted::new(&typed, [household(&members), refused(code)]);
        let ended = suspend(&mut host).map_err(|failure| failure.to_string());
        (ended, host.said())
    };
    let shared = ["admin.last_adult", "admin.member_suspended"];
    for code in WORDS.map(|(code, _)| code).into_iter().chain(shared) {
        let (ended, said) = run(code);
        let why = ended.expect_err(code);
        assert!(why.contains("Nothing was changed"), "{code}: {why}");
        assert_eq!(said, "", "{code}");
    }
    for code in DONE {
        let (ended, said) = run(code);
        assert_eq!(ended, Ok(()), "{code}");
        assert!(said.starts_with("Ella is suspended"), "{said}");
        assert!(said.lines().count() > 1, "{said}");
    }
}

/// The documentation of the package has the command, and what the command says of it.
#[test]
fn the_documentation_has_the_command() {
    let readme = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/README.md");
    let readme = std::fs::read_to_string(readme).expect("the README of the package");
    assert!(readme.contains(&format!("sudo vilicus {SUSPEND}\n")));
}
