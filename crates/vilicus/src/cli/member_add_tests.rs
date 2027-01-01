//! Story 9.5, AC1, AC2 and AC7: what the operator is asked and told at the host as an adult is added, and where the
//! passphrase and the token are.

use vilicus_core::host_cli::{
    AdminToken, HostMember, Language, NewMember, OneTimeToken, UtcMillis,
};

use super::super::finish::tests::{Scripted, Seen, administrator, refused, status_of};
use super::*;

const PASSPHRASE: &str = "seven brown geese over a quiet lake";

/// Whom the Core adds.
const NOE: u8 = 9;

fn sign_out(number: u8) -> AdminRequest {
    AdminRequest::AddedMemberSignOut { member: id(number) }
}

fn signed_in(number: u8) -> AdminRequest {
    AdminRequest::AddedMemberSignedIn { member: id(number) }
}

fn id(number: u8) -> Id {
    Id::new_v7(UtcMillis::UNIX_EPOCH, [number; 10]).expect("an id")
}

fn adult(number: u8, name: &str) -> Adult {
    Adult {
        id: id(number),
        name: name.to_owned(),
    }
}

fn stands(stands: HostEnrollment) -> Result<AdminReply, Failure> {
    Ok(AdminReply::AdultsWhoAdd(AdultsWhoAdd {
        adults: vec![adult(1, "Ella")],
        stands,
        unchecked: Vec::new(),
    }))
}

/// Noe, whose id the token came with, is a member; whoever is in `before` was unchecked already.
fn enrolled(before: &[Adult]) -> Result<AdminReply, Failure> {
    let unchecked = before.iter().cloned().chain([adult(NOE, "Noe")]);
    Ok(AdminReply::AdultsWhoAdd(AdultsWhoAdd {
        adults: vec![adult(1, "Ella")],
        stands: HostEnrollment::Nothing,
        unchecked: unchecked.collect(),
    }))
}

fn free() -> Result<AdminReply, Failure> {
    stands(HostEnrollment::Nothing)
}

fn the_token() -> OneTimeToken {
    OneTimeToken::from_bytes([3; 16])
}

fn given() -> Result<AdminReply, Failure> {
    Ok(AdminReply::AdditionBegun {
        member: id(NOE),
        token: AdminToken {
            token: the_token(),
            seconds_left: 900,
        },
    })
}

fn noe_by(number: u8) -> AdminRequest {
    AdminRequest::AddAdult {
        by: id(number),
        new: NewMember {
            name: "Noe".to_owned(),
            language: Language::French,
        },
    }
}

fn told(host: &mut Scripted) -> String {
    add(host).expect_err("not added").to_string()
}

/// The passphrase goes to the Core alone, with whose it is and whom they add. The Gateway is started again before the token
/// is there, and the token is on the terminal and not on standard output.
#[test]
fn the_right_passphrase_gives_a_token_for_the_page() {
    let mut host = Scripted::new(
        &[
            Some("Noe"),
            Some("FR"),
            Some(PASSPHRASE),
            Some(""),
            Some(""),
            Some("yes"),
            Some("yes"),
        ],
        [
            status_of(administrator(None)),
            free(),
            given(),
            stands(HostEnrollment::Enrolling),
            enrolled(&[adult(3, "Lou")]),
            Ok(AdminReply::AddedMemberSignedOut),
            Ok(AdminReply::SignedIn(false)),
            Ok(AdminReply::SignedIn(true)),
        ],
    );
    add(&mut host).expect("added");
    let place = |what: &dyn Fn(&Seen) -> bool| host.seen.iter().position(what).expect("seen");
    let token = the_token().to_text();
    let held = place(&|seen| *seen == Seen::Held);
    let sent = place(&|seen| *seen == Seen::Secret(PASSPHRASE.to_owned()));
    let restarted = place(&|seen| *seen == Seen::Restarted);
    let shown = place(&|seen| matches!(seen, Seen::Question(text) if text.contains(&token)));
    assert!(held < sent && sent < restarted && restarted < shown);
    let may = &AdminRequest::MayAddAdult;
    // Lou, whose suspension was lifted meanwhile, is not who signed in here.
    let (out, signed_in) = (&sign_out(NOE), &signed_in(NOE));
    assert_eq!(
        host.asked(),
        [
            &AdminRequest::Status,
            may,
            &noe_by(1),
            may,
            may,
            out,
            signed_in,
            signed_in
        ]
    );
    // It is started again before the sessions end, so that the Gateway of before opens none after.
    let last_restart = host.seen.iter().rposition(|seen| *seen == Seen::Restarted);
    let ended = place(&|seen| *seen == Seen::Asked(out.clone()));
    assert!(restarted < last_restart.expect("again") && last_restart < Some(ended));
    let questions = host.questions();
    assert!(!questions.contains(PASSPHRASE));
    for words in [
        "https://home.example.org/enroll",
        "within 15 minutes",
        "The passphrase of Ella is never typed there",
        "Noe is to be added as an adult, with their pages in French",
        "Ella types their own passphrase",
        "They are not enrolled yet",
        "nobody signed in as the member who was added since",
    ] {
        assert!(questions.contains(words), "no {words} in {questions}");
    }
    assert!(!questions.contains("Who adds them?"));
    let said = host.said();
    assert!(!said.contains(PASSPHRASE) && !said.contains(&token));
    assert!(
        said.starts_with("Noe is a member: they signed in"),
        "{said}"
    );
    assert_eq!(ADD_COMMAND, format!("vilicus {ADD}"));
}

/// AC1: where nobody can be added nothing is asked for; and a passphrase that is not right gives no token, and does not
/// restart the Gateway.
#[test]
fn no_token_without_a_passphrase_that_is_right() {
    for (code, words) in [
        ("admin.no_member", "no member yet"),
        ("admin.first_unchecked", "nobody checked who they are"),
    ] {
        let replies = [status_of(administrator(None)), refused(code)];
        let mut host = Scripted::new(&[], replies);
        let told = told(&mut host);
        assert!(told.contains(words), "no {words} in {told}");
        assert_eq!(host.questions(), "");
    }
    let mut host = Scripted::new(&[], [Ok(AdminReply::Status(SetupStatus::Closed))]);
    assert!(told(&mut host).contains("NO ADMINISTRATOR"));
    for (code, words) in [
        ("admin.wrong_passphrase", "not their passphrase"),
        ("admin.passphrase_too_soon", "was not looked at"),
        ("admin.addition_under_way", "being added already"),
        ("admin.name_taken", "another member has that name"),
        ("admin.done_unrecorded", "no token is shown"),
        ("admin.done_conflict", "no token is shown"),
    ] {
        let replies = [status_of(administrator(None)), free(), refused(code)];
        let mut host = Scripted::new(&[Some("Noe"), Some("fr"), Some(PASSPHRASE)], replies);
        let told = told(&mut host);
        assert!(told.contains(words), "no {words} in {told}");
        assert!(!told.contains(PASSPHRASE) && !host.has_restarted());
    }
}

/// With more than one adult the operator says whose passphrase it is, by a number of the list and nothing else.
#[test]
fn the_adult_who_adds_is_chosen_from_the_household() {
    let several = || {
        Ok(AdminReply::AdultsWhoAdd(AdultsWhoAdd {
            adults: vec![adult(1, "Ella"), adult(2, "Lou")],
            stands: HostEnrollment::Nothing,
            unchecked: Vec::new(),
        }))
    };
    let run = |numbers: &[&'static str]| {
        let mut typed = vec![Some("Noe"), Some("fr")];
        typed.extend(numbers.iter().copied().map(Some));
        typed.push(Some(PASSPHRASE));
        let replies = [
            status_of(administrator(None)),
            several(),
            refused("admin.wrong_passphrase"),
        ];
        let mut host = Scripted::new(&typed, replies);
        (told(&mut host), host)
    };
    for (numbers, by) in [(&["1"][..], 1), (&["0", "3", "2"][..], 2)] {
        let (_, host) = run(numbers);
        assert!(host.questions().contains("  1  Ella\n  2  Lou\n"));
        assert_eq!(host.asked().last(), Some(&&noe_by(by)));
    }
    let (told, host) = run(&["Ella", "-1", ""]);
    assert!(told.starts_with("nobody was named"), "{told}");
    assert!(!host.seen.contains(&Seen::Secret(PASSPHRASE.to_owned())));
}

/// AC7: one is added at a time. The one that is under way is ended by the word for it alone.
#[test]
fn an_addition_that_is_under_way_is_ended_or_left() {
    let run = |typed: &[Option<&'static str>], cancelled| {
        let replies = [
            status_of(administrator(None)),
            stands(HostEnrollment::InUse),
            cancelled,
        ];
        let mut host = Scripted::new(typed, replies);
        (told(&mut host), host)
    };
    for typed in ["", "yes", "stop"] {
        let (told, host) = run(&[Some(typed)], Ok(AdminReply::AdditionCancelled));
        assert!(told.contains("Nothing was changed"), "{told}");
        assert!(!host.asked().contains(&&AdminRequest::CancelAddition));
        assert!(host.questions().contains("made no passkey yet"));
    }
    // It may be over by then, which is as good.
    for cancelled in [
        Ok(AdminReply::AdditionCancelled),
        refused("admin.no_addition"),
    ] {
        let (_, host) = run(&[Some("END"), None], cancelled);
        assert_eq!(host.asked().last(), Some(&&AdminRequest::CancelAddition));
        assert!(host.questions().contains("The name of the new adult"));
    }
    let (told, host) = run(&[Some("end")], refused("admin.not_recorded"));
    assert!(!told.is_empty() && !host.questions().contains("The name of the new adult"));
}

/// A token that enrolls nobody any more is not left waiting: neither when the operator stops, nor when the Gateway does not
/// start. One that is over ends the command.
#[test]
fn what_enrolls_nobody_is_ended_and_said() {
    let typed = [Some("Noe"), Some("fr"), Some(PASSPHRASE), Some("stop")];
    let mut host = Scripted::new(
        &typed,
        [
            status_of(administrator(None)),
            free(),
            given(),
            stands(HostEnrollment::Enrolling),
            Ok(AdminReply::AdditionCancelled),
        ],
    );
    let said = told(&mut host);
    assert!(said.starts_with("nobody was added"), "{said}");
    assert_eq!(host.asked().last(), Some(&&AdminRequest::CancelAddition));

    let mut host = Scripted::new(
        &typed,
        [
            status_of(administrator(None)),
            free(),
            given(),
            Ok(AdminReply::AdditionCancelled),
        ],
    );
    host.is_gateway_gone = true;
    assert!(told(&mut host).starts_with("the passphrase is right, and nobody was added"));
    assert!(!host.questions().contains(&the_token().to_text()));
    assert_eq!(host.asked().last(), Some(&&AdminRequest::CancelAddition));

    let mut host = Scripted::new(
        &[Some("Noe"), Some("fr"), Some(PASSPHRASE), Some("")],
        [
            status_of(administrator(None)),
            free(),
            given(),
            free(),
            Ok(AdminReply::Members(Vec::new())),
        ],
    );
    let said = told(&mut host);
    assert!(said.contains("the time is over"), "{said}");
}

/// Another adult suspended them before the check: they are a member, and the command neither says that nobody was added nor
/// that the check can be made.
#[test]
fn one_who_was_suspended_before_the_check_is_said_to_be() {
    let noe = HostMember {
        id: id(NOE),
        name: "Noe".to_owned(),
        is_suspended: true,
        is_adult: false,
    };
    let typed = [
        Some("Noe"),
        Some("fr"),
        Some(PASSPHRASE),
        Some(""),
        Some("yes"),
    ];
    let as_it_waits = [free(), Ok(AdminReply::Members(vec![noe]))];
    let as_they_sign_in = [
        enrolled(&[]),
        Ok(AdminReply::AddedMemberSignedOut),
        refused("admin.member_suspended"),
    ];
    for since in [Vec::from(as_it_waits), Vec::from(as_they_sign_in)] {
        let mut host = Scripted::new(&typed, [status_of(administrator(None)), free(), given()]);
        // The last one is given first.
        host.replies.splice(0..0, since.into_iter().rev());
        let said = told(&mut host);
        assert!(
            said.starts_with("Noe was added, and is suspended"),
            "{said}"
        );
        assert!(said.contains("the name Noe stays taken"), "{said}");
    }
}

/// The page said that all is well, and the person cannot sign in: the member may be somebody else's.
#[test]
fn a_member_who_cannot_sign_in_may_be_somebody_else() {
    let mut host = Scripted::new(
        &[
            Some("Noe"),
            Some("fr"),
            Some(PASSPHRASE),
            Some(""),
            Some("no"),
            Some("no"),
        ],
        [
            status_of(administrator(None)),
            free(),
            given(),
            enrolled(&[]),
            Ok(AdminReply::AddedMemberSignedOut),
        ],
    );
    let said = told(&mut host);
    for words in [
        "MAY BE SOMEBODY ELSE THAN Noe",
        "gets none while nobody checked them",
        "`sudo vilicus member veto`, with the passphrase of an adult",
        "Noe can be added again",
        "`sudo vilicus member suspend`",
    ] {
        assert!(said.contains(words), "no {words} in {said}");
    }
    assert_eq!(host.said(), "");
    assert!(!host.asked().contains(&&signed_in(NOE)));
    let readme = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/README.md");
    let readme = std::fs::read_to_string(readme).expect("the README of the package");
    assert!(readme.contains("\n### Another adult\n"));
    assert!(readme.contains(&format!("sudo {ADD_COMMAND}\n")));
}

/// A command that was cut off before the check goes on there when it is run again, once the operator said so. It names whom
/// it checks, and of two it checks one after the other, each by their own id.
#[test]
fn whom_nobody_checked_is_checked_when_the_command_is_run_again() {
    let again = |typed: &[Option<&'static str>]| {
        let mut host = Scripted::new(
            typed,
            [
                status_of(administrator(None)),
                enrolled(&[adult(3, "Lou")]),
                Ok(AdminReply::AddedMemberSignedOut),
                Ok(AdminReply::SignedIn(true)),
                Ok(AdminReply::AddedMemberSignedOut),
                Ok(AdminReply::SignedIn(true)),
            ],
        );
        (add(&mut host), host)
    };
    for typed in [None, Some(""), Some("no")] {
        let (ended, host) = again(&[typed]);
        let said = ended.expect_err("nobody was checked").to_string();
        assert!(
            said.contains("nobody checked yet that the member Lou"),
            "{said}"
        );
        assert!(!host.has_restarted());
    }
    let checks = |host: &Scripted| {
        host.asked()[2..]
            .iter()
            .copied()
            .cloned()
            .collect::<Vec<_>>()
    };
    // The second one is left.
    let (ended, host) = again(&[Some("yes"), Some("yes"), Some("")]);
    let said = ended.expect_err("Noe was not checked").to_string();
    assert!(said.contains("the member Noe"), "{said}");
    assert!(host.said().starts_with("Lou is a member"));
    assert_eq!(checks(&host), [sign_out(3), signed_in(3)]);
    let (ended, host) = again(&[Some("yes"); 4]);
    ended.expect("checked");
    assert!(host.has_restarted() && host.seen.contains(&Seen::Held));
    let both = [sign_out(3), signed_in(3), sign_out(NOE), signed_in(NOE)];
    assert_eq!(checks(&host), both);
    assert!(host.said().contains("Noe is a member"));
}
