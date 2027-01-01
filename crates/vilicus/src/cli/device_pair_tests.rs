//! Story 9.7, AC1, AC2 and AC4: what is asked and told at the host, and where the passphrase, the code and the number go.

use vilicus_core::host_cli::{PairedCounts, PairingCode};

use super::super::finish::tests::{Scripted, Seen, administrator, refused, status_of};
use super::*;

const PASSPHRASE: &str = "seven owls count quiet rivers";
const NUMBER_SHOWN: &str = "0123 4567 8901";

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

fn the_code() -> PairingCode {
    PairingCode::of(1_234_567_890).expect("a code")
}

fn begun() -> Result<AdminReply, Failure> {
    Ok(AdminReply::PairingBegun(PendingPairing {
        code: the_code(),
        seconds_left: 120,
    }))
}

fn paired() -> Result<AdminReply, Failure> {
    Ok(AdminReply::DevicePaired(PairedCounts {
        passkeys: 1,
        devices: 2,
    }))
}

fn none_due() -> Result<AdminReply, Failure> {
    Ok(AdminReply::DeviceToCheck { member: None })
}

fn one_due() -> Result<AdminReply, Failure> {
    Ok(AdminReply::DeviceToCheck {
        member: Some(ella()),
    })
}

fn signed_out() -> Result<AdminReply, Failure> {
    Ok(AdminReply::PairedSignedOut)
}

fn signed_in(is_seen: bool) -> Result<AdminReply, Failure> {
    Ok(AdminReply::SignedIn(is_seen))
}

fn ended() -> Result<AdminReply, Failure> {
    Ok(AdminReply::PairingEnded)
}

fn told(host: &mut Scripted) -> String {
    pair(host).expect_err("not paired").to_string()
}

/// The passphrase goes to the Core alone, with the member it is of. The Gateway is started again before the page is
/// opened and before the code is there, and the number that is typed goes to the Core as it was typed.
#[test]
fn a_browser_is_paired_by_the_passphrase_the_code_and_the_number() {
    let mut host = Scripted::new(
        &[
            Some("Bob"),
            Some("Ella"),
            Some(""),
            Some("a wrong one"),
            Some(PASSPHRASE),
            Some("012-3456-7890"),
            Some("0123 4567 8902"),
            Some(NUMBER_SHOWN),
            Some(NUMBER_SHOWN),
            Some(""),
            Some("yes"),
        ],
        [
            status_of(administrator(None)),
            none_due(),
            refused("admin.no_such_member"),
            found(),
            refused("admin.wrong_passphrase"),
            begun(),
            refused("admin.other_pairing_number"),
            refused("admin.no_browser_yet"),
            paired(),
            signed_out(),
            signed_in(true),
        ],
    );
    pair(&mut host).expect("paired");
    let place = |what: &dyn Fn(&Seen) -> bool| host.seen.iter().position(what).expect("seen");
    let code = the_code().to_text();
    let held = place(&|seen| *seen == Seen::Held);
    let restarted = place(&|seen| *seen == Seen::Restarted);
    let page = place(&|seen| matches!(seen, Seen::Question(text) if text.contains(PAIRING_PAGE)));
    let sent = place(&|seen| *seen == Seen::Secret(PASSPHRASE.to_owned()));
    let shown = place(&|seen| matches!(seen, Seen::Question(text) if text.contains(&code)));
    assert!(held < restarted && restarted < page && page < sent && sent < shown);
    let find = |name: &str| AdminRequest::FindMember {
        name: name.to_owned(),
    };
    let begin = AdminRequest::BeginPairing { member: ella().id };
    let confirm = |number| AdminRequest::ConfirmPairing {
        number: PairingNumber::from_text(number).expect("a number"),
    };
    assert_eq!(
        host.asked(),
        [
            &AdminRequest::Status,
            &AdminRequest::DeviceToCheck,
            &find("Bob"),
            &find("Ella"),
            &begin,
            &begin,
            &confirm("012345678902"),
            &confirm(NUMBER_SHOWN),
            &confirm(NUMBER_SHOWN),
            &AdminRequest::PairedSignOut { member: ella().id },
            &AdminRequest::PairedSignedIn { member: ella().id },
        ]
    );
    let questions = host.questions();
    assert!(!questions.contains(PASSPHRASE) && !questions.contains("Bob"));
    for words in [
        "https://home.example.org/pair",
        "one that never opened this instance",
        "Yours does not work for somebody else",
        "It works once, for 120 seconds",
        "waited for 5 minutes",
        "it has 12 digits",
        "No browser brought the code yet",
        "the last four digits of the code were mistyped there",
        "somebody else sent their key in its place",
        "It is no private window",
        "it can be read above: clear the screen",
        "1 passkey(s) and 2 paired device(s)",
        "https://home.example.org/ in a new one",
        "type no passphrase yet",
    ] {
        assert!(questions.contains(words), "no {words} in {questions}");
    }
    let restarts = host.seen.iter().filter(|seen| **seen == Seen::Restarted);
    assert_eq!(restarts.count(), 2);
    let said = host.said();
    assert!(said.contains("The browser of Ella is paired"), "{said}");
    assert!(!said.contains(&code) && !said.contains(PASSPHRASE));

    let readme = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/README.md");
    let readme = std::fs::read_to_string(readme).expect("the README of the package");
    assert!(readme.contains("\n## One more browser\n"));
    assert!(readme.contains(&format!("sudo {PAIR_COMMAND}\n")));
    assert_eq!(PAIR_COMMAND, format!("vilicus {PAIR}"));
}

/// A name on the command line is not asked for, and one of nobody ends the command, which repeats nothing of it.
#[test]
fn a_name_on_the_command_line_is_taken() {
    let typed = [Some(""), Some(""), Some("")];
    let replies = [status_of(administrator(None)), none_due(), found()];
    let mut host = Scripted::new(&typed, replies);
    host.words = vec!["Ella".into()];
    assert!(told(&mut host).contains("nothing was typed"));
    let name = "Ella".to_owned();
    assert_eq!(
        host.asked().last(),
        Some(&&AdminRequest::FindMember { name })
    );
    let questions = host.questions();
    assert!(questions.contains("Yours does not work for somebody else"));
    assert!(!questions.contains("The name of the member"), "{questions}");

    let nobody = refused("admin.no_such_member");
    let mut host = Scripted::new(&[], [status_of(administrator(None)), none_due(), nobody]);
    host.words = vec![PASSPHRASE.into()];
    let told = told(&mut host);
    assert!(told.contains("history of your shell"), "{told}");
    assert!(!told.contains(PASSPHRASE) && host.questions().is_empty());

    assert!(takes(&[]) && takes(&["Ella".into()]));
    for words in [&["Ella", "Bob"][..], &["--help"], &[""]] {
        let words: Vec<_> = words.iter().map(OsString::from).collect();
        assert!(!takes(&words), "{words:?}");
    }
}

/// Where nobody can be a member nothing is asked, and neither is it where the Gateway does not come back.
#[test]
fn nothing_is_asked_for_where_no_browser_can_be_paired() {
    let mut host = Scripted::new(&[], [Ok(AdminReply::Status(SetupStatus::Closed))]);
    assert!(told(&mut host).contains("no member yet"));
    let mut host = Scripted::new(
        &[Some("Ella")],
        [status_of(administrator(None)), none_due(), found()],
    );
    host.is_gateway_gone = true;
    assert!(told(&mut host).contains("could not be started again"));
    // Neither the passphrase was asked for, nor a code.
    assert_eq!(host.asked().len(), 3);
}

/// However the command ends without the number, the code is taken back.
#[test]
fn a_command_that_ends_early_leaves_no_code() {
    for (typed, reply, words) in [
        (Some("STOP"), None, "it was stopped"),
        (None, None, ""),
        (
            Some(NUMBER_SHOWN),
            Some("admin.pairing_numbers_used"),
            "the last try",
        ),
        (Some(NUMBER_SHOWN), Some("admin.no_pairing"), "no pairing"),
    ] {
        let mut host = Scripted::new(
            &[Some("Ella"), Some(""), Some(PASSPHRASE), typed],
            [
                status_of(administrator(None)),
                none_due(),
                found(),
                begun(),
                ended(),
            ],
        );
        if let Some(code) = reply {
            host.replies.insert(1, refused(code));
        }
        let told = told(&mut host);
        assert!(told.contains(words), "{told}");
        assert_eq!(host.asked().last(), Some(&&AdminRequest::EndPairing));
        assert!(host.said().is_empty());
    }
}

/// A wrong passphrase gives no code, and an empty one ends the command before the Core is asked.
#[test]
fn without_the_right_passphrase_there_is_no_code() {
    let mut host = Scripted::new(
        &[Some("Ella"), Some(""), Some("a"), Some("b"), Some("c")],
        [
            status_of(administrator(None)),
            none_due(),
            found(),
            refused("admin.wrong_passphrase"),
            refused("admin.passphrase_too_soon"),
            refused("admin.wrong_passphrase"),
        ],
    );
    assert!(told(&mut host).contains("no right passphrase"));
    let mut host = Scripted::new(
        &[Some("Ella"), Some(""), Some("")],
        [status_of(administrator(None)), none_due(), found()],
    );
    assert!(told(&mut host).contains("nothing was typed"));
}

/// AC4: a browser that is paired is not told to be none because the entry is late.
#[test]
fn a_late_entry_does_not_hide_that_the_browser_is_paired() {
    for done in DONE {
        let mut host = Scripted::new(
            &[
                Some("Ella"),
                Some(""),
                Some(PASSPHRASE),
                Some(NUMBER_SHOWN),
                Some(""),
                Some("yes"),
            ],
            [
                status_of(administrator(None)),
                none_due(),
                found(),
                begun(),
                refused(done),
                signed_out(),
                refused(done),
            ],
        );
        pair(&mut host).expect("paired");
        let said = host.said();
        assert!(said.starts_with("The browser of Ella is paired"), "{said}");
    }
}

/// What is typed up to where the browser is paired, and what the Core answers.
fn up_to_the_check(then: &[Option<&'static str>]) -> Scripted {
    let begin = [
        Some("Ella"),
        Some(""),
        Some(PASSPHRASE),
        Some(NUMBER_SHOWN),
        Some(""),
    ];
    let typed: Vec<_> = begin.iter().chain(then).copied().collect();
    let begin = [
        status_of(administrator(None)),
        none_due(),
        found(),
        begun(),
        paired(),
    ];
    Scripted::new(&typed, begin)
}

/// AC2, after a false page: the browser in front of the member is not the one that was paired, and they cannot sign in.
/// What was paired is taken back.
#[test]
fn a_browser_its_member_cannot_sign_in_with_is_taken_back() {
    for done in [None, Some(DONE[0]), Some(DONE[1])] {
        let mut host = up_to_the_check(&[Some("no"), Some("no")]);
        let removed = done.map_or(Ok(AdminReply::PairedRemoved), refused);
        host.replies.splice(0..0, [removed, signed_out()]);
        let told = told(&mut host);
        for words in [
            "is taken away again",
            "does not know this browser",
            "they change it",
        ] {
            assert!(told.contains(words), "no {words} in {told}");
        }
        assert_eq!(
            host.asked().last(),
            Some(&&AdminRequest::RemovePaired { member: ella().id })
        );
        assert!(
            !host
                .asked()
                .contains(&&AdminRequest::PairedSignedIn { member: ella().id })
        );
        assert!(host.said().is_empty());
        assert!(host.questions().contains("the page /pair says how"));
    }
}

/// A yes alone does not end it: the Core has to know of the sign-in, and a page that says otherwise is false.
#[test]
fn a_sign_in_the_core_does_not_know_of_ends_nothing() {
    let mut host = up_to_the_check(&[Some("yes"), Some("yes")]);
    let replies = [signed_in(true), signed_in(false), signed_out()];
    host.replies.splice(0..0, replies);
    pair(&mut host).expect("paired");
    assert!(host.questions().contains("it is false: type no"));
    assert!(
        !host
            .asked()
            .contains(&&AdminRequest::RemovePaired { member: ella().id })
    );
}

/// A command that was cut off says what is left, and the next one begins there.
#[test]
fn a_check_that_was_cut_off_is_done_by_the_next_command() {
    // The input ends as the page is waited for, and as the question of the check is asked.
    for then in [&[][..], &[None]] {
        let mut host = up_to_the_check(then);
        if then.is_empty() {
            host.typed[0] = None;
        }
        host.replies.insert(0, signed_out());
        let told = told(&mut host);
        assert!(told.contains("nobody checked that it is theirs"), "{told}");
        assert!(told.contains(PAIR_COMMAND), "{told}");
    }
    let mut host = up_to_the_check(&[]);
    host.starts_left = 2;
    assert!(told(&mut host).contains("goes straight to that check"));

    let start = || [status_of(administrator(None)), one_due()];
    for typed in [Some(""), Some("no"), None] {
        let mut host = Scripted::new(&[typed], start());
        let told = told(&mut host);
        assert!(told.contains("checked"), "{told}");
        assert_eq!(host.asked().len(), 2);
        assert!(!host.seen.contains(&Seen::Restarted));
    }
    let mut host = Scripted::new(&[Some("yes"), Some("yes")], start());
    host.replies.splice(0..0, [signed_in(true), signed_out()]);
    pair(&mut host).expect("checked");
    assert!(host.seen.contains(&Seen::Held));
    let asked = host.asked();
    assert!(
        !asked
            .iter()
            .any(|asked| matches!(asked, AdminRequest::FindMember { .. }))
    );
    assert_eq!(
        asked.last(),
        Some(&&AdminRequest::PairedSignedIn { member: ella().id })
    );
}
