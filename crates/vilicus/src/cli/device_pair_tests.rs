//! Story 9.7, AC1, AC2 and AC4: what is asked and told at the host, and where the passphrase, the code and the number go.

use vilicus_core::host_cli::{Id, PairedCounts, PairingCode};

use super::super::finish::tests::{Scripted, Seen, administrator, refused, status_of};
use super::*;

const PASSPHRASE: &str = "seven owls count quiet rivers";
const NUMBER_SHOWN: &str = "0123 4567 8901";

fn ella() -> FoundMember {
    FoundMember {
        id: Id::parse("017f22e2-79b0-7cc3-98c4-dc0c0c07398f").expect("an id"),
        name: "Ella".to_owned(),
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
        ],
        [
            status_of(administrator(None)),
            refused("admin.no_such_member"),
            found(),
            refused("admin.wrong_passphrase"),
            begun(),
            refused("admin.other_pairing_number"),
            refused("admin.no_browser_yet"),
            paired(),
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
            &find("Bob"),
            &find("Ella"),
            &begin,
            &begin,
            &confirm("012345678902"),
            &confirm(NUMBER_SHOWN),
            &confirm(NUMBER_SHOWN),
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
        "somebody else sent their key in its place",
    ] {
        assert!(questions.contains(words), "no {words} in {questions}");
    }
    let said = host.said();
    assert!(
        said.contains("1 passkey(s) and 2 paired device(s)"),
        "{said}"
    );
    assert!(!said.contains(&code) && !said.contains(PASSPHRASE));

    let readme = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/README.md");
    let readme = std::fs::read_to_string(readme).expect("the README of the package");
    assert!(readme.contains("\n## One more browser\n"));
    assert!(readme.contains(&format!("sudo {PAIR_COMMAND}\n")));
    assert_eq!(PAIR_COMMAND, format!("vilicus {PAIR}"));
}

/// Where nobody can be a member nothing is asked, and neither is it where the Gateway does not come back.
#[test]
fn nothing_is_asked_for_where_no_browser_can_be_paired() {
    let mut host = Scripted::new(&[], [Ok(AdminReply::Status(SetupStatus::Closed))]);
    assert!(told(&mut host).contains("no member yet"));
    let mut host = Scripted::new(&[Some("Ella")], [status_of(administrator(None)), found()]);
    host.is_gateway_gone = true;
    assert!(told(&mut host).contains("could not be started again"));
    // Neither the passphrase was asked for, nor a code.
    assert_eq!(host.asked().len(), 2);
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
            [status_of(administrator(None)), found(), begun(), ended()],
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
            found(),
            refused("admin.wrong_passphrase"),
            refused("admin.passphrase_too_soon"),
            refused("admin.wrong_passphrase"),
        ],
    );
    assert!(told(&mut host).contains("no right passphrase"));
    let mut host = Scripted::new(
        &[Some("Ella"), Some(""), Some("")],
        [status_of(administrator(None)), found()],
    );
    assert!(told(&mut host).contains("nothing was typed"));
}

/// AC4: a browser that is paired is not told to be none because the entry is late.
#[test]
fn a_late_entry_does_not_hide_that_the_browser_is_paired() {
    for done in DONE {
        let mut host = Scripted::new(
            &[Some("Ella"), Some(""), Some(PASSPHRASE), Some(NUMBER_SHOWN)],
            [
                status_of(administrator(None)),
                found(),
                begun(),
                refused(done),
            ],
        );
        pair(&mut host).expect("paired");
        let said = host.said();
        assert!(
            said.starts_with("The browser is paired with Ella"),
            "{said}"
        );
    }
}
