//! Story 9.6: what the operator is asked and told at the host as an adult refuses one who was added.

use vilicus_core::host_cli::{Adult, Id, UtcMillis};

use super::super::finish::tests::{Scripted, Seen, refused};
use super::*;

const PASSPHRASE: &str = "seven brown geese over a quiet lake";

fn adult(number: u8, name: &str) -> Adult {
    Adult {
        id: Id::new_v7(UtcMillis::UNIX_EPOCH, [number; 10]).expect("an id"),
        name: name.to_owned(),
    }
}

fn noah_waits(adults: &[(u8, &str)]) -> Result<AdminReply, Failure> {
    Ok(AdminReply::AdultsWhoWait(AdultsWhoWait {
        waiting: vec![adult(9, "Noah")],
        adults: adults
            .iter()
            .map(|(number, name)| adult(*number, name))
            .collect(),
    }))
}

/// The adult says who they are and types their own passphrase, which goes to the Core alone, after they were told what is
/// lost.
#[test]
fn an_adult_refuses_one_with_their_passphrase() {
    for (are_keys_gone, words) in [(true, "Their keys are deleted"), (false, "THERE STILL")] {
        let mut host = Scripted::new(
            &[Some("yes"), Some("2"), Some(PASSPHRASE)],
            [
                noah_waits(&[(1, "Ella"), (2, "Zoe")]),
                Ok(AdminReply::AdultRefused { are_keys_gone }),
            ],
        );
        veto(&mut host).expect("refused");
        let refuse = AdminRequest::RefuseAdult {
            by: adult(2, "Zoe").id,
            member: adult(9, "Noah").id,
        };
        assert_eq!(host.asked(), [&AdminRequest::MayRefuseAdult, &refuse]);
        assert!(host.seen.contains(&Seen::Secret(PASSPHRASE.to_owned())));
        let questions = host.questions();
        for told in ["Noah was added", "is lost for good", "Zoe types their own"] {
            assert!(questions.contains(told), "no {told} in {questions}");
        }
        let said = host.said();
        assert!(said.contains(words) && !(questions + &said).contains(PASSPHRASE));
    }
}

/// A refusal of the passphrase says that nobody was refused, and nothing of an addition or an unlock.
#[test]
fn a_passphrase_that_is_not_taken_refuses_nobody() {
    for (code, _) in WORDS {
        let replies = [noah_waits(&[(1, "Ella")]), refused(code)];
        let mut host = Scripted::new(&[Some("yes"), Some(PASSPHRASE)], replies);
        let told = veto(&mut host).expect_err("refused").to_string();
        assert!(told.to_lowercase().contains("nobody"), "{told}");
        assert!(!told.contains("unlocked") && !told.contains("added"));
        assert!(!(host.questions() + &told).contains(PASSPHRASE));
    }
}

/// Without a yes nothing is asked of the Core, and no passphrase of anybody.
#[test]
fn without_a_yes_nobody_is_refused() {
    let mut host = Scripted::new(&[Some("")], [noah_waits(&[(1, "Ella")])]);
    assert!(matches!(veto(&mut host), Err(Failure::Declined)));
    assert_eq!(host.asked(), [&AdminRequest::MayRefuseAdult]);
}

/// Where nobody waits nothing is asked for.
#[test]
fn where_nobody_waits_nothing_is_asked_for() {
    let mut host = Scripted::new(&[], [refused("admin.no_addition")]);
    veto(&mut host).expect_err("nobody waits");
    assert_eq!(host.questions(), "");
}
