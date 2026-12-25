//! The challenges of logins (Story 7.6): a known answer, and all it depends on.

use super::*;
use crate::key::Slot;
use crate::test_support::hex;

fn key(bytes: [u8; 32]) -> LoginChallengeKey {
    let mut slot = Slot::new().expect("slot");
    slot.with_key_mut(|key| *key = bytes).expect("planted");
    LoginChallengeKey::from_key(SymmetricKey::from_slot(slot))
}

fn sequence() -> [u8; 32] {
    core::array::from_fn(|index| u8::try_from(index).expect("small"))
}

/// Pinned against HMAC-SHA-256 computed with Python's `hmac` under the key 0x00..0x1f: the domain label and its
/// end byte, the 16 bytes of the number, the 8 of the moment.
#[test]
fn the_challenge_matches_a_known_answer() {
    let given = key(sequence()).challenge(&[7; 16], 1_000).expect("given");
    let expected = "186a6b6f9da1318d545902a80102c374b63c595e66d65ded047aae944829c8f1";
    assert_eq!(given.to_vec(), hex(expected));
}

#[test]
fn another_number_moment_or_key_gives_another_challenge() {
    let given = [
        key(sequence()).challenge(&[7; 16], 1_000),
        key(sequence()).challenge(&[8; 16], 1_000),
        key(sequence()).challenge(&[7; 16], 1_001),
        key([0x42; 32]).challenge(&[7; 16], 1_000),
    ];
    for (place, one) in given.iter().enumerate() {
        for other in &given[place + 1..] {
            assert_ne!(one, other);
        }
    }
}
