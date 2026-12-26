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

/// The same with the domain of the check, which is of nothing else either.
#[test]
fn the_challenge_of_a_check_matches_a_known_answer() {
    let given = key(sequence()).passkey_check(&[7; 16], 1_000);
    let expected = "150556b11dbb8c93020dca74feb8d3de6446f2553434d3f337646e4c44feea57";
    assert_eq!(given.expect("given").to_vec(), hex(expected));
}

/// The same for the two that are of something: its bytes come after the domain.
#[test]
fn what_is_made_for_a_device_or_a_session_matches_a_known_answer() {
    let key = key(sequence());
    let nonce = key.device_nonce(&[5; 16], &[7; 16], 1_000).expect("given");
    let expected = "f3f48d6ad80802c09d253f6b3c1ccebaa2d75b062fb425a273efdd186177052b";
    assert_eq!(nonce.to_vec(), hex(expected));
    let proof = key.session_proof(&[5; 32], &[7; 16], 1_000).expect("given");
    let expected = "370340ff70938670fa874bf431c49c42442559564edd4a07cdd0df6a888a05af";
    assert_eq!(proof.to_vec(), hex(expected));
}

#[test]
fn another_number_moment_or_key_gives_another_challenge() {
    let given = [
        key(sequence()).challenge(&[7; 16], 1_000),
        key(sequence()).challenge(&[8; 16], 1_000),
        key(sequence()).challenge(&[7; 16], 1_001),
        key([0x42; 32]).challenge(&[7; 16], 1_000),
        key(sequence()).passkey_check(&[7; 16], 1_000),
        key(sequence()).passkey_check(&[8; 16], 1_000),
        key(sequence()).passkey_check(&[7; 16], 1_001),
        key(sequence()).device_nonce(&[5; 16], &[7; 16], 1_000),
        key(sequence()).device_nonce(&[6; 16], &[7; 16], 1_000),
        key(sequence()).device_nonce(&[5; 16], &[8; 16], 1_000),
        key(sequence()).device_nonce(&[5; 16], &[7; 16], 1_001),
        key(sequence()).session_proof(&[5; 32], &[7; 16], 1_000),
        key(sequence()).session_proof(&[6; 32], &[7; 16], 1_000),
        key(sequence()).session_proof(&[5; 32], &[8; 16], 1_000),
        key(sequence()).session_proof(&[5; 32], &[7; 16], 1_001),
    ];
    for (place, one) in given.iter().enumerate() {
        for other in &given[place + 1..] {
            assert_ne!(one, other);
        }
    }
}
