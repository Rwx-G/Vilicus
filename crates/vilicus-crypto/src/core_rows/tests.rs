//! The MAC of the `core.db` rows (Story 5.2, review M1): a known answer, and each change it refuses.

use super::*;
use crate::hierarchy::InstanceKey;
use crate::key::Slot;
use crate::test_support::hex;

fn key(bytes: [u8; 32]) -> CoreRowsKey {
    let mut slot = Slot::new().expect("slot");
    slot.with_key_mut(|key| *key = bytes).expect("planted");
    InstanceKey::from_key(SymmetricKey::from_slot(slot), 1)
        .core_rows_key()
        .expect("rows key")
}

fn sequence() -> [u8; 32] {
    core::array::from_fn(|index| u8::try_from(index).expect("small"))
}

/// Pinned against HKDF-SHA-256 and HMAC-SHA-256 computed with Python's `hmac` and `hashlib` from the
/// instance key 0x00..0x1f: the domain label and its end byte, the format version, the algorithm, the
/// row count, then each row in ascending order with its `u32` big-endian length.
#[test]
fn the_rows_mac_matches_a_known_answer_whatever_the_order() {
    let key = key(sequence());
    let expected = hex("0001000167fbb21d207835ec3b99bbdd995d2df110546d0e7ed4c2349af05f43e0d82e1c");
    for rows in [[&b"beta"[..], b"alpha"], [b"alpha", b"beta"]] {
        let stored = key.seal(&rows).expect("seal");
        assert_eq!(stored.to_vec(), expected);
        assert_eq!(key.verify(&stored, &rows), Ok(()));
    }
}

#[test]
fn a_changed_row_key_or_stored_form_is_refused() {
    let key = key(sequence());
    let rows: [&[u8]; 2] = [b"clock of today", b"deadline of today"];
    let stored = key.seal(&rows).expect("seal");
    let changed: [&[&[u8]]; 5] = [
        &[],
        &rows[..1],
        &[rows[0], b"deadline of a month ago"],
        &[rows[0], rows[1], b"another"],
        &[rows[0], rows[1], rows[1]],
    ];
    for rows in changed {
        assert_eq!(key.verify(&stored, rows), Err(CryptoError::Mac), "{rows:?}");
    }
    for index in 0..stored.len() {
        let mut edited = stored;
        edited[index] ^= 1;
        assert_eq!(key.verify(&edited, &rows), Err(CryptoError::Mac), "{index}");
    }
    for other in [
        &stored[..stored.len() - 1],
        &[&stored[..], &[0]].concat(),
        &[],
    ] {
        assert_eq!(key.verify(other, &rows), Err(CryptoError::Mac));
    }
    let other = super::tests::key([0x42; 32]);
    assert_eq!(other.verify(&stored, &rows), Err(CryptoError::Mac));
}
