//! The chain of the audit log (Story 6.1, AC3): a known answer, and each change it refuses.

use super::*;
use crate::hierarchy::AuditKey;
use crate::key::Slot;
use crate::test_support::hex;

fn key(bytes: [u8; 32]) -> AuditChainKey {
    let mut slot = Slot::new().expect("slot");
    slot.with_key_mut(|key| *key = bytes).expect("planted");
    AuditKey::from_key(SymmetricKey::from_slot(slot))
        .chain_key()
        .expect("chain key")
}

fn sequence() -> [u8; 32] {
    core::array::from_fn(|index| u8::try_from(index).expect("small"))
}

/// Pinned against HKDF-SHA-256 and HMAC-SHA-256 computed with Python's `hmac` and `hashlib` from the audit
/// key 0x00..0x1f: the domain label and its end byte, the format version, the algorithm, the sequence number
/// as a `u64`, the previous hash and the content each after its `u32` length, the integers big-endian.
#[test]
fn the_chain_matches_a_known_answer() {
    let key = key(sequence());
    let first = key.link(0, &[], b"opening").expect("link");
    assert_eq!(
        first.to_vec(),
        hex("00010001e2874a357e46f684b61890e8c706fc6212b985a1c6df3861d7864a7f67be8e65")
    );
    let second = key.link(1, &first, b"first entry").expect("link");
    assert_eq!(
        second.to_vec(),
        hex("0001000103a930a65caa440471cc0a798944d918d53b0fb901d5a60811c938a4750ce9d3")
    );
    assert_eq!(key.verify(&first, 0, &[], b"opening"), Ok(()));
    assert_eq!(key.verify(&second, 1, &first, b"first entry"), Ok(()));
}

#[test]
fn a_changed_part_key_or_hash_is_refused() {
    let key = key(sequence());
    let previous = key.link(6, &[], b"before").expect("link");
    let hash = key.link(7, &previous, b"entry").expect("link");
    let other = key.link(6, &[], b"other").expect("link");
    for (sequence, previous, content) in [
        (8, &previous[..], &b"entry"[..]),
        (7, &other, b"entry"),
        (7, &[], b"entry"),
        (7, &previous, b"entrY"),
        (7, &previous, b""),
        // The same bytes, cut elsewhere.
        (7, &[&previous[..], b"e"].concat(), b"ntry"),
    ] {
        let verified = key.verify(&hash, sequence, previous, content);
        assert_eq!(verified, Err(CryptoError::Mac), "{sequence} {content:?}");
    }
    for index in 0..hash.len() {
        let mut edited = hash;
        edited[index] ^= 1;
        let verified = key.verify(&edited, 7, &previous, b"entry");
        assert_eq!(verified, Err(CryptoError::Mac), "{index}");
    }
    for cut in [&hash[..hash.len() - 1], &[&hash[..], &[0]].concat(), &[]] {
        let verified = key.verify(cut, 7, &previous, b"entry");
        assert_eq!(verified, Err(CryptoError::Mac));
    }
    let another = super::tests::key([0x42; 32]);
    let verified = another.verify(&hash, 7, &previous, b"entry");
    assert_eq!(verified, Err(CryptoError::Mac));
}
