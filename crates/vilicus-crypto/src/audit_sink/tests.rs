//! The seal of a record for the audit sink (Story 11.6): a known answer, and each change it refuses.

use super::*;
use crate::hierarchy::InstanceKey;
use crate::key::Slot;
use crate::test_support::hex;

fn from<const N: usize>(first: u8) -> [u8; N] {
    core::array::from_fn(|index| first + u8::try_from(index).expect("small"))
}

fn key(first: u8) -> AuditSinkKey {
    let mut slot = Slot::new().expect("slot");
    slot.with_key_mut(|key| *key = from(first))
        .expect("planted");
    InstanceKey::from_key(SymmetricKey::from_slot(slot), 1)
        .audit_sink_key()
        .expect("sink key")
}

/// Pinned against HKDF-SHA-256 computed with Python's `hmac` and `hashlib`, and AES-256-GCM with OpenSSL through
/// Python's `cryptography`, from the instance key 0x00..0x1f and the nonce 0xa0..0xab: the additional data is the
/// domain label and its end byte, the format version, the algorithm, then what is in clear.
#[test]
fn a_seal_matches_a_known_answer() {
    let key = key(0);
    let sealed = key
        .seal_with_nonce(b"in clear", from(0xa0), b"a place")
        .expect("seal");
    let expected = "00010001a0a1a2a3a4a5a6a7a8a9aaabf152763c052179bdb8c7ed26545899eb1cb82fc3bd6dad";
    assert_eq!(sealed, hex(expected));
    assert_eq!(sealed.len(), b"a place".len() + AUDIT_SINK_SEAL_LEN);
    assert_eq!(key.open(b"in clear", &sealed).expect("open"), b"a place");
}

#[test]
fn a_seal_changed_cut_or_of_another_key_does_not_open() {
    let sealed = key(0).seal(b"clear", b"place").expect("seal");
    assert_eq!(key(0).open(b"clear", &sealed).expect("open"), b"place");
    for clear in [b"cleat".as_slice(), b"clear ", b""] {
        assert_eq!(key(0).open(clear, &sealed), Err(CryptoError::Open));
    }
    for index in 0..sealed.len() {
        let mut edited = sealed.clone();
        edited[index] ^= 1;
        for refused in [&edited[..], &sealed[..index]] {
            let opened = key(0).open(b"clear", refused);
            assert_eq!(opened, Err(CryptoError::Open), "byte {index}");
        }
    }
    assert_eq!(key(1).open(b"clear", &sealed), Err(CryptoError::Open));
}

/// The sink sees no two records alike when nothing happened between them.
#[test]
fn two_seals_of_one_place_do_not_look_alike() {
    let key = key(0);
    let sealed = [0; 2].map(|_| key.seal(b"", b"place").expect("seal"));
    assert_ne!(sealed[0], sealed[1]);
}
