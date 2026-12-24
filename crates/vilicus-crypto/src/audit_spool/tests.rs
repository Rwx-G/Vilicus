//! The seal of a spooled audit entry (Story 6.3, AC1 and AC5): a known answer, and each change it refuses.

use super::*;
use crate::hierarchy::InstanceKey;
use crate::key::Slot;
use crate::test_support::hex;

fn key(bytes: [u8; 32]) -> AuditSpoolKey {
    let mut slot = Slot::new().expect("slot");
    slot.with_key_mut(|key| *key = bytes).expect("planted");
    InstanceKey::from_key(SymmetricKey::from_slot(slot), 1)
        .audit_spool_key()
        .expect("spool key")
}

fn from<const N: usize>(first: u8) -> [u8; N] {
    core::array::from_fn(|index| first + u8::try_from(index).expect("small"))
}

const PLACE: AuditSpoolPlace = AuditSpoolPlace {
    spool: [0x5a; AUDIT_SPOOL_ID_LEN],
    sequence: 7,
};

/// Pinned against HKDF-SHA-256 computed with Python's `hmac` and `hashlib`, and AES-256-GCM with OpenSSL
/// through Python's `cryptography`, from the instance key 0x00..0x1f, the nonce 0xa0..0xab and the spool
/// 0x10..0x1f: the additional data is the domain label and its end byte, the format version, the algorithm,
/// the spool and the number as a `u64`, the integers big-endian.
#[test]
fn a_sealed_entry_matches_a_known_answer() {
    let place = AuditSpoolPlace {
        spool: from(0x10),
        ..PLACE
    };
    let key = key(from(0));
    let sealed = key
        .seal_with_nonce(place, from(0xa0), b"an audit entry")
        .expect("seal");
    assert_eq!(
        sealed,
        hex(
            "00010001a0a1a2a3a4a5a6a7a8a9aaabcf09e188eb17c6a78bcedb4dd6bf0591eb42ef0bffbfd8cdb822e1574708"
        )
    );
    assert_eq!(sealed.len(), b"an audit entry".len() + AUDIT_SPOOL_SEAL_LEN);
    assert_eq!(key.open(place, &sealed).expect("open"), b"an audit entry");
}

#[test]
fn an_entry_changed_moved_or_of_another_spool_or_key_does_not_open() {
    let key = key(from(0));
    let sealed = key.seal(PLACE, b"entry").expect("seal");
    assert_eq!(key.open(PLACE, &sealed).expect("open"), b"entry");
    let mut other_spool = PLACE;
    other_spool.spool[15] ^= 1;
    for place in [
        AuditSpoolPlace {
            sequence: 8,
            ..PLACE
        },
        other_spool,
    ] {
        assert_eq!(key.open(place, &sealed), Err(CryptoError::Open));
    }
    for index in 0..sealed.len() {
        let mut edited = sealed.clone();
        edited[index] ^= 1;
        assert_eq!(
            key.open(PLACE, &edited),
            Err(CryptoError::Open),
            "byte {index}"
        );
        assert_eq!(
            key.open(PLACE, &sealed[..index]),
            Err(CryptoError::Open),
            "cut at {index}"
        );
    }
    let other_key = self::key(from(1));
    assert_eq!(other_key.open(PLACE, &sealed), Err(CryptoError::Open));
}

/// Two seals of one entry share no nonce: a number is sealed twice when its place is written again after a
/// failure.
#[test]
fn each_seal_draws_its_nonce() {
    let key = key(from(0));
    let nonces =
        [0; 2].map(|_| key.seal(PLACE, b"entry").expect("seal")[HEADER_LEN..][..12].to_vec());
    assert_ne!(nonces[0], nonces[1]);
}
