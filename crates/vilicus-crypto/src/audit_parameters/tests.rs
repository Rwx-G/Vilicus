//! What stands for the parameters of an action (D176): a known answer, and all it depends on.

use super::*;
use crate::hierarchy::InstanceKey;
use crate::key::Slot;
use crate::test_support::hex;

fn key(bytes: [u8; 32]) -> AuditParametersKey {
    let mut slot = Slot::new().expect("slot");
    slot.with_key_mut(|key| *key = bytes).expect("planted");
    InstanceKey::from_key(SymmetricKey::from_slot(slot), 1)
        .audit_parameters_key()
        .expect("parameters key")
}

fn sequence() -> [u8; 32] {
    core::array::from_fn(|index| u8::try_from(index).expect("small"))
}

fn entry(last: u8) -> Id {
    let mut bytes = *b"\x01\x8b\xcf\xe5\x68\x00\x7a\xbc\x8d\xef\x01\x23\x45\x67\x89\xab";
    bytes[15] = last;
    Id::from_bytes(bytes).expect("an id")
}

/// Pinned against HKDF-SHA-256, HMAC-SHA-256 and SHA-256 computed with Python's `hmac` and `hashlib` from the
/// instance key 0x00..0x1f: the domain label and its end byte, the id, then the SHA-256 of the canonical
/// encoding, here of the empty map (0xa0) and of the text "Buy bread" (0x69 and its bytes).
#[test]
fn the_hash_matches_a_known_answer() {
    let key = key(sequence());
    for (canonical, expected) in [
        (
            &b"\xa0"[..],
            "1d2fa52ed5f3b4cfc6c4c92f32bc4eca61281f7609cfa2e9787da160b89ac360",
        ),
        (
            b"\x69Buy bread",
            "eb59db3bcf648731ab2184ab1aafc909908a389501728e38c97ae0fb0aed060d",
        ),
    ] {
        let hash = key.hash(entry(0xab), &aws_lc::sha256(canonical));
        assert_eq!(hash.expect("hashed").to_vec(), hex(expected));
    }
}

#[test]
fn another_entry_parameter_or_key_gives_another_hash() {
    let parameters = aws_lc::sha256(b"\xf5");
    let hashes = [
        key(sequence()).hash(entry(1), &parameters),
        key(sequence()).hash(entry(2), &parameters),
        key(sequence()).hash(entry(1), &aws_lc::sha256(b"\xf4")),
        key([0x42; 32]).hash(entry(1), &parameters),
        Ok(parameters),
    ];
    for (place, hash) in hashes.iter().enumerate() {
        let hash = hash.as_ref().expect("hashed");
        for other in &hashes[place + 1..] {
            assert_ne!(hash, other.as_ref().expect("hashed"));
        }
    }
}
