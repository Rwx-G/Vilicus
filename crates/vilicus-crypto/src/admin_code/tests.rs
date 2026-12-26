//! Story 8.4, AC5: the stored hash is of its code alone, and is read back as it was written.

use super::*;
use crate::argon2id::admit_derivation;
use crate::argon2id::test_runtime::{block_on, sleep};
use crate::backup_key::tests::{confirmed as new_backup_secret, small_cost};
use crate::error::WrittenSecretError;
use crate::test_support::written_secrets;
use crate::wrapper::Argon2idParams;
use crate::{BackupSecret, NewAdminCode};

fn admitted(cost: &CheckedCost) -> DerivationPermit<'static> {
    block_on(admit_derivation(cost, sleep)).expect("admitted")
}

/// A new code whose asked groups were typed back, and its text.
fn confirmed() -> (ConfirmedAdminCode, String) {
    let new = NewAdminCode::generate().expect("a code");
    let (shown, text) = new.show(<[u8]>::to_vec).expect("shown");
    let text = String::from_utf8(text).expect("ASCII");
    let typed = shown
        .asked_groups()
        .map(|group| text.split('-').nth(group - 1).expect("a group"));
    let confirmed = shown.confirm(typed).map_err(|refused| refused.error);
    (confirmed.expect("confirmed"), text)
}

fn typed(text: &str) -> AdminCode {
    AdminCode::read(text).expect("a code")
}

#[test]
fn a_stored_hash_is_of_its_code_alone() {
    let _alone = written_secrets();
    let cost = small_cost();
    let (code, text) = confirmed();
    let hash = AdminCodeHash::of_new(admitted(&cost), &cost, &code).expect("hashed");
    let is_of = |hash: &AdminCodeHash, text: &str| {
        hash.is_of(admitted(&cost), &typed(text)).expect("compared")
    };
    assert!(is_of(&hash, &text));
    assert!(is_of(&hash, &text.to_lowercase().replace('-', " ")));
    let (_, other) = confirmed();
    assert!(!is_of(&hash, &other));
    // Another salt each time: two hosts, or two codes, share nothing.
    let again = AdminCodeHash::of_new(admitted(&cost), &cost, &code).expect("hashed");
    assert_ne!((again.salt, again.hash), (hash.salt, hash.hash));
    assert!(is_of(&again, &text));
    let salted_otherwise = AdminCodeHash {
        salt: again.salt,
        ..hash
    };
    assert!(!is_of(&salted_otherwise, &text));
}

/// Neither is one of the other kinds, and nothing is derived to find that out.
#[test]
fn a_secret_of_another_kind_is_no_code() {
    let _alone = written_secrets();
    let (_, code) = confirmed();
    let (_, backup) = new_backup_secret();
    assert!(code.starts_with('A'));
    let other = |refused: CryptoError| {
        matches!(
            refused,
            CryptoError::WrittenSecret(WrittenSecretError::OtherSecret)
        )
    };
    assert!(AdminCode::read(&backup).err().is_some_and(other));
    assert!(BackupSecret::read(&code).err().is_some_and(other));
    assert!(crate::RecoverySecret::read(&code).err().is_some_and(other));
}

#[test]
fn a_stored_hash_is_read_back_and_no_other_bytes_are() {
    let cost = CheckedCost::new(Argon2idParams::PASSPHRASE_V1).expect("a cost");
    let stored = AdminCodeHash {
        cost: BackupCost(cost),
        salt: [0x5a; PASSPHRASE_SALT_LEN],
        hash: [0xc3; KEY_LEN],
    };
    let bytes = stored.to_bytes();
    assert_eq!(AdminCodeHash::from_bytes(&bytes), Ok(stored));
    assert_eq!(bytes[..2], [0, 1]);
    assert_eq!(bytes[18..34], [0x5a; 16]);
    assert_eq!(bytes[34..], [0xc3; 32]);
    for len in 0..bytes.len() {
        assert!(AdminCodeHash::from_bytes(&bytes[..len]).is_err(), "{len}");
    }
    assert!(AdminCodeHash::from_bytes(&[&bytes[..], &[0]].concat()).is_err());
    for version in [0_u16, 2] {
        let mut other = bytes;
        other[..2].copy_from_slice(&version.to_be_bytes());
        assert!(AdminCodeHash::from_bytes(&other).is_err(), "{version}");
    }
    let mut cheap = bytes;
    cheap[6..10].copy_from_slice(&1024_u32.to_be_bytes());
    assert!(matches!(
        AdminCodeHash::from_bytes(&cheap),
        Err(WrapperError::BackupKeyCost {
            memory_kib: 1024,
            ..
        })
    ));
}
