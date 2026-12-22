//! The bound on written secrets against the real pool, in a process of its own since it takes every
//! place there is (Story 4.5 review, L3): secrets nobody finishes typing refuse one more secret, and
//! keep no file from being keyed.

use vilicus_crypto::{
    CryptoError, KeyMemoryError, NewRecoverySecret, RecoverySecret, ShownRecoverySecret,
    SymmetricKey, WRITTEN_SECRET_LIMIT,
};

/// Key texts lent at once, one inside the other, until one is refused, and the refusal.
fn key_texts_at_once(key: &SymmetricKey, lent: usize) -> (usize, CryptoError) {
    match key.with_sqlcipher_key_text(|_| key_texts_at_once(key, lent + 1)) {
        Ok(deeper) => deeper,
        Err(refused) => (lent, refused),
    }
}

fn abandoned() -> (ShownRecoverySecret, String) {
    NewRecoverySecret::generate()
        .expect("a place")
        .show(|text| String::from_utf8(text.to_vec()).expect("ASCII"))
        .expect("shown")
}

#[test]
fn abandoned_secrets_never_take_the_slots_of_key_texts() {
    vilicus_crypto::harden_process().expect("hardened");
    vilicus_crypto::lock_key_memory().expect("locked");
    let key = SymmetricKey::generate().expect("key");

    let mut held: Vec<_> = (0..WRITTEN_SECRET_LIMIT).map(|_| abandoned()).collect();
    let paper = held[0].1.clone();
    for refused in [
        NewRecoverySecret::generate().err(),
        RecoverySecret::read(&paper).err(),
    ] {
        assert_eq!(refused, Some(CryptoError::WrittenSecretsExhausted));
    }

    let (lent, refused) = key_texts_at_once(&key, 0);
    // The key texts of eight adults, four operations each, and five of the instance's own.
    assert_eq!(lent, 8 * 4 + 5);
    assert_eq!(refused, CryptoError::KeyMemory(KeyMemoryError::Exhausted));

    held.pop();
    let read = RecoverySecret::read(&paper).expect("the place given back");
    assert!(NewRecoverySecret::generate().is_err());
    drop(read);
    assert!(NewRecoverySecret::generate().is_ok());
}
