//! The challenges of logins (Story 7.6; D183): anybody may ask the Core for one, so it keeps nothing of them. The
//! nonces of devices and the challenges by which a session is proven again (Story 7.7; D184) are made the same way, and so
//! are those of the check of the administrator's passkey (D196).
//!
//! A challenge is the HMAC-SHA-256, under a key drawn for one run of the Core, of a number drawn at random and of
//! the moment it was given. The browser brings back that number and that moment beside the assertion, and the Core
//! makes the challenge again. Whoever brings others has the challenge of nobody: to have it signed they would
//! need its value, which only the holder of the key can tell. Each kind has a domain of its own, so that one is never
//! another, and those that are for a device or a session are made of it too.

use vilicus_types::SHA256_LEN;

use crate::aws_lc::{self, HMAC_SHA256_LEN};
use crate::derive::Label;
use crate::error::CryptoError;
use crate::hierarchy::Role;
use crate::hierarchy::sealed::{HoldsKey, Token};
use crate::key::SymmetricKey;

/// The domain of the MAC input, which starts with it and its end byte.
pub(crate) const LOGIN_CHALLENGE_DOMAIN: Label = crate::label!("vilicus/v1/login-challenge");

/// The same for the nonce a device signs to have a session bound to it.
pub(crate) const DEVICE_NONCE_DOMAIN: Label = crate::label!("vilicus/v1/device-nonce");

/// The same for the challenge by which the member of a session shows again who they are.
pub(crate) const SESSION_PROOF_DOMAIN: Label = crate::label!("vilicus/v1/session-proof");

/// The same for the challenge of a passkey that is checked without a login.
pub(crate) const PASSKEY_CHECK_DOMAIN: Label = crate::label!("vilicus/v1/passkey-check");

/// Bytes of the random number of a login.
pub const LOGIN_NONCE_LEN: usize = 16;

/// The key of the challenges of logins. Not `Clone`, `Debug` or `Display`; its slot is wiped when it is dropped.
///
/// ```
/// # vilicus_crypto::harden_process()?;
/// # vilicus_crypto::lock_key_memory()?;
/// let key = vilicus_crypto::LoginChallengeKey::generate()?;
/// let given = key.challenge(&[7; 16], 1_000)?;
/// assert_eq!(key.challenge(&[7; 16], 1_000)?, given);
/// assert_ne!(key.challenge(&[7; 16], 1_001)?, given);
/// # Ok::<(), vilicus_crypto::CryptoError>(())
/// ```
pub struct LoginChallengeKey {
    key: SymmetricKey,
}

impl HoldsKey for LoginChallengeKey {
    const ROLE: Option<Role> = Some(Role::LoginChallengeKey);

    fn symmetric(&self, _: Token) -> &SymmetricKey {
        &self.key
    }
}

impl LoginChallengeKey {
    /// A key for this run of the Core.
    pub fn generate() -> Result<Self, CryptoError> {
        SymmetricKey::generate().map(Self::from_key)
    }

    pub(crate) fn from_key(key: SymmetricKey) -> Self {
        Self { key }
    }

    /// The challenge of the login `nonce`, given at `at`, a moment of the clock of the caller.
    pub fn challenge(
        &self,
        nonce: &[u8; LOGIN_NONCE_LEN],
        at: u64,
    ) -> Result<[u8; HMAC_SHA256_LEN], CryptoError> {
        self.made_of(&LOGIN_CHALLENGE_DOMAIN, &[], nonce, at)
    }

    /// The nonce for the device `device`, of this number and this moment.
    pub fn device_nonce(
        &self,
        device: &[u8; 16],
        nonce: &[u8; LOGIN_NONCE_LEN],
        at: u64,
    ) -> Result<[u8; HMAC_SHA256_LEN], CryptoError> {
        self.made_of(&DEVICE_NONCE_DOMAIN, device, nonce, at)
    }

    /// The challenge that proves again the session of the handle `session`, of this number and this moment.
    pub fn session_proof(
        &self,
        session: &[u8; SHA256_LEN],
        nonce: &[u8; LOGIN_NONCE_LEN],
        at: u64,
    ) -> Result<[u8; HMAC_SHA256_LEN], CryptoError> {
        self.made_of(&SESSION_PROOF_DOMAIN, session, nonce, at)
    }

    /// The challenge of the check of a passkey, of this number and this moment. What it has signed opens no session.
    pub fn passkey_check(
        &self,
        nonce: &[u8; LOGIN_NONCE_LEN],
        at: u64,
    ) -> Result<[u8; HMAC_SHA256_LEN], CryptoError> {
        self.made_of(&PASSKEY_CHECK_DOMAIN, &[], nonce, at)
    }

    /// `of` has one length in each domain, so no two inputs are the same bytes.
    fn made_of(
        &self,
        domain: &Label,
        of: &[u8],
        nonce: &[u8; LOGIN_NONCE_LEN],
        at: u64,
    ) -> Result<[u8; HMAC_SHA256_LEN], CryptoError> {
        let [label, end] = domain.encoded();
        let input: [&[u8]; 5] = [label, end, of, nonce, &at.to_be_bytes()];
        let challenge = self
            .key
            .slot()
            .with_key(|key| aws_lc::hmac_sha256(key, &input))?;
        Ok(challenge)
    }
}

#[cfg(test)]
mod tests;
