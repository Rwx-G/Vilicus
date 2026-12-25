//! The challenges of logins (Story 7.6; D183): anybody may ask the Core for one, so it keeps nothing of them.
//!
//! A challenge is the HMAC-SHA-256, under a key drawn for one run of the Core, of a number drawn at random and of
//! the moment it was given. The browser brings back that number and that moment beside the assertion, and the Core
//! makes the challenge again. Whoever brings others has the challenge of nobody: to have it signed they would
//! need its value, which only the holder of the key can tell.

use crate::aws_lc::{self, HMAC_SHA256_LEN};
use crate::derive::Label;
use crate::error::CryptoError;
use crate::hierarchy::Role;
use crate::hierarchy::sealed::{HoldsKey, Token};
use crate::key::SymmetricKey;

/// The domain of the MAC input, which starts with it and its end byte.
pub(crate) const LOGIN_CHALLENGE_DOMAIN: Label = crate::label!("vilicus/v1/login-challenge");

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
        let [label, end] = LOGIN_CHALLENGE_DOMAIN.encoded();
        let input: [&[u8]; 4] = [label, end, nonce, &at.to_be_bytes()];
        let challenge = self
            .key
            .slot()
            .with_key(|key| aws_lc::hmac_sha256(key, &input))?;
        Ok(challenge)
    }
}

#[cfg(test)]
mod tests;
