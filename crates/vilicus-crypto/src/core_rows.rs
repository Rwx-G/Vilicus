//! The MAC of the rows of `core.db` that must agree with each other (spine AD-30; Story 5.2).
//!
//! SQLCipher authenticates each page with its number, and nothing ties the pages of one moment
//! together: a page of an older copy of the file is a valid page of today's. This MAC does, over the
//! rows the Core names. An older copy of the whole file still holds a MAC that is its own.
//!
//! It is HMAC-SHA-256 under a key derived from the instance key, in the form of the `wrappers.db` set
//! MAC ([`WrapperSetKey`](crate::WrapperSetKey)) without what that one ties it to.

use crate::aws_lc::{self, HMAC_SHA256_LEN};
use crate::derive::Label;
use crate::error::CryptoError;
use crate::hierarchy::Role;
use crate::hierarchy::sealed::{HoldsKey, Token};
use crate::key::SymmetricKey;
use crate::wrapper_set::{MAC_HMAC_SHA256, MacInput};

/// The format version of a stored MAC of the `core.db` rows.
const CORE_ROWS_MAC_VERSION: u16 = 1;

/// Bytes of a stored MAC of the `core.db` rows: format version, algorithm, tag.
pub const CORE_ROWS_MAC_LEN: usize = 2 + 2 + HMAC_SHA256_LEN;

/// The domain of the MAC input, which starts with it and its end byte.
pub(crate) const ROWS_MAC_DOMAIN: Label = crate::label!("vilicus/v1/core/rows");

/// The MAC key of the rows of `core.db` that must agree, derived from the instance key
/// ([`InstanceKey::core_rows_key`](crate::InstanceKey::core_rows_key)). Not `Clone`, `Debug` or
/// `Display`; its slot is wiped when it is dropped.
///
/// The wipe of SIGTERM leaves it, so that the last alerts and the uptime are stored: the writer of
/// `core.db` drops it with its last transaction. SQLCipher keeps the key of the file in its own memory
/// for as long, without which this one opens and forges nothing.
pub struct CoreRowsKey {
    key: SymmetricKey,
}

impl HoldsKey for CoreRowsKey {
    const ROLE: Option<Role> = Some(Role::CoreRowsKey);

    fn symmetric(&self, _: Token) -> &SymmetricKey {
        &self.key
    }
}

/// The format version and the algorithm, which start the stored form and the MAC input.
fn header() -> [u8; 4] {
    let mut header = [0_u8; 4];
    header[..2].copy_from_slice(&CORE_ROWS_MAC_VERSION.to_be_bytes());
    header[2..].copy_from_slice(&MAC_HMAC_SHA256.to_be_bytes());
    header
}

impl CoreRowsKey {
    pub(crate) fn from_key(key: SymmetricKey) -> Self {
        Self { key }
    }

    /// The stored form of the MAC of `rows`, each in the encoding the store gives it: format version,
    /// algorithm identifier, tag, the integers big-endian. The order of `rows` does not matter. A row
    /// longer than `u32::MAX` bytes, or more than `u32::MAX` rows, are refused
    /// ([`CryptoError::MacInputTooLong`]).
    pub fn seal(&self, rows: &[&[u8]]) -> Result<[u8; CORE_ROWS_MAC_LEN], CryptoError> {
        let header = header();
        let input = MacInput::new(ROWS_MAC_DOMAIN, &header, rows)?;
        let tag = self
            .key
            .slot()
            .with_key(|key| aws_lc::hmac_sha256(key, &input.parts()))?;
        let mut stored = [0_u8; CORE_ROWS_MAC_LEN];
        stored[..4].copy_from_slice(&header);
        stored[4..].copy_from_slice(&tag);
        Ok(stored)
    }

    /// Checks that `stored` is the MAC of `rows` under this key, in constant time:
    /// [`CryptoError::Mac`] when a row or the tag differs, a row is missing or one was added, or
    /// `stored` has another version, algorithm or length.
    pub fn verify(&self, stored: &[u8], rows: &[&[u8]]) -> Result<(), CryptoError> {
        let header = header();
        let tag: &[u8; HMAC_SHA256_LEN] = stored
            .strip_prefix(&header)
            .and_then(|tag| tag.try_into().ok())
            .ok_or(CryptoError::Mac)?;
        let input = MacInput::new(ROWS_MAC_DOMAIN, &header, rows)?;
        self.key
            .slot()
            .with_key(|key| aws_lc::verify_hmac_sha256(key, &input.parts(), tag))?
            .map_err(|_| CryptoError::Mac)
    }
}

#[cfg(test)]
mod tests;
