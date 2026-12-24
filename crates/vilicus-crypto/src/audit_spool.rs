//! The seal of an entry of the Core's audit spool (spine AD-17, `doc/architecture.md` section 17;
//! Story 6.3).
//!
//! An entry waits in that spool, a file beside `core.db`, while the audit writer is down. It is sealed
//! with AES-256-GCM, as a key wrapper is, under a key derived from the instance key: the tag is the MAC of
//! the entry and of its place, which is the spool it is in and its number there. So an entry that was
//! changed, moved, or copied from another spool does not open; and an entry says nothing of the household
//! to whoever reads the disk without that key, as none in `audit.db` does.
//!
//! It does not say that an entry is missing: the Core keeps the first and the next number elsewhere.

use crate::aws_lc::{self, NONCE_LEN, TAG_LEN};
use crate::derive::Label;
use crate::error::CryptoError;
use crate::hierarchy::Role;
use crate::hierarchy::sealed::{HoldsKey, Token};
use crate::key::SymmetricKey;
use crate::wrapper::Aead;

/// The format version of a sealed entry.
const AUDIT_SPOOL_VERSION: u16 = 1;

const HEADER_LEN: usize = 2 + 2;

/// Bytes of the id of a spool.
pub const AUDIT_SPOOL_ID_LEN: usize = 16;

/// Bytes a sealed entry is longer than the entry: format version, algorithm, nonce, tag.
pub const AUDIT_SPOOL_SEAL_LEN: usize = HEADER_LEN + NONCE_LEN + TAG_LEN;

/// The domain of a sealed entry's additional data.
pub(crate) const AUDIT_SPOOL_ENTRY: Label = crate::label!("vilicus/v1/core/audit-spool-entry");

/// The key that seals the entries of the Core's audit spool, derived from the instance key
/// ([`InstanceKey::audit_spool_key`](crate::InstanceKey::audit_spool_key)). Not `Clone`, `Debug` or
/// `Display`; its slot is wiped when it is dropped, and by the wipe of SIGTERM: a Core that stops spools
/// nothing (D171).
pub struct AuditSpoolKey {
    key: SymmetricKey,
}

impl HoldsKey for AuditSpoolKey {
    const ROLE: Option<Role> = Some(Role::AuditSpoolKey);

    fn symmetric(&self, _: Token) -> &SymmetricKey {
        &self.key
    }
}

/// The place of an entry: the spool it is in, and its number there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditSpoolPlace {
    /// The random id the spool was given when it was made.
    pub spool: [u8; AUDIT_SPOOL_ID_LEN],
    /// The entry's number, which no other entry of that spool ever has.
    pub sequence: u64,
}

/// The format version and the algorithm, which start the stored form and the additional data.
fn header() -> [u8; HEADER_LEN] {
    let mut header = [0_u8; HEADER_LEN];
    header[..2].copy_from_slice(&AUDIT_SPOOL_VERSION.to_be_bytes());
    header[2..].copy_from_slice(&Aead::Aes256Gcm.id().to_be_bytes());
    header
}

/// What a seal authenticates besides the entry: the domain and its end byte, the header, then the place,
/// of a fixed length each, the integers big-endian.
fn additional_data(place: AuditSpoolPlace) -> Vec<u8> {
    let [label, end] = AUDIT_SPOOL_ENTRY.encoded();
    let sequence = place.sequence.to_be_bytes();
    [label, end, &header(), &place.spool, &sequence].concat()
}

impl AuditSpoolKey {
    pub(crate) fn from_key(key: SymmetricKey) -> Self {
        Self { key }
    }

    /// The stored form of `entry` at `place`: format version, algorithm identifier, a nonce drawn from the
    /// CSPRNG of aws-lc-rs, the ciphertext, the tag, the integers big-endian.
    pub fn seal(&self, place: AuditSpoolPlace, entry: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut nonce = [0; NONCE_LEN];
        aws_lc::fill_random(&mut nonce).map_err(|_| CryptoError::Random)?;
        self.seal_with_nonce(place, nonce, entry)
    }

    /// [`seal`](Self::seal) with a given nonce, for the tests that pin the encoding.
    fn seal_with_nonce(
        &self,
        place: AuditSpoolPlace,
        nonce: [u8; NONCE_LEN],
        entry: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let additional_data = additional_data(place);
        let mut ciphertext = entry.to_vec();
        let tag = self
            .key
            .slot()
            .with_key(|key| {
                aws_lc::seal_aes_256_gcm(key, nonce, &additional_data, &mut ciphertext)
            })?
            .map_err(|_| CryptoError::Seal)?;
        Ok([&header()[..], &nonce, &ciphertext, &tag].concat())
    }

    /// Opens `sealed` as the entry at `place`: [`CryptoError::Open`] when a byte of it was changed, when it
    /// was sealed for another place or under another key, or when it has another version or algorithm.
    pub fn open(&self, place: AuditSpoolPlace, sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let (nonce, ciphertext, tag) = parts(sealed).ok_or(CryptoError::Open)?;
        let additional_data = additional_data(place);
        let mut entry = vec![0; ciphertext.len()];
        self.key
            .slot()
            .with_key(|key| {
                aws_lc::open_aes_256_gcm(key, nonce, &additional_data, ciphertext, tag, &mut entry)
            })?
            .map_err(|_| CryptoError::Open)?;
        Ok(entry)
    }
}

/// The nonce, the ciphertext and the tag of a sealed entry of this version and algorithm.
fn parts(sealed: &[u8]) -> Option<([u8; NONCE_LEN], &[u8], &[u8; TAG_LEN])> {
    let (nonce, rest) = sealed.strip_prefix(&header())?.split_first_chunk()?;
    let (ciphertext, tag) = rest.split_last_chunk()?;
    Some((*nonce, ciphertext, tag))
}

#[cfg(test)]
mod tests;
