//! The seal of what the remote audit sink is sent of the audit log (PRD FR-32, D192; Story 11.6).
//!
//! The place the log has reached says how much a household did since the last one, so the sink gets it sealed with
//! AES-256-GCM, as an entry of the audit spool is, under a key derived from the instance key. The tag covers what the
//! same record says in clear too. Whoever runs the sink can neither read a record nor make one that opens.
//!
//! Whoever is root on the host has the key, and can make records of any content for any time. So that a record opens
//! says nothing of when it was made: the sink's own order does.

use crate::aws_lc::{self, NONCE_LEN, TAG_LEN};
use crate::derive::Label;
use crate::error::CryptoError;
use crate::hierarchy::Role;
use crate::hierarchy::sealed::{HoldsKey, Token};
use crate::key::SymmetricKey;
use crate::wrapper::Aead;

/// The format version of a seal.
const AUDIT_SINK_VERSION: u16 = 1;

const HEADER_LEN: usize = 2 + 2;

/// Bytes a seal is longer than its content: format version, algorithm, nonce, tag.
pub const AUDIT_SINK_SEAL_LEN: usize = HEADER_LEN + NONCE_LEN + TAG_LEN;

/// The domain of the additional data of a seal.
pub(crate) const AUDIT_SINK_RECORD: Label = crate::label!("vilicus/v1/core/audit-sink-record");

/// The key that seals the records for the remote audit sink, derived from the instance key
/// ([`InstanceKey::audit_sink_key`](crate::InstanceKey::audit_sink_key)). Not `Clone`, `Debug` or `Display`; its slot
/// is wiped when it is dropped.
///
/// The wipe of SIGTERM leaves it: the last record is made once the last entries are in the log. Whoever can read the
/// memory of the Core from then on can open with it the records of the sink, which say how many entries the log had
/// and when, and nothing of what is in them. The Core drops it after that record, or without one, before it ends.
pub struct AuditSinkKey {
    key: SymmetricKey,
}

impl HoldsKey for AuditSinkKey {
    const ROLE: Option<Role> = Some(Role::AuditSinkKey);

    fn symmetric(&self, _: Token) -> &SymmetricKey {
        &self.key
    }
}

/// The format version and the algorithm, which start the seal and the additional data.
fn header() -> [u8; HEADER_LEN] {
    let mut header = [0_u8; HEADER_LEN];
    header[..2].copy_from_slice(&AUDIT_SINK_VERSION.to_be_bytes());
    header[2..].copy_from_slice(&Aead::Aes256Gcm.id().to_be_bytes());
    header
}

/// What a seal authenticates besides its content: the domain and its end byte, the header, then `clear`, the one part
/// whose length is not fixed.
fn additional_data(clear: &[u8]) -> Vec<u8> {
    let [label, end] = AUDIT_SINK_RECORD.encoded();
    [label, end, &header(), clear].concat()
}

impl AuditSinkKey {
    pub(crate) fn from_key(key: SymmetricKey) -> Self {
        Self { key }
    }

    /// Seals `content` beside `clear`: format version, algorithm identifier, a nonce drawn from the CSPRNG of
    /// aws-lc-rs, the ciphertext, the tag, the integers big-endian.
    pub fn seal(&self, clear: &[u8], content: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut nonce = [0; NONCE_LEN];
        aws_lc::fill_random(&mut nonce).map_err(|_| CryptoError::Random)?;
        self.seal_with_nonce(clear, nonce, content)
    }

    /// [`seal`](Self::seal) with a given nonce, for the test that pins the encoding.
    fn seal_with_nonce(
        &self,
        clear: &[u8],
        nonce: [u8; NONCE_LEN],
        content: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let additional_data = additional_data(clear);
        let mut ciphertext = content.to_vec();
        let tag = self
            .key
            .slot()
            .with_key(|key| {
                aws_lc::seal_aes_256_gcm(key, nonce, &additional_data, &mut ciphertext)
            })?
            .map_err(|_| CryptoError::Seal)?;
        Ok([&header()[..], &nonce, &ciphertext, &tag].concat())
    }

    /// Opens `sealed`, which was sealed beside `clear`: [`CryptoError::Open`] when a byte of either was changed, when
    /// it is under another key, or when it has another version or algorithm.
    pub fn open(&self, clear: &[u8], sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let (nonce, ciphertext, tag) = parts(sealed).ok_or(CryptoError::Open)?;
        let additional_data = additional_data(clear);
        let mut content = vec![0; ciphertext.len()];
        self.key
            .slot()
            .with_key(|key| {
                aws_lc::open_aes_256_gcm(
                    key,
                    nonce,
                    &additional_data,
                    ciphertext,
                    tag,
                    &mut content,
                )
            })?
            .map_err(|_| CryptoError::Open)?;
        Ok(content)
    }
}

/// The nonce, the ciphertext and the tag of a seal of this version and algorithm.
fn parts(sealed: &[u8]) -> Option<([u8; NONCE_LEN], &[u8], &[u8; TAG_LEN])> {
    let (nonce, rest) = sealed.strip_prefix(&header())?.split_first_chunk()?;
    let (ciphertext, tag) = rest.split_last_chunk()?;
    Some((*nonce, ciphertext, tag))
}

#[cfg(test)]
mod tests;
