//! The hash chain of the audit log (spine AD-17, D22; Story 6.1).
//!
//! The hash of an entry is an HMAC-SHA-256, under a key derived from the audit key, of its sequence
//! number, the hash of the entry before it and its content. So an entry changed, removed, added or moved
//! breaks the chain where it is, for whoever holds the key. Whoever holds the key can also make another
//! chain, and a chain that lost its end is still one: only a hash kept elsewhere tells either.

use crate::aws_lc::{self, HMAC_SHA256_LEN};
use crate::derive::Label;
use crate::error::CryptoError;
use crate::hierarchy::Role;
use crate::hierarchy::sealed::{HoldsKey, Token};
use crate::key::SymmetricKey;
use crate::wrapper_set::MAC_HMAC_SHA256;

/// The format version of the hash of an audit entry.
const AUDIT_HASH_VERSION: u16 = 1;

const HEADER_LEN: usize = 2 + 2;

/// Bytes of the hash of an audit entry: format version, algorithm, tag.
pub const AUDIT_HASH_LEN: usize = HEADER_LEN + HMAC_SHA256_LEN;

/// The domain of the MAC input, which starts with it and its end byte.
pub(crate) const AUDIT_CHAIN_DOMAIN: Label = crate::label!("vilicus/v1/audit/chain");

/// The key of the audit log's hash chain, derived from the audit key
/// ([`AuditKey::chain_key`](crate::AuditKey::chain_key)). Not `Clone`, `Debug` or `Display`; its slot is
/// wiped when it is dropped.
///
/// The wipe of SIGTERM leaves it: the audit writer still records the last entries of a Core that ends after
/// it, and drops the key with the log.
pub struct AuditChainKey {
    key: SymmetricKey,
}

impl HoldsKey for AuditChainKey {
    const ROLE: Option<Role> = Some(Role::AuditChainKey);

    fn symmetric(&self, _: Token) -> &SymmetricKey {
        &self.key
    }
}

/// What a hash covers after the domain: the format version and the algorithm, the sequence number, then
/// the previous hash and the content, each after its length. The integers are big-endian.
struct Link<'a> {
    header: [u8; HEADER_LEN],
    sequence: [u8; 8],
    previous: (&'a [u8], [u8; 4]),
    content: (&'a [u8], [u8; 4]),
}

impl<'a> Link<'a> {
    fn new(sequence: u64, previous: &'a [u8], content: &'a [u8]) -> Result<Self, CryptoError> {
        let with_length = |part: &'a [u8]| {
            u32::try_from(part.len())
                .map(|len| (part, len.to_be_bytes()))
                .map_err(|_| CryptoError::MacInputTooLong { len: part.len() })
        };
        let mut header = [0_u8; HEADER_LEN];
        header[..2].copy_from_slice(&AUDIT_HASH_VERSION.to_be_bytes());
        header[2..].copy_from_slice(&MAC_HMAC_SHA256.to_be_bytes());
        Ok(Self {
            header,
            sequence: sequence.to_be_bytes(),
            previous: with_length(previous)?,
            content: with_length(content)?,
        })
    }

    fn parts(&self) -> [&[u8]; 8] {
        let [label, end] = AUDIT_CHAIN_DOMAIN.encoded();
        [
            label,
            end,
            &self.header,
            &self.sequence,
            &self.previous.1,
            self.previous.0,
            &self.content.1,
            self.content.0,
        ]
    }
}

impl AuditChainKey {
    pub(crate) fn from_key(key: SymmetricKey) -> Self {
        Self { key }
    }

    /// The hash of the entry number `sequence`, whose content is `content`, after the entry whose hash is
    /// `previous`: empty for the first one, which has none. A part longer than `u32::MAX` bytes is refused
    /// ([`CryptoError::MacInputTooLong`]).
    pub fn link(
        &self,
        sequence: u64,
        previous: &[u8],
        content: &[u8],
    ) -> Result<[u8; AUDIT_HASH_LEN], CryptoError> {
        let link = Link::new(sequence, previous, content)?;
        let tag = self
            .key
            .slot()
            .with_key(|key| aws_lc::hmac_sha256(key, &link.parts()))?;
        let mut hash = [0_u8; AUDIT_HASH_LEN];
        hash[..HEADER_LEN].copy_from_slice(&link.header);
        hash[HEADER_LEN..].copy_from_slice(&tag);
        Ok(hash)
    }

    /// Checks that `hash` is what [`link`](Self::link) gives for the rest, in constant time:
    /// [`CryptoError::Mac`] when anything differs, or when `hash` has another version, algorithm or length.
    pub fn verify(
        &self,
        hash: &[u8],
        sequence: u64,
        previous: &[u8],
        content: &[u8],
    ) -> Result<(), CryptoError> {
        let link = Link::new(sequence, previous, content)?;
        let tag: &[u8; HMAC_SHA256_LEN] = hash
            .strip_prefix(&link.header)
            .and_then(|tag| tag.try_into().ok())
            .ok_or(CryptoError::Mac)?;
        self.key
            .slot()
            .with_key(|key| aws_lc::verify_hmac_sha256(key, &link.parts(), tag))?
            .map_err(|_| CryptoError::Mac)
    }
}

#[cfg(test)]
mod tests;
