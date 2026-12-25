//! What a host stores of the admin recovery code (FR-5, D101, D190; Story 8.4): an Argon2id hash with a
//! salt of its own, made through the one limiter of D128.
//!
//! The code protects no data and derives no key: whoever has it, and root on the host, makes another
//! administrator. Its hash is stored so that a copy of `core.db` does not hold it. The cost is stated
//! beside the hash, within the same frozen bounds as a backup key's ([`BackupCost`]): a code on paper
//! must not become worthless when D128's floor moves, and its 131 random bits do not rest on the cost.

use vilicus_types::{PASSPHRASE_SALT_LEN, SHA256_LEN};

use crate::argon2id::{CheckedCost, DerivationPermit, derive_admitted, passphrase_salt};
use crate::aws_lc;
use crate::backup_key::{BackupCost, COST_LEN, encode_cost, read_cost};
use crate::error::{CryptoError, WrapperError};
use crate::key::KEY_LEN;
use crate::wrapper::Reader;
use crate::written_secret::{AdminCode, Administration, ConfirmedAdminCode, WrittenSecret};

/// The format version of the stored hash this Core writes and reads.
const VERSION: u16 = 1;

/// Bytes of a stored hash: its format version, its cost, its salt and the output of Argon2id.
pub const ADMIN_CODE_HASH_LEN: usize = 2 + COST_LEN + PASSPHRASE_SALT_LEN + KEY_LEN;

const _: () = assert!(KEY_LEN == SHA256_LEN);

/// What is stored of an admin recovery code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdminCodeHash {
    cost: BackupCost,
    salt: [u8; PASSPHRASE_SALT_LEN],
    hash: [u8; KEY_LEN],
}

impl AdminCodeHash {
    /// That of a new `code`, whose asked groups were typed back, under `permit`, the limiter's
    /// admission of one derivation of `cost`. It runs on a thread of the blocking pool, as
    /// [`derive_passphrase_kek`](crate::derive_passphrase_kek) does.
    ///
    /// A code typed back is not a new one. The first block compiles and the second, which differs by the
    /// type of the code alone, does not:
    ///
    /// ```
    /// use vilicus_crypto::{AdminCodeHash, CheckedCost, ConfirmedAdminCode, DerivationPermit};
    ///
    /// fn first(permit: DerivationPermit<'_>, cost: &CheckedCost, new: &ConfirmedAdminCode) {
    ///     let _hash = AdminCodeHash::of_new(permit, cost, new);
    /// }
    /// ```
    ///
    /// ```compile_fail,E0308
    /// use vilicus_crypto::{AdminCode, AdminCodeHash, CheckedCost, DerivationPermit};
    ///
    /// fn first(permit: DerivationPermit<'_>, cost: &CheckedCost, new: &AdminCode) {
    ///     let _hash = AdminCodeHash::of_new(permit, cost, new);
    /// }
    /// ```
    pub fn of_new(
        permit: DerivationPermit<'_>,
        cost: &CheckedCost,
        code: &ConfirmedAdminCode,
    ) -> Result<Self, CryptoError> {
        let (cost, salt) = (BackupCost(*cost), passphrase_salt()?);
        let hash = stretched(permit, &cost, code.written(), &salt)?;
        Ok(Self { cost, salt, hash })
    }

    /// Whether `code` is the one this is the hash of, under `permit`, an admission of a derivation at
    /// [`cost`](Self::cost). The two are compared in constant time.
    pub fn is_of(
        &self,
        permit: DerivationPermit<'_>,
        code: &AdminCode,
    ) -> Result<bool, CryptoError> {
        let hash = stretched(permit, &self.cost, code.written(), &self.salt)?;
        Ok(aws_lc::equal(&hash, &self.hash))
    }

    /// The cost it was made at.
    pub fn cost(&self) -> BackupCost {
        self.cost
    }

    /// The stored form, integers big-endian: the format version (2 bytes); the Argon2 version, m in KiB,
    /// t and p (4 each); the salt (16); the hash (32).
    pub fn to_bytes(&self) -> [u8; ADMIN_CODE_HASH_LEN] {
        let mut bytes = [0; ADMIN_CODE_HASH_LEN];
        let (version, rest) = bytes.split_at_mut(2);
        let (cost, rest) = rest.split_at_mut(COST_LEN);
        let (salt, hash) = rest.split_at_mut(PASSPHRASE_SALT_LEN);
        version.copy_from_slice(&VERSION.to_be_bytes());
        cost.copy_from_slice(&encode_cost(&self.cost));
        salt.copy_from_slice(&self.salt);
        hash.copy_from_slice(&self.hash);
        bytes
    }

    /// Reads one encoded by [`to_bytes`](Self::to_bytes). Another format version, another length and a
    /// cost outside the bounds of this one are refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WrapperError> {
        let mut reader = Reader(bytes);
        match reader.u16()? {
            VERSION => {}
            0 => return Err(WrapperError::OlderThanAccepted { version: 0 }),
            version => return Err(WrapperError::UnknownVersion { version }),
        }
        let read = Self {
            cost: read_cost(&mut reader)?,
            salt: reader.array()?,
            hash: reader.array()?,
        };
        reader.end()?;
        Ok(read)
    }
}

/// Argon2id of `code` at `cost` with `salt`. The output is a hash and no key, so it leaves the pool.
fn stretched(
    permit: DerivationPermit<'_>,
    cost: &BackupCost,
    code: &WrittenSecret<Administration>,
    salt: &[u8; PASSPHRASE_SALT_LEN],
) -> Result<[u8; KEY_LEN], CryptoError> {
    let hash = derive_admitted(permit, &cost.0, code, salt)?;
    Ok(hash.slot().with_key(|bytes| *bytes)?)
}

#[cfg(test)]
mod tests;
