//! The backup key pair, derived from the backup secret (Story 4.8, spine AD-31, D85, D106, D163):
//! Argon2id of the secret's symbols, then the `DeriveKeyPair` of RFC 9180 over its 32 bytes.
//!
//! The same secret and cost give the same key pair on any host, so a restore needs the secret and
//! the backup, nothing else. Two inputs of the stretch are not the secret:
//!
//! - **The salt is constant**, the label [`BACKUP_SECRET_SALT`] and its end byte. A random salt would
//!   stop one guess from being tried against every household at once; at 131 random bits, an
//!   attacker holding the public keys of 2^30 households would still need about 2^101 derivations
//!   to find one secret, so it would protect nothing. It would have to travel in clear with every
//!   backup, and a backup whose salt is lost or damaged could not be opened by the right secret.
//! - **The cost is recorded**, in clear, in [`BackupPublicKey`]'s stored form and in each
//!   [`BackupSeal`](crate::BackupSeal), so a restore derives with the cost of the backup it reads and
//!   never with this Core's current one. It is checked against the floor and the ceiling of D128
//!   where it is read. An edited cost derives another key, which opens nothing.
//!
//! The private key exists as a [`BackupPrivateKey`] only, in a slot of the locked pool, and no
//! function of the crate stores, wraps or encodes it. What a host keeps is the [`BackupPublicKey`],
//! which [`derive_new_backup_public_key`] returns after wiping the private key.

use vilicus_types::{ARGON2ID_VERSION, PASSPHRASE_SALT_LEN};

use crate::argon2id::{CheckedCost, DerivationPermit, derive_admitted};
use crate::derive::Label;
use crate::error::{CryptoError, WrapperError};
use crate::household_wrap::{MEMBER_PUBLIC_KEY_LEN, MemberPublicKey};
use crate::hpke_profile::{self, PUBLIC_KEY_LEN};
use crate::key::{Slot, SymmetricKey};
use crate::wrapper::{Argon2idParams, Reader};
use crate::written_secret::{Backup, BackupSecret, ConfirmedBackupSecret, WrittenSecret};

/// The salt of the backup secret's stretch, with its end byte (`doc/qa/argon2-review.md`, U7).
pub(crate) const BACKUP_SECRET_SALT: Label = crate::label!("vilicus/v1/backup-secret");

const _: () = assert!(BACKUP_SECRET_SALT.as_str().len() >= PASSPHRASE_SALT_LEN);

/// The format version of a stored backup public key this Core writes and reads. It fixes Argon2id
/// with the constant salt, then `DeriveKeyPair`, as the way from the secret to the key.
pub const BACKUP_PUBLIC_KEY_VERSION: u16 = 1;

/// Bytes of an encoded Argon2id cost: its Argon2 version, m in KiB, t and p, four bytes each.
pub(crate) const COST_LEN: usize = 4 * 4;

/// Bytes of a stored backup public key: its format version, the cost its private key is derived
/// with, then the key in the stored form of a member's public key.
pub const BACKUP_PUBLIC_KEY_LEN: usize = 2 + COST_LEN + MEMBER_PUBLIC_KEY_LEN;

/// `cost` as a stored backup public key and a backup seal hold it, big-endian.
pub(crate) fn encode_cost(cost: &CheckedCost) -> [u8; COST_LEN] {
    let params = cost.params();
    let mut bytes = [0; COST_LEN];
    for (field, value) in bytes.as_chunks_mut::<4>().0.iter_mut().zip([
        ARGON2ID_VERSION,
        params.memory_kib,
        params.passes,
        params.lanes,
    ]) {
        *field = value.to_be_bytes();
    }
    bytes
}

/// Reads a cost encoded by [`encode_cost`], refused outside the floor and the ceiling of D128.
pub(crate) fn read_cost(reader: &mut Reader<'_>) -> Result<CheckedCost, WrapperError> {
    let mut field = || Ok(u32::from_be_bytes(reader.array()?));
    let version = field()?;
    if version != ARGON2ID_VERSION {
        return Err(WrapperError::UnknownArgon2Version { version });
    }
    let params = Argon2idParams {
        memory_kib: field()?,
        passes: field()?,
        lanes: field()?,
    };
    CheckedCost::new(params).map_err(|_| WrapperError::BackupKeyCost {
        memory_kib: params.memory_kib,
        passes: params.passes,
        lanes: params.lanes,
    })
}

/// The public key backups are sealed to, with the Argon2id cost its private key is derived with: the
/// only part of the key pair a host keeps. It is not secret, but whoever replaces it reads the
/// backups made after, so it is kept in `core.db`, whose pages are authenticated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupPublicKey {
    pub(crate) key: [u8; PUBLIC_KEY_LEN],
    cost: CheckedCost,
}

impl BackupPublicKey {
    /// The cost the backup secret is stretched with to give the private key.
    pub fn derivation_cost(&self) -> CheckedCost {
        self.cost
    }

    /// The stored form, integers big-endian: the format version (2 bytes); the Argon2 version, m in
    /// KiB, t and p (4 each); then the key as [`MemberPublicKey::to_bytes`] writes one.
    pub fn to_bytes(&self) -> [u8; BACKUP_PUBLIC_KEY_LEN] {
        let mut bytes = [0; BACKUP_PUBLIC_KEY_LEN];
        bytes[..2].copy_from_slice(&BACKUP_PUBLIC_KEY_VERSION.to_be_bytes());
        bytes[2..2 + COST_LEN].copy_from_slice(&encode_cost(&self.cost));
        bytes[2 + COST_LEN..].copy_from_slice(&MemberPublicKey(self.key).to_bytes());
        bytes
    }

    /// Reads a key encoded by [`to_bytes`](Self::to_bytes). Another format version, a cost outside
    /// the floor and the ceiling of D128, and whatever [`MemberPublicKey::from_bytes`] refuses of the
    /// key itself are refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WrapperError> {
        let mut reader = Reader(bytes);
        match reader.u16()? {
            BACKUP_PUBLIC_KEY_VERSION => {}
            0 => return Err(WrapperError::OlderThanAccepted { version: 0 }),
            version => return Err(WrapperError::UnknownVersion { version }),
        }
        let cost = read_cost(&mut reader)?;
        let MemberPublicKey(key) = MemberPublicKey::from_bytes(reader.0)?;
        Ok(Self { key, cost })
    }
}

/// The backup private key, which opens the seals of a backup, during a restore or a content check
/// only. In a slot of the locked pool, wiped when it is dropped. Not `Clone`, `Debug` or `Display`,
/// without an encoding, and not a [`SymmetricKey`] or any other [`Key`](crate::Key), so nothing
/// that wraps or stores a key takes it. In each pair the first block compiles and the second, which
/// differs by the refused type or call alone, does not.
///
/// ```
/// fn store(key: &vilicus_crypto::BackupPublicKey) -> Vec<u8> {
///     key.to_bytes().to_vec()
/// }
/// ```
///
/// ```compile_fail,E0599
/// fn store(key: &vilicus_crypto::BackupPrivateKey) -> Vec<u8> {
///     key.to_bytes().to_vec()
/// }
/// ```
///
/// ```
/// fn is_a_key(_: &impl vilicus_crypto::Key) {}
/// fn store(key: &vilicus_crypto::InstanceKey) {
///     is_a_key(key);
/// }
/// ```
///
/// ```compile_fail,E0277
/// fn is_a_key(_: &impl vilicus_crypto::Key) {}
/// fn store(key: &vilicus_crypto::BackupPrivateKey) {
///     is_a_key(key);
/// }
/// ```
///
/// It does not give its public key either, only whether it is that of a stored one: the public key a
/// host stores comes from a [`ConfirmedBackupSecret`], never from a secret typed back, which a person
/// may have chosen.
///
/// ```
/// use vilicus_crypto::{BackupPrivateKey, BackupPublicKey};
///
/// fn compare(key: &BackupPrivateKey, stored: &BackupPublicKey) -> bool {
///     key.matches(stored)
/// }
/// ```
///
/// ```compile_fail,E0599
/// use vilicus_crypto::{BackupPrivateKey, BackupPublicKey};
///
/// fn compare(key: &BackupPrivateKey, stored: &BackupPublicKey) -> bool {
///     key.public_key() == *stored
/// }
/// ```
pub struct BackupPrivateKey {
    pub(crate) key: SymmetricKey,
    public_key: BackupPublicKey,
}

impl BackupPrivateKey {
    /// Whether `public_key` is this private key's, at the cost it was derived with: whether a host
    /// that stores it makes backups this key opens.
    pub fn matches(&self, public_key: &BackupPublicKey) -> bool {
        self.public_key == *public_key
    }

    /// The public key, for the tests, the harness and the oracles, which seal to a key they planted.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn planted_public_key(&self) -> BackupPublicKey {
        self.public_key
    }

    /// The key pair `DeriveKeyPair` gives for `input`, the stretched secret at `cost`.
    fn from_stretched(input: &SymmetricKey, cost: CheckedCost) -> Result<Self, CryptoError> {
        let mut private_key = Slot::new()?;
        let key = input.slot().with_key(|ikm| {
            private_key.with_key_mut(|out| hpke_profile::derive_key_pair(ikm, out))
        })??;
        Ok(Self {
            key: SymmetricKey::from_slot(private_key),
            public_key: BackupPublicKey { key, cost },
        })
    }

    /// The key pair of the private key `key`, for the oracle, which draws its own.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn from_key(key: SymmetricKey, cost: CheckedCost) -> Result<Self, CryptoError> {
        let public_key = key
            .slot()
            .with_key(hpke_profile::public_key_of)?
            .map_err(|_| CryptoError::Derive)?;
        Ok(Self {
            key,
            public_key: BackupPublicKey {
                key: public_key,
                cost,
            },
        })
    }
}

/// The key pair of `secret` at `cost`, under `permit`.
fn derive_key_pair(
    permit: DerivationPermit<'_>,
    cost: &CheckedCost,
    secret: &WrittenSecret<Backup>,
) -> Result<BackupPrivateKey, CryptoError> {
    let stretched = derive_admitted(permit, cost, secret, &BACKUP_SECRET_SALT.encoded().concat())?;
    BackupPrivateKey::from_stretched(&stretched, *cost)
}

/// Derives the public key a host backs up to from a new `secret` its instance admin confirmed. The
/// private key is wiped before this returns.
///
/// Like every Argon2id derivation it runs under `permit`, the limiter's admission of one derivation
/// of `cost`, which it spends, on locked working memory, and on a thread of the blocking pool
/// ([`derive_passphrase_kek`](crate::derive_passphrase_kek)).
///
/// A secret typed back is not a new one. The first block compiles and the second, which differs by
/// the type of the secret alone, does not:
///
/// ```
/// use vilicus_crypto::{
///     CheckedCost, ConfirmedBackupSecret, DerivationPermit, derive_new_backup_public_key,
/// };
///
/// fn first(permit: DerivationPermit<'_>, cost: &CheckedCost, new: &ConfirmedBackupSecret) {
///     let _key = derive_new_backup_public_key(permit, cost, new);
/// }
/// ```
///
/// ```compile_fail,E0308
/// use vilicus_crypto::{BackupSecret, CheckedCost, DerivationPermit, derive_new_backup_public_key};
///
/// fn again(permit: DerivationPermit<'_>, cost: &CheckedCost, typed: &BackupSecret) {
///     let _key = derive_new_backup_public_key(permit, cost, typed);
/// }
/// ```
pub fn derive_new_backup_public_key(
    permit: DerivationPermit<'_>,
    cost: &CheckedCost,
    secret: &ConfirmedBackupSecret,
) -> Result<BackupPublicKey, CryptoError> {
    Ok(derive_key_pair(permit, cost, secret.written())?.public_key)
}

/// Derives the private key that opens a backup from the `secret` typed at a restore, under `permit`
/// as [`derive_new_backup_public_key`] does. `cost` is the one the backup states
/// ([`BackupSeal::derivation_cost`](crate::BackupSeal::derivation_cost)), never this Core's current
/// one: another cost gives another key. A wrong secret gives a key that opens nothing.
///
/// A recovery secret is another type, and typed as a backup secret it is refused by its mark:
///
/// ```compile_fail,E0308
/// use vilicus_crypto::{CheckedCost, DerivationPermit, RecoverySecret, derive_backup_private_key};
///
/// fn other(permit: DerivationPermit<'_>, cost: &CheckedCost, secret: &RecoverySecret) {
///     let _key = derive_backup_private_key(permit, cost, secret);
/// }
/// ```
pub fn derive_backup_private_key(
    permit: DerivationPermit<'_>,
    cost: &CheckedCost,
    secret: &BackupSecret,
) -> Result<BackupPrivateKey, CryptoError> {
    derive_key_pair(permit, cost, secret.written())
}

#[cfg(test)]
pub(crate) mod tests;
