//! What the harness and the oracles need of the backup keys and seals (Story 4.8), compiled with the
//! `testing` feature only and exported by `crate::testing`. Every key and seed is read from a file
//! straight into the buffer that uses it, as [`key_from_file`] reads a key.

use std::fs::File;
use std::io;

use vilicus_types::Id;

use super::{BackupItem, BackupRun, BackupSeal, BackupSealer, UnconfirmedInstanceKey};
use crate::argon2id::CheckedCost;
use crate::backup_key::{BackupPrivateKey, BackupPublicKey};
use crate::error::CryptoError;
use crate::hierarchy::{AuditKey, InstanceKey};
use crate::memory::testing::{SeedInFile, key_from_file};
use crate::written_secret::NewBackupSecret;

/// The new backup secret whose printed form is `text`.
pub fn new_backup_secret(text: &str) -> Result<NewBackupSecret, CryptoError> {
    NewBackupSecret::planted(text)
}

/// The instance key of `version` in `file` at `offset`.
pub fn instance_key_from_file(file: &File, offset: u64, version: u32) -> io::Result<InstanceKey> {
    Ok(InstanceKey::from_key(key_from_file(file, offset)?, version))
}

/// The audit key in `file` at `offset`.
pub fn audit_key_from_file(file: &File, offset: u64) -> io::Result<AuditKey> {
    Ok(AuditKey::from_key(key_from_file(file, offset)?))
}

/// The backup private key in `file` at `offset`, whose public key states `cost`.
pub fn backup_private_key_from_file(
    file: &File,
    offset: u64,
    cost: CheckedCost,
) -> io::Result<BackupPrivateKey> {
    BackupPrivateKey::from_key(key_from_file(file, offset)?, cost).map_err(io::Error::other)
}

/// `private_key` as if it had been derived at `cost`, which it then opens the seals of: the harness
/// derives at a cost below the floor, which no stored seal states.
pub fn backup_private_key_stating(
    private_key: BackupPrivateKey,
    cost: CheckedCost,
) -> BackupPrivateKey {
    private_key.stating(cost)
}

/// The public key of `private_key`, which the product never takes from a private key.
pub fn planted_backup_public_key(private_key: &BackupPrivateKey) -> BackupPublicKey {
    private_key.planted_public_key()
}

/// The seal of the instance key `instance`, with the id `id` and the ephemeral seed in `file` at
/// `offset`, and the sealer of the backup's other items.
pub fn seal_instance_key_with(
    instance: &InstanceKey,
    to: &BackupPublicKey,
    run: BackupRun,
    id: Id,
    file: &File,
    offset: u64,
) -> Result<(BackupSeal, BackupSealer), CryptoError> {
    instance.seal_for_backup_with(to, run, id, &mut SeedInFile { file, offset })
}

/// The seal of `content` as `item` by `sealer`, with a given id and seed as
/// [`seal_instance_key_with`] takes them.
pub fn seal_data_with(
    sealer: &BackupSealer,
    item: BackupItem,
    content: &[u8],
    id: Id,
    file: &File,
    offset: u64,
) -> Result<BackupSeal, CryptoError> {
    sealer.data_with(item, content, id, &mut SeedInFile { file, offset })
}

/// The seal of the audit key `audit`, with a given id and seed as [`seal_instance_key_with`] takes
/// them.
pub fn seal_audit_key_with(
    audit: &AuditKey,
    to: &BackupPublicKey,
    run: BackupRun,
    id: Id,
    file: &File,
    offset: u64,
) -> Result<BackupSeal, CryptoError> {
    audit.seal_for_backup_with(to, run, id, &mut SeedInFile { file, offset })
}

/// `key` taken as confirmed, with nothing checked: story 12.4 confirms the product's.
pub fn assume_instance_key_confirmed(key: UnconfirmedInstanceKey) -> InstanceKey {
    key.assume_confirmed()
}

/// `key` taken as confirmed, with nothing checked: story 12.4 confirms the product's.
pub fn assume_audit_key_confirmed(key: super::UnconfirmedAuditKey) -> AuditKey {
    key.assume_confirmed()
}
