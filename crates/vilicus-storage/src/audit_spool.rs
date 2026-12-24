//! The file of the Core's audit spool (`doc/architecture.md` section 17; spine AD-17; Story 6.3): a ring of
//! slots of one size, each with one sealed entry and its number.
//!
//! It is a file of its own, no table of `core.db`: SQLCipher refuses a connection for good at the first
//! damaged page, and an entry altered on the disk would take the deadlines and the alerts with it. Here a
//! damaged slot loses the entry it has and no other.
//!
//! The file is written in full as it is made, so that an entry needs no further space: the entry of what was
//! refused because the disk is full still has a place. A file system that writes each block anew elsewhere
//! gives no such promise.
//!
//! This crate reads and writes slots and decides nothing. Which numbers wait is kept in `core.db`
//! ([`AuditSpoolRow`](crate::AuditSpoolRow)), and what a slot holds is sealed and checked by the caller. The
//! first slot says which spool the file is, for a Core whose `core.db` does not know it any more.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};
use std::path::Path;

use crate::error::Result;
use crate::file;
use crate::handle;

/// The file name of the audit spool in the data directory.
pub const AUDIT_SPOOL_FILE_NAME: &str = "audit-spool";

/// Bytes of a slot.
const SLOT_LEN: usize = 2048;

/// The number of the entry, then its length.
const SLOT_HEADER_LEN: usize = 8 + 2;

/// The longest sealed entry a slot takes.
pub const AUDIT_SPOOL_ENTRY_MAX_LEN: usize = SLOT_LEN - SLOT_HEADER_LEN;

/// What the first slot starts with: the name of the format and its version.
const MAGIC: &[u8; 16] = b"vilicus-spool\0\0\x01";

/// Which spool a file is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditSpoolIdentity {
    /// Its random id.
    pub spool: [u8; 16],
    /// How many entries it takes.
    pub slots: u32,
}

/// The open file of a spool.
#[derive(Debug)]
pub struct AuditSpoolFile {
    file: File,
}

impl AuditSpoolFile {
    /// Makes the file of `identity` in `directory`, in the place of the one there. It is built under another
    /// name, synced, then renamed: the one there stays until this one is complete.
    pub fn create(directory: &Path, identity: AuditSpoolIdentity) -> Result<Self> {
        let path = directory.join(AUDIT_SPOOL_FILE_NAME);
        let staging = directory.join(format!("{AUDIT_SPOOL_FILE_NAME}.create"));
        handle::remove_if_present(&staging)?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true).mode(0o600);
        let made = options.open(&staging).and_then(|mut file| {
            let mut slot = [0_u8; SLOT_LEN];
            slot[..16].copy_from_slice(MAGIC);
            slot[16..32].copy_from_slice(&identity.spool);
            slot[32..36].copy_from_slice(&identity.slots.to_be_bytes());
            file.write_all(&slot)?;
            let empty = vec![0_u8; SLOT_LEN * 512];
            let mut left = u64::from(identity.slots) * SLOT_LEN as u64;
            while left > 0 {
                let count = left.min(empty.len() as u64);
                file.write_all(&empty[..count as usize])?;
                left -= count;
            }
            file.sync_all()?;
            Ok(file)
        });
        let file = made.inspect_err(|_| {
            // What a full disk let it write would keep it full.
            let _ = fs::remove_file(&staging);
        })?;
        fs::rename(&staging, &path)?;
        file::sync_parent(&path)?;
        Ok(Self { file })
    }

    /// Opens the file of `directory`, if there is one.
    pub fn open(directory: &Path) -> Result<Option<Self>> {
        let path = directory.join(AUDIT_SPOOL_FILE_NAME);
        match OpenOptions::new().read(true).write(true).open(path) {
            Ok(file) => Ok(Some(Self { file })),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Which spool the file says it is. `None` for a file that is none, or not as long as it says. Nothing
    /// proves what it says but the entries, which open as those of this spool or do not.
    pub fn identity(&self) -> Result<Option<AuditSpoolIdentity>> {
        let Some(slot) = self.slot(0)? else {
            return Ok(None);
        };
        let slots = u32::from_be_bytes(slot[32..36].try_into().unwrap_or_default());
        let length = (u64::from(slots) + 1) * SLOT_LEN as u64;
        if &slot[..16] != MAGIC || self.file.metadata()?.len() != length {
            return Ok(None);
        }
        let spool = slot[16..32].try_into().unwrap_or_default();
        Ok(Some(AuditSpoolIdentity { spool, slots }))
    }

    /// The bytes at `index`, the first slot being that of the identity; `None` past the end of the file.
    fn slot(&self, index: u64) -> Result<Option<[u8; SLOT_LEN]>> {
        let mut slot = [0_u8; SLOT_LEN];
        match self.file.read_exact_at(&mut slot, index * SLOT_LEN as u64) {
            Ok(()) => Ok(Some(slot)),
            Err(error) if error.kind() == ErrorKind::UnexpectedEof => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// The sealed entry that `slot` holds and the number written beside it, which nothing authenticates here;
    /// `None` for a slot nothing was written in, or whose length is none.
    pub fn read(&self, slot: u32) -> Result<Option<(u64, Vec<u8>)>> {
        let Some(bytes) = self.slot(u64::from(slot) + 1)? else {
            return Ok(None);
        };
        let number = u64::from_be_bytes(bytes[..8].try_into().unwrap_or_default());
        let length = usize::from(u16::from_be_bytes([bytes[8], bytes[9]]));
        if length == 0 {
            return Ok(None);
        }
        let entry = bytes[SLOT_HEADER_LEN..].get(..length);
        Ok(entry.map(|entry| (number, entry.to_vec())))
    }

    /// Writes `entry`, the number `number`, in `slot`, over what it held, and returns once the disk has it.
    /// One longer than [`AUDIT_SPOOL_ENTRY_MAX_LEN`] is refused.
    pub fn write(&self, slot: u32, number: u64, entry: &[u8]) -> Result<()> {
        if entry.len() > AUDIT_SPOOL_ENTRY_MAX_LEN {
            return Err(std::io::Error::from(ErrorKind::FileTooLarge).into());
        }
        let mut bytes = [0_u8; SLOT_LEN];
        bytes[..8].copy_from_slice(&number.to_be_bytes());
        // Within the bound above, which a `u16` holds.
        bytes[8..10].copy_from_slice(&(entry.len() as u16).to_be_bytes());
        bytes[SLOT_HEADER_LEN..][..entry.len()].copy_from_slice(entry);
        let at = (u64::from(slot) + 1) * SLOT_LEN as u64;
        self.file.write_all_at(&bytes, at)?;
        Ok(self.file.sync_data()?)
    }
}

const _: () = assert!(AUDIT_SPOOL_ENTRY_MAX_LEN <= u16::MAX as usize);

#[cfg(test)]
mod tests;
