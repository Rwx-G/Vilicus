//! What the remote audit sink is sent (PRD FR-32, D192; Story 11.6), and what its copy says of the log afterwards.
//!
//! A [`SinkRecord`] says in clear which backup is the latest, for a restore on a host that has no key yet, and
//! nothing else but its version. The place the log has reached is sealed: a sequence number that grows says how much a
//! household does, and when.
//!
//! What is sealed is a [`SinkNote`], always of [`SINK_NOTE_LEN`] bytes, so that a record has the same length whether
//! anything happened or not, whether the log is known or not, and whether it is the first or a repeat.
//!
//! Whoever is root on the host can make records that open, with any content. Only the order in which the sink took them
//! says which came first.

use std::time::Duration;

use vilicus_types::{Id, SHA256_LEN, UtcMillis};

use crate::audit::{AUDIT_HASH_LEN, AUDIT_SEQUENCE_MAX, AuditHash, AuditPosition, AuditReceipt};
use crate::profile::{self, Rejection};
use crate::value::Cbor;
use crate::wire::{self, ByteString, DecodeError, Fields, Wire};

/// The version of [`SinkRecord`].
pub const SINK_RECORD_VERSION: u16 = 1;

/// No record is longer: a longer one in the copy of a sink is not one of Vilicus.
pub const SINK_RECORD_MAX: usize = 512;

/// The time from one record to the next while the sink takes them (PRD, section 11). `[ASSUMPTION]`.
pub const SINK_RECORD_EVERY: Duration = Duration::from_secs(15 * 60);

/// Most records, or places of the log, that one request of a comparison has: with [`SINK_RECORD_MAX`] they are far below
/// a frame of a socket.
pub const SINK_BATCH_MAX: usize = 1024;

/// `batch`, if it is none too long for one request of `type_name`.
pub(crate) fn batch<T>(batch: Vec<T>, type_name: &'static str) -> Result<Vec<T>, DecodeError> {
    let is_one = batch.len() <= SINK_BATCH_MAX;
    is_one.then_some(batch).ok_or(DecodeError::Invalid {
        type_name,
        reason: "more than one request may have",
    })
}

/// Bytes of a [`SinkNote`].
pub const SINK_NOTE_LEN: usize = 1 + ID_LEN + 8 + AUDIT_HASH_LEN + ID_LEN + ID_LEN + 8;

const ID_LEN: usize = 16;

/// The latest backup, which a restore asks for before it opens any key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SinkBackup {
    /// Its sequence number.
    pub sequence: u64,
    /// The SHA-256 of its manifest.
    pub manifest: [u8; SHA256_LEN],
}

impl Wire for SinkBackup {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("sequence", self.sequence.to_cbor()),
            ("manifest", Cbor::Bytes(self.manifest.to_vec())),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "SinkBackup")?;
        let sequence = fields.required("sequence")?;
        let ByteString(manifest) = fields.required("manifest")?;
        fields.finish()?;
        let manifest = manifest.try_into().map_err(|_| DecodeError::Invalid {
            type_name: "SinkBackup",
            reason: "not the length of a hash",
        })?;
        Ok(Self { sequence, manifest })
    }
}

/// One record, the body of one request to the sink.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SinkRecord {
    /// The latest backup; `None` when there is none.
    pub backup: Option<SinkBackup>,
    /// A [`SinkNote`], sealed beside [`clear_part`].
    pub sealed: Vec<u8>,
}

fn clear_fields(backup: Option<&SinkBackup>) -> impl Iterator<Item = (&'static str, Cbor)> {
    let backup = backup.map(|backup| ("backup", backup.to_cbor()));
    [("version", SINK_RECORD_VERSION.to_cbor())]
        .into_iter()
        .chain(backup)
}

/// What a record with `backup` says in clear, which the seal of its note covers.
pub fn clear_part(backup: Option<&SinkBackup>) -> Result<Vec<u8>, Rejection> {
    profile::encode(&wire::record(clear_fields(backup)))
}

impl Wire for SinkRecord {
    fn to_cbor(&self) -> Cbor {
        let sealed = ("sealed", Cbor::Bytes(self.sealed.clone()));
        wire::record(clear_fields(self.backup.as_ref()).chain([sealed]))
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "SinkRecord";
        let mut fields = Fields::open(value, TYPE)?;
        let version: u16 = fields.required("version")?;
        let backup = fields.optional("backup")?;
        let ByteString(sealed) = fields.required("sealed")?;
        fields.finish()?;
        if version != SINK_RECORD_VERSION {
            return Err(DecodeError::Invalid {
                type_name: TYPE,
                reason: "another version",
            });
        }
        Ok(Self { backup, sealed })
    }
}

/// Whether `bytes` have the form of a [`SinkRecord`]. Whoever has no key knows no more of them.
pub fn is_sink_record(bytes: &[u8]) -> bool {
    wire::decode::<SinkRecord>(bytes).is_ok()
}

/// Where the audit log was when a record was made, and which records came before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SinkNote {
    /// The record's own id. A repeat after an error is another record.
    pub record: Id,
    /// The last record the sink said it took, when this one was made. One that its copy does not have was taken and
    /// then lost there.
    pub taken: Option<Id>,
    /// When it was made, on the clock of the host.
    pub at: UtcMillis,
    /// The last place of the log the Core knew; `None` when it knew none.
    pub end: Option<AuditReceipt>,
}

impl SinkNote {
    /// Its one encoding: whether there is a place, then the place, the ids and the time, each of a fixed length, the
    /// integers big-endian, and zeros for what there is not.
    pub fn to_bytes(&self) -> [u8; SINK_NOTE_LEN] {
        let mut bytes = Vec::with_capacity(SINK_NOTE_LEN);
        bytes.push(u8::from(self.end.is_some()));
        match &self.end {
            Some(AuditReceipt { log, position }) => {
                bytes.extend(log.to_bytes());
                bytes.extend(position.sequence.to_be_bytes());
                bytes.extend(position.hash.0);
            }
            None => bytes.extend([0; ID_LEN + 8 + AUDIT_HASH_LEN]),
        }
        bytes.extend(self.record.to_bytes());
        bytes.extend(self.taken.map_or([0; ID_LEN], Id::to_bytes));
        bytes.extend(self.at.as_millis().to_be_bytes());
        let mut note = [0; SINK_NOTE_LEN];
        note.copy_from_slice(&bytes);
        note
    }

    /// Reads [`to_bytes`](Self::to_bytes); `None` for anything it does not write.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; SINK_NOTE_LEN] = bytes.try_into().ok()?;
        let (has_end, rest) = bytes.split_first()?;
        let (log, rest) = rest.split_first_chunk::<ID_LEN>()?;
        let (sequence, rest) = rest.split_first_chunk::<8>()?;
        let (hash, rest) = rest.split_first_chunk::<AUDIT_HASH_LEN>()?;
        let (record, rest) = rest.split_first_chunk::<ID_LEN>()?;
        let (taken, rest) = rest.split_first_chunk::<ID_LEN>()?;
        let at = i64::from_be_bytes(rest.try_into().ok()?);
        let end = if *has_end == 0 {
            None
        } else {
            let sequence = u64::from_be_bytes(*sequence);
            Some(AuditReceipt {
                log: Id::from_bytes(*log).ok()?,
                position: AuditPosition {
                    sequence: (sequence <= AUDIT_SEQUENCE_MAX).then_some(sequence)?,
                    hash: AuditHash(*hash),
                },
            })
        };
        let taken = match taken {
            [0, ..] if *taken == [0; ID_LEN] => None,
            taken => Some(Id::from_bytes(*taken).ok()?),
        };
        let note = Self {
            record: Id::from_bytes(*record).ok()?,
            taken,
            at: UtcMillis::from_millis(at).ok()?,
            end,
        };
        (note.to_bytes() == *bytes).then_some(note)
    }
}

impl Wire for SinkNote {
    fn to_cbor(&self) -> Cbor {
        Cbor::Bytes(self.to_bytes().to_vec())
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let ByteString(bytes) = ByteString::from_cbor(value)?;
        Self::from_bytes(&bytes).ok_or(DecodeError::Invalid {
            type_name: "SinkNote",
            reason: "not a note of a record",
        })
    }
}

#[cfg(test)]
mod tests;
