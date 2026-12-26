//! The seal of the records for the remote audit sink, under a key derived from the instance key.

use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};

use vilicus_crypto::AuditSinkKey;
use vilicus_proto::audit_sink::{SinkNote, SinkRecord, clear_part};
use vilicus_proto::wire;

/// Makes and opens the records, until its key is forgotten.
///
/// The wipe of SIGTERM leaves the key ([`AuditSinkKey`]), so the end of the process forgets it, once the last record was
/// made or there is none to make.
pub(crate) struct Seal(Mutex<Option<AuditSinkKey>>);

impl fmt::Debug for Seal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Seal").finish_non_exhaustive()
    }
}

impl Seal {
    pub(crate) fn under(key: AuditSinkKey) -> Self {
        Self(Mutex::new(Some(key)))
    }

    fn key(&self) -> MutexGuard<'_, Option<AuditSinkKey>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The record that says `note`, as the sink gets it; `None` once the key is forgotten.
    pub(crate) fn record(&self, note: &SinkNote) -> Option<Vec<u8>> {
        // Vilicus makes no backup yet (Epic 12), so a record names none.
        let backup = None;
        let clear = clear_part(backup.as_ref()).ok()?;
        let sealed = self.key().as_ref()?.seal(&clear, &note.to_bytes()).ok()?;
        wire::encode(&SinkRecord { backup, sealed }).ok()
    }

    /// What the record `bytes` says, if this instance made it.
    pub(crate) fn open(&self, bytes: &[u8]) -> Option<SinkNote> {
        let SinkRecord { backup, sealed } = wire::decode(bytes).ok()?;
        let clear = clear_part(backup.as_ref()).ok()?;
        let note = self.key().as_ref()?.open(&clear, &sealed).ok()?;
        SinkNote::from_bytes(&note)
    }

    /// Wipes the key.
    pub(crate) fn forget(&self) {
        self.key().take();
    }
}
