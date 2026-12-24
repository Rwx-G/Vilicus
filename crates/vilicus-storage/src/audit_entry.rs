//! The audit entries of a module file that the audit writer has not acknowledged yet (AD-17; Story 6.2).
//!
//! A call that writes commits its entry with its writes, as an `_outbox` row of a kind of its own, whose
//! payload is the entry as it is sent. So a write never commits without its entry, and an entry sent again
//! after a crash is the one sent before, to the byte. The row goes once the entry is acknowledged: what is
//! left here is what may be missing in the audit log. No retention removes a row, since no other place has
//! the entry.

use rusqlite::types::Value as SqlValue;
use vilicus_types::{Id, UtcMillis};

use crate::error::{Error, Result};
use crate::handle::{self, Handle, Write};
use crate::journal::{CallKey, read_id, require_transaction};
use crate::outbox::EffectState;

/// The `kind` of an audit entry row of `_outbox`, beside those of `outbox.rs` and `event.rs`.
const AUDIT_KIND: &str = "audit";

/// An audit entry as a call leaves it.
#[derive(Clone, Copy, Debug)]
pub struct AuditIntent<'a> {
    /// The call it is about.
    pub call: CallKey<'a>,
    /// The entry's own id.
    pub id: Id,
    /// The action it names.
    pub action: &'a str,
    /// The entry in its canonical encoding, as it is sent.
    pub entry: &'a [u8],
    /// The time of the call.
    pub created_at: UtcMillis,
}

/// An audit entry that waits for its acknowledgement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditIntentRow {
    /// Its position in the outbox, which orders the entries by commit.
    pub seq: i64,
    /// The entry's id.
    pub id: Id,
    /// The entry.
    pub entry: Vec<u8>,
}

impl Handle<Write> {
    /// Writes `intent` to `_outbox`, inside the write transaction the caller holds, so that it commits with
    /// what it is about or not at all. Fails with [`Error::NoTransaction`] outside a transaction, and
    /// refuses an empty entry with [`Error::InvalidOutboxRow`].
    pub fn append_audit_intent(&self, intent: &AuditIntent<'_>) -> Result<()> {
        if intent.entry.is_empty() {
            return Err(Error::InvalidOutboxRow);
        }
        self.under_core_policy(|connection| {
            require_transaction(connection)?;
            connection.execute(
                "INSERT INTO _outbox (id, kind, call_id, principal, source, name, payload, state, \
                 attempts, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9, ?9)",
                rusqlite::params![
                    intent.id.to_bytes(),
                    AUDIT_KIND,
                    intent.call.call_id.to_bytes(),
                    intent.call.principal.as_str(),
                    intent.call.source.to_string(),
                    intent.action,
                    intent.entry,
                    EffectState::Pending.as_str(),
                    intent.created_at.as_millis(),
                ],
            )?;
            Ok(())
        })
    }

    /// The entries that wait after position `after`, in commit order, at most `limit` of them.
    pub fn pending_audit_intents(&self, after: i64, limit: u32) -> Result<Vec<AuditIntentRow>> {
        self.audit_intents(
            "seq > ?2 ORDER BY seq LIMIT ?3",
            vec![SqlValue::Integer(after), SqlValue::Integer(limit.into())],
        )
    }

    /// The entry of the call `key` that still waits, if one does.
    pub fn audit_intent_of_call(&self, key: &CallKey<'_>) -> Result<Option<AuditIntentRow>> {
        let found = self.audit_intents(
            "principal = ?2 AND source = ?3 AND call_id = ?4 ORDER BY seq LIMIT 1",
            vec![
                SqlValue::Text(key.principal.as_str().to_owned()),
                SqlValue::Text(key.source.to_string()),
                SqlValue::Blob(key.call_id.to_bytes().to_vec()),
            ],
        )?;
        Ok(found.into_iter().next())
    }

    fn audit_intents(
        &self,
        filter: &str,
        mut values: Vec<SqlValue>,
    ) -> Result<Vec<AuditIntentRow>> {
        values.insert(0, SqlValue::Text(AUDIT_KIND.to_owned()));
        self.under_core_policy(|connection| {
            let mut statement = connection.prepare(&format!(
                "SELECT seq, id, payload FROM _outbox WHERE kind = ?1 AND {filter}"
            ))?;
            let mut rows = statement.query(rusqlite::params_from_iter(values))?;
            let mut found = Vec::new();
            while let Some(row) = rows.next()? {
                found.push(AuditIntentRow {
                    seq: row.get(0)?,
                    id: read_id(row, 1, "_outbox", "id")?,
                    entry: row.get(2)?,
                });
            }
            Ok(found)
        })
    }

    /// Removes the entries `ids`, which the audit writer acknowledged, in a transaction of its own. One that
    /// is gone already is none.
    pub fn remove_audit_intents(&self, ids: &[Id]) -> Result<()> {
        self.under_core_policy(|connection| {
            handle::in_transaction(connection, || {
                let mut statement =
                    connection.prepare("DELETE FROM _outbox WHERE id = ?1 AND kind = ?2")?;
                for id in ids {
                    statement.execute(rusqlite::params![id.to_bytes(), AUDIT_KIND])?;
                }
                Ok(())
            })
        })
    }
}
