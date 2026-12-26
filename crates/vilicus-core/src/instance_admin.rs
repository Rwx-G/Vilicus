//! What the instance admin alone sees and changes of the instance. Every adult is told of each change, in the
//! transaction that makes it: there is none that nobody was told of.

use vilicus_storage::CoreTables;
use vilicus_types::{Id, UtcMillis};

use crate::alert::{AdultsAlert, Alert, queue};
use crate::core_db::Opening;
use crate::passkeys::access::{Access, Admitted};
use crate::passkeys::step_up::NotDone;
use vilicus_proto::client::ApiError;

/// What `read` gives, if it is the instance admin who asks.
pub(crate) async fn read<T: Send + 'static>(
    access: &Access,
    by: &Admitted,
    read: impl FnOnce(&CoreTables<'_>) -> vilicus_storage::Result<T> + Send + 'static,
) -> Result<T, ApiError> {
    let core_db = access.core_db_opening();
    let core_db = core_db.get().ok_or(ApiError::StorageUnavailable)?;
    let member = by.member();
    let found = core_db.transaction(move |tables, _| {
        let is_admin = tables.instance_admin()? == Some(member);
        is_admin.then(|| read(tables)).transpose()
    });
    let found = found.await.map_err(|_| ApiError::StorageUnavailable)?;
    found.ok_or(ApiError::InstanceAdminOnly)
}

/// Runs `change` for `member` in a transaction that has it told to every adult; nothing changes when it gives no alert.
pub(crate) async fn change(
    core_db: &Opening,
    member: Id,
    change: impl FnOnce(&CoreTables<'_>, UtcMillis) -> vilicus_storage::Result<Option<AdultsAlert>>
    + Send
    + 'static,
) -> Result<(), NotDone> {
    let core_db = core_db.get().ok_or(NotDone)?;
    let changed = core_db.transaction(move |tables, now| {
        // They may be the instance admin no more since they asked.
        if tables.instance_admin()? != Some(member) {
            return Ok(false);
        }
        let Some(alert) = change(tables, now)? else {
            return Ok(false);
        };
        queue::raise(tables, &Alert::from(alert), 1, now)?;
        Ok(true)
    });
    match changed.await {
        Ok(true) => Ok(()),
        Ok(false) | Err(_) => Err(NotDone),
    }
}
