//! The paired devices (D35, D184; Story 7.7).
//!
//! **No route leads to [`Access::register_device`].** Whoever calls it has settled that the member may have another
//! device. Nothing here can tell. No product path does yet: a browser is paired with the passkey that is made in it, at an
//! enrollment or by the administrator, and a further one from the host ([`super::pairing`]), each in the transaction of
//! what goes with it. The command that pairs one from the host removes it again when its member cannot sign in with it.
//!
//! A member lists their own devices and removes any of them, the one they use and the last one too (D220; Story 9.8). A
//! session is enough for it, and the device signs which one is meant as it signs each request. A browser that root has yet to
//! check removes none: the no of root takes that browser away, and those it removed would stay so (D207, 9). What removes
//! one is one transaction: the row, the alert and the audit entry. The sessions of the device end before whoever asked has
//! an answer, with their streams, what waits for a passkey in them and the logins that are under way. So do the capability
//! tokens that act for the member, as when a passkey is removed: whoever has a lost browser may have begun what they act
//! for. It goes on while the audit log takes nothing. What it leaves alone is of the member and not of the device: their
//! passkeys, their unlock window and where they are alerted.
//!
//! The administrator has one browser, which their recovery replaces ([`super::recovery`]), and no list.

use vilicus_storage::DeviceRow;

use super::*;
use crate::alert::account::{self, AccountChange};

/// The device of `row`, as its member is told of it on the device `own`, if they are on one.
pub(super) fn listed(
    row: &DeviceRow,
    sessions: &Sessions,
    now: Duration,
    own: Option<Id>,
) -> ListedDevice {
    ListedDevice {
        id: row.id,
        paired_at: row.registered_at,
        signed_in_at: row.signed_in_at,
        is_signed_in: sessions.has_one_on(row.id, now),
        is_this: Some(row.id) == own,
    }
}

impl Access {
    /// Pairs a device with `member`, and gives its id. `key` is its public key, and `proof` its signature over it and
    /// over `context`, what this pairing is known by: the enrollment token, or the message that binds a pairing. It
    /// opens no session: that takes a passkey.
    pub async fn register_device(
        &self,
        member: Id,
        context: &[u8],
        key: &[u8],
        proof: &[u8],
    ) -> Result<Id, ApiError> {
        let how = Authentication::DeviceAdded;
        match self.try_device(member, context, key, proof).await {
            Ok(id) => {
                let done = AuditOutcome::Done;
                self.0.trail.authenticated(Some(member), how, done).await;
                Ok(id)
            }
            Err(failed) => Err(self.failed(
                how,
                Failed {
                    member: Some(member),
                    ..failed
                },
            )),
        }
    }

    async fn try_device(
        &self,
        member: Id,
        context: &[u8],
        key: &[u8],
        proof: &[u8],
    ) -> Result<Id, Failed> {
        let endings = self.state().endings;
        let refused = || Failed::new(ApiError::DeviceRefused);
        let key = device::new_key(context, key, proof).ok_or_else(refused)?;
        self.may_be_recorded().await?;
        let registered_at = self.0.clocks.read().wall;
        let id = new_id(registered_at).map_err(Failed::new)?;
        let row = DeviceRow {
            id,
            member,
            public_key: *key.as_bytes(),
            registered_at,
            signed_in_at: None,
        };
        let mut known = self.known().await.map_err(Failed::new)?;
        let core_db = self.core_db().map_err(Failed::new)?;
        let access = self.clone();
        let is_stored = core_db
            .passkeys(move |tables| {
                // As for a passkey: whoever throws a member out before this leaves no device behind.
                if access.state().endings != endings {
                    return Ok(Err(Failed::new(ApiError::RegistrationExpired)));
                }
                if tables.is_suspended(member)? {
                    return Ok(Err(Failed::suspended(ApiError::DeviceRefused)));
                }
                let is_new = tables.insert_device(&row)?;
                Ok(is_new.then_some(()).ok_or_else(refused))
            })
            .await?;
        is_stored?;
        known.devices.push(Device { id, member, key });
        Ok(id)
    }

    /// The device of the session `by` was let into, whose member has a list of them.
    async fn own_device(&self, by: &Admitted) -> Result<Id, ApiError> {
        let known = self.known().await?;
        let administrator = known.administrator.as_ref();
        if administrator.is_some_and(|own| own.member == by.member) {
            return Err(ApiError::NotFound);
        }
        drop(known);
        let now = self.now();
        let session = self.state().sessions.look(by.handle, now);
        Ok(session.ok_or(ApiError::SessionEnded)?.device.id)
    }

    /// Every device of the member of the session `by` was let into, and nothing of those of another.
    pub(crate) async fn list_devices(&self, by: &Admitted) -> Result<DeviceList, ApiError> {
        let own = self.own_device(by).await?;
        let rows = self.core_db()?.passkeys(|tables| tables.devices()).await;
        let rows = rows.map_err(|_| ApiError::StorageUnavailable)?;
        let now = self.now();
        let state = self.state();
        let devices = rows.into_iter().filter(|row| row.member == by.member);
        let devices = devices.map(|row| listed(&row, &state.sessions, now, Some(own)));
        Ok(DeviceList {
            devices: devices.collect(),
        })
    }

    /// Removes a device of the member of the session `by` was let into. One that is not theirs is not found, whosever it
    /// is.
    pub(crate) async fn remove_listed_device(
        &self,
        by: &Admitted,
        asked: &DeviceToRemove,
    ) -> Result<RemovedDevice, ApiError> {
        let own = self.own_device(by).await?;
        let removed = self.remove_in(by.member, asked.device, Some(by.handle));
        if !removed.await? {
            return Err(ApiError::NotFound);
        }
        Ok(RemovedDevice {
            was_this: asked.device == own,
        })
    }

    /// Removes the device `id` of `member`, as they do in a session. False when they have none of that id.
    #[cfg(any(test, feature = "testing"))]
    pub async fn remove_device(&self, member: Id, id: Id) -> Result<bool, ApiError> {
        self.remove_in(member, id, None).await
    }

    /// Removes the device `id` of `member`, ends its sessions, the logins that are under way and the tokens that act for
    /// the member, and has every adult told. False when they have none of that id. In the transaction the session `by`
    /// has to go on still: of two browsers that remove each other at once, the second one is out.
    async fn remove_in(
        &self,
        member: Id,
        id: Id,
        by: Option<SessionHandle>,
    ) -> Result<bool, ApiError> {
        let mut known = self.known().await?;
        let is_it = |device: &Device| device.id == id && device.member == member;
        let Some(place) = known.devices.iter().position(is_it) else {
            return Ok(false);
        };
        let core_db = self.core_db()?;
        let removed = Event::Authentication {
            member: Some(member),
            how: Authentication::DeviceRemoved,
            outcome: AuditOutcome::Done,
        };
        // Whoever has to be kept out is, with an entry or without one.
        let owed = self.0.trail.made(removed).ok();
        let kept = owed.clone();
        let at = self.0.clocks.read().wall;
        let access = self.clone();
        let stored = core_db.passkeys(move |tables| {
            if let Some(by) = by
                && let Err(refused) = access.may_change_account(tables, member, by)?
            {
                return Ok(Err(refused));
            }
            tables.remove_device(id)?;
            account::tell(tables, member, AccountChange::DeviceRemoved, at)?;
            kept.map_or(Ok(()), |entry| keep_entry(tables, &entry))?;
            Ok(Ok(()))
        });
        stored.await.map_err(|_| ApiError::StorageUnavailable)??;
        known.devices.remove(place);
        self.end_sessions_on(id);
        self.0.tokens.revoke_all_of(member);
        drop(known);
        // The list that another browser of theirs shows is not what it was.
        self.rights_changed(member);
        match owed {
            Some(owed) => record_owed_as(&self.0.trail, core_db, &owed, Standing::Emergency).await,
            None => self.0.alerts.raise(InstanceAdminAlert::AuditEntryLost),
        }
        Ok(true)
    }

    /// Takes the device `id` away at the word of root, whose command has the entry, and whose alert is that of the pairing.
    /// Gives whose it was; `None` when there is none.
    pub(super) async fn take_device(&self, id: Id) -> Result<Option<Id>, ApiError> {
        let mut known = self.known().await?;
        let Some(place) = known.devices.iter().position(|device| device.id == id) else {
            return Ok(None);
        };
        let removed = self
            .core_db()?
            .passkeys(move |tables| tables.remove_device(id))
            .await;
        removed.map_err(|_| ApiError::StorageUnavailable)?;
        let device = known.devices.remove(place);
        drop(known);
        self.end_sessions_on(id);
        self.0.tokens.revoke_all_of(device.member);
        Ok(Some(device.member))
    }

    /// Ends the sessions of the device `id`, and the logins that are under way.
    pub(super) fn end_sessions_on(&self, id: Id) {
        let now = self.now();
        let mut state = self.state();
        state.endings += 1;
        state.sessions.end_all(|session| session.device.id == id);
        state.signed_out.forget(Unchecked::Device(id));
        state.forget_ended(now);
    }
}
