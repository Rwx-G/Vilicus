//! The paired devices (D35, D184; Story 7.7).
//!
//! **No route leads here.** Whoever calls [`Access::register_device`] has settled that the member may have another
//! device. Nothing here can tell. No product path does yet: a browser is paired with the passkey that is made in it, at an
//! enrollment or by the administrator, and a further one from the host ([`super::pairing`]), each in the transaction of
//! what goes with it. The command that pairs one from the host removes it again when its member cannot sign in with it, and
//! Story 9.8 removes any.

use vilicus_storage::DeviceRow;

use super::*;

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

    /// Removes the device `id`, and ends its sessions and the logins that are under way. False when there is none.
    pub async fn remove_device(&self, id: Id) -> Result<bool, ApiError> {
        let Some(member) = self.take_device(id).await? else {
            return Ok(false);
        };
        let (how, done) = (Authentication::DeviceRemoved, AuditOutcome::Done);
        self.0.trail.authenticated(Some(member), how, done).await;
        Ok(true)
    }

    /// The same without an entry, which is for the caller to make. Gives whose it was; `None` when there is none.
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
        Ok(Some(device.member))
    }

    /// Ends the sessions of the device `id`, and the logins that are under way.
    pub(super) fn end_sessions_on(&self, id: Id) {
        let now = self.now();
        let mut state = self.state();
        state.endings += 1;
        state.sessions.end_all(|session| session.device.id == id);
        state.forget_ended(now);
    }
}
