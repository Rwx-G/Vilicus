//! The paired devices (D35, D184; Story 7.7).
//!
//! **No route leads here.** Whoever calls [`Access::register_device`] has settled that the member may have another
//! device: the bootstrap of the first administrator (Story 8.4), an enrolment token (Story 9.1), or a pairing that
//! the member confirmed (Story 9.7). Story 9.8 removes one. Nothing here can tell.

use vilicus_storage::DeviceRow;

use super::*;

impl Access {
    /// Pairs a device with `member`, and gives its id. `key` is its public key, and `proof` its signature over it and
    /// over `context`, what this pairing is known by: the enrolment token, or the message that binds a pairing. It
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
        let unavailable = || Failed::new(ApiError::StorageUnavailable);
        let mut random = [0; 10];
        os_random(&mut random).map_err(|_| unavailable())?;
        let registered_at = self.0.clocks.read().wall;
        let id = Id::new_v7(registered_at, random).map_err(|_| unavailable())?;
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
                    return Ok(None);
                }
                tables.insert_device(&row).map(Some)
            })
            .await?;
        match is_stored {
            Some(true) => {}
            Some(false) => return Err(refused()),
            None => return Err(Failed::new(ApiError::RegistrationExpired)),
        }
        known.devices.push(Device { id, member, key });
        Ok(id)
    }

    /// Removes the device `id`, and ends its sessions and the logins that are under way. False when there is none.
    pub async fn remove_device(&self, id: Id) -> Result<bool, ApiError> {
        let mut known = self.known().await?;
        let Some(place) = known.devices.iter().position(|device| device.id == id) else {
            return Ok(false);
        };
        let removed = self
            .core_db()?
            .passkeys(move |tables| tables.remove_device(id))
            .await;
        removed.map_err(|_| ApiError::StorageUnavailable)?;
        let device = known.devices.remove(place);
        drop(known);
        {
            let now = self.now();
            let mut state = self.state();
            state.endings += 1;
            state.sessions.end_all(|session| session.device.id == id);
            state.forget_ended(now);
        }
        let (member, how) = (Some(device.member), Authentication::DeviceRemoved);
        let done = AuditOutcome::Done;
        self.0.trail.authenticated(member, how, done).await;
        Ok(true)
    }
}
