//! What somebody changes of their own account (FR-10, FR-56, FR-110; D207; Story 9.9): their passkeys, their language and
//! where they are alerted. The passphrase is in `passphrase`.
//!
//! # A passkey more
//!
//! The browser makes it first, and brings it: the Core looks at it and stores nothing. Then the member confirms, with a
//! passkey they have, the very credential that is added, its key among it ([`AddPasskey`]). One that is not confirmed stays
//! with the authenticator that made it, and opens nothing.
//!
//! # A passkey less
//!
//! It is named by its credential id. The last one is not removed ([`ApiError::PasskeyLast`]), which is looked at once more
//! in the transaction that removes it: two removals at once leave one. Nor is it confirmed with the passkey that goes
//! ([`ApiError::PasskeyConfirmsItself`]): one that is refused at every use, for its counter or for what was copied, is a row
//! like the others, and the one that confirms has just shown that it works. Whoever removes a passkey may have lost it, so every
//! other session of the member ends with it, and so does what was begun elsewhere. The session that confirmed the removal
//! goes on: it has just shown a passkey. What they unlocked stays unlocked, since a passkey opens no data.
//!
//! # Who is told
//!
//! Each change has the adults told in its own transaction, with the numbers of passkeys and devices there are now
//! ([`account::tell`]), and an entry in the audit log as every action that is confirmed.

use vilicus_proto::client::{
    AccountNotice, AnotherPasskey, OwnDestination, OwnPasskey, PasskeyToAdd, PasskeyToRemove,
    Profile,
};
use vilicus_proto::value::Cbor;
use vilicus_proto::wire::{self, DecodeError, Fields, Wire};
use vilicus_storage::PushDestinationRow;
use vilicus_types::Language;

use super::*;
use crate::alert::account::{self, AccountChange};
use crate::bootstrap::administrator::passkey_algorithms;
use crate::passkeys::step_up::Done;
use crate::push;

/// A passkey that is added to those of whoever confirms it: all that is stored of it.
struct AddPasskey {
    credential: ByteString,
    /// In COSE.
    public_key: ByteString,
    user_handle: ByteString,
    sign_count: u64,
    backup_eligible: bool,
    backed_up: bool,
}

impl Wire for AddPasskey {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("credential", self.credential.to_cbor()),
            ("public_key", self.public_key.to_cbor()),
            ("user_handle", self.user_handle.to_cbor()),
            ("sign_count", self.sign_count.to_cbor()),
            ("backup_eligible", self.backup_eligible.to_cbor()),
            ("backed_up", self.backed_up.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "AddPasskey")?;
        let read = Self {
            credential: fields.required("credential")?,
            public_key: fields.required("public_key")?,
            user_handle: fields.required("user_handle")?,
            sign_count: fields.required("sign_count")?,
            backup_eligible: fields.required("backup_eligible")?,
            backed_up: fields.required("backed_up")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

impl StepUpAction for AddPasskey {
    const NAME: ActionName = ActionName::from_static("member.add_passkey");
    /// With the session it is confirmed in.
    type Context = (Lent, SessionHandle);

    fn run(self, member: Id, (lent, by): Self::Context) -> Done<'static> {
        Box::pin(async move {
            let added = lent.access()?.add_passkey(by, member, self).await;
            added.map_err(|_| NotDone)
        })
    }
}

/// The removal of a passkey.
struct RemovePasskey(PasskeyToRemove);

impl Wire for RemovePasskey {
    fn to_cbor(&self) -> Cbor {
        self.0.to_cbor()
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        PasskeyToRemove::from_cbor(value).map(Self)
    }
}

impl StepUpAction for RemovePasskey {
    const NAME: ActionName = ActionName::from_static("member.remove_passkey");
    /// With the session it is confirmed in.
    type Context = (Lent, SessionHandle);

    fn is_confirmed_by(&self, credential: &[u8]) -> bool {
        self.0.credential.0 != credential
    }

    fn run(self, member: Id, (lent, by): Self::Context) -> Done<'static> {
        Box::pin(async move {
            let removed = lent.access()?.remove_passkey(by, member, self.0).await;
            removed.map_err(|_| NotDone)
        })
    }
}

/// Whether `member` can do without the passkey of `credential`: it is theirs, and not the only one.
fn is_spare(rows: &[PasskeyRow], member: Id, credential: &[u8]) -> Result<(), ApiError> {
    let mut own = rows.iter().filter(|row| row.member == member);
    if !own.clone().any(|row| row.credential_id == credential) {
        return Err(ApiError::NotFound);
    }
    own.any(|row| row.credential_id != credential)
        .then_some(())
        .ok_or(ApiError::PasskeyLast)
}

fn count(of: usize) -> u16 {
    u16::try_from(of).unwrap_or(u16::MAX)
}

/// The passkey of `row`, as its member is told of it.
pub(super) fn own_passkey(row: PasskeyRow) -> OwnPasskey {
    OwnPasskey {
        credential: ByteString(row.credential_id),
        registered_at: row.registered_at.wall,
        signed_in_at: row.signed_in_at,
        is_synced: row.backup_eligible,
    }
}

/// The destination of `row`, as whoever it is of is told of it.
pub(super) fn own_destination(row: PushDestinationRow) -> OwnDestination {
    OwnDestination {
        host: row.host,
        port: row.port,
        language: row.language,
        confirmed_at: row.confirmed_at,
        is_failing: row.failing_since.is_some(),
    }
}

impl Access {
    /// What the member of the session `by` was let into sees of their account.
    pub(crate) async fn profile(&self, by: &Admitted) -> Result<Profile, ApiError> {
        let member = by.member;
        let read = self.core_db()?.passkeys(move |tables| {
            let recipient = queue::recipient_of(tables, member)?;
            let is_theirs = |row: &PushDestinationRow| row.recipient == recipient && !row.is_second;
            let destination = tables.push_destinations()?.into_iter().find(is_theirs);
            Ok((tables.passkeys()?, tables.devices()?, destination))
        });
        let (passkeys, devices, destination) =
            read.await.map_err(|_| ApiError::StorageUnavailable)?;
        let own = passkeys.into_iter().filter(|row| row.member == member);
        Ok(Profile {
            passkeys: own.map(own_passkey).collect(),
            devices: count(devices.iter().filter(|row| row.member == member).count()),
            destination: destination.map(own_destination),
        })
    }

    /// What every page says to `member` about their account.
    pub(super) async fn notices(&self, member: Id) -> Result<Vec<AccountNotice>, ApiError> {
        let now = self.0.clocks.read().wall;
        let read = self.core_db()?.passkeys(move |tables| {
            let passkeys = tables.passkeys()?;
            let of_theirs = passkeys.iter().filter(|row| row.member == member).count();
            let recipient = queue::recipient_of(tables, member)?;
            let reached = push::reached(tables, now)?;
            let is_unreached = reached
                .iter()
                .any(|one| one.recipient == recipient && one.is_too_long);
            Ok((of_theirs == 1, is_unreached))
        });
        let (has_one, is_unreached) = read.await.map_err(|_| ApiError::StorageUnavailable)?;
        let unreached = is_unreached.then_some(AccountNotice::NoDestination);
        let alone = has_one.then_some(AccountNotice::OnePasskey);
        Ok(unreached.into_iter().chain(alone).collect())
    }

    /// Changes the language of the member of the session `by` was let into, and that of what is pushed to them. It says
    /// nothing of who they are, so nothing is confirmed for it.
    pub(crate) async fn set_language(
        &self,
        by: &Admitted,
        language: Language,
    ) -> Result<SessionState, ApiError> {
        let member = by.member;
        {
            let mut known = self.known().await?;
            let own = known.members.iter_mut().find(|row| row.id == member);
            let own = own.ok_or(ApiError::NotFound)?;
            let (access, session) = (self.clone(), by.handle);
            let changed = self.core_db()?.passkeys(move |tables| {
                if !access.may_change(tables, member, session)? {
                    return Ok(Err(ApiError::SessionEnded));
                }
                let recipient = queue::recipient_of(tables, member)?;
                for row in tables.push_destinations()? {
                    if row.recipient == recipient && row.language != language {
                        tables.set_push_destination(&PushDestinationRow { language, ..row })?;
                    }
                }
                let is_there = tables.set_member_language(member, language)?;
                Ok(is_there.then_some(()).ok_or(ApiError::NotFound))
            });
            changed.await.map_err(|_| ApiError::StorageUnavailable)??;
            own.language = language;
        }
        self.account_changed(member);
        self.state_in(by.handle, member).await
    }

    /// Begins another passkey for whoever is in the session `by` was let into.
    pub(crate) async fn begin_passkey(&self, by: &Admitted) -> Result<AnotherPasskey, ApiError> {
        let (access, member, session) = (self.clone(), by.member, by.handle);
        let read = self
            .core_db()?
            .passkeys(move |tables| access.may_change_passkeys(tables, member, session));
        read.await.map_err(|_| ApiError::StorageUnavailable)??;
        let prompt = self.begin_to_register(member, None).await?;
        Ok(AnotherPasskey {
            registration: ByteString(prompt.id.to_vec()),
            challenge: ByteString(prompt.challenge.as_bytes().to_vec()),
            rp_id: prompt.rp_id,
            user_handle: ByteString(prompt.user_handle.to_vec()),
            algorithms: passkey_algorithms(),
            held: prompt.held.into_iter().map(ByteString).collect(),
            timeout_seconds: timeout_seconds(),
        })
    }

    /// Looks at the passkey `made`, and asks whoever is in the session `by` was let into to confirm that it is theirs.
    pub(crate) async fn begin_to_add_passkey(
        &self,
        by: &Admitted,
        made: &PasskeyToAdd,
    ) -> Result<StepUpPrompt, ApiError> {
        let looked = self.look_at_passkey(by.member, made).await;
        let action = looked.map_err(|failed| {
            let failed = Failed {
                member: Some(by.member),
                ..failed
            };
            self.failed(Authentication::PasskeyAdded, failed)
        })?;
        let context = (self.lent(), by.handle);
        self.begin_step_up(by, action, context).await
    }

    async fn look_at_passkey(&self, member: Id, made: &PasskeyToAdd) -> Result<AddPasskey, Failed> {
        let expired = || Failed::new(ApiError::RegistrationExpired);
        let party = self.relying_party().await.map_err(Failed::new)?;
        let begun = {
            let registering = &mut self.state().registering;
            let is_it = |one: &Begun| {
                one.id[..] == made.registration.0[..] && one.member == member && one.first.is_none()
            };
            let place = registering.iter().position(is_it);
            place.and_then(|place| registering.remove(place))
        };
        let begun = begun.ok_or_else(expired)?;
        if is_over(millis(begun.begun), millis(self.now())) {
            return Err(expired());
        }
        let refused = |refusal| Failed::by(refusal, Some(member), ApiError::RegistrationRefused);
        let brought = Registration {
            client_data: &made.client_data.0,
            attestation_object: &made.attestation_object.0,
        };
        let passkey = party.verify_registration(&begun.challenge, begun.user_handle, brought);
        let passkey = passkey.map_err(refused)?;
        let known = self.known().await.map_err(Failed::new)?;
        if known.credentials.contains(&passkey.credential_id) {
            return Err(refused(Refusal::KnownCredential));
        }
        Ok(AddPasskey {
            credential: ByteString(passkey.credential_id),
            public_key: ByteString(passkey.key.as_cose().to_vec()),
            user_handle: ByteString(begun.user_handle.to_vec()),
            sign_count: passkey.sign_count.into(),
            backup_eligible: passkey.backup_eligible,
            backed_up: passkey.backed_up,
        })
    }

    /// Stores the passkey that `member` confirmed in the session `by`.
    async fn add_passkey(
        &self,
        by: SessionHandle,
        member: Id,
        added: AddPasskey,
    ) -> Result<(), ApiError> {
        let refused = || ApiError::RegistrationRefused;
        let user_handle = added.user_handle.0.try_into().map_err(|_| refused())?;
        let sign_count = u32::try_from(added.sign_count).map_err(|_| refused())?;
        let at = self.0.clocks.read().wall;
        let credential = added.credential.0.clone();
        let mut known = self.known().await?;
        let access = self.clone();
        let stored = self.core_db()?.passkeys(move |tables| {
            // Whoever ended the session before this leaves no passkey behind.
            if let Err(refused) = access.may_change_passkeys(tables, member, by)? {
                return Ok(Err(refused));
            }
            let row = PasskeyRow {
                member,
                user_handle,
                credential_id: added.credential.0,
                public_key: added.public_key.0,
                sign_count,
                backup_eligible: added.backup_eligible,
                backed_up: added.backed_up,
                registered_at: tables.moment(at)?,
                signed_in_at: None,
            };
            let is_new = !tables.passkeys()?.iter().any(|held| is_apart(held, &row))
                && tables.insert_passkey(&row)?;
            if !is_new {
                return Ok(Err(ApiError::RegistrationRefused));
            }
            account::tell(tables, member, AccountChange::PasskeyAdded, at)?;
            Ok(Ok(()))
        });
        stored.await.map_err(|_| ApiError::StorageUnavailable)??;
        known.credentials.insert(credential);
        drop(known);
        self.account_changed(member);
        Ok(())
    }

    /// Asks whoever is in the session `by` was let into to confirm that a passkey of theirs is removed.
    pub(crate) async fn begin_to_remove_passkey(
        &self,
        by: &Admitted,
        asked: PasskeyToRemove,
    ) -> Result<StepUpPrompt, ApiError> {
        let (access, member, session) = (self.clone(), by.member, by.handle);
        let read = self.core_db()?.passkeys(move |tables| {
            let may_change = access.may_change_passkeys(tables, member, session)?;
            Ok((tables.passkeys()?, may_change))
        });
        let (rows, may_change) = read.await.map_err(|_| ApiError::StorageUnavailable)?;
        may_change?;
        is_spare(&rows, member, &asked.credential.0)?;
        let context = (self.lent(), by.handle);
        self.begin_step_up(by, RemovePasskey(asked), context).await
    }

    /// Removes the passkey that `member` confirmed the removal of in the session `by`, and ends their other sessions.
    pub(super) async fn remove_passkey(
        &self,
        by: SessionHandle,
        member: Id,
        asked: PasskeyToRemove,
    ) -> Result<(), ApiError> {
        let at = self.0.clocks.read().wall;
        let credential = asked.credential.0.clone();
        let mut known = self.known().await?;
        let access = self.clone();
        let removed = self.core_db()?.passkeys(move |tables| {
            // As one is added: whoever was thrown out meanwhile removes nothing of theirs.
            if let Err(refused) = access.may_change_passkeys(tables, member, by)? {
                return Ok(Err(refused));
            }
            if let Err(refused) = is_spare(&tables.passkeys()?, member, &asked.credential.0) {
                return Ok(Err(refused));
            }
            tables.remove_passkey(&asked.credential.0)?;
            account::tell(tables, member, AccountChange::PasskeyRemoved, at)?;
            Ok(Ok(()))
        });
        removed.await.map_err(|_| ApiError::StorageUnavailable)??;
        known.credentials.remove(&credential);
        drop(known);
        self.end_sessions(member, Some(by));
        self.account_changed(member);
        Ok(())
    }

    /// Whether `session` goes on. The transaction that stores what was asked in it looks at [`Self::may_change`].
    pub(super) fn lasts(&self, session: SessionHandle) -> bool {
        let now = self.now();
        self.state().sessions.look(session, now).is_some()
    }

    /// Whether `member` may still change what they asked for in `session`: it goes on, and they are not suspended
    /// (D208). It is asked in the transaction that stores the change, where nothing comes between.
    pub(super) fn may_change(
        &self,
        tables: &CoreTables<'_>,
        member: Id,
        session: SessionHandle,
    ) -> Result<bool, vilicus_storage::Error> {
        Ok(self.lasts(session) && !tables.is_suspended(member)?)
    }

    /// The same for what would outlive a no of root: nothing of it changes while root has yet to see who the member is, or
    /// the browser that `session` is in, which that no takes away alone ([`Unchecked`]; D207).
    pub(super) fn may_change_account(
        &self,
        tables: &CoreTables<'_>,
        member: Id,
        session: SessionHandle,
    ) -> Result<Result<(), ApiError>, vilicus_storage::Error> {
        if !self.may_change(tables, member, session)? {
            return Ok(Err(ApiError::SessionEnded));
        }
        let now = self.now();
        let Some(session) = self.state().sessions.look(session, now) else {
            return Ok(Err(ApiError::SessionEnded));
        };
        let is_checked = Unchecked::of(tables, &session.device)?.is_empty();
        Ok(is_checked
            .then_some(())
            .ok_or(ApiError::AccountBeingChecked))
    }

    /// The same, as whoever is in the session `by` was let into begins it, so that they are told before they do their part.
    pub(super) async fn may_begin_to_change_account(&self, by: &Admitted) -> Result<(), ApiError> {
        let (access, member, session) = (self.clone(), by.member, by.handle);
        let read = self
            .core_db()?
            .passkeys(move |tables| access.may_change_account(tables, member, session));
        read.await.map_err(|_| ApiError::StorageUnavailable)?
    }

    /// The same for their passkeys, which stay as they are as well while root replaces that of the administrator (D196). An
    /// administrator whom root did not check yet does not get here: [`Access::is_checked`] stops what they ask for.
    fn may_change_passkeys(
        &self,
        tables: &CoreTables<'_>,
        member: Id,
        session: SessionHandle,
    ) -> Result<Result<(), ApiError>, vilicus_storage::Error> {
        if let Err(refused) = self.may_change_account(tables, member, session)? {
            return Ok(Err(refused));
        }
        let is_replaced =
            |own: AdministratorRow| own.member == member && own.replacing_at.is_some();
        let is_replaced = tables.administrator()?.is_some_and(is_replaced);
        Ok((!is_replaced)
            .then_some(())
            .ok_or(ApiError::AccountBeingChecked))
    }
}
