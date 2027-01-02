//! A member who is unlocked changes their passphrase (FR-10, D106, D121, D207; Story 9.9).
//!
//! # The order
//!
//! 1. The member types the passphrase there is and the next one. The first takes one of the tries that an unlock takes
//!    (D198), and opens their key; the second has to be one that nobody guesses. The wrapper that the next one opens is
//!    made then, and both are gone.
//! 2. Whoever fears that somebody knows the one there is has other keys too: the passphrase alone would leave a former copy
//!    of `wrappers.db` good for everything written since. The next key of the member is made, and the next recovery
//!    secret, which they write down and show that they did.
//! 3. They confirm it with a passkey, bound to the id of that very wrapper ([`ChangePassphrase`]).
//! 4. It is written.
//!
//! Nothing is stored before the last step. What waits is in memory, for [`KEPT`] at the most, and goes with the session, with
//! a lock, and for another change of the same member.
//!
//! # What is written, and when
//!
//! `core.db` has the intent first, with the id of the wrapper. Then one write of `wrappers.db` has the whole change: the
//! wrappers, and with other keys the private keys of the member and their commitment to the key of the household. Whether
//! that wrapper is in the file decides, whoever looks and whenever ([`Access::settle_passphrases`]).
//!
//! | The Core ends | What the member unlocks with | What is told |
//! | --- | --- | --- |
//! | before the intent | the former passphrase | nothing |
//! | after it, before `wrappers.db` has the change | the former one | the intent goes; the counter tells of a write that is missing |
//! | after that | the next one | the adults are told, and the audit log has it, as the Core starts |
//! | after the intent is settled | the next one | everything was told |
//!
//! With other keys the member is locked first and their files are copied under the next key, before the intent. Nothing
//! opens them from that lock on, whoever asks ([`Rekeying`]), and the intent is stored only while every file has its
//! copy. The copies take the place of the files after the write, or at the next unlock
//! ([`vilicus_storage::RekeyedCopies`]). Whether the disk has room for them is looked at before the member writes a
//! recovery secret down, and again before they are locked.
//!
//! When `wrappers.db` cannot be read after the write, nobody claims that nothing changed ([`Undone::NotKnown`]): the
//! member keeps both papers.
//!
//! # What becomes of the rest
//!
//! With another passphrase alone the sessions, the window and the delays of the member stay as they are: it was shown that it
//! is them, and nothing says that anybody else is there. With other keys every other session ends, and they unlock
//! again. The former recovery secret opens nothing then.
//!
//! # Who cannot
//!
//! Whoever was added and is not admitted to the household yet. `wrappers.db` is sealed under a key that is derived from the
//! one of the household (D155), which they have not ([`Access::may_write_keys`]).

use std::collections::HashMap;

use vilicus_crypto::{
    ConfirmedRecoverySecret, MemberDek, PartitionRoot, Recovery, SecretText, ShownRecoverySecret,
    WrapperSetKey, admit_derivation,
};
use vilicus_proto::client::{PassphraseChange, PassphraseNext, RetypedGroups, ShownSecret};
use vilicus_proto::value::Cbor;
use vilicus_proto::wire::{self, DecodeError, Fields, Wire};
use vilicus_storage::{DekWrapperRow, KekKind, PassphraseIntentRow, WipedText, WrapperChange};

use super::enrolling::{secret, told_of_passphrase};
use super::finishing::{confirmed, told};
use super::unlocking::LOOKS;
use super::*;
use crate::alert::account::{self, AccountChange};
use crate::household::{Asked, Rekeying};
use crate::keys::{KeyError, Wrappers};
use crate::member_keys::{MemberKeyRefused, dek_rotation_changes};
use crate::passkeys::step_up::Done;
use crate::recovery::recovery_wrapper_change;
use crate::strength::check_passphrase_strength;
use crate::unlock::{CheckedPassphrase, current_cost, passphrase_wrapper_change};

/// How long a change waits: the time to write a recovery secret down. `[ASSUMPTION]`.
const KEPT: Duration = Duration::from_secs(15 * 60);

/// The changes that wait, one for each member.
#[derive(Default)]
pub(super) struct Changing {
    of: HashMap<Id, Prepared>,
    #[cfg(test)]
    stops: Option<Stop>,
    #[cfg(test)]
    is_blind: bool,
}

/// What a change says as it stops, and what it waits for.
#[cfg(test)]
type Stop = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

struct Prepared {
    session: SessionHandle,
    /// How the member stood as they began: a lock since then ends it.
    since: Asked,
    begun: Duration,
    /// The id of the wrapper that the next passphrase opens.
    wrapper: Id,
    /// What the set of `wrappers.db` is sealed under.
    set_key: Arc<WrapperSetKey>,
    changes: Vec<WrapperChange>,
    keys: Option<NewKeys>,
}

struct NewKeys {
    from: Arc<MemberDek>,
    to: Arc<MemberDek>,
    paper: Paper,
}

enum Paper {
    /// The recovery secret was shown. With the wrapper of the one before.
    Shown(ShownRecoverySecret, Option<DekWrapperRow>),
    /// Its groups were typed, and it is wrapped now.
    Taken,
    /// It is among the changes.
    Kept,
}

/// The next key of the member, the recovery secret that was typed back, and the wrapper of the one before.
type Typed = (
    Arc<MemberDek>,
    ConfirmedRecoverySecret,
    Option<DekWrapperRow>,
);

impl Prepared {
    /// Whether all that is to be written is there.
    const fn is_whole(&self) -> bool {
        match &self.keys {
            None => true,
            Some(keys) => matches!(keys.paper, Paper::Kept),
        }
    }
}

impl Changing {
    /// Forgets the changes whose session `lasts` does not hold for, and those that waited too long.
    pub(super) fn keep_of(&mut self, lasts: impl Fn(&SessionHandle) -> bool, now: Duration) {
        self.of
            .retain(|_, one| lasts(&one.session) && now.saturating_sub(one.begun) < KEPT);
    }

    pub(super) fn forget(&mut self, member: Id) {
        self.of.remove(&member);
    }

    /// Forgets the change of `member` unless they are unlocked still as they were when it `is_as_asked`.
    pub(super) fn forget_unless(&mut self, member: Id, is_as_asked: impl Fn(Asked) -> bool) {
        self.of
            .retain(|of, one| *of != member || is_as_asked(one.since));
    }

    /// The change of `member` that began in `session`.
    fn of(&mut self, member: Id, session: SessionHandle) -> Option<&mut Prepared> {
        self.of
            .get_mut(&member)
            .filter(|one| one.session == session)
    }

    /// Takes the change that has `wrapper`, once it is whole.
    fn take(&mut self, member: Id, session: SessionHandle, wrapper: &[u8]) -> Option<Prepared> {
        let one = self.of(member, session)?;
        let is_it = one.wrapper.to_bytes()[..] == *wrapper && one.is_whole();
        is_it.then(|| self.of.remove(&member)).flatten()
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.of.len()
    }

    /// Nobody can say what `wrappers.db` has, as long as `is_blind`.
    #[cfg(test)]
    pub(super) fn is_blind_for_tests(&mut self, is_blind: bool) {
        self.is_blind = is_blind;
    }

    /// Has the next change with other keys stop once its copies are made, and say so.
    #[cfg(test)]
    pub(super) fn stop_for_tests(&mut self, stop: Stop) {
        self.stops = Some(stop);
    }

    #[cfg(test)]
    pub(super) fn wrapper_for_tests(&self, member: Id) -> Option<Id> {
        self.of.get(&member).map(|one| one.wrapper)
    }
}

/// The change of a passphrase, as its member confirms it.
struct ChangePassphrase {
    /// The id of the wrapper that the next one opens. What it is made of is in `wrappers.db` afterwards, and the
    /// passphrase nowhere.
    wrapper: ByteString,
    with_keys: bool,
}

impl Wire for ChangePassphrase {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("wrapper", self.wrapper.to_cbor()),
            ("with_keys", self.with_keys.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "ChangePassphrase")?;
        let read = Self {
            wrapper: fields.required("wrapper")?,
            with_keys: fields.required("with_keys")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

impl StepUpAction for ChangePassphrase {
    const NAME: ActionName = ActionName::from_static("member.change_passphrase");
    /// With the session it is confirmed in.
    type Context = (Lent, SessionHandle);

    fn run(self, member: Id, (lent, by): Self::Context) -> Done<'static> {
        Box::pin(async move {
            let changed = lent.access()?.change_passphrase(by, member, self).await;
            changed.map_err(|why| {
                log::line(format_args!(
                    "the passphrase of member {member} is not known to be another: {}",
                    why.code()
                ));
                if why == ApiError::StepUpInDoubt {
                    Undone::NotKnown
                } else {
                    NotDone
                }
            })
        })
    }
}

/// When an intent is settled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Settling {
    /// Right after the write. The step-up has its entry in the audit log.
    Confirmed,
    /// Whenever it is found: the Core ended before it could say what became of it.
    LeftOver,
}

/// Whether `wrappers.db` in `data` has the wrapper `id` for the passphrase of `member`. The set is not verified: whoever
/// writes that file can have an intent settled the wrong way, and could put a former file back as well.
fn has_wrapper(data: &std::path::Path, member: Id, id: Id) -> Result<bool, KeyError> {
    let wrappers = Wrappers::open(data)?;
    let own = wrappers.own_dek_wrapper(member, KekKind::Passphrase)?;
    wrappers.close()?;
    let own = own.map(|row| vilicus_crypto::Wrapper::from_bytes(&row.wrapper));
    let own = own.transpose().map_err(KeyError::Format)?;
    Ok(own.is_some_and(|own| own.id() == id))
}

impl Access {
    /// Takes the passphrase there is and the next one, of the member of the session `by` was let into, and says what comes
    /// next (the module documentation).
    pub(crate) async fn begin_to_change_passphrase(
        &self,
        by: &Admitted,
        asked: PassphraseChange,
    ) -> Result<PassphraseNext, ApiError> {
        let member = by.member;
        let since = self.household().asked(member);
        // In the memory of a secret before anything else is looked at.
        let current = secret(WipedText::new(asked.current));
        let chosen = secret(WipedText::new(asked.chosen))?;
        let current = current.map_err(|refused| match refused {
            ApiError::PassphraseTooLong => ApiError::PassphraseRefused,
            other => other,
        })?;
        let is_member = {
            let known = self.known().await?;
            known.members.iter().any(|row| row.id == member)
        };
        if !is_member {
            return Err(ApiError::NotFound);
        }
        self.may_write_keys(member).await?;
        self.may_begin_to_change_account(by).await?;
        if !since.is_unlocked() {
            return Err(ApiError::OwnDataLocked);
        }
        // Nothing of a former change is left, whatever becomes of this one.
        self.state().changing.forget(member);
        let looked = self.0.pool.run(move || {
            let chosen = check_passphrase_strength(chosen).map_err(told_of_passphrase)?;
            let is_same = CheckedPassphrase::new(&current).is_ok_and(|one| one.is_same_as(&chosen));
            if is_same {
                return Err(ApiError::PassphraseUnchanged);
            }
            Ok((current, chosen))
        });
        let looked = looked.await.map_err(|_| ApiError::StorageUnavailable)?;
        let (current, chosen) = looked?;
        let prepared = self.prepare_change(by, since, current, chosen, asked.with_keys);
        let (prepared, shown) = prepared.await.map_err(|failed| {
            let failed = Failed {
                member: Some(member),
                ..failed
            };
            self.failed(Authentication::PassphraseChanged, failed)
        })?;
        let wrapper = prepared.wrapper;
        self.keep_prepared(member, prepared)?;
        match shown {
            Some(shown) => Ok(PassphraseNext::RecoverySecret(shown)),
            None => {
                let prompt = self.confirm_change(by, wrapper, false).await?;
                Ok(PassphraseNext::Confirmed(prompt))
            }
        }
    }

    /// Refuses whatever a member asks for that writes `wrappers.db`, when they have no key to seal it with. It is asked
    /// before a try of their passphrase is spent, and before anything is stored.
    async fn may_write_keys(&self, member: Id) -> Result<(), ApiError> {
        let is_waiting = self.known().await?.is_waiting(member);
        (!is_waiting).then_some(()).ok_or(ApiError::NotAdmitted)
    }

    /// Keeps `prepared` until it is confirmed, unless its session ended or the member was locked meanwhile.
    fn keep_prepared(&self, member: Id, prepared: Prepared) -> Result<(), ApiError> {
        let now = self.now();
        let mut state = self.state();
        if state.sessions.look(prepared.session, now).is_none() {
            return Err(ApiError::SessionEnded);
        }
        // Whoever locks takes the window away before the changes are forgotten: one of the two finds the other.
        if !self.household().is_as_asked(member, prepared.since) {
            return Err(ApiError::LockedMeanwhile);
        }
        state.changing.of.insert(member, prepared);
        Ok(())
    }

    pub(super) async fn confirm_change(
        &self,
        by: &Admitted,
        wrapper: Id,
        with_keys: bool,
    ) -> Result<StepUpPrompt, ApiError> {
        let action = ChangePassphrase {
            wrapper: ByteString(wrapper.to_bytes().to_vec()),
            with_keys,
        };
        self.begin_step_up(by, action, (self.lent(), by.handle))
            .await
    }

    /// Steps 1 and 2. With the next recovery secret, to be shown, when the keys change too.
    async fn prepare_change(
        &self,
        by: &Admitted,
        since: Asked,
        current: SecretText,
        chosen: CheckedPassphrase<SecretText>,
        with_keys: bool,
    ) -> Result<(Prepared, Option<ShownSecret>), Failed> {
        let unavailable = || Failed::new(ApiError::StorageUnavailable);
        let member = by.member;
        if with_keys {
            self.has_room(member).await.map_err(Failed::new)?;
        }
        let (wrappers, opened, _in_flight) = self.open_with_a_try(by, current).await?;
        let former = opened.row().clone();
        let (dek, household_key) = self.receive_household_key(wrappers, opened).await?;
        let household_key = household_key.ok_or_else(|| Failed::new(ApiError::NotAdmitted))?;
        let dek = Arc::new(dek);
        let set_key = household_key.wrapper_set_key().map_err(|_| unavailable())?;
        let set_key = Arc::new(set_key);
        let at = self.0.clocks.read().wall;
        let mut changes = Vec::new();
        let (mut keys, mut shown) = (None, None);
        let mut wrapped = Arc::clone(&dek);
        if with_keys {
            let version = dek.version().checked_add(1).ok_or_else(unavailable)?;
            let next = MemberDek::generate(member, version).map_err(|_| unavailable())?;
            let next = Arc::new(next);
            let data = self.household().data().ok_or_else(unavailable)?.to_owned();
            let copy = self
                .core_db()
                .map_err(Failed::new)?
                .wrapper_counter()
                .await?;
            let (from, to, key) = (Arc::clone(&dek), Arc::clone(&next), Arc::clone(&set_key));
            let made = self.0.pool.run(move || {
                let wrappers = Wrappers::open(&data)?;
                let set = wrappers.open_verified(&key, copy.counter())?;
                let changes = dek_rotation_changes(&set, &household_key, &from, &to, at)?;
                let paper = wrappers.own_dek_wrapper(member, KekKind::Recovery)?;
                Ok::<_, MemberKeyRefused>((changes, paper))
            });
            let (of_keys, paper) = made
                .await
                .map_err(|_| unavailable())?
                .map_err(|refused| self.not_received(member, refused))?;
            changes = of_keys;
            let (secret, waits) = told::<Recovery>().map_err(|_| unavailable())?;
            shown = Some(secret);
            wrapped = Arc::clone(&next);
            keys = Some(NewKeys {
                from: dek,
                to: next,
                paper: Paper::Shown(waits, paper),
            });
        }
        let wrapper = new_id(at).map_err(Failed::new)?;
        let cost = current_cost().map_err(|_| unavailable())?;
        let admission = admit_derivation(&cost, tokio::time::sleep);
        let made = self.0.pool.derive(admission, move |permit| {
            passphrase_wrapper_change(permit, &wrapped, &chosen, at, wrapper)
        });
        // The derivations of others are ahead: it is sent again.
        let made = made.await.map_err(|_| Failed::new(ApiError::Busy))?;
        let WrapperChange::PutDekWrapper(row) = made.map_err(|_| unavailable())? else {
            return Err(unavailable());
        };
        // In the place of the very wrapper that the passphrase opened, and of no other.
        changes.push(WrapperChange::ReplaceDekWrapper {
            row,
            replaces: former.wrapper,
        });
        let prepared = Prepared {
            session: by.handle,
            since,
            begun: self.now(),
            wrapper,
            set_key,
            changes,
            keys,
        };
        Ok((prepared, shown))
    }

    /// Refuses other keys for `member` when their files could not be copied for want of room.
    async fn has_room(&self, member: Id) -> Result<(), ApiError> {
        let has_room = self.household().has_room_to_rekey(member).await;
        let has_room = has_room.map_err(|_| ApiError::StorageUnavailable)?;
        has_room.then_some(()).ok_or(ApiError::NoRoomForKeys)
    }

    /// Wraps the next key of the member under the recovery secret that was shown, whose asked groups `typed` has, and asks
    /// the member to confirm the change.
    pub(crate) async fn keep_new_recovery_secret(
        &self,
        by: &Admitted,
        typed: &RetypedGroups,
    ) -> Result<StepUpPrompt, ApiError> {
        self.may_write_keys(by.member).await?;
        let (wrapper, typed) = self.take_paper(by, typed)?;
        if let Some((dek, secret, previous)) = typed {
            // From here on the secret is over, and what fails has the member begin again.
            let kept = self.wrap_recovery(by, wrapper, dek, secret, previous).await;
            if kept.is_err() {
                self.state().changing.forget(by.member);
            }
            kept?;
        }
        self.confirm_change(by, wrapper, true).await
    }

    /// The id of the wrapper of the change that waits, with what the recovery secret is wrapped of, unless that is done:
    /// the answer of an earlier call was lost then, and the member is asked to confirm once more.
    fn take_paper(
        &self,
        by: &Admitted,
        typed: &RetypedGroups,
    ) -> Result<(Id, Option<Typed>), ApiError> {
        let now = self.now();
        let mut state = self.state();
        state.forget_ended(now);
        let one = state.changing.of(by.member, by.handle);
        let one = one.ok_or(ApiError::SecretOver)?;
        let keys = one.keys.as_mut().ok_or(ApiError::NotFound)?;
        let (paper, taken) = match std::mem::replace(&mut keys.paper, Paper::Taken) {
            Paper::Shown(shown, previous) => match confirmed(shown, typed) {
                Ok(secret) => {
                    let typed = (Arc::clone(&keys.to), secret, previous);
                    (Paper::Taken, Ok(Some(typed)))
                }
                Err(shown) => (
                    Paper::Shown(shown, previous),
                    Err(ApiError::SecretNotCopied),
                ),
            },
            Paper::Kept => (Paper::Kept, Ok(None)),
            Paper::Taken => (Paper::Taken, Err(ApiError::Busy)),
        };
        keys.paper = paper;
        taken.map(|taken| (one.wrapper, taken))
    }

    async fn wrap_recovery(
        &self,
        by: &Admitted,
        wrapper: Id,
        dek: Arc<MemberDek>,
        secret: ConfirmedRecoverySecret,
        previous: Option<DekWrapperRow>,
    ) -> Result<(), ApiError> {
        let at = self.0.clocks.read().wall;
        let id = new_id(at)?;
        let cost = current_cost().map_err(|_| ApiError::SecretOver)?;
        let admission = admit_derivation(&cost, tokio::time::sleep);
        let made = self.0.pool.derive(admission, move |permit| {
            recovery_wrapper_change(permit, &dek, secret, previous, at, id)
        });
        let made = made.await.map_err(|_| ApiError::SecretOver)?;
        let made = made.map_err(|_| ApiError::SecretOver)?;
        let mut state = self.state();
        let one = state.changing.of(by.member, by.handle);
        let one = one.filter(|one| one.wrapper == wrapper);
        let one = one.ok_or(ApiError::SecretOver)?;
        let keys = one.keys.as_mut().ok_or(ApiError::SecretOver)?;
        keys.paper = Paper::Kept;
        one.changes.push(made);
        Ok(())
    }

    /// Writes the change that `member` confirmed in the session `by`.
    async fn change_passphrase(
        &self,
        by: SessionHandle,
        member: Id,
        asked: ChangePassphrase,
    ) -> Result<(), ApiError> {
        let prepared = {
            let now = self.now();
            let mut state = self.state();
            state.forget_ended(now);
            state.changing.take(member, by, &asked.wrapper.0)
        };
        let prepared = prepared.ok_or(ApiError::RegistrationExpired)?;
        self.may_write_keys(member).await?;
        // No unlock with a passphrase begins until this is over, in a browser or at the host, and so gets an answer that
        // says why.
        let in_flight = self.0.unlocks.begin_change(member);
        let _in_flight = in_flight.ok_or(ApiError::UnlockInFlight)?;
        if !self.household().is_as_asked(member, prepared.since) {
            return Err(ApiError::LockedMeanwhile);
        }
        let Prepared {
            since,
            wrapper,
            set_key,
            changes,
            keys,
            ..
        } = prepared;
        let intent = PassphraseIntentRow {
            member,
            wrapper,
            with_keys: keys.is_some(),
            intended_at: self.0.clocks.read().wall,
        };
        let Some(NewKeys { from, to, .. }) = keys else {
            let is_made = self.write_passphrase(by, intent, set_key, changes, None);
            return made_or_not(is_made.await?);
        };
        self.has_room(member).await?;
        let household = self.household();
        let begun = household.begin_to_rekey(member, since);
        let (closing, mut rekeying) = begun.ok_or(ApiError::LockedMeanwhile)?;
        self.window_changed(member);
        let is_closed = household
            .finish_locking(closing, Authentication::Lock)
            .await;
        let versions = (from.version(), to.version());
        let is_copied = is_closed && rekeying.copy(from, to).await.is_ok();
        #[cfg(test)]
        self.between().await;
        let is_made = if is_copied {
            self.write_passphrase(by, intent, set_key, changes, Some(&rekeying))
                .await
        } else {
            Err(ApiError::StorageUnavailable)
        };
        match &is_made {
            Ok(Some(true)) => rekeying.settle(true, versions.1).await,
            Ok(Some(false)) | Err(_) => rekeying.settle(false, versions.0).await,
            // The next unlock knows which key there is, and settles the copies by it.
            Ok(None) => drop(rekeying),
        }
        if matches!(is_made, Ok(Some(true) | None)) {
            self.end_sessions(member, Some(by));
        }
        self.account_changed(member);
        made_or_not(is_made?)
    }

    /// Waits, where a test stops a change whose copies are made.
    #[cfg(test)]
    async fn between(&self) {
        let waits = self.state().changing.stops.take();
        if let Some((reached, goes_on)) = waits {
            let _ = reached.send(());
            let _ = goes_on.await;
        }
    }

    /// Writes `changes` under `intent`, with other keys only while `rekeying` has a copy of every file, and for a member
    /// whose session `by` goes on. Gives whether `wrappers.db` has them, and `None` when that cannot be said now. An
    /// error is one from before the write.
    async fn write_passphrase(
        &self,
        by: SessionHandle,
        intent: PassphraseIntentRow,
        set_key: Arc<WrapperSetKey>,
        changes: Vec<WrapperChange>,
        rekeying: Option<&Rekeying>,
    ) -> Result<Option<bool>, ApiError> {
        let core_db = self.core_db()?;
        // Held until the intent is settled, and read again after it.
        let mut known = self.0.known.lock().await;
        *known = None;
        self.settle_passphrases(core_db, Settling::LeftOver).await?;
        if let Some(rekeying) = rekeying {
            let are_copied = rekeying.are_copied().await;
            are_copied.map_err(|_| ApiError::StorageUnavailable)?;
        }
        let access = self.clone();
        let stored = core_db.passkeys(move |tables| {
            if let Err(refused) = access.may_change_account(tables, intent.member, by)? {
                return Ok(Err(refused));
            }
            // It was begun with the passphrase there was.
            access.state().reenrolling.end_of(intent.member);
            tables.insert_passphrase_intent(&intent).map(Ok)
        });
        let is_alone = stored.await.map_err(|_| ApiError::StorageUnavailable)??;
        if !is_alone {
            // One that cannot be settled now.
            return Err(ApiError::StorageUnavailable);
        }
        let written = self.write_change(core_db, intent, set_key, changes);
        if let Err(why) = written.await {
            log::line(format_args!(
                "wrappers.db takes no other passphrase of member {}: {why}",
                intent.member
            ));
        }
        self.settle_passphrase(core_db, intent, Settling::Confirmed)
            .await
    }

    /// One write of `wrappers.db`, with its counter in `core.db`. What it gives says nothing of whether it was written:
    /// the file does.
    async fn write_change(
        &self,
        core_db: &CoreDb,
        intent: PassphraseIntentRow,
        set_key: Arc<WrapperSetKey>,
        changes: Vec<WrapperChange>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let data = self.household().data().ok_or("no data directory")?;
        let data = data.to_owned();
        for _ in 0..LOOKS {
            let copy = core_db.wrapper_counter().await?;
            let (place, key) = (data.clone(), Arc::clone(&set_key));
            let read = self.0.pool.run(move || {
                let wrappers = Wrappers::open(&place)?;
                let read = wrappers.open_verified(&key, copy.counter())?;
                Ok::<_, KeyError>((wrappers, read))
            });
            let (mut wrappers, read) = read.await??;
            match core_db.settle_wrapper_counter(copy, &read).await {
                Ok(()) => {}
                // Somebody wrote the file since.
                Err(CoreDbError::VerifyAgain) => continue,
                Err(error) => return Err(error.into()),
            }
            let mut intended = match core_db.intend_wrapper_write(read.counter()).await {
                Ok(intended) => intended,
                Err(CoreDbError::WrapperCounter) => continue,
                Err(error) => return Err(error.into()),
            };
            let written = self.0.pool.run(move || {
                let written = wrappers
                    .write(&read, &set_key, &set_key, &changes)
                    .map(drop);
                if let Err(error) = wrappers.close() {
                    // What is in the log beside it is taken in at the next opening.
                    log::line(format_args!("wrappers.db: {error}"));
                }
                written
            });
            let written = written.await;
            match self.has_wrapper(intent).await {
                Some(true) => core_db.confirm_wrapper_write(&mut intended).await?,
                Some(false) => core_db.withdraw_wrapper_write(&mut intended).await?,
                // The next one who reads the set finds which it is.
                None => {}
            }
            return Ok(written??);
        }
        Err("others write it".into())
    }

    /// Whether `wrappers.db` has what `intent` says, or `None` when it cannot be read.
    async fn has_wrapper(&self, intent: PassphraseIntentRow) -> Option<bool> {
        #[cfg(test)]
        if self.state().changing.is_blind {
            return None;
        }
        let data = self.household().data()?.to_owned();
        let (member, wrapper) = (intent.member, intent.wrapper);
        let looked = self.0.pool.run(move || has_wrapper(&data, member, wrapper));
        looked
            .await
            .ok()?
            .inspect_err(|error| {
                log::line(format_args!(
                    "which passphrase member {member} has cannot be said, since wrappers.db cannot be read: {error}"
                ));
            })
            .ok()
    }

    /// Settles every passphrase that was about to change (the module documentation). One that nothing can be said of now
    /// stays, and is looked at again.
    pub(super) async fn settle_passphrases(
        &self,
        core_db: &CoreDb,
        when: Settling,
    ) -> Result<(), ApiError> {
        let read = core_db.passkeys(|tables| tables.passphrase_intents()).await;
        for intent in read.map_err(|_| ApiError::StorageUnavailable)? {
            self.settle_passphrase(core_db, intent, when).await?;
        }
        Ok(())
    }

    /// Settles `intent`. Gives whether the change was made, and `None` when that cannot be said now.
    async fn settle_passphrase(
        &self,
        core_db: &CoreDb,
        intent: PassphraseIntentRow,
        when: Settling,
    ) -> Result<Option<bool>, ApiError> {
        let Some(is_made) = self.has_wrapper(intent).await else {
            return Ok(None);
        };
        let member = intent.member;
        let owed = if is_made && when == Settling::LeftOver {
            let done = Event::Authentication {
                member: Some(member),
                how: Authentication::PassphraseChanged,
                outcome: AuditOutcome::Done,
            };
            let made = self.0.trail.made(done);
            Some(made.map_err(|_| ApiError::NotRecorded)?)
        } else {
            None
        };
        let (at, kept) = (self.0.clocks.read().wall, owed.clone());
        let settled = core_db.passkeys(move |tables| {
            if is_made {
                let change = if intent.with_keys {
                    AccountChange::PassphraseAndKeys
                } else {
                    AccountChange::Passphrase
                };
                account::tell(tables, member, change, at)?;
                if let Some(entry) = &kept {
                    keep_entry(tables, entry)?;
                }
            }
            tables.remove_passphrase_intent(member)
        });
        if settled.await.is_err() {
            if when == Settling::LeftOver {
                return Err(ApiError::StorageUnavailable);
            }
            // It is as `wrappers.db` says, and whoever reads `core.db` next settles it.
            log::line(format_args!(
                "a change of the passphrase of member {member} is settled later"
            ));
        }
        if let Some(entry) = &owed {
            record_owed(&self.0.trail, core_db, entry).await;
        }
        Ok(Some(is_made))
    }
}

/// What the member is told of a write: it is done when `wrappers.db` has it, and nothing else is claimed.
fn made_or_not(is_made: Option<bool>) -> Result<(), ApiError> {
    match is_made {
        Some(true) => Ok(()),
        Some(false) => Err(ApiError::StorageUnavailable),
        None => Err(ApiError::StepUpInDoubt),
    }
}
