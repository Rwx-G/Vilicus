//! A member unlocks, chooses for how long, and locks (FR-11, FR-12, D113, D198; Story 9.3).
//!
//! # An unlock
//!
//! 1. The session gives one try of the passphrase, of the few that a passkey is good for
//!    ([`Sessions::take_try`](crate::passkeys::sessions::Sessions::take_try)).
//! 2. [`prepare`] looks at everything that needs no derivation, and the limiter of Argon2id admits it (D128).
//! 3. The passphrase opens the key of the member, which opens the one of the household. That is confirmed before
//!    anything is done with it, and held to the last version the member confirmed (D121, D162).
//! 4. `core.db` has the counter of `wrappers.db` and that version, before a file of the household is opened.
//! 5. The window is stored with its entry, and the member is unlocked ([`Household::unlock`]). They are told so; the
//!    files open after that (AD-54).
//!
//! The same with a member who is unlocked sets another end, which is no later than the longest window from now.
//!
//! # A lock
//!
//! It takes no passphrase, and no passkey either in a session that waits for one: it only takes access away. It is served
//! in every session of the member, whether or not they unlocked there. An unlock that was asked for before it opens nothing,
//! nor does one whose session ended meanwhile.
//!
//! # What a page learns
//!
//! Each change of a window is announced to the pages of its member, as a change of the record that has their own id: no
//! other member learns of it.
//!
//! A wrapper that was written at another cost than today's is not rewritten here: this version has one cost, and
//! [`Unlocked::rewrap`](crate::unlock::Unlocked::rewrap) is for the one that changes it.

use std::time::Instant;

use vilicus_crypto::{HouseholdKey, MemberDek, PartitionRoot, SecretText};
use vilicus_proto::client::{LockScope, UnlockRequest};
use vilicus_storage::WipedText;

use super::enrolling::secret;
use super::*;
use crate::audit::outcome;
use crate::deadlines::UnlockWindowLength;
use crate::household::{Asked, StaysLocked};
use crate::keys::{KeyError, OpenedDek, Wrappers};
use crate::member_keys::{MemberKeyRefused, receive_with_set};
use crate::passkeys::changes::Readers;
use crate::passkeys::sessions::Tried;
use crate::unlock::{UnlockRefused, UnlockTicket, prepare};

/// How often the household key is looked at while others write `wrappers.db`, which has it read again. `[ASSUMPTION]`:
/// a write of that file is rare, and takes a moment.
pub(super) const LOOKS: usize = 4;

/// What the client is told of an unlock that did not open the key.
fn told_of(refused: &UnlockRefused) -> ApiError {
    match refused {
        UnlockRefused::InFlight => ApiError::UnlockInFlight,
        UnlockRefused::Backoff => ApiError::UnlockTooSoon,
        UnlockRefused::Busy => ApiError::Busy,
        // What no passphrase of a member can be is a wrong one.
        UnlockRefused::WrongPassphrase
        | UnlockRefused::PassphraseTooLong
        | UnlockRefused::PassphraseCombiningRun
        | UnlockRefused::PassphraseCharacter => ApiError::PassphraseRefused,
        UnlockRefused::NotAPassphraseWrapper
        | UnlockRefused::Cost(_)
        | UnlockRefused::NoPassphraseWrapper => ApiError::KeysRefused,
        UnlockRefused::Keys(error) if error.shows_tampering() => ApiError::KeysRefused,
        UnlockRefused::NoFirstFactor
        | UnlockRefused::FirstFactorOfAnotherMember
        | UnlockRefused::Crypto(_)
        | UnlockRefused::Keys(_) => ApiError::StorageUnavailable,
    }
}

/// How the try that `refused` ended counts.
const fn tried(refused: &UnlockRefused) -> Tried {
    match refused {
        UnlockRefused::WrongPassphrase => Tried::Wrong,
        _ => Tried::NotLooked,
    }
}

/// The window of `minutes`, when a member may choose it.
fn window_of(minutes: u16) -> Result<UnlockWindowLength, ApiError> {
    let length = Duration::from_secs(u64::from(minutes) * 60);
    UnlockWindowLength::new(length).ok_or(ApiError::UnlockWindowRefused)
}

impl Access {
    /// Unlocks the member of the session `by` was let into, or sets another end to their window (the module
    /// documentation).
    pub(crate) async fn unlock(
        &self,
        by: &Admitted,
        asked: UnlockRequest,
    ) -> Result<SessionState, ApiError> {
        let member = by.member;
        let since = self.household().asked(member);
        // In the memory of a secret before anything else is looked at.
        let passphrase =
            secret(WipedText::new(asked.passphrase)).map_err(|refused| match refused {
                ApiError::PassphraseTooLong => ApiError::PassphraseRefused,
                other => other,
            })?;
        let length = window_of(asked.minutes)?;
        if !self
            .known()
            .await?
            .members
            .iter()
            .any(|row| row.id == member)
        {
            return Err(ApiError::NotFound);
        }
        if let Err(failed) = self.try_unlock(by, passphrase, length, since).await {
            let failed = Failed {
                member: Some(member),
                ..failed
            };
            return Err(self.failed(Authentication::Unlock, failed));
        }
        self.window_changed(member);
        self.state_in(by.handle, member).await
    }

    async fn try_unlock(
        &self,
        by: &Admitted,
        passphrase: SecretText,
        length: UnlockWindowLength,
        since: Asked,
    ) -> Result<(), Failed> {
        let (wrappers, opened, _in_flight) = self.open_with_a_try(by, passphrase).await?;
        let (dek, household_key) = self.receive_household_key(wrappers, opened).await?;
        let now = self.now();
        if self.state().sessions.look(by.handle, now).is_none() {
            return Err(Failed::new(ApiError::SessionEnded));
        }
        let unlocked = self
            .household()
            .unlock(Arc::new(dek), household_key, length, since);
        let openings = unlocked.await.map_err(|refused| {
            Failed::new(match refused {
                StaysLocked::Unavailable => ApiError::StorageUnavailable,
                StaysLocked::LockedMeanwhile => ApiError::LockedMeanwhile,
            })
        })?;
        if let Some(openings) = openings {
            self.open_in_the_background(by.member, openings);
        }
        Ok(())
    }

    /// Steps 1 to 3, up to the key of the member. Whatever asks for the passphrase spends one of the same tries.
    pub(super) async fn open_with_a_try(
        &self,
        by: &Admitted,
        passphrase: SecretText,
    ) -> Result<(Wrappers, OpenedDek, UnlockTicket), Failed> {
        let now = self.now();
        let factor = self.state().sessions.take_try(by.handle, now);
        let factor = factor.ok_or_else(|| Failed::new(ApiError::PassphraseTriesUsed))?;
        let opened = self.open_dek(by.member, factor, passphrase).await;
        let ended = match &opened {
            Ok(_) => Tried::Right,
            Err(refused) => tried(refused),
        };
        let is_last = {
            let now = self.now();
            let mut state = self.state();
            let is_last = state.sessions.tried(by.handle, ended, now);
            if is_last {
                // The streams of the session end with its proof, and its pages ask for the passkey.
                state.streams.wake();
            }
            is_last
        };
        opened.map_err(|refused| {
            if let Some(alert) = refused.alert() {
                self.0.alerts.raise(alert);
            }
            Failed {
                member: None,
                told: if is_last {
                    ApiError::PassphraseTriesUsed
                } else {
                    told_of(&refused)
                },
                outcome: outcome::of_unlock::<()>(&Err(refused)),
            }
        })
    }

    /// Steps 2 and 3: the key of the member, and the file it was in. The request is in flight while the ticket lives.
    async fn open_dek(
        &self,
        member: Id,
        factor: crate::unlock::FirstFactor,
        passphrase: SecretText,
    ) -> Result<(Wrappers, OpenedDek, UnlockTicket), UnlockRefused> {
        let stopped = || {
            let error = std::io::Error::other("the Core does not run it");
            UnlockRefused::Keys(KeyError::Storage(vilicus_storage::Error::Io(error)))
        };
        let data = self.household().data().ok_or_else(stopped)?.to_owned();
        let gate = self.0.unlocks.clone();
        let prepared = self.0.pool.run(move || {
            let wrappers = Wrappers::open(&data)?;
            let now = Instant::now();
            let prepared = prepare(&gate, member, Some(factor), passphrase, &wrappers, now)?;
            Ok::<_, UnlockRefused>((prepared, wrappers))
        });
        let (prepared, wrappers) = prepared.await.map_err(|_| stopped())??;
        let admission = prepared.admission(tokio::time::sleep);
        let derived = self.0.pool.derive(admission, move |permit| {
            let (opened, in_flight) = prepared.unlock(permit)?.into_parts();
            Ok::<_, UnlockRefused>((wrappers, opened, in_flight))
        });
        derived.await.map_err(|error| match error {
            DeriveError::NotAdmitted(error) => error.into(),
            DeriveError::Pool(_) => stopped(),
        })?
    }

    /// Steps 3 and 4: the confirmed key of the household, once `core.db` has what it is to remember of it.
    pub(super) async fn receive_household_key(
        &self,
        wrappers: Wrappers,
        opened: OpenedDek,
    ) -> Result<(MemberDek, HouseholdKey), Failed> {
        let unavailable = || Failed::new(ApiError::StorageUnavailable);
        let core_db = self.core_db().map_err(Failed::new)?;
        let member = opened.dek().member();
        let last_confirmed = core_db.last_confirmed_version(member).await?;
        let mut held = (wrappers, opened);
        for _ in 0..LOOKS {
            let copy = core_db.wrapper_counter().await?;
            let looked = self.0.pool.run(move || {
                let (wrappers, opened) = held;
                let received = receive_with_set(&wrappers, copy.counter(), last_confirmed, &opened);
                ((wrappers, opened), received)
            });
            let (back, received) = looked.await.map_err(|_| unavailable())?;
            held = back;
            let (household_key, set) =
                received.map_err(|refused| self.not_received(member, refused))?;
            match core_db.settle_wrapper_counter(copy, &set).await {
                Ok(()) => {}
                // Somebody wrote the file since: what was read may be from before that.
                Err(CoreDbError::VerifyAgain) => continue,
                Err(error) => return Err(error.into()),
            }
            let version = household_key.version();
            core_db.raise_confirmed_version(member, version).await?;
            return Ok((held.1.into_dek(), household_key));
        }
        Err(Failed::new(ApiError::Busy))
    }

    /// What there is to say of a household key that was not received. Every adult is told of what only a change behind
    /// the back of the Core explains, a member without access to the household among it.
    pub(super) fn not_received(&self, member: Id, refused: MemberKeyRefused) -> Failed {
        log::line(format_args!(
            "member {member} stays locked: the key of the household: {refused}"
        ));
        let alert = match &refused {
            MemberKeyRefused::NoHouseholdAccess => Some(AdultsAlert::WrappersRefused),
            other => other.alert().cloned(),
        };
        let is_tampering = alert.is_some();
        if let Some(alert) = alert {
            self.0.alerts.raise(alert);
        }
        Failed {
            member: Some(member),
            told: if is_tampering {
                ApiError::KeysRefused
            } else {
                ApiError::StorageUnavailable
            },
            outcome: outcome::of_household_key(&refused),
        }
    }

    /// Opens the files of an unlock after its answer. The pages of the member learn of it when that fails.
    pub(super) fn open_in_the_background(&self, member: Id, openings: Openings) {
        let access = self.clone();
        tokio::spawn(async move {
            if !access.household().open(openings).await {
                access.window_changed(member);
            }
        });
    }

    /// Locks the member of the session `by` was let into.
    pub(crate) fn lock(&self, by: &Admitted, LockScope::OwnData: &LockScope) {
        if let Some(closing) = self.household().begin_to_lock(by.member) {
            self.end_window(closing, Authentication::Lock);
        }
    }

    /// Tells the pages of a member who was just locked, and closes what they had open.
    pub(super) fn end_window(&self, closing: Closing, how: Authentication) {
        // A passphrase that waits to be confirmed holds keys of the member.
        self.state().changing.forget(closing.member());
        self.window_changed(closing.member());
        let (household, running) = (self.household().clone(), self.0.trail.begin());
        tokio::spawn(async move {
            let _running = running;
            household.finish_locking(closing, how).await;
        });
    }

    /// Has `time` of the delays after wrong passphrases pass.
    #[cfg(test)]
    pub(super) fn pass_delays_for_tests(&self, time: Duration) {
        self.0.unlocks.pass_for_tests(time);
    }

    /// Has the delays after wrong passphrases last for `time` more.
    #[cfg(test)]
    pub(super) fn put_delays_off_for_tests(&self, time: Duration) {
        self.0.unlocks.put_off_for_tests(time);
    }

    /// The window of `member` is not what it was.
    fn window_changed(&self, member: Id) {
        self.account_changed(member);
    }

    /// What the pages of `member` say of their account is not what it was: they ask again who they are.
    pub(super) fn account_changed(&self, member: Id) {
        let own: Readers = Arc::new(move |reader| reader == member);
        self.announce(member, &own);
    }
}
