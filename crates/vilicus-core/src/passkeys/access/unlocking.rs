//! A member unlocks, chooses for how long, and locks (FR-11, FR-12, FR-57, D113, D198, D203; Stories 9.3 and 9.4).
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
//! A member who was added and is not admitted yet has no key of the household (Story 9.5): `core.db` says so, and they
//! unlock their own data alone. Of anybody else it is a change behind the back of the Core. The unlock of an adult who has
//! that key takes away what additions left that enroll nobody any more, and is the one at which a member who was added is
//! admitted ([`admitting`]).
//!
//! The same with a member who is unlocked sets another end, which is no later than the longest window from now.
//!
//! # At the host
//!
//! `vilicus unlock` has the member type their passphrase at the terminal of root, so that no Gateway sees it (D77). The
//! steps are the same ([`Access::unlock_at_host`]) but for the first: there is no session and no passkey, so nothing counts
//! the tries but the delay, which is one for the whole host and no browser's (D203). From the fifth wrong one in a row on
//! there is an alert that names the member.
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
//! other member learns of it. The instance admin learns that their list of the members changed, if they read it, and not of
//! another end to a window (D214).
//!
//! A wrapper that was written at another cost than today's is not rewritten here: this version has one cost, and
//! [`Unlocked::rewrap`](crate::unlock::Unlocked::rewrap) is for the one that changes it.

use std::time::Instant;

use vilicus_crypto::{HouseholdKey, MemberDek, PartitionRoot, SecretText};
use vilicus_proto::client::{LockScope, UnlockRequest, normalized};
use vilicus_storage::WipedText;
use vilicus_types::UtcMillis;

use super::admitting::Admission;
use super::enrolling::{minutes_of, secret};
use super::*;
use crate::audit::outcome;
use crate::deadlines::UnlockWindowLength;
use crate::household::{Asked, StaysLocked};
use crate::keys::{KeyError, OpenedDek, Wrappers};
use crate::member_keys::{MemberKeyRefused, receive_with_set};
use crate::passkeys::changes::Readers;
use crate::passkeys::sessions::Tried;
use crate::unlock::{FirstFactor, UnlockRefused, UnlockTicket, prepare};

/// How often the household key is looked at while others write `wrappers.db`, which has it read again. `[ASSUMPTION]`:
/// a write of that file is rare, and takes a moment.
pub(super) const LOOKS: usize = 4;

/// From how many wrong passphrases in a row at the host on there is an alert. `[ASSUMPTION]`: as many as a browser takes
/// before it asks for the passkey.
pub(super) const TOLD_FROM: u32 = crate::unlock::PASSPHRASE_TRIES as u32;

/// What the client is told of an unlock that did not open the key.
pub(super) fn told_of(refused: &UnlockRefused) -> ApiError {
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

/// A member as root is told of them.
#[derive(Debug)]
pub(crate) struct Named {
    pub(crate) id: Id,
    pub(crate) name: String,
    /// When their window ends, if they are unlocked.
    pub(crate) unlocked_until: Option<UtcMillis>,
}

/// Why nobody was unlocked at the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotUnlocked {
    /// The member is suspended. Root is told, and a browser is not (D208).
    Suspended,
    /// What a browser would be told too.
    Other(ApiError),
}

impl From<ApiError> for NotUnlocked {
    fn from(error: ApiError) -> Self {
        Self::Other(error)
    }
}

/// The key of a member that their passphrase opened, with the file it was in. The request is in flight while the
/// ticket lives.
type OpenedKey = (Wrappers, OpenedDek, UnlockTicket);

/// Why a passphrase that was typed for something else than an unlock is not taken.
pub(super) enum NotOpened {
    /// It did not open the key of the member, or was not looked at.
    Passphrase(UnlockRefused),
    /// It did, and that key not the one of the household.
    Household(Failed),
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
        self.state_in(by.handle, member).await
    }

    async fn try_unlock(
        &self,
        by: &Admitted,
        passphrase: SecretText,
        length: UnlockWindowLength,
        since: Asked,
    ) -> Result<(), Failed> {
        let opened = self.open_with_a_try(by, passphrase).await?;
        let lasts = || {
            let now = self.now();
            self.state().sessions.look(by.handle, now).is_some()
        };
        self.open_window(opened, length, since, lasts).await
    }

    /// Has every adult told when `refused` was the last of several wrong passphrases in a row for `member` at the host,
    /// whichever command asked for them.
    pub(super) fn told_of_guesses(&self, member: Id, refused: &UnlockRefused) {
        if matches!(refused, UnlockRefused::WrongPassphrase)
            && self.0.unlocks.failures_at_host(member) >= TOLD_FROM
        {
            let alert = AdultsAlert::WrongPassphrasesAtHost { member };
            self.0.alerts.raise(alert);
        }
    }

    /// What there is to say of a key that did not open. Every adult is told of a wrapper that no Core writes.
    pub(super) fn not_opened(&self, refused: UnlockRefused) -> Failed {
        if let Some(alert) = refused.alert() {
            self.0.alerts.raise(alert);
        }
        Failed {
            member: None,
            told: told_of(&refused),
            outcome: outcome::of_unlock::<()>(&Err(refused)),
        }
    }

    /// The same of a passphrase that was typed at the host for `member`, and whose failures it counts with.
    pub(super) fn not_opened_at_host(
        &self,
        member: Id,
        refused: UnlockRefused,
    ) -> (Counted, Failed) {
        let of = match refused {
            UnlockRefused::WrongPassphrase => Counted::WrongAtHost(member),
            _ => Counted::AtHost(member),
        };
        self.told_of_guesses(member, &refused);
        (of, self.not_opened(refused))
    }

    /// Steps 3 to 5, with the key of the member, unless they were locked `since` or whom it is for is gone: `lasts`
    /// says so once the keys are there. Whoever is to learn of it is told.
    async fn open_window(
        &self,
        (wrappers, opened, _in_flight): OpenedKey,
        length: UnlockWindowLength,
        since: Asked,
        lasts: impl FnOnce() -> bool,
    ) -> Result<(), Failed> {
        let member = opened.dek().member();
        let (dek, household_key) = self.receive_household_key(wrappers, opened).await?;
        let household_key = household_key.map(Arc::new);
        if !lasts() {
            return Err(Failed::new(ApiError::SessionEnded));
        }
        let household = self.household();
        let (had_window, was_unlocked) = (
            household.has_window(member),
            household.left(member).is_some(),
        );
        let unlocked = self
            .household()
            .unlock(Arc::new(dek), household_key.clone(), length, since);
        let unlocked = unlocked.await;
        // The window there was may have been over, and ended for this one.
        self.forget_change_of_ended(member);
        let openings = unlocked.map_err(|refused| {
            // One whose time was over ended for the unlock that failed after it.
            if had_window && !self.household().has_window(member) {
                self.window_changed(member);
            }
            match refused {
                StaysLocked::Unavailable => Failed::new(ApiError::StorageUnavailable),
                StaysLocked::LockedMeanwhile => Failed::new(ApiError::LockedMeanwhile),
                // Their sessions are over.
                StaysLocked::Suspended => Failed::suspended(ApiError::SessionEnded),
            }
        })?;
        if let Some(openings) = openings {
            self.open_in_the_background(member, openings);
        }
        // Another end to a window may open files too, and changes nothing in the list.
        if was_unlocked {
            self.account_changed(member);
        } else {
            self.window_changed(member);
        }
        // Another end for a window is an unlock too: the passphrase was typed for it.
        if let Some(household_key) = household_key {
            self.settle_additions_in_the_background(member, since, household_key);
        }
        Ok(())
    }

    /// Whether `passphrase` is that of `member`: it opens their key, and that the confirmed one of the household if they
    /// were admitted to it, so that a `wrappers.db` that was put back answers for no passphrase of before. Neither key is
    /// kept. The passphrase does not change while what it gives is there.
    pub(super) async fn opens_key_of(
        &self,
        member: Id,
        factor: FirstFactor,
        passphrase: SecretText,
    ) -> Result<UnlockTicket, NotOpened> {
        let opened = self.open_dek(member, factor, passphrase).await;
        let (wrappers, opened, in_flight) = opened.map_err(NotOpened::Passphrase)?;
        let received = self.receive_household_key(wrappers, opened).await;
        received.map(|_| in_flight).map_err(NotOpened::Household)
    }

    /// The failure of a passphrase that was typed at the host for `member`, with those it is counted with, which are those
    /// of an unlock there.
    pub(super) fn not_opened_for(&self, member: Id, refused: NotOpened) -> (Counted, Failed) {
        let (of, failed) = match refused {
            NotOpened::Passphrase(refused) => self.not_opened_at_host(member, refused),
            NotOpened::Household(failed) => (Counted::AtHost(member), failed),
        };
        let member = Some(member);
        (of, Failed { member, ..failed })
    }

    /// Steps 1 to 3, up to the key of the member. Whatever asks for the passphrase spends one of the same tries.
    pub(super) async fn open_with_a_try(
        &self,
        by: &Admitted,
        passphrase: SecretText,
    ) -> Result<OpenedKey, Failed> {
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
            let failed = self.not_opened(refused);
            let told = if is_last {
                ApiError::PassphraseTriesUsed
            } else {
                failed.told
            };
            Failed { told, ..failed }
        })
    }

    /// How long a window is that nobody chose the length of, in minutes: the same at the host as in a browser.
    pub(crate) async fn proposed_minutes(&self) -> Result<u16, ApiError> {
        self.proposed_window().await.map(minutes_of)
    }

    /// The members whom root calls `name`. The Core stores no two of one name, and `core.db` does not refuse them.
    pub(crate) async fn members_named(&self, name: &str) -> Result<Vec<Named>, ApiError> {
        let name = normalized(name.trim());
        let known = self.known().await?;
        let rows = known
            .members
            .iter()
            .filter(|row| row.name == name && !known.is_refused(row.id));
        Ok(rows.map(|row| self.named(row)).collect())
    }

    /// The member of `row`, for root.
    pub(super) fn named(&self, row: &MemberRow) -> Named {
        Named {
            id: row.id,
            name: row.name.clone(),
            unlocked_until: self.unlocked_until(row.id),
        }
    }

    /// Unlocks `member`, whose `passphrase` was typed at the terminal of root, or sets another end to their window, and
    /// gives that end.
    pub(crate) async fn unlock_at_host(
        &self,
        member: Id,
        passphrase: SecretText,
        minutes: u16,
    ) -> Result<UtcMillis, NotUnlocked> {
        let since = self.household().asked(member).at_host();
        let length = window_of(minutes)?;
        // It ends the windows of the process before, too.
        let known = self.known().await?;
        let is_member = known.members.iter().any(|row| row.id == member);
        drop(known);
        if !is_member {
            return Err(ApiError::NotFound.into());
        }
        let opened = self.open_dek(member, FirstFactor::at_host(member), passphrase);
        let mut of = Counted::AtHost(member);
        let unlocked = match opened.await {
            // No session can end under it.
            Ok(opened) => self.open_window(opened, length, since, || true).await,
            Err(refused) => {
                let (counted, failed) = self.not_opened_at_host(member, refused);
                of = counted;
                Err(failed)
            }
        };
        if let Err(failed) = unlocked {
            let failed = Failed {
                member: Some(member),
                ..failed
            };
            let is_suspended = failed.is_of_suspended();
            let told = self.failed_among(of, Authentication::UnlockAtHost, failed);
            return Err(if is_suspended {
                NotUnlocked::Suspended
            } else {
                told.into()
            });
        }
        let until = self.unlocked_until(member);
        until.ok_or(NotUnlocked::Other(ApiError::LockedMeanwhile))
    }

    /// When the window of `member` ends on the wall clock, if they are unlocked.
    fn unlocked_until(&self, member: Id) -> Option<UtcMillis> {
        let left = i64::try_from(self.household().left(member)?.as_millis()).ok()?;
        let now = self.0.clocks.read().wall.as_millis();
        UtcMillis::from_millis(now.checked_add(left)?).ok()
    }

    /// Steps 2 and 3: the key of the member.
    pub(super) async fn open_dek(
        &self,
        member: Id,
        factor: FirstFactor,
        passphrase: SecretText,
    ) -> Result<OpenedKey, UnlockRefused> {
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

    /// Whether `member` was added, is enrolled, and was not admitted to the household yet.
    async fn is_not_admitted(&self, member: Id) -> Result<bool, Failed> {
        let core_db = self.core_db().map_err(Failed::new)?;
        let read = core_db.passkeys(move |tables| {
            let is_theirs = |row: &AdditionRow| row.member == member && row.enrolled.is_some();
            let row = tables.additions()?.into_iter().find(is_theirs);
            Ok(row.map(|row| row.refused.is_some()))
        });
        match read.await? {
            None => Ok(false),
            Some(false) => Ok(true),
            // Their keys are still to go, and open nothing.
            Some(true) => Err(Failed::new(ApiError::SessionEnded)),
        }
    }

    /// Steps 3 and 4: the confirmed key of the household, once `core.db` has what it is to remember of it; none for a
    /// member who was not admitted yet.
    pub(super) async fn receive_household_key(
        &self,
        wrappers: Wrappers,
        opened: OpenedDek,
    ) -> Result<(MemberDek, Option<HouseholdKey>), Failed> {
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
            let (household_key, set) = match received {
                Ok(received) => received,
                Err(MemberKeyRefused::HouseholdKeyNotWrapped)
                    if self.is_not_admitted(member).await? =>
                {
                    return Ok((held.1.into_dek(), None));
                }
                Err(refused) => return Err(self.not_received(member, refused)),
            };
            match core_db.settle_wrapper_counter(copy, &set).await {
                Ok(()) => {}
                // Somebody wrote the file since: what was read may be from before that.
                Err(CoreDbError::VerifyAgain) => continue,
                Err(error) => return Err(error.into()),
            }
            let version = household_key.version();
            match self.admit_as_wrapped(member).await? {
                Admission::Stored => {}
                Admission::Waits => return Ok((held.1.into_dek(), None)),
                Admission::Refused => return Err(Failed::new(ApiError::SessionEnded)),
            }
            core_db.raise_confirmed_version(member, version).await?;
            let left = self.left_in(&set);
            let (wrappers, opened) = held;
            // Each write opens the file for itself.
            drop(wrappers);
            let household_key = if left.is_empty() {
                household_key
            } else {
                let kept = self.remove_left(household_key, left).await;
                kept.ok_or_else(unavailable)?
            };
            return Ok((opened.into_dek(), Some(household_key)));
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
            MemberKeyRefused::NoHouseholdAccess | MemberKeyRefused::HouseholdKeyNotWrapped => {
                Some(AdultsAlert::WrappersRefused)
            }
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
                access.forget_change_of_ended(member);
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

    /// A change of their passphrase that waits to be confirmed holds keys of `member`: it goes if the window it was asked in
    /// ended by itself (D207).
    fn forget_change_of_ended(&self, member: Id) {
        let is_as_asked = |since| self.household().is_as_asked(member, since);
        self.state().changing.forget_unless(member, is_as_asked);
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

    /// The window of `member` began or ended.
    pub(super) fn window_changed(&self, member: Id) {
        self.account_changed(member);
        self.member_list_changed();
    }

    /// What the pages of `member` say of them is not what it was, which the member list does not say: they ask again who
    /// they are.
    pub(super) fn account_changed(&self, member: Id) {
        let own: Readers = Arc::new(move |reader| reader == member);
        self.announce(member, &own);
    }
}
