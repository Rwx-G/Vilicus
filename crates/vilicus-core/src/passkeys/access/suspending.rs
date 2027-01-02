//! A member is suspended, by a command of root at the host (FR-107, D77, D101, D208; Story 9.10).
//!
//! # By whose word
//!
//! Root alone suspends nobody: the passphrase of another adult comes with the command, or that of the member for their own
//! account. It opens the key of whoever it is of, which opens the one of the household, as in an unlock (`unlocking`), and
//! the two are dropped at once: a wrapper that somebody put into `wrappers.db` opens with a passphrase of their own, and
//! not with the household's key.
//!
//! # All at once
//!
//! One job of the one writer of `core.db` stores the suspension with its alert and its entry, and removes the devices. It
//! ends the sessions, what was begun in them, the capability tokens that act for the member, and the unlock window before it gives the writer back, so whatever is under
//! way is on one side of it:
//!
//! - what was stored before it is ended by it: a session, a window, a device;
//! - what is stored after it is refused where it is stored, by [`CoreTables::is_suspended`]: a login, a step-up and the
//!   proof of a session (`verified`), a passkey, a device, an unlock window, the acknowledgement of a clock jump
//!   ([`Part::of`](crate::suspension::Part::of));
//! - a session or a window that was stored before it and is not in memory yet finds that sessions were ended, or that its
//!   member was locked, since it began.
//!
//! When the commit fails after that, the member is signed out and locked, and not suspended. That is the safe side, and the
//! operator is told that it was not done.
//!
//! # What stays
//!
//! The passkeys, the wrappers, the data and the household key (D77). A suspended member is told of what the adults are
//! told, and counts for nothing else that adults do ([`queue::active_adults`]).

use vilicus_crypto::SecretText;
use vilicus_proto::admin::{HostMember, MemberToSuspend};

use super::*;
use crate::deadlines::end_addition;
use crate::unlock::{FirstFactor, UnlockRefused};

/// Why nobody was suspended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CannotSuspend {
    /// It could not be done, and the log says why.
    Unavailable,
    /// The one is no member, or the other no adult.
    NoSuchMember,
    /// One of the two is suspended.
    Suspended,
    /// No adult would be left who could lift it, and the operator does not know it.
    LastAdult,
    /// The passphrase is not that of the member it is to be of.
    Passphrase,
    /// It was not looked at: a wrong one was typed just before.
    TooSoon,
    /// Too much is under way.
    Busy,
    /// The keys of that member are not what the Core wrote.
    Keys,
}

impl From<ApiError> for CannotSuspend {
    fn from(_: ApiError) -> Self {
        Self::Unavailable
    }
}

impl From<CoreDbError> for CannotSuspend {
    fn from(error: CoreDbError) -> Self {
        match error {
            CoreDbError::Busy => Self::Busy,
            _ => Self::Unavailable,
        }
    }
}

impl From<&UnlockRefused> for CannotSuspend {
    fn from(refused: &UnlockRefused) -> Self {
        match refused {
            UnlockRefused::InFlight | UnlockRefused::Busy => Self::Busy,
            UnlockRefused::Backoff => Self::TooSoon,
            UnlockRefused::WrongPassphrase
            | UnlockRefused::PassphraseTooLong
            | UnlockRefused::PassphraseCombiningRun
            | UnlockRefused::PassphraseCharacter => Self::Passphrase,
            UnlockRefused::NotAPassphraseWrapper
            | UnlockRefused::Cost(_)
            | UnlockRefused::NoPassphraseWrapper => Self::Keys,
            UnlockRefused::Keys(error) if error.shows_tampering() => Self::Keys,
            UnlockRefused::NoFirstFactor
            | UnlockRefused::FirstFactorOfAnotherMember
            | UnlockRefused::Crypto(_)
            | UnlockRefused::Keys(_) => Self::Unavailable,
        }
    }
}

/// Whether `asked` may be done as `tables` are now, apart from the passphrase.
fn may_be_done(
    tables: &CoreTables<'_>,
    asked: MemberToSuspend,
) -> Result<Result<(), CannotSuspend>, vilicus_storage::Error> {
    let MemberToSuspend {
        member,
        by,
        leaves_nobody,
    } = asked;
    if !tables.members()?.iter().any(|row| row.id == member) {
        return Ok(Err(CannotSuspend::NoSuchMember));
    }
    if tables.is_suspended(member)? || tables.is_suspended(by)? {
        return Ok(Err(CannotSuspend::Suspended));
    }
    let adults = queue::active_adults(tables)?;
    if by != member && !adults.contains(&by) {
        return Ok(Err(CannotSuspend::NoSuchMember));
    }
    let is_anybody_left = adults.iter().any(|adult| *adult != member);
    Ok(if is_anybody_left || leaves_nobody {
        Ok(())
    } else {
        Err(CannotSuspend::LastAdult)
    })
}

impl Access {
    /// Who is a member, for root.
    pub(crate) async fn members_at_host(&self) -> Result<Vec<HostMember>, CoreDbError> {
        let core_db = self.0.core_db.get().ok_or(CoreDbError::Closed)?;
        core_db
            .passkeys(|tables| {
                let (suspended, adults) =
                    (tables.suspended_members()?, queue::active_adults(tables)?);
                let additions = tables.additions()?;
                let is_refused = |member: Id| {
                    let mut additions = additions.iter();
                    additions.any(|row| row.member == member && row.refused.is_some())
                };
                let members = tables.members()?.into_iter();
                let members = members
                    .filter(|row| !is_refused(row.id))
                    .map(|row| HostMember {
                        is_suspended: suspended.contains(&row.id),
                        is_adult: adults.contains(&row.id),
                        id: row.id,
                        name: row.name,
                    });
                Ok(members.collect())
            })
            .await
    }

    /// Suspends a member by the word of whoever `passphrase` is of (the module documentation), with the entry `owed`. It
    /// returns once their files are closed. Whoever calls it has it run to its end.
    pub(crate) async fn suspend_member(
        &self,
        asked: MemberToSuspend,
        passphrase: SecretText,
        owed: OwedEntry,
    ) -> Result<(), CannotSuspend> {
        let core_db = self.core_db()?;
        // No derivation, and no wrong passphrase, for what is refused in any case.
        core_db
            .passkeys(move |tables| may_be_done(tables, asked))
            .await??;
        self.is_of(asked.by, passphrase).await?;
        self.store_suspension(asked, owed).await
    }

    /// What follows the passphrase.
    pub(super) async fn store_suspension(
        &self,
        asked: MemberToSuspend,
        owed: OwedEntry,
    ) -> Result<(), CannotSuspend> {
        let core_db = self.core_db()?;
        let mut known = self.known().await?;
        let access = self.clone();
        let locked = Arc::new(Mutex::new(None));
        let lock = Arc::clone(&locked);
        let stored = core_db.transaction(move |tables, at| {
            // Two adults may each suspend the other at once: the one who comes second is no adult any more.
            if let Err(refused) = may_be_done(tables, asked)? {
                return Ok(Err(refused));
            }
            let member = asked.member;
            let count = |of: usize| u32::try_from(of).unwrap_or(u32::MAX);
            let (passkeys, devices) = (tables.passkeys()?, tables.devices()?);
            let alert = AdultsAlert::MemberSuspended {
                member,
                by: asked.by,
                passkeys: count(passkeys.iter().filter(|row| row.member == member).count()),
                devices: count(devices.iter().filter(|row| row.member == member).count()),
                at,
            };
            tables.suspend_member(member, at)?;
            // Nobody is admitted by the time that passed: the delay begins anew for whoever waits, by the one who takes
            // the addition over or by the lift.
            for row in tables.additions()? {
                if row.member == member || row.added_by == member {
                    end_addition(tables, row.member)?;
                }
            }
            queue::raise(tables, &alert.into(), 1, at)?;
            keep_entry(tables, &owed)?;
            let known = Known::read(tables)?;
            // Last, when nothing but the commit can fail. No job comes between this and the commit.
            access.end_sessions_of(member);
            *lock.lock().unwrap_or_else(PoisonError::into_inner) =
                access.household().begin_to_lock(member);
            Ok(Ok(known))
        });
        let stored = stored.await;
        // Whatever became of the commit: who was locked has the end of their window stored.
        let closing = locked.lock().unwrap_or_else(PoisonError::into_inner).take();
        let suspended = stored.map_err(CannotSuspend::from).and_then(|done| {
            *known = done?;
            // The end of the sessions revoked those there were. This one is for the time after.
            self.tokens().suspend(asked.member);
            Ok(())
        });
        let has_additions = !known.additions.is_empty();
        drop(known);
        if suspended.is_ok() && has_additions {
            self.additions_changed();
        } else if suspended.is_ok() || closing.is_some() {
            self.member_list_changed();
        }
        if let Some(closing) = closing {
            let how = Authentication::WindowEnded;
            self.household().finish_locking(closing, how).await;
        }
        suspended
    }

    /// That `passphrase` is of the member `by`, and opens the household with their key.
    async fn is_of(&self, by: Id, passphrase: SecretText) -> Result<(), CannotSuspend> {
        let factor = FirstFactor::at_host(by);
        let opened = self.open_dek(by, factor, passphrase).await;
        let (wrappers, opened, _in_flight) = opened.map_err(|refused| {
            if let Some(alert) = refused.alert() {
                self.0.alerts.raise(alert);
            }
            self.told_of_guesses(by, &refused);
            CannotSuspend::from(&refused)
        })?;
        let received = self.receive_household_key(wrappers, opened).await;
        let (_, household_key) = received.map_err(|failed| match failed.told {
            ApiError::KeysRefused => CannotSuspend::Keys,
            ApiError::Busy => CannotSuspend::Busy,
            _ => CannotSuspend::Unavailable,
        })?;
        // The passphrase of somebody without the key of the household suspends nobody.
        household_key.map(drop).ok_or(CannotSuspend::NoSuchMember)
    }
}
