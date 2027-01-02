//! Another adult, added at the host on the word of one there is (PRD FR-3, FR-8; AD-36, D74, D204; Story 9.5).
//!
//! # The command
//!
//! Root says who adds whom, and the adult who adds types their passphrase at the host ([`Access::add_adult`]). It opens
//! their key, and with it the key of the household, for the time of the command alone: nothing is unlocked by it. What
//! the enrollment needs of that key is prepared then ([`add_member`]) and held in memory. The token that comes of it is
//! the one of [`super::from_host`], brought to the same page by the same route. Root alone gets no token.
//!
//! # The token
//!
//! It is more than a word to the Core: the key that authenticates the public keys of the new member is derived from it
//! (AD-36). It is held against what was prepared as the page brings it, before a passkey or a passphrase is asked for
//! ([`HeldEnrollment::check_token`]), and once more as the keys are written.
//!
//! # How long it lasts
//!
//! [`ONE_TIME_TOKEN_LIFETIME`] from the command to the write of the keys, on the monotonic clock. It is over before that
//! when the adult who began it is locked, or their window ends, since the key of the household is not to be of use beyond
//! that; when somebody ends it; when nobody can go on with it; and when the Core ends, since it is in memory. What is
//! left then enrolls nobody. The row in `wrappers.db` goes at once if what was held is still there to seal the file, and
//! at the next unlock of an adult otherwise. `core.db` forgets the addition, and says so to the adults, as soon as it is
//! read without somebody who holds it ([`forget_left`]): nobody has to remember that it was begun.
//!
//! # After the enrollment
//!
//! The new member has their own partition, and no key of the household. `core.db` has since when they wait
//! ([`AdditionRow::waits_since`]), and whether root said that they are the person who was named
//! ([`Access::added_member_is_checked`]). [`super::admitting`] counts the delay from the one and admits
//! nobody without the other. Until then they count for nothing that an adult does ([`queue::active_adults`]).
//! Before root said so, nobody signs in as them but during the check, and the session of their enrollment is a short one
//! ([`super::unchecked`]).
//!
//! # A suspension in between
//!
//! Somebody may be suspended who was added and is not admitted, which is how the household keeps out whoever used the token
//! of another person. Their addition stays: it says that they have no key of the household, without which the end of the
//! suspension would make an adult of them. They hold up nobody else meanwhile, so there may be two whom nobody checked once
//! it ends, and each is checked by their id. What root said of them before, and the time they waited, count no more
//! ([`CoreTables::suspend_member`]).

use vilicus_crypto::{EnrollmentToken, HouseholdKey, MemberDek, SecretText};
use vilicus_proto::admin::{AdminToken, Adult, AdultsWhoAdd, HostEnrollment};
use vilicus_proto::client::{NewMember, SetupCode, normalized};
use vilicus_proto::one_time_token::OneTimeToken;
use vilicus_storage::{AdditionRow, EnrollmentIntentRow, WrapperChange};
use vilicus_types::ONE_TIME_TOKEN_LIFETIME;

use super::enrolling::{checked_name, told_of_unstorable};
use super::*;
use crate::audit::outcome;
use crate::core_db::IntendedWrapperWrite;
use crate::household::Asked;
use crate::keys::{Verified, Wrappers};
use crate::member_keys::{
    HeldEnrollment, MemberKeyRefused, add_member, cancel_held_enrollment, enroll,
    remove_unused_enrollment,
};
use crate::unlock::{FirstFactor, UnlockRefused};

/// The command that adds an adult, as the Core's log names it.
pub const ADD_COMMAND: &str = "vilicus member add";

/// How often a write of `wrappers.db` is begun while others write it. `[ASSUMPTION]`: a write of that file is rare.
const WRITES: usize = 4;

/// Why no adult is added, or refused at the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CannotAdd {
    /// It could not be done, and the log says why.
    Unavailable,
    /// Too much is under way.
    Busy,
    /// There is no member who could add one.
    NoMember,
    /// Nobody said yet that the first member is the person who was named.
    FirstUnchecked,
    /// Nobody said that yet of the one who was added last.
    AddedUnchecked,
    /// One is being added.
    UnderWay,
    /// Nobody is being added.
    NotUnderWay,
    /// Whoever is to be refused does not wait: they were admitted, or refused before.
    NotWaiting,
    /// Whoever is to add them is no member.
    NotAMember,
    /// They have no key of the household yet.
    NotAdmitted,
    /// They are suspended, or the one who was added is, or there is nobody else.
    Suspended,
    /// No member can have that name.
    Name,
    /// Another member has it.
    NameTaken,
    /// It is not the passphrase of who is to add them.
    Passphrase,
    /// It was not looked at: the last wrong one was too short a time ago, or another one is looked at.
    TooSoon,
    /// The keys of the household are not what they were. Every adult is told.
    KeysRefused,
    /// Who was to add them was locked meanwhile.
    Locked,
    /// No token could be made.
    NoToken,
}

impl From<ApiError> for CannotAdd {
    fn from(_: ApiError) -> Self {
        Self::Unavailable
    }
}

impl From<&UnlockRefused> for CannotAdd {
    fn from(refused: &UnlockRefused) -> Self {
        match unlocking::told_of(refused) {
            ApiError::PassphraseRefused => Self::Passphrase,
            ApiError::UnlockInFlight | ApiError::UnlockTooSoon => Self::TooSoon,
            ApiError::Busy => Self::Busy,
            ApiError::KeysRefused => Self::KeysRefused,
            _ => Self::Unavailable,
        }
    }
}

/// How far an addition is.
enum Stage {
    /// `wrappers.db` is about to have its row.
    Preparing,
    /// The token was given.
    Open(Box<HeldEnrollment>),
    /// The keys of the new member are being written.
    Writing,
}

/// The adult who is being added.
struct Addition {
    member: Id,
    by: Id,
    /// How `by` stood as they asked for it.
    asked: Asked,
    /// When it was prepared, on the monotonic clock.
    begun: Duration,
    /// What the browser brought.
    token: Option<EnrollmentToken>,
    stage: Stage,
}

/// Who is being added: one at a time.
#[derive(Default)]
pub(super) struct Adding {
    now: Option<Addition>,
    /// Those that are over, of which something is stored still.
    ended: Vec<Addition>,
}

impl Adding {
    /// Who it is.
    pub(super) fn member(&self) -> Option<Id> {
        self.now.as_ref().map(|one| one.member)
    }

    pub(super) fn is_of(&self, member: Id) -> bool {
        self.member() == Some(member)
    }

    fn of(&mut self, member: Id) -> Option<&mut Addition> {
        self.now.as_mut().filter(|one| one.member == member)
    }

    /// How long the enrollment of `member` may take still, if they are added.
    pub(super) fn left(&self, member: Id, now: Duration) -> Option<Duration> {
        let one = self.now.as_ref().filter(|one| one.member == member)?;
        Some(ONE_TIME_TOKEN_LIFETIME.saturating_sub(now.saturating_sub(one.begun)))
    }
}

/// `left` as a page is told it. What is left of a second is not promised.
pub(super) fn seconds(left: Duration) -> u16 {
    u16::try_from(left.as_secs()).unwrap_or(u16::MAX)
}

/// Whether one of `members` has that `name` already, for somebody who types it at a terminal: in whatever form its letters
/// come, and without regard to case. The others could not tell the two apart, and a command that takes a name would find
/// neither.
pub(super) fn is_taken(members: &[MemberRow], name: &str) -> bool {
    let typed = |name: &str| normalized(&name.to_lowercase());
    let name = typed(name);
    members.iter().any(|row| typed(&row.name) == name)
}

/// The adults who may add another one, as far as `known` says, but for an addition that nobody checked yet.
fn adults_in(known: &Known) -> Result<Vec<&MemberRow>, CannotAdd> {
    if known.is_unsettled {
        return Err(CannotAdd::Unavailable);
    }
    if known.members.is_empty() {
        return Err(CannotAdd::NoMember);
    }
    let own = known.administrator.as_ref();
    if own.is_some_and(|own| own.unchecked_member.is_some()) {
        return Err(CannotAdd::FirstUnchecked);
    }
    let may = |row: &&MemberRow| !known.is_waiting(row.id) && !known.suspended.contains(&row.id);
    let adults: Vec<_> = known.members.iter().filter(may).collect();
    if adults.is_empty() {
        return Err(CannotAdd::Suspended);
    }
    Ok(adults)
}

fn adult(row: &MemberRow) -> Adult {
    Adult {
        id: row.id,
        name: row.name.clone(),
    }
}

/// Whether the one of `row` is a member of whom root did not say yet that they are the person who was named.
pub(super) fn is_unchecked(row: &AdditionRow) -> bool {
    row.enrolled.is_some() && !row.is_checked && row.refused.is_none()
}

/// Forgets the additions that nobody can go on with, which are all but that of `held`, and tells the adults of each.
pub(super) fn forget_left(
    tables: &CoreTables<'_>,
    held: Option<Id>,
    at: UtcMillis,
) -> Result<(), vilicus_storage::Error> {
    // One whose keys may be written is settled first.
    let intended = tables.enrollment_intent()?.map(|row| row.member().id);
    for row in tables.additions()? {
        let member = Some(row.member);
        if row.enrolled.is_some() || member == held || member == intended {
            continue;
        }
        tables.remove_addition(row.member)?;
        let ended = AdultsAlert::AdditionEnded {
            member: row.member,
            by: row.added_by,
        };
        queue::raise(tables, &ended.into(), 1, at)?;
    }
    Ok(())
}

impl Known {
    /// Whether `member` was added, and has no key of the household yet.
    pub(super) fn is_waiting(&self, member: Id) -> bool {
        self.additions.iter().any(|row| row.member == member)
    }

    /// Whether an adult refused `member`, whose keys are still to go: they are no member for anybody any more.
    pub(super) fn is_refused(&self, member: Id) -> bool {
        let mut additions = self.additions.iter();
        additions.any(|row| row.member == member && row.refused.is_some())
    }

    /// Those who were added and whom nobody checked yet, in the order they were. Who is suspended holds nobody up.
    fn unchecked(&self) -> Vec<Adult> {
        let is_due =
            |row: &&AdditionRow| is_unchecked(row) && !self.suspended.contains(&row.member);
        let due = self.additions.iter().filter(is_due);
        let row_of = |one: &AdditionRow| self.members.iter().find(|row| row.id == one.member);
        due.filter_map(row_of).map(adult).collect()
    }
}

impl State {
    /// Takes away what is held of the addition, and all that was begun with its token.
    fn end_addition(&mut self) -> Option<Addition> {
        let one = self.adding.now.take()?;
        self.from_host.end();
        self.enrolling.end_of(one.member);
        self.sessions
            .end_all(|session| session.is_enrolling && session.member == one.member);
        Some(one)
    }
}

/// Why `wrappers.db` was not written.
pub(super) enum NotWritten {
    /// The step was refused.
    Refused(MemberKeyRefused),
    /// `core.db` says that it is not to be done any more.
    NotDue,
    /// It was not begun, or nobody can say.
    Unavailable,
}

impl From<CoreDbError> for NotWritten {
    fn from(error: CoreDbError) -> Self {
        log::line(format_args!("wrappers.db is not written: core.db: {error}"));
        Self::Unavailable
    }
}

/// How a write of keys ended, and the hold on `wrappers.db` that nobody writes beside.
pub(super) type WriteEnded = (Result<(), MemberKeyRefused>, IntendedWrapperWrite);

/// Runs `work` on `wrappers.db` in `data`, and says besides whether the file is at `counter` still when it failed.
fn write_in<T>(
    data: &std::path::Path,
    counter: u64,
    work: impl FnOnce(&mut Wrappers) -> Result<T, MemberKeyRefused>,
) -> Result<T, (MemberKeyRefused, bool)> {
    let is_as_before = || {
        let found = Wrappers::open(data).and_then(|wrappers| wrappers.counter());
        found.is_ok_and(|found| found == counter)
    };
    let mut wrappers =
        Wrappers::open(data).map_err(|error| (MemberKeyRefused::Keys(error), true))?;
    let done = work(&mut wrappers);
    if let Err(error) = wrappers.close() {
        // What was written is in the log beside it, and is taken in at the next opening.
        log::line(format_args!("wrappers.db: {error}"));
    }
    done.map_err(|refused| (refused, is_as_before()))
}

impl Access {
    /// Who may add an adult, how far the one is who is being added, and whom nobody checked yet.
    pub(crate) async fn may_add_adult(&self) -> Result<AdultsWhoAdd, CannotAdd> {
        self.look_at_addition();
        let known = self.settled_again().await?;
        let adults = adults_in(&known)?.into_iter().map(adult).collect();
        let unchecked = known.unchecked();
        drop(known);
        // Read first: what comes after it takes the lock of the state again.
        let is_under_way = self.state().adding.now.is_some();
        let stands = if is_under_way {
            self.host_enrollment()
        } else {
            HostEnrollment::Nothing
        };
        Ok(AdultsWhoAdd {
            adults,
            stands,
            unchecked,
        })
    }

    /// Has the adult `by`, whose passphrase was typed at the host, add `new`, and gives who that is and the token of the
    /// enrollment. `owed` is the entry of a token that is made.
    pub(crate) async fn add_adult(
        &self,
        by: Id,
        new: NewMember,
        passphrase: SecretText,
        owed: OwedEntry,
    ) -> Result<(Id, AdminToken), CannotAdd> {
        // Before anything is waited for: a lock from now on ends it.
        let asked = self.household().asked(by);
        let _alone = self.0.step.lock().await;
        self.look_at_addition();
        self.forget_ended_additions().await;
        let name = {
            let known = self.settled_again().await?;
            let adults = adults_in(&known)?;
            if !known.unchecked().is_empty() {
                return Err(CannotAdd::AddedUnchecked);
            }
            if known.suspended.contains(&by) {
                return Err(CannotAdd::Suspended);
            }
            if known.is_waiting(by) {
                return Err(CannotAdd::NotAdmitted);
            }
            if !adults.iter().any(|row| row.id == by) {
                return Err(CannotAdd::NotAMember);
            }
            let name = checked_name(&new.name).map_err(|_| CannotAdd::Name)?;
            if is_taken(&known.members, &name) {
                return Err(CannotAdd::NameTaken);
            }
            name
        };
        if self.state().adding.now.is_some() {
            return Err(CannotAdd::UnderWay);
        }
        let how = Authentication::AuthorizedAddition;
        let household_key = self.authorized(by, passphrase, how).await?;
        let at = self.0.clocks.read();
        let member = new_id(at.wall).map_err(|_| CannotAdd::NoToken)?;
        // Known here before it is stored anywhere: what nobody holds is taken away wherever it is found. And not while
        // what is known is being read, which asks who is held first and forgets the others after it.
        let known = self.0.known.lock().await;
        self.state().adding.now = Some(Addition {
            member,
            by,
            asked,
            begun: at.monotonic,
            token: None,
            stage: Stage::Preparing,
        });
        drop(known);
        let prepared = self
            .prepare(member, (by, asked), at.wall, household_key, owed)
            .await;
        let (held, token) = match prepared {
            Ok(prepared) => prepared,
            Err(why) => {
                self.state().adding.now = None;
                return Err(why);
            }
        };
        let new = NewMember { name, ..new };
        let mut state = self.state();
        state.sessions.end_all(|session| session.is_enrolling);
        state.enrolling = Enrolling::default();
        // From the same moment, so that the token is over with what was prepared for it.
        state
            .from_host
            .wait_for(token.clone(), (member, new), at.monotonic, at.wall);
        if let Some(one) = state.adding.of(member) {
            one.stage = Stage::Open(Box::new(held));
        }
        let left = state.adding.left(member, self.now());
        let given = AdminToken {
            token,
            seconds_left: left.unwrap_or_default().as_secs(),
        };
        Ok((member, given))
    }

    /// The key of the household, by the passphrase of `by`, for `how`. The audit log has whose it was to be.
    pub(super) async fn authorized(
        &self,
        by: Id,
        passphrase: SecretText,
        how: Authentication,
    ) -> Result<HouseholdKey, CannotAdd> {
        let failed = |why: CannotAdd, told: ApiError, outcome: AuditOutcome| {
            let failed = Failed {
                member: Some(by),
                told,
                outcome,
            };
            self.failed(how, failed);
            why
        };
        let opened = self.open_dek(by, FirstFactor::at_host(by), passphrase);
        let (wrappers, opened, _in_flight) = opened.await.map_err(|refused| {
            if let Some(alert) = refused.alert() {
                self.0.alerts.raise(alert);
            }
            let why = CannotAdd::from(&refused);
            let told = unlocking::told_of(&refused);
            failed(why, told, outcome::of_unlock::<()>(&Err(refused)))
        })?;
        let received = self.receive_household_key(wrappers, opened).await;
        let (_, household_key) = received.map_err(|refused| {
            let why = match refused.told {
                ApiError::KeysRefused => CannotAdd::KeysRefused,
                ApiError::Busy => CannotAdd::Busy,
                _ => CannotAdd::Unavailable,
            };
            failed(why, refused.told, refused.outcome)
        })?;
        let household_key = household_key.ok_or(CannotAdd::NotAdmitted)?;
        let trail = &self.0.trail;
        trail.authenticated(Some(by), how, AuditOutcome::Done).await;
        Ok(household_key)
    }

    /// Stores that `member` is being added, in both files, with the entry `owed`. What fails leaves nothing.
    async fn prepare(
        &self,
        member: Id,
        (by, asked): (Id, Asked),
        at: UtcMillis,
        household_key: HouseholdKey,
        owed: OwedEntry,
    ) -> Result<(HeldEnrollment, OneTimeToken), CannotAdd> {
        let unavailable = |_| CannotAdd::Unavailable;
        let core_db = self.core_db()?;
        let stored = core_db.passkeys(move |tables| tables.insert_addition(member, by, at));
        stored.await.map_err(unavailable)?;
        // The key of the household goes as this has run.
        let added = self.write_wrappers(move |wrappers, copy| {
            let mut held = HeldEnrollment::default();
            let added = add_member(wrappers, &mut held, &household_key, copy, member, at)?;
            Ok((held, added.token))
        });
        let (mut held, why) = match added.await {
            Ok((held, token)) => {
                let shown = token.show(|bytes| OneTimeToken::from_bytes(*bytes));
                if !self.household().is_as_asked(by, asked) {
                    (held, CannotAdd::Locked)
                } else if let Ok(token) = shown {
                    // Its entry first: the token is in memory alone, and a crash after it leaves none.
                    match core_db.owe(owed).await {
                        Ok(()) => return Ok((held, token)),
                        Err(_) => (held, CannotAdd::Unavailable),
                    }
                } else {
                    (held, CannotAdd::NoToken)
                }
            }
            Err(not_written) => {
                self.log_not_written(member, &not_written);
                (HeldEnrollment::default(), CannotAdd::Unavailable)
            }
        };
        self.cancel_held(&mut held).await;
        let forgotten = core_db.passkeys(move |tables| tables.remove_addition(member));
        if forgotten.await.is_err() {
            // It is found, and told, as what is known is read again.
            *self.0.known.lock().await = None;
        }
        Err(why)
    }

    pub(super) fn log_not_written(&self, member: Id, why: &NotWritten) {
        let NotWritten::Refused(refused) = why else {
            return;
        };
        log::line(format_args!(
            "member {member} was added, and wrappers.db is not written: {refused}"
        ));
        if let Some(alert) = refused.alert() {
            self.0.alerts.raise(alert.clone());
        }
    }

    /// Runs `work`, one write of `wrappers.db`, which is given the counter that `core.db` has of it, with its intent in
    /// `core.db`.
    async fn write_wrappers<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Wrappers, Option<u64>) -> Result<T, MemberKeyRefused> + Send + 'static,
    ) -> Result<T, NotWritten> {
        self.write_wrappers_if(|_: &CoreTables<'_>| Ok(true), work)
            .await
    }

    /// The same, if `is_due` says so of `core.db` in the transaction that has the intent.
    pub(super) async fn write_wrappers_if<T: Send + 'static>(
        &self,
        is_due: impl FnOnce(&CoreTables<'_>) -> Result<bool, vilicus_storage::Error>
        + Clone
        + Send
        + 'static,
        work: impl FnOnce(&mut Wrappers, Option<u64>) -> Result<T, MemberKeyRefused> + Send + 'static,
    ) -> Result<T, NotWritten> {
        let unavailable = |_| NotWritten::Unavailable;
        let core_db = self.core_db().map_err(unavailable)?;
        let data = self.household().data().ok_or(NotWritten::Unavailable)?;
        let data = data.to_owned();
        let mut begun = None;
        for _ in 0..WRITES {
            let copy = core_db.wrapper_counter().await?;
            let counter = copy.counter().ok_or(NotWritten::Unavailable)?;
            let is_due = is_due.clone();
            let also = move |tables: &CoreTables<'_>| Ok(is_due(tables)?.then_some(()).ok_or(()));
            match core_db.intend_wrapper_write_with(counter, also).await {
                Ok(Err(())) => return Err(NotWritten::NotDue),
                Ok(Ok(intended)) => {
                    begun = Some((counter, intended));
                    break;
                }
                // Somebody wrote it since.
                Err(CoreDbError::WrapperCounter) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let (counter, mut intended) = begun.ok_or(NotWritten::Unavailable)?;
        let done = self
            .0
            .pool
            .run(move || write_in(&data, counter, |wrappers| work(wrappers, Some(counter))));
        match done.await.map_err(|_| NotWritten::Unavailable)? {
            Ok(done) => {
                core_db.confirm_wrapper_write(&mut intended).await?;
                Ok(done)
            }
            Err((refused, is_as_before)) => {
                // Otherwise it stays intended, and the next unlock of an adult settles it.
                if is_as_before {
                    core_db.withdraw_wrapper_write(&mut intended).await?;
                }
                Err(NotWritten::Refused(refused))
            }
        }
    }

    /// Takes the row of what `held` holds out of `wrappers.db`, if it holds something. Otherwise the next unlock of an
    /// adult does.
    async fn cancel_held(&self, held: &mut HeldEnrollment) {
        let Some(member) = held.member() else {
            return;
        };
        let mut held = std::mem::take(held);
        let cancelled = self.write_wrappers(move |wrappers, copy| {
            cancel_held_enrollment(wrappers, &mut held, copy)
        });
        if let Err(why) = cancelled.await {
            self.log_not_written(member, &why);
        }
    }

    /// Who of `set`, as `wrappers.db` was read, waits for an enrollment that nobody holds. To be asked after that reading:
    /// whoever has a row in it was held before it was written. They may have enrolled since, which
    /// [`remove_left`](Self::remove_left) looks at.
    pub(super) fn left_in(&self, set: &Verified) -> Vec<Id> {
        let held = self.state().adding.member();
        let is_left = |member: &Id| Some(*member) != held;
        set.awaiting_enrollment().filter(is_left).collect()
    }

    /// Takes the rows of `left` out of `wrappers.db`, additions that nobody holds any more, under the key of an adult who
    /// was just let in, and gives the key back. Who enrolled meanwhile keeps all they have. What fails is left to the next
    /// one.
    pub(super) async fn remove_left(
        &self,
        household_key: HouseholdKey,
        left: Vec<Id>,
    ) -> Option<HouseholdKey> {
        let household_key = Arc::new(household_key);
        for member in left {
            let own = Arc::clone(&household_key);
            let removed = self.write_wrappers(move |wrappers, copy| {
                remove_unused_enrollment(wrappers, &own, copy, member)
            });
            match removed.await {
                Ok(_) | Err(NotWritten::Refused(MemberKeyRefused::NotAwaited)) => {}
                Err(why) => self.log_not_written(member, &why),
            }
        }
        Arc::into_inner(household_key)
    }

    /// Ends the addition that is over (the module documentation). What it leaves is taken away by
    /// [`forget_ended_additions`](Self::forget_ended_additions).
    pub(super) fn look_at_addition(&self) {
        let now = self.now();
        let mut state = self.state();
        state.forget_ended(now);
        let Some(one) = &state.adding.now else {
            return;
        };
        // Whoever prepares it, or writes its keys, sees to it.
        if !matches!(one.stage, Stage::Open(_)) {
            return;
        }
        let member = one.member;
        let is_locked = !self.household().is_as_asked(one.by, one.asked);
        let has_time = state
            .adding
            .left(member, now)
            .is_some_and(|left| !left.is_zero());
        let goes_on = state.from_host.is_for(member, now) || state.enrolling.is_of(member);
        if !is_locked && has_time && goes_on {
            return;
        }
        if let Some(mut one) = state.end_addition() {
            if is_locked {
                // Nothing that came of the key of the household outlasts the lock.
                one.stage = Stage::Open(Box::default());
            }
            state.adding.ended.push(one);
        }
    }

    /// Whether [`forget_ended_additions`](Self::forget_ended_additions) has something to do.
    pub(super) fn has_ended_additions(&self) -> bool {
        !self.state().adding.ended.is_empty()
    }

    /// Takes away what the additions that are over left, and has the adults told. The caller holds the lock of the steps.
    pub(super) async fn forget_ended_additions(&self) {
        let ended = std::mem::take(&mut self.state().adding.ended);
        if ended.is_empty() {
            return;
        }
        for one in ended {
            if let Stage::Open(mut held) = one.stage {
                self.cancel_held(&mut held).await;
            }
        }
        *self.0.known.lock().await = None;
        if self.known().await.is_err() {
            log::line(format_args!(
                "an addition is over, and core.db could not be read: it is told as soon as it is"
            ));
        }
    }

    /// Ends the addition that is under way, as root says, with the entry `owed`. Nobody is told: whoever ended it knows.
    pub(crate) async fn cancel_addition(&self, owed: OwedEntry) -> Result<(), CannotAdd> {
        let _alone = self.0.step.lock().await;
        self.look_at_addition();
        let ended = self.state().end_addition();
        let one = ended.ok_or(CannotAdd::NotUnderWay)?;
        let member = one.member;
        let forgotten = self.core_db()?.passkeys(move |tables| {
            tables.remove_addition(member)?;
            keep_entry(tables, &owed)
        });
        let forgotten = forgotten.await;
        if let Stage::Open(mut held) = one.stage {
            self.cancel_held(&mut held).await;
        }
        *self.0.known.lock().await = None;
        forgotten.map_err(|_| CannotAdd::Unavailable)
    }

    /// Whose passphrase the addition that is under way was begun with.
    pub(crate) fn adder_under_way(&self) -> Option<Id> {
        self.state().adding.now.as_ref().map(|one| one.by)
    }

    /// Whose passphrase had `member` added, who is enrolled.
    pub(crate) async fn adder_of(&self, member: Id) -> Option<Id> {
        let known = self.known().await.ok()?;
        let is_theirs = |row: &&AdditionRow| row.member == member && row.enrolled.is_some();
        known
            .additions
            .iter()
            .find(is_theirs)
            .map(|row| row.added_by)
    }

    /// Holds the token `code`, which the browser brought, against what was prepared for `member`, and keeps it for the
    /// write of their keys. Nothing is asked of them before. It is nothing to the first member, for whom none was
    /// prepared.
    pub(super) fn token_brought(&self, member: Id, code: &SetupCode) -> Result<(), ApiError> {
        let at = self.0.clocks.read().wall;
        let mut state = self.state();
        let Some(one) = state.adding.of(member) else {
            return Ok(());
        };
        let typed = OneTimeToken::from_text(&code.code).ok_or(ApiError::SetupCodeMistyped)?;
        let token = EnrollmentToken::read(&mut typed.as_bytes().to_owned());
        let checked = token
            .map_err(MemberKeyRefused::from)
            .and_then(|token| match &one.stage {
                Stage::Open(held) => held.check_token(&token, at).map(|()| token),
                Stage::Preparing | Stage::Writing => Err(MemberKeyRefused::OtherEnrollment),
            });
        match checked {
            Ok(token) => {
                one.token = Some(token);
                Ok(())
            }
            Err(refused) => {
                // It is spent, and opens nothing: the addition is over with it.
                state.from_host.end();
                log::line(format_args!("the token of member {member}: {refused}"));
                Err(match refused {
                    MemberKeyRefused::TokenExpired => ApiError::SetupCodeExpired,
                    _ => ApiError::SetupCodeRefused,
                })
            }
        }
    }

    /// Whether `member`, whom root named, may be enrolled now: they are being added, or are the first one and due.
    pub(super) async fn is_named_due(&self, member: Id) -> Result<(), ApiError> {
        if self.state().adding.is_of(member) {
            return Ok(());
        }
        Ok(self.first_member_due(None).await?)
    }

    /// Stores the account `intent` of the adult who is being added, with their key `dek` and what wraps it.
    pub(super) async fn store_added(
        &self,
        intent: EnrollmentIntentRow,
        dek: Arc<MemberDek>,
        changes: Vec<WrapperChange>,
    ) -> Result<(), ApiError> {
        let member = intent.member().id;
        let (held, written) = self.write_added(intent, dek, changes).await?;
        let stored = match written {
            Err(told) => Err(told),
            Ok((ended, intended)) => {
                // What the file has decides, and not how the write says that it ended. `core.db` is settled by it.
                let is_stored = self.is_stored(member).await;
                drop(intended);
                let told = match ended {
                    Ok(()) => ApiError::StorageUnavailable,
                    Err(refused) => self.told_of_unwritten(member, refused),
                };
                matches!(is_stored, Ok(true)).then_some(()).ok_or(told)
            }
        };
        let mut state = self.state();
        if stored.is_ok() {
            state.adding.now = None;
        } else if let Some(one) = state.adding.of(member) {
            one.stage = Stage::Open(Box::new(held));
        }
        stored
    }

    /// What the browser is told of keys that were not written, and the log and the adults of why.
    fn told_of_unwritten(&self, member: Id, refused: MemberKeyRefused) -> ApiError {
        let is_expired = matches!(refused, MemberKeyRefused::TokenExpired);
        self.log_not_written(member, &NotWritten::Refused(refused));
        if is_expired {
            ApiError::SetupCodeExpired
        } else {
            ApiError::StorageUnavailable
        }
    }

    /// Takes what is held of the addition of `member` for the write, with the token that the browser brought.
    fn taken_for_write(&self, member: Id) -> Result<(HeldEnrollment, EnrollmentToken), ApiError> {
        let mut state = self.state();
        let one = state.adding.of(member).ok_or(ApiError::SessionEnded)?;
        // It is used up by a try, and there may be another one.
        let token = one.token.as_ref().and_then(|token| {
            let copy = token.show(|bytes| EnrollmentToken::read(&mut bytes.to_owned()));
            copy.ok()?.ok()
        });
        let token = token.ok_or(ApiError::StorageUnavailable)?;
        match std::mem::replace(&mut one.stage, Stage::Writing) {
            Stage::Open(held) => Ok((*held, token)),
            other => {
                one.stage = other;
                Err(ApiError::StorageUnavailable)
            }
        }
    }

    /// The intent, and the write of the keys after it. It gives back what was held for the next try, and how the write
    /// ended, if it was begun, with the hold on that file. `core.db` is still to be settled by what the file has.
    ///
    /// The caller holds the lock of the steps. What is known is locked before the hold on `wrappers.db` is taken, and
    /// [`store_added`](Self::store_added) locks it once more while it has that hold: only whoever has the lock of the
    /// steps may wait for the hold with what is known locked, or the two would wait for each other.
    pub(super) async fn write_added(
        &self,
        intent: EnrollmentIntentRow,
        dek: Arc<MemberDek>,
        changes: Vec<WrapperChange>,
    ) -> Result<(HeldEnrollment, Result<WriteEnded, ApiError>), ApiError> {
        const UNAVAILABLE: ApiError = ApiError::StorageUnavailable;
        let (member, at) = (intent.member().id, intent.member().enrolled_at);
        let (mut held, token) = self.taken_for_write(member)?;
        let version = held.household_key_version();
        let begun = async {
            let version = version.ok_or(UNAVAILABLE)?;
            let core_db = self.core_db()?;
            let data = self.household().data().ok_or(UNAVAILABLE)?.to_owned();
            // Held until the files are as they are known again: nobody signs in by half of it.
            let mut known = self.0.known.lock().await;
            *known = None;
            let copy = core_db.wrapper_counter().await.map_err(|_| UNAVAILABLE)?;
            let counter = copy.counter().ok_or(UNAVAILABLE)?;
            let also = self.also_intended(intent, version);
            let intended = core_db.intend_wrapper_write_with(counter, also).await;
            let intended = intended.map_err(|_| UNAVAILABLE)??;
            Ok::<_, ApiError>((data, counter, intended, known))
        };
        let (data, counter, intended, known) = match begun.await {
            Ok(begun) => begun,
            Err(told) => return Ok((held, Err(told))),
        };
        let written = self.0.pool.run(move || {
            let written = write_in(&data, counter, |wrappers| {
                let copy = Some(counter);
                enroll(wrappers, &mut held, copy, token, &dek, changes, at)
            });
            (held, written)
        });
        let (held, written) = match written.await {
            Ok((held, written)) => (held, written.map(drop).map_err(|(refused, _)| refused)),
            Err(_) => (
                HeldEnrollment::default(),
                Err(MemberKeyRefused::OtherEnrollment),
            ),
        };
        drop(known);
        Ok((held, Ok((written, intended))))
    }

    /// What `core.db` has of `intent` before the keys are written, the version of the household key that they commit the
    /// member to among it. The account is still to be one that can be stored, and the adult who added them still as they
    /// were then.
    pub(super) fn also_intended(
        &self,
        intent: EnrollmentIntentRow,
        version: u32,
    ) -> impl FnOnce(&CoreTables<'_>) -> Result<Result<(), ApiError>, vilicus_storage::Error>
    + Send
    + 'static {
        let member = intent.member().id;
        let by = {
            let mut state = self.state();
            state.adding.of(member).map(|one| (one.by, one.asked))
        };
        let household = self.household().clone();
        move |tables| {
            let is_added = |row: &AdditionRow| row.member == member && row.enrolled.is_none();
            // The one place that says, in the transaction that stores, whether `by` may add still.
            let may_add = match by {
                Some((by, asked)) => {
                    household.is_as_asked(by, asked) && !tables.is_suspended(by)?
                }
                None => false,
            };
            if !may_add || !tables.additions()?.iter().any(is_added) {
                return Ok(Err(ApiError::SessionEnded));
            }
            // The browser is told that it is over, and not that there is somebody of that name.
            if is_taken(&tables.members()?, &intent.member().name) {
                return Ok(Err(ApiError::SessionEnded));
            }
            if let Some(refused) = told_of_unstorable(tables, &intent)? {
                return Ok(Err(refused));
            }
            // In the place of any other (D162): what counts is the key that this enrollment commits them to.
            tables.replace_household_key_version(member, version)?;
            let is_first = tables.insert_enrollment_intent(&intent)?;
            debug_assert!(is_first, "one that was there was settled");
            Ok(Ok(()))
        }
    }

    /// That `member` was added, and nobody checked them yet.
    async fn is_to_be_checked(&self, member: Id) -> Result<(), CannotAdd> {
        let known = self.settled_again().await?;
        if known.is_unsettled {
            return Err(CannotAdd::Unavailable);
        }
        let is_theirs = |row: &&AdditionRow| row.member == member;
        let row = known.additions.iter().find(is_theirs);
        if !row.is_some_and(is_unchecked) {
            return Err(CannotAdd::NotUnderWay);
        }
        if known.suspended.contains(&member) {
            return Err(CannotAdd::Suspended);
        }
        Ok(())
    }

    /// Ends every session of `member`, who was added and whom nobody checked yet: root had the Gateway started again, and
    /// they sign in once more, which they cannot before.
    pub(crate) async fn sign_added_member_out(&self, member: Id) -> Result<(), CannotAdd> {
        self.is_to_be_checked(member).await?;
        self.sign_out_unchecked(Unchecked::Member(member));
        Ok(())
    }

    /// Whether `member`, who was added and whom nobody checked yet, has a session.
    pub(crate) async fn is_added_member_signed_in(&self, member: Id) -> Result<bool, CannotAdd> {
        self.is_to_be_checked(member).await?;
        let now = self.now();
        Ok(self.state().sessions.has_one_of(member, now))
    }

    /// Stores, with the entry `owed`, that root saw the person they named signed in as `member`, who was added.
    pub(crate) async fn added_member_is_checked(
        &self,
        member: Id,
        owed: OwedEntry,
    ) -> Result<(), CannotAdd> {
        let mut known = self.settled_again().await?;
        let checked = self.core_db()?.passkeys(move |tables| {
            let additions = tables.additions()?;
            let row = additions.iter().find(|row| row.member == member);
            if !row.is_some_and(is_unchecked) {
                return Ok(Err(CannotAdd::NotUnderWay));
            }
            // They may have been since root saw them signed in.
            if tables.is_suspended(member)? {
                return Ok(Err(CannotAdd::Suspended));
            }
            tables.set_addition_checked(member)?;
            keep_entry(tables, &owed)?;
            Ok(Ok(tables.additions()?))
        });
        known.additions = checked.await.map_err(|_| CannotAdd::Unavailable)??;
        self.state().signed_out.forget(Unchecked::Member(member));
        self.additions_changed();
        Ok(())
    }
}
