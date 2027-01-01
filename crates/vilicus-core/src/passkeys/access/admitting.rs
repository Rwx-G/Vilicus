//! How an adult who was added is admitted to the household, or refused (PRD FR-8, FR-56; AD-30, AD-36, D34, D88, D212;
//! Story 9.6).
//!
//! # The delay
//!
//! It begins as the account of the new member is stored ([`super::enrolling`]), in the same transaction: a day, as a durable
//! deadline that both clocks have to agree on. Once it is over it goes on while one of the adults is not reached, however
//! short a time: the message that failed may have been the one of this addition. It goes on, too, while an adult is suspended,
//! whenever that was, since they cannot refuse. Both hold it until [`ADULT_VETO_CAP`](vilicus_types::ADULT_VETO_CAP)
//! is over at the latest. Nobody is admitted whom root did not check.
//! [`standing`] is the one place that says how far somebody is.
//!
//! # The key
//!
//! The Core keeps no key of the household, so it gives it when it has it: at the next unlock of an adult, after their own
//! files are opening ([`Access::settle_additions`]). `core.db` alone says who is to have it. A row in `wrappers.db` says
//! nothing of that, and its public key is held against the tag that the enrollment made of it before the key is wrapped
//! ([`admit_member`]).
//!
//! Nobody is admitted while the kill switch holds: whoever stops everything may mean the one who waits. The delay goes on
//! meanwhile, and a refusal stays possible. Whoever is due then is admitted at the next unlock after it is lifted.
//!
//! The two files share no transaction. The wrap is written first, and `core.db` forgets the addition after it. Until it did,
//! the new member is given nothing: their own unlock looks for that too ([`Access::admit_as_wrapped`]). So whoever is
//! refused never had the key, whatever `wrappers.db` has of them, and no rotation is needed.
//!
//! # The refusal
//!
//! Any adult of the household may refuse the new one until they are admitted, and so may the one who added them: a veto for
//! the one, a cancellation for the other, and the same step here ([`Access::refuse`]). One transaction takes every way in
//! from the new member, and their sessions end with it. Their keys go from `wrappers.db` as soon as the key of the household
//! is there to seal that file: at once by the command at the host, which has a passphrase, and at the next unlock of an
//! adult otherwise. Nothing opens what they stored after that.

use vilicus_crypto::{HouseholdKey, SecretText};
use vilicus_proto::client::{
    AdditionDelay, AdditionState, AdditionToSettle, PendingAddition, PendingAdditions, StepUpPrompt,
};
use vilicus_proto::value::Cbor;
use vilicus_proto::wire::{self, DecodeError, Fields, Wire};
use vilicus_storage::{DeadlineRow, Refused};
use vilicus_types::DeadlineKind;

use super::adding::{CannotAdd, NotWritten};
use super::*;
use crate::deadlines::end_addition;
use crate::household::Asked;
use crate::member_keys::{MemberKeyRefused, admit_member, is_admitted, remove_refused};
use crate::passkeys::step_up::Done;
use crate::push;

/// How far the addition of somebody who enrolled is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Standing {
    /// An adult refused them, and their keys are there still.
    Refused,
    /// They are suspended, and have no delay.
    Suspended,
    /// No active adult answers for them: a suspension ended the delay, and nobody took the addition over since.
    Orphaned,
    /// The delay lasts, until then at the earliest.
    Delay { ends_at: UtcMillis },
    /// It goes on for an adult who is not reached, until then at the latest.
    Unreached { ends_at: UtcMillis },
    /// It goes on for an adult who is suspended, until then at the latest.
    AdultSuspended { ends_at: UtcMillis },
    /// It is over, and root did not say that they are the person who was named.
    Unchecked,
    /// They are admitted at the next unlock of an adult.
    Due,
}

/// The deadline of `kind` of the addition of `member`. Both are stored with the account, and go with the addition.
fn deadline_of(
    tables: &CoreTables<'_>,
    member: Id,
    kind: DeadlineKind,
) -> vilicus_storage::Result<DeadlineRow> {
    let deadlines = tables.deadlines()?;
    let of_it = |row: &DeadlineRow| row.deadline.kind == kind && row.deadline.subject == member;
    let found = deadlines.into_iter().find(of_it);
    found.ok_or(vilicus_storage::Error::CoreDbMixed)
}

/// How far the addition `row` is; `None` before they enrolled.
pub(crate) fn standing(
    tables: &CoreTables<'_>,
    row: &AdditionRow,
) -> vilicus_storage::Result<Option<Standing>> {
    if row.enrolled.is_none() {
        return Ok(None);
    }
    if row.refused.is_some() {
        return Ok(Some(Standing::Refused));
    }
    if tables.is_suspended(row.member)? {
        return Ok(Some(Standing::Suspended));
    }
    let has_adult = queue::active_adults(tables)?.contains(&row.added_by);
    if row.waits_since.is_none() || !has_adult {
        return Ok(Some(Standing::Orphaned));
    }
    let delay = deadline_of(tables, row.member, DeadlineKind::AdultVeto)?;
    if !delay.is_over {
        let ends_at = delay.deadline.wall_deadline;
        return Ok(Some(Standing::Delay { ends_at }));
    }
    let cap = deadline_of(tables, row.member, DeadlineKind::AdultVetoCap)?;
    if !cap.is_over {
        let ends_at = cap.deadline.wall_deadline;
        if is_one_suspended(tables)? {
            return Ok(Some(Standing::AdultSuspended { ends_at }));
        }
        if is_one_unreached(tables)? {
            return Ok(Some(Standing::Unreached { ends_at }));
        }
    }
    Ok(Some(if row.is_checked {
        Standing::Due
    } else {
        Standing::Unchecked
    }))
}

/// Whether one of the adults who may refuse somebody is not reached now. For how long does not count, unlike for the wait of
/// a recovery: whose destination fails for the first time with the message of the addition never heard of it.
fn is_one_unreached(tables: &CoreTables<'_>) -> vilicus_storage::Result<bool> {
    let adults = queue::active_adults(tables)?;
    let is_theirs =
        |recipient| matches!(recipient, AlertRecipient::Member(member) if adults.contains(&member));
    // The time is for how long they are not, which is not asked here.
    let reached = push::reached(tables, tables.clock()?.wall_seen)?;
    Ok(reached
        .iter()
        .any(|one| one.state != push::DestinationState::Working && is_theirs(one.recipient)))
}

/// Whether an adult of the household is suspended, who would refuse otherwise. Since when does not count: whoever adds
/// somebody chooses whether the suspension comes first.
fn is_one_suspended(tables: &CoreTables<'_>) -> vilicus_storage::Result<bool> {
    let (adults, additions) = (queue::adults(tables)?, tables.additions()?);
    let is_admitted =
        |member: &Id| adults.contains(member) && !additions.iter().any(|row| row.member == *member);
    Ok(tables.suspended_members()?.iter().any(is_admitted))
}

fn addition_of(
    tables: &CoreTables<'_>,
    member: Id,
) -> vilicus_storage::Result<Option<AdditionRow>> {
    let additions = tables.additions()?;
    Ok(additions.into_iter().find(|row| row.member == member))
}

/// What became of an admission that `wrappers.db` has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Admission {
    /// `core.db` has it now, or had it before.
    Stored,
    /// They are not due, or not any more: somebody was suspended since the key was wrapped, or everything is stopped. They
    /// are given nothing.
    Waits,
    /// An adult refused them before it was stored.
    Refused,
}

/// Stores that `member`, to whom the key of the household is wrapped, is admitted, with the entry `owed`. Everything that
/// an admission takes is asked again here: the wrap says nothing of it.
fn store_admission(
    tables: &CoreTables<'_>,
    member: Id,
    at: UtcMillis,
    owed: &OwedEntry,
    is_stopped: bool,
) -> vilicus_storage::Result<Admission> {
    let Some(row) = addition_of(tables, member)? else {
        return Ok(Admission::Stored);
    };
    match standing(tables, &row)? {
        Some(Standing::Due) if !is_stopped => {}
        Some(Standing::Refused) => return Ok(Admission::Refused),
        _ => return Ok(Admission::Waits),
    }
    end_addition(tables, member)?;
    tables.remove_addition(member)?;
    let admitted = AdultsAlert::AdultAdmitted {
        member,
        by: row.added_by,
    };
    queue::raise(tables, &admitted.into(), 1, at)?;
    keep_entry(tables, owed)?;
    Ok(Admission::Stored)
}

/// Why nobody was refused, or no addition taken over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CannotRefuse {
    /// It could not be stored.
    Unavailable,
    /// Nobody of that id waits: they were refused before, or taken over.
    NotPending,
    /// They were admitted, and have what the household shares.
    Admitted,
    /// Whoever asks is no adult of the household, or the session they asked in is over.
    NotTheirs,
}

/// Where an adult said that they refuse somebody.
pub(super) enum RefusedFrom {
    /// On the page, with a passkey, in this session.
    Page(SessionHandle),
    /// At the host, where nobody knows who typed the passphrase, with the entry of it.
    Host(OwedEntry),
}

/// The refusal of somebody who was added, as it is confirmed: a veto, or the cancellation of who added them.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct RefuseIt {
    pub(super) member: Id,
    /// As the adult was shown it.
    pub(super) name: String,
    /// Whether they added that member themselves.
    pub(super) is_own: bool,
}

impl Wire for RefuseIt {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("member", self.member.to_cbor()),
            ("name", self.name.to_cbor()),
            ("is_own", self.is_own.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "RefuseIt")?;
        let read = Self {
            member: fields.required("member")?,
            name: fields.required("name")?,
            is_own: fields.required("is_own")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

impl StepUpAction for RefuseIt {
    const NAME: ActionName = ActionName::from_static("member.refuse_addition");
    /// With the session it is confirmed in.
    type Context = (Lent, SessionHandle);

    fn run(self, by: Id, (lent, session): Self::Context) -> Done<'static> {
        Box::pin(async move {
            let from = RefusedFrom::Page(session);
            let refused = lent.access()?.refuse(by, self.member, from).await;
            refused.map_err(|why| match why {
                CannotRefuse::Admitted => Undone::Admitted,
                _ => NotDone,
            })
        })
    }
}

/// The word of an adult for somebody whom none answers for since a suspension.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct TakeItOver {
    pub(super) member: Id,
    /// As the adult was shown it.
    pub(super) name: String,
}

impl Wire for TakeItOver {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("member", self.member.to_cbor()),
            ("name", self.name.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "TakeItOver")?;
        let read = Self {
            member: fields.required("member")?,
            name: fields.required("name")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

impl StepUpAction for TakeItOver {
    const NAME: ActionName = ActionName::from_static("member.take_over_addition");
    /// With the session it is confirmed in.
    type Context = (Lent, SessionHandle);

    fn run(self, by: Id, (lent, session): Self::Context) -> Done<'static> {
        Box::pin(async move {
            let taken = lent.access()?.take_over(by, session, self.member).await;
            taken.map_err(|_| NotDone)
        })
    }
}

impl From<CannotRefuse> for CannotAdd {
    fn from(why: CannotRefuse) -> Self {
        match why {
            CannotRefuse::Unavailable => Self::Unavailable,
            CannotRefuse::NotPending | CannotRefuse::Admitted => Self::NotWaiting,
            CannotRefuse::NotTheirs => Self::NotAMember,
        }
    }
}

impl Access {
    /// Who waits, and the adults of whom each may refuse them, for root.
    pub(crate) async fn may_refuse_adult(
        &self,
    ) -> Result<(Vec<MemberRow>, Vec<MemberRow>), CannotAdd> {
        // An account that is to be stored still is, first.
        drop(self.settled_again().await?);
        let read = self.core_db()?.passkeys(|tables| {
            let (adults, additions) = (queue::active_adults(tables)?, tables.additions()?);
            let waits = |id| {
                let mut waiting = additions.iter().filter(|row| row.refused.is_none());
                waiting.any(|row| row.member == id)
            };
            let members = tables.members()?;
            let waiting = members.iter().filter(|row| waits(row.id)).cloned();
            let adults = members.iter().filter(|row| adults.contains(&row.id));
            Ok((waiting.collect::<Vec<_>>(), adults.cloned().collect()))
        });
        let (waiting, adults) = read.await.map_err(|_| CannotAdd::Unavailable)?;
        if waiting.is_empty() {
            return Err(CannotAdd::NotWaiting);
        }
        Ok((waiting, adults))
    }

    /// Refuses `member` by the word of the adult `by`, whose passphrase was typed at the host, with the entry `owed`. It
    /// opens the key of the household, so their keys go at once: whether they did is given back.
    pub(crate) async fn refuse_at_host(
        &self,
        by: Id,
        member: Id,
        passphrase: SecretText,
        owed: OwedEntry,
    ) -> Result<bool, CannotAdd> {
        // No derivation for what is refused in any case.
        let (waiting, adults) = self.may_refuse_adult().await?;
        if !waiting.iter().any(|row| row.id == member) {
            return Err(CannotAdd::NotWaiting);
        }
        if !adults.iter().any(|row| row.id == by) {
            return Err(CannotAdd::NotAMember);
        }
        let how = Authentication::AuthorizedRefusal;
        let household_key = Arc::new(self.authorized(by, passphrase, how).await?);
        self.refuse(by, member, RefusedFrom::Host(owed)).await?;
        let _alone = self.0.step.lock().await;
        Ok(self.remove_refused(member, &household_key).await)
    }

    /// The additions that wait, for a member. An adult of the household sees all of them, and somebody who waits their own.
    pub(crate) async fn pending_additions(
        &self,
        by: &Admitted,
    ) -> Result<PendingAdditions, ApiError> {
        let reader = by.member;
        let core_db = self.core_db()?;
        let read = core_db.passkeys(move |tables| {
            let members = tables.members()?;
            let name_of = |id| {
                let row = members.iter().find(|row| row.id == id);
                row.map(|row| row.name.clone())
            };
            if name_of(reader).is_none() {
                return Ok(None);
            }
            let may_refuse = queue::active_adults(tables)?.contains(&reader);
            let mut told = Vec::new();
            for row in tables.additions()? {
                if !may_refuse && row.member != reader {
                    continue;
                }
                let state = match standing(tables, &row)? {
                    None | Some(Standing::Refused) => continue,
                    // Whoever waits hears the latest end from the beginning, and no reason: an end that moves would say that
                    // something is the matter with an adult.
                    Some(
                        Standing::Delay { .. }
                        | Standing::Unreached { .. }
                        | Standing::AdultSuspended { .. },
                    ) if !may_refuse => {
                        let cap = deadline_of(tables, row.member, DeadlineKind::AdultVetoCap)?;
                        AdditionState::Delay(AdditionDelay {
                            ends_at: cap.deadline.wall_deadline,
                        })
                    }
                    Some(Standing::Suspended) => AdditionState::Suspended,
                    Some(Standing::Orphaned) => AdditionState::Orphaned,
                    Some(Standing::Delay { ends_at }) => {
                        AdditionState::Delay(AdditionDelay { ends_at })
                    }
                    Some(Standing::Unreached { ends_at }) => {
                        AdditionState::Unreached(AdditionDelay { ends_at })
                    }
                    Some(Standing::AdultSuspended { ends_at }) => {
                        AdditionState::AdultSuspended(AdditionDelay { ends_at })
                    }
                    Some(Standing::Unchecked) => AdditionState::Unchecked,
                    Some(Standing::Due) => AdditionState::Due,
                };
                let (Some(name), Some(enrolled)) = (name_of(row.member), row.enrolled) else {
                    return Err(vilicus_storage::Error::CoreDbMixed);
                };
                told.push(PendingAddition {
                    member: row.member,
                    name,
                    // To whoever waits without an adult the name would say who was suspended.
                    added_by: name_of(row.added_by).filter(|_| may_refuse),
                    is_own: row.added_by == reader,
                    may_refuse,
                    enrolled_at: enrolled.wall,
                    is_checked: row.is_checked,
                    state,
                });
            }
            Ok(Some(PendingAdditions { additions: told }))
        });
        let read = read.await.map_err(|_| ApiError::StorageUnavailable)?;
        read.ok_or(ApiError::NotFound)
    }

    /// The addition that the member `by` was shown, if it waits still and is theirs to decide.
    async fn theirs_to_settle(
        &self,
        by: &Admitted,
        asked: AdditionToSettle,
    ) -> Result<PendingAddition, ApiError> {
        let pending = self.pending_additions(by).await?.additions;
        let one = pending.into_iter().find(|one| one.member == asked.member);
        if let Some(one) = one {
            return one.may_refuse.then_some(one).ok_or(ApiError::NotFound);
        }
        let member = asked.member;
        let admitted = self.core_db()?.passkeys(move |tables| {
            let is_member = tables.members()?.iter().any(|row| row.id == member);
            Ok(is_member && addition_of(tables, member)?.is_none())
        });
        // An adult has to know which of the two it was: one who was admitted has what the household shares.
        Err(match admitted.await {
            Ok(true) => ApiError::AdditionAdmitted,
            Ok(false) => ApiError::AdditionOver,
            Err(_) => ApiError::StorageUnavailable,
        })
    }

    /// Asks the member `by` to confirm that they take over the addition they were shown.
    pub(crate) async fn begin_taking_over(
        &self,
        by: &Admitted,
        asked: AdditionToSettle,
    ) -> Result<StepUpPrompt, ApiError> {
        self.may_begin_to_change_account(by).await?;
        let one = self.theirs_to_settle(by, asked).await?;
        if one.state != AdditionState::Orphaned {
            return Err(ApiError::AdditionOver);
        }
        let action = TakeItOver {
            member: one.member,
            name: one.name,
        };
        self.begin_step_up(by, action, (self.lent(), by.handle))
            .await
    }

    /// Has the adult `by` answer for the addition of `member`, in the place of one who is no active adult any more. The
    /// delay begins again, so that whoever is told of it has all of it to refuse. What they say lasts longer than `session`,
    /// so it takes one that may change their account.
    pub(super) async fn take_over(
        &self,
        by: Id,
        session: SessionHandle,
        member: Id,
    ) -> Result<(), CannotRefuse> {
        let _alone = self.0.step.lock().await;
        let core_db = self.core_db().map_err(|_| CannotRefuse::Unavailable)?;
        let at = self.0.clocks.read().wall;
        let access = self.clone();
        let taken = core_db.with_delays(move |tables, delays| {
            let may_change = access.may_change_account(tables, by, session)?.is_ok();
            if !may_change || !queue::active_adults(tables)?.contains(&by) {
                return Ok(Err(CannotRefuse::NotTheirs));
            }
            let Some(row) = addition_of(tables, member)? else {
                return Ok(Err(CannotRefuse::NotPending));
            };
            if standing(tables, &row)? != Some(Standing::Orphaned) {
                return Ok(Err(CannotRefuse::NotPending));
            }
            delays.answer_for_addition(tables, member, by)?;
            let told = AdultsAlert::AdditionTakenOver { member, by };
            queue::raise(tables, &told.into(), 1, at)?;
            Ok(Ok(()))
        });
        taken.await.map_err(|_| CannotRefuse::Unavailable)??;
        self.additions_changed();
        Ok(())
    }

    /// Asks the member `by` to confirm that they refuse the one they were shown.
    pub(crate) async fn begin_refusal(
        &self,
        by: &Admitted,
        asked: AdditionToSettle,
    ) -> Result<StepUpPrompt, ApiError> {
        let one = self.theirs_to_settle(by, asked).await?;
        let action = RefuseIt {
            member: one.member,
            name: one.name,
            is_own: one.is_own,
        };
        self.begin_step_up(by, action, (self.lent(), by.handle))
            .await
    }

    /// Refuses `member`, by the word of the adult `by` (the module documentation).
    pub(super) async fn refuse(
        &self,
        by: Id,
        member: Id,
        from: RefusedFrom,
    ) -> Result<(), CannotRefuse> {
        let _alone = self.0.step.lock().await;
        let core_db = self.core_db().map_err(|_| CannotRefuse::Unavailable)?;
        // Held until what is known is as the file is again: nobody signs in by what was known before.
        let mut known = self.0.known.lock().await;
        *known = None;
        let at = self.0.clocks.read().wall;
        let access = self.clone();
        let locked = Arc::new(Mutex::new(None));
        let lock = Arc::clone(&locked);
        let refused = core_db.passkeys(move |tables| {
            let may_change = match &from {
                RefusedFrom::Page(session) => access.may_change(tables, by, *session)?,
                RefusedFrom::Host(_) => true,
            };
            if !may_change || !queue::active_adults(tables)?.contains(&by) {
                return Ok(Err(CannotRefuse::NotTheirs));
            }
            let row = addition_of(tables, member)?;
            if row.is_none() && tables.members()?.iter().any(|one| one.id == member) {
                return Ok(Err(CannotRefuse::Admitted));
            }
            let row = row.filter(|row| row.enrolled.is_some() && row.refused.is_none());
            let Some(row) = row else {
                return Ok(Err(CannotRefuse::NotPending));
            };
            end_addition(tables, member)?;
            tables.refuse_addition(member, Refused { by, at })?;
            let told = AdultsAlert::AdultRefused {
                member,
                by,
                is_own: row.added_by == by,
                from_host: matches!(from, RefusedFrom::Host(_)),
            };
            queue::raise(tables, &told.into(), 1, at)?;
            if let RefusedFrom::Host(owed) = &from {
                keep_entry(tables, owed)?;
            }
            // Last, as for a suspension, when nothing but the commit can fail: whatever they have under way finds its end
            // before `known` is free again.
            access.end_sessions_of(member);
            *lock.lock().unwrap_or_else(PoisonError::into_inner) =
                access.household().begin_to_lock(member);
            Ok(Ok(()))
        });
        let refused = refused.await.map_err(|_| CannotRefuse::Unavailable);
        // Whatever became of the commit: who was locked has the end of their window stored.
        let closing = locked.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(closing) = closing {
            self.end_window(closing, Authentication::WindowEnded);
        }
        refused??;
        // The end of the sessions revoked the tokens there were. This one is for the time until their keys are gone.
        self.tokens().suspend(member);
        drop(known);
        self.additions_changed();
        Ok(())
    }

    /// Every page looks again: each adult's shows who waits, that of the new member what they have, and that of the
    /// instance admin the list of the members.
    pub(super) fn additions_changed(&self) {
        self.state().streams.everything_changed();
    }

    /// The last step of an unlock of the adult `by`, who `asked` for it, with the key of the household that it opened.
    pub(super) fn settle_additions_in_the_background(
        &self,
        by: Id,
        asked: Asked,
        household_key: Arc<HouseholdKey>,
    ) {
        let (access, running) = (self.clone(), self.0.trail.begin());
        tokio::spawn(async move {
            let _running = running;
            access.settle_additions(by, asked, household_key).await;
        });
    }

    /// Admits those who are due, and takes the keys of those who were refused away. A lock of `by` ends it before the next
    /// one. What fails is left to the next unlock, and one who fails keeps no other from it.
    pub(super) async fn settle_additions(
        &self,
        by: Id,
        asked: Asked,
        household_key: Arc<HouseholdKey>,
    ) {
        let _alone = self.0.step.lock().await;
        let Ok(core_db) = self.core_db() else {
            return;
        };
        let read = core_db.passkeys(|tables| {
            let mut enrolled = Vec::new();
            for row in tables.additions()? {
                if let Some(standing) = standing(tables, &row)? {
                    enrolled.push((row.member, standing));
                }
            }
            Ok(enrolled)
        });
        let enrolled = match read.await {
            Ok(enrolled) => enrolled,
            Err(error) => {
                log::line(format_args!("nobody is admitted: core.db: {error}"));
                return;
            }
        };
        for (member, standing) in enrolled {
            if !self.household().is_as_asked(by, asked) {
                return;
            }
            if standing == Standing::Refused {
                self.remove_refused(member, &household_key).await;
            } else {
                self.admit_one(by, member, standing, &household_key).await;
            }
        }
    }

    /// Whether everything is stopped, or nobody knows yet whether it is.
    fn is_stopped(&self) -> bool {
        self.tokens().run().is_none()
    }

    /// Gives `member` the key of the household if they are due, and stores that they have it.
    async fn admit_one(
        &self,
        by: Id,
        member: Id,
        standing: Standing,
        household_key: &Arc<HouseholdKey>,
    ) {
        if standing != Standing::Due {
            return;
        }
        // A Core that ended between the two files left the wrap alone.
        if !self.is_wrapped(member, household_key).await {
            let (own, at) = (Arc::clone(household_key), self.0.clocks.read().wall);
            let access = self.clone();
            let is_due = move |tables: &CoreTables<'_>| {
                if access.is_stopped() {
                    return Ok(false);
                }
                let Some(row) = addition_of(tables, member)? else {
                    return Ok(false);
                };
                let is_due = self::standing(tables, &row)? == Some(Standing::Due);
                Ok(is_due && queue::active_adults(tables)?.contains(&by))
            };
            let admitted = self.write_wrappers_if(is_due, move |wrappers, copy| {
                admit_member(wrappers, &own, copy, member, at)
            });
            if let Err(why) = admitted.await {
                self.log_not_written(member, &why);
                return;
            }
        }
        // What fails here is stored at the next unlock, of an adult or of the new member.
        if let Err(error) = self.admit_as_wrapped(member).await {
            log::line(format_args!(
                "member {member} has the key of the household, and core.db does not say so yet: {error}"
            ));
        }
    }

    /// Whether the key of the household is wrapped to `member`.
    async fn is_wrapped(&self, member: Id, household_key: &Arc<HouseholdKey>) -> bool {
        let Ok(core_db) = self.core_db() else {
            return false;
        };
        let Some(data) = self.household().data().map(std::path::Path::to_owned) else {
            return false;
        };
        let Ok(copy) = core_db.wrapper_counter().await else {
            return false;
        };
        let own = Arc::clone(household_key);
        let looked = self.0.pool.run(move || {
            let wrappers = crate::keys::Wrappers::open(&data)?;
            is_admitted(&wrappers, &own, copy.counter(), member)
        });
        match looked.await {
            Ok(Ok(is_wrapped)) => is_wrapped,
            Ok(Err(refused)) => {
                self.log_not_written(member, &NotWritten::Refused(refused));
                false
            }
            Err(_) => false,
        }
    }

    /// Has `core.db` say that `member`, to whom the key of the household is wrapped, is admitted, if they were being added
    /// and are due. Where it says anything else, the key is not for them.
    pub(super) async fn admit_as_wrapped(&self, member: Id) -> Result<Admission, CoreDbError> {
        let core_db = self.0.core_db.get().ok_or(CoreDbError::Closed)?;
        let looked = core_db.passkeys(move |tables| addition_of(tables, member));
        if looked.await?.is_none() {
            return Ok(Admission::Stored);
        }
        let owed = self.0.trail.made(Event::Authentication {
            member: Some(member),
            how: Authentication::Admitted,
            outcome: AuditOutcome::Done,
        });
        let owed = owed.map_err(|_| CoreDbError::Busy)?;
        let (kept, at) = (owed.clone(), self.0.clocks.read().wall);
        let access = self.clone();
        let stored = core_db.passkeys(move |tables| {
            store_admission(tables, member, at, &kept, access.is_stopped())
        });
        let admission = stored.await?;
        if admission == Admission::Stored {
            record_owed(&self.0.trail, core_db, &owed).await;
            *self.0.known.lock().await = None;
            self.additions_changed();
        }
        Ok(admission)
    }

    /// Takes the keys of `member`, whom an adult refused, out of `wrappers.db`, and forgets them. This is the one place that
    /// does (D212, point 3).
    async fn remove_refused(&self, member: Id, household_key: &Arc<HouseholdKey>) -> bool {
        let own = Arc::clone(household_key);
        let is_refused = move |tables: &CoreTables<'_>| {
            let row = addition_of(tables, member)?;
            Ok(row.is_some_and(|row| row.refused.is_some()))
        };
        let removed = self.write_wrappers_if(is_refused, move |wrappers, copy| {
            remove_refused(wrappers, &own, copy, member)
        });
        match removed.await {
            // A Core that ended between the two files took them away already.
            Ok(_) | Err(NotWritten::Refused(MemberKeyRefused::NotAwaited)) => {}
            Err(why) => {
                self.log_not_written(member, &why);
                return false;
            }
        }
        let Ok(core_db) = self.core_db() else {
            return false;
        };
        let forgotten = core_db.passkeys(move |tables| tables.remove_refused_member(member));
        let is_forgotten = forgotten.await.is_ok();
        *self.0.known.lock().await = None;
        is_forgotten
    }
}
