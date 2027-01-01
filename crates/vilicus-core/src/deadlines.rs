//! Durable deadlines (spine AD-30, D113; Story 5.2, AC2 and AC4): every delay longer than a web
//! session, kept in `core.db`.
//!
//! # Two clocks per deadline
//!
//! A deadline is stored with its end on the wall clock and the accumulated uptime it started at. The
//! **accumulated uptime** is how long the Core has run with `core.db` open, over all its processes.
//! It grows by the monotonic clock ([`clock`](crate::clock)), and what is saved of it was read before
//! the write: a crash loses what passed since the last save, at most [`SAVE_INTERVAL`] and a turn of
//! the main loop, and never adds time that did not pass. Time while the Core is stopped or the host
//! suspended does not count.
//!
//! What is over depends on what the deadline is for ([`DeadlineKind::is_security_delay`]):
//!
//! - a **security delay** gives somebody the time to object. It is over when *both* clocks say so and
//!   no suspension lasts;
//! - an **expiry** takes something away. It is over as soon as *either* clock says so, or the clocks come
//!   in doubt: a clock set back while the host sleeps would leave neither to say how long it lasted. A
//!   suspension does not hold it, and one started since is not in doubt.
//!
//! A security delay is over once that is committed, so a file that cannot be written ends none. An expiry
//! is over by the clocks of the moment it is read, whether or not that could be written: a full disk
//! keeps nothing alive.
//!
//! # Suspension
//!
//! The clocks are in doubt ([`SuspensionCause`]) when the wall clock moved against the monotonic one
//! by more than [`CLOCK_JUMP_THRESHOLD`] since the Core started or a human last acknowledged; when the
//! Core starts behind the last wall clock it saw; and when the two clocks of a security delay differ by
//! more than [`DELAY_DISAGREEMENT_THRESHOLD`], which covers what happened while the Core was stopped.
//! The movements add up, so a clock moved in small steps is found as well.
//!
//! What this leaves an expiry to gain is the threshold, and a clock set back while the Core is stopped by
//! less than it was stopped: it still shows a later time than the last one seen. An unlock window does
//! not outlive its process, since the keys it holds do not; a pending request may last longer by that
//! stop.
//!
//! With no security delay pending there is nothing to protect: the instance admin is alerted, the clocks
//! are taken as they are, and nobody has to acknowledge anything. A host without a battery-backed clock,
//! or one that sleeps, would otherwise ask it of an adult each time, who would learn to answer without
//! reading. A delay started right after gains nothing by it: it needs its whole duration of uptime,
//! whatever the wall clock says.
//!
//! With one pending, no security delay ends from then on. The suspension and its alert are one commit,
//! and it lasts, over restarts, until it is acknowledged. A further doubt meanwhile raises the alert
//! again. After a stop meanwhile nothing says any more how far the clock moved in all: nobody measured it. A
//! stop that lasted longer by the wall clock than [`DELAY_DISAGREEMENT_THRESHOLD`] is such a doubt.
//!
//! An adult acknowledges it, or the instance admin as root on the host ([`Acknowledger`]): the only adult
//! of a household in recovery cannot sign in, and would otherwise wait for ever. Every adult is told who
//! did, in the same commit.
//!
//! An acknowledgement repairs a clock that was wrong and never shortens a delay. What counts afterwards is
//! the accumulated uptime alone, all of it since the delay started, before, during and after the
//! suspension: the end of each pending security delay is set to the acknowledged clock plus the uptime it
//! still lacks. So it ends once the Core has run for its whole duration, no earlier; one that already has
//! ends at the next turn; and the time the Core was stopped or the host asleep never counts.
//!
//! # What the file cannot give
//!
//! The rows this module reads are authenticated together, so part of an older `core.db` is refused
//! beside the rest of today's (`vilicus_storage::open_core`). An older copy of the *whole* file is a
//! valid one, and nothing in it tells its age. Whoever puts one back, or restores a backup, gets that
//! day again:
//!
//! - its uptime with its deadlines, so a delay that was running that day still lacks what it lacked;
//! - a deadline cancelled since, running; and one that was over and not settled that day, over at once;
//! - no suspension recorded since, and the copy of the `wrappers.db` counter of that day, by which the
//!   next unlock finds it out ([`AdultsAlert::CoreDbBehind`]) unless `wrappers.db` goes back as well;
//! - the household key versions of that day (D162), so an older household key passes with the older
//!   `wrappers.db` it goes with.
//!
//! Whoever waits for a deadline therefore stores its [`DeadlineId`] with what it waits for, and acts on
//! that very one, never on a deadline of the same kind and subject. An id is never given twice by one
//! file; since an older copy gives again those given after it, what the deadline was for is checked as
//! well. Whoever also holds the instance key writes what they want.

use std::time::Duration;

use vilicus_storage::{
    Acknowledger, ClockMove, ClockRow, CoreTables, DeadlineId, DeadlineRow, Moment, NewDeadline,
    Result, SuspensionId,
};
use vilicus_types::{
    ADULT_VETO_CAP, ADULT_VETO_DELAY, CLOCK_JUMP_THRESHOLD, DELAY_DISAGREEMENT_THRESHOLD,
    DeadlineKind, Id, RECOVERY_CAP, RECOVERY_WAIT, REQUEST_LIFETIME, SuspensionCause,
    UNLOCK_WINDOW_MAX, UtcMillis,
};

use crate::alert::{AdultsAlert, Alert, InstanceAdminAlert, queue};
use crate::clock::ClockReading;

/// How often the accumulated uptime is saved while nothing else is written.
pub const SAVE_INTERVAL: Duration = Duration::from_secs(60);

/// How long an unlock window lasts: more than nothing, and at most [`UNLOCK_WINDOW_MAX`] (PRD FR-12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnlockWindowLength(Duration);

impl UnlockWindowLength {
    /// `length`, or `None` outside those bounds. Whole seconds count.
    pub fn new(length: Duration) -> Option<Self> {
        let whole = Duration::from_secs(length.as_secs());
        (!whole.is_zero() && length <= UNLOCK_WINDOW_MAX).then_some(Self(whole))
    }

    /// The length.
    pub fn as_duration(self) -> Duration {
        self.0
    }
}

/// A deadline to start. The security delays have no length to give: it is a constant (D113). Those of a
/// recovery start together ([`CoreDb::start_recovery`](crate::core_db::CoreDb::start_recovery)).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartDeadline {
    /// The delay during which any adult may veto a change.
    AdultVeto {
        /// The pending change.
        change: Id,
        /// The adult who asked for it.
        by: Id,
    },
    /// The life of a pending request.
    RequestExpiry {
        /// The request.
        request: Id,
    },
    /// A member's unlock window, in place of the one they have.
    UnlockWindow {
        /// The member.
        member: Id,
        /// The chosen length.
        length: UnlockWindowLength,
    },
}

/// What is stored of a deadline beside when it started.
struct Parts {
    kind: DeadlineKind,
    subject: Id,
    duration: Duration,
    gained_by: Option<Id>,
}

impl StartDeadline {
    fn parts(self) -> Parts {
        let (kind, subject, duration, gained_by) = match self {
            Self::AdultVeto { change, by } => {
                (DeadlineKind::AdultVeto, change, ADULT_VETO_DELAY, Some(by))
            }
            Self::RequestExpiry { request } => {
                (DeadlineKind::RequestExpiry, request, REQUEST_LIFETIME, None)
            }
            Self::UnlockWindow { member, length } => (
                DeadlineKind::UnlockWindow,
                member,
                length.as_duration(),
                None,
            ),
        };
        Parts {
            kind,
            subject,
            duration,
            gained_by,
        }
    }
}

/// The two deadlines of a member's recovery, which start and go together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryDeadlines {
    /// The wait once the token of the recovery's alert was redeemed.
    pub wait: DeadlineId,
    /// The wait without that token.
    pub cap: DeadlineId,
}

/// A deadline as it stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deadline {
    /// Its id.
    pub id: DeadlineId,
    /// What it is for.
    pub kind: DeadlineKind,
    /// The change, the member or the request it is about.
    pub subject: Id,
    /// When it ends on the wall clock. A security delay may end later, and none ends while a
    /// suspension lasts.
    pub ends_at: UtcMillis,
    /// True when it was over as it was read. Only this says so, never a comparison with
    /// [`ends_at`](Self::ends_at). It is read again at each use: an expiry whose reading fails is taken
    /// for over.
    pub is_over: bool,
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// `wall` and `time` later; the last instant there is when that is later still.
fn later(wall: UtcMillis, time: u64) -> UtcMillis {
    i64::try_from(time)
        .ok()
        .and_then(|time| wall.as_millis().checked_add(time))
        .and_then(|millis| UtcMillis::from_millis(millis).ok())
        .unwrap_or(UtcMillis::MAX)
}

/// Whether `time` passed from `since` to `now`, for what is told or done once something lasted that long: as soon as
/// either clock says so.
///
/// Whoever sets the wall clock back again and again stops that clock, and not the uptime. The uptime stands still while
/// the Core does not run, and goes on where it was after that: a crash takes what was not saved, [`SAVE_INTERVAL`] at
/// most. Where a [`Moment`] has the uptime that was last saved, the time is over early by as much at most. The distance
/// of the wall clock counts in both directions, so one that is put right after it was far ahead does not begin the
/// count again.
pub(crate) fn has_lasted(since: Moment, now: Moment, time: Duration) -> bool {
    let by_wall = now.wall.as_millis().abs_diff(since.wall.as_millis());
    let by_uptime = now.uptime.saturating_sub(since.uptime);
    by_wall.max(by_uptime) >= millis(time)
}

/// How far `wall` is from `reference` beside `elapsed`, which passed since, in milliseconds.
fn drift(wall: UtcMillis, reference: UtcMillis, elapsed: u64) -> u128 {
    let moved = i128::from(wall.as_millis()) - i128::from(reference.as_millis());
    (moved - i128::from(elapsed)).unsigned_abs()
}

/// What one deadline has accumulated at `uptime`.
fn accumulated(deadline: &NewDeadline, uptime: u64) -> u64 {
    uptime.saturating_sub(deadline.uptime_start)
}

/// True when the clocks of `deadline`, a security delay, differ too much to be trusted.
fn disagrees(deadline: &NewDeadline, wall: UtcMillis, uptime: u64) -> bool {
    let elapsed = accumulated(deadline, uptime);
    // The end and the time the uptime still lacks are both counted from now.
    let lacks = i128::from(deadline.duration) - i128::from(elapsed);
    let left = i128::from(deadline.wall_deadline.as_millis()) - i128::from(wall.as_millis());
    (left - lacks).unsigned_abs() > DELAY_DISAGREEMENT_THRESHOLD.as_millis()
}

fn is_over(deadline: &NewDeadline, wall: UtcMillis, uptime: u64, suspended: bool) -> bool {
    let by_wall = wall >= deadline.wall_deadline;
    let by_uptime = accumulated(deadline, uptime) >= deadline.duration;
    if deadline.kind.is_security_delay() {
        !suspended && by_wall && by_uptime
    } else {
        by_wall || by_uptime
    }
}

/// What a turn did, to be told to [`Timekeeper::committed`] once it is committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Turn {
    /// A suspension lasts.
    pub(crate) suspended: bool,
    /// The doubt this turn dealt with.
    pub(crate) doubt: Option<SuspensionCause>,
    /// The clocks were saved, as read at this moment of the monotonic one.
    pub(crate) saved: Option<Duration>,
}

/// Why the clocks came in doubt, and how the wall clock moved.
#[derive(Clone, Copy, Debug)]
struct Doubt {
    cause: SuspensionCause,
    moved: ClockMove,
}

/// Both movements, the later one second. Those that were measured add up, so that a small one does not hide the one
/// before it, and a clock that was put right again shows that it was.
fn in_all(earlier: ClockMove, later: ClockMove) -> ClockMove {
    let by = |moved: ClockMove| {
        let before = moved.before.filter(|_| moved.is_measured)?;
        Some(moved.after.as_millis() - before.as_millis())
    };
    let total = by(earlier).zip(by(later)).map(|(one, two)| one + two);
    let measured = total
        .and_then(|total| UtcMillis::from_millis(later.after.as_millis().checked_sub(total)?).ok());
    ClockMove {
        before: measured.or(earlier.before).or(later.before),
        after: later.after,
        is_measured: measured.is_some(),
    }
}

/// What the Core knows of its clocks beside `core.db`. Nothing here changes for a transaction that
/// was not committed.
#[derive(Debug)]
pub(crate) struct Timekeeper {
    /// The accumulated uptime saved in `core.db` as it was opened.
    resumed_uptime: u64,
    /// The clocks at that moment.
    resumed: ClockReading,
    /// The clocks from which their next movement is measured.
    trusted: ClockReading,
    /// The monotonic clock at the last save.
    saved: Duration,
    /// Why the clocks came in doubt, from the reading that showed it until a turn that dealt with it is
    /// committed: a failed write does not lose it.
    doubt: Option<Doubt>,
    /// How the wall clock went on from the last time `core.db` saw it to this opening, until a turn is
    /// committed: a suspension that lasts takes it in, since nobody measured it.
    across_stop: Option<ClockMove>,
    /// Names the last doubt, for an acknowledgement to say which state it is about: a random number as this
    /// Core opened `core.db`, and one more at each doubt. A state shown before a restart is so not taken
    /// for one shown after it.
    last_doubt: u64,
}

/// What is told of a doubt.
fn doubt_alert(cause: SuspensionCause, suspended: bool) -> Alert {
    if suspended {
        AdultsAlert::SecurityDelaysSuspended { cause }.into()
    } else {
        InstanceAdminAlert::ClocksMoved { cause }.into()
    }
}

impl Turn {
    /// The alert this turn raised.
    pub(crate) fn alert(&self) -> Option<Alert> {
        self.doubt.map(|cause| doubt_alert(cause, self.suspended))
    }
}

impl Timekeeper {
    /// Goes on from `row`, what `core.db` holds, at `now`. `first_doubt` is random, for the name of the last
    /// doubt.
    pub(crate) fn resume(row: ClockRow, now: ClockReading, first_doubt: u64) -> Self {
        let is_behind = drift(now.wall, row.wall_seen, 0) > CLOCK_JUMP_THRESHOLD.as_millis()
            && now.wall < row.wall_seen;
        let across_stop = ClockMove {
            before: Some(row.wall_seen),
            after: now.wall,
            is_measured: false,
        };
        Self {
            resumed_uptime: row.uptime,
            resumed: now,
            trusted: now,
            saved: now.monotonic,
            doubt: is_behind.then_some(Doubt {
                cause: SuspensionCause::ClockBehind,
                moved: across_stop,
            }),
            across_stop: Some(across_stop),
            last_doubt: first_doubt,
        }
    }

    /// Looks for a movement of the clocks up to `now` that puts them in doubt; the next one is measured
    /// from there. Called at each reading, before anything is decided from it.
    pub(crate) fn observe(&mut self, now: ClockReading) {
        let elapsed = millis(now.monotonic.saturating_sub(self.trusted.monotonic));
        let drift = drift(now.wall, self.trusted.wall, elapsed);
        if drift > CLOCK_JUMP_THRESHOLD.as_millis() {
            let expected = later(self.trusted.wall, elapsed);
            let moved = ClockMove {
                before: Some(expected),
                after: now.wall,
                is_measured: true,
            };
            let doubt = Doubt {
                cause: SuspensionCause::ClockJump,
                moved,
            };
            self.doubt = Some(self.doubt.map_or(doubt, |earlier| Doubt {
                moved: in_all(earlier.moved, moved),
                ..earlier
            }));
            self.trusted = now;
            self.last_doubt = self.last_doubt.saturating_add(1);
        }
    }

    /// True while a doubt waits to be written.
    pub(crate) fn is_in_doubt(&self) -> bool {
        self.doubt.is_some()
    }

    /// See the field.
    pub(crate) fn last_doubt(&self) -> u64 {
        self.last_doubt
    }

    fn uptime(&self, now: ClockReading) -> u64 {
        let since = now.monotonic.saturating_sub(self.resumed.monotonic);
        self.resumed_uptime.saturating_add(millis(since))
    }

    /// `now`, for a time that is counted from there ([`has_lasted`]).
    pub(crate) fn moment(&self, now: ClockReading) -> Moment {
        Moment {
            wall: now.wall,
            uptime: self.uptime(now),
        }
    }

    fn save(&self, tables: &CoreTables<'_>, now: ClockReading) -> Result<()> {
        tables.set_clock(ClockRow {
            uptime: self.uptime(now),
            wall_seen: now.wall,
        })
    }

    /// The deadline of `row` as it stands at `now`: for an expiry, by the clocks as well as by what was
    /// written.
    pub(crate) fn deadline(&self, row: &DeadlineRow, now: ClockReading) -> Deadline {
        let deadline = &row.deadline;
        let has_expired = !deadline.kind.is_security_delay()
            && (self.is_in_doubt() || is_over(deadline, now.wall, self.uptime(now), false));
        Deadline {
            id: row.id,
            kind: deadline.kind,
            subject: deadline.subject,
            ends_at: deadline.wall_deadline,
            is_over: row.is_over || has_expired,
        }
    }

    /// Deals with a doubt: suspends the security delays, if one is pending, and ends every expiry. Ends
    /// the deadlines that are over, and saves the uptime when it is due, or anyway when `must_save`.
    pub(crate) fn turn(
        &self,
        tables: &CoreTables<'_>,
        now: ClockReading,
        must_save: bool,
    ) -> Result<Turn> {
        let uptime = self.uptime(now);
        let pending: Vec<DeadlineRow> = tables
            .deadlines()?
            .into_iter()
            .filter(|row| !row.is_over)
            .collect();
        let lasting = tables.open_suspension()?;
        let disagreement = || {
            pending
                .iter()
                .map(|row| &row.deadline)
                .any(|deadline| {
                    deadline.kind.is_security_delay() && disagrees(deadline, now.wall, uptime)
                })
                .then_some(Doubt {
                    cause: SuspensionCause::DelayDisagreement,
                    moved: ClockMove {
                        before: None,
                        after: now.wall,
                        is_measured: false,
                    },
                })
        };
        // The disagreement that began a suspension lasts as long as it does. What comes to it while the Core is
        // stopped is new.
        let long_stop = || {
            let moved = self.across_stop?;
            let from = moved.before?;
            (drift(moved.after, from, 0) > DELAY_DISAGREEMENT_THRESHOLD.as_millis()).then_some(
                Doubt {
                    cause: SuspensionCause::DelayDisagreement,
                    moved,
                },
            )
        };
        let doubt = match lasting {
            Some(_) => self.doubt.or_else(long_stop),
            None => self.doubt.or_else(disagreement),
        };
        let holds = pending
            .iter()
            .any(|row| row.deadline.kind.is_security_delay());
        let suspended = lasting.is_some() || (doubt.is_some() && holds);
        if let Some(row) = lasting {
            let doubted = doubt.map(|doubt| doubt.moved);
            let since = self.across_stop.into_iter().chain(doubted);
            let moved = since.fold(row.moved, in_all);
            if moved != row.moved {
                tables.clock_moved(row.id, moved)?;
            }
        }
        if let Some(Doubt { cause, moved }) = doubt {
            if lasting.is_none() && suspended {
                tables.suspend(cause, moved)?;
            }
            queue::raise(tables, &doubt_alert(cause, suspended), 1, now.wall)?;
        }
        let mut ended = false;
        for row in &pending {
            let is_doubtful = doubt.is_some() && !row.deadline.kind.is_security_delay();
            if is_doubtful || is_over(&row.deadline, now.wall, uptime, suspended) {
                tables.end_deadline(row.id)?;
                ended = true;
            }
        }
        let is_due = now.monotonic.saturating_sub(self.saved) >= SAVE_INTERVAL;
        let saves = must_save || is_due || doubt.is_some() || ended;
        if saves {
            self.save(tables, now)?;
        }
        Ok(Turn {
            suspended,
            doubt: doubt.map(|doubt| doubt.cause),
            saved: saves.then_some(now.monotonic),
        })
    }

    /// The turn was committed.
    pub(crate) fn committed(&mut self, turn: Turn) {
        self.doubt = None;
        self.across_stop = None;
        if let Some(saved) = turn.saved {
            self.saved = saved;
        }
    }

    /// Stores `start`, from `now`; `None` when a deadline of its kind already runs for its subject,
    /// or is over and not settled. An unlock window replaces the member's own.
    pub(crate) fn start(
        &self,
        tables: &CoreTables<'_>,
        now: ClockReading,
        start: StartDeadline,
    ) -> Result<Option<DeadlineId>> {
        let parts = start.parts();
        let Parts { kind, subject, .. } = parts;
        if kind == DeadlineKind::UnlockWindow {
            for row in tables.deadlines()? {
                if row.deadline.kind == kind && row.deadline.subject == subject {
                    tables.remove_deadline(row.id)?;
                }
            }
        }
        self.insert(tables, now, parts)
    }

    /// Stores both deadlines of the addition of `member`, whom the adult `by` added, from `now`: the delay in which an
    /// adult may refuse them, and the longest it goes on. False when one of them is kept, and the caller then commits
    /// neither.
    pub(crate) fn start_addition(
        &self,
        tables: &CoreTables<'_>,
        now: ClockReading,
        member: Id,
        by: Id,
    ) -> Result<bool> {
        let delay = StartDeadline::AdultVeto { change: member, by };
        let cap = Parts {
            kind: DeadlineKind::AdultVetoCap,
            subject: member,
            duration: ADULT_VETO_CAP,
            gained_by: Some(by),
        };
        let delay = self.insert(tables, now, delay.parts())?;
        Ok(delay.is_some() && self.insert(tables, now, cap)?.is_some())
    }

    /// Stores both deadlines of the recovery of `member`, from `now`; `None` when one of them is kept, and
    /// the caller then commits neither.
    pub(crate) fn start_recovery(
        &self,
        tables: &CoreTables<'_>,
        now: ClockReading,
        member: Id,
    ) -> Result<Option<RecoveryDeadlines>> {
        let of_member = |kind, duration| Parts {
            kind,
            subject: member,
            duration,
            gained_by: Some(member),
        };
        let wait = of_member(DeadlineKind::RecoveryWait, RECOVERY_WAIT);
        let wait = self.insert(tables, now, wait)?;
        let cap = of_member(DeadlineKind::RecoveryCap, RECOVERY_CAP);
        let cap = self.insert(tables, now, cap)?;
        Ok(wait
            .zip(cap)
            .map(|(wait, cap)| RecoveryDeadlines { wait, cap }))
    }

    fn insert(
        &self,
        tables: &CoreTables<'_>,
        now: ClockReading,
        Parts {
            kind,
            subject,
            duration,
            gained_by,
        }: Parts,
    ) -> Result<Option<DeadlineId>> {
        let duration = millis(duration);
        tables.insert_deadline(&NewDeadline {
            kind,
            subject,
            duration,
            wall_deadline: later(now.wall, duration),
            uptime_start: self.uptime(now),
            gained_by,
        })
    }

    /// Ends the suspension `id`, acknowledged at `now` by `by`, and tells every adult, also whether a delay
    /// that was held up `is_own` of theirs; false, and nothing changes, when it does not last.
    pub(crate) fn acknowledge(
        &self,
        tables: &CoreTables<'_>,
        now: ClockReading,
        id: SuspensionId,
        by: Acknowledger,
        is_own: bool,
    ) -> Result<bool> {
        if !tables.acknowledge(id, now.wall, by)? {
            return Ok(false);
        }
        let alert = AdultsAlert::SuspensionAcknowledged { by, is_own };
        queue::raise(tables, &alert.into(), 1, now.wall)?;
        let uptime = self.uptime(now);
        for row in tables.deadlines()? {
            if !row.is_over && row.deadline.kind.is_security_delay() {
                let lacks = row
                    .deadline
                    .duration
                    .saturating_sub(accumulated(&row.deadline, uptime));
                tables.move_deadline(row.id, later(now.wall, lacks))?;
            }
        }
        self.save(tables, now)?;
        Ok(true)
    }

    /// The acknowledgement at `now` was committed: the clocks are trusted as they are.
    pub(crate) fn acknowledged(&mut self, now: ClockReading) {
        self.trusted = now;
        self.saved = now.monotonic;
    }
}

/// What starts the delay of an addition in a transaction that stores more.
pub(crate) struct Delays<'a> {
    pub(crate) time: &'a Timekeeper,
    pub(crate) now: ClockReading,
}

impl Delays<'_> {
    /// Stores that `member`, whom the adult `by` added, enrolled at `enrolled`, and starts their delay. It does not start
    /// where `by` was suspended meanwhile: another adult has to answer for them first.
    pub(crate) fn enroll_addition(
        &self,
        tables: &CoreTables<'_>,
        member: Id,
        by: Id,
        enrolled: Moment,
    ) -> Result<()> {
        let now = tables.moment(self.now.wall)?;
        tables.set_addition_enrolled(member, enrolled, now)?;
        if tables.is_suspended(by)? {
            return Ok(());
        }
        self.start_addition(tables, member, by)
    }

    /// Both deadlines of `member`, neither of which is there.
    fn start_addition(&self, tables: &CoreTables<'_>, member: Id, by: Id) -> Result<()> {
        let is_started = self.time.start_addition(tables, self.now, member, by)?;
        let is_there = || std::io::Error::other("the delay of an addition is there already");
        is_started
            .then_some(())
            .ok_or_else(|| vilicus_storage::Error::Io(is_there()))
    }

    /// Has the adult `by` answer for the addition of `member` from now on, whose delay begins anew, as at their enrollment:
    /// whoever is told of it has all of it to refuse them.
    pub(crate) fn answer_for_addition(
        &self,
        tables: &CoreTables<'_>,
        member: Id,
        by: Id,
    ) -> Result<()> {
        end_addition(tables, member)?;
        tables.set_addition_adder(member, by, tables.moment(self.now.wall)?)?;
        self.start_addition(tables, member, by)
    }
}

/// Forgets the delay of the addition of `member`, if it is there: a suspension may have ended it.
pub(crate) fn end_addition(tables: &CoreTables<'_>, member: Id) -> Result<()> {
    for row in tables.deadlines()? {
        let DeadlineRow { deadline, .. } = &row;
        let is_of_it = matches!(
            deadline.kind,
            DeadlineKind::AdultVeto | DeadlineKind::AdultVetoCap
        );
        if is_of_it && deadline.subject == member {
            tables.remove_deadline(row.id)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
