//! Story 5.2, AC2 and AC4: when a deadline is over, and what suspends the security delays, on clocks
//! the tests set, over restarts and crashes of the Core.

use std::path::{Path, PathBuf};

use vilicus_storage::{CoreStore, Error, SuspensionRow, create_core, open_core};
use vilicus_types::{TimeZoneName, UNLOCK_WINDOW_DEFAULT};

use super::*;
use crate::clock::Clocks;
use crate::clock::testing::SetClocks;
use crate::core_db::tests::seal;
use crate::record::tests::{KEY, noon, scratch_dir};
use crate::record::tests_call::{ella, noe};

const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(60 * 60);
const INSTANT: Duration = Duration::from_millis(1);

fn signed(time: Duration) -> i64 {
    i64::try_from(time.as_millis()).expect("a short time")
}

/// `core.db` on a host whose clocks the test sets. Dropping the store is a crash: nothing is saved.
struct Host {
    directory: PathBuf,
    clocks: SetClocks,
    store: CoreStore,
    time: Timekeeper,
}

fn resumed(directory: &Path, clocks: &SetClocks) -> (CoreStore, Timekeeper) {
    let mut store = open_core(directory, &KEY, seal()).expect("opened");
    let row = store
        .transaction(|tables| tables.clock())
        .expect("the clocks");
    (store, Timekeeper::resume(row, clocks.read(), 0))
}

impl Host {
    fn new(label: &str) -> Self {
        let directory = scratch_dir(label);
        let clocks = SetClocks::at(noon());
        let zone = TimeZoneName::parse("UTC").expect("a name");
        create_core(&directory, &KEY, seal(), &zone, Some(0), noon())
            .expect("created")
            .close()
            .expect("closed");
        let (store, time) = resumed(&directory, &clocks);
        Self {
            directory,
            clocks,
            store,
            time,
        }
    }

    fn within<T>(
        &mut self,
        work: impl FnOnce(&Timekeeper, &CoreTables<'_>, ClockReading) -> Result<T>,
    ) -> T {
        let now = self.clocks.read();
        let Self { store, time, .. } = self;
        store
            .transaction(|tables| work(time, tables, now))
            .expect("committed")
    }

    /// One turn, as the writer of `core.db` makes it.
    fn turn_with(&mut self, must_save: bool) -> Turn {
        self.time.observe(self.clocks.read());
        let turn = self.within(|time, tables, now| time.turn(tables, now, must_save));
        self.time.committed(turn);
        turn
    }

    fn turn(&mut self) -> Turn {
        self.turn_with(false)
    }

    /// `time` passes on both clocks, then a turn.
    fn pass(&mut self, time: Duration) -> Turn {
        self.clocks.pass(time);
        self.turn()
    }

    /// The Core crashed, and starts again after `off`, `moved` milliseconds away on the wall clock.
    fn crash(&mut self, off: Duration, moved: i64) -> Turn {
        self.clocks.restart_after(off);
        self.clocks.move_wall(moved);
        (self.store, self.time) = resumed(&self.directory, &self.clocks);
        self.turn_with(true)
    }

    /// The Core stops in order, and starts again after `off`.
    fn restart(&mut self, off: Duration) -> Turn {
        self.turn_with(true);
        self.crash(off, 0)
    }

    fn start(&mut self, start: StartDeadline) -> DeadlineId {
        self.within(|time, tables, now| time.start(tables, now, start))
            .expect("no such deadline yet")
    }

    fn veto(&mut self) -> DeadlineId {
        self.start(StartDeadline::AdultVeto {
            change: ella(),
            by: ella(),
        })
    }

    fn recovery(&mut self) -> RecoveryDeadlines {
        self.within(|time, tables, now| time.start_recovery(tables, now, ella()))
            .expect("no recovery yet")
    }

    fn deadlines(&mut self) -> Vec<Deadline> {
        let now = self.clocks.read();
        self.time.observe(now);
        let rows = self.within(|_, tables, _| tables.deadlines());
        rows.iter()
            .map(|row| self.time.deadline(row, now))
            .collect()
    }

    fn deadline(&mut self, id: DeadlineId) -> Deadline {
        self.deadlines()
            .into_iter()
            .find(|deadline| deadline.id == id)
            .expect("kept")
    }

    fn is_over(&mut self, id: DeadlineId) -> bool {
        self.deadline(id).is_over
    }

    fn uptime(&mut self) -> u64 {
        self.within(|_, tables, _| tables.clock()).uptime
    }

    fn suspensions(&mut self) -> Vec<SuspensionRow> {
        self.within(|_, tables, _| tables.suspensions())
    }

    fn acknowledge(&mut self) {
        self.acknowledge_as(Acknowledger::Adult(noe()));
    }

    fn acknowledge_as(&mut self, by: Acknowledger) {
        let open = self
            .within(|_, tables, _| tables.open_suspension())
            .expect("a suspension");
        assert!(self.within(|time, tables, now| time.acknowledge(tables, now, open.id, by, false)));
        self.time.acknowledged(self.clocks.read());
    }
}

#[test]
fn each_deadline_lasts_what_its_kind_says() {
    let mut host = Host::new("deadline-lengths");
    let length = UnlockWindowLength::new(UNLOCK_WINDOW_DEFAULT).expect("in bounds");
    let member = ella();
    for (start, kind, lasts) in [
        (
            StartDeadline::AdultVeto {
                change: member,
                by: member,
            },
            DeadlineKind::AdultVeto,
            ADULT_VETO_DELAY,
        ),
        (
            StartDeadline::RequestExpiry { request: member },
            DeadlineKind::RequestExpiry,
            REQUEST_LIFETIME,
        ),
        (
            StartDeadline::UnlockWindow { member, length },
            DeadlineKind::UnlockWindow,
            UNLOCK_WINDOW_DEFAULT,
        ),
    ] {
        let id = host.start(start);
        let deadline = host.deadline(id);
        assert_eq!((deadline.kind, deadline.subject), (kind, member));
        assert_eq!(
            deadline.ends_at.as_millis() - noon().as_millis(),
            signed(lasts),
            "{kind}"
        );
        assert!(!deadline.is_over);
    }
    let recovery = host.recovery();
    for (id, kind, lasts) in [
        (recovery.wait, DeadlineKind::RecoveryWait, RECOVERY_WAIT),
        (recovery.cap, DeadlineKind::RecoveryCap, RECOVERY_CAP),
    ] {
        let deadline = host.deadline(id);
        assert_eq!((deadline.kind, deadline.subject), (kind, member));
        assert_eq!(deadline.ends_at, later(noon(), millis(lasts)));
    }
}

#[test]
fn an_unlock_window_has_bounds() {
    assert_eq!(UnlockWindowLength::new(Duration::ZERO), None);
    assert_eq!(UnlockWindowLength::new(SECOND - INSTANT), None);
    assert_eq!(UnlockWindowLength::new(UNLOCK_WINDOW_MAX + INSTANT), None);
    for length in [SECOND, UNLOCK_WINDOW_MAX] {
        let window = UnlockWindowLength::new(length).expect("in bounds");
        assert_eq!(window.as_duration(), length);
    }
}

#[test]
fn a_deadline_is_started_once_and_an_unlock_window_is_replaced() {
    let mut host = Host::new("deadline-once");
    let veto = host.veto();
    let again = StartDeadline::AdultVeto {
        change: ella(),
        by: ella(),
    };
    assert_eq!(
        host.within(|time, tables, now| time.start(tables, now, again)),
        None
    );
    host.pass(ADULT_VETO_DELAY);
    assert_eq!(
        host.within(|time, tables, now| time.start(tables, now, again)),
        None,
        "over, and not settled"
    );

    let window = |length| StartDeadline::UnlockWindow {
        member: ella(),
        length: UnlockWindowLength::new(length).expect("in bounds"),
    };
    host.start(window(HOUR));
    let second = host.start(window(2 * HOUR));
    let kept: Vec<_> = host.deadlines().iter().map(|kept| kept.id).collect();
    assert_eq!(kept, [veto, second]);
}

/// AC2: over exactly when both clocks reached the end, and it stays so over a restart.
#[test]
fn a_security_delay_ends_when_both_clocks_say_so() {
    let mut host = Host::new("deadline-both");
    let veto = host.veto();
    host.pass(ADULT_VETO_DELAY - INSTANT);
    assert!(!host.is_over(veto));
    host.pass(INSTANT);
    assert!(host.is_over(veto));
    host.crash(MINUTE, 0);
    assert!(host.is_over(veto));
}

/// The uptime alone ends nothing: a clock put back within the threshold is waited for.
#[test]
fn a_security_delay_waits_for_a_wall_clock_a_little_behind() {
    let mut host = Host::new("deadline-wall-behind");
    let veto = host.veto();
    let behind = 30 * SECOND;
    host.clocks.move_wall(-signed(behind));
    assert!(!host.pass(ADULT_VETO_DELAY).suspended);
    assert!(!host.is_over(veto));
    host.pass(behind);
    assert!(host.is_over(veto));
}

/// Time while the Core is stopped is on the wall clock only.
#[test]
fn a_restart_in_the_middle_keeps_what_passed_and_adds_nothing() {
    let mut host = Host::new("deadline-restart");
    let veto = host.veto();
    host.pass(10 * HOUR);
    let off = 10 * MINUTE;
    host.restart(off);
    host.pass(14 * HOUR - off);
    assert!(!host.is_over(veto), "the wall clock alone says so");
    host.pass(off - INSTANT);
    assert!(!host.is_over(veto));
    host.pass(INSTANT);
    assert!(host.is_over(veto));
    assert!(host.suspensions().is_empty());
}

/// A crash between two saves loses what passed since the first, and adds nothing.
#[test]
fn a_crash_between_two_saves_never_counts_time_that_did_not_pass() {
    let mut host = Host::new("deadline-crash");
    let veto = host.veto();
    host.pass(SAVE_INTERVAL);
    let saved = host.uptime();
    assert_eq!(saved, millis(SAVE_INTERVAL), "saved when due");
    host.pass(SAVE_INTERVAL - INSTANT);
    assert_eq!(host.uptime(), saved, "not saved before it is due");
    host.crash(SECOND, 0);
    assert_eq!(host.uptime(), saved);

    // Crash after crash, the uptime never gets ahead of the time the Core ran.
    let mut ran = host.uptime();
    for step in 1..40_u32 {
        let run = SECOND * (step * 7 % 90);
        host.pass(run);
        ran += millis(run);
        host.crash(SECOND * (step % 3), 0);
        assert!(host.uptime() <= ran, "{step}");
    }
    assert!(!host.is_over(veto));
}

/// A deadline started after the last save lasts longer after a crash, never less.
#[test]
fn a_crash_right_after_a_start_shortens_nothing() {
    let mut host = Host::new("deadline-crash-start");
    host.pass(30 * SECOND);
    let veto = host.veto();
    host.crash(SECOND, 0);
    host.pass(ADULT_VETO_DELAY - INSTANT);
    assert!(!host.is_over(veto));
    host.pass(31 * SECOND);
    assert!(host.is_over(veto));
}

/// AC4: a clock set forward ends nothing. The suspension lasts over restarts until it is
/// acknowledged, and what the delay still lacks is then counted from there.
#[test]
fn a_clock_set_forward_suspends_the_security_delays() {
    let mut host = Host::new("suspend-forward");
    let veto = host.veto();
    host.pass(4 * HOUR);
    host.clocks.move_wall(signed(20 * HOUR));
    let turn = host.turn();
    assert_eq!(turn.doubt, Some(SuspensionCause::ClockJump));
    assert!(turn.suspended && !host.is_over(veto));

    let alerts = host.within(|_, tables, _| queue::all(tables));
    let cause = SuspensionCause::ClockJump;
    assert_eq!(alerts.len(), 1);
    assert_eq!(
        alerts[0].alert,
        AdultsAlert::SecurityDelaysSuspended { cause }.into()
    );

    let turn = host.pass(30 * HOUR);
    assert!(turn.suspended && turn.doubt.is_none(), "one suspension");
    assert!(!host.is_over(veto), "both clocks say so, nobody has");
    assert!(host.restart(SECOND).suspended);
    assert!(!host.is_over(veto));
    assert_eq!(host.suspensions().len(), 1);
}

#[test]
fn an_acknowledgement_counts_what_a_delay_still_lacks_from_then() {
    let mut host = Host::new("suspend-acknowledge");
    let veto = host.veto();
    host.pass(4 * HOUR);
    host.clocks.move_wall(signed(48 * HOUR));
    host.turn();
    host.pass(HOUR);
    host.acknowledge();
    let left = ADULT_VETO_DELAY - 5 * HOUR;
    let ends_at = host.deadline(veto).ends_at;
    assert_eq!(ends_at, later(host.clocks.read().wall, millis(left)));
    assert!(!host.pass(left - INSTANT).suspended);
    assert!(!host.is_over(veto));
    host.pass(INSTANT);
    assert!(host.is_over(veto));

    let suspension = host.suspensions()[0];
    let (_, by) = suspension.acknowledged.expect("acknowledged");
    assert_eq!(by, Acknowledger::Adult(noe()));
}

/// Review H1: the recovery of the only adult, who can acknowledge nothing, is held by a long stop and
/// let on by the instance admin, whom every adult is told of. It lasts its whole duration of uptime,
/// and so does a delay started during the suspension, on the wrong clock.
#[test]
fn the_instance_admin_lets_a_held_recovery_go_on() {
    let mut host = Host::new("suspend-admin");
    let cap = host.recovery().cap;
    host.pass(10 * HOUR);
    let off = 30 * HOUR;
    assert!(host.restart(off).suspended);
    host.pass(5 * HOUR);
    host.clocks.move_wall(-signed(400 * HOUR));
    host.turn();
    let during = host.veto();
    host.pass(3 * HOUR);
    host.pass(RECOVERY_CAP);
    assert!(!host.is_over(cap) && !host.is_over(during), "held");

    let mut host = Host::new("suspend-admin-early");
    let cap = host.recovery().cap;
    host.pass(10 * HOUR);
    host.restart(off);
    host.clocks.move_wall(-signed(400 * HOUR));
    host.turn();
    let during = host.veto();
    host.pass(8 * HOUR);
    host.acknowledge_as(Acknowledger::InstanceAdmin);
    let (_, by) = host.suspensions()[0].acknowledged.expect("acknowledged");
    assert_eq!(by, Acknowledger::InstanceAdmin);
    let alerts = host.within(|_, tables, _| queue::all(tables));
    let told = Alert::from(AdultsAlert::SuspensionAcknowledged { by, is_own: false });
    assert_eq!(alerts.last().map(|last| &last.alert), Some(&told));

    let now = host.clocks.read().wall;
    for (id, lacks) in [
        (during, ADULT_VETO_DELAY - 8 * HOUR),
        (cap, RECOVERY_CAP - ADULT_VETO_DELAY + 8 * HOUR - 18 * HOUR),
    ] {
        if id == during {
            assert_eq!(host.deadline(id).ends_at, later(now, millis(lacks)));
        }
        assert!(!host.pass(lacks - INSTANT).suspended);
        assert!(!host.is_over(id), "{id:?}");
        host.pass(INSTANT);
        assert!(host.is_over(id), "{id:?}");
    }
}

#[test]
fn a_clock_set_back_suspends_and_an_acknowledgement_does_not_lengthen() {
    let mut host = Host::new("suspend-back");
    let veto = host.veto();
    host.pass(23 * HOUR);
    host.clocks.move_wall(-signed(300 * HOUR));
    assert_eq!(host.turn().doubt, Some(SuspensionCause::ClockJump));
    host.acknowledge();
    host.pass(HOUR - INSTANT);
    assert!(!host.is_over(veto));
    host.pass(INSTANT);
    assert!(host.is_over(veto));
}

/// The threshold itself is tolerated, in both directions, and small steps add up.
#[test]
fn the_wall_clock_may_move_by_the_threshold_in_all() {
    let threshold = signed(CLOCK_JUMP_THRESHOLD);
    for direction in [1, -1] {
        let mut host = Host::new("suspend-threshold");
        host.veto();
        host.clocks.move_wall(direction * threshold);
        assert!(!host.pass(HOUR).suspended, "{direction}");
        host.clocks.move_wall(direction);
        assert!(host.turn().suspended, "{direction}");

        let mut host = Host::new("suspend-steps");
        host.veto();
        for _ in 0..6 {
            host.clocks.move_wall(direction * threshold / 6);
            assert!(!host.pass(MINUTE).suspended, "{direction}");
        }
        host.clocks.move_wall(direction * threshold / 6);
        assert!(host.pass(MINUTE).suspended, "{direction}");
    }
}

/// AC4: a very long stop, or a clock changed during one, is seen by the clocks of a pending delay.
#[test]
fn a_long_stop_suspends_what_was_pending() {
    let mut host = Host::new("suspend-stop");
    let veto = host.veto();
    assert!(!host.restart(DELAY_DISAGREEMENT_THRESHOLD).suspended);
    assert_eq!(
        host.restart(INSTANT).doubt,
        Some(SuspensionCause::DelayDisagreement)
    );
    host.pass(ADULT_VETO_DELAY);
    assert!(!host.is_over(veto));
    host.acknowledge();
    host.turn();
    assert!(host.is_over(veto), "the time did pass, Core running");
}

/// Without a pending security delay a long stop puts nothing in doubt.
#[test]
fn a_long_stop_suspends_nothing_by_itself() {
    let mut host = Host::new("stop-nothing-pending");
    let request = host.start(StartDeadline::RequestExpiry { request: ella() });
    assert!(!host.restart(1_000 * HOUR).suspended);
    assert!(host.is_over(request));
}

/// Review L5: with no security delay pending a doubt is told to the instance admin and suspends nothing,
/// whichever way it was found; the clocks are then taken as they are.
#[test]
fn a_doubt_with_nothing_pending_suspends_nothing() {
    let mut host = Host::new("doubt-nothing-pending");
    let settled = host.veto();
    host.pass(ADULT_VETO_DELAY);
    assert!(host.is_over(settled), "over, so held by nothing");
    for (moved, cause) in [
        (signed(HOUR), SuspensionCause::ClockJump),
        (-signed(2 * HOUR), SuspensionCause::ClockJump),
    ] {
        host.clocks.move_wall(moved);
        let turn = host.turn();
        assert_eq!((turn.suspended, turn.doubt), (false, Some(cause)));
        assert_eq!(host.pass(SECOND).doubt, None, "told once");
    }
    let turn = host.crash(SECOND, -signed(HOUR));
    let cause = SuspensionCause::ClockBehind;
    assert_eq!((turn.suspended, turn.doubt), (false, Some(cause)));
    assert!(host.suspensions().is_empty());
    let alerts = host.within(|_, tables, _| queue::all(tables));
    let told: Vec<_> = alerts
        .into_iter()
        .map(|one| (one.alert, one.times))
        .collect();
    let moved = |cause| Alert::from(InstanceAdminAlert::ClocksMoved { cause });
    assert_eq!(
        told,
        [
            (moved(SuspensionCause::ClockJump), 2),
            (moved(SuspensionCause::ClockBehind), 1)
        ]
    );
}

/// Review L5: a delay started right after a jump, before or after the turn that found it, lasts its
/// whole duration; and one started beside a wrong clock is not over when that one is put right.
#[test]
fn a_delay_started_after_a_jump_never_ends_early() {
    for moved in [signed(48 * HOUR), -signed(48 * HOUR)] {
        for turned in [false, true] {
            let mut host = Host::new("start-after-jump");
            host.pass(HOUR);
            host.clocks.move_wall(moved);
            if turned {
                assert!(!host.turn().suspended);
            }
            let veto = host.veto();
            let is_held = host.pass(ADULT_VETO_DELAY - INSTANT).suspended;
            assert_eq!(is_held, !turned, "a doubt older than the turn holds it");
            assert!(!host.is_over(veto));
            host.pass(INSTANT);
            assert_eq!(host.is_over(veto), turned);

            let mut host = Host::new("start-beside-wrong-clock");
            host.clocks.move_wall(moved);
            host.turn();
            let veto = host.veto();
            host.clocks.move_wall(-moved);
            assert!(host.turn().suspended);
            host.acknowledge();
            host.pass(ADULT_VETO_DELAY - INSTANT);
            assert!(!host.is_over(veto));
            host.pass(INSTANT);
            assert!(host.is_over(veto));
        }
    }
}

/// A host without a battery-backed clock starts in the past, then gets the time from the network.
#[test]
fn a_clock_behind_at_start_suspends_until_acknowledged() {
    let mut host = Host::new("suspend-behind");
    let veto = host.veto();
    host.pass(HOUR);
    let years = signed(20_000 * HOUR);
    assert_eq!(
        host.crash(MINUTE, -years).doubt,
        Some(SuspensionCause::ClockBehind)
    );
    host.pass(30 * SECOND);
    host.clocks.move_wall(years);
    let turn = host.turn();
    assert!(turn.suspended && turn.doubt == Some(SuspensionCause::ClockJump));
    assert_eq!(host.suspensions().len(), 1, "one to acknowledge");
    host.acknowledge();
    assert!(!host.turn().suspended);
    host.pass(23 * HOUR);
    assert!(host.is_over(veto));
}

/// A clock moved a little at each of many restarts, by less than one start can see: the delay still
/// takes its whole uptime, and what adds up is found.
#[test]
fn small_moves_over_many_restarts_gain_nothing() {
    for direction in [1, -1] {
        let mut host = Host::new("restarts-small-moves");
        let veto = host.veto();
        let step = signed(CLOCK_JUMP_THRESHOLD) - 1;
        let mut suspended_at = None;
        for restart in 0..23 * 6 {
            host.pass(10 * MINUTE);
            host.turn_with(true);
            let turn = host.crash(Duration::ZERO, direction * step);
            if turn.suspended {
                suspended_at.get_or_insert(restart);
            }
            assert!(!host.is_over(veto), "{direction}, {restart}");
        }
        assert_eq!(suspended_at, Some(60), "an hour in all, {direction}");
    }
}

/// An NTP correction within the threshold, before the Core starts or after, asks nobody anything.
#[test]
fn a_small_correction_at_start_suspends_nothing() {
    let mut host = Host::new("ntp-small");
    host.veto();
    host.pass(HOUR);
    let threshold = signed(CLOCK_JUMP_THRESHOLD);
    assert!(!host.crash(Duration::ZERO, -threshold).suspended);
    host.clocks.move_wall(threshold);
    assert!(!host.pass(SECOND).suspended);
}

/// An expiry ends on either clock, and a suspension holds none.
#[test]
fn an_expiry_ends_on_either_clock_even_while_suspended() {
    let mut host = Host::new("expiry-either");
    let request = host.start(StartDeadline::RequestExpiry { request: ella() });
    let veto = host.veto();
    host.clocks.move_wall(signed(REQUEST_LIFETIME));
    assert!(host.turn().suspended);
    assert!(host.is_over(request), "the wall clock says so");
    assert!(!host.is_over(veto));

    let mut host = Host::new("expiry-uptime");
    let request = host.start(StartDeadline::RequestExpiry { request: ella() });
    host.clocks.move_wall(-signed(CLOCK_JUMP_THRESHOLD));
    host.pass(REQUEST_LIFETIME - INSTANT);
    assert!(!host.is_over(request));
    assert!(!host.pass(INSTANT).suspended);
    assert!(host.is_over(request), "the uptime says so");
}

/// Review L2: a doubt ends every expiry, whichever way the clock went and whether or not it could be
/// written; one started during the suspension lasts until the next doubt, which is told as well.
#[test]
fn a_doubt_ends_every_expiry() {
    for direction in [1, -1] {
        let mut host = Host::new("expiry-doubt");
        host.veto();
        let window = |length| StartDeadline::UnlockWindow {
            member: ella(),
            length: UnlockWindowLength::new(length).expect("in bounds"),
        };
        let first = host.start(window(HOUR));
        host.clocks.move_wall(direction * signed(10 * MINUTE));
        assert!(host.is_over(first), "read before a turn, {direction}");
        host.turn();
        assert!(host.is_over(first));

        let second = host.start(window(HOUR));
        host.pass(HOUR - INSTANT);
        assert!(!host.is_over(second), "the suspension alone ends nothing");
        host.clocks.move_wall(-direction * signed(10 * MINUTE));
        let turn = host.turn();
        assert_eq!(turn.doubt, Some(SuspensionCause::ClockJump));
        assert!(host.is_over(second));
        assert_eq!(host.suspensions().len(), 1, "one to acknowledge");
        assert_eq!(host.within(|_, tables, _| queue::all(tables))[0].times, 2);
    }

    let mut host = Host::new("expiry-behind");
    let request = host.start(StartDeadline::RequestExpiry { request: ella() });
    host.pass(MINUTE);
    host.crash(SECOND, -signed(HOUR));
    assert!(host.is_over(request), "a start behind the last clock seen");
}

/// Review M2: with a file that cannot be written an expiry ends all the same, on either clock, and a
/// security delay does not.
#[test]
fn an_expiry_ends_on_a_full_disk_and_a_security_delay_does_not() {
    let mut host = Host::new("expiry-unwritten");
    let length = UnlockWindowLength::new(HOUR).expect("in bounds");
    let window = host.start(StartDeadline::UnlockWindow {
        member: ella(),
        length,
    });
    let request = host.start(StartDeadline::RequestExpiry { request: ella() });
    let veto = host.veto();
    // No turn is committed from here.
    host.clocks.pass(HOUR - INSTANT);
    assert!(!host.is_over(window));
    host.clocks.pass(INSTANT);
    assert!(host.is_over(window));
    assert!(!host.is_over(request));
    host.clocks.move_wall(-signed(30 * SECOND));
    host.clocks.pass(REQUEST_LIFETIME - HOUR);
    assert!(host.is_over(request), "the uptime says so");
    host.clocks.pass(2 * ADULT_VETO_DELAY);
    assert!(!host.is_over(veto));
    let stored = host.within(|_, tables, _| tables.deadlines());
    assert!(stored.iter().all(|row| !row.is_over), "nothing was written");
}

/// The two waits of a recovery run side by side.
#[test]
fn a_recovery_waits_less_than_its_cap() {
    let mut host = Host::new("recovery");
    let RecoveryDeadlines { wait, cap } = host.recovery();
    host.pass(RECOVERY_WAIT);
    assert!(host.is_over(wait) && !host.is_over(cap));
    host.pass(RECOVERY_CAP - RECOVERY_WAIT);
    assert!(host.is_over(cap));
}

/// A turn that could not be written loses no doubt, even when the clock was put back meanwhile.
#[test]
fn a_failed_write_forgets_no_doubt_and_ends_nothing() {
    let mut host = Host::new("suspend-failed-write");
    let veto = host.veto();
    host.clocks.move_wall(signed(ADULT_VETO_DELAY));
    let now = host.clocks.read();
    host.time.observe(now);
    let Host { store, time, .. } = &mut host;
    let failed: Result<()> = store.transaction(|tables| {
        time.turn(tables, now, false)?;
        Err(Error::KeyUnavailable)
    });
    failed.expect_err("not committed");
    assert!(host.time.is_in_doubt());
    assert!(host.suspensions().is_empty());
    host.clocks.move_wall(-signed(ADULT_VETO_DELAY));
    assert_eq!(host.turn().doubt, Some(SuspensionCause::ClockJump));
    assert!(!host.is_over(veto));
}

/// Only the suspension that lasts is acknowledged: one seen earlier says nothing of the next.
#[test]
fn an_acknowledgement_names_its_suspension() {
    let mut host = Host::new("acknowledge-which");
    host.veto();
    host.clocks.move_wall(signed(HOUR));
    host.turn();
    let first = host.suspensions()[0].id;
    host.acknowledge();
    host.clocks.move_wall(signed(HOUR));
    host.turn();
    let by = Acknowledger::InstanceAdmin;
    let refused = host.within(|time, tables, now| time.acknowledge(tables, now, first, by, false));
    assert!(!refused);
    assert!(host.turn().suspended);
}

/// What an older copy of the file brings back (the module documentation): a vetoed change, whose delay
/// lacks what it lacked that day, and a deadline that was over that day and is settled since.
#[test]
fn an_older_core_db_brings_back_a_cancelled_deadline() {
    let mut host = Host::new("rollback");
    let over = host.start(StartDeadline::AdultVeto {
        change: noe(),
        by: noe(),
    });
    host.pass(ADULT_VETO_DELAY);
    let veto = host.veto();
    host.pass(HOUR);
    host.turn_with(true);
    let older = scratch_dir("rollback-copy");
    let Host {
        directory,
        clocks,
        store,
        ..
    } = host;
    store.close().expect("closed");
    let name = vilicus_storage::CORE_FILE_NAME;
    std::fs::copy(directory.join(name), older.join(name)).expect("copied");

    let mut store = open_core(&directory, &KEY, seal()).expect("opened");
    store
        .transaction(|tables| {
            tables.remove_deadline(over)?;
            tables.remove_deadline(veto)
        })
        .expect("settled, and vetoed");
    drop(store);

    clocks.pass(30 * MINUTE);
    let (store, time) = resumed(&older, &clocks);
    let mut host = Host {
        directory: older,
        clocks,
        store,
        time,
    };
    assert!(host.is_over(over), "at once");
    assert!(!host.is_over(veto), "it is back");
    host.pass(ADULT_VETO_DELAY - HOUR - INSTANT);
    assert!(!host.is_over(veto));
    host.pass(INSTANT);
    assert!(host.is_over(veto));
}

/// Story 11.9: something lasted once either clock says so, and neither a clock that is moved nor a restart begins the
/// count again.
#[test]
fn a_time_is_counted_on_either_clock_over_restarts() {
    let day = 24 * HOUR;
    let mut host = Host::new("lasted");
    let moment = |host: &mut Host| host.within(|_, tables, now| tables.moment(now.wall));
    host.pass(3 * HOUR);
    host.turn_with(true);
    let since = moment(&mut host);
    // Twelve hours, after each of which the Core crashes and starts again on a clock that shows `since`.
    for _ in 0..12 {
        host.pass(HOUR);
        host.turn_with(true);
        host.crash(Duration::ZERO, -signed(HOUR));
    }
    let now = moment(&mut host);
    assert_eq!(
        (now.wall, now.uptime - since.uptime),
        (since.wall, millis(day / 2))
    );
    assert!(!has_lasted(since, now, day));
    host.pass(day / 2 - INSTANT);
    host.turn_with(true);
    let now = Moment {
        wall: since.wall,
        ..moment(&mut host)
    };
    assert!(!has_lasted(since, now, day));
    host.pass(INSTANT);
    host.turn_with(true);
    let now = Moment {
        wall: since.wall,
        ..moment(&mut host)
    };
    assert!(has_lasted(since, now, day), "by the uptime alone");
    // By the wall clock alone, in either direction.
    for wall in [later(since.wall, millis(day)), noon()] {
        let from = if wall == noon() {
            later(noon(), millis(day))
        } else {
            since.wall
        };
        let since = Moment {
            wall: from,
            ..since
        };
        let now = |wall| Moment {
            wall,
            uptime: since.uptime,
        };
        assert!(has_lasted(since, now(wall), day));
        assert!(!has_lasted(since, now(wall), day + INSTANT));
    }
}

/// Story 11.9: a suspension that lasts takes in what happened to the clock while the Core was stopped, which nobody
/// measured. The adults are told of a long stop, once.
#[test]
fn a_stop_during_a_suspension_is_not_told_as_measured() {
    let further = Some(SuspensionCause::DelayDisagreement);
    for (off, moved, doubt) in [
        (MINUTE, 0, None),
        (HOUR, 0, None),
        (HOUR + INSTANT, 0, further),
        (MINUTE, signed(100 * HOUR), further),
        (MINUTE, -signed(HOUR), Some(SuspensionCause::ClockBehind)),
    ] {
        let mut host = Host::new("moved-during");
        host.veto();
        host.pass(HOUR);
        let before = host.clocks.read().wall;
        host.clocks.move_wall(-signed(5 * HOUR));
        assert_eq!(host.turn().doubt, Some(SuspensionCause::ClockJump));
        assert!(host.suspensions()[0].moved.is_measured);
        let raised = |host: &mut Host| -> u32 {
            let queued = host.within(|_, tables, _| tables.alerts());
            queued.iter().map(|one| one.times).sum()
        };
        let told = raised(&mut host);
        let turn = host.crash(off, moved);
        assert_eq!((turn.suspended, turn.doubt), (true, doubt));
        assert_eq!(raised(&mut host) - told, u32::from(doubt.is_some()));
        let unknown = ClockMove {
            before: Some(before),
            after: host.clocks.read().wall,
            is_measured: false,
        };
        assert_eq!(host.suspensions()[0].moved, unknown, "{off:?} {moved}");
        assert_eq!(host.pass(MINUTE).doubt, None, "once");
        assert_eq!(host.suspensions()[0].moved, unknown);
        // Nor in all, once it moves again.
        host.clocks.move_wall(signed(5 * HOUR));
        host.turn();
        let after = host.clocks.read().wall;
        assert_eq!(host.suspensions()[0].moved, ClockMove { after, ..unknown });
        assert_eq!(host.suspensions().len(), 1);
    }
}

/// A movement seen before the first turn after a stop hides neither that stop nor itself.
#[test]
fn a_jump_right_after_a_stop_is_not_told_as_measured() {
    let mut host = Host::new("moved-after-stop");
    host.veto();
    host.clocks.move_wall(signed(5 * HOUR));
    host.turn();
    host.clocks.restart_after(MINUTE);
    (host.store, host.time) = resumed(&host.directory, &host.clocks);
    host.clocks.move_wall(signed(3 * HOUR));
    assert_eq!(host.turn().doubt, Some(SuspensionCause::ClockJump));
    let moved = host.suspensions()[0].moved;
    assert_eq!(
        (moved.after, moved.is_measured),
        (host.clocks.read().wall, false)
    );
}

/// Story 11.9: a suspension says what the clock showed before and after. What was measured adds up over the movements
/// during it.
#[test]
fn a_suspension_says_how_the_clock_moved() {
    let mut host = Host::new("moved-measured");
    host.veto();
    host.pass(HOUR);
    let before = host.clocks.read().wall;
    host.clocks.move_wall(signed(5 * HOUR));
    host.turn();
    let told = |host: &mut Host| host.suspensions()[0].moved;
    let first = ClockMove {
        before: Some(before),
        after: later(before, millis(5 * HOUR)),
        is_measured: true,
    };
    assert_eq!(told(&mut host), first);
    // A minute more hides nothing of the five hours.
    host.pass(HOUR);
    host.clocks.move_wall(signed(2 * MINUTE));
    host.turn();
    let after = host.clocks.read().wall;
    let second = ClockMove {
        before: Some(later(before, millis(HOUR))),
        after,
        is_measured: true,
    };
    assert_eq!(told(&mut host), second);
    // It is put right, before anything of it could be written, in two steps.
    host.clocks.move_wall(-signed(5 * HOUR));
    host.time.observe(host.clocks.read());
    host.clocks.move_wall(-signed(2 * MINUTE));
    host.turn();
    let right = host.clocks.read().wall;
    assert_eq!(
        (told(&mut host).before, told(&mut host).after),
        (Some(right), right)
    );
    assert_eq!(host.suspensions().len(), 1);
}

/// A host that was off: nobody measured how far its clock moved, and nothing says that it was.
#[test]
fn how_far_a_clock_moved_while_the_host_was_off_is_not_told() {
    let mut host = Host::new("moved-off");
    host.veto();
    host.pass(HOUR);
    host.turn_with(true);
    let last_seen = host.clocks.read().wall;
    assert_eq!(
        host.crash(HOUR, -signed(9 * HOUR)).doubt,
        Some(SuspensionCause::ClockBehind)
    );
    let off = ClockMove {
        before: Some(last_seen),
        after: host.clocks.read().wall,
        is_measured: false,
    };
    assert_eq!(host.suspensions()[0].moved, off);
    // Nor in all, once it moves again.
    host.clocks.move_wall(signed(8 * HOUR));
    host.turn();
    let after = host.clocks.read().wall;
    assert_eq!(host.suspensions()[0].moved, ClockMove { after, ..off });

    let mut host = Host::new("moved-unseen");
    host.veto();
    let cause = Some(SuspensionCause::DelayDisagreement);
    assert_eq!(host.restart(2 * HOUR).doubt, cause);
    let unseen = ClockMove {
        before: None,
        after: host.clocks.read().wall,
        is_measured: false,
    };
    assert_eq!(host.suspensions()[0].moved, unseen);
}
