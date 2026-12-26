//! Story 11.1, AC7: the Core has the audit chain checked by itself, and what it tells of it.

use std::time::Duration;

use vilicus_proto::audit::AuditFinding;
use vilicus_storage::{AuditCheckResult, AuditWatchRow};
use vilicus_types::{AuditFlaw, Principal};

use super::spool::{Core, until};
use super::*;
use crate::alert::queue::QueuedAlert;
use crate::alert::{AdultsAlert, Alert, InstanceAdminAlert};
use crate::audit::watch::{CHECK_EVERY, ChainWatch, FAILING, Times, UNCHECKED};
use crate::sockets::Stop;

const MOMENT: Duration = Duration::from_secs(60);

/// It looks all the time, and waits for a writer that answers.
const LOOKING: Times = Times {
    first: Duration::ZERO,
    every: Duration::from_millis(10),
    step: LONG,
    whole: LONG,
};

fn broken() -> AuditReply {
    AuditReply::Found(AuditFinding::Broken {
        sequence: 3,
        flaw: AuditFlaw::Hash,
    })
}

fn place(sequence: u64) -> AuditPosition {
    AuditPosition {
        sequence,
        hash: AuditHash([7; AUDIT_HASH_LEN]),
    }
}

impl Core {
    /// One that has compared its log, and has it checked until what this gives stops.
    fn watching(label: &str) -> (Self, Stop) {
        let core = Self::new(label, PATIENT);
        core.settled();
        core.writer.serve_in_parallel();
        let stop = core.watch(LOOKING);
        (core, stop)
    }

    fn watch(&self, times: Times) -> Stop {
        let stop = Stop::default();
        ChainWatch::start(
            self.runtime.handle(),
            self.writer.socket.clone(),
            Arc::clone(&self.core_db),
            self.trail.clone(),
            times,
            stop.clone(),
        )
        .expect("started");
        stop
    }

    fn pass(&self, time: Duration) {
        self.clocks.pass(time);
        self.core_db.get().expect("open").tick();
    }

    /// How many looks end in vain is not known, so what must not happen is waited for a little.
    fn looks_again(&self) {
        self.runtime
            .block_on(async { tokio::time::sleep(20 * LOOKING.every).await });
    }

    fn result(&self) -> Option<AuditCheckResult> {
        let core_db = self.core_db.get().expect("open");
        let standing = self.runtime.block_on(core_db.audit_standing());
        standing.expect("read").check.map(|check| check.result)
    }

    /// What it knows, once it looked for the first time.
    fn known(&self) -> AuditWatchRow {
        let core_db = self.core_db.get().expect("open");
        let read = || self.runtime.block_on(core_db.audit_watch()).expect("read");
        until(|| read().is_some());
        read().expect("it looked")
    }

    /// The alerts that are `these`: each with how many times it was raised, and whether it is over.
    fn told_of(&self, these: &[Alert]) -> Vec<(u32, bool)> {
        let core_db = self.core_db.get().expect("open");
        let queued = self.runtime.block_on(core_db.alerts()).expect("read");
        let of = |alert: &Alert| -> Option<&QueuedAlert> {
            queued.iter().find(|queued| queued.alert == *alert)
        };
        let told = these.iter().filter_map(of);
        told.map(|one| (one.times, one.over_at.is_some())).collect()
    }

    /// What the two audiences were told of a broken chain.
    fn told_broken(&self) -> Vec<(u32, bool)> {
        self.told_of(&[
            InstanceAdminAlert::AuditChainBroken.into(),
            AdultsAlert::AuditChainBroken.into(),
        ])
    }

    fn told_unchecked(&self) -> Vec<(u32, bool)> {
        self.told_of(&[InstanceAdminAlert::AuditChainUnchecked.into()])
    }

    /// Has the next check end with `reply`, once a week passed.
    fn next_check(&self, reply: AuditReply) {
        let before = self.writer.steps().len();
        self.writer.answer_steps([Ok(reply)]);
        self.pass(CHECK_EVERY);
        until(|| self.writer.steps().len() > before && self.checks() > before);
    }

    /// How many entries of a check the log has.
    fn checks(&self) -> usize {
        let entries = self.writer.entries().into_iter();
        let checks = entries.filter(|entry| entry.action.as_str() == "audit.verify");
        checks.count()
    }
}

/// The first is made soon after the start, step after step, and its entry says that nobody asked for it. The next one
/// comes a week later, and not before.
#[test]
fn the_chain_is_checked_once_a_week() {
    let core = Core::new("watch-weekly", PATIENT);
    core.settled();
    core.writer.serve_in_parallel();
    let steps = [
        Ok(AuditReply::CheckedTo(place(4))),
        Ok(AuditReply::CheckedTo(place(9))),
    ];
    core.writer.answer_steps(steps);
    let _stop = core.watch(LOOKING);
    until(|| core.checks() == 1);
    assert_eq!(core.writer.steps(), [None, Some(place(4)), Some(place(9))]);
    assert!(matches!(
        core.result(),
        Some(AuditCheckResult::Whole { .. })
    ));
    let entries = core.writer.entries();
    let entry = entries
        .iter()
        .find(|one| one.action.as_str() == "audit.verify");
    let entry = entry.expect("an entry");
    assert_eq!(
        (entry.principal, entry.tier),
        (Principal::Event, Tier::Read)
    );
    assert_eq!(entry.outcome, AuditOutcome::Done);

    core.pass(CHECK_EVERY - 2 * MOMENT);
    core.looks_again();
    assert_eq!(core.checks(), 1, "a moment is missing");
    core.pass(2 * MOMENT);
    until(|| core.checks() == 2);
}

/// Whoever asked for the last check, the week counts from it; and a host that was off for it has its check at the
/// start.
#[test]
fn a_week_counts_from_the_last_check_and_over_a_stop() {
    let (core, stop) = Core::watching("watch-off");
    until(|| core.checks() == 1);
    stop.begin();
    // The wall clock alone goes on while the host is off.
    let week = i64::try_from(CHECK_EVERY.as_millis()).expect("few");
    core.clocks.move_wall(week);
    let by_root = core.core_db.get().expect("open").note_audit_check(
        Some(AuditCheckResult::Broken {
            sequence: 1,
            flaw: AuditFlaw::Hash,
        }),
        owed(9),
    );
    core.runtime.block_on(by_root).expect("kept");
    let stop = core.watch(LOOKING);
    core.looks_again();
    assert_eq!(core.checks(), 1, "root had it checked");
    stop.begin();
    core.clocks.move_wall(week);
    let _stop = core.watch(LOOKING);
    until(|| core.checks() == 2);
}

/// The weekly check says nothing of what the remote audit sink was sent, so it never takes that back.
#[test]
fn the_weekly_check_leaves_a_difference_with_the_sink() {
    let (core, _stop) = Core::watching("watch-sink");
    until(|| core.checks() == 1);
    let core_db = core.core_db.get().expect("open");
    let end = core.writer.end();
    let differs = core_db.note_audit_difference(end.log, 2, owed(9));
    core.runtime.block_on(differs).expect("kept");
    for _ in 0..2 {
        core.next_check(AuditReply::Found(AuditFinding::Whole {
            log: end.log,
            head: end.position,
        }));
        let standing = core.runtime.block_on(core_db.audit_standing());
        let standing = standing.expect("read");
        let sequence = standing.not_as_sent.map(|one| one.sequence);
        assert_eq!(sequence, Some(2));
        let check = standing.check.expect("one").result;
        assert!(matches!(check, AuditCheckResult::Whole { .. }));
    }
}

/// A comparison with the sink has the whole chain checked first, so the week counts from it, and it ends what was told
/// of a broken chain.
#[test]
fn a_comparison_with_the_sink_is_a_check_too() {
    let (core, stop) = Core::watching("watch-compared");
    until(|| core.checks() == 1);
    core.next_check(broken());
    assert_eq!(core.told_broken(), [(1, false); 2]);
    stop.begin();
    core.pass(CHECK_EVERY);
    let core_db = core.core_db.get().expect("open");
    let compared = core_db.note_audit_as_sent(core.writer.end(), (1, 2), owed(9));
    core.runtime.block_on(compared).expect("kept");
    assert_eq!(core.told_broken(), [(1, true); 2]);
    let _stop = core.watch(LOOKING);
    core.looks_again();
    assert_eq!(
        core.checks(),
        2,
        "the comparison was the check of this week"
    );
    core.pass(CHECK_EVERY);
    until(|| core.checks() == 3);
}

/// A broken chain is told once to every adult and to the instance admin, however often it is found, until it is whole.
#[test]
fn a_broken_chain_is_told_once_until_it_is_whole() {
    let (core, _stop) = Core::watching("watch-broken");
    until(|| core.checks() == 1);
    assert!(core.told_broken().is_empty());
    for _ in 0..3 {
        core.next_check(broken());
        assert_eq!(core.told_broken(), [(1, false); 2]);
    }
    let entries = core.writer.entries();
    let entry = entries
        .iter()
        .rfind(|one| one.action.as_str() == "audit.verify");
    let failed = AuditOutcome::Failed(ErrorCode::from_static("audit.chain_broken"));
    assert_eq!(entry.expect("an entry").outcome, failed);
    let end = core.writer.end();
    core.next_check(AuditReply::Found(AuditFinding::Whole {
        log: end.log,
        head: end.position,
    }));
    assert_eq!(core.told_broken(), [(1, true); 2]);
    core.next_check(broken());
    assert_eq!(core.told_broken(), [(2, false); 2]);
}

/// Another log in its place ends it as well, and a broken one there is told anew. The last result is of before.
#[test]
fn another_log_ends_a_broken_chain() {
    let (core, _stop) = Core::watching("watch-replaced");
    until(|| core.checks() == 1);
    core.next_check(broken());
    let core_db = core.core_db.get().expect("open");
    let end = core.writer.end();
    core.runtime
        .block_on(core_db.note_audit_end(end, Some(9)))
        .expect("kept");
    let known = core.known();
    assert_eq!((known.is_cut_since, known.is_replaced_since), (true, false));
    assert_eq!(core.told_broken(), [(1, false); 2]);
    core.runtime
        .block_on(core_db.note_audit_log(id(77)))
        .expect("kept");
    let known = core.known();
    assert_eq!((known.is_cut_since, known.is_replaced_since), (true, true));
    assert_eq!(core.told_broken(), [(1, true); 2]);
    core.next_check(broken());
    assert_eq!(core.told_broken(), [(2, false); 2]);
    let known = core.known();
    assert_eq!(
        (known.is_cut_since, known.is_replaced_since),
        (false, false)
    );
}

/// A check that cannot end is told once after two weeks, when it was tried in vain for a while, and until one ends.
#[test]
fn a_chain_that_is_not_checked_for_two_weeks_is_told_once() {
    let (core, stop) = Core::watching("watch-unchecked");
    until(|| core.checks() == 1);
    stop.begin();
    core.writer.refuse_steps();
    core.pass(UNCHECKED);
    let _stop = core.watch(LOOKING);
    until(|| core.known().failing_since.is_some());
    core.pass(FAILING - 2 * MOMENT);
    core.looks_again();
    assert!(core.told_unchecked().is_empty(), "a host that was off");
    core.pass(2 * MOMENT);
    until(|| core.told_unchecked() == [(1, false)]);
    core.pass(UNCHECKED);
    core.looks_again();
    assert_eq!(core.told_unchecked(), [(1, false)]);
    assert_eq!(core.checks(), 1, "no entry for an attempt");
    core.writer.answer_steps([]);
    until(|| core.checks() == 2);
    assert_eq!(core.told_unchecked(), [(1, true)]);
    assert_eq!(core.known().failing_since, None);
}

/// A writer that does not go on, or that answers something else, does not end a check.
#[test]
fn an_answer_that_is_none_ends_no_check() {
    let end = AuditReceipt {
        log: id(1),
        position: place(5),
    };
    let not_as_noted = AuditFinding::NotAsNoted {
        log: end.log,
        head: end.position,
    };
    for (number, answers) in [
        vec![
            AuditReply::CheckedTo(place(4)),
            AuditReply::CheckedTo(place(4)),
        ],
        vec![AuditReply::Found(not_as_noted)],
        vec![AuditReply::Recorded(end)],
    ]
    .into_iter()
    .enumerate()
    {
        let core = Core::new(&format!("watch-other-{number}"), PATIENT);
        core.settled();
        core.writer.serve_in_parallel();
        core.writer.answer_steps(answers.into_iter().map(Ok));
        core.writer.refuse_steps();
        let _stop = core.watch(LOOKING);
        until(|| core.known().failing_since.is_some());
        core.looks_again();
        assert_eq!((core.checks(), core.result()), (0, None));
    }
}

/// So does one that is always at the same place, which would be asked for ever: it is asked no further.
#[test]
fn a_writer_that_stays_at_one_place_ends_no_check() {
    let core = Core::new("watch-stays", PATIENT);
    core.settled();
    core.writer.serve_in_parallel();
    let steps = [4, 4, 5].map(|at| Ok(AuditReply::CheckedTo(place(at))));
    core.writer.answer_steps(steps);
    let once = Times {
        every: LONG,
        ..LOOKING
    };
    let _stop = core.watch(once);
    until(|| core.known().failing_since.is_some());
    assert_eq!(core.writer.steps(), [None, Some(place(4))]);
    assert_eq!((core.checks(), core.result()), (0, None));
}

/// What a writer says to another question is no finding.
#[test]
fn an_answer_to_another_request_ends_no_check() {
    let core = Core::new("watch-astray", PATIENT);
    core.settled();
    core.writer.serve_in_parallel();
    core.writer.go_astray(true);
    let _stop = core.watch(LOOKING);
    until(|| core.known().failing_since.is_some());
    assert_eq!((core.checks(), core.result()), (0, None));
    core.writer.go_astray(false);
    until(|| core.checks() == 1);
}

/// The whole of a check has its bound, however long each step may take.
#[test]
fn a_check_that_goes_on_for_too_long_did_not_end() {
    let core = Core::new("watch-long", PATIENT);
    core.settled();
    core.writer.serve_in_parallel();
    core.writer.hold_steps();
    let short = Times {
        whole: Duration::from_millis(50),
        ..LOOKING
    };
    let _stop = core.watch(short);
    until(|| core.known().failing_since.is_some());
    assert_eq!((core.checks(), core.result()), (0, None));
}

/// The first look leaves the Core and the writer the time to start.
#[test]
fn the_first_look_is_waited_for() {
    let core = Core::new("watch-first", PATIENT);
    core.settled();
    core.writer.serve_in_parallel();
    let later = Times {
        first: LONG,
        ..LOOKING
    };
    let _stop = core.watch(later);
    core.looks_again();
    assert!(core.writer.steps().is_empty());
}

/// D195: what failed before a stop, however long that was, is no hour of attempts: the first that fails after it tells
/// nobody.
#[test]
fn attempts_before_a_stop_do_not_count() {
    let (core, stop) = Core::watching("watch-before");
    until(|| core.checks() == 1);
    core.writer.refuse_steps();
    core.pass(CHECK_EVERY);
    until(|| core.known().failing_since.is_some());
    stop.begin();
    let off = i64::try_from(2 * UNCHECKED.as_millis()).expect("few");
    core.clocks.move_wall(off);
    let before = core.writer.steps().len();
    let _stop = core.watch(LOOKING);
    until(|| core.writer.steps().len() > before + 2);
    assert!(core.told_unchecked().is_empty());
    core.pass(FAILING);
    until(|| core.told_unchecked() == [(1, false)]);
}

/// The entries go on over their own connection while the writer is at a step, and a stop does not wait for it.
#[test]
fn a_check_holds_up_neither_an_entry_nor_the_stop() {
    let core = Core::new("watch-beside", PATIENT);
    core.settled();
    core.writer.serve_in_parallel();
    core.writer.hold_steps();
    let stop = core.watch(LOOKING);
    until(|| core.writer.steps().len() == 1);
    assert_eq!(core.append(7), Ok(Kept::InLog));
    assert_eq!(core.writer.connections().0, 2);
    stop.begin();
    // The Core lets go of the connection of the check.
    until(|| core.writer.connections().0 == 1);
    assert_eq!(core.append(8), Ok(Kept::InLog));
}
