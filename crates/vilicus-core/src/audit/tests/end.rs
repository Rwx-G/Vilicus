//! R68: the Core knows the last place of the audit log, and notices a log that has it no more. A writer that is
//! "stopped" here has ended its connections and takes none.

use std::fs;
use std::path::Path;

use vilicus_proto::health::LogEnd;

use super::spool::{Core, until};
use super::*;
use crate::alert::{Alert, InstanceAdminAlert};
use crate::core_db::tests::{SMALL, new_paths};
use crate::core_db::{CorePaths, store_of};

impl Core {
    fn alerts(&self) -> Vec<Alert> {
        let core_db = self.core_db.get().expect("open");
        let alerts = self.runtime.block_on(core_db.alerts()).expect("read");
        alerts.into_iter().map(|queued| queued.alert).collect()
    }

    /// What the instance admin was told of a lost end: how many entries there were, and are.
    fn ends_lost(&self) -> Vec<(u64, u64)> {
        let lost = |alert| match alert {
            Alert::InstanceAdmin(InstanceAdminAlert::AuditEndLost {
                entries_before,
                entries_now,
            }) => Some((entries_before, entries_now)),
            _ => None,
        };
        self.alerts().into_iter().filter_map(lost).collect()
    }

    /// How many times the only alert was raised.
    fn times(&self) -> u32 {
        let core_db = self.core_db.get().expect("open");
        let alerts = self.runtime.block_on(core_db.alerts()).expect("read");
        assert_eq!(alerts.len(), 1, "{alerts:?}");
        alerts[0].times
    }

    /// How many lost ends wait to be acknowledged, and how many replaced logs.
    fn losses(&self) -> (u32, u32) {
        let core_db = self.core_db.get().expect("open");
        let losses = self.runtime.block_on(core_db.show_audit_losses());
        let losses = losses.expect("read");
        let of = |is_replaced| {
            let row = losses.iter().find(|loss| loss.is_replaced == is_replaced);
            row.map_or(0, |loss| loss.times)
        };
        (of(false), of(true))
    }

    /// The place `core.db` has.
    pub(super) fn kept(&self) -> Option<u64> {
        let core_db = self.core_db.get().expect("open");
        let end = self.runtime.block_on(core_db.audit_end()).expect("read");
        end.map(|end| end.position.sequence)
    }

    /// Has `core.db` commit something else that goes with an entry.
    fn commit(&self) {
        let core_db = self.core_db.get().expect("open");
        let recorded = self.runtime.block_on(core_db.entry_recorded(id(99)));
        recorded.expect("written");
    }

    /// Returns once the Core knows the entry `count` as the last one, in memory and in `core.db`. Where `core.db` has
    /// little time to answer, the first comparison may end late, and the entries before the next one are not known.
    fn wait_known(&self, count: u64) {
        until(|| {
            self.commit();
            self.kept() == Some(count)
        });
    }

    /// Stops the writer, does `meanwhile`, and starts it again. Returns once the log was compared, and what the
    /// Core did of it is in `core.db`.
    fn restart_writer(&self, meanwhile: impl FnOnce(&Writer)) {
        self.writer.set(Mode::Leaves);
        self.writer.hang_up();
        until(|| self.writer.connections().0 == 0);
        meanwhile(&self.writer);
        let before = self.writer.compared();
        self.writer.set(Mode::Records);
        self.wait_compared(before);
    }

    /// A Core that starts, once it has compared the log as well.
    fn started(paths: CorePaths, writer: Writer) -> Self {
        let before = writer.compared();
        let core = Self::on(paths, writer, PATIENT);
        core.wait_compared(before);
        core
    }

    fn wait_compared(&self, before: usize) {
        self.writer.wait_compared(before);
        // The next entry goes after what the comparison had to write.
        self.append(200).expect("well");
    }
}

/// For a comparison that ends late, by a time in which a busy disk still answers.
const SOON: Bounds = Bounds {
    spool: Duration::from_millis(500),
    // Less than `core.db` has to begin an operation: an entry held up by one that waits for it is refused.
    whole: Duration::from_secs(LONG.as_secs() / 2),
    ..PATIENT
};

/// A Core whose log has the entries 1 to `count`, and that has compared it.
fn core_with(label: &str, count: u8) -> Core {
    core_within(PATIENT, label, count)
}

fn core_within(bounds: Bounds, label: &str, count: u8) -> Core {
    let core = Core::new(label, bounds);
    until(|| core.kept() == Some(0));
    for number in 1..=count {
        // On a busy host the writer may have less time than it takes: it then has the entry from the spool.
        core.append(number).expect("kept");
        until(|| core.waiting() == 0);
    }
    core
}

fn copy(from: &Path, to: &Path) {
    for file in fs::read_dir(from).expect("listed") {
        let file = file.expect("a file");
        fs::copy(file.path(), to.join(file.file_name())).expect("copied");
    }
}

/// `core.db` and what is beside it, as they are on the disk now: what a Core that crashes now leaves.
fn on_disk(core: &Core, label: &str) -> CorePaths {
    let paths = new_paths(label);
    copy(&core.paths.data, &paths.data);
    CorePaths {
        data: paths.data,
        ..core.paths.clone()
    }
}

fn replaced(entries_before: u64) -> Alert {
    let replaced = InstanceAdminAlert::AuditLogReplaced {
        entries_before: Some(entries_before),
        logs: 1,
    };
    replaced.into()
}

/// The writer has a log whose end was cut while it was stopped: that is told once, and entries are taken.
#[test]
fn a_cut_end_is_told_once_and_the_log_takes_entries() {
    let core = core_with("end-cut", 3);
    core.commit();
    core.restart_writer(|writer| writer.cut(1));
    assert_eq!(core.ends_lost(), [(3, 1)]);
    assert_eq!(core.append(4), Ok(Kept::InLog));
    core.restart_writer(|_| {});
    assert_eq!(core.ends_lost(), [(3, 1)], "once");
    let (paths, writer) = core.end();
    let core = Core::started(paths, writer);
    assert_eq!(core.ends_lost(), [(3, 1)], "nor by the next Core");
    // What it has now is known in its turn.
    assert_eq!((core.times(), core.losses()), (1, (1, 0)));
    core.restart_writer(|writer| writer.cut(2));
    assert_eq!(core.losses(), (2, 0));
    assert_eq!(core.times(), 1, "told once an hour at most");
}

/// The place that was lost waits for no commit any more: none brings it back.
#[test]
fn a_lost_place_is_not_kept_later() {
    let core = core_with("end-lost-later", 3);
    core.writer.set(Mode::Leaves);
    core.writer.hang_up();
    until(|| core.writer.connections().0 == 0);
    core.writer.cut(1);
    core.writer.set(Mode::Records);
    until(|| !core.ends_lost().is_empty());
    core.commit();
    assert_eq!(core.kept(), Some(1));
}

/// An older copy that grew past the last place known, with other entries, is not the log it was.
#[test]
fn an_older_copy_that_grew_is_told() {
    let core = core_with("end-grew", 3);
    core.restart_writer(|writer| {
        writer.cut(2);
        for number in 11..=15 {
            writer.plant(owed(number).entry().clone());
        }
    });
    assert_eq!(core.ends_lost(), [(3, 7)]);
}

/// The place outlives the Core: a log cut while neither ran.
#[test]
fn a_log_cut_while_the_core_was_stopped_is_told() {
    let core = core_with("end-both-stopped", 3);
    let (paths, writer) = core.end();
    writer.cut(2);
    let core = Core::started(paths, writer);
    assert_eq!(core.ends_lost(), [(3, 2)]);
}

/// The writer may answer before `core.db` is open. The comparison is then made once it is.
#[test]
fn a_cut_end_is_told_when_core_db_opens_after_the_writer_answers() {
    let core = core_with("end-late-open", 5);
    core.wait_known(5);
    let (paths, writer) = core.end();
    writer.cut(3);
    let before = writer.compared();
    let core = Core::opened_after(paths, writer, PATIENT, SMALL, |writer| {
        until(|| writer.connections().0 == 1);
        std::thread::sleep(5 * PATIENT.reconnect);
        assert_eq!(
            writer.compared(),
            before,
            "nothing is known to compare with"
        );
    });
    core.wait_compared(before);
    assert_eq!(core.ends_lost(), [(5, 3)]);
}

/// The entries that waited come before the comparison, and do not hide what was cut.
#[test]
fn entries_that_waited_do_not_hide_a_cut_end() {
    let core = core_within(SPOOLING, "end-waited", 3);
    core.lose_the_writer();
    for number in 4..=6 {
        assert_eq!(core.append(number), Ok(Kept::Spooled));
    }
    core.writer.cut(1);
    core.writer.set(Mode::Records);
    until(|| core.waiting() == 0 && !core.ends_lost().is_empty());
    let [(3, found)] = core.ends_lost()[..] else {
        panic!("{:?}", core.ends_lost());
    };
    assert!(found >= 1);
    assert_eq!(core.writer.entries().len(), 5);
}

/// The same through a restart of the Core, which sends what waited before it has compared anything.
#[test]
fn entries_that_waited_through_a_restart_do_not_hide_a_cut_end() {
    let core = core_within(SPOOLING, "end-waited-restart", 3);
    core.lose_the_writer();
    for number in 4..=6 {
        assert_eq!(core.append(number), Ok(Kept::Spooled));
    }
    let (paths, writer) = core.end();
    writer.cut(1);
    writer.set(Mode::Records);
    let core = Core::on(paths, writer, SPOOLING);
    until(|| !core.ends_lost().is_empty());
    assert_eq!(core.ends_lost()[0].0, 3);
    assert_eq!(core.losses(), (1, 0));
}

/// A writer that stops and starts, with what waited meanwhile and what it recorded without a word.
#[test]
fn a_writer_that_restarts_is_no_lost_end() {
    let core = core_within(SPOOLING, "end-writer-restarts", 2);
    core.restart_writer(|_| {});
    core.lose_the_writer();
    assert_eq!(core.append(3), Ok(Kept::Spooled));
    core.writer.set(Mode::Records);
    until(|| core.waiting() == 0);
    // The acknowledgement of this one is lost: it is sent again, and has its place already.
    core.writer.set(Mode::RecordsUnsaid);
    assert_eq!(core.append(4), Ok(Kept::Spooled));
    core.writer.set(Mode::Records);
    until(|| core.waiting() == 0);
    core.restart_writer(|_| {});
    assert_eq!(core.alerts(), []);
}

/// A Core that crashed knows an earlier place than the last one acknowledged, and the log has it. With an older
/// `core.db`, one of a backup too, it is the same.
#[test]
fn a_core_that_crashed_or_has_an_older_core_db_takes_a_longer_log() {
    let core = core_with("end-crash", 1);
    core.commit();
    let kept = core.kept();
    assert_eq!(kept, Some(1));
    core.append(2).expect("recorded");
    core.append(3).expect("recorded");
    assert_eq!(core.kept(), kept, "no commit is made for an entry");
    let crashed = on_disk(&core, "end-crash-left");
    let (_, writer) = core.end();
    let core = Core::started(crashed, writer);
    assert_eq!(core.alerts(), []);
    // It knows the end of the log it found, not only of what it adds.
    core.restart_writer(|writer| writer.cut(2));
    assert_eq!(core.ends_lost(), [(4, 2)]);
}

/// An entry that is sent again has an earlier place, which is not the last one known.
#[test]
fn an_entry_sent_again_does_not_take_the_place_back() {
    let core = core_with("end-again", 3);
    assert_eq!(core.append(1), Ok(Kept::InLog));
    core.commit();
    assert_eq!(core.kept(), Some(3));
    core.restart_writer(|writer| writer.cut(2));
    assert_eq!(core.ends_lost(), [(3, 2)]);
}

/// A new log, which root permitted, is told as that and as nothing else, also under a connection that stays; its
/// end is then known as that of the one before.
#[test]
fn a_new_log_has_no_lost_end() {
    let core = core_with("end-new-log", 3);
    core.restart_writer(|writer| writer.replace(id(2)));
    // The place in `core.db` is the first one: nothing was committed since.
    assert_eq!(core.alerts(), [replaced(3)]);
    let before = core.writer.compared();
    core.writer.replace(id(3));
    assert_eq!(core.append(5), Ok(Kept::InLog));
    core.wait_compared(before);
    assert_eq!(core.ends_lost(), []);
    assert_eq!(core.alerts(), [replaced(3)]);
    assert_eq!(core.losses(), (0, 2));
    core.restart_writer(|writer| writer.cut(1));
    assert_eq!(core.ends_lost().len(), 1, "a cut is told as one, at once");
    assert_eq!(core.losses(), (1, 2));
}

/// A backup put back whole has both of one moment. That is the case that nobody can tell from both having been
/// put back to hide something (R68).
#[test]
fn a_log_and_a_core_db_put_back_together_are_not_told() {
    let core = core_with("end-backup", 2);
    core.commit();
    let backup = on_disk(&core, "end-backup-copy");
    for number in 3..=5 {
        core.append(number).expect("recorded");
    }
    let (_, writer) = core.end();
    writer.cut(2);
    let core = Core::started(backup, writer);
    assert_eq!(core.alerts(), []);
}

/// A writer that does not say how its log stands is asked again, and nothing is concluded meanwhile.
#[test]
fn a_comparison_without_an_answer_is_made_again() {
    for mode in [
        Mode::Silent,
        Mode::Leaves,
        Mode::Refuses(AuditError::NoLog),
        Mode::Refuses(AuditError::Damaged),
    ] {
        let core = core_within(SOON, "end-unanswered", 2);
        core.wait_known(2);
        core.writer.set(Mode::Leaves);
        core.writer.hang_up();
        core.writer.cut(1);
        core.writer.set(mode);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(core.ends_lost(), [], "{mode:?}");
        core.writer.set(Mode::Records);
        until(|| !core.ends_lost().is_empty());
        assert_eq!(core.ends_lost(), [(2, 1)], "{mode:?}");
    }
}

/// Another log in between leaves nothing to compare the first one with: the alert of the one that left has its count,
/// also through a restart of the Core.
#[test]
fn a_log_that_left_is_told_with_its_count() {
    let core = core_with("end-log-left", 5);
    let entries = core.writer.entries();
    core.commit();
    let (paths, writer) = core.end();
    writer.replace(id(2));
    let core = Core::started(paths, writer);
    assert_eq!(core.alerts(), [replaced(5)]);
    core.restart_writer(|writer| {
        writer.replace(id(1));
        for entry in &entries[..2] {
            writer.plant(entry.clone());
        }
    });
    assert_eq!(core.alerts(), [replaced(5)], "the first one again, cut");
    assert_eq!(core.losses(), (0, 2));
}

/// A writer that takes a connection and answers nothing: an entry that comes as it is compared with waits in the
/// spool, in the time there is for one. It is the entry that says that the writer is away, once it was tried.
#[test]
fn an_entry_behind_a_comparison_without_an_answer_waits_in_the_spool() {
    // Those of the Core in proportion.
    let bounds = Bounds {
        append: 3 * Bounds::CORE.append,
        spool: 3 * Bounds::CORE.spool,
        whole: 3 * Bounds::CORE.whole,
        ..PATIENT
    };
    let core = core_within(bounds, "end-hung", 1);
    core.writer.set(Mode::Silent);
    let before = core.writer.compared();
    core.writer.hang_up();
    core.writer.wait_compared(before);
    let kept = core.append(2);
    let away = || core.told(InstanceAdminAlert::AuditWriterAway);
    assert_eq!(away(), 0);
    // On a disk that is busy for longer than that, nobody waits until it is there.
    assert!(
        matches!(kept, Ok(Kept::Spooled) | Err(Unrecorded::Away)),
        "{kept:?}"
    );
    until(|| core.waiting() == 1);
    until(|| away() == 1);
}

/// A late comparison ends its connection, whose next answer would be that one, and the log is compared again with
/// nothing else to ask. One slow moment, with no entry that failed, is no writer that does not record.
#[test]
fn a_late_comparison_ends_its_connection_and_is_made_again() {
    let core = core_within(SOON, "end-late", 2);
    core.wait_known(2);
    core.writer.cut(1);
    core.writer.set(Mode::SilentAtComparisons);
    let (_, taken) = core.writer.connections();
    core.writer.hang_up();
    until(|| core.writer.connections().1 >= taken + 2);
    core.writer.set(Mode::Records);
    until(|| !core.ends_lost().is_empty());
    assert_eq!(core.ends_lost(), [(2, 1)]);
    assert_eq!(core.append(3), Ok(Kept::InLog));
    assert_eq!(core.told(InstanceAdminAlert::AuditWriterAway), 0);
}

/// The review of D178, R2-1: a writer that records and is late at each comparison goes on recording, well before the
/// next one, and what needs the log begins in between.
#[test]
fn a_writer_that_is_always_late_to_compare_records_all_the_same() {
    let bounds = Bounds {
        owed: Duration::from_secs(2),
        uncompared: Duration::from_secs(3),
        ..SOON
    };
    let core = core_within(bounds, "end-always-late", 0);
    core.writer.set(Mode::SilentAtComparisons);
    let before = core.writer.compared();
    core.writer.hang_up();
    let (mut known, mut at_once) = (Vec::new(), 0);
    for number in 1..=u8::MAX {
        let compared = core.writer.compared();
        // On a busy disk, longer: until one was recorded between two of them.
        if compared >= before + 3 && at_once > 0 {
            break;
        }
        match core.append(number) {
            Ok(kept) => {
                known.push(owed(number).entry().clone());
                at_once += u32::from(kept == Kept::InLog && compared > before);
            }
            // The disk was busy for longer than an entry has to reach the spool: this one may be recorded.
            Err(Unrecorded::Away) => {}
            Err(refused) => panic!("{refused:?}"),
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(at_once > 0, "recorded between two late comparisons");
    until(|| core.waiting() == 0);
    until(|| core.ready(Tier::HumanOnly, Standing::Ordinary).is_ok());
    let recorded = core.writer.entries();
    assert!(known.iter().all(|entry| recorded.contains(entry)));
    assert_eq!(core.told(InstanceAdminAlert::AuditWriterAway), 0);
    // Not the first time where a busy disk made the first comparison late.
    until(|| core.told(InstanceAdminAlert::AuditEndUnchecked) > 0);
}

/// A writer found to answer nothing gets the first entry that waits, once that is due, and nothing else before it.
#[test]
fn a_writer_that_is_away_is_not_compared_with_before_what_waits() {
    let bounds = Bounds {
        append: Duration::from_secs(2),
        owed: 100 * LONG,
        ..PATIENT
    };
    let core = core_within(bounds, "end-behind", 0);
    core.writer.set(Mode::Stuck);
    let refused = core.ready(Tier::HumanOnly, Standing::Ordinary);
    assert_eq!(refused, Err(Unrecorded::Away));
    let core_db = core.core_db.get().expect("open");
    let before = core.writer.compared();
    // The writer is back before the entry waits: a connection that is not made in time has it tried at once.
    let held = core_db.hold();
    let appending = core.appending(1);
    until(|| core_db.queued_jobs() > 0);
    core.writer.set(Mode::Records);
    drop(held);
    let kept = core.runtime.block_on(appending).expect("ran");
    assert_eq!(kept, Ok(Kept::Spooled));
    until(|| core.writer.connections().0 == 1);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!((core.writer.compared(), core.waiting()), (before, 1));
}

/// A writer that records and does not say how its log stands, whatever way it does not, is told after a while, and
/// once until it says so.
#[test]
fn a_log_that_is_never_compared_is_told_once() {
    let bounds = Bounds {
        uncompared: Duration::from_millis(300),
        ..PATIENT
    };
    for mode in [Mode::LeavesAtComparisons, Mode::RefusesComparisons] {
        let core = core_within(bounds, "end-unchecked", 3);
        core.writer.cut(1);
        core.writer.set(mode);
        core.writer.hang_up();
        let before = core.writer.compared();
        core.writer.wait_compared(before + 1);
        core.append(4).expect("recorded");
        let told = || core.told(InstanceAdminAlert::AuditEndUnchecked);
        until(|| told() > 0);
        core.writer.wait_compared(core.writer.compared() + 10);
        assert_eq!(told(), 1, "{mode:?}");
        // Story 11.1: so has `vilicus status` it, over every connection that comes meanwhile.
        assert_eq!(core.trail.log_end(), LogEnd::Unchecked);
        core.writer.set(Mode::Records);
        until(|| !core.ends_lost().is_empty());
        assert_eq!(core.ends_lost()[0].0, 3, "the cut is found all the same");
        until(|| core.trail.log_end() == LogEnd::Compared);
        // From then on it is told anew.
        core.writer.set(mode);
        core.writer.hang_up();
        until(|| told() == 2);
    }
}

/// It is told when it is due, with nothing asked and the next attempt far away.
#[test]
fn a_log_that_is_not_compared_is_told_while_nothing_is_asked() {
    let bounds = Bounds {
        uncompared: Duration::from_millis(300),
        owed: 100 * LONG,
        ..PATIENT
    };
    let core = core_within(bounds, "end-unchecked-idle", 1);
    core.writer.set(Mode::RefusesComparisons);
    let before = core.writer.compared();
    core.writer.hang_up();
    core.writer.wait_compared(before);
    until(|| core.told(InstanceAdminAlert::AuditEndUnchecked) == 1);
    assert_eq!(core.writer.compared(), before + 1);
}

/// It is not told of a writer that is only slow for a moment, nor of one that says how its log stands.
#[test]
fn a_comparison_that_fails_for_a_moment_is_not_told() {
    let core = core_with("end-moment", 2);
    let before = core.writer.compared();
    core.writer.set(Mode::RefusesComparisons);
    core.writer.hang_up();
    core.writer.wait_compared(before + 2);
    assert_eq!(core.trail.log_end(), LogEnd::NotYet);
    core.writer.set(Mode::Records);
    until(|| core.writer.compared() > before + 2);
    core.append(3).expect("recorded");
    assert_eq!(core.alerts(), []);
    assert_eq!(core.told(InstanceAdminAlert::AuditEndUnchecked), 0);
}

/// A `core.db` that cannot be written as the end is found lost: the alert comes once it can, and once.
#[test]
fn a_lost_end_that_cannot_be_written_is_told_later() {
    let core = core_with("end-unwritable", 3);
    core.commit();
    let mut other = store_of(&core.paths);
    other
        .transaction(|_| {
            core.writer.cut(1);
            let before = core.writer.compared();
            core.writer.hang_up();
            // The second one is made after the first could not be written.
            core.writer.wait_compared(before + 1);
            Ok::<_, vilicus_storage::Error>(())
        })
        .expect("released");
    drop(other);
    until(|| !core.ends_lost().is_empty());
    assert_eq!(core.ends_lost(), [(3, 1)]);
    core.restart_writer(|_| {});
    assert_eq!((core.times(), core.losses()), (1, (1, 0)));
}

/// A `core.db` that takes its time holds up the comparison, and no entry that the log takes. What it was told of late
/// is not told again.
#[test]
fn a_slow_core_db_holds_up_no_entry_at_a_comparison() {
    let core = core_within(SOON, "end-slow", 3);
    core.wait_known(3);
    let core_db = core.core_db.get().expect("open");
    core.writer.cut(1);
    let before = core.writer.compared();
    let held = core_db.hold();
    core.writer.hang_up();
    core.writer.wait_compared(before);
    assert_eq!(core.append(4), Ok(Kept::InLog));
    drop(held);
    until(|| !core.ends_lost().is_empty());
    core.restart_writer(|_| {});
    assert_eq!((core.ends_lost(), core.times()), (vec![(3, 1)], 1));
    assert_eq!(core.losses(), (1, 0), "noted once");

    // The first comparison of a Core reads the place as well.
    let (paths, writer) = core.end();
    writer.set(Mode::NeverGreets);
    let core = Core::on(paths, writer, SOON);
    core.ready(Tier::Read, Standing::Ordinary).expect("room");
    let core_db = core.core_db.get().expect("open");
    let held = core_db.hold();
    core.writer.set(Mode::Records);
    core.writer.hang_up();
    until(|| core_db.queued_jobs() > 0);
    assert_eq!(core.append(5), Ok(Kept::InLog));
    drop(held);
}

/// The number of a place is the word of the writer: one that no log can have is no answer, and `core.db` goes on
/// being written.
#[test]
fn a_place_no_log_can_have_is_no_answer() {
    let core = core_within(SPOOLING, "end-huge", 2);
    core.commit();
    core.writer.log().ahead = 1 << 63;
    assert_eq!(core.append(3), Ok(Kept::Spooled));
    core.commit();
    assert_eq!(core.kept(), Some(2));
    core.writer.log().ahead = 0;
    until(|| core.waiting() == 0);
    core.restart_writer(|_| {});
    assert_eq!(core.ends_lost(), []);
}
