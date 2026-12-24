//! R68: the Core knows the last place of the audit log, and notices a log that has it no more. A writer that is
//! "stopped" here has ended its connections and takes none.

use std::fs;
use std::path::Path;

use super::spool::{Core, until};
use super::*;
use crate::alert::{Alert, InstanceAdminAlert};
use crate::core_db::tests::new_paths;
use crate::core_db::CorePaths;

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

    /// The place `core.db` has.
    fn kept(&self) -> Option<u64> {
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

/// A Core whose log has the entries 1 to `count`, and that has compared it.
fn core_with(label: &str, count: u8) -> Core {
    core_within(PATIENT, label, count)
}

fn core_within(bounds: Bounds, label: &str, count: u8) -> Core {
    let core = Core::new(label, bounds);
    until(|| core.kept() == Some(0));
    for number in 1..=count {
        assert_eq!(core.append(number), Ok(Kept::InLog));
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
    let entries_before = Some(entries_before);
    InstanceAdminAlert::AuditLogReplaced { entries_before }.into()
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
    assert_eq!(core.times(), 1);
    core.restart_writer(|writer| writer.cut(2));
    assert_eq!(core.times(), 2, "on the same alert");
    assert_eq!(core.ends_lost().len(), 1);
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
    assert_eq!(core.ends_lost().len(), 1);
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
    core.restart_writer(|writer| writer.cut(1));
    assert_eq!(core.ends_lost().len(), 1);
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
        let core = core_with("end-unanswered", 2);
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
    assert_eq!(core.times(), 2);
}
