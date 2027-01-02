//! Story 5.2, AC1: `core.db` is created by an explicit step, opened under its key, and refused as it
//! is when it is not the file this version makes; then the rows of AC2, AC4 and AC5 as this crate
//! stores them.

use std::fs;

use std::hash::{DefaultHasher, Hash, Hasher};

use super::*;
use crate::tests::{KEY, TestKey, key_text, raw_connection, scratch_dir};

/// Stands for the Core's MAC: it covers each row, whatever their order, and is as short, so that its table is one page.
struct PlainSeal;

impl RowSeal for PlainSeal {
    fn seal(&self, rows: &[&[u8]]) -> Result<Vec<u8>> {
        let mut rows = rows.to_vec();
        rows.sort_unstable();
        let mut hasher = DefaultHasher::new();
        rows.hash(&mut hasher);
        Ok(hasher.finish().to_be_bytes().to_vec())
    }

    fn verify(&self, stored: &[u8], rows: &[&[u8]]) -> Result<bool> {
        Ok(self.seal(rows)? == stored)
    }
}

fn seal() -> Box<dyn RowSeal> {
    Box::new(PlainSeal)
}

const OTHER_KEY: TestKey = TestKey(key_text([0x11; 32]));

fn at(millis: i64) -> UtcMillis {
    UtcMillis::from_millis(millis).expect("an instant")
}

fn subject(last: u8) -> Id {
    Id::new_v7(at(1), [last; 10]).expect("an id")
}

fn paris() -> TimeZoneName {
    TimeZoneName::parse("Europe/Paris").expect("a name")
}

fn created(label: &str) -> (PathBuf, CoreStore) {
    let dir = scratch_dir(label);
    let store = create_core(&dir, &KEY, seal(), &paris(), None, at(1_000)).expect("created");
    (dir, store)
}

/// One transaction of a test.
fn within<T>(store: &mut CoreStore, work: impl FnOnce(&CoreTables<'_>) -> Result<T>) -> T {
    store.transaction(work).expect("committed")
}

/// The files of `dir` and what they hold.
fn contents(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files: Vec<_> = fs::read_dir(dir)
        .expect("listed")
        .map(|entry| entry.expect("an entry").path())
        .map(|path| (path.clone(), fs::read(path).expect("read")))
        .collect();
    files.sort();
    files
}

#[test]
fn a_new_file_holds_its_time_zone_and_nothing_else() {
    let (dir, mut store) = created("core-new");
    store
        .settings()
        .clone()
        .require(Setup::Role(RoleKind::Write))
        .expect("set up");
    within(&mut store, |tables| {
        assert_eq!(tables.time_zone()?, paris());
        assert_eq!(
            tables.clock()?,
            ClockRow {
                uptime: 0,
                wall_seen: at(1_000)
            }
        );
        for key in RuntimePolicyKey::ALL {
            assert_eq!(tables.policy(*key)?, None);
        }
        assert!(tables.deadlines()?.is_empty());
        assert!(tables.suspensions()?.is_empty());
        assert!(tables.alerts()?.is_empty());
        assert_eq!(tables.wrapper_counter()?, WrapperCounterRow::default());
        Ok(())
    });
    store.close().expect("closed");
    let names: Vec<_> = contents(&dir)
        .into_iter()
        .map(|(path, _)| path.file_name().expect("named").to_owned())
        .collect();
    assert_eq!(names, [CORE_FILE_NAME]);
}

#[test]
fn what_a_transaction_wrote_is_read_after_a_reopening() {
    let (dir, mut store) = created("core-reopen");
    let utc = TimeZoneName::parse("UTC").expect("a name");
    let counter = WrapperCounterRow {
        confirmed: Some(7),
        intended: Some(8),
    };
    within(&mut store, |tables| {
        tables.set_time_zone(&utc)?;
        tables.set_policy(RuntimePolicyKey::ProposedUnlockWindow, 60)?;
        tables.set_policy(RuntimePolicyKey::ProposedUnlockWindow, 90)?;
        tables.set_wrapper_counter(counter)
    });
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    within(&mut store, |tables| {
        assert_eq!(tables.time_zone()?, utc);
        assert_eq!(
            tables.policy(RuntimePolicyKey::ProposedUnlockWindow)?,
            Some(90)
        );
        assert_eq!(tables.wrapper_counter()?, counter);
        Ok(())
    });
}

/// A failed transaction leaves nothing, whatever it wrote before.
#[test]
fn a_failed_transaction_writes_nothing() {
    let (_, mut store) = created("core-rollback");
    let failed: Result<()> = store.transaction(|tables| {
        tables.set_policy(RuntimePolicyKey::ProposedUnlockWindow, 60)?;
        Err(Error::NoTransaction)
    });
    assert!(matches!(failed, Err(Error::NoTransaction)));
    let policy = within(&mut store, |tables| {
        tables.policy(RuntimePolicyKey::ProposedUnlockWindow)
    });
    assert_eq!(policy, None);
}

#[test]
fn a_missing_file_is_refused_and_not_created() {
    let dir = scratch_dir("core-missing");
    assert!(matches!(
        open_core(&dir, &KEY, seal()),
        Err(Error::CoreDbMissing(path)) if path == dir.join(CORE_FILE_NAME)
    ));
    assert!(contents(&dir).is_empty());
}

/// A wrong key loses nothing. A file closed in order keeps every byte. SQLite folds the write-ahead
/// log a crash left into its file as the refused connection closes, which moves encrypted pages and
/// needs no key: the last commit is still there for the right one.
#[test]
fn a_file_refused_for_its_key_loses_nothing() {
    let (dir, mut store) = created("core-refused");
    within(&mut store, |tables| {
        tables.set_policy(RuntimePolicyKey::ProposedUnlockWindow, 60)
    });
    let crashed = scratch_dir("core-refused-crashed");
    for (path, bytes) in contents(&dir) {
        let name = path.file_name().expect("named").to_owned();
        if name != "core.db-shm" {
            fs::write(crashed.join(name), bytes).expect("copied");
        }
    }
    let log = fs::metadata(crashed.join("core.db-wal")).expect("a log");
    assert!(log.len() > 0, "the last commit is in the log");
    store.close().expect("closed");

    let before = contents(&dir);
    for directory in [&dir, &crashed] {
        assert!(matches!(
            open_core(directory, &OTHER_KEY, seal()),
            Err(Error::WrongKey)
        ));
    }
    assert!(contents(&dir) == before, "a byte changed");
    for directory in [&dir, &crashed] {
        let mut store = open_core(directory, &KEY, seal()).expect("the right key");
        let policy = within(&mut store, |tables| {
            tables.policy(RuntimePolicyKey::ProposedUnlockWindow)
        });
        assert_eq!(policy, Some(60));
    }
}

#[test]
fn a_damaged_or_empty_file_is_refused_and_kept() {
    let (dir, store) = created("core-damaged");
    store.close().expect("closed");
    let path = dir.join(CORE_FILE_NAME);
    let good = fs::read(&path).expect("read");

    let mut damaged = good.clone();
    damaged[100] ^= 1;
    for bytes in [damaged, b"not a database at all".to_vec()] {
        fs::write(&path, &bytes).expect("damaged");
        assert!(open_core(&dir, &KEY, seal()).is_err());
        assert_eq!(fs::read(&path).expect("read"), bytes);
    }
    fs::write(&path, b"").expect("emptied");
    assert!(matches!(
        open_core(&dir, &KEY, seal()),
        Err(Error::CoreDbSchemaVersion { found: None })
    ));
    assert_eq!(fs::read(&path).expect("read"), b"");
}

#[test]
fn a_file_of_another_version_or_schema_is_refused() {
    let (dir, store) = created("core-schema");
    store.close().expect("closed");
    let path = dir.join(CORE_FILE_NAME);
    let change = |sql: &str| {
        let connection = raw_connection(&path);
        connection.execute_batch(sql).expect("changed");
        connection.close().expect("closed");
    };
    change("UPDATE _meta SET value = 2");
    assert!(matches!(
        open_core(&dir, &KEY, seal()),
        Err(Error::CoreDbSchemaVersion { found: Some(2) })
    ));
    change("DELETE FROM _meta");
    assert!(matches!(
        open_core(&dir, &KEY, seal()),
        Err(Error::CoreDbSchemaVersion { found: None })
    ));
    change(
        "INSERT INTO _meta (key, value) VALUES ('core_db_schema_version', 1);
         CREATE TRIGGER planted AFTER INSERT ON alerts BEGIN DELETE FROM alerts; END;",
    );
    assert!(matches!(
        open_core(&dir, &KEY, seal()),
        Err(Error::CoreDbSchemaChanged)
    ));
    change("DROP TRIGGER planted");
    open_core(&dir, &KEY, seal()).expect("this version's schema");
    change("DROP TABLE _meta");
    assert!(matches!(
        open_core(&dir, &KEY, seal()),
        Err(Error::CoreDbSchemaVersion { found: None })
    ));
}

/// Creating a file never takes the place of one, nor of what is left of one: the pages of an old
/// write-ahead log would be read into the new file.
#[test]
fn a_file_is_never_created_over_another() {
    let (dir, store) = created("core-over");
    store.close().expect("closed");
    let before = contents(&dir);
    assert!(matches!(
        create_core(&dir, &KEY, seal(), &paris(), None, at(2_000)),
        Err(Error::AlreadyExists(_))
    ));
    assert_eq!(contents(&dir), before);

    let left = scratch_dir("core-left-wal");
    let wal = left.join("core.db-wal");
    fs::write(&wal, b"pages of the file that was there").expect("left");
    assert!(matches!(
        create_core(&left, &KEY, seal(), &paris(), None, at(2_000)),
        Err(Error::AlreadyExists(path)) if path == wal
    ));
    assert_eq!(contents(&left).len(), 1);
}

#[test]
fn what_an_interrupted_creation_left_is_discarded() {
    let dir = scratch_dir("core-interrupted");
    fs::write(dir.join("core.db.create"), b"half a file").expect("left");
    fs::write(dir.join("core.db.create-wal"), b"half a log").expect("left");
    let mut store = create_core(&dir, &KEY, seal(), &paris(), None, at(1_000)).expect("created");
    assert_eq!(within(&mut store, |tables| tables.time_zone()), paris());
}

/// The connection runs under the write policy: rows only.
#[test]
fn the_connection_changes_no_schema() {
    let (_, store) = created("core-policy");
    for sql in [
        "CREATE TABLE planted (id INTEGER)",
        "DROP TABLE alerts",
        "UPDATE _meta SET value = 2",
        "ATTACH DATABASE ':memory:' AS other",
    ] {
        let error = store.raw().execute_batch(sql).expect_err("refused");
        assert!(crate::is_refusal(&error), "{sql}");
    }
}

fn veto(last: u8) -> NewDeadline {
    NewDeadline {
        kind: DeadlineKind::AdultVeto,
        subject: subject(last),
        duration: 500,
        wall_deadline: at(1_500),
        uptime_start: 10,
        gained_by: Some(subject(last + 1)),
    }
}

#[test]
fn a_deadline_is_one_per_kind_and_subject_and_its_id_is_never_used_again() {
    let (_, mut store) = created("core-deadlines");
    within(&mut store, |tables| {
        let first = tables.insert_deadline(&veto(1))?.expect("stored");
        assert_eq!(tables.insert_deadline(&veto(1))?, None);
        let other_kind = NewDeadline {
            kind: DeadlineKind::RecoveryWait,
            ..veto(1)
        };
        let second = tables.insert_deadline(&other_kind)?.expect("stored");
        tables.move_deadline(first, at(9_000))?;
        tables.end_deadline(second)?;
        assert_eq!(
            tables.deadlines()?,
            [
                DeadlineRow {
                    id: first,
                    deadline: NewDeadline {
                        wall_deadline: at(9_000),
                        ..veto(1)
                    },
                    is_over: false
                },
                DeadlineRow {
                    id: second,
                    deadline: other_kind,
                    is_over: true
                }
            ]
        );
        tables.remove_deadline(second)?;
        let third = tables.insert_deadline(&other_kind)?.expect("stored");
        assert!(third > second, "{third:?}");
        Ok(())
    });
}

/// One step of a transaction.
type Step<'a> = &'a dyn Fn(&CoreTables<'_>) -> Result<()>;

/// Third check, Info 3: a statement that does not change the one row meant for it is refused, and what the
/// transaction wrote before is not kept.
#[test]
fn a_change_that_misses_its_row_fails() {
    let (_, mut store) = created("core-missed");
    let id = within(&mut store, |tables| tables.insert_deadline(&veto(1))).expect("stored");
    let missing = DeadlineId::from_i64(id.as_i64() + 1);
    let steps: [Step<'_>; 3] = [
        &|tables| tables.end_deadline(missing),
        &|tables| tables.move_deadline(missing, at(9_000)),
        &|tables| tables.remove_deadline(missing),
    ];
    for (step, miss) in steps.iter().enumerate() {
        let missed: Result<()> = store.transaction(|tables| {
            tables.remove_deadline(id)?;
            miss(tables)
        });
        assert!(matches!(missed, Err(Error::CoreDbMixed)), "{step}");
        let kept = within(&mut store, |tables| tables.deadlines());
        assert_eq!(kept.len(), 1, "{step}");
    }
}

#[test]
fn one_suspension_lasts_at_a_time_and_is_acknowledged_once() {
    let (_, mut store) = created("core-suspensions");
    let by = Acknowledger::Adult(subject(3));
    let first = within(&mut store, |tables| {
        let first = tables.suspend(SuspensionCause::ClockJump, moved(5))?;
        assert_eq!(tables.open_suspension()?.map(|open| open.id), Some(first));
        Ok(first)
    });
    let twice: Result<SuspensionId> =
        store.transaction(|tables| tables.suspend(SuspensionCause::ClockBehind, moved(6)));
    assert!(matches!(twice, Err(Error::AlreadySuspended)));
    within(&mut store, |tables| {
        assert!(tables.acknowledge(first, at(7), by)?);
        assert!(!tables.acknowledge(first, at(8), Acknowledger::InstanceAdmin)?);
        assert_eq!(tables.open_suspension()?, None);
        tables.suspend(SuspensionCause::DelayDisagreement, moved(9))?;
        let all = tables.suspensions()?;
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].acknowledged, Some((at(7), by)));
        assert_eq!(all[1].acknowledged, None);
        let told: Vec<_> = all
            .iter()
            .map(|one| (one.suspended_at, one.moved))
            .collect();
        assert_eq!(told, [(at(5), moved(5)), (at(9), moved(9))]);
        // It moves again, by nobody knows how much, and nothing else of the row changes.
        let again = ClockMove {
            before: None,
            after: at(11),
            is_measured: false,
        };
        tables.clock_moved(all[1].id, again)?;
        let last = tables.open_suspension()?.expect("it lasts");
        assert_eq!((last.suspended_at, last.moved), (at(9), again));
        assert_eq!(tables.suspensions()?[0], all[0]);
        Ok(())
    });
}

/// Story 9.16: what an account marked as seen is kept with the file, is its own, and never goes back.
#[test]
fn who_saw_an_alert_is_kept_for_each_recipient() {
    let (dir, mut store) = created("core-alerts-seen");
    let alert = NewAlert {
        audience: AlertAudience::EveryAdult,
        kind: "a_kind",
        parameters: "",
        cause: "a",
        is_security: true,
    };
    let of_subject = member(1);
    let (admin, member) = (
        AlertRecipient::InstanceAdmin,
        AlertRecipient::Member(subject(1)),
    );
    let (id, mark) = within(&mut store, |tables| {
        let mut marks = vec![tables.alerts_mark()?];
        let id = tables.insert_alert(&alert, 1, at(10))?;
        marks.push(tables.alerts_mark()?);
        tables.repeat_alert(id, "", 2, at(20))?;
        marks.push(tables.alerts_mark()?);
        for times in [1, 3, 2] {
            tables.set_alert_seen(id, member, times)?;
        }
        marks.push(tables.alerts_mark()?);
        tables.set_alert_seen(id, admin, 1)?;
        marks.push(tables.alerts_mark()?);
        // Who is told of it may change with what is known of the members.
        assert!(tables.insert_member(&of_subject)?);
        assert!(tables.suspend_member(subject(1), at(21))?);
        marks.push(tables.alerts_mark()?);
        assert!(tables.insert_addition(subject(2), subject(1), at(22))?);
        marks.push(tables.alerts_mark()?);
        for (place, mark) in marks.iter().enumerate() {
            assert!(!marks[..place].contains(mark), "{place} is told");
        }
        Ok((id, tables.alerts_mark()?))
    });
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    let before = store.changes();
    within(&mut store, |tables| {
        assert_eq!(tables.alerts_mark()?, mark);
        assert_eq!(tables.alerts_seen(member)?, [(id, 3)]);
        assert_eq!(tables.alerts_seen(admin)?, [(id, 1)]);
        Ok(())
    });
    assert_eq!(store.changes(), before, "nothing was written");
    within(&mut store, |tables| {
        tables.remove_alert(id)?;
        assert_eq!(tables.alerts_seen(member)?, []);
        assert_eq!(tables.alerts_seen(admin)?, []);
        Ok(())
    });
    assert_ne!(store.changes(), before);
}

#[test]
fn an_alert_keeps_its_count_and_its_deliveries() {
    let (dir, mut store) = created("core-alerts");
    let alert = NewAlert {
        audience: AlertAudience::EveryAdult,
        kind: "a_kind",
        parameters: "a=1",
        cause: "a",
        is_security: true,
    };
    let delivery = |recipient, state, attempts| AlertDeliveryRow {
        recipient,
        state,
        attempts,
        told: attempts,
        changed_at: at(30),
    };
    let id = within(&mut store, |tables| {
        let id = tables.insert_alert(&alert, 1, at(10))?;
        let other = NewAlert {
            cause: "b",
            ..alert
        };
        let removed = tables.insert_alert(&other, 7, at(11))?;
        tables.repeat_alert(id, "a=2", 1, at(20))?;
        for last in [1, 2] {
            tables.put_delivery(
                id,
                &delivery(
                    AlertRecipient::Member(subject(last)),
                    AlertDeliveryState::Sending,
                    1,
                ),
            )?;
        }
        tables.put_delivery(
            id,
            &delivery(
                AlertRecipient::InstanceAdmin,
                AlertDeliveryState::Pending,
                0,
            ),
        )?;
        tables.put_delivery(
            removed,
            &delivery(
                AlertRecipient::InstanceAdmin,
                AlertDeliveryState::Pending,
                0,
            ),
        )?;
        tables.put_delivery(
            id,
            &delivery(
                AlertRecipient::Member(subject(1)),
                AlertDeliveryState::Delivered,
                1,
            ),
        )?;
        tables.remove_alert(removed)?;
        assert_eq!(tables.alert(removed)?, None);
        assert_eq!(tables.alert_count()?, 1);
        Ok(id)
    });
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    within(&mut store, |tables| {
        let interrupted = tables.move_deliveries(
            AlertDeliveryState::Sending,
            AlertDeliveryState::Interrupted,
            at(30),
        )?;
        assert_eq!(interrupted, 1);
        let stored = tables.alert(id)?.expect("kept");
        assert_eq!(tables.alerts()?, std::slice::from_ref(&stored));
        assert_eq!(tables.alert_like(&alert)?, Some(stored.clone()));
        assert_eq!(tables.alert_like(&NewAlert { kind: "b", ..alert })?, None);
        assert!(
            tables.insert_alert(&alert, 1, at(40)).is_err(),
            "one row each"
        );
        assert_eq!(
            stored,
            AlertRow {
                id,
                audience: AlertAudience::EveryAdult,
                kind: "a_kind".to_owned(),
                parameters: "a=2".to_owned(),
                is_security: true,
                raised_at: at(10),
                last_raised_at: at(20),
                times: 2,
                over_at: None,
                deliveries: vec![
                    delivery(
                        AlertRecipient::InstanceAdmin,
                        AlertDeliveryState::Pending,
                        0
                    ),
                    delivery(
                        AlertRecipient::Member(subject(1)),
                        AlertDeliveryState::Delivered,
                        1
                    ),
                    delivery(
                        AlertRecipient::Member(subject(2)),
                        AlertDeliveryState::Interrupted,
                        1
                    ),
                ],
            }
        );
        Ok(())
    });
}

#[test]
fn a_household_key_version_is_lowered_only_by_a_replacement() {
    let (_, mut store) = created("core-versions");
    within(&mut store, |tables| {
        assert_eq!(tables.household_key_version(subject(1))?, None);
        for (stored, kept) in [(2, 2), (1, 2), (u32::MAX, u32::MAX), (3, u32::MAX)] {
            tables.raise_household_key_version(subject(1), stored)?;
            assert_eq!(tables.household_key_version(subject(1))?, Some(kept));
        }
        assert_eq!(tables.household_key_version(subject(2))?, None);
        tables.replace_household_key_version(subject(1), 3)?;
        assert_eq!(tables.household_key_version(subject(1))?, Some(3));
        Ok(())
    });
    store
        .transaction(|tables| tables.raise_household_key_version(subject(2), 0))
        .expect_err("no such version");
}

/// A value outside its closed set is refused as it is read, never repaired.
#[test]
fn a_value_outside_its_closed_set_is_refused() {
    let (dir, mut store) = created("core-malformed");
    within(&mut store, |tables| {
        tables.insert_deadline(&veto(1))?;
        tables.suspend(SuspensionCause::ClockJump, moved(5))
    });
    store.close().expect("closed");
    let connection = raw_connection(&dir.join(CORE_FILE_NAME));
    connection
        .execute_batch(
            "UPDATE deadlines SET kind = 'soon'; UPDATE suspensions SET cause = 'why not';
             UPDATE household SET time_zone = 'nowhere at all';",
        )
        .expect("changed");
    let rows = authenticated_rows(&connection).expect("read");
    store_mac(&connection, &PlainSeal, &rows).expect("sealed");
    connection.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    let malformed = |result: Result<()>, expected: &str| match result {
        Err(Error::MalformedCoreRow { table, column }) => {
            assert_eq!(format!("{table}.{column}"), expected);
        }
        other => panic!("{other:?}"),
    };
    malformed(
        store.transaction(|tables| tables.deadlines().map(drop)),
        "deadlines.kind",
    );
    malformed(
        store.transaction(|tables| tables.open_suspension().map(drop)),
        "suspensions.cause",
    );
    malformed(
        store.transaction(|tables| tables.time_zone().map(drop)),
        "household.time_zone",
    );
}

/// The pages a table and its indexes are made of, when each is one page.
fn root_pages(path: &Path, table: &str) -> Vec<usize> {
    let connection = raw_connection(path);
    let mut statement = connection
        .prepare("SELECT rootpage FROM sqlite_master WHERE tbl_name = ?1 AND rootpage > 0")
        .expect("prepared");
    let pages = statement
        .query_map([table], |row| row.get::<_, i64>(0))
        .expect("read");
    pages
        .map(|page| usize::try_from(page.expect("a page")).expect("positive"))
        .collect()
}

const PAGE: usize = 4096;

/// `file` with the pages `pages` of `older`.
fn spliced(file: &[u8], older: &[u8], pages: &[usize]) -> Vec<u8> {
    let mut spliced = file.to_vec();
    for page in pages {
        let bytes = (page - 1) * PAGE..page * PAGE;
        spliced[bytes.clone()].copy_from_slice(&older[bytes]);
    }
    spliced
}

/// Review M1: the pages of a table of an older copy are valid pages of the file, and are refused beside
/// today's others, whichever table they are of. The whole older copy is not.
#[test]
fn pages_of_an_older_copy_are_refused_beside_today_s() {
    let (dir, mut store) = created("core-splice");
    let path = dir.join(CORE_FILE_NAME);
    let kept = within(&mut store, |tables| {
        let id = tables.suspend(SuspensionCause::ClockJump, moved(5))?;
        tables.set_wrapper_counter(WrapperCounterRow {
            confirmed: Some(1),
            intended: None,
        })?;
        tables.insert_deadline(&veto(1))?;
        tables.replace_household_key_version(subject(1), 1)?;
        tables.append_audit_entry(subject(1), &[1])?;
        tables.replace_audit_log(subject(1))?;
        tables.set_audit_end(subject(1), &head(1, 1))?;
        tables.set_audit_spool(SPOOL)?;
        tables.set_audit_check(&audit_check(1))?;
        tables.set_audit_watch(&audit_watch(1))?;
        tables.set_audit_difference(&audit_difference(1))?;
        tables.set_counter_finding("one", at(1))?;
        tables.set_audit_loss(&audit_loss(1))?;
        tables.set_instance_name(&instance_name("one.example.org"))?;
        assert!(tables.insert_passkey(&passkey(1))?);
        assert!(tables.insert_device(&device(1))?);
        tables.set_push_destination(&push_destination(1))?;
        tables.set_private_destination(&private_destination("10.0.0.0/24"))?;
        tables.set_audit_sink(&audit_sink("one.example.org"))?;
        Ok(id)
    });
    store.close().expect("closed");
    let older = fs::read(&path).expect("read");

    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    within(&mut store, |tables| {
        for row in tables.deadlines()? {
            tables.remove_deadline(row.id)?;
        }
        tables.insert_deadline(&veto(1))?;
        tables.set_clock(ClockRow {
            uptime: 9_000,
            wall_seen: at(10_000),
        })?;
        tables.set_wrapper_counter(WrapperCounterRow {
            confirmed: Some(2),
            intended: None,
        })?;
        tables.replace_household_key_version(subject(1), 2)?;
        tables.remove_audit_entry(subject(1))?;
        tables.set_audit_end(subject(1), &head(2, 2))?;
        tables.set_audit_spool(AuditSpoolRow { next: 9, ..SPOOL })?;
        tables.set_audit_check(&audit_check(2))?;
        tables.set_audit_watch(&audit_watch(2))?;
        tables.set_audit_difference(&audit_difference(2))?;
        tables.set_counter_finding("one", at(2))?;
        tables.set_audit_loss(&audit_loss(2))?;
        tables.set_instance_name(&instance_name("two.example.org"))?;
        tables.passkey_used(&passkey(1).credential_id, 9, true)?;
        tables.set_setup_choice(&instance_name("two.example.org"), CertificateSource::Files)?;
        tables.end_bootstrap(at(9))?;
        assert!(tables.insert_administrator(&administrator(1))?);
        assert!(tables.insert_member(&member(1))?);
        assert!(tables.insert_enrollment_intent(&enrollment_intent(2))?);
        assert!(tables.insert_passphrase_intent(&passphrase_intent(1))?);
        tables.insert_former_destination(&push_destination(1), moment(1))?;
        assert!(tables.insert_addition(subject(2), subject(1), at(9))?);
        assert!(tables.remove_device(device(1).id)?);
        assert!(tables.insert_device(&device(2))?);
        assert!(tables.suspend_member(member(1).id, at(9))?);
        tables.set_kill_switch(&kill_switch(2))?;
        tables.set_push_destination(&push_destination(2))?;
        tables.set_private_destination(&private_destination("10.0.1.0/24"))?;
        tables.set_audit_sink(&audit_sink("two.example.org"))?;
        assert!(tables.acknowledge(kept, at(9), Acknowledger::InstanceAdmin)?);
        Ok(())
    });
    store.close().expect("closed");
    let today = fs::read(&path).expect("read");
    assert_eq!(older.len(), today.len());

    for (table, _) in AUTHENTICATED {
        let pages = root_pages(&path, table);
        fs::write(&path, spliced(&today, &older, &pages)).expect("spliced");
        assert!(
            matches!(open_core(&dir, &KEY, seal()), Err(Error::CoreDbMixed)),
            "{table}"
        );
        let mac = [pages, root_pages(&path, "rows_mac")].concat();
        fs::write(&path, spliced(&today, &older, &mac)).expect("spliced");
        assert!(
            matches!(open_core(&dir, &KEY, seal()), Err(Error::CoreDbMixed)),
            "{table} with its MAC"
        );
        fs::write(&path, &today).expect("put back");
    }
    for whole in [&today, &older] {
        fs::write(&path, whole).expect("written");
        open_core(&dir, &KEY, seal()).expect("of one moment");
    }
}

/// Story 9.5: an addition goes from begun to enrolled to checked, each once and in that order, and stays over an opening.
#[test]
fn an_addition_is_kept_from_the_command_to_its_check() {
    let (dir, mut store) = created("core-additions");
    let row = |member, enrolled, is_checked| AdditionRow {
        member: subject(member),
        added_by: subject(1),
        begun_at: at(5),
        enrolled,
        waits_since: enrolled.map(|_| moment(9)),
        is_checked,
        refused: None,
    };
    within(&mut store, |tables| {
        assert_eq!(tables.additions()?, []);
        for member in [3, 2] {
            assert!(tables.insert_addition(subject(member), subject(1), at(5))?);
        }
        assert!(!tables.insert_addition(subject(3), subject(2), at(6))?);
        assert_eq!(
            tables.additions()?,
            [row(3, None, false), row(2, None, false)]
        );
        Ok(())
    });
    let refused = |store: &mut CoreStore, change: &dyn Fn(&CoreTables<'_>) -> Result<()>| {
        assert!(store.transaction(|tables| change(tables)).is_err());
    };
    refused(&mut store, &|tables| {
        tables.set_addition_checked(subject(3))
    });
    refused(&mut store, &|tables| {
        tables.set_addition_enrolled(subject(4), moment(7), moment(9))
    });
    within(&mut store, |tables| {
        tables.set_addition_enrolled(subject(3), moment(7), moment(9))
    });
    refused(&mut store, &|tables| {
        tables.set_addition_enrolled(subject(3), moment(8), moment(9))
    });
    within(&mut store, |tables| tables.set_addition_checked(subject(3)));
    refused(&mut store, &|tables| {
        tables.set_addition_checked(subject(3))
    });
    refused(&mut store, &|tables| tables.remove_addition(subject(4)));
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    within(&mut store, |tables| {
        let enrolled = row(3, Some(moment(7)), true);
        assert_eq!(tables.additions()?, [enrolled, row(2, None, false)]);
        tables.remove_addition(subject(2))?;
        assert_eq!(tables.additions()?, [enrolled]);
        Ok(())
    });
}

/// Story 9.6: whoever is refused loses every way in and keeps their name until their keys are gone; nobody else loses any.
#[test]
fn a_refusal_takes_every_way_in_from_one_member() {
    let (dir, mut store) = created("core-refused");
    let of = |number, row: PasskeyRow| PasskeyRow {
        member: subject(number),
        ..row
    };
    let device_of = |number| DeviceRow {
        member: subject(number),
        ..device(number)
    };
    let destination_of = |number, is_second| PushDestinationRow {
        recipient: AlertRecipient::Member(subject(number)),
        is_second,
        ..push_destination(number)
    };
    let said = Refused {
        by: subject(1),
        at: at(9),
    };
    within(&mut store, |tables| {
        for number in [1, 2] {
            assert!(tables.insert_member(&member(number))?);
            assert!(tables.insert_passkey(&of(number, passkey(number)))?);
            assert!(tables.insert_device(&device_of(number))?);
            tables.replace_household_key_version(subject(number), 1)?;
            for is_second in [false, true] {
                tables.set_push_destination(&destination_of(number, is_second))?;
            }
        }
        assert!(tables.insert_passkey(&of(2, passkey(3)))?);
        assert!(tables.insert_addition(subject(2), subject(1), at(5))?);
        Ok(())
    });
    let fails = |store: &mut CoreStore, change: &dyn Fn(&CoreTables<'_>) -> Result<()>| {
        assert!(store.transaction(|tables| change(tables)).is_err());
    };
    // Neither somebody who did not enroll, nor one who was not added, nor one whom nobody refused.
    for number in [1, 2] {
        fails(&mut store, &|tables| {
            tables.refuse_addition(subject(number), said)
        });
        fails(&mut store, &|tables| {
            tables.remove_refused_member(subject(number))
        });
        fails(&mut store, &|tables| {
            tables.set_addition_adder(subject(number), subject(3), moment(8))
        });
    }
    within(&mut store, |tables| {
        tables.set_addition_enrolled(subject(2), moment(7), moment(7))
    });
    fails(&mut store, &|tables| {
        tables.remove_refused_member(subject(2))
    });
    within(&mut store, |tables| {
        tables.set_addition_adder(subject(2), subject(3), moment(8))?;
        let addition = &tables.additions()?[0];
        assert_eq!(addition.added_by, subject(3));
        assert_eq!(addition.waits_since, Some(moment(8)));
        assert!(tables.suspend_member(subject(2), at(8))?);
        for (cause, state) in [
            ("a", AlertDeliveryState::Pending),
            ("b", AlertDeliveryState::Interrupted),
            ("c", AlertDeliveryState::Delivered),
        ] {
            let alert = NewAlert {
                audience: AlertAudience::EveryAdult,
                kind: "a_kind",
                parameters: "",
                cause,
                is_security: true,
            };
            let id = tables.insert_alert(&alert, 1, at(8))?;
            for recipient in [1, 2].map(|number| AlertRecipient::Member(subject(number))) {
                let delivery = AlertDeliveryRow {
                    recipient,
                    state: if recipient == AlertRecipient::Member(subject(1)) {
                        AlertDeliveryState::Delivered
                    } else {
                        state
                    },
                    attempts: 1,
                    told: 1,
                    changed_at: at(8),
                };
                tables.put_delivery(id, &delivery)?;
                tables.set_alert_seen(id, recipient, 1)?;
            }
            for number in [1, 2] {
                tables.withhold_alert(id, subject(number), 1)?;
            }
        }
        for number in [1, 2] {
            tables.insert_former_destination(&destination_of(number, false), moment(8))?;
            assert!(tables.insert_passphrase_intent(&passphrase_intent(number))?);
        }
        tables.refuse_addition(subject(2), said)
    });
    fails(&mut store, &|tables| {
        tables.refuse_addition(subject(2), said)
    });
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    within(&mut store, |tables| {
        let [addition] = &*tables.additions()? else {
            panic!("it is kept");
        };
        assert_eq!(addition.refused, Some(said));
        // An alert makes room again without them: nothing of it waits for who cannot be told.
        let waits: Vec<_> = tables
            .alerts()?
            .into_iter()
            .map(|alert| alert.deliveries.len())
            .collect();
        assert_eq!(waits, [1, 1, 2]);
        let marks = [1, 2].map(|number| {
            let one = AlertRecipient::Member(subject(number));
            let (seen, withheld) = (tables.alerts_seen(one), tables.alerts_withheld(one));
            (seen.expect("read").len(), withheld.expect("read").len())
        });
        assert_eq!(marks, [(3, 3), (0, 0)]);
        let former = tables.former_destinations()?;
        let former: Vec<_> = former.iter().map(|row| row.recipient).collect();
        assert_eq!(former, [AlertRecipient::Member(subject(1))]);
        assert_eq!(tables.passphrase_intents()?, [passphrase_intent(1)]);
        assert_eq!(tables.passkeys()?, [of(1, passkey(1))]);
        assert_eq!(tables.devices()?, [device_of(1)]);
        let own = [false, true].map(|is_second| destination_of(1, is_second));
        assert_eq!(tables.push_destinations()?, own);
        assert_eq!(tables.members()?.len(), 2);
        // What a request stored that was under way goes with them.
        assert!(!tables.insert_passkey(&of(2, passkey(2)))?);
        tables.set_push_destination(&destination_of(2, false))?;
        tables.remove_refused_member(subject(2))?;
        assert_eq!(tables.passkeys()?, [of(1, passkey(1))]);
        assert_eq!(tables.push_destinations()?, own);
        assert_eq!(tables.suspended_members()?, []);
        assert_eq!(tables.members()?, [member(1)]);
        assert_eq!(tables.additions()?, []);
        assert_eq!(tables.household_key_version(subject(2))?, None);
        assert_eq!(tables.household_key_version(subject(1))?, Some(1));
        Ok(())
    });
}

/// Story 9.5, with 9.10: a suspension takes back the word of root and ends the delay of whoever was added, and ends that of
/// whom the suspended one added. Nobody else's changes, nor that of somebody who enrolls still.
#[test]
fn a_suspension_has_an_addition_checked_and_waited_for_again() {
    let (_dir, mut store) = created("core-additions-suspended");
    within(&mut store, |tables| {
        for number in 1..=5 {
            assert!(tables.insert_member(&member(number))?);
        }
        // Of 3 and 6, whom 2 added; of 4 and 5, whom 1 did.
        for (added, by) in [(3, 2), (4, 1), (5, 1), (6, 2)] {
            assert!(tables.insert_addition(subject(added), subject(by), at(5))?);
        }
        for added in [3, 4, 5] {
            tables.set_addition_enrolled(subject(added), moment(7), moment(7))?;
            tables.set_addition_checked(subject(added))?;
        }
        Ok(())
    });
    let stand = |store: &mut CoreStore| {
        let rows = within(store, |tables| tables.additions());
        let of = |row: &AdditionRow| (row.enrolled, row.waits_since, row.is_checked);
        rows.iter().map(of).collect::<Vec<_>>()
    };
    let since = Some(moment(7));
    let (waits, begun) = ((since, since, true), (None, None, false));
    assert_eq!(stand(&mut store), [waits, waits, waits, begun]);
    within(&mut store, |tables| {
        assert!(tables.suspend_member(subject(4), at(8))?);
        Ok(())
    });
    let suspended = (since, None, false);
    assert_eq!(stand(&mut store), [waits, suspended, waits, begun]);
    within(&mut store, |tables| {
        assert!(tables.suspend_member(subject(2), at(9))?);
        Ok(())
    });
    let added_by_them = (since, None, true);
    assert_eq!(stand(&mut store), [added_by_them, suspended, waits, begun]);
    // Whose account is stored after the one who added them was suspended.
    within(&mut store, |tables| {
        tables.set_addition_enrolled(subject(6), moment(7), moment(10))
    });
    let enrolled_late = (since, None, false);
    let rows = [added_by_them, suspended, waits, enrolled_late];
    assert_eq!(stand(&mut store), rows);
}

/// An entry stays, in the order it came, until it is removed; the log is remembered, and what it was before.
#[test]
fn the_audit_entries_and_their_log_are_kept() {
    let (dir, mut store) = created("core-audit");
    let before = within(&mut store, |tables| {
        tables.append_audit_entry(subject(2), &[2])?;
        tables.append_audit_entry(subject(1), &[1, 1])?;
        tables.replace_audit_log(subject(3))
    });
    assert_eq!(before, None, "the first log is no replacement");
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    within(&mut store, |tables| {
        let kept = [(subject(2), vec![2]), (subject(1), vec![1, 1])];
        assert_eq!(tables.audit_entries()?, kept);
        for _ in 0..2 {
            tables.remove_audit_entry(subject(2))?;
        }
        assert_eq!(tables.audit_entries()?, kept[1..]);
        assert_eq!(tables.replace_audit_log(subject(3))?, Some(subject(3)));
        assert_eq!(tables.replace_audit_log(subject(4))?, Some(subject(3)));
        assert_eq!(tables.replace_audit_log(subject(4))?, Some(subject(4)));
        Ok(())
    });
}

fn head(sequence: u64, hash: u8) -> AuditHead {
    AuditHead {
        sequence,
        hash: vec![hash; 36],
    }
}

/// The last place of the log goes forward, back only when it is set, and is of one log.
#[test]
fn the_end_of_the_audit_log_is_kept() {
    let (dir, mut store) = created("core-audit-end");
    within(&mut store, |tables| {
        tables.set_audit_end(subject(1), &head(1, 1))?;
        assert_eq!(tables.audit_end()?, None, "there is no log yet");
        tables.replace_audit_log(subject(1))?;
        assert_eq!(tables.audit_end()?, None, "no place of it is known");
        tables.set_audit_end(subject(1), &head(0, 1))?;
        tables.advance_audit_end(subject(1), &head(5, 2))?;
        for other in [head(4, 3), head(5, 3)] {
            tables.advance_audit_end(subject(1), &other)?;
        }
        tables.advance_audit_end(subject(2), &head(9, 3))?;
        tables.replace_audit_log(subject(1))?;
        Ok(())
    });
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    within(&mut store, |tables| {
        assert_eq!(tables.audit_end()?, Some((subject(1), head(5, 2))));
        tables.set_audit_end(subject(1), &head(3, 4))?;
        assert_eq!(tables.audit_end()?, Some((subject(1), head(3, 4))));
        // Also from the last number there is, which no place is after.
        let last = AuditHead {
            sequence: i64::MAX as u64,
            ..head(0, 5)
        };
        tables.advance_audit_end(subject(1), &last)?;
        assert_eq!(tables.audit_end()?, Some((subject(1), last)));
        tables.set_audit_end(subject(1), &head(3, 4))?;
        assert_eq!(tables.audit_end()?, Some((subject(1), head(3, 4))));
        tables.replace_audit_log(subject(2))?;
        assert_eq!(tables.audit_end()?, None, "of another log");
        Ok(())
    });
}

const SPOOL: AuditSpoolRow = AuditSpoolRow {
    spool: [3; 16],
    slots: 8,
    first: 2,
    next: 6,
};

/// The one row of the spool is replaced, and one whose end is before its start is not stored.
#[test]
fn what_is_known_of_the_audit_spool_is_kept() {
    let (dir, mut store) = created("core-spool");
    within(&mut store, |tables| {
        assert_eq!(tables.audit_spool()?, None);
        tables.set_audit_spool(SPOOL)?;
        let later = AuditSpoolRow { first: 6, ..SPOOL };
        tables.set_audit_spool(later)?;
        assert_eq!(tables.audit_spool()?, Some(later));
        let ends_before = AuditSpoolRow { first: 7, ..SPOOL };
        assert!(tables.set_audit_spool(ends_before).is_err());
        Ok(())
    });
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    let kept = within(&mut store, |tables| tables.audit_spool());
    assert_eq!(kept, Some(AuditSpoolRow { first: 6, ..SPOOL }));
}

/// A check that found the first `sequence` entries whole.
fn audit_check(sequence: u64) -> AuditCheckRow {
    AuditCheckRow {
        checked_at: at(7),
        result: AuditCheckResult::Whole {
            log: subject(3),
            sequence,
            hash: vec![9; 36],
        },
    }
}

/// Story 6.4, AC3: the last check stays, whatever it found, and takes the place of the one before.
#[test]
fn the_last_check_of_the_audit_chain_is_kept() {
    let (dir, mut store) = created("core-audit-check");
    assert_eq!(within(&mut store, |tables| tables.audit_check()), None);
    let broken = AuditFlaw::ALL.iter().map(|flaw| AuditCheckRow {
        checked_at: at(8),
        result: AuditCheckResult::Broken {
            sequence: 4,
            flaw: *flaw,
        },
    });
    for check in broken.chain([audit_check(5)]) {
        within(&mut store, |tables| tables.set_audit_check(&check));
        store.close().expect("closed");
        store = open_core(&dir, &KEY, seal()).expect("opened");
        let kept = within(&mut store, |tables| tables.audit_check());
        assert_eq!(kept, Some(check));
    }
}

fn audit_watch(number: u8) -> AuditWatchRow {
    AuditWatchRow {
        waiting_since: moment(number),
        failing_since: None,
        is_unchecked_told: false,
        is_broken_told: true,
        is_cut_since: false,
        is_replaced_since: true,
    }
}

/// Story 11.1, AC7: what is known of the checks stays, and takes the place of what was known before.
#[test]
fn what_is_known_of_the_checks_of_the_chain_is_kept() {
    let (dir, mut store) = created("core-audit-watch");
    assert_eq!(within(&mut store, |tables| tables.audit_watch()), None);
    let failing = AuditWatchRow {
        failing_since: Some(moment(9)),
        is_unchecked_told: true,
        is_broken_told: false,
        is_cut_since: true,
        is_replaced_since: false,
        ..audit_watch(2)
    };
    for watch in [audit_watch(1), failing] {
        within(&mut store, |tables| tables.set_audit_watch(&watch));
        store.close().expect("closed");
        store = open_core(&dir, &KEY, seal()).expect("opened");
        let kept = within(&mut store, |tables| tables.audit_watch());
        assert_eq!(kept, Some(watch));
    }
}

/// Story 11.6: a difference with the audit sink stays beside the last check, until it is taken back.
#[test]
fn a_difference_with_the_audit_sink_is_kept_beside_the_check() {
    let (dir, mut store) = created("core-audit-difference");
    assert_eq!(within(&mut store, |tables| tables.audit_difference()), None);
    for sequence in [6, 0] {
        within(&mut store, |tables| {
            tables.set_audit_difference(&audit_difference(sequence))?;
            tables.set_audit_check(&audit_check(5))
        });
        store.close().expect("closed");
        store = open_core(&dir, &KEY, seal()).expect("opened");
        let kept = within(&mut store, |tables| tables.audit_difference());
        assert_eq!(kept, Some(audit_difference(sequence)));
    }
    within(&mut store, |tables| tables.remove_audit_difference());
    assert_eq!(within(&mut store, |tables| tables.audit_difference()), None);
}

#[test]
fn each_counter_finding_is_kept_with_its_last_time() {
    let (_dir, mut store) = created("core-counter-findings");
    within(&mut store, |tables| {
        tables.set_counter_finding("two", at(1))?;
        tables.set_counter_finding("one", at(2))?;
        tables.set_counter_finding("two", at(3))
    });
    let kept = within(&mut store, |tables| tables.counter_findings());
    assert_eq!(kept, [("one".to_owned(), at(2)), ("two".to_owned(), at(3))]);
}

fn audit_difference(sequence: u64) -> AuditDifferenceRow {
    AuditDifferenceRow {
        found_at: at(9),
        log: subject(3),
        sequence,
    }
}

fn audit_loss(mark: u64) -> AuditLossRow {
    AuditLossRow {
        mark,
        is_replaced: mark % 2 == 1,
        entries_before: (mark > 1).then_some(9),
        entries_now: 4,
        times: 3,
        first_seen_at: at(5),
        last_seen_at: at(6),
        told: moment(7),
        told_times: 2,
    }
}

/// D178: a loss of the audit log stays until it is acknowledged, whichever log takes the entries, and the next one
/// of its kind takes its place.
#[test]
fn a_loss_of_the_audit_log_is_kept_until_it_is_removed() {
    let (dir, mut store) = created("core-audit-loss");
    within(&mut store, |tables| {
        assert_eq!(tables.audit_losses()?, []);
        for loss in [1, 2, 3, 4].map(audit_loss) {
            tables.set_audit_loss(&loss)?;
            assert!(tables.audit_losses()?.contains(&loss));
        }
        let unknown = AuditLossRow {
            entries_before: None,
            ..audit_loss(6)
        };
        assert!(tables.set_audit_loss(&unknown).is_err(), "of a lost end");
        tables.replace_audit_log(subject(1)).map(drop)
    });
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    within(&mut store, |tables| {
        assert_eq!(tables.audit_losses()?, [4, 3].map(audit_loss));
        tables.remove_audit_loss(true)?;
        assert_eq!(tables.audit_losses()?, [audit_loss(4)]);
        assert!(tables.remove_audit_loss(true).is_err(), "there is none");
        tables.remove_audit_loss(false)?;
        assert_eq!(tables.audit_losses()?, []);
        Ok(())
    });
}

fn instance_name(text: &str) -> InstanceName {
    InstanceName::new(text).expect("a name")
}

/// A clock that went on by an hour to `number`, as was measured.
fn moved(number: i64) -> ClockMove {
    ClockMove {
        before: Some(at(number - 3_600_000)),
        after: at(number),
        is_measured: true,
    }
}

fn moment(number: u8) -> Moment {
    Moment {
        wall: at(i64::from(number)),
        uptime: u64::from(number) + 1,
    }
}

fn passkey(number: u8) -> PasskeyRow {
    PasskeyRow {
        member: subject(number),
        user_handle: [number; 32],
        credential_id: vec![number; 20],
        public_key: vec![number; 77],
        sign_count: 0,
        backup_eligible: number % 2 == 1,
        backed_up: false,
        registered_at: moment(number),
        signed_in_at: None,
    }
}

fn administrator(number: u8) -> AdministratorRow {
    AdministratorRow::new(subject(number), at(i64::from(number)))
}

/// Story 8.4: there is one administrator, and who comes second takes no place.
#[test]
fn the_instance_has_one_administrator() {
    let (dir, mut store) = created("core-administrator");
    within(&mut store, |tables| {
        assert_eq!(tables.administrator()?, None);
        assert_eq!(tables.instance_admin()?, None);
        assert!(tables.set_recovery_code(&[1; 66], at(1)).is_err());
        assert!(tables.insert_administrator(&administrator(1))?);
        assert!(!tables.insert_administrator(&administrator(2))?);
        assert_eq!(tables.instance_admin()?, Some(subject(1)));
        Ok(())
    });
    let mut expected = administrator(1);
    assert_eq!(
        within(&mut store, |tables| tables.administrator()),
        Some(expected.clone())
    );
    within(&mut store, |tables| {
        // There is a code when its check was passed over.
        assert!(tables.set_check_passed_over(at(9)).is_err());
        assert!(tables.set_sign_in_due(at(9)).is_err());
        tables.set_recovery_code(&[1; 66], at(10))?;
        tables.set_check_passed_over(at(10))?;
        tables.set_sign_in_due(at(10))?;
        let row = tables.administrator()?.expect("there is one");
        assert_eq!(row.check_passed_over_at, Some(at(10)));
        assert_eq!(row.sign_in_due_at, Some(at(10)));
        tables.set_recovery_code(&[2; 66], at(11))?;
        let row = tables.administrator()?.expect("there is one");
        assert_eq!(row.check_passed_over_at, None);
        assert_eq!(row.sign_in_due_at, None);
        tables.set_sign_in_due(at(11))?;
        tables.end_sign_in_due(Some(at(12)))?;
        let row = tables.administrator()?.expect("there is one");
        assert_eq!(row.sign_in_due_at, None);
        assert_eq!(row.sign_in_passed_over_at, Some(at(12)));
        tables.end_sign_in_due(None)?;
        // Story 9.2: whom nobody checked, until somebody did.
        tables.set_unchecked_member(Some(administrator(7).member))?;
        let row = tables.administrator()?.expect("there is one");
        assert_eq!(row.unchecked_member, Some(administrator(7).member));
        tables.set_unchecked_member(None)?;
        tables.set_destination_confirmed(at(12))?;
        tables.set_backup_key(&[3; 80], at(13))
    });
    expected.recovery_code = Some((vec![2; 66], at(11)));
    expected.destination_at = Some(at(12));
    expected.backup_key = Some((vec![3; 80], at(13)));
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    let kept = within(&mut store, |tables| tables.administrator());
    assert_eq!(kept, Some(expected));
}

/// Story 8.5, AC2: the administrator who comes back has the new passkey and device alone, and the others keep theirs.
/// What else is stored of them stays, and the code is good until another is stored.
#[test]
fn an_administrator_who_comes_back_has_what_is_new_alone() {
    let (_, mut store) = created("core-recovered");
    let of = |member, row: PasskeyRow| PasskeyRow {
        member: subject(member),
        ..row
    };
    let device_of = |member, number| DeviceRow {
        member: subject(member),
        ..device(number)
    };
    within(&mut store, |tables| {
        tables.insert_administrator(&administrator(1))?;
        tables.set_recovery_code(&[1; 66], at(10))?;
        tables.set_destination_confirmed(at(12))?;
        for row in [of(1, passkey(1)), of(1, passkey(2)), of(2, passkey(3))] {
            assert!(tables.insert_passkey(&row)?);
        }
        for row in [device_of(1, 1), device_of(1, 2), device_of(2, 3)] {
            assert!(tables.insert_device(&row)?);
        }
        let alert = NewAlert {
            audience: AlertAudience::InstanceAdmin,
            kind: "a_kind",
            parameters: "",
            cause: "a",
            is_security: true,
        };
        let alert = tables.insert_alert(&alert, 1, at(13))?;
        let recipients = [
            AlertRecipient::InstanceAdmin,
            AlertRecipient::Member(subject(2)),
        ];
        for recipient in recipients {
            tables.set_alert_seen(alert, recipient, 1)?;
        }
        // Neither may be there before.
        for (passkey, device) in [
            (of(1, passkey(3)), device_of(1, 4)),
            (of(1, passkey(4)), device_of(1, 3)),
        ] {
            assert!(!tables.recover_administrator(&passkey, &device, at(20))?);
        }
        assert_eq!((tables.passkeys()?.len(), tables.devices()?.len()), (3, 3));
        assert!(tables.recover_administrator(&of(1, passkey(4)), &device_of(1, 4), at(20))?);
        assert_eq!(tables.passkeys()?, [of(2, passkey(3)), of(1, passkey(4))]);
        assert_eq!(tables.devices()?, [device_of(2, 3), device_of(1, 4)]);
        // Story 9.16: whoever had the account may have marked what tells of it.
        let seen = recipients.map(|one| tables.alerts_seen(one).expect("read"));
        assert_eq!(seen, [vec![], vec![(alert, 1)]]);
        let row = tables.administrator()?.expect("there is one");
        assert_eq!(row.recovered_at, Some(at(20)));
        assert_eq!(row.recovery_code, Some((vec![1; 66], at(10))));
        assert_eq!(row.destination_at, Some(at(12)));
        assert_eq!(row.destination_again_at, Some(at(20)));
        tables.set_recovery_code(&[2; 66], at(30))?;
        let row = tables.administrator()?.expect("there is one");
        assert_eq!(row.recovered_at, None);
        // The next code says nothing of where they are alerted.
        assert_eq!(row.destination_again_at, Some(at(20)));
        tables.set_destination_confirmed(at(35))?;
        let row = tables.administrator()?.expect("there is one");
        assert_eq!(row.destination_at, Some(at(35)));
        assert_eq!(row.destination_again_at, None);
        Ok(())
    });
    // Nobody else comes back in their place.
    let other: Result<bool> = store.transaction(|tables| {
        tables.recover_administrator(&of(2, passkey(5)), &device_of(2, 5), at(40))
    });
    assert!(matches!(other, Err(Error::CoreDbMixed)), "{other:?}");
    assert_eq!(within(&mut store, |tables| tables.passkeys()).len(), 2);
}

/// Story 8.5, AC6: a code that is to be replaced is good until another is stored, and there is none to replace before
/// the first.
#[test]
fn a_recovery_code_is_replaced_once_another_is_stored() {
    let (_, mut store) = created("core-replacing");
    within(&mut store, |tables| {
        tables.insert_administrator(&administrator(1))
    });
    let too_early = store.transaction(|tables| tables.replace_recovery_code(at(5)));
    assert!(too_early.is_err());
    within(&mut store, |tables| {
        tables.set_recovery_code(&[1; 66], at(10))?;
        tables.replace_recovery_code(at(20))?;
        let row = tables.administrator()?.expect("there is one");
        assert_eq!(row.replacing_at, Some(at(20)));
        assert_eq!(row.recovery_code, Some((vec![1; 66], at(10))));
        tables.set_recovery_code(&[2; 66], at(30))?;
        let row = tables.administrator()?.expect("there is one");
        assert_eq!(row.replacing_at, None);
        Ok(())
    });
}

fn member(number: u8) -> MemberRow {
    MemberRow {
        id: subject(number),
        name: format!("Member {number}"),
        language: Language::French,
        enrolled_at: at(i64::from(number)),
    }
}

/// An account whose passkey, device and destination say another member, another moment and another language.
fn enrollment_intent(number: u8) -> EnrollmentIntentRow {
    EnrollmentIntentRow::new(
        member(number),
        passkey(number + 1),
        device(number + 1),
        PushDestinationRow {
            language: Language::English,
            ..push_destination(number + 1)
        },
        number == 4,
    )
}

/// Story 9.1: a member is kept as they were stored, under an id that no other has.
#[test]
fn the_members_are_kept() {
    let (dir, mut store) = created("core-members");
    within(&mut store, |tables| {
        assert_eq!(tables.members()?, []);
        assert!(tables.insert_member(&member(1))?);
        assert!(tables.insert_member(&member(2))?);
        let same_id = MemberRow {
            id: member(1).id,
            ..member(3)
        };
        assert!(!tables.insert_member(&same_id)?);
        Ok(())
    });
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    let kept = within(&mut store, |tables| tables.members());
    assert_eq!(kept, [member(1), member(2)]);
}

/// Story 9.10, AC2: a suspension takes the devices of that member alone, and whom nobody checked is no longer waited
/// for. All else stays, and it is kept.
#[test]
fn a_suspended_member_loses_their_devices_and_nothing_else() {
    let (dir, mut store) = created("core-suspended");
    let device_of = |of: u8, number| DeviceRow {
        member: subject(of),
        ..device(number)
    };
    within(&mut store, |tables| {
        tables.insert_administrator(&administrator(7))?;
        for number in [1, 2] {
            assert!(tables.insert_member(&member(number))?);
            assert!(tables.insert_passkey(&passkey(number))?);
        }
        for row in [device_of(1, 1), device_of(2, 2), device_of(1, 3)] {
            assert!(tables.insert_device(&row)?);
        }
        tables.set_unchecked_member(Some(subject(2)))?;
        tables.replace_household_key_version(subject(1), 3)?;
        assert!(!tables.is_suspended(subject(1))?);
        assert!(!tables.suspend_member(subject(7), at(5))?, "no member");
        assert!(tables.suspend_member(subject(1), at(5))?);
        assert!(!tables.suspend_member(subject(1), at(6))?, "already");
        let unchecked = tables.administrator()?.and_then(|row| row.unchecked_member);
        assert_eq!(unchecked, Some(subject(2)), "of another member");
        assert!(!tables.is_suspended(subject(2))?);
        assert_eq!(tables.devices()?, [device_of(2, 2)]);
        assert!(tables.suspend_member(subject(2), at(7))?);
        assert_eq!(tables.administrator()?, Some(administrator(7)));
        Ok(())
    });
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    within(&mut store, |tables| {
        assert_eq!(tables.suspended_members()?, [subject(1), subject(2)]);
        assert_eq!(tables.devices()?, []);
        assert_eq!(tables.members()?, [member(1), member(2)]);
        // Nobody brings them back by leaving the question out.
        let another = PasskeyRow {
            member: subject(1),
            ..passkey(3)
        };
        assert!(!tables.insert_passkey(&another)?);
        assert!(!tables.insert_device(&device_of(1, 4))?);
        assert_eq!(tables.devices()?, []);
        assert_eq!(tables.passkeys()?, [passkey(1), passkey(2)]);
        assert_eq!(tables.household_key_version(subject(1))?, Some(3));
        Ok(())
    });
}

fn kill_switch(number: u8) -> KillSwitchRow {
    KillSwitchRow {
        id: subject(number),
        triggered_at: at(number.into()),
    }
}

/// Story 10.9: the kill switch holds until it is lifted, over a restart, and names the last time it was triggered.
#[test]
fn the_kill_switch_is_kept_until_it_is_lifted() {
    let (dir, mut store) = created("core-kill-switch");
    within(&mut store, |tables| {
        assert_eq!(tables.kill_switch()?, None);
        tables.lift_kill_switch()?;
        tables.set_kill_switch(&kill_switch(1))?;
        tables.set_kill_switch(&kill_switch(2))
    });
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    within(&mut store, |tables| {
        assert_eq!(tables.kill_switch()?, Some(kill_switch(2)));
        tables.lift_kill_switch()?;
        assert_eq!(tables.kill_switch()?, None);
        Ok(())
    });
}

/// Story 9.1: one account waits to be stored at a time,everything of it is of its member, and it is read back as it
/// was stored.
#[test]
fn an_account_that_is_to_be_stored_is_kept_until_it_is_removed() {
    let (dir, mut store) = created("core-intent");
    let intent = enrollment_intent(1);
    let destination = intent.destination();
    assert_eq!(intent.passkey().member, subject(1));
    assert_eq!(intent.device().member, subject(1));
    assert_eq!(
        destination.recipient,
        AlertRecipient::Member(intent.member().id)
    );
    assert_eq!(destination.language, intent.member().language);
    let times = [
        intent.passkey().registered_at.wall,
        intent.device().registered_at,
        destination.confirmed_at,
    ];
    assert_eq!(times, [at(1); 3]);
    assert_eq!(
        intent.passkey().registered_at.uptime,
        passkey(2).registered_at.uptime
    );
    within(&mut store, |tables| {
        assert_eq!(tables.enrollment_intent()?, None);
        assert!(tables.insert_enrollment_intent(&intent)?);
        assert!(!tables.insert_enrollment_intent(&enrollment_intent(4))?);
        Ok(())
    });
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    let kept = within(&mut store, |tables| tables.enrollment_intent());
    assert_eq!(kept, Some(intent));
    within(&mut store, |tables| {
        tables.remove_enrollment_intent()?;
        assert_eq!(tables.enrollment_intent()?, None);
        Ok(())
    });
    let twice: Result<()> = store.transaction(|tables| tables.remove_enrollment_intent());
    assert!(matches!(twice, Err(Error::CoreDbMixed)), "{twice:?}");
    // Story 9.2: that root had it begun is kept with it.
    let by_root = enrollment_intent(4);
    assert!(by_root.is_from_host());
    let kept = within(&mut store, |tables| {
        tables.insert_enrollment_intent(&by_root)?;
        tables.enrollment_intent()
    });
    assert_eq!(kept, Some(by_root));
}

/// Story 9.1: the version of a member who never had the household key is forgotten, and no other.
#[test]
fn the_household_key_version_of_one_member_is_forgotten() {
    let (_dir, mut store) = created("core-version-forgotten");
    within(&mut store, |tables| {
        tables.replace_household_key_version(subject(1), 1)?;
        tables.replace_household_key_version(subject(2), 1)?;
        tables.remove_household_key_version(subject(1))?;
        assert_eq!(tables.household_key_version(subject(1))?, None);
        assert_eq!(tables.household_key_version(subject(2))?, Some(1));
        Ok(())
    });
    let none: Result<()> =
        store.transaction(|tables| tables.remove_household_key_version(subject(1)));
    assert!(matches!(none, Err(Error::CoreDbMixed)), "{none:?}");
}

/// Story 7.6: the one name of the instance is kept, and another takes its place.
#[test]
fn the_name_of_the_instance_is_kept() {
    let (dir, mut store) = created("core-name");
    assert_eq!(within(&mut store, |tables| tables.instance_name()), None);
    for name in ["one.example.org", "two.example.org"].map(instance_name) {
        within(&mut store, |tables| tables.set_instance_name(&name));
        store.close().expect("closed");
        store = open_core(&dir, &KEY, seal()).expect("opened");
        assert_eq!(
            within(&mut store, |tables| tables.instance_name()),
            Some(name)
        );
    }
}

/// Story 8.3: a choice names nothing until it is confirmed, another takes its place, and what was confirmed can be
/// forgotten, the name with it.
#[test]
fn a_choice_of_the_setup_names_the_instance_once_it_is_confirmed() {
    let (dir, mut store) = created("core-setup-choice");
    let [one, two] = ["one.example.org", "two.example.org"].map(instance_name);
    let nothing: Result<()> = store.transaction(|tables| tables.confirm_setup_choice(at(1)));
    assert!(matches!(nothing, Err(Error::CoreDbMixed)), "{nothing:?}");
    within(&mut store, |tables| {
        assert_eq!(tables.setup_choice()?, None);
        tables.set_setup_choice(&one, CertificateSource::Files)?;
        assert_eq!(tables.instance_name()?, None);
        tables.confirm_setup_choice(at(5))?;
        assert_eq!(tables.instance_name()?, Some(one.clone()));
        tables.set_setup_choice(&two, CertificateSource::Proxy)?;
        let of_two = |confirmed_at| SetupChoiceRow {
            name: two.clone(),
            certificate_source: CertificateSource::Proxy,
            confirmed_at,
        };
        assert_eq!(tables.setup_choice()?, Some(of_two(None)));
        tables.confirm_setup_choice(at(6))?;
        assert_eq!(tables.setup_choice()?, Some(of_two(Some(at(6)))));
        assert_eq!(tables.instance_name()?, Some(two.clone()));
        Ok(())
    });
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    within(&mut store, |tables| {
        assert!(tables.setup_choice()?.is_some());
        tables.forget_setup_choice()?;
        assert_eq!(tables.setup_choice()?, None);
        assert_eq!(tables.instance_name()?, None);
        tables.forget_setup_choice()
    });
}

/// Story 8.2: the end of the bootstrap is there from its transaction on, and a second one changes nothing.
#[test]
fn the_bootstrap_ends_once() {
    let (dir, mut store) = created("core-bootstrap");
    within(&mut store, |tables| {
        assert!(!tables.has_bootstrap_ended()?);
        tables.end_bootstrap(at(5))?;
        tables.end_bootstrap(at(6))?;
        assert!(tables.has_bootstrap_ended()?);
        Ok(())
    });
    store.close().expect("closed");
    let ended: i64 = raw_connection(&dir.join(CORE_FILE_NAME))
        .query_row("SELECT ended_at FROM bootstrap", [], |row| row.get(0))
        .expect("read");
    assert_eq!(ended, 5);
}

/// Story 7.6: a passkey is read back as it was stored, its credential id once, and an assertion changes its
/// counter and its backup state alone.
#[test]
fn the_passkeys_are_kept() {
    let (dir, mut store) = created("core-passkeys");
    let both = [passkey(1), passkey(2)];
    within(&mut store, |tables| {
        assert_eq!(tables.passkeys()?, []);
        for one in &both {
            assert!(tables.insert_passkey(one)?);
        }
        let of_another = PasskeyRow {
            credential_id: passkey(1).credential_id,
            ..passkey(3)
        };
        assert!(!tables.insert_passkey(&of_another)?);
        tables.passkey_used(&both[1].credential_id, u32::MAX, true)?;
        tables.passkey_signed_in(&both[1].credential_id, at(7))
    });
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    let used = PasskeyRow {
        sign_count: u32::MAX,
        backed_up: true,
        signed_in_at: Some(at(7)),
        ..passkey(2)
    };
    let kept = within(&mut store, |tables| tables.passkeys());
    assert_eq!(kept, [passkey(1), used]);
    let unknown: Result<()> = store.transaction(|tables| tables.passkey_used(&[9; 20], 1, false));
    assert!(matches!(unknown, Err(Error::CoreDbMixed)));
    let unknown: Result<()> = store.transaction(|tables| tables.passkey_signed_in(&[9; 20], at(1)));
    assert!(matches!(unknown, Err(Error::CoreDbMixed)));
}

fn device(number: u8) -> DeviceRow {
    DeviceRow {
        id: subject(number + 100),
        member: subject(number),
        public_key: [number; 65],
        registered_at: at(i64::from(number)),
        signed_in_at: None,
    }
}

fn push_destination(number: u8) -> PushDestinationRow {
    PushDestinationRow {
        recipient: AlertRecipient::InstanceAdmin,
        is_second: false,
        host: "push.example.org".to_owned(),
        port: 443,
        topic: format!("topic-{number}"),
        token: Some(WipedText::new(format!("token-{number}"))),
        language: Language::French,
        confirmed_at: at(i64::from(number)),
        failing_since: None,
    }
}

/// Story 9.7: the device that waits to be checked is kept over a restart, and goes with its row.
#[test]
fn a_device_waits_to_be_checked() {
    let (dir, mut store) = created("core-unchecked-device");
    within(&mut store, |tables| {
        assert!(tables.insert_device(&device(1))? && tables.insert_device(&device(2))?);
        assert_eq!(tables.unchecked_devices()?, []);
        tables.set_device_unchecked(device(2).id, true)
    });
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    within(&mut store, |tables| {
        assert_eq!(tables.unchecked_devices()?, [device(2)]);
        tables.set_device_unchecked(device(2).id, false)?;
        assert_eq!(tables.unchecked_devices()?, []);
        tables.set_device_unchecked(device(1).id, true)?;
        assert!(tables.remove_device(device(1).id)?);
        assert_eq!(tables.unchecked_devices()?, []);
        Ok(())
    });
    let gone: Result<()> =
        store.transaction(|tables| tables.set_device_unchecked(device(1).id, true));
    assert!(matches!(gone, Err(Error::CoreDbMixed)));
}

/// Story 8.1: each recipient has one destination in each place, read back as it was stored.
#[test]
fn a_destination_takes_the_place_of_the_one_before() {
    let (dir, mut store) = created("core-destinations");
    let member = PushDestinationRow {
        recipient: AlertRecipient::Member(subject(1)),
        token: None,
        language: Language::English,
        failing_since: Some(moment(7)),
        ..push_destination(3)
    };
    let second = PushDestinationRow {
        is_second: true,
        ..push_destination(4)
    };
    within(&mut store, |tables| {
        for one in [&push_destination(1), &member, &second, &push_destination(2)] {
            tables.set_push_destination(one)?;
        }
        Ok(())
    });
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    within(&mut store, |tables| {
        let kept = [member.clone(), second, push_destination(2)];
        assert_eq!(tables.push_destinations()?, kept);
        assert!(tables.remove_push_destination(member.recipient, false)?);
        assert!(!tables.remove_push_destination(member.recipient, false)?);
        assert_eq!(tables.push_destinations()?, kept[1..]);
        Ok(())
    });
}

fn private_destination(range: &str) -> PrivateDestinationRow {
    PrivateDestinationRow {
        host: "push.home.arpa".to_owned(),
        port: 8443,
        range: range.to_owned(),
        named_at: at(1),
    }
}

/// Story 11.7: a host and port have one range, the last one named.
#[test]
fn a_private_destination_has_one_range() {
    let (dir, mut store) = created("core-private");
    let other_port = PrivateDestinationRow {
        port: 443,
        ..private_destination("10.0.0.0/24")
    };
    let last = private_destination("fd00::/64");
    within(&mut store, |tables| {
        for one in [&private_destination("10.0.0.0/24"), &other_port, &last] {
            tables.set_private_destination(one)?;
        }
        Ok(())
    });
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    within(&mut store, |tables| {
        assert_eq!(tables.private_destinations()?, [other_port.clone(), last]);
        assert!(tables.remove_private_destination("push.home.arpa", 8443)?);
        assert!(!tables.remove_private_destination("push.home.arpa", 8443)?);
        assert_eq!(tables.private_destinations()?, [other_port]);
        Ok(())
    });
}

fn audit_sink(host: &str) -> AuditSinkRow {
    AuditSinkRow {
        host: host.to_owned(),
        port: 443,
        path: "/a-secret-path".to_owned(),
        set_at: at(1),
        taken: None,
        failing_since: None,
        is_told: false,
    }
}

/// Story 11.6: there is one sink, with what is known of it.
#[test]
fn there_is_one_audit_sink() {
    let (dir, mut store) = created("core-sink");
    let works = AuditSinkRow {
        taken: Some((subject(1), at(2))),
        ..audit_sink("two.example.org")
    };
    let fails = AuditSinkRow {
        failing_since: Some(moment(3)),
        is_told: true,
        ..works.clone()
    };
    within(&mut store, |tables| {
        assert_eq!(tables.audit_sink()?, None);
        for one in [audit_sink("one.example.org"), works, fails.clone()] {
            tables.set_audit_sink(&one)?;
            assert_eq!(tables.audit_sink()?, Some(one));
        }
        Ok(())
    });
    assert!(!format!("{fails:?}").contains("a-secret-path"));
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    within(&mut store, |tables| {
        assert_eq!(tables.audit_sink()?, Some(fails));
        assert!(tables.remove_audit_sink()?);
        assert!(!tables.remove_audit_sink()?);
        assert_eq!(tables.audit_sink()?, None);
        Ok(())
    });
}

#[test]
fn what_is_dropped_is_written_over() {
    let mut bytes = *b"tk_1";
    write_over(&mut bytes);
    assert_eq!(bytes, [0; 4]);
}

/// What an alert is about is over once, until it is raised again.
#[test]
fn an_alert_is_over_until_it_is_raised_again() {
    let (_dir, mut store) = created("core-alert-over");
    let alert = NewAlert {
        audience: AlertAudience::InstanceAdmin,
        kind: "a_kind",
        parameters: "",
        cause: "",
        is_security: false,
    };
    within(&mut store, |tables| {
        let id = tables.insert_alert(&alert, 1, at(1))?;
        let over_at = || Ok::<_, Error>(tables.alert(id)?.expect("kept").over_at);
        assert_eq!(over_at()?, None);
        tables.end_alert(id, at(2))?;
        tables.end_alert(id, at(3))?;
        assert_eq!(over_at()?, Some(at(2)));
        tables.repeat_alert(id, "", 1, at(4))?;
        assert_eq!(over_at()?, None);
        Ok(())
    });
}

#[test]
fn a_destination_shows_neither_its_topic_nor_its_token() {
    let shown = format!("{:?}", push_destination(1));
    for hidden in ["topic-1", "token-1", "example"] {
        assert!(!shown.contains(hidden), "{shown}");
    }
}

/// Story 8.1: the last push of an alert goes with the alert, and the pushes of a recipient are its own.
#[test]
fn the_pushes_are_kept_for_each_recipient() {
    let (_, mut store) = created("core-pushes");
    let (admin, member) = (
        AlertRecipient::InstanceAdmin,
        AlertRecipient::Member(subject(1)),
    );
    within(&mut store, |tables| {
        let alert = NewAlert {
            audience: AlertAudience::InstanceAdmin,
            kind: "kind",
            parameters: "",
            cause: "",
            is_security: false,
        };
        let id = tables.insert_alert(&alert, 1, at(1))?;
        let push = |time, unanswered| AlertPushRow {
            pushed_at: at(time),
            unanswered,
        };
        tables.set_alert_push(id, admin, push(2, 0))?;
        tables.set_alert_push(id, admin, push(3, 1))?;
        assert_eq!(tables.alert_push(id, admin)?, Some(push(3, 1)));
        assert_eq!(tables.alert_push(id, member)?, None);
        // What is being sent counts from when it began, and nothing else does.
        let delivery = |recipient, state, time| AlertDeliveryRow {
            recipient,
            state,
            attempts: 1,
            told: 1,
            changed_at: at(time),
        };
        tables.put_delivery(id, &delivery(admin, AlertDeliveryState::Sending, 4))?;
        tables.put_delivery(id, &delivery(member, AlertDeliveryState::Pending, 4))?;
        tables.count_unanswered_deliveries()?;
        assert_eq!(tables.alert_push(id, admin)?, Some(push(4, 2)));
        assert_eq!(tables.alert_push(id, member)?, None);
        tables.put_delivery(id, &delivery(member, AlertDeliveryState::Sending, 5))?;
        tables.remove_delivery(id, admin)?;
        tables.count_unanswered_deliveries()?;
        assert_eq!(tables.alert_push(id, admin)?, Some(push(4, 2)));
        assert_eq!(tables.alert_push(id, member)?, Some(push(5, 1)));
        tables.remove_alert(id)?;
        assert_eq!(tables.alert_push(id, admin)?, None);
        let first = tables.begin_push(admin, true, at(4))?;
        tables.begin_push(member, false, at(5))?;
        let last = tables.begin_push(admin, false, at(6))?;
        tables.forget_push(first)?;
        let kept = PushTimeRow {
            id: last,
            is_security: false,
            pushed_at: at(6),
        };
        assert_eq!(tables.pushes(admin)?, [kept]);
        assert_eq!(tables.pushes(member)?.len(), 1);
        Ok(())
    });
}

/// Story 7.7: a device is read back as it was stored, its id and its key once, until it is removed.
#[test]
fn the_devices_are_kept_until_they_are_removed() {
    let (dir, mut store) = created("core-devices");
    let both = [device(1), device(2)];
    within(&mut store, |tables| {
        assert_eq!(tables.devices()?, []);
        for one in &both {
            assert!(tables.insert_device(one)?);
        }
        for same in [
            DeviceRow {
                id: device(1).id,
                ..device(3)
            },
            DeviceRow {
                public_key: device(1).public_key,
                ..device(3)
            },
        ] {
            assert!(!tables.insert_device(&same)?);
        }
        Ok(())
    });
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    within(&mut store, |tables| {
        assert_eq!(tables.devices()?, both);
        tables.device_signed_in(both[1].id, at(20))?;
        let used = DeviceRow {
            signed_in_at: Some(at(20)),
            ..both[1].clone()
        };
        assert_eq!(tables.devices()?, [both[0].clone(), used.clone()]);
        assert!(tables.remove_device(both[0].id)?);
        assert!(!tables.remove_device(both[0].id)?);
        // A login that was under way as it was removed brings nothing back.
        tables.device_signed_in(both[0].id, at(21))?;
        assert_eq!(tables.devices()?, [used]);
        Ok(())
    });
}

/// Story 9.9: a passkey is removed by its credential id, and the others stay.
#[test]
fn a_passkey_is_removed_alone() {
    let (_, mut store) = created("core-passkey-removed");
    within(&mut store, |tables| {
        for number in [1, 2, 3] {
            assert!(tables.insert_passkey(&passkey(number))?);
        }
        assert!(tables.remove_passkey(&passkey(2).credential_id)?);
        assert!(!tables.remove_passkey(&passkey(2).credential_id)?);
        assert_eq!(tables.passkeys()?, [passkey(1), passkey(3)]);
        Ok(())
    });
}

/// Story 9.9: the language of one member changes, and nothing else of them or of another.
#[test]
fn a_member_changes_their_language_alone() {
    let (_, mut store) = created("core-language");
    let other = |of: Language| match of {
        Language::French => Language::English,
        Language::English => Language::French,
    };
    within(&mut store, |tables| {
        for number in [1, 2] {
            assert!(tables.insert_member(&member(number))?);
        }
        let changed = MemberRow {
            language: other(member(1).language),
            ..member(1)
        };
        assert!(tables.set_member_language(changed.id, changed.language)?);
        assert!(!tables.set_member_language(member(3).id, changed.language)?);
        assert_eq!(tables.members()?, [changed, member(2)]);
        Ok(())
    });
}

fn passphrase_intent(number: u8) -> PassphraseIntentRow {
    PassphraseIntentRow {
        member: subject(number),
        wrapper: subject(number + 100),
        with_keys: number.is_multiple_of(2),
        intended_at: at(i64::from(number)),
    }
}

/// Story 9.9: what is intended for a passphrase is read back as it was given, once for each member, until it is removed.
#[test]
fn an_intent_of_a_passphrase_is_one_of_each_member() {
    let (dir, mut store) = created("core-passphrase-intent");
    let both = [passphrase_intent(1), passphrase_intent(2)];
    within(&mut store, |tables| {
        for one in &both {
            assert!(tables.insert_passphrase_intent(one)?);
        }
        let again = PassphraseIntentRow {
            wrapper: subject(9),
            ..both[0]
        };
        assert!(!tables.insert_passphrase_intent(&again)?);
        Ok(())
    });
    store.close().expect("closed");
    let mut store = open_core(&dir, &KEY, seal()).expect("opened");
    within(&mut store, |tables| {
        assert_eq!(tables.passphrase_intents()?, both);
        tables.remove_passphrase_intent(both[0].member)?;
        assert_eq!(tables.passphrase_intents()?, both[1..]);
        Ok(())
    });
}

/// Story 9.9: a former destination is read back as it was given until it is removed, and one that has the id of another
/// that is gone is not removed in its place.
#[test]
fn a_former_destination_is_kept_until_it_is_told() {
    let (_, mut store) = created("core-former-destination");
    within(&mut store, |tables| {
        tables.insert_former_destination(&push_destination(1), moment(1))?;
        let [first] = &tables.former_destinations()?[..] else {
            panic!("one");
        };
        let given = push_destination(1);
        assert_eq!(
            (first.recipient, &first.host, first.port, &first.topic),
            (given.recipient, &given.host, given.port, &given.topic)
        );
        assert!(first.token == given.token, "the token");
        assert_eq!(
            (first.language, first.replaced_at),
            (given.language, moment(1))
        );
        assert!(!format!("{first:?}").contains(&given.topic));
        assert!(tables.remove_former_destination(first)?);
        assert!(!tables.remove_former_destination(first)?);
        tables.insert_former_destination(&push_destination(2), moment(2))?;
        let second = tables.former_destinations()?;
        assert_eq!(second[0].id, first.id, "the id of the one that is gone");
        assert!(!tables.remove_former_destination(first)?);
        assert_eq!(tables.former_destinations()?, second);
        Ok(())
    });
}

/// Who acknowledged a suspension is read back as it was given, for both of those who may.
#[test]
fn who_acknowledged_a_suspension_is_kept() {
    let (_, mut store) = created("core-acknowledger");
    for by in [Acknowledger::InstanceAdmin, Acknowledger::Adult(subject(1))] {
        let kept = within(&mut store, |tables| {
            let id = tables.suspend(SuspensionCause::ClockJump, moved(5))?;
            assert!(tables.acknowledge(id, at(9), by)?);
            tables.suspensions()
        });
        let last = kept.last().expect("kept");
        assert_eq!(last.acknowledged, Some((at(9), by)));
    }
}

/// Every table is covered by the MAC, but those whose rows decide no deadline and no cross-check.
#[test]
fn a_table_the_mac_does_not_cover_is_named_here() {
    const NOT_COVERED: [&str; 10] = [
        "_meta",
        "alert_deliveries",
        "alert_pushes",
        "alerts",
        "alerts_seen",
        "alerts_withheld",
        "household",
        "push_times",
        "rows_mac",
        "runtime_policy",
    ];
    let (dir, store) = created("core-covered");
    store.close().expect("closed");
    let connection = raw_connection(&dir.join(CORE_FILE_NAME));
    let mut statement = connection
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .expect("prepared");
    let tables: Vec<String> = statement
        .query_map([], |row| row.get(0))
        .expect("read")
        .collect::<rusqlite::Result<_>>()
        .expect("names");
    let covered = AUTHENTICATED.iter().map(|(table, _)| *table);
    let mut named: Vec<&str> = NOT_COVERED.into_iter().chain(covered).collect();
    named.sort_unstable();
    assert_eq!(tables, named);
}

/// Second review, N2: a table the MAC covers has no index, whose own pages an older copy could fill, so
/// that a query on it reads what the MAC read. A table without a rowid is itself the index of its key.
#[test]
fn a_table_the_mac_covers_has_no_index() {
    let (dir, store) = created("core-indexes");
    store.close().expect("closed");
    let connection = raw_connection(&dir.join(CORE_FILE_NAME));
    let mut statement = connection
        .prepare("SELECT tbl_name FROM sqlite_master WHERE type = 'index'")
        .expect("prepared");
    let indexed: Vec<String> = statement
        .query_map([], |row| row.get(0))
        .expect("read")
        .collect::<rusqlite::Result<_>>()
        .expect("names");
    assert!(indexed.contains(&"alerts".to_owned()), "{indexed:?}");
    for (table, _) in AUTHENTICATED {
        assert!(!indexed.iter().any(|name| name == table), "{table}");
    }
}

/// What the MAC reads of a row: its table, then each column, each with its type and its length.
#[test]
fn a_row_under_the_mac_is_encoded_as_documented() {
    let (dir, mut store) = created("core-encoded");
    within(&mut store, |tables| {
        tables.set_clock(ClockRow {
            uptime: 7,
            wall_seen: at(5),
        })
    });
    store.close().expect("closed");
    let connection = raw_connection(&dir.join(CORE_FILE_NAME));
    let rows = authenticated_rows(&connection).expect("read");
    let integer = |value: i64| [&[2, 0, 0, 0, 0, 0, 0, 0, 8][..], &value.to_be_bytes()].concat();
    let clock = [
        &[0, 0, 0, 0, 0, 0, 0, 0, 5][..],
        b"clock",
        &integer(1),
        &integer(7),
        &integer(at(5).as_millis()),
    ]
    .concat();
    assert!(rows.contains(&clock), "{rows:?}");
}

/// A file mixed while it is open is found by the next transaction, which gives it no MAC.
#[test]
fn a_file_mixed_while_open_is_not_sealed_again() {
    let (_, mut store) = created("core-mixed-open");
    within(&mut store, |tables| tables.insert_deadline(&veto(1)));
    let raw = |store: &CoreStore, uptime: u64| {
        let sql = format!("UPDATE clock SET uptime = {uptime}");
        store.raw().execute_batch(&sql).expect("changed");
    };
    raw(&store, 9_000);
    for _ in 0..2 {
        let refused: Result<()> =
            store.transaction(|tables| tables.set_wrapper_counter(WrapperCounterRow::default()));
        assert!(matches!(refused, Err(Error::CoreDbMixed)));
    }
    raw(&store, 0);
    within(&mut store, |tables| tables.clock());
}

/// A full disk refuses what needs room, as a failure of the host, and changes nothing: what was there
/// is read and still of one moment, and the same write passes once there is room.
#[test]
fn a_full_disk_refuses_a_write_and_keeps_the_rest() {
    let (dir, mut store) = created("core-full");
    within(&mut store, |tables| tables.insert_deadline(&veto(1)));
    let no_policy: Option<fn(rusqlite::hooks::AuthContext<'_>) -> rusqlite::hooks::Authorization> =
        None;
    store.connection.authorizer(no_policy).expect("lifted");
    let limit = |store: &CoreStore, pages: i64| -> i64 {
        store
            .connection
            .query_row(&format!("PRAGMA max_page_count = {pages}"), [], |row| {
                row.get(0)
            })
            .expect("set")
    };
    // SQLite keeps the limit at the pages there are.
    let pages = limit(&store, 1);
    let long = "x".repeat(3 * PAGE);
    let write = |store: &mut CoreStore| -> Result<()> {
        store.transaction(|tables| {
            for row in tables.deadlines()? {
                tables.remove_deadline(row.id)?;
            }
            let alert = NewAlert {
                audience: AlertAudience::InstanceAdmin,
                kind: "a_kind",
                parameters: &long,
                cause: "a",
                is_security: false,
            };
            tables.insert_alert(&alert, 1, at(5)).map(drop)
        })
    };
    let full = write(&mut store).expect_err("no room");
    assert!(full.is_environmental(), "{full:?}");
    let kept = within(&mut store, |tables| {
        assert_eq!(tables.alert_count()?, 0);
        tables.deadlines()
    });
    assert_eq!(kept.len(), 1, "removed by the same transaction");
    limit(&store, pages + 100);
    write(&mut store).expect("room again");
    drop(store);
    open_core(&dir, &KEY, seal()).expect("of one moment");
}

/// Notes, as it is dropped, whether the write-ahead log still held something.
struct Noted {
    log: PathBuf,
    held: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl RowSeal for Noted {
    fn seal(&self, rows: &[&[u8]]) -> Result<Vec<u8>> {
        PlainSeal.seal(rows)
    }

    fn verify(&self, stored: &[u8], rows: &[&[u8]]) -> Result<bool> {
        PlainSeal.verify(stored, rows)
    }
}

impl Drop for Noted {
    fn drop(&mut self) {
        let is_held = fs::metadata(&self.log).is_ok_and(|log| log.len() > 0);
        self.held
            .store(is_held, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Second review, N1: the key of the seal goes before the last checkpoint, which may take long.
#[test]
fn a_close_drops_the_seal_first() {
    let (dir, store) = created("core-close-seal");
    store.close().expect("closed");
    let held = std::sync::Arc::default();
    let noted = Noted {
        log: dir.join("core.db-wal"),
        held: std::sync::Arc::clone(&held),
    };
    let mut store = open_core(&dir, &KEY, Box::new(noted)).expect("opened");
    within(&mut store, |tables| tables.insert_deadline(&veto(1)));
    store.close().expect("closed");
    assert!(held.load(std::sync::atomic::Ordering::SeqCst));
}
