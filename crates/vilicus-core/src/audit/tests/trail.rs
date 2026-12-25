//! The trail over a writer that comes, goes, refuses and is replaced.

use std::sync::Arc;
use std::task::Poll;
use std::time::Instant;

use tokio::runtime::Runtime;

use super::*;
use crate::alert::{Alert, InstanceAdminAlert};
use crate::clock::testing::SetClocks;
use crate::core_db::tests::{new_paths, utc};
use crate::core_db::{BesideNewCoreDb, create};
use crate::execution::threads::tests::Joined;
use crate::record::tests::noon;
use crate::sockets::tests::runtime;

fn append(runtime: &Runtime, trail: &Trail, number: u8) -> Result<(), Unrecorded> {
    runtime
        .block_on(trail.append(&owed(number), Standing::Ordinary))
        .map(|kept| assert_eq!(kept, Kept::InLog))
}

fn until(condition: impl Fn() -> bool) {
    let deadline = Instant::now() + LONG;
    while !condition() {
        assert!(Instant::now() < deadline, "it never came true");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// An open `core.db` that was made as `vilicus instance create` makes it, one of whose `threads` is its writer.
fn core_db(runtime: &Runtime, label: &str, threads: &Joined) -> Arc<Opening> {
    let paths = new_paths(label);
    let clocks = Arc::new(SetClocks::at(noon()));
    create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &*clocks).expect("created");
    let core_db = Arc::new(Opening::default());
    core_db
        .open(&paths, clocks, &Arc::default(), threads)
        .expect("opened");
    assert_eq!(owed_by_core(runtime, &core_db), 1, "its creation");
    core_db
}

fn owed_by_core(runtime: &Runtime, core_db: &Opening) -> usize {
    let core_db = core_db.get().expect("open");
    runtime
        .block_on(core_db.owed_entries())
        .expect("read")
        .0
        .len()
}

/// The connection is made before anything is recorded, and again when it ends: a writer told to stop waits for
/// the Core only when it has one. There is never a second one, which could take the last place.
#[test]
fn one_connection_is_kept_open() {
    let (runtime, writer) = (runtime(), Writer::new());
    let (trail, _) = trail_to(runtime.handle(), &writer, Arc::default(), PATIENT);
    until(|| writer.connections() == (1, 1));
    writer.hang_up();
    until(|| writer.connections() == (1, 2));
    append(&runtime, &trail, 1).expect("recorded");
    writer.set(Mode::RecordsUnsaid);
    let asked = runtime.spawn({
        let trail = trail.clone();
        async move { trail.append(&owed(2), Standing::Ordinary).await }
    });
    writer.wait_sent(4);
    writer.set(Mode::Records);
    runtime.block_on(asked).expect("ran").expect("recorded");
    assert_eq!(writer.entries().len(), 2);
    assert_eq!(writer.most_at_once(), 1);
}

/// An entry whose answer was lost is sent again until it is known, and recorded once, the same to the byte.
#[test]
fn an_entry_sent_again_is_recorded_once() {
    let (runtime, writer) = (runtime(), Writer::new());
    let (trail, _) = trail_to(runtime.handle(), &writer, Arc::default(), PATIENT);
    let entry = owed(1);
    let stored = entry.to_stored().expect("encoded");
    let recovered = OwedEntry::from_stored(stored.as_bytes()).expect("decoded");
    append(&runtime, &trail, 1).expect("recorded");
    runtime
        .block_on(trail.append(&recovered, Standing::Ordinary))
        .expect("the same");
    assert_eq!(writer.entries(), [entry.entry().clone()]);
    let again = recovered.to_stored().expect("encoded");
    assert_eq!(again.as_bytes(), stored.as_bytes());
}

/// A conflict is an error, and no illness of the writer.
#[test]
fn a_conflict_is_not_taken_for_recorded() {
    let (runtime, writer) = (runtime(), Writer::new());
    let (trail, alerts) = trail_to(runtime.handle(), &writer, Arc::default(), PATIENT);
    append(&runtime, &trail, 1).expect("recorded");
    let audited = Audited::new(
        ActionName::from_static("test.other"),
        Tier::ReversibleWrite,
        &true,
    );
    let event = Event::Command {
        audited: &audited.expect("hashed"),
        standing: Standing::Ordinary,
        outcome: AuditOutcome::Done,
    };
    let other = event.entry(noon(), [1; 10], keyed_hashes()).expect("made");
    assert_eq!(other.entry().id, owed(1).entry().id);
    let refused = runtime.block_on(trail.append(&other, Standing::Ordinary));
    assert_eq!(refused, Err(Unrecorded::Refused(AuditError::Conflict)));
    let told = Alert::from(InstanceAdminAlert::AuditEntryRefused);
    assert_eq!(alerts.raised(), [told]);
    runtime
        .block_on(trail.ready(Tier::HumanOnly, Standing::Ordinary))
        .expect("the writer is well");
}

/// Whatever the writer says of its log, no entry counts as recorded, the instance admin is told once, and the
/// first entry it takes says that it is well again.
#[test]
fn a_writer_whose_log_is_ill_makes_the_trail_unready() {
    for error in AuditError::ALL.iter().copied() {
        let is_of_the_entry = matches!(error, AuditError::Conflict | AuditError::CallIdMismatch);
        let (runtime, writer) = (runtime(), Writer::new());
        let (trail, alerts) = trail_to(runtime.handle(), &writer, Arc::default(), PATIENT);
        writer.set(Mode::Refuses(error));
        let refused = Err(Unrecorded::Refused(error));
        assert_eq!(append(&runtime, &trail, 1), refused);
        assert_eq!(append(&runtime, &trail, 1), refused);
        let ready = runtime.block_on(trail.ready(Tier::HumanOnly, Standing::Ordinary));
        assert_eq!(ready.is_ok(), is_of_the_entry, "{error:?}");
        let away = Alert::from(InstanceAdminAlert::AuditWriterAway);
        let told = alerts
            .raised()
            .iter()
            .filter(|raised| **raised == away)
            .count();
        assert_eq!(told, usize::from(!is_of_the_entry), "{error:?}");
        writer.set(Mode::Records);
        append(&runtime, &trail, 1).expect("recorded");
        runtime
            .block_on(trail.ready(Tier::HumanOnly, Standing::Ordinary))
            .expect("well again");
    }
}

/// A writer that never answers holds nobody longer than the bound, however many wait for it.
#[test]
fn a_silent_writer_is_waited_for_within_the_bound() {
    let (runtime, writer) = (runtime(), Writer::new());
    let (trail, _) = trail_to(runtime.handle(), &writer, Arc::default(), SHORT);
    append(&runtime, &trail, 1).expect("recorded");
    writer.set(Mode::Silent);
    let begun = Instant::now();
    let waiting: Vec<_> = (2..12)
        .map(|number| {
            let trail = trail.clone();
            runtime.spawn(async move { trail.append(&owed(number), Standing::Ordinary).await })
        })
        .collect();
    for waits in waiting {
        let answer = runtime.block_on(waits).expect("ran");
        let is_said = matches!(answer, Err(Unrecorded::Away | Unrecorded::Busy));
        assert!(is_said, "{answer:?}");
    }
    let took = begun.elapsed();
    assert!(took >= SHORT.append, "{took:?}");
    // One after the other they would take ten times the bound.
    assert!(took < SHORT.append * 8, "{took:?}");
    let lines = crate::log::captured::lines().concat();
    let entry = owed(2).entry().id.to_string();
    assert!(lines.contains(&entry), "what is not recorded is named");
    // The connections nobody answered on are closed: the writer has few places.
    writer.set(Mode::Records);
    append(&runtime, &trail, 12).expect("recorded");
    until(|| writer.connections().0 == 1);
}

/// Appends `count` entries at once, and gives how many were recorded for whoever asked; the others are told
/// that too many wait, and nothing worse of the writer.
fn at_once(runtime: &Runtime, trail: &Trail, count: u8) -> usize {
    let asking: Vec<_> = (0..count)
        .map(|number| {
            let trail = trail.clone();
            runtime.spawn(async move { trail.append(&owed(number), Standing::Ordinary).await })
        })
        .collect();
    let answers: Vec<_> = asking
        .into_iter()
        .map(|asked| runtime.block_on(asked).expect("ran"))
        .collect();
    for answer in &answers {
        assert!(
            matches!(answer, Ok(Kept::InLog) | Err(Unrecorded::Busy)),
            "{answer:?}"
        );
    }
    answers.iter().filter(|answer| answer.is_ok()).count()
}

/// Review M2: sixty entries at once wait longer together than the writer may take for one. A writer that
/// takes each in time is not away: its connection stays, nobody is alerted, and all are recorded when who asks
/// waits long enough.
#[test]
fn a_long_queue_is_no_illness_of_the_writer() {
    // Many times what one entry takes, also on a busy host, and less than all of them take.
    let one = Duration::from_secs(2);
    for (each, whole, all) in [
        (Duration::from_millis(50), LONG, true),
        (Duration::from_millis(50), one, false),
        // Slow, and within its time for each.
        (Duration::from_millis(200), one, false),
    ] {
        let (runtime, writer) = (runtime(), Writer::new());
        let bounds = Bounds {
            append: one,
            whole,
            ..PATIENT
        };
        let (trail, alerts) = trail_to(runtime.handle(), &writer, Arc::default(), bounds);
        // The connection made as the Core starts is given up for a request that comes before it is there.
        runtime
            .block_on(trail.ready(Tier::HumanOnly, Standing::Ordinary))
            .expect("well");
        let connected = writer.connections();
        writer.set(Mode::Slow(each));
        let recorded = at_once(&runtime, &trail, 60);
        assert!(recorded > 0, "{each:?}");
        assert_eq!(recorded == 60, all, "{recorded} at {each:?}");
        writer.set(Mode::Records);
        append(&runtime, &trail, 61).expect("recorded");
        // Those whose time ran out in the queue were not sent. One was under way, or a few on a busy host, where
        // they do not all ask at the same moment.
        assert!(writer.sent() <= recorded + 10, "{each:?}");
        runtime
            .block_on(trail.ready(Tier::HumanOnly, Standing::Ordinary))
            .expect("well");
        assert_eq!(writer.connections(), connected, "{each:?}");
        assert_eq!(alerts.raised(), [], "{each:?}");
    }
}

/// A writer that is not there when an entry comes is no log that takes none: it is well as soon as its log
/// answers.
#[test]
fn a_writer_that_was_away_is_well_as_soon_as_its_log_answers() {
    let (runtime, writer) = (runtime(), Writer::new());
    let (trail, _) = trail_to(runtime.handle(), &writer, Arc::default(), SHORT);
    runtime
        .block_on(trail.ready(Tier::HumanOnly, Standing::Ordinary))
        .expect("well");
    writer.set(Mode::Leaves);
    let (_, taken) = writer.connections();
    writer.hang_up();
    // The Core dropped the connection that ended, and has none since.
    until(|| writer.connections().1 > taken);
    assert_eq!(append(&runtime, &trail, 1), Err(Unrecorded::Away));
    assert_eq!(writer.sent(), 0);
    writer.set(Mode::Records);
    runtime
        .block_on(trail.ready(Tier::HumanOnly, Standing::Ordinary))
        .expect("well");
}

/// A connection that was begun while the writer was away, and fails, says nothing of a writer that is back.
#[test]
fn a_connection_begun_before_the_writer_was_back_refuses_nothing() {
    let (runtime, writer) = (runtime(), Writer::new());
    // Whoever asks waits longer than the writer has.
    let bounds = Bounds {
        append: Duration::from_secs(2),
        ..PATIENT
    };
    let (trail, _) = trail_to(runtime.handle(), &writer, Arc::default(), bounds);
    writer.set(Mode::LeavesAtEntries);
    assert_eq!(append(&runtime, &trail, 1), Err(Unrecorded::Away));
    writer.set(Mode::NeverGreets);
    // One that was made just before is greeted: the next is not.
    let (_, taken) = writer.connections();
    writer.hang_up();
    until(|| writer.connections().1 > taken);
    let asked = runtime.spawn(async move { trail.append(&owed(2), Standing::Ordinary).await });
    std::thread::sleep(Duration::from_millis(50));
    writer.set(Mode::Records);
    writer.hang_up();
    assert_eq!(runtime.block_on(asked).expect("ran"), Ok(Kept::InLog));
}

/// A writer that ends at each entry, and answers each check, takes none: only one it takes says that it is well.
#[test]
fn a_writer_that_ends_at_an_entry_is_well_once_it_took_one() {
    let (runtime, writer) = (runtime(), Writer::new());
    // Whoever asks waits longer than the writer has.
    let bounds = Bounds {
        append: Duration::from_secs(1),
        ..PATIENT
    };
    let (trail, _) = trail_to(runtime.handle(), &writer, Arc::default(), bounds);
    writer.set(Mode::LeavesAtEntries);
    runtime
        .block_on(trail.ready(Tier::HumanOnly, Standing::Ordinary))
        .expect("it answers");
    assert_eq!(append(&runtime, &trail, 1), Err(Unrecorded::Away));
    assert_eq!(
        runtime.block_on(trail.ready(Tier::HumanOnly, Standing::Ordinary)),
        Err(Unrecorded::Away)
    );
    writer.set(Mode::Records);
    assert_eq!(
        runtime.block_on(trail.ready(Tier::HumanOnly, Standing::Ordinary)),
        Err(Unrecorded::Away)
    );
    append(&runtime, &trail, 1).expect("recorded");
    runtime
        .block_on(trail.ready(Tier::HumanOnly, Standing::Ordinary))
        .expect("well");
}

/// What only an entry ends is ended neither by another illness, which a check would end, nor by a connection.
#[test]
fn an_illness_that_lasts_until_an_entry_is_not_forgotten() {
    let (runtime, writer) = (runtime(), Writer::new());
    let (trail, _) = trail_to(runtime.handle(), &writer, Arc::default(), PATIENT);
    writer.set(Mode::Refuses(AuditError::NotRecorded));
    let full = Err(Unrecorded::Refused(AuditError::NotRecorded));
    assert_eq!(append(&runtime, &trail, 1), full);
    let (_, taken) = writer.connections();
    writer.hang_up();
    until(|| writer.connections() == (1, taken + 1));
    // The Core has yet to hear that it is taken.
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        runtime.block_on(trail.ready(Tier::HumanOnly, Standing::Ordinary)),
        full
    );
    writer.set(Mode::Refuses(AuditError::NoLog));
    let no_log = Err(Unrecorded::Refused(AuditError::NoLog));
    assert_eq!(append(&runtime, &trail, 1), no_log);
    writer.set(Mode::Records);
    assert_eq!(
        runtime.block_on(trail.ready(Tier::HumanOnly, Standing::Ordinary)),
        no_log
    );
    append(&runtime, &trail, 1).expect("recorded");
    runtime
        .block_on(trail.ready(Tier::HumanOnly, Standing::Ordinary))
        .expect("well");
}

/// The entries of `core.db` are sent when the Core starts, that of `vilicus instance create` first, and once.
#[test]
fn the_entries_of_core_db_are_sent_once() {
    let (threads, runtime, writer) = (Joined::new(), runtime(), Writer::new());
    let core_db = core_db(&runtime, "audit-core-db", &threads);
    writer.set(Mode::RecordsUnsaid);
    // The Core ends after the entry was recorded, before it knows.
    let (trail, _) = trail_to(runtime.handle(), &writer, Arc::clone(&core_db), SHORT);
    let sending = runtime.spawn(trail.clone().send_core_entries());
    writer.wait_for(1);
    sending.abort();
    assert_eq!(owed_by_core(&runtime, &core_db), 1);
    writer.set(Mode::Records);
    for _ in 0..2 {
        let (trail, _) = trail_to(runtime.handle(), &writer, Arc::clone(&core_db), PATIENT);
        let sending = runtime.spawn(trail.send_core_entries());
        until(|| owed_by_core(&runtime, &core_db) == 0);
        sending.abort();
    }
    let entries = writer.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].action.as_str(), "instance.create");
    assert_eq!(entries[0].outcome, AuditOutcome::Done);
}

/// An entry of `core.db` that cannot be read stays, is told to the instance admin once, and holds no other back.
#[test]
fn an_unreadable_entry_of_core_db_is_told_once() {
    let (threads, runtime, writer) = (Joined::new(), runtime(), Writer::new());
    let core_db = core_db(&runtime, "audit-unreadable", &threads);
    let planting = core_db.get().expect("open");
    runtime.block_on(planting.plant_audit_entry(id(9), b"no entry".to_vec()));
    let (trail, alerts) = trail_to(runtime.handle(), &writer, Arc::clone(&core_db), PATIENT);
    let sending = runtime.spawn(trail.clone().send_core_entries());
    until(|| owed_by_core(&runtime, &core_db) == 0);
    for _ in 0..3 {
        trail.owes_core_entry();
        std::thread::sleep(Duration::from_millis(20));
    }
    sending.abort();
    let (_, unreadable) = runtime.block_on(planting.owed_entries()).expect("read");
    assert_eq!(unreadable, 1, "it is kept");
    let told = Alert::from(InstanceAdminAlert::AuditEntryRefused);
    assert_eq!((alerts.raised(), alerts.times_raised()), (vec![told], 1));
}

/// Review L1: an unlock whose caller leaves has its entry, and the end of the process waits for it.
#[test]
fn an_unlock_is_recorded_to_its_end() {
    let (runtime, writer) = (runtime(), Writer::new());
    let (trail, _) = trail_to(runtime.handle(), &writer, Arc::default(), PATIENT);
    append(&runtime, &trail, 1).expect("recorded");
    writer.set(Mode::Holds);
    runtime.block_on(async {
        let member = id(3);
        let mut unlocking = std::pin::pin!(trail.unlocked(member, Ok(7)));
        let polled = std::future::poll_fn(|context| Poll::Ready(unlocking.as_mut().poll(context)));
        assert!(polled.await.is_pending());
    });
    writer.wait_sent(2);
    let ending = trail.clone();
    let end = runtime.spawn(async move {
        ending
            .actions()
            .none(tokio::time::Instant::now() + LONG)
            .await
    });
    std::thread::sleep(Duration::from_millis(50));
    assert!(!end.is_finished(), "the entry is not acknowledged");
    writer.set(Mode::Records);
    assert!(runtime.block_on(end).expect("ran"));
    assert_eq!(writer.entries()[1].action.as_str(), "member.unlock");
}

/// Each way an unlock or a recovery ends has the code the log keeps for it.
#[test]
fn every_end_of_an_unlock_has_its_code() {
    use crate::recovery::RecoveryRefused as Recovery;
    use crate::unlock::UnlockRefused as Unlock;
    let refused = outcome::refused;
    for (error, code) in [
        (Unlock::NoFirstFactor, "unlock.no_first_factor"),
        (
            Unlock::FirstFactorOfAnotherMember,
            "unlock.first_factor_of_another_member",
        ),
        (Unlock::InFlight, "unlock.in_flight"),
        (Unlock::Backoff, "unlock.backoff"),
        (Unlock::PassphraseTooLong, "unlock.passphrase_unusable"),
        (Unlock::PassphraseCombiningRun, "unlock.passphrase_unusable"),
        (Unlock::PassphraseCharacter, "unlock.passphrase_unusable"),
        (Unlock::NoPassphraseWrapper, "unlock.no_passphrase_wrapper"),
        (
            Unlock::NotAPassphraseWrapper,
            "unlock.not_a_passphrase_wrapper",
        ),
        (Unlock::Busy, "unlock.busy"),
        (Unlock::WrongPassphrase, "unlock.wrong_passphrase"),
    ] {
        assert_eq!(outcome::of_unlock::<()>(&Err(error)), refused(code));
    }
    for (error, code) in [
        (Recovery::NoRecoveryWrapper, "recovery.no_wrapper"),
        (
            Recovery::NotARecoveryWrapper,
            "recovery.not_a_recovery_wrapper",
        ),
        (Recovery::InFlight, "recovery.in_flight"),
        (Recovery::StaleDek, "recovery.stale_key"),
        (Recovery::Busy, "recovery.busy"),
        (Recovery::WrongSecret, "recovery.wrong_secret"),
    ] {
        assert_eq!(outcome::of_recovery::<()>(&Err(error)), refused(code));
    }
}

/// How many alerts of `core_db` say that another log answers.
fn replaced_told(runtime: &Runtime, core_db: &Opening) -> usize {
    let alerts = runtime.block_on(core_db.get().expect("open").alerts());
    let alerts = alerts.expect("read");
    let is_replaced = |alert: &Alert| {
        matches!(
            alert,
            Alert::InstanceAdmin(InstanceAdminAlert::AuditLogReplaced { .. })
        )
    };
    alerts
        .iter()
        .filter(|queued| is_replaced(&queued.alert))
        .count()
}

/// The check before a write tells of another log, with no entry sent.
#[test]
fn another_log_is_told_before_the_next_write() {
    let (threads, runtime, writer) = (Joined::new(), runtime(), Writer::new());
    let core_db = core_db(&runtime, "audit-log-checked", &threads);
    for (log, times) in [(1, 0), (2, 1)] {
        writer.replace(id(log));
        let (trail, _) = trail_to(runtime.handle(), &writer, Arc::clone(&core_db), PATIENT);
        runtime
            .block_on(trail.ready(Tier::HumanOnly, Standing::Ordinary))
            .expect("well");
        until(|| replaced_told(&runtime, &core_db) >= times);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(replaced_told(&runtime, &core_db), times);
    }
    assert_eq!(writer.sent(), 0);
}

/// A log put in the place of another is told to the instance admin, also when the Core was started again
/// between the two; the first log of an instance is not.
#[test]
fn another_log_is_told_to_the_instance_admin() {
    let (threads, runtime, writer) = (Joined::new(), runtime(), Writer::new());
    let core_db = core_db(&runtime, "audit-log-replaced", &threads);
    let told = || replaced_told(&runtime, &core_db);
    for (log, times) in [(1, 0), (1, 0), (2, 1)] {
        writer.replace(id(log));
        // As a Core that starts.
        let (trail, _) = trail_to(runtime.handle(), &writer, Arc::clone(&core_db), PATIENT);
        append(&runtime, &trail, log).expect("recorded");
        // The note is made beside the entry: the next look at the file comes after it, or the one after.
        until(|| told() >= times);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(told(), times);
    }
}

/// AC1: of all the crates, the Core's alone names the socket or speaks the protocol of the writer, beside the
/// writer itself and the crate that defines them.
#[test]
fn no_other_crate_has_a_way_to_the_writer() {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut pending = vec![crates.canonicalize().expect("the crates")];
    let mut found = std::collections::BTreeSet::new();
    let root = pending[0].clone();
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(directory).expect("read") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let text = std::fs::read_to_string(&path).expect("text");
                if text.contains("append.sock") || text.contains("AUDIT_PROTOCOL") {
                    let within = path.strip_prefix(&root).expect("within");
                    let name = within.iter().next().expect("a crate");
                    found.insert(name.to_str().expect("UTF-8").to_owned());
                }
            }
        }
    }
    let expected = ["vilicus-audit", "vilicus-core", "vilicus-proto"];
    assert_eq!(
        found.iter().collect::<Vec<_>>(),
        expected.iter().collect::<Vec<_>>()
    );
}
