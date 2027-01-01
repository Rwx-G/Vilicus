//! Story 11.10: what a member reads of the audit log (AC1 to AC4).

use std::sync::atomic::{AtomicU8, Ordering};

use tokio::time::timeout;
use vilicus_proto::audit::{
    AuditDestination, AuditEntry, AuditIdentifiers, DONE_TO_EVERYBODY, OF_THE_HOUSEHOLD,
    OF_THE_INSTANCE, ParametersHash,
};
use vilicus_proto::client::{
    AuditView, AuditedAction, AuditedFor, AuditedOutcome, AuditedServer, LockScope, SinkTaking,
};
use vilicus_storage::{AuditSinkRow, Moment};
use vilicus_types::{ErrorCode, Taint};

use super::enrolling::PASSPHRASE;
use super::finishing::alone;
use super::private_destinations::Household;
use super::unlocking::{HOUR, Home};
use super::*;
use crate::audit::tests::{Reads, hash_of, keyed_hashes, owed};
use crate::audit::view::{PAGE, PLACES_OF_ONE, Reader, Times};
use crate::audit::{Audited, Event};
use crate::log::tests::leaked;
use crate::private_destinations;
use crate::record::tests_call::ai_task;
use crate::record::{Authority, Call};
use crate::sockets::tests::until;

/// For a writer that answers, on a host as slow as it may be.
const PATIENT: Times = Times {
    step: LONG,
    whole: LONG,
    most: LONG,
};

const SINK: &str = "sink.example.org";

/// Entries are told apart by their action.
fn entry(action: &str, member: Option<Id>) -> AuditEntry {
    static LAST: AtomicU8 = AtomicU8::new(100);
    let id = owed(LAST.fetch_add(1, Ordering::SeqCst)).entry().id;
    AuditEntry {
        id,
        at: noon(),
        principal: Principal::Member,
        member,
        assistant: None,
        task: None,
        capability_token: None,
        action: ActionName::parse(action).expect("the name of an action"),
        tier: Tier::ReversibleWrite,
        identifiers: AuditIdentifiers::default(),
        parameters: ParametersHash([7; 32]),
        destination: None,
        own_delay: None,
        accepted_swap: None,
        taint: Taint::Trusted,
        outcome: AuditOutcome::Done,
    }
}

fn actions(view: &AuditView) -> Vec<&str> {
    view.entries.iter().map(|one| one.name.as_str()).collect()
}

fn reader(core: &Core, times: Times) -> Reader {
    core.writer.serve_in_parallel();
    Reader::new(core.writer.socket.clone(), times).expect("started")
}

fn read(
    core: &Core,
    reader: &Reader,
    session: &SessionSecret,
    before: Option<Id>,
) -> Result<AuditView, ApiError> {
    let by = core.admitted(session)?;
    core.wait(reader.view(&core.access, &by, before))
}

/// An instance whose administrator reads. Its log is planted.
struct Log {
    home: Household,
    reader: Reader,
}

impl Log {
    fn new(label: &str) -> Self {
        let home = Household::new(label);
        // The last thing that happened by itself.
        until(|| {
            let entries = home.core.writer.entries();
            entries
                .iter()
                .any(|one| one.action.as_str() == "member.login")
        });
        let reader = reader(&home.core, PATIENT);
        Self { home, reader }
    }

    fn plant(&self, action: &str, member: Option<Id>) {
        self.home.core.writer.plant(entry(action, member));
    }

    fn read(&self, before: Option<Id>) -> Result<AuditView, ApiError> {
        read(&self.home.core, &self.reader, &self.home.admin, before)
    }

    /// The actions of every page from the last one on, whose names begin with `test.`, and how many pages these were.
    fn pages(&self) -> (Vec<String>, usize) {
        let (mut all, mut count, mut before) = (Vec::new(), 0, None);
        loop {
            let view = self.read(before).expect("read");
            let own = actions(&view).into_iter();
            all.extend(
                own.filter(|one| one.starts_with("test."))
                    .map(str::to_owned),
            );
            count += 1;
            match view.before {
                Some(next) => before = Some(next),
                None => return (all, count),
            }
        }
    }

    fn has_sink(&self, sink: Option<AuditSinkRow>) {
        let core_db = self.home.core.core_db.get().expect("open");
        let stored = core_db.transaction(move |tables, _| match sink {
            Some(sink) => tables.set_audit_sink(&sink),
            None => Ok(()),
        });
        self.home.core.wait(stored).expect("stored");
    }
}

fn name(number: usize) -> String {
    format!("test.number_{number}")
}

/// AC1: an unlocked member finds their unlock, a command of root and a tool call that was refused, with when, who, what,
/// the tier and the outcome of each.
#[test]
fn a_member_reads_what_was_done_for_them() {
    let _alone = alone();
    let home = Home::locked("audit-view-own");
    let (core, member) = (home.core(), home.ella.member);
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    // A command of root, as its entry is made.
    let action = ActionName::from_static("clock.acknowledge");
    let asked = Audited::new(action, Tier::HumanOnly, &"the clock".to_owned()).expect("hashed");
    let command = Event::Command {
        audited: &asked,
        standing: Standing::Ordinary,
        outcome: AuditOutcome::Done,
    };
    let command = command.entry(noon(), [1; 10], keyed_hashes());
    let command = command.expect("made");
    core.wait(core.trail.append(&command, Standing::Ordinary))
        .expect("recorded");
    // No assistant of the product calls a tool yet: this is what the Core records of one that is refused.
    let call = Call {
        authority: Authority::Unapproved {
            author: Some(member),
            acting_for: Some(member),
        },
        ..ai_task(Taint::External)
    };
    let action = ActionName::from_static("tasks.delete");
    let refused = Audited::new(action, Tier::Irreversible, &"seven".to_owned()).expect("hashed");
    let refused = Event::Call {
        call: &call,
        audited: &refused,
        changes: &[],
        outcome: AuditOutcome::Refused(ErrorCode::from_static("policy.denied")),
    };
    let refused = refused
        .entry(noon(), [2; 10], keyed_hashes())
        .expect("made");
    core.wait(core.trail.append(&refused, Standing::Ordinary))
        .expect("recorded");

    let reader = reader(core, PATIENT);
    // The entry of an unlock may arrive after the unlock was answered.
    until(|| {
        let view = read(core, &reader, &home.session, None).expect("read");
        actions(&view).contains(&"member.unlock")
    });
    let view = read(core, &reader, &home.session, None).expect("read");
    let of = |action: &str| -> AuditedAction {
        let mut found = view.entries.iter().filter(|one| one.name == action);
        found.next().expect(action).clone()
    };
    let unlock = of("member.unlock");
    assert_eq!(
        (unlock.principal, unlock.whose, unlock.outcome),
        (Principal::Member, AuditedFor::Own, AuditedOutcome::Done)
    );
    let recorded = core.writer.entries();
    let mut recorded = recorded
        .iter()
        .filter(|one| one.action.as_str() == "member.unlock" && one.member == Some(member));
    let recorded = recorded.next_back().expect("recorded");
    assert_eq!((unlock.at, unlock.tier), (recorded.at, recorded.tier));
    let told = |owed: &OwedEntry, principal, whose, tier, outcome| AuditedAction {
        at: noon(),
        principal,
        whose,
        name: owed.entry().action.as_str().to_owned(),
        tier,
        outcome,
        parameters_hash: Some(ByteString(owed.entry().parameters.0.to_vec())),
        server: None,
    };
    let expected = told(
        &command,
        Principal::Cli,
        AuditedFor::Nobody,
        Tier::HumanOnly,
        AuditedOutcome::Done,
    );
    assert_eq!(of("clock.acknowledge"), expected);
    let expected = told(
        &refused,
        Principal::AiTask,
        AuditedFor::Own,
        Tier::Irreversible,
        AuditedOutcome::Refused("policy.denied".to_owned()),
    );
    assert_eq!(of("tasks.delete"), expected);
}

/// AC2: nothing of somebody else is there, whatever the page asks for, and whether the writer or the Core is the one that
/// looks.
#[test]
fn nothing_of_somebody_else_is_shown() {
    for reads in [Reads::Well, Reads::OfEverybody] {
        let log = Log::new("audit-view-others");
        log.home.core.writer.read_so(reads);
        log.plant("test.own", Some(ella()));
        log.plant("test.theirs", Some(noe()));
        // Of a member who is not named, which nothing says.
        log.plant("test.of_whom", None);
        // Root asked for the clock. They looked for a name and unlocked somebody too, and neither says whom.
        for action in ["clock.state", "member.find", "member.unlock_at_host"] {
            log.home.core.writer.plant(AuditEntry {
                principal: Principal::Cli,
                ..entry(action, None)
            });
        }
        // Something of theirs was sent to a server.
        log.home.core.writer.plant(AuditEntry {
            destination: Some(AuditDestination {
                host: InstanceName::new(SINK).expect("a name"),
                port: 443,
                range: None,
            }),
            ..entry("test.sent", Some(noe()))
        });
        // These may act on the partition of anybody, which their entry does not say.
        let others = Principal::ALL
            .iter()
            .filter(|one| !matches!(one, Principal::Member | Principal::Cli));
        for principal in others {
            log.home.core.writer.plant(AuditEntry {
                principal: *principal,
                ..entry("test.of_a_partition", None)
            });
        }
        assert_eq!(log.pages().0, ["test.own"], "{reads:?}");
        let view = log.read(None).expect("read");
        let told = actions(&view);
        assert!(told.contains(&"clock.state"), "{told:?}");
        assert!(
            !told.iter().any(|one| one.starts_with("member.find")),
            "{told:?}"
        );
        assert!(!told.contains(&"member.unlock_at_host"), "{told:?}");
        // It is asked for ella alone.
        let asked = log.home.core.writer.readings();
        assert!(asked.iter().all(|one| one.member == ella()));
    }
}

/// AC2: a page is asked for with an id that this member was given, and that is of the log there is.
#[test]
fn a_page_is_asked_for_with_an_id_that_was_given() {
    let log = Log::new("audit-view-places");
    for number in 0..=usize::from(PAGE) {
        log.plant(&name(number), Some(ella()));
    }
    let before = log.read(None).expect("read").before.expect("more");
    let over = Some(ApiError::AuditLogPageOver);
    assert_eq!(log.read(Some(ella())).err(), over, "nobody got it");
    assert!(log.read(Some(before)).is_ok());
    // A place in one log is none in the next.
    log.home.core.writer.replace(noe());
    assert_eq!(log.read(Some(before)).err(), over);
}

/// The place of a page says nothing: neither how long the log is, nor when it was asked for. The same page is the same
/// place, and the oldest one goes for a new one once there are too many.
#[test]
fn a_place_says_nothing_and_is_kept_for_a_while() {
    let log = Log::new("audit-view-random");
    for number in 0..PLACES_OF_ONE + 2 * usize::from(PAGE) {
        log.plant(&name(number), Some(ella()));
    }
    let place = || log.read(None).expect("read").before.expect("more");
    let first = place();
    assert_eq!(place(), first);
    assert_eq!(first.to_bytes()[..6], [0; 6]);
    // That of the page before it is one of them.
    for number in 1..PLACES_OF_ONE {
        assert!(log.read(Some(first)).is_ok(), "{number}");
        log.plant(&name(number), Some(ella()));
        assert_ne!(place(), first);
    }
    assert_eq!(
        log.read(Some(first)).err(),
        Some(ApiError::AuditLogPageOver)
    );
}

/// While entries are added, the pages before the first one have each entry once.
#[test]
fn pages_stay_right_while_the_log_grows() {
    let log = Log::new("audit-view-grows");
    let count = 3 * usize::from(PAGE) + 1;
    for number in 0..count {
        log.plant(&name(number), Some(ella()));
        log.plant("test.theirs", Some(noe()));
    }
    let (mut all, mut before) = (Vec::new(), None);
    loop {
        let view = log.read(before).expect("read");
        assert!(view.entries.len() <= usize::from(PAGE));
        all.extend(view.entries.into_iter().map(|one| one.name));
        for added in 0..usize::from(PAGE) {
            log.plant(&name(1000 + added), Some(ella()));
        }
        before = view.before;
        if before.is_none() {
            break;
        }
    }
    all.retain(|one| one.starts_with("test."));
    let expected: Vec<_> = (0..count).rev().map(name).collect();
    assert_eq!(all, expected);
}

/// A long log is looked at in steps, a page of which may be short or have nothing. The next one goes on.
#[test]
fn a_page_ends_with_its_time() {
    let mut log = Log::new("audit-view-steps");
    let writer = &log.home.core.writer;
    writer.plant(entry("test.first", Some(ella())));
    for _ in 0..4 {
        writer.plant(entry("test.theirs", Some(noe())));
    }
    writer.read_so(Reads::InSteps(1));
    // One page asks as often as it takes, while it has time.
    assert_eq!(log.pages(), (vec!["test.first".to_owned()], 1));
    assert!(writer.readings().len() > 4);
    let at_once = Times {
        whole: Duration::ZERO,
        ..PATIENT
    };
    log.reader = reader(&log.home.core, at_once);
    let (found, pages) = log.pages();
    assert_eq!(found, ["test.first"]);
    assert!(pages > 4, "{pages}");
}

/// Whoever finds the browser of a member open does not read what they did. The administrator has nothing to unlock.
#[test]
fn a_locked_member_reads_nothing() {
    let _alone = alone();
    let home = Home::locked("audit-view-locked");
    let core = home.core();
    let reader = reader(core, PATIENT);
    let refused = Some(ApiError::AuditLogLocked);
    let view = || read(core, &reader, &home.session, None);
    assert_eq!(view().err(), refused);
    assert!(core.writer.readings().is_empty());
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    assert!(view().is_ok());
    assert_eq!(home.lock_in(&home.session), None);
    assert_eq!(view().err(), refused);
    let admin = home.wizard.made.login();
    assert!(read(core, &reader, &admin, None).is_ok());
}

/// A lock while the entries are read is a lock of them, and a member reads once at a time.
#[test]
fn a_lock_meanwhile_ends_a_reading() {
    let _alone = alone();
    let home = Home::locked("audit-view-meanwhile");
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    let core = home.core();
    let reader = reader(core, PATIENT);
    core.writer.read_so(Reads::Slow);
    let by = core.admitted(&home.session).expect("lasts");
    let (access, own) = (core.access.clone(), reader.clone());
    let reading = core
        .runtime
        .spawn(async move { own.view(&access, &by, None).await });
    core.writer.wait_readings(1);
    let second = read(core, &reader, &home.session, None);
    assert_eq!(second.err(), Some(ApiError::AuditLogInFlight));
    let by = core.admitted(&home.session).expect("lasts");
    core.wait(async { core.access.lock(&by, &LockScope::OwnData) });
    core.writer.read_so(Reads::Well);
    let answer = core.runtime.block_on(reading).expect("ran");
    assert_eq!(answer.err(), Some(ApiError::AuditLogLocked));
    // It is over, so another one begins.
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    assert!(read(core, &reader, &home.session, None).is_ok());
}

/// What was read for a session that ended meanwhile is given to nobody.
#[test]
fn a_logout_meanwhile_ends_a_reading() {
    let log = Log::new("audit-view-logout");
    let core = &log.home.core;
    core.writer.read_so(Reads::Slow);
    let by = core.admitted(&log.home.admin).expect("lasts");
    let (access, reader) = (core.access.clone(), log.reader.clone());
    let reading = core
        .runtime
        .spawn(async move { reader.view(&access, &by, None).await });
    core.writer.wait_readings(1);
    core.logout(&log.home.admin);
    core.writer.read_so(Reads::Well);
    let answer = core.runtime.block_on(reading).expect("ran");
    assert_eq!(answer.err(), Some(ApiError::SessionEnded));
}

/// The same when it ended while `core.db` was asked, which is the last thing the Core waits for.
#[test]
fn a_logout_at_the_end_ends_a_reading() {
    let log = Log::new("audit-view-logout-late");
    let core = &log.home.core;
    core.writer.read_so(Reads::Slow);
    let by = core.admitted(&log.home.admin).expect("lasts");
    let (access, reader) = (core.access.clone(), log.reader.clone());
    let mut reading = core
        .runtime
        .spawn(async move { reader.view(&access, &by, None).await });
    core.writer.wait_readings(1);
    // `core.db` answers nobody until it is told to.
    let (answers, waits) = std::sync::mpsc::channel::<()>();
    let (begins, has_begun) = std::sync::mpsc::channel();
    let core_db = Arc::clone(&core.core_db);
    let held = core.runtime.spawn(async move {
        let core_db = core_db.get().expect("open");
        let held = core_db.transaction(move |_, _| {
            begins.send(()).ok();
            waits.recv().ok();
            Ok(())
        });
        held.await.is_ok()
    });
    has_begun.recv().expect("begun");
    core.writer.read_so(Reads::Well);
    // Time to get there. On a host that is too slow for it, the session is over earlier, and the answer is the same.
    let early = core.wait(async { timeout(Duration::from_millis(300), &mut reading).await });
    assert!(early.is_err(), "it waits for core.db");
    core.logout(&log.home.admin);
    answers.send(()).expect("held");
    assert!(core.runtime.block_on(held).expect("ran"));
    let answer = core.runtime.block_on(reading).expect("ran");
    assert_eq!(answer.err(), Some(ApiError::SessionEnded));
}

/// A log that cannot be read is not an empty one, whatever is wrong with the writer.
#[test]
fn a_log_that_is_not_read_is_not_empty() {
    let log = Log::new("audit-view-unread");
    for _ in 0..=PAGE {
        log.plant("test.own", Some(ella()));
    }
    let before = log.read(None).expect("read").before;
    let unread = Some(ApiError::AuditLogUnread);
    // One that never moves would be asked for ever.
    for reads in [Reads::Refused, Reads::TooMany, Reads::InPlace] {
        log.home.core.writer.read_so(reads);
        assert_eq!(log.read(before).err(), unread, "{reads:?}");
    }
    let soon = Duration::from_millis(200);
    for times in [
        Times {
            step: soon,
            ..PATIENT
        },
        Times {
            most: soon,
            ..PATIENT
        },
    ] {
        log.home.core.writer.read_so(Reads::Held);
        let hurried = reader(&log.home.core, times);
        let held = read(&log.home.core, &hurried, &log.home.admin, None);
        assert_eq!(held.err(), unread, "{times:?}");
    }
    let nowhere = Reader::new("nowhere".into(), PATIENT).expect("started");
    let absent = read(&log.home.core, &nowhere, &log.home.admin, None);
    assert_eq!(absent.err(), unread);
    log.home.core.writer.read_so(Reads::Well);
    assert!(log.read(None).is_ok());
}

/// AC3: what was given to an action is in no answer but as the keyed hash of it, whoever acted and however it ended.
#[test]
fn no_seeded_secret_is_in_a_view() {
    const SEEDS: [&str; 3] = [
        "seeded: correct horse battery staple",
        "vlc_seeded_token_0123456789",
        "seeded content of a record",
    ];
    let log = Log::new("audit-view-seeded");
    let core = &log.home.core;
    let code = ErrorCode::from_static("test.refused");
    let mut hashes = Vec::new();
    for (number, seed) in (0u8..).zip(SEEDS) {
        let action = ActionName::from_static("test.seeded");
        let parameters = seed.to_owned();
        let audited = Audited::new(action, Tier::HumanOnly, &parameters).expect("hashed");
        let outcomes = [
            AuditOutcome::Done,
            AuditOutcome::Refused(code.clone()),
            AuditOutcome::Failed(code.clone()),
        ];
        for (index, outcome) in (0u8..).zip(outcomes) {
            let event = Event::Confirmed {
                member: ella(),
                audited: &audited,
                outcome,
            };
            let random = [16 * number + index; 10];
            let owed = event.entry(noon(), random, keyed_hashes()).expect("made");
            core.wait(core.trail.append(&owed, Standing::Ordinary))
                .expect("recorded");
            hashes.push(ByteString(hash_of(owed.entry().id, &parameters).0.to_vec()));
        }
    }
    let view = log.read(None).expect("read");
    let told = view.entries.iter().filter(|one| one.name == "test.seeded");
    let told: Vec<_> = told.rev().map(|one| one.parameters_hash.clone()).collect();
    let hashes: Vec<_> = hashes.into_iter().map(Some).collect();
    assert_eq!(told, hashes);
    let json = vilicus_proto::client::to_json(&view);
    for seed in SEEDS {
        assert_eq!(leaked(json.as_str(), seed.as_bytes()), None);
        // The hash without the key would let anybody try what it could be.
        let plain = vilicus_crypto::sha256(seed.as_bytes());
        assert_eq!(leaked(json.as_str(), &plain), None);
    }
}

/// AC3: an action without parameters has no hash of any.
#[test]
fn an_action_without_parameters_has_no_hash() {
    let log = Log::new("audit-view-none");
    let bare = AuditEntry {
        parameters: ParametersHash::NONE,
        ..entry("test.bare", Some(ella()))
    };
    log.home.core.writer.plant(bare);
    let view = log.read(None).expect("read");
    let bare = view.entries.iter().find(|one| one.name == "test.bare");
    assert_eq!(bare.expect("there").parameters_hash, None);
}

/// D208 and D209: whoever was suspended reads of it, and of an attempt, without whose passphrase it was. The adult whose
/// passphrase it was reads what was done, and that it was typed at the host; an attempt with a wrong one is not shown to
/// them.
#[test]
fn a_suspension_is_told_to_whom_it_was_about() {
    let log = Log::new("audit-view-suspended");
    let own = ella();
    let plant = |member, named: Vec<Id>, outcome| {
        log.home.core.writer.plant(AuditEntry {
            principal: Principal::Cli,
            identifiers: AuditIdentifiers::new(named).expect("few"),
            outcome,
            ..entry("member.suspend", member)
        });
    };
    let refused = || AuditOutcome::Refused(ErrorCode::from_static("admin.wrong_passphrase"));
    // About them, by another adult; then the other way round; then about somebody else, by somebody else.
    plant(Some(noe()), vec![own], AuditOutcome::Done);
    plant(None, vec![own, noe()], refused());
    plant(Some(own), vec![noe()], AuditOutcome::Done);
    plant(None, vec![noe(), own], refused());
    plant(Some(noe()), vec![noe()], AuditOutcome::Done);
    let view = log.read(None).expect("read");
    let told = view
        .entries
        .iter()
        .filter(|one| one.name == "member.suspend");
    let mut told: Vec<_> = told
        .map(|one| (one.whose.clone(), one.outcome.clone()))
        .collect();
    told.reverse();
    let expected = [
        (AuditedFor::Nobody, AuditedOutcome::Done),
        (
            AuditedFor::Nobody,
            AuditedOutcome::Refused("admin.wrong_passphrase".to_owned()),
        ),
        (AuditedFor::AtHost, AuditedOutcome::Done),
    ];
    assert_eq!(told, expected);
    let json = vilicus_proto::client::to_json(&view);
    assert!(!json.as_str().contains(&noe().to_string()));
}

/// Whose passphrase was typed at the host is never told that they did it: it may have been somebody else there.
#[test]
fn what_was_typed_at_the_host_is_not_said_to_be_their_doing() {
    let log = Log::new("audit-view-at-host");
    let at_host = [
        "member.unlock_from_host",
        "member.extend_unlock_from_host",
        "member.authorize_addition",
        "member.authorize_refusal",
        "member.open_pairing",
        "member.add_device_from_host",
    ];
    for action in at_host {
        log.plant(action, Some(ella()));
        log.home.core.writer.plant(AuditEntry {
            outcome: AuditOutcome::Refused(ErrorCode::from_static("unlock.wrong_passphrase")),
            ..entry(action, Some(ella()))
        });
    }
    // What only a session of theirs does (Story 9.9).
    let here = [
        "member.unlock",
        "member.add_passkey",
        "member.remove_passkey",
        "member.change_passphrase",
        "member.change_destination",
        "member.destination",
    ];
    for action in here {
        log.plant(action, Some(ella()));
    }
    let view = log.read(None).expect("read");
    for action in at_host {
        let told = view.entries.iter().filter(|one| one.name == action);
        let whose: Vec<_> = told.map(|one| &one.whose).collect();
        assert_eq!(whose, [&AuditedFor::AtHost; 2], "{action}");
    }
    for action in here {
        let one = view.entries.iter().find(|one| one.name == action);
        assert_eq!(one.expect("there").whose, AuditedFor::Own, "{action}");
    }
}

/// Story 10.9: every member reads that the kill switch was triggered and that it was lifted, and not by whom, nor anything
/// else of whoever did it.
#[test]
fn everybody_reads_that_everything_was_stopped() {
    let log = Log::new("audit-view-kill-switch");
    let [resume, trigger] = DONE_TO_EVERYBODY;
    let plant = |action: &str, member| {
        log.home.core.writer.plant(AuditEntry {
            identifiers: AuditIdentifiers::new(vec![noe()]).expect("one"),
            ..entry(action, member)
        });
    };
    plant(trigger, Some(noe()));
    plant(resume, Some(noe()));
    plant(trigger, Some(ella()));
    log.home.core.writer.plant(AuditEntry {
        principal: Principal::Cli,
        ..entry(trigger, None)
    });
    let view = log.read(None).expect("read");
    let told: Vec<_> = view
        .entries
        .iter()
        .filter(|one| DONE_TO_EVERYBODY.contains(&one.name.as_str()))
        .map(|one| (one.name.as_str(), one.principal, &one.whose))
        .collect();
    assert_eq!(
        told,
        [
            (trigger, Principal::Cli, &AuditedFor::Nobody),
            (trigger, Principal::Member, &AuditedFor::Own),
            (resume, Principal::Member, &AuditedFor::SomebodyElse),
            (trigger, Principal::Member, &AuditedFor::SomebodyElse),
        ]
    );
    let json = vilicus_proto::client::to_json(&view);
    assert!(!json.as_str().contains(&noe().to_string()));
}

/// What the Core locked by itself, as the time was over or somebody was suspended, is not said to be the member's doing.
#[test]
fn what_the_core_locked_is_told_as_its_own_doing() {
    let log = Log::new("audit-view-itself");
    for action in ["member.unlock_ended", "member.admitted", "member.lock"] {
        log.plant(action, Some(ella()));
    }
    let view = log.read(None).expect("read");
    let whose = |action: &str| {
        let told = view.entries.iter().find(|one| one.name == action);
        &told.expect("there").whose
    };
    assert_eq!(whose("member.unlock_ended"), &AuditedFor::Itself);
    assert_eq!(whose("member.admitted"), &AuditedFor::Itself);
    assert_eq!(whose("member.lock"), &AuditedFor::Own);
}

/// AC3 and AC4: the server of a private destination is told, to every member; that of the audit sink is not, though its
/// entries have it.
#[test]
fn a_private_destination_is_told_and_the_sink_is_not() {
    let log = Log::new("audit-view-server");
    let destination = |host: &str| {
        Some(AuditDestination {
            host: InstanceName::new(host).expect("a name"),
            port: 8443,
            range: Some(("10.0.0.0".parse().expect("an address"), 24)),
        })
    };
    let host = "push.home.arpa";
    let told = Some(AuditedServer {
        host: host.to_owned(),
        port: 8443,
        range: Some("10.0.0.0/24".to_owned()),
    });
    let of_sink = ["instance.set_audit_sink", "instance.remove_audit_sink"];
    for action in &private_destinations::ACTIONS {
        // What another adult did.
        log.home.core.writer.plant(AuditEntry {
            destination: destination(host),
            ..entry(action.as_str(), Some(noe()))
        });
    }
    for action in of_sink {
        log.home.core.writer.plant(AuditEntry {
            destination: destination(SINK),
            ..entry(action, Some(noe()))
        });
    }
    let view = log.read(None).expect("read");
    for action in &private_destinations::ACTIONS {
        let one = view.entries.iter().find(|one| one.name == action.as_str());
        let one = one.expect("there");
        assert_eq!(
            (&one.server, &one.whose),
            (&told, &AuditedFor::Administrator)
        );
    }
    for action in of_sink {
        let one = view.entries.iter().find(|one| one.name == action);
        let one = one.expect("there");
        assert_eq!(
            (&one.server, &one.whose),
            (&None, &AuditedFor::Administrator)
        );
    }
    let json = vilicus_proto::client::to_json(&view);
    assert_eq!(leaked(json.as_str(), SINK.as_bytes()), None);
}

/// Each action that the code of the Core names has its words on the page of the audit log, or a member would be shown its
/// name as that of an action of somebody else.
#[test]
fn every_action_of_the_core_has_its_words() {
    let own = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let source = |path: &std::path::Path| std::fs::read_to_string(path).expect("read");
    let page = source(&own.join("../../web/src/audit-log.ts"));
    let mut left = vec![own.join("src")];
    let mut named = std::collections::BTreeSet::new();
    while let Some(directory) = left.pop() {
        for one in std::fs::read_dir(directory).expect("listed") {
            let path = one.expect("one").path();
            if path
                .components()
                .any(|part| part.as_os_str().to_string_lossy().starts_with("tests"))
            {
                continue;
            }
            if path.is_dir() {
                left.push(path);
                continue;
            }
            let text = source(&path);
            let code = text
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"));
            // A constant, how somebody came in, and what root asks for.
            for line in code {
                let quoted = line.split('"').nth(1).unwrap_or_default();
                let is_action = line.contains("ActionName::from_static(\"")
                    || (path.ends_with("audit/entry.rs") && line.contains("=> \""))
                    || (path.ends_with("sockets/admin.rs") && line.contains(", Tier::"));
                if is_action && ActionName::parse(quoted).is_ok() {
                    named.insert(quoted.to_owned());
                }
            }
        }
    }
    for known in ["instance.create", "member.unlock", "bootstrap.token"] {
        assert!(named.contains(known), "{known} is not found any more");
    }
    // What is of everybody is an action that there is.
    let of_everybody = OF_THE_INSTANCE.iter().chain(&OF_THE_HOUSEHOLD);
    for known in of_everybody.chain(&DONE_TO_EVERYBODY) {
        assert!(named.contains(*known), "{known}");
    }
    let without: Vec<_> = named
        .iter()
        .filter(|name| !page.contains(&format!("\"{name}\": \"audit.did.{name}\"")))
        .collect();
    assert_eq!(without, Vec::<&String>::new());
}

/// AC4: the hash is the one the log ends with now, on each page, and it moves as the log does.
#[test]
fn the_head_hash_is_that_of_the_end_of_the_log() {
    let log = Log::new("audit-view-head");
    for number in 0..=usize::from(PAGE) {
        log.plant(&name(number), Some(ella()));
    }
    let head = || ByteString(log.home.core.writer.end().position.hash.0.to_vec());
    let first = log.read(None).expect("read");
    assert_eq!(first.head_hash, head());
    log.plant("test.another", Some(ella()));
    let next = log.read(first.before).expect("read");
    assert_eq!(next.head_hash, head());
    assert_ne!(next.head_hash, first.head_hash);
}

/// AC4, and AC5 of story 11.6: a member is told whether a sink takes the log and since when it takes none, and not where
/// it is.
#[test]
fn a_member_is_told_how_the_sink_does_and_not_where_it_is() {
    let log = Log::new("audit-view-sink");
    let row = |taken, failing_since| AuditSinkRow {
        host: SINK.to_owned(),
        port: 8443,
        path: "/seeded-path".to_owned(),
        set_at: noon(),
        taken,
        failing_since,
        is_told: false,
    };
    let later = UtcMillis::from_millis(noon().as_millis() + 60_000).expect("a time");
    let taken = Some((ella(), noon()));
    let since = Some(Moment {
        wall: later,
        uptime: 1,
    });
    for (sink, expected) in [
        (None, SinkTaking::Absent),
        (Some(row(None, None)), SinkTaking::NotYet),
        (Some(row(taken, None)), SinkTaking::Takes(noon())),
        (Some(row(taken, since)), SinkTaking::TakesNothing(later)),
        (Some(row(None, since)), SinkTaking::TakesNothing(later)),
    ] {
        log.has_sink(sink);
        let view = log.read(None).expect("read");
        assert_eq!(view.sink, expected);
        let json = vilicus_proto::client::to_json(&view);
        for place in [SINK, "seeded-path", "8443"] {
            assert_eq!(leaked(json.as_str(), place.as_bytes()), None, "{place}");
        }
    }
}
