//! Story 11.1: what the Core tells `vilicus status`, and that it does when little else works.

use std::sync::atomic::Ordering;

use vilicus_proto::health::{
    AdditionHealth, AdditionStage, ChainCheck, ChainResult, CoreDbState, CounterFinding,
    CounterFound, EgressHealth, EntryState, GatewayHealth, InstanceHealth, KeptHealth,
    MemberHealth, PartitionKind, SinkHealth, Unreached, WrappersState,
};
use vilicus_storage::{
    AdministratorRow, AlertRecipient, AuditCheckRow, AuditDifferenceRow, AuditLossRow,
    AuditSinkRow, AuditWatchRow, CoreStore, CoreTables, KillSwitchRow, create_core,
};
use vilicus_types::{AvailabilityState, ModuleName, Partition, TimeZoneName};

use super::*;
use crate::audit::watch::FIRST_CHECK;
use crate::core_db::tests::seal;
use crate::gateway::SILENT_AFTER;
use crate::record::tests::{KEY, scratch_dir};
use crate::sockets::admin::health::{Parts, kept, not_serving, without_secrets};

impl Core {
    fn health(&self, is_at_terminal: bool) -> InstanceHealth {
        match self.answer(AdminRequest::Health { is_at_terminal }) {
            Ok(AdminReply::Health(health)) => *health,
            other => panic!("{other:?}"),
        }
    }

    /// Its trail has no spool from now on, beside a `core.db` that is open.
    fn without_a_spool(&mut self) {
        let (trail, _) = trail_to(
            self.runtime.handle(),
            &self.writer,
            Arc::default(),
            SPOOLING,
        );
        let bootstrap = self.service.names.bootstrap.over(trail.clone());
        self.service.names = crate::bootstrap::name::tests::over(bootstrap, &trail);
        self.service.trail = trail;
    }
}

fn token_of(health: &InstanceHealth) -> &TokenStatus {
    match &health.setup {
        Some(SetupStatus::Pending(setup)) => &setup.token,
        other => panic!("{other:?}"),
    }
}

/// AC5, AC6: the code is for a terminal of root alone, nothing of it is changed, and each call has its entry, which
/// says which of the two it was.
#[test]
fn the_setup_code_is_told_at_a_terminal_alone() {
    let mut core = Core::new("health-code");
    // However slow the host is.
    core.service.started = std::time::Instant::now() + HOUR;
    let first = core.token();
    let health = core.health(true);
    assert_eq!(health.core_db, CoreDbState::Answers);
    assert_eq!(health.wrappers, Some(WrappersState::NoneYet));
    assert_eq!(health.gateway, GatewayHealth::Silent, "it never spoke");
    assert!(health.is_starting);
    assert_eq!(health.entry, EntryState::InLog);
    assert!(health.kept.is_some());
    let TokenStatus::Waiting {
        token,
        seconds_left,
    } = token_of(&health)
    else {
        panic!("{health:?}")
    };
    assert_eq!(token.to_text(), first.to_text());
    let seconds_left = *seconds_left;
    let elsewhere = core.health(false);
    assert_eq!(token_of(&elsewhere), &TokenStatus::Unshown { seconds_left });
    assert_eq!(core.token(), first, "to ask changes nothing");
    let entries = core.writer.entries();
    let of_health: Vec<_> = [true, false]
        .map(|is_at_terminal| AdminRequest::Health { is_at_terminal })
        .iter()
        .map(|request| {
            let is_its = |entry: &&AuditEntry| entry.parameters == hash_of(entry.id, request);
            entries.iter().filter(is_its).count()
        })
        .collect();
    assert_eq!(of_health, [1, 1], "{entries:?}");
}

/// The status sends root to the journal for what is wrong with `wrappers.db`: it is there, once until it changes.
#[test]
fn why_wrappers_are_refused_is_in_the_journal_once() {
    let mut core = Core::new("health-wrappers");
    let started = std::time::Instant::now().checked_sub(SILENT_AFTER);
    core.service.started = started.expect("the host runs for longer");
    let file = core.service.names.bootstrap.data().join("wrappers.db");
    // The log is that of every test, and the reason has the path.
    let path = file.display().to_string();
    let is_of_this =
        |line: &&String| line.contains("status: wrappers.db: ") && line.contains(&path);
    let lines = || {
        let all = crate::log::captured::lines();
        all.iter().filter(is_of_this).count()
    };
    let refused = Some(WrappersState::Refused);
    for times in 1..=2 {
        std::fs::write(&file, [0x5a; 4096]).expect("written");
        for _ in 0..3 {
            let health = core.health(true);
            assert_eq!(health.wrappers, refused);
            assert!(!health.is_starting);
            assert_eq!(lines(), times);
        }
        std::fs::remove_file(&file).expect("removed");
        assert_ne!(core.health(true).wrappers, refused);
    }
}

/// The other commands are refused then, and this one is not: with a spool it says that its entry waits, and without one
/// that it has none, and then neither the code nor a name is in it.
#[test]
fn it_is_answered_when_the_audit_log_takes_nothing() {
    let mut core = Core::new("health-away");
    core.wait_no_longer_than(SPOOLING);
    core.writer.set(Mode::Leaves);
    let health = core.health(true);
    assert_eq!(health.entry, EntryState::Waits);
    assert!(matches!(token_of(&health), TokenStatus::Waiting { .. }));

    core.without_a_spool();
    for mode in [Mode::Leaves, Mode::Silent, Mode::NeverGreets] {
        core.writer.set(mode);
        let health = core.health(true);
        assert_eq!(health.entry, EntryState::Unrecorded, "{mode:?}");
        assert!(matches!(token_of(&health), TokenStatus::Unshown { .. }));
        assert!(health.kept.is_some());
    }
}

/// Without `core.db` the Core says so, and what it knows beside it.
#[test]
fn it_is_answered_without_core_db() {
    let runtime = runtime();
    let writer = Writer::new();
    let (trail, _) = trail_to(runtime.handle(), &writer, Arc::default(), SPOOLING);
    let bootstrap = crate::bootstrap::tests::nowhere(&trail);
    let names = crate::bootstrap::name::tests::over(bootstrap, &trail);
    let parts = Parts::default();
    let service = AdminService::new(Arc::default(), trail, names).with_parts(parts.clone());
    let ask = || {
        let is_at_terminal = true;
        let answer = runtime.block_on(service.answer(AdminRequest::Health { is_at_terminal }));
        match answer {
            Ok(AdminReply::Health(health)) => *health,
            other => panic!("{other:?}"),
        }
    };
    let health = ask();
    assert_eq!(health.entry, EntryState::InLog);
    assert_eq!(health.core_db, CoreDbState::NotOpen);
    assert_eq!(health.wrappers, None);
    assert_eq!(
        (health.setup, health.kept, health.egress),
        (None, None, None)
    );

    let proxy = Arc::<crate::egress::ProxyHealth>::default();
    proxy.failed.store(2, Ordering::Relaxed);
    parts.proxy.set(Arc::clone(&proxy)).expect("once");
    writer.set(Mode::Leaves);
    let health = ask();
    assert_eq!(health.entry, EntryState::Unrecorded);
    let failed = |failed, is_told| {
        Some(EgressHealth {
            failed,
            is_told,
            is_checked: false,
        })
    };
    assert_eq!(health.egress, failed(2, false));
    proxy.failed.store(3, Ordering::Relaxed);
    assert_eq!(ask().egress, failed(3, true));
}

/// A `core.db` that does not get to it holds the answer up no longer than its bound. The entry may be missing then as well: the
/// spool is written by the same thread.
#[test]
fn a_core_db_that_is_busy_is_not_waited_for() {
    let mut core = Core::new("health-busy");
    core.wait_no_longer_than(Bounds::CORE);
    let held = core.db().hold();
    // It would not end if it waited for `core.db`.
    let begun = std::time::Instant::now();
    let health = core.health(true);
    // Before the queue of `core.db` gives up by itself, which the CLI would not wait for.
    let budget = vilicus_types::HANDLER_TIME_BUDGET;
    assert!(begun.elapsed() < budget, "{:?}", begun.elapsed());
    drop(held);
    assert_eq!(health.core_db, CoreDbState::Late);
    assert_eq!((health.setup, health.kept), (None, None));
}

/// AC3, AC4, AC7: what `core.db` has that waits for somebody is told, and is not once it is over.
#[test]
fn what_waits_in_core_db_is_told() {
    let zone = TimeZoneName::parse("UTC").expect("a name");
    let created = create_core(
        &scratch_dir("health-kept"),
        &KEY,
        seal(),
        &zone,
        None,
        noon(),
    );
    let mut store = created.expect("created");
    let mut told = |work: &dyn Fn(&CoreTables<'_>) -> vilicus_storage::Result<()>| {
        store
            .transaction(|tables| {
                work(tables)?;
                kept(tables, after(noon(), 0), Duration::ZERO, &|_| false)
            })
            .expect("read")
    };
    let nothing = KeptHealth {
        kill_switch_since: None,
        suspension: None,
        is_log_cut: false,
        is_log_replaced: false,
        check: None,
        is_first_check_late: false,
        counter_findings: Vec::new(),
        not_as_sent: None,
        audit_sink: None,
        unreached: Vec::new(),
        members: Vec::new(),
        additions: Vec::new(),
    };
    // Before the setup came to the destination, its absence is no failure.
    assert_eq!(told(&|_| Ok(())), nothing);

    let loss = |is_replaced| AuditLossRow {
        mark: 1,
        is_replaced,
        entries_before: Some(9),
        entries_now: 4,
        times: 1,
        first_seen_at: noon(),
        last_seen_at: noon(),
        told: crate::push::tests::at_once(noon()),
        told_times: 0,
    };
    let losses = |told: KeptHealth| (told.is_log_cut, told.is_log_replaced);
    assert_eq!(
        losses(told(&|on| on.set_audit_loss(&loss(false)))),
        (true, false)
    );
    assert_eq!(
        losses(told(&|on| on.set_audit_loss(&loss(true)))),
        (true, true)
    );
    let over = |on: &CoreTables<'_>| {
        on.remove_audit_loss(false)?;
        on.remove_audit_loss(true)
    };
    assert_eq!(told(&over), nothing);

    let ends = after(noon(), HOUR_MILLIS);
    let watch = AuditWatchRow {
        waiting_since: crate::push::tests::at_once(noon()),
        failing_since: None,
        is_unchecked_told: true,
        is_broken_told: true,
        is_cut_since: true,
        is_replaced_since: false,
    };
    let checked = told(&|on| {
        on.set_audit_watch(&watch)?;
        on.set_audit_check(&AuditCheckRow {
            checked_at: noon(),
            result: AuditCheckResult::Broken {
                sequence: 7,
                flaw: AuditFlaw::Hash,
            },
        })
    });
    let expected = ChainCheck {
        at: noon(),
        result: ChainResult::Broken {
            sequence: 7,
            flaw: AuditFlaw::Hash,
        },
        is_cut_since: true,
        is_replaced_since: false,
    };
    assert_eq!(checked.check, Some(expected));

    // What an unlock found is told for a while, and not for ever.
    let word = CounterFinding::CoreDbBehind.word();
    let long_ago = after(noon(), -14 * 24 * HOUR_MILLIS);
    let mut found = |at| told(&|on| on.set_counter_finding(word, at)).counter_findings;
    let recent = CounterFound {
        finding: CounterFinding::CoreDbBehind,
        at: after(long_ago, 1),
    };
    assert_eq!(found(recent.at), [recent]);
    assert_eq!(found(long_ago), []);

    // Of the sink no address and no path, which the type has no place for.
    let sink = |taken, failing_since: Option<UtcMillis>| AuditSinkRow {
        host: "sink.example.org".to_owned(),
        port: 443,
        path: "/a".to_owned(),
        set_at: noon(),
        taken,
        failing_since: failing_since.map(crate::push::tests::at_once),
        is_told: failing_since.is_some(),
    };
    let sent = told(&|on| {
        on.set_audit_difference(&AuditDifferenceRow {
            found_at: noon(),
            log: ella(),
            sequence: 4,
        })?;
        on.set_audit_sink(&sink(Some((ella(), noon())), None))
    });
    let difference = SinkDifference {
        log: ella(),
        sequence: 4,
        found_at: noon(),
    };
    assert_eq!(sent.not_as_sent, Some(difference));
    assert_eq!(sent.check, checked.check, "it is beside the check");
    let taking = SinkHealth {
        set_at: noon(),
        taken_at: Some(noon()),
        failing_since: None,
        is_told: false,
    };
    assert_eq!(sent.audit_sink, Some(taking));
    let away = SinkHealth {
        taken_at: None,
        failing_since: Some(ends),
        is_told: true,
        ..taking
    };
    let sent = told(&|on| on.set_audit_sink(&sink(None, Some(ends))));
    assert_eq!(sent.audit_sink, Some(away));

    let stopped = told(&|on| {
        on.set_kill_switch(&KillSwitchRow {
            id: ella(),
            triggered_at: ends,
        })
    });
    assert_eq!(stopped.kill_switch_since, Some(ends));
    let resumed = told(&|on| on.lift_kill_switch());
    assert_eq!(resumed.kill_switch_since, None);

    // The administrator had a destination, and has none that works.
    let unreached = told(&|on| {
        assert!(on.insert_administrator(&AdministratorRow {
            member: ella(),
            made_at: noon(),
            recovery_code: None,
            destination_at: Some(noon()),
            backup_key: None,
            recovered_at: None,
            replacing_at: None,
            check_passed_over_at: None,
            destination_again_at: None,
            sign_in_due_at: None,
            sign_in_passed_over_at: None,
            unchecked_member: None,
        })?);
        on.set_destination_confirmed(noon())
    });
    let admin = |since| Unreached {
        is_instance_admin: true,
        name: None,
        since,
    };
    assert_eq!(unreached.unreached, [admin(None)]);
    let failing = told(&|on| {
        on.set_push_destination(&vilicus_storage::PushDestinationRow {
            failing_since: Some(crate::push::tests::at_once(ends)),
            ..crate::push::tests::destination(AlertRecipient::InstanceAdmin, false)
        })
    });
    assert_eq!(failing.unreached, [admin(Some(ends))]);
    let works = crate::push::tests::destination(AlertRecipient::InstanceAdmin, false);
    assert!(
        told(&|on| on.set_push_destination(&works))
            .unreached
            .is_empty()
    );
}

/// A `core.db` of `label` alone.
fn store(label: &str) -> CoreStore {
    let zone = TimeZoneName::parse("UTC").expect("a name");
    let created = create_core(&scratch_dir(label), &KEY, seal(), &zone, None, noon());
    created.expect("created")
}

/// D195: a chain that nobody checked is told once the Core had the time to, whether it began to look or not.
#[test]
fn a_chain_that_was_never_checked_is_told_after_a_while() {
    let mut store = store("health-first-check");
    let mut is_late = |work: &dyn Fn(&CoreTables<'_>) -> vilicus_storage::Result<()>, running| {
        store
            .transaction(|tables| {
                work(tables)?;
                kept(tables, noon(), running, &|_| false)
            })
            .expect("read")
            .is_first_check_late
    };
    let nothing = |_: &CoreTables<'_>| Ok(());
    assert!(!is_late(&nothing, FIRST_CHECK - Duration::from_secs(1)));
    assert!(is_late(&nothing, FIRST_CHECK), "it never looked");
    let waits = |hours: i64| {
        move |on: &CoreTables<'_>| {
            on.set_audit_watch(&AuditWatchRow {
                waiting_since: crate::push::tests::at_once(after(noon(), hours * HOUR_MILLIS)),
                failing_since: None,
                is_unchecked_told: false,
                is_broken_told: false,
                is_cut_since: false,
                is_replaced_since: false,
            })
        }
    };
    assert!(!is_late(&waits(0), 9 * FIRST_CHECK), "it just looked");
    assert!(is_late(&waits(-1), Duration::ZERO));
    let checked = |on: &CoreTables<'_>| {
        on.set_audit_check(&AuditCheckRow {
            checked_at: noon(),
            result: AuditCheckResult::Broken {
                sequence: 7,
                flaw: AuditFlaw::Hash,
            },
        })
    };
    assert!(!is_late(&checked, 9 * FIRST_CHECK));
}

/// AC4: a member whom no alert reaches is told once that lasts for too long, and not the hour they joined.
#[test]
fn a_member_without_a_destination_is_told_after_a_day() {
    let mut store = store("health-unreached");
    let joined = crate::push::tests::passkey(ella());
    let since = joined.registered_at.wall;
    let kept_one = store.transaction(|tables| tables.insert_passkey(&joined));
    assert!(kept_one.expect("kept"));
    let mut unreached = |hours: i64| {
        let now = after(since, hours * HOUR_MILLIS);
        let read = store.transaction(|tables| kept(tables, now, Duration::ZERO, &|_| false));
        read.expect("read").unreached
    };
    assert_eq!(unreached(23), []);
    let ella = Unreached {
        is_instance_admin: false,
        name: None,
        since: None,
    };
    assert_eq!(unreached(24), [ella]);
}

/// Without an entry, or when no terminal reads it, no name of a member leaves the Core.
#[test]
fn no_name_is_left_in_what_a_script_gets() {
    let core = Core::new("health-names");
    let mut health = core.health(true);
    let kept = health.kept.as_mut().expect("read");
    let name = || Some("Ella".to_owned());
    kept.members.push(MemberHealth {
        name: name(),
        is_unlocked: true,
        is_suspended: false,
        has_unchecked_browser: false,
    });
    kept.unreached.push(Unreached {
        is_instance_admin: false,
        name: name(),
        since: Some(noon()),
    });
    kept.additions.push(AdditionHealth {
        name: name(),
        stage: AdditionStage::Due,
        ends_at: None,
        is_checked: true,
    });
    let bare = without_secrets(health);
    assert!(!format!("{bare:?}").contains("Ella"));
    let kept = bare.kept.expect("still there");
    let left = (
        kept.members.len(),
        kept.unreached.len(),
        kept.additions.len(),
    );
    assert_eq!(left, (1, 1, 1));
}

/// AC3: a file that is locked or in use is not told, and each other one is, without the member it is of.
#[test]
fn the_files_that_cannot_be_used_are_told() {
    let module = ModuleName::parse("tasks").expect("a name");
    let all = AvailabilityState::ALL.iter().copied();
    let of_a_member = Partition::Member(ella());
    let files = all
        .clone()
        .map(|state| (module.clone(), of_a_member, state));
    let told = not_serving(files.collect());
    let expected: Vec<_> = all
        .filter(|state| !matches!(state, AvailabilityState::Ready | AvailabilityState::Locked))
        .collect();
    let states: Vec<_> = told.iter().map(|file| file.state).collect();
    assert_eq!(states, expected);
    assert!(
        told.iter()
            .all(|file| file.partition == PartitionKind::Member)
    );
}
