//! Story 10.9: the kill switch is triggered by a member, by the instance admin and by root, and an adult resumes.

use std::time::Instant;

use tokio::time::timeout;
use vilicus_proto::admin::{AdminReply, AdminRequest};
use vilicus_proto::client::{KillSwitchInForce, KillSwitchScope, KillSwitchToLift};
use vilicus_proto::health::InstanceHealth;
use vilicus_storage::KillSwitchRow;

use super::finishing::alone;
use super::*;
use crate::alert::Alert;
use crate::audit::Audited;
use crate::bootstrap::name::NameSetup;
use crate::passkeys::access::kill_switch::{Triggered, TriggeredBy};
use crate::sockets::admin::{AdminRefused, AdminService};
use crate::tokens::tests::{grant, id};
use crate::tokens::{NotIssued, Process};

const TRIGGER: &str = "kill_switch.trigger";
const RESUME: &str = "kill_switch.resume";

/// What FR-30 allows from the trigger to the end of the last token.
const ALLOWED: Duration = Duration::from_secs(5);

/// As many as a household has at once, and more.
const TOKENS: usize = 500;

/// What a member was asked to confirm, in a session of theirs.
struct Asked<'a> {
    session: SessionSecret,
    soft: &'a SoftPasskey,
    prompt: StepUpPrompt,
}

impl Core {
    fn triggers(&self, by: TriggeredBy) -> Triggered {
        self.wait(self.access.trigger_kill_switch(by))
    }

    fn admin(&self, label: &str) -> AdminService {
        let names = NameSetup::new(self.bootstrap(label), self.access.clone(), Arc::default());
        AdminService::new(Arc::clone(&self.core_db), self.trail.clone(), names)
    }

    /// What `vilicus status` is told at a terminal, over `core_db`.
    fn status_told(&self, access: &Access, core_db: Arc<Opening>) -> InstanceHealth {
        let bootstrap = self.bootstrap("switch-status");
        let names = NameSetup::new(bootstrap, access.clone(), Arc::default());
        let admin = AdminService::new(core_db, self.trail.clone(), names);
        let is_at_terminal = true;
        match self.wait(admin.answer(AdminRequest::Health { is_at_terminal })) {
            Ok(AdminReply::Health(health)) => *health,
            other => panic!("{other:?}"),
        }
    }

    fn switch_shown(&self, to: &SoftPasskey) -> Option<KillSwitchInForce> {
        let by = self.admitted(&self.login(to)).expect("let in");
        let status = self.wait(self.access.kill_switch(&by));
        status.expect("told").in_force
    }

    fn asks_to_resume<'a>(&self, soft: &'a SoftPasskey, switch: Id) -> Result<Asked<'a>, ApiError> {
        let session = self.login(soft);
        let by = self.admitted(&session)?;
        let asked = self
            .access
            .begin_to_resume(&by, KillSwitchToLift { switch });
        let prompt = self.wait(asked)?;
        Ok(Asked {
            session,
            soft,
            prompt,
        })
    }

    fn resumes(&self, asked: &Asked<'_>) -> Result<(), ApiError> {
        self.step_up(&asked.session, &confirm(&asked.prompt, asked.soft))
    }

    fn switch_kept(&self) -> Option<KillSwitchRow> {
        let core_db = self.core_db.get().expect("open");
        let read = core_db.passkeys(|tables| tables.kill_switch());
        self.wait(read).expect("read")
    }

    /// The alerts of a trigger or of a resume, the last one first.
    fn switch_told(&self) -> Vec<AdultsAlert> {
        let queued = self.core_db.get().expect("open").alerts();
        let alerts = self.wait(queued).expect("read").into_iter();
        let of_it = alerts.filter_map(|one| match one.alert {
            Alert::EveryAdult(
                alert @ (AdultsAlert::KillSwitchTriggered { .. }
                | AdultsAlert::KillSwitchLifted { .. }),
            ) => Some(alert),
            _ => None,
        });
        of_it.collect()
    }

    fn entries_of_switch(&self, action: &str) -> Vec<AuditEntry> {
        let mut entries = self.writer.entries();
        entries.retain(|entry| entry.action.as_str() == action);
        entries
    }

    /// Whether a task that begins now gets a token.
    fn gives_tokens(&self) -> Result<(), NotIssued> {
        let plugin = Arc::new(crate::instances::Instance::plugin("asks", id(91)).expect("one"));
        let peer = crate::sockets::Peer::Unit(plugin.unit().clone());
        let connection = Arc::new(crate::sockets::Connection::new(peer));
        let (held, _to_give) = self
            .access
            .tokens()
            .hold(&plugin, &connection, &Process::default());
        held.issue(grant(ella())).map(drop)
    }
}

fn by_member(member: Id) -> TriggeredBy {
    TriggeredBy::Member(member)
}

/// AC1, AC3, AC5: a member stops everything, every adult is told once, and one of them resumes.
#[test]
fn a_member_stops_everything_and_an_adult_resumes() {
    let core = Core::new("switch-whole");
    let (of_ella, of_noe) = (core.register(ella(), 1), core.register(noe(), 2));
    assert_eq!(core.switch_shown(&of_ella), None);
    let (tokens, _acting) = (
        core.access.tokens(),
        acting_for(core.access.tokens(), noe()),
    );
    assert_eq!(tokens.revoke_all_of(noe()), 1);
    let _acting = acting_for(tokens, noe());

    assert_eq!(core.triggers(by_member(ella())), Triggered::Recorded);
    assert_eq!(tokens.revoke_all_of(noe()), 0, "it was revoked");
    assert_eq!(core.gives_tokens(), Err(NotIssued::KillSwitch));
    let shown = core.switch_shown(&of_noe).expect("it holds");
    let at = core.clocks.read().wall;
    assert_eq!(
        shown,
        KillSwitchInForce {
            switch: tokens.stopped().expect("it holds"),
            since: Some(at),
            is_kept: true,
            may_lift: true,
        }
    );
    let told = AdultsAlert::KillSwitchTriggered {
        member: Some(ella()),
        from_host: false,
        at,
    };
    assert_eq!(core.switch_told(), [told]);
    let entries = core.entries_of_switch(TRIGGER);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].outcome, AuditOutcome::Done);
    assert_eq!(
        (entries[0].principal, entries[0].member),
        (Principal::Member, Some(ella()))
    );

    let asked = core.asks_to_resume(&of_noe, shown.switch).expect("asked");
    assert_eq!(core.gives_tokens(), Err(NotIssued::KillSwitch));
    core.resumes(&asked).expect("done");
    assert_eq!(core.gives_tokens(), Ok(()));
    assert_eq!(
        (core.switch_shown(&of_ella), core.switch_kept()),
        (None, None)
    );
    let lifted = AdultsAlert::KillSwitchLifted { by: noe(), at };
    assert!(core.switch_told().contains(&lifted));
    let entries = core.entries_of_switch(RESUME);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].member, Some(noe()));
    assert_eq!(entries[0].outcome, AuditOutcome::Done);
    // What was confirmed is done, and nothing is left to lift.
    let again = core.asks_to_resume(&of_noe, shown.switch);
    assert_eq!(again.map(drop), Err(ApiError::KillSwitchChanged));
}

/// AC3: from the web and, on its own, from the host, no token is good once the command is answered, which takes less than
/// the 5 seconds of FR-30 with more tokens than a household has.
#[test]
fn every_token_ends_within_the_time_of_fr_30() {
    for path in ["web", "host"] {
        let core = Core::new(&format!("switch-time-{path}"));
        let _ella = core.register(ella(), 1);
        core.wait(core.access.look()).expect("read");
        let tokens = core.access.tokens();
        let held: Vec<_> = (0..TOKENS).map(|_| acting_for(tokens, noe())).collect();
        let admin = core.admin(&format!("switch-time-{path}"));
        let begun = Instant::now();
        match path {
            "web" => {
                assert_eq!(core.triggers(by_member(ella())), Triggered::Recorded);
            }
            _ => {
                let answered = core.wait(admin.answer(AdminRequest::KillSwitch));
                assert_eq!(answered, Ok(AdminReply::KillSwitchTriggered));
            }
        }
        let took = begun.elapsed();
        assert_eq!(tokens.revoke_all_of(noe()), 0);
        assert!(took < ALLOWED, "{path}: {took:?}");
        println!("{path}: {TOKENS} tokens ended and the answer came in {took:?}");
        drop(held);
    }
}

/// AC1 and AC3: root at the host, with no member named, and no question about `core.db` first.
#[test]
fn root_stops_everything_at_the_host() {
    let core = Core::new("switch-host");
    let of_ella = core.register(ella(), 1);
    core.wait(core.access.look()).expect("read");
    let admin = core.admin("switch-host");
    let answered = core.wait(admin.answer(AdminRequest::KillSwitch));
    assert_eq!(answered, Ok(AdminReply::KillSwitchTriggered));
    assert_eq!(core.gives_tokens(), Err(NotIssued::KillSwitch));
    assert!(core.switch_shown(&of_ella).expect("it holds").is_kept);
    let entries = core.entries_of_switch(TRIGGER);
    assert_eq!(entries.len(), 1);
    assert_eq!(
        (entries[0].principal, entries[0].member),
        (Principal::Cli, None)
    );
    let told = core.switch_told();
    assert!(
        matches!(
            told[..],
            [AdultsAlert::KillSwitchTriggered {
                member: None,
                from_host: true,
                ..
            }]
        ),
        "{told:?}"
    );
}

/// It holds over a restart, from before anything is issued, and is lifted after one.
#[test]
fn it_holds_over_a_restart() {
    let mut core = Core::new("switch-restart");
    let of_ella = core.register(ella(), 1);
    core.triggers(by_member(ella()));
    let before = core.switch_kept().expect("kept");
    core.again(PATIENT);
    assert_eq!(core.gives_tokens(), Err(NotIssued::NotKnown));
    core.wait(core.access.look()).expect("read");
    assert_eq!(core.gives_tokens(), Err(NotIssued::KillSwitch));
    let shown = core.switch_shown(&of_ella).expect("it holds");
    assert_eq!(shown.switch, before.id);
    let asked = core.asks_to_resume(&of_ella, shown.switch).expect("asked");
    core.resumes(&asked).expect("done");
    core.again(PATIENT);
    core.wait(core.access.look()).expect("read");
    assert_eq!(core.gives_tokens(), Ok(()));
}

/// What is known anew while this Core runs, as after an enrollment, brings back nothing that was lifted.
#[test]
fn what_was_lifted_stays_so_when_the_file_is_read_again() {
    let core = Core::new("switch-read-again");
    let of_ella = core.register(ella(), 1);
    core.triggers(by_member(ella()));
    let switch = core.switch_shown(&of_ella).expect("it holds").switch;
    let asked = core.asks_to_resume(&of_ella, switch).expect("asked");
    core.resumes(&asked).expect("done");
    *core.wait(core.access.0.known.lock()) = None;
    core.wait(core.access.look()).expect("read");
    assert_eq!(core.gives_tokens(), Ok(()));
}

/// AC5: a resume that was confirmed for an earlier time lifts no later one. The adults are told of the first alone, and
/// the log has each.
#[test]
fn a_resume_is_of_the_time_that_was_shown() {
    let core = Core::new("switch-again");
    let (of_ella, of_noe) = (core.register(ella(), 1), core.register(noe(), 2));
    core.triggers(by_member(ella()));
    let first = core.switch_shown(&of_ella).expect("it holds").switch;
    let asked = core.asks_to_resume(&of_ella, first).expect("asked");
    assert_eq!(core.triggers(by_member(noe())), Triggered::Recorded);
    assert_eq!(core.resumes(&asked), Err(ApiError::StepUpFailed));
    assert_eq!(core.gives_tokens(), Err(NotIssued::KillSwitch));
    let old = core.asks_to_resume(&of_ella, first).map(drop);
    assert_eq!(old, Err(ApiError::KillSwitchChanged));
    assert_eq!(core.switch_told().len(), 1);
    assert_eq!(core.entries_of_switch(TRIGGER).len(), 2);
    let failed = AuditOutcome::Failed(ApiError::StepUpFailed.code());
    assert_eq!(core.entries_of_switch(RESUME)[0].outcome, failed);

    let second = core.switch_shown(&of_noe).expect("it holds").switch;
    assert_ne!(first, second);
    let asked = core.asks_to_resume(&of_noe, second).expect("asked");
    core.resumes(&asked).expect("done");
    assert_eq!(core.gives_tokens(), Ok(()));
}

/// AC5: somebody whose account is being recovered does not resume, whether that began before they were asked or after.
#[test]
fn who_is_being_recovered_does_not_resume() {
    let core = Core::new("switch-recovered");
    let (of_ella, of_noe) = (core.register(ella(), 1), core.register(noe(), 2));
    core.triggers(by_member(noe()));
    let switch = core.switch_shown(&of_noe).expect("it holds").switch;
    let early = core.asks_to_resume(&of_noe, switch).expect("asked");
    let recovery = core.core_db.get().expect("open").start_recovery(noe());
    core.wait(recovery).expect("started");
    assert_eq!(core.resumes(&early), Err(ApiError::StepUpFailed));
    assert!(!core.switch_shown(&of_noe).expect("it holds").may_lift);
    let refused = core.asks_to_resume(&of_noe, switch).map(drop);
    assert_eq!(refused, Err(ApiError::KillSwitchNotTheirs));
    assert_eq!(core.gives_tokens(), Err(NotIssued::KillSwitch));
    // They stop it all the same.
    assert_eq!(core.triggers(by_member(noe())), Triggered::Recorded);
    let switch = core.switch_shown(&of_ella).expect("it holds").switch;
    let asked = core.asks_to_resume(&of_ella, switch).expect("asked");
    core.resumes(&asked).expect("done");
}

/// The audit writer is gone and the spool full but for its reserve: everything stops, and is kept. A resume waits for the
/// log.
#[test]
fn everything_stops_while_the_audit_log_takes_nothing() {
    let mut core = Core::new("switch-no-log");
    let of_ella = core.register(ella(), 1);
    core.again(SPOOLING);
    core.login(&of_ella);
    core.fill_the_spool(&of_ella);
    assert_ne!(core.triggers(by_member(ella())), Triggered::NotKept);
    assert_eq!(core.gives_tokens(), Err(NotIssued::KillSwitch));
    assert!(core.switch_kept().is_some());
}

/// Its entry is of the emergency set, whoever triggers it: it has the room that the spool keeps for that.
#[test]
fn what_was_triggered_has_an_entry_of_the_emergency_set() {
    let action = ActionName::from_static(TRIGGER);
    let audited = Audited::new(action, Tier::HumanOnly, &KillSwitchScope::Everything);
    let audited = audited.expect("small");
    for by in [by_member(ella()), TriggeredBy::Host] {
        let standing = by.event(&audited, AuditOutcome::Done).standing();
        assert_eq!(standing, Standing::Emergency, "{by:?}");
    }
}

/// A session asks for no passkey to trigger it: it always stops everything, and fills neither the audit log nor the
/// spool of one that is away. Root has an entry each time.
#[test]
fn who_triggers_it_too_often_has_no_entry_each_time() {
    let core = Core::new("switch-often");
    core.register(ella(), 1);
    let at_once = usize::try_from(ENTRIES_AT_ONCE).expect("few");
    for time in 0..at_once + 3 {
        let before = core.access.tokens().stopped();
        let told = core.triggers(by_member(ella()));
        let has_entry = time < at_once;
        assert_eq!(told == Triggered::Recorded, has_entry, "{time}");
        assert_ne!(told, Triggered::NotKept);
        let held = core.access.tokens().stopped();
        assert!(held.is_some() && held != before);
        assert_eq!(core.switch_kept().map(|row| row.id), held);
    }
    assert_eq!(core.triggers(TriggeredBy::Host), Triggered::Recorded);
    assert_eq!(core.entries_of_switch(TRIGGER).len(), at_once + 1);
}

/// What memory knows is shown while `core.db` says nothing, and then nobody lifts it.
#[test]
fn it_is_shown_while_core_db_does_not_answer() {
    let core = Core::new("switch-shown-without-file");
    let of_ella = core.register(ella(), 1);
    let session = core.login(&of_ella);
    assert_eq!(core.triggers(by_member(ella())), Triggered::Recorded);
    let by = core.admitted(&session).expect("let in");
    let release = core.hold_the_writer();
    let shown = core.wait(core.access.kill_switch(&by)).expect("told");
    let switch = core.access.tokens().stopped().expect("it holds");
    let of_memory = KillSwitchInForce {
        switch,
        since: None,
        is_kept: false,
        may_lift: false,
    };
    assert_eq!(shown.in_force, Some(of_memory));
    drop(release);
    let shown = core.wait(core.access.kill_switch(&by)).expect("told");
    assert!(
        shown
            .in_force
            .is_some_and(|shown| shown.is_kept && shown.may_lift)
    );
}

/// D218: root is told whether it holds and since when: also before this Core read it, while `core.db` says nothing, and
/// when it is not stored. Once it is lifted there is nothing to tell.
#[test]
fn the_status_says_that_it_holds() {
    let mut core = Core::new("switch-status");
    let of_ella = core.register(ella(), 1);
    let told = |core: &Core| {
        let health = core.status_told(&core.access, Arc::clone(&core.core_db));
        (
            health.is_stopped,
            health.kept.map(|kept| kept.kill_switch_since),
        )
    };
    assert_eq!(told(&core), (false, Some(None)));
    assert_eq!(core.triggers(by_member(ella())), Triggered::Recorded);
    let since = core.switch_kept().expect("kept").triggered_at;
    assert_eq!(told(&core), (true, Some(Some(since))));
    let release = core.hold_the_writer();
    assert_eq!(told(&core), (true, None));
    drop(release);

    core.again(PATIENT);
    assert_eq!(told(&core).1, Some(Some(since)), "before memory has it");
    core.wait(core.access.look()).expect("read");
    let shown = core.switch_shown(&of_ella).expect("it holds");
    let asked = core.asks_to_resume(&of_ella, shown.switch).expect("asked");
    core.resumes(&asked).expect("done");
    assert_eq!(told(&core), (false, Some(None)));

    core.access.tokens().stop_all(ella());
    assert_eq!(told(&core), (true, Some(None)), "nobody stored it");
    let access = core.without_core_db();
    access.tokens().suspended_are([]);
    access.tokens().stop_all(ella());
    let health = core.status_told(&access, Arc::default());
    assert!(health.is_stopped && health.kept.is_none());
}

/// What memory alone has is never shown as stored, though `core.db` answers.
#[test]
fn one_that_is_not_stored_is_shown_as_that() {
    let core = Core::new("switch-not-stored");
    let of_ella = core.register(ella(), 1);
    core.login(&of_ella);
    core.access.tokens().stop_all(id(20));
    let shown = core.switch_shown(&of_ella).expect("it holds");
    assert_eq!(shown.switch, id(20));
    assert_eq!((shown.since, shown.is_kept), (None, false));
}

/// A read that does not end, for which no queue has a bound, keeps nobody from hearing that it holds.
#[test]
fn it_is_shown_while_a_read_does_not_end() {
    let core = Core::new("switch-read-hangs");
    let of_ella = core.register(ella(), 1);
    let session = core.login(&of_ella);
    let by = core.admitted(&session).expect("let in");
    core.access.tokens().stop_all(id(20));
    let held = core.wait(core.access.0.known.lock());
    let shown = core.wait(async { timeout(LONG, core.access.kill_switch(&by)).await });
    drop(held);
    let shown = shown.expect("it waits for the read").expect("told");
    assert!(
        shown
            .in_force
            .is_some_and(|shown| shown.switch == id(20) && !shown.is_kept)
    );
}

/// Without `core.db` everything stops too, and whoever asked hears that it lasts no longer than this Core.
#[test]
fn everything_stops_without_core_db() {
    let core = Core::new("switch-no-file");
    let access = core.without_core_db();
    access.tokens().suspended_are([]);
    let _acting = acting_for(access.tokens(), noe());
    let names = NameSetup::new(
        core.bootstrap("switch-no-file"),
        access.clone(),
        Arc::default(),
    );
    let admin = AdminService::new(Arc::default(), core.trail.clone(), names);
    let answered = core.wait(admin.answer(AdminRequest::KillSwitch));
    assert_eq!(answered, Err(AdminRefused::KillSwitchNotKept));
    assert_eq!(access.tokens().revoke_all_of(noe()), 0);
    assert!(access.tokens().stopped().is_some());
    let entries = core.entries_of_switch(TRIGGER);
    let failed = AuditOutcome::Failed(ApiError::KillSwitchNotKept.code());
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].outcome, failed);
}

/// A `core.db` that hangs keeps no token good: all of it is over before the file is asked for anything.
#[test]
fn everything_stops_before_the_file_answers() {
    let core = Core::new("switch-hangs");
    let _ella = core.register(ella(), 1);
    core.wait(core.access.look()).expect("read");
    let tokens = core.access.tokens();
    let _acting = acting_for(tokens, noe());
    let release = core.hold_the_writer();
    let access = core.access.clone();
    let triggered = core
        .runtime
        .spawn(async move { access.trigger_kill_switch(by_member(ella())).await });
    let deadline = Instant::now() + LONG;
    while tokens.stopped().is_none() {
        assert!(Instant::now() < deadline, "it waits for the file");
        std::thread::sleep(MOMENT);
    }
    assert_eq!(tokens.revoke_all_of(noe()), 0);
    assert!(!triggered.is_finished());
    drop(release);
    assert_eq!(core.wait(triggered).expect("ran"), Triggered::Recorded);
}

/// A resume and a trigger at the same moment, in whichever order the file takes them: what memory and the file say is the
/// same after, and a trigger is never the one that is lost.
#[test]
fn a_trigger_beside_a_resume_is_never_lost() {
    let core = Core::new("switch-beside");
    let of_ella = core.register(ella(), 1);
    core.triggers(by_member(ella()));
    let lifted = || {
        let queued = core.core_db.get().expect("open").alerts();
        let queued = core.wait(queued).expect("read").into_iter();
        let of_it = queued.filter(|one| {
            let lifted =
                |alert: &AdultsAlert| matches!(alert, AdultsAlert::KillSwitchLifted { .. });
            matches!(&one.alert, Alert::EveryAdult(alert) if lifted(alert))
        });
        of_it.map(|one| one.times).sum::<u32>()
    };
    let mut resumes = 0;
    for round in 0..20 {
        let switch = core.switch_shown(&of_ella).expect("it holds").switch;
        let asked = core.asks_to_resume(&of_ella, switch).expect("asked");
        let by = core.admitted(&asked.session).expect("let in");
        let confirmed = confirm(&asked.prompt, asked.soft);
        let access = core.access.clone();
        let resumed = core
            .runtime
            .spawn(async move { access.step_up(&by, &confirmed, call()).await });
        std::thread::sleep(Duration::from_micros(round * 250));
        let triggered = core.triggers(by_member(ella()));
        assert_ne!(triggered, Triggered::NotKept);
        // Whether it was lifted before is for the order to say, and the adults are told of nothing else.
        resumes += u32::from(core.wait(resumed).expect("ran").is_ok());
        assert_eq!(lifted(), resumes, "{round}");
        let (kept, held) = (core.switch_kept(), core.access.tokens().stopped());
        assert!(held.is_some() && held != Some(switch), "{round}");
        assert_eq!(kept.map(|row| row.id), held, "{round}");
        assert_eq!(core.gives_tokens(), Err(NotIssued::KillSwitch));
    }
}

/// The instance admin stops everything and is named as what they are, and does not resume: they are no adult.
#[test]
fn the_instance_admin_triggers_and_does_not_resume() {
    let _alone = alone();
    let wizard = super::enrolling::Wizard::new("switch-admin");
    let core = wizard.core();
    let admin = wizard.made.row().member;
    assert_eq!(core.triggers(by_member(admin)), Triggered::Recorded);
    let told = core.switch_told();
    assert!(
        matches!(
            told[..],
            [AdultsAlert::KillSwitchTriggered {
                member: None,
                from_host: false,
                ..
            }]
        ),
        "{told:?}"
    );
    let part = wizard.read(move |tables| crate::suspension::Part::of(tables, admin));
    assert!(!part.may_acknowledge);
}
