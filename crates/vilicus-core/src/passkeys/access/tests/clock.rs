//! Story 11.9: an adult is shown that the clock jumped, and acknowledges it with a step-up.

use std::time::Duration;

use vilicus_proto::client::{ClockToAcknowledge, DelaysSuspended};
use vilicus_proto::step_up::StepUpRequest;
use vilicus_storage::{Acknowledger, DeadlineId};
use vilicus_types::{ADULT_VETO_DELAY, DeadlineKind, RECOVERY_CAP, SuspensionCause};

use super::*;
use crate::alert::Alert;
use crate::core_db::CoreDb;
use crate::deadlines::StartDeadline;
use crate::suspension::{AcknowledgeIt, Part, begin, status};

const HOUR: Duration = Duration::from_secs(60 * 60);
const HOUR_MILLIS: i64 = 60 * 60 * 1000;
const ACKNOWLEDGE: &str = "clock.acknowledge_jump";

/// A household of two adults, in which noe asked for a change that ella may veto.
struct Home {
    core: Core,
    of_ella: SoftPasskey,
    of_noe: SoftPasskey,
    delay: DeadlineId,
}

/// What a member was asked to confirm, in a session of theirs.
struct Asked<'a> {
    session: SessionSecret,
    soft: &'a SoftPasskey,
    prompt: StepUpPrompt,
}

impl Home {
    fn new(label: &str) -> Self {
        let core = Core::new(label);
        let (of_ella, of_noe) = (core.register(ella(), 1), core.register(noe(), 2));
        let veto = StartDeadline::AdultVeto {
            change: new_id(),
            by: noe(),
        };
        let db = core.core_db.get().expect("open");
        let delay = core.wait(db.start_deadline(veto)).expect("started");
        Self {
            core,
            of_ella,
            of_noe,
            delay,
        }
    }

    fn db(&self) -> &CoreDb {
        self.core.core_db.get().expect("open")
    }

    fn jump(&self, hours: i64) {
        self.core.clocks.move_wall(hours * HOUR_MILLIS);
    }

    fn shown(&self, to: &SoftPasskey) -> Option<DelaysSuspended> {
        let by = self.core.admitted(&self.core.login(to)).expect("let in");
        let status = self.core.wait(status(&self.core.access, &by));
        let status = status.expect("told");
        assert_eq!(status.now, self.core.clocks.read().wall);
        status.suspended
    }

    fn ask<'a>(
        &self,
        soft: &'a SoftPasskey,
        shown: &DelaysSuspended,
    ) -> Result<Asked<'a>, ApiError> {
        let session = self.core.login(soft);
        let by = self.core.admitted(&session)?;
        let asked = ClockToAcknowledge {
            suspension: shown.suspension,
            last_doubt: shown.last_doubt,
        };
        let prompt = self.core.wait(begin(&self.core.access, &by, asked))?;
        Ok(Asked {
            session,
            soft,
            prompt,
        })
    }

    fn confirm(&self, asked: &Asked<'_>) -> Result<(), ApiError> {
        let confirmed = confirm(&asked.prompt, asked.soft);
        self.core.step_up(&asked.session, &confirmed)
    }

    fn is_suspended(&self) -> bool {
        let state = self.core.wait(self.db().clock_state());
        state.expect("read").suspension.is_some()
    }

    /// Whether the delay is over after `time` more.
    fn is_over_after(&self, time: Duration) -> bool {
        self.core.clocks.pass(time);
        let state = self.core.wait(self.db().clock_state());
        let deadlines = state.expect("read").deadlines;
        let delay = deadlines.iter().find(|one| one.id == self.delay);
        delay.expect("kept").is_over
    }

    fn told_who(&self) -> Vec<Alert> {
        let queued = self.core.wait(self.db().alerts()).expect("read");
        let alerts = queued.into_iter().map(|one| one.alert);
        let of_it = |alert: &Alert| {
            matches!(
                alert,
                Alert::EveryAdult(AdultsAlert::SuspensionAcknowledged { .. })
            )
        };
        alerts.filter(of_it).collect()
    }

    fn entries(&self) -> Vec<AuditEntry> {
        let mut entries = self.core.writer.entries();
        entries.retain(|entry| entry.action.as_str() == ACKNOWLEDGE);
        entries
    }

    fn own_delays(&self) -> Vec<(Option<Id>, Option<bool>)> {
        let entries = self.entries().into_iter();
        entries
            .map(|entry| (entry.member, entry.own_delay))
            .collect()
    }
}

fn by(adult: Id, is_own: bool) -> Alert {
    let by = Acknowledger::Adult(adult);
    AdultsAlert::SuspensionAcknowledged { by, is_own }.into()
}

/// AC1 and AC2: what is shown, what is signed, and what it changes.
#[test]
fn an_adult_acknowledges_the_jump_they_were_shown() {
    let home = Home::new("clock-acknowledge");
    assert_eq!(home.shown(&home.of_ella), None);
    let recovery = home.core.wait(home.db().start_recovery(new_id()));
    recovery.expect("started");
    home.core.clocks.pass(HOUR);
    let before = home.core.clocks.read().wall;
    home.jump(30);
    let after = home.core.clocks.read().wall;
    // What only expires is held up by nothing.
    let expiry = StartDeadline::RequestExpiry { request: new_id() };
    home.core
        .wait(home.db().start_deadline(expiry))
        .expect("started");
    let shown = home.shown(&home.of_ella).expect("it lasts");
    assert_eq!(
        shown,
        DelaysSuspended {
            suspension: shown.suspension,
            last_doubt: shown.last_doubt,
            cause: SuspensionCause::ClockJump,
            since: after,
            before: Some(before),
            after,
            is_measured: true,
            delays: vec![
                DeadlineKind::AdultVeto,
                DeadlineKind::RecoveryWait,
                DeadlineKind::RecoveryCap,
            ],
            is_own: false,
            may_acknowledge: true,
        }
    );
    assert!(!home.is_over_after(2 * HOUR), "both clocks would say so");

    let prompt = home.ask(&home.of_ella, &shown).expect("asked");
    let request: StepUpRequest = wire::decode(&prompt.prompt.request.0).expect("a request");
    assert_eq!(request.action.as_str(), ACKNOWLEDGE);
    let signed: AcknowledgeIt = wire::decode(&request.parameters).expect("parameters");
    let expected = AcknowledgeIt {
        asked: ClockToAcknowledge {
            suspension: shown.suspension,
            last_doubt: shown.last_doubt,
        },
        now: home.core.clocks.read().wall,
        own_delay: false,
    };
    assert_eq!(signed, expected);
    assert!(home.is_suspended() && home.told_who().is_empty());

    home.confirm(&prompt).expect("done");
    assert_eq!(home.shown(&home.of_ella), None);
    assert_eq!(home.told_who(), [by(ella(), false)]);
    assert_eq!(home.own_delays(), [(Some(ella()), Some(false))]);
    let entries = home.entries();
    assert_eq!(entries[0].outcome, AuditOutcome::Done);
    // Three hours of its uptime had passed.
    let lacks = ADULT_VETO_DELAY - 3 * HOUR;
    assert!(!home.is_over_after(lacks - Duration::from_millis(1)));
    assert!(home.is_over_after(Duration::from_millis(1)));
}

/// Whoever asked for the change may acknowledge. It ends no earlier for it, and both the alert and the entry say that
/// it was theirs.
#[test]
fn whoever_gains_by_the_delay_gains_no_time() {
    let home = Home::new("clock-own");
    home.jump(30);
    let shown = home.shown(&home.of_noe).expect("it lasts");
    assert!(shown.is_own && shown.may_acknowledge);
    let prompt = home.ask(&home.of_noe, &shown).expect("asked");
    home.confirm(&prompt).expect("done");
    assert_eq!(home.told_who(), [by(noe(), true)]);
    assert_eq!(home.own_delays(), [(Some(noe()), Some(true))]);
    assert!(!home.is_over_after(ADULT_VETO_DELAY - Duration::from_millis(1)));
    assert!(home.is_over_after(Duration::from_millis(1)));
}

/// A delay that is over waits for nothing, also before what it was for is done: it is neither shown as held up nor
/// anybody's own. The alert that says that one was theirs stays beside the one that does not.
#[test]
fn a_delay_that_is_over_is_not_held_up() {
    let home = Home::new("clock-over");
    let acknowledge = |shown: &DelaysSuspended| {
        let prompt = home.ask(&home.of_noe, shown).expect("asked");
        home.confirm(&prompt).expect("done");
    };
    home.jump(5);
    acknowledge(&home.shown(&home.of_noe).expect("it lasts"));
    assert!(home.is_over_after(ADULT_VETO_DELAY));
    let recovery = home.core.wait(home.db().start_recovery(new_id()));
    recovery.expect("started");
    home.jump(5);
    let shown = home.shown(&home.of_noe).expect("it lasts");
    let held = [DeadlineKind::RecoveryWait, DeadlineKind::RecoveryCap];
    assert_eq!(shown.delays, held);
    assert!(!shown.is_own);
    acknowledge(&shown);
    let mut told = home.told_who();
    told.sort_by_key(|alert| *alert == by(noe(), false));
    assert_eq!(told, [by(noe(), true), by(noe(), false)]);
}

/// AC2: the suspension that was shown and no other, and not once the clocks came in doubt again.
#[test]
fn what_was_not_shown_is_not_acknowledged() {
    let home = Home::new("clock-again");
    home.jump(5);
    let shown = home.shown(&home.of_ella).expect("it lasts");
    let another = DelaysSuspended {
        suspension: shown.suspension + 1,
        ..shown.clone()
    };
    let moved_again = Err(ApiError::ClockMovedAgain);
    assert_eq!(home.ask(&home.of_ella, &another).map(drop), moved_again);
    let prompt = home.ask(&home.of_ella, &shown).expect("asked");
    home.jump(-5);
    assert_eq!(home.ask(&home.of_noe, &shown).map(drop), moved_again);
    assert_eq!(home.confirm(&prompt), Err(ApiError::StepUpFailed));
    assert!(home.is_suspended() && home.told_who().is_empty());
    let entries = home.entries();
    let failed = AuditOutcome::Failed(ApiError::StepUpFailed.code());
    assert_eq!(entries[0].outcome, failed);

    // As it is now, and both adults at once: one ends it, and the other finds nothing.
    let shown = home.shown(&home.of_ella).expect("it lasts");
    let ask = |soft| home.ask(soft, &shown).expect("asked");
    let (one, other) = (ask(&home.of_ella), ask(&home.of_noe));
    home.confirm(&one).expect("done");
    assert_eq!(home.confirm(&other), Err(ApiError::StepUpFailed));
    assert_eq!(home.told_who().len(), 1);
}

/// AC3: after a jump with no security delay pending there is nothing to acknowledge.
#[test]
fn nothing_is_acknowledged_where_no_suspension_lasts() {
    let home = Home::new("clock-none");
    home.jump(5);
    let shown = home.shown(&home.of_ella).expect("it lasts");
    let cancelled = home.core.wait(home.db().cancel_deadline(home.delay));
    cancelled.expect("pending");
    let prompt = home.ask(&home.of_ella, &shown).expect("asked");
    home.confirm(&prompt).expect("done");

    let refused = Err(ApiError::ClockNotSuspended);
    assert_eq!(home.ask(&home.of_ella, &shown).map(drop), refused);
    home.jump(5);
    assert_eq!(home.shown(&home.of_ella), None);
    assert_eq!(home.ask(&home.of_ella, &shown).map(drop), refused);
    assert_eq!(home.told_who().len(), 1);
}

/// Whoever is being recovered does not acknowledge, whether the recovery began before they were asked or after. Another
/// adult does.
#[test]
fn an_account_that_is_being_recovered_acknowledges_nothing() {
    let home = Home::new("clock-recovered");
    home.jump(5);
    let shown = home.shown(&home.of_noe).expect("it lasts");
    let early = home.ask(&home.of_noe, &shown).expect("asked");
    let recovery = home.core.wait(home.db().start_recovery(noe()));
    recovery.expect("started");
    assert_eq!(home.confirm(&early), Err(ApiError::StepUpFailed));
    let shown = home.shown(&home.of_noe).expect("it lasts");
    assert!(!shown.may_acknowledge);
    let refused = home.ask(&home.of_noe, &shown);
    assert_eq!(refused.map(drop), Err(ApiError::ClockNotTheirs));
    assert!(home.is_suspended() && home.told_who().is_empty());

    let prompt = home.ask(&home.of_ella, &shown).expect("asked");
    home.confirm(&prompt).expect("done");
    // Until it is settled, and not only until both its times are over.
    home.core.clocks.pass(2 * RECOVERY_CAP);
    let state = home.core.wait(home.db().clock_state()).expect("read");
    assert!(state.deadlines.iter().all(|deadline| deadline.is_over));
    let veto = StartDeadline::AdultVeto {
        change: new_id(),
        by: ella(),
    };
    let started = home.core.wait(home.db().start_deadline(veto));
    started.expect("started");
    home.jump(5);
    let shown = home.shown(&home.of_noe).expect("it lasts");
    assert!(!shown.may_acknowledge);
}

/// Who is no adult may not either: a suspended account is none (Story 9.10).
#[test]
fn whoever_is_no_adult_acknowledges_nothing() {
    let home = Home::new("clock-adults");
    let part_of = |member| {
        let read = home
            .db()
            .transaction(move |tables, _| Part::of(tables, member));
        home.core.wait(read).expect("read").may_acknowledge
    };
    assert!(part_of(ella()) && part_of(noe()));
    assert!(!part_of(new_id()));
    // The account of the instance admin is no member (D189): they have the command on the server.
    home.core
        .wait(home.core.access.make_admin_for_tests(ella()))
        .expect("made");
    assert!(!part_of(ella()) && part_of(noe()));
}

/// Story 9.10: nor may a suspended member, also with a step-up they were asked for before.
#[test]
fn a_suspended_member_acknowledges_nothing() {
    let home = Home::new("clock-suspended");
    home.jump(5);
    let shown = home.shown(&home.of_noe).expect("it lasts");
    let early = home.ask(&home.of_noe, &shown).expect("asked");
    let suspended = home.db().transaction(|tables, at| {
        let row = vilicus_storage::MemberRow {
            id: noe(),
            name: "Noe".to_owned(),
            language: Language::English,
            enrolled_at: at,
        };
        assert!(tables.insert_member(&row)? && tables.suspend_member(noe(), at)?);
        Part::of(tables, noe())
    });
    let part = home.core.wait(suspended).expect("suspended");
    assert!(!part.may_acknowledge);
    // Their session is there yet: what refuses is the transaction.
    assert_eq!(home.confirm(&early), Err(ApiError::StepUpRefused));
    assert!(home.is_suspended() && home.told_who().is_empty());
    let prompt = home.ask(&home.of_ella, &shown).expect("asked");
    home.confirm(&prompt).expect("done");
}

/// What they sign says whether a delay is their own, so it is refused once that is another.
#[test]
fn a_delay_of_their_own_that_began_since_is_not_hidden() {
    let home = Home::new("clock-own-since");
    home.jump(5);
    let shown = home.shown(&home.of_ella).expect("it lasts");
    let prompt = home.ask(&home.of_ella, &shown).expect("asked");
    let veto = StartDeadline::AdultVeto {
        change: new_id(),
        by: ella(),
    };
    let started = home.core.wait(home.db().start_deadline(veto));
    started.expect("started");
    assert_eq!(home.confirm(&prompt), Err(ApiError::StepUpFailed));
    assert!(home.is_suspended() && home.told_who().is_empty());
}

/// An acknowledgement of a time that is wrong ends nothing early, and putting the clock right is a jump of its own.
#[test]
fn a_wrong_clock_that_was_acknowledged_is_a_new_jump_once_it_is_right() {
    let home = Home::new("clock-wrong");
    home.jump(48);
    let wrong = home.shown(&home.of_ella).expect("it lasts");
    let prompt = home.ask(&home.of_ella, &wrong).expect("asked");
    home.confirm(&prompt).expect("done");
    assert!(!home.is_over_after(HOUR));
    home.jump(-48);
    let right = home.shown(&home.of_ella).expect("another one lasts");
    assert_ne!(right.suspension, wrong.suspension);
    let hours = |shown: &DelaysSuspended| {
        let before = shown.before.expect("measured").as_millis();
        (shown.after.as_millis() - before) / HOUR_MILLIS
    };
    assert_eq!((hours(&wrong), hours(&right)), (48, -48));
    let prompt = home.ask(&home.of_ella, &right).expect("asked");
    home.confirm(&prompt).expect("done");
    assert!(!home.is_over_after(ADULT_VETO_DELAY - HOUR - Duration::from_millis(1)));
    assert!(home.is_over_after(Duration::from_millis(1)));
}
