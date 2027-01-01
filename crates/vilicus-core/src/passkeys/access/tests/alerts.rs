//! Story 9.16: an account reads its alerts and marks them as seen, and its pages are told that there are others.

use vilicus_proto::client::{AlertList, SeenAlert, SeenAlerts};

use super::streams::{everything, held};
use super::*;
use crate::alert::{InstanceAdminAlert, queue, shown};

/// A household of two adults and the instance admin.
struct Home {
    core: Core,
    of_ella: SoftPasskey,
    of_noe: SoftPasskey,
    of_admin: SoftPasskey,
}

impl Home {
    fn new(label: &str) -> Self {
        let core = Core::new(label);
        let admin = new_id();
        let of_ella = core.register(ella(), 1);
        let of_noe = core.register(noe(), 2);
        let of_admin = core.register(admin, 3);
        core.wait(core.access.make_admin_for_tests(admin))
            .expect("administers");
        Self {
            core,
            of_ella,
            of_noe,
            of_admin,
        }
    }

    /// Stores that `alert` was raised, as the writer of `core.db` does with what waits for it.
    fn raise(&self, alert: impl Into<Alert>) {
        let alert = alert.into();
        let db = self.core.core_db.get().expect("open");
        let stored = db.transaction(move |tables, now| queue::raise(tables, &alert, 1, now));
        self.core.wait(stored).expect("stored");
    }

    fn by(&self, soft: &SoftPasskey) -> Admitted {
        let admitted = self.core.admitted(&self.core.login(soft));
        admitted.expect("let in")
    }

    fn list(&self, soft: &SoftPasskey) -> AlertList {
        let by = self.by(soft);
        let listed = shown::list(&self.core.access, &by);
        self.core.wait(listed).expect("told")
    }

    fn unseen(&self, soft: &SoftPasskey) -> (u64, u64) {
        let by = self.by(soft);
        let unseen = shown::unseen(&self.core.access, &by);
        let unseen = self.core.wait(unseen).expect("told");
        (unseen.all, unseen.security)
    }

    fn mark(&self, soft: &SoftPasskey, id: u64, times: u64) -> AlertList {
        let seen = SeenAlerts {
            alerts: vec![SeenAlert { id, times }],
        };
        let by = self.by(soft);
        let marked = shown::mark_seen(&self.core.access, &by, seen);
        self.core.wait(marked).expect("marked")
    }
}

const TO_ADULTS: AdultsAlert = AdultsAlert::WrappersRefused;
const TO_ADMIN: InstanceAdminAlert = InstanceAdminAlert::EgressProxyAway;

/// AC1 and AC7: each account has its own, and another's is neither told of nor marked.
#[test]
fn an_account_has_its_own_alerts_and_marks_no_other() {
    let home = Home::new("alerts-own");
    home.raise(TO_ADULTS);
    home.raise(TO_ADMIN);
    let (of_ella, of_admin) = (home.list(&home.of_ella), home.list(&home.of_admin));
    assert_eq!((of_ella.alerts.len(), of_admin.alerts.len()), (1, 1));
    assert_ne!(of_ella.alerts[0].id, of_admin.alerts[0].id);
    assert_eq!(home.unseen(&home.of_ella), (1, 1));
    assert_eq!(home.unseen(&home.of_noe), (1, 1));
    assert_eq!(home.unseen(&home.of_admin), (1, 0));

    // That of the administrator is there for none of the adults: the answer is that for a number of no alert.
    let of_another = home.mark(&home.of_ella, of_admin.alerts[0].id, 1);
    assert_eq!(of_another, of_ella);
    assert_eq!(home.mark(&home.of_ella, 1 << 40, 1), of_ella);
    assert_eq!(home.unseen(&home.of_admin), (1, 0));

    let marked = home.mark(&home.of_ella, of_ella.alerts[0].id, 1);
    assert!(marked.alerts.len() == 1 && marked.alerts[0].is_seen);
    assert_eq!(home.unseen(&home.of_ella), (0, 0), "in another session too");
    assert_eq!(home.unseen(&home.of_noe), (1, 1), "for ella alone");
}

/// AC7: what was marked is so after a restart, and the alert is not seen once it is raised again, also when that was
/// before the mark came.
#[test]
fn an_alert_that_comes_again_is_not_seen() {
    let mut home = Home::new("alerts-again");
    home.raise(TO_ADULTS);
    let id = home.list(&home.of_ella).alerts[0].id;
    home.mark(&home.of_ella, id, 1);
    home.core.again(PATIENT);
    assert_eq!(home.unseen(&home.of_ella), (0, 0));

    home.raise(TO_ADULTS);
    assert_eq!(home.unseen(&home.of_ella), (1, 1));
    // They had read it as it was before.
    let marked = home.mark(&home.of_ella, id, 1);
    assert_eq!(
        (marked.alerts[0].times, marked.alerts[0].is_seen),
        (2, false)
    );
    // Nobody saw what did not happen yet.
    home.mark(&home.of_ella, id, u64::MAX);
    assert_eq!(home.unseen(&home.of_ella), (0, 0));
    home.raise(TO_ADULTS);
    assert_eq!(home.unseen(&home.of_ella), (1, 1));
}

/// AC7: a suspension of the security delays lasts, however often its alert is marked as seen.
#[test]
fn a_clock_jump_is_not_acknowledged_by_a_mark() {
    let home = Home::new("alerts-clock");
    let db = home.core.core_db.get().expect("open");
    let veto = crate::deadlines::StartDeadline::AdultVeto {
        change: new_id(),
        by: noe(),
    };
    home.core.wait(db.start_deadline(veto)).expect("started");
    home.core.clocks.move_wall(60 * 60 * 1000);
    let suspended = || {
        let state = home.core.wait(db.clock_state()).expect("read");
        state.suspension.map(|one| one.id)
    };
    let lasts = suspended();
    assert!(lasts.is_some());
    for one in home.list(&home.of_ella).alerts {
        home.mark(&home.of_ella, one.id, one.times);
    }
    assert_eq!(home.unseen(&home.of_ella), (0, 0));
    assert_eq!(suspended(), lasts);
}

/// AC5: the pages of the administrator are told once the alerts of the adults are theirs too, as nobody else can come in.
#[test]
fn the_pages_of_the_administrator_are_told_while_every_adult_is_suspended() {
    let home = Home::new("alerts-suspended");
    let core = &home.core;
    let mut of_admin = core.page(&home.of_admin);
    let admin = core.stream(&mut of_admin).expect("opened");
    let suspend = |adult| {
        let db = core.core_db.get().expect("open");
        let stored = db.transaction(move |tables, now| tables.suspend_member(adult, now));
        assert!(core.wait(stored).expect("stored"));
    };
    for adult in [ella(), noe()] {
        let db = core.core_db.get().expect("open");
        let row = vilicus_storage::MemberRow {
            id: adult,
            name: adult.to_string(),
            language: vilicus_types::Language::English,
            enrolled_at: vilicus_types::UtcMillis::UNIX_EPOCH,
        };
        let stored = db.transaction(move |tables, _| tables.insert_member(&row));
        assert!(core.wait(stored).expect("stored"));
    }
    suspend(ella());
    let asked = [held(admin, 0)];
    let mut question = core.wait_for_news(&asked);
    home.raise(TO_ADULTS);
    suspend(noe());
    assert_eq!(question.answer(), Some(vec![everything(admin, 1)]));
}

/// AC5: a question that waits is answered as an alert comes, comes again or is marked, for the account it is for. The
/// streams of the others have nothing to tell.
#[test]
fn the_pages_of_the_account_are_told_and_no_other() {
    let home = Home::new("alerts-stream");
    let core = &home.core;
    // Ella marks hers in another browser than that of her page.
    let mut of_ella = core.page_elsewhere(&home.of_ella);
    let mut of_noe = core.page(&home.of_noe);
    let mut of_admin = core.page(&home.of_admin);
    let ella = core.stream(&mut of_ella).expect("opened");
    let noe = core.stream(&mut of_noe).expect("opened");
    let admin = core.stream(&mut of_admin).expect("opened");

    let asked = [held(ella, 0), held(noe, 0), held(admin, 0)];
    let mut question = core.wait_for_news(&asked);
    home.raise(TO_ADULTS);
    assert!(question.is_woken());
    let told = Some(vec![everything(ella, 1), everything(noe, 1)]);
    assert_eq!(question.answer(), told);
    drop(question);

    let asked = [held(ella, 1), held(noe, 1), held(admin, 0)];
    let mut question = core.wait_for_news(&asked);
    home.raise(TO_ADMIN);
    assert_eq!(question.answer(), Some(vec![everything(admin, 1)]));
    drop(question);

    let id = home.list(&home.of_ella).alerts[0].id;
    let asked = [held(ella, 1), held(noe, 1), held(admin, 1)];
    let mut question = core.wait_for_news(&asked);
    home.mark(&home.of_ella, id, 1);
    assert_eq!(question.answer(), Some(vec![everything(ella, 2)]));
    drop(question);

    // It comes again, also for noe, who did not mark it.
    let asked = [held(ella, 2), held(noe, 1), held(admin, 1)];
    let mut question = core.wait_for_news(&asked);
    home.raise(TO_ADULTS);
    let told = Some(vec![everything(ella, 3), everything(noe, 2)]);
    assert_eq!(question.answer(), told);
    drop(question);

    // What is no change of an alert is told to nobody.
    let asked = [held(ella, 3), held(noe, 2), held(admin, 1)];
    let mut question = core.wait_for_news(&asked);
    home.mark(&home.of_ella, id, 1);
    let db = core.core_db.get().expect("open");
    let zone = vilicus_types::TimeZoneName::parse("Europe/Paris").expect("a name");
    core.wait(db.set_time_zone(zone)).expect("set");
    assert_eq!(question.answer(), None);
}
