//! Story 9.6: an adult who was added is admitted after the delay, by the unlock of an adult, or refused before.

use vilicus_crypto::HouseholdKey;
use vilicus_proto::client::{
    AdditionDelay, AdditionState, AdditionToSettle, KillSwitchToLift, PassphraseChange,
    PassphraseNext, PendingAddition,
};
use vilicus_proto::health::AdditionStage;
use vilicus_storage::WRAPPERS_FILE_NAME;
use vilicus_types::{ADULT_VETO_CAP, ADULT_VETO_DELAY};

use super::*;
use crate::alert::MemberKeyCheck;
use crate::instances::Instance;
use crate::member_keys::admit_member;
use crate::passkeys::access::admitting::{
    Admission, CannotRefuse, RefusedFrom, Standing, standing,
};
use crate::passkeys::access::kill_switch::{Triggered, TriggeredBy};
use crate::passkeys::access::reenrolling::CannotReenroll;
use crate::passkeys::access::tests::unlocking::reenrolling::{ENDED, nearly_back_with, nothing};
use crate::passkeys::access::unlocking::NotUnlocked;
use crate::sockets::{Connection, Peer};
use crate::tokens::tests::grant;
use crate::tokens::{NotIssued, Process};

const MINUTE: Duration = Duration::from_secs(60);

/// A household of one adult, and another one who enrolled and waits.
struct Waiting {
    home: Home,
    noah: Newcomer,
}

impl Waiting {
    fn new(label: &str) -> Self {
        let home = Home::new(label);
        let noah = home.nearly(3);
        home.ends(&noah).expect("enrolled");
        Self { home, noah }
    }

    fn core(&self) -> &Core {
        self.home.core()
    }

    fn check(&self) {
        self.home.checks(self.noah.member).expect("checked");
    }

    /// Ella, one of two adults, added Zoe, who enrolled.
    fn adds_zoe(&self) -> Newcomer {
        let home = &self.home;
        let token = home.add_by(home.ella.member, zoe(), PASSPHRASE);
        let code = SetupCode {
            code: token.expect("a token").token.to_text(),
        };
        let held = home.wizard.bring(&code).expect("opened").secret;
        let zoe = home.wizard.newcomer_on(&held, 5);
        home.goes_on(&zoe);
        home.ends(&zoe).expect("enrolled");
        zoe
    }

    /// Lets `time` go by, for both clocks, and the deadlines that end in it with them.
    fn pass(&self, time: Duration) {
        self.core().clocks.pass(time);
        let core_db = self.core().core_db.get().expect("open");
        core_db.tick();
        // The tick is dealt with before what is asked after it.
        self.core().wait(core_db.now()).expect("answered");
    }

    fn standing(&self) -> Option<Standing> {
        self.home.wizard.read(|tables| {
            let additions = tables.additions()?;
            let row = additions.first().map(|row| standing(tables, row));
            Ok(row.transpose()?.flatten())
        })
    }

    /// A session of `who` that begins now, unlocked.
    fn unlocked(&self, who: &Newcomer, passphrase: &str) -> SessionSecret {
        let session = self.core().login_on(&who.device, &who.soft);
        self.home.unlock(&session, passphrase).expect("unlocked");
        session
    }

    fn ella_unlocks(&self) -> SessionSecret {
        self.unlocked(&self.home.ella, PASSPHRASE)
    }

    /// What an unlock does for those who were added is done, whatever it was.
    fn settles(&self) {
        let core = self.core();
        core.wait(async { tokio::time::sleep(MOMENT).await });
        core.wait(async { drop(core.access.0.step.lock().await) });
    }

    /// Whether Noah has the household in `session`: in what their page says, which goes by the addition, and in what the
    /// Core does for them, which goes by the key.
    fn gives_household(&self, session: &SessionSecret) -> bool {
        let says = has_household(&self.core().session(session).expect("lasts"));
        let household = self.core().access.household();
        assert_eq!(
            household.serves(self.noah.member, Partition::Household),
            says
        );
        says
    }

    fn is_admitted(&self) -> bool {
        let access = self.home.access_of(self.noah.member);
        matches!(access, Some(HouseholdAccess::Active { .. }))
    }

    /// Noah waits as before, and was given nothing.
    fn waits(&self, standing: Option<Standing>) {
        self.settles();
        assert_eq!(self.standing(), standing);
        assert!(!self.is_admitted());
        assert_eq!(self.told_admitted(), 0);
    }

    /// How far each addition is, as `vilicus status` has it.
    fn told_to_root(&self) -> Vec<AdditionStage> {
        let kept = self.home.wizard.status(true).kept.expect("read");
        kept.additions.iter().map(|one| one.stage).collect()
    }

    fn told_admitted(&self) -> usize {
        let (member, by) = (self.noah.member, self.home.ella.member);
        self.home
            .told(&AdultsAlert::AdultAdmitted { member, by }.into())
    }

    fn told_refused(&self, member: Id, by: Id, is_own: bool, from_host: bool) -> usize {
        let refused = AdultsAlert::AdultRefused {
            member,
            by,
            is_own,
            from_host,
        };
        self.home.told(&refused.into())
    }

    /// Noah is an adult of the household.
    fn admits(&self) {
        self.home.turns_until(|| self.home.additions().is_empty());
        self.settles();
        assert!(self.is_admitted());
        assert_eq!(self.told_admitted(), 1);
        let entries = self.home.wizard.actions_of(self.noah.member);
        let admitted = entries.iter().filter(|one| *one == "member.admitted");
        assert_eq!(admitted.count(), 1);
        let deadlines = self.home.wizard.read(|tables| tables.deadlines());
        let member = self.noah.member;
        assert!(
            !deadlines
                .iter()
                .any(|row| row.deadline.subject == member && row.deadline.kind.is_security_delay())
        );
    }

    /// Both adults are there and the day is over, with an unlock of Ella in `session`.
    fn admitted(label: &str) -> (Self, SessionSecret) {
        let waiting = Self::new(label);
        waiting.check();
        waiting.pass(ADULT_VETO_DELAY);
        let session = waiting.ella_unlocks();
        waiting.admits();
        (waiting, session)
    }

    fn pending(&self, session: &SessionSecret) -> Vec<PendingAddition> {
        let by = self.core().admitted(session).expect("let in");
        let told = self.core().wait(self.core().access.pending_additions(&by));
        told.expect("told").additions
    }

    /// What Noah, who waits, reads of themselves.
    fn told_to_noah(&self) -> PendingAddition {
        let own = self.core().login_on(&self.noah.device, &self.noah.soft);
        let told = self.pending(&own);
        let [one] = &*told else {
            panic!("they read of themselves alone");
        };
        assert!(!one.may_refuse);
        one.clone()
    }

    fn begin_refusal(&self, session: &SessionSecret, member: Id) -> Result<StepUpPrompt, ApiError> {
        let by = self.core().admitted(session)?;
        let asked = AdditionToSettle { member };
        self.core()
            .wait(self.core().access.begin_refusal(&by, asked))
    }

    /// `who` refuses `member` in the browser of `session`.
    fn refuse(&self, who: &Newcomer, session: &SessionSecret, member: Id) {
        let prompt = self.begin_refusal(session, member).expect("asked");
        let confirmed = confirm(&prompt, &who.soft);
        self.core().step_up(session, &confirmed).expect("refused");
    }

    fn refuse_at_host(&self, by: Id, member: Id, passphrase: &str) -> Result<bool, CannotAdd> {
        let owed = self.home.wizard.made.entry();
        let access = &self.core().access;
        self.core()
            .wait(access.refuse_at_host(by, member, secret_text(passphrase), owed))
    }

    /// Noah types their passphrase at the host, to come back.
    fn begins_to_come_back(&self) -> Result<AdminToken, CannotReenroll> {
        let owed = self.home.wizard.made.entry();
        let access = &self.core().access;
        self.core()
            .wait(access.begin_reenrollment(self.noah.member, secret_text(THEIRS), owed))
    }

    /// The token that they get for it, once they have no session any more.
    fn comes_back_with(&self) -> SetupCode {
        self.core().access.end_sessions_of(self.noah.member);
        let token = self.begins_to_come_back().expect("theirs").token;
        SetupCode {
            code: token.to_text(),
        }
    }

    fn handle(&self, session: &SessionSecret) -> SessionHandle {
        self.core().admitted(session).expect("let in").handle
    }

    fn stops_everything(&self) {
        let by = TriggeredBy::Member(self.home.ella.member);
        let triggered = self.core().access.trigger_kill_switch(by);
        assert_eq!(self.core().wait(triggered), Triggered::Recorded);
    }

    /// Ella lifts the kill switch in `session`.
    fn resumes(&self, session: &SessionSecret) {
        let (core, access) = (self.core(), &self.core().access);
        let switch = access.tokens().stopped().expect("it holds");
        let by = core.admitted(session).expect("let in");
        let prompt = core.wait(access.begin_to_resume(&by, KillSwitchToLift { switch }));
        let confirmed = confirm(&prompt.expect("asked"), &self.home.ella.soft);
        core.step_up(session, &confirmed).expect("resumed");
    }

    /// Nobody gets in as `who`, and nothing of them opens.
    fn is_shut_out(&self, who: &Newcomer) {
        assert!(self.core().session(&who.session).is_err());
        assert!(self.home.wizard.login(who).is_err());
        self.home
            .turns_until(|| self.home.wizard.rooms.are_open(who.member) != [true, true]);
        let member = who.member;
        let left = self.home.wizard.read(move |tables| {
            Ok((
                tables.passkeys()?.iter().any(|row| row.member == member),
                tables.devices()?.iter().any(|row| row.member == member),
                tables
                    .push_destinations()?
                    .iter()
                    .any(|row| row.recipient == AlertRecipient::Member(member)),
            ))
        });
        assert_eq!(left, (false, false, false));
    }

    /// Writes the key of the household to Noah in `wrappers.db` alone, as a Core that ends before `core.db` has it does.
    fn wraps_alone(&self) {
        let (access, member) = (&self.core().access, self.noah.member);
        let at = self.core().clocks.read().wall;
        let key = self.household_key();
        let written = access.write_wrappers_if(
            |_| Ok(true),
            move |wrappers, copy| admit_member(wrappers, &key, copy, member, at),
        );
        assert!(self.core().wait(written).is_ok());
        assert!(self.is_admitted());
    }

    fn household_key(&self) -> HouseholdKey {
        let (by, how) = (self.home.ella.member, Authentication::AuthorizedAddition);
        let access = &self.core().access;
        let key = access.authorized(by, secret_text(PASSPHRASE), how);
        self.core()
            .wait(key)
            .unwrap_or_else(|why| panic!("{why:?}"))
    }
}

/// AC1 and AC2: an unlock within the day gives nothing, and the first one after it the household. The new member has it from
/// their next unlock on, and is an adult like any other then.
#[test]
fn an_unlock_after_the_day_admits_them() {
    let _alone = alone();
    let waiting = Waiting::new("admitting");
    let (home, noah) = (&waiting.home, &waiting.noah);
    waiting.check();
    let ends_at = match waiting.standing() {
        Some(Standing::Delay { ends_at }) => ends_at,
        other => panic!("{other:?}"),
    };
    waiting.pass(ADULT_VETO_DELAY - MINUTE);
    waiting.ella_unlocks();
    waiting.waits(Some(Standing::Delay { ends_at }));
    waiting.pass(2 * MINUTE);
    waiting.waits(Some(Standing::Due));

    // An unlock of the one who waits admits nobody, themselves the least.
    let session = waiting.unlocked(noah, THEIRS);
    waiting.waits(Some(Standing::Due));
    assert!(!waiting.gives_household(&session));
    home.lock(&session);
    // Nor does one of somebody who is no adult by the time it gets there.
    let (access, key) = (&waiting.core().access, waiting.household_key());
    let asked = access.household().asked(noah.member);
    waiting
        .core()
        .wait(access.settle_additions(noah.member, asked, Arc::new(key)));
    waiting.waits(Some(Standing::Due));

    waiting.ella_unlocks();
    waiting.admits();
    let session = waiting.core().login_on(&noah.device, &noah.soft);
    let state = home.unlock(&session, THEIRS).expect("unlocked");
    assert!(has_household(&state));
    home.turns_until(|| home.wizard.rooms.are_open(noah.member) == [true, true]);
    let told = waiting.core().wait(waiting.core().access.may_add_adult());
    assert_eq!(told.expect("told").adults.len(), 2);
    assert!(waiting.pending(&session).is_empty());
}

/// D200: nobody is admitted whom root did not check, whatever time passed. Another end for a window that lasts admits, as an
/// unlock does.
#[test]
fn whom_nobody_checked_is_not_admitted() {
    let _alone = alone();
    let waiting = Waiting::new("admitting-unchecked");
    waiting.pass(ADULT_VETO_CAP + MINUTE);
    let session = waiting.ella_unlocks();
    waiting.waits(Some(Standing::Unchecked));
    let [shown] = &*waiting.pending(&session) else {
        panic!("one waits");
    };
    assert_eq!(shown.state, AdditionState::Unchecked);
    assert!(!shown.is_checked);
    waiting.check();
    waiting.waits(Some(Standing::Due));
    waiting
        .home
        .unlock(&session, PASSPHRASE)
        .expect("another end");
    waiting.admits();
}

/// FR-56: while an adult is not reached the delay goes on, and ends once they are, or with its cap.
#[test]
fn an_adult_who_is_not_reached_has_more_time() {
    let _alone = alone();
    for is_reached_again in [true, false] {
        let waiting = Waiting::new("admitting-unreached");
        waiting.check();
        let ella = AlertRecipient::Member(waiting.home.ella.member);
        let rows = waiting.home.wizard.read(move |tables| {
            let rows = tables.push_destinations()?.into_iter();
            let rows: Vec<_> = rows.filter(|row| row.recipient == ella).collect();
            for row in &rows {
                tables.remove_push_destination(row.recipient, row.is_second)?;
            }
            Ok(rows)
        });
        assert!(!rows.is_empty());
        waiting.pass(ADULT_VETO_CAP - MINUTE);
        waiting.ella_unlocks();
        let held_back = waiting.standing();
        assert!(matches!(held_back, Some(Standing::Unreached { .. })));
        waiting.waits(held_back);
        if is_reached_again {
            waiting.home.wizard.read(move |tables| {
                rows.iter()
                    .try_for_each(|row| tables.set_push_destination(row))
            });
        } else {
            waiting.pass(2 * MINUTE);
        }
        waiting.waits(Some(Standing::Due));
        waiting.ella_unlocks();
        waiting.admits();
    }
}

/// FR-56: the message of the addition may be the first one that fails, shortly after the delay began. An unlock at its end
/// admits nobody, though that adult is not without a destination for a day yet. Whoever waits hears no reason.
#[test]
fn an_adult_whose_message_of_the_addition_failed_has_more_time() {
    let _alone = alone();
    let waiting = Waiting::new("admitting-first-failure");
    waiting.check();
    waiting.pass(MINUTE);
    let before = waiting.told_to_noah();
    let (ella, at) = (waiting.home.ella.member, waiting.core().clocks.read().wall);
    let fails = move |tables: &CoreTables<'_>, is_failing: bool| {
        let since = is_failing.then_some(tables.moment(at)?);
        let rows = tables.push_destinations()?.into_iter();
        let mut rows = rows.filter(|row| row.recipient == AlertRecipient::Member(ella));
        rows.try_for_each(|mut row| {
            row.failing_since = since;
            tables.set_push_destination(&row)
        })
    };
    waiting.home.wizard.read(move |tables| fails(tables, true));
    waiting.pass(ADULT_VETO_DELAY - MINUTE);
    let session = waiting.ella_unlocks();
    let held_back = waiting.standing();
    let Some(Standing::Unreached { ends_at }) = held_back else {
        panic!("{held_back:?}");
    };
    waiting.waits(held_back);
    let delay = AdditionDelay { ends_at };
    let told = waiting.pending(&session);
    assert_eq!(told[0].state, AdditionState::Unreached(delay.clone()));
    let now = waiting.told_to_noah();
    assert_eq!(now, before);
    assert_eq!(now.state, AdditionState::Delay(delay));
    assert_eq!(now.added_by, None);

    waiting.home.wizard.read(move |tables| fails(tables, false));
    waiting.ella_unlocks();
    waiting.admits();
}

/// D212: an adult who is suspended cannot refuse. The delay lasts as long as it may then, whether they were suspended before
/// the addition or during its delay.
#[test]
fn a_suspended_adult_makes_the_delay_longer() {
    let _alone = alone();
    for is_before in [false, true] {
        let (waiting, _) = Waiting::admitted("admitting-objector");
        let (home, noah) = (&waiting.home, waiting.noah.member);
        let ella = home.ella.member;
        let suspends = || {
            home.suspend(noah, ella, PASSPHRASE).expect("suspended");
            waiting.pass(MINUTE);
        };
        if is_before {
            suspends();
        }
        let zoe = waiting.adds_zoe();
        home.checks(zoe.member).expect("checked");
        if !is_before {
            suspends();
        }
        waiting.pass(ADULT_VETO_DELAY);
        let session = waiting.ella_unlocks();
        waiting.settles();
        let held_back = waiting.standing();
        assert!(matches!(held_back, Some(Standing::AdultSuspended { .. })));
        assert_eq!(waiting.told_to_root(), [AdditionStage::AdultSuspended]);
        let told = waiting.pending(&session);
        assert!(matches!(told[0].state, AdditionState::AdultSuspended(_)));
        waiting.pass(ADULT_VETO_CAP - ADULT_VETO_DELAY);
        assert_eq!(waiting.standing(), Some(Standing::Due));
        waiting.ella_unlocks();
        home.turns_until(|| home.additions().is_empty());
        let access = home.access_of(zoe.member);
        assert!(matches!(access, Some(HouseholdAccess::Active { .. })));
    }
}

/// Whatever a refused member had under way is over before anybody can read what is known again, no plugin acts for them, in
/// this Core or the next one, and nothing that was stored late stays behind with them.
#[test]
fn nothing_of_who_was_refused_goes_on() {
    let _alone = alone();
    let mut waiting = Waiting::new("refusing-under-way");
    let (ella, noah) = (waiting.home.ella.member, waiting.noah.member);
    let issued = |waiting: &Waiting| {
        let tokens = waiting.core().access.tokens();
        let instance = Instance::plugin("double", crate::tokens::tests::id(90));
        let instance = Arc::new(instance.expect("a plugin"));
        let peer = Peer::Unit(instance.unit().clone());
        let connection = Arc::new(Connection::new(peer));
        let (held, _to_give) = tokens.hold(&instance, &connection, &Process::default());
        held.issue(grant(noah)).map(drop)
    };
    assert_eq!(issued(&waiting), Ok(()));
    let passkeys = waiting.home.wizard.read(|tables| tables.passkeys());
    let own = passkeys.into_iter().find(|row| row.member == noah);
    let own = own.expect("they have one");
    let (access, endings) = {
        let access = waiting.core().access.clone();
        let endings = access.state().endings;
        (access, endings)
    };
    // Reads as somebody does who waits for what is known, until it says that they were refused.
    let looks = waiting.core().runtime.spawn(async move {
        loop {
            let known = access.0.known.lock().await;
            let core_db = access.core_db().expect("open");
            let looker = access.clone();
            // Both in one job: what is committed, and how many sessions had ended by then.
            let looked = core_db.passkeys(move |tables| {
                let is_refused = |row: &AdditionRow| row.member == noah && row.refused.is_some();
                let is_refused = tables.additions()?.iter().any(is_refused);
                Ok(is_refused.then(|| looker.state().endings))
            });
            if let Some(endings) = looked.await.expect("read") {
                return endings;
            }
            drop(known);
            tokio::task::yield_now().await;
        }
    });
    waiting.refuse(&waiting.home.ella, &waiting.home.ella.session, noah);
    assert!(waiting.core().wait(looks).expect("looked") > endings);
    assert_eq!(issued(&waiting), Err(NotIssued::Suspended));

    let wizard = &waiting.home.wizard;
    for partition in [
        Partition::Member(ella),
        Partition::Member(noah),
        Partition::Household,
    ] {
        let closing = wizard.rooms.execution.close_partition(partition, LONG);
        waiting.core().wait(closing.finished());
    }
    waiting.home.wizard.crash();
    let ella = &waiting.home.ella;
    waiting.core().login_on(&ella.device, &ella.soft);
    assert_eq!(issued(&waiting), Err(NotIssued::Suspended));
    let stored = waiting
        .home
        .wizard
        .read(move |tables| tables.insert_passkey(&own));
    assert!(stored);
    waiting.ella_unlocks();
    let home = &waiting.home;
    home.turns_until(|| home.additions().is_empty());
    let left = home.wizard.read(|tables| tables.passkeys());
    assert!(left.iter().all(|row| row.member != noah));
}

/// AC3: who added them takes them back in the browser. They are out at once, and their keys go at the next unlock of an
/// adult; nothing of them is left then.
#[test]
fn who_added_them_takes_them_back() {
    let _alone = alone();
    let waiting = Waiting::new("refusing-own");
    let (ella, noah) = (&waiting.home.ella, &waiting.noah);
    waiting.check();
    assert_eq!(waiting.told_to_root(), [AdditionStage::Delay]);
    let [shown] = &*waiting.pending(&ella.session) else {
        panic!("one waits");
    };
    assert_eq!((shown.member, &*shown.name), (noah.member, "Noah"));
    assert_eq!(shown.added_by.as_deref(), Some("Ella"));
    assert!(shown.is_own && shown.may_refuse && shown.is_checked);
    assert!(matches!(shown.state, AdditionState::Delay(_)));

    waiting.refuse(ella, &ella.session, noah.member);
    assert_eq!(waiting.standing(), Some(Standing::Refused));
    waiting.is_shut_out(noah);
    assert_eq!(
        waiting.told_refused(noah.member, ella.member, true, false),
        1
    );
    assert!(waiting.pending(&ella.session).is_empty());
    let again = waiting.begin_refusal(&ella.session, noah.member);
    assert_eq!(again.map(drop), Err(ApiError::AdditionOver));
    // Whoever else had asked by then refuses nobody a second time.
    let access = &waiting.core().access;
    let from = RefusedFrom::Page(waiting.handle(&ella.session));
    let late = access.refuse(ella.member, noah.member, from);
    assert_eq!(waiting.core().wait(late), Err(CannotRefuse::NotPending));
    assert!(waiting.home.access_of(noah.member).is_some());
    assert_eq!(waiting.told_to_root(), [AdditionStage::KeysLeft]);

    waiting.pass(ADULT_VETO_CAP);
    waiting.ella_unlocks();
    waiting
        .home
        .turns_until(|| waiting.home.additions().is_empty());
    waiting.home.has_nothing_of(noah.member, false);
    assert_eq!(waiting.told_admitted(), 0);
    // They may be added again, from the beginning.
    let token = waiting.home.add_by(ella.member, noah_by_name(), PASSPHRASE);
    token.expect("a token");
}

/// AC3: any other adult refuses them too, and nobody else does: not the one who waits, who sees their own and no other.
#[test]
fn any_adult_refuses_and_nobody_else() {
    let _alone = alone();
    let (waiting, ella) = Waiting::admitted("refusing-other");
    let (home, noah) = (&waiting.home, &waiting.noah);
    let zoe = waiting.adds_zoe();

    let own = waiting.pending(&zoe.session);
    let told: Vec<_> = own.iter().map(|one| (one.member, one.may_refuse)).collect();
    assert_eq!(told, [(zoe.member, false)]);
    let refused = waiting.begin_refusal(&zoe.session, zoe.member).map(drop);
    assert_eq!(refused, Err(ApiError::NotFound));
    let access = &waiting.core().access;
    for by in [zoe.member, home.wizard.made.row().member, new_id()] {
        let from = RefusedFrom::Page(waiting.handle(&zoe.session));
        let refused = waiting.core().wait(access.refuse(by, zoe.member, from));
        assert_eq!(refused, Err(CannotRefuse::NotTheirs));
    }
    // One who is admitted is refused no more.
    let from = RefusedFrom::Page(waiting.handle(&ella));
    let refused = access.refuse(home.ella.member, noah.member, from);
    let refused = waiting.core().wait(refused);
    assert_eq!(refused, Err(CannotRefuse::Admitted));
    let refused = waiting.begin_refusal(&ella, noah.member).map(drop);
    assert_eq!(refused, Err(ApiError::AdditionAdmitted));

    let session = waiting.core().login_on(&noah.device, &noah.soft);
    assert!(!waiting.pending(&session)[0].is_own);
    waiting.refuse(noah, &session, zoe.member);
    assert_eq!(
        waiting.told_refused(zoe.member, noah.member, false, false),
        1
    );
    waiting.is_shut_out(&zoe);
}

/// Nobody is admitted for whom no active adult answers: one of them takes the addition over, by the word of their passkey,
/// and all of them have another day to refuse.
#[test]
fn an_addition_whose_adult_is_gone_waits_for_another() {
    let _alone = alone();
    let (waiting, _) = Waiting::admitted("admitting-orphaned");
    let (home, noah) = (&waiting.home, &waiting.noah);
    let (core, zoe) = (waiting.core(), waiting.adds_zoe());
    home.checks(zoe.member).expect("checked");
    let begins = |session: &SessionSecret| {
        let by = core.admitted(session).expect("let in");
        let asked = AdditionToSettle { member: zoe.member };
        core.wait(core.access.begin_taking_over(&by, asked))
    };
    // There is nothing to take over of one who is there.
    let session = core.login_on(&noah.device, &noah.soft);
    assert_eq!(
        begins(&session).map(drop),
        Err(ApiError::AdditionOver),
        "it has its adult"
    );
    assert_eq!(begins(&zoe.session).map(drop), Err(ApiError::NotFound));

    // A day that passed before the suspension counts for nothing after it.
    waiting.pass(ADULT_VETO_DELAY);
    assert_eq!(waiting.standing(), Some(Standing::Due));
    let ella = home.ella.member;
    home.suspend(ella, ella, PASSPHRASE).expect("suspended");
    let session = waiting.unlocked(noah, THEIRS);
    waiting.settles();
    assert_eq!(waiting.standing(), Some(Standing::Orphaned));
    assert_eq!(waiting.told_to_root(), [AdditionStage::Orphaned]);
    let handle = waiting.handle(&session);
    for by in [ella, zoe.member] {
        let taken = core.wait(core.access.take_over(by, handle, zoe.member));
        assert_eq!(taken, Err(CannotRefuse::NotTheirs));
    }
    // Nor does anybody in a session that is over by then.
    core.access.end_sessions_of(noah.member);
    let taken = core.wait(core.access.take_over(noah.member, handle, zoe.member));
    assert_eq!(taken, Err(CannotRefuse::NotTheirs));
    let session = core.login_on(&noah.device, &noah.soft);
    let prompt = begins(&session).expect("asked");
    let confirmed = confirm(&prompt, &noah.soft);
    core.step_up(&session, &confirmed).expect("taken over");
    let told = AdultsAlert::AdditionTakenOver {
        member: zoe.member,
        by: noah.member,
    };
    assert_eq!(home.told(&told.into()), 1);
    let begun = waiting.standing();
    assert!(matches!(begun, Some(Standing::Delay { .. })));
    // Each of the two alone has it wait: no delay that runs, as after a lift, and nobody who answers.
    home.wizard.read(|tables| {
        let row = tables.additions()?.remove(0);
        let without_delay = AdditionRow {
            waits_since: None,
            ..row
        };
        let without_adult = AdditionRow {
            added_by: new_id(),
            ..row
        };
        for row in [without_delay, without_adult] {
            assert_eq!(standing(tables, &row)?, Some(Standing::Orphaned));
        }
        Ok(())
    });
    // Whoever else had asked by then begins no other delay.
    let handle = waiting.handle(&session);
    let again = core.wait(core.access.take_over(noah.member, handle, zoe.member));
    assert_eq!(again, Err(CannotRefuse::NotPending));
    // The one who was suspended could have refused, and cannot.
    waiting.pass(ADULT_VETO_CAP - MINUTE);
    waiting.unlocked(noah, THEIRS);
    waiting.settles();
    let held_back = waiting.standing();
    assert!(matches!(held_back, Some(Standing::AdultSuspended { .. })));
    waiting.pass(2 * MINUTE);
    waiting.unlocked(noah, THEIRS);
    home.turns_until(|| home.additions().is_empty());
    let access = home.access_of(zoe.member);
    assert!(matches!(access, Some(HouseholdAccess::Active { .. })));
}

/// Whoever is suspended while they wait is given nothing, whatever time passes, and is refused all the same. Nothing of them
/// is left then, and their name is free.
#[test]
fn who_is_suspended_is_not_admitted_and_can_still_be_refused() {
    let _alone = alone();
    let waiting = Waiting::new("admitting-suspended");
    let (ella, noah) = (&waiting.home.ella, &waiting.noah);
    waiting.check();
    waiting.pass(ADULT_VETO_DELAY);
    waiting.waits(Some(Standing::Due));
    waiting
        .home
        .suspend(noah.member, ella.member, PASSPHRASE)
        .expect("suspended");
    let session = waiting.ella_unlocks();
    waiting.waits(Some(Standing::Suspended));
    assert_eq!(waiting.told_to_root(), [AdditionStage::Suspended]);
    let deadlines = waiting.home.wizard.read(|tables| tables.deadlines());
    assert!(
        !deadlines
            .iter()
            .any(|row| row.deadline.subject == noah.member)
    );
    let [shown] = &*waiting.pending(&session) else {
        panic!("one waits");
    };
    assert_eq!(shown.state, AdditionState::Suspended);
    assert!(shown.may_refuse && !shown.is_checked);

    waiting.refuse(ella, &session, noah.member);
    assert_eq!(
        waiting.told_refused(noah.member, ella.member, true, false),
        1
    );
    waiting.ella_unlocks();
    waiting
        .home
        .turns_until(|| waiting.home.additions().is_empty());
    waiting.home.has_nothing_of(noah.member, false);
    let suspended = waiting
        .home
        .wizard
        .read(|tables| tables.suspended_members());
    assert_eq!(suspended, []);
    let token = waiting.home.add_by(ella.member, noah_by_name(), PASSPHRASE);
    token.expect("a token");
}

/// A passphrase of somebody who was refused opens nothing at the host either, while their keys are there still.
#[test]
fn who_was_refused_is_not_unlocked_at_the_host() {
    let _alone = alone();
    let waiting = Waiting::new("refused-at-host");
    let (ella, noah) = (&waiting.home.ella, &waiting.noah);
    let (core, access) = (waiting.core(), &waiting.core().access);
    let named = || core.wait(access.members_named("Noah")).expect("read");
    assert_eq!(named().len(), 1);
    waiting.refuse(ella, &ella.session, noah.member);
    assert_eq!(named().len(), 0);
    let listed = core.wait(access.members_at_host()).expect("read");
    let listed: Vec<Id> = listed.iter().map(|one| one.id).collect();
    assert_eq!(listed, [ella.member]);
    let admin = waiting.home.wizard.made.login();
    let admin = core.admitted(&admin).expect("let in");
    let listed = core.wait(member_list::list(access, &admin)).expect("told");
    assert_eq!(
        listed.members.len(),
        1,
        "nor does the instance admin see them"
    );
    let told = core.wait(access.may_add_adult()).expect("told");
    assert_eq!(
        told.unchecked,
        [],
        "nobody has to check them before the next one is added"
    );
    let unlocked = core.wait(access.unlock_at_host(noah.member, secret_text(THEIRS), 60));
    assert!(unlocked.is_err());
    let paired = core.wait(access.begin_pairing(noah.member, secret_text(THEIRS)));
    let refused = matches!(paired, Err(NotUnlocked::Other(ApiError::NotFound)));
    assert!(refused, "nor is a browser paired for them");
    assert!(!waiting.home.wizard.rooms.are_open(noah.member)[1]);
}

/// Story 9.12: a token to come back with that waits, or that a browser did all but the last step with, is over as its member
/// is refused. They have no session by then that could end, and nothing under way but that.
#[test]
fn who_is_refused_meanwhile_does_not_come_back() {
    let _alone = alone();
    for is_brought in [false, true] {
        let waiting = Waiting::new("refusing-token");
        waiting.check();
        let (core, ella, noah) = (waiting.core(), &waiting.home.ella, &waiting.noah);
        let token = waiting.comes_back_with();
        let back = is_brought.then(|| nearly_back_with(&waiting.home.wizard, core, &token, THEIRS));
        assert!(core.session(&noah.session).is_err());
        assert_eq!(core.access.reenrollment_under_way(), Some(noah.member));

        waiting.refuse(ella, &ella.session, noah.member);
        assert_eq!(core.access.reenrollment_under_way(), None);
        let ended = match &back {
            Some(back) => core
                .wait(core.access.complete_reenrollment(&back.session, nothing()))
                .map(drop),
            None => core.wait(core.access.open_reenrollment(&token)).map(drop),
        };
        let told = if is_brought {
            ENDED
        } else {
            ApiError::SetupCodeExpired
        };
        assert_eq!(ended, Err(told));
        waiting.is_shut_out(noah);
        assert!(matches!(
            waiting.begins_to_come_back(),
            Err(CannotReenroll::NotUnlocked(NotUnlocked::Other(
                ApiError::NotFound
            )))
        ));
    }
}

/// The same beside the last step, in either order: whoever came back just before is refused with what they came back with.
#[test]
fn a_refusal_beside_the_last_step_wins() {
    let _alone = alone();
    for is_first in [true, false] {
        let waiting = Waiting::new("refusing-last-step");
        waiting.check();
        let (core, ella, noah) = (waiting.core(), &waiting.home.ella, &waiting.noah);
        let token = waiting.comes_back_with();
        let back = nearly_back_with(&waiting.home.wizard, core, &token, THEIRS);
        let from = RefusedFrom::Page(waiting.handle(&ella.session));
        let (access, by, member) = (core.access.clone(), ella.member, noah.member);
        let refusal = async move { access.refuse(by, member, from).await };
        let (access, session) = (core.access.clone(), back.session.clone());
        let completion = async move {
            access
                .complete_reenrollment(&session, nothing())
                .await
                .map(drop)
        };
        let holds_what_is_known = || core.access.0.known.try_lock().is_err();
        // Each has what is known to itself up to its end, so whoever has it first is stored first.
        let release = core.hold_the_writer();
        let (refused, completed) = if is_first {
            let refusing = core.runtime.spawn(refusal);
            waiting.home.turns_until(holds_what_is_known);
            let completing = core.runtime.spawn(completion);
            drop(release);
            core.wait(async { (refusing.await.expect("ran"), completing.await.expect("ran")) })
        } else {
            let completing = core.runtime.spawn(completion);
            waiting.home.turns_until(holds_what_is_known);
            let refusing = core.runtime.spawn(refusal);
            drop(release);
            core.wait(async { (refusing.await.expect("ran"), completing.await.expect("ran")) })
        };
        assert_eq!(refused, Ok(()));
        assert_eq!(completed, if is_first { Err(ENDED) } else { Ok(()) });
        waiting.is_shut_out(noah);
        let unchecked = waiting
            .home
            .wizard
            .read(|tables| tables.unchecked_devices());
        assert!(unchecked.is_empty());
    }
}

/// The one removal of a member there is: that of somebody who was refused, at the next unlock of an adult. What a browser
/// began before brings nobody back.
#[test]
fn who_is_removed_meanwhile_does_not_come_back() {
    let _alone = alone();
    let waiting = Waiting::new("removing-reenrolling");
    waiting.check();
    let (core, ella, noah) = (waiting.core(), &waiting.home.ella, &waiting.noah);
    let token = waiting.comes_back_with();
    let back = nearly_back_with(&waiting.home.wizard, core, &token, THEIRS);
    waiting.refuse(ella, &ella.session, noah.member);
    waiting.ella_unlocks();
    waiting
        .home
        .turns_until(|| waiting.home.additions().is_empty());
    let completed = core.wait(core.access.complete_reenrollment(&back.session, nothing()));
    assert_eq!(completed.map(drop), Err(ENDED));
    waiting.home.has_nothing_of(noah.member, false);
    assert!(matches!(
        waiting.begins_to_come_back(),
        Err(CannotReenroll::NotUnlocked(NotUnlocked::Other(
            ApiError::NotFound
        )))
    ));
}

/// A refusal that was asked for is none once the session of the adult is over, nor once the one it is about was admitted:
/// then the adult is told that they have what the household shares.
#[test]
fn a_refusal_that_comes_too_late_changes_nothing() {
    let _alone = alone();
    let waiting = Waiting::new("refusing-late");
    let (core, ella, noah) = (waiting.core(), &waiting.home.ella, &waiting.noah);
    waiting.check();
    let session = core.login_on(&ella.device, &ella.soft);
    let from = RefusedFrom::Page(waiting.handle(&session));
    core.access.end_sessions_of(ella.member);
    let refused = core.wait(core.access.refuse(ella.member, noah.member, from));
    assert_eq!(refused, Err(CannotRefuse::NotTheirs));
    assert!(matches!(waiting.standing(), Some(Standing::Delay { .. })));

    waiting.pass(ADULT_VETO_DELAY);
    let session = core.login_on(&ella.device, &ella.soft);
    let prompt = waiting.begin_refusal(&session, noah.member).expect("asked");
    waiting.home.unlock(&session, PASSPHRASE).expect("unlocked");
    waiting.admits();
    let late = core.step_up(&session, &confirm(&prompt, &ella.soft));
    assert_eq!(late.map(drop), Err(ApiError::AdditionAdmitted));
    assert!(waiting.is_admitted());
}

/// D212: nobody is admitted while everything is stopped, be their key wrapped already or not. The delay goes on, and whoever
/// is due is admitted at the first unlock after an adult lifted it.
#[test]
fn nobody_is_admitted_while_everything_is_stopped() {
    let _alone = alone();
    for is_wrapped in [false, true] {
        let waiting = Waiting::new("admitting-stopped");
        waiting.check();
        waiting.pass(ADULT_VETO_DELAY - MINUTE);
        waiting.stops_everything();
        waiting.pass(2 * MINUTE);
        if is_wrapped {
            waiting.wraps_alone();
            let session = waiting.unlocked(&waiting.noah, THEIRS);
            assert!(!waiting.gives_household(&session));
        }
        let session = waiting.ella_unlocks();
        waiting.settles();
        assert_eq!(waiting.standing(), Some(Standing::Due));
        assert_eq!(waiting.is_admitted(), is_wrapped);
        assert_eq!(waiting.told_admitted(), 0);

        waiting.resumes(&session);
        waiting.settles();
        assert_eq!(waiting.standing(), Some(Standing::Due));
        waiting.ella_unlocks();
        waiting.admits();
    }
}

/// And a refusal stays possible meanwhile, as do the keys going with the next unlock.
#[test]
fn who_waits_is_refused_while_everything_is_stopped() {
    let _alone = alone();
    let waiting = Waiting::new("refusing-stopped");
    let (ella, noah) = (&waiting.home.ella, &waiting.noah);
    waiting.stops_everything();
    let session = waiting.ella_unlocks();
    waiting.refuse(ella, &session, noah.member);
    waiting.is_shut_out(noah);
    waiting.ella_unlocks();
    waiting
        .home
        .turns_until(|| waiting.home.additions().is_empty());
    waiting.home.has_nothing_of(noah.member, false);
}

/// An adult whose keys change before their unlock came to those who wait admits nobody with it: their next one does, with
/// the key they have then.
#[test]
fn a_change_of_keys_leaves_the_admission_to_the_next_unlock() {
    const NEXT: &str = "walnut harbor eleven feather";
    let _alone = alone();
    let waiting = Waiting::new("admitting-rekeyed");
    let (core, ella) = (waiting.core(), &waiting.home.ella);
    waiting.check();
    waiting.pass(ADULT_VETO_DELAY);
    let held = core.wait(core.access.0.step.lock());
    let session = waiting.ella_unlocks();
    waiting
        .home
        .turns_until(|| waiting.home.wizard.rooms.are_open(ella.member) == [true, true]);
    let by = core.admitted(&session).expect("let in");
    let asked = PassphraseChange {
        current: PASSPHRASE.to_owned(),
        chosen: NEXT.to_owned(),
        with_keys: true,
    };
    let asked = core.wait(core.access.begin_to_change_passphrase(&by, asked));
    let PassphraseNext::RecoverySecret(shown) = asked.expect("asked") else {
        panic!("the keys change");
    };
    let typed = copied(&shown);
    let prompt = core.wait(core.access.keep_new_recovery_secret(&by, &typed));
    let confirmed = confirm(&prompt.expect("kept"), &ella.soft);
    core.step_up(&session, &confirmed).expect("changed");
    drop(held);
    waiting.waits(Some(Standing::Due));
    waiting.unlocked(ella, NEXT);
    waiting.admits();
}

/// At the host the passphrase of an adult refuses them, whose keys go at once. Without it nothing changes.
#[test]
fn a_passphrase_at_the_host_takes_their_keys_at_once() {
    let _alone = alone();
    let waiting = Waiting::new("refusing-host");
    let (ella, noah) = (waiting.home.ella.member, waiting.noah.member);
    for (by, member, passphrase, why) in [
        (ella, noah, WRONG, CannotAdd::Passphrase),
        (noah, noah, THEIRS, CannotAdd::NotAMember),
        (ella, ella, PASSPHRASE, CannotAdd::NotWaiting),
    ] {
        let refused = waiting.refuse_at_host(by, member, passphrase);
        assert_eq!(refused, Err(why));
        assert!(matches!(waiting.standing(), Some(Standing::Delay { .. })));
    }
    waiting
        .core()
        .access
        .pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
    assert_eq!(waiting.refuse_at_host(ella, noah, PASSPHRASE), Ok(true));
    waiting.is_shut_out(&waiting.noah);
    waiting.home.has_nothing_of(noah, false);
    assert_eq!(waiting.told_refused(noah, ella, true, true), 1);
    let again = waiting.refuse_at_host(ella, noah, PASSPHRASE);
    assert_eq!(again, Err(CannotAdd::NotWaiting));
}

/// A Core that ended between the two files: whoever unlocks next has `core.db` say what `wrappers.db` has, be it the new
/// member or an adult.
#[test]
fn a_wrap_that_core_db_does_not_know_is_stored_at_the_next_unlock() {
    let _alone = alone();
    for is_theirs in [true, false] {
        let mut waiting = Waiting::new("admitting-crash");
        waiting.check();
        waiting.pass(ADULT_VETO_DELAY);
        waiting.wraps_alone();
        waiting.home.wizard.crash();
        if is_theirs {
            let session = waiting.unlocked(&waiting.noah, THEIRS);
            assert!(waiting.gives_household(&session));
        } else {
            waiting.ella_unlocks();
        }
        waiting.admits();
    }
}

/// And a refusal that came before `core.db` had it wins: they never had the key, and it goes from the file.
#[test]
fn a_refusal_wins_over_a_wrap_that_core_db_does_not_know() {
    let _alone = alone();
    let waiting = Waiting::new("refusing-crash");
    let (ella, noah) = (&waiting.home.ella, &waiting.noah);
    waiting.check();
    waiting.wraps_alone();
    waiting.refuse(ella, &ella.session, noah.member);
    let stored = waiting.core().access.admit_as_wrapped(noah.member);
    assert!(matches!(
        waiting.core().wait(stored),
        Ok(Admission::Refused)
    ));
    waiting.is_shut_out(noah);
    waiting.ella_unlocks();
    waiting
        .home
        .turns_until(|| waiting.home.additions().is_empty());
    waiting.home.has_nothing_of(noah.member, false);
    assert_eq!(waiting.told_admitted(), 0);
}

/// Nor does the wrap alone admit somebody who is not due: before the day is over, or once they are suspended, whatever time
/// passes after that.
#[test]
fn a_wrap_alone_admits_nobody_who_is_not_due() {
    let _alone = alone();
    let waiting = Waiting::new("admitting-wrapped");
    waiting.check();
    waiting.wraps_alone();
    let session = waiting.unlocked(&waiting.noah, THEIRS);
    assert!(!waiting.gives_household(&session));
    waiting.ella_unlocks();
    waiting.settles();
    assert!(matches!(waiting.standing(), Some(Standing::Delay { .. })));
    // Somebody else who waits beside them reads of themselves alone, and so do they.
    let zoe = waiting.adds_zoe();
    let told = waiting.pending(&zoe.session);
    let told: Vec<_> = told.iter().map(|one| one.member).collect();
    assert_eq!(told, [zoe.member]);
    assert_eq!(waiting.told_to_noah().member, waiting.noah.member);

    let (ella, noah) = (waiting.home.ella.member, waiting.noah.member);
    let suspended = waiting.home.suspend(noah, ella, PASSPHRASE);
    suspended.expect("suspended");
    // They could refuse nobody, so their suspension holds nobody else back.
    waiting.pass(ADULT_VETO_DELAY + MINUTE);
    let told = waiting.pending(&waiting.ella_unlocks());
    let of_zoe = told.iter().find(|one| one.member == zoe.member);
    let of_zoe = of_zoe.expect("they wait");
    assert_eq!(of_zoe.state, AdditionState::Unchecked);
    waiting.pass(ADULT_VETO_CAP);
    waiting.ella_unlocks();
    waiting.settles();
    assert_eq!(waiting.standing(), Some(Standing::Suspended));
    assert_eq!(waiting.told_admitted(), 0);
}

/// AC5: a public key that is not the one they enrolled with gets no key of the household, in a file that is sealed as it
/// stands, and every adult is told.
#[test]
fn a_public_key_that_was_put_in_place_of_theirs_gets_nothing() {
    let _alone = alone();
    let waiting = Waiting::new("admitting-substituted");
    waiting.check();
    waiting.pass(ADULT_VETO_DELAY);
    let hex = |id: Id| -> String {
        let bytes = id.to_bytes();
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    };
    let (ella, noah) = (hex(waiting.home.ella.member), hex(waiting.noah.member));
    let key = waiting.household_key();
    let path = waiting.core().data.join(WRAPPERS_FILE_NAME);
    let run = |sql: &str| {
        let file = crate::record::tests::open_bare(path.clone());
        file.execute_batch(sql).expect("changed");
    };
    run(&format!(
        "UPDATE member_public_keys SET public_key = (SELECT public_key FROM member_public_keys own \
         WHERE own.member_id = x'{ella}' AND own.key_kind = member_public_keys.key_kind) \
         WHERE member_id = x'{noah}';"
    ));
    let store = vilicus_storage::open_wrappers(&waiting.core().data).expect("open");
    let set = store.snapshot().expect("snapshot").set;
    let set_key = key.wrapper_set_key().expect("a key");
    let mac = set_key
        .seal(set.counter, &set.record_slices())
        .expect("sealed");
    drop(store);
    let mac: String = mac
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    run(&format!("UPDATE wrapper_set SET mac = x'{mac}';"));

    waiting.ella_unlocks();
    waiting.waits(Some(Standing::Due));
    let raised = waiting.core().access.0.alerts.raised();
    let refused = AdultsAlert::MemberKeyRefused {
        member: waiting.noah.member,
        check: MemberKeyCheck::PublicKeys,
    };
    assert!(raised.contains(&refused.into()));
}
