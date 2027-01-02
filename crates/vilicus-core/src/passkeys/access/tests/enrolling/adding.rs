//! Story 9.5: another adult is enrolled on the passphrase of one there is, and of nobody else (AC1 to AC7).

use vilicus_crypto::admit_derivation;
use vilicus_proto::admin::{AdminToken, Adult, HostEnrollment, MemberToSuspend};
use vilicus_proto::client::{
    LockScope, NamedMember, PasskeyToRemove, PassphraseChange, RetypedGroups, UnlockRequest,
};
use vilicus_proto::one_time_token::OneTimeToken;
use vilicus_storage::{AdditionRow, HouseholdAccess};
use vilicus_types::{ARGON2ID_CONCURRENCY_LIMIT, ONE_TIME_TOKEN_LIFETIME, PASSPHRASE_BACKOFF_MAX};

use super::*;
use crate::keys::tests::secret_text;
use crate::member_keys::{FIRST_HOUSEHOLD_KEY_VERSION, LastConfirmedVersion, receive_with_set};
use crate::member_list;
use crate::passkeys::access::adding::{Adding, CannotAdd, is_taken};
use crate::passkeys::access::suspending::CannotSuspend;
use crate::passkeys::access::tests::streams;
use crate::passkeys::access::unchecked::{UNCHECKED_SESSION, Unchecked};
use crate::sockets::admin::AdminRefused;
use crate::unlock::FirstFactor;

mod admitting;

const WRONG: &str = "quartz umbrella ninety candle";

/// The passphrase of the one who is added.
const THEIRS: &str = "seven brown geese over the lake";

/// The refusal of a browser whose token, and all that came of it, is over.
const ENDED: ApiError = ApiError::SetupSessionEnded;

fn noah_by_name() -> NewMember {
    NewMember {
        name: " Noah ".to_owned(),
        language: Language::English,
    }
}

fn zoe() -> NewMember {
    NewMember {
        name: "Zoe".to_owned(),
        ..noah_by_name()
    }
}

/// A household of one adult, who is unlocked.
struct Home {
    wizard: Wizard,
    ella: Newcomer,
}

impl Home {
    fn new(label: &str) -> Self {
        let wizard = Wizard::new(label);
        let ella = wizard.nearly(2);
        let finished = wizard.finish(&ella, &wizard.made.reference());
        finished.expect("enrolled");
        wizard.has_partitions(ella.member, true);
        Self { wizard, ella }
    }

    fn core(&self) -> &Core {
        self.wizard.core()
    }

    fn add_by(&self, by: Id, new: NewMember, passphrase: &str) -> Result<AdminToken, CannotAdd> {
        let owed = self.wizard.made.entry();
        let access = &self.core().access;
        let begun = access.add_adult(by, new, secret_text(passphrase), owed);
        self.core().wait(begun).map(|(member, token)| {
            assert_eq!(self.held(), Some(member));
            token
        })
    }

    fn add(&self) -> Result<AdminToken, CannotAdd> {
        self.add_by(self.ella.member, noah_by_name(), PASSPHRASE)
    }

    fn token(&self) -> SetupCode {
        SetupCode {
            code: self.add().expect("a token").token.to_text(),
        }
    }

    /// Someone whom Ella adds, with a passkey, the number `number`.
    fn added(&self, number: u8) -> Newcomer {
        let held = self.wizard.bring(&self.token()).expect("opened").secret;
        self.wizard.newcomer_on(&held, number)
    }

    /// The same, who has everything but the reference of the test.
    fn nearly(&self, number: u8) -> Newcomer {
        let noah = self.added(number);
        self.goes_on(&noah);
        noah
    }

    fn goes_on(&self, noah: &Newcomer) {
        let wizard = &self.wizard;
        wizard.passphrase(noah, THEIRS).expect("taken");
        let shown = wizard.secret(noah).expect("shown");
        wizard.keep(noah, &copied(&shown)).expect("kept");
        wizard.test(noah).expect("sent");
    }

    fn ends(&self, noah: &Newcomer) -> Result<SessionState, ApiError> {
        self.wizard.finish(noah, &self.wizard.made.reference())
    }

    fn additions(&self) -> Vec<AdditionRow> {
        self.wizard.read(|tables| tables.additions())
    }

    /// Whom the Core holds an addition of.
    fn held(&self) -> Option<Id> {
        self.core().access.state().adding.member()
    }

    fn stands(&self) -> Result<HostEnrollment, CannotAdd> {
        let access = &self.core().access;
        let told = self.core().wait(access.may_add_adult());
        told.map(|told| told.stands)
    }

    /// Whom nobody checked yet, as root is told.
    fn unchecked(&self) -> Vec<Adult> {
        let access = &self.core().access;
        let told = self.core().wait(access.may_add_adult());
        told.expect("told").unchecked
    }

    /// Root says that `member` is the person who was named.
    fn checks(&self, member: Id) -> Result<(), CannotAdd> {
        let owed = self.wizard.made.entry();
        let access = &self.core().access;
        self.core()
            .wait(access.added_member_is_checked(member, owed))
    }

    /// Root had the Gateway started again, and the sessions of `member` end.
    fn signs_out(&self, member: Id) {
        let access = &self.core().access;
        let signed_out = self.core().wait(access.sign_added_member_out(member));
        assert_eq!(signed_out, Ok(()));
        self.core().clocks.pass(Duration::from_millis(1));
    }

    fn suspend(&self, member: Id, by: Id, passphrase: &str) -> Result<(), CannotSuspend> {
        self.suspend_as(member, by, passphrase, false)
    }

    fn suspend_as(
        &self,
        member: Id,
        by: Id,
        passphrase: &str,
        leaves_nobody: bool,
    ) -> Result<(), CannotSuspend> {
        let owed = self.wizard.made.entry();
        let asked = MemberToSuspend {
            member,
            by,
            leaves_nobody,
        };
        let access = &self.core().access;
        self.core()
            .wait(access.suspend_member(asked, secret_text(passphrase), owed))
    }

    /// What is known is read from `core.db` again.
    fn forgets_what_is_known(&self) {
        let access = &self.core().access;
        self.core()
            .wait(async { *access.0.known.lock().await = None });
    }

    /// What `wrappers.db` has of the household for `member`. The Core may be about to close the file, which nobody reads
    /// for a moment then.
    fn access_of(&self, member: Id) -> Option<HouseholdAccess> {
        let deadline = std::time::Instant::now() + LONG;
        loop {
            let read = Wrappers::open(&self.core().data)
                .and_then(|wrappers| wrappers.own_household_records(member));
            match read {
                Ok(records) => return records.access,
                Err(error) => assert!(std::time::Instant::now() < deadline, "{error}"),
            }
            std::thread::sleep(MOMENT);
        }
    }

    fn lock(&self, session: &SessionSecret) {
        let core = self.core();
        let by = core.admitted(session).expect("let in");
        core.wait(async { core.access.lock(&by, &LockScope::OwnData) });
    }

    fn unlock(&self, session: &SessionSecret, passphrase: &str) -> Result<SessionState, ApiError> {
        self.unlock_for(session, passphrase, 60)
    }

    fn unlock_for(
        &self,
        session: &SessionSecret,
        passphrase: &str,
        minutes: u16,
    ) -> Result<SessionState, ApiError> {
        let core = self.core();
        let by = core.admitted(session)?;
        let asked = UnlockRequest {
            passphrase: passphrase.to_owned(),
            minutes,
        };
        core.wait(core.access.unlock(&by, asked))
    }

    /// How often the adults were told that the addition of `member` is over.
    fn told_of_the_end(&self, member: Id) -> usize {
        let by = self.ella.member;
        self.told(&AdultsAlert::AdditionEnded { member, by }.into())
    }

    fn told(&self, alert: &Alert) -> usize {
        let core_db = self.core().core_db.get().expect("open");
        let queued = self.core().wait(core_db.alerts()).expect("read");
        queued.iter().filter(|one| one.alert == *alert).count()
    }

    /// Has the main loop of the Core turn until `is_so`.
    fn turns_until(&self, is_so: impl Fn() -> bool) {
        let core = self.core();
        let deadline = std::time::Instant::now() + LONG;
        while !is_so() {
            assert!(std::time::Instant::now() < deadline, "never");
            core.access.turn(core.runtime.handle());
            core.wait(async { tokio::time::sleep(MOMENT).await });
        }
    }

    /// Ella is the only member, and nothing of `member` is stored; `has_row` says whether `wrappers.db` waits for the next
    /// unlock of an adult.
    fn has_nothing_of(&self, member: Id, has_row: bool) {
        let ids: Vec<Id> = self.wizard.members().iter().map(|row| row.id).collect();
        assert_eq!(ids, [self.ella.member]);
        assert_eq!((self.additions(), self.held()), (Vec::new(), None));
        let left = self.wizard.read(move |tables| {
            Ok((
                tables.enrollment_intent()?.is_none(),
                tables.household_key_version(member)?,
                tables.passkeys()?.iter().any(|row| row.member == member),
                tables.devices()?.iter().any(|row| row.member == member),
            ))
        });
        assert_eq!(left, (true, None, false, false));
        assert_eq!(self.wizard.counter().intended, None);
        let row = self.access_of(member);
        let is_awaiting = matches!(row, Some(HouseholdAccess::AwaitingEnrollment { .. }));
        assert_eq!((row.is_some(), is_awaiting), (has_row, has_row));
    }

    /// `noah` is a member who waits for the key of the household, and was told of once.
    fn has_all_of(&self, noah: &Newcomer) {
        let member = noah.member;
        let by = self.ella.member;
        let rows = self.wizard.members();
        assert_eq!(rows.len(), 2);
        let own = rows.iter().find(|row| row.id == member).expect("there");
        assert_eq!((&*own.name, own.language), ("Noah", Language::English));
        let stored = self.wizard.read(move |tables| {
            let passkeys = tables.passkeys()?.into_iter();
            let devices = tables.devices()?.into_iter();
            Ok((
                tables.enrollment_intent()?.is_none(),
                tables.household_key_version(member)?,
                passkeys.filter(|row| row.member == member).count(),
                devices.filter(|row| row.member == member).count(),
                tables.push_destinations()?.len(),
            ))
        });
        assert_eq!(stored, (true, Some(1), 1, 1, 3));
        let [addition] = &*self.additions() else {
            panic!("one waits");
        };
        assert_eq!((addition.member, addition.added_by), (member, by));
        assert!(addition.enrolled.is_some() && !addition.is_checked);
        let [waits, enrolled] =
            [addition.waits_since, addition.enrolled].map(|at| at.map(|at| at.wall));
        assert_eq!(waits, enrolled);
        let access = self.access_of(member);
        assert!(matches!(
            access,
            Some(HouseholdAccess::AwaitingHouseholdKey { .. })
        ));
        let counter = self.wizard.counter();
        assert_eq!(counter.intended, None);
        let wrappers = Wrappers::open(&self.core().data).expect("opened");
        assert_eq!(counter.confirmed, Some(wrappers.counter().expect("read")));
        let added = AdultsAlert::AdultAdded {
            member,
            by,
            passkeys: 1,
            devices: 1,
        };
        assert_eq!(self.told(&added.into()), 1);
        // The administrator is told of the first member alone.
        for from_host in [true, false] {
            let to_admin = InstanceAdminAlert::MemberEnrolled { member, from_host };
            assert_eq!(self.told(&to_admin.into()), 0);
        }
        assert_eq!(self.told_of_the_end(member), 0);
    }
}

fn has_household(state: &SessionState) -> bool {
    match &state.account {
        Account::Member(own) => own.has_household,
        Account::Administrator => panic!("the administrator"),
    }
}

/// AC2, AC3 and AC4: from the passphrase of an adult to another one, who is unlocked with their own data and without that of
/// the household. What is stored says since when they wait, and who added them.
#[test]
fn an_adult_is_added_whole() {
    let _alone = alone();
    let mut home = Home::new("adding-whole");
    let given = home.add().expect("a token");
    assert_eq!(given.seconds_left, ONE_TIME_TOKEN_LIFETIME.as_secs());
    assert_eq!(home.stands(), Ok(HostEnrollment::Waiting));
    let member = home.held().expect("held");
    assert!(matches!(
        home.access_of(member),
        Some(HouseholdAccess::AwaitingEnrollment { .. })
    ));
    let token = SetupCode {
        code: given.token.to_text(),
    };
    let passed = Duration::from_secs(60);
    home.core().clocks.pass(passed);
    let opened = home.wizard.bring(&token).expect("opened");
    let seconds = |left: Duration| u16::try_from(left.as_secs()).expect("short");
    let left = seconds(ONE_TIME_TOKEN_LIFETIME - passed);
    let named = NamedMember {
        member: NewMember {
            name: "Noah".to_owned(),
            ..noah_by_name()
        },
        seconds_left: Some(left),
    };
    assert_eq!(opened.named, named);
    // A page that is loaded again is told the same.
    let access = &home.core().access;
    let asked = home
        .core()
        .wait(access.begin_host_enrollment(&opened.secret));
    let asked = asked.expect("asked");
    assert_eq!(
        (asked.name.as_deref(), asked.seconds_left),
        (Some("Noah"), Some(left))
    );
    assert_eq!(home.stands(), Ok(HostEnrollment::InUse));
    let noah = home.wizard.newcomer_on(&opened.secret, 3);
    assert_eq!(noah.member, member);
    assert_eq!(home.stands(), Ok(HostEnrollment::Enrolling));
    home.core().clocks.pass(passed);
    let state = home.core().session(&noah.session).expect("lasts");
    let later = seconds(ONE_TIME_TOKEN_LIFETIME - 2 * passed);
    assert_eq!(state.enrollment_seconds_left, Some(later));
    assert!(!has_household(&state));
    home.goes_on(&noah);
    // Nothing of them is a member before the reference.
    assert_eq!(home.wizard.members().len(), 1);

    let state = home.ends(&noah).expect("enrolled");
    assert_eq!(state.enrollment_seconds_left, None);
    assert!(state.enrollment.is_none() && !has_household(&state));
    assert!(name_and_language(&state).2.is_some(), "usable at once");
    home.has_all_of(&noah);
    let is_own_open = |member: Id| home.wizard.rooms.are_open(member)[1];
    home.turns_until(|| is_own_open(member));
    // It is Ella's window that the household is open for.
    home.lock(&home.ella.session);
    home.turns_until(|| home.wizard.rooms.are_open(member) == [false, true]);
    let entries = home.wizard.actions_of(member);
    for action in [
        "member.enroll_from_host",
        "member.add_device",
        "member.unlock",
    ] {
        let times = entries.iter().filter(|one| *one == action).count();
        assert_eq!(times, 1, "{action}");
    }
    let authorized = "member.authorize_addition".to_owned();
    assert!(
        home.wizard
            .actions_of(home.ella.member)
            .contains(&authorized)
    );

    // They sign in and unlock like anybody, still without the household, and nobody is alarmed.
    for partition in [Partition::Member(member), Partition::Household] {
        let closing = home.wizard.rooms.execution.close_partition(partition, LONG);
        home.core().wait(closing.finished());
    }
    home.wizard.crash();
    home.signs_out(member);
    let session = home.core().login_on(&noah.device, &noah.soft);
    let state = home.unlock(&session, THEIRS).expect("unlocked");
    assert!(!has_household(&state) && name_and_language(&state).2.is_some());
    home.turns_until(|| home.wizard.rooms.are_open(member) == [false, true]);
    let raised = home.core().access.0.alerts.raised();
    let refused = Alert::from(AdultsAlert::WrappersRefused);
    assert!(!raised.contains(&refused), "{raised:?}");
    home.has_all_of(&noah);
}

/// Story 11.8: the instance admin hears of who was added, and sees that they wait to be admitted. Their own data is
/// unlocked all the same, and a suspension does not admit them.
#[test]
fn the_instance_admin_sees_who_waits_to_be_admitted() {
    let _alone = alone();
    let home = Home::new("adding-listed");
    let noah = home.nearly(3);
    let (core, admin) = (home.core(), home.wizard.made.login());
    let by = core.admitted(&admin).expect("let in");
    let stream = core.access.open_stream(&by).expect("opened").stream;
    let shown = || {
        let told = core.wait(member_list::list(&core.access, &by));
        let members = told.expect("told").members.into_iter();
        let states = members.map(|one| {
            let states = [one.is_unlocked, one.is_suspended, one.is_waiting];
            (one.name, states)
        });
        states.collect::<Vec<_>>()
    };
    let ella = ("Ella".to_owned(), [true, false, false]);
    assert_eq!(shown(), std::slice::from_ref(&ella));
    home.ends(&noah).expect("enrolled");
    assert_eq!(core.told(&[streams::held(stream, 0)]).len(), 1);
    let waits = |is_unlocked, is_suspended| {
        let noah = ("Noah".to_owned(), [is_unlocked, is_suspended, true]);
        [ella.clone(), noah]
    };
    assert_eq!(shown(), waits(true, false));
    home.checks(noah.member).expect("checked");
    assert_eq!(shown(), waits(true, false));
    let suspended = home.suspend(noah.member, home.ella.member, PASSPHRASE);
    suspended.expect("suspended");
    assert_eq!(shown(), waits(false, true));
}

/// AC1: without the passphrase of an adult there is no token and nothing is stored, and each try is in the audit log. After
/// a wrong one the next waits, the right one included.
#[test]
fn nobody_is_added_without_the_passphrase_of_an_adult() {
    let _alone = alone();
    let home = Home::new("adding-wrong");
    let (ella, counter) = (home.ella.member, home.wizard.counter());
    let wrong = home.add_by(ella, noah_by_name(), WRONG).map(drop);
    assert_eq!(wrong, Err(CannotAdd::Passphrase));
    let access = &home.core().access;
    access.put_delays_off_for_tests(LONG * 60);
    assert_eq!(home.add().map(drop), Err(CannotAdd::TooSoon));
    assert_eq!((home.additions(), home.held()), (Vec::new(), None));
    assert_eq!(home.wizard.counter(), counter);
    // Who was refused does not wait for the entry of it.
    let tried = || -> Vec<_> {
        let entries = home.core().writer.entries().into_iter();
        entries
            .filter(|entry| entry.action.as_str() == "member.authorize_addition")
            .map(|entry| (entry.member, entry.outcome == AuditOutcome::Done))
            .collect()
    };
    home.turns_until(|| tried().len() >= 2);
    assert_eq!(tried(), [(Some(ella), false); 2]);
    // It holds back nobody in a browser.
    home.unlock(&home.ella.session, PASSPHRASE)
        .expect("extended");
    access.pass_delays_for_tests(LONG * 120);
    home.add().expect("a token");
}

/// AC1 and AC5: only a member adds one, and neither the administrator nor somebody who is unknown is one. A name that would
/// be refused, or is taken, costs no try.
#[test]
fn only_a_member_adds_an_adult() {
    let _alone = alone();
    let home = Home::new("adding-by-whom");
    let ella = home.ella.member;
    let admin = home.wizard.made.row().member;
    for by in [admin, new_id()] {
        let refused = home.add_by(by, noah_by_name(), PASSPHRASE).map(drop);
        assert_eq!(refused, Err(CannotAdd::NotAMember));
    }
    for (name, why) in [
        (" ", CannotAdd::Name),
        ("Ella", CannotAdd::NameTaken),
        (" eLLa ", CannotAdd::NameTaken),
    ] {
        let new = NewMember {
            name: name.to_owned(),
            ..noah_by_name()
        };
        let refused = home.add_by(ella, new, WRONG).map(drop);
        assert_eq!(refused, Err(why), "{name:?}");
    }
    let told = home.core().wait(home.core().access.may_add_adult());
    let told = told.expect("told");
    let ids: Vec<Id> = told.adults.iter().map(|one| one.id).collect();
    assert_eq!((ids, told.stands), (vec![ella], HostEnrollment::Nothing));
    assert_eq!(told.unchecked, []);
    home.add().expect("the first try");

    // Where there is no member yet, there is nobody whose passphrase it could be.
    let empty = Wizard::new("adding-by-nobody");
    let access = &empty.core().access;
    let told = empty.core().wait(access.may_add_adult()).map(drop);
    assert_eq!(told, Err(CannotAdd::NoMember));
    let (typed, owed) = (secret_text(&empty.code), empty.made.entry());
    let added = access.add_adult(empty.made.row().member, noah_by_name(), typed, owed);
    let refused = empty.core().wait(added).map(drop);
    assert_eq!(refused, Err(CannotAdd::NoMember));
}

/// The first member whom root had enrolled is checked before they add anybody: it may be somebody else's passphrase.
#[test]
fn a_first_member_whom_nobody_checked_adds_nobody() {
    let _alone = alone();
    let wizard = Wizard::new("adding-first-unchecked");
    let held = wizard.bring(&wizard.token()).expect("opened").secret;
    let ella = wizard.newcomer_on(&held, 2);
    wizard.goes_on(&ella);
    let finished = wizard.finish(&ella, &wizard.made.reference());
    finished.expect("enrolled");
    let home = Home { wizard, ella };
    assert_eq!(home.add().map(drop), Err(CannotAdd::FirstUnchecked));
    assert_eq!(home.stands(), Err(CannotAdd::FirstUnchecked));
    let owed = home.wizard.made.entry();
    let checked = home.core().access.first_member_is_checked(owed);
    assert_eq!(home.core().wait(checked), Ok(true));
    home.add().expect("a token");
}

/// AC6: another token asks nobody for anything and ends nothing. The right one is good once, and its browser alone goes on.
#[test]
fn only_the_token_that_was_given_goes_on() {
    let _alone = alone();
    let home = Home::new("adding-token");
    let wizard = &home.wizard;
    let token = home.token();
    let other = SetupCode {
        code: OneTimeToken::from_bytes([7; 16]).to_text(),
    };
    let refused = |token: &SetupCode| wizard.bring(token).map(drop).expect_err("refused");
    assert_eq!(refused(&other), ApiError::SetupCodeRefused);
    let mistyped = SetupCode {
        code: "x".to_owned(),
    };
    assert_eq!(refused(&mistyped), ApiError::SetupCodeMistyped);
    let held = wizard.bring(&token).expect("opened").secret;
    assert_eq!(refused(&token), ApiError::SetupCodeUsed);
    let admin = wizard.made.login();
    let (made, ..) = wizard.make(&held, 3);
    for session in [&admin, &home.ella.session] {
        assert_eq!(wizard.passkey_on(session).map(drop), Err(ENDED));
        assert_eq!(wizard.send(session, made.clone()).map(drop), Err(ENDED));
    }
    // AC5: nor does the administrator begin an enrollment beside it.
    let begun = wizard.begin(&admin, noah_by_name()).map(drop);
    assert_eq!(begun, Err(ApiError::NotFound));
    wizard.send(&held, made).expect("opened");
}

/// AC6 and AC7: the time is over wherever the enrollment is, whatever the page did meanwhile, and counts from the command.
/// What was prepared is taken out of both files, and the adults are told once.
#[test]
fn an_addition_ends_with_its_time() {
    let _alone = alone();
    let home = Home::new("adding-time");
    let wizard = &home.wizard;
    let clocks = &home.core().clocks;
    let second = Duration::from_secs(1);
    // Before the token is brought.
    let token = home.token();
    let member = home.held().expect("held");
    clocks.pass(ONE_TIME_TOKEN_LIFETIME - second);
    assert_eq!(home.stands(), Ok(HostEnrollment::Waiting));
    clocks.pass(second);
    let late = wizard.bring(&token).map(drop);
    assert_eq!(late, Err(ApiError::SetupCodeExpired));
    home.turns_until(|| home.access_of(member).is_none());
    home.turns_until(|| home.additions().is_empty());
    home.has_nothing_of(member, false);
    assert_eq!(home.told_of_the_end(member), 1);

    // A browser that brought it, and one whose passkey is made: they are at the last step.
    for is_nearly in [false, true] {
        let held = wizard.bring(&home.token()).expect("opened").secret;
        let member = home.held().expect("held");
        clocks.pass(ONE_TIME_TOKEN_LIFETIME / 2);
        let noah = is_nearly.then(|| {
            let noah = wizard.newcomer_on(&held, 3);
            home.goes_on(&noah);
            noah
        });
        // Their session is fresh, and lasts longer than what is left.
        clocks.pass(ONE_TIME_TOKEN_LIFETIME / 2);
        let refused = match &noah {
            Some(noah) => (home.ends(noah).map(drop), ApiError::SessionEnded),
            None => (wizard.passkey_on(&held).map(drop), ENDED),
        };
        assert_eq!(refused.0, Err(refused.1));
        home.turns_until(|| home.access_of(member).is_none() && home.additions().is_empty());
        home.has_nothing_of(member, false);
        assert_eq!(home.told_of_the_end(member), 1);
    }
    let noah = home.nearly(4);
    home.ends(&noah).expect("enrolled");
    home.has_all_of(&noah);
}

/// D194: the time runs on the clock that nobody sets. A wall clock that jumps lengthens nothing.
#[test]
fn a_clock_that_is_set_back_gives_no_more_time() {
    let _alone = alone();
    let home = Home::new("adding-clock");
    // Unlocked or not, it is the time of the command that counts.
    home.lock(&home.ella.session);
    let noah = home.nearly(3);
    let clocks = &home.core().clocks;
    clocks.move_wall(-HOUR_MILLIS);
    clocks.pass(ONE_TIME_TOKEN_LIFETIME);
    assert_eq!(home.ends(&noah).map(drop), Err(ApiError::SessionEnded));
    home.turns_until(|| home.additions().is_empty());
    assert_eq!(home.wizard.members().len(), 1);
}

/// AC7: once the adult who adds them is locked, by hand or as their window ends, the token enrolls nobody. The row stays in
/// `wrappers.db`, for which the key is gone, until an adult unlocks.
#[test]
fn a_lock_ends_the_addition() {
    let _alone = alone();
    let home = Home::new("adding-locked");
    // A window that ends before the token does.
    const MINUTES: u16 = 5;
    for by_hand in [true, false] {
        let session = home.core().login_on(&home.ella.device, &home.ella.soft);
        home.unlock_for(&session, PASSPHRASE, MINUTES)
            .expect("unlocked");
        let noah = home.nearly(3);
        if by_hand {
            home.lock(&session);
        } else {
            let window = Duration::from_secs(u64::from(MINUTES) * 60);
            home.core().clocks.pass(window);
        }
        assert_eq!(home.ends(&noah).map(drop), Err(ApiError::SessionEnded));
        home.turns_until(|| home.additions().is_empty());
        home.has_nothing_of(noah.member, true);
        assert_eq!(home.told_of_the_end(noah.member), 1);
        let session = home.core().login_on(&home.ella.device, &home.ella.soft);
        home.unlock(&session, PASSPHRASE).expect("unlocked");
        home.has_nothing_of(noah.member, false);
    }
}

/// Story 9.9: `wrappers.db` is sealed under a key that comes of the one of the household, so whoever waits for that
/// changes neither their passphrase nor their keys. They are told so before a try is spent, and nothing is stored.
#[test]
fn an_adult_who_waits_changes_no_keys() {
    let _alone = alone();
    let home = Home::new("adding-changes");
    let core = home.core();
    let noah = home.nearly(3);
    home.ends(&noah).expect("enrolled");
    let by = core.admitted(&noah.session).expect("let in");
    let counter = home.wizard.counter();
    for with_keys in [false, true].into_iter().cycle().take(6) {
        let asked = PassphraseChange {
            current: WRONG.to_owned(),
            chosen: "walnut harbor eleven feather".to_owned(),
            with_keys,
        };
        let refused = core.wait(core.access.begin_to_change_passphrase(&by, asked));
        assert_eq!(refused.map(drop), Err(ApiError::NotAdmitted));
    }
    let typed = RetypedGroups { groups: Vec::new() };
    let refused = core.wait(core.access.keep_new_recovery_secret(&by, &typed));
    assert_eq!(refused.map(drop), Err(ApiError::NotAdmitted));
    assert_eq!(home.wizard.counter(), counter);
    let intents = home.wizard.read(|tables| tables.passphrase_intents());
    assert_eq!(intents.len(), 0);
    // No try was spent, and no wait is due.
    home.lock(&noah.session);
    home.unlock(&noah.session, THEIRS).expect("unlocked");
}

/// D207, point 9: root checks the passkey that is there, so it stays as it is until they did. Ella, whom nobody checks,
/// is not held up by it.
#[test]
fn an_adult_whom_nobody_checked_keeps_their_passkey() {
    let _alone = alone();
    let home = Home::new("adding-passkeys");
    let core = home.core();
    let noah = home.nearly(3);
    home.ends(&noah).expect("enrolled");
    let by = core.admitted(&noah.session).expect("let in");
    let begun = || core.wait(core.access.begin_passkey(&by)).map(drop);
    let being_checked = Err(ApiError::AccountBeingChecked);
    assert_eq!(begun(), being_checked);
    let removed = core.asks_to_remove(&noah.session, &noah.soft);
    assert_eq!(removed.map(drop), being_checked);
    let asked = PasskeyToRemove {
        credential: ByteString(noah.soft.credential_id.clone()),
    };
    let removed = core.access.remove_passkey(by.handle, noah.member, asked);
    assert_eq!(core.wait(removed), being_checked);
    let of_ella = core.admitted(&home.ella.session).expect("let in");
    core.wait(core.access.begin_passkey(&of_ella))
        .expect("begun");

    home.checks(noah.member).expect("checked");
    assert_eq!(begun(), Ok(()));
    let removed = core.asks_to_remove(&noah.session, &noah.soft);
    assert_eq!(removed.map(drop), Err(ApiError::PasskeyLast));
}

/// An unlock read `wrappers.db` while somebody was being added, and goes on once they have enrolled: they are held no more,
/// and keep their keys all the same. The row of somebody who never enrolled goes.
#[test]
fn an_unlock_that_read_the_file_before_an_enrollment_leaves_its_keys() {
    let _alone = alone();
    let home = Home::new("adding-read-before");
    let core = home.core();
    let access = &core.access;
    let noah = home.nearly(3);
    let read = || {
        let factor = FirstFactor::at_host(home.ella.member);
        let opened = access.open_dek(home.ella.member, factor, secret_text(PASSPHRASE));
        let (wrappers, opened, _in_flight) =
            core.wait(opened).map_err(|_| "refused").expect("opened");
        let last = LastConfirmedVersion::Known(FIRST_HOUSEHOLD_KEY_VERSION);
        receive_with_set(&wrappers, home.wizard.counter().confirmed, last, &opened)
            .expect("received")
    };
    let (household_key, set) = read();
    assert_eq!(access.left_in(&set), []);
    home.ends(&noah).expect("enrolled");
    let left = access.left_in(&set);
    assert_eq!(left, [noah.member]);
    assert!(core.wait(access.remove_left(household_key, left)).is_some());
    home.has_all_of(&noah);
    home.lock(&noah.session);
    let state = home.unlock(&noah.session, THEIRS).expect("unlocked");
    assert!(!has_household(&state));

    home.checks(noah.member).expect("checked");
    home.add_by(home.ella.member, zoe(), PASSPHRASE)
        .expect("a token");
    let zoe = home.held().expect("held");
    let (household_key, set) = read();
    // What a lock leaves.
    access.state().adding = Adding::default();
    assert_eq!(access.left_in(&set), [zoe]);
    assert!(
        core.wait(access.remove_left(household_key, vec![zoe]))
            .is_some()
    );
    assert_eq!(home.access_of(zoe), None);
    assert!(home.access_of(noah.member).is_some());
}

/// Who is held is asked as what is known is read, and the additions of all others are forgotten after that. Nobody begins
/// to be added in between.
#[test]
fn nobody_begins_to_be_added_while_what_is_known_is_read() {
    let _alone = alone();
    let home = Home::new("adding-known");
    let core = home.core();
    let access = core.access.clone();
    let cost = crate::unlock::current_cost().expect("cost");
    let slots = [(); ARGON2ID_CONCURRENCY_LIMIT].map(|()| {
        let admitted = async { admit_derivation(&cost, tokio::time::sleep).await };
        core.wait(admitted).expect("a slot")
    });
    let (typed, owed) = (secret_text(PASSPHRASE), home.wizard.made.entry());
    let (adding, by) = (core.access.clone(), home.ella.member);
    let mut added =
        Box::pin(async move { adding.add_adult(by, noah_by_name(), typed, owed).await });
    let runtime = &home.wizard.rooms.runtime;
    let mut goes_on_for =
        |time| runtime.block_on(async { tokio::time::timeout(time, &mut added).await.is_err() });
    // Until it waits for a slot, past all that is looked at before the passphrase.
    while !access.0.unlocks.is_in_flight_for_tests(by) {
        assert!(goes_on_for(MOMENT));
    }
    // The part of a reading that asked who is held, and did not forget the others yet.
    let known = core.wait(access.0.known.lock());
    assert_eq!(home.held(), None);
    drop(slots);
    assert!(goes_on_for(Duration::from_secs(2)));
    assert_eq!(home.held(), None);
    drop(known);
    runtime.block_on(added).expect("a token");
    assert_eq!(home.additions().len(), 1);
    assert_eq!(home.told_of_the_end(home.held().expect("held")), 0);
}

/// The adult is locked while their passphrase is looked at: there is no token, and nothing is left of the try.
#[test]
fn a_lock_while_the_passphrase_is_looked_at_gives_no_token() {
    let _alone = alone();
    let home = Home::new("adding-late-lock");
    let core = home.core();
    let cost = crate::unlock::current_cost().expect("cost");
    // The derivation waits for a slot of the limiter.
    let slots = [(); ARGON2ID_CONCURRENCY_LIMIT].map(|()| {
        let admitted = async { admit_derivation(&cost, tokio::time::sleep).await };
        core.wait(admitted).expect("a slot")
    });
    let (access, by) = (core.access.clone(), home.ella.member);
    let (typed, owed) = (secret_text(PASSPHRASE), home.wizard.made.entry());
    let added = in_flight(&home.wizard.rooms.runtime, &core.access, by, async move {
        access.add_adult(by, noah_by_name(), typed, owed).await
    });
    home.lock(&home.ella.session);
    drop(slots);
    let refused = home.wizard.rooms.runtime.block_on(added).map(drop);
    assert_eq!(refused, Err(CannotAdd::Locked));
    assert_eq!((home.additions(), home.held()), (Vec::new(), None));
    assert_eq!(home.wizard.counter().intended, None);
    home.add().expect("a token");
}

/// AC7: one is added at a time. Root ends the one that is under way, wherever it is, and nobody has to be told.
#[test]
fn one_adult_is_added_at_a_time() {
    let _alone = alone();
    let home = Home::new("adding-one");
    let cancel = || {
        let owed = home.wizard.made.entry();
        home.core().wait(home.core().access.cancel_addition(owed))
    };
    assert_eq!(cancel(), Err(CannotAdd::NotUnderWay));
    let token = home.token();
    let first = home.held().expect("held");
    assert_eq!(home.add().map(drop), Err(CannotAdd::UnderWay));
    assert_eq!(home.held(), Some(first));
    assert_eq!(cancel(), Ok(()));
    home.has_nothing_of(first, false);
    let refused = home.wizard.bring(&token).map(drop);
    assert_eq!(refused, Err(ApiError::SetupCodeExpired));

    let noah = home.nearly(3);
    assert_eq!(home.add().map(drop), Err(CannotAdd::UnderWay));
    assert_eq!(cancel(), Ok(()));
    assert_eq!(home.ends(&noah).map(drop), Err(ApiError::SessionEnded));
    home.has_nothing_of(noah.member, false);
    for member in [first, noah.member] {
        assert_eq!(home.told_of_the_end(member), 0);
    }
    assert_eq!(home.stands(), Ok(HostEnrollment::Nothing));
}

/// AC7: a Core that starts again holds no addition. `core.db` forgets it at once and says so, and `wrappers.db` at the next
/// unlock of an adult.
#[test]
fn a_restart_ends_the_addition() {
    let _alone = alone();
    let mut home = Home::new("adding-restart");
    let noah = home.nearly(3);
    home.wizard.crash();
    assert!(home.ends(&noah).is_err());
    assert_eq!(home.stands(), Ok(HostEnrollment::Nothing));
    home.has_nothing_of(noah.member, true);
    assert_eq!(home.told_of_the_end(noah.member), 1);
    home.wizard.crash();
    assert_eq!(home.stands(), Ok(HostEnrollment::Nothing));
    assert_eq!(home.told_of_the_end(noah.member), 1);
    let session = home.core().login_on(&home.ella.device, &home.ella.soft);
    home.unlock(&session, PASSPHRASE).expect("unlocked");
    home.has_nothing_of(noah.member, false);
    let noah = home.nearly(4);
    home.ends(&noah).expect("enrolled");
    home.has_all_of(&noah);
}

/// AC3: `core.db` has the version of the household key that they are committed to before `wrappers.db` has the commitment,
/// in the place of any other. A crash between the two leaves neither.
#[test]
fn a_crash_before_the_keys_of_an_added_adult_leaves_nothing() {
    let _alone = alone();
    let mut home = Home::new("adding-crash-intent");
    let noah = home.nearly(3);
    let member = noah.member;
    home.wizard
        .read(move |tables| tables.replace_household_key_version(member, 9));
    let core = home.core();
    let by = core.admitted(&noah.session).expect("lasts");
    home.wizard.confirms_the_destination(&noah);
    let (intent, ..) = core.access.whole(&by, at_once(noon())).expect("whole");
    let counter = home.wizard.counter().confirmed.expect("written");
    let also = core.access.also_intended(intent, 1);
    let core_db = core.core_db.get().expect("open");
    let intended = core.wait(core_db.intend_wrapper_write_with(counter, also));
    drop(intended.expect("stored").expect("may be stored"));
    let version = move |tables: &CoreTables<'_>| tables.household_key_version(member);
    assert_eq!(home.wizard.read(version), Some(1));
    assert_eq!(home.wizard.counter().intended, Some(counter + 1));
    assert!(matches!(
        home.access_of(member),
        Some(HouseholdAccess::AwaitingEnrollment { .. })
    ));
    home.wizard.crash();
    assert_eq!(home.stands(), Ok(HostEnrollment::Nothing));
    home.has_nothing_of(member, true);
    assert_eq!(home.told_of_the_end(member), 1);
}

/// The Core stops once the keys are written: the next start makes the account, which waits as if nothing had been.
#[test]
fn a_crash_after_the_keys_of_an_added_adult_leaves_them_a_member() {
    let _alone = alone();
    let mut home = Home::new("adding-crash-keys");
    let noah = home.nearly(3);
    let core = home.core();
    let by = core.admitted(&noah.session).expect("lasts");
    home.wizard.confirms_the_destination(&noah);
    let (intent, dek, changes) = core.access.whole(&by, at_once(noon())).expect("whole");
    let written = core.wait(core.access.write_added(intent, dek, changes));
    let (_, ended) = written.expect("held");
    let (ended, intended) = ended.expect("begun");
    ended.expect("written");
    drop(intended);
    assert_eq!(home.wizard.members().len(), 1);
    home.wizard.crash();
    home.signs_out(noah.member);
    home.wizard.login(&noah).expect("signed in");
    home.has_all_of(&noah);
    home.wizard.crash();
    home.signs_out(noah.member);
    home.wizard.login(&noah).expect("signed in");
    home.has_all_of(&noah);
}

/// What may have changed since the token was given is looked at in the transaction that stores the intent.
#[test]
fn an_added_adult_is_not_stored_after_a_lock() {
    let _alone = alone();
    let home = Home::new("adding-again-checked");
    let noah = home.nearly(3);
    let core = home.core();
    let by = core.admitted(&noah.session).expect("lasts");
    home.wizard.confirms_the_destination(&noah);
    let (intent, ..) = core.access.whole(&by, at_once(noon())).expect("whole");
    let counter = home.wizard.counter().confirmed.expect("written");
    let core_db = core.core_db.get().expect("open");
    let late = core.access.also_intended(intent, 1);
    // They are locked once it was let through, and before it is stored.
    home.lock(&home.ella.session);
    let refused = core.wait(core_db.intend_wrapper_write_with(counter, late));
    let refused = refused.expect("ran").map(drop);
    assert_eq!(refused, Err(ApiError::SessionEnded));
    assert_eq!(home.wizard.counter().intended, None);
}

/// No two members have one name for somebody who types it, and that is asked again in the transaction that stores.
#[test]
fn the_name_of_an_added_adult_is_of_nobody_else() {
    let _alone = alone();
    let home = Home::new("adding-same-name");
    let [ella] = &*home.wizard.members() else {
        panic!("one member");
    };
    let called = |name: &str| MemberRow {
        id: new_id(),
        name: name.to_owned(),
        ..ella.clone()
    };
    // Composed, in two characters, and in capitals of either form.
    let zoe = [called("Zo\u{e9}")];
    for same in ["Zo\u{e9}", "zoe\u{301}", "ZO\u{c9}", "ZOE\u{301}"] {
        assert!(is_taken(&zoe, same), "{same:?}");
    }
    for other in ["Zoe", "Zo\u{e8}", "Zo\u{e9} B"] {
        assert!(!is_taken(&zoe, other), "{other:?}");
    }

    let noah = home.nearly(3);
    let core = home.core();
    let by = core.admitted(&noah.session).expect("lasts");
    home.wizard.confirms_the_destination(&noah);
    let (intent, ..) = core.access.whole(&by, at_once(noon())).expect("whole");
    let counter = home.wizard.counter().confirmed.expect("written");
    let core_db = core.core_db.get().expect("open");
    let late = core.access.also_intended(intent, 1);
    let other = called("NOAH");
    let is_new = core.wait(core_db.passkeys(move |tables| tables.insert_member(&other)));
    assert!(is_new.expect("stored"));
    let refused = core.wait(core_db.intend_wrapper_write_with(counter, late));
    let refused = refused.expect("ran").map(drop);
    assert_eq!(refused, Err(ApiError::SessionEnded));
    assert_eq!(home.wizard.counter().intended, None);
}

/// Nobody is added whose entries the audit log would not take, and what was typed is still good after it.
#[test]
fn nobody_is_added_while_nothing_is_recorded() {
    let _alone = alone();
    let home = Home::new("adding-unrecorded");
    let noah = home.nearly(3);
    let reference = home.wizard.made.reference();
    home.core().writer.set(Mode::Leaves);
    let refused = home.wizard.finish(&noah, &reference).map(drop);
    assert_eq!(refused, Err(ApiError::NotRecorded));
    assert_eq!(home.wizard.members().len(), 1);
    home.core().writer.set(Mode::Records);
    home.wizard.finish(&noah, &reference).expect("enrolled");
    home.has_all_of(&noah);
}

/// The check at the end of the command: until root saw them signed in, nobody else is added. They add nobody themselves,
/// since they have no key of the household.
#[test]
fn the_adult_who_was_added_signs_in_once_more() {
    let _alone = alone();
    let mut home = Home::new("adding-check");
    let ella = home.ella.member;
    let nobody = home
        .core()
        .wait(home.core().access.is_added_member_signed_in(ella));
    assert_eq!(nobody, Err(CannotAdd::NotUnderWay));
    let noah = home.nearly(3);
    home.ends(&noah).expect("enrolled");
    let noah_to_check = Adult {
        id: noah.member,
        name: "Noah".to_owned(),
    };
    assert_eq!(home.unchecked(), [noah_to_check]);
    assert_eq!(home.add().map(drop), Err(CannotAdd::AddedUnchecked));
    let ella = home.core().login_on(&home.ella.device, &home.ella.soft);
    let is_signed_in = |home: &Home| {
        let access = &home.core().access;
        home.core()
            .wait(access.is_added_member_signed_in(noah.member))
    };
    assert_eq!(is_signed_in(&home), Ok(true));
    // Nobody signs in as them before the command had their sessions end, nor after a crash before it did again.
    let unchecked = Err(ApiError::LoginUnchecked);
    assert_eq!(home.wizard.login(&noah).map(drop), unchecked);
    home.signs_out(noah.member);
    let core = home.core();
    assert!(core.session(&noah.session).is_err() && core.session(&ella).is_ok());
    assert_eq!(is_signed_in(&home), Ok(false), "Ella is somebody else");
    home.wizard.login(&noah).expect("signed in");
    home.wizard.crash();
    assert_eq!(home.wizard.login(&noah).map(drop), unchecked);
    home.signs_out(noah.member);
    let core = home.core();
    let is_signed_in = || is_signed_in(&home);
    assert_eq!(is_signed_in(), Ok(false));
    core.login_on(&noah.device, &noah.soft);
    assert_eq!(is_signed_in(), Ok(true));
    assert_eq!(home.checks(home.ella.member), Err(CannotAdd::NotUnderWay));
    assert_eq!(home.checks(noah.member), Ok(()));
    assert_eq!(home.checks(noah.member), Err(CannotAdd::NotUnderWay));
    let [addition] = &*home.additions() else {
        panic!("they wait still");
    };
    assert!(addition.is_checked);

    let told = core.wait(core.access.may_add_adult()).expect("told");
    let ids: Vec<Id> = told.adults.iter().map(|one| one.id).collect();
    assert_eq!((ids, told.unchecked), (vec![home.ella.member], Vec::new()));
    let refused = home.add_by(noah.member, zoe(), THEIRS).map(drop);
    assert_eq!(refused, Err(CannotAdd::NotAdmitted));
    home.add_by(home.ella.member, zoe(), PASSPHRASE)
        .expect("a token");
}

/// Where no check comes, the session in which they were enrolled ends by itself, whatever is asked in it.
#[test]
fn the_session_of_an_added_adult_whom_nobody_checked_ends_soon() {
    let _alone = alone();
    let home = Home::new("adding-cut");
    let mut noah = home.nearly(3);
    home.ends(&noah).expect("enrolled");
    let core = home.core();
    let last = Duration::from_secs(1);
    core.go_on(&mut noah.page, UNCHECKED_SESSION - last);
    core.clocks.pass(last);
    let refused = core.session(&noah.session).map(drop);
    assert_eq!(refused, Err(ApiError::SessionEnded));
    // Once they were checked, they sign in like anybody, without the command.
    home.signs_out(noah.member);
    home.checks(noah.member).expect("checked");
    home.wizard.login(&noah).expect("signed in");
}

/// Two may be unchecked at once, after a suspension of one of them was lifted. Root is told whom they check, and the one who
/// is signed in is never taken for the other, whoever was added first.
#[test]
fn of_two_whom_nobody_checked_each_is_checked_as_themselves() {
    let _alone = alone();
    for is_first_signed_in in [true, false] {
        let home = Home::new("adding-two-unchecked");
        let core = home.core();
        let noah = home.nearly(3);
        home.ends(&noah).expect("enrolled");
        // What the lift of a suspension leaves: no command lifts one yet.
        let (lou, by) = (new_id(), home.ella.member);
        home.wizard.read(move |tables| {
            let row = MemberRow {
                id: lou,
                name: "Lou".to_owned(),
                ..tables.members()?.remove(0)
            };
            assert!(tables.insert_member(&row)? && tables.insert_addition(lou, by, noon())?);
            let enrolled = tables.additions()?.iter().find_map(|row| row.enrolled);
            let enrolled = enrolled.expect("Noah's");
            tables.set_addition_enrolled(lou, enrolled, enrolled)
        });
        let of_lou = core.register(lou, 7);
        home.forgets_what_is_known();
        let ids = || home.unchecked().into_iter().map(|one| one.id);
        assert!(ids().eq([noah.member, lou]));
        let signs_in = |soft: &SoftPasskey, device: &SoftDevice| {
            let login = login_for(&core.begin_login(), soft, core.proof_of(device));
            core.wait(core.access.login(&login)).map(drop)
        };
        let unchecked = Err(ApiError::LoginUnchecked);
        let (signed_in, other) = if is_first_signed_in {
            home.signs_out(noah.member);
            assert_eq!(signs_in(&of_lou, &core.device_of(&of_lou)), unchecked);
            core.login_on(&noah.device, &noah.soft);
            (noah.member, lou)
        } else {
            core.access.end_sessions_of(noah.member);
            home.signs_out(lou);
            assert_eq!(signs_in(&noah.soft, &noah.device), unchecked);
            core.login(&of_lou);
            (lou, noah.member)
        };
        let sees = |member| core.wait(core.access.is_added_member_signed_in(member));
        assert_eq!((sees(signed_in), sees(other)), (Ok(true), Ok(false)));
        home.checks(signed_in).expect("checked");
        assert!(ids().eq([other]));
        assert_eq!(sees(signed_in), Err(CannotAdd::NotUnderWay));
        let refused = home.add_by(by, zoe(), PASSPHRASE).map(drop);
        assert_eq!(refused, Err(CannotAdd::AddedUnchecked));
    }
}

/// Whoever used the token of another person is suspended before the check, or after it: their addition stays, no yes about
/// them is stored, what was said before counts no more, and others are added meanwhile.
#[test]
fn a_suspended_addition_stays_and_holds_nobody_up() {
    let _alone = alone();
    for is_checked in [false, true] {
        let home = Home::new("adding-suspended");
        let (core, ella) = (home.core(), home.ella.member);
        let noah = home.nearly(3);
        home.ends(&noah).expect("enrolled");
        if is_checked {
            home.checks(noah.member).expect("checked");
        } else {
            home.signs_out(noah.member);
        }
        core.login_on(&noah.device, &noah.soft);
        home.suspend(noah.member, ella, PASSPHRASE)
            .expect("suspended");
        let [addition] = &*home.additions() else {
            panic!("it stays");
        };
        assert!(addition.enrolled.is_some());
        assert_eq!((addition.waits_since, addition.is_checked), (None, false));
        assert_eq!(home.unchecked(), []);
        let access = &core.access;
        let sees = core.wait(access.is_added_member_signed_in(noah.member));
        assert_eq!(sees, Err(CannotAdd::Suspended));
        let out = core.wait(access.sign_added_member_out(noah.member));
        assert_eq!(out, Err(CannotAdd::Suspended));
        assert_eq!(home.checks(noah.member), Err(CannotAdd::Suspended));
        assert!(!home.additions()[0].is_checked);
        // Whoever lifts it has them signed out once more first: what was before it lets nobody in.
        assert!(core.wait(access.is_unchecked(noah.member)));
        let of_noah = [Unchecked::Member(noah.member)];
        let barred = access.may_sign_in(&of_noah, u64::MAX);
        assert_eq!(barred, Err(ApiError::LoginUnchecked));
        // Their name stays taken, or two would have it once the suspension is lifted.
        assert_eq!(home.add().map(drop), Err(CannotAdd::NameTaken));
        home.add_by(ella, zoe(), PASSPHRASE).expect("a token");
    }
}

/// Nobody who was added and is not admitted counts as an adult, even with a passphrase of their own: they suspend nobody, not
/// themselves either, and the one adult beside them is the last one.
#[test]
fn who_waits_for_the_household_suspends_nobody() {
    let _alone = alone();
    let home = Home::new("adding-suspends-nobody");
    let (noah, ella) = (home.nearly(3), home.ella.member);
    home.ends(&noah).expect("enrolled");
    home.checks(noah.member).expect("checked");
    assert_eq!(home.wizard.read(queue::active_adults), [ella]);
    assert!(home.wizard.read(queue::adults).contains(&noah.member));
    for member in [ella, noah.member] {
        let refused = home.suspend(member, noah.member, THEIRS);
        assert_eq!(refused, Err(CannotSuspend::NoSuchMember));
    }
    let refused = home.suspend(ella, ella, PASSPHRASE);
    assert_eq!(refused, Err(CannotSuspend::LastAdult));
}

/// A suspension of the adult who adds ends the addition, as a lock does, and they add nobody after it.
#[test]
fn a_suspension_of_who_adds_ends_the_addition() {
    let _alone = alone();
    let home = Home::new("adding-by-suspended");
    let (noah, ella) = (home.nearly(3), home.ella.member);
    home.suspend_as(ella, ella, PASSPHRASE, true)
        .expect("suspended");
    assert_eq!(home.ends(&noah).map(drop), Err(ApiError::SessionEnded));
    home.turns_until(|| home.additions().is_empty());
    home.has_nothing_of(noah.member, true);
    assert_eq!(home.told_of_the_end(noah.member), 1);
    assert_eq!(home.stands(), Err(CannotAdd::Suspended));
    assert_eq!(home.add().map(drop), Err(CannotAdd::Suspended));
    // Nor while somebody else could.
    let lou = new_id();
    home.wizard.read(move |tables| {
        let row = MemberRow {
            id: lou,
            name: "Lou".to_owned(),
            ..tables.members()?.remove(0)
        };
        tables.insert_member(&row)
    });
    home.forgets_what_is_known();
    assert_eq!(home.stands(), Ok(HostEnrollment::Nothing));
    assert_eq!(home.add().map(drop), Err(CannotAdd::Suspended));
}

/// The account is not stored either when `core.db` alone knows that they were suspended.
#[test]
fn an_added_adult_is_not_stored_for_a_suspended_one() {
    let _alone = alone();
    let home = Home::new("adding-stored-suspended");
    let (noah, ella) = (home.nearly(3), home.ella.member);
    let core = home.core();
    let by = core.admitted(&noah.session).expect("lasts");
    home.wizard.confirms_the_destination(&noah);
    let (intent, ..) = core.access.whole(&by, at_once(noon())).expect("whole");
    let counter = home.wizard.counter().confirmed.expect("written");
    let core_db = core.core_db.get().expect("open");
    let late = core.access.also_intended(intent, 1);
    assert!(
        home.wizard
            .read(move |tables| tables.suspend_member(ella, noon()))
    );
    let refused = core.wait(core_db.intend_wrapper_write_with(counter, late));
    let refused = refused.expect("ran").map(drop);
    assert_eq!(refused, Err(ApiError::SessionEnded));
    assert_eq!(home.wizard.counter().intended, None);
}

/// Of a member who was not added, a key of the household that is missing is a change behind the back of the Core, and every
/// adult is told. `core.db` alone says who waits.
#[test]
fn only_who_was_added_may_be_without_the_household() {
    let _alone = alone();
    let home = Home::new("adding-not-waiting");
    let noah = home.nearly(3);
    home.ends(&noah).expect("enrolled");
    let member = noah.member;
    home.wizard
        .read(move |tables| tables.remove_addition(member));
    let access = &home.core().access;
    home.forgets_what_is_known();
    home.lock(&noah.session);
    access.pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
    let refused = home.unlock(&noah.session, THEIRS).map(drop);
    assert_eq!(refused, Err(ApiError::KeysRefused));
    let raised = access.0.alerts.raised();
    assert!(raised.contains(&AdultsAlert::WrappersRefused.into()));
}

/// Files that cannot be written give no token, and leave the household as it was.
#[test]
fn keys_that_cannot_be_written_give_no_token() {
    let _alone = alone();
    let home = Home::new("adding-older-keys");
    let path = home.core().data.join("wrappers.db");
    let older = std::fs::read(&path).expect("read");
    let noah = home.nearly(3);
    home.ends(&noah).expect("enrolled");
    home.checks(noah.member).expect("checked");
    // A file of before is put back: it is refused as the passphrase is looked at, and nothing is written over it.
    std::fs::write(&path, &older).expect("written");
    let refused = home.add_by(home.ella.member, zoe(), PASSPHRASE).map(drop);
    assert_eq!(refused, Err(CannotAdd::KeysRefused));
    assert_eq!(std::fs::read(&path).expect("read"), older);
    assert_eq!(home.additions().len(), 1);
    assert_eq!(home.held(), None);
}

/// Story 11.10: who reads in the audit log what root did to add somebody. Until they are a member that is the adult whose
/// passphrase was typed, and nobody else; then both read of their check.
#[test]
fn what_root_does_to_add_somebody_is_read_by_the_two() {
    let _alone = alone();
    let home = Home::new("adding-entries");
    let (ella, stranger) = (home.ella.member, new_id());
    let asked = |request: AdminRequest, typed: Option<&str>| {
        let service = home.wizard.admin_service();
        let typed = typed.map(secret_text);
        home.core().wait(service.answer_to(request, typed))
    };
    let add = |new, typed| {
        let by = ella;
        asked(AdminRequest::AddAdult { by, new }, Some(typed))
    };
    // Whether Ella reads the last entry of `action`, and whether `other` does.
    let readers = |action: &str, other: Id| {
        let entries = home.core().writer.entries();
        let last = entries.iter().rfind(|one| one.action.as_str() == action);
        let last = last.expect("recorded");
        assert!(!last.concerns(stranger), "{action}");
        [last.concerns(ella), last.concerns(other)]
    };
    assert!(asked(AdminRequest::CancelAddition, None).is_err());
    assert_eq!(readers("member.cancel_addition", stranger), [false; 2]);

    let Ok(AdminReply::AdditionBegun { member, .. }) = add(noah_by_name(), PASSPHRASE) else {
        panic!("it begins");
    };
    assert_eq!(readers("member.add_adult", member), [true, false]);
    assert_eq!(readers("member.authorize_addition", member), [true, false]);
    assert!(asked(AdminRequest::CancelAddition, None).is_ok());
    assert_eq!(readers("member.cancel_addition", member), [true, false]);

    let noah = home.nearly(3);
    home.ends(&noah).expect("enrolled");
    let member = noah.member;
    let (sign_out, signed_in) = (
        AdminRequest::AddedMemberSignOut { member },
        AdminRequest::AddedMemberSignedIn { member },
    );
    assert!(asked(sign_out.clone(), None).is_ok());
    assert_eq!(readers("member.sign_added_out", member), [true, true]);
    // What was asked before the sign-out is not good after it.
    home.core().clocks.pass(Duration::from_millis(1));
    assert_eq!(
        asked(signed_in.clone(), None),
        Ok(AdminReply::SignedIn(false))
    );
    assert_eq!(readers("member.added_signed_in", member), [true, true]);
    home.core().login_on(&noah.device, &noah.soft);
    assert_eq!(
        asked(signed_in.clone(), None),
        Ok(AdminReply::SignedIn(true))
    );
    assert_eq!(readers("member.added_signed_in", member), [true, true]);
    // Checked already: refused, and said to nobody but who it is about.
    for (again, action) in [
        (sign_out, "member.sign_added_out"),
        (signed_in, "member.added_signed_in"),
    ] {
        assert!(asked(again, None).is_err());
        assert_eq!(readers(action, member), [false, true], "{action}");
    }

    let wrong = add(zoe(), WRONG).map(drop);
    assert_eq!(wrong, Err(AdminRefused::WrongPassphrase));
    assert_eq!(readers("member.add_adult", member), [true, false]);
}
