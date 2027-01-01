//! Story 9.1: the first member is enrolled whole, or not at all (AC1 to AC6). Each test of a crash is a row of the
//! story's table of what is written.

use vilicus_proto::client::{
    Account, DestinationNext, EnrollmentStep, NewMember, NewPassphrase, PushDestination, ROUTES,
    SetupStep, ShownSecret, sample,
};
use vilicus_storage::{
    EnrollmentIntentRow, Partition, PrivateDestinationRow, PushDestinationRow, WrapperCounterRow,
};
use vilicus_types::{Language, SESSION_IDLE, UNLOCK_WINDOW_DEFAULT};

use super::finishing::{Made, alone, copied, misread};
use super::requests::Page;
use super::*;
use crate::alert::{Alert, InstanceAdminAlert};
use crate::bootstrap::name::NameSetup;
use crate::core_db::wrappers_state;
use crate::deadlines::StartDeadline;
use crate::household::tests::Rooms;
use crate::keys::Wrappers;
use crate::member_keys::found_household;
use crate::passkeys::access::enrolling::{NAME_MAX_CHARS, fresh_wrappers};
use crate::push::tests::at_once;
use crate::sockets::admin::AdminService;
use crate::suspension;
use vilicus_proto::admin::{AdminReply, AdminRequest, OpenStep};
use vilicus_proto::client::sample::push_destination;
use vilicus_proto::health::{FirstMember, InstanceHealth, WrappersState};
use vilicus_types::{ENROLLMENT_LIFETIME, PASSPHRASE_MAX_COMBINING_RUN};

mod adding;
mod from_host;

pub(super) const PASSPHRASE: &str = "quartz umbrella ninety lantern";

/// An instance whose administrator finished the setup, and the browser in which the first member is enrolled.
pub(super) struct Wizard {
    pub(super) made: Made,
    pub(super) rooms: Rooms,
    /// The admin recovery code.
    pub(super) code: String,
}

/// Who is enrolled, with what their browser made.
pub(super) struct Newcomer {
    pub(super) session: SessionSecret,
    page: Page,
    pub(super) soft: SoftPasskey,
    pub(super) device: SoftDevice,
    pub(super) member: Id,
}

fn ella_by_name() -> NewMember {
    NewMember {
        name: " Ella ".to_owned(),
        language: Language::French,
    }
}

impl Wizard {
    pub(super) fn new(label: &str) -> Self {
        let made = Made::new(label);
        let (secret, code) = made.finish();
        made.confirm_destination(&secret);
        let shown = made.backup_secret(&secret).expect("shown");
        made.keep_backup_secret(&secret, &copied(&shown))
            .expect("kept");
        let wizard = Self {
            made,
            rooms: Rooms::new(),
            code,
        };
        wizard.is_wired();
        wizard
    }

    /// Does what the start of the Core does: its service knows where the partitions are, and what sends.
    pub(super) fn is_wired(&self) {
        let core = self.core();
        let household = core.access.household();
        household.is_of(&self.rooms.execution, &core.data);
        self.made.pushes();
    }

    pub(super) fn core(&self) -> &Core {
        self.made.core()
    }

    /// Ends the Core as a crash does, and starts it.
    pub(super) fn crash(&mut self) {
        self.crash_beside(PATIENT);
    }

    /// The same, for a Core that waits for its audit writer as `bounds` says.
    pub(super) fn crash_beside(&mut self, bounds: Bounds) {
        self.made.first.core.again(bounds);
        self.is_wired();
    }

    /// Has the Core look at how the setup stands, as it does when it starts.
    fn starts(&self) {
        let (bootstrap, access) = (
            self.made.first.bootstrap.clone(),
            self.core().access.clone(),
        );
        self.core()
            .wait(NameSetup::new(bootstrap, access, Arc::default()).begin());
    }

    /// What the CLI of the host talks to.
    pub(super) fn admin_service(&self) -> AdminService {
        let core = self.core();
        let bootstrap = self.made.first.bootstrap.clone();
        let names = NameSetup::new(bootstrap, core.access.clone(), Arc::default());
        AdminService::new(Arc::clone(&core.core_db), core.trail.clone(), names)
    }

    /// What `vilicus status` gets of the Core.
    pub(super) fn status(&self, is_at_terminal: bool) -> InstanceHealth {
        let service = self.admin_service();
        let asked = service.answer(AdminRequest::Health { is_at_terminal });
        match self.core().wait(asked) {
            Ok(AdminReply::Health(health)) => *health,
            other => panic!("{other:?}"),
        }
    }

    fn begin(&self, admin: &SessionSecret, new: NewMember) -> Result<RegistrationPrompt, ApiError> {
        self.begin_on(admin, new).map(|(prompt, _)| prompt)
    }

    fn begin_on(
        &self,
        admin: &SessionSecret,
        new: NewMember,
    ) -> Result<(RegistrationPrompt, Id), ApiError> {
        let prompt = self.ask(admin, new)?;
        let confirmed = confirm(&prompt, &self.made.soft);
        self.core().step_up(admin, &confirmed)?;
        self.passkey(admin)
    }

    /// What the administrator is to confirm before `new` is enrolled.
    fn ask(&self, admin: &SessionSecret, new: NewMember) -> Result<StepUpPrompt, ApiError> {
        let core = self.core();
        let by = core.admitted(admin)?;
        core.wait(core.access.begin_enrollment(&by, new))
    }

    /// The passkey of the member whose enrollment was confirmed in the session `admin`.
    fn passkey(&self, admin: &SessionSecret) -> Result<(RegistrationPrompt, Id), ApiError> {
        let core = self.core();
        let by = core.admitted(admin)?;
        let told = core.wait(core.access.begin_member_passkey(&by))?;
        let state = core.access.state();
        let prompt = state.enrolling.prompt_for_tests(told.rp_id);
        Ok((prompt.expect("one is under way"), told.device))
    }

    fn open(&self, admin: &SessionSecret, made: MadePasskey) -> Result<NewSession, ApiError> {
        let core = self.core();
        let by = core.admitted(admin)?;
        core.wait(core.access.open_enrollment(&by, made))
    }

    /// Someone with a passkey, the number `number`, and a browser of their own.
    fn newcomer(&self, number: u8) -> Newcomer {
        let admin = self.made.login();
        let (prompt, id) = self.begin_on(&admin, ella_by_name()).expect("begun");
        let (soft, device) = (first::soft_for(&prompt, number), SoftDevice::new());
        let opened = self.open(&admin, first::made(&prompt, &soft, &device));
        let opened = opened.expect("opened");
        assert_eq!(
            opened.told.state.enrollment,
            Some(EnrollmentStep::Passphrase)
        );
        let device = SoftDevice { id, ..device };
        Newcomer {
            session: opened.secret.clone(),
            soft,
            member: opened.told.state.member,
            page: Page::of(device.clone(), opened),
            device,
        }
    }

    fn passphrase(&self, of: &Newcomer, passphrase: &str) -> Result<SessionState, ApiError> {
        let core = self.core();
        let by = core.admitted(&of.session)?;
        let chosen = NewPassphrase {
            passphrase: passphrase.to_owned(),
        };
        core.wait(core.access.set_passphrase(&by, chosen))
    }

    fn secret(&self, of: &Newcomer) -> Result<ShownSecret, ApiError> {
        let core = self.core();
        let by = core.admitted(&of.session)?;
        core.wait(core.access.begin_recovery_secret(&by))
    }

    fn keep(
        &self,
        of: &Newcomer,
        typed: &vilicus_proto::client::RetypedGroups,
    ) -> Result<SessionState, ApiError> {
        let core = self.core();
        let by = core.admitted(&of.session)?;
        core.wait(core.access.keep_recovery_secret(&by, typed))
    }

    fn test(&self, of: &Newcomer) -> Result<DestinationNext, ApiError> {
        let core = self.core();
        let by = core.admitted(&of.session)?;
        let given = PushDestination {
            topic: "of-ella".to_owned(),
            ..push_destination()
        };
        core.wait(core.access.test_member_destination(&by, &given))
    }

    pub(super) fn finish(&self, of: &Newcomer, typed: &str) -> Result<SessionState, ApiError> {
        let core = self.core();
        let by = core.admitted(&of.session)?;
        let typed = vilicus_proto::client::TypedReference {
            reference: typed.to_owned(),
        };
        core.wait(core.access.finish_enrollment(&by, &typed))
    }

    /// Someone who has everything but the reference of the test.
    pub(super) fn nearly(&self, number: u8) -> Newcomer {
        let newcomer = self.newcomer(number);
        self.passphrase(&newcomer, PASSPHRASE).expect("taken");
        let shown = self.secret(&newcomer).expect("shown");
        self.keep(&newcomer, &copied(&shown)).expect("kept");
        self.test(&newcomer).expect("sent");
        newcomer
    }

    pub(super) fn login(&self, of: &Newcomer) -> Result<SessionState, ApiError> {
        let core = self.core();
        let login = login_for(&core.begin_login(), &of.soft, core.proof_of(&of.device));
        let opened = core.wait(core.access.login(&login))?;
        Ok(opened.told.state)
    }

    pub(super) fn read<T: Send + 'static>(
        &self,
        read: impl FnOnce(&CoreTables<'_>) -> vilicus_storage::Result<T> + Send + 'static,
    ) -> T {
        let core_db = self.core().core_db.get().expect("open");
        self.core().wait(core_db.passkeys(read)).expect("read")
    }

    /// What the administrator is told that the setup waits for.
    fn setup_of(&self, admin: &SessionSecret) -> Option<SetupStep> {
        let by = self.core().admitted(admin).expect("lasts");
        let state = self.core().access.state_in(by.handle, by.member);
        self.core().wait(state).expect("told").setup
    }

    fn members(&self) -> Vec<MemberRow> {
        self.read(|tables| tables.members())
    }

    fn counter(&self) -> WrapperCounterRow {
        self.read(|tables| tables.wrapper_counter())
    }

    /// `wrappers.db` is empty, or was not made yet.
    fn has_no_keys(&self) -> bool {
        let data = &self.core().data;
        !data.join("wrappers.db").exists()
            || Wrappers::open(data)
                .expect("opened")
                .is_fresh()
                .expect("read")
    }

    /// How far the enrollment is that the Core holds, after a turn of its main loop.
    fn held(&self) -> Option<u8> {
        let core = self.core();
        core.access.turn(core.runtime.handle());
        core.access.state().enrolling.step_for_tests()
    }

    /// Nothing of `newcomer` is anywhere, and nobody is a member.
    fn has_nothing_of(&self, newcomer: &Newcomer) {
        let member = newcomer.member;
        assert!(self.members().is_empty());
        let left = self.read(move |tables| {
            Ok((
                tables.enrollment_intent()?.is_none(),
                tables.household_key_version(member)?,
                tables.passkeys()?.iter().any(|row| row.member == member),
                tables.devices()?.iter().any(|row| row.member == member),
                tables.push_destinations()?.len(),
            ))
        });
        assert_eq!(left, (true, None, false, false, 1));
        assert_eq!(self.counter().intended, None);
        assert!(self.has_no_keys());
        assert_eq!(self.rooms.are_open(member), [false, false]);
        assert!(self.login(newcomer).is_err());
    }

    /// `newcomer` is a member with all that they need, and once.
    fn has_all_of(&self, newcomer: &Newcomer) {
        self.has_all(newcomer, false);
    }

    /// The same of one who was enrolled by root or by the administrator.
    fn has_all(&self, newcomer: &Newcomer, from_host: bool) {
        let member = newcomer.member;
        let members = self.members();
        assert_eq!(members.len(), 1);
        assert_eq!(
            (members[0].id, &*members[0].name, members[0].language),
            (member, "Ella", Language::French)
        );
        let stored = self.read(move |tables| {
            Ok((
                tables.enrollment_intent()?.is_none(),
                tables.household_key_version(member)?,
                tables
                    .passkeys()?
                    .iter()
                    .filter(|row| row.member == member)
                    .count(),
                tables
                    .devices()?
                    .iter()
                    .filter(|row| row.member == member)
                    .count(),
                tables.push_destinations()?.len(),
            ))
        });
        assert_eq!(stored, (true, Some(1), 1, 1, 2));
        let counter = self.counter();
        assert_eq!((counter.confirmed, counter.intended), (Some(1), None));
        let wrappers = Wrappers::open(&self.core().data).expect("opened");
        assert!(!wrappers.is_fresh().expect("read"));
        let by_root = self.told_of(member, true).map(|(_, times)| times);
        let by_admin = self.told_of(member, false).map(|(_, times)| times);
        assert_eq!(
            (by_root, by_admin),
            if from_host {
                ([1; 2], [0; 2])
            } else {
                ([0; 2], [1; 2])
            }
        );
    }

    /// Each alert that says that `member` is there, by root or by the administrator, and how often it was raised.
    fn told_of(&self, member: Id, from_host: bool) -> [(Alert, usize); 2] {
        let core_db = self.core().core_db.get().expect("open");
        let queued = self.core().wait(core_db.alerts()).expect("read");
        let to_adults = AdultsAlert::MemberEnrolled {
            member,
            passkeys: 1,
            devices: 1,
            from_host,
        };
        let to_admin = InstanceAdminAlert::MemberEnrolled { member, from_host };
        [to_adults.into(), to_admin.into()].map(|alert: Alert| {
            let times = queued.iter().filter(|one| one.alert == alert).count();
            (alert, times)
        })
    }

    /// The partitions of `member` and of the household are open, or closed, in a moment.
    pub(super) fn has_partitions(&self, member: Id, are_open: bool) {
        let deadline = std::time::Instant::now() + LONG;
        while self.rooms.are_open(member) != [are_open; 2] {
            assert!(std::time::Instant::now() < deadline, "never {are_open}");
            self.core().wait(async { tokio::time::sleep(MOMENT).await });
        }
    }

    /// The entries of `member` in their order, once there are `count`.
    pub(super) fn entries_of(&self, member: Id, count: usize) -> Vec<String> {
        self.entries_like(member, |_| true, count)
    }

    /// Those that `is_one` says it of, once there are `count` of them.
    pub(super) fn entries_like(
        &self,
        member: Id,
        is_one: impl Fn(&str) -> bool,
        count: usize,
    ) -> Vec<String> {
        let read = || -> Vec<String> {
            let actions = self.actions_of(member).into_iter();
            actions.filter(|action| is_one(action)).collect()
        };
        let deadline = std::time::Instant::now() + LONG;
        while read().len() < count {
            assert!(
                std::time::Instant::now() < deadline,
                "{:?}",
                self.actions_of(member)
            );
            self.core().wait(async { tokio::time::sleep(MOMENT).await });
        }
        read()
    }

    pub(super) fn actions_of(&self, member: Id) -> Vec<String> {
        let entries = self.core().writer.entries();
        let of = entries.iter().filter(|entry| entry.member == Some(member));
        of.map(|entry| entry.action.as_str().to_owned()).collect()
    }
}

pub(super) fn name_and_language(state: &SessionState) -> (&str, Language, Option<u16>) {
    match &state.account {
        Account::Member(own) => (&own.name, own.language, own.unlocked_minutes),
        Account::Administrator => panic!("the administrator"),
    }
}

/// AC1 to AC6: from the name to somebody who is signed in and unlocked, with the entries and the alerts of it.
#[test]
fn the_first_member_is_enrolled_whole() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-whole");
    let mut ella = wizard.newcomer(2);
    let state = wizard.core().session(&ella.session).expect("lasts");
    assert_eq!(name_and_language(&state), ("Ella", Language::French, None));
    let state = wizard.passphrase(&ella, PASSPHRASE).expect("taken");
    assert_eq!(state.enrollment, Some(EnrollmentStep::RecoverySecret));
    let shown = wizard.secret(&ella).expect("shown");
    let state = wizard.keep(&ella, &copied(&shown)).expect("kept");
    let Some(EnrollmentStep::Destination(step)) = state.enrollment else {
        panic!("the destination is due");
    };
    let of_admin = push_destination();
    let server = step.server.expect("that of the administrator");
    assert_eq!((server.host, server.port), (of_admin.host, of_admin.port));
    wizard.test(&ella).expect("sent");
    // Nothing is stored before the reference.
    assert!(wizard.members().is_empty() && wizard.has_no_keys());
    let state = wizard.finish(&ella, &wizard.made.reference());
    let state = state.expect("enrolled");

    assert!(state.enrollment.is_none() && state.setup.is_none());
    let minutes = u16::try_from(UNLOCK_WINDOW_DEFAULT.as_secs() / 60).expect("small");
    let expected = ("Ella", Language::French, Some(minutes));
    assert_eq!(name_and_language(&state), expected);
    wizard.has_all_of(&ella);
    wizard.has_partitions(ella.member, true);
    let mut actions = wizard.entries_of(ella.member, 3);
    actions.sort();
    assert_eq!(
        actions,
        ["member.add_device", "member.enroll", "member.unlock"]
    );
    // The session is that of a member from now on: it lasts as one, and may ask what one asks.
    wizard.core().go_on(&mut ella.page, ENROLLMENT_LIFETIME);
    let state = wizard.core().session(&ella.session).expect("lasts");
    assert_eq!(state.member, ella.member);
}

/// AC1: a passphrase that is easy to guess is refused with its reason, as often as it takes, and nothing else is due.
#[test]
fn a_passphrase_is_taken_once_it_is_good() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-passphrase");
    let ella = wizard.newcomer(2);
    for (refused, why) in [
        ("short", ApiError::PassphraseTooShort),
        ("motdepasse motdepasse", ApiError::PassphraseGuessable),
        ("password password", ApiError::PassphraseGuessable),
        (&"quartz umbrella ".repeat(200), ApiError::PassphraseTooLong),
        (
            "quartz umbrella\u{0} ninety lantern",
            ApiError::PassphraseCharacter,
        ),
    ] {
        let answer = wizard.passphrase(&ella, refused).map(drop);
        assert_eq!(answer, Err(why));
    }
    assert_eq!(wizard.secret(&ella).map(drop), Err(ApiError::NotFound));
    assert_eq!(wizard.test(&ella).map(drop), Err(ApiError::NotFound));
    assert_eq!(wizard.finish(&ella, "x").map(drop), Err(ApiError::NotFound));
    wizard.passphrase(&ella, PASSPHRASE).expect("taken");
    // It is not changed by whoever comes back.
    let again = wizard.passphrase(&ella, PASSPHRASE).map(drop);
    assert_eq!(again, Err(ApiError::NotFound));
}

/// AC1: an enrollment has one passkey. AC3: the session of the administrator ended with it.
#[test]
fn an_enrollment_has_one_passkey() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-one-passkey");
    let admin = wizard.made.login();
    let prompt = wizard.begin(&admin, ella_by_name()).expect("begun");
    let device = SoftDevice::new();
    // An authenticator that made none and gives that of the administrator is refused before anybody writes a secret down.
    let theirs = first::soft_for(&prompt, 1);
    assert_eq!(theirs.credential_id, wizard.made.soft.credential_id);
    let refused = wizard.open(&admin, first::made(&prompt, &theirs, &device));
    assert_eq!(refused.map(drop), Err(ApiError::RegistrationRefused));
    // What was confirmed stands: the browser makes another.
    let (prompt, _) = wizard.passkey(&admin).expect("begun again");
    let soft = first::soft_for(&prompt, 2);
    let opened = wizard.open(&admin, first::made(&prompt, &soft, &device));
    let opened = opened.expect("opened").secret;
    assert_eq!(
        wizard.core().session(&admin).map(drop),
        Err(ApiError::SessionEnded)
    );
    let second = first::made(&prompt, &first::soft_for(&prompt, 3), &device);
    let refused = wizard.open(&opened, second).map(drop);
    assert_eq!(refused, Err(ApiError::RegistrationExpired));
    // Nor does it begin another enrollment: that is the administrator's.
    let begun = wizard.begin(&opened, ella_by_name()).map(drop);
    assert_eq!(begun, Err(ApiError::NotFound));
}

/// AC2: a secret that was misread is asked for again, and is told to nobody. Another is made when it is asked for.
#[test]
fn a_recovery_secret_that_was_misread_is_not_kept() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-misread");
    let ella = wizard.newcomer(2);
    wizard.passphrase(&ella, PASSPHRASE).expect("taken");
    let shown = wizard.secret(&ella).expect("shown");
    let refused = wizard.keep(&ella, &misread(&shown)).map(drop);
    assert_eq!(refused, Err(ApiError::SecretNotCopied));
    assert_eq!(wizard.test(&ella).map(drop), Err(ApiError::NotFound));
    let other = wizard.secret(&ella).expect("shown");
    assert!(other.secret != shown.secret);
    let refused = wizard.keep(&ella, &copied(&shown)).map(drop);
    assert_eq!(refused, Err(ApiError::SecretNotCopied));
    wizard.keep(&ella, &copied(&other)).expect("kept");
    assert_eq!(wizard.secret(&ella).map(drop), Err(ApiError::NotFound));
}

/// AC3: an enrollment that is left leaves nothing: whoever goes away, and when.
#[test]
fn an_enrollment_that_was_left_leaves_nothing() {
    let _alone = alone();
    let mut wizard = Wizard::new("enroll-left");
    // The page is closed, and its time is over.
    let ella = wizard.nearly(2);
    let reference = wizard.made.reference();
    wizard.core().clocks.pass(SESSION_IDLE);
    let refused = wizard.finish(&ella, &reference).map(drop);
    assert_eq!(refused, Err(ApiError::SessionEnded));
    wizard.has_nothing_of(&ella);
    // The member leaves it.
    let ella = wizard.nearly(3);
    wizard.core().logout(&ella.session);
    wizard.has_nothing_of(&ella);
    // They were nobody, and no entry says otherwise.
    assert_eq!(wizard.actions_of(ella.member), [""; 0]);
    // The Core stops.
    let ella = wizard.nearly(4);
    wizard.crash();
    wizard.has_nothing_of(&ella);
    // The administrator begins another.
    let ella = wizard.nearly(5);
    let admin = wizard.made.login();
    let _begun = wizard.begin(&admin, ella_by_name()).expect("begun");
    let refused = wizard.finish(&ella, &wizard.made.reference()).map(drop);
    assert_eq!(refused, Err(ApiError::SessionEnded));
    // Nor is the one who was left taken for a member.
    let refused = wizard.core().session(&ella.session).map(drop);
    assert_eq!(refused, Err(ApiError::SessionEnded));
    wizard.has_nothing_of(&ella);
    // And after all of it one is enrolled.
    let ella = wizard.nearly(6);
    wizard
        .finish(&ella, &wizard.made.reference())
        .expect("enrolled");
    wizard.has_all_of(&ella);
}

/// What the Core made of the passphrase and of the recovery secret does not outlive the session, whether or not anybody
/// asks for anything again. Nor does an enrollment wait for a passkey that is not made in time.
#[test]
fn what_an_enrollment_holds_goes_with_its_session() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-held");
    let ella = wizard.nearly(2);
    assert!(wizard.held().is_some());
    wizard.core().clocks.pass(SESSION_IDLE);
    assert_eq!(wizard.held(), None);
    let left = wizard.newcomer(3);
    wizard.core().logout(&left.session);
    assert_eq!(wizard.held(), None);
    assert_eq!(wizard.finish(&ella, "0000"), Err(ApiError::SessionEnded));

    let admin = wizard.made.login();
    wizard.begin(&admin, ella_by_name()).expect("begun");
    assert!(wizard.held().is_some());
    wizard.core().logout(&admin);
    assert_eq!(wizard.held(), None);
    let admin = wizard.made.login();
    let late = wizard.begin(&admin, ella_by_name()).expect("begun");
    wizard.core().clocks.pass(CEREMONY_LIFETIME);
    let (soft, device) = (first::soft_for(&late, 4), SoftDevice::new());
    let refused = wizard.open(&admin, first::made(&late, &soft, &device));
    assert_eq!(refused.map(drop), Err(ApiError::RegistrationExpired));
    wizard.begin(&admin, ella_by_name()).expect("begun");
    wizard.core().clocks.pass(CEREMONY_LIFETIME);
    assert_eq!(wizard.held(), None);

    // The time is that of the confirmation: asking again gives no more of it, nor does a passkey that is refused.
    wizard.begin(&admin, ella_by_name()).expect("begun");
    let half = CEREMONY_LIFETIME / 2;
    wizard.core().clocks.pass(half);
    let (again, _) = wizard.passkey(&admin).expect("in time");
    let (soft, device) = (first::soft_for(&again, 5), SoftDevice::new());
    let mut refused = first::made(&again, &soft, &device);
    refused.attestation_object.0.clear();
    let refused = wizard.open(&admin, refused).map(drop);
    assert_eq!(refused, Err(ApiError::RegistrationRefused));
    wizard.passkey(&admin).expect("in time");
    wizard.core().clocks.pass(half);
    let late = wizard.passkey(&admin).map(drop);
    assert_eq!(late, Err(ApiError::RegistrationExpired));
}

/// AC3: the enrollment has an end of its own, whatever its member does meanwhile.
#[test]
fn an_enrollment_ends_with_its_time() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-time");
    let mut ella = wizard.nearly(2);
    let step = SESSION_IDLE / 2;
    // What the page reads by itself is no use of the session.
    let used = ROUTES.iter().find(|route| route.name == "setPassphrase");
    let (proof, step_up) = (sample::session_proof(), sample::step_up());
    for _ in 0..ENROLLMENT_LIFETIME.as_secs() / step.as_secs() {
        let asked = ella.page.asks(used.expect("there"), &proof, &step_up);
        assert_eq!(wizard.core().admit(&asked).map(drop), Ok(()));
        wizard.core().clocks.pass(step);
    }
    let refused = wizard.finish(&ella, &wizard.made.reference()).map(drop);
    assert_eq!(refused, Err(ApiError::SessionEnded));
    wizard.has_nothing_of(&ella);
}

/// AC3: another reference completes nothing, and the right one does afterwards.
#[test]
fn another_reference_completes_nothing() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-reference");
    let ella = wizard.nearly(2);
    let reference = wizard.made.reference();
    assert!(wizard.finish(&ella, "0000").is_err());
    assert!(wizard.members().is_empty() && wizard.has_no_keys());
    wizard.finish(&ella, &reference).expect("enrolled");
    wizard.has_all_of(&ella);
}

/// The first two rows: `core.db` has the intent, with or without the empty file, and no key is written. The next start
/// forgets the account, and the administrator enrolls the member again.
#[test]
fn a_crash_before_the_keys_leaves_no_account() {
    let _alone = alone();
    for is_file_there in [true, false] {
        let mut wizard = Wizard::new(&format!("enroll-crash-intent-{is_file_there}"));
        let ella = wizard.nearly(2);
        let _keys = wizard.intends(&ella);
        if !is_file_there {
            let path = wizard.core().data.join("wrappers.db");
            std::fs::remove_file(path).expect("it was there");
        }
        wizard.crash();
        assert!(wizard.login(&ella).is_err());
        wizard.has_nothing_of(&ella);
        let ella = wizard.nearly(3);
        wizard
            .finish(&ella, &wizard.made.reference())
            .expect("enrolled");
        wizard.has_all_of(&ella);
    }
}

type Keys = (
    Option<u64>,
    Arc<vilicus_crypto::MemberDek>,
    Vec<vilicus_storage::WrapperChange>,
);

impl Wizard {
    /// Has the reference typed, and nothing stored.
    pub(super) fn confirms_the_destination(&self, of: &Newcomer) {
        let access = &self.core().access;
        let recipient = AlertRecipient::Member(of.member);
        let destinations = access.destinations();
        let row = destinations.confirm_unstored(recipient, false, &self.made.reference());
        let row = row.expect("confirmed");
        access.state().enrolling.confirmed_for_tests(row);
    }

    /// Has the reference typed, and the Core go as far as the intent.
    fn intends(&self, of: &Newcomer) -> Keys {
        let core = self.core();
        let by = core.admitted(&of.session).expect("lasts");
        self.confirms_the_destination(of);
        let (intent, dek, changes) = core.access.whole(&by, at_once(noon())).expect("whole");
        drop(fresh_wrappers(&core.data).expect("made"));
        let copy = core.wait(core.access.intend(intent)).expect("stored");
        assert_eq!(self.counter().intended, Some(1));
        (copy, dek, changes)
    }

    /// The same, as far as the keys.
    fn has_keys(&self, of: &Newcomer) {
        let (copy, dek, changes) = self.intends(of);
        let mut wrappers = fresh_wrappers(&self.core().data).expect("opened");
        let founded = found_household(&mut wrappers, copy, &dek, changes, noon());
        drop(founded.expect("founded"));
        wrappers.close().expect("closed");
    }
}

/// The third row: the keys are written, and the recovery secret is on paper. The next start makes the account, and the
/// member signs in with the passkey they made.
#[test]
fn a_crash_after_the_keys_leaves_the_whole_account() {
    let _alone = alone();
    let mut wizard = Wizard::new("enroll-crash-keys");
    let ella = wizard.nearly(2);
    wizard.has_keys(&ella);
    assert!(wizard.members().is_empty());
    // A file that is ahead of `core.db` is no older one.
    let core = wizard.core();
    let now = core.wait(wrappers_state(&core.data, core.core_db.get()));
    assert!(matches!(now, Some((WrappersState::Opens, None))));
    assert!(wizard.counter().confirmed < Some(1));
    wizard.crash();
    let state = wizard.login(&ella).expect("signed in");
    assert_eq!(state.member, ella.member);
    // Locked: nobody typed the passphrase since.
    assert_eq!(name_and_language(&state), ("Ella", Language::French, None));
    wizard.has_all_of(&ella);
    let actions = wizard.actions_of(ella.member);
    for action in ["member.enroll", "member.add_device"] {
        let times = actions.iter().filter(|one| *one == action).count();
        assert_eq!(times, 1, "{action}");
    }
    // It is settled once.
    wizard.crash();
    wizard.login(&ella).expect("signed in");
    wizard.has_all_of(&ella);
}

/// The entries are stored with the account: `core.db` has them while the audit writer did not take them.
#[test]
fn the_member_is_stored_with_the_entries() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-with-entries");
    let ella = wizard.nearly(2);
    let core = wizard.core();
    let typed = vilicus_proto::client::TypedReference {
        reference: wizard.made.reference(),
    };
    // It answers that there is room, and takes no entry.
    core.writer.set(Mode::Holds);
    let (access, by) = (
        core.access.clone(),
        core.admitted(&ella.session).expect("lasts"),
    );
    let step = core
        .runtime
        .spawn(async move { access.finish_enrollment(&by, &typed).await });
    let deadline = std::time::Instant::now() + LONG;
    while wizard.members().is_empty() {
        assert!(std::time::Instant::now() < deadline, "nobody is stored");
        std::thread::sleep(MOMENT);
    }
    let core_db = core.core_db.get().expect("open");
    let (owed, _) = core.wait(core_db.owed_entries()).expect("read");
    let owed: Vec<_> = owed.iter().map(OwedEntry::entry).collect();
    for action in ["member.enroll", "member.add_device"] {
        let is_it = |entry: &&&AuditEntry| {
            entry.action.as_str() == action && entry.member == Some(ella.member)
        };
        assert_eq!(owed.iter().filter(is_it).count(), 1, "{action}");
    }
    step.abort();
    core.writer.set(Mode::Records);
}

/// The last rows: the account is stored, and the partitions were not open yet.
#[test]
fn a_crash_after_the_account_leaves_a_member_who_signs_in() {
    let _alone = alone();
    let mut wizard = Wizard::new("enroll-crash-account");
    let ella = wizard.nearly(2);
    // A service that knows no partition stores the member and opens nothing.
    wizard
        .finish(&ella, &wizard.made.reference())
        .expect("enrolled");
    wizard.crash();
    let state = wizard.login(&ella).expect("signed in");
    assert_eq!(name_and_language(&state), ("Ella", Language::French, None));
    wizard.has_all_of(&ella);
}

/// What cannot be read now is not settled now: nobody is enrolled meanwhile, and the administrator signs in.
#[test]
fn keys_that_cannot_be_read_settle_nothing() {
    let _alone = alone();
    let mut wizard = Wizard::new("enroll-unreadable");
    let ella = wizard.nearly(2);
    wizard.has_keys(&ella);
    let path = wizard.core().data.join("wrappers.db");
    let whole = std::fs::read(&path).expect("read");
    std::fs::write(&path, vec![0x5a; whole.len()]).expect("written");
    wizard.crash();
    let admin = wizard.made.login();
    let refused = wizard.begin(&admin, ella_by_name()).map(drop);
    assert_eq!(refused, Err(ApiError::StorageUnavailable));
    // The page would have the browser forget the key of a member who may be there.
    assert_eq!(wizard.setup_of(&admin), None);
    assert!(wizard.members().is_empty());
    assert!(wizard.read(|tables| Ok(tables.enrollment_intent()?.is_some())));
    // Root is told that this is open, and why.
    let status = wizard.status(true);
    assert_eq!(status.first_member, Some(FirstMember::Unsettled));
    // Nor is their browser told that nobody has its key, and one that nobody has is told the same.
    let refused = wizard.login(&ella).map(drop);
    assert_eq!(refused, Err(ApiError::StorageUnavailable));
    let core = wizard.core();
    let unknown = core.proof_of(&SoftDevice::new());
    let login = login_for(&core.begin_login(), &ella.soft, unknown);
    let refused = core.wait(core.access.login(&login)).map(drop);
    assert_eq!(refused, Err(ApiError::StorageUnavailable));

    assert_eq!(wizard.setup_of(&admin), None);
    std::fs::write(&path, whole).expect("written");
    // It is looked at again as somebody is to be enrolled, and they are there.
    let refused = wizard.begin(&admin, ella_by_name()).map(drop);
    assert_eq!(refused, Err(ApiError::NotFound));
    assert_eq!(wizard.status(true).first_member, None);
    wizard.login(&ella).expect("signed in");
    wizard.has_all_of(&ella);
}

/// Nobody is stored for an administrator who has a step to do again: whoever takes the instance back meanwhile would find
/// a household that they did not found.
#[test]
fn nobody_is_enrolled_for_an_administrator_who_is_not_confirmed() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-confirmed");
    let ella = wizard.nearly(2);
    let by = wizard.core().admitted(&ella.session).expect("lasts");
    let recipient = AlertRecipient::Member(ella.member);
    let destinations = wizard.core().access.destinations();
    let row = destinations.confirm_unstored(recipient, false, &wizard.made.reference());
    let mut state = wizard.core().access.state();
    state.enrolling.confirmed_for_tests(row.expect("confirmed"));
    drop(state);
    let (intent, ..) = wizard
        .core()
        .access
        .whole(&by, at_once(noon()))
        .expect("whole");

    let other = Made::new("enroll-unconfirmed");
    let stored = other
        .core()
        .wait(other.core().access.intend(intent.clone()));
    assert_eq!(stored, Err(ApiError::NotFound));
    let stored = wizard.core().wait(wizard.core().access.intend(intent));
    assert_eq!(stored, Ok(Some(0)));
}

/// What may have changed since a step was done is looked at again in the transaction that stores the intent.
#[test]
fn what_was_good_before_is_checked_again_as_it_is_stored() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-again-checked");
    let ella = wizard.nearly(2);
    let core = wizard.core();
    let by = core.admitted(&ella.session).expect("lasts");
    let recipient = AlertRecipient::Member(ella.member);
    let destinations = core.access.destinations();
    let row = destinations.confirm_unstored(recipient, false, &wizard.made.reference());
    let confirmed = row.expect("confirmed");
    core.access.state().enrolling.confirmed_for_tests(confirmed);
    let (good, ..) = core.access.whole(&by, at_once(noon())).expect("whole");
    let intend = |intent: &EnrollmentIntentRow| core.wait(core.access.intend(intent.clone()));
    let with = |passkey: PasskeyRow, destination: PushDestinationRow| {
        let device = good.device().clone();
        EnrollmentIntentRow::new(good.member().clone(), passkey, device, destination, false)
    };

    // Another account has the passkey, or its user handle.
    let theirs = wizard.read(|tables| tables.passkeys()).remove(0);
    for passkey in [
        PasskeyRow {
            credential_id: theirs.credential_id.clone(),
            ..good.passkey().clone()
        },
        PasskeyRow {
            user_handle: theirs.user_handle,
            ..good.passkey().clone()
        },
    ] {
        let taken = with(passkey, good.destination().clone());
        assert_eq!(intend(&taken), Err(ApiError::RegistrationRefused));
    }
    // The server is on the network of the household, and is not named as such any more.
    let private = PushDestinationRow {
        host: "push.home.arpa".to_owned(),
        port: 8443,
        // Good enough there, and nowhere else.
        topic: "of-ella".to_owned(),
        token: None,
        ..good.destination().clone()
    };
    let private = with(good.passkey().clone(), private);
    assert!(intend(&private).is_err());
    assert!(wizard.read(|tables| Ok(tables.enrollment_intent()?.is_none())));
    assert_eq!(wizard.counter().intended, None);
    wizard.read(|tables| {
        tables.set_private_destination(&PrivateDestinationRow {
            host: "push.home.arpa".to_owned(),
            port: 8443,
            range: "10.0.0.0/24".to_owned(),
            named_at: noon(),
        })
    });
    assert_eq!(intend(&private), Ok(Some(0)));
    // Somebody is a member already.
    let member = good.member().clone();
    wizard.read(move |tables| tables.insert_member(&member));
    assert_eq!(intend(&private), Err(ApiError::RegistrationRefused));
}

/// Nobody is stored whose entries the audit log would not take.
#[test]
fn nobody_is_enrolled_while_nothing_is_recorded() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-unrecorded");
    let ella = wizard.nearly(2);
    let reference = wizard.made.reference();
    wizard.core().writer.set(Mode::Leaves);
    let refused = wizard.finish(&ella, &reference).map(drop);
    assert_eq!(refused, Err(ApiError::NotRecorded));
    assert!(wizard.members().is_empty() && wizard.has_no_keys());
    wizard.core().writer.set(Mode::Records);
    wizard.finish(&ella, &reference).expect("enrolled");
    wizard.has_all_of(&ella);
}

/// An enrollment that somebody began as the administrator ends as the one with the recovery code comes back. It does not go
/// on once root checked them, and they enroll the member themselves: once they signed in, and confirmed where they are
/// alerted (D196).
#[test]
fn a_recovery_ends_the_enrollment_that_was_begun_before() {
    let _alone = alone();
    let mut wizard = Wizard::new("enroll-recovered");
    let theirs = wizard.nearly(2);
    let reference = wizard.made.reference();
    let (soft, device) = wizard.made.come_back(&wizard.code, 3);
    // At once: it had a key.
    let held = wizard.core().access.state().enrolling.step_for_tests();
    assert_eq!(held, None);
    let refused = wizard.finish(&theirs, &reference).map(drop);
    assert_eq!(refused, Err(ApiError::SessionEnded));
    wizard.has_nothing_of(&theirs);

    (wizard.made.soft, wizard.made.device) = (soft, device);
    let is_held_back = |waits_for: OpenStep| {
        assert_eq!(wizard.made.status().open, Some(waits_for));
        let admin = wizard.made.login();
        let refused = wizard.ask(&admin, ella_by_name()).map(drop);
        assert_eq!(refused, Err(ApiError::NotFound), "{waits_for:?}");
        let refused = wizard.passkey(&admin).map(drop);
        assert_eq!(refused, Err(ApiError::RegistrationExpired), "{waits_for:?}");
        admin
    };
    is_held_back(OpenStep::RecoveryCode);
    wizard.made.awaits_the_sign_in();
    is_held_back(OpenStep::SignIn);
    assert_eq!(wizard.made.signs_in_at_the_end(), Ok(true));
    let admin = is_held_back(OpenStep::DestinationAgain);
    recovery::test_again(&wizard.made, &admin).expect("sent");
    is_held_back(OpenStep::DestinationAgain);
    let reference = wizard.made.reference();
    let state = wizard.made.type_reference(&wizard.made.login(), &reference);
    assert!(state.expect("kept").setup == Some(SetupStep::FirstMember));
    let ella = wizard.nearly(4);
    let reference = wizard.made.reference();
    wizard.finish(&ella, &reference).expect("enrolled");
    wizard.has_all_of(&ella);
}

/// What was asked before a step of the setup opened again is not confirmed after it, and nobody is stored then.
#[test]
fn a_step_that_opens_again_holds_back_what_was_asked_before() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-asked-before");
    let admin = wizard.made.login();
    let asked = wizard.ask(&admin, ella_by_name()).expect("asked");
    recovery::replace(&wizard.made, &admin).expect("replaced");
    let confirmed = confirm(&asked, &wizard.made.soft);
    assert!(wizard.core().step_up(&admin, &confirmed).is_err());
    let none = wizard.passkey(&admin).map(drop);
    assert_eq!(none, Err(ApiError::RegistrationExpired));

    let (admin, code) = wizard.made.finish();
    let asked = wizard.ask(&admin, ella_by_name()).expect("asked");
    wizard.made.come_back(&code, 5);
    let confirmed = confirm(&asked, &wizard.made.soft);
    let refused = wizard.core().step_up(&admin, &confirmed);
    assert_eq!(refused, Err(ApiError::SessionEnded));
    assert!(wizard.members().is_empty());
}

/// D196: root waits for the administrator to sign in. A member who does, in the same browser or in another, is not taken
/// for them, and their passkey gives no number: it is told as what it is.
#[test]
fn a_member_is_not_taken_for_the_administrator_whom_root_waits_for() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-last-sign-in");
    let ella = wizard.nearly(2);
    let reference = wizard.made.reference();
    wizard.finish(&ella, &reference).expect("enrolled");
    let core = wizard.core();
    recovery::replace(&wizard.made, &wizard.made.login()).expect("replaced");

    wizard.made.begin().expect("begun");
    let of_member = checking::check(core, &ella.soft);
    assert_eq!(of_member, Err(ApiError::CheckOfMember));
    // It is no hint that the passkey of the operator was refused.
    assert_eq!(wizard.made.status().check_refusal_seen_at, None);

    wizard.made.awaits_the_sign_in();
    let is_signed_in = || {
        let told = core.wait(core.access.is_signed_in()).expect("read");
        assert_eq!(wizard.made.status().is_signed_in, told);
        told
    };
    assert!(!is_signed_in());
    let state = wizard.login(&ella).expect("signed in");
    assert!(state.setup.is_none());
    assert!(!is_signed_in());
    assert_eq!(wizard.made.status().open, Some(OpenStep::SignIn));
    wizard.made.login();
    assert!(is_signed_in());
    assert_eq!(wizard.made.signs_in_at_the_end(), Ok(true));
}

const HOUR_MILLIS: i64 = 60 * 60 * 1000;

/// D194: an enrollment lasts as long as it does whatever becomes of the wall clock, forward or back.
#[test]
fn a_clock_jump_neither_ends_an_enrollment_nor_makes_it_longer() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-jump");
    let clocks = &wizard.core().clocks;
    let ella = wizard.nearly(2);
    clocks.move_wall(5 * HOUR_MILLIS);
    assert!(wizard.held().is_some());
    clocks.move_wall(-10 * HOUR_MILLIS);
    assert!(wizard.held().is_some());
    clocks.pass(ENROLLMENT_LIFETIME);
    assert_eq!(wizard.held(), None);
    let late = wizard.finish(&ella, &wizard.made.reference()).map(drop);
    assert_eq!(late, Err(ApiError::SessionEnded));

    let admin = wizard.made.login();
    wizard.begin(&admin, ella_by_name()).expect("begun");
    clocks.move_wall(-HOUR_MILLIS);
    wizard.passkey(&admin).expect("in time");
    clocks.pass(CEREMONY_LIFETIME);
    assert_eq!(wizard.held(), None);

    let ella = wizard.nearly(3);
    clocks.move_wall(2 * HOUR_MILLIS);
    let reference = wizard.made.reference();
    wizard.finish(&ella, &reference).expect("enrolled");
    wizard.has_all_of(&ella);
}

/// D194: the first member is an adult. They see that the clock is in doubt and say that it is right, which the
/// administrator may not, and their data is locked no later for it.
#[test]
fn the_first_member_acknowledges_a_clock_jump() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-clock");
    let ella = wizard.nearly(2);
    let reference = wizard.made.reference();
    wizard.finish(&ella, &reference).expect("enrolled");
    let core = wizard.core();
    let db = core.core_db.get().expect("open");
    let veto = StartDeadline::AdultVeto {
        change: new_id(),
        by: noe(),
    };
    core.wait(db.start_deadline(veto)).expect("started");
    let suspended = |secret: &SessionSecret| {
        let by = core.admitted(secret).expect("lasts");
        let told = core.wait(suspension::status(&core.access, &by));
        told.expect("told").suspended
    };
    let secret = core.login_on(&ella.device, &ella.soft);
    assert!(suspended(&secret).is_none());
    let left = || core.access.household().left(ella.member);
    let before = left().expect("unlocked");

    core.clocks.move_wall(2 * HOUR_MILLIS);
    let shown = suspended(&secret).expect("it jumped");
    assert!(shown.may_acknowledge);
    let of_admin = suspended(&wizard.made.login()).expect("it jumped");
    assert!(!of_admin.may_acknowledge);
    assert_eq!(left(), Some(before - Duration::from_secs(2 * 60 * 60)));

    let by = core.admitted(&secret).expect("lasts");
    let asked = vilicus_proto::client::ClockToAcknowledge {
        suspension: shown.suspension,
        last_doubt: shown.last_doubt,
    };
    let prompt = core.wait(suspension::begin(&core.access, &by, asked));
    let confirmed = confirm(&prompt.expect("asked"), &ella.soft);
    core.step_up(&secret, &confirmed).expect("acknowledged");
    assert!(suspended(&secret).is_none());
    // Put back, it gives them no more time than there was.
    core.clocks.move_wall(-20 * HOUR_MILLIS);
    assert!(left().expect("unlocked") <= before);
}

/// AC5: the administrator and the member have an account each in the same browser, and neither passkey opens the
/// session of the other, whichever key signs beside it.
#[test]
fn one_account_never_opens_the_session_of_the_other() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-two-accounts");
    let ella = wizard.nearly(2);
    wizard
        .finish(&ella, &wizard.made.reference())
        .expect("enrolled");
    let core = wizard.core();
    let (admin, own) = (&wizard.made, &ella);
    for (soft, device) in [(&admin.soft, &own.device), (&own.soft, &admin.device)] {
        let login = login_for(&core.begin_login(), soft, core.proof_of(device));
        let refused = core.wait(core.access.login(&login)).map(drop);
        assert_eq!(refused, Err(ApiError::DeviceOtherMember));
    }
    let state = wizard.login(&ella).expect("signed in");
    assert_eq!(name_and_language(&state).0, "Ella");
    let session = core.session(&admin.login()).expect("signed in");
    assert!(session.account == Account::Administrator);
    assert_ne!(session.member, ella.member);
}

/// Only the administrator enrolls the first member, once the setup is finished, and once.
#[test]
fn the_first_member_is_enrolled_by_the_administrator_and_once() {
    let _alone = alone();
    let early = Made::new("enroll-early");
    let core = early.core();
    let by = core.admitted(&early.login()).expect("lasts");
    let refused = core.wait(core.access.begin_enrollment(&by, ella_by_name()));
    assert_eq!(refused.map(drop), Err(ApiError::NotFound));

    let wizard = Wizard::new("enroll-once");
    let ella = wizard.nearly(2);
    wizard
        .finish(&ella, &wizard.made.reference())
        .expect("enrolled");
    for secret in [&wizard.made.login(), &ella.session] {
        let refused = wizard.begin(secret, ella_by_name()).map(drop);
        assert_eq!(refused, Err(ApiError::NotFound));
    }
    assert_eq!(wizard.setup_of(&wizard.made.login()), None);
}

/// What nobody can undo takes the passkey of the administrator, bound to the name that was typed (D193).
#[test]
fn the_administrator_confirms_whose_household_it_is() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-step-up");
    let admin = wizard.made.login();
    // Nothing is begun by asking.
    let prompt = wizard.ask(&admin, ella_by_name()).expect("asked");
    let none = wizard.passkey(&admin).map(drop);
    assert_eq!(none, Err(ApiError::RegistrationExpired));
    assert_eq!(wizard.held(), None);
    let asked: vilicus_proto::step_up::StepUpRequest =
        vilicus_proto::wire::decode(&prompt.request.0).expect("read");
    assert_eq!(asked.action.as_str(), "administrator.enroll_member");
    let shown: NewMember = vilicus_proto::wire::decode(asked.parameters.as_slice()).expect("read");
    assert_eq!((&*shown.name, shown.language), ("Ella", Language::French));
    // Another name is another request.
    let other = NewMember {
        name: " Noe\u{301} ".to_owned(),
        ..ella_by_name()
    };
    let other = wizard.ask(&admin, other).expect("asked");
    let asked: vilicus_proto::step_up::StepUpRequest =
        vilicus_proto::wire::decode(&other.request.0).expect("read");
    let shown: NewMember = vilicus_proto::wire::decode(asked.parameters.as_slice()).expect("read");
    assert_eq!(shown.name, "No\u{e9}");
    let swapped = StepUp {
        request_id: prompt.request_id.clone(),
        ..confirm(&other, &wizard.made.soft)
    };
    assert!(wizard.core().step_up(&admin, &swapped).is_err());
    assert_eq!(wizard.held(), None);

    wizard.begin(&admin, ella_by_name()).expect("begun");
    // It is of the session it was confirmed in.
    let elsewhere = wizard.core().pair(ella()).expect("paired");
    let elsewhere = wizard.core().login_on(&elsewhere, &wizard.made.soft);
    let none = wizard.passkey(&elsewhere).map(drop);
    assert_eq!(none, Err(ApiError::RegistrationExpired));
    // Their passkey is called what was confirmed, whatever the page has that asks for it.
    let by = wizard.core().admitted(&admin).expect("lasts");
    let asked = wizard.core().access.begin_member_passkey(&by);
    let asked = wizard.core().wait(asked).expect("begun");
    assert_eq!(asked.name.as_deref(), Some("Ella"));
    // So is the passkey that is made next, and another session does not use it up.
    let (prompt, _) = wizard.passkey(&admin).expect("begun");
    let (soft, device) = (first::soft_for(&prompt, 2), SoftDevice::new());
    let none = wizard.open(&elsewhere, first::made(&prompt, &soft, &device));
    assert_eq!(none.map(drop), Err(ApiError::RegistrationExpired));
    let opened = wizard.open(&admin, first::made(&prompt, &soft, &device));
    assert!(opened.is_ok());
    let entries = wizard.core().writer.entries();
    let done = entries.iter().filter(|entry| {
        entry.action.as_str() == "administrator.enroll_member"
            && entry.outcome == AuditOutcome::Done
    });
    assert_eq!(done.count(), 1);
}

/// How often the administrator was told that the files have a household that `core.db` does not know.
fn told_of_another(wizard: &Wizard) -> usize {
    let raised = wizard.core().access.0.alerts.raised();
    let unknown = Alert::from(InstanceAdminAlert::HouseholdUnknown);
    raised.iter().filter(|alert| **alert == unknown).count()
}

/// The household of a member whom `core.db` knows is no other one, wherever the enrollment stopped before.
#[test]
fn a_healthy_instance_alerts_nobody_as_it_starts() {
    let _alone = alone();
    for is_whole in [true, false] {
        let mut wizard = Wizard::new(&format!("enroll-healthy-{is_whole}"));
        let ella = wizard.nearly(2);
        if is_whole {
            let finished = wizard.finish(&ella, &wizard.made.reference());
            finished.expect("enrolled");
        } else {
            wizard.has_keys(&ella);
        }
        wizard.crash();
        wizard.starts();
        assert_eq!(wizard.members().len(), 1);
        assert_eq!(told_of_another(&wizard), 0);
    }
}

/// T182, R127: a `core.db` from before the enrollment beside the keys of the household asks nobody for a passphrase or a
/// paper. The administrator is told as the Core finds it, and nobody's keys are touched.
#[test]
fn an_older_core_db_enrolls_nobody_beside_the_household() {
    let _alone = alone();
    let theirs = Wizard::new("enroll-household");
    let ella = theirs.nearly(2);
    theirs
        .finish(&ella, &theirs.made.reference())
        .expect("enrolled");
    let keys = std::fs::read(theirs.core().data.join("wrappers.db")).expect("read");

    let mut wizard = Wizard::new("enroll-older");
    let path = wizard.core().data.join("wrappers.db");
    let admin = wizard.made.login();
    assert_eq!(wizard.setup_of(&admin), Some(SetupStep::FirstMember));
    // The file is put there while somebody is enrolled: at the last step, and before the first one.
    let late = wizard.nearly(2);
    std::fs::write(&path, &keys).expect("written");
    let refused = wizard.finish(&late, &wizard.made.reference()).map(drop);
    assert_eq!(refused, Err(ApiError::OtherHousehold));
    assert!(wizard.read(|tables| Ok(tables.enrollment_intent()?.is_none())));
    std::fs::rename(&path, path.with_extension("away")).expect("moved");
    let admin = wizard.made.login();
    let prompt = wizard.ask(&admin, ella_by_name()).expect("asked");
    std::fs::write(&path, &keys).expect("written");
    let refused = wizard
        .core()
        .step_up(&admin, &confirm(&prompt, &wizard.made.soft));
    assert_eq!(refused, Err(ApiError::StepUpFailed));
    let refused = wizard.ask(&admin, ella_by_name()).map(drop);
    assert_eq!(refused, Err(ApiError::OtherHousehold));
    assert_eq!(told_of_another(&wizard), 0);

    // Root is told at once, and once the files are apart again that the step is open.
    let other = Some(FirstMember::OtherHousehold);
    assert_eq!(wizard.status(false).first_member, other);
    std::fs::rename(&path, path.with_extension("apart")).expect("moved");
    let status = wizard.status(false);
    assert_eq!(status.first_member, Some(FirstMember::Due));
    std::fs::rename(path.with_extension("apart"), &path).expect("moved");

    // It is there as the Core starts. Nobody has to ask.
    wizard.crash();
    wizard.starts();
    assert_eq!(told_of_another(&wizard), 1);
    let admin = wizard.made.login();
    assert_eq!(wizard.setup_of(&admin), Some(SetupStep::OtherHousehold));
    assert_eq!(told_of_another(&wizard), 1);
    let refused = wizard.ask(&admin, ella_by_name()).map(drop);
    assert_eq!(refused, Err(ApiError::OtherHousehold));
    assert_eq!(std::fs::read(&path).expect("read"), keys);

    // A file of the partition of a household is one too, whatever the keys are.
    std::fs::rename(&path, path.with_extension("away")).expect("moved");
    let file = wizard.core().data.join("tasks.household.db");
    std::fs::write(&file, b"of another").expect("written");
    wizard.crash();
    let admin = wizard.made.login();
    assert_eq!(wizard.setup_of(&admin), Some(SetupStep::OtherHousehold));
    // And once the files belong together, the step is there again.
    std::fs::rename(&file, file.with_extension("away")).expect("moved");
    wizard.crash();
    let admin = wizard.made.login();
    assert_eq!(wizard.setup_of(&admin), Some(SetupStep::FirstMember));
    let ella = wizard.nearly(3);
    wizard
        .finish(&ella, &wizard.made.reference())
        .expect("enrolled");
    wizard.has_all_of(&ella);
}

/// An empty `wrappers.db` beside a counter that says it was written is one that was put back: refused, and the adults are
/// told.
#[test]
fn an_empty_file_beside_a_counter_is_refused_with_an_alert() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-counter");
    let ella = wizard.nearly(2);
    wizard.read(|tables| {
        tables.set_wrapper_counter(WrapperCounterRow {
            confirmed: Some(3),
            intended: None,
        })
    });
    let refused = wizard.finish(&ella, &wizard.made.reference()).map(drop);
    assert_eq!(refused, Err(ApiError::StorageUnavailable));
    assert!(wizard.members().is_empty());
    let raised = wizard.core().access.0.alerts.raised();
    let is_it = |alert: &Alert| matches!(alert, Alert::EveryAdult(AdultsAlert::MemberKeyRefused { member, .. }) if *member == ella.member);
    assert!(raised.iter().any(is_it), "{raised:?}");
}

/// F2 of the review: once the file can be read again, the member themselves goes on, by the step they were at or by
/// signing in. Nobody else has to look first.
#[test]
fn a_member_goes_on_once_the_keys_can_be_read_again() {
    let _alone = alone();
    for signs_in in [false, true] {
        let mut wizard = Wizard::new(&format!("enroll-again-{signs_in}"));
        let ella = wizard.nearly(2);
        wizard.has_keys(&ella);
        let path = wizard.core().data.join("wrappers.db");
        let whole = std::fs::read(&path).expect("read");
        std::fs::write(&path, vec![0x5a; whole.len()]).expect("written");
        if signs_in {
            wizard.crash();
        } else {
            // As after the write whose end could not be read.
            let core = wizard.core();
            core.wait(async { *core.access.0.known.lock().await = None });
        }
        let reference = wizard.made.reference();
        let goes_on = || match signs_in {
            true => wizard.login(&ella).map(drop),
            false => wizard.finish(&ella, &reference).map(drop),
        };
        for _ in 0..2 {
            assert!(goes_on().is_err());
            assert!(wizard.members().is_empty());
        }
        std::fs::write(&path, whole).expect("written");
        assert_eq!(goes_on(), Ok(()), "{signs_in}");
        wizard.has_all_of(&ella);
    }
}

#[test]
fn a_name_shows_something_and_all_of_it() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-names");
    let admin = wizard.made.login();
    let begin = |name: &str| {
        let new = NewMember {
            name: name.to_owned(),
            language: Language::English,
        };
        wizard.begin(&admin, new).map(drop)
    };
    let longest = "\u{e9}".repeat(NAME_MAX_CHARS);
    let marks = "\u{323}".repeat(PASSPHRASE_MAX_COMBINING_RUN);
    for refused in [
        "",
        "  ",
        "El\u{202e}la",
        "El\u{200b}la",
        "Ella\n",
        &format!("{longest}e"),
        // A stack of marks on one letter would cover what is around the name.
        &format!("e{marks}\u{323}"),
        // What belongs elsewhere, typed here.
        &wizard.code.replace('-', ""),
        &wizard.code.replace('-', " ").to_lowercase()[..NAME_MAX_CHARS],
        &vilicus_proto::one_time_token::OneTimeToken::from_bytes([7; 16]).to_text(),
    ] {
        // A line break at its end is no part of a name.
        let expected = match refused {
            "Ella\n" => Ok(()),
            _ => Err(ApiError::MemberNameRefused),
        };
        assert_eq!(begin(refused), expected, "{refused:?}");
    }
    for taken in [
        "Ella",
        "No\u{eb}l",
        "Marie-Ange",
        "Wolfeschlegelsteinhausenbergerdorff",
        // Its passkey is told apart all the same.
        "Administration",
        "\u{41c}\u{438}\u{440}",
        &longest,
    ] {
        assert_eq!(begin(taken), Ok(()), "{taken:?}");
    }
}

/// A session in which somebody is enrolled does that and ends, and does nothing of the administrator's or of a member's.
/// No other session has a step of it.
#[test]
fn the_session_of_an_enrollment_does_nothing_else() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-session");
    let core = wizard.core();
    let mut ella = wizard.newcomer(2);
    let mut admin = Page::of(
        wizard.made.device.clone(),
        core.wait({
            let device = core.proof_of(&wizard.made.device);
            let login = login_for(&core.begin_login(), &wizard.made.soft, device);
            async move { core.access.login(&login).await }
        })
        .expect("signed in"),
    );
    let (proof, step_up) = (sample::session_proof(), sample::step_up());
    let mut told = [Vec::new(), Vec::new()];
    for route in ROUTES.iter().filter(|route| route.needs_session) {
        // It is the last thing that a session asks.
        if route.name == "logout" {
            continue;
        }
        for (page, names) in [&mut ella.page, &mut admin].into_iter().zip(&mut told) {
            match core.admit(&page.asks(route, &proof, &step_up)) {
                Ok(_) => names.push(route.name),
                Err(refused) => assert_eq!(refused, ApiError::NotFound, "{}", route.name),
            }
        }
    }
    let [of_ella, of_admin] = told;
    let shared: Vec<_> = of_ella
        .iter()
        .filter(|name| of_admin.contains(name))
        .collect();
    assert_eq!(shared, [&"session", &"sessionId"]);
    let own: Vec<_> = of_ella
        .iter()
        .filter(|name| !of_admin.contains(name))
        .collect();
    assert_eq!(
        own,
        [
            &"setPassphrase",
            &"beginRecoverySecret",
            &"confirmRecoverySecret",
            &"testMemberDestination",
            &"finishEnrollment"
        ]
    );
}

/// Story 11.1, AC2 and AC4: each member with their name, whether they are unlocked and whether their alerts leave, at a
/// terminal, and all of it but the names elsewhere. An enrollment that was left is an open step.
#[test]
fn root_reads_who_the_members_are() {
    let _alone = alone();
    // Before their step nobody waits for them.
    let early = Made::new("enroll-status-early");
    let core = early.core();
    assert_eq!(core.wait(core.access.first_member()), Ok(None));
    let wizard = Wizard::new("enroll-status");
    let ella = wizard.nearly(2);
    let status = wizard.status(true);
    assert_eq!(status.first_member, Some(FirstMember::Due));
    assert_eq!(status.kept.expect("read").members, []);
    wizard
        .finish(&ella, &wizard.made.reference())
        .expect("enrolled");
    let noah = new_id();
    let failing_since = at_once(noon());
    wizard.read(move |tables| {
        let mut second = tables.members()?.remove(0);
        (second.id, second.name) = (noah, "Noah".to_owned());
        assert!(tables.insert_member(&second)?);
        let rows = tables.push_destinations()?.into_iter();
        let own = AlertRecipient::Member(ella.member);
        for row in rows.filter(|row| row.recipient == own) {
            tables.set_push_destination(&PushDestinationRow {
                failing_since: Some(failing_since),
                ..row
            })?;
        }
        Ok(())
    });
    let told = |is_at_terminal| {
        let status = wizard.status(is_at_terminal);
        assert_eq!(status.first_member, None);
        let kept = status.kept.expect("read");
        let members = kept.members.into_iter();
        let members = members.map(|one| (one.name, one.is_unlocked));
        let unreached = kept.unreached.into_iter();
        let unreached = unreached.map(|one| (one.name, one.is_instance_admin, one.since));
        (members.collect::<Vec<_>>(), unreached.collect::<Vec<_>>())
    };
    let named = |name: &str| Some(name.to_owned());
    let since = Some(failing_since.wall);
    let (members, unreached) = told(true);
    assert_eq!(members, [(named("Ella"), true), (named("Noah"), false)]);
    assert_eq!(unreached, [(named("Ella"), false, since)]);
    let (members, unreached) = told(false);
    assert_eq!(members, [(None, true), (None, false)]);
    assert_eq!(unreached, [(None, false, since)]);
    // Their time is over.
    wizard.core().clocks.pass(UNLOCK_WINDOW_DEFAULT);
    let (members, _) = told(true);
    assert_eq!(members, [(named("Ella"), false), (named("Noah"), false)]);
}

/// The partition of a member stays open when their session ends, and until its time is over (D113).
#[test]
fn a_session_that_ends_leaves_the_partitions_to_their_time() {
    let _alone = alone();
    let wizard = Wizard::new("enroll-window");
    let ella = wizard.nearly(2);
    wizard
        .finish(&ella, &wizard.made.reference())
        .expect("enrolled");
    let core = wizard.core();
    wizard.has_partitions(ella.member, true);
    core.logout(&ella.session);
    assert_eq!(wizard.rooms.are_open(ella.member), [true, true]);
    core.clocks.pass(UNLOCK_WINDOW_DEFAULT);
    assert_eq!(core.access.household().left(ella.member), None);
    core.access.turn(core.runtime.handle());
    wizard.has_partitions(ella.member, false);
    let writers = wizard.rooms.execution.writers(Partition::Household);
    assert!(writers.is_none());
}
