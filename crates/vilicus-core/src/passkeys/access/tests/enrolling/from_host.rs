//! Story 9.2: the first member is enrolled on the word of root, who has the admin recovery code, and of nobody else.

use vilicus_proto::admin::HostEnrollment;
use vilicus_proto::client::NamedMember;
use vilicus_proto::gateway::NewHostEnrollment;
use vilicus_proto::health::CoreDbState;
use vilicus_proto::session::SESSION_SECRET_LEN;
use vilicus_types::{ONE_TIME_TOKEN_LIFETIME, SESSION_IDLE};

use super::*;
use crate::keys::tests::secret_text;
use crate::passkeys::access::from_host::{CannotEnroll, NotDue, Word};
use crate::passkeys::access::recovery::{CannotRecover, Redeemed};
use crate::passkeys::access::unchecked::UNCHECKED_SESSION;

/// The refusal of a browser that has no token, or none any more.
const ENDED: ApiError = ApiError::SetupSessionEnded;

impl Wizard {
    fn enroll_first(&self, new: NewMember, typed: &str) -> Result<Redeemed, CannotEnroll> {
        let access = &self.core().access;
        let asked = access.enroll_first(new, secret_text(typed), self.made.entry());
        self.core().wait(asked)
    }

    fn due(&self) -> Result<(), NotDue> {
        self.core().wait(self.core().access.first_member_due(None))
    }

    pub(super) fn token(&self) -> SetupCode {
        match self.enroll_first(ella_by_name(), &self.code) {
            Ok(Redeemed::Token(given)) => {
                assert_eq!(given.seconds_left, ONE_TIME_TOKEN_LIFETIME.as_secs());
                SetupCode {
                    code: given.token.to_text(),
                }
            }
            other => panic!("{other:?}"),
        }
    }

    pub(super) fn bring(&self, token: &SetupCode) -> Result<NewHostEnrollment, ApiError> {
        let access = &self.core().access;
        self.core().wait(access.open_host_enrollment(token))
    }

    /// What a browser that brought a token holds.
    fn brought(&self) -> SessionSecret {
        self.bring(&self.token()).expect("opened").secret
    }

    pub(super) fn passkey_on(
        &self,
        held: &SessionSecret,
    ) -> Result<(RegistrationPrompt, Id), ApiError> {
        let core = self.core();
        let told = core.wait(core.access.begin_host_enrollment(held))?;
        let state = core.access.state();
        let prompt = state.enrolling.prompt_for_tests(told.rp_id);
        Ok((prompt.expect("one is under way"), told.device))
    }

    pub(super) fn send(
        &self,
        held: &SessionSecret,
        made: MadePasskey,
    ) -> Result<NewSession, ApiError> {
        let access = &self.core().access;
        self.core().wait(access.enroll_from_host(held, made))
    }

    /// The passkey `number` and the key of the browser of `held`, up to where they are sent.
    pub(super) fn make(
        &self,
        held: &SessionSecret,
        number: u8,
    ) -> (MadePasskey, SoftPasskey, SoftDevice) {
        let (prompt, id) = self.passkey_on(held).expect("begun");
        let (soft, device) = (first::soft_for(&prompt, number), SoftDevice::new());
        let made = first::made(&prompt, &soft, &device);
        (made, soft, SoftDevice { id, ..device })
    }

    /// The member whom root named, in the session of their enrollment.
    pub(super) fn newcomer_on(&self, held: &SessionSecret, number: u8) -> Newcomer {
        let (made, soft, device) = self.make(held, number);
        let opened = self.send(held, made).expect("opened");
        let step = &opened.told.state.enrollment;
        assert_eq!(*step, Some(EnrollmentStep::Passphrase));
        Newcomer {
            session: opened.secret.clone(),
            soft,
            member: opened.told.state.member,
            page: Page::of(device.clone(), opened),
            device,
        }
    }

    /// Has them do all but the last step.
    pub(super) fn goes_on(&self, newcomer: &Newcomer) {
        self.passphrase(newcomer, PASSPHRASE).expect("taken");
        let shown = self.secret(newcomer).expect("shown");
        self.keep(newcomer, &copied(&shown)).expect("kept");
        self.test(newcomer).expect("sent");
    }

    /// Root had the Gateway started again, and the sessions of the first member end.
    fn signs_out(&self) {
        let signed_out = self.core().wait(self.core().access.sign_first_member_out());
        assert_eq!(signed_out, Ok(true));
        self.core().clocks.pass(Duration::from_millis(1));
    }

    fn ends(&self, newcomer: &Newcomer) {
        let done = self.finish(newcomer, &self.made.reference());
        done.expect("enrolled");
        self.has_all(newcomer, true);
    }
}

/// Story 9.9, D207, point 9: root checks the passkey that the first member made, so it stays as it is until they did.
#[test]
fn the_first_member_keeps_their_passkey_until_root_checked() {
    let _alone = alone();
    let wizard = Wizard::new("from-host-passkeys");
    let core = wizard.core();
    let ella = wizard.newcomer_on(&wizard.brought(), 2);
    wizard.goes_on(&ella);
    wizard.ends(&ella);
    wizard.signs_out();
    let secret = core.login_on(&ella.device, &ella.soft);
    let by = core.admitted(&secret).expect("let in");
    let begun = || core.wait(core.access.begin_passkey(&by)).map(drop);
    assert_eq!(begun(), Err(ApiError::PasskeyBeingChecked));
    let checked = core.access.first_member_is_checked(wizard.made.entry());
    assert_eq!(core.wait(checked), Ok(true));
    assert_eq!(begun(), Ok(()));
}

/// AC2: the enrollment is that of Story 9.1 from the passkey on. The audit log and the alerts say that root began it, and
/// the administrator needs no session.
#[test]
fn the_first_member_is_enrolled_from_the_host() {
    let _alone = alone();
    let wizard = Wizard::new("from-host-whole");
    let admin = wizard.made.login();
    let opened = wizard.bring(&wizard.token()).expect("opened");
    assert_eq!(
        opened.named,
        NamedMember {
            member: NewMember {
                name: "Ella".to_owned(),
                language: Language::French
            },
            // Their enrollment has no end of its own but that of its session.
            seconds_left: None,
        }
    );
    let ella = wizard.newcomer_on(&opened.secret, 2);
    wizard.goes_on(&ella);
    assert!(wizard.members().is_empty() && wizard.has_no_keys());
    wizard.ends(&ella);
    wizard.signs_out();
    wizard.login(&ella).expect("signed in");
    let mut actions = wizard.actions_of(ella.member);
    actions.sort();
    let expected = [
        "member.add_device",
        "member.enroll_from_host",
        "member.login",
        "member.unlock",
    ];
    assert_eq!(actions, expected);
    let entries = wizard.core().writer.entries();
    let of = |entry: &&AuditEntry| entry.action.as_str() == "member.open_enrollment";
    let opened: Vec<_> = entries.iter().filter(of).collect();
    assert_eq!(opened.len(), 1);
    assert_eq!(
        (opened[0].member, &opened[0].outcome),
        (None, &AuditOutcome::Done)
    );
    // Nothing of the administrator's changed.
    assert!(wizard.core().session(&admin).is_ok());
    assert_eq!(wizard.setup_of(&admin), None);

    // AC3: there is a member, so there is no token, whatever is typed.
    assert_eq!(wizard.due(), Err(NotDue::Unchecked));
    for typed in [&*wizard.code, "x"] {
        let refused = wizard.enroll_first(ella_by_name(), typed);
        assert_eq!(refused, Err(CannotEnroll::NotDue(NotDue::Unchecked)));
    }
}

/// The check at the end of the command: every session of the first member ends, and a new one is there only once somebody
/// signed in with the passkey and the key that are stored.
#[test]
fn the_first_member_signs_in_once_more() {
    let _alone = alone();
    let wizard = Wizard::new("from-host-check");
    let access = &wizard.core().access;
    let is_signed_in = || wizard.core().wait(access.is_first_member_signed_in());
    assert_eq!(
        wizard.core().wait(access.sign_first_member_out()),
        Ok(false)
    );
    let admin = wizard.made.login();
    let ella = wizard.newcomer_on(&wizard.brought(), 2);
    wizard.goes_on(&ella);
    assert_eq!(is_signed_in(), Ok(None), "nobody is a member yet");
    wizard.ends(&ella);
    assert_eq!(is_signed_in(), Ok(Some(true)));
    // Nobody signs in as them before, nor after with a signature from before.
    let early = wizard.core().begin_login();
    let refused = wizard.login(&ella).map(drop);
    assert_eq!(refused, Err(ApiError::LoginUnchecked));
    wizard.signs_out();
    let login = login_for(&early, &ella.soft, wizard.core().proof_of(&ella.device));
    let refused = wizard.core().wait(access.login(&login)).map(drop);
    assert_eq!(refused, Err(ApiError::LoginExpired));
    assert!(wizard.core().session(&ella.session).is_err());
    assert!(wizard.core().session(&admin).is_ok(), "the other account");
    assert_eq!(is_signed_in(), Ok(Some(false)));
    // A false page used their token for another passkey: the one they made is not the one that is stored.
    let core = wizard.core();
    let proof = core.proof_of(&ella.device);
    let theirs = login_for(&core.begin_login(), &SoftPasskey::new(INSTANCE, 9), proof);
    assert!(core.wait(access.login(&theirs)).is_err());
    assert_eq!(is_signed_in(), Ok(Some(false)));
    // Until root says that they saw it, a crash included, the command goes to the check, and status says so.
    let mut wizard = wizard;
    wizard.crash();
    assert_eq!(
        wizard.status(false).first_member,
        Some(FirstMember::Unchecked)
    );
    let refused = wizard.login(&ella).map(drop);
    assert_eq!(refused, Err(ApiError::LoginUnchecked));
    let access = &wizard.core().access;
    let checked = |owed| wizard.core().wait(access.first_member_is_checked(owed));
    assert_eq!(checked(wizard.made.entry()), Ok(true));
    assert_eq!(checked(wizard.made.entry()), Ok(false));
    assert_eq!(wizard.due(), Err(NotDue::HasMember));
    assert_eq!(wizard.status(false).first_member, None);
    wizard.login(&ella).expect("checked");
    assert_eq!(
        wizard.core().wait(access.sign_first_member_out()),
        Ok(false)
    );
}

/// Where no check comes, the session in which they were enrolled ends by itself, whatever is asked in it.
#[test]
fn the_session_of_an_enrollment_that_nobody_checked_ends_soon() {
    let _alone = alone();
    let wizard = Wizard::new("from-host-cut");
    let mut ella = wizard.newcomer_on(&wizard.brought(), 2);
    wizard.goes_on(&ella);
    wizard.ends(&ella);
    let core = wizard.core();
    let last = Duration::from_secs(1);
    core.go_on(&mut ella.page, UNCHECKED_SESSION - last);
    core.clocks.pass(last);
    let refused = core.session(&ella.session).map(drop);
    assert_eq!(refused, Err(ApiError::SessionEnded));
    // They come in once the command ran again, and as long as anybody from then on.
    assert_eq!(wizard.login(&ella).map(drop), Err(ApiError::LoginUnchecked));
    wizard.signs_out();
    let session = core.login_on(&ella.device, &ella.soft);
    core.clocks.pass(SESSION_IDLE - last);
    assert!(core.session(&session).is_ok());
}

/// AC1 and AC2: a token is good once and for its time, and so is what its browser holds. The next one ends both.
#[test]
fn an_enrollment_token_is_good_once_and_for_its_time() {
    let _alone = alone();
    let wizard = Wizard::new("from-host-token");
    let clocks = &wizard.core().clocks;
    let token = wizard.token();
    clocks.pass(ONE_TIME_TOKEN_LIFETIME);
    let refused = |token: &SetupCode| wizard.bring(token).map(drop).expect_err("refused");
    assert_eq!(refused(&token), ApiError::SetupCodeExpired);

    let token = wizard.token();
    clocks.pass(ONE_TIME_TOKEN_LIFETIME - Duration::from_secs(1));
    let held = wizard.bring(&token).expect("opened").secret;
    assert_eq!(refused(&token), ApiError::SetupCodeUsed);
    let (made, ..) = wizard.make(&held, 2);
    clocks.pass(SESSION_IDLE);
    assert_eq!(wizard.send(&held, made).map(drop), Err(ENDED));
    assert_eq!(wizard.passkey_on(&held).map(drop), Err(ENDED));
    assert_eq!(wizard.held(), None);

    let held = wizard.brought();
    let (made, ..) = wizard.make(&held, 2);
    let next = wizard.token();
    assert_eq!(wizard.send(&held, made).map(drop), Err(ENDED));
    let ella = wizard.newcomer_on(&wizard.bring(&next).expect("opened").secret, 3);
    // It made its passkey, and makes no other.
    assert_eq!(refused(&next), ApiError::SetupCodeUsed);
    // Root has another one made while they write their secret down: nothing is left of them.
    wizard.goes_on(&ella);
    let held = wizard.brought();
    let refused = wizard.finish(&ella, &wizard.made.reference()).map(drop);
    assert_eq!(refused, Err(ApiError::SessionEnded));
    wizard.has_nothing_of(&ella);
    let ella = wizard.newcomer_on(&held, 4);
    assert_eq!(wizard.passkey_on(&held).map(drop), Err(ENDED));
    wizard.goes_on(&ella);
    wizard.ends(&ella);
}

/// Root may have another token made while a passkey is being stored. The browser of the first opens no session then, and
/// takes nothing of the second.
#[test]
fn the_word_of_a_browser_is_looked_at_again_as_the_session_opens() {
    let _alone = alone();
    let wizard = Wizard::new("from-host-word");
    let access = &wizard.core().access;
    let used_up = |held: &SessionSecret| {
        let word = Word::AtHost(SetupSession::of(held));
        word.ends(&mut access.state(), access.now())
    };
    let first = wizard.brought();
    let next = wizard.token();
    assert_eq!(used_up(&first), Err(ENDED));
    let second = wizard.bring(&next).expect("still good").secret;
    assert_eq!(used_up(&first), Err(ENDED));
    assert_eq!(used_up(&second), Ok(()));
    assert_eq!(used_up(&second), Err(ENDED));
}

/// The token of one command does nothing of the other, and a browser that did not bring it does nothing.
#[test]
fn an_enrollment_is_that_of_the_browser_that_brought_the_token() {
    let _alone = alone();
    let wizard = Wizard::new("from-host-other");
    let core = wizard.core();
    let token = wizard.token();
    let as_admin = core.wait(core.access.open_recovery(&token)).map(drop);
    assert_eq!(as_admin, Err(ApiError::SetupCodeRefused));
    let held = wizard.bring(&token).expect("opened").secret;
    let as_admin = core.wait(core.access.begin_recovery(&held)).map(drop);
    assert_eq!(as_admin, Err(ENDED));
    let (made, ..) = wizard.make(&held, 2);
    let admin = wizard.made.login();
    for other in [&SessionSecret::from_bytes([7; SESSION_SECRET_LEN]), &admin] {
        assert_eq!(wizard.passkey_on(other).map(drop), Err(ENDED));
        assert_eq!(wizard.send(other, made.clone()).map(drop), Err(ENDED));
    }
    // Nor does the administrator send what this browser was asked for.
    let taken = wizard.open(&admin, made.clone()).map(drop);
    assert_eq!(taken, Err(ApiError::RegistrationExpired));
    wizard.send(&held, made).expect("opened");
}

/// A passkey that is refused leaves the token's word as it was, and its failure is named to nobody.
#[test]
fn a_browser_at_which_a_passkey_failed_makes_another() {
    let _alone = alone();
    let wizard = Wizard::new("from-host-again");
    let held = wizard.brought();
    let (made, ..) = wizard.make(&held, 1);
    let refused = wizard.send(&held, made).map(drop);
    assert_eq!(refused, Err(ApiError::RegistrationRefused));
    let ella = wizard.newcomer_on(&held, 2);
    wizard.goes_on(&ella);
    wizard.ends(&ella);
}

/// Each way to begin ends the other, and what takes the administrator's word back takes the token.
#[test]
fn one_enrollment_ends_the_other() {
    let _alone = alone();
    let wizard = Wizard::new("from-host-beside");
    // In the browser first: at the passkey, and in the session of the member.
    let admin = wizard.made.login();
    let prompt = wizard.begin(&admin, ella_by_name()).expect("begun");
    let held = wizard.brought();
    let made = first::made(&prompt, &first::soft_for(&prompt, 2), &SoftDevice::new());
    let refused = wizard.open(&admin, made).map(drop);
    assert_eq!(refused, Err(ApiError::RegistrationExpired));
    let late = wizard.newcomer(3);
    // The confirmation in the browser ended what the token gave.
    assert_eq!(wizard.passkey_on(&held).map(drop), Err(ENDED));
    let token = wizard.token();
    let ended = wizard.passphrase(&late, PASSPHRASE).map(drop);
    assert_eq!(ended, Err(ApiError::SessionEnded));
    let admin = wizard.made.login();
    wizard.begin(&admin, ella_by_name()).expect("begun");
    let refused = wizard.bring(&token).map(drop);
    assert_eq!(refused, Err(ApiError::SetupCodeExpired));

    // Whoever has the administrator's code replaced holds everybody up, and so does the end of that.
    let held = wizard.brought();
    recovery::replace(&wizard.made, &wizard.made.login()).expect("replaced");
    assert_eq!(wizard.due(), Err(NotDue::OpenStep));
    assert_eq!(wizard.passkey_on(&held).map(drop), Err(ApiError::NotFound));
    let refused = wizard.enroll_first(ella_by_name(), &wizard.code);
    assert_eq!(refused, Err(CannotEnroll::NotDue(NotDue::OpenStep)));
    let (_, code) = wizard.made.finish();
    assert_eq!(wizard.passkey_on(&held).map(drop), Err(ENDED));
    let wizard = Wizard { code, ..wizard };
    let held = wizard.brought();
    let (made, ..) = wizard.make(&held, 4);
    wizard.made.come_back(&wizard.code, 5);
    assert_eq!(wizard.send(&held, made).map(drop), Err(ENDED));
    assert!(wizard.members().is_empty());
}

/// AC4: a wrong code gives nothing and ends nothing. A name that no member can have costs no try, and one more is wrong
/// for a recovery too.
#[test]
fn a_code_that_is_not_right_enrolls_nobody() {
    let _alone = alone();
    let wizard = Wizard::new("from-host-wrong");
    let held = wizard.brought();
    let nameless = NewMember {
        name: " ".to_owned(),
        ..ella_by_name()
    };
    let refused = wizard.enroll_first(nameless, &wizard.code);
    assert_eq!(refused, Err(CannotEnroll::Name));
    let refused = wizard.enroll_first(ella_by_name(), "x");
    assert_eq!(refused, Err(CannotEnroll::Code(CannotRecover::Mistyped)));
    let (_, wrong) = vilicus_crypto::NewAdminCode::generate()
        .and_then(|new| new.show(<[u8]>::to_vec))
        .expect("shown");
    let wrong = String::from_utf8(wrong).expect("ASCII");
    for was_checked in [true, false] {
        match wizard.enroll_first(ella_by_name(), &wrong) {
            Ok(Redeemed::Refused(told)) => {
                assert_eq!((told.was_checked, told.count), (was_checked, 1));
            }
            other => panic!("{other:?}"),
        }
    }
    // The browser that brought the token before goes on.
    wizard.newcomer_on(&held, 2);
}

/// Nobody is enrolled beside a household that `core.db` does not know, wherever its files appear on the way.
#[test]
fn root_enrolls_nobody_beside_another_household() {
    let _alone = alone();
    let wizard = Wizard::new("from-host-household");
    let held = wizard.brought();
    let (made, ..) = wizard.make(&held, 2);
    let file = wizard.core().data.join("tasks.household.db");
    std::fs::write(&file, b"of another").expect("written");
    assert_eq!(wizard.due(), Err(NotDue::OtherHousehold));
    let refused = wizard.enroll_first(ella_by_name(), &wizard.code);
    assert_eq!(refused, Err(CannotEnroll::NotDue(NotDue::OtherHousehold)));
    let refused = wizard.passkey_on(&held).map(drop);
    assert_eq!(refused, Err(ApiError::OtherHousehold));
    let refused = wizard.send(&held, made).map(drop);
    assert_eq!(refused, Err(ApiError::OtherHousehold));
    std::fs::rename(&file, file.with_extension("away")).expect("moved");
    wizard.newcomer_on(&held, 3);
}

/// The Core stops once the keys are written: the next start makes the account, and still says who began it.
#[test]
fn a_crash_does_not_forget_that_root_began_it() {
    let _alone = alone();
    let mut wizard = Wizard::new("from-host-crash");
    let ella = wizard.newcomer_on(&wizard.brought(), 2);
    wizard.goes_on(&ella);
    wizard.has_keys(&ella);
    wizard.crash();
    wizard.signs_out();
    wizard.login(&ella).expect("signed in");
    wizard.has_all(&ella, true);
    let actions = wizard.actions_of(ella.member);
    assert!(actions.contains(&"member.enroll_from_host".to_owned()));
    assert!(!actions.contains(&"member.enroll".to_owned()));
}

/// Before the instance has an administrator there is nobody whose code it could be.
#[test]
fn there_is_no_first_member_without_an_administrator() {
    let _alone = alone();
    let first = first::First::new("from-host-not-set-up");
    let due = first.core.wait(first.core.access.first_member_due(None));
    assert_eq!(due, Err(NotDue::NoAdministrator));
    let wizard = Wizard::new("from-host-another-admin");
    let access = &wizard.core().access;
    let due = wizard.core().wait(access.first_member_due(Some(noe())));
    assert_eq!(due, Err(NotDue::NoAdministrator));
}

/// A step of the setup that opens while the code is looked at keeps the token back, and the enrollment under way goes on.
#[test]
fn a_step_that_opens_while_the_code_is_looked_at_gives_no_token() {
    let _alone = alone();
    let wizard = Wizard::new("from-host-late-step");
    let core = wizard.core();
    let admin = wizard.made.login();
    let access = core.access.clone();
    let held = core.wait(async { access.0.redeeming.lock().await });
    let asked = {
        let (access, owed) = (access.clone(), wizard.made.entry());
        let typed = secret_text(&wizard.code);
        let asks = async move { access.enroll_first(ella_by_name(), typed, owed).await };
        core.runtime.spawn(asks)
    };
    // It found that it is due once it holds the lock of the steps, and waits for the one of the code then.
    while access.0.step.try_lock().is_ok() {
        std::thread::yield_now();
    }
    std::thread::sleep(Duration::from_millis(300));
    crate::passkeys::access::tests::recovery::replace(&wizard.made, &admin).expect("replaced");
    drop(held);
    let given = core.wait(asked).expect("ran");
    assert_eq!(given, Err(CannotEnroll::NotDue(NotDue::OpenStep)));
    assert_eq!(access.host_enrollment(), HostEnrollment::Nothing);
}

/// Root learns where the token stands, up to the passkey and beyond it.
#[test]
fn root_learns_how_far_the_enrollment_is() {
    let _alone = alone();
    let wizard = Wizard::new("from-host-stands");
    let stands = || wizard.core().access.host_enrollment();
    assert_eq!(stands(), HostEnrollment::Nothing);
    let token = wizard.token();
    assert_eq!(stands(), HostEnrollment::Waiting);
    assert_eq!(
        wizard.status(false).first_member,
        Some(FirstMember::TokenWaits)
    );
    let held = wizard.bring(&token).expect("opened").secret;
    assert_eq!(stands(), HostEnrollment::InUse);
    assert_eq!(
        wizard.status(false).first_member,
        Some(FirstMember::TokenInUse)
    );
    let ella = wizard.newcomer_on(&held, 2);
    assert_eq!(stands(), HostEnrollment::Enrolling);
    wizard.goes_on(&ella);
    assert_eq!(stands(), HostEnrollment::Enrolling);
    assert_eq!(
        wizard.status(false).first_member,
        Some(FirstMember::Enrolling)
    );
    wizard.core().clocks.pass(SESSION_IDLE);
    assert_eq!(stands(), HostEnrollment::Nothing);
}

/// What cannot be said now is not told as nothing to see to.
#[test]
fn status_says_when_it_does_not_know_of_the_first_member() {
    let _alone = alone();
    let wizard = Wizard::new("from-host-not-known");
    let path = wizard.core().data.join("wrappers.db");
    std::fs::write(&path, [0x5a; 4096]).expect("written");
    let status = wizard.status(false);
    assert_eq!(status.core_db, CoreDbState::Answers);
    assert_eq!(status.first_member, Some(FirstMember::NotKnown));
    std::fs::remove_file(&path).expect("removed");
    assert_eq!(wizard.status(false).first_member, Some(FirstMember::Due));

    let ella = wizard.newcomer_on(&wizard.brought(), 2);
    wizard.goes_on(&ella);
    wizard.ends(&ella);
    let access = wizard.core().access.clone();
    let held = wizard.core().wait(async { access.0.known.lock().await });
    // The setup is not known in time either, and all of that is told together.
    assert_eq!(wizard.status(false).core_db, CoreDbState::Late);
    drop(held);
    let unchecked = Some(FirstMember::Unchecked);
    assert_eq!(wizard.status(false).first_member, unchecked);
}

/// Story 11.10: what root asks of the first member is in the log as of them, done or not, and of nobody when there is none.
#[test]
fn what_root_asks_of_the_first_member_is_recorded_as_about_them() {
    let _alone = alone();
    let wizard = Wizard::new("from-host-about");
    let asked = |request: AdminRequest| {
        let service = wizard.admin_service();
        wizard.core().wait(service.answer(request))
    };
    let recorded = |action: &str| -> Vec<Option<Id>> {
        let entries = wizard.core().writer.entries();
        let of_it = entries.iter().filter(|one| one.action.as_str() == action);
        of_it.map(|one| one.member).collect()
    };
    asked(AdminRequest::FirstMemberSignedIn).expect_err("nobody");
    assert_eq!(recorded("member.first_signed_in"), [None]);

    let ella = wizard.newcomer_on(&wizard.brought(), 2);
    wizard.goes_on(&ella);
    wizard.ends(&ella);
    let first = wizard.core().wait(wizard.core().access.unchecked_member());
    let first = first.expect("read");
    assert!(first.is_some());
    let signed_in = asked(AdminRequest::FirstMemberSignedIn);
    assert!(matches!(signed_in, Ok(AdminReply::SignedIn(_))));
    assert_eq!(recorded("member.first_signed_in"), [None, first]);
    asked(AdminRequest::FirstMemberSignOut).ok();
    assert_eq!(recorded("member.sign_first_out").len(), 1);
}
