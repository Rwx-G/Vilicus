//! Story 9.12: a member who lost every passkey comes back with a token from the host and their passphrase.

use vilicus_proto::admin::{AdminReply, AdminRequest, HostEnrollment};
use vilicus_proto::client::sample::push_destination;
use vilicus_proto::client::{
    DeviceToRemove, KeptWaysIn, MadePasskey, PushDestination, Reenrollment, ReenrollmentChoice,
    ReenrollmentStep, ReenrollmentTest, SetupCode, TypedPassphrase, TypedReference,
};
use vilicus_proto::gateway::NewReenrollment;
use vilicus_storage::{AlertDeliveryRow, PrivateDestinationRow, PushDestinationRow, Refused};
use vilicus_types::{AlertDeliveryState, ErrorCode, ONE_TIME_TOKEN_LIFETIME, SESSION_IDLE};

use super::at_host::NOES;
use super::*;
use crate::alert::queue;
use crate::keys::tests::secret_text;
use crate::passkeys::access::kill_switch::Triggered;
use crate::passkeys::ceremony::SUSPENDED;
use crate::push::tests::at_once;
use crate::sockets::admin::AdminRefused;

/// What a browser is told that has no token, or none any more.
pub(in crate::passkeys::access::tests) const ENDED: ApiError = ApiError::SetupSessionEnded;

/// The passkey that they make, beside the one of the enrollment.
const NEW: u8 = 5;

/// A browser that brought a token, and what it made.
pub(in crate::passkeys::access::tests) struct Back {
    pub(in crate::passkeys::access::tests) session: SessionSecret,
    soft: SoftPasskey,
    device: SoftDevice,
}

/// The credentials of the passkeys and the ids of the devices of a member.
type Ways = (Vec<Vec<u8>>, Vec<Id>);

pub(in crate::passkeys::access::tests) const fn nothing() -> KeptWaysIn {
    KeptWaysIn {
        passkeys: Vec::new(),
        devices: Vec::new(),
    }
}

fn makes(
    core: &Core,
    session: &SessionSecret,
    number: u8,
) -> Result<(MadePasskey, Back), ApiError> {
    let access = &core.access;
    let begun = core.wait(access.begin_reenrollment_passkey(session))?;
    let asked = begun.asked;
    let mut soft = SoftPasskey::new(&asked.rp_id, number);
    soft.user_handle = asked.user_handle.0.as_slice().try_into().expect("a handle");
    let device = SoftDevice {
        id: begun.device,
        ..SoftDevice::new()
    };
    let created = soft.create(&challenge_in(&asked.challenge));
    let key = device.public_key().to_vec();
    let made = MadePasskey {
        client_data: ByteString(created.client_data),
        attestation_object: ByteString(created.attestation_object),
        device_proof: ByteString(device.sign(&possession_bytes(&asked.registration.0, &key))),
        device_key: ByteString(key),
        registration: asked.registration,
    };
    let session = session.clone();
    Ok((
        made,
        Back {
            session,
            soft,
            device,
        },
    ))
}

/// A browser that brought `token` and the right `passphrase`, and did all but say what is to stay. Its test went out through
/// `wizard`.
pub(in crate::passkeys::access::tests) fn nearly_back_with(
    wizard: &Wizard,
    core: &Core,
    token: &SetupCode,
    passphrase: &str,
) -> Back {
    let access = &core.access;
    let session = core.wait(access.open_reenrollment(token));
    let session = session.expect("opened").secret;
    let typed = TypedPassphrase {
        passphrase: passphrase.to_owned(),
    };
    core.wait(access.prove_reenrollment(&session, typed))
        .expect("theirs");
    let (made, back) = makes(core, &session, NEW).expect("begun");
    core.wait(access.take_reenrollment_passkey(&session, made))
        .expect("taken");
    core.wait(access.test_reenrollment_destination(&session, ReenrollmentTest::Stored))
        .expect("sent");
    let typed = TypedReference {
        reference: wizard.made.reference(),
    };
    let confirmed = core.wait(access.confirm_reenrollment_destination(&session, &typed));
    let step = confirmed.expect("confirmed").step;
    assert!(matches!(step, ReenrollmentStep::Keep(_)), "{step:?}");
    back
}

impl Home {
    fn token_for(&self, member: Id, passphrase: &str) -> Result<SetupCode, AdminRefused> {
        let begun = self.root(AdminRequest::BeginReenrollment { member }, Some(passphrase));
        begun.map(|reply| match reply {
            AdminReply::ReenrollmentBegun(given) => {
                assert_eq!(given.seconds_left, ONE_TIME_TOKEN_LIFETIME.as_secs());
                SetupCode {
                    code: given.token.to_text(),
                }
            }
            other => panic!("{other:?}"),
        })
    }

    fn token(&self) -> SetupCode {
        self.token_for(self.ella.member, PASSPHRASE)
            .expect("theirs")
    }

    fn opens_with(&self, token: &SetupCode) -> Result<NewReenrollment, ApiError> {
        let access = &self.core().access;
        self.core().wait(access.open_reenrollment(token))
    }

    /// What a browser that brought a new token holds.
    fn brought(&self) -> SessionSecret {
        self.opens_with(&self.token()).expect("opened").secret
    }

    fn step(&self, session: &SessionSecret) -> Result<ReenrollmentStep, ApiError> {
        let access = &self.core().access;
        let told = self.core().wait(access.reenrollment(session));
        told.map(|told| told.step)
    }

    fn types_in(
        &self,
        session: &SessionSecret,
        passphrase: &str,
    ) -> Result<ReenrollmentStep, ApiError> {
        let typed = TypedPassphrase {
            passphrase: passphrase.to_owned(),
        };
        let access = &self.core().access;
        let proven = self.core().wait(access.prove_reenrollment(session, typed));
        proven.map(|told| told.step)
    }

    fn makes(&self, session: &SessionSecret, number: u8) -> Result<(MadePasskey, Back), ApiError> {
        makes(self.core(), session, number)
    }

    fn sends(
        &self,
        session: &SessionSecret,
        made: MadePasskey,
    ) -> Result<ReenrollmentStep, ApiError> {
        let access = &self.core().access;
        let taken = self
            .core()
            .wait(access.take_reenrollment_passkey(session, made));
        taken.map(|told| told.step)
    }

    fn has_a_test_sent(
        &self,
        session: &SessionSecret,
        asked: ReenrollmentTest,
    ) -> Result<ReenrollmentStep, ApiError> {
        let access = &self.core().access;
        let sent = self
            .core()
            .wait(access.test_reenrollment_destination(session, asked));
        sent.map(|told| told.step)
    }

    fn types_the_reference(
        &self,
        session: &SessionSecret,
        typed: &str,
    ) -> Result<ReenrollmentStep, ApiError> {
        let typed = TypedReference {
            reference: typed.to_owned(),
        };
        let access = &self.core().access;
        let confirmed = self
            .core()
            .wait(access.confirm_reenrollment_destination(session, &typed));
        confirmed.map(|told| told.step)
    }

    /// A browser whose passkey is made, and that waits for the test.
    fn made(&self) -> Back {
        let session = self.brought();
        self.types_in(&session, PASSPHRASE).expect("theirs");
        let (made, back) = self.makes(&session, NEW).expect("begun");
        self.sends(&session, made).expect("taken");
        back
    }

    /// A browser that did all but say what is to stay, and what it was shown for that.
    fn nearly_back(&self) -> (Back, ReenrollmentChoice) {
        let back = self.made();
        self.has_a_test_sent(&back.session, ReenrollmentTest::Stored)
            .expect("sent");
        let reference = self.wizard.made.reference();
        match self.types_the_reference(&back.session, &reference) {
            Ok(ReenrollmentStep::Keep(choice)) => (back, choice),
            other => panic!("{other:?}"),
        }
    }

    fn completes(&self, back: &Back, kept: KeptWaysIn) -> Result<(), ApiError> {
        let access = &self.core().access;
        let completed = self
            .core()
            .wait(access.complete_reenrollment(&back.session, kept));
        completed.map(|told| assert_eq!(told.step, ReenrollmentStep::Done))
    }

    /// The same as a future that is not begun.
    fn completion(
        &self,
        back: &Back,
    ) -> impl Future<Output = Result<Reenrollment, ApiError>> + Send + use<> {
        let (access, session) = (self.core().access.clone(), back.session.clone());
        async move { access.complete_reenrollment(&session, nothing()).await }
    }

    /// Has `back` complete up to its last transaction, which waits for the writer until what is given first is dropped.
    fn completes_later(
        &self,
        back: &Back,
    ) -> (
        std::sync::mpsc::Sender<()>,
        tokio::task::JoinHandle<Result<Reenrollment, ApiError>>,
    ) {
        // It asks for the audit log first, so its turn at the writer comes later than its first look.
        let release = self.core().hold_the_writer();
        let completing = self.core().runtime.spawn(self.completion(back));
        let deadline = std::time::Instant::now() + LONG;
        while self.core().access.0.known.try_lock().is_ok() {
            assert!(std::time::Instant::now() < deadline, "it asks for nothing");
            std::thread::sleep(MOMENT);
        }
        (release, completing)
    }

    fn ways(&self) -> Ways {
        let member = self.ella.member;
        self.wizard.read(move |tables| {
            let passkeys = tables.passkeys()?.into_iter();
            let devices = tables.devices()?.into_iter();
            Ok((
                passkeys
                    .filter(|row| row.member == member)
                    .map(|row| row.credential_id)
                    .collect(),
                devices
                    .filter(|row| row.member == member)
                    .map(|row| row.id)
                    .collect(),
            ))
        })
    }

    fn has_only(&self, back: &Back) {
        let own = (vec![back.soft.credential_id.clone()], vec![back.device.id]);
        assert_eq!(self.ways(), own);
    }

    fn stands(&self) -> HostEnrollment {
        match self.root(AdminRequest::Reenrollment, None) {
            Ok(AdminReply::Reenrollment(stands)) => stands,
            other => panic!("{other:?}"),
        }
    }

    fn destination(&self) -> PushDestinationRow {
        let own = AlertRecipient::Member(self.ella.member);
        let mut rows = self.wizard.read(|tables| tables.push_destinations());
        rows.retain(|row| row.recipient == own);
        assert_eq!(rows.len(), 1);
        rows.remove(0)
    }

    fn signs_in_back(&self, back: &Back) -> Result<SessionSecret, ApiError> {
        let core = self.core();
        let login = login_for(&core.begin_login(), &back.soft, core.proof_of(&back.device));
        let opened = core.wait(core.access.login(&login));
        opened.map(|opened| opened.secret)
    }

    /// The alerts that say that the member was enrolled again.
    fn told(&self) -> Vec<AdultsAlert> {
        let queued = self.wizard.read(queue::all).into_iter();
        let of = |alert| match alert {
            Alert::EveryAdult(alert @ AdultsAlert::MemberReenrolled { .. }) => Some(alert),
            _ => None,
        };
        queued.filter_map(|one| of(one.alert)).collect()
    }

    fn outcomes_of(&self, action: &str) -> Vec<(Option<Id>, AuditOutcome)> {
        let entries = self.core().writer.entries().into_iter();
        let of_action = entries.filter(|entry| entry.action.as_str() == action);
        of_action
            .map(|entry| (entry.member, entry.outcome))
            .collect()
    }

    fn waits_for_outcomes(&self, action: &str, count: usize) -> Vec<(Option<Id>, AuditOutcome)> {
        let deadline = std::time::Instant::now() + LONG;
        loop {
            let found = self.outcomes_of(action);
            if found.len() >= count {
                return found;
            }
            assert!(std::time::Instant::now() < deadline, "{action}: {found:?}");
            std::thread::sleep(MOMENT);
        }
    }
}

/// AC1 to AC5: the way back. Nothing of the member changes before the last step. With it all that they had is over at once:
/// the passkeys, the devices, the sessions, what acts for them and their unlock window. They sign in where they came back,
/// once root checked that browser, and their passphrase opens what it did before.
#[test]
fn a_member_comes_back_and_what_they_had_is_over() {
    let _alone = alone();
    let mut home = Home::locked("reenroll-whole");
    let member = home.ella.member;
    let second = home.core().pair(member).expect("paired");
    let elsewhere = home.sign_in_on(&second);
    home.core().register(member, 9);
    home.session = home.sign_in();
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    let _acting = [member, noe()].map(|one| acting_for(home.core().access.tokens(), one));
    let now = home.destination();
    home.wizard.read(move |tables| {
        tables.set_push_destination(&PushDestinationRow {
            confirmed_at: UtcMillis::UNIX_EPOCH,
            failing_since: Some(tables.moment(noon())?),
            ..now
        })
    });
    let (before, sent_to) = (home.ways(), home.destination());
    // `register` paired one too.
    assert_eq!((before.0.len(), before.1.len()), (2, 3));
    home.wizard.read(move |tables| {
        queue::raise(tables, &AdultsAlert::WrappersRefused.into(), 1, noon())?;
        let alerts = queue::all(tables)?;
        let id = alerts.last().expect("raised").id;
        tables.set_alert_seen(id, AlertRecipient::Member(member), 1)
    });

    let token = home.token();
    assert_eq!(home.stands(), HostEnrollment::Waiting);
    let opened = home.opens_with(&token).expect("opened");
    assert_eq!(opened.state.name, "Ella");
    assert_eq!(opened.state.step, ReenrollmentStep::Passphrase);
    assert_eq!(u64::from(opened.state.seconds_left), SESSION_IDLE.as_secs());
    assert_eq!(home.stands(), HostEnrollment::InUse);
    let session = opened.secret;
    let proven = home.types_in(&session, PASSPHRASE);
    assert_eq!(proven, Ok(ReenrollmentStep::Passkey));
    assert_eq!(home.stands(), HostEnrollment::Enrolling);
    let (made, back) = home.makes(&session, NEW).expect("begun");
    let Ok(ReenrollmentStep::Destination(asked)) = home.sends(&session, made) else {
        panic!("the test is next");
    };
    assert_eq!(asked.stored.expect("theirs").host, sent_to.host);
    home.has_a_test_sent(&session, ReenrollmentTest::Stored)
        .expect("sent");
    let reference = home.wizard.made.reference();
    let wrong = home.types_the_reference(&session, "22222222");
    assert_eq!(wrong, Err(ApiError::PushReferenceRefused));
    let confirmed = home.types_the_reference(&session, &reference);
    assert!(matches!(confirmed, Ok(ReenrollmentStep::Keep(_))));
    // Whoever stops here lost nothing.
    assert_eq!(home.ways(), before);
    assert_eq!(home.destination(), sent_to);
    assert_eq!(home.minutes(), Some(HOUR));
    home.core().session(&elsewhere).expect("lasts");
    assert_eq!(home.told(), []);

    let before_it = home.core().begin_login();
    home.completes(&back, nothing()).expect("back");
    home.has_only(&back);
    for session in [&home.session, &elsewhere] {
        assert!(home.core().session(session).is_err());
    }
    home.wizard.has_partitions(member, false);
    let tokens = home.core().access.tokens();
    assert_eq!(tokens.revoke_all_of(member), 0);
    assert_eq!(tokens.revoke_all_of(noe()), 1);
    let refused = home.signs_in_with(&before_it, &home.ella.device);
    assert!(refused.is_err());
    let confirmed = home.destination();
    assert!(confirmed.confirmed_at > sent_to.confirmed_at);
    assert_eq!(confirmed.failing_since, None, "it reached them just now");
    let own = AlertRecipient::Member(member);
    let seen = home.wizard.read(move |tables| tables.alerts_seen(own));
    assert!(seen.is_empty(), "somebody else may have marked them");

    // The alert has what there is then, and each entry says whose it is.
    let told = home.told();
    let [AdultsAlert::MemberReenrolled { at, .. }] = told[..] else {
        panic!("{told:?}");
    };
    let expected = AdultsAlert::MemberReenrolled {
        member,
        revoked_passkeys: 2,
        revoked_devices: 3,
        passkeys: 1,
        devices: 1,
        at,
    };
    assert_eq!(told, [expected]);
    for action in [
        "member.begin_reenrollment",
        "member.open_reenrollment",
        "member.reenroll",
    ] {
        let outcomes = home.waits_for_outcomes(action, 1);
        assert_eq!(outcomes, [(Some(member), AuditOutcome::Done)], "{action}");
    }

    // Root looks at the browser before anybody signs in on it.
    assert_eq!(home.stands(), HostEnrollment::Nothing);
    assert_eq!(home.to_check(), Some(member));
    let unchecked = home.signs_in_back(&back).map(drop);
    assert_eq!(unchecked, Err(ApiError::LoginUnchecked));
    let refused = home.token_for(member, PASSPHRASE);
    assert_eq!(refused, Err(AdminRefused::DeviceUnchecked));
    home.is_signed_out();
    home.session = home.signs_in_back(&back).expect("signed in");
    assert_eq!(home.is_seen(), Ok(true));
    assert_eq!(home.unlock(PASSPHRASE, HOUR), Ok(Some(HOUR)));
    home.wizard.has_partitions(member, true);
}

/// AC4: nothing stays that the member did not choose, and what they did stays, without its sessions. They are shown all of
/// their own, but for a browser that nobody checked.
#[test]
fn what_the_member_keeps_stays_and_nothing_else_does() {
    let _alone = alone();
    let home = Home::locked("reenroll-keeps");
    let member = home.ella.member;
    let kept_device = home.core().pair(member).expect("paired");
    let kept_passkey = home.core().register(member, 9);
    let on_kept = home.core().login_on(&kept_device, &kept_passkey);
    let before = home.ways();
    let (back, _) = {
        // Somebody paired a browser at the host meanwhile.
        let session = home.brought();
        home.types_in(&session, PASSPHRASE).expect("theirs");
        let (made, back) = home.makes(&session, NEW).expect("begun");
        home.sends(&session, made).expect("taken");
        home.has_a_test_sent(&session, ReenrollmentTest::Stored)
            .expect("sent");
        let reference = home.wizard.made.reference();
        home.types_the_reference(&session, &reference)
            .expect("confirmed");
        (back, ())
    };
    let (unseen, number) = home.claimed();
    home.types(number).expect("paired");

    let Ok(ReenrollmentStep::Keep(choice)) = home.step(&back.session) else {
        panic!("nothing else is left");
    };
    let passkeys = choice.passkeys.iter().map(|one| one.credential.0.clone());
    let devices = choice.devices.iter().map(|one| one.id);
    assert_eq!((passkeys.collect(), devices.collect()), before);

    let admins = home.wizard.made.device.id;
    for refused in [
        KeptWaysIn {
            passkeys: vec![ByteString(back.soft.credential_id.clone())],
            devices: vec![],
        },
        KeptWaysIn {
            passkeys: vec![ByteString(home.wizard.made.soft.credential_id.clone())],
            devices: vec![],
        },
        KeptWaysIn {
            passkeys: vec![],
            devices: vec![admins],
        },
        KeptWaysIn {
            passkeys: vec![],
            devices: vec![unseen.id],
        },
    ] {
        let answer = home.completes(&back, refused.clone());
        assert_eq!(answer, Err(ApiError::NotFound), "{refused:?}");
    }
    home.core().session(&on_kept).expect("nothing was changed");

    let kept = KeptWaysIn {
        passkeys: vec![ByteString(kept_passkey.credential_id.clone())],
        devices: vec![kept_device.id],
    };
    home.completes(&back, kept).expect("back");
    let ways = (
        vec![
            kept_passkey.credential_id.clone(),
            back.soft.credential_id.clone(),
        ],
        vec![kept_device.id, back.device.id],
    );
    assert_eq!(home.ways(), ways);
    let told = home.told();
    assert!(matches!(
        told[..],
        [AdultsAlert::MemberReenrolled {
            revoked_passkeys: 1,
            // That of the sign-in, the one that `register` paired, and the one that nobody checked.
            revoked_devices: 3,
            passkeys: 2,
            devices: 2,
            ..
        }]
    ));
    assert!(home.core().session(&on_kept).is_err());
    // What they kept is good at once, and waits for no check of the other.
    home.core().login_on(&kept_device, &kept_passkey);
}

/// AC1, AC6 and D77: each gets a token with their own passphrase alone, and every failure is an entry of the member it was
/// typed for. The administrator has another way.
#[test]
fn only_their_own_passphrase_gives_a_token() {
    let _alone = alone();
    let mut home = Home::locked("reenroll-others");
    home.has_noe();
    let ella = home.ella.member;
    let pass = |home: &Home| {
        let access = &home.core().access;
        access.pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
    };
    for (member, passphrase) in [(ella, NOES), (noe(), PASSPHRASE), (ella, WRONG), (ella, "")] {
        let refused = home.token_for(member, passphrase);
        assert_eq!(refused, Err(AdminRefused::WrongPassphrase));
        pass(&home);
    }
    let wrong = AuditOutcome::Refused(ErrorCode::from_static("unlock.wrong_passphrase"));
    let of_ella = || {
        let all = home.outcomes_of("member.authorize_reenrollment");
        let own = all.into_iter().filter(|(member, _)| *member == Some(ella));
        own.map(|(_, outcome)| outcome).collect::<Vec<_>>()
    };
    home.waits_for_outcomes("member.authorize_reenrollment", 4);
    assert_eq!(of_ella()[0], wrong);
    assert_eq!(of_ella().len(), 3);

    let nobody = home.token_for(new_id(), PASSPHRASE);
    assert_eq!(nobody, Err(AdminRefused::NoSuchMember));
    let admin = home.wizard.made.row().member;
    let refused = home.token_for(admin, PASSPHRASE);
    assert_eq!(refused, Err(AdminRefused::AdministratorsOwnWay));
    let refused = home.root(AdminRequest::BeginReenrollment { member: ella }, None);
    assert_eq!(refused, Err(AdminRefused::NoSecret));
    assert_eq!(home.stands(), HostEnrollment::Nothing);

    let core_db = home.core().core_db.get().expect("open");
    let raised = core_db.raise_confirmed_version(ella, 2);
    home.core().wait(raised).expect("raised");
    let refused = home.token_for(ella, PASSPHRASE);
    assert_eq!(refused, Err(AdminRefused::KeysRefused));
    assert_eq!(home.stands(), HostEnrollment::Nothing);
    home.token_for(noe(), NOES).expect("theirs");
}

/// AC1: the token is good once and for its time, and a browser has the time of one session for all of it.
#[test]
fn a_token_is_good_once_and_for_its_time() {
    let _alone = alone();
    let home = Home::locked("reenroll-time");
    let pass = |time| home.core().clocks.pass(time);
    let token = home.token();
    pass(ONE_TIME_TOKEN_LIFETIME);
    let refused = home.opens_with(&token).map(drop);
    assert!(refused.is_err());
    assert_eq!(home.stands(), HostEnrollment::Nothing);

    let token = home.token();
    pass(ONE_TIME_TOKEN_LIFETIME - MOMENT);
    let session = home.opens_with(&token).expect("in time").secret;
    let again = home.opens_with(&token).map(drop);
    assert!(again.is_err());
    home.step(&session).expect("lasts");
    pass(SESSION_IDLE / 2);
    home.types_in(&session, PASSPHRASE).expect("theirs");
    pass(SESSION_IDLE / 2 - MOMENT);
    let (made, _) = home.makes(&session, NEW).expect("begun");
    pass(MOMENT);
    assert_eq!(home.sends(&session, made), Err(ENDED));
    assert_eq!(home.step(&session), Err(ENDED));
    assert_eq!(home.stands(), HostEnrollment::Nothing);
    assert!(home.core().access.state().reenrolling.is_none_for_tests());
}

/// Two tokens: the next ends the one before, with whatever its browser did, for whomever they are. One browser does not go
/// on with what another began.
#[test]
fn the_next_token_ends_the_one_before() {
    let _alone = alone();
    let mut home = Home::locked("reenroll-two");
    home.has_noe();
    let before = home.ways();
    let first = home.token();
    let second = home.token();
    assert!(home.opens_with(&first).is_err());
    let session = home.opens_with(&second).expect("opened").secret;
    home.types_in(&session, PASSPHRASE).expect("theirs");

    let (back, _) = home.nearly_back();
    assert_eq!(home.step(&session), Err(ENDED));
    assert_eq!(
        home.completes(&Back { session, ..back }, nothing()),
        Err(ENDED)
    );

    let (back, _) = home.nearly_back();
    // A wrong passphrase gives none, and ends nothing.
    home.token_for(noe(), WRONG).expect_err("wrong");
    assert!(matches!(
        home.step(&back.session),
        Ok(ReenrollmentStep::Keep(_))
    ));
    home.core()
        .access
        .pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
    let of_noe = home.token_for(noe(), NOES).expect("theirs");
    assert_eq!(home.completes(&back, nothing()), Err(ENDED));
    assert_eq!(home.ways(), before);
    let opened = home.opens_with(&of_noe).expect("opened");
    assert_eq!(opened.state.name, "No\u{e9}");
    // The passphrase of somebody else, who has the token.
    let refused = home.types_in(&opened.secret, PASSPHRASE);
    assert_eq!(refused, Err(ApiError::PassphraseRefused));
}

/// Each step takes the one before it, and the last one each of them.
#[test]
fn no_step_is_passed_over() {
    let _alone = alone();
    let home = Home::locked("reenroll-order");
    let session = home.brought();
    let not_yet = Err(ApiError::NotFound);
    let (made, back) = {
        let other = home.brought();
        home.types_in(&other, PASSPHRASE).expect("theirs");
        home.makes(&other, NEW).expect("begun")
    };
    assert_eq!(home.step(&session), Err(ENDED));
    let session = home.brought();
    let back = Back { session, ..back };
    let session = &back.session;
    let from_passkey_on = |home: &Home| {
        assert_eq!(home.sends(session, made.clone()), not_yet);
        let tested = home.has_a_test_sent(session, ReenrollmentTest::Stored);
        assert_eq!(tested, not_yet);
        assert_eq!(home.types_the_reference(session, "22222222"), not_yet);
        assert_eq!(home.completes(&back, nothing()), Err(ApiError::NotFound));
    };
    assert_eq!(home.makes(session, NEW).map(drop), Err(ApiError::NotFound));
    from_passkey_on(&home);
    home.types_in(session, PASSPHRASE).expect("theirs");
    assert_eq!(home.types_in(session, PASSPHRASE), not_yet);
    let tested = home.has_a_test_sent(session, ReenrollmentTest::Stored);
    assert_eq!(tested, not_yet);
    assert_eq!(home.completes(&back, nothing()), Err(ApiError::NotFound));
    let (made, back) = home.makes(session, NEW).expect("begun");
    home.sends(session, made.clone()).expect("taken");
    assert_eq!(home.sends(session, made), not_yet);
    assert_eq!(home.completes(&back, nothing()), Err(ApiError::NotFound));
}

/// D221: whoever has the token without the passphrase has a few tries, each of them is an entry of the member, and the last
/// ends the token. They hold up nobody who unlocks, in a browser or at the host.
#[test]
fn wrong_passphrases_end_the_token() {
    let _alone = alone();
    let home = Home::locked("reenroll-tries");
    let member = home.ella.member;
    let session = home.brought();
    for left in (0..PASSPHRASE_TRIES).rev() {
        let told = if left == 0 {
            ApiError::PassphraseTriesUsed
        } else {
            ApiError::PassphraseRefused
        };
        assert_eq!(home.types_in(&session, WRONG), Err(told), "{left} left");
        home.holds_the_delays();
        if left > 0 {
            // The right one waits too, and is no try.
            let early = home.types_in(&session, PASSPHRASE);
            assert_eq!(early, Err(ApiError::UnlockTooSoon));
        }
        if left == PASSPHRASE_TRIES - 1 {
            home.unlock(PASSPHRASE, HOUR).expect("not held up");
            home.at_host(PASSPHRASE, HOUR).expect("not held up");
        }
        home.core()
            .access
            .pass_delays_for_tests(LONG * 60 + PASSPHRASE_BACKOFF_MAX);
    }
    assert_eq!(home.types_in(&session, PASSPHRASE), Err(ENDED));
    assert_eq!(home.stands(), HostEnrollment::Nothing);
    let wrong = AuditOutcome::Refused(ErrorCode::from_static("unlock.wrong_passphrase"));
    let count = || {
        let all = home.outcomes_of("member.reenroll").into_iter();
        all.filter(|one| *one == (Some(member), wrong.clone()))
            .count()
    };
    let deadline = std::time::Instant::now() + LONG;
    while count() < usize::from(PASSPHRASE_TRIES) {
        assert!(std::time::Instant::now() < deadline, "no entry");
        std::thread::sleep(MOMENT);
    }
    // One who knows it begins anew.
    let session = home.brought();
    home.types_in(&session, "").expect_err("none");
    home.core()
        .access
        .pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
    home.types_in(&session, PASSPHRASE).expect("theirs");
}

/// A token that is none is refused the same way always, recorded, and takes nothing from the one that waits.
#[test]
fn a_wrong_token_is_recorded() {
    let _alone = alone();
    let home = Home::locked("reenroll-guess");
    let guess = SetupCode {
        code: vilicus_proto::one_time_token::OneTimeToken::from_bytes([7; 16]).to_text(),
    };
    let none = home.opens_with(&guess).map(drop);
    let token = home.token();
    assert_eq!(home.opens_with(&guess).map(drop), none);
    assert!(none.is_err());
    let recorded = home.waits_for_outcomes("member.open_reenrollment", 2);
    for (member, outcome) in &recorded {
        assert_eq!(*member, None);
        assert!(matches!(outcome, AuditOutcome::Refused(_)), "{outcome:?}");
    }
    home.opens_with(&token).expect("still good");
}

/// Story 9.10: who is suspended gets no token, and one that waits or is in use ends with the suspension, wherever it is.
#[test]
fn a_suspended_member_does_not_come_back() {
    let _alone = alone();
    let home = Home::locked("reenroll-suspended");
    let member = home.ella.member;
    let token = home.token();
    home.suspends_themselves();
    assert_eq!(home.stands(), HostEnrollment::Nothing);
    assert!(home.opens_with(&token).is_err());
    // A wrong passphrase would be told otherwise: it is not looked at.
    let refused = home.token_for(member, WRONG);
    assert_eq!(refused, Err(AdminRefused::MemberSuspended));
    let code = AdminRefused::MemberSuspended.code();
    let outcomes = home.waits_for_outcomes("member.begin_reenrollment", 2);
    assert_eq!(
        outcomes.last(),
        Some(&(Some(member), AuditOutcome::Refused(code)))
    );

    let home = Home::locked("reenroll-suspended-late");
    let (back, _) = home.nearly_back();
    home.suspends_themselves();
    assert_eq!(home.step(&back.session), Err(ENDED));
    assert_eq!(home.completes(&back, nothing()), Err(ENDED));
    assert!(!home.ways().0.contains(&back.soft.credential_id));
    assert_eq!(home.told(), []);
}

/// The same when nothing in memory says so: `core.db` is asked in the transaction that stores what lets them in.
#[test]
fn what_core_db_says_as_it_is_stored_wins() {
    let _alone = alone();
    type Change = fn(&CoreTables<'_>, Id) -> vilicus_storage::Result<()>;
    let changes: [(&str, Change, AdminRefused); 5] = [
        (
            "suspended",
            |tables, member| tables.suspend_member(member, noon()).map(drop),
            AdminRefused::MemberSuspended,
        ),
        (
            "unchecked",
            |tables, member| tables.set_unchecked_member(Some(member)),
            AdminRefused::FirstUnchecked,
        ),
        (
            "added",
            |tables, member| {
                assert!(tables.insert_addition(member, noe(), noon())?);
                tables.set_addition_enrolled(member, at_once(noon()), at_once(noon()))
            },
            AdminRefused::AddedUnchecked,
        ),
        (
            "refused",
            |tables, member| {
                assert!(tables.insert_addition(member, noe(), noon())?);
                tables.set_addition_enrolled(member, at_once(noon()), at_once(noon()))?;
                let by = noe();
                tables.refuse_addition(member, Refused { by, at: noon() })
            },
            AdminRefused::NoSuchMember,
        ),
        (
            "removed",
            |tables, member| {
                assert!(tables.insert_addition(member, noe(), noon())?);
                tables.set_addition_enrolled(member, at_once(noon()), at_once(noon()))?;
                let by = noe();
                tables.refuse_addition(member, Refused { by, at: noon() })?;
                tables.remove_refused_member(member)
            },
            AdminRefused::NoSuchMember,
        ),
    ];
    for (label, change, why) in changes {
        let home = Home::locked(&format!("reenroll-{label}"));
        let member = home.ella.member;
        let (back, _) = home.nearly_back();
        home.wizard.read(move |tables| change(tables, member));
        let before = home.ways();
        assert_eq!(home.completes(&back, nothing()), Err(ENDED), "{label}");
        assert_eq!(home.ways(), before, "{label}");
        assert_eq!(home.told(), [], "{label}");
        assert_eq!(home.step(&back.session), Err(ENDED), "{label}");
        let last = home.waits_for_outcomes("member.reenroll", 1).pop();
        let (of, outcome) = last.expect("recorded");
        assert_eq!(of, Some(member), "{label}");
        if label == "suspended" {
            let code = ErrorCode::from_static(SUSPENDED);
            assert_eq!(outcome, AuditOutcome::Refused(code));
        }
        assert!(matches!(outcome, AuditOutcome::Refused(_)), "{label}");
        // Nor is a passphrase looked at.
        assert_eq!(home.token_for(member, WRONG), Err(why), "{label}");
    }
}

/// Held at the writer of `core.db` beside the other: whichever is stored first, a member who is suspended has no way in
/// that is new, and no session.
#[test]
fn a_suspension_beside_the_last_step_wins() {
    let _alone = alone();
    for is_first in [true, false] {
        let home = Home::locked("reenroll-race");
        let member = home.ella.member;
        let (back, _) = home.nearly_back();
        let (access, owed) = (home.core().access.clone(), home.wizard.made.entry());
        let suspension = async move {
            let asked = vilicus_proto::admin::MemberToSuspend {
                member,
                by: member,
                leaves_nobody: true,
            };
            access.store_suspension(asked, owed).await
        };
        let (suspended, completed) = if is_first {
            home.in_this_order(suspension, home.completion(&back))
        } else {
            let (release, completing) = home.completes_later(&back);
            let suspending = home.core().runtime.spawn(suspension);
            drop(release);
            let both = async {
                let completed = completing.await.expect("ran");
                (suspending.await.expect("ran"), completed)
            };
            home.core().wait(both)
        };
        assert_eq!(suspended, Ok(()));
        // What is stored of a member who came back just before is what the suspension left of it.
        assert_eq!(completed.is_ok(), !is_first);
        assert_eq!(home.told().len(), usize::from(!is_first));
        assert!(home.core().session(&home.session).is_err());
        assert!(home.signs_in_back(&back).is_err());
        assert_eq!(home.to_check(), None);
        let stored = home.ways().0.contains(&back.soft.credential_id);
        assert_eq!(stored, !is_first);
    }
}

/// The sessions of the member end, or root ends it, after the last step was asked for and before it is stored.
#[test]
fn what_ends_before_it_is_stored_is_not_stored() {
    let _alone = alone();
    let home = Home::locked("reenroll-ended");
    let before = home.ways();
    for is_root in [true, false] {
        let (back, _) = home.nearly_back();
        let (release, completing) = home.completes_later(&back);
        if is_root {
            home.core().access.end_reenrollment();
        } else {
            home.core().access.end_sessions_of(home.ella.member);
        }
        drop(release);
        let completed = home.core().wait(completing).expect("ran");
        assert_eq!(completed.map(drop), Err(ENDED));
        assert_eq!(home.ways(), before);
        assert_eq!(home.stands(), HostEnrollment::Nothing);
    }
    // Those of another member end nothing of it.
    let (back, _) = home.nearly_back();
    home.core().access.end_sessions_of(noe());
    assert!(home.step(&back.session).is_ok());
    let ended = home.root(AdminRequest::EndReenrollment, None);
    assert_eq!(ended, Ok(AdminReply::ReenrollmentEnded));
    assert_eq!(home.step(&back.session), Err(ENDED));
    assert_eq!(home.ways(), before);
}

/// A token is made for a passphrase that was good before the member was shut out: none waits after.
#[test]
fn a_suspension_while_the_token_is_made_leaves_none() {
    let _alone = alone();
    let home = Home::locked("reenroll-token-race");
    let member = home.ella.member;
    let core = home.core();
    let cost = crate::unlock::current_cost().expect("cost");
    let slots = [(); ARGON2ID_CONCURRENCY_LIMIT].map(|()| {
        let admitted = async { admit_derivation(&cost, tokio::time::sleep).await };
        core.wait(admitted).expect("a slot")
    });
    let (access, owed) = (core.access.clone(), home.wizard.made.entry());
    let runtime = &home.wizard.rooms.runtime;
    let begun = in_flight(runtime, &core.access, member, async move {
        let typed = secret_text(PASSPHRASE);
        access.begin_reenrollment(member, typed, owed).await
    });
    home.wizard
        .read(move |tables| tables.suspend_member(member, noon()));
    drop(slots);
    assert!(runtime.block_on(begun).is_err());
    assert_eq!(home.stands(), HostEnrollment::Nothing);
}

/// Story 10.9: the kill switch stops what acts for the members and not the members. They come back while it holds, and it
/// goes on to hold.
#[test]
fn a_member_comes_back_while_the_kill_switch_holds() {
    let _alone = alone();
    let mut home = Home::locked("reenroll-stopped");
    let session = home.brought();
    assert_eq!(home.triggers(), Triggered::Recorded);
    home.types_in(&session, PASSPHRASE).expect("goes on");
    let (back, _) = home.nearly_back();
    assert_eq!(home.triggers(), Triggered::Recorded);
    home.completes(&back, nothing()).expect("back");
    home.has_only(&back);
    assert!(home.core().access.tokens().stopped().is_some());
    home.is_signed_out();
    home.session = home.signs_in_back(&back).expect("signed in");
    assert_eq!(home.unlock(PASSPHRASE, HOUR), Ok(Some(HOUR)));
    assert!(home.core().access.tokens().stopped().is_some());
}

/// A passphrase that changes in between ends it: it was begun with the one before.
#[test]
fn another_passphrase_ends_it() {
    let _alone = alone();
    let home = Home::locked("reenroll-passphrase");
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    let (back, _) = home.nearly_back();
    let prompt = home.asks_plainly();
    assert!(home.step(&back.session).is_ok(), "nothing changed yet");
    home.confirms(&prompt).expect("changed");
    assert_eq!(home.completes(&back, nothing()), Err(ENDED));
    assert!(!home.ways().0.contains(&back.soft.credential_id));
    // The one before gives no token now.
    let refused = home.token_for(home.ella.member, PASSPHRASE);
    assert_eq!(refused, Err(AdminRefused::WrongPassphrase));
}

/// D221: whoever has one of the browsers of the member does not keep them out with it, as they remove a device or a passkey.
#[test]
fn a_removal_in_a_session_of_theirs_does_not_end_it() {
    let _alone = alone();
    let home = Home::locked("reenroll-removal");
    let core = home.core();
    let second = core.pair(home.ella.member).expect("paired");
    let ninth = core.register(home.ella.member, 9);
    let (back, _) = home.nearly_back();
    let by = core.admitted(&home.session).expect("let in");
    let asked = DeviceToRemove { device: second.id };
    core.wait(core.access.remove_listed_device(&by, &asked))
        .expect("removed");
    let prompt = core.asks_to_remove(&home.session, &ninth).expect("asked");
    core.step_up(&home.session, &confirm(&prompt, &home.ella.soft))
        .expect("removed");
    // What is not there any more is not kept, and the list says so.
    let gone = KeptWaysIn {
        passkeys: vec![],
        devices: vec![second.id],
    };
    let refused = home.completes(&back, gone);
    assert_eq!(refused, Err(ApiError::NotFound));
    let Ok(ReenrollmentStep::Keep(choice)) = home.step(&back.session) else {
        panic!("it goes on");
    };
    // `register` paired one too.
    assert_eq!((choice.passkeys.len(), choice.devices.len()), (1, 2));
    home.completes(&back, nothing()).expect("back");
    home.has_only(&back);
}

/// AC7: alerts that wait for the member are in their list whether they come back or stop on the way, and go out then. No
/// look of the push stage finds the member without a passkey.
#[test]
fn alerts_that_wait_for_the_member_are_not_forgotten() {
    let _alone = alone();
    for is_completed in [true, false] {
        let home = Home::locked("reenroll-alerts");
        let member = home.ella.member;
        let alert = Alert::from(AdultsAlert::WrappersRefused);
        let raised = alert.clone();
        let own = AlertRecipient::Member(member);
        // It is addressed to them, and no server took it yet.
        home.wizard.read(move |tables| {
            queue::raise(tables, &raised, 1, noon())?;
            let all = queue::all(tables)?;
            let id = all.iter().find(|one| one.alert == raised);
            let id = id.expect("raised").id;
            queue::address(tables, id, &[own], noon()).map(drop)
        });
        let waits = |at: &str| {
            let of = alert.clone();
            let states = home.wizard.read(move |tables| {
                // As each look of the stage begins.
                let adults = queue::adults(tables)?;
                assert!(adults.contains(&member), "no adult any more");
                let adults: Vec<_> = adults.into_iter().map(AlertRecipient::Member).collect();
                queue::forget_gone(tables, &adults)?;
                let all = queue::all(tables)?;
                let one = all.into_iter().find(|one| one.alert == of);
                Ok(one.expect("there").deliveries)
            });
            let is_theirs = states.iter().any(|to| to.recipient == own);
            assert!(is_theirs, "{at}: {states:?}");
        };
        let session = home.brought();
        waits("token");
        home.types_in(&session, PASSPHRASE).expect("theirs");
        waits("passphrase");
        let (made, back) = home.makes(&session, NEW).expect("begun");
        home.sends(&session, made).expect("taken");
        waits("passkey");
        home.has_a_test_sent(&session, ReenrollmentTest::Stored)
            .expect("sent");
        let reference = home.wizard.made.reference();
        home.types_the_reference(&session, &reference)
            .expect("confirmed");
        waits("destination");
        let signed_in = if is_completed {
            home.completes(&back, nothing()).expect("back");
            waits("end");
            home.is_signed_out();
            home.signs_in_back(&back).expect("signed in")
        } else {
            home.core().access.end_reenrollment();
            waits("stop");
            home.session.clone()
        };
        let by = home.core().admitted(&signed_in).expect("let in");
        let listed = crate::alert::shown::list(&home.core().access, &by);
        let listed = home.core().wait(listed).expect("told");
        let count = |is_it: fn(&AdultsAlert) -> bool| {
            let all = home.wizard.read(queue::all).into_iter();
            all.filter(|one| matches!(&one.alert, Alert::EveryAdult(alert) if is_it(alert)))
                .count()
        };
        assert_eq!(count(|alert| *alert == AdultsAlert::WrappersRefused), 1);
        assert!(!listed.alerts.is_empty());
        // And the next look of the stage sends it, to where they are alerted.
        let states = home.wizard.read(move |tables| {
            crate::push::begin(tables, &[], noon())?;
            let all = queue::all(tables)?;
            let one = all.into_iter().find(|one| one.alert == alert);
            Ok(one.expect("there").deliveries)
        });
        let is_sent =
            |to: &AlertDeliveryRow| to.recipient == own && to.state == AlertDeliveryState::Sending;
        assert!(states.iter().any(is_sent), "{states:?}");
    }
}

/// The Core ends at each step. Before the last one the member is where they were, and begins anew; after it they have what
/// it stored, and root is asked about the browser.
#[test]
fn a_core_that_ends_leaves_them_before_or_after_it() {
    let _alone = alone();
    let mut home = Home::locked("reenroll-crash");
    let before = home.ways();
    for steps in 0..4 {
        let session = match steps {
            0 => {
                let token = home.token();
                home.crashes();
                assert!(home.opens_with(&token).is_err());
                continue;
            }
            1 => home.brought(),
            2 => home.made().session,
            _ => home.nearly_back().0.session,
        };
        home.crashes();
        assert_eq!(home.step(&session), Err(ENDED), "{steps}");
        assert_eq!(home.ways(), before, "{steps}");
        assert_eq!(home.to_check(), None, "{steps}");
        home.sign_in();
    }
    let (back, _) = home.nearly_back();
    home.completes(&back, nothing()).expect("back");
    home.crashes();
    home.has_only(&back);
    assert_eq!(home.told().len(), 1);
    assert_eq!(home.to_check(), Some(home.ella.member));
    let unchecked = home.signs_in_back(&back).map(drop);
    assert_eq!(unchecked, Err(ApiError::LoginUnchecked));
    home.is_signed_out();
    home.session = home.signs_in_back(&back).expect("signed in");
    assert_eq!(home.is_seen(), Ok(true));
}

/// Two that complete at once, and one that had no answer: it is done once, and each is told so.
#[test]
fn it_is_completed_once() {
    let _alone = alone();
    let home = Home::locked("reenroll-once");
    let (back, _) = home.nearly_back();
    let (first, second) = (home.completion(&back), home.completion(&back));
    let core = home.core();
    let (first, second) = (core.runtime.spawn(first), core.runtime.spawn(second));
    let (first, second) = core.wait(async { (first.await, second.await) });
    for told in [first, second] {
        let told = told.expect("ran").expect("back");
        assert_eq!(told.step, ReenrollmentStep::Done);
    }
    home.completes(&back, nothing()).expect("told again");
    assert_eq!(home.step(&back.session), Ok(ReenrollmentStep::Done));
    home.has_only(&back);
    assert_eq!(home.told().len(), 1);
    let done = home.waits_for_outcomes("member.reenroll", 1);
    assert_eq!(done, [(Some(home.ella.member), AuditOutcome::Done)]);
    // Nothing of it goes on, and nothing else ends what is said of it.
    let again = home.makes(&back.session, NEW).map(drop);
    assert_eq!(again, Err(ApiError::NotFound));
    home.core().access.end_reenrollment();
    assert_eq!(home.step(&back.session), Ok(ReenrollmentStep::Done));
}

/// AC4, with Story 9.3: an unlock under way at that moment opens nothing, and an unlocked member is locked as it answers.
#[test]
fn an_unlock_under_way_opens_nothing() {
    let _alone = alone();
    let home = Home::locked("reenroll-unlock");
    let (back, _) = home.nearly_back();
    let session = home.session.clone();
    let unlocked = home.unlock_while(&session, || {
        home.completes(&back, nothing()).expect("back");
    });
    assert!(unlocked.is_err());
    home.wizard.has_partitions(home.ella.member, false);

    let home = Home::locked("reenroll-at-host");
    let (back, _) = home.nearly_back();
    // At the host no session says that it is over.
    let unlocked = home.at_host_while(|| {
        home.completes(&back, nothing()).expect("back");
    });
    assert!(unlocked.is_err());
    home.wizard.has_partitions(home.ella.member, false);
}

/// D105: another destination is tested as the stored one is, and is stored at the end. The test is the one this browser had
/// sent, and the place before is told.
#[test]
fn another_destination_is_taken_once_its_test_arrived() {
    let _alone = alone();
    let home = Home::locked("reenroll-destination");
    let back = home.made();
    let another = |topic: &str| {
        ReenrollmentTest::Another(PushDestination {
            topic: topic.to_owned(),
            ..push_destination()
        })
    };
    let none = home.types_the_reference(&back.session, "22222222");
    assert_eq!(none, Err(ApiError::PushTestOver));
    home.has_a_test_sent(&back.session, another("new-phone"))
        .expect("sent");
    // Somebody in a session of theirs has another one sent, which takes its place.
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    let prompt = home.wizard.made.test(&home.session, "of-somebody");
    let Ok(vilicus_proto::client::DestinationNext::Confirmed(prompt)) = prompt else {
        panic!("it is confirmed first");
    };
    home.core()
        .step_up(&home.session, &confirm(&prompt, &home.ella.soft))
        .expect("sent");
    let reference = home.wizard.made.reference();
    let theirs = home.types_the_reference(&back.session, &reference);
    assert_eq!(theirs, Err(ApiError::PushTestOver));

    home.has_a_test_sent(&back.session, another("new-phone"))
        .expect("sent");
    let reference = home.wizard.made.reference();
    home.types_the_reference(&back.session, &reference)
        .expect("confirmed");
    assert_eq!(home.destination().topic, "of-ella");
    // A page that lost its key makes another, and keeps the destination.
    let (made, back) = home.makes(&back.session, NEW + 1).expect("begun");
    let next = home.sends(&back.session, made);
    assert!(matches!(next, Ok(ReenrollmentStep::Keep(_))), "{next:?}");
    home.completes(&back, nothing()).expect("back");
    assert_eq!(home.destination().topic, "new-phone");
    home.has_only(&back);
    // The place from before is told too: a stranger who came back instead cannot lead the alerts away in silence.
    let former = home.wizard.read(|tables| tables.former_destinations());
    let topics: Vec<_> = former.iter().map(|row| row.topic.as_str()).collect();
    assert_eq!(topics, ["of-ella"]);
}

/// AC3: a server that is no private one any more as the member comes back is not stored. They have another test sent.
#[test]
fn a_destination_that_nothing_goes_to_any_more_is_not_stored() {
    let _alone = alone();
    let home = Home::locked("reenroll-private");
    let asked = PushDestination {
        topic: "new-phone".to_owned(),
        token: None,
        ..push_destination()
    };
    let (host, port) = (asked.host.clone(), asked.port);
    let named = host.clone();
    home.wizard.read(move |tables| {
        tables.set_private_destination(&PrivateDestinationRow {
            host: named,
            port,
            range: "10.0.0.0/24".to_owned(),
            named_at: noon(),
        })
    });
    let (before, back) = (home.ways(), home.made());
    home.has_a_test_sent(&back.session, ReenrollmentTest::Another(asked))
        .expect("sent");
    let reference = home.wizard.made.reference();
    home.types_the_reference(&back.session, &reference)
        .expect("confirmed");
    let removed = move |tables: &CoreTables<'_>| tables.remove_private_destination(&host, port);
    assert!(home.wizard.read(removed));
    let refused = home.completes(&back, nothing());
    assert_eq!(refused, Err(ApiError::PushTopicGuessable));
    assert_eq!(home.ways(), before);
    assert_eq!(home.destination().topic, "of-ella");
    let next = home.step(&back.session);
    assert!(
        matches!(next, Ok(ReenrollmentStep::Destination(_))),
        "{next:?}"
    );
}

/// What the browser sends for a passkey is looked at as in any other registration, and the next one takes the place of one
/// that was not sent.
#[test]
fn a_passkey_that_was_not_asked_for_is_refused() {
    let _alone = alone();
    let home = Home::locked("reenroll-passkey");
    let session = home.brought();
    home.types_in(&session, PASSPHRASE).expect("theirs");
    let (former, _) = home.makes(&session, NEW).expect("begun");
    let (made, _) = home.makes(&session, NEW).expect("begun");
    let expired = Err(ApiError::RegistrationExpired);
    assert_eq!(home.sends(&session, former), expired);
    let unproven = MadePasskey {
        device_proof: ByteString(SoftDevice::new().sign(b"another")),
        ..made.clone()
    };
    let refused = home.sends(&session, unproven);
    assert_eq!(refused, Err(ApiError::DeviceRefused));
    // Each is looked at once.
    assert_eq!(home.sends(&session, made), expired);
    let (made, _) = home.makes(&session, NEW).expect("begun");
    let other = MadePasskey {
        attestation_object: ByteString(
            SoftPasskey::new("elsewhere.example.org", 6)
                .create(&[1; 32])
                .attestation_object,
        ),
        ..made
    };
    let refused = Err(ApiError::RegistrationRefused);
    assert_eq!(home.sends(&session, other), refused);
    // The one they have is no new one.
    let known = home.ella.soft.credential_id.clone();
    let (made, _) = home.makes(&session, 2).expect("begun");
    assert!(home.ways().0.contains(&known));
    assert_eq!(home.sends(&session, made), refused);
    assert_eq!(home.step(&session), Ok(ReenrollmentStep::Passkey));
}

/// The last step without the audit log is none, and the entry of one that is done is stored with it.
#[test]
fn nobody_comes_back_while_nothing_is_recorded() {
    let _alone = alone();
    let home = Home::locked("reenroll-unrecorded");
    let (back, _) = home.nearly_back();
    let before = home.ways();
    home.core().writer.set(Mode::Leaves);
    let refused = home.completes(&back, nothing());
    assert_eq!(refused, Err(ApiError::NotRecorded));
    assert_eq!(home.ways(), before);

    let home = Home::locked("reenroll-recorded");
    let (back, _) = home.nearly_back();
    // It answers that there is room, and takes no entry.
    home.core().writer.set(Mode::Holds);
    let completion = home.completion(&back);
    let completing = home.core().runtime.spawn(completion);
    let deadline = std::time::Instant::now() + LONG;
    while !home.ways().0.contains(&back.soft.credential_id) {
        assert!(std::time::Instant::now() < deadline, "it is not stored");
        std::thread::sleep(MOMENT);
    }
    let core_db = home.core().core_db.get().expect("open");
    let (owed, _) = home.core().wait(core_db.owed_entries()).expect("read");
    let is_it = |action: &str| action == "member.reenroll";
    let count = owed
        .iter()
        .filter(|owed| is_it(owed.entry().action.as_str()))
        .count();
    assert_eq!(count, 1);
    completing.abort();
    home.core().writer.set(Mode::Records);
}
