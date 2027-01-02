//! Story 8.5: an administrator who lost their passkey comes back with their recovery code, and nobody else does.

use std::future::poll_fn;
use std::pin::pin;
use std::task::Poll;

use vilicus_crypto::NewAdminCode;
use vilicus_proto::admin::{AdminTokenState, AdministratorStatus, OpenStep, WrongCodes};
use vilicus_proto::client::{DestinationNext, RecoveryStep, SetupStep};
use vilicus_proto::one_time_token::OneTimeToken;
use vilicus_proto::session::SESSION_SECRET_LEN;
use vilicus_types::{ONE_TIME_TOKEN_LIFETIME, PASSPHRASE_BACKOFF_MAX};

use super::finishing::{Made, alone, copied};
use super::first::First;
use super::streams::{held, is_over};
use super::*;
use crate::keys::tests::secret_text;
use crate::passkeys::access::finishing::CannotFinish;
use crate::passkeys::access::recovery::{CannotRecover, Redeemed};

/// What a browser made.
type Browser = (SoftPasskey, SoftDevice);

impl Made {
    /// One whose setup is finished so far that they have their code, and the code.
    pub(super) fn with_a_code(label: &str) -> (Self, String) {
        let made = Self::new(label);
        let (_, code) = made.finish();
        (made, code)
    }

    fn redeem(&self, typed: &str) -> Result<Redeemed, CannotRecover> {
        redeem(self.core(), self.entry(), typed)
    }

    fn token(&self, code: &str) -> SetupCode {
        match self.redeem(code) {
            Ok(Redeemed::Token(given)) => {
                assert_eq!(given.seconds_left, ONE_TIME_TOKEN_LIFETIME.as_secs());
                code_of(&given.token)
            }
            other => panic!("{other:?}"),
        }
    }

    fn wrong(&self, typed: &str) -> WrongCodes {
        match self.redeem(typed) {
            Ok(Redeemed::Refused(wrong)) => wrong,
            other => panic!("{other:?}"),
        }
    }

    fn open(&self, token: &SetupCode) -> Result<SessionSecret, ApiError> {
        open(self.core(), token)
    }

    /// Has the browser of `held` make the passkey `number`, up to where it is sent.
    fn make(&self, held: &SessionSecret, number: u8) -> Result<(MadePasskey, Browser), ApiError> {
        let access = &self.core().access;
        let asked = self.core().wait(access.begin_recovery(held))?;
        let mut soft = SoftPasskey::new(&asked.rp_id, number);
        soft.user_handle = asked.user_handle.0.as_slice().try_into().expect("a handle");
        let device = SoftDevice {
            id: asked.device,
            ..SoftDevice::new()
        };
        let created = soft.create(asked.challenge.0.as_slice().try_into().expect("32 bytes"));
        let key = device.public_key().to_vec();
        let made = MadePasskey {
            client_data: ByteString(created.client_data),
            attestation_object: ByteString(created.attestation_object),
            device_proof: ByteString(device.sign(&possession_bytes(&asked.registration.0, &key))),
            device_key: ByteString(key),
            registration: asked.registration,
        };
        Ok((made, (soft, device)))
    }

    fn send(&self, held: &SessionSecret, made: MadePasskey) -> Result<(), ApiError> {
        let access = &self.core().access;
        let done = self.core().wait(access.finish_recovery(held, made));
        done.map(|step| assert_eq!(step, RecoveryStep::Recovered))
    }

    /// The whole way back, with the passkey `number`.
    pub(super) fn come_back(&self, code: &str, number: u8) -> Browser {
        let held = self.open(&self.token(code)).expect("opened");
        let (made, browser) = self.make(&held, number).expect("begun");
        self.send(&held, made).expect("stored");
        browser
    }

    pub(super) fn status(&self) -> AdministratorStatus {
        let status = self.core().wait(self.core().access.administrator());
        status.expect("read").expect("there is one")
    }

    fn try_login_with(&self, soft: &SoftPasskey, device: &SoftDevice) -> Result<(), ApiError> {
        let core = self.core();
        let login = login_for(&core.begin_login(), soft, core.proof_of(device));
        core.wait(core.access.login(&login)).map(drop)
    }

    /// Tries to sign in with what the setup made.
    fn try_first_login(&self) -> Result<(), ApiError> {
        self.try_login_with(&self.soft, &self.device)
    }

    /// The passkeys and the devices of `member`.
    fn stored_of(&self, member: Id) -> (Vec<Vec<u8>>, Vec<Id>) {
        let core_db = self.core().core_db.get().expect("open");
        let stored = core_db.passkeys(move |tables| {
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
        });
        self.core().wait(stored).expect("read")
    }

    /// How many alerts of a recovery wait for the adults.
    fn told(&self) -> usize {
        self.told_of(|alert| matches!(alert, AdultsAlert::AdministratorRecovered { .. }))
    }

    /// How many alerts to every adult wait that `is_it` picks. Each is of the security kind.
    pub(super) fn told_of(&self, is_it: impl Fn(&AdultsAlert) -> bool) -> usize {
        let core_db = self.core().core_db.get().expect("open");
        let alerts = self.core().wait(core_db.alerts()).expect("read");
        let told = alerts
            .iter()
            .filter(|one| matches!(&one.alert, Alert::EveryAdult(alert) if is_it(alert)));
        told.inspect(|one| assert!(one.alert.is_security())).count()
    }
}

/// The Core of an administrator who came back and whom root did not check yet, in their session, and the same Core for
/// a member who is no administrator.
pub(crate) fn unchecked_administrator(label: &str) -> (Core, SessionSecret, SessionSecret) {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code(label);
    let (soft, device) = administrator.come_back(&code, 2);
    let core = administrator.first.core;
    let member = core.login(&core.register(noe(), 7));
    let secret = core.login_on(&device, &soft);
    (core, secret, member)
}

fn redeem(core: &Core, owed: OwedEntry, typed: &str) -> Result<Redeemed, CannotRecover> {
    core.wait(core.access.redeem(secret_text(typed), owed))
}

fn open(core: &Core, token: &SetupCode) -> Result<SessionSecret, ApiError> {
    core.wait(core.access.open_recovery(token))
}

fn code_of(token: &OneTimeToken) -> SetupCode {
    SetupCode {
        code: token.to_text(),
    }
}

/// Another code, in the form of one.
fn another_code() -> String {
    let new = NewAdminCode::generate().expect("a code");
    let (_, text) = new.show(<[u8]>::to_vec).expect("shown");
    String::from_utf8(text).expect("ASCII")
}

/// AC2: the new passkey signs in, and nothing the administrator had is good any more, from the same moment: passkeys,
/// devices, sessions, and what waits in them. They are the same administrator, and nobody else lost anything.
#[test]
fn an_administrator_comes_back_and_what_they_had_is_over() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-whole");
    let core = administrator.core();
    core.pair(ella()).expect("a second device");
    let old = administrator.login();
    core.pay(&old, 5).expect("it waits");
    let by = core.admitted(&old).expect("let in");
    let stream = core.access.open_stream(&by).expect("open").stream;
    assert!(core.told(&[held(stream, 0)]).is_empty());
    let soft_of_member = core.register(noe(), 7);
    let of_member = core.login(&soft_of_member);
    let kept = administrator.stored_of(noe());
    let tokens = core.access.tokens();
    let _acting = [ella(), noe()].map(|member| acting_for(tokens, member));

    let own = administrator
        .open(&administrator.token(&code))
        .expect("opened");
    let (made, browser) = administrator.make(&own, 2).expect("begun");
    // Another handle, so that no authenticator puts the new one in the place of the old before it is stored.
    assert_ne!(browser.0.user_handle, administrator.soft.user_handle);
    administrator.send(&own, made).expect("stored");

    assert_eq!(core.session(&old).map(drop), Err(ApiError::SessionEnded));
    assert_eq!(core.access.state().requests.len(), 0);
    // What acted for them, and for nobody else (Story 10.2, AC6).
    assert_eq!(tokens.revoke_all_of(ella()), 0);
    assert_eq!(tokens.revoke_all_of(noe()), 1);
    assert!(is_over(&core.told(&[held(stream, 0)])));
    let (passkeys, devices) = administrator.stored_of(ella());
    assert_eq!(passkeys, std::slice::from_ref(&browser.0.credential_id));
    assert_eq!(devices, [browser.1.id]);
    let refused = administrator.try_first_login();
    assert_eq!(refused, Err(ApiError::DeviceNotPaired));
    // Nor does the old passkey on the new device.
    let refused = administrator.try_login_with(&administrator.soft, &browser.1);
    assert_eq!(refused, Err(ApiError::LoginRefused));
    administrator
        .try_login_with(&browser.0, &browser.1)
        .expect("signed in");

    assert_eq!(administrator.row().member, ella());
    assert_eq!(administrator.stored_of(noe()), kept);
    assert_eq!(core.session(&of_member), Ok(state_of(noe())));
}

/// Before the new passkey is stored nothing changed, wherever it stops. Each step can be done again with another token.
#[test]
fn whoever_stops_on_the_way_lost_nothing() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-stopped");
    let core = administrator.core();
    let session = administrator.login();
    let before = administrator.stored_of(ella());
    let is_as_before = |what: &str| {
        assert_eq!(administrator.stored_of(ella()), before, "{what}");
        assert!(core.session(&session).is_ok(), "{what}");
        assert_eq!(administrator.row().recovered_at, None, "{what}");
        assert_eq!(administrator.told(), 0, "{what}");
    };
    let token = administrator.token(&code);
    is_as_before("a token");
    let held = administrator.open(&token).expect("opened");
    is_as_before("a browser that brought it");
    let (mut refused, _) = administrator.make(&held, 2).expect("begun");
    is_as_before("a passkey that is not sent");
    refused.device_proof.0.clear();
    let answer = administrator.send(&held, refused);
    assert_eq!(answer, Err(ApiError::DeviceRefused));
    is_as_before("a device that is refused");
    // Root has another token made after the passkey was, which takes it from this browser.
    let (made, _) = administrator.make(&held, 3).expect("begun");
    administrator.token(&code);
    let answer = administrator.send(&held, made);
    assert_eq!(answer, Err(ApiError::SetupSessionEnded));
    is_as_before("a browser from which it was taken");
    // Without room for the entry nothing is stored.
    let held = administrator
        .open(&administrator.token(&code))
        .expect("opened");
    let (made, _) = administrator.make(&held, 4).expect("begun");
    core.writer.set(Mode::Leaves);
    core.writer.hang_up();
    let answer = administrator.send(&held, made);
    assert_eq!(answer, Err(ApiError::NotRecorded));
    is_as_before("no room for the entry");
}

/// The token is taken from its browser between the look at it and the job that stores: it is looked at there again.
#[test]
fn a_recovery_is_checked_as_its_passkey_is_stored() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-at-last");
    let core = administrator.core();
    let held = administrator
        .open(&administrator.token(&code))
        .expect("opened");
    let (brought, _) = administrator.make(&held, 2).expect("begun");
    let id = brought.registration.0.as_slice().try_into().expect("an id");
    let first = super::First {
        by: super::By::Recovery(SetupSession::of(&held)),
        device_key: brought.device_key.0,
        device_proof: brought.device_proof.0,
    };
    administrator.token(&code);
    let (client_data, object) = (brought.client_data.0, brought.attestation_object.0);
    let finished = core.wait(core.access.finish(&id, Some(first), &client_data, &object));
    assert_eq!(finished, Err(ApiError::SetupSessionEnded));
    administrator.try_first_login().expect("as before");
}

/// AC5: every adult is told once the new passkey is stored, and it has its entry, which `core.db` holds with it.
#[test]
fn the_adults_are_told_and_the_audit_log_has_it() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-told");
    administrator.come_back(&code, 2);
    assert_eq!(administrator.told(), 1);
    let entries = administrator.core().writer.entries();
    for (action, member) in [
        ("administrator.open_recovery", None),
        ("administrator.recovered", Some(ella())),
    ] {
        let of_step: Vec<_> = entries
            .iter()
            .filter(|entry| entry.action.as_str() == action)
            .collect();
        assert_eq!(of_step.len(), 1, "{action}");
        assert_eq!(of_step[0].outcome, AuditOutcome::Done, "{action}");
        assert_eq!(of_step[0].member, member, "{action}");
    }
    // A second one is told too: each says when.
    administrator.core().clocks.pass(Duration::from_secs(60));
    administrator.come_back(&code, 3);
    assert_eq!(administrator.told(), 2);
}

/// D191: the entry is stored with the passkey, so `core.db` has it while the audit writer did not take it.
#[test]
fn a_recovery_is_stored_with_its_entry() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-entry");
    let core = administrator.core();
    let held = administrator
        .open(&administrator.token(&code))
        .expect("opened");
    let (made, _) = administrator.make(&held, 2).expect("begun");
    // It answers that there is room, and is slow to take an entry.
    core.writer.set(Mode::Slow(LONG));
    let access = core.access.clone();
    let step = core
        .runtime
        .spawn(async move { access.finish_recovery(&held, made).await });
    while administrator.row().recovered_at.is_none() {
        std::thread::sleep(MOMENT);
    }
    let owed = core.core_db.get().expect("open").owed_entries();
    let (owed, _) = core.wait(owed).expect("read");
    let is_it = |owed: &&OwedEntry| owed.entry().action.as_str() == "administrator.recovered";
    assert_eq!(owed.iter().filter(is_it).count(), 1);
    step.abort();
}

/// The code is good until the next one is written down: whoever comes back has to finish, on the host, before they can
/// do anything, and can come back again until then.
#[test]
fn the_code_is_good_until_the_next_one_is_written_down() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-next-code");
    let secret = administrator.login();
    administrator.confirm_destination(&secret);
    assert_eq!(administrator.status().open, Some(OpenStep::BackupSecret));
    assert_eq!(administrator.begin(), Err(CannotFinish::HasCode));
    let theirs = administrator.come_back(&code, 2);
    let status = administrator.status();
    assert_eq!(status.open, Some(OpenStep::RecoveryCode));
    assert!(status.recovered_at.is_some());
    // Nobody is told of it as of a setup that root did not finish.
    let access = &administrator.core().access;
    assert_eq!(administrator.core().wait(access.is_unconfirmed()), None);
    // The passkey was not theirs: they begin again with the same code.
    let (soft, device) = administrator.come_back(&code, 3);
    let refused = administrator.try_login_with(&theirs.0, &theirs.1);
    assert_eq!(refused, Err(ApiError::DeviceNotPaired));

    let administrator = Made {
        soft,
        device,
        ..administrator
    };
    let (secret, next) = administrator.finish();
    assert_ne!(next, code);
    // What was done of the setup before stays done.
    assert_eq!(administrator.status().open, Some(OpenStep::BackupSecret));
    assert_eq!(administrator.status().recovered_at, None);
    assert!(administrator.wrong(&code).was_checked);
    administrator.core().clocks.pass(Duration::from_secs(1));
    administrator.token(&next);
    assert!(administrator.core().session(&secret).is_ok());
}

/// D196: whoever cannot sign in at the end comes back with the code they just wrote down. The check comes first then, and
/// the sign-in is awaited once more after it.
#[test]
fn an_administrator_comes_back_while_their_sign_in_is_awaited() {
    let _alone = alone();
    let administrator = Made::new("recovery-awaited");
    let code = administrator.awaits_the_sign_in();
    let (soft, device) = administrator.come_back(&code, 2);
    assert_eq!(administrator.status().open, Some(OpenStep::RecoveryCode));
    let administrator = Made {
        soft,
        device,
        ..administrator
    };
    administrator.awaits_the_sign_in();
    administrator.login();
    assert_eq!(administrator.signs_in_at_the_end(), Ok(true));
}

/// An administrator whom root did not check can use their session, and nothing else.
#[test]
fn an_administrator_who_came_back_is_checked_before_they_do_anything() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-checked");
    let is_checked = |administrator: &Made, secret: &SessionSecret| {
        let core = administrator.core();
        let by = core.admitted(secret).expect("let in");
        core.wait(core.access.is_checked(&by))
    };
    let before = administrator.login();
    assert_eq!(is_checked(&administrator, &before), Ok(()));
    let (soft, device) = administrator.come_back(&code, 2);
    let administrator = Made {
        soft,
        device,
        ..administrator
    };
    let secret = administrator.login();
    let refused = is_checked(&administrator, &secret);
    assert_eq!(refused, Err(ApiError::NotFound));
    // It is of them alone.
    let core = administrator.core();
    let member = core.login(&core.register(noe(), 7));
    assert_eq!(is_checked(&administrator, &member), Ok(()));
    let (secret, _) = administrator.finish();
    assert_eq!(is_checked(&administrator, &secret), Ok(()));
}

/// AC1: a wrong code makes the next one wait, twice as long each time and never for good. One that came too soon is not
/// looked at, though it be right, and a mistyped one costs nothing.
#[test]
fn a_wrong_code_makes_the_next_one_wait() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-wrong");
    let clocks = &administrator.core().clocks;
    let wrong = another_code();
    for typed in ["", "0", &code[1..], &format!("{code}0")] {
        let refused = administrator.redeem(typed);
        assert_eq!(refused, Err(CannotRecover::Mistyped), "{typed}");
    }
    for (count, seconds) in [(1, 1), (2, 2), (3, 4)] {
        let told = |was_checked, seconds_to_wait| WrongCodes {
            was_checked,
            count,
            seconds_to_wait,
        };
        assert_eq!(administrator.wrong(&wrong), told(true, seconds));
        assert_eq!(administrator.wrong(&code), told(false, seconds));
        clocks.pass(Duration::from_secs(seconds) - MOMENT);
        assert_eq!(administrator.wrong(&code), told(false, 1));
        clocks.pass(MOMENT);
    }
    // However many there were, the wait has an end.
    administrator.core().access.state().wrong_codes = {
        let mut many = WrongInARow::default();
        for _ in 0..1000 {
            many.add(clocks.read().monotonic);
        }
        many
    };
    let most = PASSPHRASE_BACKOFF_MAX.as_secs();
    assert_eq!(administrator.wrong(&code).seconds_to_wait, most);
    clocks.pass(PASSPHRASE_BACKOFF_MAX);
    administrator.token(&code);
    // A right one ends the row.
    assert_eq!(administrator.wrong(&wrong).count, 1);
}

/// AC1: tries of the code wait for each other, so at most one of them is at the limiter that the members unlock through,
/// and one that waited too long is refused as worth another try.
#[test]
fn tries_of_the_code_go_one_after_the_other() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-burst");
    let core = administrator.core();
    let owed = administrator.entry();
    core.wait(async {
        let running = core.access.0.redeeming.lock().await;
        let mut waiting = Box::pin(core.access.redeem(secret_text(&code), owed.clone()));
        let mut context = Context::from_waker(Waker::noop());
        assert!(waiting.as_mut().poll(&mut context).is_pending());
        assert!(
            core.access
                .state()
                .redemption
                .status(core.access.now())
                .is_none()
        );
        assert_eq!(waiting.await, Err(CannotRecover::Busy));
        drop(running);
        let after = core.access.redeem(secret_text(&code), owed.clone()).await;
        assert!(matches!(after, Ok(Redeemed::Token(_))), "{after:?}");
    });
}

/// What the command finds where no code can be good, and that it changes nothing there.
#[test]
fn there_is_no_way_back_without_a_code() {
    let _alone = alone();
    let code = another_code();
    let first = First::new("recovery-not-set-up");
    let entry = {
        let action = ActionName::from_static("test.act");
        let member = ella();
        let made = first.core.access.entry_of_step(member, action, &member);
        first.core.wait(made).expect("made")
    };
    let refused = redeem(&first.core, entry, &code);
    assert_eq!(refused, Err(CannotRecover::NoAdministrator));
    // Story 8.4 is not finished.
    let administrator = Made::new("recovery-no-code");
    assert_eq!(administrator.redeem(&code), Err(CannotRecover::NoCode));
    assert_eq!(administrator.status().token, None);
}

/// AC3 and AC5: a stranger learns nothing. Whatever they bring that is not the token is refused in the same words, and
/// leaves the same entries, whether none was ever made, one waits, a browser has it, or the instance has no
/// administrator at all.
#[test]
fn a_wrong_token_is_refused_the_same_way_always() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-stranger");
    let other = || code_of(&draw().expect("drawn"));
    let refused = |what: &str, core: &Core| {
        // The entries of failures are spaced, so each look begins with none.
        core.access.state().entries.clear();
        core.writer.forget("administrator.open_recovery");
        // The recovery code itself is none, by its form alone.
        for (typed, told) in [
            (other().code, ApiError::SetupCodeRefused),
            (code.clone(), ApiError::SetupCodeMistyped),
            (String::new(), ApiError::SetupCodeMistyped),
        ] {
            let answer = open(core, &SetupCode { code: typed }).map(drop);
            assert_eq!(answer, Err(told), "{what}");
        }
        let outcomes = || -> Vec<AuditOutcome> {
            let entries = core.writer.entries().into_iter();
            let own =
                entries.filter(|entry| entry.action.as_str() == "administrator.open_recovery");
            own.inspect(|entry| assert_eq!(entry.member, None))
                .map(|entry| entry.outcome)
                .collect()
        };
        while outcomes().len() < 3 {
            std::thread::sleep(MOMENT);
        }
        let of = |told: ApiError| AuditOutcome::Refused(told.code());
        let mut found = outcomes();
        found.sort_by_key(|outcome| *outcome != of(ApiError::SetupCodeRefused));
        let mistyped = of(ApiError::SetupCodeMistyped);
        let expected = [of(ApiError::SetupCodeRefused), mistyped.clone(), mistyped];
        assert_eq!(found, expected, "{what}");
    };
    refused("never", administrator.core());
    let token = administrator.token(&code);
    refused("one waits", administrator.core());
    // However many were wrong, the right one is taken.
    let held = administrator.open(&token).expect("opened");
    refused("a browser has it", administrator.core());
    assert!(administrator.make(&held, 2).is_ok());
    refused("not set up", &First::new("recovery-stranger-first").core);
}

/// AC1 and AC2: the token is good once and for its time, and so is what the browser holds. Whoever had it is told what
/// became of it, and `vilicus status` that none came of it.
#[test]
fn a_token_is_good_once_and_for_its_time() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-token");
    let clocks = &administrator.core().clocks;
    let state = || administrator.status().token.map(|token| token.state);
    assert_eq!(state(), None);
    let token = administrator.token(&code);
    let made_at = clocks.read().wall;
    assert_eq!(state(), Some(AdminTokenState::Waiting));
    clocks.pass(ONE_TIME_TOKEN_LIFETIME);
    assert_eq!(state(), Some(AdminTokenState::Over));
    let status = administrator.status().token.expect("it was made");
    assert_eq!(status.made_at, made_at);
    let refused = administrator.open(&token).map(drop);
    assert_eq!(refused, Err(ApiError::SetupCodeExpired));

    let token = administrator.token(&code);
    let held = administrator.open(&token).expect("opened");
    assert_eq!(state(), Some(AdminTokenState::InUse));
    let refused = administrator.open(&token).map(drop);
    assert_eq!(refused, Err(ApiError::SetupCodeUsed));
    let (made, _) = administrator.make(&held, 2).expect("begun");
    clocks.pass(SESSION_IDLE);
    let ended = Err(ApiError::SetupSessionEnded);
    assert_eq!(administrator.send(&held, made), ended);
    assert_eq!(administrator.make(&held, 2).map(drop), ended);
    assert_eq!(state(), Some(AdminTokenState::Over));

    // The one before is over once there is another, and what it was used for with it.
    let one = administrator.token(&code);
    let held = administrator.open(&one).expect("opened");
    let two = administrator.token(&code);
    assert_eq!(administrator.make(&held, 2).map(drop), ended);
    let held = administrator.open(&two).expect("opened");
    let (made, _) = administrator.make(&held, 2).expect("begun");
    administrator.send(&held, made).expect("stored");
    assert_eq!(state(), None);
    // It makes one passkey.
    assert_eq!(administrator.make(&held, 3).map(drop), ended);
}

/// Neither passkey ceremony ends the other, and what opens the setup opens no recovery.
#[test]
fn a_recovery_is_no_other_registration() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-other");
    let core = administrator.core();
    let held = administrator
        .open(&administrator.token(&code))
        .expect("opened");
    let (made, _) = administrator.make(&held, 2).expect("begun");
    let id = made.registration.0.as_slice().try_into().expect("an id");
    let as_a_member = core.wait(core.access.finish_registration(
        &id,
        &made.client_data.0,
        &made.attestation_object.0,
    ));
    assert_eq!(as_a_member, Err(ApiError::RegistrationExpired));
    let bootstrap = &administrator.first.bootstrap;
    let as_the_first = core
        .access
        .finish_first_registration(bootstrap, &held, made);
    assert!(core.wait(as_the_first).is_err());
    assert_eq!(
        bootstrap.has_the_setup(Some(&held)),
        Err(ApiError::NotFound)
    );
    administrator.try_first_login().expect("as before");
}

/// After the instance got another name, under which the old passkey is good for nothing, the new one is of that name.
#[test]
fn an_administrator_comes_back_under_the_name_there_is_now() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-renamed");
    let core = administrator.core();
    let renamed = InstanceName::new("casa.example.org").expect("a name");
    core.wait(core.access.name_instance(renamed.clone()))
        .expect("named");
    let refused = administrator.try_first_login();
    assert_eq!(refused, Err(ApiError::LoginRefused));
    let browser = administrator.come_back(&code, 2);
    assert_eq!(administrator.status().name, Some(renamed));
    administrator
        .try_login_with(&browser.0, &browser.1)
        .expect("signed in");
}

/// AC6: a passkey that is stored while root finishes is none that root checked. The code that was typed back is not kept,
/// and nothing of the administrator who came back counts as checked.
#[test]
fn a_passkey_that_is_stored_as_the_code_is_kept_is_not_checked() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-beside-finish");
    let core = administrator.core();
    replace(&administrator, &administrator.login()).expect("confirmed");
    administrator.begin().expect("begun");
    let number = administrator.check().expect("a number");
    let shown = core.access.admin_code(&number);
    let typed = copied(&shown.expect("a code"));
    // Whoever has the code and this host begins beside it.
    let held = administrator
        .open(&administrator.token(&code))
        .expect("opened");
    let (made, (soft, device)) = administrator.make(&held, 2).expect("begun");
    let owed = administrator.entry();
    let kept = core.wait(async {
        let mut keep = pin!(core.access.keep_admin_code(&typed, owed));
        // It took the code, and its hash is made on another thread: nothing is stored before the next look at it.
        let first = poll_fn(|context| Poll::Ready(keep.as_mut().poll(context))).await;
        assert!(first.is_pending());
        let stored = core.access.finish_recovery(&held, made).await;
        assert_eq!(stored, Ok(RecoveryStep::Recovered));
        keep.await
    });
    assert_eq!(kept, Err(CannotFinish::NotBegun));
    let status = administrator.status();
    assert_eq!(status.open, Some(OpenStep::RecoveryCode));
    assert!(status.recovered_at.is_some());
    let by = core
        .admitted(&core.login_on(&device, &soft))
        .expect("signed in");
    let checked = core.wait(core.access.is_checked(&by));
    assert_eq!(checked, Err(ApiError::NotFound));
    // The code before is good, so the operator comes back again.
    administrator.token(&code);
}

/// A token is over with the code it was given for, and before: root who begins to finish ends it, and what a browser
/// has of it.
#[test]
fn a_token_does_not_outlive_its_code() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-token-of-before");
    let ended = |held: &SessionSecret| {
        let made = administrator.make(held, 2).map(drop);
        assert_eq!(made, Err(ApiError::SetupSessionEnded));
    };
    replace(&administrator, &administrator.login()).expect("confirmed");
    let waits = administrator.token(&code);
    administrator.begin().expect("begun");
    assert_eq!(administrator.status().token, None);
    assert_eq!(
        administrator.open(&waits).map(drop),
        Err(ApiError::SetupCodeExpired)
    );
    let held = administrator
        .open(&administrator.token(&code))
        .expect("opened");
    administrator.begin().expect("begun");
    ended(&held);

    // One that is made after root began, until the next code is typed back.
    let secret = administrator.login();
    let number = administrator.check().expect("a number");
    let shown = administrator.core().access.admin_code(&number);
    let held = administrator
        .open(&administrator.token(&code))
        .expect("opened");
    let (made, _) = administrator.make(&held, 2).expect("begun");
    let typed = copied(&shown.expect("a code"));
    administrator.keep(&typed).expect("kept");
    let refused = administrator.send(&held, made);
    assert_eq!(refused, Err(ApiError::SetupSessionEnded));
    ended(&held);
    assert!(administrator.core().session(&secret).is_ok());
    administrator.try_first_login().expect("still theirs");
}

/// The recovery is that of the browser that brought the token: another one, with a cookie of its own, makes nothing.
#[test]
fn another_browser_does_not_go_on_with_a_recovery() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-other-browser");
    let ended = ApiError::SetupSessionEnded;
    let other = administrator
        .open(&administrator.token(&code))
        .expect("opened");
    let held = administrator
        .open(&administrator.token(&code))
        .expect("opened");
    let unknown = SessionSecret::from_bytes([7; SESSION_SECRET_LEN]);
    for cookie in [&other, &unknown, &administrator.login()] {
        let begun = administrator.make(cookie, 2).map(drop);
        assert_eq!(begun, Err(ended));
        let (made, _) = administrator.make(&held, 2).expect("begun");
        assert_eq!(administrator.send(cookie, made), Err(ended));
    }
    administrator.try_first_login().expect("as before");
    let (made, _) = administrator.make(&held, 3).expect("begun");
    administrator.send(&held, made).expect("stored");
}

/// A browser that had no answer sends the same again, and is told what became of it: until root has another token made.
#[test]
fn a_browser_that_had_no_answer_is_told_what_became_of_its_passkey() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-no-answer");
    let held = administrator
        .open(&administrator.token(&code))
        .expect("opened");
    let (made, (soft, device)) = administrator.make(&held, 2).expect("begun");
    administrator.send(&held, made.clone()).expect("stored");
    administrator
        .send(&held, made.clone())
        .expect("told so again");
    assert_eq!(administrator.told(), 1);
    // It is no other browser's, and gives this one nothing more.
    let ended = Err(ApiError::SetupSessionEnded);
    let other = SessionSecret::from_bytes([7; SESSION_SECRET_LEN]);
    assert_eq!(administrator.send(&other, made.clone()), ended);
    assert_eq!(administrator.make(&held, 3).map(drop), ended);
    administrator
        .try_login_with(&soft, &device)
        .expect("signed in");

    // Nothing says that of a passkey that was not stored: root has another token made first.
    let next = administrator
        .open(&administrator.token(&code))
        .expect("opened");
    let (lost, _) = administrator.make(&next, 4).expect("begun");
    administrator.token(&code);
    assert_eq!(administrator.send(&next, lost), ended);
    assert_eq!(administrator.send(&held, made), ended);
    assert_eq!(administrator.told(), 1);
}

/// Two tabs of a browser show the same cookie. The passkey of one is stored, and the other is not told that its own is:
/// its page would keep a key that opens nothing, in the place of the one that does.
#[test]
fn a_passkey_of_another_tab_is_not_said_to_be_stored() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-two-tabs");
    let held = administrator
        .open(&administrator.token(&code))
        .expect("opened");
    let (first, _) = administrator.make(&held, 2).expect("begun");
    let (second, (soft, device)) = administrator.make(&held, 3).expect("begun");
    // Before anything is stored, the one that is over is refused, and the other can go on.
    assert_eq!(
        administrator.send(&held, first.clone()),
        Err(ApiError::RegistrationExpired)
    );
    assert_eq!(administrator.told(), 0);
    administrator.send(&held, second.clone()).expect("stored");

    assert_eq!(
        administrator.send(&held, first),
        Err(ApiError::SetupSessionEnded)
    );
    administrator.send(&held, second).expect("told so again");
    assert_eq!(administrator.told(), 1);
    administrator
        .try_login_with(&soft, &device)
        .expect("signed in");
}

/// What the Core answers who confirms the replacement of their code in the session `secret`.
pub(super) fn replace(administrator: &Made, secret: &SessionSecret) -> Result<(), ApiError> {
    let core = administrator.core();
    let by = core.admitted(secret)?;
    let prompt = core.wait(core.access.begin_to_replace_code(&by))?;
    core.step_up(secret, &confirm(&prompt, &administrator.soft))
}

/// AC6: the administrator has a code replaced that was lost or read, and root finishes it. Neither can alone, every
/// adult is told as it is asked for, and the code before works until the next one is written down.
#[test]
fn a_code_is_replaced_by_the_administrator_and_root_together() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-replaced");
    assert_eq!(administrator.begin(), Err(CannotFinish::HasCode));
    let secret = administrator.login();
    let replacing =
        || administrator.told_of(|alert| matches!(alert, AdultsAlert::AdminCodeReplacing { .. }));
    let core = administrator.core();
    let by = core.admitted(&secret).expect("in");
    let prompt = core.wait(core.access.begin_to_replace_code(&by));
    prompt.expect("asked");
    // Asked and not confirmed is nothing.
    assert_eq!(administrator.status().replacing_at, None);
    assert_eq!(replacing(), 0);

    replace(&administrator, &secret).expect("confirmed");
    assert_eq!(replacing(), 1);
    let status = administrator.status();
    assert_eq!(status.open, Some(OpenStep::RecoveryCode));
    assert!(status.replacing_at.is_some());
    // It is open already.
    assert_eq!(replace(&administrator, &secret), Err(ApiError::NotFound));
    // They were checked, so what they can do is what they could.
    let by = core.admitted(&secret).expect("in");
    assert_eq!(core.wait(core.access.is_checked(&by)), Ok(()));
    administrator.token(&code);

    let (_, next) = administrator.finish();
    assert_ne!(next, code);
    let status = administrator.status();
    assert_eq!(
        (status.open, status.replacing_at),
        (Some(OpenStep::Destination), None)
    );
    assert!(administrator.wrong(&code).was_checked);
    let entries = core.writer.entries();
    let of = |entry: &&AuditEntry| entry.action.as_str() == "administrator.replace_code";
    let outcomes: Vec<_> = entries
        .iter()
        .filter(of)
        .map(|entry| &entry.outcome)
        .collect();
    assert!(outcomes.contains(&&AuditOutcome::Done), "{outcomes:?}");
}

/// AC6: nobody but the administrator has a code replaced, and nobody whom root did not check.
#[test]
fn a_code_is_replaced_for_nobody_else() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-not-replaced");
    let core = administrator.core();
    let member = core.login(&core.register(noe(), 7));
    let begin = |secret: &SessionSecret| {
        let by = core.admitted(secret).expect("in");
        core.wait(core.access.begin_to_replace_code(&by)).map(drop)
    };
    assert_eq!(begin(&member), Err(ApiError::NotFound));
    let (soft, device) = administrator.come_back(&code, 2);
    assert_eq!(
        begin(&core.login_on(&device, &soft)),
        Err(ApiError::NotFound)
    );
}

/// What a test of where they are alerted already came to.
pub(super) fn test_again(
    administrator: &Made,
    secret: &SessionSecret,
) -> Result<DestinationNext, ApiError> {
    let core = administrator.core();
    let by = core.admitted(secret)?;
    core.wait(core.access.test_destination_again(&by))
}

/// D196: who came back says whether their alerts still reach them, by a test of that very place. Until then they are
/// alerted there, and have all that is theirs.
#[test]
fn whoever_came_back_confirms_where_they_are_alerted() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-alerts");
    let secret = administrator.login();
    administrator.set_up(&secret);
    assert_eq!(administrator.status().open, None);
    // To who did not come back there is no such step.
    assert_eq!(
        test_again(&administrator, &secret).err(),
        Some(ApiError::NotFound)
    );

    let (soft, device) = administrator.come_back(&code, 2);
    let administrator = Made {
        soft,
        device,
        ..administrator
    };
    let secret = administrator.login();
    // Not before root checked them.
    assert_eq!(
        test_again(&administrator, &secret).err(),
        Some(ApiError::NotFound)
    );
    let (secret, _) = administrator.finish();
    assert!(administrator.step(&secret) == Some(SetupStep::DestinationAgain));
    let status = administrator.status();
    assert_eq!(status.open, Some(OpenStep::DestinationAgain));
    assert!(status.destination_again_at.is_some());
    assert_eq!(administrator.topics(), ["a-topic"]);
    // It holds up nothing of theirs.
    let core = administrator.core();
    let by = core.admitted(&secret).expect("in");
    assert_eq!(core.wait(core.access.is_checked(&by)), Ok(()));
    core.wait(core.access.begin_to_replace_code(&by))
        .expect("asked");

    // The server is away: the step stays, and so do the alerts.
    administrator.phone().set_away(true);
    assert_eq!(
        test_again(&administrator, &secret).err(),
        Some(ApiError::PushNotSent)
    );
    assert_eq!(
        administrator.status().open,
        Some(OpenStep::DestinationAgain)
    );
    administrator.phone().set_away(false);

    assert!(test_again(&administrator, &secret).expect("sent") == DestinationNext::Typed);
    assert_eq!(
        administrator.status().open,
        Some(OpenStep::DestinationAgain)
    );
    let wrong = administrator.type_reference(&secret, "22222222");
    assert_eq!(wrong.err(), Some(ApiError::PushReferenceRefused));
    let state = administrator.type_reference(&secret, &administrator.reference());
    assert!(state.expect("kept").setup == Some(SetupStep::FirstMember));
    let status = administrator.status();
    assert_eq!((status.open, status.destination_again_at), (None, None));
    assert_eq!(administrator.topics(), ["a-topic"]);
    // The step-up that nobody confirmed holds the Core of this test.
    core.logout(&secret);
}

/// D196: another place does as well. It is a change like any other, so the new passkey confirms it first.
#[test]
fn whoever_came_back_is_alerted_elsewhere_with_a_step_up() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-alerts-elsewhere");
    let secret = administrator.login();
    administrator.set_up(&secret);
    let (soft, device) = administrator.come_back(&code, 2);
    let administrator = Made {
        soft,
        device,
        ..administrator
    };
    let (secret, _) = administrator.finish();
    let Ok(DestinationNext::Confirmed(prompt)) = administrator.test(&secret, "b-topic") else {
        panic!("it is confirmed first");
    };
    let core = administrator.core();
    core.step_up(&secret, &confirm(&prompt, &administrator.soft))
        .expect("confirmed");
    assert_eq!(
        administrator.status().open,
        Some(OpenStep::DestinationAgain)
    );
    let state = administrator.type_reference(&secret, &administrator.reference());
    assert!(state.expect("kept").setup == Some(SetupStep::FirstMember));
    assert_eq!(administrator.topics(), ["b-topic"]);
}

/// D196: a recovery before there was a destination leaves the step of the setup as it was, and one before the backup
/// secret does not hold it up.
#[test]
fn a_recovery_in_the_setup_leaves_its_order() {
    let _alone = alone();
    let (administrator, code) = Made::with_a_code("recovery-alerts-setup");
    let (soft, device) = administrator.come_back(&code, 2);
    let administrator = Made {
        soft,
        device,
        ..administrator
    };
    let (secret, code) = administrator.finish();
    assert!(administrator.step(&secret) == Some(SetupStep::Destination));
    administrator.confirm_destination(&secret);
    let (soft, device) = administrator.come_back(&code, 3);
    let administrator = Made {
        soft,
        device,
        ..administrator
    };
    let (secret, _) = administrator.finish();
    assert!(administrator.step(&secret) == Some(SetupStep::BackupSecret));
    let shown = administrator.backup_secret(&secret).expect("shown");
    let state = administrator.keep_backup_secret(&secret, &copied(&shown));
    assert!(state.expect("kept").setup == Some(SetupStep::DestinationAgain));
}
