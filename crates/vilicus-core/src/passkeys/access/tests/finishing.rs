//! Story 8.4, AC4, AC5, AC10 and AC11: what an instance needs once it has its administrator. Each test is a row of the
//! story's table of what is left when something is lost, or one that must not be.

use std::sync::MutexGuard;

use vilicus_crypto::{
    AdminCode, AdminCodeHash, BackupPublicKey, BackupSecret, derive_backup_private_key,
};

use super::first::First;
use super::*;
use crate::passkeys::access::finishing::{CannotFinish, open_step};
use crate::push::receipt::NotConfirmed;
use crate::push::{Pace, Stage};
use crate::sockets::Stop;
use crate::testing::PushServer;
use vilicus_proto::admin::OpenStep;
use vilicus_proto::client::sample::push_destination;
use vilicus_proto::client::{
    DestinationNext, PushDestination, RetypedGroups, ServerStep, SetupStep, ShownSecret,
    TypedReference,
};
use vilicus_storage::PrivateDestinationRow;

/// So few written secrets are shown at once that these tests take turns, as do those that derive.
pub(super) fn alone() -> MutexGuard<'static, ()> {
    crate::keys::tests::key_memory();
    crate::keys::tests::derives_alone()
}

/// The groups that `shown` asks for.
pub(super) fn copied(shown: &ShownSecret) -> RetypedGroups {
    let all: Vec<&str> = shown.secret.split('-').collect();
    let asked = shown.groups.iter().map(|group| usize::from(*group) - 1);
    RetypedGroups {
        groups: asked.map(|group| all[group].to_owned()).collect(),
    }
}

/// Another text of the same groups.
pub(super) fn misread(shown: &ShownSecret) -> RetypedGroups {
    let mut typed = copied(shown);
    let last = typed.groups.last_mut().expect("a group");
    let other = if last.ends_with('2') { "3" } else { "2" };
    last.replace_range(last.len() - 1.., other);
    typed
}

/// An instance whose administrator is made, with what they sign in with.
pub(super) struct Made {
    pub(super) first: First,
    pub(super) soft: SoftPasskey,
    pub(super) device: SoftDevice,
    pub(super) phone: PushServer,
}

impl Made {
    pub(super) fn new(label: &str) -> Self {
        let first = First::new(label);
        let (soft, device) = first.set_up(ella(), 1);
        let made = Self {
            first,
            soft,
            device,
            phone: PushServer::default(),
        };
        made.pushes();
        made
    }

    /// Has the service of its Core send to the phone.
    pub(super) fn pushes(&self) {
        let core = self.core();
        let stage = Stage::new(
            self.phone.clone(),
            Arc::clone(&core.core_db),
            Arc::clone(&core.alerts),
            core.trail.clone(),
            Pace::CORE,
            Stop::default(),
        );
        core.access.destinations().are_of(&Arc::new(stage));
    }

    pub(super) fn test(
        &self,
        secret: &SessionSecret,
        topic: &str,
    ) -> Result<DestinationNext, ApiError> {
        let by = self.core().admitted(secret)?;
        let given = PushDestination {
            topic: topic.to_owned(),
            ..push_destination()
        };
        self.core()
            .wait(self.core().access.test_destination(&by, given))
    }

    /// The reference of the last notification.
    pub(super) fn reference(&self) -> String {
        let pushed = self.phone.pushed();
        let text = &pushed.last().expect("a notification").text;
        let (_, end) = text.split_once('(').expect("a reference");
        end.trim_end_matches(')').to_owned()
    }

    pub(super) fn type_reference(
        &self,
        secret: &SessionSecret,
        typed: &str,
    ) -> Result<SessionState, ApiError> {
        let by = self.core().admitted(secret)?;
        let typed = TypedReference {
            reference: typed.to_owned(),
        };
        self.core()
            .wait(self.core().access.keep_destination(&by, &typed))
    }

    /// The topics of the destinations that are stored.
    pub(super) fn topics(&self) -> Vec<String> {
        let core_db = self.core().core_db.get().expect("open");
        let rows = core_db.passkeys(|tables| tables.push_destinations());
        let rows = self.core().wait(rows).expect("read");
        rows.into_iter().map(|row| row.topic).collect()
    }

    /// What the phone of the administrator is.
    pub(super) fn phone(&self) -> &PushServer {
        &self.phone
    }

    pub(super) fn core(&self) -> &Core {
        &self.first.core
    }

    /// The Core is started again: what it had in memory alone is gone.
    fn restart(&mut self) {
        let on: Arc<dyn Clocks> = Arc::<SetClocks>::clone(&self.core().clocks);
        let core = &mut self.first.core;
        core.access = Access::new(
            Arc::clone(&core.core_db),
            core.trail.clone(),
            Arc::clone(&core.alerts),
            on,
            BlockingPool::for_tests(),
        );
    }

    pub(super) fn login(&self) -> SessionSecret {
        self.core().login_on(&self.device, &self.soft)
    }

    pub(super) fn step(&self, secret: &SessionSecret) -> Option<SetupStep> {
        self.core().session(secret).expect("lasts").setup
    }

    /// What the operator does in a window of its own with the passkey of the administrator.
    pub(super) fn check(&self) -> Result<String, ApiError> {
        super::checking::check(self.core(), &self.soft)
    }

    /// The number that the browser of `secret` shows.
    pub(super) fn number(&self, secret: &SessionSecret) -> Option<String> {
        match self.step(secret) {
            Some(SetupStep::Server(ServerStep { number, .. })) => number,
            other => panic!("{:?}", other.is_some()),
        }
    }

    pub(super) fn begin(&self) -> Result<(), CannotFinish> {
        self.core().wait(self.core().access.begin_to_finish())
    }

    pub(super) fn keep(&self, typed: &RetypedGroups) -> Result<(), CannotFinish> {
        let owed = self.entry();
        let access = &self.core().access;
        self.core().wait(access.keep_admin_code(typed, owed))
    }

    pub(super) fn entry(&self) -> OwedEntry {
        let action = ActionName::from_static("test.act");
        let member = ella();
        let made = self.core().access.entry_of_step(member, action, &member);
        self.core().wait(made).expect("made")
    }

    pub(super) fn row(&self) -> AdministratorRow {
        let core_db = self.core().core_db.get().expect("open");
        let row = core_db.passkeys(|tables| tables.administrator());
        self.core().wait(row).expect("read").expect("there is one")
    }

    /// Has the operator check their passkey, type the number, write the code down, which it gives, and sign in.
    pub(super) fn finish(&self) -> (SessionSecret, String) {
        self.begin().expect("begun");
        let number = self.check().expect("a number");
        let secret = self.login();
        let shown = self.core().access.admin_code(&number).expect("a code");
        self.keep(&copied(&shown)).expect("kept");
        assert_eq!(self.signs_in_at_the_end(), Ok(true));
        (secret, shown.secret)
    }

    /// Makes a code as [`Self::finish`] does, for an operator who does not sign in then.
    pub(super) fn awaits_the_sign_in(&self) -> String {
        self.begin().expect("begun");
        let number = self.check().expect("a number");
        let shown = self.core().access.admin_code(&number).expect("a code");
        self.keep(&copied(&shown)).expect("kept");
        assert_eq!(self.status().open, Some(OpenStep::SignIn));
        shown.secret
    }

    /// Root was told that the operator signed in.
    pub(super) fn signs_in_at_the_end(&self) -> Result<bool, CannotFinish> {
        let owed = self.entry();
        self.core()
            .wait(self.core().access.end_sign_in(false, owed))
    }

    pub(super) fn confirm_destination(&self, secret: &SessionSecret) {
        let sent = self.test(secret, "a-topic").expect("sent");
        assert!(sent == DestinationNext::Typed);
        self.type_reference(secret, &self.reference())
            .expect("confirmed");
    }

    /// Does what is left of the setup once there is a code.
    pub(super) fn set_up(&self, secret: &SessionSecret) {
        self.confirm_destination(secret);
        let shown = self.backup_secret(secret).expect("shown");
        self.keep_backup_secret(secret, &copied(&shown))
            .expect("kept");
    }

    pub(super) fn backup_secret(&self, secret: &SessionSecret) -> Result<ShownSecret, ApiError> {
        let by = self.core().admitted(secret)?;
        self.core()
            .wait(self.core().access.begin_backup_secret(&by))
    }

    pub(super) fn keep_backup_secret(
        &self,
        secret: &SessionSecret,
        typed: &RetypedGroups,
    ) -> Result<SessionState, ApiError> {
        let by = self.core().admitted(secret)?;
        self.core()
            .wait(self.core().access.keep_backup_secret(&by, typed))
    }

    /// Whether `code` is the one whose hash is stored.
    pub(super) fn is_code(&self, code: &str) -> bool {
        let (hash, _) = self.row().recovery_code.expect("a code");
        let hash = AdminCodeHash::from_bytes(&hash).expect("a hash");
        let cost = hash.cost();
        let admitted = async { cost.admit_derivation(tokio::time::sleep).await };
        let permit = self.core().wait(admitted).expect("admitted");
        let code = AdminCode::read(code).expect("a code");
        hash.is_of(permit, &code).expect("compared")
    }
}

/// AC10 and AC11: the code comes first, and only to root who has the number that the passkey of the administrator gave
/// after the Gateway was started again.
#[test]
fn the_code_comes_once_the_passkey_was_checked() {
    let _alone = alone();
    let made = Made::new("finish-code");
    let access = &made.core().access;
    let before = made.login();
    assert_eq!(made.number(&before), None);
    assert_eq!(made.core().wait(access.is_unconfirmed()), Some(true));
    assert_eq!(
        access.admin_code("000000").err(),
        Some(CannotFinish::NotBegun)
    );

    made.begin().expect("begun");
    let ended = made.core().session(&before).map(drop);
    assert_eq!(ended, Err(ApiError::SessionEnded));
    let number = made.check().expect("a number");
    assert_eq!(number.len(), 6);
    assert!(number.bytes().all(|digit| digit.is_ascii_digit()));
    assert_eq!(made.check(), Ok(number.clone()));
    // No session shows one, whatever an old page made of it.
    let signed_in = || made.core().wait(access.is_signed_in());
    assert_eq!(signed_in(), Ok(false));
    let secret = made.login();
    assert_eq!(signed_in(), Ok(true));
    assert_eq!(made.number(&secret), None);
    let other = if number == "000000" {
        "000001"
    } else {
        "000000"
    };
    for wrong in ["", other, &number[1..]] {
        let refused = access.admin_code(wrong).err();
        assert_eq!(refused, Some(CannotFinish::OtherNumber), "{wrong}");
    }

    let shown = access.admin_code(&number).expect("a code");
    for typed in [misread(&shown), RetypedGroups { groups: Vec::new() }] {
        assert_eq!(made.keep(&typed), Err(CannotFinish::NotCopied));
        assert_eq!(made.row().recovery_code, None);
    }
    made.keep(&copied(&shown)).expect("kept");
    assert!(made.is_code(&shown.secret));
    assert_eq!(made.core().wait(access.is_unconfirmed()), None);
    // The setup waits until root was told that the operator signed in, with the browser that is stored.
    assert!(made.step(&secret) == Some(SetupStep::SignedIn));
    let by = made.core().admitted(&secret).expect("admitted");
    let is_checked = made.core().wait(access.is_checked(&by));
    assert_eq!(is_checked, Err(ApiError::NotFound));
    let begun = made.core().wait(access.begin_to_replace_code(&by));
    assert_eq!(begun.map(drop), Err(ApiError::NotFound));
    assert!(made.test(&secret, "a-topic").is_err());
    assert_eq!(made.signs_in_at_the_end(), Ok(true));
    assert_eq!(made.signs_in_at_the_end(), Ok(false));
    assert!(made.step(&secret) == Some(SetupStep::Destination));
    // There is one code, and the numbers are over.
    assert_eq!(made.keep(&copied(&shown)), Err(CannotFinish::NotBegun));
    assert_eq!(
        access.admin_code(&number).err(),
        Some(CannotFinish::NotBegun)
    );
    assert_eq!(made.begin(), Err(CannotFinish::HasCode));
    assert!(made.core().session(&secret).is_ok());
}

/// Where the check was passed over, the number is that of one session, which lasts.
#[test]
fn a_number_is_good_while_its_session_lasts() {
    let _alone = alone();
    let made = Made::new("finish-number");
    made.begin().expect("begun");
    made.core().access.pass_over_check().expect("passed over");
    let first = made.login();
    let number = made.number(&first).expect("a number");
    // The same browser signs in again, which ends its session.
    let second = made.login();
    let access = &made.core().access;
    let refused = access.admin_code(&number).err();
    assert_eq!(refused, Some(CannotFinish::OtherNumber));
    let number = made.number(&second).expect("a number");
    made.core().logout(&second);
    let refused = access.admin_code(&number).err();
    assert_eq!(refused, Some(CannotFinish::OtherNumber));
    // One whose time is over ends by itself, with nobody to look at it.
    let number = made.number(&made.login()).expect("a number");
    made.core().clocks.pass(SESSION_IDLE);
    let refused = access.admin_code(&number).err();
    assert_eq!(refused, Some(CannotFinish::OtherNumber));
}

/// D196: only a session of the administrator is their sign-in, not that of a member.
#[test]
fn the_sign_in_of_a_member_is_not_the_administrators() {
    let _alone = alone();
    let made = Made::new("finish-member");
    let core = made.core();
    let member = core.register(noe(), 7);
    made.begin().expect("begun");
    core.login(&member);
    let signed_in = || core.wait(core.access.is_signed_in());
    assert_eq!(signed_in(), Ok(false));
    made.login();
    assert_eq!(signed_in(), Ok(true));
}

/// D196: the sign-in that root's command did not wait for is still awaited after a restart of the Core, and root need not
/// begin again for it.
#[test]
fn a_sign_in_that_never_came_is_awaited_after_a_restart() {
    let _alone = alone();
    let mut made = Made::new("finish-awaited");
    let at = made.core().clocks.read().wall;
    made.awaits_the_sign_in();
    made.restart();
    let status = made.status();
    assert_eq!(status.open, Some(OpenStep::SignIn));
    assert_eq!(status.sign_in_due_at, Some(at));
    assert_eq!(made.begin(), Err(CannotFinish::HasCode));
    let signed_in = || made.core().wait(made.core().access.is_signed_in());
    assert_eq!(signed_in(), Ok(false));
    assert!(!made.status().is_signed_in);
    made.login();
    assert_eq!(signed_in(), Ok(true));
    assert!(made.status().is_signed_in);
    assert_eq!(made.signs_in_at_the_end(), Ok(true));
    let status = made.status();
    assert_eq!(status.open, Some(OpenStep::Destination));
    assert_eq!(status.sign_in_passed_over_at, None);
}

/// D196: root went on without the sign-in, which is said until the next code.
#[test]
fn a_sign_in_that_was_passed_over_is_told_until_the_next_code() {
    let _alone = alone();
    let made = Made::new("finish-without");
    made.awaits_the_sign_in();
    let access = &made.core().access;
    let at = made.core().clocks.read().wall;
    let without = made.core().wait(access.end_sign_in(true, made.entry()));
    assert_eq!(without, Ok(true));
    let status = made.status();
    assert_eq!(status.open, Some(OpenStep::Destination));
    assert_eq!(status.sign_in_passed_over_at, Some(at));
    super::checking::replace_code(&made);
    made.finish();
    assert_eq!(made.status().sign_in_passed_over_at, None);
}

/// The operator interrupts the command and runs it again, at each of its points: what was shown before is good for
/// nothing, and nothing was stored.
#[test]
fn a_command_that_is_run_again_begins_from_the_start() {
    let _alone = alone();
    let made = Made::new("finish-again");
    made.begin().expect("begun");
    let number = made.check().expect("a number");
    let access = &made.core().access;
    // A passkey that was asked for before is not taken after it.
    let core = made.core();
    let prompt = core.wait(access.begin_registration(noe())).expect("begun");
    made.begin().expect("begun again");
    let late = core.finish(&prompt, &first::soft_for(&prompt, 3));
    assert_eq!(late, Err(ApiError::RegistrationExpired));
    assert_eq!(
        access.admin_code(&number).err(),
        Some(CannotFinish::OtherNumber)
    );

    let number = made.check().expect("a number");
    let shown = access.admin_code(&number).expect("a code");
    made.begin().expect("begun again");
    assert_eq!(made.keep(&copied(&shown)), Err(CannotFinish::NotBegun));
    assert_eq!(open_step(&made.row()), Some(OpenStep::RecoveryCode));

    let (_, code) = made.finish();
    assert!(made.is_code(&code));
}

/// The Core is started again before the groups are typed: the try is over, and the next one gives a code.
#[test]
fn a_restart_of_the_core_ends_the_try() {
    let _alone = alone();
    let mut made = Made::new("finish-restart");
    made.begin().expect("begun");
    let number = made.check().expect("a number");
    let shown = made.core().access.admin_code(&number).expect("a code");
    made.restart();
    assert_eq!(made.keep(&copied(&shown)), Err(CannotFinish::NotBegun));
    assert_eq!(made.row().recovery_code, None);
    // AC2: the setup does not begin again, and what is open still is.
    let again = made.core().bootstrap("finish-restart-again");
    made.core().wait(again.look()).expect("read");
    assert!(again.is_complete());
    let secret = made.login();
    assert_eq!(made.number(&secret), None);
    let (_, code) = made.finish();
    assert!(made.is_code(&code));
}

/// AC11: a Gateway that was taken over stored a passkey of its own in the place of the operator's. After its restart the
/// operator cannot sign in, their passkey gives no number, and the command shows no sign-in since.
#[test]
fn another_passkey_in_the_place_of_the_operators_is_noticed() {
    let _alone = alone();
    let made = Made::new("finish-other-passkey");
    // Whoever has it was signed in before the restart.
    let theirs = made.login();
    let signed_in_at = made.core().clocks.read().wall;
    made.core().clocks.pass(Duration::from_secs(60));
    made.begin().expect("begun");
    assert!(made.core().session(&theirs).is_err());

    let mut own = SoftPasskey::new(INSTANCE, 2);
    own.user_handle = [9; USER_HANDLE_LEN];
    let core = made.core();
    // Neither on the device that was stored, nor on their own.
    for (device, expected) in [
        (made.device.clone(), ApiError::LoginRefused),
        (SoftDevice::new(), ApiError::DeviceNotPaired),
    ] {
        let login = login_for(&core.begin_login(), &own, core.proof_of(&device));
        let refused = core.wait(core.access.login(&login)).map(drop);
        assert_eq!(refused, Err(expected));
    }
    let checked = super::checking::check(core, &own);
    assert_eq!(checked, Err(ApiError::LoginRefused));
    let status = core.wait(core.access.administrator()).expect("read");
    let status = status.expect("there is one");
    assert_eq!(status.open, Some(OpenStep::RecoveryCode));
    assert_eq!(status.passkeys.len(), 1);
    assert_eq!(status.passkeys[0].signed_in_at, Some(signed_in_at));
    assert!(status.now > signed_in_at);
}

/// Before there is an administrator there is nothing to finish.
#[test]
fn there_is_nothing_to_finish_before_the_administrator() {
    let first = First::new("finish-too-early");
    let begun = first.core.wait(first.core.access.begin_to_finish());
    assert_eq!(begun, Err(CannotFinish::NoAdministrator));
    let status = first.core.wait(first.core.access.administrator());
    assert_eq!(status, Ok(None));
}

/// AC4 and AC10: the backup secret comes after the destination, for the session that asked, and only its public key is
/// stored, once it was written down. Until then another one takes its place.
#[test]
fn the_backup_secret_is_shown_once_and_its_public_key_is_stored() {
    let _alone = alone();
    let made = Made::new("finish-backup");
    let secret = made.login();
    let not_there = Some(ApiError::NotFound);
    assert_eq!(made.backup_secret(&secret).err(), not_there);
    let (secret, _) = made.finish();
    assert_eq!(made.backup_secret(&secret).err(), not_there);
    made.confirm_destination(&secret);
    assert!(made.step(&secret) == Some(SetupStep::BackupSecret));

    let lost = made.backup_secret(&secret).expect("shown");
    let over = Some(ApiError::SecretOver);
    let device = made.core().pair(ella()).expect("paired");
    let elsewhere = made.core().login_on(&device, &made.soft);
    let kept = made.keep_backup_secret(&elsewhere, &copied(&lost));
    assert_eq!(kept.err(), over);
    // The browser is closed, and signs in again.
    let secret = made.login();
    assert_eq!(made.keep_backup_secret(&secret, &copied(&lost)).err(), over);
    let replaced = made.backup_secret(&secret).expect("shown");
    let shown = made.backup_secret(&secret).expect("shown");
    assert_ne!(replaced.secret, shown.secret);
    let wrong = made.keep_backup_secret(&secret, &misread(&shown));
    assert_eq!(wrong.err(), Some(ApiError::SecretNotCopied));
    assert_eq!(made.row().backup_key, None);
    let state = made.keep_backup_secret(&secret, &copied(&shown));
    assert!(state.expect("kept").setup == Some(SetupStep::FirstMember));

    let (key, _) = made.row().backup_key.expect("a key");
    let key = BackupPublicKey::from_bytes(&key).expect("a key");
    let cost = key.derivation_cost();
    let admitted = async { cost.admit_derivation(tokio::time::sleep).await };
    let permit = made.core().wait(admitted).expect("admitted");
    let written = BackupSecret::read(&shown.secret).expect("the secret");
    let opens = derive_backup_private_key(permit, &cost, &written).expect("derived");
    assert!(opens.matches(&key));
    assert_eq!(open_step(&made.row()), None);
    assert_eq!(made.backup_secret(&secret).err(), not_there);
}

/// Two that do one step at once both found it open: the second changes nothing.
#[test]
fn a_step_that_is_not_open_any_more_is_not_done() {
    let _alone = alone();
    let made = Made::new("finish-not-open");
    let at = made.row().made_at;
    let does = |step| {
        let change = move |tables: &CoreTables<'_>| tables.set_backup_key(&[7], at).map(|()| true);
        let access = &made.core().access;
        made.core()
            .wait(access.does_step(step, made.entry(), change))
    };
    assert_eq!(does(OpenStep::BackupSecret), Ok(false));
    assert_eq!(made.row().backup_key, None);
    assert_eq!(does(OpenStep::RecoveryCode), Ok(true));
}

/// Somebody who is no administrator is told of no setup.
#[test]
fn a_member_who_is_no_administrator_has_no_step() {
    let _alone = alone();
    let made = Made::new("finish-member");
    let (own, _) = made.finish();
    made.confirm_destination(&own);
    let core = made.core();
    let soft = core.register(noe(), 7);
    let secret = core.login(&soft);
    assert_eq!(core.session(&secret), Ok(state_of(noe())));
    let sent = made.test(&secret, "b-topic");
    assert!(matches!(sent, Err(ApiError::NotFound)));
    let typed = made.type_reference(&secret, &made.reference());
    assert_eq!(typed.err(), Some(ApiError::NotFound));
    let shown = made.backup_secret(&secret);
    assert_eq!(shown.err(), Some(ApiError::NotFound));
}

/// AC6: each step has its entry, stored with what it changes.
#[test]
fn each_step_is_in_the_audit_log() {
    let _alone = alone();
    let made = Made::new("finish-entries");
    let (secret, _) = made.finish();
    made.confirm_destination(&secret);
    let shown = made.backup_secret(&secret).expect("shown");
    made.keep_backup_secret(&secret, &copied(&shown))
        .expect("kept");
    let entries = made.core().writer.entries();
    for action in [
        "administrator.create",
        "administrator.destination",
        "backup.secret",
    ] {
        let of_step: Vec<_> = entries
            .iter()
            .filter(|entry| entry.action.as_str() == action)
            .collect();
        assert_eq!(of_step.len(), 1, "{action}");
        assert_eq!(of_step[0].outcome, AuditOutcome::Done, "{action}");
    }

    // Without room for the entry nothing is stored.
    let made = Made::new("finish-no-room");
    let (secret, _) = made.finish();
    assert!(made.test(&secret, "a-topic").is_ok());
    made.core().writer.set(Mode::Leaves);
    made.core().writer.hang_up();
    let refused = made.type_reference(&secret, &made.reference());
    assert_eq!(refused.err(), Some(ApiError::NotRecorded));
    assert_eq!(made.row().destination_at, None);
    assert!(made.topics().is_empty());
}

/// The entry is stored with the step: `core.db` has it while the audit writer did not take it.
#[test]
fn each_step_is_stored_with_its_entry() {
    let _alone = alone();
    let made = Made::new("finish-with-entry");
    let (secret, _) = made.finish();
    made.test(&secret, "a-topic").expect("sent");
    let typed = TypedReference {
        reference: made.reference(),
    };
    let (core, access) = (made.core(), &made.core().access);
    let owed = |action: &str| {
        let core_db = core.core_db.get().expect("open");
        let (owed, _) = core.wait(core_db.owed_entries()).expect("read");
        let of = owed
            .iter()
            .filter(|owed| owed.entry().action.as_str() == action);
        of.count()
    };
    let deadline = std::time::Instant::now() + LONG;
    let until = |is_done: &dyn Fn() -> bool| {
        while !is_done() {
            assert!(std::time::Instant::now() < deadline, "it is not done");
            std::thread::sleep(MOMENT);
        }
    };
    // It answers that there is room, and takes no entry.
    core.writer.set(Mode::Holds);
    let (of_step, by) = (access.clone(), core.admitted(&secret).expect("lasts"));
    let step = core
        .runtime
        .spawn(async move { of_step.keep_destination(&by, &typed).await });
    until(&|| made.row().destination_at.is_some());
    assert_eq!(owed("administrator.destination"), 1);
    step.abort();

    core.writer.set(Mode::Records);
    let shown = made.backup_secret(&secret).expect("shown");
    core.writer.set(Mode::Holds);
    let (of_step, by) = (access.clone(), core.admitted(&secret).expect("lasts"));
    let step = core
        .runtime
        .spawn(async move { of_step.keep_backup_secret(&by, &copied(&shown)).await });
    until(&|| made.row().backup_key.is_some());
    assert_eq!(owed("backup.secret"), 1);
    step.abort();
    core.writer.set(Mode::Records);
}

/// AC3: the step is done once the reference of the notification came back, and not because one was sent.
#[test]
fn the_destination_is_kept_once_its_test_arrived() {
    let _alone = alone();
    let made = Made::new("finish-destination");
    let secret = made.login();
    // Before the admin recovery code there is no such step.
    assert!(matches!(
        made.test(&secret, "a-topic"),
        Err(ApiError::NotFound)
    ));
    let (secret, _) = made.finish();
    assert!(made.step(&secret) == Some(SetupStep::Destination));
    let over = made.type_reference(&secret, "22222222");
    assert_eq!(over.err(), Some(ApiError::PushTestOver));

    assert!(made.test(&secret, "a-topic").expect("sent") == DestinationNext::Typed);
    let first = made.reference();
    // The one that is typed is of the last test.
    assert!(made.test(&secret, "b-topic").expect("sent") == DestinationNext::Typed);
    let wrong = made.type_reference(&secret, &first);
    assert_eq!(wrong.err(), Some(ApiError::PushReferenceRefused));
    assert!(made.step(&secret) == Some(SetupStep::Destination));
    assert!(made.topics().is_empty());

    let state = made.type_reference(&secret, &made.reference());
    assert!(state.expect("kept").setup == Some(SetupStep::BackupSecret));
    assert_eq!(made.topics(), ["b-topic"]);
    let row = made.row();
    assert!(row.destination_at.is_some());
}

/// AC7: another destination takes the place of the first once the administrator confirmed that very one with their
/// passkey, and its test arrived.
#[test]
fn another_destination_takes_a_step_up_and_a_test() {
    let _alone = alone();
    let made = Made::new("finish-change");
    let (secret, _) = made.finish();
    made.confirm_destination(&secret);
    let sent = made.phone.pushed().len();
    let asked = || match made.test(&secret, "b-topic") {
        Ok(DestinationNext::Confirmed(prompt)) => prompt,
        other => panic!("{:?}", other.is_ok()),
    };
    let prompt = asked();
    // Nothing went there, and what is asked is this destination.
    assert_eq!(made.phone.pushed().len(), sent);
    let shown: vilicus_proto::step_up::StepUpRequest =
        vilicus_proto::wire::decode(&prompt.request.0).expect("a request");
    assert_eq!(shown.action.as_str(), "administrator.change_destination");
    let named: PushDestination =
        vilicus_proto::wire::decode(shown.parameters.as_slice()).expect("a destination");
    assert_eq!(named.topic, "b-topic");
    let over = made.type_reference(&secret, "22222222");
    assert_eq!(over.err(), Some(ApiError::PushTestOver));

    let core = made.core();
    core.step_up(&secret, &confirm(&prompt, &made.soft))
        .expect("confirmed");
    assert_eq!(made.phone.pushed().last().expect("one").topic, "b-topic");
    assert_eq!(made.topics(), ["a-topic"]);
    let state = made.type_reference(&secret, &made.reference());
    assert!(state.expect("kept").setup == Some(SetupStep::BackupSecret));
    assert_eq!(made.topics(), ["b-topic"]);
}

/// A destination without its entry, or the other way round, is not stored: the old one stays, and the same reference is
/// good again.
#[test]
fn a_destination_is_kept_with_its_entry_or_not_at_all() {
    let _alone = alone();
    let made = Made::new("finish-whole");
    let (secret, _) = made.finish();
    made.confirm_destination(&secret);
    let core = made.core();
    let admin = AlertRecipient::InstanceAdmin;
    let destinations = core.access.destinations();
    let Ok(DestinationNext::Confirmed(prompt)) = made.test(&secret, "b-topic") else {
        panic!("it is confirmed first");
    };
    core.step_up(&secret, &confirm(&prompt, &made.soft))
        .expect("confirmed");
    let reference = made.reference();
    let fails = Box::new(|_: &CoreTables<'_>| {
        let failed = std::io::Error::other("the entry is not stored");
        Err(vilicus_storage::Error::Io(failed))
    });
    let kept = core.wait(destinations.confirm_with(admin, false, &reference, fails));
    assert_eq!(kept, Err(NotConfirmed::NotStored));
    assert_eq!(made.topics(), ["a-topic"]);
    // Nor for a session that ended while the test was on its way.
    let by = core.admitted(&secret).expect("let in");
    core.logout(&secret);
    let typed = TypedReference {
        reference: reference.clone(),
    };
    let kept = core.wait(core.access.keep_destination(&by, &typed));
    assert_eq!(kept.err(), Some(ApiError::SessionEnded));
    assert_eq!(made.topics(), ["a-topic"]);
    let secret = made.login();
    made.type_reference(&secret, &reference).expect("kept");
    assert_eq!(made.topics(), ["b-topic"]);
}

/// What cannot be a destination is said at once, for the first one and before a confirmation is asked for.
#[test]
fn what_is_no_destination_is_refused() {
    let _alone = alone();
    let made = Made::new("finish-refused");
    let (secret, _) = made.finish();
    let refused = |given: PushDestination| {
        let by = made.core().admitted(&secret).expect("lasts");
        let sent = made.core().access.test_destination(&by, given);
        made.core().wait(sent).err()
    };
    let new = push_destination;
    for _ in 0..2 {
        for (given, why) in [
            (
                PushDestination {
                    host: "10.0.0.10".to_owned(),
                    ..new()
                },
                ApiError::PushHostRefused,
            ),
            (
                PushDestination { port: 0, ..new() },
                ApiError::PushHostRefused,
            ),
            (
                PushDestination {
                    topic: "a topic".to_owned(),
                    ..new()
                },
                ApiError::PushTopicRefused,
            ),
            (
                PushDestination {
                    token: Some("a b".to_owned()),
                    ..new()
                },
                ApiError::PushTokenRefused,
            ),
            (
                PushDestination {
                    token: None,
                    ..new()
                },
                ApiError::PushTopicGuessable,
            ),
        ] {
            assert_eq!(refused(given), Some(why));
        }
        if made.topics().is_empty() {
            made.confirm_destination(&secret);
        }
    }
    // On a server of the household nobody else guesses, so the same topic does without a token there.
    let given = PushDestination {
        token: None,
        ..push_destination()
    };
    let private = PrivateDestinationRow {
        host: given.host.clone(),
        port: given.port,
        range: "10.0.0.0/24".to_owned(),
        named_at: made.row().made_at,
    };
    let core_db = made.core().core_db.get().expect("open");
    let named = core_db.passkeys(move |tables| tables.set_private_destination(&private));
    made.core().wait(named).expect("named");
    assert_eq!(refused(given), None);
}
