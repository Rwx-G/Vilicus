//! Story 8.4, AC4, AC5, AC10 and AC11: what an instance needs once it has its administrator. Each test is a row of the
//! story's table of what is left when something is lost, or one that must not be.

use std::sync::{Mutex, MutexGuard, PoisonError};

use vilicus_crypto::{
    AdminCode, AdminCodeHash, BackupPublicKey, BackupSecret, derive_backup_private_key,
};

use super::first::First;
use super::*;
use crate::passkeys::access::finishing::{CannotFinish, open_step};
use vilicus_proto::admin::OpenStep;
use vilicus_proto::client::{RetypedGroups, ServerStep, SetupStep, ShownSecret};

/// So few written secrets are shown at once that these tests take turns.
pub(super) fn alone() -> MutexGuard<'static, ()> {
    static ALONE: Mutex<()> = Mutex::new(());
    crate::keys::tests::key_memory();
    ALONE.lock().unwrap_or_else(PoisonError::into_inner)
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
fn misread(shown: &ShownSecret) -> RetypedGroups {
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
}

impl Made {
    pub(super) fn new(label: &str) -> Self {
        let first = First::new(label);
        let (soft, device) = first.set_up(ella(), 1);
        Self {
            first,
            soft,
            device,
        }
    }

    pub(super) fn core(&self) -> &Core {
        &self.first.core
    }

    pub(super) fn login(&self) -> SessionSecret {
        self.core().login_on(&self.device, &self.soft)
    }

    pub(super) fn step(&self, secret: &SessionSecret) -> Option<SetupStep> {
        self.core().session(secret).expect("lasts").setup
    }

    /// The number that the browser of `secret` shows.
    pub(super) fn number(&self, secret: &SessionSecret) -> Option<String> {
        match self.step(secret) {
            Some(SetupStep::Server(ServerStep { number })) => number,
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

    /// Has the operator sign in, type the number and write the code down, which it gives.
    pub(super) fn finish(&self) -> (SessionSecret, String) {
        self.begin().expect("begun");
        let secret = self.login();
        let number = self.number(&secret).expect("a number");
        let shown = self.core().access.admin_code(&number).expect("a code");
        self.keep(&copied(&shown)).expect("kept");
        (secret, shown.secret)
    }

    pub(super) fn confirm_destination(&self) {
        let confirmed = self.core().access.destination_confirmed(ella());
        self.core().wait(confirmed).expect("confirmed");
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

/// AC10 and AC11: the code comes first, and only to root who has the number that a browser shows which signed in after
/// the Gateway was started again.
#[test]
fn the_code_comes_once_the_operator_signed_in_again() {
    let _alone = alone();
    let made = Made::new("finish-code");
    let access = &made.core().access;
    let before = made.login();
    assert_eq!(made.number(&before), None);
    assert_eq!(
        access.admin_code("000000").err(),
        Some(CannotFinish::NotBegun)
    );

    made.begin().expect("begun");
    let ended = made.core().session(&before).map(drop);
    assert_eq!(ended, Err(ApiError::SessionEnded));
    let secret = made.login();
    let number = made.number(&secret).expect("a number");
    assert_eq!(number.len(), 6);
    assert!(number.bytes().all(|digit| digit.is_ascii_digit()));
    assert_eq!(made.number(&secret), Some(number.clone()));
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

/// The number is that of one session, which lasts.
#[test]
fn a_number_is_good_while_its_session_lasts() {
    let _alone = alone();
    let made = Made::new("finish-number");
    made.begin().expect("begun");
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
}

/// The operator interrupts the command and runs it again, at each of its points: what was shown before is good for
/// nothing, and nothing was stored.
#[test]
fn a_command_that_is_run_again_begins_from_the_start() {
    let _alone = alone();
    let made = Made::new("finish-again");
    made.begin().expect("begun");
    let secret = made.login();
    let number = made.number(&secret).expect("a number");
    made.begin().expect("begun again");
    let access = &made.core().access;
    assert_eq!(
        access.admin_code(&number).err(),
        Some(CannotFinish::OtherNumber)
    );

    let secret = made.login();
    let number = made.number(&secret).expect("a number");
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
    let secret = made.login();
    let number = made.number(&secret).expect("a number");
    let shown = made.core().access.admin_code(&number).expect("a code");
    let on: Arc<dyn Clocks> = Arc::<SetClocks>::clone(&made.core().clocks);
    let core = &mut made.first.core;
    core.access = Access::new(
        Arc::clone(&core.core_db),
        core.trail.clone(),
        Arc::clone(&core.alerts),
        on,
        BlockingPool::for_tests(),
    );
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
/// operator cannot sign in, no browser of theirs has a number, and the command shows no sign-in since.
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
    let confirmed = made.core().access.destination_confirmed(ella());
    assert_eq!(made.core().wait(confirmed).err(), not_there);
    let (secret, _) = made.finish();
    assert_eq!(made.backup_secret(&secret).err(), not_there);
    let of_another = made.core().access.destination_confirmed(noe());
    assert_eq!(made.core().wait(of_another).err(), not_there);
    made.confirm_destination();
    assert!(made.step(&secret) == Some(SetupStep::BackupSecret));

    let lost = made.backup_secret(&secret).expect("shown");
    // The browser is closed, and signs in again.
    let secret = made.login();
    let over = Some(ApiError::SecretOver);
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

/// Somebody who is no administrator is told of no setup.
#[test]
fn a_member_who_is_no_administrator_has_no_step() {
    let _alone = alone();
    let made = Made::new("finish-member");
    made.finish();
    made.confirm_destination();
    let core = made.core();
    let soft = core.register(noe(), 7);
    let secret = core.login(&soft);
    assert_eq!(core.session(&secret), Ok(state_of(noe())));
    let shown = made.backup_secret(&secret);
    assert_eq!(shown.err(), Some(ApiError::NotFound));
}

/// AC6: each step has its entry, stored with what it changes.
#[test]
fn each_step_is_in_the_audit_log() {
    let _alone = alone();
    let made = Made::new("finish-entries");
    let (secret, _) = made.finish();
    made.confirm_destination();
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
    made.finish();
    made.core().writer.set(Mode::Leaves);
    made.core().writer.hang_up();
    let refused = made.core().access.destination_confirmed(ella());
    let refused = made.core().wait(refused);
    assert_eq!(refused, Err(ApiError::NotRecorded));
    assert_eq!(made.row().destination_at, None);
}
