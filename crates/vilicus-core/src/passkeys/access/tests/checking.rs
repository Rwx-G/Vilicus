//! D196: the passkey of the administrator is checked in a window that the old Gateway never served, and what it means that
//! it was not.

use vilicus_proto::admin::OpenStep;
use vilicus_proto::client::PasskeyCheck;

use super::finishing::{Made, alone, copied};
use super::*;
use crate::alert::InstanceAdminAlert;
use crate::passkeys::access::checking::CHECK_LIFETIME;
use crate::passkeys::access::finishing::CannotFinish;

/// What a window with `soft` and nothing else sends.
fn check_for(begun: &LoginChallenge, soft: &SoftPasskey) -> PasskeyCheck {
    PasskeyCheck {
        token: begun.token.clone(),
        assertion: of(soft.assert(&challenge_in(&begun.challenge))),
    }
}

fn begin(core: &Core) -> LoginChallenge {
    core.wait(core.access.begin_check()).expect("a challenge")
}

fn give(core: &Core, check: &PasskeyCheck) -> Result<String, ApiError> {
    let checked = core.wait(core.access.check_passkey(check));
    checked.map(|checked| checked.number)
}

/// Checks `soft`, and gives its number.
pub(super) fn check(core: &Core, soft: &SoftPasskey) -> Result<String, ApiError> {
    give(core, &check_for(&begin(core), soft))
}

/// How many alerts wait that say that the check was passed over, for the adults and for the instance admin.
fn told(made: &Made) -> (usize, usize) {
    let core_db = made.core().core_db.get().expect("open");
    let alerts = made.core().wait(core_db.alerts()).expect("read");
    let count = |is_it: &dyn Fn(&Alert) -> bool| {
        let found = alerts.iter().filter(|one| is_it(&one.alert));
        found
            .inspect(|one| assert!(one.alert.is_security()))
            .count()
    };
    let to_adults = |alert: &Alert| {
        matches!(
            alert,
            Alert::EveryAdult(AdultsAlert::AdministratorUnchecked { .. })
        )
    };
    let to_admin = |alert: &Alert| {
        matches!(
            alert,
            Alert::InstanceAdmin(InstanceAdminAlert::AdministratorUnchecked { .. })
        )
    };
    (count(&to_adults), count(&to_admin))
}

/// The number is that of a passkey, and no session, no device and no cookie comes of it.
#[test]
fn a_checked_passkey_gives_a_number_and_no_session() {
    let _alone = alone();
    let made = Made::new("check-number");
    let core = made.core();
    made.begin().expect("begun");
    let number = made.check().expect("a number");
    assert!(core.access.state().sessions.is_empty());
    assert!(core.access.admin_code(&number).is_ok());
    let entries = core.writer.entries();
    let of = |entry: &&AuditEntry| entry.action.as_str() == "administrator.check_passkey";
    let checked: Vec<_> = entries.iter().filter(of).collect();
    assert_eq!(checked.len(), 1);
    assert_eq!(checked[0].outcome, AuditOutcome::Done);
    assert_eq!(checked[0].member, Some(ella()));
}

/// A login is not taken for a check, nor a check for a login, by the same passkey and with the token of either.
#[test]
fn a_check_and_a_login_are_not_each_other() {
    let _alone = alone();
    let made = Made::new("check-purpose");
    let core = made.core();
    made.begin().expect("begun");
    let login = core.begin_login();
    let checked = give(core, &check_for(&login, &made.soft));
    assert_eq!(checked, Err(ApiError::LoginRefused));
    let login = login_for(&begin(core), &made.soft, core.proof_of(&made.device));
    let opened = core.wait(core.access.login(&login)).map(drop);
    assert_eq!(opened, Err(ApiError::LoginRefused));
    assert!(core.access.state().sessions.is_empty());
    // Each does what it is for.
    made.check().expect("a number");
    made.login();
}

/// Whoever has not the passkey of the administrator reads the same whether the command runs or not, and only who has it
/// learns that it does not.
#[test]
fn a_stranger_does_not_learn_whether_the_command_runs() {
    let _alone = alone();
    let (administrator, _) = Made::with_a_code("check-stranger");
    let core = administrator.core();
    let member = core.register(noe(), 7);
    let stranger = SoftPasskey::new(INSTANCE, 9);
    let mut forged = SoftPasskey::new(INSTANCE, 9);
    forged
        .credential_id
        .clone_from(&administrator.soft.credential_id);
    forged.user_handle = administrator.soft.user_handle;
    let all_refused = || {
        for soft in [&member, &stranger, &forged] {
            assert_eq!(check(core, soft), Err(ApiError::LoginRefused));
        }
    };
    all_refused();
    // Nobody waits for it, so root is told of nothing.
    assert_eq!(administrator.status().check_refused_at, None);
    assert_eq!(administrator.check(), Err(ApiError::CheckNotAwaited));

    replace_code(&administrator);
    administrator.begin().expect("begun");
    all_refused();
    assert!(administrator.status().check_refused_at.is_some());
    administrator.check().expect("a number");
}

/// The first look at a passkey that nobody registered is at the memory alone, whether the command runs or not: neither the
/// writer nor the time it takes says which.
#[test]
fn a_stranger_is_refused_without_the_writer_whether_the_command_runs_or_not() {
    let _alone = alone();
    let made = Made::new("check-writer");
    let core = made.core();
    let stranger = SoftPasskey::new(INSTANCE, 9);
    for runs in [false, true] {
        if runs {
            made.begin().expect("begun");
        }
        let given = check_for(&begin(core), &stranger);
        let release = core.hold_the_writer();
        let _runtime = core.runtime.enter();
        let access = core.access.clone();
        let mut checked = Box::pin(async move { access.check_passkey(&given).await.map(drop) });
        let answer = checked
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        assert_eq!(answer, Poll::Ready(Err(ApiError::LoginRefused)), "{runs}");
        release.send(()).expect("held");
    }
}

/// A challenge is good once and for its time, and only since root began: what was signed before went through the Gateway
/// there was.
#[test]
fn a_check_is_good_once_and_since_root_began() {
    let _alone = alone();
    let made = Made::new("check-once");
    let core = made.core();
    let before = check_for(&begin(core), &made.soft);
    core.clocks.pass(MOMENT);
    made.begin().expect("begun");
    assert_eq!(give(core, &before), Err(ApiError::CheckNotAwaited));

    let given = check_for(&begin(core), &made.soft);
    let number = give(core, &given).expect("a number");
    assert_eq!(give(core, &given), Err(ApiError::LoginExpired));
    let late = check_for(&begin(core), &made.soft);
    core.clocks.pass(CEREMONY_LIFETIME);
    assert_eq!(give(core, &late), Err(ApiError::LoginExpired));
    // None of these is a passkey that is not theirs.
    let status = core.wait(core.access.administrator()).expect("read");
    assert_eq!(status.expect("there is one").check_refused_at, None);
    assert_eq!(made.check(), Ok(number));
}

/// Root waits for so long, and then for neither a number nor the way around it.
#[test]
fn root_waits_for_a_number_for_a_time() {
    let _alone = alone();
    let made = Made::new("check-time");
    let core = made.core();
    made.begin().expect("begun");
    let number = made.check().expect("a number");
    core.clocks.pass(CHECK_LIFETIME - MOMENT);
    assert_eq!(made.check(), Ok(number.clone()));
    core.clocks.pass(MOMENT);
    assert_eq!(made.check(), Err(ApiError::CheckNotAwaited));
    let over = Some(CannotFinish::NotBegun);
    assert_eq!(core.access.admin_code(&number).err(), over);
    assert_eq!(core.access.pass_over_check().err(), over);
    made.begin().expect("begun again");
    assert_ne!(core.access.admin_code(&number).err(), None);
    made.check().expect("a number");
}

/// The way around the check: a session shows a number only then, everybody is told, and it is said until a code is made
/// with the check.
#[test]
fn a_check_that_was_passed_over_is_told_until_the_next_one() {
    let _alone = alone();
    let (administrator, _) = Made::with_a_code("check-passed-over");
    let core = administrator.core();
    assert_eq!(told(&administrator), (0, 0));
    core.register(noe(), 7);
    replace_code(&administrator);
    let access = &core.access;
    assert_eq!(access.pass_over_check(), Err(CannotFinish::NotBegun));
    administrator.begin().expect("begun");
    let secret = administrator.login();
    assert_eq!(administrator.number(&secret), None);
    access.pass_over_check().expect("passed over");
    let number = administrator.number(&secret).expect("a number");
    let shown = access.admin_code(&number).expect("a code");
    // Nothing is stored or told before the code is.
    assert_eq!(administrator.status().check_passed_over_at, None);
    assert_eq!(told(&administrator), (0, 0));
    administrator.keep(&copied(&shown)).expect("kept");
    let status = administrator.status();
    assert!(status.check_passed_over_at.is_some());
    assert_ne!(status.open, Some(OpenStep::RecoveryCode));
    // There is an adult now, so the instance admin is told beside them.
    assert_eq!(told(&administrator), (1, 1));

    replace_code(&administrator);
    administrator.finish();
    assert_eq!(administrator.status().check_passed_over_at, None);
    assert_eq!(told(&administrator), (1, 1));
}

/// While there is no adult, what is for them goes to the instance admin, who is not told twice.
#[test]
fn an_instance_admin_who_is_alone_is_told_once() {
    let _alone = alone();
    let made = Made::new("check-alone");
    made.begin().expect("begun");
    let access = &made.core().access;
    access.pass_over_check().expect("passed over");
    let number = made.number(&made.login()).expect("a number");
    let shown = access.admin_code(&number).expect("a code");
    made.keep(&copied(&shown)).expect("kept");
    assert_eq!(told(&made), (1, 0));
}

/// Who checks their passkey after they said that they cannot is checked all the same.
#[test]
fn a_number_of_the_check_counts_as_checked() {
    let _alone = alone();
    let (administrator, _) = Made::with_a_code("check-after-all");
    replace_code(&administrator);
    administrator.begin().expect("begun");
    let access = &administrator.core().access;
    access.pass_over_check().expect("passed over");
    let number = administrator.check().expect("a number");
    let shown = access.admin_code(&number).expect("a code");
    administrator.keep(&copied(&shown)).expect("kept");
    assert_eq!(administrator.status().check_passed_over_at, None);
    assert_eq!(told(&administrator), (0, 0));
}

/// A passkey that is not the administrator's closes the way around the check in that run alone. The next one says that it
/// happened, until a check succeeds.
#[test]
fn a_refused_passkey_closes_the_way_around_until_root_begins_again() {
    let _alone = alone();
    let made = Made::new("check-refused");
    let core = made.core();
    let status = || {
        let status = core.wait(core.access.administrator()).expect("read");
        status.expect("there is one").check_refused_at
    };
    made.begin().expect("begun");
    let at = core.clocks.read().wall;
    let refused = check(core, &SoftPasskey::new(INSTANCE, 9));
    assert_eq!(refused, Err(ApiError::LoginRefused));
    let closed = Err(CannotFinish::CheckRefused);
    assert_eq!(core.access.pass_over_check(), closed);
    assert_eq!(status(), Some(at));
    // The right one is not kept out by it.
    made.check().expect("a number");
    assert_eq!(core.access.pass_over_check(), closed);

    core.clocks.pass(Duration::from_secs(60));
    made.begin().expect("begun again");
    assert_eq!(status(), Some(at));
    core.access.pass_over_check().expect("open again");
    let number = made.check().expect("a number");
    core.access.admin_code(&number).expect("a code");
    assert_eq!(status(), None);
}

/// Checks that fail take no entry from the logins, and lock nobody out.
#[test]
fn many_failed_checks_hide_no_login() {
    let _alone = alone();
    let made = Made::new("check-flood");
    let core = made.core();
    for _ in 0..4 * ENTRIES_AT_ONCE {
        let refused = check(core, &SoftPasskey::new(INSTANCE, 9));
        assert_eq!(refused, Err(ApiError::LoginRefused));
    }
    let mut login = core.login_of(&core.register(noe(), 7));
    login.assertion.signature.0[8] ^= 1;
    assert!(core.try_login(&login).is_err());
    let count = |action: &str| {
        let entries = core.writer.entries();
        let of = |entry: &&AuditEntry| entry.action.as_str() == action;
        entries.iter().filter(of).count()
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let most = ENTRIES_AT_ONCE as usize;
    while (count("administrator.check_passkey"), count("member.login")) != (most, 1) {
        assert!(std::time::Instant::now() < deadline, "the entries");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Has the administrator ask for another code, and confirm it.
fn replace_code(administrator: &Made) {
    let secret = administrator.login();
    super::recovery::replace(administrator, &secret).expect("confirmed");
}
