//! Story 9.8: a member lists the browsers they are paired with and removes any of them (AC1, AC2, AC4).

use vilicus_proto::client::{DeviceList, DeviceToRemove, RemovedDevice, to_json};

use super::*;
use crate::alert::{AccountChange, queue};
use crate::passkeys::access::tests::streams::everything;

impl Home {
    fn lists(&self, session: &SessionSecret) -> Result<DeviceList, ApiError> {
        let core = self.core();
        let by = core.admitted(session)?;
        core.wait(core.access.list_devices(&by))
    }

    /// Whether what was removed is the browser that asked.
    fn removes(&self, session: &SessionSecret, device: Id) -> Result<bool, ApiError> {
        self.core()
            .wait(self.removal(self.core().admitted(session)?, device))
            .map(|removed| removed.was_this)
    }

    fn removal(
        &self,
        by: Admitted,
        device: Id,
    ) -> impl Future<Output = Result<RemovedDevice, ApiError>> + use<> {
        let access = self.core().access.clone();
        async move {
            let asked = DeviceToRemove { device };
            access.remove_listed_device(&by, &asked).await
        }
    }

    fn devices_of(&self, member: Id) -> Vec<Id> {
        let mut devices = self.wizard.read(|tables| tables.devices());
        devices.retain(|row| row.member == member);
        devices.iter().map(|row| row.id).collect()
    }

    fn is_known(&self, device: &SoftDevice, soft: &SoftPasskey) -> Result<(), ApiError> {
        let core = self.core();
        let login = login_for(&core.begin_login(), soft, core.proof_of(device));
        core.wait(core.access.login(&login)).map(drop)
    }
}

/// AC1: each of their own, with when it was paired and when somebody last signed in on it, whether somebody is now, and
/// which one they look at. No name, no address and no key, and nothing of another member.
#[test]
fn a_member_sees_their_own_devices_and_when_they_were_used() {
    let _alone = alone();
    let (home, of_noe) = Home::of_two("devices-list");
    let (core, member) = (home.core(), home.ella.member);
    let noe_in = core.login(&of_noe);
    let second = core.pair(member).expect("paired");
    let at = |device: Id| {
        let list = home.lists(&home.session).expect("told");
        let one = list.devices.into_iter().find(|one| one.id == device);
        one.expect("listed")
    };
    let first = at(home.ella.device.id);
    assert!(first.is_this && first.is_signed_in && first.signed_in_at.is_some());
    let unused = at(second.id);
    assert!(!unused.is_this && !unused.is_signed_in);
    assert_eq!(unused.signed_in_at, None);

    core.clocks.pass(Duration::from_secs(60));
    let now = core.access.0.clocks.read().wall;
    let elsewhere = home.sign_in_on(&second);
    let used = at(second.id);
    assert_eq!(used.signed_in_at, Some(now));
    assert!(used.is_signed_in && !used.is_this);
    assert_eq!(used.paired_at, unused.paired_at);
    // It is another one that the same list calls this one elsewhere, and the time stays once they are signed out.
    let seen = home.lists(&elsewhere).expect("told").devices;
    let own: Vec<_> = seen.iter().filter(|one| one.is_this).collect();
    assert_eq!(
        own.iter().map(|one| one.id).collect::<Vec<_>>(),
        [second.id]
    );
    core.logout(&elsewhere);
    assert_eq!(at(second.id).signed_in_at, Some(now));
    assert!(!at(second.id).is_signed_in);

    let told = home.lists(&home.session).expect("told");
    let ids: Vec<_> = told.devices.iter().map(|one| one.id).collect();
    assert_eq!(ids, home.devices_of(member));
    let text = to_json(&told).as_str().to_owned();
    let fields = ["id", "paired_at", "signed_in_at", "is_signed_in", "is_this"];
    let count = |field: &str| text.matches(&format!("\"{field}\":")).count();
    // Somebody signed in on both by now.
    assert_eq!(fields.map(count), [2; 5]);
    assert_eq!(text.matches("\":").count(), 2 * fields.len() + 1);
    let of_noes = home.lists(&noe_in).expect("told").devices;
    let of_noes: Vec<_> = of_noes.iter().map(|one| one.id).collect();
    assert_eq!(of_noes, home.devices_of(noe()));
    assert!(of_noes.iter().all(|one| !ids.contains(one)));
}

/// D220: the administrator has one browser, which their recovery replaces, and no list.
#[test]
fn the_administrator_has_no_list_of_devices() {
    let _alone = alone();
    let home = Home::locked("devices-admin");
    let admin = home.wizard.made.login();
    let row = home.wizard.made.row().member;
    let own = home.devices_of(row);
    assert_eq!(home.lists(&admin), Err(ApiError::NotFound));
    assert_eq!(home.removes(&admin, own[0]), Err(ApiError::NotFound));
    let of_ella = home.ella.device.id;
    assert_eq!(home.removes(&admin, of_ella), Err(ApiError::NotFound));
    assert_eq!(home.devices_of(row), own);
    assert_eq!(home.devices_of(home.ella.member), [of_ella]);
}

/// AC2: the sessions of a device that is removed are over at once and it opens none again, in another run of the Core
/// neither. Every adult is told how many ways in are left, and the log has it as the member's own. What is theirs and not
/// the device's stays.
#[test]
fn a_device_that_is_removed_from_another_one_is_out() {
    let _alone = alone();
    let mut home = Home::locked("devices-removed");
    let member = home.ella.member;
    let second = home.core().pair(member).expect("paired");
    let elsewhere = home.sign_in_on(&second);
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    let core = home.core();
    let before = core.writer.entries().len();
    let tokens = core.access.tokens();
    let _acting = [member, noe()].map(|one| acting_for(tokens, one));
    let by = core.admitted(&home.session).expect("let in");
    let page = core.access.open_stream(&by).expect("opened").stream;
    let pages = [held(page, 0)];
    let mut question = core.wait_for_news(&pages);

    let at = core.access.0.clocks.read().wall;
    assert_eq!(home.removes(&home.session, second.id), Ok(false));
    let ended = core.session(&elsewhere).map(drop);
    assert_eq!(ended, Err(ApiError::SessionEnded));
    assert_eq!(home.lists(&elsewhere), Err(ApiError::SessionEnded));
    let refused = Err(ApiError::DeviceNotPaired);
    assert_eq!(home.is_known(&second, &home.ella.soft), refused);
    assert_eq!(home.devices_of(member), [home.ella.device.id]);
    // What acted for them may have been begun there. Nobody else's is revoked.
    assert_eq!(tokens.revoke_all_of(member), 0);
    assert_eq!(tokens.revoke_all_of(noe()), 1);
    // The other pages of the member read again: for their list once it is another, and for the alert, which is there before.
    assert!(question.is_woken());
    assert_eq!(question.answer(), Some(vec![everything(page, 2)]));
    drop(question);

    let told = AdultsAlert::AccountChanged {
        change: AccountChange::DeviceRemoved,
        member: Some(member),
        passkeys: 1,
        devices: 1,
        at,
    };
    let queued = home.wizard.read(queue::all);
    let alerts = queued.iter().filter(|one| one.alert == told.clone().into());
    assert_eq!(alerts.count(), 1);
    core.writer.wait_for(before + 1);
    let entries = home.audited("member.remove_device");
    let outcomes: Vec<_> = entries
        .iter()
        .map(|one| (one.member, &one.outcome))
        .collect();
    assert_eq!(outcomes, [(Some(member), &AuditOutcome::Done)]);
    assert!(entries[0].concerns(member) && !entries[0].concerns(noe()));

    // Their window, their passkey and where they are alerted are of the member.
    assert_eq!(home.minutes(), Some(HOUR));
    let passkeys = home.wizard.read(|tables| tables.passkeys());
    assert_eq!(
        passkeys.iter().filter(|row| row.member == member).count(),
        1
    );
    home.starts_again();
    assert_eq!(home.is_known(&second, &home.ella.soft), refused);
}

/// A member removes none of another member, and learns nothing of whether there is one of that id.
#[test]
fn a_member_removes_no_device_of_another() {
    let _alone = alone();
    let (home, of_noe) = Home::of_two("devices-other");
    let noe_in = home.core().login(&of_noe);
    let of_noes = home.devices_of(noe());
    for device in [of_noes[0], new_id()] {
        let refused = home.removes(&home.session, device);
        assert_eq!(refused, Err(ApiError::NotFound));
    }
    assert!(home.core().session(&noe_in).is_ok());
    assert_eq!(home.devices_of(noe()), of_noes);
    assert!(home.audited("member.remove_device").is_empty());
}

/// AC4: the browser one uses is removed as any other, the last one too. Nothing of it is good afterwards.
#[test]
fn a_member_removes_the_browser_they_use_and_the_last_one() {
    let _alone = alone();
    let home = Home::locked("devices-own");
    let (member, own) = (home.ella.member, home.ella.device.id);
    assert_eq!(home.removes(&home.session, own), Ok(true));
    assert!(home.devices_of(member).is_empty());
    let ended = home.core().session(&home.session).map(drop);
    assert_eq!(ended, Err(ApiError::SessionEnded));
    let again = home.removes(&home.session, own);
    assert_eq!(again, Err(ApiError::SessionEnded));
    let refused = Err(ApiError::DeviceNotPaired);
    assert_eq!(home.is_known(&home.ella.device, &home.ella.soft), refused);
}

/// Of two browsers that remove each other at once, one is left: whoever was removed first removes nobody any more.
#[test]
fn of_two_browsers_that_remove_each_other_one_is_left() {
    let _alone = alone();
    let home = Home::locked("devices-each-other");
    let core = home.core();
    let second = core.pair(home.ella.member).expect("paired");
    let elsewhere = home.sign_in_on(&second);
    let of_first = core.admitted(&home.session).expect("let in");
    let of_second = core.admitted(&elsewhere).expect("let in");
    let mut one = Box::pin(home.removal(of_first, second.id));
    let mut two = Box::pin(home.removal(of_second, home.ella.device.id));
    let access = core.access.clone();
    let held = access.0.known.try_lock().expect("nobody has it");
    {
        let _runtime = core.runtime.enter();
        assert!(is_waiting(one.as_mut()) && is_waiting(two.as_mut()));
        drop(held);
        // Both are found to be signed in, and wait for their turn to remove.
        assert!(is_waiting(one.as_mut()) && is_waiting(two.as_mut()));
    }
    let (one, two) = (core.runtime.spawn(one), core.runtime.spawn(two));
    let (first, other) = core.wait(async { (one.await.expect("ran"), two.await.expect("ran")) });
    assert_eq!(first, Ok(RemovedDevice { was_this: false }));
    assert_eq!(other, Err(ApiError::SessionEnded));
    assert_eq!(home.devices_of(home.ella.member), [home.ella.device.id]);
    assert!(core.session(&home.session).is_ok());
}

/// A device that is removed while an unlock is under way on it: nobody is unlocked by it.
#[test]
fn an_unlock_on_a_device_that_is_removed_meanwhile_opens_nothing() {
    let _alone = alone();
    let home = Home::locked("devices-unlock");
    let member = home.ella.member;
    let second = home.core().pair(member).expect("paired");
    let elsewhere = home.sign_in_on(&second);
    let unlocked = home.unlock_while(&elsewhere, || {
        assert_eq!(home.removes(&home.session, second.id), Ok(false));
    });
    assert_eq!(unlocked.map(drop), Err(ApiError::SessionEnded));
    assert_eq!(home.minutes(), None);
    home.wizard.has_partitions(member, false);
}
