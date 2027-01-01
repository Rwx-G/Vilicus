//! Story 11.8: what the instance admin sees of the members (AC1, AC2), who else does (AC4), and how they learn of a change.

use vilicus_proto::changes::StreamId;
use vilicus_proto::client::{MemberList, to_json};

use super::super::super::finishing::{Made, copied};
use super::*;
use crate::member_list::list;
use crate::passkeys::access::kill_switch::{Triggered, TriggeredBy};

/// The pages of the instance admin.
struct Administration<'a> {
    core: &'a Core,
    session: SessionSecret,
    stream: StreamId,
    told: u64,
}

impl<'a> Administration<'a> {
    fn of(made: &'a Made) -> Self {
        let (core, session) = (made.core(), made.login());
        let by = core.admitted(&session).expect("let in");
        let stream = core.access.open_stream(&by).expect("opened").stream;
        Self {
            core,
            session,
            stream,
            told: 0,
        }
    }

    /// Each member by name, whether they are unlocked and whether they are suspended.
    fn shown(&self) -> Vec<(String, bool, bool)> {
        let list = listed(self.core, &self.session).expect("told");
        let members = list.members.into_iter();
        members
            .map(|one| (one.name, one.is_unlocked, one.is_suspended))
            .collect()
    }

    /// Whether there is news since the last time. It names the account of the instance admin and no member.
    fn hears(&mut self, admin: Id) -> bool {
        let news = self.core.told(&[held(self.stream, self.told)]);
        let Some(news) = news.first() else {
            return false;
        };
        let changed = news.changed.as_ref().expect("the stream lasts");
        assert!(!changed.everything);
        assert!(changed.records.iter().all(|record| record.id == admin));
        self.told = news.number;
        !changed.records.is_empty()
    }

    /// Takes the news until everything is to be read again. The list may be told of before that, or with it.
    fn hears_of_everything(&mut self, admin: Id) {
        loop {
            let news = self.core.told(&[held(self.stream, self.told)]);
            let news = news.first().expect("told");
            let changed = news.changed.as_ref().expect("the stream lasts");
            assert!(changed.records.iter().all(|record| record.id == admin));
            self.told = news.number;
            if changed.everything {
                return;
            }
        }
    }
}

fn listed(core: &Core, session: &SessionSecret) -> Result<MemberList, ApiError> {
    let by = core.admitted(session)?;
    core.wait(list(&core.access, &by))
}

fn row(name: &str, is_unlocked: bool, is_suspended: bool) -> (String, bool, bool) {
    (name.to_owned(), is_unlocked, is_suspended)
}

/// AC1 and AC2: one member is unlocked and the other is suspended. The answer has that and their names, and no other
/// field: no id, no time, nothing of the instance admin, who is no member.
#[test]
fn the_instance_admin_sees_how_each_account_stands_and_nothing_else() {
    let _alone = alone();
    let (home, _) = Home::of_two("list-shown");
    let admin = home.wizard.made.login();
    let text = || {
        let told = listed(home.core(), &admin).expect("told");
        to_json(&told).as_str().to_owned()
    };
    assert_eq!(
        text(),
        r#"{"members":[{"name":"Ella","is_unlocked":false,"is_suspended":false,"is_waiting":false},{"name":"Noe","is_unlocked":false,"is_suspended":false,"is_waiting":false}]}"#
    );
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    let stored = home.core().wait(home.stores(by(noe(), home.ella.member)));
    assert_eq!(stored, Ok(()));
    assert_eq!(
        text(),
        r#"{"members":[{"name":"Ella","is_unlocked":true,"is_suspended":false,"is_waiting":false},{"name":"Noe","is_unlocked":false,"is_suspended":true,"is_waiting":false}]}"#
    );
}

/// AC4: a member is refused, whether their data is locked or not, and so is an instance admin whom root did not check.
/// None of them is told of a change for having asked, nor because the instance admin reads the list.
#[test]
fn nobody_but_the_instance_admin_sees_the_list() {
    let _alone = alone();
    let (home, of_noe) = Home::of_two("list-refused");
    let core = home.core();
    let of_noe = core.login(&of_noe);
    listed(core, &home.wizard.made.login()).expect("told");
    let refused = |session: &SessionSecret| listed(core, session).map(drop);
    assert_eq!(refused(&home.session), Err(ApiError::InstanceAdminOnly));
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    assert_eq!(refused(&home.session), Err(ApiError::InstanceAdminOnly));
    let by = core.admitted(&of_noe).expect("let in");
    let stream = core.access.open_stream(&by).expect("opened").stream;
    assert_eq!(refused(&of_noe), Err(ApiError::InstanceAdminOnly));
    home.lock_in(&home.session);
    assert_eq!(core.told(&[held(stream, 0)]), []);
    drop(home);

    let first = super::super::super::first::First::new("list-unchecked");
    let (soft, device) = first.set_up(ella(), 1);
    let session = first.core.login_on(&device, &soft);
    let unchecked = listed(&first.core, &session).map(drop);
    assert_eq!(unchecked, Err(ApiError::NotFound));
}

/// Each change of what the list says is told to the instance admin, once they read it.
#[test]
fn the_instance_admin_hears_of_each_change_of_the_list_they_read() {
    let _alone = alone();
    let (home, _) = Home::of_two("list-told");
    let (core, member) = (home.core(), home.ella.member);
    let admin = home.wizard.made.row().member;
    let mut pages = Administration::of(&home.wizard.made);
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    assert!(!pages.hears(admin), "nobody read the list");

    let noe_is = |is_suspended| row("Noe", false, is_suspended);
    assert_eq!(pages.shown(), [row("Ella", true, false), noe_is(false)]);
    assert!(!pages.hears(admin), "to read it changes nothing");
    home.lock_in(&home.session);
    assert!(pages.hears(admin), "locked");
    assert_eq!(pages.shown(), [row("Ella", false, false), noe_is(false)]);
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    assert!(pages.hears(admin), "unlocked");
    home.lock_in(&home.session);
    assert!(pages.hears(admin), "locked again");
    home.at_host(PASSPHRASE, HOUR).expect("unlocked");
    assert!(pages.hears(admin), "unlocked at the host");
    home.wizard.has_partitions(member, true);
    home.unlock(PASSPHRASE, HOUR).expect("extended");
    home.at_host(PASSPHRASE, HOUR).expect("extended");
    assert!(!pages.hears(admin), "another end is not in the list");

    // Refused, it changes nothing.
    let stranger = core.wait(home.stores(by(new_id(), member)));
    assert_eq!(stranger, Err(CannotSuspend::NoSuchMember));
    assert!(!pages.hears(admin), "nobody was suspended");
    assert_eq!(core.wait(home.stores(by(noe(), member))), Ok(()));
    assert!(pages.hears(admin), "one who was locked is suspended");
    assert_eq!(pages.shown(), [row("Ella", true, false), noe_is(true)]);

    let jump = CLOCK_JUMP_THRESHOLD + CLOCK_JUMP_THRESHOLD;
    let jump = i64::try_from(jump.as_millis()).expect("short");
    core.clocks.move_wall(-jump);
    core.access.turn(core.runtime.handle());
    home.wizard.has_partitions(member, false);
    assert!(pages.hears(admin), "the window ended");
    assert_eq!(pages.shown(), [row("Ella", false, false), noe_is(true)]);
}

/// D207, point 4: whoever gets other keys is locked with it.
#[test]
fn the_instance_admin_hears_that_other_keys_lock_their_member() {
    let _alone = alone();
    let (home, _) = Home::of_two("list-keys");
    let admin = home.wizard.made.row().member;
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    home.wizard.has_partitions(home.ella.member, true);
    let prompt = home.writes_down(&copied(&home.asks_with_keys()));
    let prompt = prompt.expect("kept");
    let mut pages = Administration::of(&home.wizard.made);
    let noe_is = row("Noe", false, false);
    assert_eq!(pages.shown(), [row("Ella", true, false), noe_is.clone()]);
    home.confirms(&prompt).expect("changed");
    assert!(pages.hears(admin), "locked");
    assert_eq!(pages.shown(), [row("Ella", false, false), noe_is]);
}

/// Story 11.8, AC3: the instance admin triggers the kill switch beside the list, and the list hears that everybody is
/// locked: every page reads everything again, which the list is part of.
#[test]
fn the_instance_admin_hears_of_the_locks_of_the_kill_switch() {
    let _alone = alone();
    let (home, _) = Home::of_two("list-switch");
    let (core, member) = (home.core(), home.ella.member);
    let admin = home.wizard.made.row().member;
    let mut pages = Administration::of(&home.wizard.made);
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    let stands = |is_unlocked| [row("Ella", is_unlocked, false), row("Noe", false, false)];
    assert_eq!(pages.shown(), stands(true));
    assert!(!pages.hears(admin), "nothing changed since it was read");

    let triggered = core.access.trigger_kill_switch(TriggeredBy::Member(admin));
    assert_eq!(core.wait(triggered), Triggered::Recorded);
    let news = core.told(&[held(pages.stream, pages.told)]);
    let changed = news.first().and_then(|news| news.changed.as_ref());
    assert!(changed.is_some_and(|changed| changed.everything));
    assert_eq!(pages.shown(), stands(false));
    home.wizard.has_partitions(member, false);
}

/// A window whose time is over, and that no turn found yet, ends for an unlock that fails after it.
#[test]
fn the_instance_admin_hears_of_a_window_that_ended_for_an_unlock_that_failed() {
    let _alone = alone();
    let (home, _) = Home::of_two("list-late");
    let (core, admin) = (home.core(), home.wizard.made.row().member);
    home.at_host(PASSPHRASE, 1).expect("unlocked");
    home.wizard.has_partitions(home.ella.member, true);
    // Nothing says any more which key a file has, so none is there for the next unlock.
    for entry in std::fs::read_dir(&core.data).expect("read") {
        let path = entry.expect("read").path();
        if path
            .extension()
            .is_some_and(|extension| extension == "epoch")
        {
            std::fs::write(&path, b"").expect("written");
        }
    }
    core.clocks.pass(Duration::from_secs(60));
    // A stream that nobody asks about does not last for a minute, so it is opened now.
    let mut pages = Administration::of(&home.wizard.made);
    let locked = [row("Ella", false, false), row("Noe", false, false)];
    assert_eq!(pages.shown(), locked);
    home.at_host(PASSPHRASE, HOUR).expect_err("no files");
    assert!(pages.hears(admin), "the window ended");
    assert_eq!(pages.shown(), locked);
    home.at_host(PASSPHRASE, HOUR).expect_err("no files");
    assert!(!pages.hears(admin), "they were locked before");
}

/// An instance admin who came back has the same id. Until root checked them they hear of no change, though the list was
/// read before.
#[test]
fn an_instance_admin_who_came_back_hears_of_nothing_before_they_are_checked() {
    let _alone = alone();
    let (mut home, _) = Home::of_two("list-recovered");
    let admin = home.wizard.made.row().member;
    Administration::of(&home.wizard.made).shown();
    let (soft, device) = home.wizard.made.come_back(&home.wizard.code, 3);
    (home.wizard.made.soft, home.wizard.made.device) = (soft, device);
    let mut pages = Administration::of(&home.wizard.made);
    let refused = listed(home.core(), &pages.session).map(drop);
    assert_eq!(refused, Err(ApiError::NotFound));
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    assert!(!pages.hears(admin));
}

/// Somebody becomes a member while the list is open. The instance admin has an alert of it too (Story 9.16), for which
/// their pages read everything again, which the list is part of.
#[test]
fn the_instance_admin_hears_of_a_new_member() {
    let _alone = alone();
    let wizard = Wizard::new("list-new");
    let newcomer = wizard.nearly(2);
    let mut pages = Administration::of(&wizard.made);
    assert_eq!(pages.shown(), []);
    let reference = wizard.made.reference();
    wizard.finish(&newcomer, &reference).expect("enrolled");
    wizard.has_partitions(newcomer.member, true);
    pages.hears_of_everything(wizard.made.row().member);
    assert_eq!(pages.shown(), [row("Ella", true, false)]);
}
