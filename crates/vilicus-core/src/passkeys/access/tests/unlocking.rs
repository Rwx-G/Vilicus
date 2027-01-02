//! Story 9.3: a member unlocks, for as long as they choose, and locks (AC2 to AC9).

use vilicus_crypto::admit_derivation;
use vilicus_proto::client::{Account, ChangedRecord, LockScope, UnlockRequest};
use vilicus_storage::Partition;
use vilicus_types::{
    ARGON2ID_CONCURRENCY_LIMIT, CLOCK_JUMP_THRESHOLD, PASSPHRASE_BACKOFF_BASE,
    PASSPHRASE_BACKOFF_MAX, UNLOCK_WINDOW_DEFAULT,
};

mod at_host;

use super::enrolling::{Newcomer, PASSPHRASE, Wizard, name_and_language};
use super::finishing::alone;
use super::streams::{held, is_over};
use super::*;
use crate::alert::Alert;
use crate::execution::tests::begun;
use crate::household::tests::openings_that_fail;
use crate::keys::Wrappers;
use crate::unlock::PASSPHRASE_TRIES;

mod pairing;
pub(super) mod reenrolling;
mod stopped;
mod suspending;

const WRONG: &str = "quartz umbrella ninety candle";

pub(super) const HOUR: u16 = 60;

fn asked(passphrase: &str, minutes: u16) -> UnlockRequest {
    UnlockRequest {
        passphrase: passphrase.to_owned(),
        minutes,
    }
}

/// The one member of an instance.
pub(super) struct Home {
    pub(super) wizard: Wizard,
    pub(super) ella: Newcomer,
    pub(super) session: SessionSecret,
}

impl Home {
    /// They were enrolled, and the Core started again: they are signed in and locked.
    pub(super) fn locked(label: &str) -> Self {
        let mut home = Self::enrolled(label);
        home.starts_again();
        home
    }

    fn enrolled(label: &str) -> Self {
        let wizard = Wizard::new(label);
        let ella = wizard.nearly(2);
        wizard
            .finish(&ella, &wizard.made.reference())
            .expect("enrolled");
        wizard.has_partitions(ella.member, true);
        let session = ella.session.clone();
        Self {
            wizard,
            ella,
            session,
        }
    }

    pub(super) fn core(&self) -> &Core {
        self.wizard.core()
    }

    /// The Core ends and starts again, on a host whose partitions are locked with it.
    pub(super) fn starts_again(&mut self) {
        self.crashes();
        self.session = self.sign_in();
    }

    /// The Core starts again, and nobody signs in.
    fn crashes(&mut self) {
        for partition in [Partition::Member(self.ella.member), Partition::Household] {
            let closing = self.wizard.rooms.execution.close_partition(partition, LONG);
            self.core().wait(closing.finished());
        }
        self.wizard.crash();
    }

    fn sign_in(&self) -> SessionSecret {
        self.sign_in_on(&self.ella.device)
    }

    pub(super) fn sign_in_on(&self, device: &SoftDevice) -> SessionSecret {
        self.core().login_on(device, &self.ella.soft)
    }

    fn unlock_in(
        &self,
        session: &SessionSecret,
        passphrase: &str,
        minutes: u16,
    ) -> Result<Option<u16>, ApiError> {
        let core = self.core();
        let by = core.admitted(session)?;
        let unlocked = core.wait(core.access.unlock(&by, asked(passphrase, minutes)));
        unlocked.map(|state| name_and_language(&state).2)
    }

    pub(super) fn unlock(&self, passphrase: &str, minutes: u16) -> Result<Option<u16>, ApiError> {
        self.unlock_in(&self.session, passphrase, minutes)
    }

    /// The unlock in `session`, during whose derivation `happens` is done.
    fn unlock_while(
        &self,
        session: &SessionSecret,
        happens: impl FnOnce(),
    ) -> Result<SessionState, ApiError> {
        let core = self.core();
        let by = core.admitted(session)?;
        let cost = crate::unlock::current_cost().expect("cost");
        // The derivation waits for a slot of the limiter.
        let slots = [(); ARGON2ID_CONCURRENCY_LIMIT].map(|()| {
            let admitted = async { admit_derivation(&cost, tokio::time::sleep).await };
            core.wait(admitted).expect("a slot")
        });
        let access = core.access.clone();
        let (runtime, member) = (&self.wizard.rooms.runtime, self.ella.member);
        let unlocked = in_flight(runtime, &core.access, member, async move {
            access.unlock(&by, asked(PASSPHRASE, HOUR)).await
        });
        happens();
        drop(slots);
        let unlocked = self.wizard.rooms.runtime.block_on(unlocked);
        core.records_all();
        unlocked
    }

    pub(super) fn lock_in(&self, session: &SessionSecret) -> Option<u16> {
        let core = self.core();
        let by = core.admitted(session).expect("let in");
        core.wait(async { core.access.lock(&by, &LockScope::OwnData) });
        let state = core.session(session).expect("lasts");
        name_and_language(&state).2
    }

    /// How long the member stays unlocked, as a page is told.
    pub(super) fn minutes(&self) -> Option<u16> {
        name_and_language(&self.core().session(&self.session).expect("lasts")).2
    }

    /// The passkey again, in the same session.
    pub(super) fn proves(&self) {
        let core = self.core();
        let by = core.access.admitted_for_tests(&self.session);
        let by = by.expect("lasts");
        let begun = core.wait(core.access.begin_proof(&by)).expect("begun");
        let proof = super::requests::proof_for(&begun, &self.ella.soft);
        core.wait(core.access.prove(&by, &proof)).expect("proven");
    }

    /// Whether the session waits for a passkey.
    fn is_unproven(&self) -> bool {
        let core = self.core();
        let by = core.admitted(&self.session).expect("lasts");
        let now = core.access.now();
        let mut state = core.access.state();
        state
            .sessions
            .look(by.handle, now)
            .expect("lasts")
            .is_unproven(now)
    }

    fn raised(&self) -> Vec<Alert> {
        self.core().access.0.alerts.raised()
    }

    /// Has the delays that run last beyond the end of the test, on a host that is slow too.
    fn holds_the_delays(&self) {
        self.core().access.put_delays_off_for_tests(LONG * 60);
    }
}

/// AC2, AC3 and AC5: somebody who signs in after a restart is locked, and unlocks with the passphrase they chose, for as
/// long as they say, until they lock.
#[test]
fn a_member_unlocks_after_a_restart_and_locks() {
    let _alone = alone();
    let home = Home::locked("unlock-whole");
    let member = home.ella.member;
    assert_eq!(home.minutes(), None);
    assert_eq!(home.wizard.rooms.are_open(member), [false, false]);

    assert_eq!(home.unlock(PASSPHRASE, HOUR), Ok(Some(HOUR)));
    home.wizard.has_partitions(member, true);
    home.core().clocks.pass(Duration::from_secs(10 * 60));
    assert_eq!(home.minutes(), Some(50));
    // It says how long it lasts from now on, sooner or later than before.
    assert_eq!(home.unlock(PASSPHRASE, 4 * HOUR), Ok(Some(4 * HOUR)));
    assert_eq!(home.unlock(PASSPHRASE, 30), Ok(Some(30)));

    assert_eq!(home.lock_in(&home.session), None);
    assert_eq!(home.minutes(), None);
    home.wizard.has_partitions(member, false);
    // A second time it is nothing, and says so.
    assert_eq!(home.lock_in(&home.session), None);
    let of_window = |action: &str| action.contains("lock");
    let mut actions = home.wizard.entries_like(member, of_window, 6);
    actions.sort();
    let expected = [
        "member.extend_unlock",
        "member.extend_unlock",
        "member.lock",
        "member.unlock",
        "member.unlock",
        "member.unlock_ended",
    ];
    assert_eq!(actions, expected);
}

/// An enrollment whose answer was lost finds its member stored as it is asked again. They are locked, as their household
/// key went with the first try, and their passphrase unlocks them in that same session.
#[test]
fn a_member_whose_enrollment_was_asked_twice_unlocks() {
    let _alone = alone();
    let wizard = Wizard::new("unlock-asked-twice");
    let ella = wizard.nearly(2);
    let core = wizard.core();
    let by = core.admitted(&ella.session).expect("lasts");
    wizard.confirms_the_destination(&ella);
    drop(core.wait(core.access.store_enrolled(&by)).expect("stored"));
    let state = wizard.finish(&ella, &wizard.made.reference());
    assert_eq!(name_and_language(&state.expect("there")).2, None);
    wizard.has_partitions(ella.member, false);

    let session = ella.session.clone();
    let home = Home {
        wizard,
        ella,
        session,
    };
    assert_eq!(home.unlock(PASSPHRASE, HOUR), Ok(Some(HOUR)));
    home.wizard.has_partitions(home.ella.member, true);
}

/// What was unlocked is so in every session of the member, and any of them locks (FR-12).
#[test]
fn a_member_locks_from_another_browser() {
    let _alone = alone();
    let home = Home::locked("unlock-elsewhere");
    let other = home.core().pair(home.ella.member).expect("paired");
    let elsewhere = home.sign_in_on(&other);
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    let state = home.core().session(&elsewhere).expect("lasts");
    assert_eq!(name_and_language(&state).2, Some(HOUR));
    assert_eq!(home.lock_in(&elsewhere), None);
    assert_eq!(home.minutes(), None);
    home.wizard.has_partitions(home.ella.member, false);
}

/// A lock and an unlock right after it: the files of the one close before those of the other open.
#[test]
fn a_member_unlocks_right_after_a_lock() {
    let _alone = alone();
    let home = Home::locked("unlock-again");
    for _ in 0..3 {
        home.unlock(PASSPHRASE, HOUR).expect("unlocked");
        assert_eq!(home.lock_in(&home.session), None);
    }
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    home.wizard.has_partitions(home.ella.member, true);
    assert_eq!(home.minutes(), Some(HOUR));
}

/// AC8: a wrong passphrase opens nothing, and the next one waits; five of them, and the passkey is due. The right one
/// gives them back.
#[test]
fn a_wrong_passphrase_waits_and_the_fifth_asks_for_the_passkey() {
    let _alone = alone();
    let home = Home::locked("unlock-wrong");
    let wrong = || {
        home.core()
            .access
            .pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
        home.unlock(WRONG, HOUR)
    };
    assert_eq!(home.unlock(WRONG, HOUR), Err(ApiError::PassphraseRefused));
    home.holds_the_delays();
    // Not even the right one is looked at, and that is no try.
    for _ in 0..PASSPHRASE_TRIES {
        assert_eq!(home.unlock(PASSPHRASE, HOUR), Err(ApiError::UnlockTooSoon));
    }
    home.core().access.pass_delays_for_tests(LONG * 60);
    for _ in 2..PASSPHRASE_TRIES {
        assert_eq!(wrong(), Err(ApiError::PassphraseRefused));
    }
    let by = home.core().admitted(&home.session).expect("let in");
    let stream = home.core().access.open_stream(&by).expect("opened").stream;
    let streams = [held(stream, 0)];
    let mut question = home.core().wait_for_news(&streams);
    assert_eq!(wrong(), Err(ApiError::PassphraseTriesUsed));
    assert!(home.is_unproven());
    // The other pages of the session hear of it at once.
    assert!(question.is_woken());
    assert!(question.answer().is_some_and(|news| is_over(&news)));
    home.core()
        .access
        .pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
    assert!(home.unlock(PASSPHRASE, HOUR).is_err());
    assert_eq!(home.wizard.rooms.are_open(home.ella.member), [false, false]);

    home.proves();
    for _ in 1..PASSPHRASE_TRIES {
        assert_eq!(wrong(), Err(ApiError::PassphraseRefused));
    }
    home.core()
        .access
        .pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
    assert_eq!(home.unlock(PASSPHRASE, HOUR), Ok(Some(HOUR)));
    for _ in 1..PASSPHRASE_TRIES {
        assert_eq!(wrong(), Err(ApiError::PassphraseRefused));
    }
    // Wrong tries lock nobody.
    assert_eq!(home.minutes(), Some(HOUR));
}

/// D198: who guesses in one browser holds back that browser alone.
#[test]
fn a_wrong_passphrase_holds_no_other_browser_back() {
    let _alone = alone();
    let home = Home::locked("unlock-other-browser");
    let other = home.core().pair(home.ella.member).expect("paired");
    let elsewhere = home.sign_in_on(&other);
    let refused = home.unlock_in(&elsewhere, WRONG, HOUR);
    assert_eq!(refused, Err(ApiError::PassphraseRefused));
    home.holds_the_delays();
    let refused = home.unlock_in(&elsewhere, WRONG, HOUR);
    assert_eq!(refused, Err(ApiError::UnlockTooSoon));
    assert_eq!(home.unlock(PASSPHRASE, HOUR), Ok(Some(HOUR)));
    // The delay is that of the browser, whatever session it has.
    home.core().logout(&elsewhere);
    let elsewhere = home.sign_in_on(&other);
    let refused = home.unlock_in(&elsewhere, PASSPHRASE, HOUR);
    assert_eq!(refused, Err(ApiError::UnlockTooSoon));
}

/// AC4: a window has bounds, and what is no passphrase is a wrong one. Neither opens anything.
#[test]
fn what_nobody_may_ask_for_is_refused() {
    let _alone = alone();
    let home = Home::locked("unlock-bounds");
    let longest = u16::try_from(vilicus_types::UNLOCK_WINDOW_MAX.as_secs() / 60).expect("small");
    for minutes in [0, longest + 1, u16::MAX] {
        let refused = home.unlock(PASSPHRASE, minutes);
        assert_eq!(refused, Err(ApiError::UnlockWindowRefused), "{minutes}");
    }
    let long = "a".repeat(5_000);
    assert_eq!(home.unlock(&long, HOUR), Err(ApiError::PassphraseRefused));
    assert_eq!(home.unlock("", HOUR), Err(ApiError::PassphraseRefused));
    assert_eq!(home.minutes(), None);
    home.core()
        .access
        .pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
    assert_eq!(home.unlock(PASSPHRASE, longest), Ok(Some(longest)));
}

/// The administrator has no data, and nothing to unlock.
#[test]
fn an_administrator_has_nothing_to_unlock() {
    let _alone = alone();
    let home = Home::locked("unlock-admin");
    let admin = home.wizard.made.login();
    let refused = home.unlock_in(&admin, PASSPHRASE, HOUR);
    assert_eq!(refused, Err(ApiError::NotFound));
    let core = home.core();
    let by = core.admitted(&admin).expect("let in");
    core.wait(async { core.access.lock(&by, &LockScope::OwnData) });
    let state = core.session(&admin).expect("lasts");
    assert!(state.account == Account::Administrator);
}

/// The window ends by itself, a clock that jumps ends it too, and the pages of the member learn of each change, and they
/// alone.
#[test]
fn the_pages_of_the_member_learn_of_every_change() {
    let _alone = alone();
    let home = Home::locked("unlock-told");
    let core = home.core();
    let by = core.admitted(&home.session).expect("let in");
    let own = core.access.open_stream(&by).expect("opened").stream;
    let admin = home.wizard.made.login();
    let by = core.admitted(&admin).expect("let in");
    let of_admin = core.access.open_stream(&by).expect("opened").stream;
    let mut told = 0;
    let mut learns = |what: &str| {
        let news = core.told(&[held(own, told), held(of_admin, 0)]);
        let [news] = &*news else {
            panic!("{what}: {news:?}");
        };
        assert_eq!(news.stream, own, "{what}");
        let changed = news.changed.as_ref().expect(what);
        let is_theirs = |record: &ChangedRecord| record.id == home.ella.member;
        assert!(changed.records.iter().any(is_theirs), "{what}");
        told = news.number;
    };
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    learns("unlocked");
    home.wizard.has_partitions(home.ella.member, true);
    home.unlock(PASSPHRASE, HOUR).expect("extended");
    learns("extended");
    home.lock_in(&home.session);
    learns("locked");
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    learns("unlocked again");
    home.wizard.has_partitions(home.ella.member, true);
    let jump = CLOCK_JUMP_THRESHOLD + CLOCK_JUMP_THRESHOLD;
    let jump = i64::try_from(jump.as_millis()).expect("short");
    core.clocks.move_wall(-jump);
    core.access.turn(core.runtime.handle());
    home.wizard.has_partitions(home.ella.member, false);
    learns("ended");
    assert_eq!(home.minutes(), None);
}

/// Another browser of the member locks, or the session ends, while the passphrase is looked at: nothing is unlocked.
#[test]
fn what_ends_while_the_passphrase_is_looked_at_stays_ended() {
    let _alone = alone();
    let home = Home::locked("unlock-late");
    let core = home.core();
    let device = core.pair(home.ella.member).expect("paired");
    let other = home.sign_in_on(&device);
    for is_unlocked in [false, true] {
        if is_unlocked {
            assert!(home.unlock(PASSPHRASE, HOUR).is_ok());
        }
        let refused = home.unlock_while(&home.session, || assert_eq!(home.lock_in(&other), None));
        assert_eq!(refused.err(), Some(ApiError::LockedMeanwhile));
        assert_eq!(home.minutes(), None);
    }
    let refused = home.unlock_while(&other, || {
        let by = core.admitted(&other).expect("let in");
        let now = core.access.now();
        assert!(core.access.state().sessions.end(by.handle, now).is_some());
    });
    assert_eq!(refused.err(), Some(ApiError::SessionEnded));
    assert_eq!(home.minutes(), None);
    assert!(home.unlock(PASSPHRASE, HOUR).is_ok());
}

/// AC1: files that do not open after the answer lock their member again, and the pages learn of it.
#[test]
fn the_pages_learn_of_files_that_do_not_open() {
    let _alone = alone();
    let home = Home::locked("unlock-broken");
    let (core, member) = (home.core(), home.ella.member);
    let by = core.admitted(&home.session).expect("let in");
    let stream = core.access.open_stream(&by).expect("opened").stream;
    let household = core.access.household();
    let openings = core.wait(openings_that_fail(household, member));
    assert_eq!(home.minutes(), Some(12 * HOUR));
    assert!(core.told(&[held(stream, 0)]).is_empty());
    core.wait(async { core.access.open_in_the_background(member, openings) });
    let deadline = std::time::Instant::now() + LONG;
    while core.told(&[held(stream, 0)]).is_empty() {
        assert!(std::time::Instant::now() < deadline, "the page is not told");
        std::thread::sleep(MOMENT);
    }
    assert_eq!(home.minutes(), None);
}

/// AC9: the version of the household key that a member confirmed is the one that the next unlock holds them to.
#[test]
fn an_unlock_keeps_the_version_it_confirmed() {
    let _alone = alone();
    let home = Home::locked("unlock-version");
    let member = home.ella.member;
    let last = || {
        home.wizard
            .read(move |tables| tables.household_key_version(member))
    };
    let confirmed = last();
    assert!(confirmed.is_some());
    // As after a `core.db` that was lost.
    home.wizard
        .read(move |tables| tables.remove_household_key_version(member));
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    assert_eq!(last(), confirmed);
}

/// AC6: a Core that starts again ends what was unlocked, before anybody signs in, with one entry.
#[test]
fn a_restart_locks_everybody() {
    let _alone = alone();
    let mut home = Home::enrolled("unlock-restart");
    let stored = |home: &Home| home.wizard.read(|tables| tables.deadlines()).len();
    assert_eq!(stored(&home), 1);
    home.starts_again();
    assert_eq!((home.minutes(), stored(&home)), (None, 0));
    home.starts_again();
    let entries = home.wizard.entries_of(home.ella.member, 6);
    let ended = entries
        .iter()
        .filter(|action| *action == "member.unlock_ended");
    assert_eq!(ended.count(), 1);
}

/// D121 and D162: a household key that is older than the one the member confirmed last opens nothing, and every adult is
/// told.
#[test]
fn keys_that_were_put_back_open_nothing() {
    let _alone = alone();
    let home = Home::locked("unlock-older");
    let member = home.ella.member;
    let core_db = home.core().core_db.get().expect("open");
    let raised = core_db.raise_confirmed_version(member, 2);
    home.core().wait(raised).expect("raised");
    assert_eq!(home.unlock(PASSPHRASE, HOUR), Err(ApiError::KeysRefused));
    assert_eq!(home.minutes(), None);
    assert_eq!(home.wizard.rooms.are_open(member), [false, false]);
    let raised = home.raised();
    let is_older = |alert: &Alert| {
        matches!(
            alert,
            Alert::EveryAdult(AdultsAlert::MemberKeyRefused { .. })
        )
    };
    assert!(raised.iter().any(is_older), "{raised:?}");
}

/// A member whose wrappers are gone, or whose file is not one, stays locked, and hears that no passphrase helps.
#[test]
fn keys_that_are_gone_are_no_wrong_passphrase() {
    let _alone = alone();
    let home = Home::locked("unlock-gone");
    let data = &home.core().data;
    let path = data.join("wrappers.db");
    let whole = std::fs::read(&path).expect("read");
    std::fs::write(&path, vec![0x5a; whole.len()]).expect("written");
    // It is no try, however often it is asked.
    for _ in 0..=PASSPHRASE_TRIES {
        assert_eq!(home.unlock(PASSPHRASE, HOUR), Err(ApiError::KeysRefused));
    }
    let is_told = |alert: &Alert| *alert == Alert::from(AdultsAlert::WrappersRefused);
    let raised = home.raised();
    assert!(raised.iter().any(is_told), "{raised:?}");
    std::fs::write(&path, whole).expect("written");
    assert!(
        !Wrappers::open(data)
            .expect("opened")
            .is_fresh()
            .expect("read")
    );
    assert_eq!(home.unlock(PASSPHRASE, HOUR), Ok(Some(HOUR)));
}

/// The delays are what D156 says, whatever the tries.
#[test]
fn the_delay_goes_on_over_a_passkey() {
    let _alone = alone();
    let home = Home::locked("unlock-delay");
    for _ in 1..PASSPHRASE_TRIES {
        home.core()
            .access
            .pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
        assert_eq!(home.unlock(WRONG, HOUR), Err(ApiError::PassphraseRefused));
    }
    home.core()
        .access
        .pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
    let last = home.unlock(WRONG, HOUR);
    assert_eq!(last, Err(ApiError::PassphraseTriesUsed));
    home.proves();
    // The first failure would have it wait for the base.
    home.core()
        .access
        .pass_delays_for_tests(PASSPHRASE_BACKOFF_BASE);
    assert_eq!(home.unlock(PASSPHRASE, HOUR), Err(ApiError::UnlockTooSoon));
    let whole = crate::unlock::backoff_after(u32::from(PASSPHRASE_TRIES));
    home.core().access.pass_delays_for_tests(whole);
    assert_eq!(home.unlock(PASSPHRASE, HOUR), Ok(Some(HOUR)));
}

/// The one who was enrolled is unlocked for the time the household proposes, with what they are told of it.
#[test]
fn a_member_is_told_what_the_household_proposes() {
    let _alone = alone();
    let home = Home::enrolled("unlock-proposed");
    let state = home.core().session(&home.session).expect("lasts");
    let Account::Member(own) = &state.account else {
        panic!("the administrator");
    };
    let proposed = u16::try_from(UNLOCK_WINDOW_DEFAULT.as_secs() / 60).expect("small");
    assert_eq!(own.window_minutes, proposed);
    assert_eq!(own.unlocked_minutes, Some(proposed));
}

/// AC1: how long a member waits, from the request in the Core to the state that is given back, with the cost of the
/// product. `ci/unlock_time.py` runs it on a release build and judges it.
#[test]
#[ignore = "a measurement, of a release build: ci/unlock_time.py"]
fn the_time_of_an_unlock() {
    let _alone = alone();
    let home = Home::locked("unlock-time");
    let mut times = Vec::new();
    // The first one makes the files of the partitions.
    for _ in 0..=20 {
        let start = std::time::Instant::now();
        home.unlock(PASSPHRASE, HOUR).expect("unlocked");
        times.push(start.elapsed().as_millis());
        home.lock_in(&home.session);
        home.wizard.has_partitions(home.ella.member, false);
    }
    println!("unlock-milliseconds: {times:?}");
}
