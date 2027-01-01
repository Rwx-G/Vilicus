//! Story 9.9, AC2 to AC4: a member who is unlocked changes their passphrase, alone or with their keys, whole or not at all.

use vilicus_proto::client::{PassphraseChange, PassphraseNext, RetypedGroups, ShownSecret};
use vilicus_storage::{KekKind, ModuleFile, Partition, PassphraseIntentRow};
use vilicus_types::{ModuleName, PASSPHRASE_BACKOFF_MAX};

use super::enrolling::PASSPHRASE;
use super::finishing::{alone, copied, misread};
use super::unlocking::Home;
use super::*;
use crate::alert::AccountChange;
use crate::execution::tests::{call as call_of, gate};
use crate::household::tests::openings_that_fail;
use crate::keys::Wrappers;
use crate::keys::tests::secret_text;
use crate::passkeys::access::kill_switch::{Triggered, TriggeredBy};
use crate::passkeys::access::unlocking::NotUnlocked;
use crate::sockets::tests::LONG;
use crate::unlock::FirstFactor;

const NEXT: &str = "walnut harbor eleven feather";
const HOUR: u16 = 60;
const ACTION: &str = "member.change_passphrase";

impl Home {
    fn asks(
        &self,
        current: &str,
        chosen: &str,
        with_keys: bool,
    ) -> Result<PassphraseNext, ApiError> {
        let core = self.core();
        let by = core.admitted(&self.session)?;
        let asked = PassphraseChange {
            current: current.to_owned(),
            chosen: chosen.to_owned(),
            with_keys,
        };
        core.wait(core.access.begin_to_change_passphrase(&by, asked))
    }

    /// What is to be confirmed of a change of the passphrase alone.
    pub(super) fn asks_plainly(&self) -> StepUpPrompt {
        match self.asks(PASSPHRASE, NEXT, false).expect("asked") {
            PassphraseNext::Confirmed(prompt) => prompt,
            PassphraseNext::RecoverySecret(_) => panic!("no key changes"),
        }
    }

    pub(super) fn asks_with_keys(&self) -> ShownSecret {
        match self.asks(PASSPHRASE, NEXT, true).expect("asked") {
            PassphraseNext::RecoverySecret(shown) => shown,
            PassphraseNext::Confirmed(_) => panic!("the keys change"),
        }
    }

    pub(super) fn asks_with_keys_refused(&self) -> ApiError {
        let refused = self.asks(PASSPHRASE, NEXT, true).map(drop);
        refused.expect_err("refused")
    }

    pub(super) fn writes_down(&self, typed: &RetypedGroups) -> Result<StepUpPrompt, ApiError> {
        let core = self.core();
        let by = core.admitted(&self.session)?;
        core.wait(core.access.keep_new_recovery_secret(&by, typed))
    }

    /// A change with other keys, asked for and its paper written.
    fn asks_for_other_keys(&self) -> StepUpPrompt {
        let shown = self.asks_with_keys();
        self.writes_down(&copied(&shown)).expect("kept")
    }

    fn unlock_at_host(&self, passphrase: &str) -> Result<(), NotUnlocked> {
        let (core, typed) = (self.core(), secret_text(passphrase));
        let unlocked = core.access.unlock_at_host(self.ella.member, typed, HOUR);
        core.wait(unlocked).map(drop)
    }

    /// Confirms `prompt`, and does `meanwhile` once the copies of the files are made and nothing is written yet.
    fn confirms_while(
        &self,
        prompt: &StepUpPrompt,
        meanwhile: impl FnOnce(),
    ) -> Result<(), ApiError> {
        let core = self.core();
        let (reached, has_reached) = tokio::sync::oneshot::channel();
        let (go_on, goes_on) = tokio::sync::oneshot::channel();
        core.access
            .state()
            .changing
            .stop_for_tests((reached, goes_on));
        let by = core.admitted(&self.session).expect("let in");
        let (access, confirmed) = (core.access.clone(), confirm(prompt, &self.ella.soft));
        let confirmed = core
            .runtime
            .spawn(async move { access.step_up(&by, &confirmed, call()).await });
        core.wait(has_reached).expect("the copies are made");
        meanwhile();
        go_on.send(()).expect("it waits");
        core.wait(confirmed).expect("joined")
    }

    fn copies(&self) -> std::path::PathBuf {
        let member = self.ella.member;
        self.core().data.join(format!("{member}.rekeyed"))
    }

    fn tasks(&self) -> ModuleFile {
        let partition = Partition::Member(self.ella.member);
        let tasks = ModuleName::from_static("tasks");
        ModuleFile::new(&self.core().data, tasks, partition)
    }

    /// Nothing of the change that was confirmed is there: the keys are those of `before`, and the files open with the
    /// passphrase there was.
    fn is_as_before(&self, before: ([(Id, u32); 2], u64)) {
        assert_eq!(self.wrappers(), before);
        assert_eq!((self.intents(), self.changes_told()), (0, vec![]));
        assert!(!self.copies().exists());
        assert!(self.opens(PASSPHRASE));
        self.wizard.has_partitions(self.ella.member, true);
    }

    pub(super) fn confirms(&self, prompt: &StepUpPrompt) -> Result<(), ApiError> {
        let confirmed = confirm(prompt, &self.ella.soft);
        self.core().step_up(&self.session, &confirmed)
    }

    /// `passphrase` unlocks, or does not, whatever the tries before it.
    pub(super) fn opens(&self, passphrase: &str) -> bool {
        let access = &self.core().access;
        access.pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
        match self.unlock(passphrase, HOUR) {
            Ok(_) => true,
            Err(ApiError::PassphraseRefused) => false,
            Err(other) => panic!("{other:?}"),
        }
    }

    /// The wrappers of the member: that of the passphrase and that of the recovery secret, and the version of their key.
    fn wrappers(&self) -> ([(Id, u32); 2], u64) {
        let wrappers = Wrappers::open(&self.core().data).expect("opened");
        let own = [KekKind::Passphrase, KekKind::Recovery].map(|kind| {
            let row = wrappers.own_dek_wrapper(self.ella.member, kind);
            let row = row.expect("read").expect("there is one");
            let wrapper = vilicus_crypto::Wrapper::from_bytes(&row.wrapper).expect("one");
            (wrapper.id(), row.dek_version)
        });
        wrappers.close().expect("closed");
        let counter = self.wizard.read(|tables| tables.wrapper_counter());
        assert_eq!(counter.intended, None);
        (own, counter.confirmed.expect("written"))
    }

    fn stops_everything(&self) {
        let access = &self.core().access;
        let triggered = access.trigger_kill_switch(TriggeredBy::Host);
        assert_eq!(self.core().wait(triggered), Triggered::Recorded);
    }

    fn intents(&self) -> usize {
        self.wizard.read(|tables| tables.passphrase_intents()).len()
    }

    fn changes_told(&self) -> Vec<AccountChange> {
        let told = self.core().told_of_accounts().into_iter();
        told.map(|(member, change, ..)| {
            assert_eq!(member, Some(self.ella.member));
            change
        })
        .collect()
    }

    fn entries_of_changes(&self, count: usize) -> usize {
        let is_it = |action: &str| action == ACTION;
        let entries = self.wizard.entries_like(self.ella.member, is_it, count);
        entries.len()
    }
}

/// AC2 and AC3: the next passphrase unlocks and the former one does not; the paper, the other sessions and what is unlocked
/// stay; every adult is told.
#[test]
fn a_member_chooses_another_passphrase() {
    let _alone = alone();
    let mut home = Home::locked("passphrase-plain");
    let core = home.core();
    let elsewhere = home.sign_in_on(&core.pair(home.ella.member).expect("paired"));
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    let (before, writes) = home.wrappers();
    let prompt = home.asks_plainly();
    assert_eq!(Core::action_of(&prompt), ACTION);
    assert_eq!(
        home.wrappers(),
        (before, writes),
        "nothing before it is confirmed"
    );
    home.confirms(&prompt).expect("changed");

    let (after, now) = home.wrappers();
    assert_ne!(after[0].0, before[0].0);
    assert_eq!((after[0].1, after[1]), (before[0].1, before[1]));
    assert_eq!((now, home.intents()), (writes + 1, 0));
    assert_eq!(home.minutes(), Some(HOUR));
    assert!(home.core().session(&elsewhere).is_ok());
    assert_eq!(home.changes_told(), [AccountChange::Passphrase]);
    assert_eq!(home.entries_of_changes(1), 1);
    assert!(!home.opens(PASSPHRASE));
    assert!(home.opens(NEXT));
    // It is good once.
    assert_eq!(home.confirms(&prompt), Err(ApiError::StepUpUsed));

    home.starts_again();
    assert!(!home.opens(PASSPHRASE));
    assert!(home.opens(NEXT));
    home.wizard.has_partitions(home.ella.member, true);
    assert_eq!(home.changes_told().len(), 1);
}

/// AC2, D121: with a suspected exposure the key of the member is another too, under the commitment of the same write. Their
/// files open with it, their paper is the next one, and nobody else goes on in their name.
#[test]
fn a_member_who_fears_an_exposure_has_other_keys() {
    let _alone = alone();
    let mut home = Home::locked("passphrase-keys");
    let member = home.ella.member;
    let elsewhere = home.sign_in_on(&home.core().pair(member).expect("paired"));
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    home.wizard.has_partitions(member, true);
    let (before, writes) = home.wrappers();
    let tokens = home.core().access.tokens().clone();
    let _acting = acting_for(&tokens, member);
    let shown = home.asks_with_keys();
    let refused = home.writes_down(&misread(&shown)).map(drop);
    assert_eq!(refused, Err(ApiError::SecretNotCopied));
    let prompt = home.writes_down(&copied(&shown)).expect("kept");
    assert_eq!(Core::action_of(&prompt), ACTION);
    // The answer was lost: it is asked again.
    let prompt = home.writes_down(&copied(&shown)).unwrap_or(prompt);
    assert_eq!(home.wrappers(), (before, writes));
    assert_eq!(home.minutes(), Some(HOUR));
    home.confirms(&prompt).expect("changed");

    let (after, now) = home.wrappers();
    for (own, former) in after.iter().zip(before) {
        assert_ne!(own.0, former.0);
        assert_eq!(own.1, former.1 + 1);
    }
    assert_eq!((now, home.intents()), (writes + 1, 0));
    assert_eq!(home.minutes(), None);
    home.wizard.has_partitions(member, false);
    let ended = home.core().session(&elsewhere).map(drop);
    assert_eq!(ended, Err(ApiError::SessionEnded));
    assert_eq!(tokens.revoke_all_of(member), 0);
    assert_eq!(home.changes_told(), [AccountChange::PassphraseAndKeys]);
    assert!(!home.opens(PASSPHRASE));
    // The household key is received with the next key, so the commitment is of it.
    assert!(home.opens(NEXT));
    home.wizard.has_partitions(member, true);
    home.starts_again();
    assert!(home.opens(NEXT));
    home.wizard.has_partitions(member, true);
}

/// AC2: what is no good passphrase, the one there is, and a wrong one are refused, each before anything waits.
#[test]
fn a_change_that_cannot_be_is_refused_at_once() {
    let _alone = alone();
    let home = Home::locked("passphrase-refused");
    let refused = |current: &str, chosen: &str| {
        let access = &home.core().access;
        access.pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
        let refused = home.asks(current, chosen, false).map(drop);
        assert_eq!(access.state().changing.len(), 0);
        refused.expect_err("refused")
    };
    assert_eq!(refused(PASSPHRASE, NEXT), ApiError::OwnDataLocked);
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    assert_eq!(refused(PASSPHRASE, "short"), ApiError::PassphraseTooShort);
    assert_eq!(
        refused(PASSPHRASE, "password password"),
        ApiError::PassphraseGuessable
    );
    assert_eq!(
        refused(PASSPHRASE, PASSPHRASE),
        ApiError::PassphraseUnchanged
    );
    assert_eq!(
        refused(NEXT, "ember violet cactus ninety"),
        ApiError::PassphraseRefused
    );
    // It was a try as that of an unlock is.
    let too_soon = home.asks(PASSPHRASE, NEXT, false).map(drop);
    assert_eq!(too_soon, Err(ApiError::UnlockTooSoon));
    assert_eq!(home.wrappers().0[0].1, 1);

    let admin = home.wizard.made.login();
    let by = home.core().admitted(&admin).expect("let in");
    let asked = PassphraseChange {
        current: PASSPHRASE.to_owned(),
        chosen: NEXT.to_owned(),
        with_keys: false,
    };
    let access = &home.core().access;
    let refused = home
        .core()
        .wait(access.begin_to_change_passphrase(&by, asked));
    assert_eq!(refused.map(drop), Err(ApiError::NotFound));
}

/// D207, point 6: what waits has keys of the member, and goes with a window that ends by itself: for an unlock after its time
/// that comes before any turn finds it, or since its files do not open.
#[test]
fn a_change_that_waits_goes_with_a_window_that_ends_by_itself() {
    let _alone = alone();
    let home = Home::locked("passphrase-window");
    let (core, member) = (home.core(), home.ella.member);
    let waiting = || core.access.state().changing.len();
    home.at_host(PASSPHRASE, 1).expect("unlocked");
    home.wizard.has_partitions(member, true);
    home.asks_with_keys();
    // Another end for a window that goes on takes nothing away.
    home.at_host(PASSPHRASE, 1).expect("extended");
    assert_eq!(waiting(), 1);
    core.clocks.pass(Duration::from_secs(60));
    home.at_host(PASSPHRASE, HOUR).expect("unlocked");
    assert_eq!(waiting(), 0);

    home.wizard.has_partitions(member, true);
    home.lock_in(&home.session);
    home.wizard.has_partitions(member, false);
    let household = core.access.household();
    let openings = core.wait(openings_that_fail(household, member));
    core.access.pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
    home.asks_with_keys();
    assert_eq!(waiting(), 1);
    core.wait(async { core.access.open_in_the_background(member, openings) });
    let deadline = std::time::Instant::now() + LONG;
    while waiting() > 0 {
        assert!(std::time::Instant::now() < deadline, "its keys stay");
        std::thread::sleep(MOMENT);
    }
    assert_eq!(home.minutes(), None);
}

/// What waits to be confirmed goes with a lock, with the session, with its time and with another change.
#[test]
fn a_change_that_waits_does_not_outlive_its_reason() {
    let _alone = alone();
    let mut home = Home::locked("passphrase-waits");
    let waiting = |home: &Home| home.core().access.state().changing.len();
    let unlock = |home: &mut Home| {
        home.core()
            .access
            .pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
        home.session = home.sign_in_on(&home.ella.device);
        home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    };

    unlock(&mut home);
    let prompt = home.asks_plainly();
    home.lock_in(&home.session);
    assert_eq!(waiting(&home), 0);
    assert_eq!(home.confirms(&prompt), Err(ApiError::StepUpFailed));

    unlock(&mut home);
    let first = home.asks_plainly();
    let second = home.asks_plainly();
    assert_eq!(home.confirms(&first), Err(ApiError::StepUpFailed));
    // Somebody else's session has no part in it.
    assert_eq!(waiting(&home), 1);
    home.core().logout(&home.session);
    assert_eq!(waiting(&home), 0);
    assert!(home.confirms(&second).is_err());

    unlock(&mut home);
    let shown = home.asks_with_keys();
    // The session goes on meanwhile, as that of somebody who does something else in it.
    home.core().clocks.pass(SESSION_IDLE / 2);
    home.proves();
    assert_eq!(waiting(&home), 1);
    home.core().clocks.pass(SESSION_IDLE / 2);
    let over = home.writes_down(&copied(&shown)).map(drop);
    assert_eq!(over, Err(ApiError::SecretOver));
    assert_eq!(home.changes_told(), []);
    // What was tried is in the log, and none of it as done.
    let entries = home.core().writer.entries();
    let is_done =
        |entry: &AuditEntry| entry.action.as_str() == ACTION && entry.outcome == AuditOutcome::Done;
    assert!(!entries.iter().any(is_done));
    assert!(home.opens(PASSPHRASE));
}

/// A change with keys is not confirmed before its paper is written: only that asks for it, and whoever is locked again
/// meanwhile keeps the keys they had.
#[test]
fn keys_do_not_change_before_the_paper_is_written() {
    let _alone = alone();
    let home = Home::locked("passphrase-paper");
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    let plain = home.asks_plainly();
    home.asks_with_keys();
    // What was asked before is for a wrapper that is not there any more.
    assert_eq!(home.confirms(&plain), Err(ApiError::StepUpFailed));
    let shown = home.asks_with_keys();
    // Nor is it done for a request that came before the paper, whatever made one.
    let core = home.core();
    let by = core.admitted(&home.session).expect("let in");
    let wrapper = core
        .access
        .state()
        .changing
        .wrapper_for_tests(home.ella.member);
    let early = core
        .access
        .confirm_change(&by, wrapper.expect("one waits"), true);
    let early = core.wait(early).expect("asked");
    assert_eq!(home.confirms(&early), Err(ApiError::StepUpFailed));
    let prompt = home.writes_down(&copied(&shown)).expect("kept");
    home.lock_in(&home.session);
    assert_eq!(home.confirms(&prompt), Err(ApiError::StepUpFailed));
    assert!(home.opens(PASSPHRASE));
    home.wizard.has_partitions(home.ella.member, true);
}

/// The first row of what a crash leaves: an intent whose wrapper was never written goes, and nobody is told of a change.
#[test]
fn a_crash_before_the_write_leaves_the_former_passphrase() {
    let _alone = alone();
    let mut home = Home::locked("passphrase-crash-before");
    let intent = PassphraseIntentRow {
        member: home.ella.member,
        wrapper: new_id(),
        with_keys: true,
        intended_at: noon(),
    };
    let stored = home
        .wizard
        .read(move |tables| tables.insert_passphrase_intent(&intent));
    assert!(stored);
    home.starts_again();
    assert_eq!((home.intents(), home.changes_told()), (0, vec![]));
    assert!(home.opens(PASSPHRASE));
}

/// The other one: the wrapper is written, and nobody was told. The next start does it, once.
#[test]
fn a_crash_after_the_write_is_told_of_at_the_next_start() {
    let _alone = alone();
    let mut home = Home::locked("passphrase-crash-after");
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    home.confirms(&home.asks_plainly()).expect("changed");
    assert_eq!(home.entries_of_changes(1), 1);
    // As it stands between the write and what comes after it.
    let ([(wrapper, _), _], _) = home.wrappers();
    let intent = PassphraseIntentRow {
        member: home.ella.member,
        wrapper,
        with_keys: false,
        intended_at: noon(),
    };
    home.wizard
        .read(move |tables| tables.insert_passphrase_intent(&intent));
    home.core().clocks.pass(Duration::from_secs(1));
    for _ in 0..2 {
        home.starts_again();
        assert_eq!(home.intents(), 0);
        assert_eq!(home.changes_told(), [AccountChange::Passphrase; 2]);
        assert_eq!(home.entries_of_changes(2), 2);
    }
    assert!(home.opens(NEXT));
}

/// A `wrappers.db` that cannot be read settles nothing: the intent waits, and nobody signs in on a guess.
#[test]
fn an_intent_waits_for_wrappers_that_can_be_read() {
    let _alone = alone();
    let mut home = Home::locked("passphrase-unreadable");
    let intent = PassphraseIntentRow {
        member: home.ella.member,
        wrapper: new_id(),
        with_keys: false,
        intended_at: noon(),
    };
    home.wizard
        .read(move |tables| tables.insert_passphrase_intent(&intent));
    let path = home.core().data.join("wrappers.db");
    let whole = std::fs::read(&path).expect("read");
    std::fs::write(&path, vec![0x5a; whole.len()]).expect("written");
    home.starts_again();
    assert_eq!(home.intents(), 1);
    std::fs::write(&path, whole).expect("written");
    home.starts_again();
    assert_eq!(home.intents(), 0);
}

/// The copies of the files are whole and the Core ended before they took their place: the next unlock has them do it.
#[test]
fn copies_that_a_crash_left_take_their_place_at_the_next_unlock() {
    let _alone = alone();
    let mut home = Home::locked("passphrase-crash-copies");
    let member = home.ella.member;
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    home.wizard.has_partitions(member, true);
    let shown = home.asks_with_keys();
    let prompt = home.writes_down(&copied(&shown)).expect("kept");
    home.core().access.household().leave_copies_for_tests();
    home.confirms(&prompt).expect("changed");
    let copies = home.core().data.join(format!("{member}.rekeyed"));
    assert!(copies.exists());
    home.starts_again();
    assert!(home.opens(NEXT));
    home.wizard.has_partitions(member, true);
    assert!(!copies.exists());
}

/// An unlock beside a change of keys would throw the copies away, and every file with them: it is refused until the change is
/// over, and the copies are there still.
#[test]
fn nobody_unlocks_while_the_keys_change() {
    let _alone = alone();
    let home = Home::locked("passphrase-beside");
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    home.wizard.has_partitions(home.ella.member, true);
    let prompt = home.asks_for_other_keys();
    let changed = home.confirms_while(&prompt, || {
        let beside = home.unlock(PASSPHRASE, HOUR);
        assert_eq!(beside, Err(ApiError::UnlockInFlight));
        assert_eq!(
            home.unlock_at_host(PASSPHRASE),
            Err(ApiError::UnlockInFlight.into())
        );
        assert!(home.copies().join(home.tasks().file_name()).exists());
    });
    changed.expect("changed");
    assert!(!home.opens(PASSPHRASE));
    assert!(home.opens(NEXT));
    home.wizard.has_partitions(home.ella.member, true);
}

/// An unlock at the host that came first has the keys wait for another try: neither side is held up by half a mark.
#[test]
fn the_keys_do_not_change_while_the_host_unlocks() {
    let _alone = alone();
    let home = Home::locked("passphrase-host-first");
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    let before = home.wrappers();
    let prompt = home.asks_plainly();
    let gate = &home.core().access.0.unlocks;
    let member = home.ella.member;
    let now = std::time::Instant::now();
    let at_host = gate.begin(member, Some(FirstFactor::at_host(member)), now);
    let at_host = at_host.expect("begun");
    home.confirms(&prompt).expect_err("the host unlocks");
    assert_eq!(home.wrappers(), before);
    drop(at_host);
    assert!(!gate.is_in_flight_for_tests(member));
    home.confirms(&home.asks_plainly()).expect("changed");
    assert!(home.opens(NEXT));
}

/// D208: a suspension that is stored while the files are copied has nothing written after it.
#[test]
fn a_suspension_in_the_middle_keeps_the_keys() {
    let _alone = alone();
    let home = Home::locked("passphrase-suspended");
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    home.wizard.has_partitions(home.ella.member, true);
    let before = home.wrappers();
    let prompt = home.asks_for_other_keys();
    let changed = home.confirms_while(&prompt, || {
        let (core, member) = (home.core(), home.ella.member);
        let core_db = core.core_db.get().expect("open");
        let now = core.clocks.read().wall;
        let suspended = core_db.passkeys(move |tables| tables.suspend_member(member, now));
        assert!(core.wait(suspended).expect("stored"));
    });
    changed.expect_err("suspended");
    assert_eq!(home.wrappers(), before);
    assert_eq!((home.intents(), home.changes_told()), (0, vec![]));
    assert!(!home.copies().exists());
}

/// D207, point 14: the kill switch locks a member whose change waits to be confirmed, so the change goes with its keys. While
/// it holds they change their keys as ever, also where it is triggered in the middle of that, and it goes on holding.
#[test]
fn keys_change_while_the_kill_switch_holds() {
    let _alone = alone();
    let home = Home::locked("passphrase-switch");
    let access = &home.core().access;
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    home.wizard.has_partitions(home.ella.member, true);
    let before = home.wrappers();
    let prompt = home.asks_for_other_keys();
    home.stops_everything();
    assert_eq!(access.state().changing.len(), 0);
    home.confirms(&prompt).expect_err("locked");
    home.is_as_before(before);

    let prompt = home.asks_for_other_keys();
    home.confirms_while(&prompt, || home.stops_everything())
        .expect("changed");
    let stopped = access.tokens().stopped();
    assert!(stopped.is_some());
    assert!(!home.opens(PASSPHRASE));
    assert!(home.opens(NEXT));
    home.wizard.has_partitions(home.ella.member, true);
    assert_eq!(access.tokens().stopped(), stopped);
}

/// Somebody who was thrown out of their session while the files were copied has nothing written either.
#[test]
fn a_session_that_ends_in_the_middle_keeps_the_keys() {
    let _alone = alone();
    let home = Home::locked("passphrase-ended");
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    home.wizard.has_partitions(home.ella.member, true);
    let before = home.wrappers();
    let prompt = home.asks_for_other_keys();
    let changed = home.confirms_while(&prompt, || {
        assert_eq!(home.core().access.end_sessions_of(home.ella.member), 1);
    });
    changed.expect_err("ended");
    assert_eq!(home.wrappers(), before);
    assert_eq!((home.intents(), home.changes_told()), (0, vec![]));
    assert!(!home.copies().exists());
}

/// The key of the files is given up only while each has its copy, and is as it was copied.
#[test]
fn a_file_without_its_copy_keeps_the_keys() {
    let _alone = alone();
    let home = Home::locked("passphrase-lacking");
    for is_removed in [true, false] {
        assert!(home.opens(PASSPHRASE));
        home.wizard.has_partitions(home.ella.member, true);
        let before = home.wrappers();
        let prompt = home.asks_for_other_keys();
        let refused = home.confirms_while(&prompt, || {
            if is_removed {
                let copy = home.copies().join(home.tasks().file_name());
                std::fs::remove_file(copy).expect("removed");
            } else {
                let later = std::time::SystemTime::now() + LONG;
                let file = std::fs::File::options()
                    .write(true)
                    .open(home.tasks().path());
                let file = file.expect("opened");
                file.set_modified(later).expect("changed");
            }
        });
        assert_eq!(refused, Err(ApiError::StepUpFailed));
        home.is_as_before(before);
    }
}

/// A call that outlived the lock of an earlier window has its file still, and may write it after a copy was made: the keys
/// stay, whatever the window of now says.
#[test]
fn a_call_of_an_earlier_window_keeps_the_keys() {
    let _alone = alone();
    let home = Home::locked("passphrase-hangs");
    let member = home.ella.member;
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    home.wizard.has_partitions(member, true);
    let before = home.wrappers();
    let execution = &home.wizard.rooms.execution;
    let writers = execution.writers(Partition::Member(member)).expect("open");
    let handlers = execution.handlers();
    let title = "running as the keys change";
    let (started, open) = gate(title);
    let running = home
        .wizard
        .rooms
        .runtime
        .spawn(async move { call_of(&writers, handlers, "tasks", "block", title).await });
    started.recv_timeout(LONG).expect("the handler runs");
    home.lock_in(&home.session);
    assert!(home.opens(PASSPHRASE));
    let prompt = home.asks_for_other_keys();
    assert_eq!(home.confirms(&prompt), Err(ApiError::StepUpFailed));
    open.send(()).expect("the handler waits");
    let ran = home.wizard.rooms.runtime.block_on(running);
    // It ran for longer than it may, perhaps, and then it wrote nothing. Whether it would was not known before.
    ran.expect("joined").expect("ran");
    // Its file is closed after that, and not before.
    let states = Arc::clone(execution.states());
    let deadline = std::time::Instant::now() + LONG;
    let partition = Partition::Member(member);
    while states
        .hold_locked(partition, [ModuleName::from_static("tasks")])
        .is_err()
    {
        assert!(std::time::Instant::now() < deadline, "the file stays open");
        std::thread::sleep(MOMENT);
    }
    assert_eq!(home.wrappers(), before);
    assert_eq!((home.intents(), home.changes_told()), (0, vec![]));
    assert!(home.opens(PASSPHRASE));
}

/// What a process that ended left in the log of a file is under the key that was given up: it keeps nobody out.
#[test]
fn a_log_under_the_former_key_goes_with_it() {
    let _alone = alone();
    let mut home = Home::locked("passphrase-log");
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    home.wizard.has_partitions(home.ella.member, true);
    let prompt = home.asks_for_other_keys();
    home.core().access.household().leave_copies_for_tests();
    home.confirms(&prompt).expect("changed");
    std::fs::write(home.tasks().wal_path(), b"what nobody can read").expect("written");
    home.starts_again();
    assert!(home.opens(NEXT));
    home.wizard.has_partitions(home.ella.member, true);
}

/// When `wrappers.db` cannot be read after the write, nobody says that nothing changed: the member would throw away the only
/// secret that opens their data.
#[test]
fn a_change_that_nothing_is_known_of_is_in_doubt() {
    let _alone = alone();
    let home = Home::locked("passphrase-doubt");
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    home.wizard.has_partitions(home.ella.member, true);
    let prompt = home.asks_for_other_keys();
    let blind = |is_blind| {
        let access = &home.core().access;
        access.state().changing.is_blind_for_tests(is_blind);
    };
    blind(true);
    assert_eq!(home.confirms(&prompt), Err(ApiError::StepUpInDoubt));
    assert!(home.copies().exists());
    blind(false);
    assert!(home.opens(NEXT));
    home.wizard.has_partitions(home.ella.member, true);
    assert!(!home.copies().exists());
}

/// The copies would fill the disk that everybody writes to. It is said before a secret is written down, and looked at again
/// before anybody is locked.
#[test]
fn a_disk_without_room_keeps_the_keys() {
    let _alone = alone();
    let home = Home::locked("passphrase-full");
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    home.wizard.has_partitions(home.ella.member, true);
    let before = home.wrappers();
    let household = home.core().access.household();
    household.has_free_for_tests(1);
    let refused = home.asks(PASSPHRASE, NEXT, true).map(drop);
    assert_eq!(refused, Err(ApiError::NoRoomForKeys));
    assert_eq!(home.core().access.state().changing.len(), 0);
    household.has_free_for_tests(u64::MAX);
    let prompt = home.asks_for_other_keys();
    household.has_free_for_tests(1);
    assert_eq!(home.confirms(&prompt), Err(ApiError::StepUpFailed));
    assert_eq!(home.minutes(), Some(HOUR));
    home.is_as_before(before);
}

/// Files that cannot be copied keep every key as it was, and the member is told that nothing changed.
#[test]
fn files_that_cannot_be_copied_keep_the_keys() {
    let _alone = alone();
    let home = Home::locked("passphrase-no-copy");
    let member = home.ella.member;
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    home.wizard.has_partitions(member, true);
    let (before, writes) = home.wrappers();
    let shown = home.asks_with_keys();
    let prompt = home.writes_down(&copied(&shown)).expect("kept");
    // A file where the directory of the copies is to be.
    let copies = home.core().data.join(format!("{member}.rekeyed"));
    std::fs::write(&copies, b"in the way").expect("written");
    assert_eq!(home.confirms(&prompt), Err(ApiError::StepUpFailed));
    assert_eq!(home.wrappers(), (before, writes));
    assert_eq!(home.changes_told(), []);
    std::fs::remove_file(&copies).expect("removed");
    assert!(home.opens(PASSPHRASE));
    home.wizard.has_partitions(member, true);
}
