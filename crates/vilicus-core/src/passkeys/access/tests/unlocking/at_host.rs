//! Story 9.4: root has a member type their passphrase at the host, through the service of the administration socket
//! (AC1 to AC4).

use vilicus_proto::admin::{AdminReply, AdminRequest};
use vilicus_proto::audit::AuditOutcome;
use vilicus_storage::{MemberRow, WrapperChange};
use vilicus_types::{ErrorCode, UNLOCK_WINDOW_MAX, UtcMillis};

use super::*;
use crate::keys::tests::secret_text;
use crate::member_keys::{
    HeldEnrollment, LastConfirmedVersion, add_member, admit_member, enroll, receive_household_key,
};
use crate::passkeys::access::unlocking::TOLD_FROM;
use crate::sockets::admin::AdminRefused;
use crate::strength::check_passphrase_strength;
use crate::unlock::{FirstFactor, UnlockGate, current_cost, passphrase_wrapper_change, prepare};

pub(super) const NOES: &str = "walnut harbour seventeen velvet compass";

impl Home {
    /// `member` with `passphrase` at the host: until when they are unlocked.
    fn at_host_for(
        &self,
        member: Id,
        passphrase: &str,
        minutes: u16,
    ) -> Result<UtcMillis, AdminRefused> {
        let service = self.wizard.admin_service();
        let asked = AdminRequest::Unlock { member, minutes };
        let answered = service.answer_to(asked, Some(secret_text(passphrase)));
        self.core().wait(answered).map(|reply| match reply {
            AdminReply::Unlocked { until } => until,
            other => panic!("{other:?}"),
        })
    }

    pub(in super::super) fn at_host(
        &self,
        passphrase: &str,
        minutes: u16,
    ) -> Result<UtcMillis, AdminRefused> {
        self.at_host_for(self.ella.member, passphrase, minutes)
    }

    fn found(&self, name: &str) -> Result<(Id, String, Option<UtcMillis>), AdminRefused> {
        let service = self.wizard.admin_service();
        let name = name.to_owned();
        let answered = self
            .core()
            .wait(service.answer(AdminRequest::FindMember { name }));
        answered.map(|reply| match reply {
            AdminReply::MemberFound(found) => (found.id, found.name, found.unlocked_until),
            other => panic!("{other:?}"),
        })
    }

    /// Has `id` in the household as `name`, without keys, from the next start of the Core.
    fn has_a_member(&mut self, id: Id, name: &str) {
        let row = MemberRow {
            id,
            name: name.to_owned(),
            language: Language::French,
            enrolled_at: UtcMillis::UNIX_EPOCH,
        };
        assert!(self.wizard.read(move |tables| tables.insert_member(&row)));
        self.starts_again();
    }

    /// Wraps the key of a new member under [`NOES`], and has them in the household with the key of the first member.
    pub(super) fn has_noe(&mut self) {
        self.has_noe_who(true);
    }

    /// Like [`has_noe`](Self::has_noe), and nobody gave them the key of the household unless they are `admitted`.
    pub(super) fn has_noe_who(&mut self, is_admitted: bool) {
        let core = self.core();
        let mut wrappers = Wrappers::open(&core.data).expect("opened");
        let (at, gate) = (core.access.0.clocks.read().wall, UnlockGate::new());
        let ella = self.ella.member;
        let factor = Some(FirstFactor::at_host(ella));
        let now = std::time::Instant::now();
        let prepared = prepare(&gate, ella, factor, PASSPHRASE, &wrappers, now).expect("theirs");
        let permit = core.wait(async { prepared.admission(tokio::time::sleep).await });
        let opened = prepared.unlock(permit.expect("a slot")).expect("opened");
        let last = LastConfirmedVersion::CoreDbLost;
        let received = receive_household_key(&wrappers, None, last, opened.opened());
        let (household_key, _) = received.expect("received");

        let mut held = HeldEnrollment::default();
        let added = add_member(&mut wrappers, &mut held, &household_key, None, noe(), at);
        let token = added.expect("added").token;
        let own = vilicus_crypto::MemberDek::generate(noe(), 1).expect("a key");
        let checked = check_passphrase_strength(NOES.to_owned()).expect("strong");
        let cost = current_cost().expect("cost");
        let permit = core.wait(async { admit_derivation(&cost, tokio::time::sleep).await });
        let wrapped: WrapperChange =
            passphrase_wrapper_change(permit.expect("a slot"), &own, &checked, at, new_id())
                .expect("wrapped");
        let wrapped = vec![wrapped];
        enroll(&mut wrappers, &mut held, None, token, &own, wrapped, at).expect("enrolled");
        if is_admitted {
            admit_member(&mut wrappers, &household_key, None, noe(), at).expect("admitted");
        }
        self.has_a_member(noe(), "No\u{e9}");
    }

    /// The end of a window of `minutes` that begins now.
    fn end_of(&self, minutes: u16) -> UtcMillis {
        let now = self.core().access.0.clocks.read().wall.as_millis();
        UtcMillis::from_millis(now + i64::from(minutes) * 60_000).expect("in range")
    }

    /// The unlock at the host, during whose derivation `happens` is done.
    pub(super) fn at_host_while(&self, happens: impl FnOnce()) -> Result<AdminReply, AdminRefused> {
        let core = self.core();
        let cost = crate::unlock::current_cost().expect("cost");
        let slots = [(); ARGON2ID_CONCURRENCY_LIMIT].map(|()| {
            let admitted = async { admit_derivation(&cost, tokio::time::sleep).await };
            core.wait(admitted).expect("a slot")
        });
        let service = self.wizard.admin_service();
        let asked = AdminRequest::Unlock {
            member: self.ella.member,
            minutes: HOUR,
        };
        let (runtime, member) = (&self.wizard.rooms.runtime, self.ella.member);
        let unlocked = in_flight(runtime, &core.access, member, async move {
            let typed = Some(secret_text(PASSPHRASE));
            service.answer_to(asked, typed).await
        });
        happens();
        drop(slots);
        self.wizard.rooms.runtime.block_on(unlocked)
    }
}

/// AC1, AC3: the passphrase of the member at the host opens their data, for as long as they say, and the pages of the
/// member learn of it, with the time that is left.
#[test]
fn a_member_unlocks_at_the_host() {
    let _alone = alone();
    let home = Home::locked("host-whole");
    let (core, member) = (home.core(), home.ella.member);
    let by = core.admitted(&home.session).expect("let in");
    let stream = core.access.open_stream(&by).expect("opened").stream;
    assert_eq!(home.found("Ella"), Ok((member, "Ella".to_owned(), None)));

    let end = home.end_of(HOUR);
    assert_eq!(home.at_host(PASSPHRASE, HOUR), Ok(end));
    let news = core.told(&[held(stream, 0)]);
    let changed = news.first().and_then(|news| news.changed.as_ref());
    let records = &changed.expect("the page is told").records;
    assert!(records.iter().any(|record| record.id == member));
    assert_eq!(home.minutes(), Some(HOUR));
    assert_eq!(home.found("Ella").map(|found| found.2), Ok(Some(end)));
    home.wizard.has_partitions(member, true);

    // Another end for the same window, sooner or later, and the browser locks what the host unlocked.
    core.clocks.pass(Duration::from_secs(10 * 60));
    assert_eq!(home.minutes(), Some(50));
    assert_eq!(home.at_host(PASSPHRASE, 30), Ok(home.end_of(30)));
    assert_eq!(home.minutes(), Some(30));
    assert_eq!(home.lock_in(&home.session), None);
    home.wizard.has_partitions(member, false);
}

/// AC1: the window has the bounds of the browser, and the end that is stored for it.
#[test]
fn the_window_of_the_host_is_that_of_the_browser() {
    let _alone = alone();
    let mut home = Home::locked("host-window");
    let longest = u16::try_from(UNLOCK_WINDOW_MAX.as_secs() / 60).expect("small");
    for minutes in [0, longest + 1, u16::MAX] {
        let refused = home.at_host(PASSPHRASE, minutes);
        assert_eq!(refused, Err(AdminRefused::WindowRefused), "{minutes}");
    }
    assert_eq!(home.minutes(), None);
    assert_eq!(home.at_host(PASSPHRASE, longest), Ok(home.end_of(longest)));
    let stored = |home: &Home| home.wizard.read(|tables| tables.deadlines()).len();
    assert_eq!(stored(&home), 1);
    home.starts_again();
    assert_eq!((home.minutes(), stored(&home)), (None, 0));
}

/// AC2: the passphrase of another adult opens nothing, on either side.
#[test]
fn the_passphrase_of_another_adult_opens_nothing() {
    let _alone = alone();
    let mut home = Home::locked("host-other-adult");
    home.has_noe();
    let wrong = Err(AdminRefused::WrongPassphrase);
    assert_eq!(home.at_host(NOES, HOUR), wrong);
    assert_eq!(home.at_host_for(noe(), PASSPHRASE, HOUR), wrong);
    assert_eq!(home.minutes(), None);
    assert_eq!(home.wizard.rooms.are_open(home.ella.member), [false; 2]);
    let left = |member| home.core().access.household().left(member);
    assert!(left(noe()).is_none());
    // Each has their own.
    home.core()
        .access
        .pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
    assert_eq!(home.at_host_for(noe(), NOES, HOUR), Ok(home.end_of(HOUR)));
    assert!(left(noe()).is_some());
    assert_eq!(home.minutes(), None);
    assert_eq!(home.at_host(PASSPHRASE, HOUR), Ok(home.end_of(HOUR)));
}

/// Whom root means is the member of that very name, however its accents are written, and nobody else.
#[test]
fn only_the_name_of_a_member_finds_them() {
    let _alone = alone();
    let mut home = Home::locked("host-name");
    home.has_a_member(noe(), "No\u{e9}");
    for typed in ["No\u{e9}", "Noe\u{301}", " No\u{e9} "] {
        let found = home.found(typed).map(|found| (found.0, found.1));
        assert_eq!(found, Ok((noe(), "No\u{e9}".to_owned())), "{typed:?}");
    }
    let nobody = Err(AdminRefused::NoSuchMember);
    for typed in ["", "ella", "El", "Ella Noe", PASSPHRASE] {
        assert_eq!(home.found(typed), nobody, "{typed:?}");
    }
    let stranger = home.at_host_for(new_id(), PASSPHRASE, HOUR);
    assert_eq!(stranger, Err(AdminRefused::NoSuchMember));
    // A second one of a name, and it says neither of them.
    home.has_a_member(new_id(), "Ella");
    assert_eq!(home.found("Ella"), Err(AdminRefused::SeveralMembers));
    assert!(home.found("No\u{e9}").is_ok());
}

/// AC3: each run has the entry of its command and, when a passphrase was looked at, one of the member. Neither says
/// anything of what was typed.
#[test]
fn every_run_at_the_host_is_recorded() {
    let _alone = alone();
    let home = Home::locked("host-entries");
    let (core, member) = (home.core(), home.ella.member);
    let before = core.writer.entries().len();
    home.found(PASSPHRASE).expect_err("nobody");
    home.found("Ella").expect("there");
    home.at_host(WRONG, HOUR).expect_err("wrong");
    core.access.pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
    home.at_host(PASSPHRASE, HOUR).expect("unlocked");
    let entries = core.writer.wait_for(before + 6).split_off(before);
    let done = |action: &str, of: Option<Id>| {
        let is_it = |entry: &&AuditEntry| entry.action.as_str() == action && entry.member == of;
        let found = entries.iter().filter(is_it);
        found.cloned().collect::<Vec<_>>()
    };
    let outcomes = |entries: &[AuditEntry]| -> Vec<AuditOutcome> {
        entries.iter().map(|entry| entry.outcome.clone()).collect()
    };
    let refused = |of: AdminRefused| AuditOutcome::Refused(of.code());
    // The entries of the command are about them, and nobody else is shown them (D209).
    assert_eq!(done("member.unlock_at_host", None), []);
    let commands = done("member.unlock_at_host", Some(member));
    let expected = [refused(AdminRefused::WrongPassphrase), AuditOutcome::Done];
    assert_eq!(outcomes(&commands), expected);
    let wrong = AuditOutcome::Refused(ErrorCode::from_static("unlock.wrong_passphrase"));
    let of_member = done("member.unlock_from_host", Some(member));
    assert_eq!(outcomes(&of_member), [wrong, AuditOutcome::Done]);
    // The member can tell them from what they did in a browser.
    assert_eq!(done("member.unlock", Some(member)), []);
    // The hash of a name, or of a passphrase that stands in its place, could be tried against.
    let mut searches = done("member.find", None);
    assert_eq!(outcomes(&searches), [refused(AdminRefused::NoSuchMember)]);
    let found = done("member.find", Some(member));
    assert_eq!(outcomes(&found), [AuditOutcome::Done]);
    searches.extend(found);
    for entry in &searches {
        assert_eq!(entry.parameters, hash_of(entry.id, &AdminRequest::Status));
    }
    // What the command says of itself is whom and for how long.
    let minutes = HOUR;
    for entry in &commands {
        let told = AdminRequest::Unlock { member, minutes };
        assert_eq!(entry.parameters, hash_of(entry.id, &told));
    }
}

/// AC4, D203: the tries at the host wait for one another, and hold no browser back; those of a browser do not hold the
/// host back.
#[test]
fn a_wrong_passphrase_at_the_host_holds_the_host_alone_back() {
    let _alone = alone();
    let home = Home::locked("host-delay");
    assert_eq!(
        home.at_host(WRONG, HOUR),
        Err(AdminRefused::WrongPassphrase)
    );
    home.holds_the_delays();
    // Not even the right one is looked at.
    let too_soon = Err(AdminRefused::PassphraseTooSoon);
    assert_eq!(home.at_host(PASSPHRASE, HOUR), too_soon);
    assert_eq!(home.unlock(PASSPHRASE, HOUR), Ok(Some(HOUR)));
    // What was right in the browser gives the host nothing back.
    assert_eq!(home.at_host(PASSPHRASE, HOUR), too_soon);
    home.lock_in(&home.session);

    // What was put off, and the delay itself.
    home.core()
        .access
        .pass_delays_for_tests(LONG * 60 + PASSPHRASE_BACKOFF_MAX);
    // It ends the delay of the host, which would be held with the next one.
    assert!(home.at_host(PASSPHRASE, HOUR).is_ok());
    home.lock_in(&home.session);
    assert_eq!(home.unlock(WRONG, HOUR), Err(ApiError::PassphraseRefused));
    home.holds_the_delays();
    assert_eq!(home.unlock(WRONG, HOUR), Err(ApiError::UnlockTooSoon));
    assert_eq!(home.at_host(PASSPHRASE, HOUR), Ok(home.end_of(HOUR)));
}

/// Another end for a window that lasts says whether it was chosen at the host, as an unlock does.
#[test]
fn another_end_says_where_it_was_chosen() {
    let _alone = alone();
    let home = Home::locked("host-extends");
    let member = home.ella.member;
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    home.at_host(PASSPHRASE, 30).expect("another end");
    home.unlock(PASSPHRASE, HOUR).expect("another end");
    let is_unlock = |action: &str| action.contains("unlock") && !action.ends_with("ended");
    let mut entries = home.wizard.entries_like(member, is_unlock, 5);
    entries.sort_unstable();
    // The first unlock is that of the enrollment, and the last entry that of the command itself.
    let expected = [
        "member.extend_unlock",
        "member.extend_unlock_from_host",
        "member.unlock",
        "member.unlock",
        "member.unlock_at_host",
    ];
    assert_eq!(entries, expected);
}

/// The adults are told of the member for whom several wrong passphrases in a row are typed at the host, and of no fewer.
#[test]
fn wrong_passphrases_in_a_row_at_the_host_are_told() {
    let _alone = alone();
    let home = Home::locked("host-alert");
    let member = home.ella.member;
    let alert = AdultsAlert::WrongPassphrasesAtHost { member }.into();
    let told = || home.core().alerts.times_of(&alert);
    let wrong = |times: u32| {
        for _ in 0..times {
            let access = &home.core().access;
            access.pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
            home.at_host(WRONG, HOUR).expect_err("wrong");
        }
    };
    wrong(TOLD_FROM - 1);
    // What is not looked at is no wrong one, and neither is that of a browser.
    home.holds_the_delays();
    home.at_host(WRONG, HOUR).expect_err("too soon");
    home.unlock(WRONG, HOUR).expect_err("wrong in the browser");
    assert_eq!(told(), 0);
    home.core()
        .access
        .pass_delays_for_tests(LONG * 60 + PASSPHRASE_BACKOFF_MAX);
    // A right one begins the count anew.
    home.at_host(PASSPHRASE, HOUR).expect("right");
    wrong(TOLD_FROM - 1);
    assert_eq!(told(), 0);
    wrong(2);
    assert_eq!(told(), 2);
}

/// D203: nothing but the delay counts the tries at the host, so they never cost a browser its passkey.
#[test]
fn tries_at_the_host_are_no_tries_of_a_session() {
    let _alone = alone();
    let home = Home::locked("host-tries");
    for _ in 0..=PASSPHRASE_TRIES {
        home.core()
            .access
            .pass_delays_for_tests(PASSPHRASE_BACKOFF_MAX);
        assert_eq!(
            home.at_host(WRONG, HOUR),
            Err(AdminRefused::WrongPassphrase)
        );
    }
    assert!(!home.is_unproven());
    home.core()
        .access
        .pass_delays_for_tests(PASSPHRASE_BACKOFF_BASE);
    let refused = home.at_host(PASSPHRASE, HOUR);
    assert_eq!(refused, Err(AdminRefused::PassphraseTooSoon));
    assert_eq!(home.unlock(WRONG, HOUR), Err(ApiError::PassphraseRefused));
}

/// The failures at the host fill no room of the entries of the browsers: those have theirs, however many came before.
#[test]
fn failures_at_the_host_take_no_entry_from_the_browsers() {
    let _alone = alone();
    let home = Home::locked("host-room");
    home.at_host(WRONG, HOUR).expect_err("wrong");
    home.holds_the_delays();
    for _ in 0..=ENTRIES_AT_ONCE {
        home.at_host(WRONG, HOUR).expect_err("too soon");
    }
    // A wrong one at the host has its entry all the same.
    home.core()
        .access
        .pass_delays_for_tests(LONG * 60 + PASSPHRASE_BACKOFF_MAX);
    home.at_host(WRONG, HOUR).expect_err("wrong");
    home.unlock(WRONG, HOUR).expect_err("wrong");
    let deadline = std::time::Instant::now() + LONG;
    let wrong = AuditOutcome::Refused(ErrorCode::from_static("unlock.wrong_passphrase"));
    let looked_at = || {
        let entries = home.core().writer.entries();
        let of_member = entries
            .iter()
            .filter(|entry| entry.member == Some(home.ella.member) && entry.outcome == wrong);
        of_member.count()
    };
    // Those of the host, and that of the browser.
    while looked_at() < 3 {
        assert!(std::time::Instant::now() < deadline, "no entry");
        std::thread::sleep(MOMENT);
    }
}

/// AC4, D208: one unlock of a member at a time at the host, and the limiter of the browsers.
#[test]
fn the_host_takes_its_turn_with_the_browsers() {
    let _alone = alone();
    let home = Home::locked("host-turn");
    let unlocked = home.at_host_while(|| {
        let refused = home.at_host(PASSPHRASE, HOUR);
        assert_eq!(refused, Err(AdminRefused::UnlockInFlight));
    });
    assert!(unlocked.is_ok(), "{unlocked:?}");
    home.lock_in(&home.session);

    // Nobody gives a slot back.
    let cost = crate::unlock::current_cost().expect("cost");
    let slots = [(); ARGON2ID_CONCURRENCY_LIMIT].map(|()| {
        let admitted = async { admit_derivation(&cost, tokio::time::sleep).await };
        home.core().wait(admitted).expect("a slot")
    });
    let busy = home.at_host(PASSPHRASE, HOUR);
    assert_eq!(busy, Err(AdminRefused::UnlockBusy));
    assert_eq!(home.minutes(), None);
    drop(slots);
    // It was no try: the next one does not wait.
    assert!(home.at_host(PASSPHRASE, HOUR).is_ok());
}

/// D208: a browser and the host that have the key at once leave one window, the one that `core.db` has, whose lock ends it.
#[test]
fn a_browser_and_the_host_at_once_leave_one_window() {
    let _alone = alone();
    let home = Home::locked("host-beside");
    let (core, member) = (home.core(), home.ella.member);
    for _ in 0..3 {
        let by = core.admitted(&home.session).expect("let in");
        let (access, service) = (core.access.clone(), home.wizard.admin_service());
        let request = AdminRequest::Unlock {
            member,
            minutes: HOUR,
        };
        let in_browser = core
            .runtime
            .spawn(async move { access.unlock(&by, asked(PASSPHRASE, HOUR)).await });
        let at_host = core.runtime.spawn(async move {
            let typed = Some(secret_text(PASSPHRASE));
            service.answer_to(request, typed).await
        });
        let (in_browser, at_host) =
            core.wait(async { (in_browser.await.expect("ran"), at_host.await.expect("ran")) });
        assert!(in_browser.is_ok(), "{in_browser:?}");
        assert!(at_host.is_ok(), "{at_host:?}");
        assert_eq!(home.wizard.read(|tables| tables.deadlines()).len(), 1);
        assert_eq!(home.lock_in(&home.session), None);
        let deadline = std::time::Instant::now() + LONG;
        while !home.wizard.read(|tables| tables.deadlines()).is_empty()
            || home.wizard.rooms.are_open(member) != [false, false]
        {
            assert!(std::time::Instant::now() < deadline, "a window is left");
            std::thread::sleep(MOMENT);
        }
    }
}

/// A lock that comes while the passphrase is looked at wins, as over a browser.
#[test]
fn a_lock_wins_over_the_host() {
    let _alone = alone();
    let home = Home::locked("host-lock");
    for is_unlocked in [false, true] {
        if is_unlocked {
            assert!(home.at_host(PASSPHRASE, HOUR).is_ok());
        }
        let refused = home.at_host_while(|| assert_eq!(home.lock_in(&home.session), None));
        assert_eq!(refused, Err(AdminRefused::LockedMeanwhile));
        assert_eq!(home.minutes(), None);
    }
}

/// AC4, D121: the household key is confirmed before it is used, and every adult is told of an older one.
#[test]
fn the_host_opens_nothing_with_keys_that_were_put_back() {
    let _alone = alone();
    let home = Home::locked("host-older");
    let member = home.ella.member;
    let core_db = home.core().core_db.get().expect("open");
    let raised = core_db.raise_confirmed_version(member, 2);
    home.core().wait(raised).expect("raised");
    let refused = home.at_host(PASSPHRASE, HOUR);
    assert_eq!(refused, Err(AdminRefused::KeysRefused));
    assert_eq!(home.minutes(), None);
    assert_eq!(home.wizard.rooms.are_open(member), [false, false]);
    let is_older = |alert: &Alert| {
        matches!(
            alert,
            Alert::EveryAdult(AdultsAlert::MemberKeyRefused { .. })
        )
    };
    let raised = home.raised();
    assert!(raised.iter().any(is_older), "{raised:?}");
}

/// A member unlocks at the host while the audit writer is away, as in a browser, and the entries come later.
#[test]
fn a_member_unlocks_at_the_host_while_the_writer_is_away() {
    let _alone = alone();
    let mut home = Home::locked("host-away");
    // The bootstrap keeps the connection it has.
    home.core().writer.serve_in_parallel();
    home.wizard.crash_beside(SPOOLING);
    home.session = home.sign_in();
    let member = home.ella.member;
    home.core().writer.set(Mode::Leaves);
    assert!(home.found("Ella").is_ok());
    assert_eq!(home.at_host(PASSPHRASE, HOUR), Ok(home.end_of(HOUR)));
    assert_eq!(home.minutes(), Some(HOUR));
    home.core().writer.set(Mode::Records);
    let is_unlock = |action: &str| action == "member.unlock_from_host";
    home.wizard.entries_like(member, is_unlock, 1);
    let deadline = std::time::Instant::now() + LONG;
    let is_there = || {
        let entries = home.core().writer.entries();
        let mut actions = entries.iter().map(|entry| entry.action.as_str());
        actions.any(|action| action == "member.unlock_at_host")
    };
    while !is_there() {
        assert!(std::time::Instant::now() < deadline, "no entry");
        std::thread::sleep(MOMENT);
    }
}

/// A command that came without its secret does nothing.
#[test]
fn no_unlock_without_a_passphrase() {
    let _alone = alone();
    let home = Home::locked("host-bare");
    let asked = AdminRequest::Unlock {
        member: home.ella.member,
        minutes: HOUR,
    };
    let answered = home.wizard.admin_service();
    let answered = home.core().wait(answered.answer(asked));
    assert_eq!(answered, Err(AdminRefused::NoSecret));
    assert_eq!(home.at_host("", HOUR), Err(AdminRefused::WrongPassphrase));
    assert_eq!(home.minutes(), None);
}
