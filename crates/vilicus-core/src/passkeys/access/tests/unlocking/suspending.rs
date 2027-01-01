//! Story 9.10: a member is suspended at the host, all at once (AC1 to AC5).

use std::sync::atomic::{AtomicU32, Ordering};

use vilicus_proto::admin::{AdminReply, AdminRequest, HostMember, MemberToSuspend};
use vilicus_proto::health::InstanceHealth;
use vilicus_proto::plugin_state::{StateName, StateReply, StateRequest};

use super::at_host::NOES;
use super::*;
use crate::deadlines::UnlockWindowLength;
use crate::instances::tests::{Host, eventually};
use crate::instances::{Instance, NotStarted};
use crate::keys::tests::secret_text;
use crate::passkeys::access::suspending::CannotSuspend;
use crate::passkeys::access::unlocking::TOLD_FROM;
use crate::passkeys::ceremony::SUSPENDED;
use crate::plugin_state::{PluginStates, StateRefused};
use crate::record::Consumed;
use crate::sockets::admin::{AdminRefused, AdminService};
use crate::sockets::{Connection, Peer};
use crate::tokens::tests::grant;
use crate::tokens::{Ask, NotIssued, Process};

mod listing;
mod own_devices;

const OF_NOE: u8 = 7;

impl Home {
    /// Ella is signed in and locked, and noe is an adult beside them, who has a passkey and no keys.
    fn of_two(label: &str) -> (Self, SoftPasskey) {
        let home = Self::locked(label);
        let of_noe = home.joins(noe(), "Noe");
        (home, of_noe)
    }

    fn joins(&self, member: Id, name: &str) -> SoftPasskey {
        let name = name.to_owned();
        let is_new = self.wizard.read(move |tables| {
            let mut row = tables.members()?.remove(0);
            (row.id, row.name) = (member, name);
            tables.insert_member(&row)
        });
        assert!(is_new);
        self.core().register(member, OF_NOE)
    }

    fn admin(&self) -> AdminService {
        self.wizard.admin_service()
    }

    /// `vilicus member suspend`, as the Core answers it.
    fn suspend(&self, asked: MemberToSuspend, passphrase: &str) -> Result<(), AdminRefused> {
        let (admin, request) = (self.admin(), AdminRequest::SuspendMember(asked));
        let answer = admin.answer_to(request, Some(secret_text(passphrase)));
        match self.core().wait(answer) {
            Ok(AdminReply::MemberSuspended) => Ok(()),
            Err(refused) => Err(refused),
            other => panic!("{other:?}"),
        }
    }

    fn suspended(&self) -> Vec<Id> {
        self.wizard.read(|tables| tables.suspended_members())
    }

    fn health(&self) -> InstanceHealth {
        let request = AdminRequest::Health {
            is_at_terminal: true,
        };
        match self.core().wait(self.admin().answer(request)) {
            Ok(AdminReply::Health(health)) => *health,
            other => panic!("{other:?}"),
        }
    }

    /// What is stored of the suspension of `asked`, after the passphrase: for what is under way at that moment.
    fn stores(
        &self,
        asked: MemberToSuspend,
    ) -> impl Future<Output = Result<(), CannotSuspend>> + use<> {
        let (access, owed) = (self.core().access.clone(), self.wizard.made.entry());
        async move { access.store_suspension(asked, owed).await }
    }

    /// Queues `first` and `second` at the writer of `core.db` in this order, and has both end beside each other: each may
    /// hold what the other waits for.
    fn in_this_order<A, B>(&self, first: A, second: B) -> (A::Output, B::Output)
    where
        A: Future<Output: Send> + Send + 'static,
        B: Future<Output: Send> + Send + 'static,
    {
        let core = self.core();
        let (mut first, mut second) = (Box::pin(first), Box::pin(second));
        let release = core.hold_the_writer();
        {
            let _runtime = core.runtime.enter();
            assert!(is_waiting(first.as_mut()));
            assert!(is_waiting(second.as_mut()));
        }
        drop(release);
        let (first, second) = (core.runtime.spawn(first), core.runtime.spawn(second));
        core.wait(async { (first.await.expect("ran"), second.await.expect("ran")) })
    }

    fn audited(&self, action: &str) -> Vec<AuditEntry> {
        let mut entries = self.core().writer.entries();
        entries.retain(|entry| entry.action.as_str() == action);
        entries
    }

    /// Waits for the last entry of `action` to be a refusal of a suspended member, and gives whose it is.
    fn refusal_of(&self, action: &str) -> Option<Id> {
        let deadline = std::time::Instant::now() + LONG;
        loop {
            let entries = self.audited(action);
            if let Some(last) = entries.last()
                && let AuditOutcome::Refused(code) = &last.outcome
                && code.as_str() == SUSPENDED
            {
                return last.member;
            }
            assert!(std::time::Instant::now() < deadline, "{entries:?}");
            std::thread::sleep(MOMENT);
        }
    }
}

/// A plugin, and a connection of it that was verified.
fn plugin_peer() -> (Arc<Instance>, Arc<Connection>) {
    let instance = Instance::plugin("double", crate::tokens::tests::id(90));
    let instance = Arc::new(instance.expect("a plugin"));
    let peer = Peer::Unit(instance.unit().clone());
    (instance, Arc::new(Connection::new(peer)))
}

fn by(member: Id, by: Id) -> MemberToSuspend {
    MemberToSuspend {
        member,
        by,
        leaves_nobody: false,
    }
}

/// AC1, AC2 and AC4: with their own passphrase, everything of a member ends at once, and what is theirs stays. Every
/// adult is told, and they too.
#[test]
fn everything_ends_at_once_and_the_keys_stay() {
    let _alone = alone();
    let (home, of_noe) = Home::of_two("suspend-whole");
    let (core, member) = (home.core(), home.ella.member);
    let noe_in = core.login(&of_noe);
    let second = core.pair(member).expect("paired");
    let elsewhere = home.sign_in_on(&second);
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    home.wizard.has_partitions(member, true);
    let path = core.data.join("wrappers.db");
    let keys = std::fs::read(&path).expect("read");
    let kept = move |tables: &CoreTables<'_>| {
        let passkeys = tables.passkeys()?;
        let of_them = passkeys.iter().filter(|row| row.member == member).count();
        Ok((of_them, tables.household_key_version(member)?))
    };
    let before = home.wizard.read(kept);

    assert_eq!(home.suspend(by(member, member), PASSPHRASE), Ok(()));
    // Before anything else is waited for.
    assert_eq!(home.wizard.rooms.are_open(member), [false, false]);
    assert!(core.session(&home.session).is_err() && core.session(&elsewhere).is_err());
    assert_eq!(home.suspended(), [member]);
    let left = home.wizard.read(move |tables| {
        let devices = tables.devices()?;
        let of_them = devices.iter().filter(|row| row.member == member).count();
        Ok((of_them, tables.deadlines()?.len()))
    });
    assert_eq!(left, (0, 0));
    assert_eq!(home.wizard.read(kept), before);
    assert_eq!(std::fs::read(&path).expect("read"), keys);
    assert!(core.session(&noe_in).is_ok());

    let entries = home.audited("member.suspend");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].member, Some(member));
    assert_eq!(entries[0].identifiers.as_slice(), [member]);
    assert_eq!(entries[0].outcome, AuditOutcome::Done);
    let queued = core.wait(core.core_db.get().expect("open").alerts());
    let told = queued.expect("read").into_iter().find_map(|one| {
        let Alert::EveryAdult(alert) = one.alert else {
            return None;
        };
        matches!(alert, AdultsAlert::MemberSuspended { .. }).then_some(alert)
    });
    let Some(AdultsAlert::MemberSuspended {
        member: whom,
        by: who,
        passkeys,
        devices,
        ..
    }) = told
    else {
        panic!("nobody is told");
    };
    assert_eq!((whom, who, passkeys, devices), (member, member, 1, 2));
    let recipients = home.wizard.read(queue::adults);
    assert!(recipients.contains(&member) && recipients.contains(&noe()));

    let members = home.health().kept.expect("read").members;
    let suspended: Vec<_> = members
        .iter()
        .map(|one| (one.name.as_deref(), one.is_suspended, one.is_unlocked))
        .collect();
    assert_eq!(
        suspended,
        [(Some("Ella"), true, false), (Some("Noe"), false, false)]
    );
    let listed = core.wait(home.admin().answer(AdminRequest::Members));
    let Ok(AdminReply::Members(listed)) = listed else {
        panic!("{listed:?}");
    };
    let shown = |one: &HostMember| (one.id, one.is_suspended, one.is_adult);
    let listed: Vec<_> = listed.iter().map(shown).collect();
    assert_eq!(listed, [(member, true, false), (noe(), false, true)]);
}

/// Story 10.13 (D111): the plugins of a suspended member end as at a lock, and none starts again. One of the household
/// goes on.
#[test]
fn the_plugins_of_a_suspended_member_end() {
    let _alone = alone();
    let (home, _of_noe) = Home::of_two("suspend-plugins");
    let (core, member) = (home.core(), home.ella.member);
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    home.wizard.has_partitions(member, true);
    let household = core.access.household().clone();
    let (host, states) = (
        Host::for_members_of(household.clone()),
        PluginStates::new(household, core.access.tokens().clone()),
    );
    let id = crate::tokens::tests::id;
    let own = Instance::plugin_of("of-ella", id(91), member).expect("a name");
    let shared = Instance::plugin("of-all", id(92)).expect("a name");
    for one in [&own, &shared] {
        host.start(one).expect("started");
    }
    let mut open = host.greeted(&own);
    let names = || {
        let plugin = own.owned_plugin().expect("a plugin");
        let asked = states.act(plugin, StateRequest::Names, Consumed::NOTHING);
        core.wait(asked).map(|(reply, _)| reply)
    };
    assert_eq!(names(), Ok(StateReply::Names(Vec::<StateName>::new())));

    assert_eq!(home.suspend(by(member, member), PASSPHRASE), Ok(()));
    assert!(open.is_closed());
    eventually("it runs on", || !host.runs(&own));
    assert!(matches!(host.start(&own), Err(NotStarted::OwnerLocked)));
    assert_eq!(names(), Err(StateRefused::OwnerLocked));
    assert!(host.runs(&shared));
    host.greeted(&shared);
}

/// AC1: another adult suspends a member, and nobody is without the right passphrase. Each try has its entry, which
/// names whom it was about and whose passphrase it was to be, and is nobody's until one is right.
#[test]
fn an_adult_suspends_another_with_their_passphrase_alone() {
    let _alone = alone();
    let (home, of_noe) = Home::of_two("suspend-other");
    let member = home.ella.member;
    let noe_in = home.core().login(&of_noe);
    let wrong = home.suspend(by(noe(), member), WRONG);
    assert_eq!(wrong, Err(AdminRefused::WrongPassphrase));
    home.holds_the_delays();
    let early = home.suspend(by(noe(), member), PASSPHRASE);
    assert_eq!(early, Err(AdminRefused::PassphraseTooSoon));
    // Whoever guesses at the host holds no browser back.
    assert_eq!(home.unlock(PASSPHRASE, HOUR), Ok(Some(HOUR)));
    // Noe has no keys: nothing shows that it is theirs.
    let without = home.suspend(by(member, noe()), PASSPHRASE);
    assert_eq!(without, Err(AdminRefused::KeysRefused));
    assert_eq!(home.suspended(), []);
    assert!(home.core().session(&noe_in).is_ok());
    let entries = home.audited("member.suspend");
    let of: Vec<_> = entries
        .iter()
        .map(|one| (one.member, one.identifiers.as_slice().to_vec()))
        .collect();
    let tried = |about, by| (None, vec![about, by]);
    let of_ella = tried(noe(), member);
    assert_eq!(of, [of_ella.clone(), of_ella, tried(member, noe())]);
    assert!(entries.iter().all(|one| one.outcome != AuditOutcome::Done));
    // Story 11.10: whom it was about reads of it in the audit log, and not whoever's passphrase it was to be.
    let readers = |entry: &AuditEntry| [member, noe()].map(|reader| entry.concerns(reader));
    let read: Vec<_> = entries.iter().map(readers).collect();
    assert_eq!(read, [[false, true], [false, true], [true, false]]);

    // The delay of the wrong one too, which a fast host has yet to wait for.
    home.core().access.pass_delays_for_tests(LONG * 61);
    assert_eq!(home.suspend(by(noe(), member), PASSPHRASE), Ok(()));
    assert_eq!(home.suspended(), [noe()]);
    assert!(home.core().session(&noe_in).is_err());
    // Ella goes on as before.
    assert_eq!(home.minutes(), Some(HOUR));
    let last = home.audited("member.suspend").pop().expect("recorded");
    assert_eq!(last.member, Some(member));
    assert_eq!(last.identifiers.as_slice(), [noe()]);
    // Both read of one that is done, and nobody else.
    assert_eq!(readers(&last), [true, true]);
    assert!(!last.concerns(Id::new_v7(noon(), [9; 10]).expect("an id")));
}

/// The passphrase of a wrapper that somebody put back, or into the file, proves nothing: its key has to open the
/// household's.
#[test]
fn a_wrapper_that_does_not_open_the_household_suspends_nobody() {
    let _alone = alone();
    let (home, _) = Home::of_two("suspend-planted");
    let member = home.ella.member;
    let raised = home.core().core_db.get().expect("open");
    let raised = raised.raise_confirmed_version(member, 2);
    home.core().wait(raised).expect("raised");
    let refused = home.suspend(by(noe(), member), PASSPHRASE);
    assert_eq!(refused, Err(AdminRefused::KeysRefused));
    assert_eq!(home.suspended(), []);
}

/// Who may, and whom, is asked before the passphrase and again as it is stored.
#[test]
fn who_may_suspend_whom_is_what_core_db_says_then() {
    let _alone = alone();
    let (home, _) = Home::of_two("suspend-who");
    let (core, ella) = (home.core(), home.ella.member);
    let stranger = new_id();
    let administrator = home.wizard.made.row().member;
    let refused = |asked: MemberToSuspend, why: AdminRefused| {
        // A wrong passphrase would be told otherwise.
        assert_eq!(home.suspend(asked, WRONG), Err(why), "{asked:?}");
        let stored = core.wait(home.stores(asked));
        assert_eq!(stored.map_err(AdminRefused::from), Err(why), "{asked:?}");
    };
    for member in [stranger, administrator] {
        refused(by(member, ella), AdminRefused::NoSuchMember);
        refused(by(ella, member), AdminRefused::NoSuchMember);
    }
    // Each suspends the other, and the passphrase of both was right: the first who is stored wins.
    assert_eq!(core.wait(home.stores(by(noe(), ella))), Ok(()));
    refused(by(ella, noe()), AdminRefused::MemberSuspended);
    refused(by(noe(), ella), AdminRefused::MemberSuspended);
    // Ella is the last one.
    refused(by(ella, ella), AdminRefused::LastAdult);
    assert_eq!(home.suspended(), [noe()]);
    let last = MemberToSuspend {
        leaves_nobody: true,
        ..by(ella, ella)
    };
    assert_eq!(home.suspend(last, PASSPHRASE), Ok(()));
    assert_eq!(home.suspended(), [noe(), ella]);
}

/// AC5: a login that waits for the writer opens no session, whichever of the two is stored first.
#[test]
fn a_login_under_way_opens_no_session() {
    let _alone = alone();
    let under_way = |home: &Home| {
        let core = home.core();
        let device = core.pair(home.ella.member).expect("paired");
        let login = login_for(&core.begin_login(), &home.ella.soft, core.proof_of(&device));
        let access = core.access.clone();
        async move { access.login(&login).await.map(drop) }
    };
    let is_out = |home: &Home| home.core().access.state().sessions.times().is_empty();

    let (home, _) = Home::of_two("suspend-login-before");
    let member = home.ella.member;
    let (login, suspension) = (under_way(&home), home.stores(by(member, member)));
    // The passkey was good and its counter is stored, and the sessions ended since.
    let (_, stored) = home.in_this_order(login, suspension);
    assert_eq!(stored, Ok(()));
    assert!(is_out(&home));

    // The row alone, with nothing else of a suspension: what refuses is the job that checks the passkey.
    let (home, _) = Home::of_two("suspend-login-after");
    let member = home.ella.member;
    home.core().logout(&home.session);
    let (login, core_db) = (under_way(&home), Arc::clone(&home.core().core_db));
    let row = async move {
        let core_db = core_db.get().expect("open");
        core_db
            .transaction(move |tables, at| tables.suspend_member(member, at))
            .await
    };
    let (stored, answer) = home.in_this_order(row, login);
    assert!(stored.expect("stored"));
    assert_eq!(answer, Err(ApiError::LoginRefused));
    assert_eq!(home.refusal_of("member.login"), Some(member));
    assert!(is_out(&home));
}

/// AC5: nor is a passkey stored, and none is begun after it.
#[test]
fn a_registration_under_way_stores_no_passkey() {
    let _alone = alone();
    let (home, _) = Home::of_two("suspend-registration");
    let (core, member) = (home.core(), home.ella.member);
    let count = || {
        let read = move |tables: &CoreTables<'_>| {
            let passkeys = tables.passkeys()?;
            Ok(passkeys.iter().filter(|row| row.member == member).count())
        };
        home.wizard.read(read)
    };
    let register = |number| {
        let mut soft = SoftPasskey::new(INSTANCE, number);
        let prompt = core.wait(core.access.begin_registration(member));
        let prompt = prompt.expect("begun");
        soft.user_handle = prompt.user_handle;
        let created = soft.create(prompt.challenge.as_bytes());
        let access = core.access.clone();
        async move {
            let (data, object) = (&created.client_data, &created.attestation_object);
            access.finish_registration(&prompt.id, data, object).await
        }
    };
    let under_way = register(8);
    let (stored, answer) = home.in_this_order(home.stores(by(member, member)), under_way);
    assert_eq!(stored, Ok(()));
    // It was begun before the sessions ended.
    assert_eq!(answer, Err(ApiError::RegistrationExpired));
    // One that somebody begins after is refused where it is stored.
    let after = core.wait(register(9));
    assert_eq!(after, Err(ApiError::RegistrationRefused));
    assert_eq!(home.refusal_of("member.add_passkey"), Some(member));
    assert_eq!(count(), 1);
}

/// AC3: whatever they try after it is refused, and recorded each time.
#[test]
fn a_suspended_member_comes_in_nowhere() {
    let _alone = alone();
    let (home, _) = Home::of_two("suspend-after");
    let (core, member) = (home.core(), home.ella.member);
    // As a page that was open has them, and the devices as they were.
    let admitted = core.admitted(&home.session).expect("let in");
    let before = home.wizard.read(Known::read);
    assert_eq!(home.suspend(by(member, member), PASSPHRASE), Ok(()));
    let login = || {
        let device = core.proof_of(&home.ella.device);
        let login = login_for(&core.begin_login(), &home.ella.soft, device);
        core.wait(core.access.login(&login)).map(drop)
    };
    assert_eq!(login(), Err(ApiError::DeviceNotPaired));
    assert_eq!(core.pair(member).map(drop), Err(ApiError::DeviceRefused));
    assert_eq!(home.refusal_of("member.add_device"), Some(member));
    let unlocked = core.wait(core.access.unlock(&admitted, asked(PASSPHRASE, HOUR)));
    assert!(unlocked.is_err());
    assert_eq!(home.wizard.rooms.are_open(member), [false, false]);

    *core.wait(core.access.known()).expect("read") = before;
    assert_eq!(login(), Err(ApiError::LoginRefused));
    assert_eq!(home.refusal_of("member.login"), Some(member));
}

/// A step-up that they were asked for before does not run, whichever is stored first.
#[test]
fn a_step_up_under_way_does_nothing_after_it() {
    let _alone = alone();
    let (home, _) = Home::of_two("suspend-step-up");
    let (core, member) = (home.core(), home.ella.member);
    let prompt = core.pay(&home.session, 5).expect("asked");
    let confirmed = confirm(&prompt, &home.ella.soft);
    let by_them = core.admitted(&home.session).expect("let in");
    let access = core.access.clone();
    let step_up = async move { access.step_up(&by_them, &confirmed, call()).await };
    let (stored, answer) = home.in_this_order(home.stores(by(member, member)), step_up);
    assert_eq!(stored, Ok(()));
    assert!(answer.is_err());
    assert_eq!(core.ran(), []);
}

/// AC2: an unlock whose passphrase is looked at while the suspension is stored opens nothing, and one that waits for the
/// writer behind it is refused there.
#[test]
fn an_unlock_under_way_opens_nothing() {
    let _alone = alone();
    let (home, _) = Home::of_two("suspend-unlock");
    let member = home.ella.member;
    let refused = home.unlock_while(&home.session, || {
        let stored = home.core().wait(home.stores(by(member, member)));
        assert_eq!(stored, Ok(()));
    });
    assert!(refused.is_err());
    assert_eq!(home.wizard.rooms.are_open(member), [false, false]);
    let deadlines = home.wizard.read(|tables| tables.deadlines());
    assert!(deadlines.is_empty(), "{deadlines:?}");
}

/// The window of a suspended member is not even stored, however it is asked for.
#[test]
fn no_window_is_stored_for_a_suspended_member() {
    let _alone = alone();
    let (home, _) = Home::of_two("suspend-window");
    let member = home.ella.member;
    assert_eq!(home.core().wait(home.stores(by(member, member))), Ok(()));
    let core_db = home.core().core_db.get().expect("open");
    let length = UnlockWindowLength::new(UNLOCK_WINDOW_DEFAULT).expect("a length");
    let started = core_db.start_unlock_window(member, length, home.wizard.made.entry(), None);
    let refused = home.core().wait(started).map(drop);
    assert!(
        matches!(refused, Err(CoreDbError::MemberSuspended)),
        "{refused:?}"
    );
    let deadlines = home.wizard.read(|tables| tables.deadlines());
    assert!(deadlines.is_empty(), "{deadlines:?}");
}

/// An unlocked member whose suspension is stored by another adult is locked as the command answers, and their unlock
/// that was extended meanwhile is over.
#[test]
fn an_unlocked_member_is_locked_when_the_command_answers() {
    let _alone = alone();
    let (home, _) = Home::of_two("suspend-unlocked");
    let member = home.ella.member;
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    home.wizard.has_partitions(member, true);
    let refused = home.unlock_while(&home.session, || {
        let stored = home.core().wait(home.stores(by(member, noe())));
        assert_eq!(stored, Ok(()));
        assert_eq!(home.wizard.rooms.are_open(member), [false, false]);
    });
    assert!(refused.is_err());
    assert_eq!(home.wizard.rooms.are_open(member), [false, false]);
    let ended = |action: &str| action == "member.unlock_ended";
    // The one of their enrollment ended as the Core started again.
    assert_eq!(home.wizard.entries_like(member, ended, 2).len(), 2);
}

/// AC1: an adult who has the keys of the household suspends the first member, who is unlocked and signed in.
#[test]
fn another_adult_with_keys_of_their_own_suspends_the_first_member() {
    let _alone = alone();
    let mut home = Home::locked("suspend-by-noe");
    home.has_noe();
    home.core().register(noe(), OF_NOE);
    let member = home.ella.member;
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    home.wizard.has_partitions(member, true);
    assert_eq!(home.suspend(by(member, noe()), NOES), Ok(()));
    assert_eq!(home.wizard.rooms.are_open(member), [false, false]);
    assert!(home.core().session(&home.session).is_err());
    assert_eq!(home.suspended(), [member]);
    let last = home.audited("member.suspend").pop().expect("recorded");
    assert_eq!(last.member, Some(noe()));
    assert_eq!(last.identifiers.as_slice(), [member]);
}

/// Story 10.2, AC6: the call that a component makes for the member as they are suspended ends, and they get no token
/// after it, from this Core or the next one.
#[test]
fn nothing_acts_for_a_suspended_member() {
    let _alone = alone();
    let (mut home, _) = Home::of_two("suspend-tokens");
    let (ella, suspended) = (home.ella.member, noe());
    {
        let (core, tokens) = (home.core(), home.core().access.tokens().clone());
        let (instance, connection) = plugin_peer();
        let (held, mut to_give) = tokens.hold(&instance, &connection, &Process::default());
        held.issue(grant(suspended)).expect("issued");
        let token = to_give.try_recv().expect("given to the peer");
        let admitted = tokens.admit(&instance, &connection, Some(&token), Ask::Call);
        let admission = core.wait(admitted).expect("admitted");
        let call = begun(&home.wizard.rooms.runtime, async move {
            admission.hold(std::future::pending::<()>()).await
        });
        assert_eq!(core.wait(home.stores(by(suspended, ella))), Ok(()));
        let ended = core.wait(call).expect_err("revoked");
        assert_eq!(ended.code.as_str(), "token.revoked");
        let refused = held.issue(grant(suspended));
        assert_eq!(refused, Err(NotIssued::Suspended));
        held.issue(grant(ella)).expect("for the other");
    }
    home.starts_again();
    let tokens = home.core().access.tokens();
    let (instance, connection) = plugin_peer();
    let (held, _to_give) = tokens.hold(&instance, &connection, &Process::default());
    let refused = held.issue(grant(suspended));
    assert_eq!(refused, Err(NotIssued::Suspended));
    held.issue(grant(ella)).expect("for the other");
}

/// Whoever guesses by this command is told of as at an unlock there, in one count with it.
#[test]
fn guesses_by_a_suspension_are_told() {
    let _alone = alone();
    let (home, _) = Home::of_two("suspend-guesses");
    let member = home.ella.member;
    let alert = AdultsAlert::WrongPassphrasesAtHost { member }.into();
    for _ in 1..TOLD_FROM {
        let wrong = home.at_host(WRONG, HOUR);
        assert_eq!(wrong, Err(AdminRefused::WrongPassphrase));
        let access = &home.core().access;
        access.pass_delays_for_tests(vilicus_types::PASSPHRASE_BACKOFF_MAX);
    }
    assert_eq!(home.core().alerts.times_of(&alert), 0);
    let wrong = home.suspend(by(noe(), member), WRONG);
    assert_eq!(wrong, Err(AdminRefused::WrongPassphrase));
    assert_eq!(home.core().alerts.times_of(&alert), 1);
}

/// Review F2: the passphrase of a member who does not have the key of the household suspends nobody.
#[test]
fn somebody_without_the_key_of_the_household_suspends_nobody() {
    let _alone = alone();
    let mut home = Home::locked("suspend-not-admitted");
    home.has_noe_who(false);
    home.core().register(noe(), OF_NOE);
    let refused = home.suspend(by(home.ella.member, noe()), NOES);
    // `core.db` has no addition of theirs, so that the key is missing is a change behind the back of the Core (D204).
    assert_eq!(refused, Err(AdminRefused::KeysRefused));
    assert_eq!(home.suspended(), []);
}

/// Review F1: whoever has the account and the passphrase unlocks again and again in a browser, and keeps neither the
/// suspension nor an unlock at the host out.
#[test]
fn a_browser_that_unlocks_in_a_loop_keeps_root_out_of_nothing() {
    let _alone = alone();
    let (home, _) = Home::of_two("suspend-loop");
    let (core, member) = (home.core(), home.ella.member);
    let by_them = core.admitted(&home.session).expect("let in");
    let (access, count) = (core.access.clone(), Arc::new(AtomicU32::new(0)));
    let counted = Arc::clone(&count);
    // It ends with the session, which the suspension ends.
    let looping = core.runtime.spawn(async move {
        while access
            .unlock(&by_them, asked(PASSPHRASE, HOUR))
            .await
            .is_ok()
        {
            counted.fetch_add(1, Ordering::SeqCst);
        }
    });
    let deadline = std::time::Instant::now() + LONG;
    while count.load(Ordering::SeqCst) == 0 {
        assert!(std::time::Instant::now() < deadline, "no unlock");
        std::thread::sleep(MOMENT);
    }
    for _ in 0..3 {
        let unlocked = home.at_host(PASSPHRASE, HOUR);
        assert!(unlocked.is_ok(), "{unlocked:?}");
    }
    assert_eq!(home.suspend(by(member, member), PASSPHRASE), Ok(()));
    core.wait(looping).expect("ran");
    assert_eq!(home.wizard.rooms.are_open(member), [false, false]);
}

/// Hostile test of the review: a login, an unlock, a passkey and a device beside a suspension at varying moments. What is
/// stored first is ended, and what comes second is refused.
#[test]
fn nothing_is_left_of_what_runs_beside_a_suspension() {
    let _alone = alone();
    for round in 0..8_u64 {
        let (home, _) = Home::of_two(&format!("suspend-beside-{round}"));
        let (core, member) = (home.core(), home.ella.member);
        if round % 2 == 0 {
            home.unlock(PASSPHRASE, HOUR).expect("unlocked");
        }
        let by_them = core.admitted(&home.session).expect("let in");
        let device = core.pair(member).expect("paired");
        let login = login_for(&core.begin_login(), &home.ella.soft, core.proof_of(&device));
        let mut soft = SoftPasskey::new(INSTANCE, 9);
        let prompt = core
            .wait(core.access.begin_registration(member))
            .expect("begun");
        soft.user_handle = prompt.user_handle;
        let created = soft.create(prompt.challenge.as_bytes());
        let third = SoftDevice::new();
        let proof = third.sign(&possession_bytes(CONTEXT, third.public_key()));
        let [a, b, c, d] = [(); 4].map(|()| core.access.clone());
        let suspension = home.stores(by(member, member));
        let suspended = core.wait(async move {
            let tasks = [
                tokio::spawn(async move { drop(a.login(&login).await) }),
                tokio::spawn(async move {
                    drop(b.unlock(&by_them, asked(PASSPHRASE, HOUR)).await);
                }),
                tokio::spawn(async move {
                    let (data, object) = (&created.client_data, &created.attestation_object);
                    let _ = c.finish_registration(&prompt.id, data, object).await;
                }),
                tokio::spawn(async move {
                    let key = third.public_key();
                    let _ = d.register_device(member, CONTEXT, key, &proof).await;
                }),
            ];
            tokio::time::sleep(std::time::Duration::from_millis(round * round * 5)).await;
            let suspended = suspension.await;
            for task in tasks {
                task.await.expect("ran");
            }
            suspended
        });
        assert_eq!(suspended, Ok(()));
        let sessions = core.access.state().sessions.times();
        assert!(sessions.is_empty(), "a session in round {round}");
        assert_eq!(home.wizard.rooms.are_open(member), [false, false]);
        let is_left = home.wizard.read(move |tables| {
            let has_device = tables.devices()?.iter().any(|row| row.member == member);
            Ok(has_device || !tables.deadlines()?.is_empty())
        });
        assert!(!is_left, "round {round}");
        let known = core.wait(core.access.known()).expect("read");
        assert!(known.devices.iter().all(|one| one.member != member));
    }
}

/// Hostile test of the review: of two adults who suspend each other at once, one is left.
#[test]
fn two_who_suspend_each_other_leave_one() {
    let _alone = alone();
    let (home, _) = Home::of_two("suspend-mutual");
    let member = home.ella.member;
    let (one, two) = (
        home.stores(by(member, noe())),
        home.stores(by(noe(), member)),
    );
    let done = home.in_this_order(one, two);
    assert_eq!(done, (Ok(()), Err(CannotSuspend::Suspended)));
    assert_eq!(home.suspended(), [member]);
}

/// D208: the change that a member began goes on after their suspension, and their open pages are told that it is over.
#[test]
fn a_change_that_they_began_goes_on_and_their_pages_end() {
    let _alone = alone();
    let (home, _) = Home::of_two("suspend-change");
    let (core, member) = (home.core(), home.ella.member);
    let by_them = core.admitted(&home.session).expect("let in");
    let opened = core.access.open_stream(&by_them).expect("opened");
    let change = new_id();
    let veto = crate::deadlines::StartDeadline::AdultVeto { change, by: member };
    let db = core.core_db.get().expect("open");
    core.wait(db.start_deadline(veto)).expect("started");
    assert_eq!(core.wait(home.stores(by(member, noe()))), Ok(()));
    let streams = [held(opened.stream, 0)];
    let access = core.access.clone();
    let news = core.wait(async move { access.changes(&streams).await });
    assert!(is_over(&news), "{news:?}");
    let left = home.wizard.read(|tables| tables.deadlines());
    assert!(
        left.iter()
            .any(|row| row.deadline.subject == change && !row.is_over)
    );
}

/// AC3: nor does the host unlock a suspended member, with the right passphrase, and root is told why. One whose
/// passphrase is looked at while the suspension is stored is not unlocked either.
#[test]
fn a_suspended_member_is_not_unlocked_at_the_host() {
    let _alone = alone();
    let (home, _) = Home::of_two("suspend-at-host");
    let member = home.ella.member;
    let is_locked = || {
        assert_eq!(home.wizard.rooms.are_open(member), [false, false]);
        let deadlines = home.wizard.read(|tables| tables.deadlines());
        assert!(deadlines.is_empty(), "{deadlines:?}");
    };
    let under_way = home.at_host_while(|| {
        let stored = home.core().wait(home.stores(by(member, member)));
        assert_eq!(stored, Ok(()));
    });
    assert_eq!(under_way, Err(AdminRefused::LockedMeanwhile));
    is_locked();
    let after = home.at_host(PASSPHRASE, HOUR);
    assert_eq!(after, Err(AdminRefused::MemberSuspended));
    assert_eq!(home.refusal_of("member.unlock_from_host"), Some(member));
    is_locked();
}

/// The entry is stored with the suspension, so that a crash before the audit log has it loses none, and nothing is stored
/// of what is refused.
#[test]
fn the_entry_is_stored_with_the_suspension() {
    let _alone = alone();
    let (home, _) = Home::of_two("suspend-entry");
    let (core, member) = (home.core(), home.ella.member);
    let kept = || home.wizard.read(|tables| tables.audit_entries()).len();
    let before = kept();
    let refused = core.wait(home.stores(by(noe(), new_id())));
    assert_eq!(
        (refused, kept()),
        (Err(CannotSuspend::NoSuchMember), before)
    );
    let stored = core.wait(home.stores(by(noe(), member)));
    assert_eq!((stored, kept()), (Ok(()), before + 1));
}

/// Nobody is suspended without a record of it, and nothing of theirs ends.
#[test]
fn nobody_is_suspended_without_a_record() {
    let _alone = alone();
    let (mut home, _) = Home::of_two("suspend-unrecorded");
    let member = home.ella.member;
    home.wizard
        .made
        .first
        .core
        .again(crate::audit::tests::SPOOLING);
    home.wizard.is_wired();
    home.wizard.core().writer.set(Mode::Leaves);
    let refused = home.suspend(by(noe(), member), PASSPHRASE);
    assert_eq!(refused, Err(AdminRefused::NotRecorded));
    assert_eq!(home.suspended(), []);
}
