//! Story 10.2: what a token is good for, on whose connection and until when. `sockets::mcp` and `sockets::plugin` have
//! the tests over real connections.

use tokio::runtime::Runtime;
use vilicus_proto::audit::{AuditEntry, AuditOutcome};
use vilicus_types::{DataType, Principal, Taint};

use super::*;
use crate::audit::tests::{PATIENT, Writer, instance_key, trail_to};
use crate::clock::testing::SetClocks;
use crate::record::tests::noon;
use crate::sockets::Peer;
use crate::sockets::tests::runtime;

pub(crate) fn id(number: u8) -> Id {
    Id::new_v7(noon(), [number; 10]).expect("an id")
}

const MEMBER: u8 = 1;
const OTHER_MEMBER: u8 = 2;
const TASK: u8 = 3;

pub(crate) fn ai(role: AiRole, member: Id) -> Instance {
    Instance::ai(AiProcess {
        role,
        member,
        provider: Provider::parse("local").expect("a name"),
    })
    .expect("an instance")
}

/// A grant for `member` of something in one module.
pub(crate) fn grant(member: Id) -> Grant {
    Grant {
        task: id(TASK),
        member,
        modules: vec![ModuleName::parse("tasks").expect("a module")],
        partitions: vec![Reach::Own],
        actions: vec![ActionName::from_static("tasks.add")],
    }
}

/// What taints a task, and nothing more.
pub(crate) fn tainted() -> HasRead {
    HasRead {
        taint: Taint::External,
        ..HasRead::NOTHING
    }
}

/// A plugin that has a token of `tokens` for `member`, for as long as this lasts.
pub(crate) fn acting_for(tokens: &Tokens, member: Id) -> impl Sized + use<> {
    let instance = Arc::new(Instance::plugin("double", id(90)).expect("a plugin"));
    let connection = Arc::new(Connection::new(Peer::Unit(instance.unit().clone())));
    let (held, to_give) = tokens.hold(&instance, &connection, &Process::default());
    held.issue(grant(member)).expect("issued");
    (connection, held, to_give)
}

struct Host {
    runtime: Runtime,
    writer: Writer,
    clocks: Arc<SetClocks>,
    tokens: Tokens,
}

/// A connection of an instance, as the sockets have it.
struct Open {
    instance: Arc<Instance>,
    connection: Arc<Connection>,
    held: Held,
    to_give: mpsc::Receiver<CapabilityToken>,
}

impl Host {
    fn new() -> Self {
        let runtime = runtime();
        let writer = Writer::new();
        let (trail, _) = trail_to(runtime.handle(), &writer, Arc::default(), PATIENT);
        let hashes = trail.parameter_hashes();
        hashes.key_from(&instance_key()).expect("keyed");
        let clocks = Arc::new(SetClocks::at(noon()));
        let on: Arc<dyn Clocks> = Arc::<SetClocks>::clone(&clocks);
        let tokens = Tokens::new(on, trail);
        tokens.suspended_are([]);
        Self {
            runtime,
            writer,
            clocks,
            tokens,
        }
    }

    fn open(&self, instance: Instance) -> Open {
        self.open_in(&Process::default(), instance)
    }

    /// Another connection of `process`, or its first.
    fn open_in(&self, process: &Process, instance: Instance) -> Open {
        let instance = Arc::new(instance);
        let connection = Arc::new(Connection::new(Peer::Unit(instance.unit().clone())));
        let (held, to_give) = self.tokens.hold(&instance, &connection, process);
        Open {
            instance,
            connection,
            held,
            to_give,
        }
    }

    fn planner(&self, member: u8) -> Open {
        self.open(ai(AiRole::Planner, id(member)))
    }

    fn admit(
        &self,
        by: &Open,
        token: Option<&CapabilityToken>,
        ask: Ask,
    ) -> Result<Admission, TokenRefused> {
        let admitted = self.tokens.admit(&by.instance, &by.connection, token, ask);
        self.runtime.block_on(admitted)
    }

    fn call(&self, by: &Open, token: &CapabilityToken) -> Result<Caller, TokenRefused> {
        let admission = self.admit(by, Some(token), Ask::Call)?;
        Ok(admission.caller)
    }

    /// The one entry there is, which is that of a refusal.
    fn entry(&self) -> AuditEntry {
        let mut entries = self.writer.wait_for(1);
        assert_eq!(entries.len(), 1);
        entries.remove(0)
    }
}

impl Open {
    fn issue(&mut self, grant: Grant) -> (Id, CapabilityToken) {
        let id = self.held.issue(grant).expect("issued");
        (id, self.to_give.try_recv().expect("given to the peer"))
    }
}

fn refused(code: &'static str) -> AuditOutcome {
    AuditOutcome::Refused(ErrorCode::from_static(code))
}

/// AC1: the scope is the Core's, and the peer has a random number.
#[test]
fn a_token_says_nothing_and_the_core_knows_its_scope() {
    let host = Host::new();
    let mut planner = host.planner(MEMBER);
    let (one, first) = planner.issue(grant(id(MEMBER)));
    let (two, second) = planner.issue(grant(id(MEMBER)));
    assert_ne!(one, two);
    assert_ne!(first, second, "the same scope, another number");
    let caller = host.call(&planner, &first).expect("admitted");
    assert_eq!(caller.token(), one);
    let scope = caller.scope();
    let expected = grant(id(MEMBER));
    assert_eq!(scope.task(), expected.task);
    assert_eq!(scope.member(), expected.member);
    assert_eq!(scope.modules(), expected.modules);
    assert_eq!(scope.partitions(), expected.partitions);
    assert_eq!(scope.actions(), expected.actions);
    assert_eq!(scope.provider().map(Provider::as_str), Some("local"));
    // The log has what it is called, which is no part of it.
    let text = first.to_text();
    let called = one.to_string().replace('-', "");
    assert!((0..text.len() - 8).all(|at| !called.contains(&text[at..at + 8])));
}

/// AC2: until its end and not at it, on the clock that nobody sets.
#[test]
fn a_token_is_good_until_its_time_is_over() {
    let host = Host::new();
    let mut planner = host.planner(MEMBER);
    let (_, token) = planner.issue(grant(id(MEMBER)));
    host.clocks.move_wall(24 * 60 * 60 * 1000);
    let moment = Duration::from_millis(1);
    host.clocks.pass(CAPABILITY_TOKEN_LIFETIME - moment);
    host.call(&planner, &token).expect("not over yet");
    host.clocks.pass(moment);
    for ask in [Ask::Call, Ask::List] {
        let answer = host.admit(&planner, Some(&token), ask);
        assert_eq!(answer.expect_err("over"), TokenRefused::Expired);
    }
    let entries = host.writer.wait_for(2);
    for (entry, action) in entries.iter().zip(["tool.call", "tool.list"]) {
        assert_eq!(entry.outcome, refused("token.expired"));
        assert_eq!(entry.action.as_str(), action);
    }
}

/// AC2: a list takes nothing from it, and a call does whatever becomes of it.
#[test]
fn a_token_is_good_for_its_calls_and_no_more() {
    let host = Host::new();
    let mut planner = host.planner(MEMBER);
    let (_, token) = planner.issue(grant(id(MEMBER)));
    let (_, other) = planner.issue(grant(id(MEMBER)));
    for _ in 0..CAPABILITY_TOKEN_DEFAULT_BUDGET {
        host.admit(&planner, Some(&token), Ask::List)
            .expect("a list");
        host.call(&planner, &token).expect("a call that is left");
    }
    let answer = host.call(&planner, &token);
    assert_eq!(answer.expect_err("spent"), TokenRefused::Spent);
    assert_eq!(host.entry().outcome, refused("token.spent"));
    host.admit(&planner, Some(&token), Ask::List)
        .expect("a list takes nothing, so there is nothing it lacks");
    host.call(&planner, &other)
        .expect("each has its own budget");
}

/// AC2: as many calls at once as there are workers take no more than the budget together.
#[test]
fn calls_at_once_share_one_budget() {
    let host = Host::new();
    let mut planner = host.planner(MEMBER);
    let (_, token) = planner.issue(grant(id(MEMBER)));
    let admitted = std::sync::atomic::AtomicU32::new(0);
    std::thread::scope(|threads| {
        for _ in 0..4 {
            threads.spawn(|| {
                for _ in 0..CAPABILITY_TOKEN_DEFAULT_BUDGET {
                    let mut table = host.tokens.table();
                    let Open {
                        instance,
                        connection,
                        ..
                    } = &planner;
                    let now = host.tokens.now();
                    let answer = table.admit(instance, connection, Some(&token), Ask::Call, now);
                    if answer.is_ok() {
                        admitted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }
            });
        }
    });
    assert_eq!(admitted.into_inner(), CAPABILITY_TOKEN_DEFAULT_BUDGET);
}

/// AC3: good from the instance it was issued to, over the connection it was issued on, and with nothing else.
#[test]
fn a_token_is_good_from_the_peer_and_the_connection_it_was_issued_to() {
    for (what, instance, why) in [
        (
            "an AI process",
            ai(AiRole::Planner, id(MEMBER)),
            TokenRefused::OtherPeer,
        ),
        (
            "another plugin",
            Instance::plugin("other", id(90)).expect("a plugin"),
            TokenRefused::OtherPeer,
        ),
        (
            "itself, connected again",
            Instance::plugin("double", id(90)).expect("a plugin"),
            TokenRefused::OtherConnection,
        ),
    ] {
        let host = Host::new();
        let mut plugin = host.open(Instance::plugin("double", id(90)).expect("a plugin"));
        let (called, token) = plugin.issue(grant(id(MEMBER)));
        let thief = host.open(instance);
        for ask in [Ask::Call, Ask::List] {
            let answer = host.admit(&thief, Some(&token), ask);
            assert_eq!(answer.expect_err(what), why, "{what}");
        }
        // The peer hears that nobody knows it, and the log says whose it is.
        assert_eq!(why.to_client_error().code.as_str(), "token.unknown");
        let entry = &host.writer.wait_for(2)[0];
        assert_eq!(entry.outcome, refused(why.audited()), "{what}");
        assert_eq!(entry.capability_token, Some(called), "{what}");
        host.call(&plugin, &token)
            .expect("it is still good where it was issued");
    }
}

/// AC3: with what the log says of each, and nothing of what was asked.
#[test]
fn a_request_without_a_token_is_refused() {
    let host = Host::new();
    let planner = host.planner(MEMBER);
    let answer = host.admit(&planner, None, Ask::Call);
    assert_eq!(answer.expect_err("none"), TokenRefused::Missing);
    let entry = host.entry();
    assert_eq!(entry.outcome, refused("token.missing"));
    assert_eq!(entry.principal, Principal::AiTask);
    assert_eq!(entry.member, Some(id(MEMBER)));
    assert_eq!(entry.taint, Taint::External);
    assert_eq!((entry.task, entry.capability_token), (None, None));
    let unit = planner.instance.to_string();
    assert_eq!(
        entry.parameters,
        crate::audit::tests::hash_of(entry.id, &unit)
    );
}

#[test]
fn a_refused_plugin_is_recorded_for_the_member_of_its_token() {
    let host = Host::new();
    let mut plugin = host.open(Instance::plugin("double", id(90)).expect("a plugin"));
    let (called, token) = plugin.issue(grant(id(MEMBER)));
    host.clocks.pass(CAPABILITY_TOKEN_LIFETIME);
    let answer = host.call(&plugin, &token);
    assert_eq!(answer.expect_err("over"), TokenRefused::Expired);
    let entry = host.entry();
    assert_eq!(entry.principal, Principal::Plugin);
    assert_eq!(entry.member, Some(id(MEMBER)));
    assert_eq!(entry.task, Some(id(TASK)));
    assert_eq!(entry.capability_token, Some(called));
}

/// AC4 (I5): with its state, so that nothing is left to tell it from one that never was.
#[test]
fn a_revoked_token_is_gone_at_once() {
    let host = Host::new();
    let mut planner = host.planner(MEMBER);
    let (called, token) = planner.issue(grant(id(MEMBER)));
    let (_, other) = planner.issue(grant(id(MEMBER)));
    assert!(host.tokens.revoke(called));
    assert_eq!(host.tokens.table().issued.len(), 1);
    let answer = host.call(&planner, &token);
    assert_eq!(answer.expect_err("revoked"), TokenRefused::Unknown);
    let entry = host.entry();
    assert_eq!(entry.outcome, refused("token.unknown"));
    assert_eq!(entry.capability_token, None);
    assert!(!host.tokens.revoke(called), "there is none any more");
    host.call(&planner, &other).expect("the other is not");
}

/// AC4: a call that waits does not outlive its token, and one of another token does.
#[test]
fn a_call_ends_with_its_token() {
    let host = Host::new();
    let mut planner = host.planner(MEMBER);
    let (called, token) = planner.issue(grant(id(MEMBER)));
    let (_, other) = planner.issue(grant(id(MEMBER)));
    let waiting = host
        .admit(&planner, Some(&token), Ask::Call)
        .expect("admitted");
    let goes_on = host
        .admit(&planner, Some(&other), Ask::Call)
        .expect("admitted");
    host.tokens.revoke(called);
    // Far more than it takes, so that a call that goes on fails here.
    let limit = Duration::from_secs(60);
    let ended = host.runtime.block_on(async {
        let call = waiting.hold(std::future::pending::<()>());
        tokio::time::timeout(limit, call).await
    });
    let ended = ended.expect("it ends").expect_err("revoked");
    assert_eq!(ended.code.as_str(), "token.revoked");
    assert_eq!(ended.retry_class, RetryClass::UnknownOutcome);
    assert_eq!(host.runtime.block_on(goes_on.hold(async { 7 })), Ok(7));
}

/// AC6: every token that acts for the member, a plugin's among them, and nobody else's.
#[test]
fn the_tokens_of_a_member_are_revoked_together() {
    let host = Host::new();
    let mut planner = host.planner(MEMBER);
    let mut plugin = host.open(Instance::plugin("double", id(90)).expect("a plugin"));
    let mut other = host.planner(OTHER_MEMBER);
    let (_, of_planner) = planner.issue(grant(id(MEMBER)));
    let (_, of_plugin) = plugin.issue(grant(id(MEMBER)));
    let (_, plugin_for_other) = plugin.issue(grant(id(OTHER_MEMBER)));
    let (_, of_other) = other.issue(grant(id(OTHER_MEMBER)));
    assert_eq!(host.tokens.revoke_all_of(id(MEMBER)), 2);
    for (by, token) in [(&planner, &of_planner), (&plugin, &of_plugin)] {
        let answer = host.call(by, token);
        assert_eq!(answer.expect_err("revoked"), TokenRefused::Unknown);
    }
    host.call(&plugin, &plugin_for_other)
        .expect("for the other");
    host.call(&other, &of_other).expect("of the other");
    // They get new ones: a recovery or a new enrollment is no suspension.
    let (_, new) = planner.issue(grant(id(MEMBER)));
    host.call(&planner, &new).expect("admitted");
}

/// AC6: until the suspension is over, on every connection.
#[test]
fn a_suspended_member_gets_no_token() {
    let host = Host::new();
    let mut planner = host.planner(MEMBER);
    let mut plugin = host.open(Instance::plugin("double", id(90)).expect("a plugin"));
    let (_, token) = planner.issue(grant(id(MEMBER)));
    assert_eq!(host.tokens.suspend(id(MEMBER)), 1);
    let answer = host.call(&planner, &token);
    assert_eq!(answer.expect_err("revoked"), TokenRefused::Unknown);
    for open in [&planner, &plugin] {
        let issued = open.held.issue(grant(id(MEMBER)));
        assert_eq!(issued, Err(NotIssued::Suspended));
    }
    assert!(planner.to_give.try_recv().is_err(), "nothing was sent");
    plugin.issue(grant(id(OTHER_MEMBER)));
    host.tokens.resume(id(MEMBER));
    let (_, new) = planner.issue(grant(id(MEMBER)));
    host.call(&planner, &new).expect("admitted");
    let old = host.call(&planner, &token);
    assert_eq!(old.expect_err("gone"), TokenRefused::Unknown);
}

/// Story 9.10: nobody has one before `core.db` said who is suspended, and those who are have none then.
#[test]
fn no_token_is_issued_before_it_is_known_who_is_suspended() {
    let host = Host::new();
    let on: Arc<dyn Clocks> = Arc::<SetClocks>::clone(&host.clocks);
    let trail = trail_to(host.runtime.handle(), &host.writer, Arc::default(), PATIENT).0;
    let another = Host {
        tokens: Tokens::new(on, trail),
        ..host
    };
    let mut plugin = another.open(Instance::plugin("double", id(90)).expect("a plugin"));
    let asked = |open: &Open, member| open.held.issue(grant(id(member)));
    assert_eq!(asked(&plugin, MEMBER), Err(NotIssued::NotKnown));
    // To say it of one member tells nothing of the others.
    another.tokens.suspend(id(MEMBER));
    another.tokens.resume(id(MEMBER));
    assert_eq!(asked(&plugin, MEMBER), Err(NotIssued::NotKnown));
    another.tokens.suspended_are([id(MEMBER)]);
    assert_eq!(asked(&plugin, MEMBER), Err(NotIssued::Suspended));
    plugin.issue(grant(id(OTHER_MEMBER)));
}

/// AC7: all those of the connection as it ends, and none of another one of the same instance.
#[test]
fn a_token_ends_with_its_connection() {
    let host = Host::new();
    let mut planner = host.planner(MEMBER);
    let mut again = host.planner(MEMBER);
    let (_, token) = planner.issue(grant(id(MEMBER)));
    let (_, kept) = again.issue(grant(id(MEMBER)));
    planner.connection.end();
    assert_eq!(host.tokens.table().issued.len(), 1);
    let answer = host.call(&planner, &token);
    assert_eq!(answer.expect_err("ended"), TokenRefused::Unknown);
    assert_eq!(host.entry().outcome, refused("token.unknown"));
    let issued = planner.held.issue(grant(id(MEMBER)));
    assert_eq!(issued, Err(NotIssued::Ended));
    host.call(&again, &kept).expect("the other connection");
    // Also when nothing of the connection is left.
    let Open {
        connection, held, ..
    } = again;
    drop(connection);
    assert_eq!(held.issue(grant(id(MEMBER))), Err(NotIssued::Ended));
}

/// AC7: whichever comes first, nothing issued as the connection ends is left.
#[test]
fn a_token_issued_as_its_connection_ends_does_not_outlive_it() {
    let host = Host::new();
    for _ in 0..200 {
        let open = host.planner(MEMBER);
        std::thread::scope(|threads| {
            threads.spawn(|| open.connection.end());
            threads.spawn(|| {
                let _ = open.held.issue(grant(id(MEMBER)));
            });
        });
        assert!(host.tokens.table().issued.is_empty());
    }
}

/// What the grant says is held to what the Core started the process for.
#[test]
fn a_token_is_issued_for_what_the_instance_is() {
    let host = Host::new();
    let researcher = AiRole::Researcher { task: id(9) };
    for (role, grant, why) in [
        (
            AiRole::Planner,
            grant(id(OTHER_MEMBER)),
            NotIssued::OtherMember,
        ),
        (researcher, grant(id(MEMBER)), NotIssued::OtherTask),
        (AiRole::Reader, grant(id(MEMBER)), NotIssued::NoTools),
    ] {
        let mut open = host.open(ai(role, id(MEMBER)));
        assert_eq!(open.held.issue(grant), Err(why));
        assert!(open.to_give.try_recv().is_err());
    }
    let mut open = host.open(ai(researcher, id(MEMBER)));
    open.issue(Grant {
        task: id(9),
        ..grant(id(MEMBER))
    });
}

/// AC8: a reader is answered that it has none, which takes a token, and calls nothing.
#[test]
fn a_reader_calls_nothing_with_any_token() {
    let host = Host::new();
    let mut reader = host.open(ai(AiRole::Reader, id(MEMBER)));
    let none = Grant {
        actions: Vec::new(),
        ..grant(id(MEMBER))
    };
    let (called, token) = reader.issue(none);
    let listing = host
        .admit(&reader, Some(&token), Ask::List)
        .expect("admitted");
    assert!(!listing.caller.may_have_tools());
    let answer = host.call(&reader, &token);
    assert_eq!(answer.expect_err("no tool"), TokenRefused::NoTools);
    let entry = host.entry();
    assert_eq!(entry.outcome, refused("token.no_tools"));
    assert_eq!(entry.capability_token, Some(called));
    for role in [
        AiRole::Planner,
        AiRole::Drafter,
        AiRole::Researcher { task: id(TASK) },
    ] {
        assert!(may_have_tools(&ai(role, id(MEMBER))), "{role:?}");
    }
}

/// A peer that does not read holds no more than its share of the memory.
#[test]
fn a_peer_that_reads_no_token_gets_no_more() {
    let host = Host::new();
    let mut planner = host.planner(MEMBER);
    for _ in 0..TO_GIVE {
        planner.held.issue(grant(id(MEMBER))).expect("issued");
    }
    let one_more = planner.held.issue(grant(id(MEMBER)));
    assert_eq!(one_more, Err(NotIssued::Unread));
    assert_eq!(host.tokens.table().issued.len(), TO_GIVE);
    planner.to_give.try_recv().expect("the peer reads one");
    planner.held.issue(grant(id(MEMBER))).expect("issued");
}

/// Those that are over are told so for a while, and are not kept for ever.
#[test]
fn a_token_that_is_over_is_forgotten_in_the_end() {
    let host = Host::new();
    let mut planner = host.planner(MEMBER);
    let (_, token) = planner.issue(grant(id(MEMBER)));
    host.clocks
        .pass(2 * CAPABILITY_TOKEN_LIFETIME - Duration::from_millis(1));
    planner.issue(grant(id(MEMBER)));
    let answer = host.call(&planner, &token);
    assert_eq!(answer.expect_err("over"), TokenRefused::Expired);
    host.clocks.pass(Duration::from_millis(1));
    planner.issue(grant(id(MEMBER)));
    let answer = host.call(&planner, &token);
    assert_eq!(answer.expect_err("over"), TokenRefused::Unknown);
}

/// Story 10.3: a task goes on with another token, and what it read before counts for that one too.
#[test]
fn a_task_keeps_its_taint_over_its_tokens() {
    let host = Host::new();
    let mut planner = host.planner(MEMBER);
    let task = planner.held.begin(grant(id(MEMBER))).expect("begun");
    let first = planner.held.issue_for(&task).expect("issued");
    let token = planner.to_give.try_recv().expect("given");
    let caller = host.call(&planner, &token).expect("admitted");
    assert_eq!(caller.session().taint(), Taint::Trusted);
    task.is_given(&tainted());
    assert_eq!(caller.session().taint(), Taint::External, "at once");
    task.is_given(&HasRead::NOTHING);
    host.tokens.revoke(first);
    planner.held.issue_for(&task).expect("issued");
    let token = planner.to_give.try_recv().expect("given");
    let caller = host.call(&planner, &token).expect("admitted");
    assert_eq!(caller.session().taint(), Taint::External);
    // It does not lose it by beginning again, and another task of another process begins with nothing read.
    drop((task, caller));
    host.tokens.revoke_all_of(id(MEMBER));
    for (number, taint) in [(TASK, Taint::External), (TASK + 1, Taint::Trusted)] {
        let mut planner = host.planner(MEMBER);
        let (_, token) = planner.issue(Grant {
            task: id(number),
            ..grant(id(MEMBER))
        });
        let caller = host.call(&planner, &token).expect("admitted");
        assert_eq!(caller.session().taint(), taint);
    }
}

fn task(number: u8) -> Grant {
    Grant {
        task: id(number),
        ..grant(id(MEMBER))
    }
}

/// Story 10.5: a process counts all that it was given for each of its tasks: one that runs already, on another connection,
/// one that begins after, and each of them still when it goes on in another process.
#[test]
fn what_a_process_was_given_is_with_each_of_its_tasks() {
    let host = Host::new();
    let (process, planner) = (Process::default(), || ai(AiRole::Planner, id(MEMBER)));
    let first = host.open_in(&process, planner());
    let second = host.open_in(&process, planner());
    let reads = first.held.begin(task(10)).expect("begun");
    let beside = second.held.begin(task(11)).expect("begun");
    let elsewhere = host.open(planner());
    let other = elsewhere.held.begin(task(12)).expect("begun");
    reads.is_given(&tainted());
    let after = second.held.begin(task(13)).expect("begun");
    for session in [&beside, &after] {
        assert_eq!(session.taint(), Taint::External);
    }
    assert_eq!(other.taint(), Taint::Trusted);

    drop((reads, beside, after, first, second, process));
    for number in [10, 11, 13] {
        let started_again = host.open(planner());
        let again = started_again.held.begin(task(number)).expect("begun");
        assert_eq!(again.taint(), Taint::External, "{number}");
    }
}

/// Story 10.5: a task goes to another instance with what it read, which that process has from then on.
#[test]
fn a_task_brings_what_it_read_to_another_process() {
    let host = Host::new();
    let planner = host.planner(MEMBER);
    let drafter = host.open(ai(AiRole::Drafter, id(MEMBER)));
    let beside = drafter.held.begin(task(11)).expect("begun");
    let here = planner.held.begin(task(10)).expect("begun");
    here.is_given(&tainted());
    assert_eq!(beside.taint(), Taint::Trusted);
    let there = drafter.held.begin(task(10)).expect("begun");
    assert_eq!(there.taint(), Taint::External);
    assert_eq!(beside.taint(), Taint::External);

    // What it is given in the one while it runs in both is with the other process as it makes a call there.
    let personal = HasRead {
        has_personal_text: true,
        ..HasRead::NOTHING
    };
    here.is_given(&personal);
    assert!(there.has_read().has_personal_text);
    assert!(beside.has_read().has_personal_text);
}

/// Story 10.5: nothing that a task was given is forgotten once it is over, whichever mark is the only one.
#[test]
fn each_mark_of_a_task_outlives_it() {
    let host = Host::new();
    let mut of_a_type = HasRead::NOTHING;
    of_a_type.consumed.data_types = vec![DataType::Meals];
    let marks = [
        tainted(),
        of_a_type,
        HasRead {
            own_of: vec![id(MEMBER)],
            ..HasRead::NOTHING
        },
        HasRead {
            has_personal_text: true,
            ..HasRead::NOTHING
        },
    ];
    for (number, mark) in (10..).zip(&marks) {
        let planner = host.planner(MEMBER);
        let marked = planner.held.begin(task(number)).expect("begun");
        marked.is_given(mark);
    }
    host.tokens.revoke_all_of(id(MEMBER));
    let _another = host.planner(MEMBER).held.begin(task(20));
    for (number, mark) in (10..).zip(&marks) {
        let planner = host.planner(MEMBER);
        let again = planner.held.begin(task(number)).expect("begun");
        assert_eq!(again.has_read(), *mark);
    }
}

/// Story 10.3: what ends the tokens of a member ends their tasks, those of nobody else, and no task that begins after.
#[test]
fn a_task_gets_no_token_once_those_of_its_member_were_revoked() {
    let host = Host::new();
    let planner = host.planner(MEMBER);
    let other = host.planner(OTHER_MEMBER);
    let task = planner.held.begin(grant(id(MEMBER))).expect("begun");
    let of_other = other.held.begin(grant(id(OTHER_MEMBER))).expect("begun");
    // It has no token that could be revoked.
    assert_eq!(host.tokens.revoke_all_of(id(MEMBER)), 0);
    assert_eq!(planner.held.issue_for(&task), Err(NotIssued::TaskOver));
    other.held.issue_for(&of_other).expect("issued");
    let next = planner.held.begin(grant(id(MEMBER))).expect("begun");
    planner.held.issue_for(&next).expect("issued");
    host.tokens.suspend(id(MEMBER));
    host.tokens.resume(id(MEMBER));
    assert_eq!(planner.held.issue_for(&next), Err(NotIssued::TaskOver));
}

/// Story 10.3: what a task may do was held to the instance it began for.
#[test]
fn a_task_is_of_the_instance_it_began_for() {
    let host = Host::new();
    let planner = host.planner(MEMBER);
    let plugin = host.open(Instance::plugin("double", id(90)).expect("a plugin"));
    let task = plugin.held.begin(grant(id(MEMBER))).expect("begun");
    assert_eq!(planner.held.issue_for(&task), Err(NotIssued::OtherTask));
}

/// Story 10.3, AC2 and AC3: a call of no tool is in the log, and takes one from the budget of its token.
#[test]
fn a_call_with_another_schema_is_recorded_and_counts() {
    let host = Host::new();
    let mut planner = host.planner(MEMBER);
    let (called, token) = planner.issue(grant(id(MEMBER)));
    let invalid = |token| {
        let told = host
            .tokens
            .invalid(&planner.instance, &planner.connection, token);
        host.runtime.block_on(told);
    };
    invalid(Some(&token));
    let entry = host.entry();
    assert_eq!(entry.outcome, refused("call.invalid"));
    assert_eq!(entry.action.as_str(), "tool.call");
    assert_eq!(entry.capability_token, Some(called));
    for _ in 1..CAPABILITY_TOKEN_DEFAULT_BUDGET {
        invalid(Some(&token));
    }
    let answer = host.call(&planner, &token);
    assert_eq!(answer.expect_err("spent"), TokenRefused::Spent);
    invalid(None);
}

/// A peer that asks again and again makes neither the log grow nor another peer go unrecorded.
#[test]
fn the_entries_of_refusals_are_spaced_for_each_instance() {
    let host = Host::new();
    let planner = host.planner(MEMBER);
    let other = host.planner(OTHER_MEMBER);
    for _ in 0..2 * ENTRIES_AT_ONCE {
        assert!(host.admit(&planner, None, Ask::Call).is_err());
    }
    // One limit for all that is refused.
    host.runtime
        .block_on(host.tokens.malformed(&planner.instance));
    assert!(host.admit(&other, None, Ask::Call).is_err());
    host.clocks.pass(ENTRY_EVERY);
    for _ in 0..2 {
        assert!(host.admit(&planner, None, Ask::Call).is_err());
    }
    let expected = ENTRIES_AT_ONCE as usize + 2;
    // `admit` returned once each was where it stays.
    assert_eq!(host.writer.wait_for(expected).len(), expected);
}

/// Story 10.9, AC3: no token is good and no task goes on once it is triggered, and nobody has another until it is lifted.
/// What was begun before is over for good.
#[test]
fn the_kill_switch_ends_every_token_and_bars_the_next() {
    let host = Host::new();
    let (mut one, mut two) = (host.planner(MEMBER), host.planner(OTHER_MEMBER));
    let (_, of_one) = one.issue(grant(id(MEMBER)));
    let (_, of_two) = two.issue(grant(id(OTHER_MEMBER)));
    let begun = one.held.begin(grant(id(MEMBER))).expect("begun");
    let run = host.tokens.run().expect("nothing was stopped");
    let mut stops = host.tokens.stops();
    assert_eq!(host.tokens.goes_on(&begun), Ok(()));

    assert_eq!(host.tokens.stop_all(id(20)), 2);
    assert!(run.has_begun() && stops.has_changed().expect("there"));
    stops.mark_unchanged();
    for (open, token) in [(&one, &of_one), (&two, &of_two)] {
        let refused = host.call(open, token);
        assert_eq!(refused.expect_err("revoked"), TokenRefused::Unknown);
    }
    assert!(host.tokens.run().is_none());
    assert_eq!(host.tokens.goes_on(&begun), Err(NotIssued::KillSwitch));
    assert_eq!(one.held.issue_for(&begun), Err(NotIssued::KillSwitch));
    let meanwhile = one.held.begin(grant(id(MEMBER))).expect("begun");
    let asked = two.held.issue(grant(id(OTHER_MEMBER)));
    assert_eq!(asked, Err(NotIssued::KillSwitch));

    // That of an earlier time lifts nothing.
    host.tokens.stop_all(id(21));
    assert!(!host.tokens.lift(id(20)));
    assert_eq!(host.tokens.stopped(), Some(id(21)));
    assert!(host.tokens.lift(id(21)) && !host.tokens.lift(id(21)));
    assert_eq!(host.tokens.stopped(), None);
    for over in [&begun, &meanwhile] {
        assert_eq!(host.tokens.goes_on(over), Err(NotIssued::TaskOver));
        assert_eq!(one.held.issue_for(over), Err(NotIssued::TaskOver));
    }
    assert!(run.has_begun() && !host.tokens.run().expect("lifted").has_begun());
    let (_, token) = one.issue(grant(id(MEMBER)));
    host.call(&one, &token).expect("a task that began after");
}

/// Story 10.9: what `core.db` kept of an earlier run holds from before the first token, and undoes nothing newer.
#[test]
fn a_kill_switch_that_was_kept_holds_from_the_start() {
    let host = Host::new();
    let fresh = || {
        let on: Arc<dyn Clocks> = Arc::<SetClocks>::clone(&host.clocks);
        let trail = trail_to(host.runtime.handle(), &host.writer, Arc::default(), PATIENT).0;
        Tokens::new(on, trail)
    };
    let kept = fresh();
    assert!(kept.run().is_none(), "nobody knows yet");
    kept.was_stopped(id(20));
    kept.suspended_are([]);
    assert_eq!(kept.stopped(), Some(id(20)));
    assert!(kept.run().is_none() && kept.lift(id(20)) && kept.run().is_some());
    // Read again later, the file may be older than what happened since.
    kept.was_stopped(id(20));
    assert_eq!(kept.stopped(), None);

    let triggered = fresh();
    triggered.stop_all(id(21));
    triggered.was_stopped(id(20));
    triggered.suspended_are([]);
    assert_eq!(triggered.stopped(), Some(id(21)));
}

/// Story 10.9: whichever comes first, a token that is issued as it is triggered does not outlive it.
#[test]
fn a_token_issued_as_everything_stops_does_not_outlive_it() {
    let host = Host::new();
    for _ in 0..200 {
        let open = host.planner(MEMBER);
        std::thread::scope(|threads| {
            threads.spawn(|| host.tokens.stop_all(id(20)));
            threads.spawn(|| {
                let _ = open.held.issue(grant(id(MEMBER)));
            });
        });
        assert!(host.tokens.table().issued.is_empty());
        assert!(host.tokens.lift(id(20)));
    }
}

/// A resume that failed has everything stopped again, and never in the place of a later time.
#[test]
fn what_is_stopped_again_takes_the_place_of_no_later_time() {
    let host = Host::new();
    let tokens = &host.tokens;
    tokens.stop_all_again(id(1));
    assert_eq!(tokens.stopped(), Some(id(1)));
    tokens.stop_all(id(2));
    tokens.stop_all_again(id(1));
    assert_eq!(tokens.stopped(), Some(id(2)));
}
