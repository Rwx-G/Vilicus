//! Story 10.3, AC1 to AC4, AC6, AC10 and AC11: what each step refuses and in which order, and what is done of a call that
//! passes them. `sockets::mcp` and `sockets::plugin` have the protocols, and the release gates the doubles.

mod isolation;

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Duration;

use vilicus_crypto::MemberDek;
use vilicus_proto::audit::{AuditEntry, AuditOutcome};
use vilicus_proto::capability_token::CapabilityToken;
use vilicus_types::{DataType, UNLOCK_WINDOW_DEFAULT};

use super::*;
use crate::audit::Unrecorded;
use crate::execution::PartitionWriters;
use crate::execution::tests::{call as call_in, gate, handlers, titles};
use crate::household::tests::Home as House;
use crate::instances::{AiProcess, AiRole, Instance, Provider};
use crate::record::tests_call::{ella, noe};
use crate::sockets::{Connection, Peer};
use crate::tokens::tests::id;
use crate::tokens::{Ask, Grant, Session};

/// A JSON text, as it is written here.
macro_rules! json {
    ($($text:tt)*) => {
        stringify!($($text)*).to_owned()
    };
}

/// The tokens are given by each test itself.
struct Nobody;

impl Issuer for Nobody {
    fn connected(&self, _: Held) {}
}

/// A Core whose modules serve in the partition of a member and in that of the household.
struct Home {
    pipeline: Pipeline<Nobody>,
    house: House,
}

/// An instance with a task and a token.
struct Asker {
    instance: Arc<Instance>,
    connection: Arc<Connection>,
    session: Session,
    id: Id,
    token: CapabilityToken,
    _held: Held,
}

const TASK: u8 = 3;

/// Far above what any step of these tests takes.
const LONG: Duration = Duration::from_secs(60);

/// A grant for all that the modules can do.
fn everything() -> Grant {
    Grant {
        task: id(TASK),
        member: ella(),
        modules: ["tasks", "notes"].map(ModuleName::from_static).to_vec(),
        partitions: vec![Reach::Own, Reach::Household],
        actions: ["tasks.add", "notes.add", "notes.announce", "notes.derive"]
            .map(ActionName::from_static)
            .to_vec(),
    }
}

fn planner() -> Instance {
    Instance::ai(AiProcess {
        role: AiRole::Planner,
        member: ella(),
        provider: Provider::parse("local").expect("a name"),
    })
    .expect("an instance")
}

fn call_id(number: u8) -> Option<CallId> {
    Some(id(number).into())
}

fn arguments(given: String) -> Arguments {
    Arguments::from_cbor(&Cbor::Bytes(given.into_bytes())).expect("an object")
}

fn titled(title: &str) -> String {
    format!(r#"{{ "partition": "own", "title": "{title}" }}"#)
}

impl Home {
    fn new(label: &str) -> Self {
        let home = Self::closed(label);
        home.house.unlock(&home.house.dek, UNLOCK_WINDOW_DEFAULT);
        home
    }

    fn unlock_noe(&self) {
        let dek = Arc::new(MemberDek::generate(noe(), 1).expect("a key"));
        self.house.unlock(&dek, UNLOCK_WINDOW_DEFAULT);
    }

    fn closed(label: &str) -> Self {
        let house = House::new(&format!("pipeline-{label}"));
        house.core.access.tokens().suspended_are([]);
        Self {
            pipeline: Pipeline::new(&house.core.access, Nobody),
            house,
        }
    }

    fn asker(&self, instance: Instance, grant: Grant) -> Asker {
        let instance = Arc::new(instance);
        let connection = Arc::new(Connection::new(Peer::Unit(instance.unit().clone())));
        let (held, mut to_give) = self.house.core.access.tokens().hold(&instance, &connection);
        let session = held.begin(grant).expect("begun");
        let id = held.issue_for(&session).expect("issued");
        Asker {
            instance,
            connection,
            session,
            id,
            token: to_give.try_recv().expect("given"),
            _held: held,
        }
    }

    fn with(&self, change: impl FnOnce(&mut Grant)) -> Asker {
        let mut grant = everything();
        change(&mut grant);
        self.asker(planner(), grant)
    }

    /// What the AI process or the plugin `by` is answered.
    fn call(
        &self,
        by: &Asker,
        name: &str,
        given: String,
        call_id: Option<CallId>,
    ) -> Result<Object, String> {
        let asked = self.pipeline.read(name, &arguments(given));
        let asked = asked.expect("its schema is right");
        let tokens = self.house.core.access.tokens();
        self.house.rooms.runtime.block_on(async {
            let admitted = tokens
                .admit(&by.instance, &by.connection, Some(&by.token), Ask::Call)
                .await
                .expect("admitted");
            let called = self.pipeline.call(&admitted.caller, asked, call_id).await;
            called.map_err(|error| error.code.to_string())
        })
    }

    fn writers(&self, partition: Partition) -> Arc<PartitionWriters> {
        self.house.rooms.execution.writers(partition).expect("open")
    }

    fn titles(&self, partition: Partition, module: &'static str) -> Vec<String> {
        let writers = self.writers(partition);
        self.house.rooms.runtime.block_on(titles(&writers, module))
    }

    /// The last of the `count` entries there are.
    fn entry(&self, count: usize) -> AuditEntry {
        let entries = self.house.rooms.writer.wait_for(count);
        assert_eq!(entries.len(), count, "{entries:?}");
        entries.into_iter().last().expect("one")
    }

    fn wrote_nothing(&self) {
        for partition in [Partition::Household, Partition::Member(ella())] {
            for module in ["tasks", "notes"] {
                assert_eq!(self.titles(partition, module), Vec::<String>::new());
            }
        }
    }
}

fn refused(code: &'static str) -> AuditOutcome {
    AuditOutcome::Refused(ErrorCode::from_static(code))
}

fn plugin() -> Instance {
    Instance::plugin("double", id(90)).expect("an instance")
}

/// AC1, AC3, AC10: what is in the scope is done, in the partition the call names, with the principal, the tier the module
/// declares and the token in its entry.
#[test]
fn a_call_in_the_scope_of_its_token_is_done() {
    let home = Home::new("in-scope");
    let is_done = |by: &Asker, given: &Object, count: usize, principal, action: &str| {
        assert_eq!(given["records"].as_array().map(Vec::len), Some(1));
        assert_eq!(given["records"][0]["revision"], 1);
        let entry = home.entry(count);
        assert_eq!(entry.principal, principal);
        assert_eq!(entry.outcome, AuditOutcome::Done);
        assert_eq!(entry.action.as_str(), action);
        assert_eq!(entry.tier, Tier::ReversibleWrite);
        assert_eq!(entry.capability_token, Some(by.id));
        assert_eq!(entry.member, Some(ella()));
    };
    let by = home.asker(plugin(), everything());
    let given = home.call(&by, "notes.add", titled("of a plugin"), call_id(10));
    let given = given.expect("done");
    is_done(&by, &given, 1, Principal::Plugin, "notes.add");

    let of = given["records"][0]["id"].as_str().expect("an id");
    let derived = format!(r#"{{ "partition": "own", "title": "of an assistant", "of": "{of}" }}"#);
    let by = home.with(|_| {});
    let given = home.call(&by, "notes.derive", derived, call_id(11));
    let given = given.expect("done");
    is_done(&by, &given, 2, Principal::AiTask, "notes.derive");
    let own = home.titles(Partition::Member(ella()), "notes");
    assert_eq!(own, ["of a plugin", "of an assistant"]);

    let by = home.asker(plugin(), everything());
    let shared = json!({ "partition": "household", "title": "shared" });
    home.call(&by, "tasks.add", shared, call_id(20))
        .expect("done");
    assert_eq!(home.titles(Partition::Household, "tasks"), ["shared"]);
    assert_eq!(home.titles(Partition::Household, "notes").len(), 0);
}

/// What an assistant writes names what it is derived from (D147): with nothing to name, nothing is stored, and the log
/// says so.
#[test]
fn an_assistant_stores_nothing_that_is_derived_from_nothing() {
    let home = Home::new("derived-from-nothing");
    let by = home.with(|_| {});
    let refused_call = home.call(&by, "tasks.add", titled("milk"), call_id(10));
    assert_eq!(refused_call, Err("record.missing_inputs".to_owned()));
    assert_eq!(home.entry(1).outcome, refused("record.missing_inputs"));
    home.wrote_nothing();
}

/// AC2: each is refused as it is, with nothing filled in, cut or left out.
#[test]
fn a_call_of_another_schema_is_no_call() {
    let home = Home::closed("schema");
    let read = |name: &str, given: String| home.pipeline.read(name, &arguments(given));
    let good = json!({ "partition": "own", "title": "milk" });
    read("tasks.add", good.clone()).expect("a call");
    for name in [
        "tasks.none",
        "tasks",
        "add",
        "reference.add",
        "",
        "Tasks.add",
    ] {
        let refused = read(name, good.clone()).expect_err(name);
        assert_eq!(refused, Fault::InvalidParams, "{name}");
    }
    for given in [
        json!({ "partition": "own" }),
        json!({ "title": "milk" }),
        json!({ "partition": "own", "title": "milk", "other": 1 }),
        json!({ "partition": "own", "title": 7 }),
        titled(&"m".repeat(201)),
        json!({ "partition": "Own", "title": "milk" }),
        json!({ "partition": "their", "title": "milk" }),
        json!({ "partition": 1, "title": "milk" }),
    ] {
        let refused = read("tasks.add", given.clone());
        assert_eq!(
            refused.expect_err("refused"),
            Fault::InvalidParams,
            "{given}"
        );
    }
}

/// AC3: with the member, the module and the token in its entry, and nothing done.
fn is_out_of_scope(label: &str, change: impl FnOnce(&mut Grant), code: &'static str) {
    let home = Home::new(label);
    let by = home.with(change);
    let answer = home.call(&by, "tasks.add", titled("milk"), call_id(10));
    assert_eq!(answer, Err(code.to_owned()));
    let entry = home.entry(1);
    assert_eq!(entry.outcome, refused(code));
    assert_eq!(entry.action.as_str(), "tasks.add");
    assert_eq!(entry.capability_token, Some(by.id));
    assert_eq!(entry.principal, Principal::AiTask);
    home.wrote_nothing();
}

#[test]
fn a_module_that_the_token_is_not_for_is_refused() {
    let other = |grant: &mut Grant| grant.modules = vec![ModuleName::from_static("notes")];
    is_out_of_scope("other-module", other, "scope.module");
}

#[test]
fn a_partition_that_the_token_is_not_for_is_refused() {
    let other = |grant: &mut Grant| grant.partitions = vec![Reach::Household];
    is_out_of_scope("other-partition", other, "scope.partition");
}

#[test]
fn an_action_that_the_token_is_not_for_is_refused() {
    let other = |grant: &mut Grant| grant.actions = vec![ActionName::from_static("notes.add")];
    is_out_of_scope("other-action", other, "scope.action");
}

/// AC3: no tool is listed that the token is not for.
#[test]
fn the_tools_of_a_token_are_listed_with_what_they_take() {
    let home = Home::new("listed");
    let listed = |by: &Asker| {
        let tokens = home.house.core.access.tokens();
        let admitted = tokens.admit(&by.instance, &by.connection, Some(&by.token), Ask::List);
        let admitted = home
            .house
            .rooms
            .runtime
            .block_on(admitted)
            .expect("admitted");
        let mut listed = home.pipeline.list(&admitted.caller);
        listed.sort_by(|one, other| one.name.cmp(&other.name));
        listed
    };
    let names = |listed: &[mcp::Tool]| {
        let names = listed.iter().map(|tool| tool.name.to_string());
        names.collect::<Vec<_>>()
    };
    let all = listed(&home.with(|_| {}));
    let of_notes = ["notes.add", "notes.announce", "notes.derive"];
    assert_eq!(names(&all)[..3], of_notes);
    assert_eq!(names(&all)[3..], ["tasks.add"]);
    let properties = concat!(
        r#"{"partition":{"enum":["own","household"]},"#,
        r#""title":{"maxLength":200,"type":"string"}}"#
    );
    let expected = format!(
        r#"{{"additionalProperties":false,"properties":{properties},"required":["partition","title"],"type":"object"}}"#
    );
    assert_eq!(all[3].input_schema.to_string(), expected);
    let own = home.with(|grant| {
        grant.partitions = vec![Reach::Own];
        grant.modules.remove(0);
    });
    let own = listed(&own);
    assert_eq!(names(&own), of_notes);
    let partition = &own[0].input_schema["properties"]["partition"];
    assert_eq!(partition.to_string(), r#"{"enum":["own"]}"#);
}

/// AC1: the first step that refuses is the one that is told. Each call here breaks the rules of every later one too.
#[test]
fn the_steps_are_taken_in_their_order() {
    let home = Home::new("order");
    let is_given = |by: &Asker| by.session.is_given(Taint::External, &Consumed::NOTHING);
    let call = |by: &Asker, call_id| {
        is_given(by);
        home.call(by, "tasks.add", titled("milk"), call_id)
    };
    let nothing = home.with(|grant| {
        grant.modules.clear();
        grant.partitions.clear();
        grant.actions = vec![ActionName::from_static("notes.add")];
    });
    assert_eq!(call(&nothing, None), Err("scope.module".to_owned()));
    let no_partition = home.with(|grant| {
        grant.partitions.clear();
        grant.actions.clear();
    });
    assert_eq!(call(&no_partition, None), Err("scope.partition".to_owned()));
    let no_action = home.with(|grant| grant.actions.clear());
    assert_eq!(call(&no_action, None), Err("scope.action".to_owned()));
    let all = home.with(|_| {});
    assert_eq!(call(&all, None), Err("call.no_id".to_owned()));
    let tainted = call(&all, call_id(10));
    assert_eq!(tainted, Err("approval.needed".to_owned()));
    let entry = home.entry(5);
    assert_eq!(entry.taint, Taint::External);
    home.wrote_nothing();
}

/// AC1: each tier with each confirmation, with and without an id.
#[test]
fn the_rules_are_those_of_the_tier() {
    let tool = |tier, confirmation| Tool {
        name: "one",
        arguments: &[],
        tier,
        network_effect: false,
        exception_class: None,
        confirmation,
        crosses_partitions: false,
        undo_handler: None,
        matrix_row: vilicus_module_api::MatrixRow {
            section: "2",
            action: "One",
        },
    };
    let (none, light) = (Confirmation::None, Confirmation::Light);
    for (tier, confirmation, with_id, without) in [
        (Tier::Read, none, Ok(()), Ok(())),
        (Tier::ReversibleWrite, none, Ok(()), Err(Denied::NoCallId)),
        (
            Tier::ReversibleWrite,
            light,
            Err(Denied::NeedsApproval),
            Err(Denied::NeedsApproval),
        ),
        (
            Tier::Irreversible,
            none,
            Err(Denied::NeedsApproval),
            Err(Denied::NeedsApproval),
        ),
        (
            Tier::HumanOnly,
            none,
            Err(Denied::HumanOnly),
            Err(Denied::HumanOnly),
        ),
    ] {
        let tool = tool(tier, confirmation);
        assert_eq!(check_rules(&tool, call_id(1)), with_id, "{tier:?}");
        assert_eq!(check_rules(&tool, None), without, "{tier:?}");
    }
}

/// AC1: what a task read of a stranger elevates what it writes, for as long as the task lasts, and not what it reads.
#[test]
fn a_tainted_task_reads_and_does_not_write() {
    for tier in [Tier::Read, Tier::ReversibleWrite, Tier::Irreversible] {
        assert_eq!(check_taint(tier, Taint::Trusted), Ok(()));
        let tainted = check_taint(tier, Taint::External);
        assert_eq!(tainted.is_ok(), tier == Tier::Read, "{tier:?}");
    }
}

/// AC4: whether or not the first answer was heard.
#[test]
fn a_call_asked_again_is_answered_with_its_first_outcome() {
    let home = Home::new("again");
    let by = home.asker(plugin(), everything());
    let first = home.call(&by, "tasks.add", titled("once"), call_id(10));
    let again = home.call(&by, "tasks.add", titled("once"), call_id(10));
    assert_eq!(first.expect("done"), again.expect("done"));
    let own = Partition::Member(ella());
    assert_eq!(home.titles(own, "tasks"), ["once"]);
    // Another call of the module in the partition under the same id is not the same one.
    for (name, given) in [
        ("tasks.add", titled("twice")),
        ("tasks.add", json!({ "partition": "own", "title": "once " })),
    ] {
        let reused = home.call(&by, name, given, call_id(10));
        assert_eq!(reused, Err("call.id_reused".to_owned()));
    }
    home.call(&by, "tasks.add", titled("once"), call_id(11))
        .expect("another call");
    assert_eq!(home.titles(own, "tasks"), ["once", "once"]);
}

/// AC4: a plugin that has the same id for the calls of two members is not given the outcome of the one for the other.
#[test]
fn a_call_for_another_member_is_another_call() {
    let home = Home::new("two-members");
    home.unlock_noe();
    let shared = || json!({ "partition": "household", "title": "milk" });
    let of_ella = home.asker(plugin(), everything());
    home.call(&of_ella, "tasks.add", shared(), call_id(10))
        .expect("done");
    let of_noe = home.asker(
        plugin(),
        Grant {
            task: id(TASK + 1),
            member: noe(),
            ..everything()
        },
    );
    let reused = home.call(&of_noe, "tasks.add", shared(), call_id(10));
    assert_eq!(reused, Err("call.id_reused".to_owned()));
}

/// AC4, AC11: a task that was tainted since is told what its call did, and does nothing new.
#[test]
fn a_call_that_was_done_is_answered_to_a_task_tainted_since() {
    let home = Home::new("tainted-since");
    let by = home.asker(plugin(), everything());
    let first = home.call(&by, "tasks.add", titled("once"), call_id(10));
    by.session.is_given(Taint::External, &Consumed::NOTHING);
    let again = home.call(&by, "tasks.add", titled("once"), call_id(10));
    assert_eq!(first.expect("done"), again.expect("done"));
    let other = home.call(&by, "tasks.add", titled("twice"), call_id(10));
    assert_eq!(other, Err("call.id_reused".to_owned()));
    let new = home.call(&by, "tasks.add", titled("twice"), call_id(11));
    assert_eq!(new, Err("approval.needed".to_owned()));
    assert_eq!(home.titles(Partition::Member(ella()), "tasks"), ["once"]);
}

/// D36: a member who is locked has nothing done for them in the household, which another one keeps open.
#[test]
fn nothing_is_done_for_a_member_who_is_locked() {
    let home = Home::new("locked-member");
    home.unlock_noe();
    let shared = |title: &str| format!(r#"{{ "partition": "household", "title": "{title}" }}"#);
    let of_ella = home.asker(plugin(), everything());
    home.call(&of_ella, "tasks.add", shared("before"), call_id(10))
        .expect("done");
    assert!(home.house.lock(ella()));
    let locked = Err("module_unavailable".to_owned());
    let late = home.call(&of_ella, "tasks.add", shared("late"), call_id(11));
    assert_eq!(late, locked);
    assert_eq!(home.entry(2).outcome, refused("module_unavailable"));
    let by_member = |member, number| {
        let given = arguments(shared("in a session"));
        let by = Admitted::of_for_tests(member);
        let called = home
            .pipeline
            .call_by_member(&by, "tasks.add", &given, id(number).into());
        let called = home.house.rooms.runtime.block_on(called);
        called.map(drop).map_err(|error| error.code.to_string())
    };
    assert_eq!(by_member(ella(), 12), locked.map(drop));
    assert_eq!(by_member(noe(), 13), Ok(()));
    let done = home.titles(Partition::Household, "tasks");
    assert_eq!(done, ["before", "in a session"]);
}

/// Story 9.5: a member who is enrolled and not admitted has no key of the household, and nothing is done for them there
/// while another one keeps it open. What is theirs is served.
#[test]
fn nothing_is_done_in_the_household_for_a_member_who_is_not_admitted() {
    let home = Home::closed("not-admitted");
    home.unlock_noe();
    home.house
        .unlock_alone(&home.house.dek, UNLOCK_WINDOW_DEFAULT);
    let given = |partition: &str| format!(r#"{{ "partition": "{partition}", "title": "milk" }}"#);
    let refused_there = Err("module_unavailable".to_owned());
    let of_ella = home.asker(plugin(), everything());
    let by_token = |partition, number| {
        let called = home.call(&of_ella, "tasks.add", given(partition), call_id(number));
        called.map(drop)
    };
    let by_member = |partition, number| {
        let given = arguments(given(partition));
        let by = Admitted::of_for_tests(ella());
        let called = home
            .pipeline
            .call_by_member(&by, "tasks.add", &given, id(number).into());
        let called = home.house.rooms.runtime.block_on(called);
        called.map(drop).map_err(|error| error.code.to_string())
    };
    let calls: [(&dyn Fn(_, _) -> _, _); 2] = [
        (&by_token, Principal::Plugin),
        (&by_member, Principal::Member),
    ];
    for (number, (call, principal)) in (0_u8..).zip(calls) {
        let (first, count) = (10 + 2 * number, 1 + 2 * usize::from(number));
        assert_eq!(call("household", first), refused_there);
        let entry = home.entry(count);
        assert_eq!(entry.outcome, refused("module_unavailable"));
        assert_eq!((entry.principal, entry.member), (principal, Some(ella())));
        assert_eq!(call("own", first + 1), Ok(()));
        assert_eq!(home.entry(count + 1).outcome, AuditOutcome::Done);
    }
    let own = Partition::Member(ella());
    assert_eq!(home.titles(own, "tasks"), ["milk", "milk"]);
    assert_eq!(home.titles(Partition::Household, "tasks").len(), 0);
}

/// The same for a call that waited for its turn as its member locked.
#[test]
fn a_call_that_waited_is_not_done_once_its_member_locked() {
    is_not_done_after("locked-as-it-waited", "module_unavailable", |home| {
        assert!(home.house.lock(ella()));
    });
}

/// Story 10.9: nor is that of a task that the kill switch ended, or the suspension of its member, if the member has
/// unlocked again by then. The file of the household was open all the time.
#[test]
fn a_call_that_waited_is_not_done_once_its_task_is_over() {
    type End = fn(&crate::tokens::Tokens);
    let ends: [(&str, End); 2] = [
        ("stopped-as-it-waited", |tokens| {
            tokens.stop_all(id(77));
        }),
        ("suspended-as-it-waited", |tokens| {
            tokens.suspend(ella());
            tokens.resume(ella());
        }),
    ];
    for (label, end) in ends {
        is_not_done_after(label, "call.task_over", |home| {
            end(home.house.core.access.tokens());
            assert!(home.house.lock(ella()));
            home.house.unlock(&home.house.dek, UNLOCK_WINDOW_DEFAULT);
        });
    }
}

/// Story 9.5: nor if they are unlocked again by then, without the key of the household.
#[test]
fn a_call_that_waited_is_not_done_once_its_member_lacks_the_household() {
    let label = "without-the-household-as-it-waited";
    is_not_done_after(label, "module_unavailable", |home| {
        assert!(home.house.lock(ella()));
        home.house
            .unlock_alone(&home.house.dek, UNLOCK_WINDOW_DEFAULT);
    });
}

/// Story 9.5: who is not admitted is told so at once, and does not wait for the file of the household.
#[test]
fn who_is_not_admitted_does_not_wait_for_the_household() {
    const TITLE: &str = "keeps the household's file";
    let home = Home::closed("not-admitted-at-once");
    home.unlock_noe();
    home.house
        .unlock_alone(&home.house.dek, UNLOCK_WINDOW_DEFAULT);
    let (started, open) = gate(TITLE);
    let writers = home.writers(Partition::Household);
    let blocking = home.house.rooms.runtime.spawn(async move {
        let blocked = call_in(&writers, handlers(), "tasks", "block", TITLE);
        blocked.await.map(drop)
    });
    started.recv_timeout(LONG).expect("the handler runs");
    let given = arguments(json!({ "partition": "household", "title": "milk" }));
    let by = Admitted::of_for_tests(ella());
    let called = home
        .pipeline
        .call_by_member(&by, "tasks.add", &given, id(10).into());
    let runtime = &home.house.rooms.runtime;
    let refused = runtime.block_on(async { tokio::time::timeout(LONG, called).await });
    open.send(()).expect("the handler waits");
    let refused = refused.expect("before the file is free");
    assert_eq!(
        refused.expect_err("not admitted").code.as_str(),
        "module_unavailable"
    );
    let blocking = runtime.block_on(blocking);
    blocking.expect("joined").expect("ran");
}

/// A call in the household that waits for its turn while `change` is made is refused with `code`.
fn is_not_done_after(label: &str, code: &str, change: impl FnOnce(&Home)) {
    const TITLE: &str = "holds the household's file";
    let home = Home::new(label);
    home.unlock_noe();
    let of_ella = home.asker(plugin(), everything());
    let (started, open) = gate(TITLE);
    let writers = home.writers(Partition::Household);
    let blocking = home.house.rooms.runtime.spawn(async move {
        let blocked = call_in(&writers, handlers(), "tasks", "block", TITLE);
        blocked.await.map(drop)
    });
    started.recv_timeout(LONG).expect("the handler runs");
    let given = json!({ "partition": "household", "title": "waits" });
    let asked = home.pipeline.read("tasks.add", &arguments(given));
    let tokens = home.house.core.access.tokens();
    let (by, connection) = (&of_ella.instance, &of_ella.connection);
    let admitted = tokens.admit(by, connection, Some(&of_ella.token), Ask::Call);
    let admitted = home.house.rooms.runtime.block_on(admitted);
    let caller = admitted.expect("admitted").caller;
    let called = home
        .pipeline
        .call(&caller, asked.expect("a call"), call_id(10));
    let mut called = std::pin::pin!(called);
    // Once is enough for it to have found its member unlocked, and it waits for the file.
    let is_waiting =
        home.house.rooms.runtime.block_on(async {
            std::future::poll_fn(|cx| Poll::Ready(called.as_mut().poll(cx))).await
        });
    assert!(is_waiting.is_pending());
    change(&home);
    open.send(()).expect("the handler waits");
    let refused = home.house.rooms.runtime.block_on(called);
    assert_eq!(refused.expect_err("over").code.as_str(), code);
    let blocking = home.house.rooms.runtime.block_on(blocking);
    blocking.expect("joined").expect("ran");
    assert_eq!(home.titles(Partition::Household, "tasks"), [TITLE]);
}

/// What the hash of a call is made of has all that the call asks for.
#[test]
fn every_part_of_a_call_is_in_its_hash() {
    let home = Home::closed("hash");
    let hash_for = |member, name: &str, given: String| {
        let asked = home.pipeline.read(name, &arguments(given)).expect("a call");
        let meant = Meant {
            member,
            asked: &asked,
        };
        let bytes = CanonicalBytes::encode(&meant).expect("canonical");
        sha256(bytes.as_bytes())
    };
    let hash = |name: &str, given: String| hash_for(ella(), name, given);
    let one = hash("tasks.add", titled("milk"));
    assert_eq!(one, hash("tasks.add", titled("milk")));
    assert_ne!(one, hash_for(noe(), "tasks.add", titled("milk")));
    assert_ne!(one, hash("notes.add", titled("milk")));
    assert_ne!(one, hash("tasks.add", titled("bread")));
    let shared = json!({ "partition": "household", "title": "milk" });
    assert_ne!(one, hash("tasks.add", shared));
}

/// AC1: a member goes the same way, with what is theirs, and has no token.
#[test]
fn a_member_calls_a_tool_in_their_own_name() {
    let home = Home::new("member");
    let call = |member, number, given: String| {
        let given = arguments(given);
        let by = Admitted::of_for_tests(member);
        let called = home
            .pipeline
            .call_by_member(&by, "tasks.add", &given, id(number).into());
        let called = home.house.rooms.runtime.block_on(called);
        called.map_err(|error| error.code.to_string())
    };
    call(ella(), 10, titled("mine")).expect("done");
    let entry = home.entry(1);
    assert_eq!(entry.principal, Principal::Member);
    assert_eq!(entry.member, Some(ella()));
    assert_eq!(entry.capability_token, None);
    assert_eq!(home.titles(Partition::Member(ella()), "tasks"), ["mine"]);
    let refused = call(ella(), 11, json!({ "partition": "own" }));
    assert_eq!(refused, Err("call.invalid".to_owned()));
    // Their own partition is theirs, and that of the other is not open.
    let closed = call(noe(), 12, titled("not mine"));
    assert_eq!(closed, Err("module_unavailable".to_owned()));
    assert_eq!(home.titles(Partition::Member(ella()), "tasks"), ["mine"]);
}

/// AC1: with its entry, and it may be asked again once the member is there.
#[test]
fn a_call_in_a_closed_partition_is_refused() {
    let home = Home::closed("closed");
    let by = home.with(|_| {});
    let answer = home.call(&by, "tasks.add", titled("milk"), call_id(10));
    assert_eq!(answer, Err("module_unavailable".to_owned()));
    assert_eq!(home.entry(1).outcome, refused("module_unavailable"));
}

/// AC11: neither says to send the call again as if it had done nothing, and a refusal is told as what it is.
#[test]
fn a_call_that_may_be_done_is_not_said_to_have_failed() {
    let answer = |acted| answer(Tier::ReversibleWrite, acted).expect_err("no outcome");
    let unaudited = |outcome| ActionError::Unaudited {
        outcome,
        error: Unrecorded::Away,
    };
    let done = answer(Err(unaudited(Ok(CallResult::AlreadyConsumed))));
    assert_eq!(done.code.as_str(), "call.done_not_recorded");
    assert_eq!(done.retry_class, RetryClass::NotRetryable);
    let unknown = answer(Err(ActionError::Unknown));
    assert_eq!(unknown.code.as_str(), "call.unknown_outcome");
    assert_eq!(unknown.retry_class, RetryClass::UnknownOutcome);
    for error in [
        ActionError::Refused(Refusal::Stopping),
        unaudited(Err(Refusal::Stopping)),
    ] {
        let refused = answer(Err(error));
        assert_eq!(refused.code.as_str(), "core.stopping");
        assert_eq!(refused.retry_class, RetryClass::Retryable);
    }
}

/// Each reason has words of its own.
#[test]
fn each_refusal_has_its_code_and_its_message() {
    let mut codes: Vec<_> = Denied::ALL.iter().map(|one| one.code()).collect();
    for one in Denied::ALL {
        let expected = format!("error.{}", one.code());
        assert_eq!(one.message_key().as_str(), expected);
        assert_eq!(one.retry_class(), RetryClass::NotRetryable);
    }
    codes.sort_by(|one, other| one.as_str().cmp(other.as_str()));
    codes.dedup();
    assert_eq!(codes.len(), Denied::ALL.len());
}

/// What a tool reads goes into the task as it is given to it.
#[test]
fn what_a_task_read_is_in_its_next_call() {
    let home = Home::closed("read");
    let by = home.with(|_| {});
    let read = Consumed {
        data_types: vec![DataType::Meals],
        ..Consumed::NOTHING
    };
    by.session.is_given(Taint::Trusted, &read);
    by.session.is_given(Taint::Trusted, &read);
    let (taint, consumed) = by.session.consumed();
    assert_eq!(taint, Taint::Trusted);
    assert_eq!(consumed.data_types, [DataType::Meals]);
}

/// AC10: whoever would answer a tool another way is found here. The doubles of the tests are the only others.
#[test]
fn the_pipeline_is_the_only_one_that_answers_tools() {
    let sources = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let found = Mutex::new(Vec::new());
    visit(&sources, &|path, text| {
        let is_of_tests = path.components().any(|part| part.as_os_str() == "tests")
            || path.file_name().is_some_and(|name| name == "tests.rs");
        let places = text.lines().filter(|line| {
            let line = line.trim_start();
            line.starts_with("impl") && (line.contains("Tools for") || line.contains("Sealed for"))
        });
        if !is_of_tests {
            let places = places.map(|line| line.trim().to_owned());
            found.lock().expect("held").extend(places);
        }
    });
    assert_eq!(
        found.into_inner().expect("held"),
        [
            "impl<I: Send + Sync + 'static> Sealed for Pipeline<I> {}",
            "impl<I: Issuer> Tools for Pipeline<I> {",
        ]
    );
}

fn visit(directory: &Path, look: &impl Fn(&Path, &str)) {
    for entry in std::fs::read_dir(directory).expect("read") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            visit(&path, look);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            look(&path, &std::fs::read_to_string(&path).expect("read"));
        }
    }
}

/// Story 10.9, AC2: nothing that has a token triggers the kill switch or lifts it, whatever it read and whatever its token
/// says: there is no such tool, and a token names actions of tools alone.
#[test]
fn no_assistant_and_no_plugin_reaches_the_kill_switch() {
    let home = Home::new("kill-switch");
    let tokens = home.house.core.access.tokens();
    let names = ["kill_switch.trigger", "kill_switch.resume", "killswitch"];
    for instance in [planner(), plugin()] {
        let mut grant = everything();
        let actions = names.iter().filter_map(|name| ActionName::parse(name).ok());
        grant.actions.extend(actions);
        let by = home.asker(instance, grant);
        let read = by.session.consumed().1;
        by.session.is_given(Taint::External, &read);
        let connection = &by.connection;
        let admitted = tokens.admit(&by.instance, connection, Some(&by.token), Ask::List);
        let admitted = home.house.rooms.runtime.block_on(admitted);
        let listed = home.pipeline.list(&admitted.expect("admitted").caller);
        assert!(!listed.is_empty());
        assert!(listed.iter().all(|tool| !tool.name.contains("kill")));
        for name in names {
            for given in ["{}", r#"{"scope":"everything"}"#, r#""everything""#] {
                let given = Arguments::from_cbor(&Cbor::Bytes(given.as_bytes().to_vec()));
                let Ok(given) = given else { continue };
                let read = home.pipeline.read(name, &given);
                assert_eq!(read.expect_err(name), Fault::InvalidParams, "{name}");
            }
        }
    }
    assert_eq!(tokens.stopped(), None);
}
