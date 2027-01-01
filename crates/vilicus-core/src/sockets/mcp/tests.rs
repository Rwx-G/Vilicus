//! Story 10.1, AC3 to AC5, and Story 10.2: the socket of an AI process, over a real connection. `vilicus_proto::mcp` has the
//! tests of each message.

use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use vilicus_proto::frame;
use vilicus_proto::plugin_state::StateValue;
use vilicus_types::{DataType, EffectiveTaint, ErrorCode, Id, MessageKey, Principal, RetryClass};

use super::*;
use crate::instances::{AiProcess, AiRole, Provider};
use crate::sockets::Limits;
use crate::sockets::tests::{Client, Core, GROUP, LIMITS, MCP, Said, make_peer};
use crate::tokens::tests::grant;
use crate::tokens::{Grant, HasRead};

/// The process every test but one plays.
fn process() -> AiProcess {
    AiProcess {
        role: AiRole::Planner,
        member: id("017f22e2-79b0-7cc3-98c4-dc0c0c07398f"),
        provider: Provider::parse("local").expect("a name"),
    }
}

fn id(text: &str) -> Id {
    text.parse().expect("an id")
}

/// Tools that count their calls, and give each process that connects a token for its task.
#[derive(Default)]
pub(crate) struct Counted {
    calls: AtomicUsize,
    lists: AtomicUsize,
    /// The connections, the last one at the end.
    pub(crate) held: Mutex<Vec<Held>>,
    /// What each value was stored with.
    pub(crate) stored: Mutex<Vec<Consumed>>,
}

impl Counted {
    pub(crate) fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

/// What a token of `process` is for.
fn grant_of(process: &AiProcess) -> Grant {
    let mut grant = grant(process.member);
    match process.role {
        AiRole::Reader => grant.actions.clear(),
        AiRole::Researcher { task } => grant.task = task,
        AiRole::Planner | AiRole::Drafter => {}
    }
    grant
}

impl Sealed for Counted {}

impl Tools for Counted {
    type Read = (String, Object);

    fn connected(&self, held: Held) {
        if let Some(process) = held.instance().process() {
            held.issue(grant_of(process)).expect("issued");
        }
        self.held.lock().expect("held").push(held);
    }

    fn list(&self, caller: &Caller) -> Vec<Tool> {
        self.lists.fetch_add(1, Ordering::SeqCst);
        vec![Tool {
            name: "echo".into(),
            description: "Gives its arguments.",
            input_schema: said_of(caller).into(),
        }]
    }

    fn read(&self, name: &str, arguments: &Arguments) -> Result<Self::Read, Fault> {
        if ![
            "echo", "large", "who", "slow", "refused", "call_id", "health", "text", "given",
        ]
        .contains(&name)
        {
            return Err(Fault::InvalidParams);
        }
        Ok((name.to_owned(), arguments.read()?))
    }

    async fn call(
        &self,
        caller: &Caller,
        (name, given): Self::Read,
        call_id: Option<CallId>,
    ) -> Result<Object, ClientError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        match &*name {
            "large" => {
                let text = "x".repeat(Mcp::<Self>::KIND.max_message_len() as usize);
                Ok([("text".to_owned(), text.into())].into_iter().collect())
            }
            "who" => Ok([("process".to_owned(), said_of(caller).into())]
                .into_iter()
                .collect()),
            "call_id" => {
                let call_id = call_id.map(|id| id.to_string());
                Ok([("call_id".to_owned(), call_id.into())]
                    .into_iter()
                    .collect())
            }
            "slow" => std::future::pending().await,
            "health" => {
                let health = Consumed {
                    data_types: vec![DataType::Health],
                    taint: EffectiveTaint::Trusted,
                };
                caller.session().is_given(&HasRead {
                    consumed: health,
                    ..HasRead::NOTHING
                });
                Ok(Object::new())
            }
            "text" => {
                let of_their_own = HasRead {
                    consumed: Consumed {
                        data_types: vec![DataType::Health],
                        taint: EffectiveTaint::Trusted,
                    },
                    written_by: vec![caller.scope().member()],
                    texts_by: vec![caller.scope().member()],
                    ..HasRead::NOTHING
                };
                caller.session().is_given(&of_their_own);
                Ok(Object::new())
            }
            "given" => {
                let given = format!("{:?}", caller.session().has_read());
                Ok([("given".to_owned(), given.into())].into_iter().collect())
            }
            "refused" => Err(ClientError {
                code: ErrorCode::from_static("policy.denied"),
                message_key: MessageKey::from_static("error.policy.denied"),
                retry_class: RetryClass::NotRetryable,
            }),
            _ => Ok(given),
        }
    }

    /// There is a value of a mail under each name, and no room for another under `full`.
    async fn state(
        &self,
        plugin: OwnedPlugin,
        asked: StateRequest,
        consumed: Consumed,
    ) -> Result<(StateReply, Consumed), StateRefused> {
        match asked {
            StateRequest::Get(_) => {
                let value = StateValue::new(plugin.id.to_bytes().to_vec());
                let mail = Consumed {
                    data_types: vec![DataType::MailRaw],
                    taint: EffectiveTaint::External,
                };
                Ok((StateReply::Found(value.expect("short")), mail))
            }
            StateRequest::Put { name, .. } if name.as_str() == "full" => Err(StateRefused::Full),
            StateRequest::Put { name, .. } if name.as_str() == "broken" => {
                Err(StateRefused::Unavailable)
            }
            StateRequest::Put { .. } => {
                self.stored.lock().expect("held").push(consumed);
                Ok((StateReply::Stored, Consumed::NOTHING))
            }
            StateRequest::Delete(_) => Ok((StateReply::Deleted, Consumed::NOTHING)),
            StateRequest::Names => Ok((StateReply::Names(Vec::new()), Consumed::NOTHING)),
        }
    }

    async fn remove_state(&self, _: OwnedPlugin) -> std::io::Result<()> {
        Ok(())
    }
}

/// Every part of the process of `caller`, and the task of its token.
fn said_of(caller: &Caller) -> String {
    let Some(process) = caller.process() else {
        return format!("a plugin for {}", caller.scope().member());
    };
    said(process, caller.scope().task())
}

fn said(process: &AiProcess, task: Id) -> String {
    let AiProcess {
        role,
        member,
        provider,
    } = process;
    format!("{role:?} for {member} with {} at {task}", provider.as_str())
}

/// A Core with an AI process, which this process is.
struct Ai {
    core: Core,
    unit: String,
    tools: Arc<Counted>,
}

impl Ai {
    fn new(limits: Limits) -> Self {
        Self::of(limits, process())
    }

    fn of(limits: Limits, process: AiProcess) -> Self {
        let core = Core::with_this_process(limits);
        let instance = Instance::ai(process).expect("an instance");
        let unit = instance.unit().to_string();
        let tools: Arc<Counted> = Arc::default();
        serve(&core, instance, &tools);
        Self { core, unit, tools }
    }

    /// A client that has its token.
    fn connect(&self) -> Asking {
        Asking::connect(&self.core, &self.unit)
    }

    fn calls(&self) -> usize {
        self.tools.calls()
    }
}

/// Serves `tools` to `instance`, which this process is.
pub(crate) fn serve(core: &Core, instance: Instance, tools: &Arc<Counted>) {
    make_peer(&core.peers, instance.unit().as_str());
    let cgroups = Said::new(|| Ok(GROUP.to_owned()));
    core.sockets
        .listen_instance(instance, cgroups, Arc::clone(tools), core.tokens.clone())
        .expect("listening");
}

/// An AI process, with the token it sends.
struct Asking {
    client: Client,
    token: String,
}

impl Asking {
    fn connect(core: &Core, unit: &str) -> Self {
        let mut client = Client::connect(&core.path(unit));
        let token = given_token(&mut client);
        Self { client, token }
    }

    /// What it is answered to its list.
    fn list(&mut self) -> String {
        send(&mut self.client, &with_token(MCP, &self.token));
        receive(&mut self.client)
    }
}

/// The token that comes next.
fn given_token(client: &mut Client) -> String {
    let given = receive(client);
    let (_, token) = given.split_once(r#""token":""#).expect("a token");
    let token = token.split_once('"').expect("its end").0;
    assert_eq!(token.len(), 32, "{given}");
    token.to_owned()
}

/// The request `message` with `token`.
fn with_token(message: &[u8], token: &str) -> Vec<u8> {
    let message = std::str::from_utf8(message).expect("text");
    let field = format!(r#""_meta":{{"vilicus/capabilityToken":"{token}","#);
    let with = message.replacen(r#""_meta":{"#, &field, 1);
    assert_ne!(with, message);
    with.into_bytes()
}

fn send(client: &mut Client, message: &[u8]) {
    frame::write_frame(&mut client.0, SocketKind::Control, message).expect("sent");
}

fn receive(client: &mut Client) -> String {
    let answer = frame::read_frame(&mut client.0, SocketKind::Control).expect("an answer");
    String::from_utf8(answer).expect("text")
}

fn call(asking: &mut Asking, name: &str, arguments: &str) -> String {
    let message = with_token(&call_without(name, arguments), &asking.token);
    send(&mut asking.client, &message);
    receive(&mut asking.client)
}

fn call_without(name: &str, arguments: &str) -> Vec<u8> {
    let list = std::str::from_utf8(MCP).expect("text");
    let call = list.replace("tools/list", "tools/call").replace(
        "}}}",
        &format!(r#"}}}},"name":"{name}","arguments":{arguments}}}"#),
    );
    call.into_bytes()
}

#[test]
fn an_ai_process_lists_and_calls_its_tools() {
    let ai = Ai::new(LIMITS);
    let mut client = ai.connect();
    let listed = client.list();
    assert!(listed.contains(r#""name":"echo""#), "{listed}");
    let answer = call(&mut client, "echo", r#"{"label":"milk"}"#);
    assert!(
        answer.contains(r#""structuredContent":{"label":"milk"}"#),
        "{answer}"
    );
    assert!(answer.contains(r#""isError":false"#), "{answer}");
    // Refused by the tool, which is a result, and by the protocol, which is not. Both are answered, and the
    // connection goes on.
    let refused = call(&mut client, "refused", "{}");
    assert!(refused.contains(r#""isError":true"#), "{refused}");
    assert!(refused.contains(r#""code":"policy.denied""#), "{refused}");
    for answer in [
        call(&mut client, "none", "{}"),
        call(&mut client, "echo", "[]"),
        call(&mut client, "echo", r#"{},"x":1"#),
    ] {
        assert!(answer.contains(r#""error":{"code":-32602"#), "{answer}");
    }
    assert_eq!(ai.calls(), 2, "what is no call reaches no tool");
    assert_eq!(client.list(), listed);
}

/// AC4 of Story 10.3: the tools are given the id of the client, and none that it did not give.
#[test]
fn the_tools_are_told_the_id_of_a_call() {
    const ID: &str = "017f22e2-79b0-7cc3-98c4-dc0c0c07398e";
    let ai = Ai::new(LIMITS);
    let mut client = ai.connect();
    let without = call(&mut client, "call_id", "{}");
    assert!(without.contains(r#"{"call_id":null}"#), "{without}");
    let with_id = with_token(&call_without("call_id", "{}"), &client.token);
    let with_id = String::from_utf8(with_id).expect("text");
    let meta = format!(r#""_meta":{{"vilicus/callId":"{ID}","#);
    let with_id = with_id.replace(r#""_meta":{"#, &meta);
    send(&mut client.client, with_id.as_bytes());
    let answer = receive(&mut client.client);
    let expected = format!(r#"{{"call_id":"{ID}"}}"#);
    assert!(answer.contains(&expected), "{answer}");
}

/// AC8 of Story 10.2: what an AI process may do depends on what it does, for whom, with whose model and for which task:
/// whatever answers it is told by the Core, and not by the process. Two of them are researchers of one member.
#[test]
fn the_tools_are_told_which_process_asks() {
    let member = id("017f22e2-79b0-7cc3-98c4-dc0c0c07398e");
    let task = id("017f22e2-79b0-7cc3-98c4-dc0c0c07398d");
    let provider = |name| Provider::parse(name).expect("a name");
    for asking in [
        process(),
        AiProcess {
            role: AiRole::Drafter,
            ..process()
        },
        AiProcess {
            member,
            ..process()
        },
        AiProcess {
            provider: provider("remote"),
            ..process()
        },
        AiProcess {
            role: AiRole::Researcher { task },
            ..process()
        },
        AiProcess {
            role: AiRole::Researcher { task: member },
            ..process()
        },
    ] {
        let ai = Ai::of(LIMITS, asking.clone());
        let mut client = ai.connect();
        let listed = client.list();
        let expected = said(&asking, grant_of(&asking).task);
        assert!(listed.contains(&expected), "{listed}");
        let called = call(&mut client, "who", "{}");
        assert!(called.contains(&expected), "{called}");
    }
}

/// From its length alone: the bytes of the message never come.
#[test]
fn a_message_that_is_too_large_is_refused_before_it_is_read() {
    let ai = Ai::new(LIMITS);
    let mut client = ai.connect();
    let len = SocketKind::Control.max_message_len() + 1;
    client.client.0.write_all(&len.to_be_bytes()).expect("sent");
    assert!(client.client.is_closed());
    ai.core.refused(&ai.unit, Refusal::FrameTooLarge);
}

#[test]
fn a_message_that_is_no_request_ends_the_connection() {
    let ai = Ai::new(LIMITS);
    for message in [
        &b"{"[..],
        b"\xa1\x01\x02",
        br#"{"jsonrpc":"2.0","method":"notifications/cancelled"}"#,
    ] {
        let mut client = ai.connect();
        send(&mut client.client, message);
        assert!(client.client.is_closed());
        ai.core.refused(&ai.unit, Refusal::InvalidMessage);
    }
    assert_eq!(ai.calls(), 0);
}

/// Of the member's unit and not of another: MCP is served to nobody else (I24), and the refusal is recorded as
/// that of what the process passed for.
#[test]
fn a_process_of_another_unit_is_not_heard() {
    let ai = Ai::new(LIMITS);
    ai.core.list(GROUP, &[]);
    let mut client = Client::connect(&ai.core.path(&ai.unit));
    let _ = frame::write_frame(&mut client.0, SocketKind::Control, MCP);
    assert!(client.is_closed());
    ai.core.refused(&ai.unit, Refusal::OtherUnit);
    let entries = ai.core.writer.wait_for(1);
    assert_eq!(entries[0].principal, Principal::AiTask);
}

#[test]
fn a_call_without_an_answer_in_time_is_told_so() {
    let ai = Ai::new(Limits {
        answer: Duration::from_millis(50),
        ..LIMITS
    });
    let mut client = ai.connect();
    let answer = call(&mut client, "slow", "{}");
    assert!(answer.contains(r#""code":"core.no_answer""#), "{answer}");
    client.list();
}

#[test]
fn an_answer_that_fits_no_frame_is_told_so() {
    let ai = Ai::new(LIMITS);
    let answer = call(&mut ai.connect(), "large", "{}");
    assert!(answer.contains(r#""code":"core.unsendable""#), "{answer}");
}

#[test]
fn a_core_that_stops_calls_no_tool() {
    let ai = Ai::new(LIMITS);
    let mut client = ai.connect();
    call(&mut client, "echo", "{}");
    ai.core.stop.begin();
    let answer = call(&mut client, "echo", "{}");
    assert!(answer.contains(r#""code":"core.stopping""#), "{answer}");
    assert_eq!(ai.calls(), 1);
}

fn is_refused(answer: &str, code: &str) -> bool {
    answer.contains(r#""error":{"code":-32050"#) && answer.contains(&format!(r#""code":"{code}""#))
}

/// AC3 of Story 10.2: every request, and none of them reaches a tool.
#[test]
fn a_request_without_a_token_or_with_another_is_refused_and_the_connection_goes_on() {
    let ai = Ai::new(LIMITS);
    let mut client = ai.connect();
    let list = std::str::from_utf8(MCP).expect("text");
    let requests = [
        list.replace("tools/list", "server/discover").into_bytes(),
        MCP.to_vec(),
        call_without("echo", "{}"),
    ];
    for request in &requests {
        send(&mut client.client, request);
        let answer = receive(&mut client.client);
        assert!(is_refused(&answer, "token.missing"), "{answer}");
        send(&mut client.client, &with_token(request, &"0".repeat(32)));
        let answer = receive(&mut client.client);
        assert!(is_refused(&answer, "token.unknown"), "{answer}");
    }
    assert_eq!(ai.tools.lists.load(Ordering::SeqCst), 0);
    assert_eq!(ai.calls(), 0);
    let entries = ai.core.writer.wait_for(2 * requests.len());
    assert_eq!(entries.len(), 2 * requests.len());
    call(&mut client, "echo", "{}");
    assert_eq!(ai.calls(), 1);
}

/// One that breaks the protocol is answered so, and is in the log without what it said, whatever its token.
#[test]
fn a_request_that_breaks_the_protocol_has_an_entry() {
    let ai = Ai::new(LIMITS);
    let mut client = ai.connect();
    let list = std::str::from_utf8(MCP).expect("text");
    let good = with_token(MCP, &client.token);
    let good = std::str::from_utf8(&good).expect("text");
    let requests = [
        list.replace("tools/list", "resources/list"),
        good.replace("tools/list", "resources/list"),
        good.replace(&client.token, "no token"),
        String::from_utf8(call_without("echo", "[]")).expect("text"),
    ];
    for request in &requests {
        send(&mut client.client, request.as_bytes());
        let answer = receive(&mut client.client);
        assert!(answer.contains(r#""error":{"code":-326"#), "{answer}");
    }
    let entries = ai.core.writer.wait_for(requests.len());
    assert_eq!(entries.len(), requests.len());
    for entry in &entries {
        assert_eq!(entry.action.as_str(), "tool.request");
        let why = vilicus_types::ErrorCode::from_static("request.malformed");
        assert_eq!(
            entry.outcome,
            vilicus_proto::audit::AuditOutcome::Refused(why)
        );
        assert_eq!(entry.member, Some(process().member));
        assert_eq!(entry.capability_token, None);
        let expected = crate::audit::tests::hash_of(entry.id, &ai.unit);
        assert_eq!(entry.parameters, expected, "nothing but who asked");
    }
}

/// AC2 of Story 10.2: the calls are counted wherever they come from, and whatever becomes of them.
#[test]
fn a_token_that_is_spent_calls_nothing() {
    let ai = Ai::new(LIMITS);
    let mut client = ai.connect();
    let budget = vilicus_types::CAPABILITY_TOKEN_DEFAULT_BUDGET as usize;
    for _ in 0..budget {
        client.list();
        call(&mut client, "refused", "{}");
    }
    let answer = call(&mut client, "echo", "{}");
    assert!(is_refused(&answer, "token.spent"), "{answer}");
    assert_eq!(ai.calls(), budget);
    let listed = client.list();
    assert!(listed.contains(r#""name":"echo""#), "{listed}");
    // The Core gives another for the next task, on the same connection.
    let held = ai.tools.held.lock().expect("held").pop().expect("one");
    held.issue(grant_of(&process())).expect("issued");
    client.token = given_token(&mut client.client);
    let answer = call(&mut client, "echo", "{}");
    assert!(answer.contains(r#""isError":false"#), "{answer}");
}

/// AC4 of Story 10.2: the call that waits is answered, and the next one fails.
#[test]
fn a_call_that_waits_ends_with_its_token() {
    let ai = Ai::new(LIMITS);
    let mut client = ai.connect();
    let slow = with_token(&call_without("slow", "{}"), &client.token);
    send(&mut client.client, &slow);
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while ai.calls() == 0 {
        assert!(std::time::Instant::now() < deadline, "no call");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(ai.core.tokens.revoke_all_of(process().member), 1);
    let answer = receive(&mut client.client);
    assert!(answer.contains(r#""code":"token.revoked""#), "{answer}");
    let answer = call(&mut client, "echo", "{}");
    assert!(is_refused(&answer, "token.unknown"), "{answer}");
}

/// AC8 of Story 10.2.
#[test]
fn a_reader_has_no_tool_and_calls_none() {
    let reader = AiProcess {
        role: AiRole::Reader,
        ..process()
    };
    let ai = Ai::of(LIMITS, reader);
    let mut client = ai.connect();
    let listed = client.list();
    assert!(listed.contains(r#""tools":[]"#), "{listed}");
    for _ in 0..2 {
        let answer = call(&mut client, "echo", "{}");
        assert!(is_refused(&answer, "token.no_tools"), "{answer}");
    }
    assert_eq!(ai.tools.lists.load(Ordering::SeqCst), 0);
    assert_eq!(ai.calls(), 0);
    assert_eq!(ai.core.writer.wait_for(2).len(), 2);
}

/// A token may come while a message is on its way: neither is lost.
#[test]
fn a_token_that_comes_within_a_message_leaves_it_whole() {
    let ai = Ai::new(LIMITS);
    let mut client = ai.connect();
    let request = with_token(MCP, &client.token);
    let length = u32::try_from(request.len()).expect("short").to_be_bytes();
    let (begin, rest) = request.split_at(request.len() / 2);
    client.client.0.write_all(&length).expect("sent");
    client.client.0.write_all(begin).expect("sent");
    let held = ai.tools.held.lock().expect("held").pop().expect("one");
    held.issue(grant_of(&process())).expect("issued");
    let next = given_token(&mut client.client);
    assert_ne!(next, client.token);
    client.client.0.write_all(rest).expect("sent");
    let listed = receive(&mut client.client);
    assert!(listed.contains(r#""name":"echo""#), "{listed}");
}
