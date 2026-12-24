//! Story 10.1, AC3 to AC5: the socket of an AI process, over a real connection. `vilicus_proto::mcp` has the
//! tests of each message.

use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use vilicus_proto::frame;
use vilicus_types::{ErrorCode, Id, MessageKey, Principal, RetryClass};

use super::*;
use crate::instances::{AiRole, Provider};
use crate::sockets::tests::{Client, Core, GROUP, LIMITS, MCP, Said, make_peer};
use crate::sockets::{Limits, PeerUnit};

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

/// Tools that count their calls.
#[derive(Default)]
struct Counted(AtomicUsize);

impl Tools for Counted {
    fn list(&self, process: &AiProcess) -> Vec<Tool> {
        vec![Tool {
            name: "echo",
            description: "Gives its arguments.",
            input_schema: said_of(process).into(),
        }]
    }

    async fn call(
        &self,
        process: &AiProcess,
        _: &Arc<Connection>,
        name: &str,
        arguments: Arguments,
    ) -> Result<Result<Object, ClientError>, Fault> {
        self.0.fetch_add(1, Ordering::SeqCst);
        match name {
            "echo" => arguments.read().map(Ok),
            "large" => {
                let text = "x".repeat(Mcp::<Self>::KIND.max_message_len() as usize);
                Ok(Ok([("text".to_owned(), text.into())].into_iter().collect()))
            }
            "who" => Ok(Ok([("process".to_owned(), said_of(process).into())]
                .into_iter()
                .collect())),
            "slow" => std::future::pending().await,
            "refused" => Ok(Err(ClientError {
                code: ErrorCode::from_static("policy.denied"),
                message_key: MessageKey::from_static("error.policy.denied"),
                retry_class: RetryClass::NotRetryable,
            })),
            _ => Err(Fault::InvalidParams),
        }
    }
}

/// Every part of `process`.
fn said_of(process: &AiProcess) -> String {
    let AiProcess {
        role,
        member,
        provider,
    } = process;
    format!("{role:?} for {member} with {}", provider.as_str())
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
        let unit = core.unit.replace("plugin", "ai");
        make_peer(&core.peers, &unit);
        let tools: Arc<Counted> = Arc::default();
        let parsed = PeerUnit::parse(&unit).expect("a unit");
        let cgroups = Said::new(|| Ok(GROUP.to_owned()));
        core.sockets
            .listen_ai(parsed, process, cgroups, Arc::clone(&tools))
            .expect("listening");
        Self { core, unit, tools }
    }

    fn connect(&self) -> Client {
        Client::connect(&self.core.path(&self.unit))
    }

    fn calls(&self) -> usize {
        self.tools.0.load(Ordering::SeqCst)
    }
}

fn send(client: &mut Client, message: &[u8]) {
    frame::write_frame(&mut client.0, SocketKind::Control, message).expect("sent");
}

fn receive(client: &mut Client) -> String {
    let answer = frame::read_frame(&mut client.0, SocketKind::Control).expect("an answer");
    String::from_utf8(answer).expect("text")
}

fn call(client: &mut Client, name: &str, arguments: &str) -> String {
    let list = std::str::from_utf8(MCP).expect("text");
    let call = list.replace("tools/list", "tools/call").replace(
        "}}}",
        &format!(r#"}}}},"name":"{name}","arguments":{arguments}}}"#),
    );
    send(client, call.as_bytes());
    receive(client)
}

#[test]
fn an_ai_process_lists_and_calls_its_tools() {
    let ai = Ai::new(LIMITS);
    let mut client = ai.connect();
    send(&mut client, MCP);
    let listed = receive(&mut client);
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
    assert_eq!(ai.calls(), 3, "what is no call reaches no tool");
    send(&mut client, MCP);
    assert_eq!(receive(&mut client), listed);
}

/// What an AI process may do depends on what it does, for whom and with whose model: whatever answers it is told by
/// the Core, and not by the process.
#[test]
fn the_tools_are_told_which_process_asks() {
    let member = id("017f22e2-79b0-7cc3-98c4-dc0c0c07398e");
    let task = id("017f22e2-79b0-7cc3-98c4-dc0c0c07398d");
    let provider = |name| Provider::parse(name).expect("a name");
    for asking in [
        AiProcess {
            role: AiRole::Reader,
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
    ] {
        let ai = Ai::of(LIMITS, asking.clone());
        let mut client = ai.connect();
        send(&mut client, MCP);
        let listed = receive(&mut client);
        let expected = said_of(&asking);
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
    client.0.write_all(&len.to_be_bytes()).expect("sent");
    assert!(client.is_closed());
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
        send(&mut client, message);
        assert!(client.is_closed());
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
    let mut client = ai.connect();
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
    send(&mut client, MCP);
    receive(&mut client);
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
