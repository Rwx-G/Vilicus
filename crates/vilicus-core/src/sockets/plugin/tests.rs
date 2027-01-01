//! Story 10.2: the socket of a plugin, over a real connection, and the token of one peer in the hands of another.

use std::io::Read;
use std::os::unix::net::UnixStream;
use std::sync::Mutex;
use std::sync::mpsc as std_mpsc;

use vilicus_proto::audit::AuditOutcome;
use vilicus_proto::frame;
use vilicus_proto::mcp::{Arguments, Object};
use vilicus_proto::message::{Message, Response};
use vilicus_proto::plugin::PluginMessage;
use vilicus_types::{ErrorCode, Principal, Taint};

use super::*;
use crate::instances::{AiProcess, AiRole, Provider};
use crate::sockets::mcp::tests::{Counted, serve};
use crate::sockets::tests::{
    Client, Core, GROUP, LIMITS, LONG, MCP, Said, list, make_peer, peer, until,
};
use crate::tokens::tests::{grant, id, tainted};
use crate::tokens::{Grant, Held};

fn plugin() -> Instance {
    Instance::plugin("double", crate::tokens::tests::id(90)).expect("a plugin")
}

fn planner() -> Instance {
    let process = AiProcess {
        role: AiRole::Planner,
        member: id(1),
        provider: Provider::parse("local").expect("a name"),
    };
    Instance::ai(process).expect("an instance")
}

/// The Core's end of the connection that was made last.
fn held(tools: &Counted) -> Held {
    let mut found = None;
    until(|| {
        found = tools.held.lock().expect("held").pop();
        found.is_some()
    });
    found.expect("connected")
}

/// A plugin that is connected, with a token for a task of the member 1.
fn connect(core: &Core, tools: &Counted) -> (Client, CapabilityToken) {
    let unit = plugin().unit().to_string();
    let mut client = Client::connect(&core.path(&unit));
    client.greet(&unit);
    held(tools).issue(grant(id(1))).expect("issued");
    let token = given_token(&mut client);
    (client, token)
}

fn given_token(client: &mut Client) -> CapabilityToken {
    match client.receive::<PluginMessage>() {
        Message::Token(token) => token,
        other => panic!("{other:?}"),
    }
}

/// What the call of `name` with `token` gives, as JSON or as the code of its refusal.
fn call(client: &mut Client, token: Option<&CapabilityToken>, name: &str) -> String {
    let label = [("label".to_owned(), "milk".into())];
    let body = CallTool {
        token: token.cloned(),
        name: name.to_owned(),
        arguments: Arguments::of(&label.into_iter().collect::<Object>()).expect("JSON"),
    };
    let request = Request::write(id(7), id(8).into(), body).expect("writes");
    client.send(&PluginMessage::Request(request));
    match client.receive::<PluginMessage>() {
        Message::Response(Response { result, .. }) => match result {
            Ok(returned) => returned.as_json().to_owned(),
            Err(error) => error.code.to_string(),
        },
        other => panic!("{other:?}"),
    }
}

/// What the AI process whose connection is `stream` is answered to its list with `token`.
fn list_over_mcp(stream: &mut UnixStream, token: &CapabilityToken) -> String {
    let meta = format!(
        r#""_meta":{{"vilicus/capabilityToken":"{}","#,
        token.to_text()
    );
    let message = std::str::from_utf8(MCP).expect("text");
    let message = message.replace(r#""_meta":{"#, &meta);
    frame::write_frame(stream, SocketKind::Control, message.as_bytes()).expect("sent");
    read_text(stream)
}

fn read_text(stream: &mut UnixStream) -> String {
    let message = frame::read_frame(stream, SocketKind::Control).expect("a message");
    String::from_utf8(message).expect("text")
}

#[test]
fn a_plugin_calls_a_tool_with_its_token() {
    let core = Core::with_this_process(LIMITS);
    let tools = Arc::default();
    serve(&core, plugin(), &tools);
    let (mut client, token) = connect(&core, &tools);
    assert_eq!(
        call(&mut client, Some(&token), "echo"),
        r#"{"label":"milk"}"#
    );
    let call_id = call(&mut client, Some(&token), "call_id");
    assert_eq!(call_id, format!(r#"{{"call_id":"{}"}}"#, id(8)));
    let who = call(&mut client, Some(&token), "who");
    assert!(
        who.contains(&format!("a plugin for {}", id(1))),
        "its member is that of its token: {who}"
    );
    for (name, code) in [
        ("none", "call.invalid"),
        ("refused", "policy.denied"),
        ("large", "core.unsendable"),
    ] {
        assert_eq!(call(&mut client, Some(&token), name), code);
    }
}

/// AC3: and the connection goes on.
#[test]
fn a_call_without_a_token_is_refused_and_recorded() {
    let core = Core::with_this_process(LIMITS);
    let tools = Arc::default();
    serve(&core, plugin(), &tools);
    let (mut client, token) = connect(&core, &tools);
    assert_eq!(call(&mut client, None, "echo"), "token.missing");
    let entries = core.writer.wait_for(1);
    assert_eq!(entries[0].principal, Principal::Plugin);
    assert_eq!(
        entries[0].outcome,
        AuditOutcome::Refused(ErrorCode::from_static("token.missing"))
    );
    assert_eq!(tools.calls(), 0);
    call(&mut client, Some(&token), "echo");
    assert_eq!(tools.calls(), 1);
}

/// AC3: the token of the plugin from the AI process, and that of the AI process from the plugin.
#[test]
fn the_token_of_another_peer_is_refused_on_either_socket() {
    let core = Core::with_this_process(LIMITS);
    let tools = Arc::default();
    serve(&core, plugin(), &tools);
    serve(&core, planner(), &tools);
    let (mut client, token) = connect(&core, &tools);

    let mut ai = Client::connect(&core.path(planner().unit().as_str())).0;
    let given = read_text(&mut ai);
    let at = given.find(r#""token":""#).expect("a token") + 9;
    let of_ai = CapabilityToken::from_text(&given[at..at + 32]).expect("a token");
    assert!(list_over_mcp(&mut ai, &of_ai).contains("echo"));

    let answer = list_over_mcp(&mut ai, &token);
    assert!(answer.contains(r#""code":"token.unknown""#), "{answer}");
    assert_eq!(call(&mut client, Some(&of_ai), "echo"), "token.unknown");
    assert_eq!(tools.calls(), 0);
    let entries = core.writer.wait_for(2);
    for (entry, principal) in entries.iter().zip([Principal::AiTask, Principal::Plugin]) {
        assert_eq!(entry.principal, principal);
        assert_eq!(
            entry.outcome,
            AuditOutcome::Refused(ErrorCode::from_static("token.other_peer"))
        );
        assert!(entry.capability_token.is_some());
    }
    call(&mut client, Some(&token), "echo");
    assert_eq!(tools.calls(), 1, "it is still good where it was issued");
}

/// AC7: the process that was verified exits, and another holds its connection. The token goes with it, also for the
/// same plugin connected again.
#[test]
fn a_token_ends_with_the_process_whoever_holds_the_connection() {
    let core = Core::new(LIMITS);
    let tools: Arc<Counted> = Arc::default();
    let (told, started) = std_mpsc::channel::<u32>();
    let started = Mutex::new((started, None));
    let root = core.cgroups.clone();
    let cgroups = Said::new(move || {
        let mut started = started.lock().expect("one at a time");
        if started.1.is_none() {
            started.1 = Some(started.0.recv_timeout(LONG).expect("started"));
        }
        let pids: Vec<u32> = started.1.into_iter().chain([std::process::id()]).collect();
        list(&root, GROUP, &pids);
        Ok(GROUP.to_owned())
    });
    let unit = plugin().unit().to_string();
    make_peer(&core.peers, &unit);
    core.sockets
        .listen_instance(plugin(), cgroups, Arc::clone(&tools), core.tokens.clone())
        .expect("listening");
    let mut child = peer(&core.path(&unit), "leave a child with its token")
        .spawn()
        .expect("started");
    told.send(child.id()).expect("asked");
    let first = held(&tools);
    first.issue(grant(id(1))).expect("issued");
    let mut output = child.stdout.take().expect("piped");
    assert!(child.wait().expect("ended").success());
    // The pipe ends with the process that holds the connection, which is when the Core closed it.
    let (sender, ended) = std_mpsc::channel();
    std::thread::spawn(move || {
        let mut said = String::new();
        let _ = output.read_to_string(&mut said);
        let _ = sender.send(said);
    });
    let said = ended.recv_timeout(LONG).expect("the child saw the end");
    let token = said.lines().find_map(|line| line.strip_prefix("token "));
    let token = CapabilityToken::from_text(token.expect("said")).expect("a token");

    let (mut client, own) = connect(&core, &tools);
    assert_eq!(call(&mut client, Some(&token), "echo"), "token.unknown");
    assert_eq!(tools.calls(), 0);
    let entry = &core.writer.wait_for(1)[0];
    let unknown = AuditOutcome::Refused(ErrorCode::from_static("token.unknown"));
    assert_eq!(entry.outcome, unknown);
    assert!(first.issue(grant(id(1))).is_err());
    call(&mut client, Some(&own), "echo");
    assert_eq!(tools.calls(), 1);
}

/// AC4: as for an AI process, though other requests of a plugin run beside it.
#[test]
fn a_call_of_a_plugin_that_waits_ends_with_its_token() {
    let core = Core::with_this_process(LIMITS);
    let tools: Arc<Counted> = Arc::default();
    serve(&core, plugin(), &tools);
    let (mut client, token) = connect(&core, &tools);
    let tokens = core.tokens.clone();
    let counted = Arc::clone(&tools);
    let revoking = std::thread::spawn(move || {
        until(|| counted.calls() == 1);
        tokens.revoke_all_of(id(1))
    });
    assert_eq!(call(&mut client, Some(&token), "slow"), "token.revoked");
    assert_eq!(revoking.join().expect("revoked"), 1);
    assert_eq!(call(&mut client, Some(&token), "echo"), "token.unknown");
}

/// A request of another type ends the connection, as on every socket.
#[test]
fn what_is_no_call_is_no_request() {
    let core = Core::with_this_process(LIMITS);
    let tools = Arc::default();
    serve(&core, plugin(), &tools);
    let (mut client, _) = connect(&core, &tools);
    let body = crate::sockets::tests::Ask("echo".to_owned());
    let request = Request::read(id(7), body).expect("reads");
    client.send(&Message::<_, String>::Request(request));
    assert!(client.is_closed());
}

/// The Core alone gives a token: a plugin that sends one, its own even, is closed.
#[test]
fn a_plugin_gives_no_token() {
    let core = Core::with_this_process(LIMITS);
    let tools = Arc::default();
    serve(&core, plugin(), &tools);
    let (mut client, token) = connect(&core, &tools);
    client.send(&PluginMessage::Token(token));
    assert!(client.is_closed());
}

/// Story 10.5: what one connection of a process is given counts for the tasks of its other ones, on either socket, and for
/// none of another instance. An instance that is started again has a process of its own.
#[test]
fn the_connections_of_a_process_share_what_it_was_given() {
    let core = Core::with_this_process(LIMITS);
    let tools: Arc<Counted> = Arc::default();
    serve(&core, plugin(), &tools);
    serve(&core, planner(), &tools);
    let connect_to = |instance: Instance| {
        let unit = instance.unit().to_string();
        let mut client = Client::connect(&core.path(&unit));
        if instance.process().is_none() {
            client.greet(&unit);
        }
        (held(&tools), client)
    };
    let begin = |held: &Held, number| {
        let task = Grant {
            task: id(number),
            ..grant(id(1))
        };
        held.begin(task).expect("begun")
    };
    let [(one, _first), (two, _second)] = [(); 2].map(|()| connect_to(plugin()));
    let [(three, _third), (four, _fourth)] = [(); 2].map(|()| connect_to(planner()));
    let of_plugin = [begin(&one, 10), begin(&two, 11)];
    let of_planner = [begin(&three, 12), begin(&four, 13)];
    of_plugin[0].is_given(&tainted());
    assert_eq!(of_plugin[1].taint(), Taint::External);
    assert_eq!(of_planner[1].taint(), Taint::Trusted);
    of_planner[0].is_given(&tainted());
    assert_eq!(of_planner[1].taint(), Taint::External);

    core.runtime.block_on(core.sockets.cut_off(plugin().unit()));
    serve(&core, plugin(), &tools);
    let (again, _fifth) = connect_to(plugin());
    assert_eq!(begin(&again, 14).taint(), Taint::Trusted);
}
