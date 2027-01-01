//! The client of rmcp against the messages of `vilicus_proto::mcp`, in the frames of an AI process (D175): that
//! what a client of the protocol sends is read, and that it understands each answer. Prints one `PASS <name>` or
//! `FAIL <name>` line for each check, and exits non-zero if any fails.

use std::io;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use rmcp::model::{CallToolRequestParams, ProtocolVersion};
use rmcp::service::{
    ClientLifecycleMode, RoleClient, RunningService, RxJsonRpcMessage, ServiceError,
    TxJsonRpcMessage, serve_client_with_lifecycle,
};
use rmcp::transport::Transport;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use vilicus_proto::mcp::{self, Fault, McpAnswer, McpRequest, Tool};
use vilicus_proto::{SocketKind, frame};
use vilicus_types::{ClientError, ErrorCode, MessageKey, RetryClass};

const KIND: SocketKind = SocketKind::Control;

/// The frames of an AI process as rmcp takes a transport.
struct Framed {
    stream: Arc<UnixStream>,
    /// What a thread reads: rmcp drops a `receive` that waits, which must lose no message.
    received: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl Framed {
    fn new(stream: UnixStream) -> Self {
        let stream = Arc::new(stream);
        let (sender, received) = mpsc::unbounded_channel();
        let reader = Arc::clone(&stream);
        std::thread::spawn(move || {
            while let Ok(message) = frame::read_frame(&mut &*reader, KIND) {
                if sender.send(message).is_err() {
                    return;
                }
            }
        });
        Self { stream, received }
    }
}

impl Transport<RoleClient> for Framed {
    type Error = io::Error;

    fn send(
        &mut self,
        message: TxJsonRpcMessage<RoleClient>,
    ) -> impl Future<Output = io::Result<()>> + Send + 'static {
        let stream = Arc::clone(&self.stream);
        async move {
            let message = serde_json::to_vec(&message)?;
            frame::write_frame(&mut &*stream, KIND, &message).map_err(io::Error::other)
        }
    }

    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleClient>> {
        serde_json::from_slice(&self.received.recv().await?).ok()
    }

    async fn close(&mut self) -> io::Result<()> {
        self.stream.shutdown(std::net::Shutdown::Both)
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Add {
    label: String,
}

fn answer(request: McpRequest) -> Result<McpAnswer, Fault> {
    let (call_id, name, arguments) = match request {
        McpRequest::Discover => return Ok(McpAnswer::Discovered { build: "1.2.3" }),
        McpRequest::ListTools => {
            return Ok(McpAnswer::Tools(vec![Tool {
                name: "add".into(),
                description: "Adds an item.",
                input_schema: json!({ "type": "object" }),
            }]));
        }
        McpRequest::CallTool {
            call_id,
            name,
            arguments,
        } => (call_id, name, arguments),
    };
    match name.as_str() {
        "add" => {
            let Add { label } = arguments.read()?;
            let given = [("label".to_owned(), label.into())];
            Ok(McpAnswer::Called(Ok(given.into_iter().collect())))
        }
        "called_as" => {
            let id = call_id.ok_or(Fault::InvalidParams)?;
            let given = [("id".to_owned(), id.to_string().into())];
            Ok(McpAnswer::Called(Ok(given.into_iter().collect())))
        }
        "denied" => Ok(McpAnswer::Called(Err(ClientError {
            code: ErrorCode::from_static("policy.denied"),
            message_key: MessageKey::from_static("error.policy.denied"),
            retry_class: RetryClass::NotRetryable,
        }))),
        _ => Err(Fault::InvalidParams),
    }
}

/// What the Core does with a connection, without what is the Core's: it ends at the first message that is no
/// request.
fn serve(mut stream: UnixStream) {
    while let Ok(message) = frame::read_frame(&mut stream, KIND) {
        let Ok(incoming) = mcp::read_request(&message) else {
            println!("no request: {}", String::from_utf8_lossy(&message));
            return;
        };
        let answer = incoming.request.and_then(answer);
        let answer = mcp::write_answer(&incoming.id, &answer);
        if frame::write_frame(&mut stream, KIND, &answer).is_err() {
            return;
        }
    }
}

async fn connect(version: ProtocolVersion) -> Result<RunningService<RoleClient, ()>, String> {
    let (client, server) = UnixStream::pair().map_err(|error| error.to_string())?;
    std::thread::spawn(move || serve(server));
    let mode = ClientLifecycleMode::Discover {
        preferred_versions: vec![version],
    };
    serve_client_with_lifecycle((), Framed::new(client), mode)
        .await
        .map_err(|error| format!("{error:?}"))
}

async fn call(
    client: &RunningService<RoleClient, ()>,
    name: &'static str,
    arguments: Value,
) -> Result<Value, ServiceError> {
    let arguments = arguments.as_object().cloned().unwrap_or_default();
    let request = CallToolRequestParams::new(name).with_arguments(arguments);
    let answer = client.peer().call_tool(request).await?;
    Ok(serde_json::to_value(answer).expect("JSON"))
}

struct Checks(u32);

impl Checks {
    fn is<T: PartialEq + std::fmt::Debug>(&mut self, name: &str, found: T, expected: T) {
        if found == expected {
            println!("PASS {name}");
        } else {
            println!("FAIL {name}: found {found:?}, expected {expected:?}");
            self.0 += 1;
        }
    }
}

fn refused(answer: Result<Value, ServiceError>) -> Option<i32> {
    match answer {
        Err(ServiceError::McpError(error)) => Some(error.code.0),
        _ => None,
    }
}

async fn run(checks: &mut Checks) -> Result<(), String> {
    let client = connect(ProtocolVersion::V_2026_07_28).await?;
    let server = serde_json::to_value(client.peer().peer_info()).map_err(|e| e.to_string())?;
    checks.is(
        "discover-tells-the-version",
        server["protocolVersion"].clone(),
        json!("2026-07-28"),
    );
    checks.is(
        "discover-tells-the-server",
        server["serverInfo"]["version"].clone(),
        json!("1.2.3"),
    );
    let tools = client
        .peer()
        .list_tools(None)
        .await
        .map_err(|error| format!("{error:?}"))?;
    let tools = serde_json::to_value(tools.tools).map_err(|error| error.to_string())?;
    let tool = json!([{ "name": "add", "description": "Adds an item.", "inputSchema": { "type": "object" } }]);
    checks.is("tools-are-listed", tools, tool);
    let added = call(&client, "add", json!({ "label": "milk" }))
        .await
        .map_err(|error| format!("{error:?}"))?;
    checks.is(
        "a-call-gives-its-result",
        added["structuredContent"].clone(),
        json!({ "label": "milk" }),
    );
    checks.is(
        "a-result-is-no-error",
        added["isError"].clone(),
        json!(false),
    );
    let denied = call(&client, "denied", json!({}))
        .await
        .map_err(|error| format!("{error:?}"))?;
    checks.is(
        "a-refusal-is-a-result",
        denied["isError"].clone(),
        json!(true),
    );
    checks.is(
        "a-refusal-has-its-code",
        denied["structuredContent"]["code"].clone(),
        json!("policy.denied"),
    );
    let id = json!("017f22e2-79b0-7cc3-98c4-dc0c0c07398f");
    let request = json!({ "name": "called_as", "_meta": { "vilicus/callId": id } });
    let request: CallToolRequestParams = serde_json::from_value(request).expect("a call");
    let called = client.peer().call_tool(request).await;
    let called = serde_json::to_value(called.map_err(|error| format!("{error:?}"))?);
    checks.is(
        "a-call-has-the-id-of-its-client",
        called.expect("JSON")["structuredContent"]["id"].clone(),
        id,
    );
    let unknown = call(&client, "add", json!({ "label": "milk", "x": 1 })).await;
    checks.is(
        "an-unknown-argument-is-refused",
        refused(unknown),
        Some(-32602),
    );
    let none = call(&client, "none", json!({})).await;
    checks.is("an-unknown-tool-is-refused", refused(none), Some(-32602));
    let prompts = client.peer().list_prompts(None).await;
    let prompts = refused(prompts.map(|_| Value::Null));
    checks.is("another-method-is-refused", prompts, Some(-32601));
    let older = connect(ProtocolVersion::V_2025_11_25).await;
    checks.is("another-version-is-refused", older.is_err(), true);
    Ok(())
}

fn main() -> ExitCode {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime");
    let mut checks = Checks(0);
    let ran = runtime
        .block_on(async { tokio::time::timeout(Duration::from_secs(30), run(&mut checks)).await });
    let ran = ran.unwrap_or_else(|_| Err("no answer in 30 s".to_owned()));
    checks.is("the-conversation-ends-in-order", ran, Ok(()));
    runtime.shutdown_background();
    if checks.0 == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
