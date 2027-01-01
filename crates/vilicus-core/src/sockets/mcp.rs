//! What an AI process and the Core say to each other: MCP, of which the Core is the server (AD-12, D175).
//!
//! Requests are answered one after the other, so none has to be found again to be cancelled: a call ends with its
//! time or with the process that made it. A message that is no request ends the connection; what a request gets
//! wrong is answered. Between two of them the Core sends the capability tokens it issues to the process, and each
//! request has one ([`tokens`](crate::tokens)).

use std::io;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::timeout;
use vilicus_proto::SocketKind;
use vilicus_proto::capability_token::CapabilityToken;
use vilicus_proto::mcp::{self, Arguments, Fault, Incoming, McpAnswer, McpRequest, Object, Tool};
use vilicus_proto::plugin_state::{StateReply, StateRequest};
use vilicus_types::{CallId, ClientError, ClientFacingError};

use crate::instances::Instance;
use crate::plugin_state::{OwnedPlugin, StateRefused};
use crate::record::Consumed;
use crate::tokens::{Admission, Ask, Caller, Held, Process, Tokens};

use super::connection::{Connection, NotServed, Protocol};
use super::frames::Frames;
use super::race::{First, Stop, first};
use super::refusal::Refusal;

mod sealed {
    /// What only this crate can say of a type.
    pub trait Sealed {}
}

pub(crate) use sealed::Sealed;

/// The tools an AI process or a plugin is given, which are those of the [`Pipeline`](crate::pipeline::Pipeline): nothing
/// outside this crate can implement it. Each method is told which one asks, and what its token is good for:
/// the Core started it as that one, verified the connection and issued the token, so nothing it says of itself is
/// needed.
pub trait Tools: Sealed + Send + Sync + 'static {
    /// A call whose schema was read.
    type Read: Send;

    /// An instance connected, which is given a token through `held`. It does not block.
    fn connected(&self, held: Held);

    /// All those of `caller`, which may have some.
    fn list(&self, caller: &Caller) -> Vec<Tool>;

    /// Reads a call of the tool `name`, before anything else is looked at. A name that is none, and arguments that are not
    /// of its closed type, are a [`Fault`].
    fn read(&self, name: &str, arguments: &Arguments) -> Result<Self::Read, Fault>;

    /// Runs a call that was read, of a caller whose token was good for it.
    ///
    /// It runs on the runtime, so it does not block, and is dropped, wherever it waits, when the connection ends or
    /// its token does, or it takes too long, as [`Service::handle`](super::Service::handle) is.
    fn call(
        &self,
        caller: &Caller,
        asked: Self::Read,
        call_id: Option<CallId>,
    ) -> impl Future<Output = Result<Object, ClientError>> + Send;

    /// Does what the plugin `plugin` asks of its own state. Its process was given `consumed` until now; what it was given by
    /// this comes with the reply. It is dropped as [`call`](Self::call) is, but for what it has begun.
    fn state(
        &self,
        plugin: OwnedPlugin,
        asked: StateRequest,
        consumed: Consumed,
    ) -> impl Future<Output = Result<(StateReply, Consumed), StateRefused>> + Send;

    /// Removes the state of `plugin`, which stores nothing any more.
    fn remove_state(&self, plugin: OwnedPlugin) -> impl Future<Output = io::Result<()>> + Send;
}

/// MCP with one AI process, and the tools it is given.
pub(super) struct Mcp<T> {
    pub(super) instance: Arc<Instance>,
    pub(super) tools: Arc<T>,
    pub(super) tokens: Tokens,
    pub(super) process: Process,
}

impl<T: Tools> Mcp<T> {
    async fn admit(
        &self,
        connection: &Arc<Connection>,
        token: Option<&CapabilityToken>,
        ask: Ask,
    ) -> Result<Admission, Fault> {
        let admitted = self.tokens.admit(&self.instance, connection, token, ask);
        admitted
            .await
            .map_err(|why| Fault::Token(why.to_client_error()))
    }

    async fn answer(
        &self,
        connection: &Arc<Connection>,
        incoming: Incoming,
        stop: &Stop,
        bound: Duration,
    ) -> Result<McpAnswer, Fault> {
        let token = incoming.token.as_ref();
        let request = match incoming.request {
            Ok(request) => request,
            Err(fault) => {
                self.tokens.malformed(&self.instance).await;
                return Err(fault);
            }
        };
        match request {
            McpRequest::Discover => {
                self.admit(connection, token, Ask::List).await?;
                Ok(McpAnswer::Discovered {
                    build: env!("CARGO_PKG_VERSION"),
                })
            }
            McpRequest::ListTools => {
                let Admission { caller, .. } = self.admit(connection, token, Ask::List).await?;
                let tools = if caller.may_have_tools() {
                    self.tools.list(&caller)
                } else {
                    Vec::new()
                };
                Ok(McpAnswer::Tools(tools))
            }
            McpRequest::CallTool { .. } if stop.has_begun() => Ok(not_served(NotServed::Stopping)),
            McpRequest::CallTool {
                call_id,
                name,
                arguments,
            } => {
                let asked = match self.tools.read(&name, &arguments) {
                    Ok(asked) => asked,
                    Err(fault) => {
                        self.tokens.invalid(&self.instance, connection, token).await;
                        return Err(fault);
                    }
                };
                let admission = self.admit(connection, token, Ask::Call).await?;
                let call = self.tools.call(&admission.caller, asked, call_id);
                match timeout(bound, admission.hold(call)).await {
                    Ok(Ok(called)) => Ok(McpAnswer::Called(called)),
                    Ok(Err(revoked)) => Ok(McpAnswer::Called(Err(revoked))),
                    Err(_) => Ok(not_served(NotServed::NoAnswer)),
                }
            }
        }
    }
}

/// The next message of the peer; what is in `to_give` meanwhile is sent.
async fn next(
    frames: &Frames,
    to_give: &mut mpsc::Receiver<CapabilityToken>,
) -> Result<Option<Vec<u8>>, Refusal> {
    // Kept over each token: it may have read a part of the message.
    let mut message = pin!(frames.next());
    loop {
        let token = async {
            match to_give.recv().await {
                Some(token) => token,
                // Nobody has anything to give any more.
                None => std::future::pending().await,
            }
        };
        match first(token, message.as_mut()).await {
            First::A(token) => frames.write(&mcp::write_token(&token)).await?,
            First::B(message) => return message,
        }
    }
}

impl<T: Tools> Protocol for Mcp<T> {
    const KIND: SocketKind = SocketKind::Control;

    async fn converse(
        &self,
        frames: &Frames,
        connection: Arc<Connection>,
        stop: Stop,
    ) -> Result<(), Refusal> {
        let (held, mut to_give) = self.tokens.hold(&self.instance, &connection, &self.process);
        self.tools.connected(held);
        while let Some(message) = next(frames, &mut to_give).await? {
            // An AI process that always has a frame ready leaves the thread to the others between two.
            tokio::task::yield_now().await;
            let incoming = mcp::read_request(&message).map_err(|_| Refusal::InvalidMessage)?;
            let id = incoming.id.clone();
            let bound = frames.limits().answer;
            let answer = self.answer(&connection, incoming, &stop, bound).await;
            let mut written = mcp::write_answer(&id, &answer);
            if written.len() > Self::KIND.max_message_len() as usize {
                let unsendable = Ok(not_served(NotServed::Unsendable));
                written = mcp::write_answer(&id, &unsendable);
            }
            frames.write(&written).await?;
        }
        Ok(())
    }
}

fn not_served(why: NotServed) -> McpAnswer {
    McpAnswer::Called(Err(why.to_client_error()))
}

#[cfg(test)]
pub(crate) mod tests;
