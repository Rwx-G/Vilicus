//! What a plugin is served on its socket: the tools its capability token lets it call (AD-11, AD-12, D210), and its own
//! state (D95, D216), beside the handshake and `Ping` of every CBOR socket.
//!
//! What the process was given by any of its tasks goes with all that it stores, and counts as read by each task that it
//! calls a tool for from then on, since nobody knows what of it the process goes on with.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::mpsc;
use vilicus_proto::SocketKind;
use vilicus_proto::capability_token::CapabilityToken;
use vilicus_proto::message::{FIRST_VERSION, PEER_PROTOCOL, ProtocolVersion, Request};
use vilicus_proto::plugin::{CallTool, PluginReply, PluginRequest, Returned};
use vilicus_proto::plugin_state::{StateReply, StateRequest};
use vilicus_types::{CallId, ClientError, ClientFacingError};

use super::connection::{Connection, NotServed, Service};
use super::mcp::Tools;
use crate::instances::Instance;
use crate::pipeline::InvalidCall;
use crate::plugin_state::StateRefused;
use crate::tokens::{Ask, Process, Reach, Tokens};

/// The service of one plugin.
pub(super) struct PluginCalls<T> {
    pub(super) instance: Arc<Instance>,
    pub(super) tools: Arc<T>,
    pub(super) tokens: Tokens,
    pub(super) process: Process,
    /// Whether the process called a tool with a token for the own partition of a member. What it was given there is theirs,
    /// and the key of a plugin of the household opens its store while they are locked.
    pub(super) is_personal: AtomicBool,
}

impl<T: Tools> Service for PluginCalls<T> {
    type Request = PluginRequest;
    type Reply = PluginReply;
    const PROTOCOL: &'static str = PEER_PROTOCOL;
    const VERSIONS: &'static [ProtocolVersion] = &[FIRST_VERSION];
    const KIND: SocketKind = SocketKind::Control;

    fn connected(&self, connection: &Arc<Connection>) -> Option<mpsc::Receiver<CapabilityToken>> {
        let (held, to_give) = self.tokens.hold(&self.instance, connection, &self.process);
        self.tools.connected(held);
        Some(to_give)
    }

    async fn handle(
        &self,
        connection: &Arc<Connection>,
        request: Request<PluginRequest>,
    ) -> Result<PluginReply, ClientError> {
        let call_id = request.call_id;
        match request.body {
            PluginRequest::Call(call) => {
                let returned = self.call(connection, call, call_id).await;
                returned.map(PluginReply::Returned)
            }
            PluginRequest::State(asked) => self.state(asked).await.map(PluginReply::State),
        }
    }
}

impl<T: Tools> PluginCalls<T> {
    async fn call(
        &self,
        connection: &Arc<Connection>,
        call: CallTool,
        call_id: Option<CallId>,
    ) -> Result<Returned, ClientError> {
        let CallTool {
            token,
            name,
            arguments,
        } = call;
        let Ok(asked) = self.tools.read(&name, &arguments) else {
            self.tokens
                .invalid(&self.instance, connection, token.as_ref())
                .await;
            return Err(InvalidCall.to_client_error());
        };
        let admission = self
            .tokens
            .admit(&self.instance, connection, token.as_ref(), Ask::Call)
            .await
            .map_err(|why| why.to_client_error())?;
        if admission.caller.scope().partitions().contains(&Reach::Own) {
            self.is_personal.store(true, Ordering::SeqCst);
        }
        let call = self.tools.call(&admission.caller, asked, call_id);
        let given = admission.hold(call).await??;
        Returned::of(&given).ok_or_else(|| NotServed::Unsendable.to_client_error())
    }

    /// It needs no token, and is of no task: what is stored goes with all that the process was given, and what is read
    /// marks each of its tasks.
    async fn state(&self, asked: StateRequest) -> Result<StateReply, ClientError> {
        // What is not there any more tells something too, at the next start, and has no mark.
        let changes = matches!(asked, StateRequest::Put { .. } | StateRequest::Delete(_));
        let done = match self.instance.owned_plugin() {
            Some(plugin)
                if changes && plugin.owner.is_none() && self.is_personal.load(Ordering::SeqCst) =>
            {
                Err(StateRefused::Personal)
            }
            Some(plugin) => {
                let stored_with = self.process.stores_with(plugin.owner);
                let done = self.tools.state(plugin, asked, stored_with).await;
                // Before the plugin has any of it.
                done.map(|(reply, given)| {
                    self.process.is_given_back(plugin.owner, &reply, given);
                    reply
                })
            }
            // No AI process is served here.
            None => Err(StateRefused::Unavailable),
        };
        match done {
            Ok(reply) => Ok(reply),
            Err(why) => Err(self.tokens.state_refused(&self.instance, why).await),
        }
    }
}

#[cfg(test)]
mod tests;
