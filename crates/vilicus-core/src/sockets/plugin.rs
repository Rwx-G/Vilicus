//! What a plugin is served on its socket: the tools its capability token lets it call (AD-11, AD-12, D210), and its own
//! state (D95, D216), beside the handshake and `Ping` of every CBOR socket.
//!
//! What the process was given by any of its tasks goes with all that it stores, since nobody knows what of it that is.
//! What it reads back counts as read by each task that it calls a tool for from then on.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::mpsc;
use vilicus_proto::SocketKind;
use vilicus_proto::capability_token::CapabilityToken;
use vilicus_proto::message::{FIRST_VERSION, PEER_PROTOCOL, ProtocolVersion, Request};
use vilicus_proto::plugin::{CallTool, PluginReply, PluginRequest, Returned};
use vilicus_proto::plugin_state::{StateReply, StateRequest};
use vilicus_types::{CallId, ClientError, ClientFacingError, EffectiveTaint, Taint};

use super::connection::{Connection, NotServed, Service};
use super::mcp::Tools;
use crate::instances::Instance;
use crate::pipeline::InvalidCall;
use crate::plugin_state::StateRefused;
use crate::record::Consumed;
use crate::tokens::{Ask, Tokens};

/// What the process of a plugin was given since it started.
pub(super) struct Memory {
    /// By its tools and from its state.
    all: Consumed,
    /// From its state alone.
    stored: Consumed,
}

impl Default for Memory {
    fn default() -> Self {
        Self {
            all: Consumed::NOTHING,
            stored: Consumed::NOTHING,
        }
    }
}

/// The service of one plugin.
pub(super) struct PluginCalls<T> {
    pub(super) instance: Arc<Instance>,
    pub(super) tools: Arc<T>,
    pub(super) tokens: Tokens,
    pub(super) memory: Mutex<Memory>,
}

impl<T: Tools> Service for PluginCalls<T> {
    type Request = PluginRequest;
    type Reply = PluginReply;
    const PROTOCOL: &'static str = PEER_PROTOCOL;
    const VERSIONS: &'static [ProtocolVersion] = &[FIRST_VERSION];
    const KIND: SocketKind = SocketKind::Control;

    fn connected(&self, connection: &Arc<Connection>) -> Option<mpsc::Receiver<CapabilityToken>> {
        let (held, to_give) = self.tokens.hold(&self.instance, connection);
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
    fn memory(&self) -> MutexGuard<'_, Memory> {
        self.memory.lock().unwrap_or_else(PoisonError::into_inner)
    }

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
        let session = admission.caller.session();
        let stored = self.memory().stored.clone();
        let taint = match stored.taint {
            EffectiveTaint::External => Taint::External,
            EffectiveTaint::Trusted | EffectiveTaint::Member => Taint::Trusted,
        };
        session.is_given(taint, &stored);
        let call = self.tools.call(&admission.caller, asked, call_id);
        let given = admission.hold(call).await;
        // Before the plugin has any of it, also when the call failed on the way.
        let (taint, mut consumed) = session.consumed();
        consumed.taint = consumed.taint.max(taint.into());
        self.memory().all.join(&consumed);
        Returned::of(&given??).ok_or_else(|| NotServed::Unsendable.to_client_error())
    }

    async fn state(&self, asked: StateRequest) -> Result<StateReply, ClientError> {
        let consumed = self.memory().all.clone();
        let done = match self.instance.owned_plugin() {
            Some(plugin) => self.tools.state(plugin, asked, consumed).await,
            // No AI process is served here.
            None => Err(StateRefused::Unavailable),
        };
        match done {
            Ok((reply, given)) => {
                let mut memory = self.memory();
                memory.all.join(&given);
                memory.stored.join(&given);
                Ok(reply)
            }
            Err(why) => Err(self.tokens.state_refused(&self.instance, why).await),
        }
    }
}

#[cfg(test)]
mod tests;
