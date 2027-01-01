//! What a plugin is served on its socket: the tools its capability token lets it call (AD-11, AD-12, D210), beside the
//! handshake and `Ping` of every CBOR socket.

use std::sync::Arc;

use tokio::sync::mpsc;
use vilicus_proto::SocketKind;
use vilicus_proto::capability_token::CapabilityToken;
use vilicus_proto::message::{FIRST_VERSION, PEER_PROTOCOL, ProtocolVersion, Request};
use vilicus_proto::plugin::{CallTool, Returned};
use vilicus_types::{ClientError, ClientFacingError, ErrorCode, MessageKey, RetryClass};

use super::connection::{Connection, NotServed, Service};
use super::mcp::Tools;
use crate::instances::Instance;
use crate::tokens::{Ask, Tokens};

/// The service of one plugin.
pub(super) struct PluginCalls<T> {
    pub(super) instance: Arc<Instance>,
    pub(super) tools: Arc<T>,
    pub(super) tokens: Tokens,
}

impl<T: Tools> Service for PluginCalls<T> {
    type Request = CallTool;
    type Reply = Returned;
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
        request: Request<CallTool>,
    ) -> Result<Returned, ClientError> {
        let CallTool {
            token,
            name,
            arguments,
        } = request.body;
        let admission = self
            .tokens
            .admit(&self.instance, connection, token.as_ref(), Ask::Call)
            .await
            .map_err(|why| why.to_client_error())?;
        let call = self.tools.call(&admission.caller, &name, arguments);
        // No such tool, or not its arguments.
        let given = admission
            .hold(call)
            .await?
            .map_err(|_| InvalidCall.to_client_error())??;
        Returned::of(&given).ok_or_else(|| NotServed::Unsendable.to_client_error())
    }
}

/// A call of no tool, or with other arguments than those of the tool.
struct InvalidCall;

impl ClientFacingError for InvalidCall {
    fn code(&self) -> ErrorCode {
        ErrorCode::from_static("call.invalid")
    }

    fn message_key(&self) -> MessageKey {
        MessageKey::from_static("error.call.invalid")
    }

    fn retry_class(&self) -> RetryClass {
        RetryClass::NotRetryable
    }
}

#[cfg(test)]
mod tests;
