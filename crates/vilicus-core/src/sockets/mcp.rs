//! What an AI process and the Core say to each other: MCP, of which the Core is the server (AD-12, D175).
//!
//! Requests are answered one after the other, so none has to be found again to be cancelled: a call ends with its
//! time or with the process that made it. A message that is no request ends the connection; what a request gets
//! wrong is answered.

use std::sync::Arc;

use tokio::time::timeout;
use vilicus_proto::SocketKind;
use vilicus_proto::mcp::{self, Arguments, Fault, McpAnswer, McpRequest, Object, Tool};
use vilicus_types::{ClientError, ClientFacingError};

use crate::instances::AiProcess;

use super::connection::{Connection, NotServed, Protocol};
use super::frames::Frames;
use super::race::Stop;
use super::refusal::Refusal;

/// The tools an AI process is given. Both methods are told which one asks: the Core started it as that one, and
/// verified the connection, so nothing it says of itself is needed.
pub trait Tools: Send + Sync + 'static {
    /// All those of `process`.
    fn list(&self, process: &AiProcess) -> Vec<Tool>;

    /// Runs the tool `name`. A name that is none, and arguments that are not of its closed type, are a
    /// [`Fault`]; what the tool or a policy refuses is its result.
    ///
    /// It runs on the runtime, so it does not block, and is dropped, wherever it waits, when the connection ends or
    /// it takes too long, as [`Service::handle`](super::Service::handle) is.
    fn call(
        &self,
        process: &AiProcess,
        connection: &Arc<Connection>,
        name: &str,
        arguments: Arguments,
    ) -> impl Future<Output = Result<Result<Object, ClientError>, Fault>> + Send;
}

/// MCP with one AI process, and the tools it is given.
pub(super) struct Mcp<T> {
    pub(super) process: AiProcess,
    pub(super) tools: Arc<T>,
}

impl<T: Tools> Protocol for Mcp<T> {
    const KIND: SocketKind = SocketKind::Control;

    async fn converse(
        &self,
        frames: &Frames,
        connection: Arc<Connection>,
        stop: Stop,
    ) -> Result<(), Refusal> {
        while let Some(message) = frames.next().await? {
            // An AI process that always has a frame ready leaves the thread to the others between two.
            tokio::task::yield_now().await;
            let incoming = mcp::read_request(&message).map_err(|_| Refusal::InvalidMessage)?;
            let answer = match incoming.request {
                Err(fault) => Err(fault),
                Ok(McpRequest::Discover) => Ok(McpAnswer::Discovered {
                    build: env!("CARGO_PKG_VERSION"),
                }),
                Ok(McpRequest::ListTools) => Ok(McpAnswer::Tools(self.tools.list(&self.process))),
                Ok(McpRequest::CallTool { .. }) if stop.has_begun() => {
                    Ok(not_served(NotServed::Stopping))
                }
                Ok(McpRequest::CallTool { name, arguments }) => {
                    let call = self
                        .tools
                        .call(&self.process, &connection, &name, arguments);
                    match timeout(frames.limits().answer, call).await {
                        Ok(called) => called.map(McpAnswer::Called),
                        Err(_) => Ok(not_served(NotServed::NoAnswer)),
                    }
                }
            };
            let mut written = mcp::write_answer(&incoming.id, &answer);
            if written.len() > Self::KIND.max_message_len() as usize {
                let unsendable = Ok(not_served(NotServed::Unsendable));
                written = mcp::write_answer(&incoming.id, &unsendable);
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
mod tests;
