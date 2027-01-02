//! The way of a push to its server ([`crate::https`]), and what the log says when there is none.

use std::sync::Arc;

use vilicus_storage::{AlertRecipient, PrivateDestinationRow, PushDestinationRow};

use super::{Sent, Transport, ntfy};
use crate::egress::EgressProxy;
use crate::https::{Failure, Servers};
use crate::log;

/// The servers of the destinations, through the proxy.
pub struct PushServers {
    proxy: Arc<EgressProxy>,
    servers: Arc<Servers>,
}

impl PushServers {
    /// Those that `proxy` lets the Core reach by `servers`.
    pub(crate) fn through(proxy: Arc<EgressProxy>, servers: Arc<Servers>) -> Self {
        Self { proxy, servers }
    }
}

/// Says in the log that a destination fails, and neither where it is nor whose: the log is read by others.
fn tell(destination: &PushDestinationRow, failure: Failure) {
    let whose = match destination.recipient {
        AlertRecipient::InstanceAdmin => "the instance admin",
        AlertRecipient::Member(_) => "a member",
    };
    log::line(format_args!(
        "push: the server of a destination of {whose} cannot be reached, and is tried again: {failure}"
    ));
}

impl Transport for PushServers {
    async fn allow(
        &self,
        destinations: &[PushDestinationRow],
        named: &[PrivateDestinationRow],
    ) -> bool {
        self.proxy.let_core_reach(destinations, named).await
    }

    async fn send(&self, destination: &PushDestinationRow, body: &str) -> Sent {
        let request = ntfy::publish_request(destination, body);
        let PushDestinationRow { host, port, .. } = destination;
        match self.servers.ask(host, *port, request.as_bytes()).await {
            Ok(status) => ntfy::sent(status),
            Err(failure) => {
                // Once for as long as it fails.
                if destination.failing_since.is_none() {
                    tell(destination, failure);
                }
                Sent::Refused
            }
        }
    }
}

#[cfg(test)]
mod tests;
