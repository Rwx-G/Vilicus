//! What a socket serves before its commands exist: the handshake and `Ping`, which every socket has.
//! Story 5.6 puts the commands of the host's CLI in the place of [`NoCommand`].

use std::sync::Arc;

use vilicus_proto::message::{
    ADMIN_PROTOCOL, FIRST_VERSION, ProtocolVersion, Request, RequestBody,
};
use vilicus_proto::wire::{self, DecodeError, Wire};
use vilicus_proto::{Cbor, SocketKind};
use vilicus_types::ClientError;

use super::connection::{Connection, Service};

/// The commands of a socket that has none. No value of this type exists, so every request is
/// refused as it is decoded.
pub(crate) enum NoCommand {}

impl Wire for NoCommand {
    fn to_cbor(&self) -> Cbor {
        match *self {}
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "NoCommand";
        Err(wire::variant(value, TYPE)?.unknown(TYPE))
    }
}

impl RequestBody for NoCommand {
    fn writes(&self) -> bool {
        match *self {}
    }
}

/// The service of the administration socket.
pub(crate) struct AdminService;

impl Service for AdminService {
    type Request = NoCommand;
    type Reply = NoCommand;
    const PROTOCOL: &'static str = ADMIN_PROTOCOL;
    const VERSIONS: &'static [ProtocolVersion] = &[FIRST_VERSION];
    const KIND: SocketKind = SocketKind::Control;

    async fn handle(
        &self,
        _: &Arc<Connection>,
        request: Request<NoCommand>,
    ) -> Result<NoCommand, ClientError> {
        match request.body {}
    }
}

/// The service of the peer sockets a release gate has the Core open: the peers' own commands come with
/// their stories.
#[cfg(feature = "testing")]
pub(crate) struct PeerGreeting;

#[cfg(feature = "testing")]
impl Service for PeerGreeting {
    type Request = NoCommand;
    type Reply = NoCommand;
    const PROTOCOL: &'static str = vilicus_proto::message::PEER_PROTOCOL;
    const VERSIONS: &'static [ProtocolVersion] = &[FIRST_VERSION];
    const KIND: SocketKind = SocketKind::Control;

    async fn handle(
        &self,
        _: &Arc<Connection>,
        request: Request<NoCommand>,
    ) -> Result<NoCommand, ClientError> {
        match request.body {}
    }
}
