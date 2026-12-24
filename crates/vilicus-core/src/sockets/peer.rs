//! What a plugin is served on its socket: the handshake and `Ping`, which every CBOR socket of the Core has
//! (AD-12). The first command of a plugin is that of the story that brings one.

use std::sync::Arc;

use vilicus_proto::message::{FIRST_VERSION, PEER_PROTOCOL, ProtocolVersion, Request, RequestBody};
use vilicus_proto::wire::{self, DecodeError, Wire};
use vilicus_proto::{Cbor, SocketKind};
use vilicus_types::ClientError;

use super::connection::{Connection, Service};

/// The service of a socket whose peer has no command yet.
#[derive(Clone, Copy, Debug)]
pub struct PeerGreeting;

/// The commands of a socket that has none. No value of this type exists, so every request is refused as it is
/// decoded.
#[derive(Clone, Copy, Debug)]
pub enum NoCommand {}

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

impl Service for PeerGreeting {
    type Request = NoCommand;
    type Reply = NoCommand;
    const PROTOCOL: &'static str = PEER_PROTOCOL;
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
