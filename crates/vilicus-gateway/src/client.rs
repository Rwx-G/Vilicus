//! The Gateway's connection to the Core (spine AD-12, AD-14, AD-55).
//!
//! The socket is in a directory systemd mounts for this unit, where the Core alone can put one. The Core
//! checks which unit connects; what the Gateway relays, the Core decides.
//!
//! One connection serves the requests one after the other, and is made again when it ended: the Core was
//! restarted, for example. A request that was not answered closes it, so that no answer is ever taken for
//! that of another request.

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::crypto::aws_lc_rs;
use tokio::net::UnixStream;
use tokio::sync::Mutex;
use tokio::time::timeout;
use vilicus_proto::frame::{self, IncomingFrame};
use vilicus_proto::gateway::{GatewayMessage, GatewayReply, GatewayRequest};
use vilicus_proto::message::{
    FIRST_VERSION, Hello, HelloReply, Message, PEER_PROTOCOL, Request, RequestBody,
};
use vilicus_proto::{SocketKind, Wire, wire};
use vilicus_types::{ClientError, Id, UtcMillis};

/// The Gateway's unit, as the Core knows it.
const UNIT: &str = "vilicus-gateway.service";

/// The Core's socket for this unit, where the unit mounts its directory.
const CORE_SOCKET: &str = "/run/vilicus/peer/core.sock";

const KIND: SocketKind = SocketKind::Control;

/// How long the Core has to take a connection, and how long to answer: longer than it gives itself.
/// `[ASSUMPTION]`.
const GREETING: Duration = Duration::from_secs(10);
const ANSWER: Duration = Duration::from_secs(35);

/// Why there is no answer of the Core.
#[derive(Debug)]
pub(crate) enum AskError {
    /// It cannot be reached, or the connection ended: it does not run, or was restarted.
    Away(io::Error),
    /// It did not answer in time.
    Late,
    /// It speaks another version of the protocol.
    OtherVersion,
    /// It refused.
    Refused(ClientError),
}

impl fmt::Display for AskError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Away(error) => write!(formatter, "the Core is away: {error}"),
            Self::Late => formatter.write_str("the Core did not answer in time"),
            Self::OtherVersion => {
                formatter.write_str("the Core speaks another version of the protocol")
            }
            Self::Refused(refused) => write!(formatter, "the Core refused: {}", refused.code),
        }
    }
}

impl From<io::Error> for AskError {
    fn from(error: io::Error) -> Self {
        Self::Away(error)
    }
}

/// The Core, as the Gateway reaches it.
pub(crate) struct Core {
    socket: PathBuf,
    /// The connection that serves the next request, once there is one.
    connection: Mutex<Option<UnixStream>>,
    answer: Duration,
}

impl Core {
    pub(crate) fn installed() -> Self {
        Self::at(CORE_SOCKET.into(), ANSWER)
    }

    pub(crate) fn at(socket: PathBuf, answer: Duration) -> Self {
        Self {
            socket,
            connection: Mutex::default(),
            answer,
        }
    }

    /// Asks the Core for `request`. Dropped before it is answered, it takes its connection with it.
    pub(crate) async fn ask(&self, request: GatewayRequest) -> Result<GatewayReply, AskError> {
        let mut held = self.connection.lock().await;
        // One that ended is found out by using it: a request that only reads may then be sent again.
        if let Some(stream) = held.take()
            && !request.writes()
        {
            match self.ask_on(&stream, request.clone()).await {
                Err(AskError::Away(_)) => {}
                answered => {
                    if !matches!(answered, Err(AskError::Late)) {
                        *held = Some(stream);
                    }
                    return answered;
                }
            }
        }
        let stream = timeout(GREETING, self.greeted())
            .await
            .map_err(|_| AskError::Late)??;
        let answered = self.ask_on(&stream, request).await;
        if matches!(answered, Ok(_) | Err(AskError::Refused(_))) {
            *held = Some(stream);
        }
        answered
    }

    async fn greeted(&self) -> Result<UnixStream, AskError> {
        let stream = UnixStream::connect(&self.socket).await?;
        let hello = Hello {
            protocol: PEER_PROTOCOL.to_owned(),
            versions: vec![FIRST_VERSION],
            unit: UNIT.to_owned(),
            build: env!("CARGO_PKG_VERSION").to_owned(),
        };
        send(&stream, &hello).await?;
        match receive(&stream).await? {
            HelloReply::Accepted(FIRST_VERSION) => Ok(stream),
            HelloReply::Accepted(_) | HelloReply::Refused(_) => Err(AskError::OtherVersion),
        }
    }

    async fn ask_on(
        &self,
        stream: &UnixStream,
        body: GatewayRequest,
    ) -> Result<GatewayReply, AskError> {
        let asked = async {
            let id = request_id()?;
            let request = Request::read(id, body).ok_or_else(|| {
                io::Error::other("a request that writes has no way to the Core yet")
            })?;
            send(stream, &GatewayMessage::Request(request)).await?;
            loop {
                match receive::<GatewayMessage>(stream).await? {
                    Message::Response(response) if response.request_id == id => {
                        return response.result.map_err(AskError::Refused);
                    }
                    Message::Pong => {}
                    _ => return Err(io::Error::from(io::ErrorKind::InvalidData).into()),
                }
            }
        };
        timeout(self.answer, asked)
            .await
            .map_err(|_| AskError::Late)?
    }
}

/// An id that no other request in progress has. It names the request and protects nothing.
fn request_id() -> io::Result<Id> {
    let mut random = [0; 10];
    aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut random)
        .map_err(|_| io::Error::other("no random number"))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|now| i64::try_from(now.as_millis()).ok())
        .and_then(|now| UtcMillis::from_millis(now).ok())
        .unwrap_or(UtcMillis::UNIX_EPOCH);
    Id::new_v7(now, random).map_err(io::Error::other)
}

async fn send(stream: &UnixStream, message: &impl Wire) -> io::Result<()> {
    let message = wire::encode(message).map_err(io::Error::other)?;
    let mut framed = Vec::with_capacity(message.len() + frame::LENGTH_PREFIX_LEN);
    frame::write_frame(&mut framed, KIND, &message).map_err(io::Error::other)?;
    let mut left = framed.as_slice();
    while !left.is_empty() {
        stream.writable().await?;
        match stream.try_write(left) {
            Ok(count) => left = &left[count..],
            Err(error) if is_passing(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

async fn receive<T: Wire>(stream: &UnixStream) -> io::Result<T> {
    let mut incoming = IncomingFrame::new(KIND);
    while !incoming.is_complete() {
        stream.readable().await?;
        match stream.try_read(incoming.space()) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => incoming.advance(count).map_err(io::Error::other)?,
            Err(error) if is_passing(&error) => {}
            Err(error) => return Err(error),
        }
    }
    wire::decode_with_max_items(&incoming.into_message(), KIND.max_items())
        .map_err(io::Error::other)
}

fn is_passing(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
mod tests;
