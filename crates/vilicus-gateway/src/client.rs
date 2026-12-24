//! The Gateway's connection to the Core (spine AD-12, AD-14, AD-55).
//!
//! The socket is in a directory systemd mounts for this unit, where the Core alone can put one. The Core
//! checks which unit connects; what the Gateway relays, the Core decides.
//!
//! One connection serves several requests at once, each answer known by the id of its request, and is made
//! again when it ended: the Core was restarted, for example. Each exchange is a task of its own, so a client
//! that leaves before its answer takes nothing from the others: its exchange goes on to its end, and holds its
//! place until then. No address has more than its share of the places, so one that asks and leaves, over and
//! over, does not hold them all.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::crypto::aws_lc_rs;
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, oneshot};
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

/// The requests in progress at once, as many as the Core takes on one connection: the crate of the executable,
/// which knows both, checks it. One place is the Gateway's own.
pub const REQUESTS_AT_ONCE: usize = 8;

/// The most of them for clients of one address. `[ASSUMPTION]`.
pub(crate) const REQUESTS_OF_ONE_PEER: usize = 3;

/// How long a request waits for a place, how long the Core has to take a connection or a message, and how long
/// to answer: longer than it gives itself. `[ASSUMPTION]`.
const PLACE: Duration = Duration::from_secs(10);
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

type Answer = Result<GatewayReply, ClientError>;

/// The requests of a connection that wait for their answers; `None` once it ended.
struct Waiting(std::sync::Mutex<Option<HashMap<Id, oneshot::Sender<Answer>>>>);

impl Waiting {
    fn with<T>(
        &self,
        act: impl FnOnce(&mut Option<HashMap<Id, oneshot::Sender<Answer>>>) -> T,
    ) -> T {
        act(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn has_ended(&self) -> bool {
        self.with(|waiting| waiting.is_none())
    }

    /// Where the answer to `id` will come, unless the connection ended.
    fn add(&self, id: Id) -> Option<oneshot::Receiver<Answer>> {
        let (sender, receiver) = oneshot::channel();
        self.with(|waiting| waiting.as_mut()?.insert(id, sender).is_none().then_some(()))?;
        Some(receiver)
    }

    /// Whoever waited for `id` before; nobody, for an answer that came too late.
    fn take(&self, id: Id) -> Option<oneshot::Sender<Answer>> {
        self.with(|waiting| waiting.as_mut()?.remove(&id))
    }

    /// Tells all that no answer comes any more.
    fn end(&self) {
        self.with(Option::take);
    }
}

/// A connection the Core took. Its last holder ends it, and with it the task that reads its answers.
struct Connection {
    write: Mutex<OwnedWriteHalf>,
    waiting: Arc<Waiting>,
}

/// The places each address may have at once. One that has no request in progress or waiting is forgotten.
#[derive(Default)]
struct Shares(std::sync::Mutex<HashMap<IpAddr, Weak<Semaphore>>>);

impl Shares {
    fn of(&self, peer: IpAddr) -> Arc<Semaphore> {
        let mut shares = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        shares.retain(|_, share| share.strong_count() > 0);
        if let Some(share) = shares.get(&peer).and_then(Weak::upgrade) {
            return share;
        }
        let share = Arc::new(Semaphore::new(REQUESTS_OF_ONE_PEER));
        shares.insert(peer, Arc::downgrade(&share));
        share
    }
}

/// The Core, as the Gateway reaches it.
pub(crate) struct Core(Arc<Peer>);

struct Peer {
    socket: PathBuf,
    /// The connection of the next request, once there is one.
    current: Mutex<Option<Arc<Connection>>>,
    /// The places of the requests of clients.
    of_clients: Arc<Semaphore>,
    of_peers: Shares,
    /// That of the question whom to serve, which waits for no client.
    of_the_gateway: Arc<Semaphore>,
    answer: Duration,
}

impl Core {
    pub(crate) fn installed() -> Self {
        Self::at(CORE_SOCKET.into(), ANSWER)
    }

    pub(crate) fn at(socket: PathBuf, answer: Duration) -> Self {
        Self(Arc::new(Peer {
            socket,
            current: Mutex::default(),
            of_clients: Arc::new(Semaphore::new(REQUESTS_AT_ONCE - 1)),
            of_peers: Shares::default(),
            of_the_gateway: Arc::new(Semaphore::new(1)),
            answer,
        }))
    }

    /// Asks the Core for `request`, for a client at the address `from`; there is none for the Gateway itself and
    /// for a reverse proxy, which has one address for all its clients. The exchange goes on when this is dropped
    /// before it is answered.
    pub(crate) async fn ask(
        &self,
        from: Option<IpAddr>,
        request: GatewayRequest,
    ) -> Result<GatewayReply, AskError> {
        let places = timeout(PLACE, self.places(from, &request))
            .await
            .map_err(|_| AskError::Late)??;
        let peer = Arc::clone(&self.0);
        let exchange = tokio::spawn(async move {
            let _places = places;
            peer.exchange(request).await
        });
        exchange.await.map_err(io::Error::other)?
    }

    /// A place in the share of the address, and only then one of all: who waits for the first holds none of the
    /// second.
    async fn places(
        &self,
        from: Option<IpAddr>,
        request: &GatewayRequest,
    ) -> io::Result<(Option<OwnedSemaphorePermit>, OwnedSemaphorePermit)> {
        let all = match request {
            GatewayRequest::Listeners { .. } => &self.0.of_the_gateway,
            GatewayRequest::Instance => &self.0.of_clients,
        };
        let take = async |places: Arc<Semaphore>| {
            let place = places.acquire_owned().await;
            place.map_err(io::Error::other)
        };
        let of_share = match from {
            Some(peer) => Some(take(self.0.of_peers.of(peer)).await?),
            None => None,
        };
        Ok((of_share, take(Arc::clone(all)).await?))
    }
}

impl Peer {
    async fn exchange(&self, request: GatewayRequest) -> Result<GatewayReply, AskError> {
        let (connection, is_new) = self.connection().await?;
        match self.ask_on(&connection, request.clone()).await {
            // One that ended is found out by using it: a request that only reads may then be sent again.
            Err(AskError::Away(_)) if !is_new && !request.writes() => {
                let (connection, _) = self.connection().await?;
                self.ask_on(&connection, request).await
            }
            answered => answered,
        }
    }

    /// The connection in use, or a new one, and whether it is new.
    async fn connection(&self) -> Result<(Arc<Connection>, bool), AskError> {
        let connected = async {
            let mut current = self.current.lock().await;
            if let Some(connection) = &*current
                && !connection.waiting.has_ended()
            {
                return Ok((Arc::clone(connection), false));
            }
            let connection = Arc::new(self.greeted().await?);
            *current = Some(Arc::clone(&connection));
            Ok((connection, true))
        };
        timeout(GREETING, connected)
            .await
            .map_err(|_| AskError::Late)?
    }

    async fn greeted(&self) -> Result<Connection, AskError> {
        let (read, write) = UnixStream::connect(&self.socket).await?.into_split();
        let hello = Hello {
            protocol: PEER_PROTOCOL.to_owned(),
            versions: vec![FIRST_VERSION],
            unit: UNIT.to_owned(),
            build: env!("CARGO_PKG_VERSION").to_owned(),
        };
        send(&write, &framed(&hello)?).await?;
        match receive(&read).await? {
            HelloReply::Accepted(FIRST_VERSION) => {}
            HelloReply::Accepted(_) | HelloReply::Refused(_) => return Err(AskError::OtherVersion),
        }
        let waiting = Arc::new(Waiting(std::sync::Mutex::new(Some(HashMap::new()))));
        tokio::spawn(answers(read, Arc::clone(&waiting)));
        Ok(Connection {
            write: Mutex::new(write),
            waiting,
        })
    }

    async fn ask_on(
        &self,
        connection: &Arc<Connection>,
        body: GatewayRequest,
    ) -> Result<GatewayReply, AskError> {
        let id = request_id()?;
        let request = Request::read(id, body)
            .ok_or_else(|| io::Error::other("a request that writes has no way to the Core yet"))?;
        let message = framed(&GatewayMessage::Request(request))?;
        let ended = || AskError::Away(io::ErrorKind::UnexpectedEof.into());
        let answer = connection.waiting.add(id).ok_or_else(ended)?;
        let sent = async { send(&*connection.write.lock().await, &message).await };
        let sent = match timeout(GREETING, sent).await {
            Ok(sent) => sent.map_err(AskError::Away),
            Err(_) => Err(AskError::Late),
        };
        if sent.is_err() {
            // A part of the message may have left: nothing can follow it.
            connection.waiting.end();
        }
        sent?;
        match timeout(self.answer, answer).await {
            Ok(Ok(answer)) => answer.map_err(AskError::Refused),
            Ok(Err(_)) => Err(ended()),
            Err(_) => {
                connection.waiting.take(id);
                self.retire(connection).await;
                Err(AskError::Late)
            }
        }
    }

    /// Gives `connection` no other request: the Core did not answer one in the time it gives itself. Those in
    /// progress go on.
    async fn retire(&self, connection: &Arc<Connection>) {
        let mut current = self.current.lock().await;
        if current
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, connection))
        {
            *current = None;
        }
    }
}

/// Hands each answer to whoever waits for it, until the connection ends or the Core breaks the protocol.
async fn answers(read: OwnedReadHalf, waiting: Arc<Waiting>) {
    loop {
        match receive::<GatewayMessage>(&read).await {
            Ok(Message::Response(response)) => {
                if let Some(asked) = waiting.take(response.request_id) {
                    let _ = asked.send(response.result);
                }
            }
            Ok(Message::Pong) => {}
            Ok(_) | Err(_) => break,
        }
    }
    waiting.end();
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

fn framed(message: &impl Wire) -> io::Result<Vec<u8>> {
    let message = wire::encode(message).map_err(io::Error::other)?;
    let mut framed = Vec::with_capacity(message.len() + frame::LENGTH_PREFIX_LEN);
    frame::write_frame(&mut framed, KIND, &message).map_err(io::Error::other)?;
    Ok(framed)
}

async fn send(stream: &OwnedWriteHalf, mut left: &[u8]) -> io::Result<()> {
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

async fn receive<T: Wire>(stream: &OwnedReadHalf) -> io::Result<T> {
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
