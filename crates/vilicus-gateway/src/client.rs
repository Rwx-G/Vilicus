//! The Gateway's connection to the Core (spine AD-12, AD-14, AD-55).
//!
//! The socket is in a directory systemd makes and mounts for this unit, where the Core alone can put one. The Core
//! checks which unit connects; what the Gateway relays, the Core decides.
//!
//! One connection serves several requests at once, each answer known by the id of its request, and is made
//! again when it ended: the Core was restarted, for example. Each exchange is a task of its own, so a client
//! that leaves before its answer takes nothing from the others: its exchange goes on to its end, and holds its
//! place until then. No address has more than its share of the places, so one that asks and leaves, over and
//! over, does not hold them all.

use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::crypto::aws_lc_rs;
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::time::{Instant, timeout, timeout_at};
use vilicus_proto::client::Ask;
use vilicus_proto::frame::{self, FrameError, IncomingFrame};
use vilicus_proto::gateway::{GatewayMessage, GatewayReply, GatewayRequest, SessionRequest};
use vilicus_proto::message::{
    FIRST_VERSION, Hello, HelloReply, Message, PEER_PROTOCOL, Request, RequestBody,
};
use vilicus_proto::{SocketKind, Wire, wire};
use vilicus_types::{CallId, ClientError, Id, UtcMillis};

use crate::changes::Streams;
use crate::log::Seldom;
use crate::tries::Tries;

/// The Gateway's unit, as the Core knows it.
const UNIT: &str = "vilicus-gateway.service";

/// The Core's socket for this unit, where the unit mounts its directory.
const CORE_SOCKET: &str = "/run/vilicus/peer/core.sock";

const KIND: SocketKind = SocketKind::Control;

/// The requests in progress at once, as many as the Core takes on one connection: the crate of the executable,
/// which knows both, checks it.
pub const REQUESTS_AT_ONCE: usize =
    REQUESTS_OF_CLIENTS + STOPS_AT_ONCE + LISTENERS_AT_ONCE + ALIVE_AT_ONCE + CHANGES_AT_ONCE;

/// Those of clients.
pub(crate) const REQUESTS_OF_CLIENTS: usize = 7;

/// Those of them that trigger the kill switch, which wait for no other request (Story 10.9). `[ASSUMPTION]`.
const STOPS_AT_ONCE: usize = 2;

/// The questions whom to serve.
const LISTENERS_AT_ONCE: usize = 1;

/// The word that it is alive, which waits for none of the others.
const ALIVE_AT_ONCE: usize = 1;

/// The questions what the change streams say: the one that waits, and the next, for which the Core ends it.
const CHANGES_AT_ONCE: usize = 2;

/// The most of them for clients of one address. `[ASSUMPTION]`.
pub(crate) const REQUESTS_OF_ONE_PEER: usize = 3;

/// The answers that are made of external content and are on their way at once. One may be some megabytes, and goes as
/// slowly as its client takes it: together they fit in what the unit gives the process. `[ASSUMPTION]`.
pub(crate) const LARGE_ANSWERS: usize = 32;

/// The most of them for clients of one address. `[ASSUMPTION]`.
pub(crate) const LARGE_ANSWERS_OF_ONE_PEER: usize = 8;

/// The most of them for one member, in all their sessions: behind a proxy no address is known. `[ASSUMPTION]`.
pub(crate) const LARGE_ANSWERS_OF_ONE_MEMBER: usize = 4;

/// How long a request waits for a place, how long the Core has to take a connection or a message, and how long
/// to answer: longer than it gives itself. `[ASSUMPTION]`.
const PLACE: Duration = Duration::from_secs(10);
const GREETING: Duration = Duration::from_secs(10);
const ANSWER: Duration = Duration::from_secs(35);

/// Why there is no answer of the Core.
#[derive(Debug)]
pub(crate) enum AskError {
    /// Nothing of the request left: the Core cannot be reached, or too much was in progress.
    NotSent(io::Error),
    /// The request does not fit a frame, so nothing of it left.
    TooLarge,
    /// No message can be made of the request, now or later: a fault of this program. Nothing of it left.
    Unaskable(String),
    /// The connection ended before the answer, with a part of the request sent or all of it.
    Away(io::Error),
    /// It did not answer in time, or take the whole request.
    Late,
    /// It speaks another version of the protocol.
    OtherVersion,
    /// It refused.
    Refused(ClientError),
}

impl fmt::Display for AskError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSent(error) => write!(formatter, "the Core is away: {error}"),
            Self::TooLarge => formatter.write_str("the request is too large for the Core"),
            Self::Unaskable(why) => write!(formatter, "the Core cannot be asked: {why}"),
            Self::Away(error) => write!(formatter, "the Core left before its answer: {error}"),
            Self::Late => formatter.write_str("the Core did not answer in time"),
            Self::OtherVersion => {
                formatter.write_str("the Core speaks another version of the protocol")
            }
            Self::Refused(refused) => write!(formatter, "the Core refused: {}", refused.code),
        }
    }
}

impl From<FrameError> for AskError {
    fn from(error: FrameError) -> Self {
        if error.is_of_size() {
            Self::TooLarge
        } else {
            Self::Unaskable(error.to_string())
        }
    }
}

impl AskError {
    fn no_time() -> Self {
        Self::NotSent(io::ErrorKind::TimedOut.into())
    }

    /// Whether the request may be sent again over a new connection, after one that was in use before failed.
    fn is_for_another_connection(&self, is_a_call: bool) -> bool {
        match self {
            Self::NotSent(error) => error.kind() != io::ErrorKind::TimedOut,
            Self::Away(_) => !is_a_call,
            _ => false,
        }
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

impl Connection {
    /// Writes `message` whole within `time`. When it leaves in part the connection has ended before another
    /// message can have its turn, which the Core would take for the rest of this one.
    async fn send(&self, message: &[u8], time: Duration) -> Result<(), AskError> {
        let deadline = Instant::now() + time;
        // Held to the end of this function.
        let write = timeout_at(deadline, self.write.lock())
            .await
            .map_err(|_| AskError::no_time())?;
        if self.waiting.has_ended() {
            return Err(AskError::NotSent(ended()));
        }
        let has_begun = AtomicBool::new(false);
        let sent = timeout_at(deadline, send(&write, message, &has_begun)).await;
        let has_begun = has_begun.into_inner();
        let error = match sent {
            Ok(Ok(())) => return Ok(()),
            Err(_) if !has_begun => return Err(AskError::no_time()),
            Err(_) => AskError::Late,
            Ok(Err(error)) if has_begun => AskError::Away(error),
            Ok(Err(error)) => AskError::NotSent(error),
        };
        self.waiting.end();
        Err(error)
    }
}

fn ended() -> io::Error {
    io::ErrorKind::UnexpectedEof.into()
}

/// The places that each holder, an address or a member, may have at once. One that has no request in progress or
/// waiting is forgotten.
pub(crate) struct Shares<Holder> {
    places: usize,
    of_holders: std::sync::Mutex<HashMap<Holder, Weak<Semaphore>>>,
}

impl<Holder: Eq + Hash> Shares<Holder> {
    pub(crate) fn new(places: usize) -> Self {
        Self {
            places,
            of_holders: std::sync::Mutex::default(),
        }
    }

    pub(crate) fn of(&self, holder: Holder) -> Arc<Semaphore> {
        let mut shares = self
            .of_holders
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        shares.retain(|_, share| share.strong_count() > 0);
        if let Some(share) = shares.get(&holder).and_then(Weak::upgrade) {
            return share;
        }
        let share = Arc::new(Semaphore::new(self.places));
        shares.insert(holder, Arc::downgrade(&share));
        share
    }
}

/// A place in the share of an address, if there is one, and one of all.
type Places = (Option<OwnedSemaphorePermit>, OwnedSemaphorePermit);

/// Takes a place in `share`, and only then one of `all`: who waits for the first holds none of the second.
async fn places(share: Option<Arc<Semaphore>>, all: &Arc<Semaphore>) -> io::Result<Places> {
    let of_share = match share {
        Some(share) => Some(share.acquire_owned().await.map_err(io::Error::other)?),
        None => None,
    };
    let of_all = Arc::clone(all).acquire_owned().await;
    Ok((of_share, of_all.map_err(io::Error::other)?))
}

/// The place of a large answer, given back once its client has all of it.
#[derive(Clone)]
pub(crate) struct LargePlace {
    _places: Arc<[OwnedSemaphorePermit]>,
}

/// The Core, as the Gateway reaches it.
pub(crate) struct Core {
    peer: Arc<Peer>,
    /// The places of large answers, which are made of what the Core says.
    large: Arc<Semaphore>,
    large_of_peers: Shares<IpAddr>,
    large_of_members: Shares<Id>,
    /// The setup codes that each address may still try.
    pub(crate) setup_tries: Tries,
    /// Those of the admin token, which has no part in them: a browser that brought it goes on whoever else tries.
    pub(crate) token_tries: Tries,
    /// Told when a step of the setup may have changed whom to serve.
    pub(crate) setup_changed: Notify,
    /// The change streams that its clients read.
    pub(crate) streams: Streams,
    /// What the operator is told of answers to another request, and of refusals the client API does not
    /// declare: a client can have either happen as often as it likes.
    pub(crate) other_answers: Seldom,
    pub(crate) undeclared_refusals: Seldom,
    /// And of what fails each time it is tried, until the installation changes.
    pub(crate) lasting_faults: Seldom,
}

struct Peer {
    socket: PathBuf,
    /// The connection of the next request, once there is one.
    current: Mutex<Option<Arc<Connection>>>,
    /// The places of the requests of clients.
    of_clients: Arc<Semaphore>,
    of_peers: Shares<IpAddr>,
    /// Those of the kill switch.
    of_stops: Arc<Semaphore>,
    /// That of the question whom to serve, which waits for no client.
    of_the_gateway: Arc<Semaphore>,
    /// That of the word that it is alive.
    of_life: Arc<Semaphore>,
    /// Those of the question what the streams say, which waits long.
    of_changes: Arc<Semaphore>,
    /// How long a request waits for its place, and for its answer.
    place: Duration,
    answer: Duration,
}

impl Core {
    pub(crate) fn installed() -> Self {
        Self::at(CORE_SOCKET.into(), ANSWER)
    }

    pub(crate) fn at(socket: PathBuf, answer: Duration) -> Self {
        Self {
            peer: Arc::new(Peer {
                socket,
                current: Mutex::default(),
                of_clients: Arc::new(Semaphore::new(REQUESTS_OF_CLIENTS)),
                of_peers: Shares::new(REQUESTS_OF_ONE_PEER),
                of_stops: Arc::new(Semaphore::new(STOPS_AT_ONCE)),
                of_the_gateway: Arc::new(Semaphore::new(LISTENERS_AT_ONCE)),
                of_life: Arc::new(Semaphore::new(ALIVE_AT_ONCE)),
                of_changes: Arc::new(Semaphore::new(CHANGES_AT_ONCE)),
                place: PLACE,
                answer,
            }),
            large: Arc::new(Semaphore::new(LARGE_ANSWERS)),
            large_of_peers: Shares::new(LARGE_ANSWERS_OF_ONE_PEER),
            large_of_members: Shares::new(LARGE_ANSWERS_OF_ONE_MEMBER),
            setup_tries: Tries::default(),
            token_tries: Tries::default(),
            setup_changed: Notify::new(),
            streams: Streams::new(),
            other_answers: Seldom::default(),
            undeclared_refusals: Seldom::default(),
            lasting_faults: Seldom::default(),
        }
    }

    /// Asks the Core, for a client at the address `from`; there is none for the Gateway itself and for a reverse
    /// proxy, which has one address for all its clients. The exchange goes on when this is dropped before it is
    /// answered.
    pub(crate) async fn ask(
        &self,
        from: Option<IpAddr>,
        ask: Ask,
    ) -> Result<GatewayReply, AskError> {
        // Without a place nothing left.
        let all = match ask.request {
            GatewayRequest::Listeners { .. } => &self.peer.of_the_gateway,
            GatewayRequest::Alive { .. } => &self.peer.of_life,
            GatewayRequest::Changes { .. } => &self.peer.of_changes,
            GatewayRequest::InSession {
                request: SessionRequest::TriggerKillSwitch(_),
                ..
            } => &self.peer.of_stops,
            GatewayRequest::Instance
            | GatewayRequest::Setup(_)
            | GatewayRequest::OpenSetup(_)
            | GatewayRequest::ChooseName { .. }
            | GatewayRequest::SetupMark(_)
            | GatewayRequest::ConfirmName { .. }
            | GatewayRequest::BeginAdministrator(_)
            | GatewayRequest::MakeAdministrator { .. }
            | GatewayRequest::OpenRecovery(_)
            | GatewayRequest::BeginRecovery(_)
            | GatewayRequest::Recover { .. }
            | GatewayRequest::OpenHostEnrollment(_)
            | GatewayRequest::BeginHostEnrollment(_)
            | GatewayRequest::EnrollFromHost { .. }
            | GatewayRequest::OpenReenrollment(_)
            | GatewayRequest::Reenrollment(_)
            | GatewayRequest::ProveReenrollment { .. }
            | GatewayRequest::BeginReenrollmentPasskey(_)
            | GatewayRequest::TakeReenrollmentPasskey { .. }
            | GatewayRequest::TestReenrollmentDestination { .. }
            | GatewayRequest::ConfirmReenrollmentDestination { .. }
            | GatewayRequest::CompleteReenrollment { .. }
            | GatewayRequest::OpenPairing(_)
            | GatewayRequest::Pairing(_)
            | GatewayRequest::LoginChallenge
            | GatewayRequest::DeviceNonce(_)
            | GatewayRequest::Login(_)
            | GatewayRequest::CheckChallenge
            | GatewayRequest::CheckPasskey(_)
            | GatewayRequest::InSession { .. }
            | GatewayRequest::FramedContent { .. } => &self.peer.of_clients,
        };
        // Somebody at the same address may have all of its share.
        let is_stop = Arc::ptr_eq(all, &self.peer.of_stops);
        let share = from.filter(|_| !is_stop);
        let share = share.map(|peer| self.peer.of_peers.of(peer));
        let places = timeout(self.peer.place, places(share, all))
            .await
            .map_err(|_| AskError::no_time())?
            .map_err(AskError::NotSent)?;
        let peer = Arc::clone(&self.peer);
        let exchange = tokio::spawn(async move {
            let _places = places;
            peer.exchange(&ask).await
        });
        exchange
            .await
            .map_err(|failed| AskError::Away(io::Error::other(failed)))?
    }

    /// The place of an answer that may be large, for a client at the address `from` in a session of `member`, as
    /// the Core just said: nobody else can have a place. `None` when there is none now. It is not waited for, since the
    /// content that the Core gave would wait too, in as many copies as there are requests.
    pub(crate) fn place_of_large(&self, from: Option<IpAddr>, member: Id) -> Option<LargePlace> {
        let of_peer = from.map(|peer| self.large_of_peers.of(peer));
        let shares = [
            Some(self.large_of_members.of(member)),
            of_peer,
            Some(Arc::clone(&self.large)),
        ];
        let places = shares
            .into_iter()
            .flatten()
            .map(Semaphore::try_acquire_owned);
        let places: Result<Arc<[_]>, _> = places.collect();
        Some(LargePlace {
            _places: places.ok()?,
        })
    }
}

impl Peer {
    async fn exchange(&self, ask: &Ask) -> Result<GatewayReply, AskError> {
        let (connection, is_new) = self.connection().await?;
        match self.ask_on(&connection, ask).await {
            // One that ended is found out by using it.
            Err(error) if !is_new && error.is_for_another_connection(ask.call_id.is_some()) => {
                let (connection, _) = self.connection().await?;
                self.ask_on(&connection, ask).await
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
            .map_err(|_| AskError::no_time())?
    }

    async fn greeted(&self) -> Result<Connection, AskError> {
        let stream = UnixStream::connect(&self.socket).await;
        let (read, write) = stream.map_err(AskError::NotSent)?.into_split();
        let hello = Hello {
            protocol: PEER_PROTOCOL.to_owned(),
            versions: vec![FIRST_VERSION],
            unit: UNIT.to_owned(),
            build: env!("CARGO_PKG_VERSION").to_owned(),
        };
        send(&write, &framed(&hello)?, &AtomicBool::new(false))
            .await
            .map_err(AskError::NotSent)?;
        match receive(&read).await.map_err(AskError::NotSent)? {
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
        ask: &Ask,
    ) -> Result<GatewayReply, AskError> {
        let id = request_id().map_err(AskError::NotSent)?;
        let message = request::<_, GatewayReply>(id, ask.request.clone(), ask.call_id)?;
        let answer = connection
            .waiting
            .add(id)
            .ok_or_else(|| AskError::NotSent(ended()))?;
        if let Err(error) = connection.send(&message, GREETING).await {
            connection.waiting.take(id);
            self.retire(connection).await;
            return Err(error);
        }
        match timeout(self.answer, answer).await {
            Ok(Ok(answer)) => answer.map_err(AskError::Refused),
            Ok(Err(_)) => Err(AskError::Away(ended())),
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

/// The frame of the request `id` for `body`, with the id of its call when it has one: one that may change
/// something has, and no other (AD-28).
fn request<B: RequestBody, R: Wire>(
    id: Id,
    body: B,
    call_id: Option<CallId>,
) -> Result<Vec<u8>, AskError> {
    let request = match call_id {
        Some(call_id) => Request::write(id, call_id, body),
        None => Request::read(id, body),
    };
    let request = request.ok_or_else(|| {
        let why = "a request that changes something has the id of a call, and no other has";
        AskError::Unaskable(why.to_owned())
    })?;
    Ok(framed(&Message::<B, R>::Request(request))?)
}

/// The frame of `message`, unless the Core would refuse it: that would end the connection for all.
fn framed(message: &impl Wire) -> Result<Vec<u8>, FrameError> {
    let message = frame::message_bytes(KIND, message)?;
    let mut framed = Vec::with_capacity(message.len() + frame::LENGTH_PREFIX_LEN);
    frame::write_frame(&mut framed, KIND, &message)?;
    Ok(framed)
}

/// Writes all of `left`, and says in `has_begun` once a byte of it left.
async fn send(stream: &OwnedWriteHalf, mut left: &[u8], has_begun: &AtomicBool) -> io::Result<()> {
    while !left.is_empty() {
        stream.writable().await?;
        match stream.try_write(left) {
            Ok(count) => {
                has_begun.store(true, Ordering::Relaxed);
                left = &left[count..];
            }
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
