//! One verified connection: the handshake, then requests, until the peer leaves, breaks the protocol,
//! or, on a peer socket, its process exits (AD-12, AD-24, D125).

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::timeout;
use vilicus_crypto::{CryptoError, IncomingSecret, SecretText};
use vilicus_peer::thread::{ClientStream, is_passing};
use vilicus_peer::{PeerUnit, ProcessEnd};
use vilicus_proto::frame::{self, IncomingFrame};
use vilicus_proto::message::{
    HelloReply, Message, ProtocolVersion, Request, RequestBody, Response, first_frame, negotiate,
};
use vilicus_proto::secret::IncomingSecretHead;
use vilicus_proto::{FrameError, SocketKind, Wire, wire};
use vilicus_types::{ClientError, ClientFacingError, ErrorCode, Id, MessageKey, RetryClass};

use super::Limits;
use super::race::{First, Stop, first};
use super::refusal::Refusal;

/// Who a connection was verified to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Peer {
    /// Root, on the administration socket.
    Root,
    /// A process of this unit, on the unit's own socket.
    Unit(PeerUnit),
}

type Revoke = Box<dyn FnOnce() + Send>;

/// A verified connection, as the service of its socket sees it.
///
/// What is granted to the peer over it ends with it: [`bind`](Self::bind) gives the Core what to undo.
pub struct Connection {
    peer: Peer,
    /// What to undo at the end, in the order bound; `None` once the connection ended.
    bound: Mutex<Option<Vec<Revoke>>>,
}

impl Connection {
    pub(super) fn new(peer: Peer) -> Self {
        Self {
            peer,
            bound: Mutex::new(Some(Vec::new())),
        }
    }

    /// Who is at the other end.
    pub fn peer(&self) -> &Peer {
        &self.peer
    }

    /// Has `revoke` run once, as the connection ends for whatever reason, before the peer can see that
    /// it did; at once when it ended already. So nothing granted to a peer survives it, not even what is
    /// granted while its process exits. `revoke` does not block.
    pub fn bind(&self, revoke: impl FnOnce() + Send + 'static) {
        let mut bound = self.bound.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(bound) = bound.as_mut() {
            bound.push(Box::new(revoke));
            return;
        }
        drop(bound);
        revoke();
    }

    fn end(&self) {
        let bound = self
            .bound
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        for revoke in bound.into_iter().flatten() {
            revoke();
        }
    }
}

/// Ends its connection when dropped, so also when its task is.
pub(super) struct EndsWith(pub(super) Arc<Connection>);

impl Drop for EndsWith {
    fn drop(&mut self) {
        self.0.end();
    }
}

/// The requests of one socket's protocol, and what answers them.
pub trait Service: Send + Sync + 'static {
    /// The closed type of a request's body.
    type Request: RequestBody + Send + 'static;
    /// The closed type of what a request gives.
    type Reply: Wire + Send + 'static;
    /// The protocol a `Hello` must name.
    const PROTOCOL: &'static str;
    /// The versions the Core speaks.
    const VERSIONS: &'static [ProtocolVersion];
    /// The kind of the socket, which bounds its frames.
    const KIND: SocketKind;

    /// Answers `request`, which came over `connection`.
    ///
    /// It runs on the runtime, so it does not block, beside the other requests of the connection. It is
    /// dropped, wherever it waits, when the peer cancels the request or the connection ends. What must
    /// not stop halfway therefore runs in a task that does not depend on it: a write to a module's file
    /// goes through [`Execution::act`](crate::execution::Execution::act), which goes on to its audit
    /// entry.
    fn handle(
        &self,
        connection: &Arc<Connection>,
        request: Request<Self::Request>,
    ) -> impl Future<Output = Result<Self::Reply, ClientError>> + Send;

    /// Answers a request that [carries a secret](RequestBody::carries_secret), as
    /// [`handle`](Self::handle) does the others. The secret is wiped as it is dropped, and is nowhere
    /// else. A service whose requests carry none refuses it.
    fn handle_with_secret(
        &self,
        connection: &Arc<Connection>,
        request: Request<Self::Request>,
        secret: SecretText,
    ) -> impl Future<Output = Result<Self::Reply, ClientError>> + Send {
        let _ = (connection, request, secret);
        async { Err(NotServed::Unsupported.to_client_error()) }
    }
}

/// Why a request was not answered by its service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NotServed {
    /// The Core is stopping. Nothing ran.
    Stopping,
    /// The connection has too many requests in progress. Nothing ran.
    Busy,
    /// The service gave no answer in time: whether the request had an effect is not known.
    NoAnswer,
    /// The answer does not fit a frame, which is a fault of the Core.
    Unsendable,
    /// The request carries a secret, and no request of the socket is answered with one. Nothing ran.
    Unsupported,
}

impl ClientFacingError for NotServed {
    fn code(&self) -> ErrorCode {
        match self {
            Self::Stopping => ErrorCode::from_static("core.stopping"),
            Self::Busy => ErrorCode::from_static("core.busy"),
            Self::NoAnswer => ErrorCode::from_static("core.no_answer"),
            Self::Unsendable => ErrorCode::from_static("core.unsendable"),
            Self::Unsupported => ErrorCode::from_static("core.unsupported"),
        }
    }

    fn message_key(&self) -> MessageKey {
        match self {
            Self::Stopping => MessageKey::from_static("error.core.stopping"),
            Self::Busy => MessageKey::from_static("error.core.busy"),
            Self::NoAnswer => MessageKey::from_static("error.core.no_answer"),
            Self::Unsendable => MessageKey::from_static("error.core.unsendable"),
            Self::Unsupported => MessageKey::from_static("error.core.unsupported"),
        }
    }

    fn retry_class(&self) -> RetryClass {
        match self {
            Self::Stopping | Self::Busy => RetryClass::Retryable,
            Self::NoAnswer | Self::Unsendable => RetryClass::UnknownOutcome,
            Self::Unsupported => RetryClass::NotRetryable,
        }
    }
}

/// Every [`NotServed`] as a peer gets it, for the test that the client API declares each. The match stops
/// compiling when a reason is added, beside the list that must have it too.
#[cfg(test)]
pub(crate) fn not_served_errors() -> Vec<ClientError> {
    use NotServed::{Busy, NoAnswer, Stopping, Unsendable, Unsupported};
    [Stopping, Busy, NoAnswer, Unsendable, Unsupported]
        .into_iter()
        .map(|reason| match reason {
            Stopping | Busy | NoAnswer | Unsendable | Unsupported => reason.to_client_error(),
        })
        .collect()
}

/// Serves `stream` until it ends; `Err` when the Core ends it for a fault of the peer. `process` is that
/// of the peer, when the connection may not outlive it.
pub(super) async fn serve<S: Service>(
    stream: ClientStream,
    service: Arc<S>,
    connection: Arc<Connection>,
    process: Option<&ProcessEnd>,
    stop: Stop,
    limits: Limits,
) -> Result<(), Refusal> {
    let end = Arc::clone(&connection);
    let exited = async {
        match process {
            Some(process) => process.come().await,
            None => std::future::pending().await,
        }
    };
    let conversation = Conversation {
        stream,
        service,
        connection,
        stop,
        limits,
        idle: process.is_none().then_some(limits.idle),
    };
    // What the connection granted ends first, then the conversation, which owns the stream: declared after
    // it, this is dropped before it, also when the runtime drops this task.
    let _ends = EndsWith(end);
    match first(exited, conversation.run()).await {
        First::A(()) => Err(Refusal::ProcessExited),
        First::B(ended) => ended,
    }
}

struct Conversation<S> {
    stream: ClientStream,
    service: Arc<S>,
    connection: Arc<Connection>,
    stop: Stop,
    limits: Limits,
    /// How long a client may stay silent between two frames, where nothing else ends it.
    idle: Option<Duration>,
}

/// A message to send, with the place of its request among those in progress.
type Outgoing = (Vec<u8>, Option<OwnedSemaphorePermit>);

impl<S: Service> Conversation<S> {
    async fn run(&self) -> Result<(), Refusal> {
        match first(self.stop.begun(), self.handshake()).await {
            First::A(()) | First::B(Ok(false)) => return Ok(()),
            First::B(Err(refusal)) => return Err(refusal),
            First::B(Ok(true)) => {}
        }
        let (outgoing, to_send) = mpsc::channel(self.limits.requests);
        match first(self.send(to_send), self.receive(outgoing)).await {
            First::A(ended) | First::B(ended) => ended,
        }
    }

    /// Reads the peer's `Hello` and answers it. False when the peer left before it.
    async fn handshake(&self) -> Result<bool, Refusal> {
        let hello = timeout(self.limits.hello, self.frame());
        let Some(message) = hello.await.map_err(|_| Refusal::HelloTimeout)?? else {
            return Ok(false);
        };
        let reply = match first_frame(&message, S::KIND) {
            Ok(hello) => {
                if let Peer::Unit(unit) = self.connection.peer()
                    && hello.unit != unit.as_str()
                {
                    return Err(Refusal::OtherUnitDeclared);
                }
                negotiate(&hello, S::PROTOCOL, S::VERSIONS)
            }
            Err(refusal) => HelloReply::Refused(refusal),
        };
        let encoded = wire::encode(&reply).map_err(|_| Refusal::Io)?;
        self.write(&encoded).await?;
        match reply {
            HelloReply::Accepted(_) => Ok(true),
            HelloReply::Refused(refusal) => Err(refusal.into()),
        }
    }

    /// Sends what is given to it, in order, until the peer stops reading.
    async fn send(&self, mut to_send: mpsc::Receiver<Outgoing>) -> Result<(), Refusal> {
        while let Some((message, place)) = to_send.recv().await {
            // The peer may send its next request as soon as it has this answer.
            drop(place);
            self.write(&message).await?;
        }
        std::future::pending().await
    }

    /// Reads messages and starts their requests, until the peer leaves.
    async fn receive(&self, outgoing: mpsc::Sender<Outgoing>) -> Result<(), Refusal> {
        let places = Arc::new(Semaphore::new(self.limits.requests));
        let mut requests = Requests::default();
        while let Some(message) = self.frame().await? {
            // A peer that always has a frame ready leaves the thread to the others between two.
            tokio::task::yield_now().await;
            let message: Message<S::Request, S::Reply> =
                wire::decode_with_max_items(&message, S::KIND.max_items())
                    .map_err(|_| Refusal::InvalidMessage)?;
            let answer = match message {
                Message::Ping => Some(Message::Pong),
                Message::Cancel(id) => {
                    requests.cancel(id);
                    None
                }
                Message::Pong | Message::Response(_) => return Err(Refusal::UnexpectedMessage),
                Message::Request(request) => {
                    // Read whatever becomes of the request: the next frame comes after it.
                    let secret = if request.body.carries_secret() {
                        Some(self.secret().await?)
                    } else {
                        None
                    };
                    let id = request.request_id;
                    if requests.has(id) {
                        return Err(Refusal::RequestIdInUse);
                    }
                    let place = Arc::clone(&places).try_acquire_owned();
                    match place {
                        _ if self.stop.has_begun() => Some(not_served(id, NotServed::Stopping)),
                        Err(_) => Some(not_served(id, NotServed::Busy)),
                        Ok(place) => {
                            requests.start(id, |running| {
                                self.answer(request, secret, running, place, outgoing.clone())
                            });
                            None
                        }
                    }
                }
            };
            if let Some(answer) = answer {
                let answer = encoded::<S>(&answer).map_err(|_| Refusal::Io)?;
                // Waits for room while the peer does not read; `send` ends the connection past its time.
                let _ = outgoing.send((answer, None)).await;
            }
        }
        Ok(())
    }

    /// The task that answers `request`.
    fn answer(
        &self,
        request: Request<S::Request>,
        secret: Option<SecretText>,
        running: Running,
        place: OwnedSemaphorePermit,
        outgoing: mpsc::Sender<Outgoing>,
    ) -> impl Future<Output = ()> + Send + 'static {
        let service = Arc::clone(&self.service);
        let connection = Arc::clone(&self.connection);
        let bound = self.limits.answer;
        async move {
            let request_id = request.request_id;
            let handled = async {
                match secret {
                    None => service.handle(&connection, request).await,
                    Some(secret) => {
                        service
                            .handle_with_secret(&connection, request, secret)
                            .await
                    }
                }
            };
            let result = timeout(bound, handled)
                .await
                .unwrap_or_else(|_| Err(NotServed::NoAnswer.to_client_error()));
            let answer = Message::Response(Response { request_id, result });
            let answer = encoded::<S>(&answer)
                .or_else(|_| encoded::<S>(&not_served(request_id, NotServed::Unsendable)));
            // The id is free again before the peer can have the answer.
            drop(running);
            if let Ok(answer) = answer {
                // The connection may have ended.
                let _ = outgoing.send((answer, Some(place))).await;
            }
        }
    }

    /// Reads the next frame; `None` when the peer left between two. It waits for a first byte as long as
    /// the peer's process lives or, where no process is watched, within a bound, and for the rest
    /// within another.
    async fn frame(&self) -> Result<Option<Vec<u8>>, Refusal> {
        let begins = self.read_some(IncomingFrame::new(S::KIND));
        let begun = match self.idle {
            Some(idle) => timeout(idle, begins).await.map_err(|_| Refusal::Idle)?,
            None => begins.await,
        };
        let Some(mut frame) = begun? else {
            return Ok(None);
        };
        let rest = async {
            while !frame.is_complete() {
                frame = self.read_some(frame).await?.ok_or(Refusal::Io)?;
            }
            Ok(frame.into_message())
        };
        timeout(self.limits.frame, rest)
            .await
            .map_err(|_| Refusal::FrameTimeout)?
            .map(Some)
    }

    /// Reads the frame of a secret, which the client sends right after that of its request. It goes from
    /// the socket into the memory it stays in.
    async fn secret(&self) -> Result<SecretText, Refusal> {
        let secret = async {
            let mut head = IncomingSecretHead::new();
            let len = loop {
                if let Some(len) = head.secret_len() {
                    break usize::from(len);
                }
                let (read, count) = self
                    .read_more(head, IncomingSecretHead::space)
                    .await?
                    .ok_or(Refusal::Io)?;
                head = read;
                head.advance(count).map_err(|_| Refusal::InvalidMessage)?;
            };
            let mut incoming = SecretText::incoming(len).map_err(|error| match error {
                CryptoError::SecretTooLong => Refusal::FrameTooLarge,
                _ => Refusal::Io,
            })?;
            while !incoming.space().is_empty() {
                let (read, count) = self
                    .read_more(incoming, IncomingSecret::space)
                    .await?
                    .ok_or(Refusal::Io)?;
                incoming = read;
                incoming.advance(count);
            }
            incoming.finish().ok_or(Refusal::InvalidMessage)
        };
        timeout(self.limits.frame, secret)
            .await
            .map_err(|_| Refusal::FrameTimeout)?
    }

    /// Reads what is there into `frame`, once something is. `None` at the end of the stream.
    async fn read_some(&self, frame: IncomingFrame) -> Result<Option<IncomingFrame>, Refusal> {
        let Some((mut frame, count)) = self.read_more(frame, IncomingFrame::space).await? else {
            return Ok(None);
        };
        frame.advance(count).map_err(|error| match error {
            FrameError::TooLarge { .. } => Refusal::FrameTooLarge,
            _ => Refusal::Io,
        })?;
        Ok(Some(frame))
    }

    /// Reads what is there into the `space` of `incoming`, once something is, and says how much. `None` at
    /// the end of the stream.
    async fn read_more<I: Send + 'static>(
        &self,
        incoming: I,
        space: fn(&mut I) -> &mut [u8],
    ) -> Result<Option<(I, usize)>, Refusal> {
        match self.stream.read(incoming, space).await {
            Ok((_, 0)) => Ok(None),
            Ok(read) => Ok(Some(read)),
            // A peer that left with something of the Core's unread.
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => Ok(None),
            Err(_) => Err(Refusal::Io),
        }
    }

    /// Writes `message` as a frame, within a bound: the peer must read.
    async fn write(&self, message: &[u8]) -> Result<(), Refusal> {
        let mut framed = Vec::with_capacity(frame::LENGTH_PREFIX_LEN + message.len());
        frame::write_frame(&mut framed, S::KIND, message).map_err(|_| Refusal::Io)?;
        let write = async {
            let mut left = framed.as_slice();
            while !left.is_empty() {
                self.stream.get().writable().await?;
                match self.stream.get().try_write(left) {
                    Ok(count) => left = &left[count..],
                    Err(error) if is_passing(&error) => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(())
        };
        timeout(self.limits.reply, write)
            .await
            .map_err(|_| Refusal::ReplyTimeout)?
            .map_err(|_: io::Error| Refusal::Io)
    }
}

fn not_served<B, R>(request_id: Id, why: NotServed) -> Message<B, R> {
    Message::Response(Response {
        request_id,
        result: Err(why.to_client_error()),
    })
}

/// The bytes of `message`, when they fit a frame of the service's socket.
fn encoded<S: Service>(message: &Message<S::Request, S::Reply>) -> Result<Vec<u8>, NotServed> {
    frame::message_bytes(S::KIND, message).map_err(|_| NotServed::Unsendable)
}

/// A request in progress: its number, no other request of the connection having the same, and the task
/// that answers it, once it is started.
type Started = (u64, Option<AbortHandle>);

type InProgress = Arc<Mutex<HashMap<Id, Started>>>;

fn lock(in_progress: &InProgress) -> std::sync::MutexGuard<'_, HashMap<Id, Started>> {
    in_progress.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The requests of a connection in progress. Dropping it, as the connection ends, stops waiting for
/// them all.
#[derive(Default)]
struct Requests {
    in_progress: InProgress,
    tasks: JoinSet<()>,
    started: u64,
}

/// Holds the id of a request in use for as long as its task runs.
struct Running {
    id: Id,
    number: u64,
    in_progress: InProgress,
}

impl Drop for Running {
    fn drop(&mut self) {
        let mut in_progress = lock(&self.in_progress);
        // A cancelled request gave its id up at once, and another may have it by now.
        if in_progress
            .get(&self.id)
            .is_some_and(|(number, _)| *number == self.number)
        {
            in_progress.remove(&self.id);
        }
    }
}

impl Requests {
    fn has(&self, id: Id) -> bool {
        lock(&self.in_progress).contains_key(&id)
    }

    fn start<F>(&mut self, id: Id, task: impl FnOnce(Running) -> F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        while self.tasks.try_join_next().is_some() {}
        self.started += 1;
        let number = self.started;
        lock(&self.in_progress).insert(id, (number, None));
        let task = task(Running {
            id,
            number,
            in_progress: Arc::clone(&self.in_progress),
        });
        // Not under the lock: a runtime that shuts down drops the task here, which gives the id up.
        let handle = self.tasks.spawn(task);
        if let Some((started, task)) = lock(&self.in_progress).get_mut(&id)
            && *started == number
        {
            *task = Some(handle);
        }
    }

    /// Stops waiting for the request `id`, if it is in progress. An action it began goes on.
    fn cancel(&self, id: Id) {
        let started = lock(&self.in_progress).remove(&id);
        if let Some((_, Some(task))) = started {
            task.abort();
        }
    }
}

#[cfg(test)]
impl NotServed {
    /// Every one of them, for the test that the CLI has words for each.
    pub(super) const ALL: [Self; 5] = [
        Self::Stopping,
        Self::Busy,
        Self::NoAnswer,
        Self::Unsendable,
        Self::Unsupported,
    ];
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use vilicus_proto::gateway::GatewayRequest;
    use vilicus_proto::message::{FIRST_VERSION, PEER_PROTOCOL};
    use vilicus_types::UtcMillis;

    use super::*;

    const LONG: Duration = Duration::from_secs(10);

    fn id() -> Id {
        let now = UtcMillis::from_millis(1_700_000_000_000).expect("in range");
        Id::new_v7(now, [7; 10]).expect("after the epoch")
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .expect("runtime")
    }

    /// A service whose replies are lists, which it never gives.
    struct Lists;

    impl Service for Lists {
        type Request = GatewayRequest;
        type Reply = Vec<u16>;
        const PROTOCOL: &'static str = PEER_PROTOCOL;
        const VERSIONS: &'static [ProtocolVersion] = &[FIRST_VERSION];
        const KIND: SocketKind = SocketKind::Control;

        async fn handle(
            &self,
            _: &Arc<Connection>,
            _: Request<GatewayRequest>,
        ) -> Result<Vec<u16>, ClientError> {
            Err(NotServed::Unsupported.to_client_error())
        }
    }

    /// The other side refuses a frame of more data items than its kind takes, and ends the connection of all
    /// its requests: such a reply is not sent, though its bytes would fit (Story 7.2).
    #[test]
    fn a_reply_of_too_many_items_is_not_sent() {
        let reply = |items: usize| {
            encoded::<Lists>(&Message::Response(Response {
                request_id: id(),
                result: Ok(vec![0; items]),
            }))
        };
        assert!(reply(1000).is_ok());
        assert_eq!(reply(Lists::KIND.max_items()), Err(NotServed::Unsendable));
    }

    /// The task of a cancelled request may end after another took its id. Here the test holds what the
    /// first one drops at its end.
    #[test]
    fn the_end_of_a_cancelled_request_leaves_the_next_one_with_its_id_alone() {
        let runtime = runtime();
        let _entered = runtime.enter();
        let mut requests = Requests::default();
        let mut first = None;
        requests.start(id(), |running| {
            first = Some(running);
            std::future::pending()
        });
        requests.cancel(id());
        let (sender, ended) = mpsc::channel::<()>();
        requests.start(id(), |running| async move {
            let _held = (running, sender);
            std::future::pending::<()>().await;
        });
        drop(first);
        assert!(requests.has(id()), "the next one is still in progress");
        requests.cancel(id());
        let disconnected = ended.recv_timeout(LONG).expect_err("nothing is sent");
        assert_eq!(disconnected, mpsc::RecvTimeoutError::Disconnected);
    }

    /// The runtime drops a task given to it once it shuts down, in the call that gives it.
    #[test]
    fn a_request_started_as_the_runtime_ends_holds_nobody() {
        let runtime = runtime();
        let handle = runtime.handle().clone();
        runtime.shutdown_timeout(LONG);
        let (sender, started) = mpsc::channel();
        std::thread::spawn(move || {
            let _entered = handle.enter();
            let mut requests = Requests::default();
            requests.start(id(), |running| async move {
                let _held = running;
                std::future::pending::<()>().await;
            });
            sender.send(requests.has(id())).expect("the test waits");
        });
        assert!(!started.recv_timeout(LONG).expect("it returned"));
    }
}
