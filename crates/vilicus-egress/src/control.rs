//! The control socket: the Core gives the rules there, and asks for the proxy's health
//! (`vilicus_proto::egress`).
//!
//! The client is verified to be a process of the Core's unit before a byte of it is read. The rules last
//! as long as its connection: a Core that ended, or was started again, has nobody go out under rules it
//! no longer stands for.

use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::UnixListener;
use tokio::sync::{Mutex, Semaphore};
use tokio::time::{sleep, timeout};
use vilicus_peer::thread::{ClientStream, ClosedThere, SocketThread};
use vilicus_peer::{Evidence, ExpectedUnit, PeerUnit, Waits};
use vilicus_proto::egress::{EGRESS_PROTOCOL, EgressMessage, EgressReply, EgressRequest};
use vilicus_proto::frame::{self, IncomingFrame};
use vilicus_proto::message::{
    FIRST_VERSION, HelloReply, Message, Response, first_frame, negotiate,
};
use vilicus_proto::{SocketKind, Wire, wire};
use vilicus_types::{ClientError, ClientFacingError, ErrorCode, MessageKey, RetryClass};

use crate::callers::Callers;
use crate::log::{self, SocketLog};
use crate::race::{First, first};
use crate::rules::{CORE_UNIT, Rules};
use crate::stream::write_all;

const KIND: SocketKind = SocketKind::Control;

/// Clients at once: the Core's one connection, the next while the last ends, and whoever is refused.
const CONNECTIONS: usize = 4;

/// Wait for the `Hello` of a verified client, for the rest of a frame, and for an answer to be taken.
/// `[ASSUMPTION]`.
const PATIENCE: Duration = Duration::from_secs(5);

/// Pause after the kernel refused to accept.
const ACCEPT_AGAIN: Duration = Duration::from_millis(200);

/// Why the Core gets another answer than it asked for. The log has the rest.
enum Refused {
    /// The rules were not put in force.
    Rules,
    /// Nobody is served on the socket of a caller.
    Stuck,
}

impl ClientFacingError for Refused {
    fn code(&self) -> ErrorCode {
        ErrorCode::from_static(match self {
            Self::Rules => "egress.rules_refused",
            Self::Stuck => "egress.caller_stuck",
        })
    }

    fn message_key(&self) -> MessageKey {
        MessageKey::from_static(match self {
            Self::Rules => "error.egress.rules_refused",
            Self::Stuck => "error.egress.caller_stuck",
        })
    }

    fn retry_class(&self) -> RetryClass {
        match self {
            Self::Rules => RetryClass::NotRetryable,
            Self::Stuck => RetryClass::Retryable,
        }
    }
}

/// The control socket and what it governs.
pub(crate) struct Control {
    core: ExpectedUnit,
    waits: Waits,
    log: SocketLog,
    /// Held by the one connection that gives the rules.
    callers: Mutex<Callers>,
}

impl Control {
    /// One for the Core, whose cgroup `helper` tells.
    pub(crate) fn new(
        callers: Callers,
        helper: Arc<dyn vilicus_peer::UnitCgroups>,
        cgroup_root: PathBuf,
        waits: Waits,
    ) -> Option<Self> {
        let core = PeerUnit::parse(CORE_UNIT)?;
        Some(Self {
            core: ExpectedUnit::new(core, helper, cgroup_root),
            waits,
            log: SocketLog::new("control"),
            callers: Mutex::new(callers),
        })
    }

    /// Serves `listener`, for as long as it is awaited.
    pub(crate) async fn serve(self: Arc<Self>, listener: UnixListener, thread: Arc<SocketThread>) {
        first(self.accept(listener, thread), self.log.keep_telling()).await;
    }

    async fn accept(self: &Arc<Self>, listener: UnixListener, thread: Arc<SocketThread>) {
        let listener = ClosedThere::new(listener, Arc::clone(&thread));
        let places = Arc::new(Semaphore::new(CONNECTIONS));
        while let Ok(place) = Arc::clone(&places).acquire_owned().await {
            match listener.get().accept().await {
                Ok((stream, _)) => {
                    let client = ClientStream::new(stream, place, Arc::clone(&thread));
                    let control = Arc::clone(self);
                    tokio::spawn(async move { control.client(client).await });
                }
                Err(error) => {
                    self.log
                        .capped(format_args!("event=accept-error error={error:?}"));
                    sleep(ACCEPT_AGAIN).await;
                }
            }
        }
    }

    async fn client(&self, client: ClientStream) {
        let evidence = Evidence::of(client.get());
        let who = vilicus_peer::identity::client(client.get()).ok();
        let verified = async {
            let evidence = evidence?;
            self.core.verify(&evidence, &self.waits).await?;
            Ok::<_, vilicus_peer::Unverified>(evidence)
        };
        let evidence = match verified.await {
            Ok(evidence) => evidence,
            Err(unverified) => {
                self.log.capped(format_args!(
                    "refused, not the Core: {who:?} {unverified:?}"
                ));
                return;
            }
        };
        let conversation = Conversation { client };
        let ended = first(evidence.end.come(), self.converse(&conversation)).await;
        let why = match ended {
            First::A(()) => "its process ended".to_owned(),
            First::B(Ok(())) => "it left".to_owned(),
            First::B(Err(error)) => error.to_string(),
        };
        self.log
            .line(format_args!("the Core's connection ended: {why}"));
    }

    async fn converse(&self, conversation: &Conversation) -> io::Result<()> {
        let hello = timeout(PATIENCE, conversation.frame()).await??;
        let Some(hello) = hello else {
            return Ok(());
        };
        let reply = match first_frame(&hello, KIND) {
            Ok(hello) if hello.unit != CORE_UNIT => {
                return Err(io::Error::other("it calls itself another unit"));
            }
            Ok(hello) => negotiate(&hello, EGRESS_PROTOCOL, &[FIRST_VERSION]),
            Err(refusal) => HelloReply::Refused(refusal),
        };
        // The last Core's connection may be about to end.
        let mut callers = timeout(PATIENCE, self.callers.lock()).await?;
        conversation.write(&reply).await?;
        if let HelloReply::Refused(refusal) = reply {
            return Err(io::Error::other(refusal.as_str()));
        }
        let mut callers = Governed(&mut callers);
        while let Some(message) = conversation.frame().await? {
            let message: EgressMessage = wire::decode_with_max_items(&message, KIND.max_items())
                .map_err(io::Error::other)?;
            let answer = match message {
                Message::Ping => Message::Pong,
                // Each request is answered before the next is read: nothing is left to give up.
                Message::Cancel(_) => continue,
                Message::Pong | Message::Response(_) | Message::Token(_) => {
                    return Err(io::Error::other("a message only the proxy sends"));
                }
                Message::Request(request) => EgressMessage::Response(Response {
                    request_id: request.request_id,
                    result: callers.answer(request.body)?,
                }),
            };
            conversation.write(&answer).await?;
        }
        Ok(())
    }
}

/// The callers, under the rules of one connection, and without any once it ended.
struct Governed<'a>(&'a mut Callers);

impl Governed<'_> {
    /// `Err` when the proxy does not work: the Core hears nothing, and tries again.
    fn answer(&mut self, request: EgressRequest) -> io::Result<Result<EgressReply, ClientError>> {
        match request {
            EgressRequest::Configure(rules) => {
                let rules = match Rules::check(&rules) {
                    Ok(rules) => rules,
                    Err(why) => {
                        log::line(format_args!("control: rules refused: {why}"));
                        return Ok(Err(Refused::Rules.to_client_error()));
                    }
                };
                let count = rules.callers.len();
                self.0.set(rules)?;
                log::line(format_args!("control: rules in force, callers={count}"));
                Ok(Ok(EgressReply::Configured))
            }
            EgressRequest::Health if !self.0.are_served() => {
                Err(io::Error::other("the socket of a caller is not served"))
            }
            EgressRequest::Health => {
                let mut answer = Ok(EgressReply::Healthy);
                // The rules stay, and with them the other callers: one client must not cut off everybody.
                for unit in self.0.stuck(Instant::now()) {
                    log::line(format_args!(
                        "{unit}: nobody is served: a client keeps its socket waiting. Stop the process \
                         that connected; if that does not help, restart this proxy"
                    ));
                    answer = Err(Refused::Stuck.to_client_error());
                }
                Ok(answer)
            }
            EgressRequest::Refusals => Ok(Ok(EgressReply::Refused(self.0.take_refusals()))),
        }
    }
}

impl Drop for Governed<'_> {
    fn drop(&mut self) {
        // Rules of nobody make no socket, so nothing fails.
        let _ = self.0.set(Rules::default());
    }
}

struct Conversation {
    client: ClientStream,
}

impl Conversation {
    /// The next frame, whose beginning is waited for without end; `None` when the client left.
    async fn frame(&self) -> io::Result<Option<Vec<u8>>> {
        let Some(mut frame) = self.read(IncomingFrame::new(KIND)).await? else {
            return Ok(None);
        };
        let rest = async {
            while !frame.is_complete() {
                let read = self.read(frame).await?;
                frame = read.ok_or(io::ErrorKind::UnexpectedEof)?;
            }
            Ok(Some(frame.into_message()))
        };
        timeout(PATIENCE, rest).await?
    }

    async fn read(&self, frame: IncomingFrame) -> io::Result<Option<IncomingFrame>> {
        let (mut frame, count) = self.client.read(frame, IncomingFrame::space).await?;
        if count == 0 {
            return Ok(None);
        }
        frame.advance(count).map_err(io::Error::other)?;
        Ok(Some(frame))
    }

    async fn write(&self, message: &impl Wire) -> io::Result<()> {
        let mut framed = Vec::new();
        frame::write_message(&mut framed, KIND, message).map_err(io::Error::other)?;
        timeout(PATIENCE, write_all(self.client.get(), &framed)).await?
    }
}
