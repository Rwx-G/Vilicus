//! The change streams, as the Gateway serves them (spine AD-56; D187; Story 7.8): server-sent events, over the one
//! answer that has no end of its own.
//!
//! The Core says what a stream says and when it is over. One question is open for all the streams at once ([`relay`]);
//! while the Core does not answer it, nobody would hear of an end either, so all the streams end then, and each client
//! reads everything again as it opens another.
//!
//! A stream holds a place of its own from the request to its end, and none of an ordinary request. A client that does
//! not take what it is sent loses its stream.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use hyper::HeaderMap;
use hyper::body::{Body, Bytes, Frame};
use hyper::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::time::{Sleep, sleep};
use vilicus_proto::changes::{HeldStream, MAX_STREAMS, StreamId, StreamNews};
use vilicus_proto::client::{Ask, ClientJson, to_json};
use vilicus_proto::gateway::{GatewayReply, GatewayRequest};

use crate::client::{Core, Shares};
use crate::http::first;

/// The most streams of clients of one address. `[ASSUMPTION]`: more than the browsers that somebody looks at behind
/// one address, and few enough that their connections leave some to its other requests.
pub(crate) const STREAMS_OF_ONE_PEER: usize = 8;

/// The events that wait for a client which does not take them. `[ASSUMPTION]`.
const EVENTS_WAITING: usize = 8;

/// An event of no name and no data, which a client reads over.
const NOTHING: &[u8] = b":\n\n";

/// The place of a stream, given back at its end.
pub(crate) struct Place {
    _of_peer: Option<OwnedSemaphorePermit>,
    _of_all: OwnedSemaphorePermit,
}

struct Open {
    /// The number of the last news that was sent.
    told: u64,
    events: mpsc::Sender<Bytes>,
}

/// The streams that clients read.
pub(crate) struct Streams {
    open: Mutex<HashMap<StreamId, Open>>,
    /// Another was opened.
    opened: Notify,
    places: Arc<Semaphore>,
    of_peers: Shares<IpAddr>,
}

impl Streams {
    pub(crate) fn new() -> Self {
        Self {
            open: Mutex::default(),
            opened: Notify::new(),
            places: Arc::new(Semaphore::new(MAX_STREAMS)),
            of_peers: Shares::new(STREAMS_OF_ONE_PEER),
        }
    }

    fn open(&self) -> MutexGuard<'_, HashMap<StreamId, Open>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place for a stream of a client at the address `from`, or of a reverse proxy, which has none. `None` when there
    /// is none now: nobody waits for one, since the client reads by itself as long.
    pub(crate) fn place(&self, from: Option<IpAddr>) -> Option<Place> {
        let of_peer = from.map(|peer| self.of_peers.of(peer).try_acquire_owned());
        Some(Place {
            _of_peer: of_peer.transpose().ok()?,
            _of_all: Arc::clone(&self.places).try_acquire_owned().ok()?,
        })
    }

    /// The events of the stream `id`, which the Core just opened, from `first` on.
    pub(crate) fn begin(&self, id: StreamId, first: ClientJson, place: Place) -> Begun {
        let (events, received) = mpsc::channel(EVENTS_WAITING);
        // There is room for the first one.
        let _ = events.try_send(event(first));
        self.open().insert(id, Open { told: 0, events });
        self.opened.notify_one();
        Begun { received, place }
    }

    /// Those that are still read.
    fn held(&self) -> Vec<HeldStream> {
        let mut open = self.open();
        open.retain(|_, one| !one.events.is_closed());
        let held = open.iter().map(|(stream, one)| HeldStream {
            stream: *stream,
            told: one.told,
        });
        held.take(MAX_STREAMS).collect()
    }

    /// Sends each stream its news. One that is over ends once its client has what was sent before.
    fn tell(&self, news: Vec<StreamNews>) {
        let mut open = self.open();
        for StreamNews {
            stream,
            number,
            changed,
        } in news
        {
            let is_told = match (&changed, open.get_mut(&stream)) {
                (Some(changed), Some(one)) => {
                    one.told = number;
                    one.events.try_send(event(to_json(changed))).is_ok()
                }
                _ => false,
            };
            if !is_told {
                open.remove(&stream);
            }
        }
    }

    fn end_all(&self) {
        self.open().clear();
    }
}

fn event(json: ClientJson) -> Bytes {
    // JSON as it is written here has no line break.
    [b"data: ", &*json.into_bytes(), b"\n\n"].concat().into()
}

/// Keeps the question of what there is to say open for as long as a client reads a stream.
pub(crate) async fn relay(core: Arc<Core>) {
    let streams = &core.streams;
    loop {
        let open = streams.held();
        if open.is_empty() {
            streams.opened.notified().await;
            continue;
        }
        let answer = core.ask(None, Ask::read(GatewayRequest::Changes { open }));
        // The next question has the new stream too, and the Core ends this one as it gets that. What this one is
        // answered meanwhile comes again.
        match first(answer, streams.opened.notified()).await {
            Some(Ok(GatewayReply::Changes(news))) => streams.tell(news),
            Some(_) => streams.end_all(),
            None => {}
        }
    }
}

/// A stream that no connection serves yet.
pub(crate) struct Begun {
    received: mpsc::Receiver<Bytes>,
    place: Place,
}

/// The body of a stream: its events as they come, and signs of life between them.
pub(crate) struct Events {
    received: mpsc::Receiver<Bytes>,
    /// Comes when the connection is about to end.
    ends: Pin<Box<dyn Future<Output = ()> + Send>>,
    sign_of_life: Duration,
    silence: Pin<Box<Sleep>>,
    _place: Place,
}

impl Begun {
    /// Its body, which ends once `closing` says so, and gives a sign of life each `sign_of_life` that it says nothing.
    pub(crate) fn until(
        self,
        mut closing: watch::Receiver<bool>,
        sign_of_life: Duration,
    ) -> Events {
        Events {
            received: self.received,
            ends: Box::pin(async move {
                // The sender goes with the connection.
                let _ = closing.wait_for(|is_closing| *is_closing).await;
            }),
            sign_of_life,
            silence: Box::pin(sleep(sign_of_life)),
            _place: self.place,
        }
    }

    /// Has the `headers` of an answer of the client API say that it is a stream.
    pub(crate) fn describe(headers: &mut HeaderMap) {
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
        // nginx would keep the events until it has enough of them.
        headers.insert(
            HeaderName::from_static("x-accel-buffering"),
            HeaderValue::from_static("no"),
        );
    }
}

impl Body for Events {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if self.ends.as_mut().poll(context).is_ready() {
            return Poll::Ready(None);
        }
        let event = match self.received.poll_recv(context) {
            Poll::Ready(Some(event)) => event,
            Poll::Ready(None) => return Poll::Ready(None),
            Poll::Pending => {
                ready!(self.silence.as_mut().poll(context));
                Bytes::from_static(NOTHING)
            }
        };
        self.silence = Box::pin(sleep(self.sign_of_life));
        Poll::Ready(Some(Ok(Frame::data(event))))
    }
}

#[cfg(test)]
mod tests;
