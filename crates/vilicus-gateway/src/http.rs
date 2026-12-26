//! HTTP/1.1 of the Gateway, by hyper, over a stream that is TLS or, behind a reverse proxy, is not.
//!
//! hyper has no adapter for tokio's streams without another crate: [`Io`], [`Timers`] and [`Whole`] are
//! those it needs here, without unsafe code.

use std::convert::Infallible;
use std::future::poll_fn;
use std::io;
use std::net::IpAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper::header::{HeaderValue, STRICT_TRANSPORT_SECURITY};
use hyper::rt::{Read, ReadBufCursor, Sleep, Timer, Write};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio::time::timeout;

use vilicus_proto::client::{ApiError, CONTENT_PORT, ClientJson};
use vilicus_proto::gateway::Naming;
use vilicus_types::InstanceName;

use crate::api::{self, Answered};
use crate::changes::Events;
use crate::client::{Core, LargePlace};
use crate::content;
use crate::host::{self, Comes, Entrance};
use crate::listener::Kind;
use crate::pages;
use crate::server::Known;

/// What one connection may take. `[ASSUMPTION]`: no document fixes these values. A change stream (`changes`) ends with
/// its connection like every answer, and its client opens another: a life without end for the connections that have one
/// would be a life without end for whoever asks for one.
#[derive(Clone, Copy, Debug)]
pub(crate) struct HttpLimits {
    /// Bytes of the line and the headers of a request, and of what is read ahead.
    pub(crate) head_len: usize,
    /// Headers of a request.
    pub(crate) headers: usize,
    /// Wait for a whole head, from the end of the answer before it: so also how long a connection may idle.
    pub(crate) head: Duration,
    /// Wait for the whole body of a request.
    pub(crate) body: Duration,
    /// How long a connection lasts, whatever it does.
    pub(crate) life: Duration,
    /// How long the answer in progress then has.
    pub(crate) end: Duration,
    /// The time after which a change stream that says nothing gives a sign of life: less than a reverse proxy waits by
    /// default. Each stream has its own time, so nobody learns from it when another has something to say.
    pub(crate) sign_of_life: Duration,
}

impl HttpLimits {
    pub(crate) const GATEWAY: Self = Self {
        head_len: 32 * 1024,
        headers: 64,
        head: Duration::from_secs(15),
        body: Duration::from_secs(10),
        life: Duration::from_secs(10 * 60),
        end: Duration::from_secs(5),
        sign_of_life: Duration::from_secs(20),
    };
}

/// What is known of the instance, and what it is called. The first request waits until the Core was asked once.
async fn known_now(known: &mut watch::Receiver<Known>) -> (Known, Naming) {
    let known = known.wait_for(|known| known.naming.is_some()).await;
    // The sender goes only with the runtime.
    let known = known.map_or_else(|_| Known::default(), |known| known.clone());
    let naming = known.naming.clone().unwrap_or(Naming::Unread);
    (known, naming)
}

/// Serves the client and the API, or external content, over `stream`, which came in at `entrance` from a client at
/// the address `from` ([`Core::ask`]), until the client leaves, a limit ends it, or `closed` comes.
pub(crate) async fn serve(
    entrance: Entrance,
    known: watch::Receiver<Known>,
    stream: impl AsyncRead + AsyncWrite + Unpin,
    from: Option<IpAddr>,
    core: Arc<Core>,
    limits: HttpLimits,
    closed: impl Future<Output = ()>,
) {
    let (close, closing) = watch::channel(false);
    let service = service_fn(move |request: Request<Incoming>| {
        let (core, mut told) = (Arc::clone(&core), known.clone());
        let closing = closing.clone();
        async move {
            let (head, body) = request.into_parts();
            let has_body = !body.is_end_stream();
            let (method, uri, headers) = (&head.method, &head.uri, &head.headers);
            let host = host::one_host(uri, headers);
            let (known, naming) = known_now(&mut told).await;
            let is_named = matches!(naming, Naming::Named(_));
            // It has its name for good with its first administrator: root can take it back before.
            let holds =
                is_named && known.bootstrap_complete && entrance.kind.has_instance_certificate();
            let outgoing = |answer| outgoing(holds, answer);
            // An instance of which nothing is known yet may have its administrator.
            let is_pending = !known.bootstrap_complete && naming != Naming::Unread;
            let comes = (is_pending && entrance.kind.is_of_proxy()).then(|| host::comes(headers));
            let is_outside = comes == Some(Comes::FromOutside);
            let turned_away = is_outside.then_some(ApiError::FromOutside);
            let entrance = Entrance {
                has_setup: entrance.kind == Kind::Setup || (is_named && !known.bootstrap_complete),
                is_proxy_silent: comes == Some(Comes::Unsaid),
                ..entrance
            };
            if entrance.kind.is_of_content() {
                let host = host.as_ref();
                let answer =
                    content::answer(&core, from, &naming, entrance, host, &head, has_body).await;
                return outgoing(answer.map(Answer::External));
            }
            // The port of external content is no way to the client: a proxy that has it so mixes the two origins.
            let host = host.filter(|host| host.port_u16() != Some(CONTENT_PORT));
            let Some(host) = host else {
                return outgoing(api::refusal(ApiError::BadHost).map(Answer::Json));
            };
            let is_chosen = |name: &&InstanceName| host::is_named(name, &host);
            let chosen = known.chosen.as_ref();
            if entrance.kind != Kind::Setup
                && !has_body
                && let Some(name) = chosen.filter(is_chosen)
            {
                let pages = &known.setup_pages;
                let mark = api::mark(&core, from, name, pages, &head, turned_away).await;
                if let Some(mark) = mark {
                    return outgoing(mark.map(Answer::Json));
                }
            }
            let admitted = host::admit(&naming, entrance, &host);
            if admitted == Err(ApiError::OtherHost) {
                return outgoing(api::refusal(ApiError::OtherHost).map(Answer::Json));
            }
            // The client is the same for everybody and says nothing of the instance: it is there to say that the
            // Core is not.
            let page = pages::answer(entrance.kind, &host, method, uri, headers, has_body, chosen);
            if let Some(page) = page {
                return outgoing(page.map(Answer::Client));
            }
            if let Some(error) = pages::refusal(method, uri, has_body) {
                return outgoing(api::refusal_of(error, pages::ALLOWED).map(Answer::Json));
            }
            if let Err(error) = admitted {
                return outgoing(api::refusal(error).map(Answer::Json));
            }
            // The page is there, and says why.
            if let Some(error) = turned_away {
                return outgoing(api::refusal(error).map(Answer::Json));
            }
            let answer = api::answer(&core, from, entrance, &host, &head, body, limits.body).await;
            let answer = answer.map(|body| match body {
                Answered::Json(json) => Answer::Json(json),
                Answered::Events(events) => {
                    Answer::Events(events.until(closing, limits.sign_of_life))
                }
            });
            outgoing(answer)
        }
    });
    let connection = http1::Builder::new()
        .timer(Timers)
        .header_read_timeout(limits.head)
        .max_headers(limits.headers)
        .max_buf_size(limits.head_len)
        .serve_connection(Io(stream), service);
    let mut connection = pin!(connection);
    let mut ends = pin!(timeout(limits.life, closed));
    // What went wrong with a client is nothing the operator can act on.
    let has_ended = poll_fn(|context| {
        if connection.as_mut().poll(context).is_ready() {
            return Poll::Ready(true);
        }
        ends.as_mut().poll(context).map(|_| false)
    })
    .await;
    if !has_ended {
        let _ = close.send(true);
        connection.as_mut().graceful_shutdown();
        let _ = timeout(limits.end, connection).await;
    }
}

/// What the first of `one` and `other` gives, if it is `one`. The other is dropped.
pub(crate) async fn first<T>(
    one: impl Future<Output = T>,
    other: impl Future<Output = ()>,
) -> Option<T> {
    let (mut one, mut other) = (pin!(one), pin!(other));
    poll_fn(|context| {
        if let Poll::Ready(output) = one.as_mut().poll(context) {
            return Poll::Ready(Some(output));
        }
        other.as_mut().poll(context).map(|()| None)
    })
    .await
}

/// A stream of tokio as hyper reads and writes it.
struct Io<S>(S);

/// Bytes read at once, on the stack: hyper hands out memory that is not initialised, which only unsafe code
/// could read into.
const READ_LEN: usize = 8 * 1024;

impl<S: AsyncRead + Unpin> Read for Io<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        mut into: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let mut bytes = [0; READ_LEN];
        let len = into.remaining().min(READ_LEN);
        let mut read = ReadBuf::new(&mut bytes[..len]);
        ready!(Pin::new(&mut self.0).poll_read(context, &mut read))?;
        into.put_slice(read.filled());
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> Write for Io<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(context, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(context)
    }
}

/// The timers of tokio, for the limits hyper keeps.
struct Timers;

struct Slept(Pin<Box<tokio::time::Sleep>>);

impl Future for Slept {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        self.0.as_mut().poll(context)
    }
}

impl Sleep for Slept {}

impl Timer for Timers {
    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Sleep>> {
        Box::pin(Slept(Box::pin(tokio::time::sleep(duration))))
    }

    fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn Sleep>> {
        Box::pin(Slept(Box::pin(tokio::time::sleep_until(deadline.into()))))
    }
}

/// The body of every answer of this crate. Each of these types is made in one place alone, `vilicus-proto`,
/// [`pages`] and [`content`], so nothing else can be one.
enum Answer {
    Json(ClientJson),
    Client(pages::Content),
    External(content::Document),
    Events(Events),
}

impl From<Answer> for Outgoing {
    fn from(answer: Answer) -> Self {
        let rest = match answer {
            Answer::Json(json) => json.into_bytes().into(),
            Answer::Client(content) => content.into_bytes(),
            Answer::External(document) => document.into_bytes(),
            Answer::Events(events) => return Self::Events(events),
        };
        Self::Whole(Whole { rest, place: None })
    }
}

/// A body on its way out.
enum Outgoing {
    Whole(Whole),
    Events(Events),
}

/// A body that is there as a whole, and leaves in pieces: hyper copies what it is given, and asks for more once that
/// is on its way.
struct Whole {
    rest: Bytes,
    /// Given back with the last piece.
    place: Option<LargePlace>,
}

/// The most bytes of a piece.
const PIECE_LEN: usize = 16 * 1024;

/// For a year after its last visit, a browser goes to this name over HTTPS alone, on every port, and lets nobody
/// pass a certificate it refuses (RFC 6797; D180, point 7). `[ASSUMPTION]`: no document fixes the time. Other names
/// below this one are not ours to speak for.
const HTTPS_ALONE: &str = "max-age=31536000";

/// Every answer of this crate, on its way out to a browser that it `holds` to HTTPS under this name.
fn outgoing(holds: bool, answer: Response<Answer>) -> Result<Response<Outgoing>, Infallible> {
    let mut answer = answer.map(Outgoing::from);
    let place = answer.extensions_mut().remove();
    if let Outgoing::Whole(whole) = answer.body_mut() {
        whole.place = place;
    }
    if holds {
        let https_alone = HeaderValue::from_static(HTTPS_ALONE);
        answer
            .headers_mut()
            .insert(STRICT_TRANSPORT_SECURITY, https_alone);
    }
    Ok(answer)
}

impl Body for Outgoing {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match &mut *self {
            Self::Whole(whole) => Pin::new(whole).poll_frame(context),
            Self::Events(events) => Pin::new(events).poll_frame(context),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Whole(whole) => whole.is_end_stream(),
            Self::Events(events) => events.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Whole(whole) => whole.size_hint(),
            Self::Events(events) => events.size_hint(),
        }
    }
}

impl Body for Whole {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if self.rest.is_empty() {
            return Poll::Ready(None);
        }
        let len = self.rest.len().min(PIECE_LEN);
        let piece = self.rest.split_to(len);
        if self.rest.is_empty() {
            self.place = None;
        }
        Poll::Ready(Some(Ok(Frame::data(piece))))
    }

    fn is_end_stream(&self) -> bool {
        self.rest.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(u64::try_from(self.rest.len()).unwrap_or(u64::MAX))
    }
}
