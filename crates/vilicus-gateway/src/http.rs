//! HTTP/1.1 of the Gateway, by hyper, over a stream that is TLS or, behind a reverse proxy, is not.
//!
//! hyper has no adapter for tokio's streams without another crate: [`Io`], [`Timers`] and [`Whole`] are
//! those it needs here, without unsafe code.

use std::convert::Infallible;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper::header::{HOST, HeaderMap, HeaderValue, STRICT_TRANSPORT_SECURITY};
use hyper::http::uri::Authority;
use hyper::rt::{Read, ReadBufCursor, Sleep, Timer, Write};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::timeout;

use vilicus_proto::client::{ApiError, CONTENT_PORT, ClientJson};

use crate::api;
use crate::client::{Core, LargePlace};
use crate::content;
use crate::listener::Kind;
use crate::pages;

/// What one connection may take. `[ASSUMPTION]`: no document fixes these values, and Story 7.8, whose streams
/// last, revises them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct HttpLimits {
    /// Bytes of the line and the headers of a request, and of what is read ahead.
    pub(crate) head_len: usize,
    /// Headers of a request.
    pub(crate) headers: usize,
    /// Wait for a whole head, from the end of the answer before it: so also how long a connection may idle.
    pub(crate) head: Duration,
    /// How long a connection lasts, whatever it does.
    pub(crate) life: Duration,
    /// How long the answer in progress then has.
    pub(crate) end: Duration,
}

impl HttpLimits {
    pub(crate) const GATEWAY: Self = Self {
        head_len: 32 * 1024,
        headers: 64,
        head: Duration::from_secs(15),
        life: Duration::from_secs(10 * 60),
        end: Duration::from_secs(5),
    };
}

/// Serves the client and the API, or external content, over `stream`, taken by a listener of `kind` from a client at
/// the address `from` ([`Core::ask`]), until the client leaves, a limit ends it, or `closed` comes. The client is told
/// whether it `has_frame`: whether external content is served to who comes this way.
pub(crate) async fn serve(
    kind: Kind,
    stream: impl AsyncRead + AsyncWrite + Unpin,
    from: Option<IpAddr>,
    core: Arc<Core>,
    has_frame: bool,
    limits: HttpLimits,
    closed: impl Future<Output = ()>,
) {
    let service = service_fn(move |request: Request<Incoming>| {
        let core = Arc::clone(&core);
        async move {
            let has_body = !request.body().is_end_stream();
            let (method, uri) = (request.method(), request.uri());
            let headers = request.headers();
            if kind.is_of_content() {
                let host = one_host(headers);
                let answer =
                    content::answer(&core, from, host.as_ref(), method, uri, headers, has_body);
                return whole(kind, answer.await.map(Answer::External));
            }
            // The port of external content is no way to the client: a proxy that has it so mixes the two origins.
            let host = one_host(headers).filter(|host| host.port_u16() != Some(CONTENT_PORT));
            let Some(host) = host else {
                return whole(kind, api::refusal(ApiError::BadHost).map(Answer::Json));
            };
            if let Some(page) = pages::answer(kind, &host, method, uri, headers, has_body) {
                return whole(kind, page.map(Answer::Client));
            }
            if let Some(error) = pages::refusal(method, uri, has_body) {
                return whole(
                    kind,
                    api::refusal_of(error, pages::ALLOWED).map(Answer::Json),
                );
            }
            let answer = api::answer(&core, from, method, uri, headers, has_body, has_frame).await;
            whole(kind, answer.map(Answer::Json))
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
        connection.as_mut().graceful_shutdown();
        let _ = timeout(limits.end, connection).await;
    }
}

/// The host a request is for, if it says so once and in the form of one (RFC 9112, 3.2). Which hosts are this
/// one's is not looked at (Story 7.6, AC10).
fn one_host(headers: &HeaderMap) -> Option<Authority> {
    let mut hosts = headers.get_all(HOST).iter();
    let (Some(host), None) = (hosts.next(), hosts.next()) else {
        return None;
    };
    host.to_str().ok()?.parse().ok().filter(is_host)
}

/// A name or an address, alone or with a port: a browser sends nothing else, and the grammar of an authority has
/// room for more.
fn is_host(authority: &Authority) -> bool {
    let host = authority.host();
    let in_brackets = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'));
    let is_known = match in_brackets {
        Some(address) => address.parse::<Ipv6Addr>().is_ok(),
        None => {
            let is_of_name = |byte: u8| byte.is_ascii_alphanumeric() || b"-._".contains(&byte);
            !host.is_empty() && host.bytes().all(is_of_name)
        }
    };
    // What follows the host, or, with a user in front of it, something else.
    let port = &authority.as_str()[host.len()..];
    let is_port =
        |port: &str| port.bytes().all(|byte| byte.is_ascii_digit()) && port.parse::<u16>().is_ok();
    is_known && (port.is_empty() || port.strip_prefix(':').is_some_and(is_port))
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
}

impl Answer {
    fn into_bytes(self) -> Bytes {
        match self {
            Self::Json(json) => json.into_bytes().into(),
            Self::Client(content) => content.into_bytes(),
            Self::External(document) => document.into_bytes(),
        }
    }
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

/// Every answer of this crate, on its way out through a listener of `kind`.
fn whole(kind: Kind, answer: Response<Answer>) -> Result<Response<Whole>, Infallible> {
    let mut answer = answer.map(|body| Whole {
        rest: body.into_bytes(),
        place: None,
    });
    answer.body_mut().place = answer.extensions_mut().remove();
    if kind.has_instance_certificate() {
        let https_alone = HeaderValue::from_static(HTTPS_ALONE);
        answer
            .headers_mut()
            .insert(STRICT_TRANSPORT_SECURITY, https_alone);
    }
    Ok(answer)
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
