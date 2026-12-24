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

use hyper::Request;
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper::header::{HOST, HeaderMap};
use hyper::http::uri::Authority;
use hyper::rt::{Read, ReadBufCursor, Sleep, Timer, Write};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::timeout;

use vilicus_proto::client::{ApiError, ClientJson};

use crate::api;
use crate::client::Core;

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

/// Serves the API over `stream`, to a client at the address `from` ([`Core::ask`]), until the client leaves, a limit ends it, or `closed` comes.
pub(crate) async fn serve(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    from: Option<IpAddr>,
    core: Arc<Core>,
    limits: HttpLimits,
    closed: impl Future<Output = ()>,
) {
    let service = service_fn(move |request: Request<Incoming>| {
        let core = Arc::clone(&core);
        async move {
            let has_body = !request.body().is_end_stream();
            let (method, uri) = (request.method(), request.uri());
            let response = if has_one_host(request.headers()) {
                api::answer(&core, from, method, uri, has_body).await
            } else {
                api::refusal(ApiError::BadHost)
            };
            Ok::<_, Infallible>(response.map(|body| Whole(Some(body))))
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

/// Whether a request says once, in the form of one, which host it is for (RFC 9112, 3.2). Which hosts are this
/// one's is not looked at (Story 7.6, AC10).
fn has_one_host(headers: &HeaderMap) -> bool {
    let mut hosts = headers.get_all(HOST).iter();
    let (Some(host), None) = (hosts.next(), hosts.next()) else {
        return false;
    };
    let host = host.to_str().ok().and_then(|host| host.parse().ok());
    host.is_some_and(|host| is_host(&host))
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

/// The body of every answer of this crate, there as a whole. It is a [`ClientJson`] until hyper takes it, so
/// nothing else can be one.
struct Whole(Option<ClientJson>);

impl Body for Whole {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(
            self.0
                .take()
                .map(|body| Ok(Frame::data(body.into_bytes().into()))),
        )
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        let len = self.0.as_ref().map_or(0, |body| body.as_str().len());
        SizeHint::with_exact(u64::try_from(len).unwrap_or(u64::MAX))
    }
}
