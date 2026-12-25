//! How a push is written to a server of the ntfy type: one POST of the text to the topic, over a stream that is
//! already private to the two ends, and what its answer means.
//!
//! The request has no header that the server would store or show beside the text: no title, tags, priority, link, icon,
//! action or attachment (D135). Nothing of the answer is kept but its status, and it is read up to a bound: the server
//! may be anybody's.

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::ready;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use vilicus_storage::PushDestinationRow;

use super::Sent;

/// The longest status line read, and the longest answer of the proxy.
const ANSWER_MAX: usize = 1024;

/// Asks the egress proxy, at the other end of `stream`, for a tunnel to `host`. Nothing was sent to the host when it
/// fails.
pub async fn open_tunnel<S>(stream: &mut S, host: &str, port: u16) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
    write(stream, request.as_bytes()).await?;
    let head = read_until(stream, b"\r\n\r\n").await?;
    match head.as_deref().and_then(status) {
        Some(200..=299) => Ok(()),
        Some(status) => Err(io::Error::other(format!("the proxy answered {status}"))),
        None => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// Publishes `body` to `destination`, whose server is at the other end of `stream`. Whoever calls bounds the time, and
/// takes a time that ran out for [`Sent::Unknown`].
pub async fn publish<S>(stream: &mut S, destination: &PushDestinationRow, body: &str) -> Sent
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = request(destination, body);
    let answered = async {
        write(stream, request.as_bytes()).await?;
        read_until(stream, b"\r\n").await
    };
    let line = answered.await.ok().flatten();
    match line.as_deref().and_then(status) {
        Some(200..=299) => Sent::Taken,
        Some(300..=499) => Sent::Refused,
        // What is before the server may have lost its answer alone.
        _ => Sent::Unknown,
    }
}

/// Each part of `destination` was checked before it was stored ([`super::check`]): none ends a line.
fn request(destination: &PushDestinationRow, body: &str) -> String {
    let PushDestinationRow {
        host, port, topic, ..
    } = destination;
    let authorization = match &destination.token {
        Some(token) => format!("Authorization: Bearer {token}\r\n"),
        None => String::new(),
    };
    let length = body.len();
    format!(
        "POST /{topic} HTTP/1.1\r\nHost: {host}:{port}\r\n{authorization}Content-Type: text/plain; \
         charset=utf-8\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}"
    )
}

/// Writes all of `bytes`, and has them leave. The extension traits of tokio that do it are a feature this crate does
/// not take.
async fn write<S: AsyncWrite + Unpin>(stream: &mut S, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        let written = poll_fn(|context| Pin::new(&mut *stream).poll_write(context, bytes)).await?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[written..];
    }
    poll_fn(|context| Pin::new(&mut *stream).poll_flush(context)).await
}

/// The next byte; `None` at the end.
async fn next<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Option<u8>> {
    poll_fn(|context| {
        let mut byte = [0];
        let mut read = ReadBuf::new(&mut byte);
        ready!(Pin::new(&mut *stream).poll_read(context, &mut read))?;
        Ok(read.filled().first().copied()).into()
    })
    .await
}

/// What comes up to `end` and with it; `None` when it does not come within [`ANSWER_MAX`] bytes. Nothing after it is
/// read: it belongs to whoever reads next.
async fn read_until<S>(stream: &mut S, end: &[u8]) -> io::Result<Option<Vec<u8>>>
where
    S: AsyncRead + Unpin,
{
    let mut read = Vec::new();
    while read.len() < ANSWER_MAX {
        let Some(byte) = next(stream).await? else {
            return Ok(None);
        };
        read.push(byte);
        if read.ends_with(end) {
            return Ok(Some(read));
        }
    }
    Ok(None)
}

/// The status in the first line of an answer of HTTP/1.
fn status(head: &[u8]) -> Option<u16> {
    let line = head.split(|byte| *byte == b'\r').next()?;
    let rest = std::str::from_utf8(line).ok()?.strip_prefix("HTTP/1.")?;
    let mut parts = rest.split(' ').skip(1);
    let status = parts.next()?;
    let is_status = status.len() == 3 && status.bytes().all(|byte| byte.is_ascii_digit());
    is_status.then(|| status.parse().ok())?
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream as Blocking;

    use tokio::net::UnixStream;
    use vilicus_storage::AlertRecipient;
    use vilicus_types::{Language, UtcMillis};

    use super::*;
    use crate::sockets::tests::runtime;

    fn destination(token: Option<&str>) -> PushDestinationRow {
        PushDestinationRow {
            recipient: AlertRecipient::InstanceAdmin,
            is_second: false,
            host: "push.example.org".to_owned(),
            port: 8443,
            private_range: None,
            topic: "a-topic".to_owned(),
            token: token.map(str::to_owned),
            language: Language::French,
            confirmed_at: UtcMillis::from_millis(0).expect("a time"),
            failing_since: None,
        }
    }

    /// A stream to an end that already gave `answer`, and gives nothing more.
    fn answered(answer: &[u8]) -> (UnixStream, Blocking) {
        let (ours, mut theirs) = Blocking::pair().expect("a pair");
        theirs.write_all(answer).expect("written");
        theirs.shutdown(Shutdown::Write).expect("ended");
        ours.set_nonblocking(true).expect("set");
        (UnixStream::from_std(ours).expect("registered"), theirs)
    }

    fn all(mut stream: impl Read) -> String {
        let mut got = String::new();
        stream.read_to_string(&mut got).expect("text");
        got
    }

    /// What the other end got, and what came of its `answer`, after which it ends.
    fn exchange(answer: &[u8], destination: &PushDestinationRow) -> (String, Sent) {
        runtime().block_on(async {
            let (mut ours, theirs) = answered(answer);
            let sent = publish(&mut ours, destination, "é (23Z2ZABC)").await;
            // Closed with an answer that was not read, it would reset the other end.
            let ours = ours.into_std().expect("ours");
            ours.shutdown(Shutdown::Write).expect("ended");
            (all(theirs), sent)
        })
    }

    /// AC9: the request is these bytes and no other: nothing that a server would store beside the text.
    #[test]
    fn a_push_sets_nothing_beside_its_text() {
        let (got, sent) = exchange(b"HTTP/1.1 200 OK\r\n", &destination(Some("tk_1")));
        assert_eq!(sent, Sent::Taken);
        let expected = "POST /a-topic HTTP/1.1\r\nHost: push.example.org:8443\r\nAuthorization: Bearer tk_1\r\n\
                        Content-Type: text/plain; charset=utf-8\r\nContent-Length: 13\r\nConnection: close\r\n\r\n\
                        é (23Z2ZABC)";
        assert_eq!(got, expected);
        let (got, _) = exchange(b"HTTP/1.1 200 OK\r\n", &destination(None));
        assert!(!got.contains("Authorization"));
    }

    #[test]
    fn an_answer_is_read_by_its_status_alone() {
        let long = [b"HTTP/1.1 200 ".as_slice(), &[b'a'; ANSWER_MAX]].concat();
        for (answer, expected) in [
            (b"HTTP/1.0 201 Created\r\n".as_slice(), Sent::Taken),
            (b"HTTP/1.1 200\r\n", Sent::Taken),
            (b"HTTP/1.1 301 Moved\r\n", Sent::Refused),
            (b"HTTP/1.1 403 Forbidden\r\n", Sent::Refused),
            (b"HTTP/1.1 502 Bad Gateway\r\n", Sent::Unknown),
            (b"HTTP/1.1 +20 OK\r\n", Sent::Unknown),
            (b"HTTP/1.1 200 OK", Sent::Unknown),
            (b"", Sent::Unknown),
            (b"SSH-2.0 200 x\r\n", Sent::Unknown),
            (&long, Sent::Unknown),
        ] {
            let (_, sent) = exchange(answer, &destination(None));
            assert_eq!(sent, expected, "{}", String::from_utf8_lossy(answer));
        }
    }

    #[test]
    fn a_tunnel_is_open_once_the_proxy_says_so() {
        let ask = |answer: &'static [u8]| {
            runtime().block_on(async {
                let (mut ours, theirs) = answered(answer);
                let opened = open_tunnel(&mut ours, "push.example.org", 443).await;
                let ours = ours.into_std().expect("ours");
                let after = all(&ours);
                drop(ours);
                (all(theirs), opened.is_ok(), after)
            })
        };
        let (got, is_open, after) = ask(b"HTTP/1.1 200 Connection established\r\n\r\nfirst");
        let expected =
            "CONNECT push.example.org:443 HTTP/1.1\r\nHost: push.example.org:443\r\n\r\n";
        assert_eq!((got.as_str(), is_open), (expected, true));
        assert_eq!(after, "first", "it is for whoever reads next");
        for refused in [
            b"HTTP/1.1 403 Forbidden\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\n",
            b"nothing\r\n\r\n",
        ] {
            assert!(!ask(refused).1);
        }
    }
}
