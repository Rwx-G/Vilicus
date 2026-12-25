//! What is written to a server of the ntfy type to push something, and what its answer means: one POST of the text to
//! the topic.
//!
//! The request has no header that the server would store or show beside the text: no title, tags, priority, link, icon,
//! action or attachment (D135). Spaces before the value of a header, which are none of it (RFC 9110, section 5.5), give
//! the requests to one destination one length: who sees the encrypted connection learns nothing of the severity.
//! Nothing of an answer is looked at but its status: the server may be anybody's.

use vilicus_storage::{PushDestinationRow, WipedText};

use super::{Sent, text};

/// The most read of an answer of the proxy or of a server.
pub(super) const ANSWER_MAX: usize = 1024;

/// What asks the egress proxy for a tunnel to the server of `destination`.
pub(super) fn tunnel_request(destination: &PushDestinationRow) -> String {
    let PushDestinationRow { host, port, .. } = destination;
    format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n")
}

/// What publishes `body` to `destination`. Each part of it was checked ([`super::check`]): none ends a line.
pub(super) fn publish_request(destination: &PushDestinationRow, body: &str) -> WipedText {
    let PushDestinationRow {
        host, port, topic, ..
    } = destination;
    let length = body.len();
    let padding = " ".repeat(text::BODY_MAX.saturating_sub(length));
    let first = format!("POST /{topic} HTTP/1.1\r\nHost: {host}:{port}\r\n");
    let authorization = match destination.token.as_deref() {
        Some(token) => ["Authorization: Bearer ", token, "\r\n"],
        None => [""; 3],
    };
    let rest = format!(
        "Content-Type: text/plain; charset=utf-8\r\nContent-Length: {length}\r\nConnection: {padding}close\r\n\r\n\
         {body}"
    );
    let [name, token, end] = authorization;
    // In one piece at once: a text that grows leaves its token where it was.
    WipedText::new([&first, name, token, end, &rest].concat())
}

/// What an answer to [`publish_request`] says, once its first line is there.
pub(super) fn sent(answer: &[u8]) -> Option<Sent> {
    let end = answer.windows(2).position(|two| two == b"\r\n")?;
    Some(match status(&answer[..end]) {
        Some(200..=299) => Sent::Taken,
        Some(300..=499) => Sent::Refused,
        // What is before the server may have lost its answer alone.
        _ => Sent::Unknown,
    })
}

/// Whether the proxy opened the tunnel, once its whole answer is there, and how long that answer is.
pub(super) fn tunnel(answer: &[u8]) -> Option<(bool, usize)> {
    const END: &[u8] = b"\r\n\r\n";
    let end = answer.windows(END.len()).position(|four| four == END)?;
    let line = answer.split(|byte| *byte == b'\r').next();
    let is_open = matches!(line.and_then(status), Some(200..=299));
    Some((is_open, end + END.len()))
}

/// The status in the first line of an answer of HTTP/1.
fn status(line: &[u8]) -> Option<u16> {
    let rest = std::str::from_utf8(line).ok()?.strip_prefix("HTTP/1.")?;
    let status = rest.split(' ').nth(1)?;
    let is_status = status.len() == 3 && status.bytes().all(|byte| byte.is_ascii_digit());
    is_status.then(|| status.parse().ok())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use vilicus_storage::AlertRecipient;
    use vilicus_types::Language;

    use crate::push::Severity;
    use crate::push::tests::destination;

    fn of(token: Option<&str>) -> PushDestinationRow {
        PushDestinationRow {
            port: 8443,
            token: token.map(|token| WipedText::new(token.to_owned())),
            ..destination(AlertRecipient::InstanceAdmin, false)
        }
    }

    /// AC9: the request is these bytes and no other: nothing that a server would store beside the text.
    #[test]
    fn a_push_sets_nothing_beside_its_text() {
        let expected = "POST /a-topic HTTP/1.1\r\nHost: one.example.org:8443\r\nAuthorization: Bearer tk_1\r\n\
                        Content-Type: text/plain; charset=utf-8\r\nContent-Length: 13\r\nConnection: PADclose\r\n\r\n\
                        é (23Z2ZABC)"
            .replace("PAD", &" ".repeat(text::BODY_MAX - 13));
        assert_eq!(
            *publish_request(&of(Some("tk_1")), "é (23Z2ZABC)"),
            expected
        );
        let without = expected.replace("Authorization: Bearer tk_1\r\n", "");
        assert_eq!(*publish_request(&of(None), "é (23Z2ZABC)"), without);
    }

    /// The severity, and whether it is a test, are not in how much is sent.
    #[test]
    fn every_push_to_a_destination_has_one_length() {
        let reference = text::Reference::of(&[1; 8]).expect("enough");
        for language in [Language::French, Language::English] {
            let length = |severity| {
                let body = text::body(severity, language, reference);
                assert!(body.len() <= text::BODY_MAX);
                publish_request(&of(None), &body).len()
            };
            let of_severity = [Severity::Ordinary, Severity::Security].map(length);
            assert_eq!(of_severity[0], of_severity[1]);
        }
    }

    #[test]
    fn an_answer_is_read_by_its_status_alone() {
        for (answer, expected) in [
            (b"HTTP/1.0 201 Created\r\n".as_slice(), Some(Sent::Taken)),
            (b"HTTP/1.1 200\r\nX: y\r\n", Some(Sent::Taken)),
            (b"HTTP/1.1 301 Moved\r\n", Some(Sent::Refused)),
            (b"HTTP/1.1 403 Forbidden\r\n", Some(Sent::Refused)),
            (b"HTTP/1.1 502 Bad Gateway\r\n", Some(Sent::Unknown)),
            (b"HTTP/1.1 +20 OK\r\n", Some(Sent::Unknown)),
            (b"SSH-2.0 200 x\r\n", Some(Sent::Unknown)),
            (b"HTTP/1.1 200 OK", None),
            (b"", None),
        ] {
            let text = String::from_utf8_lossy(answer);
            assert_eq!(sent(answer), expected, "{text}");
        }
    }

    #[test]
    fn a_tunnel_is_open_once_the_proxy_says_so() {
        let expected =
            "CONNECT one.example.org:8443 HTTP/1.1\r\nHost: one.example.org:8443\r\n\r\n";
        assert_eq!(tunnel_request(&of(None)), expected);
        let open = b"HTTP/1.1 200 Connection established\r\n\r\n";
        assert_eq!(tunnel(open), Some((true, open.len())));
        assert_eq!(
            tunnel(&[open, b"x".as_slice()].concat()),
            Some((true, open.len()))
        );
        assert_eq!(tunnel(&open[..open.len() - 1]), None);
        assert_eq!(tunnel(b"HTTP/1.1 403 No\r\n\r\n"), Some((false, 19)));
        assert_eq!(tunnel(b"200\r\n\r\n"), Some((false, 7)));
    }
}
