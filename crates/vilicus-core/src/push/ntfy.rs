//! What is written to a server of the ntfy type to push something, and what its answer means: one POST of the text to
//! the topic.
//!
//! The request has no header that the server would store or show beside the text: no title, tags, priority, link, icon,
//! action or attachment (D135). Spaces before the value of a header, which are none of it (RFC 9110, section 5.5), give
//! the requests to one destination one length: who sees the encrypted connection learns nothing of the severity.
//! Nothing of an answer is looked at but its status: the server may be anybody's.

use vilicus_storage::{PushDestinationRow, WipedText};

use super::{Sent, text};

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

/// What the status of an answer to [`publish_request`] says; `None` when none came.
pub(super) fn sent(status: Option<u16>) -> Sent {
    match status {
        Some(200..=299) => Sent::Taken,
        Some(300..=499) => Sent::Refused,
        // What is before the server may have lost its answer alone.
        _ => Sent::Unknown,
    }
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
    fn a_push_is_taken_or_refused_by_what_its_server_says_alone() {
        for (status, expected) in [
            (Some(200), Sent::Taken),
            (Some(201), Sent::Taken),
            (Some(301), Sent::Refused),
            (Some(403), Sent::Refused),
            (Some(502), Sent::Unknown),
            (Some(100), Sent::Unknown),
            (None, Sent::Unknown),
        ] {
            assert_eq!(sent(status), expected, "{status:?}");
        }
    }
}
