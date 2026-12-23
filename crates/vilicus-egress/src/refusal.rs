//! A refused CONNECT, as its caller hears it.

use std::io;

use crate::stream::{Sink, write_all};

/// The status sent to the caller, and the reason, which the log has too.
#[derive(Debug)]
pub(crate) struct Refusal {
    pub(crate) status: u16,
    pub(crate) reason: String,
}

impl Refusal {
    pub(crate) fn new(status: u16, reason: impl Into<String>) -> Self {
        Self {
            status,
            reason: reason.into(),
        }
    }

    /// Answers the caller, which gets nothing more.
    pub(crate) async fn send(&self, client: &impl Sink) -> io::Result<()> {
        let reason = self
            .reason
            .replace(|c: char| !c.is_ascii_graphic() && c != ' ', " ");
        let response = format!(
            "HTTP/1.1 {} {}\r\nx-egress-refusal: {reason}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
            self.status,
            status_text(self.status),
        );
        write_all(client, response.as_bytes()).await?;
        client.finish()
    }
}

fn status_text(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Bad Gateway",
    }
}
