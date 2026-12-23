//! A tunnel from its first ClientHello until its server has taken one.
//!
//! A TLS 1.3 server may answer a ClientHello with a HelloRetryRequest. The caller then sends a second one,
//! in clear, and a server may go by the name in that one. So every handshake record of the caller is held
//! to [`sni::check_client_hello`], and goes on only whole, until the server's ServerHello has come. An
//! honest caller sends no other handshake record before, and a server takes no ClientHello in clear after.
//!
//! The server's word ends it, not what the caller sends: a server that asked again passes over the early
//! data that came in between (RFC 8446 section 4.2.10), so a record of another type says nothing.

use std::borrow::Cow;

use crate::sni::{self, HANDSHAKE, MAX_RECORD_BODY, RECORD_HEADER};

const SERVER_HELLO: u8 = 2;

/// The type of a handshake message and its length.
const MESSAGE_HEADER: usize = 4;

/// The random of a ServerHello that is a HelloRetryRequest (RFC 8446 section 4.1.3).
const RETRY: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// What the server has said so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Server {
    /// No ServerHello yet, but maybe a request for another ClientHello.
    Awaited,
    /// It has taken a ClientHello.
    Answered,
    /// Something that is no TLS: no ServerHello can be told any more.
    Unreadable,
}

/// Both ways of a tunnel to a public host, as far as they are in clear.
pub(crate) struct Handshake {
    host: String,
    /// The beginning of a record of the caller.
    held: Vec<u8>,
    /// What is still to come of a record that needs no check.
    passing: usize,
    server: Server,
    /// The beginning of a record of the server.
    record: Vec<u8>,
    /// The beginning of a handshake message of the server.
    message: Vec<u8>,
}

impl Handshake {
    pub(crate) fn new(host: &str) -> Self {
        Self {
            host: host.to_owned(),
            held: Vec::new(),
            passing: 0,
            server: Server::Awaited,
            record: Vec::new(),
            message: Vec::new(),
        }
    }

    /// What may go on to the server, now that the caller sent `bytes`; `Err` ends the tunnel.
    pub(crate) fn caller_sent<'a>(
        &mut self,
        bytes: &'a [u8],
    ) -> Result<Cow<'a, [u8]>, &'static str> {
        if self.server == Server::Answered && self.held.is_empty() {
            return Ok(Cow::Borrowed(bytes));
        }
        self.held.extend_from_slice(bytes);
        let end = if self.server == Server::Answered {
            self.held.len()
        } else {
            self.checked()?
        };
        let rest = self.held.split_off(end);
        Ok(Cow::Owned(std::mem::replace(&mut self.held, rest)))
    }

    /// How many of the bytes held may go on.
    fn checked(&mut self) -> Result<usize, &'static str> {
        let mut end = 0;
        loop {
            let passed = self.passing.min(self.held.len() - end);
            self.passing -= passed;
            end += passed;
            let left = &self.held[end..];
            let Some(header) = left.first_chunk::<RECORD_HEADER>() else {
                return Ok(end);
            };
            let (kind, length) = sni::record(header)?;
            if kind == HANDSHAKE {
                let Some(record) = left.get(..length) else {
                    return Ok(end);
                };
                sni::check_client_hello(record, &self.host)?;
            }
            self.passing = length;
        }
    }

    /// Takes note of `bytes`, which the server sent, before the caller has them.
    pub(crate) fn server_sent(&mut self, bytes: &[u8]) {
        if self.server != Server::Awaited {
            return;
        }
        self.record.extend_from_slice(bytes);
        while self.server == Server::Awaited
            && let Some(header) = self.record.first_chunk::<RECORD_HEADER>()
        {
            let Ok((kind, length)) = sni::record(header) else {
                self.server = Server::Unreadable;
                break;
            };
            if self.record.len() < length {
                return;
            }
            let rest = self.record.split_off(length);
            let record = std::mem::replace(&mut self.record, rest);
            if kind == HANDSHAKE {
                self.message.extend_from_slice(&record[RECORD_HEADER..]);
                self.messages();
            }
        }
        if self.server != Server::Awaited {
            (self.record, self.message) = (Vec::new(), Vec::new());
        }
    }

    /// Reads the messages of the server that are there, up to its ServerHello.
    fn messages(&mut self) {
        while self.server == Server::Awaited
            && let Some(&[kind, a, b, c]) = self.message.first_chunk::<MESSAGE_HEADER>()
        {
            let end = MESSAGE_HEADER
                + usize::from(a) * 0x1_0000
                + usize::from(b) * 0x100
                + usize::from(c);
            if end > MAX_RECORD_BODY {
                self.server = Server::Unreadable;
            } else if self.message.len() < end {
                return;
            } else {
                // Its random comes after its version.
                let random =
                    self.message[..end].get(MESSAGE_HEADER + 2..MESSAGE_HEADER + 2 + RETRY.len());
                if kind == SERVER_HELLO && random.is_some_and(|random| random != RETRY) {
                    self.server = Server::Answered;
                }
                self.message.drain(..end);
            }
        }
    }
}

/// Records of a server for the tests.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    pub(crate) fn record(kind: u8, body: &[u8]) -> Vec<u8> {
        let length = u16::try_from(body.len()).expect("short").to_be_bytes();
        [&[kind, 3, 3], &length[..], body].concat()
    }

    /// A ServerHello message with this random.
    pub(crate) fn server_hello(random: [u8; 32]) -> Vec<u8> {
        let body = [&[3, 3], &random[..], &[0, 0x13, 0x01, 0, 0, 0]].concat();
        let length = u8::try_from(body.len()).expect("short");
        [&[SERVER_HELLO, 0, 0, length], &body[..]].concat()
    }

    /// The record of a HelloRetryRequest.
    pub(crate) fn retry() -> Vec<u8> {
        record(HANDSHAKE, &server_hello(RETRY))
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{record, retry, server_hello};
    use super::*;
    use crate::sni::test_support::client_hello;

    const HOST: &str = "allowed.test";
    const CHANGE_CIPHER_SPEC: u8 = 20;
    const ALERT: u8 = 21;
    const APPLICATION_DATA: u8 = 23;

    fn hello(host: &str) -> Vec<u8> {
        client_hello(Some(host), false)
    }

    /// A tunnel whose first ClientHello went on.
    fn begun() -> Handshake {
        let mut handshake = Handshake::new(HOST);
        let first = hello(HOST);
        assert_eq!(handshake.caller_sent(&first).as_deref(), Ok(&first[..]));
        handshake
    }

    /// Has `bytes` come from the caller in pieces of `size`, and gives what went on until the end or a
    /// refusal.
    fn sent(
        handshake: &mut Handshake,
        bytes: &[u8],
        size: usize,
    ) -> (Vec<u8>, Result<(), &'static str>) {
        let mut on = Vec::new();
        for piece in bytes.chunks(size) {
            match handshake.caller_sent(piece) {
                Ok(ready) => on.extend_from_slice(&ready),
                Err(why) => return (on, Err(why)),
            }
        }
        (on, Ok(()))
    }

    /// Whatever stands between the two, whatever the pieces, and whether the server has asked yet.
    #[test]
    fn a_second_hello_is_held_to_the_same_host() {
        let change = record(CHANGE_CIPHER_SPEC, &[1]);
        let early = record(APPLICATION_DATA, &[7; 300]);
        let nothing = Vec::new();
        for between in [
            &nothing,
            &change,
            &early,
            &[change.clone(), early.clone()].concat(),
        ] {
            for size in [1, 7, 4096] {
                for has_asked in [true, false] {
                    let begun = || {
                        let mut handshake = begun();
                        if has_asked {
                            handshake.server_sent(&[retry(), change.clone()].concat());
                        }
                        handshake
                    };
                    let same = [&between[..], &hello(HOST)].concat();
                    assert_eq!(sent(&mut begun(), &same, size), (same, Ok(())));
                    let other = [&between[..], &hello("forbidden.test")].concat();
                    let (on, end) = sent(&mut begun(), &other, size);
                    assert!(between.starts_with(&on), "a byte of it went on");
                    assert_eq!(end, Err("SNI does not match the CONNECT host"));
                }
            }
        }
    }

    #[test]
    fn a_second_hello_in_parts_or_hidden_is_refused() {
        let mut parts = hello(HOST);
        parts.truncate(20);
        let parts = record(HANDSHAKE, &parts[RECORD_HEADER..]);
        for (second, why) in [
            (parts, "several records"),
            (client_hello(Some(HOST), true), "Encrypted Client Hello"),
            (client_hello(None, false), "no SNI"),
            (record(HANDSHAKE, &[]), "out of range"),
            (b"GET / HTTP/1.1\r\n".to_vec(), "not a TLS record"),
        ] {
            let (on, end) = sent(&mut begun(), &second, 4096);
            assert_eq!(on, b"");
            assert!(end.expect_err("refused").contains(why), "{why}: {end:?}");
        }
    }

    /// Once the server has taken a ClientHello, what comes may be encrypted, and is not looked at.
    #[test]
    fn the_check_ends_with_the_server_hello_and_with_nothing_else() {
        let done = record(HANDSHAKE, &[16, 0, 0, 1, 0]);
        let answer = server_hello([7; 32]);
        let whole = record(HANDSHAKE, &answer);
        let halves = [&answer[..9], &answer[9..]].map(|half| record(HANDSHAKE, half));
        let with_more = record(HANDSHAKE, &[&answer[..], &[11, 0, 0x40, 0]].concat());
        for came in [
            whole.clone(),
            halves.concat(),
            with_more,
            [record(ALERT, &[1, 112]), whole.clone()].concat(),
            [retry(), record(CHANGE_CIPHER_SPEC, &[1]), whole.clone()].concat(),
        ] {
            for size in [1, 4096] {
                let mut handshake = begun();
                for piece in came.chunks(size) {
                    assert!(handshake.server != Server::Answered);
                    handshake.server_sent(piece);
                }
                assert_eq!(sent(&mut handshake, &done, 3), (done.clone(), Ok(())));
            }
        }
        let retry_in_parts = server_hello(RETRY);
        let retry_in_parts = [&retry_in_parts[..9], &retry_in_parts[9..]];
        for came in [
            Vec::new(),
            retry(),
            retry_in_parts.map(|half| record(HANDSHAKE, half)).concat(),
            whole[..whole.len() - 1].to_vec(),
            record(ALERT, &[1, 112]),
            record(HANDSHAKE, &[SERVER_HELLO, 0, 0, 0]),
            record(HANDSHAKE, &[SERVER_HELLO, 1, 0, 0]),
            b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(),
        ] {
            let mut handshake = begun();
            handshake.server_sent(&came);
            let refused = sent(&mut handshake, &done, 4096);
            assert_eq!(refused.0, b"", "{came:?}");
            assert!(refused.1.is_err(), "{came:?}");
        }
    }

    /// The beginning of a record that was held goes on with the rest.
    #[test]
    fn what_was_held_goes_on_once_the_server_answered() {
        let mut handshake = begun();
        let next = record(HANDSHAKE, &[16, 0, 0, 1, 0]);
        assert_eq!(handshake.caller_sent(&next[..6]).as_deref(), Ok(&b""[..]));
        handshake.server_sent(&record(HANDSHAKE, &server_hello([7; 32])));
        assert_eq!(handshake.caller_sent(&next[6..]).as_deref(), Ok(&next[..]));
        assert!(matches!(
            handshake.caller_sent(b"x"),
            Ok(Cow::Borrowed(b"x"))
        ));
    }
}
