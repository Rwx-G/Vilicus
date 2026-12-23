//! The frame that carries a secret: a passphrase, a recovery secret, the admin recovery code
//! (spine AD-8, PRD FR-3).
//!
//! A secret is never a field of a message, since a message is decoded through buffers nobody wipes. It
//! has a frame of its own, right after that of the request it goes with, which says so
//! ([`RequestBody::carries_secret`](crate::message::RequestBody::carries_secret)). That frame holds one
//! message as every frame does, a CBOR byte string: text would have to be normalised, which only the
//! Core does (D130). This module writes and reads what comes before the secret. Who holds the secret
//! writes it to the socket, or reads it, in the wiped memory it lives in.
//!
//! ```
//! use vilicus_proto::secret::{IncomingSecretHead, SecretHead};
//!
//! let sent = SecretHead::new(300);
//! let mut left = sent.as_bytes();
//! let mut incoming = IncomingSecretHead::new();
//! while incoming.secret_len().is_none() {
//!     let space = incoming.space();
//!     let count = space.len().min(left.len());
//!     space[..count].copy_from_slice(&left[..count]);
//!     left = &left[count..];
//!     incoming.advance(count).unwrap();
//! }
//! assert_eq!(incoming.secret_len(), Some(300));
//! ```

use crate::frame::{FrameError, LENGTH_PREFIX_LEN};
use crate::wire::DecodeError;

/// Bytes of the longest head: the length of the frame, then the head of a byte string with a length of
/// two bytes.
const MAX_HEAD_LEN: usize = LENGTH_PREFIX_LEN + 3;

/// The major type of a CBOR byte string, and how it announces a length of one or two bytes.
const BYTE_STRING: u8 = 0x40;
const ONE_BYTE_LEN: u8 = BYTE_STRING | 24;
const TWO_BYTE_LEN: u8 = BYTE_STRING | 25;

/// What comes before a secret of one length on the socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecretHead {
    bytes: [u8; MAX_HEAD_LEN],
    len: usize,
}

impl SecretHead {
    /// The head of a secret of `secret_len` bytes.
    pub fn new(secret_len: u16) -> Self {
        let [high, low] = secret_len.to_be_bytes();
        let (string, string_len) = match secret_len {
            0..24 => ([BYTE_STRING | low, 0, 0], 1),
            24..256 => ([ONE_BYTE_LEN, low, 0], 2),
            _ => ([TWO_BYTE_LEN, high, low], 3),
        };
        let mut bytes = [0; MAX_HEAD_LEN];
        let frame_len = string_len as u32 + u32::from(secret_len);
        bytes[..LENGTH_PREFIX_LEN].copy_from_slice(&frame_len.to_be_bytes());
        bytes[LENGTH_PREFIX_LEN..].copy_from_slice(&string);
        Self {
            bytes,
            len: LENGTH_PREFIX_LEN + string_len,
        }
    }

    /// Its bytes, which the secret follows.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// The head of a secret as it arrives. It never takes a byte of the secret.
#[derive(Default)]
pub struct IncomingSecretHead {
    bytes: [u8; MAX_HEAD_LEN],
    received: usize,
    secret_len: Option<u16>,
}

impl IncomingSecretHead {
    /// A head of which nothing came yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The length of the whole head: known from the first byte of the byte string.
    fn len(&self) -> Option<usize> {
        let first = LENGTH_PREFIX_LEN;
        if self.received <= first {
            return Some(first + 1);
        }
        match self.bytes[first] {
            BYTE_STRING..ONE_BYTE_LEN => Some(first + 1),
            ONE_BYTE_LEN => Some(first + 2),
            TWO_BYTE_LEN => Some(first + 3),
            _ => None,
        }
    }

    /// Where its next bytes go: empty once it is whole.
    pub fn space(&mut self) -> &mut [u8] {
        let end = self.len().unwrap_or(self.received);
        &mut self.bytes[self.received..end]
    }

    /// Says that `count` bytes were written at the start of [`space`](Self::space). Refused when they are
    /// not the one head a secret of that length has; nothing more is then to be read.
    pub fn advance(&mut self, count: usize) -> Result<(), FrameError> {
        let end = self.len().unwrap_or(self.received);
        self.received = (self.received + count).min(end);
        let refused = FrameError::Message(DecodeError::Expected {
            type_name: "secret",
            expected: "a frame that one byte string fills",
        });
        let Some(whole) = self.len() else {
            return Err(refused);
        };
        if self.received < whole {
            return Ok(());
        }
        let len = match &self.bytes[LENGTH_PREFIX_LEN..whole] {
            [head] => u16::from(head & !BYTE_STRING),
            [_, len] => u16::from(*len),
            len => u16::from_be_bytes([len[1], len[2]]),
        };
        if SecretHead::new(len).as_bytes() != &self.bytes[..whole] {
            return Err(refused);
        }
        self.secret_len = Some(len);
        Ok(())
    }

    /// How many bytes of a secret follow, once the head is whole.
    pub fn secret_len(&self) -> Option<u16> {
        self.secret_len
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::read_frame;
    use crate::value::Cbor;
    use crate::{SocketKind, profile};

    /// Every length whose head changes shape, and those beside it.
    const LENGTHS: [u16; 9] = [0, 1, 23, 24, 255, 256, 300, 3072, u16::MAX];

    /// Feeds `bytes` in steps of `step`; what is left once the head is whole.
    fn read(bytes: &[u8], step: usize) -> Result<(u16, &[u8]), FrameError> {
        let mut head = IncomingSecretHead::new();
        let mut left = bytes;
        while head.secret_len().is_none() {
            let space = head.space();
            let count = space.len().min(step).min(left.len());
            assert!(count > 0, "it waits for bytes that do not come");
            space[..count].copy_from_slice(&left[..count]);
            left = &left[count..];
            head.advance(count)?;
        }
        assert!(head.space().is_empty());
        Ok((head.secret_len().expect("whole"), left))
    }

    /// The frame is what the canonical profile reads as one byte string.
    #[test]
    fn the_frame_of_a_secret_is_one_canonical_byte_string() {
        for len in LENGTHS {
            let secret = vec![0x61; usize::from(len)];
            let frame = [SecretHead::new(len).as_bytes(), &secret].concat();
            let message = read_frame(&mut frame.as_slice(), SocketKind::Control).expect("whole");
            assert_eq!(profile::decode(&message), Ok(Cbor::Bytes(secret)));
        }
    }

    #[test]
    fn a_head_is_read_to_its_last_byte_and_no_further() {
        for len in LENGTHS {
            let bytes = [SecretHead::new(len).as_bytes(), b"secret"].concat();
            for step in 1..=bytes.len() {
                let (read, left) = read(&bytes, step).expect("read");
                assert_eq!((read, left), (len, &b"secret"[..]), "{len} by {step}");
            }
        }
    }

    #[test]
    fn a_frame_that_one_byte_string_does_not_fill_is_refused() {
        let refused: [&[u8]; 7] = [
            // Text, an array, and a byte string of no stated length.
            &[0, 0, 0, 2, 0x61, b'a'],
            &[0, 0, 0, 2, 0x81, 0],
            &[0, 0, 0, 2, 0x5f, 0xff],
            // Longer or shorter than its frame.
            &[0, 0, 0, 3, 0x41, b'a', b'b'],
            &[0, 0, 0, 1, 0x41],
            // A length longer than it needs, and one of four bytes.
            &[0, 0, 0, 3, 0x58, 1, b'a'],
            &[0, 1, 0, 5, 0x5a, 0, 1, 0, 0],
        ];
        for bytes in refused {
            assert!(read(bytes, 1).is_err(), "{bytes:?}");
        }
    }
}
