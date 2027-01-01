//! What a paired device signs (spine AD-21; D122, D184; Story 7.7): each request of a session, the opening of a
//! session, and its own registration.
//!
//! The Core and the client build these bytes apart, so what the client signs is compared with what this module
//! builds: its functions give the vectors that the tests of `web/` replay. Every part that has no length of its own
//! comes after its length, so no two requests are the same bytes. Nothing here is secret but the cookie of the
//! session, and no signature is the name of a request: each has a second form that is as valid.

use core::fmt;

use vilicus_types::{Id, SHA256_LEN};

use crate::client::from_base64url;
use crate::session::SessionSecret;
use crate::value::Cbor;
use crate::wire::{self, ByteString, DecodeError, Fields, Wire};

/// The header with the counter of a signed request, in decimal digits.
pub const COUNTER_HEADER: &str = "x-vilicus-counter";

/// The header with its signature, in base64url without padding.
pub const SIGNATURE_HEADER: &str = "x-vilicus-signature";

/// The domain of a request of a session, which the signed bytes start with.
pub const REQUEST_DOMAIN: &str = "vilicus/v1/req";

/// The domain of the proof that a new device holds its private key.
pub const POSSESSION_DOMAIN: &str = "vilicus/v1/device-pop";

/// The domain of what a device signs to have a session bound to it.
pub const SESSION_DOMAIN: &str = "vilicus/v1/session";

/// Bytes of the id of a session, which its device signs in each request. It is no secret, and shows nobody in: the
/// client has it, while the cookie is for no script to read.
pub const SESSION_ID_LEN: usize = 16;

/// Bytes of the signature of a request: two numbers of P-256.
pub const REQUEST_SIGNATURE_LEN: usize = 64;

/// The signature of a request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RequestSignature([u8; REQUEST_SIGNATURE_LEN]);

impl RequestSignature {
    /// That of these bytes.
    pub const fn from_bytes(bytes: [u8; REQUEST_SIGNATURE_LEN]) -> Self {
        Self(bytes)
    }

    /// Its bytes.
    pub const fn as_bytes(&self) -> &[u8; REQUEST_SIGNATURE_LEN] {
        &self.0
    }

    /// Reads the text of [`SIGNATURE_HEADER`].
    pub fn from_text(text: &str) -> Option<Self> {
        // The length first: a header may be as long as the head of a request.
        if text.len() != (REQUEST_SIGNATURE_LEN * 4).div_ceil(3) {
            return None;
        }
        from_base64url(text)?.try_into().ok().map(Self)
    }
}

impl fmt::Debug for RequestSignature {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RequestSignature")
    }
}

impl Wire for RequestSignature {
    fn to_cbor(&self) -> Cbor {
        Cbor::Bytes(self.0.to_vec())
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        wire::fixed_bytes(value, "a signature").map(Self)
    }
}

/// Reads the text of [`COUNTER_HEADER`]: the one text a counter has.
pub fn read_counter(text: &str) -> Option<u64> {
    let counter: u64 = text.parse().ok()?;
    (counter.to_string() == text).then_some(counter)
}

/// A request of a session as it came to the Gateway, with what its device signed of it. The Core reads it again by
/// itself, so that what it executes is what was signed.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedRequest {
    /// The cookie it came with.
    pub session: SessionSecret,
    /// Its place among the requests of the session.
    pub counter: u64,
    /// The signature.
    pub signature: RequestSignature,
    /// The method.
    pub method: Vec<u8>,
    /// The path, with the query if there is one.
    pub path: Vec<u8>,
    /// The body, which is empty for a request without one.
    pub body: Vec<u8>,
}

impl fmt::Debug for SignedRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SignedRequest")
            .field("counter", &self.counter)
            .finish_non_exhaustive()
    }
}

impl Wire for SignedRequest {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("session", self.session.to_cbor()),
            ("counter", self.counter.to_cbor()),
            ("signature", self.signature.to_cbor()),
            ("method", Cbor::Bytes(self.method.clone())),
            ("path", Cbor::Bytes(self.path.clone())),
            ("body", Cbor::Bytes(self.body.clone())),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "SignedRequest")?;
        let [ByteString(method), ByteString(path), ByteString(body)] = [
            fields.required("method")?,
            fields.required("path")?,
            fields.required("body")?,
        ];
        let signed = Self {
            session: fields.required("session")?,
            counter: fields.required("counter")?,
            signature: fields.required("signature")?,
            method,
            path,
            body,
        };
        fields.finish()?;
        Ok(signed)
    }
}

pub(crate) fn length_of(part: &[u8]) -> [u8; 4] {
    // A message holds far less, and a part that did not would be told apart by the parts after it still.
    u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes()
}

/// What a device signs of the request number `counter` of the session `session`, whose body has this SHA-256.
pub fn request_bytes(
    session: &[u8; SESSION_ID_LEN],
    counter: u64,
    method: &[u8],
    path: &[u8],
    body_hash: &[u8; SHA256_LEN],
) -> Vec<u8> {
    [
        REQUEST_DOMAIN.as_bytes(),
        session,
        &counter.to_be_bytes(),
        &length_of(method),
        method,
        &length_of(path),
        path,
        body_hash,
    ]
    .concat()
}

/// What a new device signs to show that it holds the private key of `public_key`, in the pairing that `context`
/// names: the enrollment token, or the message that binds a pairing.
pub fn possession_bytes(context: &[u8], public_key: &[u8]) -> Vec<u8> {
    [
        POSSESSION_DOMAIN.as_bytes(),
        &length_of(context),
        context,
        public_key,
    ]
    .concat()
}

/// What the device `device` signs to have the session of a login bound to it, for a nonce the Core gave it.
pub fn session_bytes(device: Id, nonce: &[u8]) -> Vec<u8> {
    [SESSION_DOMAIN.as_bytes(), &device.to_bytes(), nonce].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::base64url;

    #[test]
    fn a_counter_has_one_text() {
        for counter in [0, 1, 10, u64::MAX] {
            assert_eq!(read_counter(&counter.to_string()), Some(counter));
        }
        for other in [
            "",
            "+1",
            "-1",
            "01",
            " 1",
            "1 ",
            "1.0",
            "0x1",
            "18446744073709551616",
            "\u{661}",
        ] {
            assert_eq!(read_counter(other), None, "{other}");
        }
    }

    #[test]
    fn a_signature_has_one_text_and_is_not_printed() {
        let signature = RequestSignature::from_bytes([0xfb; REQUEST_SIGNATURE_LEN]);
        let text = base64url(signature.as_bytes());
        assert_eq!(RequestSignature::from_text(&text), Some(signature));
        for other in [
            "",
            &text[1..],
            &format!("{text}A"),
            &format!("{text}=="),
            &text.replace('-', "+"),
        ] {
            assert_eq!(RequestSignature::from_text(other), None, "{other}");
        }
        assert_eq!(format!("{signature:?}"), "RequestSignature");
    }

    /// AC2: the bytes written out by hand, each part at its place.
    #[test]
    fn the_bytes_of_a_request_are_these() {
        let bytes = request_bytes(
            &[0xa5; 16],
            0x0102_0304_0506_0708,
            b"GET",
            b"/a?b",
            &[0x5a; 32],
        );
        let mut expected = b"vilicus/v1/req".to_vec();
        expected.extend([0xa5; 16]);
        expected.extend([1, 2, 3, 4, 5, 6, 7, 8]);
        expected.extend(b"\0\0\0\x03GET\0\0\0\x04/a?b");
        expected.extend([0x5a; 32]);
        assert_eq!(bytes, expected);
    }

    #[test]
    fn what_moves_from_one_part_to_the_next_is_another_request() {
        let of = |method: &[u8], path: &[u8]| request_bytes(&[0; 16], 1, method, path, &[0; 32]);
        assert_ne!(of(b"GET", b"/a"), of(b"GET/", b"a"));
        assert_ne!(possession_bytes(b"ab", b"c"), possession_bytes(b"a", b"bc"));
    }

    /// AC8: the bytes of both other signatures, written out by hand.
    #[test]
    fn the_bytes_of_a_proof_and_of_a_session_are_these() {
        assert_eq!(
            possession_bytes(b"context", &[4; 65]),
            [&b"vilicus/v1/device-pop\0\0\0\x07context"[..], &[4; 65]].concat()
        );
        let device = crate::client::sample::id();
        assert_eq!(
            session_bytes(device, &[9; 32]),
            [&b"vilicus/v1/session"[..], &device.to_bytes(), &[9; 32]].concat()
        );
    }
}
