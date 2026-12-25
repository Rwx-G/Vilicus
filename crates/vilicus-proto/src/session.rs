//! The bearer secret of a web session (D90; Story 7.6), as it goes between the browser's cookie and the Core.
//!
//! The Core draws it and keeps only its handle, a hash. The Gateway passes it on, from the cookie of a request to
//! the Core, and once from the Core to the cookie of a new session. It is a type of its own so that it is never
//! printed, and that no declared type of the client API can hold it: no JSON has it.
//!
//! It cannot be wiped on its way: the buffers of TLS, of hyper and of the CBOR reader hold copies that nobody can
//! reach. It ends with the session.

use core::fmt;

use crate::client::{base64url, from_base64url};
use crate::value::Cbor;
use crate::wire::{self, DecodeError, Wire};

/// Bytes of a session identifier.
pub const SESSION_SECRET_LEN: usize = 16;

/// The identifier of a session, which is all its member has to show. Neither `Display` nor in its `Debug`.
///
/// ```
/// use vilicus_proto::session::SessionSecret;
///
/// let secret = SessionSecret::from_bytes([0xfb; 16]);
/// assert_eq!(SessionSecret::from_text(&secret.to_text()), Some(secret.clone()));
/// assert_eq!(format!("{secret:?}"), "SessionSecret");
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct SessionSecret([u8; SESSION_SECRET_LEN]);

impl SessionSecret {
    /// The one of these bytes, which the Core drew.
    pub const fn from_bytes(bytes: [u8; SESSION_SECRET_LEN]) -> Self {
        Self(bytes)
    }

    /// Its bytes, for the Core to hash.
    pub const fn as_bytes(&self) -> &[u8; SESSION_SECRET_LEN] {
        &self.0
    }

    /// Its text in a cookie: base64url without padding, the one text it has.
    pub fn to_text(&self) -> String {
        base64url(&self.0)
    }

    /// Reads the text of a cookie.
    pub fn from_text(text: &str) -> Option<Self> {
        // The length first: a cookie may be as long as the head of a request.
        if text.len() != SESSION_SECRET_LEN.div_ceil(3) * 4 - 2 {
            return None;
        }
        from_base64url(text)?.try_into().ok().map(Self)
    }
}

impl fmt::Debug for SessionSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SessionSecret")
    }
}

impl Wire for SessionSecret {
    fn to_cbor(&self) -> Cbor {
        Cbor::Bytes(self.0.to_vec())
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        wire::fixed_bytes::<SESSION_SECRET_LEN>(value, "a session").map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_has_one_text() {
        let secret = SessionSecret::from_bytes(*b"\xfb\xff0123456789abcd");
        let text = secret.to_text();
        assert_eq!(SessionSecret::from_text(&text), Some(secret));
        let longer = format!("{text}A");
        let padded = format!("{text}==");
        let shorter = &text[..text.len() - 1];
        // Its last digit has bits that stand for nothing: another text for the same bytes.
        let respelled = format!("{shorter}{}", if text.ends_with('A') { 'B' } else { 'z' });
        let other_alphabet = text.replace('-', "+").replace('_', "/");
        for other in ["", shorter, &longer, &padded, &respelled, &other_alphabet] {
            assert_eq!(SessionSecret::from_text(other), None, "{other}");
        }
    }

    #[test]
    fn a_secret_is_of_its_length_on_the_wire_and_not_printed() {
        for len in 0..=SESSION_SECRET_LEN + 1 {
            let read = SessionSecret::from_cbor(&Cbor::Bytes(vec![7; len]));
            assert_eq!(read.is_ok(), len == SESSION_SECRET_LEN, "{len}");
        }
        let shown = format!("{:?}", Some(SessionSecret::from_bytes([0xc9; 16])));
        assert_eq!(shown, "Some(SessionSecret)");
    }
}
