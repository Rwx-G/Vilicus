//! The capability token of an AI process or a plugin (AD-11, D210), as it goes between the Core and that process.
//!
//! It is a number drawn at random and says nothing: whose it is, what it is good for and until when is in the Core
//! alone. The Core gives it over the verified connection it is good on, and the peer sends it with each request there,
//! in CBOR as 16 bytes and in the metadata of MCP as 32 lowercase hexadecimal digits.

use core::fmt;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer};

use crate::value::Cbor;
use crate::wire::{self, DecodeError, Wire};

/// Bytes of a token: 128 random bits.
pub const CAPABILITY_TOKEN_LEN: usize = 16;

/// A capability token. Neither `Display` nor in its `Debug`.
///
/// ```
/// use vilicus_proto::capability_token::CapabilityToken;
///
/// let token = CapabilityToken::from_bytes([0xab; 16]);
/// assert_eq!(CapabilityToken::from_text(&token.to_text()), Some(token.clone()));
/// assert_eq!(format!("{token:?}"), "CapabilityToken");
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct CapabilityToken([u8; CAPABILITY_TOKEN_LEN]);

impl CapabilityToken {
    /// The one of these bytes, which the Core drew.
    pub const fn from_bytes(bytes: [u8; CAPABILITY_TOKEN_LEN]) -> Self {
        Self(bytes)
    }

    /// Its bytes, for the Core to hash.
    pub const fn as_bytes(&self) -> &[u8; CAPABILITY_TOKEN_LEN] {
        &self.0
    }

    /// Its text in JSON, the one text it has.
    pub fn to_text(&self) -> String {
        format!("{:032x}", u128::from_be_bytes(self.0))
    }

    /// Reads that text.
    pub fn from_text(text: &str) -> Option<Self> {
        let is_digit = |byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
        if text.len() != 2 * CAPABILITY_TOKEN_LEN || !text.bytes().all(is_digit) {
            return None;
        }
        let number = u128::from_str_radix(text, 16).ok()?;
        Some(Self(number.to_be_bytes()))
    }
}

impl fmt::Debug for CapabilityToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CapabilityToken")
    }
}

impl Wire for CapabilityToken {
    fn to_cbor(&self) -> Cbor {
        Cbor::Bytes(self.0.to_vec())
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        wire::fixed_bytes(value, "CapabilityToken").map(Self)
    }
}

impl<'de> Deserialize<'de> for CapabilityToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        // The error says nothing of the text.
        Self::from_text(&text).ok_or_else(|| D::Error::custom("not a capability token"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_has_one_text() {
        let token = CapabilityToken::from_bytes(*b"\x00\x01\xffabcdefghijklm");
        let text = token.to_text();
        assert_eq!(text, "0001ff6162636465666768696a6b6c6d");
        assert_eq!(CapabilityToken::from_text(&text), Some(token));
        for other in [
            "",
            &text[1..],
            &format!("{text}0"),
            &text.to_uppercase(),
            &format!("+{}", &text[1..]),
            &format!(" {}", &text[1..]),
            &format!("g{}", &text[1..]),
        ] {
            assert_eq!(CapabilityToken::from_text(other), None, "{other}");
        }
    }

    #[test]
    fn a_token_is_bytes_of_its_length() {
        let token = CapabilityToken::from_bytes([7; CAPABILITY_TOKEN_LEN]);
        assert_eq!(CapabilityToken::from_cbor(&token.to_cbor()), Ok(token));
        for len in [0, CAPABILITY_TOKEN_LEN - 1, CAPABILITY_TOKEN_LEN + 1] {
            assert!(CapabilityToken::from_cbor(&Cbor::Bytes(vec![7; len])).is_err());
        }
        assert!(CapabilityToken::from_cbor(&Cbor::from("0001ff6162636465")).is_err());
    }
}
