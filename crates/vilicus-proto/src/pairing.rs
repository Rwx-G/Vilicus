//! How a further browser of a member is paired (D122, D206; Story 9.7): the code that the terminal of the host shows,
//! and the number that the browser shows for its key.
//!
//! # The code
//!
//! `HHH-SSSS-SSSS` (D122): a handle that names the pairing, and a secret. Both are drawn, and both are short, so a code
//! is good for a short time and a few tries. The browser sends the first two groups ([`SentCode`]), which say which
//! pairing it means and keep strangers off. The last group never leaves it: the Gateway sees whatever is sent.
//!
//! # The number
//!
//! The digits that the browser shows are those of an HMAC-SHA-256 of its public key, under the whole code. Root types them
//! at the host, and the Core compares them with those of the key it was sent: another key than the one of the browser in
//! front of the person has another number. Whoever holds up what an honest page sent, to bring a key of their own, does
//! not know the number that page shows. A key of theirs can be made to fit one guess of the last group, and the Core takes
//! one key with a code: one chance in [`KEPT_CODES`]. One who serves the page sees the whole code, and shows whatever
//! number they like.
//!
//! The Core and the client make the number apart: the client replays what the tests of `client` print of this.

use core::fmt;

use vilicus_types::SHA256_LEN;

use crate::value::Cbor;
use crate::wire::{DecodeError, Wire};

/// The domain of what a number is the HMAC of.
pub const NUMBER_DOMAIN: &str = "vilicus/v1/pair-number";

/// Digits of the handle.
const HANDLE_LEN: usize = 3;

/// Digits of a code that the browser sends: the handle and the first group of the secret.
pub const SENT_CODE_LEN: usize = HANDLE_LEN + GROUP_LEN;

/// Digits of a code.
pub const PAIRING_CODE_LEN: usize = 11;

/// How many codes there are.
pub const PAIRING_CODES: u64 = 10_u64.pow(PAIRING_CODE_LEN as u32);

/// How many last groups there are, of which the browser sends none.
pub const KEPT_CODES: u64 = 10_u64.pow((PAIRING_CODE_LEN - SENT_CODE_LEN) as u32);

/// Digits of a number.
pub const PAIRING_NUMBER_LEN: usize = 12;

const NUMBERS: u64 = 10_u64.pow(PAIRING_NUMBER_LEN as u32);

/// Digits between two hyphens of a secret, or between two spaces of a number.
const GROUP_LEN: usize = 4;

/// A pairing code. Its `Debug` leaves it out.
///
/// ```
/// use vilicus_proto::pairing::PairingCode;
///
/// let code = PairingCode::of(1_234_567_890).unwrap();
/// assert_eq!(code.to_text(), "012-3456-7890");
/// assert_eq!(PairingCode::from_text("012 34567890"), Some(code.clone()));
/// assert_eq!(format!("{code:?}"), "PairingCode");
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct PairingCode([u8; PAIRING_CODE_LEN]);

impl PairingCode {
    /// The one with this place among all, which the Core drew; `None` past the last.
    pub fn of(place: u64) -> Option<Self> {
        if place >= PAIRING_CODES {
            return None;
        }
        format!("{place:0PAIRING_CODE_LEN$}")
            .into_bytes()
            .try_into()
            .ok()
            .map(Self)
    }

    /// Reads what a person typed. Spaces and hyphens do not count.
    pub fn from_text(text: &str) -> Option<Self> {
        digits(text)?.try_into().ok().map(Self)
    }

    /// Its text, for a person to read.
    pub fn to_text(&self) -> String {
        let (handle, secret) = self.0.split_at(HANDLE_LEN);
        let groups = std::iter::once(handle).chain(secret.chunks(GROUP_LEN));
        grouped(groups, "-")
    }

    /// What the browser sends of it.
    pub fn sent(&self) -> SentCode {
        let mut sent = [0; SENT_CODE_LEN];
        sent.copy_from_slice(&self.0[..SENT_CODE_LEN]);
        SentCode(sent)
    }

    /// Its digits, in ASCII: the key of the number.
    pub const fn digits(&self) -> &[u8; PAIRING_CODE_LEN] {
        &self.0
    }
}

impl fmt::Debug for PairingCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PairingCode")
    }
}

impl Wire for PairingCode {
    fn to_cbor(&self) -> Cbor {
        Cbor::from(self.to_text().as_str())
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let text = String::from_cbor(value)?;
        Self::from_text(&text).ok_or(DecodeError::Invalid {
            type_name: "PairingCode",
            reason: "it is not that many digits",
        })
    }
}

/// What a browser sends of a pairing code. Its `Debug` leaves it out.
///
/// ```
/// use vilicus_proto::pairing::{PairingCode, SentCode};
///
/// let code = PairingCode::of(1_234_567_890).unwrap();
/// assert_eq!(SentCode::from_text("012-3456"), Some(code.sent()));
/// // A page that sends all of it is refused.
/// assert_eq!(SentCode::from_text("012-3456-7890"), None);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct SentCode([u8; SENT_CODE_LEN]);

impl SentCode {
    /// Reads what a browser sent. Spaces and hyphens do not count.
    pub fn from_text(text: &str) -> Option<Self> {
        digits(text)?.try_into().ok().map(Self)
    }

    /// Its text.
    pub fn to_text(&self) -> String {
        let (handle, secret) = self.0.split_at(HANDLE_LEN);
        grouped([handle, secret].into_iter(), "-")
    }

    /// Which pairing it names. It is no secret.
    pub fn handle(&self) -> &[u8] {
        &self.0[..HANDLE_LEN]
    }

    /// Its digits, in ASCII. A new device signs for them, as the context of its pairing
    /// ([`possession_bytes`](crate::signed::possession_bytes)). Nothing that is sent covers the rest of the code: whoever
    /// sees it would try all there are.
    pub const fn digits(&self) -> &[u8; SENT_CODE_LEN] {
        &self.0
    }
}

impl fmt::Debug for SentCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SentCode")
    }
}

/// The digits of `text`, whose spaces and hyphens do not count; `None` when it has anything else, or more than a person
/// types here.
fn digits(text: &str) -> Option<Vec<u8>> {
    if text.len() > 4 * PAIRING_NUMBER_LEN {
        return None;
    }
    let counts = |byte: &u8| !matches!(byte, b' ' | b'-');
    let digits: Vec<u8> = text.bytes().filter(counts).collect();
    digits.iter().all(u8::is_ascii_digit).then_some(digits)
}

fn grouped<'a>(groups: impl Iterator<Item = &'a [u8]>, between: &str) -> String {
    let groups: Vec<_> = groups.map(String::from_utf8_lossy).collect();
    groups.join(between)
}

/// What the number of the key `public_key` is the HMAC of, under the [digits](PairingCode::digits) of the code.
pub fn number_bytes(public_key: &[u8]) -> Vec<u8> {
    [NUMBER_DOMAIN.as_bytes(), public_key].concat()
}

/// The number that a browser shows for its key. It is no secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairingNumber(u64);

impl PairingNumber {
    /// That of the key whose [`number_bytes`] have this HMAC-SHA-256 under the code.
    pub fn of(mac: &[u8; SHA256_LEN]) -> Self {
        let [a, b, c, d, e, f, g, h, ..] = *mac;
        Self(u64::from_be_bytes([a, b, c, d, e, f, g, h]) % NUMBERS)
    }

    /// Reads what a person typed. Spaces and hyphens do not count, and every digit does.
    pub fn from_text(text: &str) -> Option<Self> {
        let digits = digits(text)?;
        if digits.len() != PAIRING_NUMBER_LEN {
            return None;
        }
        let value = |number, digit: u8| number * 10 + u64::from(digit - b'0');
        Some(Self(digits.into_iter().fold(0, value)))
    }

    /// Its text, for a person to compare.
    pub fn to_text(self) -> String {
        let digits = format!("{:0PAIRING_NUMBER_LEN$}", self.0);
        grouped(digits.as_bytes().chunks(GROUP_LEN), " ")
    }
}

impl Wire for PairingNumber {
    fn to_cbor(&self) -> Cbor {
        Cbor::from(self.to_text().as_str())
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let text = String::from_cbor(value)?;
        Self::from_text(&text).ok_or(DecodeError::Invalid {
            type_name: "PairingNumber",
            reason: "it is not that many digits",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{decode, encode};

    #[test]
    fn a_code_has_one_text_and_many_ways_to_type_it() {
        let last = PAIRING_CODES - 1;
        for (place, text) in [
            (0, "000-0000-0000"),
            (1_234_567_890, "012-3456-7890"),
            (last, "999-9999-9999"),
        ] {
            let code = PairingCode::of(place).expect("a code");
            assert_eq!(code.to_text(), text);
            let bare = text.replace('-', "");
            assert_eq!(code.digits().as_slice(), bare.as_bytes());
            let sent = code.sent();
            assert_eq!(sent.to_text(), text[..8]);
            assert_eq!(sent.digits().as_slice(), &bare.as_bytes()[..7]);
            assert_eq!(sent.handle(), &bare.as_bytes()[..3]);
            assert_eq!(SentCode::from_text(&bare[..7]), Some(sent));
            assert_eq!(SentCode::from_text(text), None);
            for typed in [text, &bare, &format!(" {} ", text.replace('-', " "))] {
                assert_eq!(PairingCode::from_text(typed), Some(code.clone()), "{typed}");
            }
            let bytes = encode(&code).expect("in the profile");
            assert_eq!(decode(&bytes), Ok(code));
        }
        assert_eq!(PairingCode::of(PAIRING_CODES), None);
        for other in [
            "",
            "012-3456-789",
            "012-3456-78901",
            "O12-3456-7890",
            "012.3456.7890",
            "\u{661}12-3456-7890",
        ] {
            assert_eq!(PairingCode::from_text(other), None, "{other}");
        }
        assert_eq!(PairingCode::from_text(&"-".repeat(10_000)), None);
    }

    /// AC2: the bytes written out by hand, and the first 64 bits of their HMAC for the number.
    #[test]
    fn the_number_of_a_key_is_this() {
        let by_hand = [&b"vilicus/v1/pair-number"[..], &[4; 65]].concat();
        assert_eq!(number_bytes(&[4; 65]), by_hand);

        let mut hash = [0xff; SHA256_LEN];
        hash[..8].copy_from_slice(&3_000_000_000_042_u64.to_be_bytes());
        let number = PairingNumber::of(&hash);
        assert_eq!(number.to_text(), "0000 0000 0042");
        assert_eq!(PairingNumber::from_text("000000000042"), Some(number));
        assert_eq!(PairingNumber::from_text(" 0000-0000 0042 "), Some(number));
        for other in [
            "",
            "42",
            "0000 0000 0043x",
            "0000 0000 0000 42",
            "000 0000 0042",
        ] {
            assert_eq!(PairingNumber::from_text(other), None, "{other}");
        }
        assert_ne!(PairingNumber::from_text("0000 0000 0043"), Some(number));
        let bytes = encode(&number).expect("in the profile");
        assert_eq!(decode(&bytes), Ok(number));
        // The highest that a hash has: 2^64 - 1 is 18446744 073709551615.
        let highest = PairingNumber::of(&[0xff; SHA256_LEN]);
        assert_eq!(highest.to_text(), "0737 0955 1615");
    }
}
