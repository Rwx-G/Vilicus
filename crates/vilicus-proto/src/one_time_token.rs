//! A token that whoever is at the host reads and somebody types into a browser: the bootstrap token (D32; Story
//! 8.2). The Core draws it, and says what it is good for and until when.
//!
//! # Its text
//!
//! 28 digits in groups of four, such as `7K3M-...`. The digits are the ten figures and the capital letters without
//! `I`, `L`, `O` and `U` (the alphabet of Crockford's base 32), so none is taken for another of them that way: a
//! reader takes `I` and `L` for `1`, and `O` for `0`. Case, spaces and hyphens do not count. The first 128 bits are
//! the token. The last 12 say what it leaves when it is divided by [`CHECK`], so that a digit that was misread, or two
//! that changed places, are told from a token that is not the right one. They come of the token, and make it no
//! easier to guess.

use core::fmt;

use crate::value::Cbor;
use crate::wire::{self, DecodeError, Wire};

/// Bytes of a token: 128 random bits.
pub const ONE_TIME_TOKEN_LEN: usize = 16;

/// The largest prime below 2^12.
const CHECK: u128 = 4093;

const DIGITS: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Digits of a text. A client is given it, to send nothing that cannot be a token.
pub(crate) const TEXT_LEN: usize = 28;

/// Those that hold bits of the token alone.
const HIGH_LEN: usize = 25;

/// Digits between two hyphens.
const GROUP_LEN: usize = 4;

/// Bits of a digit, and those of the token that share the last digits with the check.
const DIGIT_BITS: usize = 5;
const LOW_BITS: usize = 3;
const CHECK_BITS: usize = 12;

const _: () = assert!(
    HIGH_LEN * DIGIT_BITS + LOW_BITS == ONE_TIME_TOKEN_LEN * 8
        && LOW_BITS + CHECK_BITS == (TEXT_LEN - HIGH_LEN) * DIGIT_BITS
        && CHECK < 1 << CHECK_BITS
);

/// A token that is good once. Its `Debug` leaves it out.
///
/// ```
/// use vilicus_proto::one_time_token::OneTimeToken;
///
/// let token = OneTimeToken::from_bytes([0x5a; 16]);
/// let typed = token.to_text().to_lowercase().replace('-', " ");
/// assert_eq!(OneTimeToken::from_text(&typed), Some(token.clone()));
/// assert_eq!(format!("{token:?}"), "OneTimeToken");
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct OneTimeToken([u8; ONE_TIME_TOKEN_LEN]);

impl OneTimeToken {
    /// The one of these bytes, which the Core drew.
    pub const fn from_bytes(bytes: [u8; ONE_TIME_TOKEN_LEN]) -> Self {
        Self(bytes)
    }

    /// Its bytes, for the Core to hash.
    pub const fn as_bytes(&self) -> &[u8; ONE_TIME_TOKEN_LEN] {
        &self.0
    }

    /// Its text, for a person to read.
    pub fn to_text(&self) -> String {
        let number = u128::from_be_bytes(self.0);
        let high = number >> LOW_BITS;
        let low = ((number & ((1 << LOW_BITS) - 1)) << CHECK_BITS) | (number % CHECK);
        let digits = |number: u128, len: usize| {
            (0..len)
                .rev()
                .map(move |place| (number >> (place * DIGIT_BITS)) as usize % DIGITS.len())
        };
        let mut text = String::with_capacity(TEXT_LEN + TEXT_LEN / GROUP_LEN);
        for (place, digit) in digits(high, HIGH_LEN)
            .chain(digits(low, TEXT_LEN - HIGH_LEN))
            .enumerate()
        {
            if place > 0 && place % GROUP_LEN == 0 {
                text.push('-');
            }
            text.push(char::from(DIGITS[digit]));
        }
        text
    }

    /// Reads what a person typed; `None` when it is the text of no token.
    pub fn from_text(text: &str) -> Option<Self> {
        let typed = text
            .chars()
            .filter(|digit| !digit.is_whitespace() && *digit != '-');
        let (mut number, mut low, mut len) = (0_u128, 0_u128, 0);
        for digit in typed {
            let digit = value_of(digit)?;
            match len {
                0..HIGH_LEN => number = (number << DIGIT_BITS) | digit,
                HIGH_LEN..TEXT_LEN => low = (low << DIGIT_BITS) | digit,
                _ => return None,
            }
            len += 1;
        }
        number = (number << LOW_BITS) | (low >> CHECK_BITS);
        let is_whole = len == TEXT_LEN && low & ((1 << CHECK_BITS) - 1) == number % CHECK;
        is_whole.then(|| Self(number.to_be_bytes()))
    }
}

fn value_of(typed: char) -> Option<u128> {
    let digit = match typed.to_ascii_uppercase() {
        'I' | 'L' => b'1',
        'O' => b'0',
        other => u8::try_from(other).ok()?,
    };
    let place = DIGITS.iter().position(|one| *one == digit)?;
    u128::try_from(place).ok()
}

impl fmt::Debug for OneTimeToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("OneTimeToken")
    }
}

impl Wire for OneTimeToken {
    fn to_cbor(&self) -> Cbor {
        Cbor::Bytes(self.0.to_vec())
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        wire::fixed_bytes::<ONE_TIME_TOKEN_LEN>(value, "a one-time token").map(Self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tokens that differ in every part, the first and the last there are among them.
    fn tokens() -> impl Iterator<Item = OneTimeToken> {
        let spread = (0..64_u128)
            .map(|index| (index + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835));
        [0, 1, 7, 8, CHECK, u128::MAX]
            .into_iter()
            .chain(spread)
            .map(|number| OneTimeToken::from_bytes(number.to_be_bytes()))
    }

    fn digits_of(token: &OneTimeToken) -> Vec<u8> {
        token.to_text().replace('-', "").into_bytes()
    }

    fn read(digits: &[u8]) -> Option<OneTimeToken> {
        OneTimeToken::from_text(core::str::from_utf8(digits).expect("ASCII"))
    }

    /// Computed with Python: `divmod` on the number, in base 32.
    #[test]
    fn a_token_has_a_known_text() {
        let token = OneTimeToken::from_bytes(core::array::from_fn(|index| index as u8));
        assert_eq!(token.to_text(), "000G-40R4-0M30-E209-185G-R38E-1XHC");
    }

    #[test]
    fn a_token_is_read_back_however_it_is_typed() {
        for token in tokens() {
            let text = token.to_text();
            let groups: Vec<&str> = text.split('-').collect();
            assert!(
                groups.iter().all(|group| group.len() == GROUP_LEN),
                "{text}"
            );
            assert_eq!(groups.len() * GROUP_LEN, TEXT_LEN);
            for typed in [
                text.clone(),
                text.to_lowercase(),
                text.replace('-', ""),
                format!(" {}\n", text.replace('-', "  ")),
                text.replace('0', "O").replace('1', "l"),
                text.replace('0', "o").replace('1', "I"),
            ] {
                assert_eq!(
                    OneTimeToken::from_text(&typed).as_ref(),
                    Some(&token),
                    "{typed}"
                );
            }
        }
    }

    /// The mistakes of who copies by hand: one digit for another, and two that changed places.
    #[test]
    fn a_text_with_one_mistake_is_of_no_token() {
        for token in tokens() {
            let right = digits_of(&token);
            for place in 0..right.len() {
                for other in DIGITS.iter().filter(|other| **other != right[place]) {
                    let mut wrong = right.clone();
                    wrong[place] = *other;
                    assert_eq!(read(&wrong), None, "{}", token.to_text());
                }
                if place > 0 && right[place - 1] != right[place] {
                    let mut wrong = right.clone();
                    wrong.swap(place - 1, place);
                    assert_eq!(read(&wrong), None, "{}", token.to_text());
                }
            }
        }
    }

    #[test]
    fn what_is_no_text_of_a_token_is_refused() {
        let text = OneTimeToken::from_bytes([7; 16]).to_text();
        let longer = format!("{text}0");
        let long = "0".repeat(1 << 16);
        for other in [
            "",
            "-",
            &text[1..],
            &longer,
            &long,
            &text.replacen(&text[..1], "U", 1),
            &text.replacen(&text[..1], "\u{e9}", 1),
            &text.replacen(&text[..1], "_", 1),
        ] {
            assert_eq!(OneTimeToken::from_text(other), None, "{other}");
        }
    }

    #[test]
    fn a_token_is_of_its_length_on_the_wire_and_not_printed() {
        for len in 0..=ONE_TIME_TOKEN_LEN + 1 {
            let read = OneTimeToken::from_cbor(&Cbor::Bytes(vec![7; len]));
            assert_eq!(read.is_ok(), len == ONE_TIME_TOKEN_LEN, "{len}");
        }
        let shown = format!("{:?}", Some(OneTimeToken::from_bytes([0xc9; 16])));
        assert_eq!(shown, "Some(OneTimeToken)");
    }
}
