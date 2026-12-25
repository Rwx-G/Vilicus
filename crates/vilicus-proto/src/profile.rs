//! The canonical CBOR profile of D130 on top of `minicbor` (spine AD-13).
//!
//! `minicbor` is a plain CBOR library: it accepts any head length, any map key order, duplicate
//! keys, tags, floats and every simple value, and knows nothing of NFC. It reads the items and
//! writes them; every rule of the canonical form is enforced here, and each has its own refusal
//! ([`Rejection`], [`Deviation`]) and its own test:
//!
//! - before anything is built, by the head walk of [`scan_heads`], without recursion: complete
//!   items, definite lengths, no reserved head, no float, no tag outside [`LISTED_TAGS`], at most
//!   [`MAX_DEPTH`] levels, one item and nothing after it, and the caller's item bound;
//! - while the items are read: heads in the shortest form, UTF-8, NFC text, simple values limited
//!   to false, true and null, map keys in bytewise order of their encodings and without a
//!   duplicate;
//! - on the value read, and on encode: integers within [-2^63, 2^64 - 1], NFC text, the nesting
//!   bound; and map construction refuses a key equal to an earlier one (Story 1.9, finding 7);
//! - last, on decode: the value encodes back to exactly the bytes it was read from.
//!
//! The value type ([`Cbor`]) has no float and no tag, so the encoder cannot meet one.
//!
//! It comes from `spikes/canonical-cbor/src/profile.rs`, which sits on `dcbor`, a library that
//! enforces most of these rules itself. The format is the same to the byte: the encodings, the
//! verdicts and the rejection messages are all in the E19 vector files, which
//! `tests/canonical_vectors.rs` regenerates and compares byte for byte.

use core::fmt;

use minicbor::{Decoder, Encoder};
use unicode_normalization::is_nfc;

use crate::value::{Cbor, Map};

/// Most arrays, maps and tags an item may sit in, counting itself when it is one.
///
/// Items are read recursively, so a deeply nested frame would exhaust the stack; the bound is
/// checked by [`scan_heads`], which does not recurse, before any item is read.
pub const MAX_DEPTH: usize = 32;

/// Tags a canonical value may carry. Empty (D130): no Vilicus type needs one.
pub const LISTED_TAGS: &[u64] = &[];

// Listing a tag needs a variant of `Cbor` to hold it; until then the decoder refuses every tag.
const _: () = assert!(LISTED_TAGS.is_empty());

/// Smallest integer the profile allows, -2^63.
pub const INT_MIN: i128 = i64::MIN as i128;

/// Largest integer the profile allows, 2^64 - 1.
pub const INT_MAX: i128 = u64::MAX as i128;

/// Unicode version of the NFC tables the canonical form is checked against, as
/// `(major, minor, update)`. It comes from the exactly pinned `unicode-normalization`; a change is
/// a change of the canonical format (D130).
pub const UNICODE_VERSION: (u8, u8, u8) = unicode_normalization::UNICODE_VERSION;

/// Why the profile refuses an input or a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    /// Truncated input, reserved additional information, or an indefinite length.
    Malformed(&'static str),
    /// Bytes after the first item.
    TrailingBytes,
    /// More than [`MAX_DEPTH`] nested arrays, maps or tags.
    TooDeep,
    /// A tag outside [`LISTED_TAGS`].
    UnlistedTag(u64),
    /// Well-formed, but not the deterministic encoding of a value of the profile.
    NotDeterministic(Deviation),
    /// A floating-point value.
    Float,
    /// A negative integer below -2^63, outside the dCBOR integer range.
    NegativeOutOfRange,
    /// Text not in NFC in a value to encode, refused rather than normalized silently.
    NonNfcText,
    /// A map key equal to an earlier one, in a map under construction.
    DuplicateKey,
    /// Read as a value whose encoding differs from the input.
    NotRoundTrip,
    /// More data items than the caller's bound ([`decode_with_max_items`]).
    TooManyItems(usize),
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(what) => write!(f, "malformed: {what}"),
            Self::TrailingBytes => write!(f, "bytes after the first item"),
            Self::TooDeep => write!(f, "more than {MAX_DEPTH} nested arrays, maps or tags"),
            Self::UnlistedTag(tag) => write!(f, "unlisted tag {tag}"),
            Self::NotDeterministic(error) => write!(f, "not deterministic: {error}"),
            Self::Float => write!(f, "floating-point value"),
            Self::NegativeOutOfRange => write!(f, "negative integer below -2^63"),
            Self::NonNfcText => write!(f, "text not in Unicode Normalization Form C"),
            Self::DuplicateKey => write!(f, "duplicate map key"),
            Self::NotRoundTrip => write!(f, "re-encoding differs from the input"),
            Self::TooManyItems(max) => write!(f, "more than {max} data items"),
        }
    }
}

impl std::error::Error for Rejection {}

impl From<Deviation> for Rejection {
    fn from(deviation: Deviation) -> Self {
        Self::NotDeterministic(deviation)
    }
}

/// How a well-formed input departs from the deterministic encoding.
///
/// The messages are those of `dcbor` 0.25.2, under which the E19 vectors were written: `fuzz.json`
/// carries them as the reason of each verdict, and the vector files do not change (D130).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deviation {
    /// An integer, a length, a tag or a simple value whose head is longer than needed.
    LongHead,
    /// A simple value other than false, true and null.
    InvalidSimple,
    /// Text that is not UTF-8.
    InvalidUtf8(core::str::Utf8Error),
    /// Text not in NFC.
    NonNfcText,
    /// A map key equal to an earlier one of the same map.
    DuplicateKey,
    /// A map key that sorts before the one it follows.
    MisorderedKey,
}

impl fmt::Display for Deviation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LongHead => f.write_str("a CBOR numeric value was encoded in non-canonical form"),
            Self::InvalidSimple => f.write_str("an invalid CBOR simple value was encountered"),
            // U+2011, the hyphen of the message the vectors carry.
            Self::InvalidUtf8(error) => write!(f, "invalid UTF\u{2011}8 string: {error}"),
            Self::NonNfcText => f.write_str(
                "a CBOR string was not encoded in Unicode Canonical Normalization Form C",
            ),
            Self::DuplicateKey => f.write_str("the decoded CBOR map has a duplicate key"),
            Self::MisorderedKey => {
                f.write_str("the decoded CBOR map has keys that are not in canonical order")
            }
        }
    }
}

/// Decodes canonical bytes, refusing anything outside the profile: the head walk of
/// [`scan_heads`] first, then the items one by one, then [`check_value`], then
/// [`require_round_trip`].
///
/// The profile bounds nesting, not the number of items: bytes read from a socket go through
/// [`decode_with_max_items`], with the bound of the socket kind ([`crate::frame`]).
pub fn decode(bytes: &[u8]) -> Result<Cbor, Rejection> {
    decode_with_max_items(bytes, usize::MAX)
}

/// [`decode`], also refusing in the head walk, before anything is built, an input of more than
/// `max_items` data items. Every item counts once: the top-level item, each array element,
/// each map key and each map value.
pub fn decode_with_max_items(bytes: &[u8], max_items: usize) -> Result<Cbor, Rejection> {
    scan_heads_with(bytes, LISTED_TAGS, max_items)?;
    decode_scanned(bytes)
}

/// The stages of [`decode`] after the head walk.
fn decode_scanned(bytes: &[u8]) -> Result<Cbor, Rejection> {
    let value = read_item(&mut Decoder::new(bytes), 0)?;
    check_value(&value)?;
    require_round_trip(&value, bytes)?;
    Ok(value)
}

/// Reads the item at the decoder's position, which `enclosing` containers hold. `minicbor` reads
/// the bytes; the rules it does not know are checked around it. It runs after the head walk, and
/// still takes nothing from it for granted: it stops at the nesting bound, refuses a float and a
/// tag, and grows its vectors as items arrive, never from a declared length.
fn read_item(decoder: &mut Decoder<'_>, enclosing: usize) -> Result<Cbor, Rejection> {
    let head = read_head(decoder.input(), decoder.position())?;
    if head.major == 7 && head.width >= 2 {
        return Err(Rejection::Float);
    }
    require_shortest(&head)?;
    match head.major {
        0 => Ok(Cbor::Unsigned(decoder.u64().map_err(unreadable)?)),
        1 => {
            let number = i128::from(decoder.int().map_err(unreadable)?);
            u64::try_from(-1 - number)
                .map(Cbor::Negative)
                .map_err(|_| Rejection::NegativeOutOfRange)
        }
        2 => Ok(Cbor::Bytes(decoder.bytes().map_err(unreadable)?.to_vec())),
        3 => {
            let content = usize::try_from(head.argument)
                .ok()
                .and_then(|length| head.next.checked_add(length))
                .and_then(|end| decoder.input().get(head.next..end))
                .ok_or(PAST_THE_INPUT)?;
            let text = core::str::from_utf8(content).map_err(Deviation::InvalidUtf8)?;
            if !is_nfc(text) {
                return Err(Deviation::NonNfcText.into());
            }
            Ok(Cbor::from(decoder.str().map_err(unreadable)?))
        }
        4 => {
            enter(enclosing)?;
            let length = decoder.array().map_err(unreadable)?.ok_or(INDEFINITE)?;
            let mut items = Vec::new();
            for _ in 0..length {
                items.push(read_item(decoder, enclosing + 1)?);
            }
            Ok(Cbor::Array(items))
        }
        5 => {
            enter(enclosing)?;
            let length = decoder.map().map_err(unreadable)?.ok_or(INDEFINITE)?;
            let mut map = Map::new();
            for _ in 0..length {
                let key = read_item(decoder, enclosing + 1)?;
                let value = read_item(decoder, enclosing + 1)?;
                append_in_order(&mut map, key, value)?;
            }
            Ok(Cbor::Map(map))
        }
        6 => Err(Rejection::UnlistedTag(head.argument)),
        _ => match head.argument {
            20 | 21 => Ok(Cbor::Bool(decoder.bool().map_err(unreadable)?)),
            22 => {
                decoder.null().map_err(unreadable)?;
                Ok(Cbor::Null)
            }
            _ => Err(Deviation::InvalidSimple.into()),
        },
    }
}

/// Refuses a head longer than its argument needs, which `minicbor` accepts.
fn require_shortest(head: &Head) -> Result<(), Deviation> {
    let shortest = match head.argument {
        0..=23 => 0,
        24..=0xff => 1,
        0x100..=0xffff => 2,
        0x1_0000..=0xffff_ffff => 4,
        _ => 8,
    };
    if head.width == shortest {
        Ok(())
    } else {
        Err(Deviation::LongHead)
    }
}

/// Adds an entry read from the input, whose key must sort after every earlier one.
fn append_in_order(map: &mut Map, key: Cbor, value: Cbor) -> Result<(), Deviation> {
    if map.contains_key(&key) {
        return Err(Deviation::DuplicateKey);
    }
    if map.last_key().is_some_and(|last| *last > key) {
        return Err(Deviation::MisorderedKey);
    }
    map.insert_new(key, value);
    Ok(())
}

/// An item `minicbor` refuses although the checks before it passed: no input is known to reach
/// this, and it fails closed.
fn unreadable(_: minicbor::decode::Error) -> Rejection {
    Rejection::Malformed("an item the CBOR decoder refuses")
}

/// Refuses a decoded value whose encoding differs from the bytes it came from.
///
/// This is the backstop that makes canonicality hold whatever gap the rules above or `minicbor`
/// have: two byte strings never decode to one value.
pub fn require_round_trip(value: &Cbor, bytes: &[u8]) -> Result<(), Rejection> {
    // The capacity is what the input holds, so a large message is not copied into a larger buffer.
    if write(value, bytes.len())? == bytes {
        Ok(())
    } else {
        Err(Rejection::NotRoundTrip)
    }
}

/// Encodes a value the Core built, refusing it if the profile does not allow it.
pub fn encode(value: &Cbor) -> Result<Vec<u8>, Rejection> {
    check_value(value)?;
    write(value, 0)
}

fn write(value: &Cbor, capacity: usize) -> Result<Vec<u8>, Rejection> {
    let mut encoder = Encoder::new(Vec::with_capacity(capacity));
    write_item(&mut encoder, value)?;
    Ok(encoder.into_writer())
}

/// Writes a checked value. `minicbor` writes every head in its shortest form and only definite
/// lengths through these calls; a [`Map`] holds its entries in canonical order.
fn write_item(encoder: &mut Encoder<Vec<u8>>, value: &Cbor) -> Result<(), Rejection> {
    match value {
        Cbor::Unsigned(number) => encoder.u64(*number),
        Cbor::Negative(magnitude) => {
            let magnitude = i64::try_from(*magnitude).map_err(|_| Rejection::NegativeOutOfRange)?;
            encoder.i64(-1 - magnitude)
        }
        Cbor::Bytes(bytes) => encoder.bytes(bytes),
        Cbor::Text(text) => encoder.str(text),
        Cbor::Array(items) => {
            encoder.array(items.len() as u64).map_err(unwritable)?;
            return items.iter().try_for_each(|item| write_item(encoder, item));
        }
        Cbor::Map(map) => {
            encoder.map(map.len() as u64).map_err(unwritable)?;
            return map.iter().try_for_each(|(key, item)| {
                write_item(encoder, key)?;
                write_item(encoder, item)
            });
        }
        Cbor::Bool(value) => encoder.bool(*value),
        Cbor::Null => encoder.null(),
    }
    .map(|_| ())
    .map_err(unwritable)
}

/// Writing to a vector cannot fail; `minicbor`'s error type does not say so.
fn unwritable(_: minicbor::encode::Error<core::convert::Infallible>) -> Rejection {
    Rejection::Malformed("a value the CBOR encoder refuses")
}

/// Inserts into a map under construction, refusing a key the profile does not allow and a key
/// equal to an earlier one. Keys that differ only before normalization never collapse: the one
/// not in NFC is refused.
pub fn insert_unique(map: &mut Map, key: Cbor, value: Cbor) -> Result<(), Rejection> {
    check_value(&key)?;
    if map.insert_new(key, value) {
        Ok(())
    } else {
        Err(Rejection::DuplicateKey)
    }
}

/// Checks the profile rules the type of a value does not carry: the integer range, NFC text and
/// the nesting bound.
pub fn check_value(value: &Cbor) -> Result<(), Rejection> {
    check_value_at(value, 0)
}

fn check_value_at(value: &Cbor, enclosing: usize) -> Result<(), Rejection> {
    match value {
        Cbor::Unsigned(_) | Cbor::Bytes(_) | Cbor::Bool(_) | Cbor::Null => Ok(()),
        Cbor::Text(text) => {
            if is_nfc(text) {
                Ok(())
            } else {
                Err(Rejection::NonNfcText)
            }
        }
        Cbor::Negative(magnitude) => {
            if *magnitude > i64::MAX.unsigned_abs() {
                Err(Rejection::NegativeOutOfRange)
            } else {
                Ok(())
            }
        }
        Cbor::Array(items) => {
            enter(enclosing)?;
            items
                .iter()
                .try_for_each(|item| check_value_at(item, enclosing + 1))
        }
        Cbor::Map(map) => {
            enter(enclosing)?;
            map.iter().try_for_each(|(key, item)| {
                check_value_at(key, enclosing + 1)?;
                check_value_at(item, enclosing + 1)
            })
        }
    }
}

fn enter(enclosing: usize) -> Result<(), Rejection> {
    if enclosing + 1 > MAX_DEPTH {
        Err(Rejection::TooDeep)
    } else {
        Ok(())
    }
}

/// Walks the item heads without recursion and refuses, before any recursive decoding, an input
/// nested deeper than [`MAX_DEPTH`], carrying an unlisted tag or a float, or followed by trailing
/// bytes. Every refusal here is also a refusal of the full profile.
pub fn scan_heads(bytes: &[u8]) -> Result<(), Rejection> {
    scan_heads_with(bytes, LISTED_TAGS, usize::MAX)
}

/// [`scan_heads`], refusing more than `max_items` data items.
pub(crate) fn scan_items(bytes: &[u8], max_items: usize) -> Result<(), Rejection> {
    scan_heads_with(bytes, LISTED_TAGS, max_items)
}

fn scan_heads_with(bytes: &[u8], listed: &[u64], max_items: usize) -> Result<(), Rejection> {
    // Items still expected in each open container; the bottom entry stands for the root.
    let mut expected: Vec<u64> = vec![1];
    let mut pos = 0usize;
    let mut items = 0usize;
    while let Some(&remaining) = expected.last() {
        if remaining == 0 {
            expected.pop();
            continue;
        }
        let top = expected.len() - 1;
        expected[top] = remaining - 1;
        items += 1;
        if items > max_items {
            return Err(Rejection::TooManyItems(max_items));
        }
        let head = read_head(bytes, pos)?;
        pos = head.next;
        match head.major {
            0 | 1 => {}
            2 | 3 => {
                pos = usize::try_from(head.argument)
                    .ok()
                    .and_then(|length| pos.checked_add(length))
                    .filter(|end| *end <= bytes.len())
                    .ok_or(PAST_THE_INPUT)?;
            }
            4..=6 => {
                if head.major == 6 && !listed.contains(&head.argument) {
                    return Err(Rejection::UnlistedTag(head.argument));
                }
                // `expected` holds the root entry, so its length is the depth of the new item.
                if expected.len() > MAX_DEPTH {
                    return Err(Rejection::TooDeep);
                }
                let items = match head.major {
                    4 => Some(head.argument),
                    5 => head.argument.checked_mul(2),
                    // A tag is a level holding exactly one item.
                    _ => Some(1),
                };
                expected.push(items.ok_or(Rejection::Malformed("map length overflows"))?);
            }
            7 if head.width >= 2 => return Err(Rejection::Float),
            _ => {}
        }
    }
    if pos != bytes.len() {
        return Err(Rejection::TrailingBytes);
    }
    Ok(())
}

const PAST_THE_INPUT: Rejection = Rejection::Malformed("string runs past the input");
const INDEFINITE: Rejection = Rejection::Malformed("indefinite length or break");

/// The major type and the argument of the head at `position`, in its shortest form, which moves `position` past
/// it: `None` for any other. For the decoder of [`webauthn`](crate::webauthn), whose form is not this profile's.
pub(crate) fn shortest_head(bytes: &[u8], position: &mut usize) -> Option<(u8, u64)> {
    let head = read_head(bytes, *position).ok()?;
    require_shortest(&head).ok()?;
    *position = head.next;
    Some((head.major, head.argument))
}

struct Head {
    major: u8,
    width: usize,
    argument: u64,
    next: usize,
}

fn read_head(bytes: &[u8], pos: usize) -> Result<Head, Rejection> {
    let initial = *bytes
        .get(pos)
        .ok_or(Rejection::Malformed("input ends before an item"))?;
    let major = initial >> 5;
    let additional = initial & 0x1f;
    let width = match additional {
        0..=23 => 0,
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        31 => return Err(INDEFINITE),
        _ => return Err(Rejection::Malformed("reserved additional information")),
    };
    let start = pos + 1;
    let argument_bytes = bytes
        .get(start..start + width)
        .ok_or(Rejection::Malformed("input ends inside a head"))?;
    let argument = if width == 0 {
        u64::from(additional)
    } else {
        argument_bytes
            .iter()
            .fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte))
    };
    Ok(Head {
        major,
        width,
        argument,
        next: start + width,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested_arrays(depth: usize) -> Vec<u8> {
        let mut bytes = vec![0x81; depth - 1];
        bytes.push(0x80);
        bytes
    }

    #[test]
    fn depth_bound_is_inclusive() {
        assert!(decode(&nested_arrays(MAX_DEPTH)).is_ok());
        assert_eq!(
            decode(&nested_arrays(MAX_DEPTH + 1)),
            Err(Rejection::TooDeep)
        );
    }

    #[test]
    fn listed_tags_count_toward_depth() {
        // A test-only listed tag: tag 1 around tag 1 ... around 0.
        let listed = [1u64];
        let mut within = vec![0xc1u8; MAX_DEPTH];
        within.push(0x00);
        assert_eq!(scan_heads_with(&within, &listed, usize::MAX), Ok(()));
        let mut over = vec![0xc1u8; MAX_DEPTH + 1];
        over.push(0x00);
        assert_eq!(
            scan_heads_with(&over, &listed, usize::MAX),
            Err(Rejection::TooDeep)
        );
    }

    #[test]
    fn the_item_bound_counts_every_item_and_is_inclusive() {
        // [0, {1: 2}]: the array, its two elements, and the map's key and value.
        let bytes = [0x82, 0x00, 0xa1, 0x01, 0x02];
        assert!(decode_with_max_items(&bytes, 5).is_ok());
        assert_eq!(
            decode_with_max_items(&bytes, 4),
            Err(Rejection::TooManyItems(4))
        );
        // An array head declaring 2^32 elements is refused once the bound is passed, without
        // waiting for the end of the input.
        let mut huge = vec![0x9a, 0xff, 0xff, 0xff, 0xff];
        huge.extend(std::iter::repeat_n(0x00, 10));
        assert_eq!(
            decode_with_max_items(&huge, 8),
            Err(Rejection::TooManyItems(8))
        );
    }

    fn deviation(bytes: &[u8]) -> Deviation {
        match decode(bytes) {
            Err(Rejection::NotDeterministic(deviation)) => deviation,
            other => panic!("{bytes:02x?}: {other:?}"),
        }
    }

    /// For each major type with an argument that is a number, and each argument at the end of a
    /// head length, the shortest head is accepted and every longer one refused.
    #[test]
    fn integers_and_lengths_are_accepted_in_their_shortest_head_only() {
        let ends = [(0u64, 0usize), (23, 0), (24, 1), (255, 1), (256, 2)];
        let long_ends = [
            (65_535u64, 2usize),
            (65_536, 4),
            (u64::from(u32::MAX), 4),
            (1 << 32, 8),
            (i64::MAX as u64, 8),
        ];
        let item = |major: u8, argument: u64, width: usize| {
            let additional = match width {
                0 => argument as u8,
                1 => 24,
                2 => 25,
                4 => 26,
                _ => 27,
            };
            let mut bytes = vec![(major << 5) | additional];
            bytes.extend_from_slice(&argument.to_be_bytes()[8 - width..]);
            match major {
                2..=4 => bytes.extend(std::iter::repeat_n(0x00, argument as usize)),
                5 => {
                    for key in 0..argument {
                        let key = encode(&Cbor::Unsigned(key)).expect("integer");
                        bytes.extend(key);
                        bytes.push(0x00);
                    }
                }
                _ => {}
            }
            bytes
        };
        for major in 0..=5u8 {
            let long = if major <= 1 { &long_ends[..] } else { &[] };
            for (argument, shortest) in ends.iter().chain(long).copied() {
                assert!(decode(&item(major, argument, shortest)).is_ok());
                for width in [1usize, 2, 4, 8].into_iter().filter(|w| *w > shortest) {
                    assert_eq!(
                        deviation(&item(major, argument, width)),
                        Deviation::LongHead,
                        "major type {major}, {argument} in {width} bytes"
                    );
                }
            }
        }
    }

    #[test]
    fn indefinite_lengths_and_reserved_heads_are_refused() {
        for bytes in [
            &[0x5f, 0x41, 0x01, 0xff][..],
            &[0x7f, 0x61, 0x61, 0xff],
            &[0x9f, 0x01, 0xff],
            &[0xbf, 0x00, 0x00, 0xff],
            &[0xff],
        ] {
            assert_eq!(decode(bytes), Err(INDEFINITE), "{bytes:02x?}");
            assert_eq!(decode_scanned(bytes), Err(INDEFINITE), "{bytes:02x?}");
        }
        for major in 0..=7u8 {
            for additional in 28..=30u8 {
                assert_eq!(
                    decode(&[(major << 5) | additional]),
                    Err(Rejection::Malformed("reserved additional information"))
                );
            }
        }
    }

    #[test]
    fn map_keys_are_in_bytewise_order_of_their_encodings() {
        // 24 is 0x18 0x18 and -1 is 0x20: 24 sorts first bytewise, -1 first by length.
        assert!(decode(&[0xa2, 0x18, 0x18, 0x00, 0x20, 0x00]).is_ok());
        let length_first = [0xa2, 0x20, 0x00, 0x18, 0x18, 0x00];
        assert_eq!(deviation(&length_first), Deviation::MisorderedKey);
        // "b" is shorter than "aa", so it sorts first.
        assert!(decode(&[0xa2, 0x61, b'b', 0x00, 0x62, b'a', b'a', 0x00]).is_ok());
        assert_eq!(
            deviation(&[0xa2, 0x62, b'a', b'a', 0x00, 0x61, b'b', 0x00]),
            Deviation::MisorderedKey
        );
        // In a nested map and in a map that is itself a key.
        let nested = [&[0x81][..], &length_first].concat();
        assert_eq!(deviation(&nested), Deviation::MisorderedKey);
        let as_key = [&[0xa1][..], &length_first, &[0x00]].concat();
        assert_eq!(deviation(&as_key), Deviation::MisorderedKey);
    }

    #[test]
    fn map_keys_are_unique() {
        assert_eq!(
            deviation(&[0xa2, 0x00, 0x00, 0x00, 0x01]),
            Deviation::DuplicateKey
        );
        // Equal to an earlier key that is not the last one: still a duplicate.
        assert_eq!(
            deviation(&[0xa3, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]),
            Deviation::DuplicateKey
        );
        // Equal keys with equal values are a duplicate too.
        assert_eq!(
            deviation(&[0xa2, 0x81, 0x00, 0x00, 0x81, 0x00, 0x00]),
            Deviation::DuplicateKey
        );
    }

    #[test]
    fn text_is_utf8() {
        for (content, valid_up_to) in [
            (&b"\xc0\x80"[..], 0),
            (b"\xed\xa0\x80", 0),
            (b"\xf4\x90\x80\x80", 0),
            (b"ab\xff", 2),
            (b"a\xe2\x82", 1),
        ] {
            let bytes = [&[0x60 | content.len() as u8][..], content].concat();
            match deviation(&bytes) {
                Deviation::InvalidUtf8(error) => assert_eq!(error.valid_up_to(), valid_up_to),
                other => panic!("{content:02x?}: {other:?}"),
            }
        }
    }

    #[test]
    fn only_false_true_and_null_are_simple_values() {
        assert_eq!(decode(&[0xf4]), Ok(Cbor::Bool(false)));
        assert_eq!(decode(&[0xf5]), Ok(Cbor::Bool(true)));
        assert_eq!(decode(&[0xf6]), Ok(Cbor::Null));
        for simple in (0..20u8).chain([23]) {
            assert_eq!(deviation(&[0xe0 | simple]), Deviation::InvalidSimple);
        }
        for simple in 24..=255u8 {
            assert_eq!(deviation(&[0xf8, simple]), Deviation::InvalidSimple);
        }
        for simple in 0..24u8 {
            assert_eq!(deviation(&[0xf8, simple]), Deviation::LongHead);
        }
    }

    #[test]
    fn every_float_and_every_tag_is_refused_by_both_stages() {
        // 1.5 as a half, 2^32 as a single, 2^63 + 2048 as a double (Story 1.9, finding 1), NaN.
        for bytes in [
            &[0xf9, 0x3e, 0x00][..],
            &[0xfa, 0x4f, 0x80, 0, 0],
            &[0xfb, 0x43, 0xe0, 0, 0, 0, 0, 0, 1],
            &[0xf9, 0x7e, 0x00],
        ] {
            assert_eq!(scan_heads(bytes), Err(Rejection::Float));
            assert_eq!(decode_scanned(bytes), Err(Rejection::Float));
        }
        for (bytes, tag) in [
            (&[0xc0, 0x00][..], 0),
            (&[0xd8, 0x18, 0x41, 0x00], 24),
            (&[0xd9, 0xd9, 0xf7, 0x00], 55_799),
        ] {
            assert_eq!(scan_heads(bytes), Err(Rejection::UnlistedTag(tag)));
            assert_eq!(decode_scanned(bytes), Err(Rejection::UnlistedTag(tag)));
        }
    }

    /// The rules the head walk owns hold in the stages after it too, so a gap in one is not a gap
    /// in the profile: truncated input, nesting, and, by the round-trip comparison alone, bytes
    /// after the item.
    #[test]
    fn the_stages_after_the_head_walk_refuse_what_it_refuses() {
        assert_eq!(
            decode_scanned(&nested_arrays(MAX_DEPTH)).map(|_| ()),
            Ok(())
        );
        // The reader itself stops there, before the check of the value it returns.
        let read = |bytes: &[u8]| read_item(&mut Decoder::new(bytes), 0);
        assert_eq!(read(&nested_arrays(MAX_DEPTH + 1)), Err(Rejection::TooDeep));
        let mut maps = [0xa1u8, 0x00].repeat(MAX_DEPTH);
        maps.push(0xa0);
        assert_eq!(read(&maps), Err(Rejection::TooDeep));
        for truncated in [
            &[][..],
            &[0x19, 0x01],
            &[0x43, 0x01, 0x02],
            &[0x63, 0x61, 0x61],
            &[0x82, 0x01],
            &[0xa1, 0x00],
            // Lengths no input holds: refused without reserving anything for them.
            &[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            &[0x7b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            &[0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ] {
            assert!(
                matches!(decode_scanned(truncated), Err(Rejection::Malformed(_))),
                "{truncated:02x?}"
            );
            assert!(
                matches!(decode(truncated), Err(Rejection::Malformed(_))),
                "{truncated:02x?}"
            );
        }
        assert_eq!(decode_scanned(&[0x00, 0x00]), Err(Rejection::NotRoundTrip));
    }

    #[test]
    fn trailing_bytes_are_refused_by_the_scan() {
        let mut bytes = vec![0x00];
        bytes.extend(std::iter::repeat_n(0x81, 100_000));
        assert_eq!(scan_heads(&bytes), Err(Rejection::TrailingBytes));
        assert_eq!(decode(&bytes), Err(Rejection::TrailingBytes));
    }

    #[test]
    fn round_trip_comparison_refuses_other_bytes_than_the_value_encodes_to() {
        let value = Cbor::Unsigned(1);
        assert_eq!(require_round_trip(&value, &[0x01]), Ok(()));
        assert_eq!(
            require_round_trip(&value, &[0x18, 0x01]),
            Err(Rejection::NotRoundTrip)
        );
    }

    #[test]
    fn encode_refuses_values_outside_the_profile() {
        let mut deep = Cbor::Array(vec![]);
        for _ in 0..MAX_DEPTH {
            deep = Cbor::Array(vec![deep]);
        }
        assert_eq!(encode(&deep), Err(Rejection::TooDeep));
        let mut deep = Cbor::Map(Map::new());
        for _ in 0..MAX_DEPTH {
            let mut map = Map::new();
            insert_unique(&mut map, Cbor::Null, deep).expect("one key");
            deep = Cbor::Map(map);
        }
        assert_eq!(encode(&deep), Err(Rejection::TooDeep));
        assert_eq!(
            encode(&Cbor::from("cafe\u{301}")),
            Err(Rejection::NonNfcText)
        );
        let below = Cbor::Negative(i64::MAX.unsigned_abs() + 1);
        assert_eq!(check_value(&below), Err(Rejection::NegativeOutOfRange));
        assert_eq!(encode(&below), Err(Rejection::NegativeOutOfRange));
    }

    /// AC6, third defect: a library that normalizes keys silently would make these two one entry,
    /// and what is signed would differ from what was built.
    #[test]
    fn keys_equal_after_nfc_do_not_collapse_silently() {
        let mut map = Map::new();
        let composed = Cbor::from("caf\u{e9}");
        assert_eq!(
            insert_unique(&mut map, composed.clone(), Cbor::Unsigned(1)),
            Ok(())
        );
        assert_eq!(
            insert_unique(&mut map, Cbor::from("cafe\u{301}"), Cbor::Unsigned(2)),
            Err(Rejection::NonNfcText)
        );
        assert_eq!(
            insert_unique(&mut map, composed.clone(), Cbor::Unsigned(3)),
            Err(Rejection::DuplicateKey)
        );
        assert_eq!(
            map.iter().collect::<Vec<_>>(),
            [(&composed, &Cbor::Unsigned(1))]
        );
    }

    /// AC6, second defect: an unbounded recursive decoder overflows the stack on 10 000 nested
    /// arrays. The head walk refuses them, and far deeper inputs, without recursion: this runs on
    /// a 64 KiB stack.
    #[test]
    fn deep_input_is_refused_without_recursion() {
        let refused = std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(|| {
                let arrays = vec![0x81; 10_000];
                let deepest = vec![0x81; 4 * 1024 * 1024];
                let tags = [0xc0u8].repeat(4 * 1024 * 1024);
                (decode(&arrays), decode(&deepest), decode(&tags))
            })
            .expect("thread")
            .join()
            .expect("no stack overflow");
        assert_eq!(refused.0, Err(Rejection::TooDeep));
        assert_eq!(refused.1, Err(Rejection::TooDeep));
        assert_eq!(refused.2, Err(Rejection::UnlistedTag(0)));
    }

    #[test]
    fn integers_below_the_range_are_refused() {
        for below in [
            [0x3b, 0x80, 0, 0, 0, 0, 0, 0, 0],
            [0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ] {
            assert_eq!(decode(&below), Err(Rejection::NegativeOutOfRange));
        }
        let lowest = [0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(decode(&lowest), Ok(Cbor::Negative(i64::MAX.unsigned_abs())));
        let highest = [0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(decode(&highest), Ok(Cbor::Unsigned(u64::MAX)));
    }

    /// AC6: non-NFC text is refused on encode, never normalized, and refused on decode.
    #[test]
    fn non_nfc_text_is_refused_never_normalized() {
        assert_eq!(
            encode(&Cbor::from("cafe\u{301}")),
            Err(Rejection::NonNfcText)
        );
        assert_eq!(
            deviation(&[0x66, b'c', b'a', b'f', b'e', 0xcc, 0x81]),
            Deviation::NonNfcText
        );
        // As a map key, and inside a key.
        assert_eq!(
            deviation(&[0xa1, 0x63, b'e', 0xcc, 0x81, 0x00]),
            Deviation::NonNfcText
        );
        assert_eq!(
            deviation(&[0xa1, 0x81, 0x63, b'e', 0xcc, 0x81, 0x00]),
            Deviation::NonNfcText
        );
    }

    #[test]
    fn marks_new_in_the_core_unicode_version_are_ordered_on_decode() {
        // From random-00145 and fuzz-036083 of Story 1.9: U+1AE1 and U+1AD5 are combining marks
        // new in Unicode 17. A Core on older tables would leave them in this order; this Core's
        // tables require the other one, so it refuses these bytes (fails closed).
        for bytes in [
            &[0x66, 0x61, 0xe1, 0xab, 0xa1, 0xcc, 0xb7][..],
            &[0x66, 0x61, 0xe1, 0xab, 0x95, 0xcc, 0xac][..],
        ] {
            assert_eq!(deviation(bytes), Deviation::NonNfcText);
        }
    }
}
