//! The value model of the canonical profile: exactly the CBOR data items D130 allows.
//!
//! [`Cbor`] has no variant for a floating-point value, a tag or a simple value besides false,
//! true and null, so a value carrying one cannot be built, only refused on decode. What the type
//! cannot rule out (text not in NFC, an integer below -2^63, nesting past the bound) is checked by
//! [`profile::check_value`](crate::profile::check_value).

use core::cmp::Ordering;

/// One data item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cbor {
    /// An unsigned integer.
    Unsigned(u64),
    /// The negative integer -1 - n, stored as n, as CBOR does.
    Negative(u64),
    /// A byte string.
    Bytes(Vec<u8>),
    /// A text string.
    Text(String),
    /// An array.
    Array(Vec<Cbor>),
    /// A map.
    Map(Map),
    /// The simple value false or true.
    Bool(bool),
    /// The simple value null.
    Null,
}

impl From<&str> for Cbor {
    fn from(text: &str) -> Self {
        Self::Text(text.to_owned())
    }
}

impl Cbor {
    /// The major type and the argument of the item's head, whose shortest encoding sorts as this
    /// pair does.
    fn head(&self) -> (u8, u64) {
        match self {
            Self::Unsigned(number) => (0, *number),
            Self::Negative(magnitude) => (1, *magnitude),
            Self::Bytes(bytes) => (2, bytes.len() as u64),
            Self::Text(text) => (3, text.len() as u64),
            Self::Array(items) => (4, items.len() as u64),
            Self::Map(map) => (5, map.len() as u64),
            Self::Bool(false) => (7, 20),
            Self::Bool(true) => (7, 21),
            Self::Null => (7, 22),
        }
    }
}

/// The bytewise order of the canonical encodings (RFC 8949 section 4.2.1), which sorts map keys,
/// computed without encoding: the heads first, then the contents in the order they are written.
/// No encoding is a prefix of another, so items compare one by one.
impl Ord for Cbor {
    fn cmp(&self, other: &Self) -> Ordering {
        self.head()
            .cmp(&other.head())
            .then_with(|| match (self, other) {
                (Self::Bytes(a), Self::Bytes(b)) => a.cmp(b),
                (Self::Text(a), Self::Text(b)) => a.cmp(b),
                (Self::Array(a), Self::Array(b)) => a.cmp(b),
                (Self::Map(a), Self::Map(b)) => a.entries.cmp(&b.entries),
                _ => Ordering::Equal,
            })
    }
}

impl PartialOrd for Cbor {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A map: its entries in canonical key order, no two keys equal. Only
/// [`profile::insert_unique`](crate::profile::insert_unique) and the decoder add entries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Map {
    entries: Vec<(Cbor, Cbor)>,
}

impl Map {
    /// An empty map.
    pub fn new() -> Self {
        Self::default()
    }

    /// How many entries the map holds.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the map holds no entry.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entries in canonical key order.
    pub fn iter(&self) -> impl Iterator<Item = (&Cbor, &Cbor)> {
        self.entries.iter().map(|(key, value)| (key, value))
    }

    /// The key that sorts last.
    pub(crate) fn last_key(&self) -> Option<&Cbor> {
        self.entries.last().map(|(key, _)| key)
    }

    /// Whether an entry has this key.
    pub(crate) fn contains_key(&self, key: &Cbor) -> bool {
        self.position(key).is_ok()
    }

    /// Adds an entry at its place, or returns false and leaves the map as it is when the key is
    /// already there. Entries added in key order are appended; any other order moves the entries
    /// that sort after, which suits the records the Core builds.
    pub(crate) fn insert_new(&mut self, key: Cbor, value: Cbor) -> bool {
        match self.position(&key) {
            Ok(_) => false,
            Err(position) => {
                self.entries.insert(position, (key, value));
                true
            }
        }
    }

    fn position(&self, key: &Cbor) -> Result<usize, usize> {
        self.entries.binary_search_by(|(entry, _)| entry.cmp(key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile;

    fn map(entries: Vec<(Cbor, Cbor)>) -> Cbor {
        let mut map = Map::new();
        for (key, value) in entries {
            profile::insert_unique(&mut map, key, value).expect("unique canonical key");
        }
        Cbor::Map(map)
    }

    /// Every kind of item, with neighbours on both sides of each head length boundary and pairs
    /// of the same head that differ in their content only.
    fn samples() -> Vec<Cbor> {
        let mut samples = vec![Cbor::Bool(false), Cbor::Bool(true), Cbor::Null];
        for n in [
            0,
            1,
            23,
            24,
            255,
            256,
            65_535,
            65_536,
            u64::from(u32::MAX),
            1 << 32,
            i64::MAX as u64,
        ] {
            samples.push(Cbor::Unsigned(n));
            samples.push(Cbor::Negative(n));
        }
        samples.push(Cbor::Unsigned(u64::MAX));
        for text in ["", "a", "b", "z", "\u{e9}", "aa", "ab", "ba", "abc"] {
            samples.push(Cbor::from(text));
            samples.push(Cbor::Bytes(text.as_bytes().to_vec()));
        }
        for length in [23, 24, 255, 256] {
            samples.push(Cbor::from("y".repeat(length).as_str()));
            samples.push(Cbor::Bytes(vec![0x01; length]));
            samples.push(Cbor::Array(vec![Cbor::Null; length]));
        }
        let inner = [
            Cbor::Unsigned(0),
            Cbor::Unsigned(24),
            Cbor::Negative(0),
            Cbor::from("aa"),
            Cbor::from("b"),
            Cbor::Array(vec![]),
            Cbor::Null,
        ];
        samples.push(Cbor::Array(vec![]));
        samples.push(map(vec![]));
        for a in &inner {
            samples.push(Cbor::Array(vec![a.clone()]));
            for b in &inner {
                samples.push(Cbor::Array(vec![a.clone(), b.clone()]));
                samples.push(map(vec![(a.clone(), b.clone())]));
            }
        }
        samples.push(map(vec![
            (Cbor::Unsigned(0), Cbor::Null),
            (Cbor::Unsigned(1), Cbor::Null),
        ]));
        samples.push(map(vec![
            (Cbor::Unsigned(0), Cbor::Null),
            (Cbor::Unsigned(2), Cbor::Null),
        ]));
        samples
    }

    #[test]
    fn items_sort_as_their_encodings_do() {
        let samples: Vec<(Cbor, Vec<u8>)> = samples()
            .into_iter()
            .map(|value| {
                let bytes = profile::encode(&value).expect("in the profile");
                (value, bytes)
            })
            .collect();
        for (a, a_bytes) in &samples {
            for (b, b_bytes) in &samples {
                assert_eq!(a.cmp(b), a_bytes.cmp(b_bytes), "{a:?} and {b:?}");
                assert_eq!(a == b, a_bytes == b_bytes, "{a:?} and {b:?}");
            }
        }
    }

    #[test]
    fn a_map_keeps_its_entries_sorted_and_unique_whatever_the_insertion_order() {
        let mut map = Map::new();
        for key in [5u64, 1, 300, 24, 0] {
            assert!(map.insert_new(Cbor::Unsigned(key), Cbor::Null));
        }
        assert!(!map.insert_new(Cbor::Unsigned(24), Cbor::Bool(true)));
        let entries: Vec<_> = map.iter().collect();
        let expected = [0u64, 1, 5, 24, 300].map(Cbor::Unsigned);
        assert_eq!(
            entries,
            expected
                .iter()
                .map(|key| (key, &Cbor::Null))
                .collect::<Vec<_>>()
        );
        assert_eq!(map.len(), 5);
    }
}
