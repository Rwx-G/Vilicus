//! The CTAP2 canonical form of CBOR, which WebAuthn Level 3 (section 2.4) asks a relying party to hold an
//! authenticator to: apart from [`profile`](crate::profile), whose form and order of keys differ and which this
//! does not widen.
//!
//! Every head is the shortest, no length is indefinite, the keys of a map are integers or texts in strictly
//! increasing order, and nothing is a tag. Containers nest [`MAX_NESTING`] deep at most. The canonical form has
//! floats as well: that they are refused is a choice of this reader.

use super::Unreadable;
use crate::profile;

/// The levels of maps and arrays the CTAP2 canonical form allows.
const MAX_NESTING: usize = 4;

/// One data item, which borrows its texts and byte strings from the input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Item<'a> {
    Integer(i64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(Vec<Item<'a>>),
    Map(Vec<(Item<'a>, Item<'a>)>),
    Bool(bool),
    Null,
}

/// Reads the item `bytes` start with: the item, and how many bytes it takes.
pub(super) fn read_first(bytes: &[u8]) -> Result<(Item<'_>, usize), Unreadable> {
    let mut reader = Reader { bytes, position: 0 };
    let item = reader.item(0)?;
    Ok((item, reader.position))
}

/// Reads `bytes` as one item and nothing after it.
pub(super) fn read_only(bytes: &[u8]) -> Result<Item<'_>, Unreadable> {
    let (item, len) = read_first(bytes)?;
    if len == bytes.len() {
        Ok(item)
    } else {
        Err(Unreadable::TrailingBytes)
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    /// The next item, inside `enclosing` containers.
    fn item(&mut self, enclosing: usize) -> Result<Item<'a>, Unreadable> {
        let (major, argument) =
            profile::shortest_head(self.bytes, &mut self.position).ok_or(Unreadable::Cbor)?;
        Ok(match major {
            0 => Item::Integer(i64::try_from(argument).map_err(|_| Unreadable::Cbor)?),
            1 => Item::Integer(-1 - i64::try_from(argument).map_err(|_| Unreadable::Cbor)?),
            2 => Item::Bytes(self.take(argument)?),
            3 => Item::Text(
                core::str::from_utf8(self.take(argument)?).map_err(|_| Unreadable::Cbor)?,
            ),
            4 => {
                let inside = enter(enclosing)?;
                let mut items = Vec::new();
                for _ in 0..argument {
                    items.push(self.item(inside)?);
                }
                Item::Array(items)
            }
            5 => Item::Map(self.entries(argument, enter(enclosing)?)?),
            7 => match argument {
                20 => Item::Bool(false),
                21 => Item::Bool(true),
                22 => Item::Null,
                _ => return Err(Unreadable::Cbor),
            },
            _ => return Err(Unreadable::Cbor),
        })
    }

    fn entries(
        &mut self,
        count: u64,
        inside: usize,
    ) -> Result<Vec<(Item<'a>, Item<'a>)>, Unreadable> {
        let mut entries = Vec::new();
        let mut last: Option<&[u8]> = None;
        for _ in 0..count {
            let start = self.position;
            let key = self.item(inside)?;
            if !matches!(key, Item::Integer(_) | Item::Text(_)) {
                return Err(Unreadable::Cbor);
            }
            let encoded = &self.bytes[start..self.position];
            // By type, then the shorter first, then by bytes: as every head is the shortest, that is the order of
            // the encoded bytes.
            if last.is_some_and(|last| last >= encoded) {
                return Err(Unreadable::KeyOrder);
            }
            last = Some(encoded);
            entries.push((key, self.item(inside)?));
        }
        Ok(entries)
    }

    fn take(&mut self, len: u64) -> Result<&'a [u8], Unreadable> {
        let end = usize::try_from(len)
            .ok()
            .and_then(|len| self.position.checked_add(len))
            .ok_or(Unreadable::Cbor)?;
        let taken = self.bytes.get(self.position..end).ok_or(Unreadable::Cbor)?;
        self.position = end;
        Ok(taken)
    }
}

fn enter(enclosing: usize) -> Result<usize, Unreadable> {
    if enclosing < MAX_NESTING {
        Ok(enclosing + 1)
    } else {
        Err(Unreadable::Cbor)
    }
}
