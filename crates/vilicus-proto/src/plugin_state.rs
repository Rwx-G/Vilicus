//! What a plugin asks of its own state store (D95, FR-25; Story 10.13): values under names, in a store that the Core
//! keeps for it, encrypted.
//!
//! No request names a plugin, a member or a path: the Core knows which plugin is at the other end of the socket, and
//! whose it is. A name and a value outside their bounds are refused as the message is read, and nothing is cut short.

use core::fmt;

use vilicus_types::{PLUGIN_STATE_NAME_MAX_LEN, PLUGIN_STATE_VALUE_MAX_BYTES};

use crate::value::Cbor;
use crate::wire::{self, DecodeError, Fields, Wire};

/// The name of a value: lowercase ASCII letters, digits, `.`, `_` and `-`, up to [`PLUGIN_STATE_NAME_MAX_LEN`].
///
/// ```
/// use vilicus_proto::plugin_state::StateName;
///
/// assert!(StateName::parse("sync.cursor-2").is_some());
/// assert!(StateName::parse("../other").is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StateName(String);

impl StateName {
    /// Reads a name. None when it is outside its grammar.
    pub fn parse(text: &str) -> Option<Self> {
        let is_letter = |byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-');
        let is_name =
            (1..=PLUGIN_STATE_NAME_MAX_LEN).contains(&text.len()) && text.bytes().all(is_letter);
        is_name.then(|| Self(text.to_owned()))
    }

    /// Its text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Wire for StateName {
    fn to_cbor(&self) -> Cbor {
        Cbor::from(self.as_str())
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        Self::parse(&String::from_cbor(value)?).ok_or(DecodeError::Invalid {
            type_name: "StateName",
            reason: "outside the grammar of a name",
        })
    }
}

/// A value: bytes that the Core does not read, up to [`PLUGIN_STATE_VALUE_MAX_BYTES`]. Its `Debug` says how many.
#[derive(Clone, PartialEq, Eq)]
pub struct StateValue(Vec<u8>);

impl StateValue {
    /// The one of these bytes. None when they are too many.
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        (bytes.len() <= PLUGIN_STATE_VALUE_MAX_BYTES).then_some(Self(bytes))
    }

    /// Its bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Its bytes, without a copy.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl fmt::Debug for StateValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "StateValue({} bytes)", self.0.len())
    }
}

impl Wire for StateValue {
    fn to_cbor(&self) -> Cbor {
        Cbor::Bytes(self.0.clone())
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "StateValue";
        let Cbor::Bytes(bytes) = value else {
            return Err(DecodeError::Expected {
                type_name: TYPE,
                expected: "a byte string",
            });
        };
        Self::new(bytes.clone()).ok_or(DecodeError::Invalid {
            type_name: TYPE,
            reason: "longer than a value may be",
        })
    }
}

/// A request of a plugin for its own state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StateRequest {
    /// The value under a name.
    Get(StateName),
    /// Stores a value under a name, in place of the one there.
    Put {
        /// The name.
        name: StateName,
        /// The value.
        value: StateValue,
    },
    /// Removes what is under a name, if there is anything.
    Delete(StateName),
    /// The names there are.
    Names,
}

impl Wire for StateRequest {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Get(name) => wire::tagged("get", name.to_cbor()),
            Self::Put { name, value } => wire::tagged(
                "put",
                wire::record([("name", name.to_cbor()), ("value", value.to_cbor())]),
            ),
            Self::Delete(name) => wire::tagged("delete", name.to_cbor()),
            Self::Names => Cbor::from("names"),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "StateRequest";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "get" => StateName::from_cbor(read.payload(TYPE)?).map(Self::Get),
            "put" => {
                let mut fields = Fields::open(read.payload(TYPE)?, "StatePut")?;
                let (name, value) = (fields.required("name")?, fields.required("value")?);
                fields.finish()?;
                Ok(Self::Put { name, value })
            }
            "delete" => StateName::from_cbor(read.payload(TYPE)?).map(Self::Delete),
            "names" => read.no_payload(TYPE).map(|()| Self::Names),
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// What a [`StateRequest`] gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StateReply {
    /// The value under the name.
    Found(StateValue),
    /// There is nothing under the name.
    Absent,
    /// The value is stored.
    Stored,
    /// There is nothing under the name any more, whether or not there was.
    Deleted,
    /// The names there are, in the order of their bytes.
    Names(Vec<StateName>),
}

impl Wire for StateReply {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Found(value) => wire::tagged("found", value.to_cbor()),
            Self::Absent => Cbor::from("absent"),
            Self::Stored => Cbor::from("stored"),
            Self::Deleted => Cbor::from("deleted"),
            Self::Names(names) => wire::tagged("names", names.to_cbor()),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "StateReply";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "found" => StateValue::from_cbor(read.payload(TYPE)?).map(Self::Found),
            "absent" => read.no_payload(TYPE).map(|()| Self::Absent),
            "stored" => read.no_payload(TYPE).map(|()| Self::Stored),
            "deleted" => read.no_payload(TYPE).map(|()| Self::Deleted),
            "names" => Vec::from_cbor(read.payload(TYPE)?).map(Self::Names),
            _ => Err(read.unknown(TYPE)),
        }
    }
}

#[cfg(test)]
mod tests {
    use vilicus_types::{PLUGIN_STATE_MAX_BYTES, PLUGIN_STATE_MAX_ENTRIES};

    use super::*;
    use crate::SocketKind;
    use crate::frame;
    use crate::wire::{decode, encode};

    fn name(text: &str) -> StateName {
        StateName::parse(text).expect("a name")
    }

    fn value(len: usize) -> StateValue {
        StateValue::new(vec![7; len]).expect("in bounds")
    }

    #[test]
    fn each_request_and_reply_reads_back_as_it_was() {
        for request in [
            StateRequest::Get(name("a")),
            StateRequest::Put {
                name: name("a.b_c-9"),
                value: value(3),
            },
            StateRequest::Delete(name("a")),
            StateRequest::Names,
        ] {
            let bytes = encode(&request).expect("encoded");
            assert_eq!(decode::<StateRequest>(&bytes), Ok(request));
        }
        for reply in [
            StateReply::Found(value(0)),
            StateReply::Absent,
            StateReply::Stored,
            StateReply::Deleted,
            StateReply::Names(vec![name("a"), name("b")]),
        ] {
            let bytes = encode(&reply).expect("encoded");
            assert_eq!(decode::<StateReply>(&bytes), Ok(reply));
        }
    }

    #[test]
    fn a_name_outside_its_grammar_is_refused() {
        let longest = "a".repeat(PLUGIN_STATE_NAME_MAX_LEN);
        assert!(StateName::from_cbor(&Cbor::from(longest.as_str())).is_ok());
        let too_long = format!("{longest}a");
        for other in [
            "", "A", "a b", "a/b", "a\\b", "a\0", "\u{e9}", "a%", &too_long,
        ] {
            assert!(
                StateName::from_cbor(&Cbor::from(other)).is_err(),
                "{other:?}"
            );
        }
        assert!(StateName::from_cbor(&Cbor::Bytes(b"a".to_vec())).is_err());
    }

    #[test]
    fn a_value_longer_than_its_bound_is_refused() {
        let of = |len| StateValue::from_cbor(&Cbor::Bytes(vec![0; len]));
        assert!(of(PLUGIN_STATE_VALUE_MAX_BYTES).is_ok());
        assert!(of(PLUGIN_STATE_VALUE_MAX_BYTES + 1).is_err());
        assert!(StateValue::from_cbor(&Cbor::from("text")).is_err());
    }

    #[test]
    fn a_request_that_says_more_than_it_may_is_refused() {
        let plugin = ("plugin", Cbor::from("another"));
        let put = [("name", name("a").to_cbor()), ("value", value(1).to_cbor())];
        let with_plugin = put.clone().into_iter().chain([plugin]);
        let refused = wire::tagged("put", wire::record(with_plugin));
        assert!(StateRequest::from_cbor(&refused).is_err());
        assert!(StateRequest::from_cbor(&wire::tagged("put", wire::record(put))).is_ok());
        let of_names = wire::tagged("names", Cbor::from("a"));
        assert!(StateRequest::from_cbor(&of_names).is_err());
        assert!(StateRequest::from_cbor(&Cbor::from("get")).is_err());
        assert!(StateRequest::from_cbor(&Cbor::from("wipe")).is_err());
    }

    /// The longest replies fit in a frame of the socket.
    #[test]
    fn the_longest_replies_fit_in_a_frame() {
        let longest = |index: usize| {
            let width = PLUGIN_STATE_NAME_MAX_LEN;
            name(&format!("{index:0width$}"))
        };
        let names = (0..PLUGIN_STATE_MAX_ENTRIES).map(longest).collect();
        for reply in [
            StateReply::Found(value(PLUGIN_STATE_VALUE_MAX_BYTES)),
            StateReply::Names(names),
        ] {
            let mut framed = Vec::new();
            frame::write_message(&mut framed, SocketKind::Control, &reply).expect("fits");
        }
        const { assert!(PLUGIN_STATE_VALUE_MAX_BYTES <= PLUGIN_STATE_MAX_BYTES) };
    }

    #[test]
    fn a_value_is_not_in_its_debug() {
        assert_eq!(format!("{:?}", value(3)), "StateValue(3 bytes)");
    }
}
