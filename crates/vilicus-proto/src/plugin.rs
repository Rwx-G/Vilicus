//! What a plugin asks the Core on its socket (AD-12, D210): to run a tool, with the capability token it was given.
//!
//! The arguments and the result are JSON objects, as those of an AI process are ([`mcp`](crate::mcp)), so that one
//! reader holds the arguments of both to what a tool declares. The Core gives a token with
//! [`Message::Token`](crate::message::Message::Token).

use crate::capability_token::CapabilityToken;
use crate::mcp::{Arguments, Object};
use crate::message::{Message, RequestBody};
use crate::value::Cbor;
use crate::wire::{self, DecodeError, Fields, Wire};

/// A request to run a tool, the one request of a plugin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallTool {
    /// The token of the task it is for. The Core refuses a request without one, and records it.
    pub token: Option<CapabilityToken>,
    /// The name of the tool.
    pub name: String,
    /// What it is asked with.
    pub arguments: Arguments,
}

impl Wire for CallTool {
    fn to_cbor(&self) -> Cbor {
        let token = self.token.as_ref().map(|token| ("token", token.to_cbor()));
        wire::record(
            [
                ("name", self.name.to_cbor()),
                ("arguments", self.arguments.to_cbor()),
            ]
            .into_iter()
            .chain(token),
        )
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "CallTool")?;
        let call = Self {
            token: fields.optional("token")?,
            name: fields.required("name")?,
            arguments: fields.required("arguments")?,
        };
        fields.finish()?;
        Ok(call)
    }
}

impl RequestBody for CallTool {
    /// The Core knows which tools write, and a plugin does not: each call has its `call_id`.
    fn writes(&self) -> bool {
        true
    }
}

/// What a tool gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Returned(Arguments);

impl Returned {
    /// The object `given`, as [`Arguments::of`] has it.
    pub fn of(given: &Object) -> Option<Self> {
        Arguments::of(given).map(Self)
    }

    /// Its JSON.
    pub fn as_json(&self) -> &str {
        self.0.as_json()
    }
}

impl Wire for Returned {
    fn to_cbor(&self) -> Cbor {
        self.0.to_cbor()
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        Arguments::from_cbor(value).map(Self)
    }
}

/// A message on the socket of a plugin.
pub type PluginMessage = Message<CallTool, Returned>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{decode, encode};

    fn call(token: Option<CapabilityToken>) -> CallTool {
        let label = [("label".to_owned(), "milk".into())];
        CallTool {
            token,
            name: "add".to_owned(),
            arguments: Arguments::of(&label.into_iter().collect()).expect("JSON"),
        }
    }

    #[test]
    fn a_call_goes_with_its_token_or_without() {
        for token in [None, Some(CapabilityToken::from_bytes([9; 16]))] {
            let call = call(token);
            let bytes = encode(&call).expect("encoded");
            assert_eq!(decode::<CallTool>(&bytes), Ok(call));
        }
    }

    #[test]
    fn arguments_and_results_are_one_json_object() {
        let returned = Returned::of(&Object::new()).expect("JSON");
        assert_eq!(returned.as_json(), "{}");
        assert_eq!(Returned::from_cbor(&returned.to_cbor()), Ok(returned));
        for other in ["", "1", "[]", "{", "}", "{} ", " {}", "{}{}", "null"] {
            let bytes = Cbor::Bytes(other.as_bytes().to_vec());
            assert!(Arguments::from_cbor(&bytes).is_err(), "{other:?}");
            assert!(Returned::from_cbor(&bytes).is_err(), "{other:?}");
        }
        assert!(Arguments::from_cbor(&Cbor::from("{}")).is_err());
    }
}
