//! What a plugin asks the Core on its socket (AD-12, D210, D216): to run a tool, with the capability token it was given,
//! and for its own state, which needs none.
//!
//! The arguments and the result are JSON objects, as those of an AI process are ([`mcp`](crate::mcp)), so that one
//! reader holds the arguments of both to what a tool declares. The Core gives a token with
//! [`Message::Token`](crate::message::Message::Token).

use crate::capability_token::CapabilityToken;
use crate::mcp::{Arguments, Object};
use crate::message::{Message, RequestBody};
use crate::plugin_state::{StateReply, StateRequest};
use crate::value::Cbor;
use crate::wire::{self, DecodeError, Fields, Wire};

/// A request to run a tool.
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

/// A request of a plugin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginRequest {
    /// To run a tool.
    Call(CallTool),
    /// For its own state. It has no token: it is for no task and for no member, and reaches nothing but what the plugin
    /// stored.
    State(StateRequest),
}

impl Wire for PluginRequest {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Call(call) => wire::tagged("call", call.to_cbor()),
            Self::State(asked) => wire::tagged("state", asked.to_cbor()),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "PluginRequest";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "call" => CallTool::from_cbor(read.payload(TYPE)?).map(Self::Call),
            "state" => StateRequest::from_cbor(read.payload(TYPE)?).map(Self::State),
            _ => Err(read.unknown(TYPE)),
        }
    }
}

impl RequestBody for PluginRequest {
    /// The Core knows which tools write, and a plugin does not: each call of one has its `call_id`.
    fn writes(&self) -> bool {
        match self {
            Self::Call(_) => true,
            Self::State(asked) => match asked {
                StateRequest::Put { .. } | StateRequest::Delete(_) => true,
                StateRequest::Get(_) | StateRequest::Names => false,
            },
        }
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

/// What a [`PluginRequest`] gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PluginReply {
    /// What the tool gave.
    Returned(Returned),
    /// Of its state.
    State(StateReply),
}

impl Wire for PluginReply {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::Returned(returned) => wire::tagged("returned", returned.to_cbor()),
            Self::State(reply) => wire::tagged("state", reply.to_cbor()),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "PluginReply";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "returned" => Returned::from_cbor(read.payload(TYPE)?).map(Self::Returned),
            "state" => StateReply::from_cbor(read.payload(TYPE)?).map(Self::State),
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// A message on the socket of a plugin.
pub type PluginMessage = Message<PluginRequest, PluginReply>;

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
    fn a_request_and_its_reply_say_what_they_are_of() {
        let name = crate::plugin_state::StateName::parse("a").expect("a name");
        let token = Some(CapabilityToken::from_bytes([9; 16]));
        for (request, writes) in [
            (PluginRequest::Call(call(token)), true),
            (PluginRequest::State(StateRequest::Names), false),
            (PluginRequest::State(StateRequest::Get(name.clone())), false),
            (PluginRequest::State(StateRequest::Delete(name)), true),
        ] {
            assert_eq!(request.writes(), writes, "{request:?}");
            let bytes = encode(&request).expect("encoded");
            assert_eq!(decode::<PluginRequest>(&bytes), Ok(request));
        }
        for reply in [
            PluginReply::Returned(Returned::of(&Object::new()).expect("JSON")),
            PluginReply::State(StateReply::Stored),
        ] {
            let bytes = encode(&reply).expect("encoded");
            assert_eq!(decode::<PluginReply>(&bytes), Ok(reply));
        }
        // A call without its name is none, and a token does not go with a request for the state.
        assert!(PluginRequest::from_cbor(&call(None).to_cbor()).is_err());
        let token = ("token", CapabilityToken::from_bytes([9; 16]).to_cbor());
        let with_token = wire::record([("state", Cbor::from("names")), token]);
        assert!(PluginRequest::from_cbor(&with_token).is_err());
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
