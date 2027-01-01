//! The messages of MCP that an AI process and the Core exchange (AD-12, D175): JSON-RPC 2.0, one message in
//! each frame of [`frame`](crate::frame).
//!
//! The Core is the server, and an AI process asks it three things: what it speaks (`server/discover`), its
//! tools (`tools/list`) and to run one (`tools/call`). Nothing else of the protocol is here: no older
//! revision, whose handshake [`PROTOCOL_VERSION`] did away with, and no batch. The Core sends one notification, which
//! gives the process a capability token ([`write_token`]), and takes none.
//!
//! Every object is of a closed type, stricter than the protocol asks: a field that is unknown or there twice is
//! refused wherever it is, `_meta` included, which the protocol leaves open to a client. What cannot be answered,
//! for want of an id, is an [`InvalidRequest`]; the rest is a [`Fault`], which is answered.

use core::fmt;
use std::collections::BTreeMap;

use serde::de::{DeserializeOwned, Error as _, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};
use vilicus_types::ClientError;

use crate::capability_token::CapabilityToken;
use crate::value::Cbor;
use crate::wire::{DecodeError, Wire};

/// The revision of the protocol, and the only one spoken.
pub const PROTOCOL_VERSION: &str = "2026-07-28";

/// Longest text of an id, and of the version a client names, which an answer repeats.
pub const MAX_REPEATED_LEN: usize = 64;

/// A message that is no request: it is not JSON, breaks JSON-RPC, or has no id that can be answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidRequest;

impl fmt::Display for InvalidRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("not a JSON-RPC 2.0 request")
    }
}

impl std::error::Error for InvalidRequest {}

/// The id of a request, which its answer repeats.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum RequestId {
    /// A whole number.
    Number(i64),
    /// A text of [`MAX_REPEATED_LEN`] bytes at most.
    Text(String),
}

impl<'de> Deserialize<'de> for RequestId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Any {
            Number(i64),
            Text(String),
        }
        match Any::deserialize(deserializer)? {
            Any::Number(number) => Ok(Self::Number(number)),
            Any::Text(text) if text.len() <= MAX_REPEATED_LEN => Ok(Self::Text(text)),
            Any::Text(_) => Err(D::Error::custom("too long")),
        }
    }
}

/// A request, with what is wrong with it once its id is known.
#[derive(Debug)]
pub struct Incoming {
    /// Its id.
    pub id: RequestId,
    /// The capability token it came with. The Core refuses a request without one: the protocol lets a client leave out
    /// what is no part of it. `None` for a request that is a [`Fault`] as well.
    pub token: Option<CapabilityToken>,
    /// What it asks.
    pub request: Result<McpRequest, Fault>,
}

/// What an AI process asks.
#[derive(Debug)]
pub enum McpRequest {
    /// `server/discover`: what the Core speaks.
    Discover,
    /// `tools/list`: the tools, all in one answer.
    ListTools,
    /// `tools/call`: to run a tool.
    CallTool {
        /// Its name.
        name: String,
        /// What it is asked with, which the tool reads.
        arguments: Arguments,
    },
}

/// The arguments of a call: a JSON object, which nothing read yet.
#[derive(Clone)]
pub struct Arguments(Box<RawValue>);

/// The value of one argument of a tool of a module.
#[derive(Clone, PartialEq, Eq)]
pub enum Scalar {
    /// A whole number.
    Integer(i64),
    /// A text.
    Text(String),
}

/// What it is, without its content.
impl fmt::Debug for Scalar {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Integer(_) => formatter.write_str("Integer"),
            Self::Text(text) => write!(formatter, "Text({} bytes)", text.len()),
        }
    }
}

impl<'de> Deserialize<'de> for Scalar {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Scalars;
        impl Visitor<'_> for Scalars {
            type Value = Scalar;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a whole number or a text")
            }

            fn visit_i64<E>(self, number: i64) -> Result<Scalar, E> {
                Ok(Scalar::Integer(number))
            }

            fn visit_u64<E: serde::de::Error>(self, number: u64) -> Result<Scalar, E> {
                i64::try_from(number)
                    .map(Scalar::Integer)
                    .map_err(E::custom)
            }

            fn visit_str<E>(self, text: &str) -> Result<Scalar, E> {
                Ok(Scalar::Text(text.to_owned()))
            }
        }
        deserializer.deserialize_any(Scalars)
    }
}

/// Fields by their names, each once.
struct Named(BTreeMap<String, Scalar>);

impl<'de> Deserialize<'de> for Named {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Fields;
        impl<'de> Visitor<'de> for Fields {
            type Value = Named;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Named, A::Error> {
                let mut named = BTreeMap::new();
                while let Some((name, value)) = map.next_entry()? {
                    if named.insert(name, value).is_some() {
                        return Err(A::Error::custom("a field twice"));
                    }
                }
                Ok(Named(named))
            }
        }
        deserializer.deserialize_map(Fields)
    }
}

impl Arguments {
    /// The arguments as the type of the tool. A field that is there twice is refused; one that is unknown is
    /// where `T` and the types in it are closed, with `deny_unknown_fields`, as those of every tool must be.
    pub fn read<T: DeserializeOwned>(&self) -> Result<T, Fault> {
        object(&self.0).ok_or(Fault::InvalidParams)
    }

    /// The arguments by their names, for the Core to hold to what a tool of a module declares. A field that is there
    /// twice is refused, and so is a value that is no [`Scalar`].
    pub fn fields(&self) -> Result<BTreeMap<String, Scalar>, Fault> {
        self.read().map(|Named(fields)| fields)
    }

    /// Those of the object `given`; `None` for one without a JSON text, which none is known to be.
    pub fn of(given: &Object) -> Option<Self> {
        let text = serde_json::to_string(given).ok()?;
        RawValue::from_string(text).ok().map(Self)
    }

    /// Their JSON.
    pub fn as_json(&self) -> &str {
        self.0.get()
    }
}

/// The names of its fields and the bytes of the JSON of each. The content is a member's.
impl fmt::Debug for Arguments {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fields: BTreeMap<String, &RawValue> =
            serde_json::from_str(self.as_json()).map_err(|_| fmt::Error)?;
        let sizes = fields.iter().map(|(name, value)| (name, value.get().len()));
        formatter.debug_map().entries(sizes).finish()
    }
}

impl PartialEq for Arguments {
    fn eq(&self, other: &Self) -> bool {
        self.as_json() == other.as_json()
    }
}

impl Eq for Arguments {}

/// The bytes of the object, nothing before them or after them.
impl Wire for Arguments {
    fn to_cbor(&self) -> Cbor {
        Cbor::Bytes(self.as_json().as_bytes().to_vec())
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "Arguments";
        let Cbor::Bytes(bytes) = value else {
            return Err(DecodeError::Expected {
                type_name: TYPE,
                expected: "a byte string",
            });
        };
        let object: Option<Box<RawValue>> = serde_json::from_slice(bytes).ok();
        object
            .filter(|object| object.get().starts_with('{') && object.get().len() == bytes.len())
            .map(Self)
            .ok_or(DecodeError::Invalid {
                type_name: TYPE,
                reason: "not one JSON object",
            })
    }
}

/// Why a request is answered with an error of JSON-RPC: it breaks the protocol. What a tool or a policy refuses is
/// the result of the call ([`McpAnswer::Called`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Its method is none of [`McpRequest`].
    UnknownMethod,
    /// Its parameters are not of the closed type of its method, or its arguments of that of the tool, or no tool
    /// has the name.
    InvalidParams,
    /// It names another version than [`PROTOCOL_VERSION`].
    UnsupportedVersion {
        /// That version.
        requested: String,
    },
    /// The Core does not take its capability token, or it has none. It is an error of the protocol and not the result
    /// of a call, since it is the same for every request.
    Token(ClientError),
}

impl Fault {
    /// The number the protocol gives it, or for [`Token`](Self::Token) one of those it leaves to a server.
    pub const fn code(&self) -> i32 {
        match self {
            Self::UnknownMethod => -32601,
            Self::InvalidParams => -32602,
            Self::UnsupportedVersion { .. } => -32022,
            Self::Token(_) => -32050,
        }
    }

    const fn message(&self) -> &'static str {
        match self {
            Self::UnknownMethod => "method not found",
            Self::InvalidParams => "invalid params",
            Self::UnsupportedVersion { .. } => "unsupported protocol version",
            Self::Token(_) => "capability token refused",
        }
    }
}

/// A tool, as `tools/list` shows it.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Tool {
    /// Its name, which a call gives.
    pub name: &'static str,
    /// What it does, for the model.
    pub description: &'static str,
    /// The JSON Schema of its arguments.
    pub input_schema: Value,
}

/// What the Core answers.
#[derive(Clone, PartialEq)]
pub enum McpAnswer {
    /// To [`McpRequest::Discover`].
    Discovered {
        /// The build of the Core.
        build: &'static str,
    },
    /// To [`McpRequest::ListTools`].
    Tools(Vec<Tool>),
    /// To [`McpRequest::CallTool`]: what the tool gives, or why it was refused or failed (AD-12).
    Called(Result<Object, ClientError>),
}

/// What a tool gives as [`Arguments`] show it: without its content.
impl fmt::Debug for McpAnswer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Discovered { build } => formatter.debug_tuple("Discovered").field(build).finish(),
            Self::Tools(tools) => formatter.debug_tuple("Tools").field(tools).finish(),
            Self::Called(called) => {
                let called = called.as_ref().map(Arguments::of);
                formatter.debug_tuple("Called").field(&called).finish()
            }
        }
    }
}

/// A JSON object, as a tool gives it.
pub type Object = Map<String, Value>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<'a> {
    jsonrpc: String,
    id: RequestId,
    method: String,
    #[serde(borrow, default, deserialize_with = "present")]
    params: Option<&'a RawValue>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MetaOnly<'a> {
    #[serde(borrow, rename = "_meta")]
    meta: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call<'a> {
    #[serde(borrow, rename = "_meta")]
    meta: &'a RawValue,
    name: String,
    #[serde(borrow, default, deserialize_with = "present")]
    arguments: Option<&'a RawValue>,
}

/// What each request says of its client. The Core reads the version alone: it knows the client by its unit.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Meta<'a> {
    #[serde(rename = "io.modelcontextprotocol/protocolVersion")]
    version: String,
    #[serde(borrow, rename = "io.modelcontextprotocol/clientCapabilities")]
    capabilities: &'a RawValue,
    #[serde(
        borrow,
        default,
        rename = "io.modelcontextprotocol/clientInfo",
        deserialize_with = "present"
    )]
    client: Option<&'a RawValue>,
    /// A client may ask to be told how far a call is, and a server need not say: the Core never does.
    #[serde(default, rename = "progressToken", deserialize_with = "present")]
    _progress: Option<RequestId>,
    #[serde(
        default,
        rename = "vilicus/capabilityToken",
        deserialize_with = "present"
    )]
    token: Option<CapabilityToken>,
}

/// A field that may be left out, and is no `null` when it is there.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    field: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(field).map(Some)
}

/// The Core uses no capability of a client.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoCapabilities {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientInfo {
    #[serde(rename = "name")]
    _name: String,
    #[serde(rename = "version")]
    _version: String,
}

/// The object `raw` is, as `T`. A closed type would also be read from an array of its fields, without their names.
fn object<'a, T: Deserialize<'a>>(raw: &'a RawValue) -> Option<T> {
    if !raw.get().starts_with('{') {
        return None;
    }
    serde_json::from_str(raw.get()).ok()
}

/// Reads the message of a frame.
pub fn read_request(message: &[u8]) -> Result<Incoming, InvalidRequest> {
    let message: &RawValue = serde_json::from_slice(message).map_err(|_| InvalidRequest)?;
    let envelope: Envelope = object(message).ok_or(InvalidRequest)?;
    if envelope.jsonrpc != "2.0" {
        return Err(InvalidRequest);
    }
    let read = match envelope.method.as_str() {
        "server/discover" => bare(envelope.params).map(|token| (McpRequest::Discover, token)),
        "tools/list" => bare(envelope.params).map(|token| (McpRequest::ListTools, token)),
        "tools/call" => call(envelope.params),
        _ => Err(Fault::UnknownMethod),
    };
    let (request, token) = match read {
        Ok((request, token)) => (Ok(request), token),
        Err(fault) => (Err(fault), None),
    };
    Ok(Incoming {
        id: envelope.id,
        token,
        request,
    })
}

fn params<'a, T: Deserialize<'a>>(params: Option<&'a RawValue>) -> Result<T, Fault> {
    params.and_then(object).ok_or(Fault::InvalidParams)
}

fn bare(raw: Option<&RawValue>) -> Result<Option<CapabilityToken>, Fault> {
    check(params::<MetaOnly>(raw)?.meta)
}

fn call(raw: Option<&RawValue>) -> Result<(McpRequest, Option<CapabilityToken>), Fault> {
    let call: Call = params(raw)?;
    let token = check(call.meta)?;
    let arguments = match call.arguments {
        Some(arguments) if arguments.get().starts_with('{') => arguments.to_owned(),
        Some(_) => return Err(Fault::InvalidParams),
        None => RawValue::from_string("{}".to_owned()).map_err(|_| Fault::InvalidParams)?,
    };
    let request = McpRequest::CallTool {
        name: call.name,
        arguments: Arguments(arguments),
    };
    Ok((request, token))
}

/// The capability token of a request whose metadata is as it must be.
fn check(meta: &RawValue) -> Result<Option<CapabilityToken>, Fault> {
    let meta: Meta = object(meta).ok_or(Fault::InvalidParams)?;
    if meta.version.len() > MAX_REPEATED_LEN {
        return Err(Fault::InvalidParams);
    }
    if meta.version != PROTOCOL_VERSION {
        return Err(Fault::UnsupportedVersion {
            requested: meta.version,
        });
    }
    object::<NoCapabilities>(meta.capabilities).ok_or(Fault::InvalidParams)?;
    if let Some(client) = meta.client {
        object::<ClientInfo>(client).ok_or(Fault::InvalidParams)?;
    }
    Ok(meta.token)
}

/// The message that answers the request `id`.
pub fn write_answer(id: &RequestId, answer: &Result<McpAnswer, Fault>) -> Vec<u8> {
    let message = match answer {
        Ok(answer) => json!({ "jsonrpc": "2.0", "id": id, "result": result(answer) }),
        Err(fault) => {
            let mut error = json!({ "code": fault.code(), "message": fault.message() });
            match fault {
                Fault::UnsupportedVersion { requested } => {
                    error["data"] =
                        json!({ "supported": [PROTOCOL_VERSION], "requested": requested });
                }
                Fault::Token(why) => error["data"] = told(why),
                Fault::UnknownMethod | Fault::InvalidParams => {}
            }
            json!({ "jsonrpc": "2.0", "id": id, "error": error })
        }
    };
    message.to_string().into_bytes()
}

/// The notification that gives an AI process the capability token `token`. The protocol has none for it: the name is
/// the Core's own.
pub fn write_token(token: &CapabilityToken) -> Vec<u8> {
    let message = json!({
        "jsonrpc": "2.0",
        "method": "notifications/vilicus/capabilityToken",
        "params": { "token": token.to_text() },
    });
    message.to_string().into_bytes()
}

fn told(error: &ClientError) -> Value {
    json!({
        "code": error.code.as_str(),
        "message_key": error.message_key.as_str(),
        "retry_class": error.retry_class.as_str(),
    })
}

/// Nothing is to be kept by the client: what it is shown depends on who it is, and may change.
fn result(answer: &McpAnswer) -> Value {
    match answer {
        McpAnswer::Discovered { build } => json!({
            "resultType": "complete",
            "ttlMs": 0,
            "cacheScope": "private",
            "supportedVersions": [PROTOCOL_VERSION],
            "capabilities": { "tools": {} },
            "_meta": { "io.modelcontextprotocol/serverInfo": { "name": "vilicus", "version": build } },
        }),
        McpAnswer::Tools(tools) => json!({
            "resultType": "complete",
            "ttlMs": 0,
            "cacheScope": "private",
            "tools": tools,
        }),
        McpAnswer::Called(called) => {
            let given = match called {
                Ok(given) => Value::Object(given.clone()),
                Err(error) => told(error),
            };
            json!({
                "resultType": "complete",
                "isError": called.is_err(),
                "content": [{ "type": "text", "text": given.to_string() }],
                "structuredContent": given,
            })
        }
    }
}

#[cfg(test)]
mod tests;
