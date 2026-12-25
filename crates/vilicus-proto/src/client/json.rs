//! The JSON of the client API, read and written by shape. Bytes become [`Json`], which already refuses what no
//! type has; its shape turns that into the value the type's [`Wire`] mapping reads, which checks the rest.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::fmt;

use serde::de::{DeserializeSeed, Error, MapAccess, SeqAccess, Visitor};
use vilicus_types::{CallId, Id, UtcMillis};

use crate::client::shape::{Declared, Shape, Shaped};
use crate::frame::SocketKind;
use crate::profile;
use crate::value::{Cbor, Map};
use crate::wire::{self, ByteString, DecodeError, Wire};

/// Data items that a request to the Core has around the body a client sent, with what came with one of a session.
const ENVELOPE: usize = 40;

/// The most values one JSON text may hold, the names of members included. The frame to the Core takes no more
/// data items, and a value is never fewer here than there: a choice that carries nothing is one item there and
/// three here, so a text with very many of them is refused though its frame would not be. The frame itself is
/// checked as it is made ([`message_bytes`](crate::frame::message_bytes)).
pub(super) const MAX_ITEMS: usize = SocketKind::Control.max_items() - ENVELOPE;

/// The largest integer of which JavaScript holds each neighbour too, `Number.MAX_SAFE_INTEGER`.
pub(super) const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;

/// The members of a choice.
const KIND: &str = "kind";
const VALUE: &str = "value";

/// A type of the client API. Those that are, are declared in this crate, whose private traits this one needs.
/// Text is none, so no message can be a whole answer:
///
/// ```compile_fail
/// vilicus_proto::client::to_json(&"the file core.db is locked".to_owned());
/// ```
///
/// nor is an error that is not declared:
///
/// ```compile_fail
/// vilicus_proto::client::to_json(&String::from("a").parse::<u16>().unwrap_err());
/// ```
pub trait ClientType: Wire + Shaped + Declared {}

impl<T: Wire + Shaped + Declared> ClientType for T {}

/// A JSON text a client may get. Only this module makes one, from a [`ClientType`] or an
/// [`ApiError`](super::ApiError), so the body of an answer cannot be a text somebody wrote:
///
/// ```compile_fail
/// vilicus_proto::client::ClientJson("the file core.db is locked".to_owned());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ClientJson(String);

/// Its length alone: an answer may hold what no log has.
impl fmt::Debug for ClientJson {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "ClientJson({} bytes)", self.0.len())
    }
}

impl ClientJson {
    /// The text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The text, as the bytes of a body.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0.into_bytes()
    }
}

/// Why a JSON text was refused. It is for the log of this side, so it has nothing of the text: a client gets an
/// [`ApiError`](super::ApiError).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonRefused {
    /// It is not JSON, or has something no type of the API has: `null`, a number that is no integer or that
    /// JavaScript cannot hold exactly, a field given twice, too many values.
    Json {
        /// Where, from 1.
        line: usize,
        /// Where in the line.
        column: usize,
    },
    /// It is not of the type.
    Type(DecodeError),
}

impl fmt::Display for JsonRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json { line, column } => {
                write!(formatter, "refused JSON at line {line}, column {column}")
            }
            Self::Type(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for JsonRefused {}

impl From<DecodeError> for JsonRefused {
    /// Without the names the client gave, which may be of any length and hold anything.
    fn from(error: DecodeError) -> Self {
        Self::Type(match error {
            DecodeError::UnknownField { type_name, .. } => {
                invalid(type_name, "a field that is not declared")
            }
            DecodeError::UnknownName { type_name, .. } => {
                invalid(type_name, "a name that is not declared")
            }
            other => other,
        })
    }
}

pub(super) fn from_bytes<T: Wire + Shaped>(bytes: &[u8]) -> Result<T, JsonRefused> {
    let mut reader = serde_json::Deserializer::from_slice(bytes);
    let left = Cell::new(MAX_ITEMS);
    let json = Item(&left)
        .deserialize(&mut reader)
        .and_then(|json| reader.end().map(|()| json))
        .map_err(|error| JsonRefused::Json {
            line: error.line(),
            column: error.column(),
        })?;
    let value = read(&json, &T::SHAPE)?;
    profile::check_value(&value).map_err(DecodeError::Profile)?;
    Ok(T::from_cbor(&value)?)
}

/// JSON, without what no type of the API has.
enum Json {
    Bool(bool),
    Number(i64),
    Text(String),
    List(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

/// Reads one value, and takes it and what it holds from the count that is left.
#[derive(Clone, Copy)]
struct Item<'a>(&'a Cell<usize>);

impl Item<'_> {
    fn count<E: Error>(self) -> Result<(), E> {
        let left = self.0.get().checked_sub(1);
        self.0
            .set(left.ok_or_else(|| E::custom("too many values"))?);
        Ok(())
    }
}

impl<'de> DeserializeSeed<'de> for Item<'_> {
    type Value = Json;

    fn deserialize<D: serde::Deserializer<'de>>(self, reader: D) -> Result<Json, D::Error> {
        self.count()?;
        reader.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Item<'_> {
    type Value = Json;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a value of the client API")
    }

    fn visit_bool<E: Error>(self, value: bool) -> Result<Json, E> {
        Ok(Json::Bool(value))
    }

    fn visit_i64<E: Error>(self, value: i64) -> Result<Json, E> {
        if (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&value) {
            Ok(Json::Number(value))
        } else {
            Err(E::custom("a number JavaScript does not hold exactly"))
        }
    }

    fn visit_u64<E: Error>(self, value: u64) -> Result<Json, E> {
        self.visit_i64(i64::try_from(value).unwrap_or(i64::MAX))
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<Json, E> {
        Ok(Json::Text(value.to_owned()))
    }

    fn visit_string<E: Error>(self, value: String) -> Result<Json, E> {
        Ok(Json::Text(value))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Json, A::Error> {
        let mut list = Vec::new();
        while let Some(item) = items.next_element_seed(self)? {
            list.push(item);
        }
        Ok(Json::List(list))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<Json, A::Error> {
        let mut object = BTreeMap::new();
        while let Some(name) = members.next_key::<String>()? {
            self.count()?;
            let value = members.next_value_seed(self)?;
            if object.insert(name, value).is_some() {
                return Err(A::Error::custom("a field given twice"));
            }
        }
        Ok(Json::Object(object))
    }
}

fn expected(type_name: &'static str, expected: &'static str) -> DecodeError {
    DecodeError::Expected {
        type_name,
        expected,
    }
}

fn invalid(type_name: &'static str, reason: &'static str) -> DecodeError {
    DecodeError::Invalid { type_name, reason }
}

fn text<'a>(json: &'a Json, type_name: &'static str) -> Result<&'a str, DecodeError> {
    match json {
        Json::Text(text) => Ok(text),
        _ => Err(expected(type_name, "text")),
    }
}

fn members<'a>(
    json: &'a Json,
    type_name: &'static str,
) -> Result<&'a BTreeMap<String, Json>, DecodeError> {
    match json {
        Json::Object(members) => Ok(members),
        _ => Err(expected(type_name, "an object")),
    }
}

fn undeclared(type_name: &'static str, field: &str) -> DecodeError {
    DecodeError::UnknownField {
        type_name,
        field: field.to_owned(),
    }
}

/// The value on the wire of `json`, which has this shape.
fn read(json: &Json, shape: &Shape) -> Result<Cbor, DecodeError> {
    match shape {
        Shape::Bool => match json {
            Json::Bool(value) => Ok(value.to_cbor()),
            _ => Err(expected("bool", "true or false")),
        },
        Shape::Number => match json {
            Json::Number(number) => Ok(number.to_cbor()),
            _ => Err(expected("a number", "a number")),
        },
        Shape::Uint64 => {
            let text = text(json, "u64")?;
            text.parse::<u64>()
                .ok()
                .filter(|number| number.to_string() == text)
                .map(|number| number.to_cbor())
                .ok_or_else(|| invalid("u64", "not the digits of one"))
        }
        // A name that is none of the set is refused with the names the type has.
        Shape::Text | Shape::Names { .. } => text(json, "text").map(Cbor::from),
        Shape::Id => Id::parse(text(json, "Id")?)
            .map(|id| id.to_cbor())
            .map_err(|_| invalid("Id", "not a lowercase hyphenated UUIDv7")),
        Shape::CallId => CallId::parse(text(json, "CallId")?)
            .map(|id| id.to_cbor())
            .map_err(|_| invalid("CallId", "not the lowercase hyphenated text of a UUID")),
        Shape::Body(shape) | Shape::Open(shape) => read(json, shape),
        Shape::Time => {
            let text = text(json, "UtcMillis")?;
            UtcMillis::parse_rfc3339(text)
                .ok()
                .filter(|time| time.to_string() == text)
                .map(|time| time.to_cbor())
                .ok_or_else(|| invalid("UtcMillis", "not an instant as this API writes it"))
        }
        Shape::Bytes => bytes(text(json, "bytes")?)
            .map(Cbor::Bytes)
            .ok_or_else(|| invalid("bytes", "not base64url without padding")),
        Shape::List(shape) => match json {
            Json::List(items) => items
                .iter()
                .map(|item| read(item, shape))
                .collect::<Result<_, _>>()
                .map(Cbor::Array),
            _ => Err(expected("array", "an array")),
        },
        Shape::Record { name, fields, .. } => {
            let mut record = Map::new();
            for (member, value) in members(json, name)? {
                let field = fields
                    .iter()
                    .find(|field| field.name == member)
                    .ok_or_else(|| undeclared(name, member))?;
                let value = read(value, field.shape)?;
                profile::insert_unique(&mut record, Cbor::from(field.name), value)?;
            }
            Ok(Cbor::Map(record))
        }
        Shape::Choice { name, variants, .. } => {
            let members = members(json, name)?;
            if let Some(member) = members
                .keys()
                .find(|key| ![KIND, VALUE].contains(&key.as_str()))
            {
                return Err(undeclared(name, member));
            }
            let kind = members.get(KIND).ok_or(DecodeError::MissingField {
                type_name: name,
                field: KIND,
            })?;
            let kind = text(kind, name)?;
            let variant = variants
                .iter()
                .find(|variant| variant.name == kind)
                .ok_or_else(|| DecodeError::UnknownName {
                    type_name: name,
                    name: kind.to_owned(),
                })?;
            match (variant.payload, members.get(VALUE)) {
                ([], None) => Ok(Cbor::from(variant.name)),
                ([shape], Some(value)) => Ok(wire::tagged(variant.name, read(value, shape)?)),
                ([], Some(_)) => Err(undeclared(name, VALUE)),
                (_, None) => Err(DecodeError::MissingField {
                    type_name: name,
                    field: VALUE,
                }),
                (_, Some(_)) => unreachable!("{name}: a variant carries one value at most"),
            }
        }
    }
}

/// `value`, of this shape, as a client gets it.
///
/// # Panics
///
/// When the value is not of the shape. One declaration gives both, so no value received can cause it.
pub(super) fn shaped(value: &Cbor, shape: &Shape) -> ClientJson {
    let mut json = String::new();
    write(value, shape, &mut json);
    ClientJson(json)
}

fn write(value: &Cbor, shape: &Shape, json: &mut String) {
    match (shape, value) {
        (Shape::Bool, Cbor::Bool(value)) => json.push_str(&value.to_string()),
        (Shape::Number, Cbor::Unsigned(number)) => json.push_str(&number.to_string()),
        (Shape::Uint64, Cbor::Unsigned(number)) => write_text(&number.to_string(), json),
        (Shape::Text | Shape::Names { .. }, Cbor::Text(text)) => write_text(text, json),
        (Shape::Id, value) => write_text(&of::<Id>(value).to_string(), json),
        (Shape::CallId, value) => write_text(&of::<CallId>(value).to_string(), json),
        (Shape::Body(shape) | Shape::Open(shape), value) => write(value, shape, json),
        (Shape::Time, value) => write_text(&of::<UtcMillis>(value).to_string(), json),
        (Shape::Bytes, value) => write_text(&base64url(&of::<ByteString>(value).0), json),
        (Shape::List(shape), Cbor::Array(items)) => {
            json.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    json.push(',');
                }
                write(item, shape, json);
            }
            json.push(']');
        }
        (Shape::Record { fields, .. }, Cbor::Map(record)) => {
            json.push('{');
            let mut separator = "";
            for field in *fields {
                let name = Cbor::from(field.name);
                if let Some((_, value)) = record.iter().find(|(key, _)| **key == name) {
                    json.push_str(separator);
                    separator = ",";
                    write_text(field.name, json);
                    json.push(':');
                    write(value, field.shape, json);
                }
            }
            json.push('}');
        }
        (Shape::Choice { name, variants, .. }, value) => {
            let read = wire::variant(value, name)
                .unwrap_or_else(|_| panic!("{name} has the form of a choice"));
            json.push_str("{\"kind\":");
            write_text(read.name, json);
            if let Some(payload) = read.payload {
                let variant = variants.iter().find(|variant| variant.name == read.name);
                let shape = variant.and_then(|variant| variant.payload.first());
                json.push_str(",\"value\":");
                write(
                    payload,
                    shape.expect("a variant that carries a value"),
                    json,
                );
            }
            json.push('}');
        }
        (shape, _) => panic!("a value is not of the shape {shape:?}"),
    }
}

fn of<T: Wire>(value: &Cbor) -> T {
    T::from_cbor(value).unwrap_or_else(|_| panic!("a type writes what it reads"))
}

fn write_text(text: &str, json: &mut String) {
    json.push_str(&serde_json::Value::from(text).to_string());
}

/// RFC 4648, section 5.
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub(crate) fn base64url(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let mut octets = [0; 4];
        octets[1..=group.len()].copy_from_slice(group);
        let bits = u32::from_be_bytes(octets);
        for digit in 0..=group.len() {
            let value = (bits >> (18 - 6 * digit)) & 0x3f;
            text.push(char::from(BASE64URL[value as usize]));
        }
    }
    text
}

/// The bytes of `text`, `None` unless it is the one text they have.
pub(crate) fn bytes(text: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(text.len() / 4 * 3 + 2);
    let (mut bits, mut held) = (0_u32, 0);
    for digit in text.bytes() {
        let value = match digit {
            b'A'..=b'Z' => digit - b'A',
            b'a'..=b'z' => digit - b'a' + 26,
            b'0'..=b'9' => digit - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(value);
        held += 6;
        if held >= 8 {
            held -= 8;
            bytes.push((bits >> held) as u8);
            bits &= (1 << held) - 1;
        }
    }
    // Six bits left over are a digit too many, others that are set a second text for the same bytes.
    (held < 6 && bits == 0).then_some(bytes)
}
