//! The change streams between the Core and the Gateway (spine AD-56; D187; Story 7.8).
//!
//! The Core sends nothing that nobody asked for. So the Gateway keeps one question open for all the streams it serves
//! ([`GatewayRequest::Changes`](crate::gateway::GatewayRequest::Changes)), which the Core answers as soon as there is
//! something to say. A stream says that something changed, and never what.

use crate::client::Changed;
use crate::value::Cbor;
use crate::wire::{self, DecodeError, Fields, Wire};

/// The most streams open at once, and so the most in a question and in an answer. `[ASSUMPTION]`: a household has
/// fewer browsers that somebody looks at.
pub const MAX_STREAMS: usize = 64;

/// The most records in one notice of a stream. When more changed, everything is read again. `[ASSUMPTION]`.
pub const MAX_CHANGED_RECORDS: usize = 16;

/// Bytes of a [`StreamId`].
pub const STREAM_ID_LEN: usize = 16;

/// The name of a stream between the Core and the Gateway. No client learns it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StreamId([u8; STREAM_ID_LEN]);

impl StreamId {
    /// The one of these bytes, which the Core drew.
    pub const fn from_bytes(bytes: [u8; STREAM_ID_LEN]) -> Self {
        Self(bytes)
    }
}

impl Wire for StreamId {
    fn to_cbor(&self) -> Cbor {
        Cbor::Bytes(self.0.to_vec())
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        wire::fixed_bytes(value, "a stream").map(Self)
    }
}

/// A stream that was just opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenedStream {
    /// Its name.
    pub stream: StreamId,
    /// What the client is told first.
    pub first: Changed,
}

impl Wire for OpenedStream {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("first", self.first.to_cbor()),
            ("stream", self.stream.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "OpenedStream")?;
        let opened = Self {
            stream: fields.required("stream")?,
            first: fields.required("first")?,
        };
        fields.finish()?;
        Ok(opened)
    }
}

/// A stream that a client reads, as the Gateway asks about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldStream {
    /// The stream.
    pub stream: StreamId,
    /// The [`StreamNews::number`] of the last news that the Gateway had of it, or 0. The Core forgets what it told up
    /// to there, and tells everything after it again: an answer that is lost loses nothing.
    pub told: u64,
}

impl Wire for HeldStream {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("stream", self.stream.to_cbor()),
            ("told", self.told.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "HeldStream")?;
        let held = Self {
            stream: fields.required("stream")?,
            told: fields.required("told")?,
        };
        fields.finish()?;
        Ok(held)
    }
}

/// What a stream says next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamNews {
    /// The stream.
    pub stream: StreamId,
    /// The number of the last change in it, for [`HeldStream::told`].
    pub number: u64,
    /// What changed, or nothing when the stream is over: its session ended, or its member has to show who they are.
    pub changed: Option<Changed>,
}

impl Wire for StreamNews {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("number", self.number.to_cbor()),
            ("stream", self.stream.to_cbor()),
        ];
        if let Some(changed) = &self.changed {
            fields.push(("changed", changed.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "StreamNews")?;
        let news = Self {
            stream: fields.required("stream")?,
            number: fields.required("number")?,
            changed: fields.optional("changed")?,
        };
        fields.finish()?;
        Ok(news)
    }
}
