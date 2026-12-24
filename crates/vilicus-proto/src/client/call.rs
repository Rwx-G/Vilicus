//! The envelope of every request that may change something (spine AD-28).

use core::fmt;

use vilicus_types::CallId;

use crate::client::json::ClientType;
use crate::client::shape::{Declared, Field, Shape, Shaped};
use crate::value::Cbor;
use crate::wire::{self, DecodeError, Fields, Wire};

/// The body of a request that may change something: what is asked, and the id by which the Core recognises it when
/// it is sent again. The client makes the id, before it puts the call in any queue.
#[derive(Clone, PartialEq, Eq)]
pub struct Call<B> {
    /// The id of the call.
    pub call_id: CallId,
    /// What is asked.
    pub body: B,
}

impl<B> fmt::Debug for Call<B> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Call")
            .field("call_id", &self.call_id)
            .finish_non_exhaustive()
    }
}

const CALL_ID: &str = "call_id";
const BODY: &str = "body";

impl<B: Wire> Wire for Call<B> {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            (CALL_ID, self.call_id.to_cbor()),
            (BODY, self.body.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "Call")?;
        let call = Self {
            call_id: fields.required(CALL_ID)?,
            body: fields.required(BODY)?,
        };
        fields.finish()?;
        Ok(call)
    }
}

impl<B: ClientType> Declared for Call<B> {}

impl<B: ClientType> Shaped for Call<B> {
    const SHAPE: Shape = Shape::Record {
        name: "Call",
        #[cfg(test)]
        doc: &[
            " The body of a request that may change something. The server recognises a call that is sent again by its id,",
            " which the client makes, once for each call, before it puts it in any queue.",
        ],
        fields: &[
            Field {
                name: CALL_ID,
                #[cfg(test)]
                doc: &[" The id of the call."],
                is_optional: false,
                shape: &Shape::CallId,
            },
            Field {
                name: BODY,
                #[cfg(test)]
                doc: &[" What is asked."],
                is_optional: false,
                shape: &Shape::Body(&B::SHAPE),
            },
        ],
    };
}
