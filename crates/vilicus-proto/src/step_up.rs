//! The request a step-up confirms (D71, D124, I33; Story 7.6): what is hashed into the challenge a member signs.

use vilicus_types::{ActionName, Id};

use crate::value::Cbor;
use crate::wire::{self, ByteString, DecodeError, Fields, Wire};

/// Bytes of the id of a request.
pub const STEP_UP_ID_LEN: usize = 16;

/// What a member confirms: one action, once. Its canonical bytes ([`CanonicalBytes`](crate::CanonicalBytes)) are
/// what the Core stores, hashes, and executes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepUpRequest {
    /// Drawn at random by the Core, so that two identical actions have two requests.
    pub id: [u8; STEP_UP_ID_LEN],
    /// Who asked, and who alone may confirm.
    pub member: Id,
    /// The action.
    pub action: ActionName,
    /// Its parameters, in their own canonical encoding: whoever executes the action reads them from here.
    pub parameters: Vec<u8>,
}

impl Wire for StepUpRequest {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("id", Cbor::Bytes(self.id.to_vec())),
            ("member", self.member.to_cbor()),
            ("action", self.action.to_cbor()),
            ("parameters", Cbor::Bytes(self.parameters.clone())),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "StepUpRequest";
        let mut fields = Fields::open(value, TYPE)?;
        let ByteString(id) = fields.required("id")?;
        let request = Self {
            id: id.try_into().map_err(|_| DecodeError::Invalid {
                type_name: TYPE,
                reason: "an id of another length",
            })?,
            member: fields.required("member")?,
            action: fields.required("action")?,
            parameters: fields.required::<ByteString>("parameters")?.0,
        };
        fields.finish()?;
        Ok(request)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::vocabulary::tests::sample_id;

    pub(crate) fn sample() -> StepUpRequest {
        StepUpRequest {
            id: [7; STEP_UP_ID_LEN],
            member: sample_id(),
            action: ActionName::from_static("sample.act"),
            parameters: vec![0xa0],
        }
    }

    #[test]
    fn an_id_of_another_length_is_refused() {
        for len in [0, STEP_UP_ID_LEN - 1, STEP_UP_ID_LEN, STEP_UP_ID_LEN + 1] {
            let value = wire::record([
                ("id", Cbor::Bytes(vec![7; len])),
                ("member", sample_id().to_cbor()),
                ("action", sample().action.to_cbor()),
                ("parameters", Cbor::Bytes(vec![0xa0])),
            ]);
            let read = StepUpRequest::from_cbor(&value);
            assert_eq!(read.is_ok(), len == STEP_UP_ID_LEN, "{len}");
        }
    }
}
