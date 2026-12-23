//! What the host's CLI asks of the Core over the administration socket, and what the Core answers
//! (spine AD-55, PRD FR-3). A story that builds a command adds its messages here.

use vilicus_types::{DeadlineKind, SuspensionCause, UtcMillis};

use crate::message::RequestBody;
use crate::value::Cbor;
use crate::wire::{self, DecodeError, Fields, Wire};

/// A command of the CLI, or one step of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminRequest {
    /// Whether the security delays are suspended, and which are pending.
    ClockState,
    /// Ends one suspension of the security delays, as the instance admin.
    ClockAcknowledge {
        /// The [`Suspension::id`] the operator was shown.
        suspension: i64,
        /// The [`Suspension::last_doubt`] that came with it: refused if the clocks came in doubt, or
        /// the Core was restarted, since.
        last_doubt: u64,
    },
}

impl RequestBody for AdminRequest {
    fn writes(&self) -> bool {
        match self {
            Self::ClockState => false,
            Self::ClockAcknowledge { .. } => true,
        }
    }
}

impl Wire for AdminRequest {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::ClockState => Cbor::from("clock_state"),
            Self::ClockAcknowledge {
                suspension,
                last_doubt,
            } => wire::tagged(
                "clock_acknowledge",
                wire::record([
                    ("suspension", suspension.to_cbor()),
                    ("last_doubt", last_doubt.to_cbor()),
                ]),
            ),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "AdminRequest";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "clock_state" => read.no_payload(TYPE).map(|()| Self::ClockState),
            "clock_acknowledge" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let request = Self::ClockAcknowledge {
                    suspension: fields.required("suspension")?,
                    last_doubt: fields.required("last_doubt")?,
                };
                fields.finish()?;
                Ok(request)
            }
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// What an [`AdminRequest`] gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminReply {
    /// To [`AdminRequest::ClockState`].
    ClockState(ClockState),
    /// To [`AdminRequest::ClockAcknowledge`]: it is done.
    ClockAcknowledged {
        /// The security delays still pending with their new ends; `None` when they could not be read
        /// once the suspension had ended.
        delays: Option<Vec<PendingDelay>>,
    },
}

impl Wire for AdminReply {
    fn to_cbor(&self) -> Cbor {
        match self {
            Self::ClockState(state) => wire::tagged("clock_state", state.to_cbor()),
            Self::ClockAcknowledged { delays } => {
                let delays = delays.as_ref().map(|delays| ("delays", delays.to_cbor()));
                wire::tagged("clock_acknowledged", wire::record(delays))
            }
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "AdminReply";
        let read = wire::variant(value, TYPE)?;
        let payload = read.payload(TYPE)?;
        match read.name {
            "clock_state" => ClockState::from_cbor(payload).map(Self::ClockState),
            "clock_acknowledged" => {
                let mut fields = Fields::open(payload, TYPE)?;
                let delays = fields.optional("delays")?;
                fields.finish()?;
                Ok(Self::ClockAcknowledged { delays })
            }
            _ => Err(read.unknown(TYPE)),
        }
    }
}

/// The clocks of the Core and the security delays that count on them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClockState {
    /// The wall clock of the host, as the Core reads it.
    pub now: UtcMillis,
    /// The suspension that lasts, if one does.
    pub suspension: Option<Suspension>,
    /// The security delays that are not over, the oldest first.
    pub delays: Vec<PendingDelay>,
}

impl Wire for ClockState {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("now", self.now.to_cbor()),
            ("delays", self.delays.to_cbor()),
        ];
        if let Some(suspension) = &self.suspension {
            fields.push(("suspension", suspension.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "ClockState")?;
        let state = Self {
            now: fields.required("now")?,
            suspension: fields.optional("suspension")?,
            delays: fields.required("delays")?,
        };
        fields.finish()?;
        Ok(state)
    }
}

/// A suspension of the security delays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suspension {
    /// What names it, for [`AdminRequest::ClockAcknowledge`].
    pub id: i64,
    /// Why.
    pub cause: SuspensionCause,
    /// When it began, on the clock that was in doubt.
    pub since: UtcMillis,
    /// Names the last time the clocks came in doubt, which a later one during the same suspension
    /// changes. For [`AdminRequest::ClockAcknowledge`], and for nobody to read.
    pub last_doubt: u64,
}

impl Wire for Suspension {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("id", self.id.to_cbor()),
            ("cause", self.cause.to_cbor()),
            ("since", self.since.to_cbor()),
            ("last_doubt", self.last_doubt.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "Suspension")?;
        let suspension = Self {
            id: fields.required("id")?,
            cause: fields.required("cause")?,
            since: fields.required("since")?,
            last_doubt: fields.required("last_doubt")?,
        };
        fields.finish()?;
        Ok(suspension)
    }
}

/// A security delay that is not over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingDelay {
    /// What it is for.
    pub kind: DeadlineKind,
    /// When it ends on the wall clock, at the earliest.
    pub ends_at: UtcMillis,
}

impl Wire for PendingDelay {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("kind", self.kind.to_cbor()),
            ("ends_at", self.ends_at.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "PendingDelay")?;
        let delay = Self {
            kind: fields.required("kind")?,
            ends_at: fields.required("ends_at")?,
        };
        fields.finish()?;
        Ok(delay)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{decode, encode};

    fn delays() -> Vec<PendingDelay> {
        let ends_at = UtcMillis::from_millis(1_700_000_000_000).expect("in range");
        DeadlineKind::ALL
            .iter()
            .map(|kind| PendingDelay {
                kind: *kind,
                ends_at,
            })
            .collect()
    }

    #[test]
    fn every_request_round_trips_and_the_one_that_changes_something_writes() {
        let acknowledge = AdminRequest::ClockAcknowledge {
            suspension: 7,
            last_doubt: 8,
        };
        for (request, writes) in [(AdminRequest::ClockState, false), (acknowledge, true)] {
            let bytes = encode(&request).expect("in the profile");
            assert_eq!(decode::<AdminRequest>(&bytes), Ok(request));
            assert_eq!(request.writes(), writes);
            assert!(!request.carries_secret());
        }
    }

    #[test]
    fn every_reply_round_trips() {
        let suspensions = SuspensionCause::ALL.iter().map(|cause| Suspension {
            id: 3,
            cause: *cause,
            since: UtcMillis::UNIX_EPOCH,
            last_doubt: 5,
        });
        let states = suspensions.map(Some).chain([None]).map(|suspension| {
            AdminReply::ClockState(ClockState {
                now: UtcMillis::UNIX_EPOCH,
                suspension,
                delays: delays(),
            })
        });
        let acknowledged = [None, Some(Vec::new()), Some(delays())]
            .map(|delays| AdminReply::ClockAcknowledged { delays });
        for reply in states.chain(acknowledged) {
            let bytes = encode(&reply).expect("in the profile");
            assert_eq!(decode::<AdminReply>(&bytes), Ok(reply));
        }
    }
}
