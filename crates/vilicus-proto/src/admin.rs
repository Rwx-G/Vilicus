//! What the host's CLI asks of the Core over the administration socket, and what the Core answers
//! (spine AD-55, PRD FR-3). A story that builds a command adds its messages here.

use vilicus_types::{DeadlineKind, SuspensionCause, UtcMillis};

use crate::audit::AuditFinding;
use crate::message::RequestBody;
use crate::value::Cbor;
use crate::wire::{self, DecodeError, Fields, Wire};

/// A command of the CLI, or one step of it.
#[derive(Clone, Debug, PartialEq, Eq)]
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
    /// Keep what a check of the audit chain found, which the CLI had the audit writer make: the Core has
    /// no part in it, and is told so that it can say how the chain stands and record that it was checked.
    AuditChecked {
        /// `None` when the chain could not be checked.
        finding: Option<AuditFinding>,
    },
    /// Whether the audit log lost entries, and nobody acknowledged it yet.
    AuditLossState,
    /// The instance admin knows of the losses they were shown, and is not to be told of them again.
    AuditLossAcknowledge {
        /// The [`AuditLoss::mark`] of each. What the log lost since is not acknowledged by it.
        marks: Vec<u64>,
    },
}

impl RequestBody for AdminRequest {
    fn writes(&self) -> bool {
        match self {
            Self::ClockState | Self::AuditLossState => false,
            Self::ClockAcknowledge { .. }
            | Self::AuditChecked { .. }
            | Self::AuditLossAcknowledge { .. } => true,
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
            Self::AuditChecked { finding } => {
                let finding = finding.map(|finding| ("finding", finding.to_cbor()));
                wire::tagged("audit_checked", wire::record(finding))
            }
            Self::AuditLossState => Cbor::from("audit_loss_state"),
            Self::AuditLossAcknowledge { marks } => wire::tagged(
                "audit_loss_acknowledge",
                wire::record([("marks", marks.to_cbor())]),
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
            "audit_checked" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let finding = fields.optional("finding")?;
                fields.finish()?;
                Ok(Self::AuditChecked { finding })
            }
            "audit_loss_state" => read.no_payload(TYPE).map(|()| Self::AuditLossState),
            "audit_loss_acknowledge" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let marks = fields.required("marks")?;
                fields.finish()?;
                Ok(Self::AuditLossAcknowledge { marks })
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
    /// To [`AdminRequest::AuditChecked`]: it is kept.
    AuditCheckKept,
    /// To [`AdminRequest::AuditLossState`].
    AuditLossState {
        /// One at most for each kind; none when no loss waits to be acknowledged.
        losses: Vec<AuditLoss>,
    },
    /// To [`AdminRequest::AuditLossAcknowledge`]: it is done.
    AuditLossAcknowledged {
        /// A loss that was not shown waits for an acknowledgement of its own.
        is_lost_again: bool,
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
            Self::AuditCheckKept => Cbor::from("audit_check_kept"),
            Self::AuditLossState { losses } => wire::tagged(
                "audit_loss_state",
                wire::record([("losses", losses.to_cbor())]),
            ),
            Self::AuditLossAcknowledged { is_lost_again } => wire::tagged(
                "audit_loss_acknowledged",
                wire::record([("is_lost_again", is_lost_again.to_cbor())]),
            ),
        }
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        const TYPE: &str = "AdminReply";
        let read = wire::variant(value, TYPE)?;
        match read.name {
            "clock_state" => ClockState::from_cbor(read.payload(TYPE)?).map(Self::ClockState),
            "audit_check_kept" => read.no_payload(TYPE).map(|()| Self::AuditCheckKept),
            "audit_loss_state" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let losses = fields.required("losses")?;
                fields.finish()?;
                Ok(Self::AuditLossState { losses })
            }
            "audit_loss_acknowledged" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
                let is_lost_again = fields.required("is_lost_again")?;
                fields.finish()?;
                Ok(Self::AuditLossAcknowledged { is_lost_again })
            }
            "clock_acknowledged" => {
                let mut fields = Fields::open(read.payload(TYPE)?, TYPE)?;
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

/// Entries that the audit log had and lost: its last entry was not the one the Core knew any more, or another log took
/// its place. Of several losses of its kind since the last acknowledgement, this is the largest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditLoss {
    /// Names what is shown here, which a further loss changes. For [`AdminRequest::AuditLossAcknowledge`], and for
    /// nobody to read.
    pub mark: u64,
    /// The kind: another log took the place of the one that had the entries.
    pub is_replaced: bool,
    /// How many entries the log had; `None` when that is not known.
    pub entries_before: Option<u64>,
    /// How many it had after the loss; not fewer when an older copy grew, and then how many are gone is not known.
    pub entries_now: u64,
    /// How many losses of this kind the Core saw since the last acknowledgement.
    pub times: u64,
    /// When it saw the first of them.
    pub first_seen_at: UtcMillis,
    /// When it saw the last.
    pub last_seen_at: UtcMillis,
}

impl Wire for AuditLoss {
    fn to_cbor(&self) -> Cbor {
        let mut fields = vec![
            ("mark", self.mark.to_cbor()),
            ("is_replaced", self.is_replaced.to_cbor()),
            ("entries_now", self.entries_now.to_cbor()),
            ("times", self.times.to_cbor()),
            ("first_seen_at", self.first_seen_at.to_cbor()),
            ("last_seen_at", self.last_seen_at.to_cbor()),
        ];
        if let Some(entries_before) = &self.entries_before {
            fields.push(("entries_before", entries_before.to_cbor()));
        }
        wire::record(fields)
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "AuditLoss")?;
        let loss = Self {
            mark: fields.required("mark")?,
            is_replaced: fields.required("is_replaced")?,
            entries_before: fields.optional("entries_before")?,
            entries_now: fields.required("entries_now")?,
            times: fields.required("times")?,
            first_seen_at: fields.required("first_seen_at")?,
            last_seen_at: fields.required("last_seen_at")?,
        };
        fields.finish()?;
        Ok(loss)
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
    fn every_request_round_trips_and_those_that_change_something_write() {
        let acknowledge = AdminRequest::ClockAcknowledge {
            suspension: 7,
            last_doubt: 8,
        };
        let broken = AuditFinding::Broken {
            sequence: 9,
            flaw: vilicus_types::AuditFlaw::Hash,
        };
        let checked =
            [None, Some(broken)].map(|finding| (AdminRequest::AuditChecked { finding }, true));
        for (request, writes) in [
            (AdminRequest::ClockState, false),
            (acknowledge, true),
            (AdminRequest::AuditLossState, false),
            (
                AdminRequest::AuditLossAcknowledge { marks: vec![6, 7] },
                true,
            ),
        ]
        .into_iter()
        .chain(checked)
        {
            let bytes = encode(&request).expect("in the profile");
            assert_eq!(decode::<AdminRequest>(&bytes), Ok(request.clone()));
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
        let loss = AuditLoss {
            mark: 1,
            is_replaced: false,
            entries_before: Some(2),
            entries_now: 3,
            times: 4,
            first_seen_at: UtcMillis::UNIX_EPOCH,
            last_seen_at: UtcMillis::from_millis(5).expect("in range"),
        };
        let kept = [
            AdminReply::AuditCheckKept,
            AdminReply::AuditLossState { losses: Vec::new() },
            AdminReply::AuditLossState {
                losses: vec![
                    loss,
                    AuditLoss {
                        is_replaced: true,
                        entries_before: None,
                        ..loss
                    },
                ],
            },
            AdminReply::AuditLossAcknowledged {
                is_lost_again: false,
            },
            AdminReply::AuditLossAcknowledged {
                is_lost_again: true,
            },
        ];
        for reply in states.chain(acknowledged).chain(kept) {
            let bytes = encode(&reply).expect("in the profile");
            assert_eq!(decode::<AdminReply>(&bytes), Ok(reply));
        }
    }
}
