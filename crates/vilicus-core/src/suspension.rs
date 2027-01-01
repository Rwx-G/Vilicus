//! The acknowledgement of a clock jump by an adult (AD-30, D165, D194; Story 11.9).
//!
//! While a suspension of the security delays lasts, every page of every adult says so, whether or not a push could
//! tell them: a clock that is far off has no certificate of a push server valid. One of them compares the time of the
//! server with their own, and confirms with a step-up that it is right.
//!
//! What they confirm names the suspension and the last doubt of the clocks as they were shown, and the time the server
//! had. It is refused once either is another. An acknowledgement on a clock that is wrong all the same ends no delay
//! early, since each lacks its uptime still ([`deadlines`](crate::deadlines)), and putting the clock right is a jump
//! again.
//!
//! The adult who gains by a delay may acknowledge too: the time it takes stays what it was, and a household of one
//! adult has nobody else. Every adult is told that it was them. Somebody whose account is being recovered may not:
//! whoever has their session may be who the recovery is to throw out.

use std::sync::Arc;

use vilicus_proto::client::{
    ApiError, ClockStatus, ClockToAcknowledge, DelaysSuspended, StepUpPrompt,
};
use vilicus_proto::value::Cbor;
use vilicus_proto::wire::{self, DecodeError, Fields, Wire};
use vilicus_storage::{CoreTables, SuspensionId};
use vilicus_types::{ActionName, DeadlineKind, Id, UtcMillis};

use crate::core_db::{CoreDbError, Opening};
use crate::passkeys::access::admitting::admitted_adults;
use crate::passkeys::access::{Access, Admitted};
use crate::passkeys::step_up::{Done, NotDone, StepUpAction};

/// What a member has to do with the security delays there are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Part {
    /// Whether they may acknowledge a suspension.
    pub(crate) may_acknowledge: bool,
    /// Whether one of the delays holds back something they asked for.
    pub(crate) is_own: bool,
}

impl Part {
    /// Somebody who was added acknowledges nothing before they are admitted: the household is what they gain by a delay
    /// (D212).
    pub(crate) fn of(tables: &CoreTables<'_>, member: Id) -> vilicus_storage::Result<Self> {
        let deadlines = tables.deadlines()?;
        let is_recovered = deadlines.iter().any(|row| {
            let is_recovery = match row.deadline.kind {
                DeadlineKind::RecoveryWait | DeadlineKind::RecoveryCap => true,
                DeadlineKind::AdultVeto
                | DeadlineKind::AdultVetoCap
                | DeadlineKind::RequestExpiry
                | DeadlineKind::UnlockWindow => false,
            };
            is_recovery && row.deadline.subject == member
        });
        let is_own = deadlines
            .iter()
            .any(|row| !row.is_over && row.deadline.gained_by == Some(member));
        Ok(Self {
            may_acknowledge: !is_recovered && admitted_adults(tables)?.contains(&member),
            is_own,
        })
    }
}

/// Whether the clock is trusted, for the member `by`.
pub(crate) async fn status(access: &Access, by: &Admitted) -> Result<ClockStatus, ApiError> {
    let core_db = access.core_db_opening();
    let core_db = core_db.get().ok_or(ApiError::StorageUnavailable)?;
    let read = core_db.clock_state_for(by.member()).await;
    let (state, part) = read.map_err(|_| ApiError::StorageUnavailable)?;
    let held = state.deadlines.iter();
    let held = held.filter(|deadline| deadline.kind.is_security_delay() && !deadline.is_over);
    let suspended = state.suspension.map(|row| DelaysSuspended {
        suspension: number_of(row.id),
        last_doubt: state.last_doubt,
        cause: row.cause,
        since: row.suspended_at,
        before: row.moved.before,
        after: row.moved.after,
        is_measured: row.moved.is_measured,
        delays: held.map(|deadline| deadline.kind).collect(),
        is_own: part.is_own,
        may_acknowledge: part.may_acknowledge,
    });
    Ok(ClockStatus {
        now: state.now,
        suspended,
    })
}

/// Asks the member `by` to confirm that they acknowledge what they were shown.
pub(crate) async fn begin(
    access: &Access,
    by: &Admitted,
    asked: ClockToAcknowledge,
) -> Result<StepUpPrompt, ApiError> {
    let ClockStatus { now, suspended } = status(access, by).await?;
    let suspended = suspended.ok_or(ApiError::ClockNotSuspended)?;
    if (suspended.suspension, suspended.last_doubt) != (asked.suspension, asked.last_doubt) {
        return Err(ApiError::ClockMovedAgain);
    }
    if !suspended.may_acknowledge {
        return Err(ApiError::ClockNotTheirs);
    }
    let action = AcknowledgeIt {
        asked,
        now,
        own_delay: suspended.is_own,
    };
    let core_db = access.core_db_opening();
    access.begin_step_up(by, action, core_db).await
}

/// SQLite counts its ids from one.
fn number_of(id: SuspensionId) -> u64 {
    id.as_i64().unsigned_abs()
}

/// The acknowledgement, as it is confirmed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct AcknowledgeIt {
    pub(crate) asked: ClockToAcknowledge,
    /// What the clock of the server showed as they were asked: that is what they say is right.
    pub(crate) now: UtcMillis,
    /// Whether one of the delays that then go on is for a change of their own.
    pub(crate) own_delay: bool,
}

impl Wire for AcknowledgeIt {
    fn to_cbor(&self) -> Cbor {
        wire::record([
            ("suspension", self.asked.suspension.to_cbor()),
            ("last_doubt", self.asked.last_doubt.to_cbor()),
            ("now", self.now.to_cbor()),
            ("own_delay", self.own_delay.to_cbor()),
        ])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "AcknowledgeIt")?;
        let read = Self {
            asked: ClockToAcknowledge {
                suspension: fields.required("suspension")?,
                last_doubt: fields.required("last_doubt")?,
            },
            now: fields.required("now")?,
            own_delay: fields.required("own_delay")?,
        };
        fields.finish()?;
        Ok(read)
    }
}

impl StepUpAction for AcknowledgeIt {
    const NAME: ActionName = ActionName::from_static("clock.acknowledge_jump");
    type Context = Arc<Opening>;

    fn own_delay(&self) -> Option<bool> {
        Some(self.own_delay)
    }

    fn run(self, member: Id, core_db: Arc<Opening>) -> Done<'static> {
        Box::pin(async move {
            let core_db = core_db.get().ok_or(NotDone)?;
            let id = i64::try_from(self.asked.suspension).map_err(|_| NotDone)?;
            let id = SuspensionId::from_i64(id);
            let last_doubt = self.asked.last_doubt;
            let done = core_db.acknowledge_as_adult(id, last_doubt, member, self.own_delay);
            done.await.map_err(|_: CoreDbError| NotDone)
        })
    }
}
