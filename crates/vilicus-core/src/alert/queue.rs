//! The alert queue in `core.db` (spine AD-32; Story 5.2, AC5).
//!
//! # Once per cause
//!
//! An alert raised again while nobody has begun to receive the first is counted on it. Once one
//! recipient may have it, the next one is an alert of its own.
//!
//! # Deliveries
//!
//! Whoever delivers alerts (Story 8.1) resolves an alert's audience to its recipients once
//! ([`address`]), and commits that an attempt begins before it sends anything ([`begin`]), then how it
//! ended ([`finish`]). So a crash loses no alert, and one between the two leaves the attempt `sending`,
//! which the next start turns to `interrupted`: the recipient may have the alert or not. It can be
//! sent again, and the caller is told that it may be a repeat ([`Attempt::may_repeat`]), so that no
//! repeat goes out unknown.
//!
//! # The bound
//!
//! The queue holds [`ALERT_QUEUE_MAX`] alerts. Room is made from the alerts every recipient has, the
//! oldest first, then, for an alert about security, from the oldest that is not. Each alert lost that
//! way, or refused for want of room, raises [`InstanceAdminAlert::AlertsDropped`] once. An alert about
//! security is never dropped: with no room left it is counted on an undelivered one of the same cause,
//! or, the first of its cause, stored beyond the bound.

use vilicus_storage::{
    AlertDeliveryRow, AlertId, AlertRecipient, AlertRow, CoreTables, Error, NewAlert, Result,
};
use vilicus_types::{AlertAudience, AlertDeliveryState, UtcMillis};

use super::{Alert, InstanceAdminAlert};

/// The alerts the queue holds, delivered ones included. `[ASSUMPTION]`.
pub const ALERT_QUEUE_MAX: u64 = 1_000;

/// An alert of the queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedAlert {
    /// Its id.
    pub id: AlertId,
    /// The alert, as last raised.
    pub alert: Alert,
    /// When the queue first took it.
    pub raised_at: UtcMillis,
    /// When the queue last took it.
    pub last_raised_at: UtcMillis,
    /// How many times it was raised.
    pub times: u32,
    /// Where its delivery to each recipient stands; empty until it is addressed.
    pub deliveries: Vec<AlertDeliveryRow>,
}

/// A delivery attempt that was begun.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attempt {
    /// An earlier attempt was interrupted: the recipient may already have the alert.
    pub may_repeat: bool,
}

/// How a delivery attempt ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// The recipient's channel took the alert.
    Delivered,
    /// It did not, for certain: the alert stays to be sent.
    Failed,
}

/// Why a step of a delivery was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeliveryRefused {
    /// The queue holds no such alert.
    UnknownAlert,
    /// It was addressed already: its recipients are settled once.
    AlreadyAddressed,
    /// No recipient was given, or one the audience does not hold.
    WrongRecipients,
    /// The alert is not addressed to that recipient.
    NotARecipient,
    /// The delivery is not in the state this step starts from.
    WrongState,
}

fn stored(row: AlertRow) -> Result<QueuedAlert> {
    let alert = Alert::from_stored(row.audience, &row.kind, &row.parameters);
    Ok(QueuedAlert {
        id: row.id,
        alert: alert.ok_or(Error::MalformedCoreRow {
            table: "alerts",
            column: "parameters",
        })?,
        raised_at: row.raised_at,
        last_raised_at: row.last_raised_at,
        times: row.times,
        deliveries: row.deliveries,
    })
}

/// Nobody can have received it.
fn is_untouched(row: &AlertRow) -> bool {
    row.deliveries
        .iter()
        .all(|delivery| delivery.state == AlertDeliveryState::Pending && delivery.attempts == 0)
}

/// Every recipient has it.
fn is_delivered(row: &AlertRow) -> bool {
    !row.deliveries.is_empty()
        && row
            .deliveries
            .iter()
            .all(|delivery| delivery.state == AlertDeliveryState::Delivered)
}

/// Raises `alert` at `at`, in the caller's transaction (the module documentation).
pub(crate) fn raise(tables: &CoreTables<'_>, alert: &Alert, at: UtcMillis) -> Result<()> {
    let form = alert.stored_form();
    let new = NewAlert {
        audience: alert.audience(),
        kind: form.kind,
        parameters: &form.parameters,
        cause: &form.cause,
        is_security: alert.is_security(),
    };
    let alike = tables.alerts_like(&new)?;
    if let Some(same) = alike.iter().rfind(|row| is_untouched(row)) {
        return tables.repeat_alert(same.id, new.parameters, at);
    }
    if tables.alert_count()? >= ALERT_QUEUE_MAX && !make_room(tables, new.is_security, at)? {
        if !new.is_security {
            return note_dropped(tables, at);
        }
        if let Some(same) = alike.iter().rfind(|row| !is_delivered(row)) {
            return tables.repeat_alert(same.id, new.parameters, at);
        }
    }
    tables.insert_alert(&new, at).map(drop)
}

/// Removes one alert so that another fits; false when none may go.
fn make_room(tables: &CoreTables<'_>, for_security: bool, at: UtcMillis) -> Result<bool> {
    let alerts = tables.alerts()?;
    if let Some(delivered) = alerts.iter().find(|row| is_delivered(row)) {
        tables.remove_alert(delivered.id)?;
        return Ok(true);
    }
    match alerts.iter().find(|row| !row.is_security) {
        Some(other) if for_security => {
            tables.remove_alert(other.id)?;
            note_dropped(tables, at)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Counts one alert lost, whatever room there is.
fn note_dropped(tables: &CoreTables<'_>, at: UtcMillis) -> Result<()> {
    let alert = Alert::from(InstanceAdminAlert::AlertsDropped);
    let form = alert.stored_form();
    let new = NewAlert {
        audience: alert.audience(),
        kind: form.kind,
        parameters: &form.parameters,
        cause: &form.cause,
        is_security: alert.is_security(),
    };
    match tables
        .alerts_like(&new)?
        .iter()
        .rfind(|row| !is_delivered(row))
    {
        Some(same) => tables.repeat_alert(same.id, new.parameters, at),
        None => tables.insert_alert(&new, at).map(drop),
    }
}

/// Every alert of the queue, the oldest first.
pub(crate) fn all(tables: &CoreTables<'_>) -> Result<Vec<QueuedAlert>> {
    tables.alerts()?.into_iter().map(stored).collect()
}

/// Settles the recipients of the alert `id`, once.
pub(crate) fn address(
    tables: &CoreTables<'_>,
    id: AlertId,
    recipients: &[AlertRecipient],
    at: UtcMillis,
) -> Result<core::result::Result<(), DeliveryRefused>> {
    let Some(row) = tables.alert(id)? else {
        return Ok(Err(DeliveryRefused::UnknownAlert));
    };
    if !row.deliveries.is_empty() {
        return Ok(Err(DeliveryRefused::AlreadyAddressed));
    }
    let fits = |recipient: &AlertRecipient| match (row.audience, recipient) {
        (AlertAudience::InstanceAdmin, AlertRecipient::InstanceAdmin)
        | (AlertAudience::EveryAdult, AlertRecipient::Member(_)) => true,
        (AlertAudience::InstanceAdmin, AlertRecipient::Member(_))
        | (AlertAudience::EveryAdult, AlertRecipient::InstanceAdmin) => false,
    };
    if recipients.is_empty() || !recipients.iter().all(fits) {
        return Ok(Err(DeliveryRefused::WrongRecipients));
    }
    for recipient in recipients {
        tables.put_delivery(
            id,
            &AlertDeliveryRow {
                recipient: *recipient,
                state: AlertDeliveryState::Pending,
                attempts: 0,
                changed_at: at,
            },
        )?;
    }
    Ok(Ok(()))
}

/// The delivery of the alert `id` to `recipient`.
fn delivery(
    tables: &CoreTables<'_>,
    id: AlertId,
    recipient: AlertRecipient,
) -> Result<core::result::Result<AlertDeliveryRow, DeliveryRefused>> {
    let Some(row) = tables.alert(id)? else {
        return Ok(Err(DeliveryRefused::UnknownAlert));
    };
    let found = row
        .deliveries
        .into_iter()
        .find(|delivery| delivery.recipient == recipient);
    Ok(found.ok_or(DeliveryRefused::NotARecipient))
}

/// An attempt to deliver the alert `id` to `recipient` begins; nothing is sent before this commits.
pub(crate) fn begin(
    tables: &CoreTables<'_>,
    id: AlertId,
    recipient: AlertRecipient,
    at: UtcMillis,
) -> Result<core::result::Result<Attempt, DeliveryRefused>> {
    let found = match delivery(tables, id, recipient)? {
        Ok(found) => found,
        Err(refused) => return Ok(Err(refused)),
    };
    let may_repeat = match found.state {
        AlertDeliveryState::Pending => false,
        AlertDeliveryState::Interrupted => true,
        AlertDeliveryState::Sending | AlertDeliveryState::Delivered => {
            return Ok(Err(DeliveryRefused::WrongState));
        }
    };
    tables.put_delivery(
        id,
        &AlertDeliveryRow {
            recipient,
            state: AlertDeliveryState::Sending,
            attempts: found.attempts.saturating_add(1),
            changed_at: at,
        },
    )?;
    Ok(Ok(Attempt { may_repeat }))
}

/// The attempt begun for `recipient` ended with `outcome`.
pub(crate) fn finish(
    tables: &CoreTables<'_>,
    id: AlertId,
    recipient: AlertRecipient,
    outcome: AttemptOutcome,
    at: UtcMillis,
) -> Result<core::result::Result<(), DeliveryRefused>> {
    let found = match delivery(tables, id, recipient)? {
        Ok(found) => found,
        Err(refused) => return Ok(Err(refused)),
    };
    if found.state != AlertDeliveryState::Sending {
        return Ok(Err(DeliveryRefused::WrongState));
    }
    let state = match outcome {
        AttemptOutcome::Delivered => AlertDeliveryState::Delivered,
        AttemptOutcome::Failed => AlertDeliveryState::Pending,
    };
    tables.put_delivery(
        id,
        &AlertDeliveryRow {
            state,
            changed_at: at,
            ..found
        },
    )?;
    Ok(Ok(()))
}

/// The attempts an earlier process had begun are interrupted: called as `core.db` is opened.
pub(crate) fn interrupt(tables: &CoreTables<'_>, at: UtcMillis) -> Result<usize> {
    tables.move_deliveries(
        AlertDeliveryState::Sending,
        AlertDeliveryState::Interrupted,
        at,
    )
}
