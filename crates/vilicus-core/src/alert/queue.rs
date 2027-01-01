//! The alert queue in `core.db` (spine AD-32; Story 5.2, AC5).
//!
//! # Once per cause
//!
//! There is one alert of a kind about one subject, such as a module's file: raised again, it is counted
//! on it, with the last time and the last occurrence, so one faulty source takes one place however often
//! it fails. Whoever has received it is to receive it again, with its new count, and so is an adult who came in since
//! it was addressed. Once every recipient had it, a repeat is addressed anew, to those the audience holds then.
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
//! # While there is no adult
//!
//! What is for the adults is then addressed to the instance admin, who is the only one there is to tell (D189). The first
//! adults have it too ([`hand_over`]), unless what it is about is over: that nobody but the instance admin was there
//! to be told is what they need to know.
//!
//! # The bound
//!
//! The queue holds [`ALERT_QUEUE_MAX`] alerts. Room is made from the alerts every recipient has, those about security
//! after the others, the one raised last the longest ago first, then, for an alert about security, from those that are
//! not. A recipient has an alert once their channel took it, which does not say that they saw it (R145). Each
//! alert lost before that, or refused for want of room, raises [`InstanceAdminAlert::AlertsDropped`] as many
//! times as it was raised. An alert about security is never dropped before that: with no room left it is stored
//! beyond the bound.

use vilicus_storage::{
    AlertDeliveryRow, AlertId, AlertRecipient, AlertRow, CoreTables, NewAlert, Result,
};
use vilicus_types::{AlertAudience, AlertDeliveryState, Id, UtcMillis};

use super::waiting::WaitingAlert;
use super::{Alert, InstanceAdminAlert, Over};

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
    /// Since when what it is about is over, where the Core knows it ([`Over`]): it stays, and says so.
    pub over_at: Option<UtcMillis>,
    /// Where its delivery to each recipient stands; empty until it is addressed.
    pub deliveries: Vec<AlertDeliveryRow>,
}

/// A delivery attempt that was begun.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attempt {
    /// An earlier attempt was interrupted: the recipient may already have the alert.
    pub may_repeat: bool,
}

/// What a client shows its member of the queue (FR-56).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlertList {
    /// The alerts that are for them, each with how many times it was raised: a push says neither.
    pub alerts: Vec<QueuedAlert>,
    /// How many passkeys they have now: an alert about a new way in is read beside it.
    pub passkeys: usize,
    /// How many paired devices they have now.
    pub devices: usize,
}

/// Whom the alerts for the account `member` are addressed to: that of the instance admin is no member (D189).
pub(crate) fn recipient_of(tables: &CoreTables<'_>, member: Id) -> Result<AlertRecipient> {
    Ok(if tables.instance_admin()? == Some(member) {
        AlertRecipient::InstanceAdmin
    } else {
        AlertRecipient::Member(member)
    })
}

/// The alerts for the account `member`, the last raised first.
pub(crate) fn list(tables: &CoreTables<'_>, member: Id) -> Result<AlertList> {
    let recipient = recipient_of(tables, member)?;
    let mut alerts = all(tables)?;
    alerts.retain(|one| one.deliveries.iter().any(|to| to.recipient == recipient));
    alerts.sort_by_key(|one| std::cmp::Reverse((one.last_raised_at, one.id)));
    let passkeys = tables.passkeys()?;
    let devices = tables.devices()?;
    Ok(AlertList {
        alerts,
        passkeys: passkeys.iter().filter(|one| one.member == member).count(),
        devices: devices.iter().filter(|one| one.member == member).count(),
    })
}

/// How a delivery attempt ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// The recipient's channel took the alert.
    Delivered,
    /// It did not, for certain: the alert stays to be sent.
    Failed,
    /// Nobody knows: the alert stays to be sent, and may be a repeat.
    Unknown,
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

/// `None` for an alert this version does not know, such as a later one's.
fn stored(row: AlertRow) -> Option<QueuedAlert> {
    let alert = Alert::from_stored(row.audience, &row.kind, &row.parameters)?;
    Some(QueuedAlert {
        id: row.id,
        alert,
        raised_at: row.raised_at,
        last_raised_at: row.last_raised_at,
        times: row.times,
        over_at: row.over_at,
        deliveries: row.deliveries,
    })
}

/// Every recipient has it.
fn is_delivered(row: &AlertRow) -> bool {
    !row.deliveries.is_empty()
        && row
            .deliveries
            .iter()
            .all(|delivery| delivery.state == AlertDeliveryState::Delivered)
}

/// Raises `alert` `times` times up to `at`, in the caller's transaction (the module documentation).
pub(crate) fn raise(
    tables: &CoreTables<'_>,
    alert: &Alert,
    times: u32,
    at: UtcMillis,
) -> Result<()> {
    let form = alert.stored_form();
    let new = NewAlert {
        audience: alert.audience(),
        kind: form.kind,
        parameters: &form.parameters,
        cause: &form.cause,
        is_security: alert.is_security(),
    };
    if let Some(same) = tables.alert_like(&new)? {
        return repeat(tables, &same, new.parameters, times, at);
    }
    // The count of the lost ones needs no room: it would take that of another.
    let is_full = *alert != InstanceAdminAlert::AlertsDropped.into()
        && tables.alert_count()? >= ALERT_QUEUE_MAX;
    if is_full && !make_room(tables, new.is_security, at)? && !new.is_security {
        return raise(tables, &InstanceAdminAlert::AlertsDropped.into(), times, at);
    }
    tables.insert_alert(&new, times, at).map(drop)
}

/// Stores what waited ([`Alerts::drain`](super::Alerts::drain)): what is over is so for the alerts stored before, and
/// of those that are raised here for the ones that say it.
pub(crate) fn take(
    tables: &CoreTables<'_>,
    waiting: &[WaitingAlert],
    over: &[Over],
    at: UtcMillis,
) -> Result<()> {
    for one in over {
        end(tables, *one, at)?;
    }
    for one in waiting {
        raise(tables, &one.alert, one.times, at)?;
        if one.is_over {
            for stored in all(tables)? {
                if stored.alert.is_like(&one.alert) {
                    tables.end_alert(stored.id, at)?;
                }
            }
        }
    }
    Ok(())
}

/// Notes on the alerts that `over` ends that what they are about is over. Each stays, and is still told to whoever does
/// not have it.
pub(crate) fn end(tables: &CoreTables<'_>, over: Over, at: UtcMillis) -> Result<()> {
    for one in all(tables)? {
        if over.ends(&one.alert) {
            tables.end_alert(one.id, at)?;
        }
    }
    Ok(())
}

/// The members who are told what is for the adults: those who have a passkey (D188), but for the instance admin, whose
/// account is no member (D189). One who is suspended is told still (D208): somebody else may have done it.
pub(crate) fn adults(tables: &CoreTables<'_>) -> Result<Vec<Id>> {
    let admin = tables.instance_admin()?;
    let mut adults = Vec::new();
    for passkey in tables.passkeys()? {
        if Some(passkey.member) != admin && !adults.contains(&passkey.member) {
            adults.push(passkey.member);
        }
    }
    Ok(adults)
}

/// The adults who can do something: those who are not suspended, and who do not wait for the key of the household still.
/// Whoever was added may be somebody else than the person who was named, until they are admitted (D204).
pub(crate) fn active_adults(tables: &CoreTables<'_>) -> Result<Vec<Id>> {
    let (suspended, additions) = (tables.suspended_members()?, tables.additions()?);
    let mut adults = adults(tables)?;
    adults.retain(|adult| {
        !suspended.contains(adult) && !additions.iter().any(|row| row.member == *adult)
    });
    Ok(adults)
}

/// The delivery to `recipient` of an alert that was not sent to them yet.
fn new_delivery(recipient: AlertRecipient, at: UtcMillis) -> AlertDeliveryRow {
    AlertDeliveryRow {
        recipient,
        state: AlertDeliveryState::Pending,
        attempts: 0,
        told: 0,
        changed_at: at,
    }
}

/// Counts `same` again, and has it sent again to whoever has it, and to the adults it was not addressed to.
fn repeat(
    tables: &CoreTables<'_>,
    same: &AlertRow,
    parameters: &str,
    times: u32,
    at: UtcMillis,
) -> Result<()> {
    tables.repeat_alert(same.id, parameters, times, at)?;
    if is_delivered(same) {
        return tables.remove_deliveries(same.id);
    }
    for delivery in &same.deliveries {
        if delivery.state == AlertDeliveryState::Delivered {
            tables.put_delivery(
                same.id,
                &AlertDeliveryRow {
                    state: AlertDeliveryState::Pending,
                    changed_at: at,
                    ..*delivery
                },
            )?;
        }
    }
    if same.audience == AlertAudience::EveryAdult && !same.deliveries.is_empty() {
        for adult in adults(tables)?.into_iter().map(AlertRecipient::Member) {
            if !same.deliveries.iter().any(|to| to.recipient == adult) {
                tables.put_delivery(same.id, &new_delivery(adult, at))?;
            }
        }
    }
    Ok(())
}

/// Forgets what waits for a member who is no adult any more: nobody else waits for them to have it.
pub(crate) fn forget_gone(tables: &CoreTables<'_>, adults: &[AlertRecipient]) -> Result<()> {
    for row in tables.alerts()? {
        for to in &row.deliveries {
            let waits = matches!(
                to.state,
                AlertDeliveryState::Pending | AlertDeliveryState::Interrupted
            );
            let is_gone =
                to.recipient != AlertRecipient::InstanceAdmin && !adults.contains(&to.recipient);
            if waits && is_gone {
                tables.remove_delivery(row.id, to.recipient)?;
            }
        }
    }
    Ok(())
}

/// Removes one alert so that another fits; false when none may go.
fn make_room(tables: &CoreTables<'_>, for_security: bool, at: UtcMillis) -> Result<bool> {
    if let Some(delivered) = tables.oldest_delivered_alert()? {
        tables.remove_alert(delivered)?;
        return Ok(true);
    }
    match tables.oldest_ordinary_alert()? {
        Some((ordinary, times)) if for_security => {
            tables.remove_alert(ordinary)?;
            raise(tables, &InstanceAdminAlert::AlertsDropped.into(), times, at)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Every alert of the queue this version knows, the oldest first.
pub(crate) fn all(tables: &CoreTables<'_>) -> Result<Vec<QueuedAlert>> {
    Ok(tables.alerts()?.into_iter().filter_map(stored).collect())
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
    let is_without_adults = active_adults(tables)?.is_empty();
    let fits = |recipient: &AlertRecipient| match (row.audience, recipient) {
        (AlertAudience::InstanceAdmin, AlertRecipient::InstanceAdmin)
        | (AlertAudience::EveryAdult, AlertRecipient::Member(_)) => true,
        (AlertAudience::InstanceAdmin, AlertRecipient::Member(_)) => false,
        (AlertAudience::EveryAdult, AlertRecipient::InstanceAdmin) => is_without_adults,
    };
    if recipients.is_empty() || !recipients.iter().all(fits) {
        return Ok(Err(DeliveryRefused::WrongRecipients));
    }
    for recipient in recipients {
        tables.put_delivery(id, &new_delivery(*recipient, at))?;
    }
    Ok(Ok(()))
}

/// Addresses `one` to the first `adults` too, if it was for the adults and went to the instance admin in their place, and
/// if it is not over.
pub(crate) fn hand_over(
    tables: &CoreTables<'_>,
    one: &QueuedAlert,
    adults: &[AlertRecipient],
    at: UtcMillis,
) -> Result<()> {
    let is_with_admin = !one.deliveries.is_empty()
        && one
            .deliveries
            .iter()
            .all(|to| to.recipient == AlertRecipient::InstanceAdmin);
    let is_for_adults = one.alert.audience() == AlertAudience::EveryAdult;
    if is_for_adults && is_with_admin && one.over_at.is_none() {
        for adult in adults {
            tables.put_delivery(one.id, &new_delivery(*adult, at))?;
        }
    }
    Ok(())
}

/// The delivery of the alert `id` to `recipient`, and how many times the alert was raised.
fn delivery(
    tables: &CoreTables<'_>,
    id: AlertId,
    recipient: AlertRecipient,
) -> Result<core::result::Result<(AlertDeliveryRow, u32), DeliveryRefused>> {
    let Some(row) = tables.alert(id)? else {
        return Ok(Err(DeliveryRefused::UnknownAlert));
    };
    let found = row
        .deliveries
        .into_iter()
        .find(|delivery| delivery.recipient == recipient);
    Ok(found
        .map(|delivery| (delivery, row.times))
        .ok_or(DeliveryRefused::NotARecipient))
}

/// An attempt to deliver the alert `id` to `recipient` begins; nothing is sent before this commits.
pub(crate) fn begin(
    tables: &CoreTables<'_>,
    id: AlertId,
    recipient: AlertRecipient,
    at: UtcMillis,
) -> Result<core::result::Result<Attempt, DeliveryRefused>> {
    let (found, times) = match delivery(tables, id, recipient)? {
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
            told: times,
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
    let (found, times) = match delivery(tables, id, recipient)? {
        Ok(found) => found,
        Err(refused) => return Ok(Err(refused)),
    };
    if found.state != AlertDeliveryState::Sending {
        return Ok(Err(DeliveryRefused::WrongState));
    }
    let state = match outcome {
        // Raised again meanwhile: the recipient has an older count.
        AttemptOutcome::Delivered if found.told < times => AlertDeliveryState::Pending,
        AttemptOutcome::Delivered => AlertDeliveryState::Delivered,
        AttemptOutcome::Failed => AlertDeliveryState::Pending,
        AttemptOutcome::Unknown => AlertDeliveryState::Interrupted,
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
    tables.count_unanswered_deliveries()?;
    tables.move_deliveries(
        AlertDeliveryState::Sending,
        AlertDeliveryState::Interrupted,
        at,
    )
}
