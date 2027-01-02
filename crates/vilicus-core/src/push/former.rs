//! What is told to a destination that another one took the place of (FR-56; D207). Whoever changed it may not be its owner,
//! who is alerted nowhere else from then on: so the old place gets one push more, and each adult an alert that says it.
//!
//! The push is the text of any other about security (D135): it has whoever reads it look in Vilicus, where the alert is.
//! It is tried until the server takes it, for [`TOLD_WITHIN`].

use std::time::Duration;

use tokio::time::Instant;
use vilicus_storage::{
    AlertRecipient, CoreTables, FormerDestinationRow, PushDestinationRow, Result,
};
use vilicus_types::UtcMillis;

use super::{Pace, Turn};
use crate::alert::account::{self, AccountChange};
use crate::deadlines::has_lasted;

/// For how long a former destination is tried. `[ASSUMPTION]`: a phone that takes nothing for a day is most often gone.
pub(crate) const TOLD_WITHIN: Duration = Duration::from_secs(24 * 60 * 60);

/// The most former destinations of one recipient. The first ones stay: whoever changes it again and again keeps the
/// place that was its owner's from being told of nothing.
pub(crate) const OF_ONE_RECIPIENT: usize = 4;

/// Takes note, in the transaction that sets `new` at `at`, of what it takes the place of: that is told, and so is every
/// adult. The first destination of somebody, and the same place with another token or language, replace nothing.
pub(crate) fn replaced(
    tables: &CoreTables<'_>,
    new: &PushDestinationRow,
    at: UtcMillis,
) -> Result<()> {
    let of_place =
        |row: &PushDestinationRow| row.recipient == new.recipient && row.is_second == new.is_second;
    let Some(old) = tables.push_destinations()?.into_iter().find(of_place) else {
        return Ok(());
    };
    if (&old.host, old.port, &old.topic) == (&new.host, new.port, &new.topic) {
        return Ok(());
    }
    let waiting = tables.former_destinations()?;
    let of_theirs = waiting.iter().filter(|one| one.recipient == new.recipient);
    if of_theirs.count() < OF_ONE_RECIPIENT {
        tables.insert_former_destination(&old, tables.moment(at)?)?;
    }
    let member = match new.recipient {
        AlertRecipient::Member(member) => Some(member),
        AlertRecipient::InstanceAdmin => tables.instance_admin()?,
    };
    match member {
        Some(member) => account::tell(tables, member, AccountChange::Destination, at),
        None => Ok(()),
    }
}

/// Those that are to be told still. One whose time is over is forgotten.
pub(crate) fn still_told(
    tables: &CoreTables<'_>,
    now: UtcMillis,
) -> Result<Vec<FormerDestinationRow>> {
    let now = tables.moment(now)?;
    let mut waiting = tables.former_destinations()?;
    for one in &waiting {
        if has_lasted(one.replaced_at, now, TOLD_WITHIN) {
            tables.remove_former_destination(one)?;
        }
    }
    waiting.retain(|one| !has_lasted(one.replaced_at, now, TOLD_WITHIN));
    Ok(waiting)
}

/// `former` as a place that a push goes to.
pub(crate) fn as_destination(former: &FormerDestinationRow) -> PushDestinationRow {
    PushDestinationRow {
        recipient: former.recipient,
        is_second: false,
        host: former.host.clone(),
        port: former.port,
        topic: former.topic.clone(),
        token: former.token.clone(),
        language: former.language,
        confirmed_at: former.replaced_at.wall,
        failing_since: None,
    }
}

/// How the tries of each former destination go.
#[derive(Default)]
pub(super) struct Tries(Vec<(FormerDestinationRow, Turn)>);

impl Tries {
    /// Those of `waiting` that are to be tried at `now`, which are being tried from then on. The others are forgotten.
    pub(super) fn begin(
        &mut self,
        waiting: Vec<FormerDestinationRow>,
        now: Instant,
    ) -> Vec<FormerDestinationRow> {
        self.0.retain(|(one, _)| waiting.contains(one));
        let mut due = Vec::new();
        for one in waiting {
            let place = self.0.iter().position(|(other, _)| *other == one);
            let place = place.unwrap_or_else(|| {
                self.0.push((one.clone(), Turn::default()));
                self.0.len() - 1
            });
            let turn = &mut self.0[place].1;
            if !turn.is_busy(now) {
                turn.is_pushing = true;
                due.push(one);
            }
        }
        due
    }

    /// The server of `former` did not take it.
    pub(super) fn failed(&mut self, former: &FormerDestinationRow, pace: &Pace, now: Instant) {
        if let Some((_, turn)) = self.0.iter_mut().find(|(one, _)| one == former) {
            turn.ended(false, pace, now);
        }
    }
}
