//! The entries that neither the log nor the spool takes now, in memory (D173, point 8).
//!
//! Only those that no file has are here. A Core that ends otherwise than by an orderly stop loses them (R119).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::{OwedEntry, Share, Standing};
use crate::alert::{Alerts, InstanceAdminAlert};
use crate::core_db::{NO_EFFECT_SHARE, SpoolRefused, SpoolState};
use crate::execution::InProgress;
use crate::log;

/// How many entries wait in memory at most: the owner's decision (D173).
pub(super) const HELD: usize = 256;

/// How many of them one origin may have, so that whoever repeats what is refused keeps nobody else's out.
/// `[ASSUMPTION]`.
pub(crate) const HELD_OF_ONE: usize = HELD / 4;

const _: () = assert!(HELD_OF_ONE < most_of(Share::NoEffect));

/// The most entries that may wait when one of `share` comes: the parts are those of the spool.
const fn most_of(share: Share) -> usize {
    let (part, whole) = NO_EFFECT_SHARE;
    match share {
        Share::NoEffect => HELD * part as usize / whole as usize,
        Share::Write | Share::Emergency => HELD,
    }
}

/// Goes with an entry that no file has, from when it is asked for until the log or the spool has it, or nothing does.
pub(super) struct Ticket {
    /// The end of the process waits for it.
    _left: InProgress,
    /// Told once the log or the spool has the entry, and dropped when it is lost.
    kept: Option<oneshot::Sender<()>>,
}

impl Ticket {
    pub(super) fn new(left: InProgress, kept: Option<oneshot::Sender<()>>) -> Self {
        Self { _left: left, kept }
    }

    /// The log or the spool has the entry.
    pub(super) fn keep(self) {
        if let Some(kept) = self.kept {
            // Whoever asked may have left.
            let _ = kept.send(());
        }
    }
}

struct One {
    owed: OwedEntry,
    standing: Standing,
    ticket: Option<Ticket>,
}

/// Those entries, in the order in which they came.
#[derive(Default)]
pub(super) struct Held {
    entries: VecDeque<One>,
    /// The first one, on its way to the spool. It is never sent there twice: while it is not known what became of
    /// it, nothing else goes there.
    pub(super) spooling: Option<JoinHandle<Result<SpoolState, SpoolRefused>>>,
}

impl Held {
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(super) fn first(&self) -> Option<(&OwedEntry, Standing)> {
        self.entries.front().map(|one| (&one.owed, one.standing))
    }

    /// Puts `owed` behind the others; false when it has no place.
    pub(super) fn push(&mut self, owed: OwedEntry, standing: Standing) -> bool {
        let origin = owed.origin();
        let of_one = self
            .entries
            .iter()
            .filter(|one| one.owed.origin() == origin);
        let has_room =
            self.entries.len() < most_of(owed.share(standing)) && of_one.count() < HELD_OF_ONE;
        if has_room {
            self.entries.push_back(One {
                owed,
                standing,
                ticket: None,
            });
        }
        has_room
    }

    /// The last one goes on with `ticket`.
    pub(super) fn give_last(&mut self, ticket: Ticket) {
        if let Some(last) = self.entries.back_mut() {
            last.ticket = Some(ticket);
        }
    }

    /// The log or the spool has the first one, which waits no more.
    pub(super) fn pass(&mut self) {
        if let Some(ticket) = self.remove_first() {
            ticket.keep();
        }
    }

    /// The first one is lost.
    pub(super) fn drop_first(&mut self) {
        self.remove_first();
    }

    fn remove_first(&mut self) -> Option<Ticket> {
        // One that a Core that stops did not wait for.
        self.spooling = None;
        self.entries.pop_front()?.ticket
    }
}

struct Episode {
    count: u64,
    latest: Instant,
}

/// The entries that had no place in memory. The instance admin is told once for all that are lost until
/// [`end`](Self::end).
pub(super) struct Losses {
    alerts: Arc<Alerts>,
    episode: Mutex<Option<Episode>>,
}

impl Losses {
    pub(super) fn new(alerts: Arc<Alerts>) -> Self {
        Self {
            alerts,
            episode: Mutex::default(),
        }
    }

    pub(super) fn add(&self) {
        let latest = Instant::now();
        let mut episode = self.episode.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(episode) = &mut *episode {
            episode.count += 1;
            episode.latest = latest;
            return;
        }
        *episode = Some(Episode { count: 1, latest });
        self.alerts.raise(InstanceAdminAlert::AuditEntryLost);
    }

    /// When the last one was lost, if the log was not told yet how many were.
    pub(super) fn latest(&self) -> Option<Instant> {
        let episode = self.episode.lock().unwrap_or_else(PoisonError::into_inner);
        episode.as_ref().map(|episode| episode.latest)
    }

    /// Tells the log how many were lost, when none was for `quiet`.
    pub(super) fn end(&self, quiet: Duration) {
        let mut episode = self.episode.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(Episode { count, .. }) = episode.take_if(|one| one.latest.elapsed() >= quiet) {
            log::line(format_args!(
                "audit: {count} entries are lost: neither the log nor the spool took them, and there were too \
                 many to wait in memory"
            ));
        }
    }
}
