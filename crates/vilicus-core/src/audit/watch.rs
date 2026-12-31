//! The weekly check of the audit chain (Story 11.1, AC7; D174, D195).
//!
//! Only the audit writer has the key of the chain, so it does the check, step after step, and the Core is told how the
//! chain stands: whole or broken, where, and up to which entry, never what an entry says. The Core asks over its own
//! socket, since that of the administration is root's, and on a connection of its own, so that the entries go on over
//! the other one. It keeps the result as that of a check by root ([`checked`]).
//!
//! # When
//!
//! Once a week passed since the last check that ended, whoever asked for it. The first look comes soon after the Core
//! started, so that a host that is off most of the time has its check too. A week and the two weeks after which the
//! instance admin is told that no check ended count on both clocks ([`has_lasted`]).
//!
//! # What it does not prove
//!
//! A compromised Core can leave the check out, or hide what it found. `vilicus audit verify`, by root, asks the writer
//! itself, and stays the check that counts.

use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::runtime::Handle;
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};
use vilicus_peer::thread::SocketThread;
use vilicus_proto::audit::{
    AUDIT_PROTOCOL, AuditError, AuditFinding, AuditMessage, AuditOutcome, AuditReply, AuditRequest,
};
use vilicus_proto::message::Message;
use vilicus_storage::{AuditCheckResult, AuditWatchRow, CoreTables, Moment, Result};
use vilicus_types::{ActionName, ErrorCode, Tier, UtcMillis};

use super::{Audited, Event, Standing, Trail};
use crate::alert::{AdultsAlert, Alert, InstanceAdminAlert, Over, queue};
use crate::core_db::{CoreDb, Opening};
use crate::deadlines::has_lasted;
use crate::log;
use crate::outgoing::Outgoing;
use crate::sockets::Stop;
use crate::sockets::race::first;

/// How long after the last check that ended the next one is due (D174).
pub(crate) const CHECK_EVERY: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// How long none may end before the instance admin is told (D174).
pub const UNCHECKED: Duration = Duration::from_secs(14 * 24 * 60 * 60);

/// How long attempts must have failed as well: a host that was off for weeks tried nothing. `[ASSUMPTION]`.
pub(crate) const FAILING: Duration = Duration::from_secs(60 * 60);

/// How long the first check may take to come, before `vilicus status` tells that there was none: longer than the first
/// look and a few more. `[ASSUMPTION]`.
pub(crate) const FIRST_CHECK: Duration = Duration::from_secs(60 * 60);

/// The action of a check in the audit log, whoever asked for it.
const VERIFY: ActionName = ActionName::from_static("audit.verify");

/// How long the check waits.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Times {
    /// Before the first look, for the start of the Core and of the writer. `[ASSUMPTION]`.
    pub(crate) first: Duration,
    /// Between two looks at whether one is due. `[ASSUMPTION]`.
    pub(crate) every: Duration,
    /// For the answer to one step, the turn of root included. `[ASSUMPTION]`.
    pub(crate) step: Duration,
    /// For the whole of it: one that goes on for longer did not end. `[ASSUMPTION]`.
    pub(crate) whole: Duration,
}

impl Times {
    pub(crate) const CORE: Self = Self {
        first: Duration::from_secs(5 * 60),
        every: Duration::from_secs(10 * 60),
        step: Duration::from_secs(30),
        whole: Duration::from_secs(6 * 60 * 60),
    };
}

/// What an entry says of a check; `None` is one that could not be made.
pub(crate) fn outcome_of(finding: Option<&AuditFinding>) -> AuditOutcome {
    let failed = |code| AuditOutcome::Failed(ErrorCode::from_static(code));
    match finding {
        Some(AuditFinding::Whole { .. }) => AuditOutcome::Done,
        Some(AuditFinding::NotAsNoted { .. }) => failed("audit.note_differs"),
        Some(AuditFinding::Broken { flaw, .. }) if flaw.is_against_an_earlier_place() => {
            failed("audit.chain_changed")
        }
        Some(AuditFinding::Broken { .. }) => failed("audit.chain_broken"),
        None => {
            use vilicus_types::ClientFacingError as _;
            AuditOutcome::Failed(AuditError::NotChecked.code())
        }
    }
}

/// How the chain stands by `finding`. A note may be mistyped, so one that does not match says nothing of it.
pub(crate) fn result_of(finding: &AuditFinding) -> Option<AuditCheckResult> {
    match finding {
        AuditFinding::Whole { log, head } => Some(AuditCheckResult::Whole {
            log: *log,
            sequence: head.sequence,
            hash: head.hash.0.to_vec(),
        }),
        AuditFinding::Broken { sequence, flaw } => Some(AuditCheckResult::Broken {
            sequence: *sequence,
            flaw: *flaw,
        }),
        AuditFinding::NotAsNoted { .. } => None,
    }
}

/// What is known once a check ended at `now`, or before the first one.
fn waiting_since(now: Moment) -> AuditWatchRow {
    AuditWatchRow {
        waiting_since: now,
        failing_since: None,
        is_unchecked_told: false,
        is_broken_told: false,
        is_cut_since: false,
        is_replaced_since: false,
    }
}

/// Whether a check is due. The first look begins the count.
pub(crate) fn is_due(tables: &CoreTables<'_>, now: UtcMillis) -> Result<bool> {
    let now = tables.moment(now)?;
    let Some(watch) = tables.audit_watch()? else {
        tables.set_audit_watch(&waiting_since(now))?;
        return Ok(true);
    };
    Ok(tables.audit_check()?.is_none() || has_lasted(watch.waiting_since, now, CHECK_EVERY))
}

/// Notes that a check ended with `result`, in the transaction that keeps it. A broken chain is told once to every adult
/// and to the instance admin, until it is whole again or another log took its place. It gives the alerts, for the log
/// of the operator once they are committed.
pub(crate) fn checked(
    tables: &CoreTables<'_>,
    result: &AuditCheckResult,
    now: UtcMillis,
) -> Result<Vec<Alert>> {
    let before = tables.audit_watch()?;
    let mut watch = waiting_since(tables.moment(now)?);
    let mut alerts = Vec::new();
    queue::end(tables, Over::AuditChainUnchecked, now)?;
    match result {
        AuditCheckResult::Whole { .. } => queue::end(tables, Over::AuditChainBroken, now)?,
        AuditCheckResult::Broken { .. } => {
            watch.is_broken_told = true;
            if !before.is_some_and(|before| before.is_broken_told) {
                alerts = vec![
                    InstanceAdminAlert::AuditChainBroken.into(),
                    AdultsAlert::AuditChainBroken.into(),
                ];
            }
        }
    }
    for alert in &alerts {
        queue::raise(tables, alert, 1, now)?;
    }
    tables.set_audit_watch(&watch)?;
    Ok(alerts)
}

/// Notes that this Core begins to look. That the attempts of an earlier one failed, before a stop that may have been
/// long, is no failure of now.
pub(crate) fn begins(tables: &CoreTables<'_>) -> Result<()> {
    match tables.audit_watch()? {
        Some(watch) if watch.failing_since.is_some() => tables.set_audit_watch(&AuditWatchRow {
            failing_since: None,
            ..watch
        }),
        _ => Ok(()),
    }
}

/// Whether the chain was never checked, although this Core, which runs for `running`, or an earlier one had the time to.
pub(crate) fn is_first_check_late(
    tables: &CoreTables<'_>,
    now: UtcMillis,
    running: Duration,
) -> Result<bool> {
    if tables.audit_check()?.is_some() {
        return Ok(false);
    }
    let now = tables.moment(now)?;
    Ok(match tables.audit_watch()? {
        Some(watch) => has_lasted(watch.waiting_since, now, FIRST_CHECK),
        None => running >= FIRST_CHECK,
    })
}

/// Notes that a check that was due did not end. It gives the alert, once, when none did for too long.
pub(crate) fn failed(tables: &CoreTables<'_>, now: UtcMillis) -> Result<Option<Alert>> {
    let moment = tables.moment(now)?;
    let mut watch = tables
        .audit_watch()?
        .unwrap_or_else(|| waiting_since(moment));
    let failing_since = *watch.failing_since.get_or_insert(moment);
    let is_to_tell = !watch.is_unchecked_told
        && has_lasted(watch.waiting_since, moment, UNCHECKED)
        && has_lasted(failing_since, moment, FAILING);
    let alert = is_to_tell.then(|| Alert::from(InstanceAdminAlert::AuditChainUnchecked));
    if let Some(alert) = &alert {
        queue::raise(tables, alert, 1, now)?;
        watch.is_unchecked_told = true;
    }
    tables.set_audit_watch(&watch)?;
    Ok(alert)
}

/// Notes that the log lost its end, or that another one took its place: the last result is of before that.
pub(crate) fn lost(tables: &CoreTables<'_>, is_replaced: bool, now: UtcMillis) -> Result<()> {
    if is_replaced {
        queue::end(tables, Over::AuditChainBroken, now)?;
    }
    let Some(mut watch) = tables.audit_watch()? else {
        return Ok(());
    };
    if is_replaced {
        watch.is_replaced_since = true;
        // The chain of the new log is told of for itself.
        watch.is_broken_told = false;
    } else {
        watch.is_cut_since = true;
    }
    tables.set_audit_watch(&watch)
}

/// The task that has the chain checked.
pub(crate) struct ChainWatch {
    core_db: Arc<Opening>,
    trail: Trail,
    socket: PathBuf,
    thread: Arc<SocketThread>,
    places: Arc<Semaphore>,
    times: Times,
    /// `core.db` has that this Core begins to look.
    has_begun: bool,
    /// The log said that the last attempt failed.
    is_failing: bool,
}

impl ChainWatch {
    /// Has the writer that listens on `socket` check its chain when that is due, until `stop`. A step it is at then ends
    /// by itself.
    pub(crate) fn start(
        runtime: &Handle,
        socket: PathBuf,
        core_db: Arc<Opening>,
        trail: Trail,
        times: Times,
        stop: Stop,
    ) -> io::Result<()> {
        let watch = Self {
            core_db,
            trail,
            socket,
            thread: SocketThread::start()?,
            places: Arc::new(Semaphore::new(1)),
            times,
            has_begun: false,
            is_failing: false,
        };
        runtime.spawn(async move {
            first(stop.begun(), watch.run()).await;
        });
        Ok(())
    }

    async fn run(mut self) {
        sleep(self.times.first).await;
        loop {
            self.look().await;
            sleep(self.times.every).await;
        }
    }

    /// Has the chain checked if that is due.
    async fn look(&mut self) {
        let core_db = Arc::clone(&self.core_db);
        let Some(core_db) = core_db.get() else {
            return;
        };
        // What `core.db` does not say now it says at the next look.
        let due = match core_db.is_chain_check_due(!self.has_begun).await {
            Ok(is_due) => {
                self.has_begun = true;
                is_due
            }
            Err(error) => {
                self.did_not_end(&error);
                return;
            }
        };
        if !due {
            return;
        }
        let checked = timeout(self.times.whole, self.check()).await;
        let checked = checked.unwrap_or_else(|late| Err(late.into()));
        let kept = match checked {
            Ok(finding) => self.keep(core_db, finding).await,
            Err(error) => Err(error),
        };
        let Err(error) = kept else {
            self.is_failing = false;
            return;
        };
        self.did_not_end(&error);
        if let Err(error) = core_db.chain_check_failed().await {
            log::line(format_args!("audit: that is not kept: {error}"));
        }
    }

    fn did_not_end(&mut self, why: &impl std::fmt::Display) {
        if !std::mem::replace(&mut self.is_failing, true) {
            log::line(format_args!(
                "audit: the weekly check of the chain did not end, and is tried again: {why}"
            ));
        }
    }

    /// One check, from the first entry to the last.
    async fn check(&self) -> io::Result<AuditFinding> {
        let mut connection = Outgoing::connect(
            &self.socket,
            AUDIT_PROTOCOL,
            &self.thread,
            &self.places,
            self.times.step,
        )
        .await?;
        let other = || io::Error::other("the writer answered nothing that was asked");
        let mut after = None;
        loop {
            let id = connection.next_request()?;
            let asked = AuditRequest::check_chain(id, after);
            let answer: AuditMessage = connection.exchange(&asked).await?;
            let Message::Response(response) = answer else {
                return Err(other());
            };
            if response.request_id != id {
                return Err(other());
            }
            let reply = response
                .result
                .map_err(|error| io::Error::other(format!("the writer refused: {}", error.code)))?;
            after = match reply {
                AuditReply::CheckedTo(place)
                    if after.is_none_or(|last| last.sequence < place.sequence) =>
                {
                    Some(place)
                }
                AuditReply::Found(
                    finding @ (AuditFinding::Whole { .. } | AuditFinding::Broken { .. }),
                ) => return Ok(finding),
                _ => return Err(other()),
            };
        }
    }

    /// Keeps `finding` with its entry, and has that recorded.
    async fn keep(&self, core_db: &CoreDb, finding: AuditFinding) -> io::Result<()> {
        let audited = Audited::new(VERIFY, Tier::Read, &finding).map_err(io::Error::other)?;
        let owed = self.trail.made(Event::ChainChecked {
            audited: &audited,
            outcome: outcome_of(Some(&finding)),
        });
        let owed = owed.map_err(io::Error::other)?;
        let noted = core_db.note_audit_check(result_of(&finding), owed.clone());
        noted.await.map_err(io::Error::other)?;
        let is_recorded = self.trail.append(&owed, Standing::Ordinary).await.is_ok();
        if !is_recorded || core_db.entry_recorded(owed.entry().id).await.is_err() {
            // It is sent again, and recorded once.
            self.trail.owes_core_entry();
        }
        Ok(())
    }
}
