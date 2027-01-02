//! When the remote audit sink is sent a record, and what comes of it.
//!
//! One goes every [`Pace::every`], from the moment the sink is set or the Core starts, **whether or not anything was
//! recorded meanwhile**: neither the time of a record nor its length says that the household did something. After a
//! failure it is tried again sooner, with a new record that says where the log is by then. Only the newest place is worth
//! sending, since its hash covers all that is before it, so nothing is queued while the sink is away.
//!
//! Nothing on the host waits for the sink. That it takes nothing is stored, and told to every adult once after
//! [`Pace::told_after`]. What the sink says it took is its word: the next record says which one that was, so that a copy
//! without it shows it.
//!
//! The last record is made at the orderly stop ([`Sender::last`]), once the last entries are in the log.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::{Instant, sleep};
use vilicus_crypto::os_random;
use vilicus_proto::audit::AuditReceipt;
use vilicus_proto::audit_sink::{SINK_RECORD_EVERY, SinkNote};
use vilicus_proto::egress::Destination;
use vilicus_storage::{AuditSinkRow, CoreTables, Moment, PrivateDestinationRow};
use vilicus_types::{Id, InstanceName, UtcMillis};

use crate::alert::{AdultsAlert, Alert, Over, queue};
use crate::clock::Clocks;
use crate::core_db::{CoreDb, Opening};
use crate::deadlines::has_lasted;
use crate::egress::EgressProxy;
use crate::https::{Failure, Servers};
use crate::log;
use crate::sockets::Stop;
use crate::sockets::race::first;

/// When records are sent.
#[derive(Clone, Copy, Debug)]
pub struct Pace {
    /// Time between two looks at which sink there is.
    pub look: Duration,
    /// Time from one record to the next, and the longest wait after a failure.
    pub every: Duration,
    /// Wait after a first failure, which doubles with each one after it.
    pub again: Duration,
    /// How long the sink takes nothing before the adults are told.
    pub told_after: Duration,
}

impl Pace {
    /// `[ASSUMPTION]`, each.
    pub const CORE: Self = Self {
        look: Duration::from_secs(5),
        every: SINK_RECORD_EVERY,
        again: Duration::from_secs(30),
        told_after: Duration::from_secs(24 * 60 * 60),
    };

    /// The wait after `failures` in a row, from the start of the last one.
    fn wait(&self, failures: u32) -> Duration {
        let Some(doublings) = failures.checked_sub(1) else {
            return self.every;
        };
        let times = 1_u32.checked_shl(doublings);
        let doubled = times.and_then(|times| self.again.checked_mul(times));
        doubled.map_or(self.every, |wait| wait.min(self.every))
    }
}

/// The way to the sink.
pub(crate) trait Way: Send + Sync + 'static {
    /// Has the Core reach `sink` beside what else it may, and no other sink, with the private destinations that are
    /// `named` now, if that is known. False when that is not so within a while.
    fn allow(
        &self,
        sink: Option<Destination>,
        named: Option<&[PrivateDestinationRow]>,
    ) -> impl Future<Output = bool> + Send;

    /// Sends `request` to `sink`, as [`Servers::ask`] does.
    fn ask(
        &self,
        sink: &Destination,
        request: &[u8],
    ) -> impl Future<Output = Result<Option<u16>, Failure>> + Send;
}

/// Through the egress proxy.
pub(crate) struct ThroughProxy {
    pub(crate) proxy: Arc<EgressProxy>,
    pub(crate) servers: Arc<Servers>,
}

impl Way for ThroughProxy {
    async fn allow(
        &self,
        sink: Option<Destination>,
        named: Option<&[PrivateDestinationRow]>,
    ) -> bool {
        self.proxy.let_core_reach_sink(sink, named).await
    }

    async fn ask(&self, sink: &Destination, request: &[u8]) -> Result<Option<u16>, Failure> {
        self.servers.ask(&sink.host, sink.port, request).await
    }
}

/// How the sending to the sink there is goes.
#[derive(Clone)]
struct Turn {
    /// The sink. The last record it took is newer here than in `core.db` when that could not be written.
    sink: AuditSinkRow,
    /// Failures in a row since this Core runs.
    failures: u32,
    /// When the next record is due.
    next: Instant,
    /// The last place of the log a record named.
    end: Option<AuditReceipt>,
}

/// Sends the records, for as long as the Core runs.
pub(crate) struct Sender<W> {
    way: W,
    core_db: Arc<Opening>,
    clocks: Arc<dyn Clocks>,
    pace: Pace,
    stop: Stop,
    turn: Mutex<Option<Turn>>,
}

impl<W: Way> Sender<W> {
    pub(crate) fn new(
        way: W,
        core_db: Arc<Opening>,
        clocks: Arc<dyn Clocks>,
        pace: Pace,
        stop: Stop,
    ) -> Self {
        Self {
            way,
            core_db,
            clocks,
            pace,
            stop,
            turn: Mutex::default(),
        }
    }

    fn turn(&self) -> MutexGuard<'_, Option<Turn>> {
        self.turn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs until the Core stops. A record that is on its way then may arrive.
    pub(crate) async fn run(self: Arc<Self>) {
        let work = async {
            loop {
                self.look().await;
                sleep(self.pace.look).await;
            }
        };
        first(self.stop.begun(), work).await;
        // A sink that was set or removed since the last look is what the last record goes by.
        if let Some(core_db) = self.core_db.get() {
            self.sink_of(core_db).await;
        }
    }

    /// Sends a record if one is due.
    async fn look(&self) {
        let Some(core_db) = self.core_db.get() else {
            return;
        };
        let turn = self.sink_of(core_db).await;
        let sink = turn.as_ref().map(|turn| destination(&turn.sink));
        // Read after the sink, so that what was named before it was set is there.
        let named = core_db.reach().await.ok().map(|(_, named)| named);
        // Where it cannot be, the sending fails, and is tried again as after any other failure.
        self.way.allow(sink, named.as_deref()).await;
        let started = Instant::now();
        if let Some(turn) = turn.filter(|turn| turn.next <= started) {
            self.deliver(core_db, turn, started).await;
        }
    }

    /// The turn of the sink that `core.db` has: a new one when it is another than before.
    async fn sink_of(&self, core_db: &CoreDb) -> Option<Turn> {
        // While it cannot be read, that of before stays.
        if let Ok(sink) = core_db.audit_sink().await {
            let mut turn = self.turn();
            let is_same = match (&*turn, &sink) {
                (Some(turn), Some(sink)) => is_one(&turn.sink, sink),
                (None, None) => true,
                _ => false,
            };
            if !is_same {
                *turn = sink.map(|sink| Turn {
                    sink,
                    failures: 0,
                    next: Instant::now(),
                    end: None,
                });
            }
        }
        self.turn().clone()
    }

    async fn deliver(&self, core_db: &CoreDb, mut turn: Turn, started: Instant) {
        if let Ok(end) = core_db.audit_end_now().await {
            turn.end = end;
        }
        let taken = match self.send(core_db, &turn).await {
            Ok(record) => Some(record),
            Err(why) => {
                // Once for as long as it fails.
                if turn.failures == 0 {
                    log::line(format_args!(
                        "audit sink: it took no record, and is tried again: {why}"
                    ));
                }
                None
            }
        };
        let now = self.clocks.read().wall;
        if let Some(record) = taken {
            if turn.failures > 0 {
                log::line(format_args!("audit sink: it takes the records again"));
            }
            turn.failures = 0;
            turn.sink.taken = Some((record, now));
        } else {
            turn.failures = turn.failures.saturating_add(1);
        }
        turn.next = started + self.pace.wait(turn.failures);
        let (sink, told_after) = (turn.sink.clone(), self.pace.told_after);
        *self.turn() = Some(turn);
        // The page says it later when it cannot be stored now, and a failure that lasts comes back.
        let _ = core_db
            .transaction(move |tables, now| note(tables, &sink, taken.is_some(), told_after, now))
            .await;
    }

    /// Sends one record to the sink of `turn`. Its id once the sink says that it took it.
    async fn send(&self, core_db: &CoreDb, turn: &Turn) -> Result<Id, NotTaken> {
        let note = SinkNote {
            record: new_id(self.clocks.read().wall).ok_or(NotTaken::NotMade)?,
            taken: turn.sink.taken.map(|(record, _)| record),
            at: self.clocks.read().wall,
            end: turn.end,
        };
        let record = core_db.sink_seal().record(&note).ok_or(NotTaken::NotMade)?;
        let request = request(&turn.sink, &record);
        match self.way.ask(&destination(&turn.sink), &request).await {
            Ok(Some(200..=299)) => Ok(note.record),
            Ok(Some(status)) => Err(NotTaken::Refused(status)),
            Ok(None) => Err(NotTaken::Unanswered),
            Err(failure) => Err(NotTaken::Unreached(failure)),
        }
    }

    /// Sends the last record, whose place is the last one the writer gave, once the last entries are in the log. It is
    /// sent once: nobody is told when it does not arrive, and the next start of the Core sends another.
    pub(crate) async fn last(&self) {
        let (Some(core_db), Some(mut turn)) = (self.core_db.get(), self.turn().clone()) else {
            return;
        };
        // `core.db` may be closed.
        turn.end = core_db.last_audit_end().or(turn.end);
        self.way.allow(Some(destination(&turn.sink)), None).await;
        if let Err(why) = self.send(core_db, &turn).await {
            log::line(format_args!(
                "audit sink: it took no record of the stop: {why}"
            ));
        }
    }
}

/// Why a record was not taken, or is not known to be. The log has this alone: neither where the sink is nor anything it
/// said.
enum NotTaken {
    /// There is no random number, or no key.
    NotMade,
    Unreached(Failure),
    Unanswered,
    Refused(u16),
}

impl std::fmt::Display for NotTaken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotMade => formatter.write_str("the record could not be made"),
            Self::Unreached(failure) => failure.fmt(formatter),
            Self::Unanswered => formatter.write_str("no answer of it could be read"),
            Self::Refused(status) => write!(formatter, "it answered with the status {status}"),
        }
    }
}

/// Whether `one` and `other` are one sink, set at one time.
fn is_one(one: &AuditSinkRow, other: &AuditSinkRow) -> bool {
    let of = |sink: &AuditSinkRow| (sink.host.clone(), sink.port, sink.path.clone(), sink.set_at);
    of(one) == of(other)
}

fn destination(sink: &AuditSinkRow) -> Destination {
    Destination {
        host: sink.host.clone(),
        port: sink.port,
    }
}

fn new_id(now: UtcMillis) -> Option<Id> {
    let mut random = [0; 10];
    os_random(&mut random).ok()?;
    Id::new_v7(now, random).ok()
}

/// What brings `record` to `sink`: these headers and no other. Each part of the address was checked
/// ([`SinkUrl`](super::SinkUrl)): none ends a line.
fn request(sink: &AuditSinkRow, record: &[u8]) -> Vec<u8> {
    let AuditSinkRow {
        host, port, path, ..
    } = sink;
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        record.len()
    );
    [head.as_bytes(), record].concat()
}

/// Keeps with the sink that it took the record `to` names as the last one, or that it took none. One that was replaced
/// or removed meanwhile is left alone.
fn note(
    tables: &CoreTables<'_>,
    to: &AuditSinkRow,
    is_taken: bool,
    told_after: Duration,
    now: UtcMillis,
) -> vilicus_storage::Result<()> {
    let Some(kept) = tables.audit_sink()?.filter(|kept| is_one(kept, to)) else {
        return Ok(());
    };
    if is_taken {
        tables.set_audit_sink(&AuditSinkRow {
            taken: to.taken,
            failing_since: None,
            is_told: false,
            ..kept.clone()
        })?;
        if kept.is_told {
            queue::end(tables, Over::AuditSinkUnreached, now)?;
        }
        return Ok(());
    }
    let moment = tables.moment(now)?;
    // One from the future is of a clock that was put back. The uptime goes on counting.
    let since = kept.failing_since.map_or(moment, |since| Moment {
        wall: since.wall.min(now),
        ..since
    });
    let is_told = kept.is_told || has_lasted(since, moment, told_after);
    if is_told
        && !kept.is_told
        && let Some(host) = InstanceName::new(&kept.host)
    {
        let port = kept.port;
        let unreached = Alert::from(AdultsAlert::AuditSinkUnreached { host, port });
        queue::raise(tables, &unreached, 1, now)?;
    }
    let failing = AuditSinkRow {
        failing_since: Some(since),
        is_told,
        ..kept.clone()
    };
    if failing == kept {
        return Ok(());
    }
    tables.set_audit_sink(&failing)
}

#[cfg(test)]
mod tests;
