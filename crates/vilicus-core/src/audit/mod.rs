//! The one way an entry reaches the audit log (spine AD-17, `doc/architecture.md` section 14; Story 6.2).
//!
//! An [`Event`] is what an entry is made of, and each kind of thing the Core records is a variant of it, so
//! that a new kind is one the compiler asks about here. The entry made of it is an [`OwedEntry`] until the
//! audit writer acknowledges it. [`Trail`] sends it, on the one connection of the Core to the writer.
//!
//! # What an entry says
//!
//! Names the code declares, opaque identifiers, and one hash. What a client gave, its text, a path or a
//! secret, has no way in: an outcome is a code of a closed set ([`outcome`]), and parameters are hashed
//! ([`Audited`]) under a key of the Core ([`ParameterHashes`]), so that whoever has the log alone cannot try
//! likely values against it. A secret is not even among the parameters: who also has the key could.
//!
//! # What is committed is never without its entry
//!
//! A write commits its entry in its own transaction, in the file it writes: a module's file
//! ([`run_call`](crate::record::run_call)) or `core.db`. The entry is then sent, and its row goes once it is
//! acknowledged. After a crash between any two of these steps the row is still there, and is sent when the
//! partition is unlocked again, or when the Core starts for `core.db`. It is the same to the byte, under
//! an id the Core drew, so the writer records it once however often it comes. Another entry under that id is
//! never taken for it: the row stays, and the instance admin is told.
//!
//! What had no effect leaves no row, nor does an unlock: such an entry is lost with a Core that ends before it is
//! acknowledged or in the spool. While neither takes it, it waits in memory ([`held`]), and whoever asked hears that
//! it is not known to be recorded. Whoever repeats what is refused has a part of that room only.
//!
//! # A writer that does not answer
//!
//! `doc/architecture.md` section 17 says what is done then, by tier. An entry waits in the spool of `core.db`
//! ([`crate::core_db`]), on the disk, and the ones after it behind it; they are sent in that order once the
//! writer is back, before any new one. Its row in a file goes once it is there.
//!
//! What must not happen without a place for its entry asks before it begins ([`Trail::ready`]): what cannot be
//! undone and what only a person may do need the log itself, and nothing waiting before it; a write that can be
//! undone needs the log or room in the spool, and so does a read, or its entry would stay in the file it
//! read with no bound on how many do. Reads, and what is refused or fails, take a part of that room only
//! ([`Share`]), so that no client that repeats them stops a write. The emergency set ([`Standing`]) needs
//! neither. A refusal may be tried again. When the writer leaves after that, an action that needs the log is
//! answered with its outcome, which stands, and with the word that its entry is not known to be recorded.
//!
//! Without an open `core.db`, and once the Core stops, there is no spool, and whatever begins
//! needs the log, but for the emergency set.

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::runtime::Handle;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::time::{Instant, sleep, timeout_at};
use vilicus_peer::thread::SocketThread;
use vilicus_proto::audit::{AUDIT_CHECK_HOLD, AuditError, AuditOutcome};
use vilicus_proto::egress::EgressRefusalReason;
use vilicus_proto::health::LogEnd;
use vilicus_types::{ActionName, ClientFacingError, ErrorCode, Id, MessageKey, RetryClass, Tier};

use crate::alert::{Alerts, InstanceAdminAlert, Intruder, SocketName};
use crate::clock::{Clocks, HostClocks};
use crate::core_db::{CoreDb, CoreDbError, Opening};
use crate::execution::{InProgress, Progress};
use crate::log;
use crate::process::CLOSE_BOUND;
use crate::recovery::RecoveryRefused;
use crate::sockets::PeerUnit;
use crate::sockets::race::first;
#[cfg(test)]
use crate::unlock::UnlockRefused;

mod entry;
mod held;
mod link;
pub(crate) mod outcome;
#[cfg(test)]
pub(crate) mod tests;
pub(crate) mod view;
pub(crate) mod watch;

pub use entry::{Audited, OwedEntry, ParameterHashes};
pub(crate) use entry::{Authentication, Event, RefusedCall, Said, Share, Standing};
use held::{Held, Losses, Ticket};
use link::{Ask, Asked, Fate, Link, Need, NotKept, Room};

/// The writer's socket for entries, in the directory systemd makes for its unit.
pub(crate) const APPEND_SOCKET: &str = "/run/vilicus/audit/append.sock";

/// Entries that wait for the connection beside the one it carries. `[ASSUMPTION]`.
const QUEUED: usize = 64;

/// How long the trail waits.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bounds {
    /// For the writer, from when an entry is sent to its acknowledgement: one that takes longer is away.
    /// `[ASSUMPTION]`.
    pub(crate) append: Duration,
    /// What is left of `whole` to have the entry wait in the spool. `[ASSUMPTION]`.
    pub(crate) spool: Duration,
    /// For whoever asks, those before them included. What waited in vain says nothing of the writer.
    /// `[ASSUMPTION]`.
    pub(crate) whole: Duration,
    /// Time before the next attempt while that lasts.
    pub(crate) again: Duration,
    /// Time before the next one while nothing is asked.
    pub(crate) reconnect: Duration,
    /// Time before entries that a file has and that could not be sent are tried again, and before the first
    /// one of the spool is, after a writer that took it and did not answer. `[ASSUMPTION]`.
    pub(crate) owed: Duration,
    /// How long it may stay unknown whether the log has its last entry, before the instance admin is told: a
    /// writer or a disk that is only slow for a moment is no alert. `[ASSUMPTION]`.
    pub(crate) uncompared: Duration,
}

impl Bounds {
    pub(crate) const CORE: Self = Self {
        append: Duration::from_secs(3),
        spool: Duration::from_secs(1),
        whole: Duration::from_secs(4),
        again: Duration::from_millis(100),
        reconnect: Duration::from_secs(1),
        owed: Duration::from_secs(30),
        uncompared: Duration::from_secs(5 * 60),
    };
}

// A call that runs at SIGTERM still has its entry within the end of the process; so has a refusal after the
// check that refused it, which waits twice.
const _: () = assert!(
    vilicus_types::HANDLER_TIME_BUDGET.as_secs() + Bounds::CORE.whole.as_secs()
        < CLOSE_BOUND.as_secs()
        && 2 * Bounds::CORE.whole.as_secs() < CLOSE_BOUND.as_secs()
        && Bounds::CORE.append.as_secs() + Bounds::CORE.spool.as_secs()
            <= Bounds::CORE.whole.as_secs()
);

// A check of the chain, which holds the log for a moment at a time, does not make the writer look away: an entry
// may miss a few of its pauses.
const _: () = assert!(Bounds::CORE.append.as_millis() >= 20 * AUDIT_CHECK_HOLD.as_millis());

/// Where an entry is on the disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kept {
    InLog,
    /// In the spool, from where it is sent.
    Spooled,
}

/// Why an entry is not known to be in the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unrecorded {
    /// The writer did not answer in time. It may have the entry.
    Away,
    /// The time of whoever asked was over: many entries were before it, or `core.db` was slow to take it. The log or
    /// the spool may have it.
    Busy,
    /// The writer answered with this.
    Refused(AuditError),
    /// The writer is back, and records the entries that waited for it first.
    CatchingUp,
    /// The writer does not record, and the spool has no room for the entry.
    SpoolFull,
    /// The entry a file kept is of no form this version knows. The instance admin is told.
    Unreadable,
    /// The entry could not be made: the clock of the host is before 1970, it gives no random number, or the key
    /// of the parameters is wiped as the process ends.
    NotMade,
}

impl fmt::Display for Unrecorded {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Away => formatter.write_str("the audit writer does not answer"),
            Self::Busy => formatter.write_str(
                "there was no answer in time: other entries were before it, or the disk is slow",
            ),
            Self::Refused(error) => write!(formatter, "the audit writer refused: {}", error.code()),
            Self::CatchingUp => {
                formatter.write_str("the audit writer records the entries that waited for it first")
            }
            Self::SpoolFull => formatter.write_str(
                "the audit writer does not record, and the spool of its entries is full",
            ),
            Self::Unreadable => formatter.write_str("the audit entry kept with it cannot be read"),
            Self::NotMade => formatter.write_str("no audit entry could be made"),
        }
    }
}

impl Unrecorded {
    /// The writer refused this entry for good, and takes the next ones.
    fn is_of_the_entry(self) -> bool {
        matches!(
            self,
            Self::Refused(AuditError::Conflict | AuditError::CallIdMismatch)
        )
    }
}

impl std::error::Error for Unrecorded {}

/// To a client whose action did not run for it. One that ran has its outcome beside it.
impl ClientFacingError for Unrecorded {
    fn code(&self) -> ErrorCode {
        match self {
            Self::Away => ErrorCode::from_static("audit.away"),
            Self::Busy => ErrorCode::from_static("audit.busy"),
            Self::Refused(error) => error.code(),
            Self::CatchingUp => ErrorCode::from_static("audit.catching_up"),
            Self::SpoolFull => ErrorCode::from_static("audit.spool_full"),
            Self::Unreadable => ErrorCode::from_static("audit.unreadable"),
            Self::NotMade => ErrorCode::from_static("audit.not_made"),
        }
    }

    fn message_key(&self) -> MessageKey {
        match self {
            Self::Away => MessageKey::from_static("error.audit.away"),
            Self::Busy => MessageKey::from_static("error.audit.busy"),
            Self::Refused(error) => error.message_key(),
            Self::CatchingUp => MessageKey::from_static("error.audit.catching_up"),
            Self::SpoolFull => MessageKey::from_static("error.audit.spool_full"),
            Self::Unreadable => MessageKey::from_static("error.audit.unreadable"),
            Self::NotMade => MessageKey::from_static("error.audit.not_made"),
        }
    }

    fn retry_class(&self) -> RetryClass {
        // Whatever ails the writer, the action is as it was once somebody saw to it.
        RetryClass::Retryable
    }
}

/// The way to the audit log. Each clone is the same one.
#[derive(Clone)]
pub struct Trail(Arc<Shared>);

struct Shared {
    runtime: Handle,
    link: mpsc::Sender<Asked>,
    core_db: Arc<Opening>,
    alerts: Arc<Alerts>,
    /// The instance admin knows of entries of `core.db` that cannot be read.
    is_unreadable_told: AtomicBool,
    /// What the end of the process waits for, within [`CLOSE_BOUND`].
    actions: Progress,
    /// The entries that no file has, from when they are asked for until something has them or they are lost.
    held: Progress,
    losses: Arc<Losses>,
    /// Whether the end of the log was compared with what was known of it.
    log_end: Arc<Mutex<LogEnd>>,
    /// Told when an entry `core.db` holds could not be sent.
    owed: Notify,
    bounds: Bounds,
}

impl fmt::Debug for Trail {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Trail").finish_non_exhaustive()
    }
}

impl Trail {
    /// The trail to the writer that listens on `socket`. The connection is made at once.
    pub(crate) fn start(
        runtime: &Handle,
        socket: PathBuf,
        core_db: Arc<Opening>,
        alerts: Arc<Alerts>,
        bounds: Bounds,
    ) -> io::Result<Self> {
        let (link, asked) = mpsc::channel(QUEUED);
        let thread = SocketThread::start()?;
        let held = Progress::new();
        let losses = Arc::new(Losses::new(Arc::clone(&alerts)));
        let log_end = Arc::new(Mutex::new(LogEnd::NotYet));
        let serving = Link::new(
            socket,
            thread,
            Arc::clone(&alerts),
            Arc::clone(&core_db),
            (Held::default(), Arc::clone(&losses)),
            Arc::clone(&log_end),
            bounds,
        );
        runtime.spawn(serving.serve(asked));
        Ok(Self(Arc::new(Shared {
            runtime: runtime.clone(),
            link,
            core_db,
            alerts,
            is_unreadable_told: AtomicBool::new(false),
            actions: Progress::new(),
            held,
            losses,
            log_end,
            owed: Notify::new(),
            bounds,
        })))
    }

    /// What stands for the parameters of an action in its entry.
    pub(crate) fn parameter_hashes(&self) -> &ParameterHashes {
        self.0.core_db.parameter_hashes()
    }

    /// Whether the end of the log was compared with the last entry known of it, for `vilicus status`.
    pub(crate) fn log_end(&self) -> LogEnd {
        *self
            .0
            .log_end
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// What the end of the process waits for.
    pub(crate) fn actions(&self) -> &Progress {
        &self.0.actions
    }

    /// The Core stops, and nothing makes entries any more: has what waits in memory recorded until `deadline`, and
    /// tells the log how many entries are lost.
    pub(crate) async fn settle(&self, deadline: Instant) {
        let settling = async {
            let _ = self.ask_until(Ask::Settle, deadline).await;
            self.0.held.none(deadline).await
        };
        let _ = timeout_at(deadline, settling).await;
        let left = self.0.held.count();
        if left > 0 {
            log::line(format_args!(
                "audit: {left} entries that waited in memory may be lost: neither the log nor the spool is known \
                 to have them"
            ));
        }
        self.0.losses.end(Duration::ZERO);
    }

    /// Something that ends with an entry begins: the end of the process waits until this is dropped.
    pub(crate) fn begin(&self) -> InProgress {
        self.0.actions.begin()
    }

    /// Whether something of `tier` and `standing` may begin now, as far as its entry goes: asked before it
    /// does. What needs the log has the writer look at it: it is there, it opens under its key, and nobody moved
    /// its end. The entry sent next can still fail, on a disk that is full or slow for one.
    pub(crate) async fn ready(&self, tier: Tier, standing: Standing) -> Result<(), Unrecorded> {
        let need = match (standing, tier) {
            (Standing::Emergency, _) => return Ok(()),
            (Standing::Ordinary, Tier::Read) => Need::RoomOrLog,
            (Standing::Ordinary, Tier::ReversibleWrite) => Need::LogOrRoom,
            (Standing::Ordinary, Tier::Irreversible | Tier::HumanOnly) => Need::Log,
        };
        let asked = self.ask(Ask::Presence(need)).await;
        asked.map(drop).map_err(|error| error.why)
    }

    /// Records how the unlock of `member` ended, and gives `unlock` back, for the tests of what becomes of an entry of
    /// the emergency set. The product keeps that of an unlock in `core.db`, with its window.
    #[cfg(test)]
    pub(crate) async fn unlocked<T>(
        &self,
        member: Id,
        unlock: Result<T, UnlockRefused>,
    ) -> Result<T, UnlockRefused> {
        self.authenticated(
            Some(member),
            Authentication::Unlock,
            outcome::of_unlock(&unlock),
        )
        .await;
        unlock
    }

    /// The same for a lock.
    #[cfg(test)]
    pub(crate) async fn locked(&self, member: Id) {
        self.authenticated(Some(member), Authentication::Lock, AuditOutcome::Done)
            .await;
    }

    /// Has `member` try their recovery secret, records how it ended, and gives what it gave. `attempt` is not
    /// begun while the writer records nothing: the refusal, which has its entry, may be tried again.
    pub async fn recovered<T>(
        &self,
        member: Id,
        attempt: impl Future<Output = Result<T, RecoveryRefused>>,
    ) -> Result<Result<T, RecoveryRefused>, Unrecorded> {
        let how = Authentication::Recovery;
        if let Err(error) = self.ready(Tier::HumanOnly, how.standing()).await {
            let refused = AuditOutcome::Refused(error.code());
            self.authenticated(Some(member), how, refused).await;
            return Err(error);
        }
        let recovery = attempt.await;
        let outcome = outcome::of_recovery(&recovery);
        self.authenticated(Some(member), how, outcome).await;
        Ok(recovery)
    }

    /// Records that `intruder` was refused on `socket`, and tells `ended` whether the log or the spool has it, once one
    /// does or it is lost: while it waits in memory, neither is known. Nobody waits for it: a client that is refused
    /// learns nothing of the audit writer. The caller sees to it that nobody makes the log grow by coming back.
    pub(crate) fn intruder_refused(
        &self,
        socket: &SocketName,
        intruder: Intruder,
        ended: impl FnOnce(bool) + Send + 'static,
    ) {
        const CONNECT: ActionName = ActionName::from_static("socket.connect");
        // No tool connects for anybody: tier H (AD-8). A label is short text, which has an encoding.
        let audited = Audited::new(CONNECT, Tier::HumanOnly, &socket.label());
        let owed = audited.ok().and_then(|audited| {
            let event = Event::Intrusion {
                audited: &audited,
                socket,
                intruder,
            };
            let standing = event.standing();
            Some((self.made(event).ok()?, standing))
        });
        let Some((owed, standing)) = owed else {
            ended(false);
            return;
        };
        let (trail, running) = (self.clone(), self.begin());
        self.0.runtime.spawn(async move {
            let (kept, is_kept) = oneshot::channel();
            // Said by the log when it fails.
            let _ = trail.send_unfiled(&owed, standing, Some(kept)).await;
            // The end of the process waits for what is in memory after the actions.
            drop(running);
            ended(is_kept.await.is_ok());
        });
    }

    /// Records that the egress proxy did not open a connection that `caller` asked for. The caller of this sees to it
    /// that nobody makes the log grow by asking again.
    pub(crate) async fn egress_refused(&self, caller: &PeerUnit, reason: EgressRefusalReason) {
        const CONNECT: ActionName = ActionName::from_static("egress.connect");
        // What leaves the host does not come back. Short text has an encoding.
        if let Ok(audited) = Audited::new(CONNECT, Tier::Irreversible, &caller.to_string()) {
            // Said by the log when it fails.
            let _ = self
                .record(Event::EgressRefused {
                    caller,
                    reason,
                    audited: &audited,
                })
                .await;
        }
    }

    /// Records that a request was refused before any tool saw it, and returns once its entry is where it will stay. It
    /// goes on when its caller goes away: the peer may leave as it is refused. The caller sees to it that nobody makes
    /// the log grow by asking again.
    pub(crate) async fn token_refused(&self, refused: RefusedCall) {
        const LIST: ActionName = ActionName::from_static("tool.list");
        const CALL: ActionName = ActionName::from_static("tool.call");
        const MALFORMED: ActionName = ActionName::from_static("tool.request");
        const STATE: ActionName = ActionName::from_static("plugin.state");
        let action = match refused.ask {
            crate::tokens::Ask::List => LIST,
            crate::tokens::Ask::Call => CALL,
            crate::tokens::Ask::Malformed => MALFORMED,
            crate::tokens::Ask::State => STATE,
        };
        // The tier is that of a read, since nothing was looked at, not even which tool it is. Short text has an encoding.
        let Ok(audited) = Audited::new(action, Tier::Read, &refused.by.to_string()) else {
            return;
        };
        let (trail, running) = (self.clone(), self.begin());
        let recording = self.0.runtime.spawn(async move {
            let (refused, audited) = (&refused, &audited);
            // Said by the log when it fails.
            let _ = trail.record(Event::TokenRefused { refused, audited }).await;
            drop(running);
        });
        let _ = recording.await;
    }

    /// Records that a notification to `member`, or to the instance admin, was held back by the cap on them.
    pub(crate) async fn notification_held(&self, member: Option<Id>) {
        const NOTIFY: ActionName = ActionName::from_static("notification.send");
        let whose = member.map_or_else(|| "instance_admin".to_owned(), |member| member.to_string());
        // Short text, which has an encoding.
        if let Ok(audited) = Audited::new(NOTIFY, Tier::Read, &whose) {
            let audited = &audited;
            // Said by the log when it fails.
            let _ = self
                .record(Event::NotificationHeld { member, audited })
                .await;
        }
    }

    /// Records an attempt to come in or to go out, and returns once its entry is where it will stay.
    pub(crate) async fn authenticated(
        &self,
        member: Option<Id>,
        how: Authentication,
        outcome: AuditOutcome,
    ) {
        // It ends otherwise only with the runtime, or by a panic, which aborts (D131).
        let _ = self.authenticating(member, how, outcome).await;
    }

    /// The same, in a task that goes on when nobody waits for it.
    pub(crate) fn authenticating(
        &self,
        member: Option<Id>,
        how: Authentication,
        outcome: AuditOutcome,
    ) -> tokio::task::JoinHandle<()> {
        let event = Event::Authentication {
            member,
            how,
            outcome,
        };
        let (standing, owed) = (event.standing(), self.made(event));
        // To its end when whoever unlocks leaves, and before that of the process.
        let (trail, running) = (self.clone(), self.begin());
        tokio::spawn(async move {
            let _running = running;
            // Said by the log when it fails.
            let _ = trail.record_made(owed, standing).await;
        })
    }

    /// The entry of `event`, which happened now. The log of the Core tells when there is none.
    pub(crate) fn made(&self, event: Event<'_>) -> Result<OwedEntry, Unrecorded> {
        entry_now(event, self.parameter_hashes())
            .inspect_err(|error| log::line(format_args!("audit: {error}")))
    }

    /// Records what happened: returns once its entry is in the log or in the spool.
    pub(crate) async fn record(&self, event: Event<'_>) -> Result<Kept, Unrecorded> {
        let standing = event.standing();
        self.record_made(self.made(event), standing).await
    }

    /// Records the entry of something of `standing`, when it could be made. The instance admin is told of an
    /// action of the emergency set that has none.
    async fn record_made(
        &self,
        owed: Result<OwedEntry, Unrecorded>,
        standing: Standing,
    ) -> Result<Kept, Unrecorded> {
        match owed {
            // The one who knows what becomes of it tells.
            Ok(owed) => {
                let recorded = self.append_unfiled(&owed, standing).await;
                recorded.map_err(|error| error.why)
            }
            Err(error) => {
                if standing == Standing::Emergency {
                    self.0.alerts.raise(InstanceAdminAlert::AuditEntryLost);
                }
                Err(error)
            }
        }
    }

    /// The same as [`append`](Self::append), for an entry that no file has: it waits in memory while neither the log
    /// nor the spool takes it, and is answered as not known to be recorded.
    async fn append_unfiled(&self, owed: &OwedEntry, standing: Standing) -> Result<Kept, NotKept> {
        self.send_unfiled(owed, standing, None).await
    }

    /// The same, which tells `kept` once the log or the spool has the entry, and drops it when it is lost.
    async fn send_unfiled(
        &self,
        owed: &OwedEntry,
        standing: Standing,
        kept: Option<oneshot::Sender<()>>,
    ) -> Result<Kept, NotKept> {
        let ticket = Ticket::new(self.0.held.begin(), kept);
        self.send(owed, Room::Memory(standing), Some(ticket)).await
    }

    /// Returns once `owed`, the entry of something of `standing` that a file has as well, is in the log, since now or
    /// since an earlier attempt, or in the spool.
    pub(crate) async fn append(
        &self,
        owed: &OwedEntry,
        standing: Standing,
    ) -> Result<Kept, Unrecorded> {
        let sent = self.send(owed, Room::Spool(standing), None).await;
        sent.map_err(|error| error.why)
    }

    /// Returns once `owed`, which a file has and which is sent again from there, is in the log.
    pub(crate) async fn append_from_file(&self, owed: &OwedEntry) -> Result<(), Unrecorded> {
        let sent = self.send(owed, Room::File, None).await;
        sent.map(drop).map_err(|error| error.why)
    }

    async fn send(
        &self,
        owed: &OwedEntry,
        room: Room,
        ticket: Option<Ticket>,
    ) -> Result<Kept, NotKept> {
        let appended = self.ask(Ask::Append(owed.clone(), room, ticket)).await;
        if let Err(NotKept { why, fate }) = &appended {
            let entry = owed.entry();
            let waits = match fate {
                Fate::Held => ". It waits in memory",
                _ if matches!(why, Unrecorded::Away | Unrecorded::Busy) => {
                    ". It may be recorded all the same"
                }
                Fate::Gone | Fate::GoneAndTold => "",
            };
            log::line(format_args!(
                "audit: the entry {} of {} is not known to be recorded: {why}{waits}",
                entry.id, entry.action
            ));
        }
        appended
    }

    async fn ask(&self, ask: Ask) -> Result<Kept, NotKept> {
        self.ask_until(ask, Instant::now() + self.0.bounds.whole)
            .await
    }

    async fn ask_until(&self, ask: Ask, until: Instant) -> Result<Kept, NotKept> {
        let (reply, answer) = oneshot::channel();
        let asked = Asked { ask, until, reply };
        let left = until.saturating_duration_since(Instant::now());
        if let Err(unsent) = self.0.link.send_timeout(asked, left).await {
            if let Ask::Append(_, Room::Memory(_), _) = unsent.into_inner().ask {
                self.0.losses.add();
            }
            return Err(Unrecorded::Busy.into());
        }
        match timeout_at(until, answer).await {
            // Dropped only with the runtime.
            Ok(answer) => answer.unwrap_or(Err(Unrecorded::Away.into())),
            Err(_) => Err(Unrecorded::Busy.into()),
        }
    }

    /// How long entries that could not be sent wait.
    pub(crate) fn owed_pause(&self) -> Duration {
        self.0.bounds.owed
    }

    /// `core.db` holds an entry that could not be sent.
    pub(crate) fn owes_core_entry(&self) {
        self.0.owed.notify_one();
    }

    /// Sends the entries `core.db` holds, those an earlier process or `vilicus instance create` left first,
    /// for as long as the Core runs.
    pub(crate) async fn send_core_entries(self) {
        loop {
            let sent = match self.0.core_db.get() {
                Some(core_db) => self.send_entries_of(core_db).await.is_ok(),
                None => false,
            };
            if sent {
                self.0.owed.notified().await;
            } else {
                first(self.0.owed.notified(), sleep(self.0.bounds.owed)).await;
            }
        }
    }

    async fn send_entries_of(&self, core_db: &CoreDb) -> Result<(), CoreDbError> {
        let (owed, unreadable) = core_db.owed_entries().await?;
        if unreadable > 0 && !self.0.is_unreadable_told.swap(true, Ordering::Relaxed) {
            log::line(format_args!(
                "core.db: {unreadable} audit entries are of no form this version knows: they stay there, and \
                 are not sent"
            ));
            self.0.alerts.raise(InstanceAdminAlert::AuditEntryRefused);
        }
        for owed in owed {
            match self.append_from_file(&owed).await {
                Ok(()) => core_db.entry_recorded(owed.entry().id).await?,
                // The writer keeps the one it has, whatever is asked: the next ones are not held back.
                Err(Unrecorded::Refused(AuditError::Conflict)) => {}
                Err(_) => return Err(CoreDbError::Busy),
            }
        }
        Ok(())
    }
}

/// The entry of `event`, which happened now, on the clock and the generator of the host.
fn entry_now(event: Event<'_>, hashes: &ParameterHashes) -> Result<OwedEntry, Unrecorded> {
    let mut random = [0; 10];
    vilicus_crypto::os_random(&mut random).map_err(|_| Unrecorded::NotMade)?;
    event
        .entry(HostClocks::default().read().wall, random, hashes)
        .map_err(|_| Unrecorded::NotMade)
}
