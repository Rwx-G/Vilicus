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
//! ([`Audited`]). A secret is not even among the parameters: its hash could be guessed at leisure by whoever
//! reads the log. So can that of any other parameter with few likely values: the log is as confidential as
//! that (`doc/architecture.md` section 14).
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
//! What had no effect leaves no row: the entry of a refusal is lost with a Core that ends before it is
//! acknowledged.
//!
//! # A writer that does not answer
//!
//! There is no spool yet (Story 6.3), which is a spool that is always full, and `doc/architecture.md`
//! section 17 says what is done then. The writer is asked whether its log takes entries before a write runs
//! ([`Trail::ready`]). When it does not, nothing runs and the refusal may be tried again. When the entry is
//! not taken after all, the caller is told so with the outcome of the call, which stands, and no other write
//! begins until the log took an entry. An unlock goes on without it.

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::runtime::Handle;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::time::{Instant, sleep, timeout_at};
use vilicus_peer::thread::SocketThread;
use vilicus_proto::audit::{AUDIT_CHECK_HOLD, AuditEntry, AuditError, AuditOutcome};
use vilicus_types::{ActionName, ClientFacingError, ErrorCode, Id, MessageKey, RetryClass, Tier};

use crate::alert::{Alerts, InstanceAdminAlert, Intruder, SocketName};
use crate::clock::{Clocks, HostClocks};
use crate::core_db::{CoreDb, CoreDbError, Opening};
use crate::execution::{InProgress, Progress};
use crate::log;
use crate::process::CLOSE_BOUND;
use crate::recovery::RecoveryRefused;
use crate::sockets::race::first;
use crate::unlock::UnlockRefused;

mod entry;
mod link;
pub(crate) mod outcome;
#[cfg(test)]
pub(crate) mod tests;

pub use entry::{Audited, OwedEntry};
pub(crate) use entry::{Authentication, Event};
use link::{Ask, Asked, Link};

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
    /// For whoever asks, those before them included. What waited in vain says nothing of the writer.
    /// `[ASSUMPTION]`.
    pub(crate) whole: Duration,
    /// Time before the next attempt while that lasts.
    pub(crate) again: Duration,
    /// Time before the next one while nothing is asked.
    pub(crate) reconnect: Duration,
    /// Time before entries that could not be sent are tried again. `[ASSUMPTION]`.
    pub(crate) owed: Duration,
}

impl Bounds {
    pub(crate) const CORE: Self = Self {
        append: Duration::from_secs(3),
        whole: Duration::from_secs(4),
        again: Duration::from_millis(100),
        reconnect: Duration::from_secs(1),
        owed: Duration::from_secs(30),
    };
}

// A call that runs at SIGTERM still has its entry within the end of the process; so has a refusal after the
// check that refused it, which waits twice.
const _: () = assert!(
    vilicus_types::HANDLER_TIME_BUDGET.as_secs() + Bounds::CORE.whole.as_secs()
        < CLOSE_BOUND.as_secs()
        && 2 * Bounds::CORE.whole.as_secs() < CLOSE_BOUND.as_secs()
);

// A check of the chain, which holds the log for a moment at a time, does not make the writer look away: an entry
// may miss a few of its pauses.
const _: () = assert!(Bounds::CORE.append.as_millis() >= 20 * AUDIT_CHECK_HOLD.as_millis());

/// Why an entry is not known to be in the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unrecorded {
    /// The writer did not answer in time. It may have the entry.
    Away,
    /// Too many entries were before it. The writer may have it.
    Busy,
    /// The writer answered with this.
    Refused(AuditError),
    /// The entry a file kept is of no form this version knows. The instance admin is told.
    Unreadable,
    /// The entry could not be made: the clock of the host is before 1970, or it gives no random number.
    NotMade,
}

impl fmt::Display for Unrecorded {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Away => formatter.write_str("the audit writer does not answer"),
            Self::Busy => formatter.write_str("too many entries wait for the audit writer"),
            Self::Refused(error) => write!(formatter, "the audit writer refused: {}", error.code()),
            Self::Unreadable => formatter.write_str("the audit entry kept with it cannot be read"),
            Self::NotMade => formatter.write_str("no audit entry could be made"),
        }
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
            Self::Unreadable => ErrorCode::from_static("audit.unreadable"),
            Self::NotMade => ErrorCode::from_static("audit.not_made"),
        }
    }

    fn message_key(&self) -> MessageKey {
        match self {
            Self::Away => MessageKey::from_static("error.audit.away"),
            Self::Busy => MessageKey::from_static("error.audit.busy"),
            Self::Refused(error) => error.message_key(),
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
        let serving = Link::new(
            socket,
            thread,
            Arc::clone(&alerts),
            Arc::clone(&core_db),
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
            owed: Notify::new(),
            bounds,
        })))
    }

    /// What the end of the process waits for.
    pub(crate) fn actions(&self) -> &Progress {
        &self.0.actions
    }

    /// Something that ends with an entry begins: the end of the process waits until this is dropped.
    pub(crate) fn begin(&self) -> InProgress {
        self.0.actions.begin()
    }

    /// Whether the log takes entries, asked before what must not happen without one. The writer looks at its
    /// log to answer: it is there, it opens under its key, and nobody moved its end. The entry sent next can
    /// still fail, on a disk that is full or slow for one: it is then owed, and what comes after is refused
    /// until the log took an entry.
    pub(crate) async fn ready(&self) -> Result<(), Unrecorded> {
        self.ask(Ask::Check).await
    }

    /// Records how the unlock of `member` ended, and gives `unlock` back. A member unlocks also while the
    /// writer is away, after the wait for it: the entry is then lost, and the log of the Core says so.
    pub async fn unlocked<T>(
        &self,
        member: Id,
        unlock: Result<T, UnlockRefused>,
    ) -> Result<T, UnlockRefused> {
        self.authenticated(member, Authentication::Unlock, outcome::of_unlock(&unlock))
            .await;
        unlock
    }

    /// Records how the use of the recovery secret of `member` ended, as [`unlocked`](Self::unlocked) does.
    pub async fn recovered<T>(
        &self,
        member: Id,
        recovery: Result<T, RecoveryRefused>,
    ) -> Result<T, RecoveryRefused> {
        let outcome = outcome::of_recovery(&recovery);
        self.authenticated(member, Authentication::Recovery, outcome)
            .await;
        recovery
    }

    /// Records that `intruder` was refused on `socket`, and tells `ended` whether it did. Nobody waits for it: a
    /// client that is refused learns nothing of the audit writer, and the entry is lost with it, as that of any
    /// refusal. The caller sees to it that nobody makes the log grow by coming back.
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
            made(event).ok()
        });
        let Some(owed) = owed else {
            ended(false);
            return;
        };
        let (trail, running) = (self.clone(), self.begin());
        self.0.runtime.spawn(async move {
            let _running = running;
            // Said by the log when it fails.
            ended(trail.append(&owed).await.is_ok());
        });
    }

    async fn authenticated(&self, member: Id, how: Authentication, outcome: AuditOutcome) {
        let event = Event::Authentication {
            member,
            how,
            outcome,
        };
        let Ok(owed) = made(event) else { return };
        // To its end when whoever unlocks leaves, and before that of the process.
        let (trail, running) = (self.clone(), self.begin());
        let recording = tokio::spawn(async move {
            let _running = running;
            // Said by the log when it fails.
            let _ = trail.append(&owed).await;
        });
        // It ends otherwise only with the runtime, or by a panic, which aborts (D131).
        let _ = recording.await;
    }

    /// Records what happened: returns once its entry is in the log.
    pub(crate) async fn record(&self, event: Event<'_>) -> Result<(), Unrecorded> {
        self.append(&made(event)?).await
    }

    /// Returns once `owed` is in the log, since now or since an earlier attempt.
    pub(crate) async fn append(&self, owed: &OwedEntry) -> Result<(), Unrecorded> {
        let entry: AuditEntry = owed.entry().clone();
        let appended = self.ask(Ask::Append(Box::new(entry))).await;
        if let Err(error) = &appended {
            let entry = owed.entry();
            log::line(format_args!(
                "audit: the entry {} of {} is not known to be recorded: {error}",
                entry.id, entry.action
            ));
        }
        appended
    }

    async fn ask(&self, ask: Ask) -> Result<(), Unrecorded> {
        let whole = self.0.bounds.whole;
        let until = Instant::now() + whole;
        let (reply, answer) = oneshot::channel();
        let asked = Asked { ask, until, reply };
        if self.0.link.send_timeout(asked, whole).await.is_err() {
            return Err(Unrecorded::Busy);
        }
        match timeout_at(until, answer).await {
            // Dropped only with the runtime.
            Ok(answer) => answer.unwrap_or(Err(Unrecorded::Away)),
            Err(_) => Err(Unrecorded::Busy),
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
            match self.append(&owed).await {
                Ok(()) => core_db.entry_recorded(owed.entry().id).await?,
                // The writer keeps the one it has, whatever is asked: the next ones are not held back.
                Err(Unrecorded::Refused(AuditError::Conflict)) => {}
                Err(_) => return Err(CoreDbError::Busy),
            }
        }
        Ok(())
    }
}

/// [`entry_now`], which the log of the Core tells of when there is none.
fn made(event: Event<'_>) -> Result<OwedEntry, Unrecorded> {
    entry_now(event).inspect_err(|error| log::line(format_args!("audit: {error}")))
}

/// The entry of `event`, which happened now, on the clock and the generator of the host.
pub(crate) fn entry_now(event: Event<'_>) -> Result<OwedEntry, Unrecorded> {
    let mut random = [0; 10];
    vilicus_crypto::os_random(&mut random).map_err(|_| Unrecorded::NotMade)?;
    event
        .entry(HostClocks::default().read().wall, random)
        .map_err(|_| Unrecorded::NotMade)
}
