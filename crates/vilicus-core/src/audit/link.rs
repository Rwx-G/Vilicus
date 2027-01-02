//! The connection of the Core to the audit writer, which one task owns.
//!
//! It is open from the start of the Core, as long as the writer lets it. It carries one entry at a time, in
//! the order they are given. An entry whose answer did not come is sent again on a new connection: the writer
//! has it or not, and records it once. The task ends with the runtime, after the last action of the Core.
//!
//! The same task has every entry that cannot be recorded wait in the spool of `core.db`
//! ([`CoreDb::spool`](crate::core_db::CoreDb::spool)), and sends those that wait. So the order is held in one
//! place: while one waits, a new one goes behind it and never past it. Whoever asks does not wait for the others:
//! all who do are answered before more of the spool is sent.
//!
//! What no file has and neither of them takes now waits in memory ([`Held`]), and goes to the spool as soon as it is
//! known how that stands, or to the log when there is no spool. Nothing newer goes anywhere before.
//!
//! On each connection it asks the writer once whether the log still has the last entry known of it (R68), from
//! before the one or the other started again. A log that has not is told to the instance admin, once, and takes
//! entries all the same: what it was cannot be brought back by refusing the household everything. So is a writer
//! that records and does not say how its log stands, after a while.

use std::collections::VecDeque;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, sleep_until, timeout_at};
use vilicus_peer::thread::SocketThread;
use vilicus_proto::audit::{
    AUDIT_PROTOCOL, AuditEntry, AuditError, AuditMessage, AuditPosition, AuditReceipt, AuditReply,
    AuditRequest,
};
use vilicus_proto::health::LogEnd;
use vilicus_proto::message::Message;
use vilicus_types::{ClientFacingError, Id};

use super::held::{Held, Losses, Ticket};
use super::{Bounds, Kept, OwedEntry, Standing, Unrecorded};
use crate::alert::{Alerts, InstanceAdminAlert};
use crate::core_db::{CoreDbError, NoEntry, Opening, SpoolRefused, SpoolState, Spooled};
use crate::log;
use crate::outgoing::Outgoing;
use crate::sockets::race::{First, first};

pub(super) enum Ask {
    /// Record this entry, or have it wait in the spool as its room allows.
    Append(OwedEntry, Room, Option<Ticket>),
    /// Say whether what would make an entry may begin.
    Presence(Need),
    /// The Core stops: what waits in memory goes to the log, whatever becomes of the spool.
    Settle,
}

/// Where an entry may wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Room {
    /// In the spool, or in memory: no file has it.
    Memory(Standing),
    /// In the spool, or else in the file that has it.
    Spool(Standing),
    /// Where it is: a file has it, and it is sent again from there.
    File,
}

/// What must be so before something begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Need {
    /// The log takes entries.
    Log,
    /// It does, or the spool has room.
    LogOrRoom,
    /// The spool has room, whatever the log does, or the log takes entries: asked only when it has none.
    RoomOrLog,
}

pub(super) struct Asked {
    pub(super) ask: Ask,
    /// When whoever asks stops waiting.
    pub(super) until: Instant,
    pub(super) reply: oneshot::Sender<Result<Kept, NotKept>>,
}

/// Why an entry is not known to be on a disk, and what became of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct NotKept {
    pub(super) why: Unrecorded,
    pub(super) fate: Fate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fate {
    /// Nothing here is known to have it: an answer that came too late may have been another one.
    Gone,
    /// The same, and the instance admin was told if they are to be.
    GoneAndTold,
    /// It waits in memory.
    Held,
}

impl From<Unrecorded> for NotKept {
    fn from(why: Unrecorded) -> Self {
        Self {
            why,
            fate: Fate::Gone,
        }
    }
}

/// What the link knows of the spool. It alone puts entries there, so it knows what it was told last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Backlog {
    /// Nothing: no entry goes past it before it is known.
    Unknown,
    /// There is no spool now.
    None,
    Known(SpoolState),
}

/// A writer that did not record.
#[derive(Clone, Copy)]
struct Ailing {
    why: Unrecorded,
    /// An entry found it, on a log that is open: its disk is full, or too slow, or the writer ends at each
    /// entry. It may answer a check well meanwhile, so only an entry it takes ends this. The refusal made of
    /// it is one. Where there is a spool, that entry is the first that waits in it.
    is_until_an_entry: bool,
    /// The operator and the instance admin know. A comparison that is late says nothing of how entries are recorded,
    /// so that is not said of it: they wait in the spool meanwhile, and one that fails says it.
    is_told: bool,
}

/// What the writer is sent.
#[derive(Clone, Copy)]
enum Sent<'a> {
    Entry(&'a AuditEntry),
    /// Whether its log takes entries.
    Check,
    /// How its log stands beside this place.
    Compare(Option<AuditPosition>),
}

/// Why an entry was not acknowledged.
enum Failure {
    /// The connection did not hold.
    Connection(io::Error),
    /// The writer said why.
    Answer(AuditError),
}

/// Why the log was not compared, and how long to wait before the next attempt.
struct NotCompared {
    why: String,
    wait: Duration,
}

/// A log that could not be compared for a while.
struct Uncompared {
    since: Instant,
    /// The instance admin was told.
    is_told: bool,
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self::Connection(error)
    }
}

pub(super) struct Link {
    socket: PathBuf,
    thread: Arc<SocketThread>,
    /// One: the writer has few, and may still hold the last connection.
    places: Arc<Semaphore>,
    alerts: Arc<Alerts>,
    core_db: Arc<Opening>,
    bounds: Bounds,
    connection: Option<Outgoing>,
    /// The next one, which a task of its own makes: that needs no moment at which nothing is asked, and holds up
    /// nobody who does not need it.
    connecting: Option<JoinHandle<io::Result<Outgoing>>>,
    /// When one is made again, while there is none.
    reconnect_at: Instant,
    /// Why the writer does not record, as it was last found.
    ailing: Option<Ailing>,
    backlog: Backlog,
    /// The first entries of the spool, read and not sent.
    page: VecDeque<Spooled>,
    held: Held,
    losses: Arc<Losses>,
    is_stopping: bool,
    /// How many were altered since the spool was last told how far they were sent.
    altered: u64,
    /// When the spool is looked at again, or its first entry tried again, whichever is awaited.
    due: Instant,
    /// The spool had no room for an entry: said once, until it has some for any.
    is_full: bool,
    /// The log `core.db` was told of.
    noted: Arc<Mutex<Option<Id>>>,
    /// The log that was compared on this connection with what was known of it.
    compared: Option<Id>,
    /// When it may be, if it was not.
    compare_at: Instant,
    /// The last place known of the log, since a comparison: before one, a place acknowledged now would hide that
    /// an earlier one is gone.
    seen: Option<AuditReceipt>,
    /// The end that a comparison found and `core.db` is being told of, when that is not over: it may be written
    /// after nobody waits for it any more, and is awaited before the next comparison, which would tell it again.
    noting: Option<(AuditReceipt, JoinHandle<Result<(), CoreDbError>>)>,
    /// No comparison ended well since then, on whatever connection.
    uncompared: Option<Uncompared>,
    /// The same, for whoever asks how the instance is.
    log_end: Arc<Mutex<LogEnd>>,
}

impl Link {
    pub(super) fn new(
        socket: PathBuf,
        thread: Arc<SocketThread>,
        alerts: Arc<Alerts>,
        core_db: Arc<Opening>,
        (held, losses): (Held, Arc<Losses>),
        log_end: Arc<Mutex<LogEnd>>,
        bounds: Bounds,
    ) -> Self {
        Self {
            socket,
            thread,
            places: Arc::new(Semaphore::new(1)),
            alerts,
            core_db,
            bounds,
            connection: None,
            connecting: None,
            reconnect_at: Instant::now(),
            ailing: None,
            backlog: Backlog::Unknown,
            page: VecDeque::new(),
            held,
            losses,
            is_stopping: false,
            altered: 0,
            due: Instant::now(),
            is_full: false,
            noted: Arc::default(),
            compared: None,
            compare_at: Instant::now(),
            seen: None,
            noting: None,
            uncompared: None,
            log_end,
        }
    }

    pub(super) async fn serve(mut self, mut asked: mpsc::Receiver<Asked>) {
        loop {
            let next = if self.is_sending() {
                match asked.try_recv() {
                    Ok(asked) => Some(asked),
                    Err(TryRecvError::Empty) => None,
                    Err(TryRecvError::Disconnected) => return,
                }
            } else {
                match first(asked.recv(), self.keep()).await {
                    First::A(Some(asked)) => Some(asked),
                    First::A(None) => return,
                    First::B(()) => None,
                }
            };
            // Those who ask while these are answered come after the next entries of the spool, which would
            // never go otherwise.
            let others = asked.len();
            let begun = Instant::now();
            let mut answered = 0;
            for asked in next
                .into_iter()
                .chain((0..others).map_while(|_| asked.try_recv().ok()))
            {
                self.answer(asked).await;
                answered += 1;
            }
            // Twice what came and one, in no less time, so that the spool empties while entries keep coming.
            let time = begun.elapsed().max(self.bounds.again);
            self.release(2 * answered + 1, time).await;
            self.send_waiting(2 * answered + 1, time).await;
            self.compare().await;
            self.tell_uncompared();
            if self.held.is_empty() {
                self.losses.end(self.bounds.owed);
            }
        }
    }

    async fn answer(&mut self, Asked { ask, until, reply }: Asked) {
        let answer = match ask {
            Ask::Append(owed, room, ticket) => {
                let appended = self.append(owed, room, until).await;
                if let Some(ticket) = ticket {
                    match appended {
                        Ok(_) => ticket.keep(),
                        Err(error) if error.fate == Fate::Held => self.held.give_last(ticket),
                        Err(_) => drop(ticket),
                    }
                }
                if let (Room::Memory(standing), Err(error)) = (room, appended)
                    && error.fate == Fate::Gone
                {
                    self.tell_lost(standing);
                }
                appended
            }
            Ask::Settle => {
                self.is_stopping = true;
                // There is no later time.
                self.due = self.due.min(Instant::now());
                Ok(Kept::InLog)
            }
            Ask::Presence(need) => self.present(need, until).await.map_err(NotKept::from),
        };
        // Whoever asked may have left.
        let _ = reply.send(answer);
    }

    fn waiting(&self) -> u64 {
        match self.backlog {
            Backlog::Known(state) => state.waiting,
            Backlog::Unknown | Backlog::None => 0,
        }
    }

    /// Entries wait, there is a connection, and nothing says that the writer does not take them.
    fn is_sending(&self) -> bool {
        self.waiting() > 0 && self.ailing.is_none() && self.connection.is_some()
    }

    /// Has a connection open while nothing is asked: a writer told to stop ends at once when it has none,
    /// before the last entries of the Core. Returns when that changed something, or when the spool, the
    /// comparison or what is to be said of it is due.
    async fn keep(&mut self) {
        let due = match self.backlog {
            Backlog::Known(state) if state.waiting == 0 => None,
            // One that is being made is not given up for the spool. It is made or fails soon enough.
            _ if self.connection.is_none() => None,
            _ => Some(self.due),
        };
        let compare = self.is_to_compare().then_some(self.compare_at);
        let lost = self.losses.latest().filter(|_| self.held.is_empty());
        let lost = lost.map(|latest| latest + self.bounds.owed);
        let due = [
            due,
            compare,
            self.uncompared_until(),
            self.held_until(),
            lost,
        ];
        let due = due.into_iter().flatten().min();
        let spool = async {
            match due {
                Some(due) => sleep_until(due).await,
                None => std::future::pending().await,
            }
        };
        first(self.keep_connection(), spool).await;
    }

    async fn keep_connection(&mut self) {
        if let Some(connection) = &self.connection {
            connection.over().await;
            self.connection = None;
            self.reconnect_at = Instant::now() + self.bounds.reconnect;
            return;
        }
        if self.connecting.is_none() {
            sleep_until(self.reconnect_at).await;
            self.begin_connection();
        }
        self.end_connection().await;
    }

    /// Has a task make the connection, when there is none and none is being made.
    fn begin_connection(&mut self) {
        if self.connection.is_some() || self.connecting.is_some() {
            return;
        }
        let (socket, answer) = (self.socket.clone(), self.bounds.append);
        let (thread, places) = (Arc::clone(&self.thread), Arc::clone(&self.places));
        self.connecting = Some(tokio::spawn(async move {
            Outgoing::connect(&socket, AUDIT_PROTOCOL, &thread, &places, answer).await
        }));
    }

    /// Waits for the connection that is being made. Given up, it goes on.
    async fn made_connection(&mut self) -> io::Result<()> {
        let Some(connecting) = &mut self.connecting else {
            return Ok(());
        };
        let made = connecting.await;
        self.connecting = None;
        // A task ends otherwise only with the runtime, or by a panic, which aborts (D131).
        self.connection = Some(made.map_err(io::Error::other).flatten().inspect_err(|_| {
            self.reconnect_at = Instant::now() + self.bounds.reconnect;
        })?);
        self.compared = None;
        self.end_is(if self.uncompared.as_ref().is_some_and(|one| one.is_told) {
            LogEnd::Unchecked
        } else {
            LogEnd::NotYet
        });
        Ok(())
    }

    /// The same, for no entry in particular. One that fails is said by the entry that needs it, or by those that
    /// wait. One that is made says nothing of the log.
    async fn end_connection(&mut self) {
        if let Err(error) = self.made_connection().await
            && (self.waiting() > 0 || !self.held.is_empty())
        {
            let ailing = Ailing {
                why: Unrecorded::Away,
                is_until_an_entry: false,
                is_told: true,
            };
            self.ail(ailing, format_args!("{error}"));
        }
    }

    /// Takes the next step to a connection, and waits for nothing.
    async fn advance_connection(&mut self) {
        match &self.connecting {
            Some(connecting) if connecting.is_finished() => self.end_connection().await,
            None if Instant::now() >= self.reconnect_at => self.begin_connection(),
            _ => {}
        }
    }

    /// Why the writer does not record, or `else_` when nothing says that it does not.
    fn why_or(&self, else_: Unrecorded) -> Unrecorded {
        self.ailing.map_or(else_, |ailing| ailing.why)
    }

    /// Records `owed`, or has it wait.
    async fn append(
        &mut self,
        owed: OwedEntry,
        room: Room,
        until: Instant,
    ) -> Result<Kept, NotKept> {
        if !self.held.is_empty() {
            let why = self.why_held();
            return Err(match room {
                Room::Memory(standing) => self.hold(owed, standing, why),
                Room::Spool(_) | Room::File => why.into(),
            });
        }
        self.look(until).await;
        let has_spool = matches!(self.backlog, Backlog::Known(_)) && room != Room::File;
        // The writer has its whole time for what it is asked, and that may be more than is left here.
        let needed = if has_spool {
            self.bounds.spool
        } else {
            Duration::ZERO
        };
        let mut was_sent = false;
        let why = if self.backlog == Backlog::Unknown {
            Unrecorded::Away
        } else if self.waiting() > 0 {
            self.why_or(Unrecorded::CatchingUp)
        } else if Instant::now() + needed >= until {
            self.why_or(Unrecorded::Busy)
        } else if let (true, Some(ailing)) = (has_spool, self.ailing) {
            // The entry is tried from the spool, where nobody waits for it.
            ailing.why
        } else {
            was_sent = true;
            match self.exchange(Sent::Entry(owed.entry())).await {
                Ok(()) => return Ok(Kept::InLog),
                Err(error) if error.is_of_the_entry() => return Err(error.into()),
                Err(error) => error,
            }
        };
        let standing = match (room, self.backlog) {
            (Room::Spool(standing), Backlog::Known(_)) => standing,
            (Room::Memory(standing), Backlog::Known(_)) => {
                let may_be_sent = !was_sent && Instant::now() < until;
                return self.keep_unfiled(owed, standing, why, may_be_sent).await;
            }
            (Room::Memory(standing), _) => return Err(self.hold(owed, standing, why)),
            _ => return Err(why.into()),
        };
        let sent = Sent::Entry(owed.entry());
        match self.spool(owed.clone(), standing).await {
            Ok(()) => Ok(Kept::Spooled),
            Err(SpoolRefused::Full) => Err(Unrecorded::SpoolFull.into()),
            // The Core stops: what waits is for the next one, and this entry for the log or for nothing.
            Err(SpoolRefused::Over) if !was_sent && Instant::now() < until => {
                self.exchange(sent).await?;
                Ok(Kept::InLog)
            }
            Err(_) => Err(why.into()),
        }
    }

    /// Has `owed` wait in the spool.
    async fn spool(&mut self, owed: OwedEntry, standing: Standing) -> Result<(), SpoolRefused> {
        let core_db = Arc::clone(&self.core_db);
        let spooled = match core_db.get() {
            Some(core_db) => {
                // From now, not from when it was asked: an entry that waited behind others for the writer
                // still has its place.
                let until = Instant::now() + self.bounds.spool;
                let spooled = timeout_at(until, core_db.spool(owed, standing)).await;
                // It may be written all the same.
                spooled.unwrap_or(Err(SpoolRefused::Unknown))
            }
            None => Err(SpoolRefused::Unavailable),
        };
        self.spooled(spooled)
    }

    fn spooled(&mut self, spooled: Result<SpoolState, SpoolRefused>) -> Result<(), SpoolRefused> {
        if spooled == Err(SpoolRefused::Full) {
            self.say_full();
        } else {
            self.learn(spooled);
        }
        spooled.map(drop)
    }

    /// Has `owed`, which no file has, wait in the spool, or in memory when that does not answer. Nothing is held
    /// before it.
    async fn keep_unfiled(
        &mut self,
        owed: OwedEntry,
        standing: Standing,
        why: Unrecorded,
        may_be_sent: bool,
    ) -> Result<Kept, NotKept> {
        let held = self.hold(owed, standing, why);
        match self.spool_held().await {
            Ok(()) => Ok(Kept::Spooled),
            Err(SpoolRefused::Full) => Err(NotKept {
                why: Unrecorded::SpoolFull,
                fate: Fate::GoneAndTold,
            }),
            // The Core stops: what waits is for the next one, and this entry for the log or for nothing.
            Err(SpoolRefused::Over) if may_be_sent && self.record_held().await => Ok(Kept::InLog),
            Err(_) => Err(held),
        }
    }

    /// Has `owed`, which nothing took for `why`, wait in memory behind the others, and gives what is said of it.
    fn hold(&mut self, owed: OwedEntry, standing: Standing, why: Unrecorded) -> NotKept {
        let fate = if self.held.push(owed, standing) {
            Fate::Held
        } else {
            self.losses.add();
            Fate::GoneAndTold
        };
        NotKept { why, fate }
    }

    /// Why nothing goes on while entries are held.
    fn why_held(&self) -> Unrecorded {
        match self.backlog {
            Backlog::Unknown => Unrecorded::Away,
            Backlog::Known(_) | Backlog::None => self.why_or(Unrecorded::CatchingUp),
        }
    }

    /// Tells the instance admin of an entry of `standing` that is lost, when it is of the emergency set.
    fn tell_lost(&self, standing: Standing) {
        if standing == Standing::Emergency {
            self.alerts.raise(InstanceAdminAlert::AuditEntryLost);
        }
    }

    /// The first entry that is held waits no more, and nothing has it.
    fn give_up_held(&mut self, error: Unrecorded) {
        if let Some((owed, standing)) = self.held.first() {
            let entry = owed.entry();
            log::line(format_args!(
                "audit: the entry {} of {}, which waited in memory, is given up: {error}",
                entry.id, entry.action
            ));
            self.tell_lost(standing);
        }
        self.held.drop_first();
    }

    /// Has the first entry that is held wait in the spool. One that `core.db` is late to take stays the first.
    async fn spool_held(&mut self) -> Result<(), SpoolRefused> {
        let Some((owed, standing)) = self.held.first() else {
            return Ok(());
        };
        let owed = owed.clone();
        let core_db = Arc::clone(&self.core_db);
        let spooling = self.held.spooling.get_or_insert_with(|| {
            tokio::spawn(async move {
                match core_db.get() {
                    Some(core_db) => core_db.spool(owed, standing).await,
                    None => Err(SpoolRefused::Unavailable),
                }
            })
        });
        let spooled = match timeout_at(Instant::now() + self.bounds.spool, spooling).await {
            Ok(ended) => {
                self.held.spooling = None;
                // A task ends otherwise only with the runtime, or by a panic, which aborts (D131).
                ended.unwrap_or(Err(SpoolRefused::Unknown))
            }
            Err(_) => Err(SpoolRefused::Unknown),
        };
        if spooled.is_ok() {
            self.held.pass();
        }
        let spooled = self.spooled(spooled);
        if spooled == Err(SpoolRefused::Full) {
            self.give_up_held(Unrecorded::SpoolFull);
        }
        spooled
    }

    /// One attempt to have the log take the first entry that is held; false when it is still held.
    async fn record_held(&mut self) -> bool {
        if self.connection.is_none() {
            self.advance_connection().await;
        }
        let Some((owed, _)) = self.held.first() else {
            return false;
        };
        if self.connection.is_none() {
            self.due = self.due.max(Instant::now() + self.bounds.again);
            return false;
        }
        let owed = owed.clone();
        match self.record_waiting(owed.entry()).await {
            Ok(()) => self.held.pass(),
            Err(error) if error.is_of_the_entry() => self.give_up_held(error),
            Err(_) => return false,
        }
        true
    }

    /// Whether what is held goes to the log and not to the spool. That of a Core that stops may be in the spool as
    /// well, when `core.db` was late: the next one sends it again, and the log has it once.
    fn is_past_the_spool(&self) -> bool {
        match self.backlog {
            Backlog::Known(_) => false,
            Backlog::Unknown => self.is_stopping,
            Backlog::None => true,
        }
    }

    /// When the first entry that is held is tried again.
    fn held_until(&self) -> Option<Instant> {
        if self.held.is_empty() {
            return None;
        }
        let now = Instant::now();
        let is_free = matches!(self.backlog, Backlog::Known(_))
            || self.is_past_the_spool() && self.connection.is_some() && self.ailing.is_none();
        Some(match &self.held.spooling {
            Some(spooling) if !self.is_stopping && !spooling.is_finished() => {
                now + self.bounds.again
            }
            Some(_) if !self.is_stopping => now,
            _ if is_free => now,
            _ => self.due,
        })
    }

    /// Sends the first entries that are held where they go, `most` at most and for `time`.
    async fn release(&mut self, most: usize, time: Duration) {
        let begun = Instant::now();
        for _ in 0..most {
            if self.held.is_empty() || !self.release_first().await || begun.elapsed() >= time {
                return;
            }
        }
    }

    /// Sends all that is held, for what may begin only behind it: false when some of it is still held.
    async fn clear_held(&mut self, until: Instant) -> bool {
        let until = until.min(Instant::now() + self.bounds.spool);
        let is_to_ask = !self.held.is_empty() && self.is_past_the_spool() && self.ailing.is_some();
        // Whoever has the log put right is served at once.
        if is_to_ask && self.answers(until).await.is_err() {
            return false;
        }
        while !self.held.is_empty() {
            if Instant::now() >= until || !self.release_first().await {
                return false;
            }
        }
        true
    }

    /// The first one of them; false when it is still held.
    async fn release_first(&mut self) -> bool {
        let is_due = Instant::now() >= self.due;
        if let Some(spooling) = &self.held.spooling {
            if spooling.is_finished() {
                return self.spool_held().await.is_ok();
            }
            if !self.is_stopping {
                return false;
            }
        } else if !matches!(self.backlog, Backlog::Known(_)) && is_due && !self.is_stopping {
            self.look(Instant::now()).await;
        }
        if self.is_past_the_spool() {
            (self.ailing.is_none() || is_due) && self.record_held().await
        } else {
            matches!(self.backlog, Backlog::Known(_)) && self.spool_held().await.is_ok()
        }
    }

    /// Whether what has `need` may begin.
    async fn present(&mut self, need: Need, until: Instant) -> Result<Kept, Unrecorded> {
        if !self.clear_held(until).await {
            return Err(self.why_held());
        }
        self.look(until).await;
        let has_room = match self.backlog {
            Backlog::Unknown => return Err(Unrecorded::Away),
            Backlog::None => None,
            Backlog::Known(state) if need == Need::RoomOrLog => Some(state.has_room_for_reads),
            Backlog::Known(state) => Some(state.has_room),
        };
        if (need, has_room) == (Need::RoomOrLog, Some(true)) {
            return Ok(Kept::Spooled);
        }
        let recorded = if self.waiting() > 0 {
            Err(self.why_or(Unrecorded::CatchingUp))
        } else if let (Need::LogOrRoom, Some(true), Some(ailing)) = (need, has_room, self.ailing) {
            Err(ailing.why)
        } else {
            self.answers(until).await
        };
        match (recorded, need, has_room) {
            (Ok(()), ..) | (Err(_), Need::LogOrRoom, Some(true)) => Ok(Kept::InLog),
            (Err(_), Need::LogOrRoom | Need::RoomOrLog, Some(false)) => {
                self.say_full();
                Err(Unrecorded::SpoolFull)
            }
            (Err(error), ..) => Err(error),
        }
    }

    /// Whether the log takes entries.
    async fn answers(&mut self, until: Instant) -> Result<(), Unrecorded> {
        if Instant::now() >= until {
            // Nobody waits for it any more, and the writer was not asked.
            return Err(self.why_or(Unrecorded::Busy));
        }
        match self.ailing {
            Some(ailing) if ailing.is_until_an_entry => Err(ailing.why),
            _ => self.exchange(Sent::Check).await,
        }
    }

    /// Has the writer take an entry, or say that it would. It has its whole time, however long whoever asks
    /// waited before.
    async fn exchange(&mut self, sent: Sent<'_>) -> Result<(), Unrecorded> {
        let until = Instant::now() + self.bounds.append;
        // A writer known to be away is tried once: it would make every other entry wait as long.
        let is_tried_once = self
            .ailing
            .is_some_and(|ailing| ailing.why == Unrecorded::Away);
        let mut was_sent = false;
        let mut before = None;
        loop {
            let error = match self.send(sent, until, &mut was_sent).await {
                Ok(_) => return Ok(()),
                Err(Failure::Answer(error)) => return Err(self.refused(error, sent)),
                // The time ran out on a writer that left before: it is away, and says nothing of a slow log.
                Err(Failure::Connection(error)) => before.unwrap_or(error),
            };
            if is_tried_once || Instant::now() + self.bounds.again >= until {
                return Err(self.away(&error, sent, was_sent));
            }
            // A late answer would be taken for that of the next entry.
            self.connection = None;
            before = Some(error);
            sleep(self.bounds.again).await;
        }
    }

    /// Learns how the spool stands, when that is not known, by `until` or a little later. One in which nothing
    /// waits and that has no room is one that `core.db` could not be told of, which may be over.
    async fn look(&mut self, until: Instant) {
        if let Backlog::Known(state) = self.backlog
            && (state.waiting > 0 || state.has_room_for_reads)
        {
            return;
        }
        let until = until.max(Instant::now()) + self.bounds.spool;
        let core_db = Arc::clone(&self.core_db);
        let found = match core_db.get() {
            Some(core_db) => timeout_at(until, core_db.spool_state())
                .await
                .unwrap_or(Err(SpoolRefused::Unknown)),
            None => Err(SpoolRefused::Unavailable),
        };
        self.learn(found);
    }

    fn learn(&mut self, found: Result<SpoolState, SpoolRefused>) {
        self.backlog = match found {
            Ok(state) => Backlog::Known(state),
            Err(SpoolRefused::Unavailable | SpoolRefused::Over) => Backlog::None,
            Err(SpoolRefused::Unknown | SpoolRefused::Full) => Backlog::Unknown,
        };
        match self.backlog {
            Backlog::Known(state) => self.is_full &= !state.has_room_for_reads,
            Backlog::Unknown | Backlog::None => {
                self.page.clear();
                self.altered = 0;
                self.due = Instant::now() + self.bounds.reconnect;
            }
        }
    }

    fn say_full(&mut self) {
        if !std::mem::replace(&mut self.is_full, true) {
            log::line(format_args!("audit: {}", Unrecorded::SpoolFull));
            self.alerts.raise(InstanceAdminAlert::AuditSpoolFull);
        }
    }

    /// Sends the first entries that wait, `most` at most and for `time`, when they are due. A slow writer gets
    /// one: each of them holds up whoever asks meanwhile.
    async fn send_waiting(&mut self, most: usize, time: Duration) {
        if self.waiting() > 0 && self.connection.is_none() {
            self.advance_connection().await;
            if self.connection.is_none() {
                return;
            }
        }
        let is_known = matches!(self.backlog, Backlog::Known(_));
        if (!is_known || self.ailing.is_some()) && Instant::now() < self.due {
            return;
        }
        if !is_known {
            // While one is on its way there, that tells.
            if self.held.spooling.is_some() {
                return;
            }
            self.look(Instant::now()).await;
        }
        let begun = Instant::now();
        for _ in 0..most {
            if self.waiting() == 0 || !self.send_first().await || begun.elapsed() >= time {
                return;
            }
        }
    }

    /// Sends the first entry that waits; false when it still does.
    async fn send_first(&mut self) -> bool {
        if self.page.is_empty() {
            let core_db = Arc::clone(&self.core_db);
            let read = match core_db.get() {
                Some(core_db) => core_db.spooled().await,
                None => Err(SpoolRefused::Unavailable),
            };
            match read {
                Ok(page) => self.page = page.into(),
                Err(error) => {
                    self.learn(Err(error));
                    return false;
                }
            }
        }
        let Some(Spooled { number, entry }) = self.page.front() else {
            self.learn(Err(SpoolRefused::Unknown));
            return false;
        };
        let number = *number;
        match entry.clone() {
            Err(NoEntry::Altered) => {
                log::line(format_args!(
                    "audit: the entry {number} of the spool is not the one that was written there, and is \
                     given up"
                ));
                self.altered += 1;
            }
            Err(NoEntry::Unknown) => {
                log::line(format_args!(
                    "audit: the entry {number} of the spool is of no form this version knows, as another \
                     version wrote it, and is given up"
                ));
                self.alerts.raise(InstanceAdminAlert::AuditEntryRefused);
            }
            Ok(owed) => {
                let entry = owed.entry();
                match self.record_waiting(entry).await {
                    Ok(()) => {}
                    Err(error) if error.is_of_the_entry() => log::line(format_args!(
                        "audit: the entry {} of {}, which waited in the spool, is given up: {error}",
                        entry.id, entry.action
                    )),
                    Err(_) => return false,
                }
            }
        }
        self.page.pop_front();
        if self.page.is_empty() {
            let altered = std::mem::take(&mut self.altered);
            let core_db = Arc::clone(&self.core_db);
            let passed = match core_db.get() {
                Some(core_db) => core_db.spool_passed(number + 1, altered).await,
                None => Err(SpoolRefused::Unavailable),
            };
            self.learn(passed);
            if self.waiting() == 0 && passed.is_ok() {
                log::line(format_args!("audit: no entry waits in the spool any more"));
            }
        }
        true
    }

    /// One attempt at an entry that waits.
    async fn record_waiting(&mut self, entry: &AuditEntry) -> Result<(), Unrecorded> {
        let sent = Sent::Entry(entry);
        let until = Instant::now() + self.bounds.append;
        let mut was_sent = false;
        match self.send(sent, until, &mut was_sent).await {
            Ok(_) => Ok(()),
            Err(Failure::Answer(error)) => Err(self.refused(error, sent)),
            Err(Failure::Connection(error)) => Err(self.away(&error, sent, was_sent)),
        }
    }

    /// One attempt. `was_sent` becomes true once the writer may have what is sent.
    async fn send(
        &mut self,
        sent: Sent<'_>,
        until: Instant,
        was_sent: &mut bool,
    ) -> Result<AuditReply, Failure> {
        let answered = timeout_at(until, self.answer_to(sent, was_sent)).await;
        let reply = answered.map_err(io::Error::from)??;
        self.works();
        let log = match reply {
            AuditReply::Recorded(receipt) => receipt.log,
            AuditReply::Ready(log) => log,
            AuditReply::Compared(compared) => compared.log,
            // Nothing asks for a step of a check or for entries on this connection, and `answer_to` takes no other answer.
            AuditReply::CheckedTo(_) | AuditReply::Found(_) | AuditReply::Read(_) => {
                return Ok(reply);
            }
        };
        self.note(log);
        if self.compared.is_some_and(|compared| compared != log) {
            // One was begun under this connection.
            self.compared = None;
            self.compare_at = Instant::now();
        }
        if let AuditReply::Recorded(receipt) = reply {
            self.acknowledged(receipt);
        }
        Ok(reply)
    }

    /// Has the place of an entry the writer acknowledged kept as the last one known, when it is.
    fn acknowledged(&mut self, receipt: AuditReceipt) {
        // One that was sent again has an earlier place.
        let is_later = self
            .seen
            .is_none_or(|seen| seen.position.sequence < receipt.position.sequence);
        if self.compared.is_some() && is_later {
            self.saw(receipt);
        }
    }

    fn saw(&mut self, end: AuditReceipt) {
        self.seen = Some(end);
        if let Some(core_db) = self.core_db.get() {
            core_db.audit_end_moved(end);
        }
    }

    /// The log was not compared on this connection, and it is worth asking: a writer that did not take an entry is
    /// asked again with the entry. When it was found otherwise, as by a comparison, nothing else may be asked of it.
    fn is_to_compare(&self) -> bool {
        let is_worth_asking = self
            .ailing
            .is_none_or(|ailing| !ailing.is_until_an_entry && self.waiting() == 0);
        self.connection.is_some() && self.compared.is_none() && is_worth_asking
    }

    /// Compares the log with the last place known of it, when that is due. One that cannot be compared is not said
    /// to be anything: it is asked again.
    async fn compare(&mut self) {
        if !self.is_to_compare() || Instant::now() < self.compare_at {
            return;
        }
        let wait = if self.core_db.get().is_none() {
            // Nothing is known of the log, nor could be kept.
            self.bounds.reconnect
        } else {
            match self.compare_now().await {
                Ok(()) => {
                    self.end_is(LogEnd::Compared);
                    if self.uncompared.take().is_some() {
                        log::line(format_args!("audit: the end of the log is compared again"));
                    }
                    Duration::ZERO
                }
                Err(NotCompared { why, wait }) => {
                    self.did_not_compare(&why);
                    wait
                }
            }
        };
        self.compare_at = Instant::now() + wait;
    }

    fn end_is(&self, end: LogEnd) {
        *self.log_end.lock().unwrap_or_else(PoisonError::into_inner) = end;
    }

    fn did_not_compare(&mut self, why: &str) {
        if self.uncompared.is_none() {
            log::line(format_args!(
                "audit: whether the log still has its last entry is not known, and is asked again: {why}"
            ));
            self.uncompared = Some(Uncompared {
                since: Instant::now(),
                is_told: false,
            });
        }
    }

    /// When the instance admin is told that the log is not compared, if that is still to come.
    fn uncompared_until(&self) -> Option<Instant> {
        let untold = self.uncompared.as_ref().filter(|one| !one.is_told)?;
        Some(untold.since + self.bounds.uncompared)
    }

    /// Whatever keeps the log from being compared, also a writer that takes entries and ends each connection before
    /// it is asked, is told once, until a comparison ends well.
    fn tell_uncompared(&mut self) {
        let is_due = self
            .uncompared_until()
            .is_some_and(|until| until <= Instant::now());
        if let (true, Some(uncompared)) = (is_due, &mut self.uncompared) {
            uncompared.is_told = true;
            self.end_is(LogEnd::Unchecked);
            self.alerts.raise(InstanceAdminAlert::AuditEndUnchecked);
        }
    }

    /// Why `core.db` does not answer a comparison. Nobody who asks waits longer for it than for the spool.
    fn untold(&self, why: impl std::fmt::Display) -> NotCompared {
        NotCompared {
            why: why.to_string(),
            wait: self.bounds.owed,
        }
    }

    /// Returns once `core.db` has the end that the last comparison found, if there is one it was being told of.
    async fn noted(&mut self) -> Result<(), NotCompared> {
        let until = Instant::now() + self.bounds.spool;
        let Some((end, noting)) = &mut self.noting else {
            return Ok(());
        };
        let end = *end;
        let Ok(noted) = timeout_at(until, noting).await else {
            return Err(self.untold(CoreDbError::Busy));
        };
        self.noting = None;
        // A task ends otherwise only with the runtime, or by a panic, which aborts (D131).
        noted
            .map_err(|error| self.untold(error))?
            .map_err(|error| self.untold(error))?;
        self.seen = Some(end);
        Ok(())
    }

    /// One attempt.
    async fn compare_now(&mut self) -> Result<(), NotCompared> {
        let Bounds {
            reconnect, owed, ..
        } = self.bounds;
        self.noted().await?;
        let seen = match (self.seen, self.core_db.get()) {
            (None, Some(core_db)) => {
                let until = Instant::now() + self.bounds.spool;
                let seen = timeout_at(until, core_db.audit_end()).await;
                seen.unwrap_or(Err(CoreDbError::Busy))
                    .map_err(|error| self.untold(error))?
            }
            (seen, _) => seen,
        };
        let sent = Sent::Compare(seen.map(|seen| seen.position));
        let until = Instant::now() + self.bounds.spool;
        let mut was_sent = false;
        let compared = match self.send(sent, until, &mut was_sent).await {
            Ok(AuditReply::Compared(compared)) => compared,
            Ok(_) => {
                return Err(NotCompared {
                    why: "it answered nothing that was asked".to_owned(),
                    wait: owed,
                });
            }
            Err(Failure::Answer(error)) => {
                return Err(NotCompared {
                    why: Unrecorded::Refused(error).to_string(),
                    wait: owed,
                });
            }
            Err(Failure::Connection(error)) => {
                let wait = if error.kind() == io::ErrorKind::TimedOut {
                    // Nobody waits for this connection to end. The entries go on well before the next attempt, or a
                    // writer that is always late here would record none.
                    self.ailing.get_or_insert(Ailing {
                        why: Unrecorded::Away,
                        is_until_an_entry: false,
                        is_told: false,
                    });
                    self.due = Instant::now() + reconnect;
                    owed
                } else {
                    reconnect
                };
                // A late answer would be taken for that of the next entry.
                self.connection = None;
                self.reconnect_at = Instant::now() + reconnect;
                let why = error.to_string();
                return Err(NotCompared { why, wait });
            }
        };
        let end = AuditReceipt {
            log: compared.log,
            position: compared.end,
        };
        match seen.filter(|seen| seen.log == end.log) {
            Some(_) if compared.has_seen => self.saw(end),
            known => {
                let lost = known.map(|known| known.position.sequence);
                let core_db = Arc::clone(&self.core_db);
                let noting = tokio::spawn(async move {
                    match core_db.get() {
                        Some(core_db) => core_db.note_audit_end(end, lost).await,
                        None => Err(CoreDbError::Closed),
                    }
                });
                self.noting = Some((end, noting));
                self.noted().await?;
            }
        }
        self.compared = Some(end.log);
        Ok(())
    }

    async fn connected(&mut self) -> io::Result<&mut Outgoing> {
        // One that was begun before and fails says how the writer was then.
        let _ = self.made_connection().await;
        self.begin_connection();
        self.made_connection().await?;
        let none = || io::Error::other("there is no connection");
        self.connection.as_mut().ok_or_else(none)
    }

    /// The answer that is one to what was sent.
    async fn answer_to(
        &mut self,
        sent: Sent<'_>,
        was_sent: &mut bool,
    ) -> Result<AuditReply, Failure> {
        let connection = self.connected().await?;
        let id = connection.next_request()?;
        let message = match sent {
            Sent::Entry(entry) => entry.clone().message(id),
            Sent::Check => AuditRequest::check(id),
            Sent::Compare(seen) => AuditRequest::compare(id, seen),
        };
        *was_sent = true;
        let answer: AuditMessage = connection.exchange(&message).await?;
        match answer {
            Message::Response(response) if response.request_id == id => {
                match (sent, response.result) {
                    (Sent::Entry(_), Ok(reply @ AuditReply::Recorded(_)))
                    | (Sent::Check, Ok(reply @ AuditReply::Ready(_)))
                    | (Sent::Compare(_), Ok(reply @ AuditReply::Compared(_))) => return Ok(reply),
                    (_, Ok(_)) => {}
                    (_, Err(error)) => {
                        let mut known = AuditError::ALL.iter().copied();
                        let known = known.find(|known| known.code() == error.code);
                        return Err(known.map_or_else(
                            || {
                                let unknown = "it refused for no reason known";
                                Failure::Connection(io::Error::other(unknown))
                            },
                            Failure::Answer,
                        ));
                    }
                }
            }
            _ => {}
        }
        Err(io::Error::other("it answered nothing that was asked").into())
    }

    fn works(&mut self) {
        if self.ailing.take().is_some_and(|ailing| ailing.is_told) {
            log::line(format_args!("audit: the writer records again"));
        }
    }

    fn refused(&mut self, error: AuditError, sent: Sent<'_>) -> Unrecorded {
        let why = Unrecorded::Refused(error);
        match error {
            AuditError::NoKey
            | AuditError::NoLog
            | AuditError::Damaged
            | AuditError::NotRecorded
            // Said to root alone.
            | AuditError::NotChecked => {
                let is_entry = matches!(sent, Sent::Entry(_));
                let ailing = Ailing {
                    why,
                    // The others are of a log that is not open, which a check tells as well.
                    is_until_an_entry: is_entry
                        && matches!(error, AuditError::NotRecorded | AuditError::NotChecked),
                    is_told: true,
                };
                self.ail(ailing, format_args!("its log says more"));
            }
            // About this entry alone.
            AuditError::Conflict | AuditError::CallIdMismatch => {
                self.alerts.raise(InstanceAdminAlert::AuditEntryRefused);
            }
        }
        why
    }

    /// The writer did not answer, for `error`, what it had if it `was_sent`.
    fn away(&mut self, error: &io::Error, sent: Sent<'_>, was_sent: bool) -> Unrecorded {
        // A late answer would be taken for that of the next entry.
        let had_connection = self.connection.take().is_some();
        let is_late = error.kind() == io::ErrorKind::TimedOut;
        let ailing = Ailing {
            why: Unrecorded::Away,
            is_until_an_entry: was_sent && matches!(sent, Sent::Entry(_)),
            is_told: true,
        };
        self.ail(ailing, format_args!("{error}"));
        if had_connection && is_late && !self.is_stopping {
            // It takes connections and records nothing: each attempt holds up whoever asks meanwhile. A Core that
            // stops has no time for that pause, and the writer may be well before it ends.
            self.due = Instant::now() + self.bounds.owed;
        }
        Unrecorded::Away
    }

    /// Says once that the writer does not record, until it does again.
    fn ail(&mut self, mut ailing: Ailing, detail: std::fmt::Arguments<'_>) {
        self.due = Instant::now() + self.bounds.reconnect;
        let before = self.ailing;
        ailing.is_until_an_entry |= before.is_some_and(|before| before.is_until_an_entry);
        self.ailing = Some(ailing);
        if before.is_none_or(|before| !before.is_told) {
            log::line(format_args!("audit: {}: {detail}", ailing.why));
            self.alerts.raise(InstanceAdminAlert::AuditWriterAway);
        }
    }

    /// Has `core.db` keep the id of the log that answered, and tell the instance admin when it is another
    /// one than before. The entry is acknowledged meanwhile.
    fn note(&self, log: Id) {
        let is_noted = |noted: &Mutex<Option<Id>>| {
            *noted.lock().unwrap_or_else(PoisonError::into_inner) == Some(log)
        };
        if is_noted(&self.noted) || self.core_db.get().is_none() {
            return;
        }
        let (core_db, noted) = (Arc::clone(&self.core_db), Arc::clone(&self.noted));
        tokio::spawn(async move {
            // One that fails is tried again with the next entry.
            if let Some(core_db) = core_db.get()
                && core_db.note_audit_log(log).await.is_ok()
            {
                *noted.lock().unwrap_or_else(PoisonError::into_inner) = Some(log);
            }
        });
    }
}
