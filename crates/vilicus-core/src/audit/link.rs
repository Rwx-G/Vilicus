//! The connection of the Core to the audit writer, which one task owns.
//!
//! It is open from the start of the Core, as long as the writer lets it. It carries one entry at a time, in
//! the order they are given. An entry whose answer did not come is sent again on a new connection: the writer
//! has it or not, and records it once. The task ends with the runtime, after the last action of the Core.
//!
//! The same task has every entry that cannot be recorded wait in the spool of `core.db`
//! ([`CoreDb::spool`](crate::core_db::CoreDb::spool)), and sends those that wait. So the order is held in one
//! place: while one waits, a new one goes behind it and never past it. Between two that it sends, it answers
//! whoever asks.

use std::collections::VecDeque;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::time::{Instant, sleep, sleep_until, timeout_at};
use vilicus_peer::thread::SocketThread;
use vilicus_proto::audit::{
    AUDIT_PROTOCOL, AuditEntry, AuditError, AuditMessage, AuditReceipt, AuditReply,
};
use vilicus_proto::message::Message;
use vilicus_types::{ClientFacingError, Id};

use super::{Bounds, Kept, OwedEntry, Standing, Unrecorded};
use crate::alert::{Alerts, InstanceAdminAlert};
use crate::core_db::{Opening, SpoolRefused, SpoolState, Spooled};
use crate::log;
use crate::outgoing::Outgoing;
use crate::sockets::race::{First, first};

/// Entries of the spool sent between two that are asked for: more than one, so that it empties while entries
/// keep coming.
const SENT_BETWEEN: usize = 2;

pub(super) enum Ask {
    /// Record this entry, or have it wait in the spool as its room allows.
    Append(OwedEntry, Room),
    /// Say whether what would make an entry may begin.
    Presence(Need),
}

/// Where an entry may wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Room {
    /// In the spool.
    Spool(Standing),
    /// Where it is: a file has it, and it is sent again from there.
    File,
}

/// What must be so before something begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Need {
    /// The writer records.
    Log,
    /// The writer records, or the spool has room.
    LogOrRoom,
}

pub(super) struct Asked {
    pub(super) ask: Ask,
    /// When whoever asks stops waiting for the writer.
    pub(super) until: Instant,
    pub(super) reply: oneshot::Sender<Result<Kept, Unrecorded>>,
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

/// Why an entry was not acknowledged.
enum Failure {
    /// The connection did not hold.
    Connection(io::Error),
    /// The writer said why.
    Answer(AuditError),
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
    /// When one is made again, while there is none.
    reconnect_at: Instant,
    /// Why the writer does not record, as it was last found.
    ailing: Option<Unrecorded>,
    backlog: Backlog,
    /// The first entries of the spool, read and not sent.
    page: VecDeque<Spooled>,
    /// How many were altered since the spool was last told how far they were sent.
    altered: u64,
    /// When the spool is looked at again, or its first entry tried again, whichever is awaited.
    due: Instant,
    /// The spool had no room: said once, until it has.
    is_full: bool,
    /// The log `core.db` was told of.
    noted: Arc<Mutex<Option<Id>>>,
}

impl Link {
    pub(super) fn new(
        socket: PathBuf,
        thread: Arc<SocketThread>,
        alerts: Arc<Alerts>,
        core_db: Arc<Opening>,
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
            reconnect_at: Instant::now(),
            ailing: None,
            backlog: Backlog::Unknown,
            page: VecDeque::new(),
            altered: 0,
            due: Instant::now(),
            is_full: false,
            noted: Arc::default(),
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
            if let Some(Asked { ask, until, reply }) = next {
                let answer = match ask {
                    Ask::Append(owed, room) => self.append(owed, room, until).await,
                    Ask::Presence(need) => self.present(need, until).await,
                };
                // Whoever asked may have left.
                let _ = reply.send(answer);
            }
            self.send_waiting().await;
        }
    }

    fn waiting(&self) -> u64 {
        match self.backlog {
            Backlog::Known(state) => state.waiting,
            Backlog::Unknown | Backlog::None => 0,
        }
    }

    /// Entries wait, and nothing says that the writer does not take them.
    fn is_sending(&self) -> bool {
        self.waiting() > 0 && self.ailing.is_none()
    }

    /// Has a connection open while nothing is asked: a writer told to stop ends at once when it has none,
    /// before the last entries of the Core. Returns when that changed something, or when the spool is due.
    async fn keep(&mut self) {
        let due = match self.backlog {
            Backlog::Known(state) if state.waiting == 0 => None,
            // One that is being made is not given up for the spool. It is made or fails soon enough.
            _ if self.connection.is_none() => None,
            _ => Some(self.due),
        };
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
        sleep_until(self.reconnect_at).await;
        self.reconnect_at = Instant::now() + self.bounds.reconnect;
        // One that fails is said by the entry that needs it. While entries wait, the first of them tells
        // whether the writer is back.
        if self.connected().await.is_ok()
            && self.ailing == Some(Unrecorded::Away)
            && self.waiting() == 0
        {
            self.works();
        }
    }

    /// Records `owed`, or has it wait.
    async fn append(
        &mut self,
        owed: OwedEntry,
        room: Room,
        until: Instant,
    ) -> Result<Kept, Unrecorded> {
        self.look(until).await;
        let why = match (self.backlog, room) {
            // Asked again when that is known.
            (Backlog::Unknown, _) => return Err(Unrecorded::Away),
            (Backlog::Known(state), _) if state.waiting > 0 => {
                self.ailing.unwrap_or(Unrecorded::CatchingUp)
            }
            // The entry is tried from the spool, where nobody waits for it.
            (Backlog::Known(_), Room::Spool(_)) if let Some(ailing) = self.ailing => ailing,
            _ => match self.record(owed.entry(), until).await {
                Ok(()) => return Ok(Kept::InLog),
                Err(error) if error.is_of_the_entry() => return Err(error),
                Err(error) => error,
            },
        };
        match (room, self.backlog) {
            (Room::Spool(standing), Backlog::Known(_)) => self.spool(owed, standing, why).await,
            _ => Err(why),
        }
    }

    /// Has `owed` wait in the spool, `why` being the reason that it is not in the log.
    async fn spool(
        &mut self,
        owed: OwedEntry,
        standing: Standing,
        why: Unrecorded,
    ) -> Result<Kept, Unrecorded> {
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
        match spooled {
            Err(SpoolRefused::Full) => {
                self.say_full();
                Err(Unrecorded::SpoolFull)
            }
            spooled => {
                let is_kept = spooled.is_ok();
                self.learn(spooled);
                if is_kept { Ok(Kept::Spooled) } else { Err(why) }
            }
        }
    }

    /// Whether what has `need` may begin.
    async fn present(&mut self, need: Need, until: Instant) -> Result<Kept, Unrecorded> {
        self.look(until).await;
        let has_room = match self.backlog {
            Backlog::Unknown => return Err(Unrecorded::Away),
            Backlog::None => None,
            Backlog::Known(state) => Some(state.has_room),
        };
        let recorded = if self.waiting() > 0 {
            Err(self.ailing.unwrap_or(Unrecorded::CatchingUp))
        } else if let (Need::LogOrRoom, Some(true), Some(ailing)) = (need, has_room, self.ailing) {
            Err(ailing)
        } else {
            self.answers(until).await
        };
        match (recorded, need, has_room) {
            (Ok(()), ..) | (Err(_), Need::LogOrRoom, Some(true)) => Ok(Kept::InLog),
            (Err(_), Need::LogOrRoom, Some(false)) => {
                self.say_full();
                Err(Unrecorded::SpoolFull)
            }
            (Err(error), ..) => Err(error),
        }
    }

    /// Whether the writer answers. Only an entry it takes tells that the log is well again, and that of the
    /// refusal this makes is one.
    async fn answers(&mut self, until: Instant) -> Result<(), Unrecorded> {
        if let Some(ailing @ Unrecorded::Refused(_)) = self.ailing {
            return Err(ailing);
        }
        self.exchange(None, until).await
    }

    async fn record(&mut self, entry: &AuditEntry, until: Instant) -> Result<(), Unrecorded> {
        self.exchange(Some(entry), until).await
    }

    /// Has the writer take `entry`, or say that it is there.
    async fn exchange(
        &mut self,
        entry: Option<&AuditEntry>,
        until: Instant,
    ) -> Result<(), Unrecorded> {
        // A writer known to be away is tried once: it would make every other entry wait as long.
        let is_tried_once = self.ailing == Some(Unrecorded::Away);
        loop {
            let exchanging = async {
                match entry {
                    Some(entry) => self.send(entry).await.map(Some),
                    None => Ok(self.ping().await.map(|()| None)?),
                }
            };
            let error = match timeout_at(until, exchanging).await {
                Ok(Ok(receipt)) => {
                    self.works();
                    if let Some(receipt) = receipt {
                        self.note(receipt.log);
                    }
                    return Ok(());
                }
                Ok(Err(Failure::Answer(error))) => return Err(self.refused(error)),
                Ok(Err(Failure::Connection(error))) => error,
                Err(late) => late.into(),
            };
            if is_tried_once || Instant::now() + self.bounds.again >= until {
                return Err(self.away(&error));
            }
            // A late answer would be taken for that of the next entry.
            self.connection = None;
            sleep(self.bounds.again).await;
        }
    }

    /// Learns how the spool stands, when that is not known, by `until` or a little later.
    async fn look(&mut self, until: Instant) {
        if matches!(self.backlog, Backlog::Known(_)) {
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
            Err(SpoolRefused::Unavailable) => Backlog::None,
            Err(SpoolRefused::Unknown | SpoolRefused::Full) => Backlog::Unknown,
        };
        match self.backlog {
            Backlog::Known(state) => self.is_full &= !state.has_room,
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

    /// Sends the first entries that wait, when it is time.
    async fn send_waiting(&mut self) {
        let is_known = matches!(self.backlog, Backlog::Known(_));
        if (!is_known || self.ailing.is_some()) && Instant::now() < self.due {
            return;
        }
        if self.ailing.is_some() && self.connection.is_none() && self.waiting() > 0 {
            // It is made while nobody waits for it.
            return;
        }
        if !is_known {
            self.look(Instant::now()).await;
        }
        for _ in 0..SENT_BETWEEN {
            if self.waiting() == 0 || !self.send_first().await {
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
            None => {
                log::line(format_args!(
                    "audit: the entry {number} of the spool is not the one that was written there, and is \
                     given up"
                ));
                self.altered += 1;
            }
            Some(owed) => {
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
        let until = Instant::now() + self.bounds.append;
        match timeout_at(until, self.send(entry)).await {
            Ok(Ok(receipt)) => {
                self.works();
                self.note(receipt.log);
                Ok(())
            }
            Ok(Err(Failure::Answer(error))) => Err(self.refused(error)),
            Ok(Err(Failure::Connection(error))) => Err(self.away(&error)),
            Err(late) => Err(self.away(&late.into())),
        }
    }

    async fn connected(&mut self) -> io::Result<&mut Outgoing> {
        let connection = match self.connection.take() {
            Some(connection) => connection,
            None => {
                let answer = self.bounds.append;
                let (thread, places) = (&self.thread, &self.places);
                Outgoing::connect(&self.socket, AUDIT_PROTOCOL, thread, places, answer).await?
            }
        };
        Ok(self.connection.insert(connection))
    }

    async fn ping(&mut self) -> io::Result<()> {
        match self
            .connected()
            .await?
            .exchange(&AuditMessage::Ping)
            .await?
        {
            AuditMessage::Pong => Ok(()),
            _ => Err(io::Error::other("it answered nothing that was asked")),
        }
    }

    async fn send(&mut self, entry: &AuditEntry) -> Result<AuditReceipt, Failure> {
        let connection = self.connected().await?;
        let id = connection.next_request()?;
        let answer: AuditMessage = connection.exchange(&entry.clone().message(id)).await?;
        match answer {
            Message::Response(response) if response.request_id == id => match response.result {
                Ok(AuditReply::Recorded(receipt)) => Ok(receipt),
                Err(error) => {
                    let mut known = AuditError::ALL.iter().copied();
                    let known = known.find(|known| known.code() == error.code);
                    Err(known.map_or_else(
                        || Failure::Connection(io::Error::other("it refused for no reason known")),
                        Failure::Answer,
                    ))
                }
            },
            _ => Err(io::Error::other("it answered nothing that was asked").into()),
        }
    }

    fn works(&mut self) {
        if self.ailing.take().is_some() {
            log::line(format_args!("audit: the writer records again"));
        }
    }

    fn refused(&mut self, error: AuditError) -> Unrecorded {
        let why = Unrecorded::Refused(error);
        match error {
            AuditError::NoKey
            | AuditError::NoLog
            | AuditError::Damaged
            | AuditError::NotRecorded => {
                self.ail(why, format_args!("its log says more"));
            }
            // About this entry alone.
            AuditError::Conflict | AuditError::CallIdMismatch => {
                self.alerts.raise(InstanceAdminAlert::AuditEntryRefused);
            }
        }
        why
    }

    /// The writer did not answer, for `error`.
    fn away(&mut self, error: &io::Error) -> Unrecorded {
        // A late answer would be taken for that of the next entry.
        let had_connection = self.connection.take().is_some();
        self.ail(Unrecorded::Away, format_args!("{error}"));
        if had_connection && error.kind() == io::ErrorKind::TimedOut {
            // It takes connections and records nothing: each attempt holds up whoever asks meanwhile.
            self.due = Instant::now() + self.bounds.owed;
        }
        Unrecorded::Away
    }

    /// Says once that the writer does not record, until it does again.
    fn ail(&mut self, why: Unrecorded, detail: std::fmt::Arguments<'_>) {
        self.due = Instant::now() + self.bounds.reconnect;
        if self.ailing.replace(why).is_none() {
            log::line(format_args!("audit: {why}: {detail}"));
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
