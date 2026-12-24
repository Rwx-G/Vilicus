//! The connection of the Core to the audit writer, which one task owns.
//!
//! It is open from the start of the Core, as long as the writer lets it. It carries one entry at a time, in
//! the order they are given. An entry whose answer did not come is sent again on a new connection: the writer
//! has it or not, and records it once. The task ends with the runtime, after the last action of the Core.

use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::time::{Instant, sleep, timeout_at};
use vilicus_peer::thread::SocketThread;
use vilicus_proto::audit::{
    AUDIT_PROTOCOL, AuditEntry, AuditError, AuditMessage, AuditReply, AuditRequest,
};
use vilicus_proto::message::Message;
use vilicus_types::{ClientFacingError, Id};

use super::{Bounds, Unrecorded};
use crate::alert::{Alerts, InstanceAdminAlert};
use crate::core_db::Opening;
use crate::log;
use crate::outgoing::Outgoing;
use crate::sockets::race::{First, first};

pub(super) enum Ask {
    /// Record this entry.
    Append(Box<AuditEntry>),
    /// Say whether the log takes entries.
    Check,
}

pub(super) struct Asked {
    pub(super) ask: Ask,
    /// When whoever asks stops waiting.
    pub(super) until: Instant,
    pub(super) reply: oneshot::Sender<Result<(), Unrecorded>>,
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

/// A writer that did not record.
#[derive(Clone, Copy)]
struct Ailing {
    why: Unrecorded,
    /// An entry found it, on a log that is open: its disk is full, or too slow. The writer may answer a check
    /// well meanwhile, so only an entry it takes ends this. The refusal made of it is one.
    is_until_an_entry: bool,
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
    /// It was opened before, or tried.
    is_reconnecting: bool,
    /// Why the writer does not record, as it was last found.
    ailing: Option<Ailing>,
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
            is_reconnecting: false,
            ailing: None,
            noted: Arc::default(),
        }
    }

    pub(super) async fn serve(mut self, mut asked: mpsc::Receiver<Asked>) {
        loop {
            let Asked { ask, until, reply } = match first(asked.recv(), self.keep()).await {
                First::A(Some(asked)) => asked,
                First::A(None) => return,
                First::B(()) => continue,
            };
            let answer = self.answer(&ask, until).await;
            // Whoever asked may have left.
            let _ = reply.send(answer);
        }
    }

    /// Has a connection open while nothing is asked: a writer told to stop ends at once when it has none,
    /// before the last entries of the Core. Returns when that changed something.
    async fn keep(&mut self) {
        if let Some(connection) = &self.connection {
            connection.over().await;
            self.connection = None;
            return;
        }
        if std::mem::replace(&mut self.is_reconnecting, true) {
            sleep(self.bounds.reconnect).await;
        }
        // One that fails is said by the entry that needs it. One that is made says nothing of the log.
        let _ = self.connected().await;
    }

    async fn answer(&mut self, ask: &Ask, until: Instant) -> Result<(), Unrecorded> {
        if Instant::now() >= until {
            // Nobody waits for it any more, and the writer was not asked.
            return Err(self.ailing.map_or(Unrecorded::Busy, |ailing| ailing.why));
        }
        // The writer has its whole time, however long the entry waited here.
        let until = Instant::now() + self.bounds.append;
        let is_append = matches!(ask, Ask::Append(_));
        if let Some(ailing) = self.ailing
            && ailing.is_until_an_entry
            && !is_append
        {
            return Err(ailing.why);
        }
        // A writer known to be away is tried once: it would make every other entry wait as long.
        let is_tried_once = matches!(
            self.ailing,
            Some(Ailing {
                why: Unrecorded::Away,
                ..
            })
        );
        // One that lost its connection first had less than its whole time after it.
        let mut had_its_time = true;
        loop {
            let error = match timeout_at(until, self.exchange(ask)).await {
                Ok(Ok(log)) => {
                    self.works();
                    self.note(log);
                    return Ok(());
                }
                Ok(Err(Failure::Answer(error))) => return Err(self.refused(error, is_append)),
                Ok(Err(Failure::Connection(error))) => error,
                Err(late) => late.into(),
            };
            // A late answer would be taken for that of the next entry.
            self.connection = None;
            if is_tried_once || Instant::now() + self.bounds.again >= until {
                let ailing = Ailing {
                    why: Unrecorded::Away,
                    is_until_an_entry: is_append
                        && had_its_time
                        && error.kind() == io::ErrorKind::TimedOut,
                };
                self.ail(ailing, format_args!("{error}"));
                return Err(Unrecorded::Away);
            }
            had_its_time = false;
            sleep(self.bounds.again).await;
        }
    }

    /// The log that has the entry, or that takes the next.
    async fn exchange(&mut self, ask: &Ask) -> Result<Id, Failure> {
        let connection = self.connected().await?;
        let id = connection.next_request()?;
        let message = match ask {
            Ask::Append(entry) => entry.clone().message(id),
            Ask::Check => AuditRequest::check(id),
        };
        let answer: AuditMessage = connection.exchange(&message).await?;
        match answer {
            Message::Response(response) if response.request_id == id => {
                match (ask, response.result) {
                    (Ask::Append(_), Ok(AuditReply::Recorded(receipt))) => return Ok(receipt.log),
                    (Ask::Check, Ok(AuditReply::Ready(log))) => return Ok(log),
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

    fn works(&mut self) {
        if self.ailing.take().is_some() {
            log::line(format_args!("audit: the writer records again"));
        }
    }

    fn refused(&mut self, error: AuditError, is_append: bool) -> Unrecorded {
        let why = Unrecorded::Refused(error);
        match error {
            AuditError::NoKey
            | AuditError::NoLog
            | AuditError::Damaged
            | AuditError::NotRecorded
            // Said to root alone.
            | AuditError::NotChecked => {
                let ailing = Ailing {
                    why,
                    // The others are of a log that is not open, which a check tells as well.
                    is_until_an_entry: is_append
                        && matches!(error, AuditError::NotRecorded | AuditError::NotChecked),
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

    /// Says once that the writer does not record, until it does again.
    fn ail(&mut self, mut ailing: Ailing, detail: std::fmt::Arguments<'_>) {
        let before = self.ailing;
        ailing.is_until_an_entry |= before.is_some_and(|before| before.is_until_an_entry);
        self.ailing = Some(ailing);
        if before.is_none() {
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
