//! Story 6.2: the way of an entry to the audit log. The writer here is a thread of the test, which does as the
//! test says; the product writer and the Core meet in the release gate.

use std::collections::VecDeque;
use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::io::Read as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock, PoisonError};

use vilicus_crypto::InstanceKey;
use vilicus_proto::audit::{
    AUDIT_HASH_LEN, AUDIT_PROTOCOL, AuditCompared, AuditEntry, AuditFinding, AuditHash,
    AuditMessage, AuditPage, AuditPosition, AuditReading, AuditReceipt, AuditReply, AuditRequest,
    ParametersHash,
};
use vilicus_proto::message::{FIRST_VERSION, Hello, HelloReply, Message, Request, Response};
use vilicus_proto::{CanonicalBytes, SocketKind, Wire, frame};
use vilicus_types::{ActionName, Tier};

pub(crate) use super::held::HELD_OF_ONE;
use super::*;
use crate::sockets::tests::scratch;

const KIND: SocketKind = SocketKind::Control;

/// Far above what any step of these tests takes, also on a disk that stalls. No test that passes waits for it.
pub(crate) const LONG: Duration = Duration::from_secs(120);

/// For a writer that answers, or that the test makes answer.
pub(crate) const PATIENT: Bounds = Bounds {
    append: LONG,
    spool: LONG,
    // An entry goes to the writer only with the time of the spool left.
    whole: Duration::from_secs(2 * LONG.as_secs()),
    again: Duration::from_millis(10),
    reconnect: Duration::from_millis(20),
    owed: Duration::from_millis(50),
    uncompared: LONG,
};

/// For one that does not.
pub(crate) const SHORT: Bounds = Bounds {
    append: Duration::from_millis(400),
    spool: Duration::from_millis(100),
    whole: Duration::from_millis(600),
    ..PATIENT
};

/// For one that does not, beside a spool on a disk that may be busy.
pub(crate) const SPOOLING: Bounds = Bounds {
    append: SHORT.append,
    ..PATIENT
};

/// For neither: what waits in memory is answered at once, once the first one was tried.
pub(crate) const STALLED: Bounds = Bounds {
    whole: PATIENT.whole,
    ..SHORT
};

/// What the writer does of an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Records,
    Refuses(AuditError),
    /// Refuses each entry but those it has, which the Core may send again at any time.
    RefusesNew(AuditError),
    /// Reads, and never answers.
    Silent,
    /// Closes the connection on whatever it is asked.
    Leaves,
    /// Takes connections, and does not answer their first word.
    NeverGreets,
    /// Answers nothing on the connections it has, and greets the next one once the test sets another mode.
    Stuck,
    /// Closes it on each entry, and answers a check.
    LeavesAtEntries,
    /// Records the entry, and closes the connection in the place of the answer.
    RecordsUnsaid,
    /// Waits until the test sets another mode.
    Holds,
    /// Records until it has so many, then waits as well.
    RecordsUpTo(usize),
    /// Records each entry after this time, and answers a check at once.
    Slow(Duration),
    /// Records, and closes the connection when it is asked how the log stands.
    LeavesAtComparisons,
    /// Records, and refuses to say how the log stands.
    RefusesComparisons,
    /// Records, and does not say how the log stands: it keeps the connection until the Core ends it.
    SilentAtComparisons,
}

struct Log {
    mode: Mode,
    id: Id,
    entries: Vec<AuditEntry>,
    /// Entries it was sent, whatever became of them.
    sent: usize,
    /// The connections that are open.
    open: Vec<(usize, UnixStream)>,
    /// How many were taken.
    taken: usize,
    most: usize,
    /// How many times it was asked how it stands.
    compared: usize,
    /// What is added to the sequence number of each place it gives.
    ahead: u64,
    /// It serves a connection while another one is open.
    is_parallel: bool,
    /// From where on it was asked to check its chain, each time.
    steps: Vec<Option<AuditPosition>>,
    /// What it answers to that, one after the other, before `chain`.
    answers: VecDeque<Result<AuditReply, AuditError>>,
    chain: Chain,
    /// What it was asked to read, each time.
    readings: Vec<AuditReading>,
    reads: Reads,
    /// It answers each step as if another one had been asked.
    is_astray: bool,
}

/// How the writer answers whoever reads its entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reads {
    /// As the product writer does.
    Well,
    /// So, and looks at this many entries at a time.
    InSteps(usize),
    /// Without looking whom an entry concerns.
    OfEverybody,
    /// With more entries than were asked for.
    TooMany,
    /// As if it had not moved.
    InPlace,
    Refused,
    /// Not, until the Core leaves.
    Held,
    /// As the product writer does, once it is to read in another way.
    Slow,
}

/// What the writer says of its chain once it has no other answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Chain {
    Whole,
    Refused,
    /// Nothing, until the Core leaves.
    Held,
}

impl Log {
    /// The place of its entry number `sequence`, whose hash covers the ones before.
    fn position(&self, sequence: usize) -> AuditPosition {
        let mut hasher = DefaultHasher::new();
        self.id.to_bytes().hash(&mut hasher);
        for entry in &self.entries[..sequence] {
            entry.id.to_bytes().hash(&mut hasher);
        }
        let mut hash = [0; AUDIT_HASH_LEN];
        hash[..8].copy_from_slice(&hasher.finish().to_be_bytes());
        AuditPosition {
            sequence: self.ahead + sequence as u64,
            hash: AuditHash(hash),
        }
    }

    fn compare(&self, seen: Option<AuditPosition>) -> AuditCompared {
        let has = |seen: AuditPosition| {
            let Some(sequence) = seen.sequence.checked_sub(self.ahead) else {
                return false;
            };
            let sequence = usize::try_from(sequence).expect("few");
            sequence <= self.entries.len() && self.position(sequence) == seen
        };
        AuditCompared {
            log: self.id,
            end: self.position(self.entries.len()),
            has_seen: seen.is_none_or(has),
        }
    }
}

/// An audit writer of the test.
#[derive(Clone)]
pub(crate) struct Writer {
    pub(crate) socket: PathBuf,
    log: Arc<(Mutex<Log>, Condvar)>,
}

impl Writer {
    pub(crate) fn new() -> Self {
        let socket = scratch().join("append.sock");
        let listener = UnixListener::bind(&socket).expect("bound");
        let log = Log {
            mode: Mode::Records,
            id: id(1),
            entries: Vec::new(),
            sent: 0,
            open: Vec::new(),
            taken: 0,
            most: 0,
            compared: 0,
            ahead: 0,
            is_parallel: false,
            steps: Vec::new(),
            answers: VecDeque::new(),
            chain: Chain::Whole,
            readings: Vec::new(),
            reads: Reads::Well,
            is_astray: false,
        };
        let writer = Self {
            socket,
            log: Arc::new((Mutex::new(log), Condvar::new())),
        };
        let serving = writer.clone();
        std::thread::spawn(move || {
            for client in listener.incoming() {
                let serving = serving.clone();
                let client = client.expect("a client");
                // Counted here, in the order the Core made them: a thread of their own could count one the
                // Core gave up after the one that followed it.
                let number = serving.took(client.try_clone().expect("a copy"));
                std::thread::spawn(move || {
                    serving.serve(client);
                    serving.log().open.retain(|(open, _)| *open != number);
                    serving.log.1.notify_all();
                });
            }
        });
        writer
    }

    fn log(&self) -> MutexGuard<'_, Log> {
        self.log.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn set(&self, mode: Mode) {
        self.log().mode = mode;
        self.log.1.notify_all();
    }

    /// Has it serve the next connection at once, as the product writer does while an earlier one waits for the disk.
    pub(crate) fn serve_in_parallel(&self) {
        self.log().is_parallel = true;
    }

    /// From where on it was asked to check its chain, each time.
    fn steps(&self) -> Vec<Option<AuditPosition>> {
        self.log().steps.clone()
    }

    /// Has it answer the next steps of a check so, and then that the chain is whole.
    fn answer_steps(&self, answers: impl IntoIterator<Item = Result<AuditReply, AuditError>>) {
        let mut log = self.log();
        log.answers.extend(answers);
        log.chain = Chain::Whole;
    }

    /// Has it refuse each step of a check that no other answer waits for.
    fn refuse_steps(&self) {
        self.log().chain = Chain::Refused;
    }

    /// Has it give what it answers to a step the number of another request, from now on or no longer.
    fn go_astray(&self, is_astray: bool) {
        self.log().is_astray = is_astray;
    }

    /// Has it answer no step of a check.
    fn hold_steps(&self) {
        self.log().chain = Chain::Held;
    }

    /// What it was asked to read, each time.
    pub(crate) fn readings(&self) -> Vec<AuditReading> {
        self.log().readings.clone()
    }

    /// Has it answer readings so from now on.
    pub(crate) fn read_so(&self, reads: Reads) {
        self.log().reads = reads;
        self.log.1.notify_all();
    }

    /// Returns once it was asked to read so often.
    pub(crate) fn wait_readings(&self, count: usize) {
        drop(self.wait(|log| log.readings.len() >= count));
    }

    /// What it answers to `reading`; nothing when it does not.
    fn read(&self, reading: AuditReading) -> Option<Result<AuditReply, AuditError>> {
        let mut log = self.log();
        log.readings.push(reading);
        self.log.1.notify_all();
        drop(log);
        let log = self.wait(|log| log.reads != Reads::Slow);
        let (at_once, is_filtered) = match log.reads {
            Reads::Well | Reads::TooMany | Reads::InPlace => (usize::MAX, true),
            Reads::InSteps(count) => (count, true),
            Reads::OfEverybody => (usize::MAX, false),
            Reads::Refused => return Some(Err(AuditError::NotChecked)),
            Reads::Held => return None,
            Reads::Slow => unreachable!("it waited for another way"),
        };
        let end = log.entries.len();
        let mut reached = reading.before.map_or(end + 1, |before| {
            usize::try_from(before).expect("few").min(end + 1)
        });
        let mut entries = Vec::new();
        for _ in 0..at_once {
            if reached <= 1 || entries.len() >= usize::from(reading.most) {
                break;
            }
            reached -= 1;
            let entry = &log.entries[reached - 1];
            if !is_filtered || entry.concerns(reading.member) {
                entries.push(entry.clone());
            }
        }
        if log.reads == Reads::TooMany {
            let one = log.entries.first().expect("an entry").clone();
            entries = vec![one; usize::from(reading.most) + 1];
        }
        let reached = match (log.reads, reading.before) {
            (Reads::InPlace, Some(before)) => before,
            _ if reached > 1 => reached as u64,
            _ => 0,
        };
        Some(Ok(AuditReply::Read(AuditPage {
            log: log.id,
            end: log.position(end),
            entries,
            reached,
        })))
    }

    /// What it answers to a step of a check from `after` on; nothing when it does not.
    fn step(&self, after: Option<AuditPosition>) -> Option<Result<AuditReply, AuditError>> {
        let mut log = self.log();
        log.steps.push(after);
        if let Some(answer) = log.answers.pop_front() {
            return Some(answer);
        }
        match log.chain {
            Chain::Whole => {
                let head = log.position(log.entries.len());
                let whole = AuditFinding::Whole { log: log.id, head };
                Some(Ok(AuditReply::Found(whole)))
            }
            Chain::Refused => Some(Err(AuditError::NotChecked)),
            Chain::Held => None,
        }
    }

    /// Puts another log, an empty one, in the place of this one.
    pub(crate) fn replace(&self, id: Id) {
        let mut log = self.log();
        log.id = id;
        log.entries.clear();
    }

    /// The place of its last entry.
    pub(crate) fn end(&self) -> AuditReceipt {
        let log = self.log();
        AuditReceipt {
            log: log.id,
            position: log.position(log.entries.len()),
        }
    }

    /// Leaves the log with its first `count` entries, as an older copy of it.
    fn cut(&self, count: usize) {
        self.log().entries.truncate(count);
    }

    /// Has the log hold `entry`, which no Core sent.
    pub(crate) fn plant(&self, entry: AuditEntry) {
        self.log().entries.push(entry);
    }

    /// Drops the entries of `action`, which the test does not count.
    pub(crate) fn forget(&self, action: &str) {
        self.log()
            .entries
            .retain(|entry| entry.action.as_str() != action);
    }

    pub(crate) fn entries(&self) -> Vec<AuditEntry> {
        self.log().entries.clone()
    }

    /// The entries, once there are `count`.
    pub(crate) fn wait_for(&self, count: usize) -> Vec<AuditEntry> {
        self.wait(|log| log.entries.len() >= count).entries.clone()
    }

    /// How many entries were sent.
    pub(crate) fn sent(&self) -> usize {
        self.log().sent
    }

    /// Returns once `count` entries were sent.
    pub(crate) fn wait_sent(&self, count: usize) {
        drop(self.wait(|log| log.sent >= count));
    }

    fn wait(&self, is_so: impl Fn(&Log) -> bool) -> MutexGuard<'_, Log> {
        let (log, late) = self
            .log
            .1
            .wait_timeout_while(self.log(), LONG, |log| !is_so(log))
            .unwrap_or_else(PoisonError::into_inner);
        assert!(!late.timed_out(), "{} entries", log.entries.len());
        log
    }

    fn took(&self, client: UnixStream) -> usize {
        let mut log = self.log();
        log.taken += 1;
        let number = log.taken;
        // The thread of a connection that the Core closed may not have seen it yet. One that is still open
        // after this wait was not closed.
        let (mut log, _) = self
            .log
            .1
            .wait_timeout_while(log, Duration::from_secs(5), |log| {
                !log.is_parallel && !log.open.is_empty()
            })
            .unwrap_or_else(PoisonError::into_inner);
        log.open.push((number, client));
        log.most = log.most.max(log.open.len());
        number
    }

    /// How many connections are open, and how many ever were.
    pub(crate) fn connections(&self) -> (usize, usize) {
        let log = self.log();
        (log.open.len(), log.taken)
    }

    /// The most that were open at once.
    fn most_at_once(&self) -> usize {
        self.log().most
    }

    /// Ends the connections.
    pub(crate) fn hang_up(&self) {
        for (_, client) in &self.log().open {
            client.shutdown(std::net::Shutdown::Both).expect("shut");
        }
    }

    fn serve(&self, mut client: UnixStream) -> Option<()> {
        let hello: Hello = frame::read_message(&mut client, KIND).ok()?;
        assert_eq!(hello.protocol, AUDIT_PROTOCOL);
        if self.log().mode == Mode::Leaves {
            return None;
        }
        if self.log().mode == Mode::NeverGreets {
            // Until the Core gives it up.
            let _ = client.read(&mut [0]);
            return None;
        }
        drop(self.wait(|log| log.mode != Mode::Stuck));
        let accepted = HelloReply::Accepted(FIRST_VERSION);
        frame::write_message(&mut client, KIND, &accepted).ok()?;
        loop {
            let asked: AuditMessage = frame::read_message(&mut client, KIND).ok()?;
            let answer: AuditMessage = match asked {
                Message::Ping => Message::Pong,
                Message::Request(Request {
                    request_id,
                    body: body @ (AuditRequest::Check | AuditRequest::Compare(_)),
                    ..
                }) => match self.checked(&body) {
                    (Mode::Leaves, _) | (Mode::LeavesAtComparisons, AuditReply::Compared(_)) => {
                        return None;
                    }
                    (Mode::RefusesComparisons, AuditReply::Compared(_)) => {
                        Message::Response(Response {
                            request_id,
                            result: Err(AuditError::NotChecked.to_client_error()),
                        })
                    }
                    (Mode::SilentAtComparisons, AuditReply::Compared(_)) => {
                        let _ = std::io::copy(&mut client, &mut std::io::sink());
                        return None;
                    }
                    (Mode::Silent | Mode::Stuck, _) => continue,
                    (
                        Mode::Refuses(
                            error @ (AuditError::NoKey | AuditError::NoLog | AuditError::Damaged),
                        ),
                        _,
                    ) => Message::Response(Response {
                        request_id,
                        result: Err(error.to_client_error()),
                    }),
                    (_, reply) => Message::Response(Response {
                        request_id,
                        result: Ok(reply),
                    }),
                },
                Message::Request(Request {
                    request_id,
                    call_id,
                    body: AuditRequest::Append(entry),
                }) => {
                    assert_eq!(call_id, Some(entry.id.into()), "the call id is the entry's");
                    match self.append(*entry) {
                        Some(result) => Message::Response(Response {
                            request_id,
                            result: result.map_err(|error| error.to_client_error()),
                        }),
                        None if self.log().mode == Mode::Silent => continue,
                        None => return None,
                    }
                }
                Message::Request(Request {
                    request_id,
                    body: AuditRequest::CheckChain(after),
                    ..
                }) => {
                    let Some(result) = self.step(after) else {
                        let _ = std::io::copy(&mut client, &mut std::io::sink());
                        return None;
                    };
                    let is_astray = self.log().is_astray;
                    Message::Response(Response {
                        request_id: if is_astray { id(99) } else { request_id },
                        result: result.map_err(|error| error.to_client_error()),
                    })
                }
                Message::Request(Request {
                    request_id,
                    body: AuditRequest::Read(reading),
                    ..
                }) => {
                    let Some(result) = self.read(reading) else {
                        let _ = std::io::copy(&mut client, &mut std::io::sink());
                        return None;
                    };
                    Message::Response(Response {
                        request_id,
                        result: result.map_err(|error| error.to_client_error()),
                    })
                }
                other => panic!("the Core asks: {other:?}"),
            };
            frame::write_message(&mut client, KIND, &answer).ok()?;
        }
    }

    /// What it does of `asked`, which is no entry, and what a log that is well answers.
    fn checked(&self, asked: &AuditRequest) -> (Mode, AuditReply) {
        let mut log = self.log();
        let reply = match asked {
            AuditRequest::Compare(seen) => {
                log.compared += 1;
                self.log.1.notify_all();
                AuditReply::Compared(log.compare(*seen))
            }
            _ => AuditReply::Ready(log.id),
        };
        (log.mode, reply)
    }

    /// How many times it was asked how it stands.
    fn compared(&self) -> usize {
        self.log().compared
    }

    /// Returns once it was asked that more often than `before`.
    fn wait_compared(&self, before: usize) {
        drop(self.wait(|log| log.compared > before));
    }

    /// What it answers to `entry`; nothing when it does not.
    fn append(&self, entry: AuditEntry) -> Option<Result<AuditReply, AuditError>> {
        self.log().sent += 1;
        self.log.1.notify_all();
        let slow = match self.log().mode {
            Mode::Slow(time) => time,
            _ => Duration::ZERO,
        };
        std::thread::sleep(slow);
        let mut log = self.wait(|log| match log.mode {
            Mode::Holds => false,
            Mode::RecordsUpTo(most) => log.entries.len() < most,
            _ => true,
        });
        match log.mode {
            Mode::Refuses(error) => return Some(Err(error)),
            Mode::RefusesNew(error) if log.entries.iter().all(|known| known.id != entry.id) => {
                return Some(Err(error));
            }
            Mode::Silent | Mode::Stuck | Mode::Leaves | Mode::LeavesAtEntries => return None,
            Mode::Records
            | Mode::RefusesNew(_)
            | Mode::RecordsUnsaid
            | Mode::RecordsUpTo(_)
            | Mode::Holds
            | Mode::NeverGreets
            | Mode::LeavesAtComparisons
            | Mode::RefusesComparisons
            | Mode::SilentAtComparisons
            | Mode::Slow(_) => {}
        }
        let place = match log.entries.iter().position(|known| known.id == entry.id) {
            Some(place) if log.entries[place] != entry => return Some(Err(AuditError::Conflict)),
            Some(place) => place,
            None => {
                log.entries.push(entry);
                self.log.1.notify_all();
                log.entries.len() - 1
            }
        };
        if log.mode == Mode::RecordsUnsaid {
            return None;
        }
        Some(Ok(AuditReply::Recorded(AuditReceipt {
            log: log.id,
            position: log.position(place + 1),
        })))
    }
}

fn id(number: u8) -> Id {
    Id::new_v7(vilicus_types::UtcMillis::UNIX_EPOCH, [number; 10]).expect("in range")
}

/// A trail to a writer that records everything, for a test about something else.
pub(crate) fn recording(runtime: &Handle) -> Trail {
    trail_to(runtime, &Writer::new(), Arc::default(), PATIENT).0
}

pub(crate) fn trail_to(
    runtime: &Handle,
    writer: &Writer,
    core_db: Arc<Opening>,
    bounds: Bounds,
) -> (Trail, Arc<Alerts>) {
    let alerts = Arc::new(Alerts::default());
    let trail = Trail::start(
        runtime,
        writer.socket.clone(),
        core_db,
        Arc::clone(&alerts),
        bounds,
    );
    (trail.expect("started"), alerts)
}

/// The instance key of the tests.
pub(crate) fn instance_key() -> InstanceKey {
    crate::keys::tests::key_memory();
    InstanceKey::from_opened_credential(&mut &[0x42; 32][..], 1).expect("a key")
}

/// The hashes of a Core that has [`instance_key`].
pub(crate) fn keyed_hashes() -> &'static ParameterHashes {
    static KEYED: OnceLock<ParameterHashes> = OnceLock::new();
    KEYED.get_or_init(|| {
        let hashes = ParameterHashes::unkeyed();
        hashes.key_from(&instance_key()).expect("keyed");
        hashes
    })
}

/// What stands for `parameters` in the entry `entry` of a Core that has [`instance_key`], as whoever holds that
/// key makes it to check one.
pub(crate) fn hash_of(entry: Id, parameters: &impl Wire) -> ParametersHash {
    let canonical = CanonicalBytes::encode(parameters).expect("encoded");
    hash_of_canonical(entry, canonical.as_bytes())
}

/// What stands for no parameters in the entry `entry` of the same Core.
pub(crate) fn hash_of_none(entry: Id) -> ParametersHash {
    hash_of_canonical(entry, &[0xa0])
}

fn hash_of_canonical(entry: Id, canonical: &[u8]) -> ParametersHash {
    let key = instance_key().audit_parameters_key().expect("derived");
    let hash = key.hash(entry, &vilicus_crypto::sha256(canonical));
    ParametersHash(hash.expect("hashed"))
}

/// Something to record.
pub(crate) fn owed(number: u8) -> OwedEntry {
    let action = ActionName::from_static("test.owed");
    let audited = Audited::new(action, Tier::ReversibleWrite, &u64::from(number)).expect("hashed");
    let event = Event::Command {
        audited: &audited,
        standing: Standing::Ordinary,
        outcome: AuditOutcome::Done,
    };
    event
        .entry(crate::record::tests::noon(), [number; 10], keyed_hashes())
        .expect("made")
}

/// What the audit entry of a call says in a test about something else.
pub(crate) fn audited() -> Audited {
    let action = ActionName::from_static("test.act");
    Audited::new(action, Tier::ReversibleWrite, &true).expect("hashed")
}

mod end;
mod held;
mod parameters;
mod spool;
mod trail;
mod watch;
