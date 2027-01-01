//! What a member reads of the audit log (Story 11.10; `doc/architecture.md` section 14).
//!
//! # Whose entries
//!
//! A member is shown what they did or what was done for them, and what is of the household as a whole or of nobody
//! ([`AuditEntry::concerns`]). The audit writer picks these by the fields of each entry, so nothing of anybody else leaves
//! it, and they are looked at again here. The instance admin is a member like any other in this: they see no more. An
//! entry does not say which partition an action was on, so what another member did in that of the household is not shown.
//!
//! A member reads while their data is unlocked: whoever finds their browser open does not read what they did. The
//! administrator has no data of their own to unlock.
//!
//! # What is told of an entry
//!
//! Its time, who acted, the action, the tier and the outcome, and the hash that stands for the parameters (D176). The one
//! parameter that is told is the server of a private destination (D189). The place of the remote audit sink is in the
//! entries of its setting and its removal as well, and is not told: it is for the instance admin, on their own page.
//!
//! # A page
//!
//! The log can be long, and say little of a member. The writer looks for a short time at a time, and between two of
//! these the entries go on; the Core asks again until the page is full, all was looked at, or [`Times::whole`] is over.
//! The page then has what was found, which may be nothing, and says that there is more.
//!
//! Where the next page begins is kept here, under an id drawn at random that is good for this member alone. The sequence
//! number would tell them how much everybody else does, and so would the id of an entry they are not shown. Entries that
//! are added come after that place, so the pages before them stay as they are.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout};
use vilicus_crypto::os_random;
use vilicus_peer::thread::SocketThread;
use vilicus_proto::audit::{
    AUDIT_CHECK_TIME, AUDIT_PROTOCOL, AUDIT_READ_TIME, AuditDestination, AuditEntry, AuditMessage,
    AuditOutcome, AuditPage, AuditPosition, AuditReading, AuditReply, AuditRequest,
    DONE_TO_EVERYBODY, ParametersHash,
};
use vilicus_proto::client::{
    ApiError, AuditView, AuditedAction, AuditedFor, AuditedOutcome, AuditedServer, SinkTaking,
};
use vilicus_proto::message::Message;
use vilicus_proto::wire::ByteString;
use vilicus_storage::AuditSinkRow;
use vilicus_types::{Id, Principal, UtcMillis};

use crate::audit::entry::Authentication;
use crate::log;
use crate::outgoing::Outgoing;
use crate::passkeys::access::{Access, Admitted};
use crate::private_destinations;

/// Entries of one page. `[ASSUMPTION]`.
pub(crate) const PAGE: u16 = vilicus_proto::audit::AUDIT_READ_MAX;

/// The most places of one member that are remembered. The oldest goes for another. `[ASSUMPTION]`: a member goes back over
/// fewer pages, and begins with the last entries again otherwise.
pub(crate) const PLACES_OF_ONE: usize = 256;

/// How long a reading waits.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Times {
    /// For the writer to take the connection, and to answer each step. `[ASSUMPTION]`.
    pub(crate) step: Duration,
    /// Before no other step is asked for. `[ASSUMPTION]`.
    pub(crate) whole: Duration,
    /// For the page, whatever is waited for: the Gateway waits for longer. `[ASSUMPTION]`.
    pub(crate) most: Duration,
}

impl Times {
    pub(crate) const CORE: Self = Self {
        step: Duration::from_secs(10),
        whole: Duration::from_secs(3),
        most: Duration::from_secs(20),
    };
}

// A step waits for one of root's, and for one of the weekly check, before its own.
const _: () = assert!(
    Times::CORE.step.as_millis() > 2 * AUDIT_CHECK_TIME.as_millis() + AUDIT_READ_TIME.as_millis()
);

/// Where a page of a member ended, in the log it was of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Place {
    log: Id,
    /// The next page is of the entries before this sequence number.
    before: u64,
}

#[derive(Default)]
struct OfMember {
    /// Under the ids they were given as, the oldest first.
    places: VecDeque<(Id, Place)>,
    is_reading: bool,
}

struct Shared {
    socket: PathBuf,
    /// Reads and closes the connections.
    thread: Arc<SocketThread>,
    /// One connection at a time.
    connections: Arc<Semaphore>,
    times: Times,
    members: Mutex<HashMap<Id, OfMember>>,
}

/// Reads the audit log for the members.
#[derive(Clone)]
pub(crate) struct Reader(Arc<Shared>);

/// Ends the reading of a member as it is dropped.
struct Reading<'a> {
    reader: &'a Reader,
    member: Id,
}

impl Drop for Reading<'_> {
    fn drop(&mut self) {
        if let Some(own) = self.reader.members().get_mut(&self.member) {
            own.is_reading = false;
        }
    }
}

/// Entries that were read for a member.
struct Found {
    entries: Vec<AuditEntry>,
    /// The end of the log.
    end: AuditPosition,
    /// Where the entries before these begin, unless there are none.
    next: Option<Place>,
}

/// What `core.db` says for a view.
struct Known {
    sink: Option<AuditSinkRow>,
    is_administrator: bool,
}

impl Reader {
    /// One that asks the writer that listens on `socket`.
    pub(crate) fn new(socket: PathBuf, times: Times) -> io::Result<Self> {
        Ok(Self(Arc::new(Shared {
            socket,
            thread: SocketThread::start()?,
            connections: Arc::new(Semaphore::new(1)),
            times,
            members: Mutex::default(),
        })))
    }

    fn members(&self) -> MutexGuard<'_, HashMap<Id, OfMember>> {
        self.0
            .members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The entries that the member of `by` may read: the last ones, or those of the page before the one that gave
    /// `before`.
    pub(crate) async fn view(
        &self,
        access: &Access,
        by: &Admitted,
        before: Option<Id>,
    ) -> Result<AuditView, ApiError> {
        let member = by.member();
        may_read(access, member).await?;
        let _reading = self.begin(member)?;
        let from = match before {
            Some(before) => Some(self.place(member, before)?),
            None => None,
        };
        let found = timeout(self.0.times.most, self.find(member, from)).await;
        let found = found.map_err(|_| self.unread(&"it took too long"))??;
        // They may have logged out or locked meanwhile, here or in another browser.
        let known = may_read(access, member).await?;
        access.lasting(by)?;
        let before = found.next.map(|next| self.give(member, next)).transpose()?;
        Ok(AuditView {
            entries: found
                .entries
                .into_iter()
                .map(|entry| told(entry, member))
                .collect(),
            before,
            head_hash: ByteString(found.end.hash.0.to_vec()),
            sink: taking(known.sink.as_ref()),
        })
    }

    /// Lets one reading of `member` begin, while there is no other.
    fn begin(&self, member: Id) -> Result<Reading<'_>, ApiError> {
        let mut members = self.members();
        let own = members.entry(member).or_default();
        if std::mem::replace(&mut own.is_reading, true) {
            return Err(ApiError::AuditLogInFlight);
        }
        Ok(Reading {
            reader: self,
            member,
        })
    }

    /// The place `member` was given as `id`.
    fn place(&self, member: Id, id: Id) -> Result<Place, ApiError> {
        let members = self.members();
        let mut own = members.get(&member).into_iter().flat_map(|own| &own.places);
        let given = own.find(|(given, _)| *given == id);
        given
            .map(|(_, place)| *place)
            .ok_or(ApiError::AuditLogPageOver)
    }

    /// Gives `member` an id for `place`, or the one they have.
    fn give(&self, member: Id, place: Place) -> Result<Id, ApiError> {
        let mut random = [0; 10];
        os_random(&mut random).map_err(|_| ApiError::StorageUnavailable)?;
        // It says nothing of when.
        let new = Id::new_v7(UtcMillis::UNIX_EPOCH, random);
        let new = new.map_err(|_| ApiError::StorageUnavailable)?;
        let mut members = self.members();
        let places = &mut members.entry(member).or_default().places;
        let known = places.iter().position(|(_, known)| *known == place);
        let given = known.and_then(|index| places.remove(index));
        let given = given.unwrap_or((new, place));
        if places.len() >= PLACES_OF_ONE {
            places.pop_front();
        }
        places.push_back(given);
        Ok(given.0)
    }

    fn unread(&self, why: &dyn std::fmt::Display) -> ApiError {
        log::line(format_args!(
            "audit: the entries of a member were not read: {why}"
        ));
        ApiError::AuditLogUnread
    }

    /// A page of the entries of `member` before `from`, or the last one.
    async fn find(&self, member: Id, from: Option<Place>) -> Result<Found, ApiError> {
        let Shared {
            socket,
            thread,
            connections,
            times,
            ..
        } = &*self.0;
        let begun = Instant::now();
        let connected =
            Outgoing::connect(socket, AUDIT_PROTOCOL, thread, connections, times.step).await;
        let mut connection = connected.map_err(|error| self.unread(&error))?;
        let mut found: Option<Found> = None;
        let mut log = from.map(|from| from.log);
        let mut before = from.map(|from| from.before);
        loop {
            let has = found.as_ref().map_or(0, |found| found.entries.len());
            let left = usize::from(PAGE).saturating_sub(has);
            let reading = AuditReading {
                member,
                before,
                most: u16::try_from(left).unwrap_or(PAGE),
            };
            let page = step(&mut connection, reading).await;
            let page = page.map_err(|error| self.unread(&error))?;
            // Another log took the place of the one these pages are of.
            if log.is_some_and(|log| log != page.log) {
                return Err(ApiError::AuditLogPageOver);
            }
            log = Some(page.log);
            before = Some(page.reached);
            let place = Place {
                log: page.log,
                before: page.reached,
            };
            let own = page.entries.into_iter();
            // The writer does not give another one.
            let own = own.filter(|entry| entry.concerns(member));
            let found = found.get_or_insert_with(|| Found {
                entries: Vec::new(),
                end: page.end,
                next: None,
            });
            found.entries.extend(own);
            found.next = (page.reached > 0).then_some(place);
            let is_full = found.entries.len() >= usize::from(PAGE);
            if is_full || found.next.is_none() || begun.elapsed() >= times.whole {
                break;
            }
        }
        found.ok_or(ApiError::AuditLogUnread)
    }
}

/// One step of the writer.
async fn step(connection: &mut Outgoing, reading: AuditReading) -> io::Result<AuditPage> {
    let id = connection.next_request()?;
    let answer: AuditMessage = connection
        .exchange(&AuditRequest::read(id, reading))
        .await?;
    let other = || io::Error::other("the writer answered nothing that was asked");
    let Message::Response(response) = answer else {
        return Err(other());
    };
    if response.request_id != id {
        return Err(other());
    }
    let refused = |error: vilicus_types::ClientError| {
        io::Error::other(format!("the writer refused: {}", error.code))
    };
    match response.result.map_err(refused)? {
        // One that does not go on would have the Core ask for ever.
        AuditReply::Read(page)
            if page.entries.len() <= usize::from(reading.most)
                && reading.before.is_none_or(|before| page.reached < before) =>
        {
            Ok(page)
        }
        _ => Err(other()),
    }
}

/// Whether `member` may read the log now, and what `core.db` says for that.
async fn may_read(access: &Access, member: Id) -> Result<Known, ApiError> {
    let core_db = access.core_db_opening();
    let core_db = core_db.get().ok_or(ApiError::StorageUnavailable)?;
    let known = core_db.transaction(move |tables, _| {
        let administrator = tables.administrator()?;
        Ok(Known {
            sink: tables.audit_sink()?,
            is_administrator: administrator.is_some_and(|own| own.member == member),
        })
    });
    let known = known.await.map_err(|_| ApiError::StorageUnavailable)?;
    if known.is_administrator || access.household().left(member).is_some() {
        Ok(known)
    } else {
        Err(ApiError::AuditLogLocked)
    }
}

/// How the sink takes the log. Where it is stays here.
fn taking(sink: Option<&AuditSinkRow>) -> SinkTaking {
    let Some(sink) = sink else {
        return SinkTaking::Absent;
    };
    match (&sink.failing_since, &sink.taken) {
        (Some(since), _) => SinkTaking::TakesNothing(since.wall),
        (None, Some((_, at))) => SinkTaking::Takes(*at),
        (None, None) => SinkTaking::NotYet,
    }
}

/// The command of root that suspends a member (Story 9.10).
const SUSPENSION: &str = "member.suspend";

/// What `member` is told of `entry`, which concerns them.
fn told(entry: AuditEntry, member: Id) -> AuditedAction {
    let server = entry
        .destination
        .filter(|_| private_destinations::ACTIONS.contains(&entry.action));
    AuditedAction {
        at: entry.at,
        principal: entry.principal,
        whose: match entry.member {
            // A suspension has as its member the adult whose passphrase was typed for it, and no entry beside it says so.
            Some(theirs) if theirs == member && entry.action.as_str() == SUSPENSION => {
                AuditedFor::AtHost
            }
            Some(theirs) if theirs == member => {
                Authentication::of_action_told_as(&entry.action).unwrap_or(AuditedFor::Own)
            }
            Some(_) if DONE_TO_EVERYBODY.contains(&entry.action.as_str()) => {
                AuditedFor::SomebodyElse
            }
            Some(_) if entry.principal == Principal::Member => AuditedFor::Administrator,
            // Of a command of root about them, they are not told whose passphrase it was.
            _ => AuditedFor::Nobody,
        },
        name: entry.action.as_str().to_owned(),
        tier: entry.tier,
        outcome: match entry.outcome {
            AuditOutcome::Done => AuditedOutcome::Done,
            AuditOutcome::Refused(code) => AuditedOutcome::Refused(code.to_string()),
            AuditOutcome::Failed(code) => AuditedOutcome::Failed(code.to_string()),
            AuditOutcome::Unknown => AuditedOutcome::Unknown,
        },
        parameters_hash: (entry.parameters != ParametersHash::NONE)
            .then(|| ByteString(entry.parameters.0.to_vec())),
        server: server.map(|AuditDestination { host, port, range }| AuditedServer {
            host: host.as_str().to_owned(),
            port,
            range: range.map(|(first, length)| format!("{first}/{length}")),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::tests_call::{ella, noe};

    /// Story 11.10, AC2: whoever learned of the id of a page of somebody else goes nowhere with it.
    #[test]
    fn a_place_is_of_one_member() {
        let reader = Reader::new("nowhere".into(), Times::CORE).expect("started");
        let place = Place {
            log: ella(),
            before: 7,
        };
        let given = reader.give(ella(), place).expect("given");
        assert_eq!(reader.place(ella(), given), Ok(place));
        let over = Err(ApiError::AuditLogPageOver);
        assert_eq!(reader.place(noe(), given), over);
        // The same place of each is another id.
        let of_noe = reader.give(noe(), place).expect("given");
        assert_ne!(of_noe, given);
        assert_eq!(reader.place(ella(), of_noe), over);
    }
}
