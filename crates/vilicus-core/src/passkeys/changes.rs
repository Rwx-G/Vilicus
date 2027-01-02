//! The change streams of the sessions (spine AD-56; D187; Story 7.8).
//!
//! A stream belongs to one session, which has one. It keeps what changed until the Gateway asked for more after it had
//! that ([`HeldStream::told`]), each record once, with a number that counts the changes of this stream alone: nobody
//! learns from it how much changes elsewhere.
//!
//! Who may read a record is asked twice of whoever announced its change: then, so that what a member may not read
//! causes nothing on their stream, and again when it is told, so that a right they lost since tells them nothing.
//!
//! A stream is no use of its session, and ends with it, or when a passkey is due in it. Its end is what the Core does
//! not know any more, and not a message: it is told each time the Gateway asks.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use vilicus_crypto::{CryptoError, os_random};
use vilicus_proto::changes::{
    HeldStream, MAX_CHANGED_RECORDS, MAX_STREAMS, STREAM_ID_LEN, StreamId, StreamNews,
};
use vilicus_proto::client::{Changed, ChangedRecord};
use vilicus_types::Id;

use super::sessions::SessionHandle;

/// The most streams of one member, so that one leaves places to the others. `[ASSUMPTION]`: a member looks at fewer
/// browsers at once.
pub(super) const STREAMS_OF_ONE_MEMBER: usize = 8;

/// How long a stream is known that the Gateway does not ask about: longer than its question waits and than it takes to
/// ask again. `[ASSUMPTION]`.
pub(super) const UNASKED: Duration = Duration::from_secs(60);

/// Whether a member may read a record now. It is asked under a lock, so it waits for nothing and calls no
/// [`Access`](super::access::Access).
pub type Readers = Arc<dyn Fn(Id) -> bool + Send + Sync>;

/// Why no stream was opened.
#[derive(Debug)]
pub(super) enum NotOpened {
    /// There are as many as there may be.
    Full,
    /// There was no random number.
    NoRandom,
}

impl From<CryptoError> for NotOpened {
    fn from(_: CryptoError) -> Self {
        Self::NoRandom
    }
}

struct ToTell {
    id: Id,
    number: u64,
    readers: Readers,
}

struct Stream {
    id: StreamId,
    session: SessionHandle,
    member: Id,
    /// The changes there were in it.
    number: u64,
    records: Vec<ToTell>,
    /// The change after which everything is read again.
    everything: Option<u64>,
    /// Whether the Gateway asked about it, and when it last did, or when it was opened.
    was_asked: bool,
    asked: Duration,
}

impl Stream {
    fn changed(&mut self, id: Id, readers: &Readers) {
        self.number += 1;
        self.records.retain(|record| record.id != id);
        if self.records.len() >= MAX_CHANGED_RECORDS {
            self.everything = Some(self.number);
            self.records.clear();
            return;
        }
        self.records.push(ToTell {
            id,
            number: self.number,
            readers: Arc::clone(readers),
        });
    }

    fn read_everything(&mut self) {
        self.number += 1;
        self.records.clear();
        self.everything = Some(self.number);
    }

    fn forget_told(&mut self, told: u64) {
        self.records.retain(|record| record.number > told);
        self.everything = self.everything.filter(|number| *number > told);
    }

    /// What there is to tell, if anything.
    fn news(&mut self) -> Option<StreamNews> {
        let member = self.member;
        self.records.retain(|record| (record.readers)(member));
        if self.records.is_empty() && self.everything.is_none() {
            return None;
        }
        let records = self.records.iter().map(|record| ChangedRecord {
            id: record.id,
            version: record.number,
        });
        Some(StreamNews {
            stream: self.id,
            number: self.number,
            changed: Some(Changed {
                everything: self.everything.is_some(),
                records: records.collect(),
            }),
        })
    }
}

/// The streams that are open. `now` is always of the monotonic clock of the sessions.
#[derive(Default)]
pub(super) struct Streams {
    open: Vec<Stream>,
    /// The number of the last question.
    asked: u64,
    /// The instance admin who read the member list, the last one.
    list_reader: Option<Id>,
    wake: watch::Sender<()>,
}

impl Streams {
    /// Opens the stream of `session`, in the place of the one it had.
    pub(super) fn open(
        &mut self,
        session: SessionHandle,
        member: Id,
        now: Duration,
    ) -> Result<StreamId, NotOpened> {
        self.keep_of(|other| *other != session);
        self.forget_unasked(now);
        let of_member = self.open.iter().filter(|stream| stream.member == member);
        if of_member.count() >= STREAMS_OF_ONE_MEMBER || self.open.len() >= MAX_STREAMS {
            return Err(NotOpened::Full);
        }
        let mut id = [0; STREAM_ID_LEN];
        os_random(&mut id)?;
        let id = StreamId::from_bytes(id);
        self.open.push(Stream {
            id,
            session,
            member,
            number: 0,
            records: Vec::new(),
            everything: None,
            was_asked: false,
            asked: now,
        });
        Ok(id)
    }

    /// The record `id` changed, which whoever `readers` says may read.
    pub(super) fn announce(&mut self, id: Id, readers: &Readers, now: Duration) {
        self.forget_unasked(now);
        self.change(|stream| {
            let may_read = readers(stream.member);
            if may_read {
                stream.changed(id, readers);
            }
            may_read
        });
    }

    /// `admin` reads the member list: they are told of each change of it from now on.
    pub(super) const fn member_list_is_read_by(&mut self, admin: Id) {
        self.list_reader = Some(admin);
    }

    /// Nobody is told of the member list until it is read again.
    pub(super) const fn member_list_is_read_by_nobody(&mut self) {
        self.list_reader = None;
    }

    /// The member list changed. The record that changed has the id of the instance admin who read it, and not that of a
    /// member. As long as nobody read it, nobody is told.
    pub(super) fn member_list_changed(&mut self, now: Duration) {
        if let Some(admin) = self.list_reader {
            let own: Readers = Arc::new(move |reader| reader == admin);
            self.announce(admin, &own, now);
        }
    }

    /// Something that every page shows changed: each reads everything again.
    pub(super) fn everything_changed(&mut self) {
        self.change(|stream| {
            stream.read_everything();
            true
        });
    }

    /// What `member` may read is not what it was.
    pub(super) fn rights_changed(&mut self, member: Id) {
        self.change(|stream| {
            let is_theirs = stream.member == member;
            if is_theirs {
                stream.read_everything();
            }
            is_theirs
        });
    }

    /// Wakes the question that waits if `change` says of a stream that it has something to tell.
    fn change(&mut self, change: impl FnMut(&mut Stream) -> bool) {
        if self.open.iter_mut().map(change).filter(|has| *has).count() > 0 {
            self.wake();
        }
    }

    /// Has the question that waits look again.
    pub(super) fn wake(&self) {
        self.wake.send_replace(());
    }

    /// Begins a question about `held`. The one that waits is answered at once. What it gives tells of each change from
    /// now on, and the number of the question.
    pub(super) fn ask(&mut self, held: &[HeldStream], now: Duration) -> (u64, watch::Receiver<()>) {
        self.asked += 1;
        self.open.retain_mut(|stream| {
            let Some(held) = held.iter().find(|held| held.stream == stream.id) else {
                return !stream.was_asked;
            };
            stream.forget_told(held.told);
            stream.was_asked = true;
            stream.asked = now;
            true
        });
        self.forget_unasked(now);
        self.wake();
        (self.asked, self.wake.subscribe())
    }

    /// Whether no other question came after the one of this number.
    pub(super) const fn is_last(&self, question: u64) -> bool {
        self.asked == question
    }

    /// What there is to tell of `held`, when `ends` says until when the session of a stream lasts, if it does; and
    /// the first of these ends.
    pub(super) fn news(
        &mut self,
        held: &[HeldStream],
        mut ends: impl FnMut(SessionHandle) -> Option<Duration>,
    ) -> (Vec<StreamNews>, Option<Duration>) {
        let (mut news, mut first_end) = (Vec::new(), None::<Duration>);
        for held in held {
            let place = self.open.iter().position(|stream| stream.id == held.stream);
            let end = place.and_then(|place| ends(self.open[place].session));
            match (place, end) {
                (Some(place), Some(end)) => {
                    first_end = Some(first_end.map_or(end, |first| first.min(end)));
                    news.extend(self.open[place].news());
                }
                (place, _) => {
                    if let Some(place) = place {
                        self.open.remove(place);
                    }
                    news.push(StreamNews {
                        stream: held.stream,
                        number: held.told,
                        changed: None,
                    });
                }
            }
        }
        (news, first_end)
    }

    /// Ends those of the sessions that `lasts` does not hold for.
    pub(super) fn keep_of(&mut self, lasts: impl Fn(&SessionHandle) -> bool) {
        let before = self.open.len();
        self.open.retain(|stream| lasts(&stream.session));
        if self.open.len() < before {
            self.wake();
        }
    }

    fn forget_unasked(&mut self, now: Duration) {
        self.open
            .retain(|stream| now.saturating_sub(stream.asked) < UNASKED);
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.open.len()
    }
}
