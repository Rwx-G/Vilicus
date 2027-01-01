//! The change streams of the running Core (AD-56, D187; Story 7.8).
//!
//! What the product announces is the unlock window of a member (Story 9.3) and the member list (Story 11.8): no module is
//! served to a client yet. The story of the first route that reads the data of one calls [`Access::announce`] once a
//! change is committed, and whichever changes what a member may read calls [`Access::rights_changed`].

use tokio::time::{Instant, timeout_at};
use vilicus_proto::changes::{HeldStream, OpenedStream, StreamNews};
use vilicus_proto::client::Changed;

use super::*;
use crate::passkeys::changes::{NotOpened, Readers};

/// How long a question of the Gateway waits for something to tell: shorter than the time the Core gives any request.
const QUESTION: Duration = Duration::from_secs(20);

const _: () = assert!(QUESTION.as_secs() < crate::sockets::Limits::CORE.answer.as_secs());

impl Access {
    /// Opens the stream of the session `by` was let into.
    pub(crate) fn open_stream(&self, by: &Admitted) -> Result<OpenedStream, ApiError> {
        // A stream begins with everything, and has nothing to hear of a jump before it.
        self.tell_of_the_clock();
        let now = self.now();
        let mut state = self.state();
        let session = state.sessions.look(by.handle, now);
        let member = session.ok_or(ApiError::SessionEnded)?.member;
        let opened = state.streams.open(by.handle, member, now);
        let stream = opened.map_err(|refused| match refused {
            NotOpened::Full => ApiError::Busy,
            NotOpened::NoRandom => ApiError::StorageUnavailable,
        })?;
        Ok(OpenedStream {
            stream,
            first: Changed {
                everything: true,
                records: Vec::new(),
            },
        })
    }

    /// What there is to tell of the streams `held`: as soon as there is something, and nothing after [`QUESTION`] or
    /// when the Gateway asks again. An end is told at the moment it comes.
    pub(crate) async fn changes(&self, held: &[HeldStream]) -> Vec<StreamNews> {
        self.tell_of_the_clock();
        let until = Instant::now() + QUESTION;
        let (question, mut woken) = {
            let now = self.now();
            self.state().streams.ask(held, now)
        };
        loop {
            let now = self.now();
            let (news, end) = {
                let mut state = self.state();
                if !state.streams.is_last(question) {
                    return Vec::new();
                }
                let State {
                    sessions, streams, ..
                } = &mut *state;
                streams.news(held, |handle| {
                    let session = sessions.look(handle, now)?;
                    (!session.is_unproven(now)).then(|| session.ends())
                })
            };
            if !news.is_empty() || Instant::now() >= until {
                return news;
            }
            let left = end.map(|end| Instant::now() + end.saturating_sub(now));
            let _ = timeout_at(left.map_or(until, |left| left.min(until)), woken.changed()).await;
        }
    }

    /// Has every page look again once a suspension of the security delays began, changed or ended: each shows it. The
    /// next question of the Gateway finds that out, so within [`QUESTION`].
    fn tell_of_the_clock(&self) {
        let news = self.0.core_db.get().map(|core_db| core_db.clock_news());
        let mut state = self.state();
        if let Some(news) = news.filter(|news| *news != state.clock_news) {
            state.clock_news = news;
            state.streams.everything_changed();
        }
    }

    /// The record `id` changed. Whoever `readers` says may read it is told that it did, and nobody else is told
    /// anything.
    pub fn announce(&self, id: Id, readers: &Readers) {
        let now = self.now();
        self.state().streams.announce(id, readers, now);
    }

    /// The instance admin `admin` reads the member list. It is called before the list is read, so that no change falls
    /// between the two.
    pub(crate) fn member_list_is_read_by(&self, admin: Id) {
        self.state().streams.member_list_is_read_by(admin);
    }

    /// The member list is not what it was: whatever adds a member, or changes what
    /// [`ListedMember`](vilicus_proto::client::ListedMember) says of one, calls it once that is stored.
    pub(super) fn member_list_changed(&self) {
        let now = self.now();
        self.state().streams.member_list_changed(now);
    }

    /// What `member` may read is not what it was: their pages read everything again.
    pub fn rights_changed(&self, member: Id) {
        self.state().streams.rights_changed(member);
    }
}
