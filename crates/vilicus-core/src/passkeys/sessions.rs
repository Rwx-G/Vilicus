//! The web sessions (D90, D183; Story 7.6): who is logged in, from one browser.
//!
//! A session is a number drawn at random, which the browser keeps in a cookie, and the Core only as its handle, a
//! hash: whoever reads the memory of the Core, a log or the audit log finds nothing to show. The table is in memory
//! alone. It ends with the process, so a restart logs everybody out.
//!
//! A session says who asks, and opens no partition: what a member unlocked has an end of its own, and neither ends
//! the other. It ends when its member logs out, [`SESSION_IDLE`] after its last use, [`SESSION_LIFETIME`] after its
//! start, and when the Core ends those of a member ([`Sessions::end_all_of`]). Its times are of the monotonic clock
//! (AD-30), which stands still while the host sleeps.

use std::time::Duration;

use vilicus_crypto::{CryptoError, os_random, sha256};
use vilicus_proto::session::{SESSION_SECRET_LEN, SessionSecret};
use vilicus_types::{Id, SESSION_IDLE, SESSION_LIFETIME, SHA256_LEN};

use super::ceremony::{SignIn, Stored};

/// The most sessions of one member. The one used longest ago ends for another. `[ASSUMPTION]`: a member has fewer
/// browsers.
pub(super) const SESSIONS_OF_ONE_MEMBER: usize = 16;

/// The domain of the handle, which the digest starts with (D124).
const HANDLE_DOMAIN: &[u8] = b"vilicus/v1/session-handle";

/// What stands for a session everywhere but in its cookie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SessionHandle([u8; SHA256_LEN]);

impl SessionHandle {
    /// That of the session `secret`.
    pub(crate) fn of(secret: &SessionSecret) -> Self {
        Self(sha256(&[HANDLE_DOMAIN, secret.as_bytes()].concat()))
    }

    pub(super) const fn as_bytes(&self) -> &[u8; SHA256_LEN] {
        &self.0
    }
}

/// A session that lasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Session {
    pub(crate) handle: SessionHandle,
    /// Whose it is.
    pub(crate) member: Id,
    opened: Duration,
    last_used: Duration,
}

impl Session {
    fn is_over(&self, now: Duration) -> bool {
        now.saturating_sub(self.last_used) >= SESSION_IDLE
            || now.saturating_sub(self.opened) >= SESSION_LIFETIME
    }
}

/// Every session. `now` is always of one monotonic clock.
#[derive(Default)]
pub(super) struct Sessions(Vec<Session>);

impl Sessions {
    /// Opens a session for `member`, who just signed in with the passkey of `_shown`, and gives what their browser
    /// is to show.
    pub(super) fn open(
        &mut self,
        member: Id,
        _shown: Stored<SignIn>,
        now: Duration,
    ) -> Result<SessionSecret, CryptoError> {
        let mut secret = [0; SESSION_SECRET_LEN];
        os_random(&mut secret)?;
        let secret = SessionSecret::from_bytes(secret);
        self.0.retain(|session| !session.is_over(now));
        let of_member = self.0.iter().filter(|session| session.member == member);
        if of_member.clone().count() >= SESSIONS_OF_ONE_MEMBER
            && let Some(oldest) = of_member.min_by_key(|session| session.last_used)
        {
            let oldest = oldest.handle;
            self.0.retain(|session| session.handle != oldest);
        }
        self.0.push(Session {
            handle: SessionHandle::of(&secret),
            member,
            opened: now,
            last_used: now,
        });
        Ok(secret)
    }

    /// The session of `handle`, if it lasts. It is no use of it.
    pub(super) fn look(&mut self, handle: SessionHandle, now: Duration) -> Option<Session> {
        self.0.retain(|session| !session.is_over(now));
        // The handle is a hash of the secret: how long a comparison takes says nothing of a secret that would match.
        let found = self.0.iter().find(|session| session.handle == handle);
        found.copied()
    }

    /// The same, for something its member does: its idle time starts again.
    pub(super) fn used(&mut self, handle: SessionHandle, now: Duration) -> Option<Session> {
        self.look(handle, now)?;
        let session = self.0.iter_mut().find(|session| session.handle == handle)?;
        session.last_used = now;
        Some(*session)
    }

    /// Ends the session of `handle`, and gives it if it lasted.
    pub(super) fn end(&mut self, handle: SessionHandle, now: Duration) -> Option<Session> {
        let session = self.look(handle, now)?;
        self.0.retain(|session| session.handle != handle);
        Some(session)
    }

    /// The handles of those that last.
    pub(super) fn handles(&mut self, now: Duration) -> Vec<SessionHandle> {
        self.0.retain(|session| !session.is_over(now));
        self.0.iter().map(|session| session.handle).collect()
    }

    /// Each session, and when it was last used.
    #[cfg(test)]
    pub(super) fn times(&self) -> Vec<(SessionHandle, Duration)> {
        let time = |session: &Session| (session.handle, session.last_used);
        self.0.iter().map(time).collect()
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Ends every session of `member`, and says how many there were.
    pub(super) fn end_all_of(&mut self, member: Id) -> usize {
        let before = self.0.len();
        self.0.retain(|session| session.member != member);
        before - self.0.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::tests_call::{ella, noe};

    const START: Duration = Duration::from_secs(1_000);
    const MOMENT: Duration = Duration::from_millis(1);

    fn opened(sessions: &mut Sessions, member: Id, now: Duration) -> SessionHandle {
        let secret = sessions.open(member, Stored::for_tests(), now);
        SessionHandle::of(&secret.expect("opened"))
    }

    /// Pinned against SHA-256 computed with Python's `hashlib`.
    #[test]
    fn the_handle_matches_a_known_answer() {
        let secret = SessionSecret::from_bytes(core::array::from_fn(|index| index as u8));
        assert_eq!(
            SessionHandle::of(&secret).0,
            vilicus_types::sha256_hex(
                "018e1a9d6440748fa1a2e1b5e5440c547c08ed447d4a641d6d26f54b6b021a0b"
            )
        );
    }

    #[test]
    fn a_session_ends_when_it_is_not_used() {
        let mut sessions = Sessions::default();
        let handle = opened(&mut sessions, ella(), START);
        let before = START + SESSION_IDLE - MOMENT;
        assert_eq!(sessions.used(handle, before).expect("lasts").member, ella());
        // Used then, it lasts from there. Looked at, it does not.
        let end = before + SESSION_IDLE;
        assert!(sessions.look(handle, end - MOMENT).is_some());
        assert!(sessions.look(handle, end).is_none());
        assert!(sessions.used(handle, end).is_none());
        // It is gone, whatever the time.
        assert!(sessions.look(handle, START).is_none());
    }

    #[test]
    fn a_session_ends_however_much_it_is_used() {
        let mut sessions = Sessions::default();
        let handle = opened(&mut sessions, ella(), START);
        let mut now = START;
        while now + SESSION_IDLE / 2 < START + SESSION_LIFETIME {
            now += SESSION_IDLE / 2;
            assert!(sessions.used(handle, now).is_some(), "{now:?}");
        }
        assert!(
            sessions
                .used(handle, START + SESSION_LIFETIME - MOMENT)
                .is_some()
        );
        assert!(sessions.used(handle, START + SESSION_LIFETIME).is_none());
    }

    #[test]
    fn an_ended_session_is_unknown_and_the_others_last() {
        let mut sessions = Sessions::default();
        let [first, second] = [0, 1].map(|_| opened(&mut sessions, ella(), START));
        let other = opened(&mut sessions, noe(), START);
        assert_eq!(sessions.end(first, START).expect("lasted").handle, first);
        assert!(sessions.end(first, START).is_none());
        assert!(sessions.look(first, START).is_none());
        assert!(sessions.look(second, START).is_some());
        assert_eq!(sessions.end_all_of(ella()), 1);
        assert!(sessions.look(second, START).is_none());
        assert!(sessions.look(other, START).is_some());
        assert_eq!(sessions.end_all_of(ella()), 0);
    }

    /// Whoever logs in over and over fills no memory, and logs out nobody else.
    #[test]
    fn a_member_has_so_many_sessions_and_the_one_used_longest_ago_ends() {
        let mut sessions = Sessions::default();
        let other = opened(&mut sessions, noe(), START);
        let handles: Vec<SessionHandle> = (0..SESSIONS_OF_ONE_MEMBER)
            .map(|_| opened(&mut sessions, ella(), START))
            .collect();
        let later = START + MOMENT;
        for handle in handles.iter().filter(|handle| **handle != handles[3]) {
            assert!(sessions.used(*handle, later).is_some());
        }
        let newest = opened(&mut sessions, ella(), later);
        assert!(sessions.look(handles[3], later).is_none());
        for handle in [
            other,
            newest,
            handles[0],
            handles[SESSIONS_OF_ONE_MEMBER - 1],
        ] {
            assert!(sessions.look(handle, later).is_some());
        }
        assert_eq!(sessions.0.len(), SESSIONS_OF_ONE_MEMBER + 1);
    }
}
