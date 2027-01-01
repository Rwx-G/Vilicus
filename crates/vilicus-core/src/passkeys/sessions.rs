//! The web sessions (D90, D183; Story 7.6): who is logged in, from one browser.
//!
//! A session is a number drawn at random, which the browser keeps in a cookie, and the Core only as its handle, a
//! hash: whoever reads the memory of the Core, a log or the audit log finds nothing to show. The table is in memory
//! alone. It ends with the process, so a restart logs everybody out.
//!
//! A session belongs to the device that signed as it was opened (D184). It has an id beside its secret, which that
//! device signs in each request, and the counter of the last request that was accepted: [`Sessions::advance`] alone
//! moves it. [`SESSION_PROOF`] after its member last used a passkey in it, it takes nothing but another passkey.
//!
//! Each passkey that is accepted in a session gives it another id, with a counter from the start
//! ([`Sessions::prove`]). So a request that a page was made to sign ahead, for the id before, is worth nothing from
//! then on. A client whose answer was lost asks for the new id with the one before, which is good for nothing else,
//! and only until a request with the new one is taken.
//!
//! A passkey in a session is good for [`PASSPHRASE_TRIES`] tries of the passphrase ([`Sessions::take_try`], D198). After
//! the last wrong one a passkey is due in it, as if [`SESSION_PROOF`] had passed, and that one is good for as many. So
//! whoever sits down at an open session guesses that often and no more. A right one begins the count anew.
//!
//! A session says who asks, and opens no partition: what a member unlocked has an end of its own, and neither ends
//! the other. It ends when its member logs out, [`SESSION_IDLE`] after its last use, [`SESSION_LIFETIME`] after its
//! start, and when the Core ends those of a member ([`Sessions::end_all_of`]). One in which somebody is being enrolled
//! lasts [`ENROLLMENT_LIFETIME`] at most, until they are a member ([`Sessions::is_of_a_member`]), and ends soon after when
//! root has yet to see who that is. Its times are of the monotonic clock (AD-30), which stands still while the host sleeps.

use std::time::Duration;

use vilicus_crypto::{CryptoError, os_random, sha256};
use vilicus_proto::session::{SESSION_SECRET_LEN, SessionSecret};
use vilicus_proto::signed::SESSION_ID_LEN;
use vilicus_types::{
    ENROLLMENT_LIFETIME, Id, SESSION_IDLE, SESSION_LIFETIME, SESSION_PROOF, SHA256_LEN,
};

use super::ceremony::{Passkey, SignIn, Stored};
use super::device::{Bound, Device};
use crate::unlock::{FirstFactor, PASSPHRASE_TRIES};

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
    pub(super) handle: SessionHandle,
    /// What its device signs in each request.
    pub(super) id: [u8; SESSION_ID_LEN],
    /// Whose it is.
    pub(super) member: Id,
    /// The device that signs its requests.
    pub(super) device: Device,
    /// That of the last request that was accepted.
    counter: u64,
    /// The id before, and its counter, until this one is used.
    before: Option<([u8; SESSION_ID_LEN], u64)>,
    opened: Duration,
    last_used: Duration,
    /// When its member has to use a passkey in it again.
    proof_ends: Duration,
    /// The tries of the passphrase since then, or since a right one.
    tries: u8,
    /// Whether its member is being enrolled, and is none yet.
    pub(super) is_enrolling: bool,
    /// When it is over whatever comes, before the time of any other.
    must_end: Option<Duration>,
}

impl Session {
    fn is_over(&self, now: Duration) -> bool {
        now.saturating_sub(self.last_used) >= SESSION_IDLE
            || now.saturating_sub(self.opened) >= self.lifetime()
            || self.must_end.is_some_and(|end| now >= end)
    }

    const fn lifetime(&self) -> Duration {
        if self.is_enrolling {
            ENROLLMENT_LIFETIME
        } else {
            SESSION_LIFETIME
        }
    }

    /// The ids that a signature may be for: this one, and the one before.
    pub(super) fn ids(&self) -> impl Iterator<Item = [u8; SESSION_ID_LEN]> {
        [Some(self.id), self.before.map(|(id, _)| id)]
            .into_iter()
            .flatten()
    }

    /// When it ends if it is not used, or its member has to show again that it is them.
    pub(super) fn ends(&self) -> Duration {
        (self.last_used + SESSION_IDLE)
            .min(self.opened + self.lifetime())
            .min(self.proof_ends)
            .min(self.must_end.unwrap_or(Duration::MAX))
    }

    /// Whether its member has to show again that it is them.
    pub(super) fn is_unproven(&self, now: Duration) -> bool {
        now >= self.proof_ends
    }
}

/// Which requests of a session are taken when its member has to show that it is them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Need {
    /// Not this one.
    Proof,
    /// This one: it brings a passkey, asks for what one signs, or ends the session.
    Nothing,
}

/// A request whose signature was verified, as the table of sessions looks at it.
#[derive(Clone, Copy, Debug)]
pub(super) struct Numbered {
    /// The id its device signed.
    pub(super) id: [u8; SESSION_ID_LEN],
    /// Its counter.
    pub(super) counter: u64,
    /// Whether it asks for the id of the session, which the one before is still good for.
    pub(super) is_for_id: bool,
    /// Whether it is taken when a passkey is due.
    pub(super) need: Need,
    /// Whether it is something the member does: the idle time starts again.
    pub(super) is_use: bool,
}

/// Why a request was not taken. It changed nothing, and the counter stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NotTaken {
    /// The session is over.
    Ended,
    /// Its counter is not above that of the last one.
    Replayed,
    /// Its member shows first that it is them.
    Unproven,
    /// It is signed for the id before.
    Renewed,
}

/// How a try of the passphrase ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Tried {
    /// It opened the key.
    Right,
    /// It did not.
    Wrong,
    /// Nobody learned whether it would have.
    NotLooked,
}

fn new_id() -> Result<[u8; SESSION_ID_LEN], CryptoError> {
    let mut id = [0; SESSION_ID_LEN];
    os_random(&mut id)?;
    Ok(id)
}

/// Every session. `now` is always of one monotonic clock.
#[derive(Default)]
pub(super) struct Sessions(Vec<Session>);

impl Sessions {
    /// Opens a session of the member of the device of `bound`, who just signed in with the passkey of `_shown`, and
    /// gives what their browser is to show, and what its device is to sign. It takes the place of the one that the
    /// device had: a browser has one cookie, and one that lost its counter cannot end its session by itself.
    pub(super) fn open(
        &mut self,
        bound: &Bound,
        _shown: Stored<SignIn>,
        now: Duration,
    ) -> Result<(SessionSecret, [u8; SESSION_ID_LEN]), CryptoError> {
        self.push(bound, false, now)
    }

    /// Opens the session in which the member of the device of `bound` is enrolled, whose passkey `_registered` is. It
    /// is to do nothing else before [`is_of_a_member`](Self::is_of_a_member).
    pub(super) fn open_enrolling(
        &mut self,
        bound: &Bound,
        _registered: &Passkey,
        now: Duration,
    ) -> Result<(SessionSecret, [u8; SESSION_ID_LEN]), CryptoError> {
        self.push(bound, true, now)
    }

    /// The one who was enrolled in the session of `handle` is a member: it is a session as any other from now on, but
    /// that it ends at `must_end`, if there is one.
    pub(super) fn is_of_a_member(
        &mut self,
        handle: SessionHandle,
        must_end: Option<Duration>,
        now: Duration,
    ) {
        if let Some(session) = self.find(handle, now) {
            session.is_enrolling = false;
            session.must_end = must_end;
        }
    }

    fn push(
        &mut self,
        bound: &Bound,
        is_enrolling: bool,
        now: Duration,
    ) -> Result<(SessionSecret, [u8; SESSION_ID_LEN]), CryptoError> {
        let device = *bound.device();
        let member = device.member;
        let mut secret = [0; SESSION_SECRET_LEN];
        os_random(&mut secret)?;
        let id = new_id()?;
        let secret = SessionSecret::from_bytes(secret);
        self.0
            .retain(|session| !session.is_over(now) && session.device.id != device.id);
        let of_member = self.0.iter().filter(|session| session.member == member);
        if of_member.clone().count() >= SESSIONS_OF_ONE_MEMBER
            && let Some(oldest) = of_member.min_by_key(|session| session.last_used)
        {
            let oldest = oldest.handle;
            self.0.retain(|session| session.handle != oldest);
        }
        self.0.push(Session {
            handle: SessionHandle::of(&secret),
            id,
            member,
            device,
            counter: 0,
            before: None,
            opened: now,
            last_used: now,
            proof_ends: now + SESSION_PROOF,
            tries: 0,
            is_enrolling,
            must_end: None,
        });
        Ok((secret, id))
    }

    /// The session of `handle`, if it lasts. It is no use of it.
    pub(super) fn look(&mut self, handle: SessionHandle, now: Duration) -> Option<Session> {
        self.0.retain(|session| !session.is_over(now));
        // The handle is a hash of the secret: how long a comparison takes says nothing of a secret that would match.
        let found = self.0.iter().find(|session| session.handle == handle);
        found.copied()
    }

    fn find(&mut self, handle: SessionHandle, now: Duration) -> Option<&mut Session> {
        self.look(handle, now)?;
        self.0.iter_mut().find(|session| session.handle == handle)
    }

    /// Takes `request` in the session of `handle`, whose signature its caller verified. It is the one place where a
    /// counter moves, and it moves for a request that is taken alone.
    pub(super) fn advance(
        &mut self,
        handle: SessionHandle,
        request: Numbered,
        now: Duration,
    ) -> Result<(), NotTaken> {
        let session = self.find(handle, now).ok_or(NotTaken::Ended)?;
        let is_unproven = request.need == Need::Proof && session.is_unproven(now);
        if request.id != session.id {
            let before = session.before.as_mut().filter(|(id, _)| *id == request.id);
            let (_, last) = before.ok_or(NotTaken::Renewed)?;
            if request.counter <= *last {
                return Err(NotTaken::Replayed);
            }
            if !request.is_for_id {
                return Err(NotTaken::Renewed);
            }
            *last = request.counter;
            return Ok(());
        }
        if request.counter <= session.counter {
            return Err(NotTaken::Replayed);
        }
        if is_unproven {
            return Err(NotTaken::Unproven);
        }
        session.counter = request.counter;
        session.before = None;
        if request.is_use {
            session.last_used = now;
        }
        Ok(())
    }

    /// The member of the session of `handle` just used the passkey of `_shown` in it, which is a use of the session,
    /// and gives it another id (the module documentation). False when it is over.
    pub(super) fn prove<P>(
        &mut self,
        handle: SessionHandle,
        _shown: &Stored<P>,
        now: Duration,
    ) -> Result<bool, CryptoError> {
        let Some(session) = self.find(handle, now) else {
            return Ok(false);
        };
        let before = (session.id, session.counter);
        session.id = new_id()?;
        session.counter = 0;
        session.before = Some(before);
        session.proof_ends = now + SESSION_PROOF;
        session.tries = 0;
        session.last_used = now;
        Ok(true)
    }

    /// One try of the passphrase in the session of `handle`, which counts from now on: `None` when it is over, or when
    /// its passkey is good for no more.
    pub(super) fn take_try(&mut self, handle: SessionHandle, now: Duration) -> Option<FirstFactor> {
        let session = self.find(handle, now)?;
        if session.is_unproven(now) || session.tries >= PASSPHRASE_TRIES {
            return None;
        }
        session.tries += 1;
        Some(FirstFactor::of_session(session.member, session.device.id))
    }

    /// What became of a try in the session of `handle`. True when it was the last one: a passkey is due.
    pub(super) fn tried(&mut self, handle: SessionHandle, tried: Tried, now: Duration) -> bool {
        let Some(session) = self.find(handle, now) else {
            return false;
        };
        match tried {
            Tried::Right => session.tries = 0,
            Tried::NotLooked => session.tries = session.tries.saturating_sub(1),
            Tried::Wrong if session.tries >= PASSPHRASE_TRIES => {
                session.proof_ends = now;
                return true;
            }
            Tried::Wrong => {}
        }
        false
    }

    /// Every session has to be proven from now on, as if its time had passed.
    #[cfg(any(test, feature = "testing"))]
    pub(super) fn end_proofs(&mut self, now: Duration) {
        for session in &mut self.0 {
            session.proof_ends = now;
        }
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

    /// Whether `member` has a session that lasts.
    pub(super) fn has_one_of(&self, member: Id, now: Duration) -> bool {
        let is_theirs = |session: &Session| session.member == member && !session.is_over(now);
        self.0.iter().any(is_theirs)
    }

    /// Whether the device `id` has a session that lasts.
    pub(super) fn has_one_on(&self, id: Id, now: Duration) -> bool {
        let is_its = |session: &Session| session.device.id == id && !session.is_over(now);
        self.0.iter().any(is_its)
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

    /// Ends every session that `is_ended` holds for, and says how many there were.
    pub(super) fn end_all(&mut self, is_ended: impl Fn(&Session) -> bool) -> usize {
        let before = self.0.len();
        self.0.retain(|session| !is_ended(session));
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
        let bound = Bound::for_tests(Device::for_tests(member));
        let opened = sessions.open(&bound, Stored::for_tests(), now);
        SessionHandle::of(&opened.expect("opened").0)
    }

    /// The next request of the session, something its member does.
    fn used(sessions: &mut Sessions, handle: SessionHandle, now: Duration) -> bool {
        let Some(session) = sessions.look(handle, now) else {
            return false;
        };
        let request = Numbered {
            id: session.id,
            counter: session.counter + 1,
            is_for_id: false,
            need: Need::Nothing,
            is_use: true,
        };
        sessions.advance(handle, request, now).is_ok()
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
        assert!(used(&mut sessions, handle, before));
        // Used then, it lasts from there. Looked at, it does not.
        let end = before + SESSION_IDLE;
        assert!(sessions.look(handle, end - MOMENT).is_some());
        assert!(sessions.look(handle, end).is_none());
        assert!(!used(&mut sessions, handle, end));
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
            assert!(used(&mut sessions, handle, now), "{now:?}");
        }
        let end = START + SESSION_LIFETIME;
        assert!(used(&mut sessions, handle, end - MOMENT));
        assert!(!used(&mut sessions, handle, end));
    }

    /// D198: five tries for each passkey, whichever way it was used, and a right one gives them all back.
    #[test]
    fn a_passkey_is_good_for_five_tries_of_the_passphrase() {
        let mut sessions = Sessions::default();
        let handle = opened(&mut sessions, ella(), START);
        let other = opened(&mut sessions, noe(), START);
        for _ in 0..3 {
            for number in 1..=PASSPHRASE_TRIES {
                let factor = sessions.take_try(handle, START).expect("a try");
                assert_eq!(factor.member(), ella());
                let is_last = number == PASSPHRASE_TRIES;
                assert_eq!(sessions.tried(handle, Tried::Wrong, START), is_last);
            }
            assert!(sessions.take_try(handle, START).is_none());
            assert!(
                sessions
                    .look(handle, START)
                    .expect("lasts")
                    .is_unproven(START)
            );
            assert!(sessions.take_try(other, START).is_some());
            let proven = sessions.prove(handle, &Stored::<SignIn>::for_tests(), START);
            assert!(proven.expect("proven"));
        }
        for _ in 1..PASSPHRASE_TRIES {
            assert!(sessions.take_try(handle, START).is_some());
            assert!(!sessions.tried(handle, Tried::Wrong, START));
        }
        // One that nobody looked at does not count, and a right one counts for none.
        assert!(sessions.take_try(handle, START).is_some());
        assert!(!sessions.tried(handle, Tried::NotLooked, START));
        assert!(sessions.take_try(handle, START).is_some());
        assert!(!sessions.tried(handle, Tried::Right, START));
        for _ in 0..PASSPHRASE_TRIES {
            assert!(sessions.take_try(handle, START).is_some());
        }
        // Those under way count.
        assert!(sessions.take_try(handle, START).is_none());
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
        assert_eq!(sessions.end_all(|session| session.member == ella()), 1);
        assert!(sessions.look(second, START).is_none());
        assert!(sessions.look(other, START).is_some());
        assert_eq!(sessions.end_all(|session| session.member == ella()), 0);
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
            assert!(used(&mut sessions, *handle, later));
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
