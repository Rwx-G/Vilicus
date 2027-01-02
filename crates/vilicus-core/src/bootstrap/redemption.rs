//! The admin token (PRD FR-5; D101, D191; Story 8.5): what root is given for the admin recovery code, and what the
//! browser that brings it may do.
//!
//! It is the setup code of [`crate::bootstrap`] once more: 128 random bits in the same text, good once and for
//! [`ONE_TIME_TOKEN_LIFETIME`], in memory alone, one at most, taken back by the next one. What differs is what it opens.
//! There is a household now, so the browser that brings it has nothing of the instance and may do one thing: make the
//! administrator another passkey, within [`SESSION_IDLE`].
//!
//! The token of a member who is enrolled from the host, and that of one who comes back with their passphrase, are each
//! such a one too, in a place of their own.
//!
//! Whoever is on the network can bring anything here at any time. A token that is not the right one is refused in the
//! same words, with the same entry and after the same work whether one waits or not, so nobody learns that a recovery is
//! under way. Whoever has a token that was good is told what became of it.

use std::time::Duration;

use vilicus_proto::admin::{AdminTokenState, AdminTokenStatus};
use vilicus_proto::client::ApiError;
use vilicus_proto::one_time_token::OneTimeToken;
use vilicus_proto::session::SessionSecret;
use vilicus_types::{SESSION_IDLE, UtcMillis};

use crate::passkeys::access::RegistrationId;

use super::{Holder, Over, Pending, SESSION_DOMAIN, Session, SetupSession, hash};

/// Who may make the administrator another passkey. `now` is always of the monotonic clock.
pub(crate) struct Redemption {
    pending: Pending,
    /// When the last token was made, until a passkey came of it.
    made_at: Option<UtcMillis>,
    /// The browser whose passkey was stored and the registration of that passkey, until the next token: it asks when it
    /// had no answer.
    recovered: Option<(SetupSession, RegistrationId)>,
}

impl Default for Redemption {
    fn default() -> Self {
        Self {
            pending: Pending::new(Duration::ZERO),
            made_at: None,
            recovered: None,
        }
    }
}

impl Redemption {
    /// Has `token` wait, made at `at`. The one before, and the browser that brought it, are over.
    pub(crate) fn wait_for(&mut self, token: OneTimeToken, now: Duration, at: UtcMillis) {
        self.pending.wait_for(token, now);
        self.made_at = Some(at);
        self.recovered = None;
    }

    /// Whether `typed` is the token that waits.
    pub(crate) fn check(
        &mut self,
        typed: Option<&OneTimeToken>,
        now: Duration,
    ) -> Result<(), ApiError> {
        self.pending.check(typed, now)
    }

    /// Gives what there is to do to the browser that brings `typed` and shows `secret` from now on.
    pub(crate) fn open(
        &mut self,
        typed: Option<&OneTimeToken>,
        secret: &SessionSecret,
        now: Duration,
        at: UtcMillis,
    ) -> Result<(), ApiError> {
        self.pending.check(typed, now)?;
        let session = Session {
            secret: hash(SESSION_DOMAIN, secret.as_bytes()),
            since: at,
            opened: now,
            used: now,
            mark: None,
        };
        self.pending.replace(Holder::Browser(session), Over::Used);
        Ok(())
    }

    /// Whether the browser of `session` may still do it.
    pub(crate) fn is_held_by(&mut self, session: SetupSession, now: Duration) -> bool {
        matches!(self.pending.holder(now), Holder::Browser(held) if held.secret == session.0)
    }

    /// How much time is left to the browser of `session`.
    pub(crate) fn left(&mut self, session: SetupSession, now: Duration) -> Option<Duration> {
        match self.pending.holder(now) {
            Holder::Browser(held) if held.secret == session.0 => {
                Some(SESSION_IDLE.saturating_sub(now.saturating_sub(held.used)))
            }
            _ => None,
        }
    }

    /// The passkey that the browser of `session` made for `registration` is stored.
    pub(crate) fn recovered(&mut self, session: SetupSession, registration: RegistrationId) {
        self.end();
        self.recovered = Some((session, registration));
    }

    /// Whether the last passkey that was stored is the one that the browser of `session` made for `registration`. Two
    /// tabs of a browser are one session, and each may have made a passkey.
    pub(crate) fn has_recovered(
        &self,
        session: SetupSession,
        registration: RegistrationId,
    ) -> bool {
        self.recovered == Some((session, registration))
    }

    /// Whoever has the token, or brought it, makes no passkey any more.
    pub(crate) fn end(&mut self) {
        self.pending.replace(Holder::Nobody, Over::Expired);
        self.made_at = None;
    }

    /// Where the last token stands, if no passkey came of it.
    pub(crate) fn status(&mut self, now: Duration) -> Option<AdminTokenStatus> {
        let state = match self.pending.holder(now) {
            Holder::Nobody => AdminTokenState::Over,
            Holder::Bearer(_) => AdminTokenState::Waiting,
            Holder::Browser(_) => AdminTokenState::InUse,
        };
        self.made_at
            .map(|made_at| AdminTokenStatus { made_at, state })
    }
}
