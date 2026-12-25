//! The tickets of external content (D184; Story 7.7).
//!
//! The frame of the content is on an origin of its own, and the browser makes its request: it has the cookie, and
//! nothing can sign it. So a signed request for the same record is given a ticket, which the address of the frame has.
//! It is good once, for this record, in this session and for [`CONTENT_TICKET_LIFETIME`]. Whoever has the cookie
//! alone has none.

use std::time::Duration;

use vilicus_crypto::{CryptoError, os_random, sha256};
use vilicus_proto::gateway::{CONTENT_TICKET_LEN, ContentTicket};
use vilicus_types::{CONTENT_TICKET_LIFETIME, Id, SHA256_LEN};

use super::sessions::SessionHandle;

/// The most tickets of one session. The oldest goes for another. `[ASSUMPTION]`: a member looks at fewer at once.
pub(super) const TICKETS_OF_ONE_SESSION: usize = 8;

/// The domain of the hash of a ticket, which the digest starts with.
const TICKET_DOMAIN: &[u8] = b"vilicus/v1/content-ticket";

struct Given {
    hash: [u8; SHA256_LEN],
    session: SessionHandle,
    id: Id,
    at: Duration,
}

fn hash_of(ticket: &ContentTicket) -> [u8; SHA256_LEN] {
    sha256(&[TICKET_DOMAIN, ticket.as_bytes()].concat())
}

/// Every ticket that was not used. `now` is always of the monotonic clock of the sessions.
#[derive(Default)]
pub(super) struct Tickets(Vec<Given>);

impl Tickets {
    /// Gives one for the record `id` in `session`.
    pub(super) fn give(
        &mut self,
        session: SessionHandle,
        id: Id,
        now: Duration,
    ) -> Result<ContentTicket, CryptoError> {
        let mut ticket = [0; CONTENT_TICKET_LEN];
        os_random(&mut ticket)?;
        let ticket = ContentTicket::from_bytes(ticket);
        self.forget_old(now);
        let of_session = |given: &Given| given.session == session;
        if self.0.iter().filter(|given| of_session(given)).count() >= TICKETS_OF_ONE_SESSION
            && let Some(oldest) = self.0.iter().position(of_session)
        {
            self.0.remove(oldest);
        }
        self.0.push(Given {
            hash: hash_of(&ticket),
            session,
            id,
            at: now,
        });
        Ok(ticket)
    }

    /// Whether `ticket` is good for the record `id` in `session`, for which it is used up.
    pub(super) fn take(
        &mut self,
        ticket: &ContentTicket,
        session: SessionHandle,
        id: Id,
        now: Duration,
    ) -> bool {
        self.forget_old(now);
        // A hash of the ticket: how long a comparison takes says nothing of one that would match.
        let hash = hash_of(ticket);
        let is_it =
            |given: &Given| given.hash == hash && given.session == session && given.id == id;
        let place = self.0.iter().position(is_it);
        place.map(|place| self.0.remove(place)).is_some()
    }

    fn forget_old(&mut self, now: Duration) {
        self.0
            .retain(|given| now.saturating_sub(given.at) < CONTENT_TICKET_LIFETIME);
    }

    /// Forgets those of the sessions that `lasts` does not hold for.
    pub(super) fn keep_of(&mut self, lasts: impl Fn(&SessionHandle) -> bool) {
        self.0.retain(|given| lasts(&given.session));
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.0.len()
    }
}
