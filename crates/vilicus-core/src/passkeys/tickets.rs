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

/// The most tickets of one session that are remembered, those that are used or over with them. The oldest goes for
/// another. `[ASSUMPTION]`: a member looks at fewer at once, and goes back to fewer.
pub(super) const TICKETS_OF_ONE_SESSION: usize = 64;

/// The domain of the hash of a ticket, which the digest starts with.
const TICKET_DOMAIN: &[u8] = b"vilicus/v1/content-ticket";

struct Given {
    hash: [u8; SHA256_LEN],
    session: SessionHandle,
    id: Id,
    at: Duration,
    is_used: bool,
}

/// What a ticket is worth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Taken {
    /// It was good, and is used up.
    Good,
    /// This session had it for this record, and it is used, or too old.
    Over,
    /// It is none that this session had for this record, or one that was forgotten.
    Unknown,
}

fn hash_of(ticket: &ContentTicket) -> [u8; SHA256_LEN] {
    sha256(&[TICKET_DOMAIN, ticket.as_bytes()].concat())
}

/// The tickets that were given in the sessions that last. `now` is always of the monotonic clock of the sessions.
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
            is_used: false,
        });
        Ok(ticket)
    }

    /// What `ticket` is worth for the record `id` in `session`. If it is good, it is used up.
    pub(super) fn take(
        &mut self,
        ticket: &ContentTicket,
        session: SessionHandle,
        id: Id,
        now: Duration,
    ) -> Taken {
        // A hash of the ticket: how long a comparison takes says nothing of one that would match.
        let hash = hash_of(ticket);
        let is_it =
            |given: &Given| given.hash == hash && given.session == session && given.id == id;
        let Some(given) = self.0.iter_mut().find(|given| is_it(given)) else {
            return Taken::Unknown;
        };
        if given.is_used || now.saturating_sub(given.at) >= CONTENT_TICKET_LIFETIME {
            return Taken::Over;
        }
        given.is_used = true;
        Taken::Good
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
