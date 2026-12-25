//! How often one address may try the setup code, or a step of the setup (PRD FR-4; Stories 8.2 and 8.3). The Core
//! takes the right code however many wrong ones came before, so that nobody shuts the operator out; what is kept from
//! it here is the work of a flood, from the address that makes it alone.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Tries at once of one address, and the time after which it has one more. `[ASSUMPTION]`: more than a person makes
/// who reads the code wrong.
const TRIES_AT_ONCE: u32 = 10;
const TRY_EVERY: Duration = Duration::from_secs(30);

/// The addresses that are known. An address of IPv6 costs nothing, so there may be more: all are then forgotten, and
/// each has its tries again.
const ADDRESSES: usize = 1024;

/// The tries of each address.
#[derive(Default)]
pub(crate) struct Tries(Mutex<HashMap<IpAddr, Left>>);

struct Left {
    tries: u32,
    /// From when on the next try grows.
    since: Instant,
}

impl Left {
    /// Adds the tries that grew until `now`.
    fn grow(&mut self, now: Instant) {
        let waited = now.saturating_duration_since(self.since);
        let grown = waited.as_secs() / TRY_EVERY.as_secs();
        let grown = u32::try_from(grown).unwrap_or(u32::MAX);
        self.tries = self.tries.saturating_add(grown).min(TRIES_AT_ONCE);
        self.since = if self.tries == TRIES_AT_ONCE {
            now
        } else {
            self.since + TRY_EVERY * grown
        };
    }
}

impl Tries {
    /// Takes one try of the client at the address `peer`, if it has one left at `now`.
    pub(crate) fn take(&self, peer: IpAddr, now: Instant) -> bool {
        let mut known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if known.len() >= ADDRESSES && !known.contains_key(&peer) {
            known.clear();
        }
        let left = known.entry(peer).or_insert(Left {
            tries: TRIES_AT_ONCE,
            since: now,
        });
        left.grow(now);
        let has_one = left.tries > 0;
        left.tries = left.tries.saturating_sub(1);
        has_one
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(last: u32) -> IpAddr {
        IpAddr::from((0x0a00_0000 + last).to_be_bytes())
    }

    fn taken(tries: &Tries, peer: IpAddr, now: Instant) -> usize {
        (0..100).filter(|_| tries.take(peer, now)).count()
    }

    #[test]
    fn an_address_has_so_many_tries_and_takes_none_of_another() {
        let (tries, now) = (Tries::default(), Instant::now());
        let at_once = TRIES_AT_ONCE as usize;
        assert_eq!(taken(&tries, address(1), now), at_once);
        assert_eq!(taken(&tries, address(2), now), at_once);
        let almost = TRY_EVERY - Duration::from_millis(1);
        assert_eq!(taken(&tries, address(1), now + almost), 0);
        assert_eq!(taken(&tries, address(1), now + TRY_EVERY), 1);
        // What was waited beyond a whole try is not lost.
        let later = now + TRY_EVERY * 3 + almost;
        assert_eq!(taken(&tries, address(1), later), 2);
        assert_eq!(taken(&tries, address(1), now + TRY_EVERY * 4), 1);
        let long = now + TRY_EVERY * 1000;
        assert_eq!(taken(&tries, address(1), long), at_once);
    }

    #[test]
    fn the_addresses_that_are_known_have_a_bound() {
        let (tries, now) = (Tries::default(), Instant::now());
        for last in 0..3 * u32::try_from(ADDRESSES).expect("small") {
            assert!(tries.take(address(last), now));
            assert!(tries.0.lock().expect("known").len() <= ADDRESSES);
        }
    }
}
