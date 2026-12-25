//! The tokens that acknowledge an alert (D75, D135).
//!
//! A member who opens an alert in a signed-in client is given one there, and gives it back to say that they saw it. No
//! notification carries one. It is good once, for this alert and from this member. They are in memory alone: after a
//! restart of the Core the member opens the alert again, and an alert that was not acknowledged only makes a wait
//! longer.

use std::collections::HashMap;
use std::time::Duration;

use vilicus_crypto::{CryptoError, os_random, sha256};
use vilicus_storage::AlertId;
use vilicus_types::{Id, SHA256_LEN};

/// 128 random bits.
pub const ALERT_TOKEN_LEN: usize = 16;

/// How many tokens that they do not have a member may give back in [`WINDOW`]. `[ASSUMPTION]`.
pub const ATTEMPTS: usize = 10;

/// `[ASSUMPTION]`.
pub const WINDOW: Duration = Duration::from_secs(60 * 60);

/// The most alerts of a member with a token. The oldest token goes for another. `[ASSUMPTION]`.
const OPEN_ALERTS: usize = 32;

/// The domain of the hash of a token, which the digest starts with.
const TOKEN_DOMAIN: &[u8] = b"vilicus/v1/alert-token";

/// Why an alert is not acknowledged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotAcknowledged {
    /// The member has no such token, or gave it back already.
    NoSuchToken,
    /// Too many that they do not have were given back.
    TooMany,
}

#[derive(Default)]
struct OfMember {
    /// The alerts they opened, with the hash of the token of each, the oldest first.
    open: Vec<(AlertId, [u8; SHA256_LEN])>,
    /// When they gave back a token that they do not have.
    attempts: Vec<Duration>,
}

/// The tokens that were given. `now` is always of the monotonic clock.
#[derive(Default)]
pub struct AlertTokens(HashMap<Id, OfMember>);

fn hash_of(token: &[u8; ALERT_TOKEN_LEN]) -> [u8; SHA256_LEN] {
    sha256(&[TOKEN_DOMAIN, token].concat())
}

impl AlertTokens {
    /// Gives `member`, who opened `alert`, a token for it. The one they had for it is good no more.
    pub fn give(
        &mut self,
        member: Id,
        alert: AlertId,
    ) -> Result<[u8; ALERT_TOKEN_LEN], CryptoError> {
        let mut token = [0; ALERT_TOKEN_LEN];
        os_random(&mut token)?;
        let open = &mut self.0.entry(member).or_default().open;
        open.retain(|(of, _)| *of != alert);
        if open.len() >= OPEN_ALERTS {
            open.remove(0);
        }
        open.push((alert, hash_of(&token)));
        Ok(token)
    }

    /// Takes `token` back from `member`, and says which alert they acknowledge with it.
    pub fn redeem(
        &mut self,
        member: Id,
        token: &[u8; ALERT_TOKEN_LEN],
        now: Duration,
    ) -> Result<AlertId, NotAcknowledged> {
        let of_member = self.0.entry(member).or_default();
        of_member
            .attempts
            .retain(|at| now.saturating_sub(*at) < WINDOW);
        if of_member.attempts.len() >= ATTEMPTS {
            return Err(NotAcknowledged::TooMany);
        }
        // A hash of the token: how long a comparison takes says nothing of one that would match.
        let hash = hash_of(token);
        let found = of_member.open.iter().position(|(_, of)| *of == hash);
        let Some(found) = found else {
            of_member.attempts.push(now);
            return Err(NotAcknowledged::NoSuchToken);
        };
        Ok(of_member.open.remove(found).0)
    }
}

#[cfg(test)]
mod tests {
    use vilicus_storage::AlertId;

    use super::*;
    use crate::record::tests_call::{ella, noe};

    const NOW: Duration = Duration::from_secs(1);

    fn alert(number: i64) -> AlertId {
        AlertId::from_i64(number)
    }

    #[test]
    fn a_token_is_good_once_and_for_its_member_alone() {
        let mut tokens = AlertTokens::default();
        let token = tokens.give(ella(), alert(1)).expect("given");
        let other = tokens.give(ella(), alert(2)).expect("given");
        assert_ne!(token, other);
        let of_noe = tokens.redeem(noe(), &token, NOW);
        assert_eq!(of_noe, Err(NotAcknowledged::NoSuchToken));
        assert_eq!(tokens.redeem(ella(), &token, NOW), Ok(alert(1)));
        let again = tokens.redeem(ella(), &token, NOW);
        assert_eq!(again, Err(NotAcknowledged::NoSuchToken));
        assert_eq!(tokens.redeem(ella(), &other, NOW), Ok(alert(2)));
    }

    #[test]
    fn an_alert_that_is_opened_again_has_its_new_token_alone() {
        let mut tokens = AlertTokens::default();
        let old = tokens.give(ella(), alert(1)).expect("given");
        let new = tokens.give(ella(), alert(1)).expect("given");
        let refused = tokens.redeem(ella(), &old, NOW);
        assert_eq!(refused, Err(NotAcknowledged::NoSuchToken));
        assert_eq!(tokens.redeem(ella(), &new, NOW), Ok(alert(1)));
    }

    #[test]
    fn the_wrong_tokens_a_member_gives_back_are_counted() {
        let mut tokens = AlertTokens::default();
        // Those that are good do not count: whoever comes back to many alerts opens them all.
        for number in 0..=ATTEMPTS {
            let number = alert(i64::try_from(number).expect("small"));
            let token = tokens.give(ella(), number).expect("given");
            assert_eq!(tokens.redeem(ella(), &token, NOW), Ok(number));
        }
        let token = tokens.give(ella(), alert(1)).expect("given");
        for _ in 0..ATTEMPTS {
            let refused = tokens.redeem(ella(), &[0; ALERT_TOKEN_LEN], NOW);
            assert_eq!(refused, Err(NotAcknowledged::NoSuchToken));
        }
        let refused = tokens.redeem(ella(), &token, NOW);
        assert_eq!(refused, Err(NotAcknowledged::TooMany));
        let of_noe = tokens.give(noe(), alert(1)).expect("given");
        assert_eq!(tokens.redeem(noe(), &of_noe, NOW), Ok(alert(1)));
        assert_eq!(tokens.redeem(ella(), &token, NOW + WINDOW), Ok(alert(1)));
    }

    #[test]
    fn the_oldest_token_of_a_member_goes_for_another() {
        let mut tokens = AlertTokens::default();
        let first = tokens.give(ella(), alert(0)).expect("given");
        let mut last = first;
        for number in 1..=OPEN_ALERTS {
            let number = i64::try_from(number).expect("small");
            last = tokens.give(ella(), alert(number)).expect("given");
        }
        let refused = tokens.redeem(ella(), &first, NOW);
        assert_eq!(refused, Err(NotAcknowledged::NoSuchToken));
        assert!(tokens.redeem(ella(), &last, NOW).is_ok());
    }
}
