//! When a recipient may be pushed something.
//!
//! What a push says is the same for all alerts of a severity, so one tells of everything that waits, and a push that
//! is held back loses nothing: it makes the next one tell of more. The limits only say when that is.
//!
//! - One alert is pushed again [`AGAIN`] after its last push at the earliest, however often it is raised. While no
//!   answer of the server comes, the first [`UNANSWERED_AT_ONCE`] pushes do not wait for that.
//! - Alerts about security: the first [`SECURITY_AT_ONCE`] of an hour go at once, and one goes every [`SPACING`]
//!   after them. So no flood delays one by more than that.
//! - The others: [`ORDINARY_AN_HOUR`] in an hour, which take no place of the first ones.
//!
//! Together that is never more than [`NOTIFICATIONS_AN_HOUR`]. The times are those of the wall clock, since a Core that
//! restarts again and again must not start over. One from the future counts for nothing: a clock that was put back
//! lets an alert out early, and keeps none in.

use std::time::Duration;

use vilicus_types::UtcMillis;

use super::Severity;

/// The cap on the notifications of a member (I11, `doc/capability-matrix.md` section 11).
pub const NOTIFICATIONS_AN_HOUR: usize = 10;

const HOUR: Duration = Duration::from_secs(60 * 60);

/// The time between two pushes of one alert.
pub(super) const AGAIN: Duration = HOUR;

/// Pushes of one alert that go one after the other for want of an answer. An answer is lost by chance once or twice; a
/// server that never gives one may show each push. `[ASSUMPTION]`.
pub(super) const UNANSWERED_AT_ONCE: u32 = 3;

/// `[ASSUMPTION]`.
pub(super) const SECURITY_AT_ONCE: usize = 2;

/// `[ASSUMPTION]`.
pub(super) const SPACING: Duration = Duration::from_secs(10 * 60);

/// `[ASSUMPTION]`.
pub(super) const ORDINARY_AN_HOUR: usize = 3;

const _: () = {
    let spaced = (HOUR.as_secs() / SPACING.as_secs()) as usize - 1;
    assert!(SECURITY_AT_ONCE + spaced + ORDINARY_AN_HOUR <= NOTIFICATIONS_AN_HOUR);
};

/// A push that was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Past {
    pub(super) severity: Severity,
    pub(super) at: UtcMillis,
}

/// Whether `at` is less than `within` before `now`.
pub(super) fn is_recent(at: UtcMillis, now: UtcMillis, within: Duration) -> bool {
    let ago = now.as_millis().checked_sub(at.as_millis());
    ago.and_then(|ago| u64::try_from(ago).ok())
        .is_some_and(|ago| u128::from(ago) < within.as_millis())
}

/// Whether `at` still counts for a limit.
pub(super) fn counts(at: UtcMillis, now: UtcMillis) -> bool {
    is_recent(at, now, HOUR)
}

/// Whether something of `severity` may be pushed now, after `past`.
pub(super) fn may_push(severity: Severity, past: &[Past], now: UtcMillis) -> bool {
    let of_it = || {
        past.iter()
            .filter(|one| one.severity == severity && counts(one.at, now))
    };
    match severity {
        Severity::Ordinary => of_it().count() < ORDINARY_AN_HOUR,
        Severity::Security => {
            of_it().count() < SECURITY_AT_ONCE
                || !of_it().any(|one| is_recent(one.at, now, SPACING))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(minute: i64) -> UtcMillis {
        UtcMillis::from_millis(minute * 60_000).expect("a time")
    }

    /// What is pushed when something of each of `severities` waits at each minute of `minutes`.
    fn flood(severities: &[Severity], minutes: i64) -> Vec<Past> {
        let mut past: Vec<Past> = Vec::new();
        for minute in 0..minutes {
            for &severity in severities {
                if may_push(severity, &past, at(minute)) {
                    past.push(Past {
                        severity,
                        at: at(minute),
                    });
                }
            }
        }
        past
    }

    #[test]
    fn a_flood_never_passes_the_cap_in_any_hour() {
        let past = flood(&[Severity::Ordinary, Severity::Security], 600);
        for start in 0..600 {
            let in_hour = |one: &&Past| (at(start)..at(start + 60)).contains(&one.at);
            let count = past.iter().filter(in_hour).count();
            assert!(count <= NOTIFICATIONS_AN_HOUR, "{count} from {start}");
        }
    }

    /// However many alerts there are, one about security waits for the spacing at most.
    #[test]
    fn a_flood_holds_an_alert_about_security_for_ten_minutes_at_most() {
        let past = flood(&[Severity::Ordinary, Severity::Security], 600);
        let security: Vec<i64> = past
            .iter()
            .filter(|one| one.severity == Severity::Security)
            .map(|one| one.at.as_millis() / 60_000)
            .collect();
        assert_eq!(security[..3], [0, 1, 11]);
        assert!(security.windows(2).all(|two| two[1] - two[0] <= 10));
    }

    #[test]
    fn what_is_not_about_security_takes_no_place_of_what_is() {
        let past = flood(&[Severity::Ordinary], 30);
        assert_eq!(past.len(), ORDINARY_AN_HOUR);
        assert!(may_push(Severity::Security, &past, at(30)));
        assert!(!may_push(Severity::Ordinary, &past, at(30)));
        assert!(may_push(Severity::Ordinary, &past, at(60)));
    }

    /// A clock that was put back, by a minute or by a year, keeps nothing in.
    #[test]
    fn a_push_of_the_future_counts_for_nothing() {
        let past = flood(&[Severity::Security], 600);
        assert!(!may_push(Severity::Security, &past, at(592)));
        assert!(may_push(Severity::Security, &past, at(-1)));
        assert!(!is_recent(at(1), at(0), HOUR));
        assert!(is_recent(at(0), at(0), HOUR));
        assert!(!is_recent(at(0), at(60), HOUR));
    }
}
