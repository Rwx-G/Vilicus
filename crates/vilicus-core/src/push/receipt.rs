//! The test of a destination (D105, D188): a push like any other, whose reference the member reads on their phone and
//! types in their signed-in client. It says that the pushes arrive, and opens and acknowledges nothing.

use std::collections::HashMap;
use std::time::Duration;

use tokio::time::Instant;
use vilicus_storage::{AlertRecipient, PushDestinationRow};

use super::DestinationRefused;
use super::text::Reference;

/// How long the reference of a test is good.
pub const TEST_LIFETIME: Duration = Duration::from_secs(10 * 60);

/// How many wrong references end a test. `[ASSUMPTION]`: guessing one of 30^8 in as many tries is hopeless.
pub const WRONG_REFERENCES: u32 = 5;

/// How many tests a recipient may have sent in [`TESTS_WINDOW`]: a test is a notification too. `[ASSUMPTION]`.
pub const TESTS: usize = 5;

/// How many tests a recipient may begin in [`TESTS_WINDOW`], with those that no server took: whoever sets a server up at
/// home meets a few names and certificates that are wrong first. `[ASSUMPTION]`.
pub const TRIES: usize = 30;

/// `[ASSUMPTION]`.
pub const TESTS_WINDOW: Duration = Duration::from_secs(60 * 60);

/// Why a destination is not confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotConfirmed {
    /// Nothing is sent there.
    Destination(DestinationRefused),
    /// Too many tests were begun.
    TooMany,
    /// The server did not take the test, for certain.
    NotSent,
    /// There is no test of this destination, or no more: it is begun anew.
    NoTest,
    /// The reference is another one.
    WrongReference,
    /// `core.db` did not take the destination. The same reference may be given again.
    NotStored,
}

struct Test {
    destination: PushDestinationRow,
    reference: Reference,
    until: Instant,
    wrong: u32,
}

impl Test {
    fn is_of(&self, recipient: AlertRecipient, is_second: bool) -> bool {
        self.destination.recipient == recipient && self.destination.is_second == is_second
    }
}

/// A test that was begun.
struct Begun {
    at: Instant,
    reference: Reference,
    /// No server took it.
    is_unsent: bool,
}

/// The tests that wait for their reference. They are in memory alone: after a restart a test is begun anew.
#[derive(Default)]
pub(super) struct Tests {
    waiting: Vec<Test>,
    begun: HashMap<AlertRecipient, Vec<Begun>>,
}

impl Tests {
    /// Begins a test of `destination`, which ends the last one of the same place.
    pub(super) fn begin(
        &mut self,
        destination: PushDestinationRow,
        reference: Reference,
        now: Instant,
    ) -> Result<(), NotConfirmed> {
        // Whoever began none lately takes no memory: somebody who is not enrolled in the end is one more recipient.
        self.begun.retain(|_, begun| {
            begun.retain(|one| now.duration_since(one.at) < TESTS_WINDOW);
            !begun.is_empty()
        });
        let begun = self.begun.entry(destination.recipient).or_default();
        let sent = begun.iter().filter(|one| !one.is_unsent).count();
        if sent >= TESTS || begun.len() >= TRIES {
            return Err(NotConfirmed::TooMany);
        }
        begun.push(Begun {
            at: now,
            reference,
            is_unsent: false,
        });
        self.end(destination.recipient, destination.is_second);
        self.waiting.push(Test {
            destination,
            reference,
            until: now + TEST_LIFETIME,
            wrong: 0,
        });
        Ok(())
    }

    /// The destination whose test had the reference `typed`.
    pub(super) fn confirm(
        &mut self,
        recipient: AlertRecipient,
        is_second: bool,
        typed: &str,
        now: Instant,
    ) -> Result<PushDestinationRow, NotConfirmed> {
        self.forget_over(now);
        let test = self
            .waiting
            .iter_mut()
            .find(|test| test.is_of(recipient, is_second));
        let test = test.ok_or(NotConfirmed::NoTest)?;
        if test.reference.is_typed(typed) {
            return Ok(test.destination.clone());
        }
        test.wrong += 1;
        if test.wrong >= WRONG_REFERENCES {
            self.end(recipient, is_second);
        }
        Err(NotConfirmed::WrongReference)
    }

    /// Ends the test of a place.
    pub(super) fn end(&mut self, recipient: AlertRecipient, is_second: bool) {
        self.waiting
            .retain(|test| !test.is_of(recipient, is_second));
    }

    /// Ends the test that has `reference`, which no server took: it counts as a try alone.
    pub(super) fn is_unsent(&mut self, reference: Reference) {
        self.waiting.retain(|test| test.reference != reference);
        let mut begun = self.begun.values_mut().flatten();
        if let Some(one) = begun.find(|one| one.reference == reference) {
            one.is_unsent = true;
        }
    }

    /// Where the tests that wait are sent.
    pub(super) fn destinations(&mut self, now: Instant) -> Vec<PushDestinationRow> {
        self.forget_over(now);
        let destinations = self.waiting.iter().map(|test| test.destination.clone());
        destinations.collect()
    }

    fn forget_over(&mut self, now: Instant) {
        self.waiting.retain(|test| now < test.until);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::tests::destination;
    use crate::record::tests_call::ella;

    const ADMIN: AlertRecipient = AlertRecipient::InstanceAdmin;

    fn reference(number: u8) -> Reference {
        Reference::of(&[number; 8]).expect("enough")
    }

    fn begun(now: Instant) -> Tests {
        let mut tests = Tests::default();
        let begun = tests.begin(destination(ADMIN, false), reference(0), now);
        begun.expect("begun");
        tests
    }

    /// AC4: the reference confirms the destination it was sent to, for its recipient, in its place.
    #[test]
    fn a_reference_confirms_the_destination_it_was_sent_to() {
        let now = Instant::now();
        let mut tests = begun(now);
        let member = AlertRecipient::Member(ella());
        for (recipient, is_second) in [(member, false), (ADMIN, true)] {
            let other = tests.confirm(recipient, is_second, "22222222", now);
            assert_eq!(other, Err(NotConfirmed::NoTest));
        }
        for typed in ["22222222", " 2222 2222", "2222-2222"] {
            let confirmed = tests.confirm(ADMIN, false, typed, now);
            assert_eq!(confirmed, Ok(destination(ADMIN, false)));
        }
        tests.end(ADMIN, false);
        let again = tests.confirm(ADMIN, false, "22222222", now);
        assert_eq!(again, Err(NotConfirmed::NoTest));
    }

    #[test]
    fn a_test_ends_after_its_time() {
        let now = Instant::now();
        let mut tests = begun(now);
        let last = now + TEST_LIFETIME - Duration::from_secs(1);
        assert!(tests.confirm(ADMIN, false, "22222222", last).is_ok());
        assert_eq!(tests.destinations(last).len(), 1);
        let late = tests.confirm(ADMIN, false, "22222222", now + TEST_LIFETIME);
        assert_eq!(late, Err(NotConfirmed::NoTest));
        assert!(tests.destinations(now + TEST_LIFETIME).is_empty());
    }

    #[test]
    fn a_test_ends_after_too_many_wrong_references() {
        let now = Instant::now();
        let mut tests = begun(now);
        for _ in 0..WRONG_REFERENCES {
            let wrong = tests.confirm(ADMIN, false, "22222223", now);
            assert_eq!(wrong, Err(NotConfirmed::WrongReference));
        }
        let right = tests.confirm(ADMIN, false, "22222222", now);
        assert_eq!(right, Err(NotConfirmed::NoTest));
    }

    #[test]
    fn a_new_test_ends_the_one_before() {
        let now = Instant::now();
        let mut tests = begun(now);
        let begun = tests.begin(destination(ADMIN, false), reference(1), now);
        begun.expect("begun");
        let old = tests.confirm(ADMIN, false, "22222222", now);
        assert_eq!(old, Err(NotConfirmed::WrongReference));
        assert!(tests.confirm(ADMIN, false, "33333333", now).is_ok());
    }

    #[test]
    fn a_recipient_begins_a_few_tests_in_an_hour() {
        let now = Instant::now();
        let mut tests = Tests::default();
        let mut begin =
            |recipient, now| tests.begin(destination(recipient, false), reference(0), now);
        for _ in 0..TESTS {
            assert_eq!(begin(ADMIN, now), Ok(()));
        }
        assert_eq!(begin(ADMIN, now), Err(NotConfirmed::TooMany));
        assert_eq!(begin(AlertRecipient::Member(ella()), now), Ok(()));
        assert_eq!(begin(ADMIN, now + TESTS_WINDOW), Ok(()));
    }

    /// Somebody who sets a server up is not kept from its first good test by those that never left.
    #[test]
    fn a_test_that_no_server_took_is_a_try_alone() {
        let now = Instant::now();
        let mut tests = Tests::default();
        for number in 0..TRIES - TESTS {
            let number = reference(u8::try_from(number).expect("small"));
            let begun = tests.begin(destination(ADMIN, false), number, now);
            assert_eq!(begun, Ok(()));
            tests.is_unsent(number);
        }
        let mut sent = |now| tests.begin(destination(ADMIN, false), reference(200), now);
        for _ in 0..TESTS {
            assert_eq!(sent(now), Ok(()));
        }
        assert_eq!(sent(now), Err(NotConfirmed::TooMany));
        assert_eq!(sent(now + TESTS_WINDOW), Ok(()));

        // And they have an end of their own.
        let mut tests = Tests::default();
        for number in 0..TRIES {
            let number = reference(u8::try_from(number).expect("small"));
            let begun = tests.begin(destination(ADMIN, false), number, now);
            assert_eq!(begun, Ok(()));
            tests.is_unsent(number);
        }
        let more = tests.begin(destination(ADMIN, false), reference(200), now);
        assert_eq!(more, Err(NotConfirmed::TooMany));
    }
}
