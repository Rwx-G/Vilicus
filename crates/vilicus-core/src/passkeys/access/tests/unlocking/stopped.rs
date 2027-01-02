//! Story 10.9, AC4: the kill switch ends every unlock window, and bars none that is opened after.

use super::*;
use crate::passkeys::access::kill_switch::{Triggered, TriggeredBy};

impl Home {
    pub(super) fn triggers(&self) -> Triggered {
        let by = TriggeredBy::Member(self.ella.member);
        let core = self.core();
        core.wait(core.access.trigger_kill_switch(by))
    }
}

/// The member stays signed in and is locked at once, and unlocks again while it holds: people go on.
#[test]
fn everybody_is_locked_and_unlocks_again() {
    let _alone = alone();
    let home = Home::locked("stopped-locks");
    home.unlock(PASSPHRASE, HOUR).expect("unlocked");
    home.wizard.has_partitions(home.ella.member, true);
    assert_eq!(home.triggers(), Triggered::Recorded);
    assert_eq!(home.minutes(), None);
    home.wizard.has_partitions(home.ella.member, false);
    let ended = |action: &str| action == "member.unlock_ended";
    home.wizard.entries_like(home.ella.member, ended, 1);
    assert_eq!(home.unlock(PASSPHRASE, HOUR), Ok(Some(HOUR)));
    assert!(home.core().access.tokens().stopped().is_some());
}

/// An unlock whose passphrase was typed before opens nothing after.
#[test]
fn an_unlock_that_was_under_way_opens_nothing() {
    let _alone = alone();
    let home = Home::locked("stopped-under-way");
    let unlocked = home.unlock_while(&home.session, || {
        home.triggers();
    });
    assert_eq!(unlocked.map(drop), Err(ApiError::LockedMeanwhile));
    assert_eq!(home.minutes(), None);
}
