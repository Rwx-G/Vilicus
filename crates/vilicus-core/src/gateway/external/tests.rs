//! Story 7.6: the way in to external content refuses whoever may not see it.

use std::cell::Cell;

use vilicus_types::UtcMillis;

use super::*;
use crate::passkeys::access::tests::Core;
use crate::record::tests_call::{ella, noe};

fn id() -> Id {
    Id::new_v7(UtcMillis::UNIX_EPOCH, [9; 10]).expect("an id")
}

/// What a record in `partition` has, of which the module left something out.
fn found(partition: Partition) -> Found {
    Found {
        partition,
        html: "<p>".to_owned(),
        is_cut: true,
    }
}

/// What `session` gets of a record that is in `partition`, and whether the record was looked for.
fn asked(
    core: &Core,
    session: &SessionSecret,
    partition: Option<Partition>,
) -> (Result<ExternalContent, ApiError>, bool) {
    let was_looked_for = Cell::new(false);
    let find = async |asked| {
        was_looked_for.set(true);
        assert_eq!(asked, id());
        partition.map(found)
    };
    let given = core.wait(content_of(&core.access, session, id(), find));
    (given, was_looked_for.get())
}

/// The session is ella's.
#[test]
fn a_member_sees_what_is_in_their_own_partition_and_nothing_else() {
    let (core, session) = Core::with_a_session("external-own");
    let own = Some(Partition::Member(ella()));
    let content = ExternalContent {
        member: ella(),
        html: "<p>".to_owned(),
        is_cut: true,
    };
    assert_eq!(asked(&core, &session, own), (Ok(content), true));
    // Another member's is told as one that does not exist.
    for partition in [
        None,
        Some(Partition::Member(noe())),
        Some(Partition::Household),
        Some(Partition::Home),
    ] {
        let refused = (Err(ApiError::NotFound), true);
        assert_eq!(asked(&core, &session, partition), refused, "{partition:?}");
    }
}

#[test]
fn nothing_is_looked_for_without_a_session_that_lasts() {
    let (core, session) = Core::with_a_session("external-ended");
    let own = Some(Partition::Member(ella()));
    let refused = (Err(ApiError::SessionEnded), false);
    let unknown = SessionSecret::from_bytes([1; 16]);
    assert_eq!(asked(&core, &unknown, own), refused);
    core.wait(core.access.logout(&session));
    assert_eq!(asked(&core, &session, own), refused);
}

#[test]
fn a_session_that_ends_while_the_record_is_read_gets_nothing() {
    let (core, session) = Core::with_a_session("external-meanwhile");
    let find = async |_| {
        assert_eq!(core.access.end_sessions_of(ella()), 1);
        Some(found(Partition::Member(ella())))
    };
    let given = core.wait(content_of(&core.access, &session, id(), find));
    assert_eq!(given, Err(ApiError::SessionEnded));
}
