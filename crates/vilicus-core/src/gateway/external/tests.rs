//! Story 7.6: the way in to external content refuses whoever may not see it.

use std::cell::Cell;

use vilicus_proto::session::SessionSecret;
use vilicus_types::UtcMillis;

use super::*;
use crate::passkeys::access::tests::Core;
use crate::record::tests_call::{ella, noe};

fn id() -> Id {
    Id::new_v7(UtcMillis::UNIX_EPOCH, [9; 10]).expect("an id")
}

/// What a record has, of which the module left something out.
fn found() -> Found {
    Found {
        html: "<p>".to_owned(),
        is_cut: true,
    }
}

/// What `session` gets of a record that is in `partition`, and where the record was looked for.
fn asked(
    core: &Core,
    session: &SessionSecret,
    partition: Option<Partition>,
) -> (Result<ExternalContent, ApiError>, Option<Partition>) {
    let looked_in = Cell::new(None);
    let find = async |place, asked| {
        looked_in.set(Some(place));
        assert_eq!(asked, id());
        (partition == Some(place)).then(found)
    };
    let given = core.wait(async {
        let by = core.access.admitted_for_tests(session)?;
        content_of(&core.access, &by, id(), find).await
    });
    (given, looked_in.get())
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
    assert_eq!(asked(&core, &session, own), (Ok(content), own));
    // Another member's is told as one that does not exist.
    for partition in [
        None,
        Some(Partition::Member(noe())),
        Some(Partition::Household),
        Some(Partition::Home),
    ] {
        let refused = (Err(ApiError::NotFound), own);
        assert_eq!(asked(&core, &session, partition), refused, "{partition:?}");
    }
}

/// The ticket of a frame is given with the content, for a record its member sees, and lets that frame in.
#[test]
fn a_ticket_goes_with_what_the_member_may_see() {
    let (core, session) = Core::with_a_session("external-ticket");
    let by = core.access.admitted_for_tests(&session).expect("lasts");
    let given = |partition| {
        let find = async |place, _| (partition == place).then(found);
        core.wait(ticketed(&core.access, &by, id(), find))
    };
    assert_eq!(given(Partition::Member(noe())), Err(ApiError::NotFound));
    let given = given(Partition::Member(ella())).expect("their own");
    assert_eq!(
        (given.content.member, given.content.html),
        (ella(), found().html)
    );
    let frame = core.access.admit_frame(&session, id(), &given.ticket);
    assert_eq!(frame.expect("let in").member(), ella());
}

#[test]
fn nothing_is_looked_for_without_a_session_that_lasts() {
    let (core, session) = Core::with_a_session("external-ended");
    let own = Some(Partition::Member(ella()));
    let refused = (Err(ApiError::SessionEnded), None);
    let unknown = SessionSecret::from_bytes([1; 16]);
    assert_eq!(asked(&core, &unknown, own), refused);
    core.logout(&session);
    assert_eq!(asked(&core, &session, own), refused);
}

#[test]
fn a_session_that_ends_while_the_record_is_read_gets_nothing() {
    let (core, session) = Core::with_a_session("external-meanwhile");
    let find = async |_, _| {
        assert_eq!(core.access.end_sessions_of(ella()), 1);
        Some(found())
    };
    let by = core.access.admitted_for_tests(&session).expect("lasts");
    let given = core.wait(content_of(&core.access, &by, id(), find));
    assert_eq!(given, Err(ApiError::SessionEnded));
}
