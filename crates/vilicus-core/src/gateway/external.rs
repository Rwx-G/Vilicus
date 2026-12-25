//! Who may see the external content of a record (D139, D182, D183; spine AD-19).
//!
//! The id says which record, and nothing of who asks. The session says that, so it is looked at first, and nothing is
//! looked for without one. A record that its member may not see is refused as one that does not exist: whoever has an
//! id learns nothing by trying it.

use vilicus_proto::client::ApiError;
use vilicus_proto::gateway::ExternalContent;
use vilicus_proto::session::SessionSecret;
use vilicus_types::{Id, Partition};

use crate::passkeys::access::Access;

/// The external content of a record, as [`ExternalContent`] has it, and the partition the record is in.
pub(super) struct Found {
    pub(super) partition: Partition,
    pub(super) html: String,
    pub(super) is_cut: bool,
}

/// The external content of the record `id`, which `find` looks for, as far as the member of `session` may see it: in
/// their own partition alone. Which members see a record of the household is for the story with the first one to say.
/// It is no use of the session, whose end does not move.
pub(super) async fn content_of(
    access: &Access,
    session: &SessionSecret,
    id: Id,
    find: impl AsyncFnOnce(Id) -> Option<Found>,
) -> Result<ExternalContent, ApiError> {
    access.session(session)?;
    let found = find(id).await;
    // Again, since it may have ended while the record was read.
    let member = access.session(session)?.member;
    let found = found.filter(|found| found.partition == Partition::Member(member));
    let found = found.ok_or(ApiError::NotFound)?;
    Ok(ExternalContent {
        member,
        html: found.html,
        is_cut: found.is_cut,
    })
}

#[cfg(test)]
mod tests;
