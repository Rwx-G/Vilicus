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

/// The external content of the record `id`, which `find` looks for in the partition it is given: that of the member
/// of `session`, and no other. So it says of a record in another one what it says of none, and in the same time. Which
/// members see a record of the household is for the story with the first one to say. It is no use of the session, whose
/// end does not move.
pub(super) async fn content_of(
    access: &Access,
    session: &SessionSecret,
    id: Id,
    find: impl AsyncFnOnce(Partition, Id) -> Option<ExternalContent>,
) -> Result<ExternalContent, ApiError> {
    let own = Partition::Member(access.session(session)?.member);
    let found = find(own, id).await;
    // Again, since it may have ended while the record was read.
    access.session(session)?;
    found.ok_or(ApiError::NotFound)
}

#[cfg(test)]
mod tests;
