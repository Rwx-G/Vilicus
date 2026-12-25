//! Who may see the external content of a record (D139, D182, D183; spine AD-19).
//!
//! The id says which record, and nothing of who asks. That is for [`Admitted`] to say: a request that a device signed,
//! or that of a frame with a ticket, and nothing is looked for without one. A record that its member may not see is
//! refused as one that does not exist: whoever has an id learns nothing by trying it.

use vilicus_proto::client::ApiError;
use vilicus_proto::gateway::{ExternalContent, TicketedContent};
use vilicus_types::{Id, Partition};

use crate::passkeys::access::{Access, Admitted};

/// The external content of a record, as [`ExternalContent`] has it.
pub(super) struct Found {
    pub(super) html: String,
    pub(super) is_cut: bool,
}

/// The external content of the record `id`, which `find` looks for in the partition it is given: that of the member
/// whose request `by` let in, and no other. So it says of a record in another one what it says of none, and in the same
/// time. Which members see a record of the household is for the story with the first one to say.
pub(super) async fn content_of(
    access: &Access,
    by: &Admitted,
    id: Id,
    find: impl AsyncFnOnce(Partition, Id) -> Option<Found>,
) -> Result<ExternalContent, ApiError> {
    let member = access.lasting(by)?;
    let found = find(Partition::Member(member), id).await;
    // The session may have ended while the record was read.
    access.lasting(by)?;
    let Found { html, is_cut } = found.ok_or(ApiError::NotFound)?;
    Ok(ExternalContent {
        member,
        html,
        is_cut,
    })
}

/// The same, with a ticket for its frame, which nobody gets for a record they may not see.
pub(super) async fn ticketed(
    access: &Access,
    by: &Admitted,
    id: Id,
    find: impl AsyncFnOnce(Partition, Id) -> Option<Found>,
) -> Result<TicketedContent, ApiError> {
    let content = content_of(access, by, id, find).await?;
    let ticket = access.ticket(by, id)?;
    Ok(TicketedContent { content, ticket })
}

#[cfg(test)]
mod tests;
