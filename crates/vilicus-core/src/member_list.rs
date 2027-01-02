//! The members as the instance admin sees them (FR-50, D5, D214; Story 11.8).
//!
//! The instance admin runs the instance and has no key of anybody: what they are told of a member is the name that the
//! member chose for the others, whether their data is unlocked now, whether they are suspended, and whether
//! they were added and wait to be admitted (D204). There is no time in it, so it says neither when somebody unlocked nor until when. It names no partition, no device and no passkey.

use vilicus_proto::client::{ApiError, ListedMember, MemberList};

use crate::instance_admin;
use crate::passkeys::access::{Access, Admitted};

/// The members, for the instance admin, whose pages learn of each change from then on.
pub(crate) async fn list(access: &Access, by: &Admitted) -> Result<MemberList, ApiError> {
    let (told, admin) = (access.clone(), by.member());
    let read = instance_admin::read(access, by, move |tables| {
        told.member_list_is_read_by(admin);
        let (suspended, additions) = (tables.suspended_members()?, tables.additions()?);
        // Whoever was refused is no member any more, though their keys are still to go (D212).
        let is_refused = |id| {
            additions
                .iter()
                .any(|added| added.member == id && added.refused.is_some())
        };
        let members = tables
            .members()?
            .into_iter()
            .filter(|row| !is_refused(row.id));
        // A suspension locks its member in a transaction too, so none is half done here.
        let members = members.map(|row| ListedMember {
            is_unlocked: told.household().left(row.id).is_some(),
            is_suspended: suspended.contains(&row.id),
            is_waiting: additions.iter().any(|added| added.member == row.id),
            name: row.name,
        });
        Ok(MemberList {
            members: members.collect(),
        })
    });
    read.await
}
