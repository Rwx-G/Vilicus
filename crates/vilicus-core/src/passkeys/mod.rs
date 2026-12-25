//! Passkeys (FR-10, AD-8, D183; Story 7.6): who logs in, and which action a member confirms.
//!
//! - [`ceremony`]: whether what a browser hands back is a registration or an assertion for this instance and this
//!   challenge.
//! - [`access`]: the ceremonies of the running Core, its sessions and its audit entries.
//! - [`step_up`]: the requests a member confirms.

use std::time::Duration;

use vilicus_types::{PASSKEY_CEREMONY_SLACK, PASSKEY_PROMPT_TIMEOUT};

pub mod access;
pub mod ceremony;
mod sessions;
#[cfg(test)]
pub(crate) mod soft_authenticator;
pub mod step_up;

/// How long the Core waits for the end of a ceremony it began, of each kind.
pub(crate) const CEREMONY_LIFETIME: Duration =
    PASSKEY_PROMPT_TIMEOUT.saturating_add(PASSKEY_CEREMONY_SLACK);
