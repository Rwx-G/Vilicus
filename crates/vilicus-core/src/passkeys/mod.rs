//! Passkeys and paired devices (FR-10, AD-8, AD-21, D183, D184; Stories 7.6 and 7.7): who logs in and from which
//! device, and which action a member confirms.
//!
//! - [`changes`]: what the page of a session is told that changed (Story 7.8).
//! - [`ceremony`]: whether what a browser hands back is a registration or an assertion for this instance and this
//!   challenge.
//! - [`access`]: the ceremonies of the running Core, its sessions, their signed requests and its audit entries.
//! - [`step_up`]: the requests a member confirms.

use std::time::Duration;

use vilicus_types::{PASSKEY_CEREMONY_SLACK, PASSKEY_PROMPT_TIMEOUT};

pub mod access;
pub mod ceremony;
mod changes;
mod device;
mod sessions;
#[cfg(test)]
pub(crate) mod soft_authenticator;
pub mod step_up;
mod tickets;

pub use changes::Readers;

/// How long the Core waits for the end of a ceremony it began, of each kind.
pub(crate) const CEREMONY_LIFETIME: Duration =
    PASSKEY_PROMPT_TIMEOUT.saturating_add(PASSKEY_CEREMONY_SLACK);
