//! Passkeys (FR-10, AD-8; Story 7.6): who logs in, and which action a member confirms.
//!
//! - [`ceremony`]: whether what a browser hands back is a registration or an assertion for this instance and this
//!   challenge.

pub mod ceremony;
#[cfg(test)]
pub(crate) mod soft_authenticator;
