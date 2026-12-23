//! The Vilicus egress proxy: the only component that reaches the network, with an exact-hostname
//! allowlist per caller and a block on internal addresses (AD-16, D133, D134, D168).
//!
//! An untrusted adapter that holds no key; it sees the Core through `vilicus-proto` only
//! (`doc/architecture-spine.md`, AD-3). It keeps no TCP listener: its callers and the Core reach it on
//! Unix sockets, and are known by their systemd unit.

mod address;
mod budget;
mod callers;
mod control;
mod dial;
mod dns;
mod handshake;
mod household;
mod log;
mod process;
mod proxy;
mod race;
mod refusal;
mod request;
mod rules;
mod sni;
mod stream;
mod target;
mod tunnel;

#[cfg(feature = "testing")]
pub use dns::read_answer;
pub use process::run;
