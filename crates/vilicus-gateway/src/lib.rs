//! The Vilicus Gateway: TLS termination, the static web client and the relay of client requests
//! to the Core over its Unix socket.
//!
//! An untrusted adapter that holds no key of the household and decides nothing the Core does not re-check; it
//! sees the Core through `vilicus-proto` only (`doc/architecture-spine.md`, AD-1, AD-3 and
//! AD-19). Unsafe code is allowed here only to take the socket-activated listeners (D140), per
//! block and with a `// SAFETY:` comment.
//!
//! systemd opens its sockets and passes them ([`run`]); the process has no address family but Unix sockets.
//! [`socket_units`] says what those sockets listen on.

mod activation;
mod address;
mod api;
mod certificate;
mod changes;
mod client;
mod content;
mod cookie;
mod external;
mod host;
mod http;
mod listener;
mod log;
mod pages;
mod process;
mod server;
mod signature;
pub mod socket_units;
mod tls;
mod tries;

#[cfg(test)]
mod test_support;

pub use client::REQUESTS_AT_ONCE;
#[cfg(feature = "testing")]
pub use external::check as check_external_html;
pub use process::run;
