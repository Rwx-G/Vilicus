//! The Vilicus egress proxy: the only component that reaches the network, with an
//! exact-hostname allowlist per caller and a block on internal addresses.
//!
//! An untrusted adapter that holds no key; it sees the Core through `vilicus-proto` only
//! (`doc/architecture-spine.md`, AD-3 and AD-16).

use std::io::Write;

/// Runs the egress proxy role: for now it says that the role is not built, and waits to be stopped.
pub fn run() -> ! {
    // A closed standard error loses the message and nothing else.
    let _ = writeln!(
        std::io::stderr(),
        "vilicus egress: the egress proxy is not built in this version: it opens no socket and lets nothing out"
    );
    loop {
        std::thread::park();
    }
}
