//! The Vilicus audit writer: a separate process that appends to the audit log under its own
//! key, through one socket.
//!
//! It sees the Core through `vilicus-proto` only and holds no data key
//! (`doc/architecture-spine.md`, AD-3 and AD-17).

use std::io::Write;

/// Runs the audit writer role: for now it says that the role is not built, and waits to be stopped.
pub fn run() -> ! {
    // A closed standard error loses the message and nothing else.
    let _ = writeln!(
        std::io::stderr(),
        "vilicus audit: the audit writer is not built in this version: it records nothing"
    );
    loop {
        std::thread::park();
    }
}
