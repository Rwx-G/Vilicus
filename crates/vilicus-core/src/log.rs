//! What the Core tells the operator: one line of text on standard error per message, which journald
//! keeps under the Core's unit.
//!
//! It is the one way out for the Core's messages until the owner decides on structured logging
//! (`doc/architecture-spine.md`, Consistency Conventions, Logging). A message carries identifiers,
//! names from declarations, versions and durations; never a key, a passphrase, a written secret, a
//! token or the content of a record. One token is an exception, that of [`crate::bootstrap`], which the operator of
//! a new instance reads here (PRD FR-4).

use std::fmt;
use std::io::Write;

/// Writes `message` as one line. A standard error nobody reads any more loses the message and
/// nothing else: `eprintln!` would panic there, and a panic of the Core aborts it (D131).
pub(crate) fn line(message: fmt::Arguments<'_>) {
    let text = format!("vilicus core: {message}\n");
    #[cfg(test)]
    captured::record(&text);
    let _ = std::io::stderr().write_all(text.as_bytes());
}

#[cfg(test)]
pub(crate) mod tests;

/// Every line written so far by the tests of this process, whatever their thread.
#[cfg(test)]
pub(crate) mod captured {
    use std::sync::{Mutex, PoisonError};

    static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

    pub(super) fn record(text: &str) {
        LINES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(text.to_owned());
    }

    pub(crate) fn lines() -> Vec<String> {
        LINES.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }
}
