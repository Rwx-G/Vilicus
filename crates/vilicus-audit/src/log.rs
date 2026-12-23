//! What the writer tells the operator: one line of text on standard error per message, which journald keeps
//! under its unit. Never an entry, nor a part of one. Only the Core and root cause lines, so nothing here
//! bounds them.

use std::fmt;
use std::io::Write;

/// Writes `message` as one line. A standard error nobody reads any more loses the message and nothing
/// else.
pub(crate) fn line(message: fmt::Arguments<'_>) {
    let _ = std::io::stderr().write_all(format!("vilicus audit: {message}\n").as_bytes());
}
