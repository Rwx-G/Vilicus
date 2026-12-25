//! The cookies of a web session (D90; Story 7.6) and of the setup of the instance (Story 8.2). The Gateway reads it from a request, hands it to the Core with that
//! request, and keeps nothing of it.

use hyper::header::{COOKIE, HeaderMap, HeaderValue};
use vilicus_proto::gateway::SessionChange;
use vilicus_proto::session::SessionSecret;

/// A browser takes a cookie of this prefix from this host alone, over TLS, and for no other.
const NAME: &str = "__Host-vilicus-session";

/// That of the setup. Neither is taken for the other.
const SETUP_NAME: &str = "__Host-vilicus-setup";

/// No script reads it, and no request that a page of another site makes has it. It has no end of its own: the Core
/// ends the session, and the browser forgets the cookie as it closes.
const ATTRIBUTES: &str = "Path=/; Secure; HttpOnly; SameSite=Strict";

/// The session a request shows. One that shows two shows none: nobody can tell which is the browser's.
pub(crate) fn session(headers: &HeaderMap) -> Option<SessionSecret> {
    named(NAME, headers)
}

/// As [`session`], of the setup.
pub(crate) fn setup(headers: &HeaderMap) -> Option<SessionSecret> {
    named(SETUP_NAME, headers)
}

fn named(own: &str, headers: &HeaderMap) -> Option<SessionSecret> {
    let texts = headers.get_all(COOKIE).iter();
    let mut values = texts
        .filter_map(|text| text.to_str().ok())
        .flat_map(|text| text.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(name, _)| *name == own)
        .map(|(_, value)| value);
    let (Some(value), None) = (values.next(), values.next()) else {
        return None;
    };
    SessionSecret::from_text(value)
}

/// What the browser is told to hold from now on, if that changes.
pub(crate) fn told(change: SessionChange<'_>) -> Option<HeaderValue> {
    let cookie = match change {
        SessionChange::None => return None,
        SessionChange::Opens(secret) => format!("{NAME}={}; {ATTRIBUTES}", secret.to_text()),
        SessionChange::OpensSetup(secret) => {
            format!("{SETUP_NAME}={}; {ATTRIBUTES}", secret.to_text())
        }
        SessionChange::Ends => format!("{NAME}=; Max-Age=0; {ATTRIBUTES}"),
        SessionChange::EndsSetup => format!("{SETUP_NAME}=; Max-Age=0; {ATTRIBUTES}"),
    };
    let mut value = HeaderValue::from_str(&cookie).ok()?;
    // hyper then leaves it out of what it prints of a message.
    value.set_sensitive(true);
    Some(value)
}

#[cfg(test)]
mod tests;
