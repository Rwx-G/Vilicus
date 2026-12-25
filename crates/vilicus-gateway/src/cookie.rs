//! The cookie of a web session (D90; Story 7.6). The Gateway reads it from a request, hands it to the Core with that
//! request, and keeps nothing of it. No session begins yet.

use hyper::header::{COOKIE, HeaderMap};
use vilicus_proto::session::SessionSecret;

/// A browser takes a cookie of this prefix from this host alone, over TLS, and for no other.
const NAME: &str = "__Host-vilicus-session";

/// The session a request shows. One that shows two shows none: nobody can tell which is the browser's.
pub(crate) fn session(headers: &HeaderMap) -> Option<SessionSecret> {
    let texts = headers.get_all(COOKIE).iter();
    let mut values = texts
        .filter_map(|text| text.to_str().ok())
        .flat_map(|text| text.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(name, _)| *name == NAME)
        .map(|(_, value)| value);
    let (Some(value), None) = (values.next(), values.next()) else {
        return None;
    };
    SessionSecret::from_text(value)
}

#[cfg(test)]
mod tests;
