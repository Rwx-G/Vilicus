//! Story 7.6: the cookie of a session, as a browser sends it.

use vilicus_proto::session::SESSION_SECRET_LEN;

use super::*;

fn secret() -> SessionSecret {
    SessionSecret::from_bytes([0xfb; SESSION_SECRET_LEN])
}

fn shown(cookies: &[&str]) -> Option<SessionSecret> {
    let mut headers = HeaderMap::new();
    for cookie in cookies {
        headers.append(COOKIE, cookie.parse().expect("a value"));
    }
    session(&headers)
}

#[test]
fn one_session_is_read_among_other_cookies_and_two_are_none() {
    let own = format!("{NAME}={}", secret().to_text());
    let among = format!("a=1; {own}; b=2");
    assert_eq!(shown(&[&among]), Some(secret()));
    assert_eq!(shown(&["a=1", &own]), Some(secret()));
    let twice = format!("{own}; {own}");
    for cookies in [
        &[][..],
        &["a=1"],
        &[&twice],
        &[&own, &own],
        &[&own[..own.len() - 1]],
        &[&format!("{own}A")],
        &[&format!("{own}=")],
        &[&own.to_lowercase()],
        &[&own.replacen("__Host-", "", 1)],
        &[&format!("{NAME}=")],
    ] {
        assert_eq!(shown(cookies), None, "{cookies:?}");
    }
}
