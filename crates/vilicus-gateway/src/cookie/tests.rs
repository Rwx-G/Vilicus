//! Story 7.6: the cookie of a session, as a browser sends it and is told it.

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

/// D90: the attributes that keep it from scripts, from plain HTTP, from other hosts and from other sites.
#[test]
fn the_cookie_of_a_session_goes_nowhere_else() {
    let told = told(SessionChange::Opens(&secret())).expect("told");
    assert!(told.is_sensitive());
    let told = told.to_str().expect("text");
    let mut parts = told.split("; ");
    let own = format!("{NAME}={}", secret().to_text());
    assert_eq!(parts.next(), Some(own.as_str()));
    let attributes: Vec<&str> = parts.collect();
    for needed in ["Path=/", "Secure", "HttpOnly", "SameSite=Strict"] {
        assert!(attributes.contains(&needed), "{needed}");
    }
    // Each of these would send it further than this host, or keep it past the browser.
    let more = ["domain", "max-age", "expires"];
    let is_more = |attribute: &&str| {
        let attribute = attribute.to_ascii_lowercase();
        more.iter().any(|more| attribute.starts_with(more))
    };
    assert!(!attributes.iter().any(is_more), "{attributes:?}");
    assert!(NAME.starts_with("__Host-"));
    // That of the setup goes no further.
    let of_setup = super::told(SessionChange::OpensSetup(&secret())).expect("told");
    assert!(of_setup.is_sensitive());
    let expected = format!("{SETUP_NAME}={}; {ATTRIBUTES}", secret().to_text());
    assert_eq!(of_setup, expected.as_str());
    assert!(SETUP_NAME.starts_with("__Host-") && SETUP_NAME != NAME);
}

#[test]
fn what_is_told_comes_back_and_a_logout_takes_it_away() {
    let opened = told(SessionChange::Opens(&secret())).expect("told");
    let pair = opened.to_str().expect("text").split(';').next();
    assert_eq!(shown(&[pair.expect("a pair")]), Some(secret()));
    let ended = told(SessionChange::Ends).expect("told");
    let ended = ended.to_str().expect("text");
    assert!(
        ended.starts_with(&format!("{NAME}=; Max-Age=0; ")),
        "{ended}"
    );
    assert!(ended.ends_with(ATTRIBUTES));
    let ended = told(SessionChange::EndsSetup).expect("told");
    let ended = ended.to_str().expect("text");
    assert!(
        ended.starts_with(&format!("{SETUP_NAME}=; Max-Age=0; ")),
        "{ended}"
    );
    assert!(ended.ends_with(ATTRIBUTES));
    assert_eq!(told(SessionChange::None), None);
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
