//! Story 7.6, AC10: for which host a request may be, and from which page.

use hyper::header::HeaderValue;
use vilicus_types::InstanceName;

use super::*;

const REACHED: [u8; 4] = [10, 0, 0, 10];

fn at(kind: Kind) -> Entrance {
    Entrance {
        kind,
        address: REACHED.into(),
        peer: [10, 0, 0, 1].into(),
        has_frame: false,
        has_setup: false,
        is_proxy_silent: false,
    }
}

const KINDS: [Kind; 4] = [Kind::Https, Kind::Setup, Kind::Overlay, Kind::Proxy];

fn named() -> Naming {
    Naming::Named(InstanceName::new("home.example.org").expect("a name"))
}

fn admitted(naming: &Naming, entrance: Entrance, host: &str) -> Result<(), ApiError> {
    let mut headers = HeaderMap::new();
    headers.insert(HOST, host.parse().expect("a value"));
    let host =
        one_host(&Uri::from_static("/"), &headers).unwrap_or_else(|| panic!("{host} is no host"));
    admit(naming, entrance, &host)
}

/// What a page of another site has in `Host`, once its name leads here, and what else is not the name.
const OTHERS: [&str; 9] = [
    "attacker.example",
    "attacker.example:8444",
    "sub.home.example.org",
    "home.example.org.attacker.example",
    "home.example.org.",
    "home.example.org:8080",
    "home",
    "localhost",
    "10.0.0.11",
];

#[test]
fn a_named_instance_answers_for_its_name_on_every_listener() {
    for kind in KINDS {
        for own in [
            "home.example.org",
            "HOME.example.ORG",
            "home.example.org:443",
        ] {
            assert_eq!(admitted(&named(), at(kind), own), Ok(()), "{kind:?} {own}");
        }
        for other in OTHERS {
            let answer = admitted(&named(), at(kind), other);
            assert_eq!(answer, Err(ApiError::OtherHost), "{kind:?} {other}");
        }
    }
}

/// The address it was reached at is not its name, but on the listener whose user gives it that name.
#[test]
fn a_named_instance_answers_for_its_address_on_the_setup_listener_alone() {
    for kind in KINDS {
        let answer = admitted(&named(), at(kind), "10.0.0.10:8444");
        let expected = match kind {
            Kind::Setup => Ok(()),
            _ => Err(ApiError::OtherHost),
        };
        assert_eq!(answer, expected, "{kind:?}");
    }
}

/// D182: the origin of external content is the name on a port of its own, which is no way to the client.
#[test]
fn external_content_is_of_the_name_on_its_port_alone() {
    let refused = Err(ApiError::OtherHost);
    for kind in [Kind::Content, Kind::OverlayContent, Kind::ProxyContent] {
        let own = admitted(&named(), at(kind), "Home.example.org:8443");
        assert_eq!(own, Ok(()), "{kind:?}");
        for other in OTHERS.into_iter().chain([
            "home.example.org",
            "home.example.org:443",
            "attacker.example:8443",
            "10.0.0.10:8443",
        ]) {
            let answer = admitted(&named(), at(kind), other);
            assert_eq!(answer, refused, "{kind:?} {other}");
        }
    }
    for kind in KINDS {
        let answer = admitted(&named(), at(kind), "home.example.org:8443");
        assert_eq!(answer, refused, "{kind:?}");
    }
}

#[test]
fn an_instance_without_a_name_answers_for_the_address_it_was_reached_at() {
    let unnamed = Naming::Unnamed;
    for kind in KINDS {
        for own in ["10.0.0.10", "10.0.0.10:8444"] {
            assert_eq!(admitted(&unnamed, at(kind), own), Ok(()), "{kind:?}");
        }
        for other in OTHERS.into_iter().filter(|other| *other != "10.0.0.11") {
            let answer = admitted(&unnamed, at(kind), other);
            assert_eq!(answer, Err(ApiError::OtherHost), "{kind:?} {other}");
        }
        // Another address, which only a proxy may have been reached at, and one that is not of a household.
        let answer = admitted(&unnamed, at(kind), "10.0.0.11");
        assert_eq!(answer.is_ok(), kind == Kind::Proxy, "{kind:?}");
        let answer = admitted(&unnamed, at(kind), "192.0.2.10");
        assert_eq!(answer, Err(ApiError::OtherHost), "{kind:?}");
    }
    let mut over_ipv6 = at(Kind::Setup);
    over_ipv6.address = "fd00::17".parse().expect("an address");
    for (host, expected) in [
        ("[fd00::17]:8444", Ok(())),
        ("[fd00:0:0::17]", Ok(())),
        ("[fd00::18]", Err(ApiError::OtherHost)),
    ] {
        assert_eq!(admitted(&unnamed, over_ipv6, host), expected, "{host}");
    }
    // As a listener of both families has it.
    let mut mapped = at(Kind::Setup);
    mapped.address = "::ffff:10.0.0.10".parse().expect("an address");
    assert_eq!(admitted(&unnamed, mapped, "10.0.0.10"), Ok(()));
}

#[test]
fn while_the_name_is_not_known_the_address_alone_is_admitted() {
    for kind in [Kind::Https, Kind::Setup, Kind::Overlay] {
        for host in OTHERS.into_iter().chain(["home.example.org"]) {
            let answer = admitted(&Naming::Unread, at(kind), host);
            assert_eq!(answer, Err(ApiError::CoreUnavailable), "{kind:?} {host}");
        }
        let answer = admitted(&Naming::Unread, at(kind), "10.0.0.10:8444");
        assert_eq!(answer, Ok(()), "{kind:?}");
    }
}

fn is_own(method: &Method, origins: &[&str], sites: &[&str]) -> bool {
    let mut headers = HeaderMap::new();
    for origin in origins {
        headers.append(ORIGIN, origin.parse().expect("a value"));
    }
    for site in sites {
        let site: HeaderValue = site.parse().expect("a value");
        headers.append("sec-fetch-site", site);
    }
    let host = "10.0.0.10:8444".parse().expect("an authority");
    is_own_page(method, &headers, &host)
}

const OWN: &str = "https://10.0.0.10:8444";

#[test]
fn a_change_is_asked_by_a_page_of_this_origin_alone() {
    let post = Method::POST;
    assert!(is_own(&post, &[OWN], &["same-origin"]));
    // A browser of before `Sec-Fetch-Site`.
    assert!(is_own(&post, &[OWN], &[]));
    for origins in [
        &[][..],
        &["null"],
        &["https://attacker.example"],
        &["http://10.0.0.10:8444"],
        &["https://10.0.0.10"],
        &["https://10.0.0.10:84440"],
        &[OWN, OWN, "null"],
    ] {
        assert!(!is_own(&post, origins, &["same-origin"]), "{origins:?}");
    }
    for site in ["cross-site", "same-site", "none", "", "Same-Origin"] {
        assert!(!is_own(&post, &[OWN], &[site]), "{site}");
    }
    assert!(!is_own(&post, &[OWN], &["same-origin", "cross-site"]));
}

#[test]
fn a_read_is_of_this_origin_or_of_the_address_bar() {
    let get = Method::GET;
    for site in ["same-origin", "none"] {
        assert!(is_own(&get, &[], &[site]), "{site}");
    }
    assert!(is_own(&get, &[], &[]));
    assert!(is_own(&get, &[OWN], &["same-origin"]));
    for site in ["cross-site", "same-site", ""] {
        assert!(!is_own(&get, &[], &[site]), "{site}");
    }
    assert!(!is_own(&get, &["https://attacker.example"], &[]));
}

/// Story 8.4, D190: the last address alone counts, which the proxy added; what cannot be read says nothing.
#[test]
fn a_proxy_says_who_comes_by_the_last_address() {
    let of = |lines: &[&'static str]| {
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append(FORWARDED_FOR, HeaderValue::from_static(line));
        }
        comes(&headers)
    };
    let cases: [(&[&'static str], Comes); 17] = [
        (&[], Comes::Unsaid),
        (&[""], Comes::Unsaid),
        (&["unknown"], Comes::Unsaid),
        (&["203.0.113.7, "], Comes::Unsaid),
        (&["203.0.113.7"], Comes::FromOutside),
        (&["2001:db8::7"], Comes::FromOutside),
        (&["192.168.1.7,203.0.113.7"], Comes::FromOutside),
        (&["192.168.1.7", "203.0.113.7"], Comes::FromOutside),
        (&["203.0.113.7:50123"], Comes::FromOutside),
        (&["[2001:db8::7]:50123"], Comes::FromOutside),
        (&["[2001:db8::7]"], Comes::FromOutside),
        (&["203.0.113.7", "192.168.1.7"], Comes::Near),
        (&["203.0.113.7, 10.0.0.7"], Comes::Near),
        (&["fd00::7"], Comes::Near),
        (&["127.0.0.1"], Comes::Near),
        (&["::ffff:192.168.1.7"], Comes::Near),
        (&["100.64.0.7"], Comes::Near),
    ];
    for (lines, expected) in cases {
        assert_eq!(of(lines), expected, "{lines:?}");
    }
}
