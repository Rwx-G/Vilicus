//! Story 11.7: what may be named, and that what was confirmed is looked at again as it is done. The whole way, with
//! the passkey, is in the tests of `passkeys::access`.

use super::*;
use crate::passkeys::access::tests::Core;
use crate::record::tests_call::{ella, noe};

/// The same ranges as the egress proxy takes, which refuses all of the rules for one that is wrong. Each has one text.
#[test]
fn a_range_is_one_of_a_private_network_in_its_one_text() {
    for good in [
        "10.1.2.0/24",
        "10.0.0.0/8",
        "172.31.0.1/32",
        "192.168.1.0/24",
        "fd00::/8",
        "fc00::/7",
        "fd00::1/128",
    ] {
        let read = PrivateRange::parse(good).expect(good);
        assert_eq!(read.to_string(), good);
    }
    for bad in [
        "10.0.0.0",
        "10.0.0.0/7",
        "10.0.0.0/33",
        "0.0.0.0/0",
        "172.32.0.0/16",
        "127.0.0.1/32",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "192.0.2.0/24",
        "::/0",
        "::1/128",
        "::ffff:10.0.0.0/104",
        "fe80::/64",
        // The first bits of these are those of 10.0.0.0/8 and of 192.168.0.0/16.
        "a00::/8",
        "c0a8::/16",
        "a/8",
        "10.0.0.0/8/8",
        "",
        // Another text of a range that is one.
        "10.0.0.1/24",
        "10.0.0.0/08",
        "10.0.0.0/+8",
        " 10.0.0.0/8",
        "fd00:0::/8",
        "FD00::/8",
        "fd00::1/8",
    ] {
        assert_eq!(PrivateRange::parse(bad), None, "{bad}");
    }
}

fn asked(host: &str, port: u16, range: &str) -> DestinationToName {
    DestinationToName {
        host: host.to_owned(),
        port,
        range: range.to_owned(),
    }
}

/// AC1: what the proxy would refuse is refused when it is named, each for its reason.
#[test]
fn what_cannot_be_reached_is_not_named() {
    assert!(checked(&asked("push.home.arpa", 8443, "10.0.0.0/24")).is_ok());
    for (bad, why) in [
        (
            asked("10.0.0.10", 8443, "10.0.0.0/24"),
            ApiError::DestinationHostRefused,
        ),
        (
            asked("[fd00::1]", 8443, "fd00::/8"),
            ApiError::DestinationHostRefused,
        ),
        (
            asked("push.home.arpa", 0, "10.0.0.0/24"),
            ApiError::DestinationPortRefused,
        ),
        (
            asked("push.home.arpa", 8443, "192.0.2.0/24"),
            ApiError::DestinationRangeRefused,
        ),
        (
            asked("push.home.arpa", 8443, "127.0.0.0/8"),
            ApiError::DestinationRangeRefused,
        ),
    ] {
        assert_eq!(checked(&bad).map(drop), Err(why), "{}", bad.host);
    }
}

/// Whoever confirmed is the instance admin as it is done, too, and parameters that nobody could ask name nothing.
#[test]
fn what_was_confirmed_is_looked_at_again() {
    let core = Core::unnamed("private-again");
    let access = &core.access;
    core.wait(access.make_admin_for_tests(ella()))
        .expect("made");
    let run = |member, range: &str| {
        let action = NameIt(asked("push.home.arpa", 8443, range));
        core.wait(action.run(member, access.core_db_opening()))
    };
    let count = || {
        let core_db = access.core_db_opening();
        let named = core_db.get().expect("open").reach();
        core.wait(named).expect("read").1.len()
    };
    assert_eq!(run(noe(), "10.0.0.0/24"), Err(NotDone));
    assert_eq!(run(ella(), "0.0.0.0/0"), Err(NotDone));
    assert_eq!(count(), 0);
    assert_eq!(run(ella(), "10.0.0.0/24"), Ok(()));
    assert_eq!(count(), 1);
    let removed = RemoveIt(DestinationToRemove {
        host: "push.home.arpa".to_owned(),
        port: 8443,
    });
    let removed = core.wait(removed.run(noe(), access.core_db_opening()));
    assert_eq!(removed, Err(NotDone));
    assert_eq!(count(), 1);
}
