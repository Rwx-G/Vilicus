//! Which addresses are private (Story 7.1, AC3 and AC7).

use super::*;

fn ip(address: &str) -> IpAddr {
    address.parse().expect("an address")
}

/// The first and the last address of each range, and their neighbours outside.
#[test]
fn the_private_ranges_begin_and_end_where_their_standards_say() {
    for (first, last, before, after) in [
        (
            "127.0.0.0",
            "127.255.255.255",
            "126.255.255.255",
            "128.0.0.0",
        ),
        ("10.0.0.0", "10.255.255.255", "9.255.255.255", "11.0.0.0"),
        (
            "172.16.0.0",
            "172.31.255.255",
            "172.15.255.255",
            "172.32.0.0",
        ),
        (
            "192.168.0.0",
            "192.168.255.255",
            "192.167.255.255",
            "192.169.0.0",
        ),
        (
            "169.254.0.0",
            "169.254.255.255",
            "169.253.255.255",
            "169.255.0.0",
        ),
        ("::1", "::1", "::", "::2"),
        (
            "fc00::",
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fe00::",
        ),
        (
            "fe80::",
            "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fec0::",
        ),
    ] {
        assert!(
            is_private_address(ip(first)) && is_private_address(ip(last)),
            "{first}"
        );
        assert!(
            !is_private_address(ip(before)) && !is_private_address(ip(after)),
            "{first}"
        );
    }
    for public in ["192.0.2.10", "0.0.0.0", "2001:db8::10", "::ffff:192.0.2.10"] {
        assert!(!is_private_address(ip(public)), "{public}");
    }
    assert!(is_private_address(ip("::ffff:10.0.0.10")));
}

/// D137: the shared address space is never among the private ones.
#[test]
fn the_shared_address_space_is_not_private() {
    for (address, is_in_it) in [
        ("100.63.255.255", false),
        ("100.64.0.0", true),
        ("100.127.255.255", true),
        ("100.128.0.0", false),
        ("::ffff:100.64.0.1", true),
    ] {
        assert_eq!(is_shared_address(ip(address)), is_in_it, "{address}");
        assert!(!is_private_address(ip(address)), "{address}");
    }
}

/// Whatever systemd would read as something else than a name is none.
#[test]
fn the_name_of_an_interface_holds_nothing_else() {
    for name in ["tailscale0", "wg0", "br-1_a.2", "exactly-15-char"] {
        assert_eq!(InterfaceName::new(name).expect(name).to_string(), name);
    }
    for name in [
        "",
        "a-name-of-16-chr",
        "eth0\nListenStream=80",
        "%i",
        "a b",
        ".",
        "..",
        "a/b",
        "\u{e9}th0",
        "5",
        "all",
        "default",
    ] {
        assert_eq!(InterfaceName::new(name), None, "{name:?}");
    }
}
