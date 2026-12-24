//! Story 7.1, AC3 and AC7: which addresses are private, and how those of the host are read.

use super::*;

pub(crate) fn ip(address: &str) -> IpAddr {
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
        assert!(is_private(ip(first)) && is_private(ip(last)), "{first}");
        assert!(!is_private(ip(before)) && !is_private(ip(after)), "{first}");
    }
    for public in ["192.0.2.10", "0.0.0.0", "2001:db8::10", "::ffff:192.0.2.10"] {
        assert!(!is_private(ip(public)), "{public}");
    }
    assert!(is_private(ip("::ffff:10.0.0.10")));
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
        assert_eq!(is_shared(ip(address)), is_in_it, "{address}");
        assert!(!is_private(ip(address)), "{address}");
    }
}

/// `/proc/net/fib_trie` of a host with loopback, a private address, a public one, one of an overlay
/// network and the bridge of a container engine.
const FIB_TRIE: &str = "\
Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     |-- 10.0.0.0
        /24 link UNICAST
Local:
  +-- 0.0.0.0/0 3 0 5
     +-- 10.0.0.0/24 2 0 2
        |-- 10.0.0.10
           /32 host LOCAL
        |-- 10.0.0.255
           /32 link BROADCAST
     |-- 100.64.0.7
        /32 host LOCAL
     +-- 127.0.0.0/8 2 0 2
        +-- 127.0.0.0/31 1 0 0
           |-- 127.0.0.0
              /8 host LOCAL
           |-- 127.0.0.1
              /32 host LOCAL
        |-- 127.255.255.255
           /32 link BROADCAST
     |-- 172.17.0.1
        /32 host LOCAL
     |-- 192.0.2.10
        /32 host LOCAL
";

/// `/proc/net/if_inet6` of the same: loopback, a link-local address, a unique local one, a temporary one
/// of the same network and a public one.
const IF_INET6: &str = "\
00000000000000000000000000000001 01 80 10 80       lo
fe800000000000000000000000000010 02 40 20 80     eth0
fd000000000000000000000000000010 02 40 00 00     eth0
fd00000000000000abcdabcdabcdabcd 02 40 00 01     eth0
20010db8000000000000000000000010 02 40 00 00     eth0
";

fn tables(ipv4: Option<&str>, ipv6: Option<&str>) -> (KernelTables, PathBuf) {
    let directory = crate::test_support::scratch();
    let tables = KernelTables {
        ipv4: directory.join("fib_trie"),
        ipv6: directory.join("if_inet6"),
    };
    for (path, text) in [(&tables.ipv4, ipv4), (&tables.ipv6, ipv6)] {
        if let Some(text) = text {
            fs::write(path, text).expect("written");
        }
    }
    (tables, directory)
}

/// AC3: neither the public address, nor that of the overlay network, nor one that will be gone tomorrow.
#[test]
fn the_private_addresses_of_the_host_are_read_and_no_other() {
    let read = |ipv4, ipv6| tables(ipv4, ipv6).0.private_addresses();
    let private = read(Some(FIB_TRIE), Some(IF_INET6)).expect("read");
    let expected = ["10.0.0.10", "127.0.0.1", "172.17.0.1", "::1", "fd00::10"];
    assert_eq!(private, expected.map(ip));
    let without_ipv6 = read(Some(FIB_TRIE), None).expect("read");
    assert_eq!(
        without_ipv6,
        expected[..3].iter().map(|a| ip(a)).collect::<Vec<_>>()
    );
}

#[test]
fn tables_that_are_none_are_an_error() {
    let read = |ipv4, ipv6| tables(ipv4, ipv6).0.private_addresses();
    for (ipv4, ipv6, kind) in [
        (None, Some(IF_INET6), io::ErrorKind::NotFound),
        (Some(""), None, io::ErrorKind::InvalidData),
        (
            Some(FIB_TRIE),
            Some("fd00 02 40 00 00 eth0\n"),
            io::ErrorKind::InvalidData,
        ),
        (
            Some(FIB_TRIE),
            Some("fd000000000000000000000000000010 02 40\n"),
            io::ErrorKind::InvalidData,
        ),
    ] {
        let error = read(ipv4, ipv6).expect_err("refused");
        assert_eq!(error.kind(), kind, "{ipv4:?} {ipv6:?}");
    }
}

#[test]
fn this_host_has_a_loopback_address() {
    let own = KernelTables::of_host().private_addresses().expect("read");
    assert!(own.contains(&ip("127.0.0.1")), "{own:?}");
}
