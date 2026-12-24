//! Story 7.1, AC3 and AC7: how the private addresses of the host are read.

use super::*;

pub(crate) fn ip(address: &str) -> IpAddr {
    address.parse().expect("an address")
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

/// `/proc/net/route` of the same: its default route leaves by eth0, to which 10.0.0.0/24 is linked.
const ROUTES: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
eth0\t0000000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";

/// Tables of a host with these addresses and [`ROUTES`].
pub(crate) fn tables(ipv4: Option<&str>, ipv6: Option<&str>) -> (KernelTables, PathBuf) {
    let directory = crate::test_support::scratch();
    fs::write(directory.join("route"), ROUTES).expect("written");
    let tables = KernelTables {
        ipv4: directory.join("fib_trie"),
        ipv6: directory.join("if_inet6"),
        routes: directory.join("route"),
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
    let expected = ["127.0.0.1", "::1", "10.0.0.10", "fd00::10", "172.17.0.1"];
    assert_eq!(private, expected.map(ip));
    let mut without_ipv6 = expected.map(ip).to_vec();
    without_ipv6.retain(IpAddr::is_ipv4);
    assert_eq!(read(Some(FIB_TRIE), None).expect("read"), without_ipv6);
    // The kernel has a table for each rule, and an address may be in several.
    let twice = [FIB_TRIE, FIB_TRIE].concat();
    assert_eq!(read(Some(&twice), None).expect("read"), without_ipv6);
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
        (
            Some(FIB_TRIE),
            Some("fd000000000000000000000000000010 02 40 00 00\n"),
            io::ErrorKind::InvalidData,
        ),
    ] {
        let error = read(ipv4, ipv6).expect_err("refused");
        assert_eq!(error.kind(), kind, "{ipv4:?} {ipv6:?}");
    }
}

#[test]
fn a_table_of_routes_that_is_none_is_an_error() {
    let (tables, _) = tables(Some(FIB_TRIE), None);
    fs::write(&tables.routes, "Iface\neth0 00000000 0100000A\n").expect("written");
    let error = tables.private_addresses().expect_err("refused");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn this_host_has_a_loopback_address() {
    let own = KernelTables::of_host().private_addresses().expect("read");
    assert!(own.contains(&ip("127.0.0.1")), "{own:?}");
}
