//! Story 7.1, AC3, AC7 and AC8: what the socket units listen on and let in.

use vilicus_types::{PRIVATE_ADDRESSES, SHARED_ADDRESSES};

use super::*;
use crate::address::tests::{ip, tables};
use crate::test_support::scratch;

/// Where those are that the VM gate on the Gateway installs.
const GATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/vm/gates");

/// The socket units of the package.
fn packaged() -> [String; PRIVATE_SOCKETS.len()] {
    PRIVATE_SOCKETS.map(|socket| crate::test_support::unit(socket.unit))
}

/// The values `unit` gives `key`, split at the blanks.
fn values<'a>(unit: &'a str, key: &str) -> Vec<&'a str> {
    unit.lines()
        .filter_map(|line| line.trim_end().strip_prefix(key)?.strip_prefix('='))
        .flat_map(str::split_ascii_whitespace)
        .collect()
}

/// AC8: the rules of each unit let in what the Gateway holds for private, and nothing else.
#[test]
fn the_address_rules_of_the_units_are_the_private_addresses() {
    let mut private: Vec<String> = PRIVATE_ADDRESSES
        .iter()
        .map(|(address, len)| format!("{address}/{len}"))
        .collect();
    private.sort();
    for unit in packaged() {
        assert_eq!(values(&unit, "IPAddressDeny"), ["any"]);
        let mut allowed = values(&unit, "IPAddressAllow");
        allowed.sort();
        assert_eq!(allowed, private);
    }
}

/// The package knows no address of the host: its units listen on loopback until the drop-ins are made, each
/// on the port of its drop-in.
#[test]
fn the_units_of_the_package_listen_on_loopback() {
    for (socket, unit) in PRIVATE_SOCKETS.iter().zip(packaged()) {
        let listens = values(&unit, "ListenStream");
        assert_eq!(listens, [format!("127.0.0.1:{}", socket.port)]);
    }
}

/// AC3: the drop-ins empty the list of the unit and then name the private addresses.
#[test]
fn the_drop_ins_listen_on_the_addresses_and_nowhere_else() {
    let units = scratch();
    let addresses = ["10.0.0.10", "127.0.0.1", "fd00::10"].map(ip);
    write(&units, &addresses).expect("written");
    // Again, as at the next start.
    write(&units, &addresses).expect("written over");
    for socket in &PRIVATE_SOCKETS {
        let directory = units.join(format!("{}.d", socket.unit));
        let files: Vec<_> = fs::read_dir(&directory)
            .expect("made")
            .map(|entry| entry.expect("read").file_name())
            .collect();
        assert_eq!(files, [DROP_IN]);
        let text = fs::read_to_string(directory.join(DROP_IN)).expect("read");
        let lines: Vec<&str> = text.lines().filter(|line| !line.starts_with('#')).collect();
        let port = socket.port;
        assert_eq!(
            lines,
            [
                "[Socket]",
                "ListenStream=",
                &format!("ListenStream=10.0.0.10:{port}"),
                &format!("ListenStream=127.0.0.1:{port}"),
                &format!("ListenStream=[fd00::10]:{port}"),
                "FreeBind=yes",
            ]
        );
        let mode = |path: &Path| fs::metadata(path).expect("there").permissions().mode() & 0o777;
        assert_eq!(mode(&directory), 0o755);
        assert_eq!(mode(&directory.join(DROP_IN)), 0o644);
    }
}

/// Without systemd there is nothing to write for, and a directory made here would have others believe it runs.
#[test]
fn a_missing_directory_of_units_is_not_made() {
    let units = scratch().join("system");
    let error = write(&units, &[ip("127.0.0.1")]).expect_err("refused");
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(!units.exists());
}

#[test]
fn the_addresses_of_this_host_are_written() {
    let units = scratch();
    let addresses = write_private_addresses(&units, &KernelTables::of_host()).expect("written");
    assert!(addresses.contains(&ip("127.0.0.1")));
    assert!(addresses.iter().all(|address| is_private_address(*address)));
}

/// A host with more addresses than the Gateway serves: those of its own network stay, and the others are told.
#[test]
fn the_addresses_that_matter_least_are_left_out_and_told() {
    let mut table = String::from("Local:\n");
    // The bridges of a container engine come first in number, and there are as many as the Gateway serves.
    let bridges = (0..MAX_SETUP_ADDRESSES).map(|i| format!("10.{}.{}.1", 200 + i / 200, i % 200));
    for address in bridges.chain(["127.0.0.1", "10.0.0.10", "192.168.7.7"].map(str::to_owned)) {
        let _ = write!(table, "|-- {address}\n/32 host LOCAL\n");
    }
    let units = scratch();
    let addresses =
        write_private_addresses(&units, &tables(Some(&table), None).0).expect("written");
    assert_eq!(addresses.len(), MAX_SETUP_ADDRESSES);
    assert_eq!(addresses[..2], [ip("127.0.0.1"), ip("10.0.0.10")]);
    let told = log::captured::with("more private addresses than the Gateway serves");
    assert_eq!(told.len(), 1);
    assert!(
        told[0].contains("not reached at the other 3: 10.201.54.1"),
        "{told:?}"
    );
    assert!(told[0].ends_with("192.168.7.7\n"), "{told:?}");
}

/// AC7: the units of an overlay network, as the VM gate installs them.
#[test]
fn the_units_of_an_overlay_are_bound_to_its_interface() {
    let (shared, len) = SHARED_ADDRESSES;
    let shared = format!("{shared}/{len}");
    let units = overlay_units("tailscale0", ip("100.64.0.7")).expect("made");
    let listens = ["100.64.0.7:443", "100.64.0.7:8443"];
    let kinds = [Kind::Overlay, Kind::OverlayContent];
    for (((name, unit), listen), kind) in units.iter().zip(listens).zip(kinds) {
        let of_the_gate = fs::read_to_string(Path::new(GATES).join(name)).expect("of the gate");
        assert_eq!(*unit, of_the_gate.replace("\r\n", "\n"));
        assert_eq!(values(unit, "BindToDevice"), ["tailscale0"]);
        assert_eq!(values(unit, "ListenStream"), [listen]);
        assert_eq!(values(unit, "FileDescriptorName"), [kind.name()]);
        assert!(values(unit, "IPAddressAllow").contains(&shared.as_str()));
    }
    for unit in packaged() {
        assert!(!unit.contains(&shared), "{shared}");
    }
}

#[test]
fn an_overlay_of_another_name_or_address_is_refused() {
    let address = ip("100.64.0.7");
    for name in [
        "",
        "a-name-of-16-chr",
        "eth0\nListenStream=80",
        "%i",
        "a b",
        "..",
        "a/b",
    ] {
        let refused = overlay_units(name, address);
        assert_eq!(refused, Err(OverlayError::Interface), "{name:?}");
    }
    for address in ["192.0.2.10", "0.0.0.0", "100.128.0.1", "2001:db8::10"] {
        let refused = overlay_units("wg0", ip(address));
        assert_eq!(refused, Err(OverlayError::Address), "{address}");
    }
    assert!(overlay_units("wg0", ip("fd00::10")).is_ok());
}
