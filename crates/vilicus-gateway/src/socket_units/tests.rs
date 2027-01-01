//! Story 7.1, AC3, AC7 and AC8: what the socket units listen on and let in.

use vilicus_types::{InterfaceName, PRIVATE_ADDRESSES, SHARED_ADDRESSES};

use super::*;
use crate::address::tests::{ip, tables};
use crate::test_support::scratch;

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

fn exposure(addresses: &[&str], overlay: Option<&str>) -> Exposure {
    let interface = InterfaceName::new("tailscale0").expect("a name");
    Exposure {
        addresses: addresses.iter().copied().map(ip).collect(),
        overlay: overlay.map(|address| OverlayAddress::new(interface, ip(address)).expect("one")),
    }
}

/// What `setting` puts into the file `path`.
fn text_of<'a>(setting: &'a Setting, path: &str) -> Option<&'a str> {
    let file = setting.0.iter().find(|(of, _)| of == path);
    file.expect("a file of it").1.as_deref()
}

/// The values of `key` in the drop-in of the socket `unit`; `None` when the generated one stays.
fn set<'a>(setting: &'a Setting, unit: &str, key: &str) -> Option<Vec<&'a str>> {
    text_of(setting, &format!("{unit}.d/{DROP_IN}")).map(|text| values(text, key))
}

/// Every file below `directory`, with its text.
fn files_of(directory: &Path) -> Vec<(String, String)> {
    let mut files = Vec::new();
    let mut left = vec![directory.to_owned()];
    while let Some(next) = left.pop() {
        for entry in fs::read_dir(next).expect("read") {
            let path = entry.expect("read").path();
            if path.is_dir() {
                left.push(path);
            } else {
                let name = path.strip_prefix(directory).expect("below it");
                let text = fs::read_to_string(&path).expect("read");
                files.push((name.display().to_string(), text));
            }
        }
    }
    files.sort();
    files
}

/// AC7, and Story 11.2, AC5: the units of an overlay network, and that the Gateway starts with them.
#[test]
fn the_units_of_an_overlay_are_bound_to_its_interface() {
    let (shared, len) = SHARED_ADDRESSES;
    let shared = format!("{shared}/{len}");
    let setting = Setting::of(&exposure(&[], Some("100.64.0.7")));
    let listens = ["100.64.0.7:443", "100.64.0.7:8443"];
    let kinds = [Kind::Overlay, Kind::OverlayContent];
    let wanted = text_of(&setting, OVERLAY_WANTED).expect("one");
    for ((name, listen), kind) in OVERLAY_SOCKETS.iter().zip(listens).zip(kinds) {
        let unit = text_of(&setting, name).expect("one");
        // Without it a peer of the overlay would be one on every interface.
        assert_eq!(values(unit, "BindToDevice"), ["tailscale0"]);
        assert_eq!(values(unit, "ListenStream"), [listen]);
        assert_eq!(values(unit, "FileDescriptorName"), [kind.name()]);
        assert!(values(unit, "IPAddressAllow").contains(&shared.as_str()));
        assert!(values(wanted, "Wants").contains(name) && values(wanted, "After").contains(name));
    }
    assert_eq!(setting.overlay_sockets(), OVERLAY_SOCKETS);
    for unit in packaged() {
        assert!(!unit.contains(&shared), "{shared}");
    }
    let without = Setting::of(&exposure(&["10.0.0.10"], None));
    assert_eq!(without.overlay_sockets(), [""; 0]);
    for path in OVERLAY_SOCKETS.into_iter().chain([OVERLAY_WANTED]) {
        assert_eq!(text_of(&without, path), None);
    }
}

/// Story 11.2, AC1: the addresses root named, each socket on its port, and nothing said of whom they let in.
#[test]
fn private_addresses_are_listened_on_under_the_rules_of_the_package() {
    let setting = Setting::of(&exposure(&["192.168.1.10", "fd00::10"], Some("100.64.0.7")));
    for socket in &PRIVATE_SOCKETS {
        let port = socket.port;
        let of = |key| set(&setting, socket.unit, key).expect("one");
        let listens = [format!("192.168.1.10:{port}"), format!("[fd00::10]:{port}")];
        assert_eq!(of("ListenStream"), listens);
        assert_eq!(of("IPAddressDeny"), [""; 0]);
        assert_eq!(of("IPAddressAllow"), [""; 0]);
        let text = text_of(&setting, &format!("{}.d/{DROP_IN}", socket.unit)).expect("one");
        assert!(text.contains("\nListenStream=\n") && !text.contains("IPAddress"));
        assert_eq!(text.lines().next(), Some(MARK));
    }
    // None at all is how it is before root says anything.
    let default = Setting::of(&exposure(&[], None));
    assert!(default.0.iter().all(|(_, text)| text.is_none()));
}

/// Story 11.2, AC2: a public address opens the sockets of the client and of external content to everybody, and never that of
/// the setup, which stays on the private ones that root named.
#[test]
fn a_public_address_lets_nobody_into_the_setup() {
    let with = |addresses: &[&str]| Setting::of(&exposure(addresses, None));
    for (addresses, of_setup) in [
        (&["10.0.0.10", "198.51.100.7"][..], Some("10.0.0.10:8444")),
        (&["198.51.100.7"], Some("127.0.0.1:8444")),
        (&["100.64.9.1"], Some("127.0.0.1:8444")),
        // The generated one has every private address of the host.
        (&["0.0.0.0"], None),
        (&["::"], None),
    ] {
        let setting = with(addresses);
        for socket in &PRIVATE_SOCKETS {
            let text = text_of(&setting, &format!("{}.d/{DROP_IN}", socket.unit));
            if socket.unit == SETUP_SOCKET {
                let listens = text.map(|text| values(text, "ListenStream"));
                assert_eq!(listens, of_setup.map(|one| vec![one]), "{addresses:?}");
                assert!(!text.is_some_and(|text| text.contains("IPAddress")));
            } else {
                let text = text.expect("one");
                assert_eq!(values(text, "ListenStream").len(), addresses.len());
                assert!(
                    text.contains("\nIPAddressDeny=\nIPAddressAllow=\n"),
                    "{text}"
                );
            }
        }
    }
}

/// Story 11.2: each setting takes the place of the one before, whatever that was, and leaves nothing of it.
#[test]
fn a_setting_is_read_as_it_was_put() {
    let units = scratch();
    let settings = [
        exposure(&["10.0.0.10", "198.51.100.7"], Some("100.64.0.7")),
        exposure(&["127.0.0.1"], None),
        exposure(&[], Some("100.64.0.8")),
        exposure(&[], None),
    ];
    for before in &settings {
        for after in &settings {
            for exposure in [before, after] {
                let setting = Setting::of(exposure);
                setting.put(&units).expect("put");
                assert_eq!(Setting::read(&units).expect("read"), setting);
                let expected: Vec<(String, String)> = setting
                    .0
                    .into_iter()
                    .filter_map(|(path, text)| Some((path, text?)))
                    .collect();
                let mut there = files_of(&units);
                there.sort_by_key(|(path, _)| expected.iter().position(|(one, _)| one == path));
                assert_eq!(there, expected);
            }
        }
    }
    // Not even an empty directory is left.
    assert_eq!(fs::read_dir(&units).expect("read").count(), 0);
}

/// Story 11.2: a setting is put back where nothing can be written any more, as long as nothing of it went.
#[test]
fn a_file_that_has_its_text_is_not_written() {
    use std::os::unix::fs::MetadataExt;
    let units = scratch();
    let setting = Setting::of(&exposure(&["10.0.0.10"], Some("100.64.0.7")));
    let numbers = || {
        let files = files_of(&units).into_iter();
        let number = |(path, _)| fs::metadata(units.join(path)).expect("there").ino();
        files.map(number).collect::<Vec<_>>()
    };
    setting.put(&units).expect("put");
    let before = numbers();
    setting.put(&units).expect("put");
    assert_eq!(numbers(), before);
}

/// Story 11.2: systemd reads them whatever the mask of root is.
#[test]
fn everybody_may_read_a_setting() {
    let units = scratch();
    Setting::of(&exposure(&["10.0.0.10"], Some("100.64.0.7")))
        .put(&units)
        .expect("put");
    let mode = |path: &Path| fs::metadata(path).expect("there").permissions().mode() & 0o777;
    for (path, _) in files_of(&units) {
        let file = units.join(path);
        assert_eq!(mode(&file), 0o644, "{}", file.display());
        let directory = file.parent().expect("one");
        assert!(directory == units || mode(directory) == 0o755);
    }
}

/// Story 11.2: what the operator wrote for a reverse proxy, a mask and a link refuse the command, each by its path, and a
/// file of another name beside it stays where it is.
#[test]
fn a_file_of_somebody_else_is_no_setting() {
    for path in Setting::paths() {
        for kind in ["text", "empty", "mask", "link", "directory"] {
            let units = scratch();
            let file = units.join(&path);
            fs::create_dir_all(file.parent().expect("one")).expect("made");
            match kind {
                "text" => fs::write(&file, format!("[Socket]\n{MARK}\n")).expect("written"),
                "empty" => fs::write(&file, "").expect("written"),
                "mask" => std::os::unix::fs::symlink("/dev/null", &file).expect("made"),
                // Even to a file of ours: what it leads to may change.
                "link" => {
                    let ours = units.join("ours");
                    fs::write(&ours, format!("{MARK}\n")).expect("written");
                    std::os::unix::fs::symlink(&ours, &file).expect("made");
                }
                _ => fs::create_dir(&file).expect("made"),
            }
            match Setting::read(&units) {
                Err(Unread::Others(others)) => assert_eq!(others, [file], "{kind}"),
                read => panic!("{kind} {path}: {read:?}"),
            }
        }
    }
    let units = scratch();
    let own = units.join("vilicus-gateway.socket.d/interfaces.conf");
    fs::create_dir_all(own.parent().expect("one")).expect("made");
    fs::write(&own, "[Socket]\n").expect("written");
    for exposure in [exposure(&["10.0.0.10"], None), exposure(&[], None)] {
        Setting::of(&exposure).put(&units).expect("put");
        Setting::read(&units).expect("read");
        assert!(own.exists());
    }
}

/// Story 11.2, AC1: what is started again, and what has to run then.
#[test]
fn the_gateway_starts_after_each_of_its_sockets() {
    for overlay in [None, Some("100.64.0.7")] {
        let setting = Setting::of(&exposure(&["10.0.0.10"], overlay));
        let again = setting.started_again();
        let needed = setting.needed();
        for unit in PRIVATE_SOCKETS.iter().map(|socket| socket.unit) {
            assert!(again.contains(&unit), "{unit}");
        }
        for unit in needed.iter().chain(setting.overlay_sockets()) {
            assert!(again.contains(unit), "{unit}");
        }
        assert!(needed.contains(&"vilicus-gateway.service"));
        assert_eq!(needed.contains(&OVERLAY_SOCKETS[0]), overlay.is_some());
        assert!(!needed.contains(&CONTENT_SOCKET));
    }
}

/// Story 11.2: a purge removes what the command wrote, and goes by the mark.
#[test]
fn the_purge_knows_what_the_command_writes() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/debian/postrm");
    let script = fs::read_to_string(script).expect("the script");
    assert!(script.contains(&format!("'{MARK}'")));
    let named = script
        .lines()
        .find_map(|line| line.strip_prefix("of_command=\""));
    let named = named.expect("the files").trim_end().trim_end_matches('"');
    let named: Vec<&str> = named.split(' ').collect();
    assert_eq!(named, Setting::paths().collect::<Vec<_>>());
}
