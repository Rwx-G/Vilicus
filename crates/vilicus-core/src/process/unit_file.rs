//! The unit files the package ships against what the Core states (Story 5.4, AC7 and AC8): each value
//! below is computed from the constant it comes from, so neither can change alone. That the files hold the
//! sandbox profile is `ci/check_units.py`'s to check.

use vilicus_types::ARGON2ID_MEMORY_BUDGET_KIB;

use super::*;
use crate::sockets::{HELPER_SOCKET, PEERS_DIRECTORY};

const HELPER: &str = "vilicus-units.socket";

const MIB: u64 = 1024 * 1024;

/// The text of the shipped unit file `name`.
fn text(name: &str) -> String {
    let units = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/systemd");
    std::fs::read_to_string(format!("{units}/{name}")).expect("read")
}

/// The one value the unit file `name` gives `key`.
fn value(name: &str, key: &str) -> String {
    let file = text(name);
    let mut values = file
        .lines()
        .filter_map(|line| line.strip_prefix(key)?.strip_prefix('='));
    let value = values.next().unwrap_or_else(|| panic!("no {key}="));
    assert_eq!(values.next(), None, "{key}= twice");
    value.to_owned()
}

fn mebibytes(key: &str) -> u64 {
    let value = value(UNIT, key);
    let number = value.strip_suffix('M').expect("in MiB");
    number.parse::<u64>().expect("a number") * MIB
}

fn seconds(key: &str) -> Duration {
    Duration::from_secs(value(UNIT, key).parse().expect("seconds"))
}

#[test]
fn the_memory_limits_cover_the_derivations_and_the_rest() {
    let derivations = ARGON2ID_MEMORY_BUDGET_KIB * 1024;
    assert_eq!(mebibytes("MemoryMax"), derivations + MEMORY_BASELINE);
    assert_eq!(mebibytes("LimitMEMLOCK"), derivations + LOCKED_BASELINE);
    assert!(mebibytes("LimitMEMLOCK") < mebibytes("MemoryMax"));
    assert_eq!(value(UNIT, "LimitCORE"), "0");
    assert!(!text(UNIT).lines().any(|line| line.contains("=CAP_")));
}

#[test]
fn systemd_waits_longer_than_an_orderly_end_takes() {
    assert!(seconds("TimeoutStopSec") > STOP_BOUND);
    assert_eq!(seconds("WatchdogSec"), WATCHDOG);
}

#[test]
fn the_directories_the_key_and_the_socket_are_where_the_core_looks() {
    let runtime = format!("/run/{}", value(UNIT, "RuntimeDirectory"));
    assert_eq!(runtime, RUNTIME_DIRECTORY);
    let written = format!("{RUNTIME_DIRECTORY} {PEERS_DIRECTORY}");
    assert_eq!(value(UNIT, "BindPaths"), written);
    let paths = CorePaths::installed();
    assert_eq!(Path::new(&value(UNIT, "ReadWritePaths")), paths.data);
    let credential = value(UNIT, "ImportCredential");
    assert!(
        paths
            .instance_key
            .ends_with(Path::new(UNIT).join(credential))
    );
    assert_eq!(value(HELPER, "ListenStream"), HELPER_SOCKET);
    assert_eq!(value(HELPER, "SocketUser"), value(UNIT, "User"));
}

/// The directory of the peers is root's, mounted or not, and systemd makes the one of each, in which the group of the
/// Core writes.
#[test]
fn the_directories_of_the_peers_are_where_the_core_looks() {
    const MADE_BY: &str = "vilicus-peer-directory@.service";
    let group = value(UNIT, "Group");
    for (made_by, unit) in [
        (MADE_BY, "%i.service"),
        ("vilicus-gateway-directory.service", crate::gateway::UNIT),
    ] {
        let made = format!("/run/{}", value(made_by, "RuntimeDirectory"));
        assert_eq!(made, format!("{PEERS_DIRECTORY}/{unit}"));
        assert_eq!(value(made_by, "Group"), group);
    }
    let above = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packaging/tmpfiles.d/vilicus.conf"
    );
    let above = std::fs::read_to_string(above).expect("read");
    let above: Vec<Vec<&str>> = above
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split_whitespace().collect())
        .collect();
    let root = ["d", "/run/vilicus", "0755", "root", "root", "-"];
    let peers = ["d", PEERS_DIRECTORY, "0710", "root", &group, "-"];
    assert_eq!(above, [root, peers]);
    let mount = "run-vilicus-peer.mount";
    assert_eq!(value(mount, "Where"), PEERS_DIRECTORY);
    let options = value(mount, "Options");
    assert!(options.starts_with(&format!("mode=0710,uid=0,gid={group},")));
    // The Gateway also runs without its directory, to answer that the Core is unavailable.
    for (peer, if_there) in [
        ("vilicus-ai@.service", ""),
        ("vilicus-plugin@.service", ""),
        (crate::gateway::UNIT, "-"),
    ] {
        let mounted = format!("{if_there}{PEERS_DIRECTORY}/%n:{PEERS_DIRECTORY}");
        assert_eq!(value(peer, "BindPaths"), mounted, "{peer}");
    }
}
