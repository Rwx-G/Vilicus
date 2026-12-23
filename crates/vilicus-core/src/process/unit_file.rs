//! The unit files the package ships against what the Core states (Story 5.4, AC7 and AC8): each value
//! below is computed from the constant it comes from, so neither can change alone. That the files hold the
//! sandbox profile is `ci/check_units.py`'s to check.

use vilicus_types::ARGON2ID_MEMORY_BUDGET_KIB;

use super::*;
use crate::sockets::HELPER_SOCKET;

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
    assert_eq!(value(UNIT, "BindPaths"), RUNTIME_DIRECTORY);
    let paths = CorePaths::installed();
    assert_eq!(Path::new(&value(UNIT, "ReadWritePaths")), paths.data);
    let credential = value(UNIT, "ImportCredential");
    let (_, name) = credential.split_once(':').expect("a name in the unit");
    assert!(paths.instance_key.ends_with(Path::new(UNIT).join(name)));
    assert_eq!(value(HELPER, "ListenStream"), HELPER_SOCKET);
    assert_eq!(value(HELPER, "SocketUser"), value(UNIT, "User"));
}
