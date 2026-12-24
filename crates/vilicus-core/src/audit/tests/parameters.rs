//! What stands for the parameters of an action in its entry (D176).

use std::fs;

use super::*;
use crate::clock::testing::SetClocks;
use crate::core_db::tests::{new_paths, utc};
use crate::core_db::{BesideNewCoreDb, CoreDbUnavailable, create};
use crate::record::tests::noon;
use crate::sockets::tests::runtime;

const ACT: ActionName = ActionName::from_static("test.act");

fn entry_of(parameters: &impl Wire, number: u8, hashes: &ParameterHashes) -> AuditEntry {
    let audited = Audited::new(ACT, Tier::ReversibleWrite, parameters).expect("hashed");
    let event = Event::Command {
        audited: &audited,
        outcome: AuditOutcome::Done,
    };
    let owed = event.entry(noon(), [number; 10], hashes).expect("made");
    owed.entry().clone()
}

/// The entry says whether it was made of given parameters to whoever has the key, and to nobody else.
#[test]
fn an_entry_has_a_hash_only_the_key_of_the_core_makes() {
    let title = "Buy bread".to_owned();
    let entry = entry_of(&title, 1, &keyed_hashes());
    assert_eq!(entry.parameters, hash_of(entry.id, &title));
    assert_ne!(entry.parameters, hash_of(entry.id, &"Buy milk".to_owned()));
    let canonical = CanonicalBytes::encode(&title).expect("encoded");
    let plain = ParametersHash(vilicus_crypto::sha256(canonical.as_bytes()));
    assert_ne!(entry.parameters, plain);
}

/// Whoever reads the log does not see that two actions were asked with the same parameters.
#[test]
fn equal_parameters_do_not_look_alike() {
    let hashes = keyed_hashes();
    let [first, second] = [1, 2].map(|number| entry_of(&7_u64, number, &hashes));
    assert_ne!(first.parameters, second.parameters);
}

/// Without the key of the Core an entry says so. It never has a hash that anybody can try values against.
#[test]
fn without_a_key_an_entry_says_nothing_of_the_parameters() {
    let entry = entry_of(&true, 1, &ParameterHashes::default());
    assert_eq!(entry.parameters, ParametersHash::NONE);
}

/// The hash without a key stays in the Core, whatever it writes in its log.
#[test]
fn the_plain_hash_is_not_shown() {
    let shown = |value: bool| {
        let audited = Audited::new(ACT, Tier::ReversibleWrite, &value);
        format!("{:?}", audited.expect("hashed"))
    };
    assert_eq!(shown(true), shown(false));
}

/// The key is there from the first attempt at `core.db`, before any unlock, and also when that file does not
/// open. The entry `vilicus instance create` leaves is under the same one.
#[test]
fn the_key_does_not_wait_for_core_db() {
    let runtime = runtime();
    let paths = new_paths("parameters-key");
    let clocks = Arc::new(SetClocks::at(noon()));
    let open = |opening: &Opening| {
        let clocks = Arc::<SetClocks>::clone(&clocks);
        opening.open(&paths, clocks, &Arc::new(Alerts::default()), ())
    };
    let has_key = |opening: &Opening| {
        let entry = entry_of(&true, 1, opening.parameter_hashes());
        match entry.parameters {
            ParametersHash::NONE => false,
            hash => {
                assert_eq!(hash, hash_of(entry.id, &true));
                true
            }
        }
    };
    let missing_file = Opening::default();
    assert!(!has_key(&missing_file));
    assert!(matches!(
        open(&missing_file),
        Err(CoreDbUnavailable::Refused(_))
    ));
    assert!(has_key(&missing_file));
    // One Core at a time has the directory.
    drop(missing_file);

    let beside = BesideNewCoreDb::NewWrappers;
    create(&paths, &utc(), beside, &*clocks).expect("created");
    fs::rename(&paths.instance_key, paths.data.join("away")).expect("moved");
    let missing_key = Opening::default();
    assert!(matches!(
        open(&missing_key),
        Err(CoreDbUnavailable::NoInstanceKey(_))
    ));
    assert!(!has_key(&missing_key));
    drop(missing_key);

    fs::rename(paths.data.join("away"), &paths.instance_key).expect("moved");
    let opening = Opening::default();
    open(&opening).expect("opened");
    assert!(has_key(&opening));
    let core_db = opening.get().expect("open");
    let (owed, _) = runtime.block_on(core_db.owed_entries()).expect("read");
    let created = owed[0].entry();
    let zone = utc().as_str().to_owned();
    assert_eq!(created.parameters, hash_of(created.id, &zone));
}
