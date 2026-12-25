//! What stands for the parameters of an action in its entry (D176).

use std::fs;

use super::*;
use crate::clock::testing::SetClocks;
use crate::core_db::tests::{new_paths, utc};
use crate::core_db::{BesideNewCoreDb, CoreDbUnavailable, create};
use crate::execution::threads::tests::Joined;
use crate::record::RecordError;
use crate::record::tests::{content, noon, open_new};
use crate::record::tests_call::{
    TestStamper, ella, new_invocation, note, notes_module, own_action, run_call,
};
use crate::sockets::tests::runtime;

const ACT: ActionName = ActionName::from_static("test.act");

fn entry_of(parameters: &impl Wire, number: u8, hashes: &ParameterHashes) -> AuditEntry {
    let audited = Audited::new(ACT, Tier::ReversibleWrite, parameters).expect("hashed");
    let event = Event::Command {
        audited: &audited,
        standing: Standing::Ordinary,
        outcome: AuditOutcome::Done,
    };
    let owed = event.entry(noon(), [number; 10], hashes).expect("made");
    owed.entry().clone()
}

/// The entry says whether it was made of given parameters to whoever has the key, and to nobody else.
#[test]
fn an_entry_has_a_hash_only_the_key_of_the_core_makes() {
    let title = "Buy bread".to_owned();
    let entry = entry_of(&title, 1, keyed_hashes());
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
    let [first, second] = [1, 2].map(|number| entry_of(&7_u64, number, hashes));
    assert_ne!(first.parameters, second.parameters);
}

/// Without the key of the Core an entry says so. It never has a hash that anybody can try values against.
#[test]
fn without_a_key_an_entry_says_nothing_of_the_parameters() {
    let entry = entry_of(&true, 1, &ParameterHashes::unkeyed());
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
    let (threads, runtime) = (Joined::new(), runtime());
    let paths = new_paths("parameters-key");
    let clocks = Arc::new(SetClocks::at(noon()));
    let open = |opening: &Opening| {
        let clocks = Arc::<SetClocks>::clone(&clocks);
        opening.open(&paths, clocks, &Arc::default(), &threads)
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

/// Tells the test below that it is the process whose keys are wiped.
const WIPED: &str = "VILICUS_TEST_WIPED_KEYS";

/// D176: a call that commits as a Core that panics has wiped its keys is rolled back. An entry that says "not
/// hashed" would tell that this Core could not read its instance key. In a process of its own.
#[test]
fn a_call_whose_parameters_cannot_be_hashed_any_more_is_rolled_back() {
    if std::env::var_os(WIPED).is_none() {
        let ran = std::process::Command::new(std::env::current_exe().expect("this test"))
            .args(["--exact", "--nocapture"])
            .arg("audit::tests::parameters::a_call_whose_parameters_cannot_be_hashed_any_more_is_rolled_back")
            .env(WIPED, "1")
            .output()
            .expect("ran");
        let said = String::from_utf8_lossy(&ran.stdout);
        assert!(
            ran.status.success() && said.contains("1 passed"),
            "{said}{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        return;
    }
    let module = notes_module();
    let (_, handle) = open_new(module, "wiped");
    let mut stamper = TestStamper::at(noon());
    let by = own_action(ella());
    let mut add = |is_wiped: bool| {
        let invocation = new_invocation(&by);
        run_call(&handle, module, &by, &invocation, &mut stamper, |records| {
            if is_wiped {
                vilicus_crypto::wipe_key_memory_before_abort();
            }
            records.insert("notes", &note("Pommes"), &[])
        })
    };
    assert!(add(false).is_ok());
    let before = content(&handle);
    assert!(matches!(add(true), Err(RecordError::NoAuditEntry)));
    assert_eq!(content(&handle), before);
}
