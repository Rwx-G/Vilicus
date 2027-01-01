//! Story 10.13: the keys of the state stores of plugins (D95).

use std::collections::HashMap;

use crate::hierarchy::sealed::token;
use crate::key::Slot;
use crate::test_support::hex;
use crate::{FileKey, InstanceKey, MemberDek, PartitionRoot};
use vilicus_types::ModuleName;

use super::*;

fn key_of(bytes: [u8; 32]) -> SymmetricKey {
    let mut slot = Slot::new().expect("slot");
    slot.with_key_mut(|key| *key = bytes).expect("planted");
    SymmetricKey::from_slot(slot)
}

fn bytes_of(key: &impl HoldsKey) -> [u8; 32] {
    let slot = key.symmetric(token()).slot();
    slot.with_key(|bytes| *bytes).expect("read")
}

fn sequence() -> [u8; 32] {
    core::array::from_fn(|index| u8::try_from(index).expect("small"))
}

fn id(text: &str) -> Id {
    text.parse().expect("test id")
}

fn ella() -> Id {
    id("017f22e2-79b0-7cc3-98c4-dc0c0c07398f")
}

fn other() -> Id {
    id("017f22e2-79b0-7cc3-98c4-dc0c0c073990")
}

fn of_household(version: u32) -> PluginStateRoot {
    let instance = InstanceKey::from_key(key_of(sequence()), version);
    instance.plugin_state_root().expect("a root")
}

fn of_member(member: Id, version: u32) -> PluginStateRoot {
    let dek = MemberDek::from_key(key_of(sequence()), member, version);
    dek.plugin_state_root().expect("a root")
}

/// Against HKDF-SHA-256 computed with Python's `hmac` and `hashlib`, from the key 0x00..0x1f.
#[test]
fn each_derivation_matches_a_known_answer() {
    let (household, member) = (of_household(1), of_member(ella(), 2));
    let cases = [
        (
            "f859f97aaac504eb7ee4c3aaa93faa76bd1f721599a8872d88866b0caeab3290",
            bytes_of(&household),
        ),
        (
            "9eb5a08ad82e665fe19cbb7c4c43253d06316d2080c8b07b0663008a6607a7b0",
            bytes_of(&member),
        ),
        (
            "58217e37ae78a86910af274a5ee66132585a8e7faa748118468907ca09d660c3",
            bytes_of(&household.store_key(other(), 0).expect("a key")),
        ),
        (
            "3543a8c68c3a1ed97e190ceaf77615e8e2c71a26671f9e110ac3f47fb9dada90",
            bytes_of(&member.store_key(other(), 5).expect("a key")),
        ),
    ];
    for (expected, derived) in cases {
        assert_eq!(derived.to_vec(), hex(expected));
    }
}

/// Every root is of the same 256 bits, so what tells two stores apart is the derivation alone: another plugin, another
/// owner, another version of the owner's key or another generation has another key. The id of a plugin and that of a
/// member may be the same bits.
#[test]
fn no_two_stores_share_a_key() {
    let mut seen = HashMap::new();
    for version in [1, 2] {
        for root in [
            of_household(version),
            of_member(ella(), version),
            of_member(other(), version),
        ] {
            assert_eq!(root.version(), version);
            for plugin in [ella(), other()] {
                for generation in [0, 1] {
                    let key = root.store_key(plugin, generation).expect("a key");
                    assert_eq!((key.plugin(), key.partition()), (plugin, root.partition()));
                    assert_eq!(
                        (key.root_version(), key.generation()),
                        (version, generation)
                    );
                    let store = (plugin, key.partition().to_string(), version, generation);
                    let earlier = seen.insert(bytes_of(&key), store.clone());
                    assert_eq!(earlier, None, "{store:?}");
                }
            }
        }
    }
}

/// The root the Core keeps opens no module file, and none of a module file opens a store: the same bits under the two
/// labels give two keys, whatever the context.
#[test]
fn a_store_has_the_key_of_no_module_file() {
    let dek = MemberDek::from_key(key_of(sequence()), ella(), 1);
    let root = of_member(ella(), 1);
    assert_ne!(bytes_of(&root), bytes_of(&dek));
    let store = root.store_key(other(), 0).expect("a key");
    let file = |key: Result<FileKey, CryptoError>| bytes_of(&key.expect("a key"));
    for module in ["state", "tasks"] {
        let module = ModuleName::from_static(module);
        assert_ne!(bytes_of(&store), file(dek.file_key(&module, 0)));
    }
}
