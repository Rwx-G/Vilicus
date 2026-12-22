//! Story 4.8, AC1 to AC3: the derivation of the backup key pair, its known answer, what is stored of
//! it, and the refusals.

use super::*;
use crate::argon2id::admit_derivation;
use crate::argon2id::test_runtime::{block_on, sleep};
use crate::error::WrittenSecretError;
use crate::key::KEY_LEN;
use crate::memory::wiped;
use crate::test_support::{hex, key_memory, written_secrets};
use crate::written_secret::RecoverySecret;

include!("../../tests/data/backup/known_answer.rs");

/// The backup secret of the known answer, for the other tests.
pub(crate) const BACKUP_SECRET: &str = SECRET_TEXT;

/// The cost of the known answer's chain `index`; the first is below the floor.
fn chain(index: usize) -> (CheckedCost, Vec<u8>, Vec<u8>) {
    let ((memory_kib, passes, lanes), stretched, public_key) = CHAINS[index];
    let cost = CheckedCost::below_the_floor(Argon2idParams {
        memory_kib,
        passes,
        lanes,
    });
    (cost.expect("cost"), hex(stretched), hex(public_key))
}

/// A cost a test runner's locked memory covers.
pub(crate) fn small_cost() -> CheckedCost {
    chain(0).0
}

/// A stored cost, which no derivation of the tests runs: the least that format version 1 states,
/// whatever D128's floor is by now.
fn floor_cost() -> CheckedCost {
    CheckedCost::below_the_floor(Argon2idParams {
        memory_kib: 65_536,
        passes: 3,
        lanes: 4,
    })
    .expect("a cost")
}

fn admitted(cost: &CheckedCost) -> DerivationPermit<'static> {
    block_on(admit_derivation(cost, sleep)).expect("admitted")
}

fn private_key(cost: &CheckedCost, text: &str) -> BackupPrivateKey {
    let secret = BackupSecret::read(text).expect("a backup secret");
    derive_backup_private_key(admitted(cost), &BackupCost(*cost), &secret).expect("derived")
}

fn bytes_of(key: &SymmetricKey) -> [u8; KEY_LEN] {
    key.slot().with_key(|bytes| *bytes).expect("read")
}

/// A new secret shown and confirmed, and its text.
pub(crate) fn confirmed() -> (ConfirmedBackupSecret, String) {
    let new = crate::NewBackupSecret::generate().expect("secret");
    let (shown, text) = new.show(<[u8]>::to_vec).expect("shown");
    let text = String::from_utf8(text).expect("ASCII");
    let typed = shown
        .asked_groups()
        .map(|group| text.split('-').nth(group - 1).expect("a group"));
    let confirmed = shown
        .confirm(typed)
        .map_err(|refused| refused.error)
        .expect("confirmed");
    (confirmed, text)
}

fn assert_known_answer(index: usize) {
    let (cost, stretched, public_key) = chain(index);
    let secret = BackupSecret::read(SECRET_TEXT).expect("the vector");
    let salt = BACKUP_SECRET_SALT.encoded().concat();
    let key = derive_admitted(admitted(&cost), &cost, secret.written(), &salt).expect("stretched");
    assert_eq!(bytes_of(&key).as_slice(), stretched);
    let pair = private_key(&cost, SECRET_TEXT);
    assert_eq!(pair.planted_public_key().key.as_slice(), public_key);
    assert_eq!(
        pair.planted_public_key().derivation_cost().params(),
        cost.params()
    );
}

/// AC2: the chain from the secret's text to the public key, against the known answer computed outside
/// the crate, at a cost a test runner can lock.
#[test]
fn the_chain_matches_the_known_answer() {
    let _alone = written_secrets();
    assert_eq!(BACKUP_SECRET_SALT.encoded().concat(), SALT);
    assert_known_answer(0);
}

/// AC2 at the version 1 cost, where the known answer states it.
#[test]
#[ignore = "locks Argon2id working memory at the version 1 cost"]
fn the_chain_matches_the_known_answer_at_the_version_1_cost() {
    let _alone = written_secrets();
    assert_eq!(chain(1).0.params(), Argon2idParams::PASSPHRASE_V1);
    assert_known_answer(1);
}

/// AC1, AC3: the public key a host keeps, derived from the new secret, is that of the private key the
/// same secret gives later, typed back; another secret or another cost gives another pair.
#[test]
fn the_secret_gives_the_same_key_pair_each_time() {
    let _alone = written_secrets();
    let cost = small_cost();
    let (new, text) = confirmed();
    let public_key = derive_new_backup_public_key(admitted(&cost), &cost, &new).expect("derived");
    drop(new);
    let first = private_key(&cost, &text);
    let again = private_key(&cost, &text.to_lowercase());
    assert!(first.matches(&public_key));
    assert_eq!(bytes_of(&first.key), bytes_of(&again.key));

    let other = private_key(&cost, SECRET_TEXT);
    assert!(!other.matches(&public_key));
    assert_ne!(other.planted_public_key().key, public_key.key);
    let dearer = CheckedCost::below_the_floor(Argon2idParams {
        passes: cost.params().passes + 1,
        ..cost.params()
    })
    .expect("cost");
    let at_another_cost = private_key(&dearer, &text);
    assert_ne!(at_another_cost.planted_public_key().key, public_key.key);
}

/// The private key and the stretched secret are wiped before the public key is returned.
#[test]
fn a_new_public_key_leaves_no_private_key() {
    let _alone = written_secrets();
    let cost = small_cost();
    let (new, _) = confirmed();
    let permit = admitted(&cost);
    wiped::take();
    derive_new_backup_public_key(permit, &cost, &new).expect("derived");
    let slots = wiped::take();
    assert_eq!(slots.len(), 2, "the stretched secret and the private key");
    assert!(slots.iter().all(|(_, bytes)| *bytes == [0; KEY_LEN]));
}

/// A recovery secret typed as the backup secret, and the reverse, are refused as they are read, so no
/// derivation is ever asked for them.
#[test]
fn a_secret_of_the_other_kind_is_refused_by_its_mark() {
    let _alone = written_secrets();
    let other = Some(CryptoError::WrittenSecret(WrittenSecretError::OtherSecret));
    let recovery = crate::written_secret::tests::VECTOR;
    assert!(RecoverySecret::read(recovery).is_ok());
    assert_eq!(BackupSecret::read(recovery).err(), other);
    assert!(BackupSecret::read(SECRET_TEXT).is_ok());
    assert_eq!(RecoverySecret::read(SECRET_TEXT).err(), other);
}

/// A permit of another cost derives nothing, for a new secret or a typed one.
#[test]
fn a_permit_of_another_cost_is_refused() {
    let _alone = written_secrets();
    let (cost, other) = (small_cost(), floor_cost());
    let (new, text) = confirmed();
    let typed = BackupSecret::read(&text).expect("typed");
    let refused = [
        derive_new_backup_public_key(admitted(&cost), &other, &new).err(),
        derive_backup_private_key(admitted(&cost), &BackupCost(other), &typed).err(),
    ];
    assert_eq!(refused, [const { Some(CryptoError::PermitMismatch) }; 2]);
}

fn stored() -> (BackupPublicKey, Vec<u8>) {
    let key = BackupPublicKey {
        key: chain(0).2.try_into().expect("32 bytes"),
        cost: BackupCost(floor_cost()),
    };
    (key, key.to_bytes().to_vec())
}

/// AC3: what a host keeps, byte by byte, and read back.
#[test]
fn the_stored_public_key_states_its_cost() {
    let (key, bytes) = stored();
    let params = key.derivation_cost().params();
    let expected = [
        hex("000100000013"),
        params.memory_kib.to_be_bytes().to_vec(),
        params.passes.to_be_bytes().to_vec(),
        params.lanes.to_be_bytes().to_vec(),
        // The stored form of a member's public key: its version, the KEM, the key.
        hex("00010020"),
        chain(0).2,
    ]
    .concat();
    assert_eq!(bytes, expected);
    assert_eq!(BackupPublicKey::from_bytes(&bytes), Ok(key));
}

/// Each refusal of a stored public key: `bytes` replaces the encoding's from `at`.
#[test]
fn a_malformed_stored_public_key_is_refused() {
    let (_, encoded) = stored();
    let cost = |memory_kib, passes, lanes| WrapperError::BackupKeyCost {
        memory_kib,
        passes,
        lanes,
    };
    let floor = floor_cost().params();
    for (at, bytes, refusal) in [
        (
            0,
            hex("0000"),
            WrapperError::OlderThanAccepted { version: 0 },
        ),
        (0, hex("0002"), WrapperError::UnknownVersion { version: 2 }),
        (
            2,
            hex("00000010"),
            WrapperError::UnknownArgon2Version { version: 0x10 },
        ),
        (6, hex("00000400"), cost(1024, floor.passes, floor.lanes)),
        (
            6,
            hex("ffffffff"),
            cost(u32::MAX, floor.passes, floor.lanes),
        ),
        (10, hex("00000000"), cost(floor.memory_kib, 0, floor.lanes)),
        (14, hex("00000000"), cost(floor.memory_kib, floor.passes, 0)),
        (
            14,
            hex("ffffffff"),
            cost(floor.memory_kib, floor.passes, u32::MAX),
        ),
        (20, hex("0021"), WrapperError::UnknownKem { id: 0x21 }),
        (22, vec![0xff; 32], WrapperError::NonCanonicalPublicKey),
    ] {
        let mut edited = encoded.clone();
        edited[at..at + bytes.len()].copy_from_slice(&bytes);
        assert_eq!(
            BackupPublicKey::from_bytes(&edited),
            Err(refusal),
            "at {at}"
        );
    }
    for len in 0..encoded.len() {
        assert!(BackupPublicKey::from_bytes(&encoded[..len]).is_err());
    }
    let longer = [encoded.as_slice(), &[0]].concat();
    assert!(BackupPublicKey::from_bytes(&longer).is_err());
}

/// The bounds of format version 1, in figures: a backup made at any of these costs stays readable in
/// every later release, whatever the bounds for a new key pair become, so this test never changes.
/// One step outside is refused.
#[test]
fn the_costs_format_version_1_states_are_frozen() {
    let read = |memory_kib, passes, lanes| {
        let params = Argon2idParams {
            memory_kib,
            passes,
            lanes,
        };
        let bytes: Vec<u8> = [0x13, memory_kib, passes, lanes]
            .iter()
            .flat_map(|field: &u32| field.to_be_bytes())
            .collect();
        let read = read_cost(&mut Reader(&bytes)).map(|cost| cost.params());
        let refused = WrapperError::BackupKeyCost {
            memory_kib,
            passes,
            lanes,
        };
        assert!(read == Ok(params) || read == Err(refused));
        read.is_ok()
    };
    for (memory_kib, passes, lanes) in [
        (65_536, 3, 1),
        (65_536, 3, 8),
        (65_536, 64, 4),
        (393_216, 3, 4),
        (1_048_576, 3, 4),
        (1_048_576, 4, 8),
    ] {
        assert!(read(memory_kib, passes, lanes));
    }
    for (memory_kib, passes, lanes) in [
        (65_535, 3, 1),
        (65_536, 2, 1),
        (1_048_576, 2, 4),
        (1_048_577, 3, 4),
        (1_048_576, 5, 4),
        (65_536, 65, 4),
        (65_536, 3, 9),
        (65_536, 3, 0),
    ] {
        assert!(!read(memory_kib, passes, lanes));
    }
}

/// The current cost is one a new key pair may have; that of the known answer's first chain, below
/// the floor, is not, which tells the Core to have the secret replaced.
#[test]
fn a_public_key_tells_whether_its_cost_is_still_accepted() {
    let current = CheckedCost::new(Argon2idParams::PASSPHRASE_V1).expect("the current cost");
    assert!(BackupCost(current).accepted_for_a_new_key());
    assert!(!BackupCost(small_cost()).accepted_for_a_new_key());
}

/// The backup private key of 32 bytes of `fill`, whose cost is one a seal can state.
pub(crate) fn private_key_of(fill: u8) -> BackupPrivateKey {
    private_key_costing(fill, floor_cost())
}

/// The private key of [`private_key_of`], as if derived at `cost`.
pub(crate) fn private_key_costing(fill: u8, cost: CheckedCost) -> BackupPrivateKey {
    key_memory();
    let mut slot = Slot::new().expect("slot");
    slot.with_key_mut(|key| *key = [fill; KEY_LEN])
        .expect("planted");
    BackupPrivateKey::from_key(SymmetricKey::from_slot(slot), cost).expect("a key pair")
}
