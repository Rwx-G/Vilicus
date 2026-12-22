//! Story 4.8, AC4 and AC5: the seals of a backup, what each is bound to, what a repeating generator
//! repeats, and the refusals.

use super::*;
use crate::argon2id::CheckedCost;
use crate::argon2id::test_runtime::{block_on, sleep};
use crate::backup_key::tests::{confirmed, private_key_costing, private_key_of, small_cost};
use crate::hpke_profile::FixedSeed;
use crate::memory::wiped;
use crate::test_support::{hex, written_secrets};
use crate::{
    Argon2idParams, BackupSecret, admit_derivation, derive_backup_private_key,
    derive_new_backup_public_key,
};

const RUN: BackupRun = BackupRun {
    sequence_number: 41,
    created_at: UtcMillis::UNIX_EPOCH,
};
const NAME: &[u8] = b"household/tasks.db";
const WRAPPER: &[u8] = b"a passphrase wrapper";

/// A backup that repeats the sequence number of [`RUN`], later: a restored snapshot's.
fn later() -> BackupRun {
    BackupRun {
        created_at: UtcMillis::from_millis(1).expect("an instant"),
        ..RUN
    }
}

fn next() -> BackupRun {
    BackupRun {
        sequence_number: RUN.sequence_number + 1,
        ..RUN
    }
}

fn id() -> Id {
    "017f22e2-79b0-7cc3-98c4-dc0c0c07398f".parse().expect("id")
}

fn key_of(fill: u8) -> SymmetricKey {
    let mut slot = Slot::new().expect("slot");
    slot.with_key_mut(|key| *key = [fill; KEY_LEN])
        .expect("planted");
    SymmetricKey::from_slot(slot)
}

fn instance(fill: u8) -> InstanceKey {
    InstanceKey::from_key(key_of(fill), 3)
}

fn audit(fill: u8) -> AuditKey {
    AuditKey::from_key(key_of(fill))
}

fn bytes_of(key: &impl HoldsKey) -> [u8; KEY_LEN] {
    key.symmetric(token())
        .slot()
        .with_key(|bytes| *bytes)
        .expect("read")
}

/// One seal of each kind of item, of one backup.
fn seals(to: &BackupPublicKey, run: BackupRun) -> [BackupSeal; 4] {
    let instance = instance(0x49);
    let (instance_key, mut sealer) = instance.seal_for_backup(to, run).expect("seal");
    [
        instance_key,
        audit(0x41).seal_for_backup(to, run).expect("seal"),
        sealer.passphrase_wrapper(WRAPPER).expect("seal"),
        sealer.file_name(NAME).expect("seal"),
    ]
}

/// The seal of the instance key of `fill` and the sealer it comes with, under the id and seed every
/// other seal of a repeating generator has.
fn repeating(to: &BackupPublicKey, run: BackupRun, fill: u8) -> (BackupSeal, BackupSealer) {
    instance(fill)
        .seal_for_backup_with(to, run, id(), &mut FixedSeed::new([5; 32]))
        .expect("seal")
}

/// Opens `seal` as `item`, for its content or its refusal.
fn open_as(
    private_key: &BackupPrivateKey,
    seal: &BackupSeal,
    run: BackupRun,
    item: BackupItem,
) -> Result<Vec<u8>, CryptoError> {
    match item {
        BackupItem::InstanceKey { version } => {
            let key = private_key.open_instance_key(seal, run)?;
            assert_eq!(key.version(), version);
            Ok(bytes_of(&key.assume_confirmed()).to_vec())
        }
        BackupItem::AuditKey => private_key
            .open_audit_key(seal, run)
            .map(|key| bytes_of(&key.assume_confirmed()).to_vec()),
        BackupItem::PassphraseWrapper { number } => private_key
            .open_passphrase_wrapper(seal, run, number)
            .map(|data| data.unconfirmed().to_vec()),
        BackupItem::FileName { number } => private_key
            .open_file_name(seal, run, number)
            .map(|data| data.unconfirmed().to_vec()),
    }
}

/// AC4: what a backup seals is stored, read back and opened by the private key, and holds no content
/// in clear.
#[test]
fn every_item_opens_as_it_was_sealed() {
    let private_key = private_key_of(1);
    let contents = [&[0x49; KEY_LEN][..], &[0x41; KEY_LEN], WRAPPER, NAME];
    for (seal, content) in seals(&private_key.planted_public_key(), RUN)
        .iter()
        .zip(contents)
    {
        let bytes = seal.to_bytes();
        assert!(!bytes.windows(content.len()).any(|found| found == content));
        let stored = BackupSeal::from_bytes(&bytes).expect("read");
        assert_eq!(stored, *seal);
        assert_eq!(stored.run(), RUN);
        assert_eq!(
            stored.derivation_cost(),
            private_key.planted_public_key().derivation_cost()
        );
        assert_eq!(
            open_as(&private_key, &stored, RUN, stored.item()).as_deref(),
            Ok(content)
        );
    }
}

/// The instance key opened from a backup derives what the sealed one does.
#[test]
fn a_restored_instance_key_derives_the_same_keys() {
    let private_key = private_key_of(1);
    let [seal, ..] = seals(&private_key.planted_public_key(), RUN);
    let opened = private_key.open_instance_key(&seal, RUN).expect("open");
    let derived = |key: &InstanceKey| bytes_of(&key.core_metadata_key().expect("derived"));
    assert_eq!(
        derived(&opened.assume_confirmed()),
        derived(&instance(0x49))
    );
}

/// AC4: no seal opens as another item, or as the same item of another backup, whether the reader
/// asks for what the seal does not state or the seal is edited to state what the reader asks for.
#[test]
fn a_seal_opens_as_its_own_item_of_its_own_backup_only() {
    let private_key = private_key_of(1);
    let seals = seals(&private_key.planted_public_key(), RUN);
    let mut items: Vec<BackupItem> = seals.iter().map(BackupSeal::item).collect();
    items.extend([
        BackupItem::InstanceKey { version: 4 },
        BackupItem::PassphraseWrapper { number: 1 },
        BackupItem::FileName { number: 1 },
    ]);
    for seal in &seals {
        for item in &items {
            for run in [RUN, later(), next()] {
                if (*item, run) == (seal.item(), RUN) {
                    continue;
                }
                let restated = BackupSeal {
                    item: *item,
                    run,
                    ..seal.clone()
                };
                assert_eq!(
                    open_as(&private_key, &restated, run, *item),
                    Err(CryptoError::Open),
                    "{:?} restated as {item:?} of {run:?}",
                    seal.item()
                );
                // The version of an instance key is what its seal states, not what is asked for.
                let same_kind = matches!(
                    (seal.item(), item),
                    (
                        BackupItem::InstanceKey { .. },
                        BackupItem::InstanceKey { .. }
                    )
                );
                if !same_kind || run != RUN {
                    assert_eq!(
                        open_as(&private_key, seal, run, *item),
                        Err(CryptoError::Open),
                        "{:?} asked for as {item:?} of {run:?}",
                        seal.item()
                    );
                }
            }
        }
    }
}

/// AC4: the seals made to the public key of one secret open with that secret typed back, and with no
/// other: a wrong one derives a key pair as well, which opens nothing.
#[test]
fn a_wrong_secret_opens_nothing() {
    let _alone = written_secrets();
    let cost = small_cost();
    let (new, right) = confirmed();
    let (_, wrong) = confirmed();
    let permit = block_on(admit_derivation(&cost, sleep)).expect("admitted");
    let to = derive_new_backup_public_key(permit, &cost, &new).expect("derived");
    let seals = seals(&to, RUN);
    let restored = |text: &str| {
        let secret = BackupSecret::read(text).expect("a backup secret");
        let cost = seals[0].derivation_cost();
        let permit = block_on(cost.admit_derivation(sleep)).expect("admitted");
        derive_backup_private_key(permit, &cost, &secret).expect("derived")
    };
    let (right, wrong) = (restored(&right), restored(&wrong));
    assert!(right.matches(&to));
    assert!(!wrong.matches(&to));
    for seal in &seals {
        assert!(open_as(&right, seal, RUN, seal.item()).is_ok());
        assert_eq!(
            open_as(&wrong, seal, RUN, seal.item()),
            Err(CryptoError::Open)
        );
    }
}

/// A seal that states another cost than the one the private key was derived with does not open, even
/// made so to the right key, as only a forger does: one derivation opens a whole backup.
#[test]
fn a_seal_of_another_cost_is_refused() {
    let private_key = private_key_of(1);
    let current = CheckedCost::new(Argon2idParams::PASSPHRASE_V1).expect("cost");
    let same_key = private_key_costing(1, current);
    assert_ne!(
        same_key.planted_public_key(),
        private_key.planted_public_key()
    );
    for seal in seals(&same_key.planted_public_key(), RUN) {
        assert!(open_as(&same_key, &seal, RUN, seal.item()).is_ok());
        assert_eq!(
            open_as(&private_key, &seal, RUN, seal.item()),
            Err(CryptoError::Open)
        );
    }
}

/// Opened data is in a buffer that is wiped when it is dropped.
#[test]
fn opened_data_is_wiped_on_drop() {
    fn is_wiped(_: &impl zeroize::ZeroizeOnDrop) {}
    let private_key = private_key_of(1);
    let [.., name] = seals(&private_key.planted_public_key(), RUN);
    let UnconfirmedBackupData(buffer) = private_key.open_file_name(&name, RUN, 0).expect("open");
    is_wiped(&buffer);
}

/// AC4: another private key opens nothing, and the slot a refused key was opened into is wiped.
#[test]
fn another_private_key_opens_nothing() {
    let seals = seals(&private_key_of(1).planted_public_key(), RUN);
    let other = private_key_of(2);
    for seal in &seals {
        assert_eq!(
            open_as(&other, seal, RUN, seal.item()),
            Err(CryptoError::Open)
        );
    }
    wiped::take();
    assert!(other.open_instance_key(&seals[0], RUN).is_err());
    assert!(other.open_audit_key(&seals[1], RUN).is_err());
    let slots = wiped::take();
    assert_eq!(slots.len(), 2);
    assert!(slots.iter().all(|(_, bytes)| *bytes == [0; KEY_LEN]));
}

/// AC4: a seal with any one bit flipped is refused, as it is read or as it is opened.
#[test]
fn a_seal_with_any_bit_flipped_is_refused() {
    let private_key = private_key_of(1);
    for seal in seals(&private_key.planted_public_key(), RUN) {
        let bytes = seal.to_bytes();
        for bit in 0..8 * bytes.len() {
            let mut edited = bytes.clone();
            edited[bit / 8] ^= 1 << (bit % 8);
            if let Ok(read) = BackupSeal::from_bytes(&edited) {
                assert_eq!(
                    open_as(&private_key, &read, RUN, seal.item()),
                    Err(CryptoError::Open),
                    "bit {bit} of {:?}",
                    seal.item()
                );
            }
        }
    }
}

/// Each refusal of a seal as it is read: `bytes` replaces the encoding's from `at`.
#[test]
fn a_malformed_seal_is_refused() {
    let private_key = private_key_of(1);
    let seals = seals(&private_key.planted_public_key(), RUN);
    let params = private_key.planted_public_key().derivation_cost().params();
    let item = |kind, number| WrapperError::UnknownBackupItem { kind, number };
    let encoded = seals[1].to_bytes();
    for (at, bytes, refusal) in [
        (
            0,
            hex("0000"),
            WrapperError::OlderThanAccepted { version: 0 },
        ),
        (0, hex("0002"), WrapperError::UnknownVersion { version: 2 }),
        (2, hex("0021"), WrapperError::UnknownKem { id: 0x21 }),
        (4, hex("0003"), WrapperError::UnknownKdf { id: 3 }),
        (6, hex("0003"), WrapperError::UnknownAead { id: 3 }),
        (
            8,
            hex("00000010"),
            WrapperError::UnknownArgon2Version { version: 0x10 },
        ),
        (
            12,
            hex("00000400"),
            WrapperError::BackupKeyCost {
                memory_kib: 1024,
                passes: params.passes,
                lanes: params.lanes,
            },
        ),
        (24, hex("0000"), item(0, 0)),
        (24, hex("0005"), item(5, 0)),
        (24, hex("00020000000000000001"), item(2, 1)),
        (24, hex("00010000000100000000"), item(1, 1 << 32)),
        (
            42,
            hex("7fffffffffffffff"),
            WrapperError::InvalidCreationTime,
        ),
        (50, vec![0; 16], WrapperError::InvalidId),
    ] {
        let mut edited = encoded.clone();
        edited[at..at + bytes.len()].copy_from_slice(&bytes);
        assert_eq!(BackupSeal::from_bytes(&edited), Err(refusal), "at {at}");
    }
    for len in 0..encoded.len() {
        assert!(BackupSeal::from_bytes(&encoded[..len]).is_err(), "{len}");
    }
    let longer = [encoded.as_slice(), &[0]].concat();
    assert!(BackupSeal::from_bytes(&longer).is_err());
}

/// A key's seal whose content is not a key's length, which only a forger makes, is refused.
#[test]
fn a_key_of_another_length_is_refused() {
    let private_key = private_key_of(1);
    let instance = instance(0x49);
    let (_, sealer) = instance
        .seal_for_backup(&private_key.planted_public_key(), RUN)
        .expect("seal");
    let item = BackupItem::InstanceKey { version: 3 };
    let short = sealer
        .data_with(item, &[7; KEY_LEN - 1], id(), &mut OsGenerator::new())
        .expect("seal");
    assert_eq!(
        private_key.open_instance_key(&short, RUN).err(),
        Some(CryptoError::Open)
    );
}

/// The exclusive or of two byte strings: of two ciphertexts under one key and nonce, that of their
/// plaintexts.
fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(a, b)| a ^ b).collect()
}

/// AC5, the first case of the module's table: the generator, the seal's id and the sequence number
/// repeat, as after a snapshot restored twice, and the creation time does not. The encapsulated key
/// repeats; the commitment and the keystream do not, even for the same content.
#[test]
fn a_repeated_generator_in_another_backup_repeats_the_encapsulated_key_only() {
    let to = private_key_of(1).planted_public_key();
    let made = [RUN, later()].map(|run| {
        let (instance_key, sealer) = repeating(&to, run, 0x49);
        let item = BackupItem::FileName { number: 0 };
        let seed = || FixedSeed::new([5; 32]);
        [
            instance_key,
            sealer
                .data_with(item, NAME, id(), &mut seed())
                .expect("seal"),
            audit(0x41)
                .seal_for_backup_with(&to, run, id(), &mut seed())
                .expect("seal"),
        ]
    });
    for (first, second) in made[0].iter().zip(&made[1]) {
        assert_eq!(first.encapsulated_key, second.encapsulated_key);
        assert_ne!(first.commitment, second.commitment);
        assert_ne!(first.ciphertext, second.ciphertext);
    }
}

/// AC5, the second and third cases: the creation time repeats too. Two contents then differ in their
/// commitments and keystreams, so the ciphertexts do not give the contents' exclusive or; one content
/// gives the same seal.
#[test]
fn a_repeated_generator_and_header_never_seal_two_contents_under_one_key() {
    let to = private_key_of(1).planted_public_key();
    let mut other_name = NAME.to_vec();
    other_name[0] ^= 1;
    let file_name = |content: &[u8]| {
        let item = BackupItem::FileName { number: 0 };
        let (_, sealer) = repeating(&to, RUN, 0x49);
        sealer
            .data_with(item, content, id(), &mut FixedSeed::new([5; 32]))
            .expect("seal")
    };
    let instance_key = |fill| repeating(&to, RUN, fill).0;
    let audit_key = |fill| {
        audit(fill)
            .seal_for_backup_with(&to, RUN, id(), &mut FixedSeed::new([5; 32]))
            .expect("seal")
    };
    for (first, same, second, difference) in [
        (
            file_name(NAME),
            file_name(NAME),
            file_name(&other_name),
            xor(NAME, &other_name),
        ),
        (
            instance_key(1),
            instance_key(1),
            instance_key(2),
            vec![3; KEY_LEN],
        ),
        (audit_key(1), audit_key(1), audit_key(2), vec![3; KEY_LEN]),
    ] {
        assert_eq!(first, same);
        assert_eq!(first.header(), second.header());
        assert_eq!(first.encapsulated_key, second.encapsulated_key);
        assert_ne!(first.commitment, second.commitment);
        assert_ne!(xor(&first.ciphertext, &second.ciphertext), difference);
    }
}

/// A commitment tells nothing without the instance key: under another instance key, or in another
/// backup, one content has another commitment.
#[test]
fn a_commitment_depends_on_the_key_and_the_backup() {
    let to = private_key_of(1).planted_public_key();
    let commitment = |fill, run| {
        let (_, sealer) = instance(fill).seal_for_backup(&to, run).expect("seal");
        let item = BackupItem::FileName { number: 0 };
        sealer
            .data_with(item, NAME, id(), &mut OsGenerator::new())
            .expect("seal")
            .commitment
    };
    let first = commitment(1, RUN);
    assert_eq!(commitment(1, RUN), first);
    assert_ne!(commitment(2, RUN), first);
    assert_ne!(commitment(1, later()), first);
    assert_ne!(commitment(1, next()), first);
}

/// F12: a seal made with nothing but the public key opens. What it holds is of a type that does
/// nothing, and the restore must not take it as the instance's (Story 12.4).
#[test]
fn a_forged_seal_opens_as_an_unconfirmed_key() {
    let private_key = private_key_of(1);
    let forger = instance(0x66);
    let (forged, _) = forger
        .seal_for_backup(&private_key.planted_public_key(), RUN)
        .expect("seal");
    assert!(private_key.open_instance_key(&forged, RUN).is_ok());
}

/// A sealer numbers the items it is given, and a refused one takes no number.
#[test]
fn a_sealer_numbers_its_items() {
    let to = private_key_of(1).planted_public_key();
    let instance = instance(0x49);
    let (_, mut sealer) = instance.seal_for_backup(&to, RUN).expect("seal");
    let too_long = vec![0; usize::from(u16::MAX) + 1];
    let refused = Some(CryptoError::ContextPartTooLong {
        len: too_long.len(),
    });
    for number in 0..3 {
        assert_eq!(sealer.file_name(&too_long).err(), refused);
        assert_eq!(sealer.passphrase_wrapper(&too_long).err(), refused);
        let name = sealer.file_name(NAME).expect("seal");
        assert_eq!(name.item(), BackupItem::FileName { number });
        let wrapper = sealer.passphrase_wrapper(WRAPPER).expect("seal");
        assert_eq!(wrapper.item(), BackupItem::PassphraseWrapper { number });
    }
    let longest = vec![7; usize::from(u16::MAX)];
    let seal = sealer.file_name(&longest).expect("the longest content");
    let stored = BackupSeal::from_bytes(&seal.to_bytes()).expect("read");
    assert_eq!(
        open_as(&private_key_of(1), &stored, RUN, stored.item()),
        Ok(longest)
    );
}

/// A creation time before the epoch, which no seal's id can hold, is refused.
#[test]
fn a_creation_time_before_the_epoch_is_refused() {
    let to = private_key_of(1).planted_public_key();
    let run = BackupRun {
        created_at: UtcMillis::from_millis(-1).expect("an instant"),
        ..RUN
    };
    let instance = instance(0x49);
    // No sealer comes from the product's entry point for such a run; this one is given its id.
    let (_, mut sealer) = repeating(&to, run, 0x49);
    for refused in [
        instance.seal_for_backup(&to, run).map(|(seal, _)| seal),
        sealer.file_name(NAME),
        sealer.passphrase_wrapper(WRAPPER),
        audit(0x41).seal_for_backup(&to, run),
    ] {
        assert_eq!(refused.err(), Some(CryptoError::CreationTime));
    }
}

/// The seals of the four items under fixed inputs, against what `hpke-rs` 0.8.0 computed from the
/// header, commitment and `info` written out in `oracles/hpke/src/backups.rs`, whose
/// `backup-known-answer` check recomputes the file.
#[test]
fn the_seals_match_the_known_answer() {
    let mut slot = Slot::new().expect("slot");
    slot.with_key_mut(|out| hpke_profile::derive_key_pair(&[0x11; KEY_LEN], out))
        .expect("derived");
    let cost = CheckedCost::new(Argon2idParams::PASSPHRASE_V1).expect("cost");
    let to = BackupPrivateKey::from_key(SymmetricKey::from_slot(slot), cost)
        .expect("key pair")
        .planted_public_key();
    let run = BackupRun {
        created_at: UtcMillis::from_millis(1_793_577_600_000).expect("an instant"),
        ..RUN
    };
    let instance = instance(0x49);
    let seed = || FixedSeed::new([0x22; 32]);
    let (instance_key, sealer) = instance
        .seal_for_backup_with(&to, run, id(), &mut seed())
        .expect("seal");
    let wrapper = BackupItem::PassphraseWrapper { number: 0 };
    let name = BackupItem::FileName { number: 7 };
    let made = [
        Ok(instance_key),
        audit(0x41).seal_for_backup_with(&to, run, id(), &mut seed()),
        sealer.data_with(wrapper, WRAPPER, id(), &mut seed()),
        sealer.data_with(name, NAME, id(), &mut seed()),
    ]
    .map(|seal| seal.expect("seal").to_bytes());
    let known = include_str!("../../tests/data/backup/known_seals.txt");
    let known: Vec<Vec<u8>> = known.lines().map(hex).collect();
    assert_eq!(known, made);
}
