//! The recovery wrapper (Story 4.5, AC2, AC3, AC5, AC6). As in `unlock/tests.rs`, the derivations at
//! real costs lock more memory than a test runner allows: they are ignored here and run by the
//! `argon2id` job (`oracles/argon2id/run.sh`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

use vilicus_crypto::testing::{self, block_on, sleep};
use vilicus_crypto::{
    Argon2idParams, NewRecoverySecret, SymmetricKey, WrapperSetKey, WrittenSecretError,
};
use vilicus_types::ARGON2ID_FLOOR_OPTIONS;

use super::*;
use crate::unlock::{CheckedPassphrase, FirstFactor, FirstFactorKind, UnlockRefused};
use crate::unlock::{passphrase_wrapper_change, prepare};

fn key_memory() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        vilicus_crypto::harden_process().expect("hardened");
        match vilicus_crypto::lock_key_memory() {
            Ok(()) | Err(vilicus_crypto::KeyMemoryError::AlreadyLocked) => {}
            Err(error) => panic!("the key pool of the tests: {error}"),
        }
    });
}

fn scratch(label: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "vilicus-core-recovery-{}-{}-{label}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).expect("scratch directory");
    dir
}

fn at(seed: u8) -> (UtcMillis, Id) {
    let time = UtcMillis::from_millis(1_793_577_600_000 + i64::from(seed)).expect("time");
    (time, Id::new_v7(time, [seed; 10]).expect("id"))
}

fn new_dek(seed: u8) -> MemberDek {
    MemberDek::generate(at(seed).1, 1).expect("dek")
}

fn set_key() -> WrapperSetKey {
    key_memory();
    let household = testing::household_key(1).expect("household key");
    household.wrapper_set_key().expect("set key")
}

fn dek_bytes(dek: &MemberDek) -> [u8; 32] {
    testing::with_key(dek, |bytes| *bytes).expect("not wiped")
}

/// A new secret, shown, its asked groups re-typed, and the text on the paper.
fn issued() -> (ConfirmedRecoverySecret, String) {
    let (shown, paper) = NewRecoverySecret::generate()
        .expect("secret")
        .show(|text| String::from_utf8(text.to_vec()).expect("ASCII"))
        .expect("shown");
    let groups: Vec<&str> = paper.split('-').collect();
    let typed = shown.asked_groups().map(|group| groups[group - 1]);
    let secret = shown.confirm(typed).ok().expect("confirmed");
    (secret, paper)
}

/// A recovery wrapper of `dek` under `kek` whose header states `kdf` and `salt`, derived from
/// nothing.
fn stated(dek: &MemberDek, kek: &SymmetricKey, kdf: Kdf, salt: &[u8], seed: u8) -> DekWrapperRow {
    let (created_at, id) = at(seed);
    Wrappers::dek_wrapper_row(
        dek,
        KekKind::Recovery,
        kek,
        kdf,
        KekDerivation::Direct,
        salt.to_vec(),
        created_at,
        id,
    )
    .expect("row")
}

fn stored(wrappers: &Wrappers, member: Id) -> Option<DekWrapperRow> {
    wrappers
        .own_dek_wrapper(member, KekKind::Recovery)
        .expect("read")
}

/// Whether a file of `directory` holds `bytes`.
fn on_disk(directory: &Path, bytes: &[u8]) -> bool {
    fs::read_dir(directory).expect("directory").any(|entry| {
        let content = fs::read(entry.expect("entry").path()).expect("file");
        content.windows(bytes.len()).any(|window| window == bytes)
    })
}

/// AC2, AC6: a mistyped secret, a member without a recovery wrapper, and a header outside the floor
/// and the ceiling or with another salt or KDF are refused before an admission can be asked for:
/// only [`PreparedRecovery`] gives one, and it is made of a checked secret and a checked header.
#[test]
fn a_bad_secret_or_header_is_refused_before_an_admission_is_asked_for() {
    let set_key = set_key();
    let (_, paper) = issued();
    let mut mistyped: Vec<char> = paper.chars().collect();
    mistyped[8] = if mistyped[8] == '7' { '9' } else { '7' };
    let mistyped: String = mistyped.into_iter().collect();
    assert!(matches!(
        RecoverySecret::read(&mistyped),
        Err(CryptoError::WrittenSecret(WrittenSecretError::Group {
            group: 2
        }))
    ));

    let read = || RecoverySecret::read(&paper).expect("the secret on the paper");
    let kek = SymmetricKey::generate().expect("kek");
    let (memory_kib, passes) = ARGON2ID_FLOOR_OPTIONS[1];
    let floor = Argon2idParams {
        memory_kib,
        passes,
        lanes: 4,
    };
    let below = Argon2idParams {
        memory_kib: memory_kib - 1,
        ..floor
    };
    let mut wrappers = Wrappers::create(&scratch("headers")).expect("wrappers.db");
    let gate = &UnlockGate::new();
    let mut prepared = |kdf: Kdf, salt: &[u8], seed: u8| {
        let dek = new_dek(seed);
        let row = stated(&dek, &kek, kdf, salt, seed);
        wrappers
            .write_now(&set_key, &set_key, &[replacing(row, None)])
            .expect("written");
        prepare_recovery(gate, dek.member(), read(), &wrappers)
    };
    assert!(matches!(
        prepared(Kdf::Argon2id(below), &[1; 16], 1),
        Err(error @ RecoveryRefused::Cost(CryptoError::Argon2idCost { .. }))
            if error.alert() == Some(AdultsAlert::WrappersRefused)
    ));
    assert!(matches!(
        prepared(Kdf::Argon2id(floor), &[1; 15], 2),
        Err(RecoveryRefused::NotARecoveryWrapper)
    ));
    assert!(matches!(
        prepared(Kdf::None, &[1; 16], 3),
        Err(error @ RecoveryRefused::NotARecoveryWrapper)
            if error.alert() == Some(AdultsAlert::WrappersRefused)
    ));
    let malformed =
        RecoveryRefused::Keys(KeyError::Format(vilicus_crypto::WrapperError::Truncated));
    assert_eq!(malformed.alert(), Some(AdultsAlert::WrappersRefused));
    assert_eq!(RecoveryRefused::WrongSecret.alert(), None);
    let good = prepared(Kdf::Argon2id(floor), &[1; 16], 4);
    assert!(good.is_ok_and(|good| good.cost.params() == floor));
    assert!(matches!(
        prepare_recovery(gate, at(5).1, read(), &wrappers),
        Err(RecoveryRefused::NoRecoveryWrapper)
    ));
    assert!(matches!(
        RecoveryRefused::from(CryptoError::Argon2idBusy),
        RecoveryRefused::Busy
    ));
}

/// AC5: the write of a new recovery wrapper removes the previous one in its transaction, from the
/// set and from the files; and it replaces the one read when the secret was issued, no other.
#[test]
fn a_new_recovery_wrapper_removes_the_previous_one_in_one_write() {
    let set_key = set_key();
    let dek = new_dek(10);
    let [first_kek, second_kek, late_kek] =
        [(); 3].map(|()| SymmetricKey::generate().expect("kek"));
    let row = |kek, seed| stated(&dek, kek, Kdf::None, &[], seed);
    let directory = scratch("replace");
    let mut wrappers = Wrappers::create(&directory).expect("wrappers.db");
    let first = row(&first_kek, 10);
    let written = wrappers
        .write_now(&set_key, &set_key, &[replacing(first.clone(), None)])
        .expect("the first");
    let previous = stored(&wrappers, dek.member());
    assert_eq!(previous.as_ref(), Some(&first));
    assert!(on_disk(&directory, &first.wrapper), "the control");

    let second = row(&second_kek, 11);
    let replaced = wrappers
        .write_now(
            &set_key,
            &set_key,
            &[replacing(second.clone(), previous.clone())],
        )
        .expect("the second");
    assert_eq!(replaced.counter, written.counter + 1, "one write");
    assert!(replaced.checkpoint.is_none());
    let verified = wrappers
        .open_verified(&set_key, Some(replaced.counter))
        .expect("verified");
    let open = |kek| verified.unwrap_member_dek(dek.member(), KekKind::Recovery, kek);
    assert!(matches!(
        open(&first_kek),
        Err(KeyError::Crypto(CryptoError::Open))
    ));
    let opened = open(&second_kek).expect("opened").expect("a wrapper");
    assert_eq!(dek_bytes(&opened), dek_bytes(&dek));
    assert!(on_disk(&directory, &second.wrapper));
    assert!(!on_disk(&directory, &first.wrapper), "gone from the files");

    let late = replacing(row(&late_kek, 12), previous);
    assert!(matches!(
        wrappers.write_now(&set_key, &set_key, &[late]),
        Err(KeyError::Storage(vilicus_storage::Error::WrapperSuperseded))
    ));
    assert_eq!(stored(&wrappers, dek.member()), Some(second));
}

/// Story 4.5 review, M1: two first secrets issued at once, both from a read that found no wrapper:
/// the second write is refused, and the first paper keeps opening the DEK.
#[test]
fn of_two_first_recovery_wrappers_the_second_is_refused() {
    let set_key = set_key();
    let dek = new_dek(13);
    let [first_kek, second_kek] = [(); 2].map(|()| SymmetricKey::generate().expect("kek"));
    let mut wrappers = Wrappers::create(&scratch("first")).expect("wrappers.db");
    let read = [(); 2].map(|()| stored(&wrappers, dek.member()));
    assert_eq!(read, [None, None]);
    let [first, second] = [(&first_kek, 13), (&second_kek, 14)]
        .map(|(kek, seed)| replacing(stated(&dek, kek, Kdf::None, &[], seed), None));
    let written = wrappers
        .write_now(&set_key, &set_key, &[first])
        .expect("the first");
    assert!(matches!(
        wrappers.write_now(&set_key, &set_key, &[second]),
        Err(KeyError::Storage(vilicus_storage::Error::WrapperSuperseded))
    ));
    let opened = wrappers
        .open_verified(&set_key, Some(written.counter))
        .expect("the set the first write sealed")
        .unwrap_member_dek(dek.member(), KekKind::Recovery, &first_kek)
        .expect("opened")
        .expect("a wrapper");
    assert_eq!(dek_bytes(&opened), dek_bytes(&dek));
}

/// Story 4.5 review, I4, D128: a member has one request in flight, unlock or recovery; the next is
/// refused before the limiter, and an unknown member makes no entry.
#[test]
fn a_member_has_one_recovery_or_unlock_in_flight() {
    let set_key = set_key();
    let (_, paper) = issued();
    let read = || RecoverySecret::read(&paper).expect("the secret on the paper");
    let kek = SymmetricKey::generate().expect("kek");
    let mut wrappers = Wrappers::create(&scratch("flight")).expect("wrappers.db");
    let deks = [new_dek(15), new_dek(16)];
    let kdf = Kdf::Argon2id(Argon2idParams::PASSPHRASE_V1);
    let rows = [(&deks[0], 15), (&deks[1], 16)]
        .map(|(dek, seed)| replacing(stated(dek, &kek, kdf, &[1; 16], seed), None));
    wrappers
        .write_now(&set_key, &set_key, &rows)
        .expect("written");
    let [member, other] = [deks[0].member(), deks[1].member()];
    let gate = UnlockGate::new();
    let begin_by = |member, kind| {
        let factor = FirstFactor::for_tests(member, kind);
        gate.begin(member, Some(factor), Instant::now())
    };
    let begin = |member| begin_by(member, FirstFactorKind::PasskeyLogin);

    let recovery = prepare_recovery(&gate, member, read(), &wrappers).expect("the first");
    // Nobody at a recovery page keeps root out.
    assert!(begin_by(member, FirstFactorKind::HostCli).is_ok());
    assert!(matches!(
        prepare_recovery(&gate, member, read(), &wrappers),
        Err(RecoveryRefused::InFlight)
    ));
    assert!(matches!(begin(member), Err(UnlockRefused::InFlight)));
    assert!(prepare_recovery(&gate, other, read(), &wrappers).is_ok());
    drop(recovery);

    let unlock = begin(member).expect("the recovery ended");
    assert!(matches!(
        prepare_recovery(&gate, member, read(), &wrappers),
        Err(RecoveryRefused::InFlight)
    ));
    drop(unlock);
    assert!(prepare_recovery(&gate, member, read(), &wrappers).is_ok());
}

/// The derivation moves to a thread of the blocking pool, whose closures are `Send` and `'static`.
#[test]
fn a_recovery_moves_to_the_blocking_pool() {
    fn moves<T: Send + 'static>() {}
    moves::<PreparedRecovery>();
    moves::<RecoverySecret>();
}

fn open_with(paper: &str, member: Id, wrappers: &Wrappers) -> Result<OpenedDek, RecoveryRefused> {
    let secret = RecoverySecret::read(paper).expect("the secret on the paper");
    let gate = UnlockGate::new();
    let prepared = prepare_recovery(&gate, member, secret, wrappers)?;
    let permit = block_on(prepared.admission(sleep)).expect("admitted");
    prepared.open(permit)
}

/// AC3, AC5: a member's DEK wrapped under their passphrase and their recovery secret is the same
/// key through both; the recovery wrapper is a version 1 wrapper at the current cost; once a new
/// secret is written the old one opens nothing, and the passphrase still does.
#[test]
#[ignore = "locks Argon2id working memory at the version 1 cost"]
fn the_recovery_secret_opens_the_dek_the_passphrase_opens_until_it_is_replaced() {
    let _alone = crate::keys::tests::derives_alone();
    let set_key = set_key();
    let dek = new_dek(20);
    let member = dek.member();
    let admitted =
        || block_on(admit_derivation(&current_cost().expect("cost"), sleep)).expect("admitted");
    let (created_at, id) = at(20);
    let passphrase = CheckedPassphrase::new("correct horse battery staple").expect("checked");
    let by_passphrase = passphrase_wrapper_change(admitted(), &dek, &passphrase, created_at, id)
        .expect("passphrase wrapper");
    let (secret, paper) = issued();
    let by_recovery = recovery_wrapper_change(admitted(), &dek, secret, None, created_at, id)
        .expect("recovery wrapper");
    let mut wrappers = Wrappers::create(&scratch("both")).expect("wrappers.db");
    wrappers
        .write_now(&set_key, &set_key, &[by_passphrase, by_recovery])
        .expect("written");

    let row = stored(&wrappers, member).expect("a recovery wrapper");
    let wrapper = Wrapper::from_bytes(&row.wrapper).expect("a wrapper");
    assert_eq!(wrapper.version(), vilicus_crypto::FORMAT_VERSION);
    assert_eq!(wrapper.kdf(), Kdf::Argon2id(Argon2idParams::PASSPHRASE_V1));
    assert_eq!(wrapper.kek_reference().len(), PASSPHRASE_SALT_LEN);

    let unlock = |wrappers: &Wrappers| {
        let gate = UnlockGate::new();
        let factor = Some(FirstFactor::for_tests(member, FirstFactorKind::HostCli));
        let text = "correct horse battery staple";
        let prepared =
            prepare(&gate, member, factor, text, wrappers, Instant::now()).expect("prepared");
        let permit = block_on(prepared.admission(sleep)).expect("admitted");
        dek_bytes(prepared.unlock(permit).expect("unlocked").dek())
    };
    let recovered = open_with(&paper, member, &wrappers).expect("recovered");
    assert_eq!(dek_bytes(recovered.dek()), dek_bytes(&dek));
    assert_eq!(unlock(&wrappers), dek_bytes(recovered.dek()));

    let (secret, new_paper) = issued();
    let change = recovery_wrapper_change(
        admitted(),
        &dek,
        secret,
        stored(&wrappers, member),
        created_at,
        at(21).1,
    )
    .expect("the new recovery wrapper");
    wrappers
        .write_now(&set_key, &set_key, &[change])
        .expect("written");
    assert!(matches!(
        open_with(&paper, member, &wrappers),
        Err(RecoveryRefused::WrongSecret)
    ));
    let recovered = open_with(&new_paper, member, &wrappers).expect("recovered");
    assert_eq!(dek_bytes(recovered.dek()), dek_bytes(&dek));
    assert_eq!(unlock(&wrappers), dek_bytes(&dek));
}

/// Story 4.5 review, I1: a DEK older than the one the stored recovery wrapper holds is not wrapped in
/// its place, and nothing is derived; a newer one, as at the end of a recovery, is.
#[test]
#[ignore = "locks Argon2id working memory at the version 1 cost"]
fn a_dek_older_than_the_stored_wrappers_is_refused() {
    let _alone = crate::keys::tests::derives_alone();
    key_memory();
    let member = at(30).1;
    let deks = [1, 2, 3].map(|version| MemberDek::generate(member, version).expect("dek"));
    let kek = SymmetricKey::generate().expect("kek");
    let previous = stated(&deks[1], &kek, Kdf::None, &[], 30);
    let change = |dek: &MemberDek| {
        let permit =
            block_on(admit_derivation(&current_cost().expect("cost"), sleep)).expect("admitted");
        let (created_at, id) = at(31);
        recovery_wrapper_change(
            permit,
            dek,
            issued().0,
            Some(previous.clone()),
            created_at,
            id,
        )
    };
    assert!(matches!(change(&deks[0]), Err(RecoveryRefused::StaleDek)));
    for dek in &deks[1..] {
        assert!(matches!(
            change(dek),
            Ok(WrapperChange::ReplaceDekWrapper { row, .. }) if row.dek_version == dek.version()
        ));
    }
}
