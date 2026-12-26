//! The key pool, its refusals, its wipe and the stack canary of the guarded calls (Story 4.2,
//! AC1, AC6, AC8 and AC9). The memory inspection of the process, its crash paths and its signals are the
//! regression harness's, `examples/key_memory`, which runs each case in a process of its own.

use std::fs;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use super::*;
use crate::argon2id::test_runtime::{block_on, sleep};
use crate::argon2id::{CheckedCost, admit_derivation, derive_into};
use crate::backup_key::BackupCost;
use crate::backup_key::tests::BACKUP_SECRET;
use crate::derive::derive_key;
use crate::hierarchy::DERIVATIONS;
use crate::hierarchy::sealed::{HoldsKey, token};
use crate::memory::working_memory_wiped;
use crate::test_support::{key_memory, written_secrets};
use crate::written_secret::{NewRecoverySecret, RecoverySecret};
use crate::{
    AUDIT_SPOOL_ID_LEN, Argon2idParams, AuditKey, AuditSpoolPlace, BackupRun, BackupSecret,
    EnrollmentToken, FoundedHousehold, InstanceKey, Kdf, KekDerivation, LOGIN_NONCE_LEN, Label,
    LoginChallengeKey, MemberDek, MemberKeyPairs, MemberPrivateKey, SetupCertificate, SymmetricKey,
    WrapParams, Wrapper, derive_backup_private_key,
};

const LABEL: Label = crate::label!("vilicus/v1/test/");
const PURPOSE: Label = crate::label!("vilicus/v1/wrap/test");

/// A pool of the process's planned size that is not the process's pool, so that a test can fill
/// it while other tests take slots from the registered one.
fn private_pool() -> &'static Pool {
    key_memory();
    Box::leak(Box::new(
        Pool::map(CLASSES).expect("a pool of the planned size"),
    ))
}

fn parse_range(line: &str) -> Option<(usize, usize)> {
    let (start, end) = line.split_whitespace().next()?.split_once('-')?;
    Some((
        usize::from_str_radix(start, 16).ok()?,
        usize::from_str_radix(end, 16).ok()?,
    ))
}

/// Fills class `class` of `pool`, slots of `N` bytes, checks that one more is refused and that a
/// released slot is handed out again, all zeroes.
fn fill_class<const N: usize>(pool: &'static Pool, class: usize, planned: usize) {
    let slots: Vec<Slot<N>> = (0..planned)
        .map(|index| {
            pool.alloc(class)
                .unwrap_or_else(|error| panic!("slot {index} of class {class}: {error}"))
        })
        .collect();
    assert!(matches!(
        pool.alloc::<N>(class),
        Err(KeyMemoryError::Exhausted)
    ));
    let mut slots = slots.into_iter();
    drop(slots.next());
    let again = pool
        .alloc::<N>(class)
        .expect("a released slot is handed out again");
    assert!(again.bytes().iter().all(|byte| *byte == 0));
}

/// The length the Core's unit is sized from is the one that is locked.
#[test]
fn the_pool_locks_its_stated_length_in_whole_pages() {
    let page = page_size().expect("known");
    assert_eq!(private_pool().len, KEY_POOL_LEN.next_multiple_of(page));
}

/// Each key the instance key gives is planned once in the pool, for as long as the Core runs, or is said here to
/// live no longer than one operation. A key that comes from no other is not found by this, and is named here:
/// those of the temporary certificate and of the challenges of logins are drawn at random.
#[test]
fn each_key_of_the_instance_is_planned_or_transient() {
    // The key of `core.db` goes once the file is open, that of a backup's seals once it is sealed.
    let transient = [Role::CoreMetadataKey, Role::BackupCommitmentKey];
    let derived = DERIVATIONS
        .iter()
        .filter(|derivation| derivation.parent == Role::InstanceKey)
        .map(|derivation| derivation.child);
    let expected: Vec<_> = std::iter::once(Role::InstanceKey)
        .chain(derived.filter(|child| !transient.contains(child)))
        .chain([Role::SetupCertificateKey, Role::LoginChallengeKey])
        .collect();
    assert_eq!(INSTANCE_KEYS, expected);
}

#[test]
fn the_pool_holds_the_planned_slots_and_refuses_one_more() {
    let pool = private_pool();
    fill_class::<KEY_LEN>(pool, KeySlot::CLASS, PLANNED_SLOTS);
    fill_class::<TEXT_SLOT_LEN>(pool, TextSlot::CLASS, PLANNED_TEXT_SLOTS);
}

/// Review finding 12: a SQLCipher key text fits a slot of the text class, which lies inside the
/// locked pages and apart from the key slots.
#[test]
fn the_text_class_holds_a_sqlcipher_key_text_inside_the_pool() {
    let pool = private_pool();
    let text = pool
        .alloc::<TEXT_SLOT_LEN>(TextSlot::CLASS)
        .expect("text slot");
    let key = pool.alloc::<KEY_LEN>(KeySlot::CLASS).expect("key slot");
    let text_range = text.start().addr()..text.start().addr() + TEXT_SLOT_LEN;
    let key_range = key.start().addr()..key.start().addr() + KEY_LEN;
    let base = pool.base.as_ptr().addr();
    for range in [&text_range, &key_range] {
        assert!(
            range.start >= base && range.end <= base + pool.len,
            "{range:?} in the pool"
        );
    }
    assert!(text_range.end <= key_range.start || key_range.end <= text_range.start);
}

#[test]
fn a_wiped_pool_is_zeroes_and_hands_out_no_slot() {
    let pool = private_pool();
    let mut slot = pool.alloc::<KEY_LEN>(KeySlot::CLASS).expect("slot");
    slot.with_key_mut(|bytes| bytes.fill(0x5a))
        .expect("not wiped yet");
    pool.wipe(Stage::Everything, Duration::ZERO);
    assert_eq!(slot.bytes(), &[0; KEY_LEN]);
    assert!(matches!(
        pool.alloc::<KEY_LEN>(KeySlot::CLASS),
        Err(KeyMemoryError::Wiped)
    ));
}

/// Story 5.2, second review, N1: the wipe of SIGTERM leaves a key kept through the stop, and that key
/// alone; it can be used until it is dropped, or until everything is wiped.
#[test]
fn the_wipe_of_sigterm_leaves_a_kept_key_alone() {
    let pool = private_pool();
    let filled = || {
        let mut slot = pool.alloc::<KEY_LEN>(KeySlot::CLASS).expect("slot");
        slot.with_key_mut(|bytes| bytes.fill(0x5a)).expect("live");
        slot
    };
    let (before, mut kept, mut dropped, mut late) = (filled(), filled(), filled(), filled());
    let mut text = pool
        .alloc::<TEXT_SLOT_LEN>(TextSlot::CLASS)
        .expect("text slot");
    text.with_key_mut(|bytes| bytes.fill(0x5a)).expect("live");
    kept.keep_through_stop().expect("live");
    dropped.keep_through_stop().expect("live");
    let place = dropped.index;
    drop(dropped);
    let reused = filled();
    assert_eq!(reused.index, place, "a slot that was kept, taken again");

    pool.wipe(Stage::AllButKept, Duration::ZERO);
    for slot in [&before, &late, &reused] {
        assert_eq!(slot.bytes(), &[0; KEY_LEN]);
        assert_eq!(slot.with_key(|_| ()), Err(KeyMemoryError::Wiped));
    }
    assert_eq!(text.bytes(), &[0; TEXT_SLOT_LEN]);
    assert_eq!(kept.with_key(|bytes| *bytes), Ok([0x5a; KEY_LEN]));
    assert_eq!(late.keep_through_stop(), Err(KeyMemoryError::Wiped));
    assert!(matches!(
        pool.alloc::<KEY_LEN>(KeySlot::CLASS),
        Err(KeyMemoryError::Wiped)
    ));

    pool.wipe(Stage::Everything, Duration::ZERO);
    pool.wipe(Stage::AllButKept, Duration::ZERO);
    assert_eq!(kept.bytes(), &[0; KEY_LEN]);
    assert_eq!(kept.with_key(|_| ()), Err(KeyMemoryError::Wiped));
}

/// N1, Story 6.1, D176 and D192: the Core keeps the MAC keys of the `core.db` rows and of the parameters in audit
/// entries and the key of the records for the audit sink, the audit writer that of its chain, and neither any other.
#[test]
fn only_four_keys_are_kept() {
    let instance = InstanceKey::from_key(SymmetricKey::generate().expect("key"), 1);
    let is_kept = |key: &SymmetricKey| key.slot().is_kept;
    let rows = instance.core_rows_key().expect("rows key");
    assert!(is_kept(rows.symmetric(token())));
    let parameters = instance.audit_parameters_key().expect("parameters key");
    assert!(is_kept(parameters.symmetric(token())));
    let sink = instance.audit_sink_key().expect("sink key");
    assert!(is_kept(sink.symmetric(token())));
    assert!(!is_kept(instance.symmetric(token())));
    let file = instance.core_metadata_key().expect("file key");
    assert!(!is_kept(file.symmetric(token())));
    let spool = instance.audit_spool_key().expect("spool key");
    assert!(!is_kept(spool.symmetric(token())));
    let audit = AuditKey::from_key(SymmetricKey::generate().expect("key"));
    let chain = audit.chain_key().expect("chain key");
    assert!(is_kept(chain.symmetric(token())));
    assert!(!is_kept(audit.symmetric(token())));
    let file = audit.database_key().expect("file key");
    assert!(!is_kept(file.symmetric(token())));
}

/// Review finding 1: once the pool is wiped, neither accessor lends the bytes.
#[test]
fn an_accessor_after_a_wipe_is_refused() {
    let pool = private_pool();
    let mut slot = pool.alloc::<KEY_LEN>(KeySlot::CLASS).expect("slot");
    pool.wipe(Stage::Everything, Duration::ZERO);
    let mut lent = false;
    assert_eq!(slot.with_key(|_| lent = true), Err(KeyMemoryError::Wiped));
    assert_eq!(
        slot.with_key_mut(|_| lent = true),
        Err(KeyMemoryError::Wiped)
    );
    assert!(!lent, "no closure ran");
}

/// A key of `pool`, drawn from the CSPRNG.
fn key_in(pool: &'static Pool) -> SymmetricKey {
    let mut slot = pool.alloc::<KEY_LEN>(KeySlot::CLASS).expect("slot");
    slot.with_key_mut(|bytes| crate::aws_lc::fill_random(bytes))
        .expect("not wiped")
        .expect("random");
    SymmetricKey::from_slot(slot)
}

fn params() -> WrapParams {
    WrapParams::new(
        Kdf::None,
        KekDerivation::Direct,
        Vec::new(),
        vilicus_types::UtcMillis::UNIX_EPOCH,
        vilicus_types::Id::new_v7(vilicus_types::UtcMillis::UNIX_EPOCH, [1; 10]).expect("id"),
    )
    .expect("params")
}

/// Review finding 1: a KEK wiped while the wrap runs, after its guarded call was admitted and
/// before the seal, makes the wrap fail; it never returns a wrapper sealed under zeroes.
#[test]
fn a_wrap_whose_kek_is_wiped_meanwhile_fails() {
    let pool = private_pool();
    let kek = key_in(pool);
    let key = SymmetricKey::generate().expect("generate");
    test_hooks::set(move |during| {
        if during.address() == pool.address() {
            pool.wipe(Stage::Everything, WIPE_WAIT);
        }
    });
    let started = Instant::now();
    let wrapped = Wrapper::wrap_key(&kek, &key, PURPOSE, params(), b"context");
    test_hooks::clear();
    assert!(
        matches!(wrapped, Err(CryptoError::KeyMemory(KeyMemoryError::Wiped))),
        "{:?}",
        wrapped.map(|wrapper| wrapper.to_bytes())
    );
    assert!(
        started.elapsed() < WIPE_WAIT,
        "a wipe does not wait for its own thread's call"
    );
    assert!(kek.slot().bytes().iter().all(|byte| *byte == 0));
}

/// The thread of [`held_for`] and whether the bytes were still there when its closure woke.
type Held = (
    std::thread::JoinHandle<Result<(), KeyMemoryError>>,
    Arc<AtomicBool>,
);

/// A slot of `pool` holding `0x5a` bytes, and a thread that lends them to a closure which
/// signals it started, sleeps `hold`, then records whether the bytes were still there; the
/// thread returns the guarded call's result.
fn held_for(pool: &'static Pool, hold: Duration) -> Held {
    let mut slot = pool.alloc::<KEY_LEN>(KeySlot::CLASS).expect("slot");
    slot.with_key_mut(|bytes| bytes.fill(0x5a))
        .expect("not wiped");
    let intact = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&intact);
    let (started, start) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        slot.with_key(|bytes| {
            started.send(()).expect("signal");
            std::thread::sleep(hold);
            seen.store(bytes.iter().all(|byte| *byte == 0x5a), Ordering::SeqCst);
        })
    });
    start.recv().expect("the guarded call started");
    (thread, intact)
}

/// Review finding 1: a wipe waits for a guarded call in progress on another thread before it
/// overwrites the pool, and that call's result is discarded.
#[test]
fn a_wipe_waits_for_a_call_in_progress_and_discards_its_result() {
    let pool = private_pool();
    let hold = Duration::from_millis(200);
    let (thread, intact) = held_for(pool, hold);
    let started = Instant::now();
    pool.wipe(Stage::Everything, WIPE_WAIT);
    let waited = started.elapsed();
    assert_eq!(thread.join().expect("thread"), Err(KeyMemoryError::Wiped));
    assert!(
        intact.load(Ordering::SeqCst),
        "the bytes were not overwritten under the call"
    );
    assert!(waited >= hold / 2, "the wipe waited ({waited:?})");
}

/// Review finding 1: past its bound the wipe overwrites the pool anyway, and the call still
/// running returns `Wiped`, its result discarded.
#[test]
fn past_its_bound_a_wipe_proceeds_and_the_call_returns_wiped() {
    let pool = private_pool();
    let hold = Duration::from_millis(400);
    let (thread, intact) = held_for(pool, hold);
    let started = Instant::now();
    pool.wipe(Stage::Everything, Duration::from_millis(50));
    let waited = started.elapsed();
    assert!(
        waited < hold,
        "the wipe did not wait past its bound ({waited:?})"
    );
    assert_eq!(thread.join().expect("thread"), Err(KeyMemoryError::Wiped));
    assert!(
        !intact.load(Ordering::SeqCst),
        "the pool was overwritten under the late call"
    );
}

/// Review finding 10: `CAP_IPC_LOCK` in the effective, permitted or ambient set refuses the pool.
#[test]
fn cap_ipc_lock_in_any_set_is_refused() {
    let status = |eff: &str, prm: &str, amb: &str| {
        format!(
            "Name:\ttest\nCapInh:\t0000000000000000\nCapPrm:\t{prm}\nCapEff:\t{eff}\nCapBnd:\t000001ffffffffff\nCapAmb:\t{amb}\n"
        )
    };
    let none = "0000000000000000";
    let ipc_lock = "0000000000004000";
    let other = "00000000a80425fb";
    assert_eq!(holds_cap_ipc_lock(&status(none, none, none)), Ok(false));
    assert_eq!(holds_cap_ipc_lock(&status(other, other, none)), Ok(false));
    for (eff, prm, amb) in [
        (ipc_lock, none, none),
        (none, ipc_lock, none),
        (none, none, ipc_lock),
    ] {
        assert_eq!(
            holds_cap_ipc_lock(&status(eff, prm, amb)),
            Ok(true),
            "{eff} {prm} {amb}"
        );
    }
    assert!(
        holds_cap_ipc_lock("Name:\ttest\n").is_err(),
        "a missing set is not read as empty"
    );
}

/// AC6: the pages are locked, excluded from core dumps and wiped in fork children
/// (`/proc/self/smaps` flags `lo`, `dd`, `wf`), and the page on each side is `PROT_NONE`.
#[test]
fn the_pool_is_locked_advised_and_between_guard_pages() {
    let pool = private_pool();
    let base = pool.base.as_ptr().addr();
    let smaps = fs::read_to_string("/proc/self/smaps").expect("smaps");
    let mut lines = smaps.lines();
    let mut flags = None;
    while let Some(line) = lines.next() {
        if parse_range(line).is_some_and(|(start, end)| (start..end).contains(&base)) {
            flags = lines
                .find_map(|line| line.strip_prefix("VmFlags:"))
                .map(str::to_string);
            break;
        }
    }
    let flags = flags.expect("the pool's mapping");
    for flag in ["lo", "dd", "wf"] {
        assert!(
            flags.split_whitespace().any(|found| found == flag),
            "{flag} in {flags}"
        );
    }
    let maps = fs::read_to_string("/proc/self/maps").expect("maps");
    let guard_at = |boundary: fn(usize, usize) -> usize, address: usize| {
        maps.lines().any(|line| {
            parse_range(line).is_some_and(|(start, end)| boundary(start, end) == address)
                && line.split_whitespace().nth(1) == Some("---p")
        })
    };
    assert!(
        guard_at(|_, end| end, base),
        "a guard page ends where the pool starts"
    );
    assert!(
        guard_at(|start, _| start, base + pool.len),
        "a guard page starts where it ends"
    );
}

#[test]
fn a_second_pool_is_refused() {
    key_memory();
    assert_eq!(lock_key_memory(), Err(KeyMemoryError::AlreadyLocked));
}

#[test]
fn a_refused_lock_names_limit_memlock() {
    let refused = KeyMemoryError::Lock {
        bytes: 8192,
        errno: libc::ENOMEM,
    };
    assert!(refused.to_string().contains("LimitMEMLOCK"), "{refused}");
    assert!(
        CryptoError::from(refused)
            .to_string()
            .contains("LimitMEMLOCK")
    );
}

#[test]
fn sigterm_is_not_blocked_while_other_threads_run() {
    let (stop, stopped) = std::sync::mpsc::channel::<()>();
    let other = std::thread::spawn(move || stopped.recv());
    assert!(matches!(
        take_sigterm(|| {}),
        Err(KeyMemoryError::ThreadsRunning { threads }) if threads > 1
    ));
    drop(stop);
    let _ = other.join();
}

/// Whether a guarded call `depth` bytes deep is covered by the scrub with its margin (AC8).
fn within_the_scrub(depth: usize) -> bool {
    depth + STACK_SCRUB_MARGIN <= STACK_SCRUB_LEN
}

/// Bytes of the frame of [`deep_call`].
const DEEP: usize = 60 * 1024;

#[inline(never)]
fn deep_call() {
    let mut frame = [0_u8; DEEP];
    std::hint::black_box(&mut frame).fill(1);
}

#[inline(never)]
fn shallow_call() {
    let mut frame = [0_u8; 1024];
    std::hint::black_box(&mut frame).fill(1);
}

/// AC8: the canary measures how deep a guarded call reaches, and the check fails a call whose
/// depth plus the margin is beyond the scrub.
#[test]
fn the_canary_measures_each_guarded_call() {
    key_memory();
    let slot = KeySlot::new().expect("slot");
    canary::take_deepest();
    slot.with_key(|_| deep_call()).expect("not wiped");
    let deep = canary::take_deepest().expect("a measure");
    assert!(deep >= DEEP, "{deep}");
    assert!(
        !within_the_scrub(deep),
        "a 60 KiB operation is beyond the scrub's margin"
    );

    slot.with_key(|_| shallow_call()).expect("not wiped");
    let shallow = canary::take_deepest().expect("a measure");
    assert!(shallow < deep, "{shallow} against {deep}");
}

/// AC8: every key operation of the crate is within the scrub with its margin, in this build.
/// The regression harness repeats the measure on the release build.
#[test]
fn every_key_operation_is_within_the_scrub() {
    key_memory();
    let params = || {
        WrapParams::new(
            Kdf::None,
            KekDerivation::Direct,
            Vec::new(),
            vilicus_types::UtcMillis::UNIX_EPOCH,
            vilicus_types::Id::new_v7(vilicus_types::UtcMillis::UNIX_EPOCH, [1; 10]).expect("id"),
        )
        .expect("params")
    };
    canary::take_deepest();
    let kek = SymmetricKey::generate().expect("generate");
    let generate = canary::take_deepest();
    let derived = derive_key(&kek, LABEL, &[b"context"]).expect("derive");
    let derive = canary::take_deepest();
    let wrapper = Wrapper::wrap_key(&kek, &derived, PURPOSE, params(), b"context").expect("wrap");
    let wrap = canary::take_deepest();
    let unwrapped = wrapper
        .unwrap_key(&kek, PURPOSE, b"context")
        .expect("unwrap");
    let unwrap = canary::take_deepest();
    let passphrase_kek = derive_into(
        KeySlot::new().expect("slot"),
        &small_cost(4),
        "a passphrase that crosses a block of BLAKE2b in H0, \u{e9}t\u{e9} comme hiver".chars(),
        b"saltsaltsaltsalt",
    )
    .expect("argon2id");
    let argon2id = canary::take_deepest();
    let _alone = written_secrets();
    canary::take_deepest();
    let new_secret = NewRecoverySecret::generate().expect("secret");
    let generate_secret = canary::take_deepest();
    let (shown, text) = new_secret.show(<[u8]>::to_vec).expect("shown");
    let show_secret = canary::take_deepest();
    assert!(shown.confirm(["7", "7", "7"]).is_err());
    let confirm_secret = canary::take_deepest();
    let text = String::from_utf8(text).expect("ASCII");
    let secret = RecoverySecret::read(&text).expect("read");
    let read_secret = canary::take_deepest();
    let recovery_kek = secret
        .written()
        .with_symbols(|symbols| {
            derive_into(
                KeySlot::new().expect("slot"),
                &small_cost(4),
                symbols.iter().copied().map(char::from),
                b"saltsaltsaltsalt",
            )
        })
        .expect("not wiped")
        .expect("argon2id");
    let recovery = canary::take_deepest();
    let member = vilicus_types::Id::new_v7(vilicus_types::UtcMillis::UNIX_EPOCH, [2; 10])
        .expect("member id");
    let private_key = MemberPrivateKey::generate(member).expect("member private key");
    let hpke_key_pair = canary::take_deepest();
    private_key.public_key().expect("public key");
    let hpke_public_key = canary::take_deepest();
    let at = vilicus_types::UtcMillis::UNIX_EPOCH;
    let member_dek = MemberDek::generate(member, 1).expect("dek");
    let key_pairs = MemberKeyPairs::generate(member).expect("key pairs");
    canary::take_deepest();
    let household_key = FoundedHousehold::create(1, &key_pairs, &member_dek, at)
        .expect("founded")
        .household_key;
    let found = canary::take_deepest();
    let private_keys = key_pairs.wrap(&member_dek, at).expect("wrapped");
    let wrap_key_pairs = canary::take_deepest();
    MemberKeyPairs::unwrap(&private_keys, &member_dek).expect("opened");
    let unwrap_key_pairs = canary::take_deepest();
    let prepared = household_key
        .prepare_enrollment(member, at)
        .expect("prepared");
    let prepare_enrollment = canary::take_deepest();
    let typed = prepared.token.show(|token| *token).expect("shown");
    let show_token = canary::take_deepest();
    let token = EnrollmentToken::read(&mut typed.clone()).expect("read");
    let read_token = canary::take_deepest();
    prepared.pending.check_token(&token).expect("the token");
    let check_token = canary::take_deepest();
    let redeemed = prepared
        .pending
        .redeem(token, &key_pairs, &member_dek)
        .expect("redeemed");
    let redeem_token = canary::take_deepest();
    let public_keys = key_pairs.public_keys().expect("public keys");
    canary::take_deepest();
    let admitted = household_key
        .admit(
            &public_keys,
            prepared.pending.enrollment_key(),
            &redeemed.enrollment_tag,
            at,
        )
        .expect("admitted");
    let admit = canary::take_deepest();
    let recipient = household_key
        .authenticate(&public_keys, &admitted.permanent_mac)
        .expect("authenticated");
    let authenticate = canary::take_deepest();
    let household_wrap = recipient.wrap_household_key(at).expect("wrap");
    let hpke_seal = canary::take_deepest();
    let open = || {
        key_pairs
            .member_key()
            .open_household_key(&household_wrap, &admitted.permanent_mac)
            .expect("open")
    };
    let unconfirmed = open();
    let hpke_open = canary::take_deepest();
    let opened = unconfirmed
        .confirm_commitment(&member_dek, &redeemed.commitment)
        .expect("confirmed");
    let confirm_commitment = canary::take_deepest();
    member_dek.commit_household_key(&opened).expect("commits");
    let commit = canary::take_deepest();
    let cost = small_cost(4);
    let admitted = || block_on(admit_derivation(&cost, sleep)).expect("admitted");
    let typed = BackupSecret::read(BACKUP_SECRET).expect("read");
    let permit = admitted();
    canary::take_deepest();
    let backup_key =
        derive_backup_private_key(permit, &BackupCost(cost), &typed).expect("backup key");
    let backup_key_pair = canary::take_deepest();
    let run = BackupRun {
        sequence_number: 1,
        created_at: vilicus_types::UtcMillis::UNIX_EPOCH,
    };
    let instance_key = InstanceKey::from_key(SymmetricKey::generate().expect("generate"), 1);
    canary::take_deepest();
    let rows_key = instance_key.core_rows_key().expect("rows key");
    let derive_rows_key = canary::take_deepest();
    let rows_mac = rows_key.seal(&[b"row"]).expect("seal");
    let seal_rows = canary::take_deepest();
    rows_key.verify(&rows_mac, &[b"row"]).expect("its own");
    let verify_rows = canary::take_deepest();
    let parameters_key = instance_key.audit_parameters_key().expect("parameters key");
    let derive_parameters_key = canary::take_deepest();
    let entry = vilicus_types::Id::new_v7(vilicus_types::UtcMillis::UNIX_EPOCH, [1; 10]);
    let hashed = parameters_key.hash(entry.expect("id"), &[7; 32]);
    let hash_parameters = canary::take_deepest();
    hashed.expect("hashed");
    let spool_key = instance_key.audit_spool_key().expect("spool key");
    let derive_spool_key = canary::take_deepest();
    let place = AuditSpoolPlace {
        spool: [1; AUDIT_SPOOL_ID_LEN],
        sequence: 1,
    };
    let spooled = spool_key.seal(place, b"entry").expect("seal");
    let seal_spooled = canary::take_deepest();
    spool_key.open(place, &spooled).expect("its own");
    let open_spooled = canary::take_deepest();
    let sink_key = instance_key.audit_sink_key().expect("sink key");
    let derive_sink_key = canary::take_deepest();
    let sealed = sink_key.seal(b"clear", b"place").expect("seal");
    let seal_for_sink = canary::take_deepest();
    sink_key.open(b"clear", &sealed).expect("its own");
    let open_of_sink = canary::take_deepest();
    let audit_key = AuditKey::from_key(SymmetricKey::generate().expect("generate"));
    canary::take_deepest();
    let chain_key = audit_key.chain_key().expect("chain key");
    let derive_chain_key = canary::take_deepest();
    let hash = chain_key.link(1, b"before", b"entry").expect("link");
    let link_entry = canary::take_deepest();
    let verified = chain_key.verify(&hash, 1, b"before", b"entry");
    let verify_entry = canary::take_deepest();
    verified.expect("its own");
    canary::take_deepest();
    let setup = SetupCertificate::issue(&[std::net::Ipv4Addr::LOCALHOST.into()], at);
    let issue_certificate = canary::take_deepest();
    let key_len = setup.expect("issued").with_private_key(<[u8]>::len);
    let lend_certificate_key = canary::take_deepest();
    assert_eq!(key_len.ok(), Some(51));
    let login_key = LoginChallengeKey::generate().expect("generate");
    canary::take_deepest();
    let given = login_key.challenge(&[1; LOGIN_NONCE_LEN], 1);
    let login_challenge = canary::take_deepest();
    given.expect("given");
    let public_key = backup_key.planted_public_key();
    canary::take_deepest();
    let (sealed_key, mut sealer) = instance_key
        .seal_for_backup(&public_key, run)
        .expect("seal");
    let backup_seal_key = canary::take_deepest();
    let sealed_name = sealer.file_name(b"household/tasks.db").expect("seal");
    let backup_seal_data = canary::take_deepest();
    let restored = backup_key
        .open_instance_key(&sealed_key, run)
        .expect("open");
    let backup_open_key = canary::take_deepest();
    backup_key
        .open_file_name(&sealed_name, run, 0)
        .expect("open");
    let backup_open_data = canary::take_deepest();
    for (operation, depth) in [
        ("generate", generate),
        ("derive_key", derive),
        ("wrap_key", wrap),
        ("unwrap_key", unwrap),
        ("argon2id", argon2id),
        ("generate_secret", generate_secret),
        ("show_secret", show_secret),
        ("confirm_secret", confirm_secret),
        ("read_secret", read_secret),
        ("recovery argon2id", recovery),
        ("hpke key pair", hpke_key_pair),
        ("hpke public key", hpke_public_key),
        ("hpke seal", hpke_seal),
        ("hpke open", hpke_open),
        ("found a household", found),
        ("wrap key pairs", wrap_key_pairs),
        ("unwrap key pairs", unwrap_key_pairs),
        ("prepare enrollment", prepare_enrollment),
        ("show token", show_token),
        ("read token", read_token),
        ("check token", check_token),
        ("redeem token", redeem_token),
        ("admit", admit),
        ("authenticate", authenticate),
        ("commit", commit),
        ("confirm commitment", confirm_commitment),
        ("core rows key", derive_rows_key),
        ("core rows seal", seal_rows),
        ("core rows verify", verify_rows),
        ("audit parameters key", derive_parameters_key),
        ("audit parameters hash", hash_parameters),
        ("audit spool key", derive_spool_key),
        ("audit spool seal", seal_spooled),
        ("audit spool open", open_spooled),
        ("audit sink key", derive_sink_key),
        ("audit sink seal", seal_for_sink),
        ("audit sink open", open_of_sink),
        ("audit chain key", derive_chain_key),
        ("audit chain link", link_entry),
        ("audit chain verify", verify_entry),
        ("issue a temporary certificate", issue_certificate),
        ("lend its key", lend_certificate_key),
        ("login challenge", login_challenge),
        ("backup key pair", backup_key_pair),
        ("backup seal of a key", backup_seal_key),
        ("backup seal of data", backup_seal_data),
        ("backup open of a key", backup_open_key),
        ("backup open of data", backup_open_data),
    ] {
        let depth = depth.unwrap_or_else(|| panic!("{operation} ran no guarded call"));
        assert!(within_the_scrub(depth), "{operation}: {depth} bytes");
    }
    drop((kek, derived, unwrapped, passphrase_kek, recovery_kek));
    drop((private_key, household_key, opened));
    drop((backup_key, restored));
}

/// A guarded call inside another is not scrubbed or measured on its own: the outermost one covers
/// both, so the inner scrub cannot be mistaken for the operation's depth.
#[test]
fn nested_guarded_calls_are_measured_once() {
    key_memory();
    let outer = KeySlot::new().expect("slot");
    let inner = KeySlot::new().expect("slot");
    canary::take_deepest();
    outer
        .with_key(|_| inner.with_key(|_| shallow_call()))
        .expect("not wiped")
        .expect("not wiped");
    let depth = canary::take_deepest().expect("a measure");
    assert!(within_the_scrub(depth), "{depth}");
}

/// An Argon2id cost below the floor, small enough for a test runner's locked memory: 64 KiB in
/// two passes over `lanes` lanes.
fn small_cost(lanes: u32) -> CheckedCost {
    CheckedCost::below_the_floor(Argon2idParams {
        memory_kib: 64,
        passes: 2,
        lanes,
    })
    .expect("cost")
}

/// Story 4.4, review finding F1: the working memory of a derivation is locked, excluded from core
/// dumps and wiped in fork children, framed by `PROT_NONE` pages as the pool is, and unmapped once
/// dropped.
#[test]
fn the_working_memory_is_locked_advised_and_between_guard_pages() {
    key_memory();
    let memory = WorkingMemory::new(64, 4096).expect("working memory");
    let base = memory.mapping.base.as_ptr().addr();
    let len = memory.mapping.len;
    let smaps = fs::read_to_string("/proc/self/smaps").expect("smaps");
    let mut lines = smaps.lines();
    let mut flags = None;
    while let Some(line) = lines.next() {
        if parse_range(line).is_some_and(|(start, end)| (start..end).contains(&base)) {
            flags = lines
                .find_map(|line| line.strip_prefix("VmFlags:"))
                .map(str::to_string);
            break;
        }
    }
    let flags = flags.expect("the working memory's mapping");
    for flag in ["lo", "dd", "wf"] {
        assert!(
            flags.split_whitespace().any(|found| found == flag),
            "{flag} in {flags}"
        );
    }
    let maps = fs::read_to_string("/proc/self/maps").expect("maps");
    let guard_at = |boundary: fn(usize, usize) -> usize, address: usize| {
        maps.lines().any(|line| {
            parse_range(line).is_some_and(|(start, end)| boundary(start, end) == address)
                && line.split_whitespace().nth(1) == Some("---p")
        })
    };
    assert!(guard_at(|_, end| end, base), "a guard page before it");
    assert!(
        guard_at(|start, _| start, base + len),
        "a guard page after it"
    );
    drop(memory);
    // Another test's thread may map the freed range before it is looked at, so one of several tries
    // must find it free; a mapping that is never unmapped fails them all.
    let unmapped = (0..16).any(|_| {
        let memory = WorkingMemory::new(64, 4096).expect("working memory");
        let base = memory.mapping.base.as_ptr().addr();
        drop(memory);
        let maps = fs::read_to_string("/proc/self/maps").expect("maps");
        !maps
            .lines()
            .any(|line| parse_range(line).is_some_and(|(start, end)| (start..end).contains(&base)))
    });
    assert!(unmapped, "unmapped once dropped");
}

#[test]
fn a_refused_working_memory_lock_names_limit_memlock() {
    let refused = KeyMemoryError::WorkingMemoryLock {
        bytes: 1 << 28,
        errno: libc::ENOMEM,
    };
    for text in [refused.to_string(), CryptoError::from(refused).to_string()] {
        assert!(text.contains("LimitMEMLOCK"), "{text}");
    }
}

/// Story 4.4, the open point of story 4.2: a derivation whose pool is wiped after its guarded call
/// was admitted, before Argon2id runs, returns `Wiped` and no KEK, and its working memory is
/// zeroes.
#[test]
fn a_derivation_whose_pool_is_wiped_meanwhile_returns_no_kek() {
    let pool = private_pool();
    let kek = pool.alloc::<KEY_LEN>(KeySlot::CLASS).expect("slot");
    test_hooks::set(move |during| {
        if during.address() == pool.address() {
            pool.wipe(Stage::Everything, WIPE_WAIT);
        }
    });
    working_memory_wiped::take();
    let derived = derive_into(kek, &small_cost(1), "passphrase".chars(), b"saltsalt");
    test_hooks::clear();
    assert!(
        matches!(derived, Err(CryptoError::KeyMemory(KeyMemoryError::Wiped))),
        "no KEK from a wiped pool"
    );
    let memories = working_memory_wiped::take();
    assert_eq!(memories.len(), 1);
    assert!(memories[0].2, "the working memory is zeroes");
}

/// What the thread of a long derivation saw: whether it returned `Wiped`, how long it ran, the
/// slots and the working memories it dropped.
type LongDerivation = (
    bool,
    Duration,
    Vec<(usize, Vec<u8>)>,
    Vec<(usize, usize, bool)>,
);

/// Story 4.4, the open point of story 4.2: a derivation longer than the wipe's bound keeps running
/// past it, since the crate has no step at which to stop; the wipe does not wait for it, and the
/// derivation still returns `Wiped`, never a KEK, its slot and its working memory wiped.
#[test]
fn a_derivation_past_the_wipe_bound_returns_no_kek() {
    let pool = private_pool();
    let kek = pool.alloc::<KEY_LEN>(KeySlot::CLASS).expect("slot");
    let long = CheckedCost::below_the_floor(Argon2idParams {
        memory_kib: 64,
        passes: 2_000,
        lanes: 1,
    })
    .expect("cost");
    let (started, start) = mpsc::channel();
    let derivation = std::thread::spawn(move || -> LongDerivation {
        crate::argon2id::tests::hooks::set(move || started.send(()).expect("signal"));
        let began = Instant::now();
        let derived = derive_into(kek, &long, "passphrase".chars(), b"saltsalt");
        let took = began.elapsed();
        crate::argon2id::tests::hooks::clear();
        let refused = matches!(derived, Err(CryptoError::KeyMemory(KeyMemoryError::Wiped)));
        (refused, took, wiped::take(), working_memory_wiped::take())
    });
    start.recv().expect("the derivation started");
    let wiping = Instant::now();
    pool.wipe(Stage::Everything, Duration::from_millis(20));
    let waited = wiping.elapsed();
    let (refused, took, slots, memories) = derivation.join().expect("derivation");
    assert!(refused, "the derivation returned Wiped");
    assert!(
        waited < took,
        "the wipe ({waited:?}) did not wait for the derivation ({took:?})"
    );
    assert!(!slots.is_empty(), "the KEK slot was dropped");
    assert!(
        slots
            .iter()
            .all(|(_, bytes)| bytes.iter().all(|byte| *byte == 0))
    );
    assert_eq!(memories.len(), 1);
    assert!(memories[0].2, "the working memory is zeroes");
}
