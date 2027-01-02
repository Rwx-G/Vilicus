//! Passphrase unlock (Story 4.4, AC2, AC5, AC6): the checks made before anything is queued, which
//! run in every test build, and the derivations at the version 1 cost and at the floor, which lock
//! more memory than a test runner's `RLIMIT_MEMLOCK` allows: those are ignored here and run by the
//! `argon2id` job of `.github/workflows/ci.yml`, in a container whose limit covers them
//! (`oracles/argon2id/run.sh`).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use unicode_normalization::UnicodeNormalization;
use vilicus_crypto::testing::{self, block_on, sleep};
use vilicus_crypto::{SymmetricKey, WrapperSetKey};
use vilicus_types::{
    ARGON2ID_CONCURRENCY_LIMIT, ARGON2ID_FLOOR_OPTIONS, ARGON2ID_QUEUE_WAIT,
    PASSPHRASE_ARGON2ID_LANES, PASSPHRASE_MAX_COMBINING_RUN,
};

use super::*;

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

static NEXT_DIR: AtomicU32 = AtomicU32::new(0);

fn scratch(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vilicus-core-unlock-{}-{}-{label}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).expect("scratch directory");
    dir
}

fn member(last: u8) -> Id {
    let mut bytes = *b"\x01\x7f\x22\xe2\x79\xb0\x7c\xc3\x98\xc4\xdc\x0c\x0c\x07\x39\x00";
    bytes[15] = last;
    Id::from_bytes(bytes).expect("a UUIDv7")
}

fn created(seed: u8) -> (UtcMillis, Id) {
    let at = UtcMillis::from_millis(1_793_577_600_000 + i64::from(seed)).expect("time");
    (at, Id::new_v7(at, [seed; 10]).expect("id"))
}

/// A passkey login of `member`, spent by the one request it is presented with.
fn passkey(member: Id) -> Option<FirstFactor> {
    Some(FirstFactor::for_tests(
        member,
        FirstFactorKind::PasskeyLogin,
    ))
}

/// `wrappers.db` in a new directory, holding `changes`, sealed under `set_key`.
fn wrappers_with(label: &str, set_key: &WrapperSetKey, changes: &[WrapperChange]) -> Wrappers {
    let mut wrappers = Wrappers::create(&scratch(label)).expect("wrappers.db");
    wrappers
        .write_now(set_key, set_key, changes)
        .expect("write");
    wrappers
}

/// A passphrase wrapper of `dek` whose header states `kdf` and `salt`, sealed under a random KEK:
/// what `prepare` reads without deriving anything.
fn stated_wrapper(dek: &MemberDek, kdf: Kdf, salt: &[u8], seed: u8) -> WrapperChange {
    let (at, id) = created(seed);
    let kek = SymmetricKey::generate().expect("kek");
    Wrappers::dek_wrapper_change(
        dek,
        KekKind::Passphrase,
        &kek,
        kdf,
        KekDerivation::Direct,
        salt.to_vec(),
        at,
        id,
    )
    .expect("change")
}

fn dek_bytes(dek: &MemberDek) -> [u8; 32] {
    testing::with_key(dek, |bytes| *bytes).expect("not wiped")
}

/// AC2, AD-9: without a successful first factor the request is refused before anything else is
/// looked at, the member's wrappers included, so no Argon2id starts.
#[test]
fn no_first_factor_no_argon2id() {
    key_memory();
    let hk = testing::household_key(1).expect("household key");
    let set_key = hk.wrapper_set_key().expect("set key");
    let wrappers = wrappers_with("no-factor", &set_key, &[]);
    let gate = UnlockGate::new();
    let now = Instant::now();
    let refused = prepare(&gate, member(1), None, "passphrase", &wrappers, now);
    assert!(matches!(refused, Err(UnlockRefused::NoFirstFactor)));
    let later = prepare(
        &gate,
        member(1),
        passkey(member(1)),
        "passphrase",
        &wrappers,
        now,
    );
    assert!(
        matches!(later, Err(UnlockRefused::NoPassphraseWrapper)),
        "with a first factor the request goes on to the wrapper"
    );
    assert!(matches!(
        gate.begin(member(1), None, now),
        Err(UnlockRefused::NoFirstFactor)
    ));
}

/// A host login of `member`.
fn host(member: Id) -> Option<FirstFactor> {
    Some(FirstFactor::for_tests(member, FirstFactorKind::HostCli))
}

/// D128: one request in flight per member, each with a first factor of its own; another member is
/// not held up, and the member's next request is admitted once the first ends.
#[test]
fn one_request_in_flight_per_member() {
    let gate = UnlockGate::new();
    let now = Instant::now();
    let first = gate.begin(member(1), host(member(1)), now).expect("first");
    assert!(matches!(
        gate.begin(member(1), host(member(1)), now),
        Err(UnlockRefused::InFlight)
    ));
    let other = gate
        .begin(member(2), host(member(2)), now)
        .expect("another member");
    drop(first);
    assert!(gate.begin(member(1), host(member(1)), now).is_ok());
    drop(other);
}

/// D208: the browsers of a member and the host have one request in flight each, and neither ends that of the other.
#[test]
fn the_host_and_the_browsers_hold_each_other_up_nowhere() {
    let gate = UnlockGate::new();
    let now = Instant::now();
    let begin = |factor| gate.begin(member(1), factor, now);
    let [in_browser, at_host] = [passkey(member(1)), host(member(1))].map(begin);
    let in_browser = in_browser.expect("in a browser");
    let at_host = at_host.expect("at the host");
    drop(at_host);
    let refused = begin(passkey(member(1)));
    assert!(matches!(refused, Err(UnlockRefused::InFlight)));
    let at_host = begin(host(member(1))).expect("the host again");
    drop(in_browser);
    let refused = begin(host(member(1)));
    assert!(matches!(refused, Err(UnlockRefused::InFlight)));
    assert!(begin(passkey(member(1))).is_ok());
    drop(at_host);
}

/// Review M2: a first factor authenticates one member. Presented for another, it is refused before
/// any wrapper is read and before any state of either member is made, so member A's login does not
/// unlock member B, even when B has no request in flight.
#[test]
fn a_first_factor_of_another_member_is_refused() {
    key_memory();
    let hk = testing::household_key(1).expect("household key");
    let set_key = hk.wrapper_set_key().expect("set key");
    let wrappers = wrappers_with("other-member", &set_key, &[]);
    let gate = UnlockGate::new();
    let now = Instant::now();
    assert!(matches!(
        gate.begin(member(2), passkey(member(1)), now),
        Err(UnlockRefused::FirstFactorOfAnotherMember)
    ));
    assert!(matches!(
        prepare(
            &gate,
            member(2),
            passkey(member(1)),
            "passphrase",
            &wrappers,
            now
        ),
        Err(UnlockRefused::FirstFactorOfAnotherMember)
    ));
    assert_eq!(
        gate.members_known(),
        0,
        "no member state for a refused request"
    );
    assert!(gate.begin(member(2), passkey(member(2)), now).is_ok());
}

/// Review L4: only a request with a first factor of its member makes a member's state, so an
/// unauthenticated caller cannot grow the gate: requests without a factor, or with another
/// member's, leave it empty whatever ids they name.
#[test]
fn only_an_authenticated_member_has_a_state() {
    let gate = UnlockGate::new();
    let now = Instant::now();
    for last in 0..32 {
        assert!(gate.begin(member(last), None, now).is_err());
        assert!(gate.begin(member(last), passkey(member(99)), now).is_err());
    }
    assert_eq!(gate.members_known(), 0);
    drop(gate.begin(member(1), passkey(member(1)), now));
    assert_eq!(gate.members_known(), 1);
}

/// D128: after a failed passphrase the member's next attempt waits the base delay, doubled for
/// each further failure up to the maximum; a success clears it.
#[test]
fn a_failed_passphrase_delays_the_next_attempt_exponentially() {
    let gate = UnlockGate::new();
    let start = Instant::now();
    let mut now = start;
    for failures in 1..=4 {
        let ticket = gate
            .begin(member(1), passkey(member(1)), now)
            .expect("admitted");
        ticket.record(false, now);
        drop(ticket);
        let delay = backoff_after(failures);
        assert_eq!(delay, PASSPHRASE_BACKOFF_BASE * (1 << (failures - 1)));
        assert!(matches!(
            gate.begin(
                member(1),
                passkey(member(1)),
                now + delay - Duration::from_millis(1)
            ),
            Err(UnlockRefused::Backoff)
        ));
        now += delay;
    }
    let ticket = gate
        .begin(member(1), passkey(member(1)), now)
        .expect("after the delay");
    ticket.record(true, now);
    drop(ticket);
    assert!(
        gate.begin(member(1), passkey(member(1)), now).is_ok(),
        "a success clears the delay"
    );
    assert_eq!(backoff_after(u32::MAX), PASSPHRASE_BACKOFF_MAX);
    assert!(backoff_after(64) <= PASSPHRASE_BACKOFF_MAX);
}

/// AC5, U6: a header below the floor, above the ceiling, with another salt length or with no
/// KDF, and a passphrase over the maximum length, are refused at once while every slot of the
/// limiter is held, so none of them is queued (as story 1.8's
/// `unlock_refuses_a_bad_header_before_queuing`); a good header is then queued, and refused as
/// busy after the wait bound.
#[test]
fn unlock_refuses_a_bad_header_before_queuing() {
    let _alone = crate::keys::tests::derives_alone();
    key_memory();
    let hk = testing::household_key(1).expect("household key");
    let set_key = hk.wrapper_set_key().expect("set key");
    let current = current_cost().expect("cost");
    let held: Vec<_> = (0..ARGON2ID_CONCURRENCY_LIMIT)
        .map(|_| block_on(admit_derivation(&current, sleep)).expect("a slot"))
        .collect();
    let (floor_memory, floor_passes) = ARGON2ID_FLOOR_OPTIONS[1];
    let lanes = PASSPHRASE_ARGON2ID_LANES;
    let below = Argon2idParams {
        memory_kib: floor_memory - 1,
        passes: floor_passes,
        lanes,
    };
    let above = Argon2idParams {
        memory_kib: vilicus_types::ARGON2ID_MAX_MEMORY_KIB + 1,
        passes: 1,
        lanes,
    };
    let floor = Argon2idParams {
        memory_kib: floor_memory,
        passes: floor_passes,
        lanes,
    };
    let gate = UnlockGate::new();
    for (index, (kdf, salt)) in [
        (Kdf::Argon2id(below), &[1_u8; 16][..]),
        (Kdf::Argon2id(above), &[1; 16][..]),
        (Kdf::Argon2id(floor), &[1; 15][..]),
        (Kdf::None, &[1; 16][..]),
    ]
    .into_iter()
    .enumerate()
    {
        let seed = u8::try_from(index).expect("seed");
        let dek = MemberDek::generate(member(10 + seed), 1).expect("dek");
        let wrappers = wrappers_with(
            "bad-header",
            &set_key,
            &[stated_wrapper(&dek, kdf, salt, seed)],
        );
        let started = Instant::now();
        let refused = prepare(
            &gate,
            dek.member(),
            passkey(dek.member()),
            "passphrase",
            &wrappers,
            started,
        );
        assert_eq!(
            refused.as_ref().err().and_then(UnlockRefused::alert),
            Some(AdultsAlert::WrappersRefused)
        );
        assert!(
            matches!(
                refused,
                Err(UnlockRefused::Cost(CryptoError::Argon2idCost { .. })
                    | UnlockRefused::NotAPassphraseWrapper)
            ),
            "{kdf:?}, {} bytes of salt",
            salt.len()
        );
        assert!(
            started.elapsed() < ARGON2ID_QUEUE_WAIT / 4,
            "refused before the queue"
        );
    }
    assert_eq!(UnlockRefused::WrongPassphrase.alert(), None);
    let dek = MemberDek::generate(member(21), 1).expect("dek");
    let mut malformed = stated_wrapper(&dek, Kdf::Argon2id(floor), &[1; 16], 21);
    if let WrapperChange::PutDekWrapper(row) = &mut malformed {
        row.wrapper.truncate(8);
    }
    let wrappers = wrappers_with("malformed", &set_key, &[malformed]);
    let refused = prepare(
        &gate,
        dek.member(),
        passkey(dek.member()),
        "passphrase",
        &wrappers,
        Instant::now(),
    );
    assert!(matches!(
        &refused,
        Err(error @ UnlockRefused::Keys(KeyError::Format(_)))
            if error.alert() == Some(AdultsAlert::WrappersRefused)
    ));
    let dek = MemberDek::generate(member(20), 1).expect("dek");
    let wrappers = wrappers_with(
        "good-header",
        &set_key,
        &[stated_wrapper(&dek, Kdf::Argon2id(floor), &[1; 16], 9)],
    );
    let too_long = "a".repeat(PASSPHRASE_MAX_LEN + 1);
    assert!(matches!(
        prepare(
            &gate,
            dek.member(),
            passkey(dek.member()),
            &too_long,
            &wrappers,
            Instant::now()
        ),
        Err(UnlockRefused::PassphraseTooLong)
    ));
    let stacked = format!("a{}b", "\u{323}".repeat(PASSPHRASE_MAX_COMBINING_RUN + 1));
    assert!(matches!(
        prepare(
            &gate,
            dek.member(),
            passkey(dek.member()),
            &stacked,
            &wrappers,
            Instant::now()
        ),
        Err(UnlockRefused::PassphraseCombiningRun)
    ));
    let prepared = prepare(
        &gate,
        dek.member(),
        passkey(dek.member()),
        "passphrase",
        &wrappers,
        Instant::now(),
    )
    .expect("a header within the floor and the ceiling");
    let queued = Instant::now();
    let busy = block_on(prepared.admission(sleep));
    assert!(matches!(busy, Err(CryptoError::Argon2idBusy)));
    assert!(
        queued.elapsed() >= ARGON2ID_QUEUE_WAIT,
        "refused after the wait bound"
    );
    assert!(matches!(
        UnlockRefused::from(CryptoError::Argon2idBusy),
        UnlockRefused::Busy
    ));
    drop(held);
}

/// The passphrase of the tests in NFC, and the same text in NFD: one KEK for both (D128).
const NFC: &str = "\u{e9}t\u{e9} \u{e0} No\u{eb}l, cr\u{e8}me br\u{fb}l\u{e9}e";

fn nfd(text: &str) -> String {
    text.nfd().collect()
}

/// AC5: a passphrase wrapper is written at the version 1 cost: Argon2id 0x13, t, p and m the named
/// constants, a 16-byte salt, read back by its header; it opens with the passphrase typed in NFD,
/// normalised to NFC, and with no other passphrase, which starts the member's delay.
#[test]
#[ignore = "locks Argon2id working memory at the floor or the version 1 cost"]
fn a_passphrase_wrapper_is_written_at_the_version_1_cost_and_opens_with_nfc() {
    let _alone = crate::keys::tests::derives_alone();
    key_memory();
    let hk = testing::household_key(1).expect("household key");
    let set_key = hk.wrapper_set_key().expect("set key");
    let dek = MemberDek::generate(member(30), 1).expect("dek");
    let (at, id) = created(30);
    let permit =
        block_on(admit_derivation(&current_cost().expect("cost"), sleep)).expect("admitted");
    let checked = CheckedPassphrase::new(NFC).expect("a passphrase");
    let change = passphrase_wrapper_change(permit, &dek, &checked, at, id).expect("change");
    let wrappers = wrappers_with("v1", &set_key, &[change]);
    let row = wrappers
        .own_dek_wrapper(dek.member(), KekKind::Passphrase)
        .expect("read")
        .expect("a passphrase wrapper");
    let wrapper = Wrapper::from_bytes(&row.wrapper).expect("a version 1 wrapper");
    assert_eq!(wrapper.kdf(), Kdf::Argon2id(Argon2idParams::PASSPHRASE_V1));
    assert_eq!(wrapper.kek_reference().len(), PASSPHRASE_SALT_LEN);
    assert_eq!(wrapper.kek_derivation(), KekDerivation::Direct);
    assert_eq!(vilicus_crypto::ARGON2_VERSION, 0x13);

    let gate = UnlockGate::new();
    let typed = nfd(NFC);
    assert_ne!(typed, NFC);
    let now = Instant::now();
    let prepared = prepare(
        &gate,
        dek.member(),
        passkey(dek.member()),
        &typed,
        &wrappers,
        now,
    )
    .expect("prepared");
    let permit = block_on(prepared.admission(sleep)).expect("admitted");
    let unlocked = prepared.unlock(permit).expect("unlocked");
    assert!(!unlocked.needs_rewrap());
    assert_eq!(dek_bytes(unlocked.dek()), dek_bytes(&dek));
    drop(unlocked);

    let prepared = prepare(
        &gate,
        dek.member(),
        passkey(dek.member()),
        "another passphrase",
        &wrappers,
        now,
    )
    .expect("prepared");
    let permit = block_on(prepared.admission(sleep)).expect("admitted");
    let derivation_started = Instant::now();
    assert!(matches!(
        prepared.unlock(permit),
        Err(UnlockRefused::WrongPassphrase)
    ));
    // Review L-A: the whole delay is left when the refusal returns, neither the wait for the
    // admission nor the derivation being part of it.
    assert!(matches!(
        prepare(
            &gate,
            dek.member(),
            passkey(dek.member()),
            NFC,
            &wrappers,
            derivation_started + PASSPHRASE_BACKOFF_BASE
        ),
        Err(UnlockRefused::Backoff)
    ));
}

/// AC5: a wrapper written at an older cost, the floor, is unlocked with its header's cost and
/// rewritten at the current one at that unlock, under a second admission: two derivations, after
/// which the wrapper states the current cost and opens again.
#[test]
#[ignore = "locks Argon2id working memory at the floor or the version 1 cost"]
fn a_wrapper_at_an_older_cost_is_rewritten_at_its_unlock() {
    let _alone = crate::keys::tests::derives_alone();
    key_memory();
    let hk = testing::household_key(1).expect("household key");
    let set_key = hk.wrapper_set_key().expect("set key");
    let dek = MemberDek::generate(member(40), 1).expect("dek");
    let (floor_memory, floor_passes) = ARGON2ID_FLOOR_OPTIONS[1];
    let older = CheckedCost::new(Argon2idParams {
        memory_kib: floor_memory,
        passes: floor_passes,
        lanes: PASSPHRASE_ARGON2ID_LANES,
    })
    .expect("the floor");
    let salt = passphrase_salt().expect("salt");
    let permit = block_on(admit_derivation(&older, sleep)).expect("admitted");
    let kek = derive_passphrase_kek(permit, &older, NFC.chars(), &salt).expect("kek");
    let (at, id) = created(40);
    let change = Wrappers::dek_wrapper_change(
        &dek,
        KekKind::Passphrase,
        &kek,
        Kdf::Argon2id(older.params()),
        KekDerivation::Direct,
        salt.to_vec(),
        at,
        id,
    )
    .expect("change");
    let mut wrappers = wrappers_with("older", &set_key, &[change]);

    let gate = UnlockGate::new();
    let now = Instant::now();
    let prepared = prepare(
        &gate,
        dek.member(),
        passkey(dek.member()),
        NFC,
        &wrappers,
        now,
    )
    .expect("prepared");
    assert_eq!(prepared.cost(), older, "unlocked with its header's cost");
    let first = block_on(prepared.admission(sleep)).expect("first derivation");
    let unlocked = prepared.unlock(first).expect("unlocked");
    assert!(unlocked.needs_rewrap());
    let second = block_on(admit_derivation(&current_cost().expect("cost"), sleep)).expect("second");
    let (at, id) = created(41);
    let rewrap = unlocked.rewrap(second, at, id).expect("rewrap");
    drop(unlocked);
    wrappers
        .write_now(&set_key, &set_key, std::slice::from_ref(&rewrap))
        .expect("rewritten");
    assert!(
        wrappers.write_now(&set_key, &set_key, &[rewrap]).is_err(),
        "a rewrap replaces the wrapper its unlock opened, not one written since (review L-B)"
    );

    let row = wrappers
        .own_dek_wrapper(dek.member(), KekKind::Passphrase)
        .expect("read")
        .expect("wrapper");
    let wrapper = Wrapper::from_bytes(&row.wrapper).expect("wrapper");
    assert_eq!(wrapper.kdf(), Kdf::Argon2id(Argon2idParams::PASSPHRASE_V1));
    assert_ne!(wrapper.kek_reference(), salt, "a new salt");
    let prepared = prepare(
        &gate,
        dek.member(),
        passkey(dek.member()),
        NFC,
        &wrappers,
        now,
    )
    .expect("prepared");
    let permit = block_on(prepared.admission(sleep)).expect("admitted");
    let again = prepared.unlock(permit).expect("opens at the current cost");
    assert!(!again.needs_rewrap());
    assert_eq!(dek_bytes(again.dek()), dek_bytes(&dek));
}

/// Combining marks of several classes, one that decomposes into two marks, and characters whose
/// decomposition is a starter and up to three marks.
const MARKS: [&str; 5] = ["\u{301}", "\u{323}", "\u{345}", "\u{302}", "\u{344}"];

/// Review L1: a run of more than `PASSPHRASE_MAX_COMBINING_RUN` combining marks in the canonical
/// decomposition is refused, whatever form the passphrase is typed in, and one at the bound is
/// accepted; the verdict is the same for a passphrase, its NFC form and its NFD form, so a
/// passphrase accepted when it was chosen is accepted however it is typed at unlock.
#[test]
fn a_passphrase_stacking_combining_marks_is_refused_in_every_form() {
    for mark in MARKS {
        let marks_in = |text: &str| {
            text.nfd()
                .filter(|c| unicode_normalization::char::canonical_combining_class(*c) != 0)
                .count()
        };
        for run in 0..=PASSPHRASE_MAX_COMBINING_RUN + 2 {
            let text = format!("a{}b", mark.repeat(run));
            let expected = marks_in(&text) <= PASSPHRASE_MAX_COMBINING_RUN;
            for (form, typed) in [
                ("as written", text.clone()),
                ("NFC", text.nfc().collect::<String>()),
                ("NFD", text.nfd().collect::<String>()),
            ] {
                let verdict = CheckedPassphrase::new(&typed);
                assert_eq!(verdict.is_ok(), expected, "{run} of {mark:?}, {form}");
                if !expected {
                    assert!(matches!(verdict, Err(PassphraseUnusable::CombiningRun)));
                }
            }
        }
    }
    // One mark before a character that decomposes into a starter and three marks: one form of it
    // fed whole to the crate would buffer five entries; both forms are judged on the decomposition.
    let precomposed = "a\u{301}\u{1f82}";
    let decomposed: String = precomposed.nfd().collect();
    assert!(CheckedPassphrase::new(precomposed).is_ok());
    assert!(CheckedPassphrase::new(&decomposed).is_ok());
}

/// Review L1: the NFC form computed on the stack is the crate's NFC form of the passphrase, for
/// passphrases in every form and of every script the tests know.
#[test]
fn the_stack_nfc_form_is_the_nfc_form() {
    let samples = [
        "correct horse battery staple".to_string(),
        "\u{e9}t\u{e9} \u{e0} No\u{eb}l".to_string(),
        nfd("\u{e9}t\u{e9} \u{e0} No\u{eb}l, cr\u{e8}me br\u{fb}l\u{e9}e"),
        "a\u{301}\u{1f82}x\u{ac01}\u{1100}\u{1161}\u{11a8}\u{fb2c}y\u{0f73}\u{0958}".to_string(),
        "\u{1d160}\u{0cCB}\u{2126}\u{212b}q\u{323}\u{302}\u{301}".to_string(),
    ];
    for sample in samples {
        assert!(CheckedPassphrase::new(&sample).is_ok(), "{sample:?}");
        let ours: String = nfc::nfc(&sample).collect();
        let crates: String = sample.nfc().collect();
        assert_eq!(ours, crates, "{sample:?}");
    }
}

/// Review L1: no character's canonical decomposition is longer than the stack buffer `nfc::nfc`
/// decomposes into, and one is exactly that long, over every Unicode scalar value of the crate's
/// tables.
#[test]
fn every_decomposition_fits_the_stack_buffer() {
    let mut longest = 0;
    for value in 0..=u32::from(char::MAX) {
        if let Some(character) = char::from_u32(value) {
            let mut len = 0;
            unicode_normalization::char::decompose_canonical(character, |_| len += 1);
            longest = longest.max(len);
        }
    }
    assert_eq!(longest, nfc::MAX_DECOMPOSITION);
}

/// Review L-C: with a gate that lives as long as the process and a passphrase it owns, an unlock
/// moves to a thread of the blocking pool, whose closures are `Send` and `'static`.
#[test]
fn an_unlock_moves_to_the_blocking_pool() {
    fn moves<T: Send + 'static>() {}
    moves::<Prepared<Box<str>>>();
    moves::<Unlocked<Box<str>>>();
    moves::<DerivationPermit<'static>>();
}

/// Review L-D: the length bound reads the canonical decomposition, so a passphrase at the bound is
/// accepted, and one past it refused, in NFC and in NFD alike, though one form is shorter.
#[test]
fn the_length_bound_is_the_same_for_every_form() {
    for (unit, bytes) in [("\u{e9}", 3), ("\u{ac01}", 9), ("a", 1), ("\u{1fef}", 1)] {
        let longest = PASSPHRASE_MAX_LEN / bytes;
        for (count, accepted) in [(longest, true), (longest + 1, false)] {
            let text = unit.repeat(count);
            for typed in [text.nfc().collect::<String>(), nfd(&text), text] {
                let verdict = CheckedPassphrase::new(typed.as_str());
                assert_eq!(verdict.is_ok(), accepted, "{count} of {unit:?}");
                if !accepted {
                    assert!(matches!(verdict, Err(PassphraseUnusable::TooLong)));
                }
            }
        }
    }
}

/// Review L-D: the bound on the bytes received refuses no passphrase the length bound accepts,
/// since no Unicode scalar value shrinks further when it is decomposed.
#[test]
fn no_character_shrinks_past_the_received_bound() {
    let shrinks = (0..=u32::from(char::MAX))
        .filter_map(char::from_u32)
        .map(|c| {
            c.len_utf8()
                .div_ceil(decomposed_len(c.encode_utf8(&mut [0; 4])))
        })
        .max();
    assert_eq!(shrinks, Some(MAX_DECOMPOSITION_SHRINK));
}

/// Review I-A: a character whose normalisation a later Unicode version may define is refused: one
/// not assigned, and a private-use one. An emoji Unicode has assigned is accepted.
#[test]
fn a_passphrase_with_an_unassigned_character_is_refused() {
    for character in ['\u{378}', '\u{e000}', '\u{10ffff}'] {
        assert!(matches!(
            CheckedPassphrase::new(format!("a passphrase {character}")),
            Err(PassphraseUnusable::Character)
        ));
    }
    assert!(CheckedPassphrase::new("a passphrase \u{1f600}").is_ok());
}
