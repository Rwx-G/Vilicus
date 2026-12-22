//! The HPKE oracle of Story 4.6 (AC2; D61, D120, D153): the Core's HPKE profile, its household key
//! wraps, the authentication around them (Story 4.7) and its backup seals (Story 4.8) against `hpke-rs` 0.8.0, a second implementation, once with its RustCrypto provider and
//! once with its libcrux provider. Without the `rustcrypto` feature, only the libcrux checks are
//! built, over the crates below `hpke` with the features the Core ships. Each check prints `PASS <name>: <what it covered>` or
//! `FAIL <name>`, and the run exits non-zero when one failed.
//!
//! Every input comes from a recorded seed, so a failing case replays; `HPKE_CROSS_TEST_SEED`
//! (hexadecimal) replaces it for exploration.

mod backups;
mod cases;
mod cross_test;
mod member_auth;
mod provider;
mod vectors;
mod wraps;

use std::process::ExitCode;

use provider::SeededLibcrux;
#[cfg(feature = "rustcrypto")]
use provider::SeededRustCrypto;

/// A check's name, and the check, which panics when it fails and returns what it covered.
type Check = (&'static str, Box<dyn Fn() -> String>);

/// "VILICUS1" in ASCII, the seed of the spike's cross-test.
const DEFAULT_SEED: u64 = 0x5649_4c49_4355_5331;

fn seed() -> u64 {
    match std::env::var("HPKE_CROSS_TEST_SEED") {
        Ok(text) => u64::from_str_radix(text.trim_start_matches("0x"), 16)
            .expect("HPKE_CROSS_TEST_SEED is hexadecimal"),
        Err(_) => DEFAULT_SEED,
    }
}

fn main() -> ExitCode {
    vilicus_crypto::harden_process().expect("a hardened process");
    vilicus_crypto::lock_key_memory().expect("the key pool");
    let seed = seed();
    let checks: Vec<Check> = vec![
        ("vector-subset", Box::new(vectors::subset_is_upstream)),
        ("vector-profile", Box::new(vectors::profile_matches)),
        #[cfg(feature = "rustcrypto")]
        (
            "vector-rustcrypto",
            Box::new(vectors::independent_matches::<SeededRustCrypto>),
        ),
        (
            "vector-libcrux",
            Box::new(vectors::independent_matches::<SeededLibcrux>),
        ),
        #[cfg(feature = "rustcrypto")]
        (
            "cross-test-rustcrypto",
            Box::new(move || cross_test::run::<SeededRustCrypto>(seed)),
        ),
        (
            "cross-test-libcrux",
            Box::new(move || cross_test::run::<SeededLibcrux>(seed)),
        ),
        #[cfg(feature = "rustcrypto")]
        (
            "wraps-rustcrypto",
            Box::new(move || wraps::run::<SeededRustCrypto>(seed)),
        ),
        (
            "wraps-libcrux",
            Box::new(move || wraps::run::<SeededLibcrux>(seed)),
        ),
        #[cfg(feature = "rustcrypto")]
        (
            "member-auth-rustcrypto",
            Box::new(move || member_auth::run::<SeededRustCrypto>(seed)),
        ),
        (
            "member-auth-libcrux",
            Box::new(move || member_auth::run::<SeededLibcrux>(seed)),
        ),
        ("known-answer", Box::new(wraps::known_answer)),
        ("backup-key-pair", Box::new(backups::key_pairs)),
        #[cfg(feature = "rustcrypto")]
        (
            "backup-seals-rustcrypto",
            Box::new(move || backups::run::<SeededRustCrypto>(seed)),
        ),
        (
            "backup-seals-libcrux",
            Box::new(move || backups::run::<SeededLibcrux>(seed)),
        ),
        ("backup-known-answer", Box::new(backups::known_answer)),
    ];
    let mut failed = false;
    for (name, check) in checks {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(check)) {
            Ok(covered) => println!("PASS {name}: {covered}"),
            Err(_) => {
                println!("FAIL {name}");
                failed = true;
            }
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
