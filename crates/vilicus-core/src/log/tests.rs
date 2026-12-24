//! Story 4.2, AC4, moved here by D154: a file key, a passphrase and a recovery secret go through
//! the Core's code paths, their refusals included, and none of them is in what the Core writes, in
//! clear, hexadecimal or base64. No capability token exists yet: its story adds it here. The lines
//! are those of every test of this process, whatever their thread.

use std::sync::Arc;
use std::time::Instant;

use vilicus_crypto::{MemberDek, NewRecoverySecret, PartitionRoot, RecoverySecret, testing};
use vilicus_storage::{FileKeying, ModuleFile, Partition};
use vilicus_types::ModuleName;

use super::{captured, line};
use crate::keys::{HeldFileKey, Wrappers};
use crate::record::tests::scratch_dir;
use crate::record::tests_call::ella;
use crate::recovery::prepare_recovery;
use crate::unlock::{FirstFactor, FirstFactorKind, UnlockGate, prepare};

const PASSPHRASE: &str = "seeded: correct horse battery staple";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Standard base64 without padding, so that it is found with or without.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0; 4];
        group[1..=chunk.len()].copy_from_slice(chunk);
        let group = u32::from_be_bytes(group);
        for index in 0..=chunk.len() {
            text.push(ALPHABET[(group >> (18 - 6 * index)) as usize & 63] as char);
        }
    }
    text
}

/// The first form of `secret` that `text` holds.
pub(crate) fn leaked(text: &str, secret: &[u8]) -> Option<&'static str> {
    let lower = text.to_lowercase();
    if text
        .as_bytes()
        .windows(secret.len())
        .any(|part| part == secret)
    {
        Some("clear")
    } else if lower.contains(&hex(secret)) {
        Some("hexadecimal")
    } else if text.contains(&base64(secret))
        || text.contains(&base64(secret).replace('+', "-").replace('/', "_"))
    {
        Some("base64")
    } else {
        None
    }
}

#[test]
fn the_search_finds_each_form() {
    assert_eq!(base64(b"seeded"), "c2VlZGVk");
    assert_eq!(base64(b"seed"), "c2VlZA");
    for (text, form) in [
        ("a seeded value", "clear"),
        ("a 736565646564 value", "hexadecimal"),
        ("a c2VlZGVk value", "base64"),
    ] {
        assert_eq!(leaked(text, b"seeded"), Some(form));
    }
    assert_eq!(leaked("nothing", b"seeded"), None);
}

#[test]
fn no_seeded_secret_is_in_what_the_core_writes() {
    crate::keys::tests::key_memory();
    let directory = scratch_dir("log");
    let dek = MemberDek::generate(ella(), 1).expect("dek");
    let module = ModuleName::from_static("tasks");
    let key = dek.file_key(&module, 0).expect("file key");
    let file = ModuleFile::new(&directory, module.clone(), Partition::Member(ella()));
    let held = Arc::new(HeldFileKey::for_file(key, &file).expect("its file"));
    let mut seeds = vec![
        testing::with_key(&dek, |bytes| bytes.to_vec()).expect("not wiped"),
        PASSPHRASE.as_bytes().to_vec(),
    ];
    held.lend_key_text(&mut |text| {
        // The text is `x'<hex>'`: its digits, and the bytes they stand for.
        let digits = &text[2..text.len() - 1];
        seeds.push(digits.to_vec());
        Ok(())
    })
    .expect("lent");
    let (_, paper) = NewRecoverySecret::generate()
        .expect("secret")
        .show(|text| String::from_utf8(text.to_vec()).expect("ASCII"))
        .expect("shown");
    seeds.push(paper.as_bytes().to_vec());
    seeds.push(paper.replace('-', "").into_bytes());

    // The refusals of each path, written as the Core's callers write an error.
    let absent = vilicus_storage::open::<vilicus_storage::Read>(&file, &*held);
    line(format_args!(
        "{}",
        absent.map(drop).expect_err("no such file")
    ));
    let wrappers = Wrappers::create(&directory).expect("wrappers.db");
    let gate = UnlockGate::new();
    let factor = FirstFactor::for_tests(ella(), FirstFactorKind::PasskeyLogin);
    let unlock = prepare(
        &gate,
        ella(),
        Some(factor),
        PASSPHRASE,
        &wrappers,
        Instant::now(),
    );
    line(format_args!(
        "{}",
        unlock.map(drop).expect_err("no wrapper")
    ));
    let secret = RecoverySecret::read(&paper).expect("the secret");
    let recovery = prepare_recovery(&gate, ella(), secret, &wrappers);
    line(format_args!(
        "{}",
        recovery.map(drop).expect_err("no wrapper")
    ));

    let lines = captured::lines().concat();
    assert!(lines.lines().count() >= 3, "{lines}");
    for seed in &seeds {
        assert_eq!(leaked(&lines, seed), None);
    }
}
