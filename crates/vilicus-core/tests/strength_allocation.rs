//! The strength check makes no heap copy of a candidate, nor of any form of it (Story 4.4, AC4):
//! it allocates nothing at all, measured by this test binary's allocator.

use unicode_normalization::UnicodeNormalization;
use vilicus_core::strength::{PassphraseRefused, check_passphrase_strength};
use vilicus_crypto::testing::{CountingAllocator, allocations_during};
use vilicus_types::PASSPHRASE_MAX_LEN;

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

#[test]
fn the_check_allocates_nothing() {
    // The word index, which holds nothing of a candidate, is allocated by the first check.
    assert_eq!(
        check_passphrase_strength("a first candidate").err(),
        Some(PassphraseRefused::TooGuessable)
    );
    let candidates = [
        "p4ssw0rd p4ssw0rd".to_owned(),
        "Éléphant, brouette, système, châtaigne, forêt".to_owned(),
        "Éléphant, brouette, système, châtaigne, forêt"
            .nfd()
            .collect(),
        "파란기린이 우산을 들고 춤춘다 2024".to_owned(),
        "m o t d e p a s s e 1 2 3".to_owned(),
        "👨\u{200D}👩\u{200D}👧 girafe turquoise 🇫🇷 parapluie".to_owned(),
        format!("a{}", "\u{0301}\u{0323}".repeat(200)),
        "1!il".repeat(PASSPHRASE_MAX_LEN / 4),
        "a".repeat(PASSPHRASE_MAX_LEN + 1),
        "short".to_owned(),
    ];
    for candidate in &candidates {
        let (verdict, allocations) =
            allocations_during(|| check_passphrase_strength(candidate).err());
        assert_eq!(allocations, 0, "{candidate}: {verdict:?}");
    }
    // The counter sees a copy.
    let (copy, allocations) = allocations_during(|| candidates[0].to_lowercase());
    assert!(allocations > 0, "{copy}");
}
