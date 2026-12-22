//! The NFC form of a passphrase, computed without a heap copy of it (Story 4.4 review, L1).
//!
//! `unicode-normalization` buffers characters in `TinyVec`s of four inline entries: one in its
//! decomposition, which holds the combining marks waiting for the next starter and the starter that
//! ends them, one in its recomposition, which holds the marks that did not compose. Past four, it
//! moves them to the heap and frees them unwiped. So the passphrase is decomposed character by
//! character here first, on the stack, before the crate sees it: every character it then receives
//! decomposes to itself, and its decomposition buffer holds at most a run of combining marks and
//! the starter after it. A passphrase whose canonical decomposition has a run longer than
//! [`PASSPHRASE_MAX_COMBINING_RUN`] combining marks is refused before anything runs on it.
//!
//! The rule reads the canonical decomposition, which every canonically equivalent form shares, so
//! a passphrase accepted when it was chosen is accepted again however it is typed later. That
//! the crate allocates nothing for an accepted passphrase, and allocates for one mark more, is
//! measured on the crate itself by `oracles/argon2id` (`nfc-stays-on-the-stack`), which compiles
//! this file under a counting allocator.

use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::{canonical_combining_class, decompose_canonical};
use vilicus_types::PASSPHRASE_MAX_COMBINING_RUN;

/// The most characters one character's canonical decomposition has in the crate's tables; the
/// tests hold it to every Unicode scalar value.
pub const MAX_DECOMPOSITION: usize = 4;

/// Whether `text`'s canonical decomposition has no run of more than
/// [`PASSPHRASE_MAX_COMBINING_RUN`] combining marks (characters of a non-zero canonical combining
/// class).
pub fn within_combining_bound(text: &str) -> bool {
    let mut run = 0_usize;
    let mut longest = 0_usize;
    for character in text.chars() {
        decompose_canonical(character, |part| {
            if canonical_combining_class(part) == 0 {
                run = 0;
            } else {
                run += 1;
                longest = longest.max(run);
            }
        });
    }
    longest <= PASSPHRASE_MAX_COMBINING_RUN
}

/// The NFC form of `text`, which [`within_combining_bound`] accepted: each character decomposed on
/// the stack, then recomposed by the crate. Equal to `text.nfc()`, since each character is
/// replaced by a canonically equivalent sequence.
pub fn nfc(text: &str) -> impl Iterator<Item = char> + '_ {
    text.chars()
        .flat_map(|character| {
            let mut parts = [None; MAX_DECOMPOSITION];
            let mut len = 0;
            decompose_canonical(character, |part| {
                parts[len] = Some(part);
                len += 1;
            });
            parts.into_iter().flatten()
        })
        .nfc()
}
