//! The embedded word lists of the strength check and the index over them. `wordlists/README.md`
//! records where each list comes from, its licence and its SHA-256.

use std::sync::LazyLock;

use super::cost::{BIT, Cost, log2};
use super::fold::Folded;

/// The lists, each most frequent entry first: an entry's rank in its list is the number of guesses
/// an attacker who tries that list in order needs.
pub(super) const LISTS: [(&str, &str); 3] = [
    ("fr.txt", include_str!("../../wordlists/fr.txt")),
    ("en.txt", include_str!("../../wordlists/en.txt")),
    (
        "passwords.txt",
        include_str!("../../wordlists/passwords.txt"),
    ),
];

/// How many letters `a` to `z` there are.
const LETTERS: usize = 26;

/// A pair of letters is common when at least one listed word in this many holds it.
const COMMON_PAIR_WORDS: usize = 400;

struct Entry {
    text: &'static str,
    cost: Cost,
}

/// The entries of every list sorted by text, each once at its lowest cost, and the letter pairs
/// common in them. It is built from the lists alone, at the first check of the process: the one
/// allocation of the strength check, which holds nothing of a candidate.
pub(super) struct WordIndex {
    entries: Vec<Entry>,
    common_pairs: [[bool; LETTERS]; LETTERS],
}

pub(super) static WORDS: LazyLock<WordIndex> = LazyLock::new(WordIndex::build);

impl WordIndex {
    fn build() -> Self {
        let mut entries: Vec<Entry> = LISTS
            .iter()
            .flat_map(|(_, list)| list.lines().zip(1_u32..))
            .map(|(text, rank)| Entry {
                text,
                cost: log2(rank + 1),
            })
            .collect();
        entries.sort_unstable_by_key(|entry| (entry.text, entry.cost));
        entries.dedup_by_key(|entry| entry.text);
        let mut counts = [[0_usize; LETTERS]; LETTERS];
        for entry in &entries {
            for pair in entry.text.as_bytes().windows(2) {
                if let (Some(first), Some(second)) = (letter(pair[0]), letter(pair[1])) {
                    counts[first][second] += 1;
                }
            }
        }
        let common = entries.len() / COMMON_PAIR_WORDS;
        Self {
            common_pairs: counts.map(|row| row.map(|count| count >= common)),
            entries,
        }
    }

    /// Whether `second` often follows `first` in the listed words.
    pub(super) fn is_common_pair(&self, first: char, second: char) -> bool {
        let index = |character| u8::try_from(character).ok().and_then(letter);
        match (index(first), index(second)) {
            (Some(first), Some(second)) => self.common_pairs[first][second],
            _ => false,
        }
    }

    /// Calls `found` with the length and the cost of every entry that `text` starts with, simple
    /// character substitutions (`p4ssw0rd`) included at one bit each. `text` is read in place.
    pub(super) fn starting(
        &self,
        text: impl Iterator<Item = Folded> + Clone,
        found: &mut impl FnMut(usize, Cost),
    ) {
        walk(&self.entries, text, 0, 0, found);
    }
}

fn letter(byte: u8) -> Option<usize> {
    byte.is_ascii_lowercase().then(|| usize::from(byte - b'a'))
}

/// The letters `character` commonly stands for.
pub(super) fn substituted(character: char) -> &'static [u8] {
    match character {
        '0' => b"o",
        '1' | '!' | '|' => b"il",
        '2' => b"z",
        '3' | '€' => b"e",
        '4' | '@' => b"a",
        '5' | '$' => b"s",
        '6' | '9' => b"g",
        '7' | '+' => b"t",
        '8' => b"b",
        _ => b"",
    }
}

/// `entries` share their first `depth` bytes, which the text before `text` matched with
/// `substitutions`; it recurses once per character of the longest entry at most.
fn walk(
    entries: &[Entry],
    mut text: impl Iterator<Item = Folded> + Clone,
    depth: usize,
    substitutions: Cost,
    found: &mut impl FnMut(usize, Cost),
) {
    if let Some(entry) = entries.first().filter(|entry| entry.text.len() == depth) {
        found(depth, entry.cost + substitutions * BIT);
    }
    let Some(next) = text.next() else { return };
    let direct = u8::try_from(next.character).ok().filter(u8::is_ascii);
    let choices = direct
        .map(|byte| (byte, 0))
        .into_iter()
        .chain(substituted(next.character).iter().map(|&byte| (byte, 1)));
    for (byte, substitution) in choices {
        let at_depth = |entry: &Entry| entry.text.as_bytes().get(depth).copied();
        let from = entries.partition_point(|entry| at_depth(entry) < Some(byte));
        let rest = &entries[from..];
        let matching = &rest[..rest.partition_point(|entry| at_depth(entry) == Some(byte))];
        if !matching.is_empty() {
            walk(
                matching,
                text.clone(),
                depth + 1,
                substitutions + substitution,
                found,
            );
        }
    }
}
