//! The folded form of a candidate passphrase, one character at a time, without a copy of it.
//!
//! Folding drops case, combining marks and Latin ligatures, so that `Éléphant`, `elephant` and
//! `ELEPHANT` are one word. It reads the canonical decomposition, which every canonically
//! equivalent form of a text shares but for the order of its combining marks, and drops those
//! marks: the NFC and NFD forms of a passphrase fold to the same characters, and get the same
//! verdict.

use std::str::Chars;

use unicode_normalization::char::{canonical_combining_class, decompose_canonical};

/// The most folded characters one character gives; the tests hold it to every Unicode scalar value.
const MAX_PARTS: usize = 4;

/// One folded character.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Folded {
    /// The character without case or mark.
    pub character: char,
    /// Whether it was an upper case letter.
    pub upper: bool,
}

const NONE: Folded = Folded {
    character: '\0',
    upper: false,
};

/// The folded characters of a text. A clone is a second reading position in the same text: the
/// iterator borrows the text and holds the parts of one character, on the stack.
#[derive(Clone)]
pub(super) struct Fold<'t> {
    text: Chars<'t>,
    parts: [Folded; MAX_PARTS],
    next: usize,
    len: usize,
}

/// `text`, folded.
pub(super) fn fold(text: &str) -> Fold<'_> {
    Fold {
        text: text.chars(),
        parts: [NONE; MAX_PARTS],
        next: 0,
        len: 0,
    }
}

impl Fold<'_> {
    fn push(&mut self, character: char, upper: bool) {
        self.parts[self.len] = Folded { character, upper };
        self.len += 1;
    }

    fn load(&mut self, character: char) {
        self.next = 0;
        self.len = 0;
        decompose_canonical(character, |part| {
            if canonical_combining_class(part) != 0 {
                return;
            }
            let upper = part.is_uppercase();
            match part {
                'œ' | 'Œ' => {
                    self.push('o', upper);
                    self.push('e', upper);
                }
                'æ' | 'Æ' => {
                    self.push('a', upper);
                    self.push('e', upper);
                }
                'ß' | 'ẞ' => {
                    self.push('s', upper);
                    self.push('s', upper);
                }
                // The first character of a longer lower case form is its letter, the rest marks.
                _ => self.push(part.to_lowercase().next().unwrap_or(part), upper),
            }
        });
    }
}

impl Iterator for Fold<'_> {
    type Item = Folded;

    fn next(&mut self) -> Option<Folded> {
        while self.next == self.len {
            let character = self.text.next()?;
            if character.is_ascii() {
                return Some(Folded {
                    character: character.to_ascii_lowercase(),
                    upper: character.is_ascii_uppercase(),
                });
            }
            self.load(character);
        }
        let folded = self.parts[self.next];
        self.next += 1;
        Some(folded)
    }
}

/// The characters a person counts in `text`: neither its combining marks nor the vowels and final
/// consonants of a decomposed Hangul syllable, so that both canonical forms have the same count.
pub(super) fn count_characters(text: &str) -> usize {
    let mut count = 0;
    for character in text.chars() {
        decompose_canonical(character, |part| {
            let continues_a_syllable = matches!(part, '\u{1160}'..='\u{11FF}');
            if canonical_combining_class(part) == 0 && !continues_a_syllable {
                count += 1;
            }
        });
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use unicode_normalization::UnicodeNormalization;

    fn folded(text: &str) -> String {
        fold(text).map(|folded| folded.character).collect()
    }

    #[test]
    fn case_marks_and_ligatures_fold() {
        assert_eq!(
            folded("Éléphant ÇÀ œuvre ÆON Straße"),
            "elephant ca oeuvre aeon strasse"
        );
        assert!(fold("É").all(|folded| folded.upper));
        assert!(fold("é").all(|folded| !folded.upper));
    }

    /// Over every Unicode scalar value: the parts fit their array (an index panics otherwise), a
    /// character gives at most as many folded characters as it has UTF-8 bytes, which bounds the
    /// arrays of the estimate by the bytes of the text, the fold is stable, and the NFC and NFD
    /// forms fold and count alike.
    #[test]
    fn every_scalar_value_folds_within_its_bytes_and_alike_in_both_forms() {
        for character in '\0'..=char::MAX {
            let text = character.to_string();
            let once = folded(&text);
            assert!(once.chars().count() <= text.len(), "{character:?}");
            assert_eq!(folded(&once), once, "{character:?}");
            for form in [text.nfc().collect::<String>(), text.nfd().collect()] {
                assert_eq!(folded(&form), once, "{character:?}");
                assert_eq!(
                    count_characters(&form),
                    count_characters(&text),
                    "{character:?}"
                );
            }
        }
    }
}
