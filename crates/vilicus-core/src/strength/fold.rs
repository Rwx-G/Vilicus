//! The folded form of a candidate passphrase, one character at a time, without a copy of it.
//!
//! Folding drops case, combining marks and Latin ligatures, so that `Éléphant`, `elephant` and
//! `ELEPHANT` are one word, and reads the letters and digits of other keyboards (full width,
//! Arabic, Persian and Devanagari digits) as ASCII. An emoji made of several code points, joined,
//! toned, tagged or a flag, folds to its first one: a person picked one thing.
//!
//! It reads the canonical decomposition, which every canonically equivalent form of a text shares
//! but for the order of its combining marks, and drops those marks: the NFC and NFD forms of a
//! passphrase fold to the same characters, and get the same verdict.

use std::str::Chars;

use unicode_normalization::char::{
    canonical_combining_class, decompose_canonical, is_combining_mark,
};

use crate::unlock::characters::{JOINER, NON_JOINER, is_tag};

/// The most folded characters one character gives; the tests hold it to every Unicode scalar value.
const MAX_PARTS: usize = 4;

/// The zero of each run of ten digits read as ASCII ones: Arabic, Persian, Devanagari.
const DIGIT_ZEROS: [char; 3] = ['\u{0660}', '\u{06F0}', '\u{0966}'];

/// One folded character.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Folded {
    /// The character without case or mark.
    pub character: char,
    /// Whether it was an upper case letter.
    pub upper: bool,
    /// Whether a person counts it: not the second letter of a ligature, nor the vowel and the
    /// final consonant of a Hangul syllable, so that both canonical forms have the same count.
    pub counted: bool,
}

const NONE: Folded = Folded {
    character: '\0',
    upper: false,
    counted: false,
};

/// The folded characters of a text. A clone is a second reading position in the same text: the
/// iterator borrows the text and holds the parts of one character, on the stack.
#[derive(Clone)]
pub(super) struct Fold<'t> {
    text: Chars<'t>,
    parts: [Folded; MAX_PARTS],
    next: usize,
    len: usize,
    /// Whether the character before was a joiner, which makes the pictograph after it a part of
    /// the one before.
    joined: bool,
    /// Whether the character before was the first half of a flag.
    half_flag: bool,
}

/// `text`, folded.
pub(super) fn fold(text: &str) -> Fold<'_> {
    Fold {
        text: text.chars(),
        parts: [NONE; MAX_PARTS],
        next: 0,
        len: 0,
        joined: false,
        half_flag: false,
    }
}

/// The ASCII character a full width character or a digit of another script reads as, or itself.
fn as_ascii(character: char) -> char {
    let read = |zero: char, first: char, count: u32| {
        let offset = u32::from(character).checked_sub(u32::from(zero))?;
        (offset < count).then(|| char::from_u32(u32::from(first) + offset))?
    };
    // The full width forms are those of `!` to `~`, in order.
    read('\u{FF01}', '!', 94)
        .or_else(|| DIGIT_ZEROS.iter().find_map(|&zero| read(zero, '0', 10)))
        .unwrap_or(character)
}

impl Fold<'_> {
    fn push(&mut self, character: char, upper: bool, counted: bool) {
        self.parts[self.len] = Folded {
            character,
            upper,
            counted,
        };
        self.len += 1;
    }

    fn load(&mut self, character: char) {
        self.next = 0;
        self.len = 0;
        let continues = self.continues_a_pictograph(character);
        self.joined = character == JOINER;
        self.half_flag = is_half_flag(character) && !self.half_flag;
        if continues || matches!(character, JOINER | NON_JOINER) {
            return;
        }
        decompose_canonical(character, |part| {
            if canonical_combining_class(part) != 0 || is_combining_mark(part) {
                return;
            }
            let part = as_ascii(part);
            let upper = part.is_uppercase();
            let ligature = match part {
                'œ' | 'Œ' => Some(('o', 'e')),
                'æ' | 'Æ' => Some(('a', 'e')),
                'ß' | 'ẞ' => Some(('s', 's')),
                _ => None,
            };
            if let Some((first, second)) = ligature {
                self.push(first, upper, true);
                self.push(second, upper, false);
            } else {
                let counted = !matches!(part, '\u{1160}'..='\u{11FF}');
                // The first character of a longer lower case form is its letter, the rest marks.
                self.push(part.to_lowercase().next().unwrap_or(part), upper, counted);
            }
        });
    }

    /// Whether `character` is a part of the pictograph before it: joined to it, its skin tone, a
    /// tag, or the second half of a flag.
    fn continues_a_pictograph(&self, character: char) -> bool {
        (self.joined && !character.is_alphabetic())
            || (self.half_flag && is_half_flag(character))
            || matches!(character, '\u{1F3FB}'..='\u{1F3FF}')
            || is_tag(character)
    }
}

/// One of the two letters that make the flag of a country.
fn is_half_flag(character: char) -> bool {
    matches!(character, '\u{1F1E6}'..='\u{1F1FF}')
}

impl Iterator for Fold<'_> {
    type Item = Folded;

    fn next(&mut self) -> Option<Folded> {
        while self.next == self.len {
            let character = self.text.next()?;
            if character.is_ascii() {
                self.joined = false;
                self.half_flag = false;
                return Some(Folded {
                    character: character.to_ascii_lowercase(),
                    upper: character.is_ascii_uppercase(),
                    counted: true,
                });
            }
            self.load(character);
        }
        let folded = self.parts[self.next];
        self.next += 1;
        Some(folded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unicode_normalization::UnicodeNormalization;

    fn folded(text: &str) -> String {
        fold(text).map(|folded| folded.character).collect()
    }

    fn counted(text: &str) -> usize {
        fold(text).filter(|folded| folded.counted).count()
    }

    #[test]
    fn case_marks_and_ligatures_fold() {
        assert_eq!(
            folded("Éléphant ÇÀ œuvre ÆON Straße"),
            "elephant ca oeuvre aeon strasse"
        );
        assert!(fold("É").all(|folded| folded.upper));
        assert!(fold("é").all(|folded| !folded.upper));
        assert_eq!(counted("œuvre"), 5);
    }

    #[test]
    fn full_width_characters_and_other_digits_read_as_ascii() {
        assert_eq!(folded("ＰａｓｓＷｏｒｄ１２！"), "password12!");
        for zero in DIGIT_ZEROS {
            let digits: String = (0..10)
                .filter_map(|digit| char::from_u32(u32::from(zero) + digit))
                .collect();
            assert_eq!(folded(&digits), "0123456789");
        }
    }

    /// What a person picked once counts once and folds to one character.
    #[test]
    fn an_emoji_or_a_cluster_is_one_character() {
        for text in [
            "👨\u{200D}👩\u{200D}👧\u{200D}👦",
            "❤\u{FE0F}\u{200D}🔥",
            "👍🏽",
            "🇫🇷",
            "🏴\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}",
            "1\u{FE0F}\u{20E3}",
            "กี่",
        ] {
            assert_eq!(
                (folded(text).chars().count(), counted(text)),
                (1, 1),
                "{text:?}"
            );
        }
        assert_eq!(counted("👍👍🏽🇫🇷🇧🇪👨\u{200D}👩\u{200D}👧a"), 6);
        // A joiner between letters joins no letter to another.
        assert_eq!(counted("می\u{200C}خواهم"), 7);
        assert_eq!(counted("ක\u{0DCA}\u{200D}ර"), 2);
    }

    /// Over every Unicode scalar value: the parts fit their array (an index panics otherwise), a
    /// character gives at most as many folded characters as its canonical decomposition has UTF-8
    /// bytes, which bounds the arrays of the estimate by the length an unlock accepts, the fold is
    /// stable, and the NFC and NFD forms fold and count alike.
    #[test]
    fn every_scalar_value_folds_within_its_bytes_and_alike_in_both_forms() {
        for character in '\0'..=char::MAX {
            let text = character.to_string();
            let once = folded(&text);
            let decomposed: String = text.nfd().collect();
            assert!(once.chars().count() <= decomposed.len(), "{character:?}");
            assert_eq!(folded(&once), once, "{character:?}");
            for form in [text.nfc().collect::<String>(), decomposed] {
                assert_eq!(folded(&form), once, "{character:?}");
                assert_eq!(counted(&form), counted(&text), "{character:?}");
            }
        }
    }
}
