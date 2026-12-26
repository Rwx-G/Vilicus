//! The characters a passphrase may hold: those its member can see and type again (Story 4.4,
//! strength check review, I3).
//!
//! Refused are characters Unicode has not assigned or leaves to private use, whose normalisation a
//! later version of the tables may change; control characters, a tab and a line break included; the
//! white space other than a space and the ideographic space of Japanese and Chinese keyboards, as
//! a no-break space looks like a space and is not one; and characters that show nothing, such as
//! the soft hyphen, the zero width space and the bidirectional controls. Pasted with one of them, a
//! passphrase would derive another key than the text its member sees.
//!
//! Four kinds of invisible characters are part of what a person types, and are accepted only where
//! they are: the zero width joiner and non-joiner after a character of a script that shapes its
//! letters with them, the joiner between emoji, the emoji and text variation selectors after a
//! pictograph or in a keycap, and the tags of a flag.
//!
//! The rule reads the canonical decomposition without its combining marks, so every canonically
//! equivalent form gets the same verdict.

use unicode_normalization::char::{
    canonical_combining_class, decompose_canonical, is_public_assigned,
};

pub(crate) const NON_JOINER: char = '\u{200C}';
pub(crate) const JOINER: char = '\u{200D}';
const KEYCAP: char = '\u{20E3}';
const FLAG: char = '\u{1F3F4}';

/// Whether every character of `text` is one its member can see and type again.
pub(crate) fn all_retypable(text: &str) -> bool {
    let mut previous = '\0';
    // A variation selector after a digit, `#` or `*`, which only a keycap makes legitimate.
    let mut keycap_due = false;
    let mut accepted = true;
    for character in text.chars() {
        decompose_canonical(character, |part| {
            if canonical_combining_class(part) != 0 {
                accepted &= is_public_assigned(part);
                return;
            }
            accepted &= !keycap_due || part == KEYCAP;
            keycap_due = is_variation_selector(part) && matches!(previous, '0'..='9' | '#' | '*');
            accepted &= keycap_due || retypable_after(previous, part);
            previous = part;
        });
    }
    accepted && !keycap_due
}

/// `name`, which a member chose, as a terminal of root shows it: as it is when somebody could type it again, and with
/// each character that shows nothing, or that no person types, replaced by one that shows. A tag never stays, since those
/// that follow a flag can spell anything unseen.
pub fn shown_at_terminal(name: &str) -> String {
    // They mark a text above another one, and no terminal shows that.
    let is_annotation = |one: char| matches!(one, '\u{FFF9}'..='\u{FFFB}');
    if all_retypable(name) && !name.chars().any(|one| is_tag(one) || is_annotation(one)) {
        return name.to_owned();
    }
    let is_shown = |one: char| {
        one == ' '
            || (is_public_assigned(one)
                && !one.is_control()
                && !one.is_whitespace()
                && !is_annotation(one)
                && !shows_nothing(one))
    };
    let shown = name.chars();
    shown
        .map(|one| if is_shown(one) { one } else { '\u{FFFD}' })
        .collect()
}

fn retypable_after(previous: char, character: char) -> bool {
    match character {
        ' ' | '\u{3000}' => true,
        NON_JOINER => shapes_with_joiners(previous),
        JOINER => {
            shapes_with_joiners(previous)
                || is_pictograph(previous)
                || is_variation_selector(previous)
                || is_tag(previous)
        }
        _ if is_variation_selector(character) => is_pictograph(previous),
        _ if is_tag(character) => previous == FLAG || is_tag(previous),
        _ => {
            is_public_assigned(character)
                && !character.is_control()
                && !character.is_whitespace()
                && !shows_nothing(character)
        }
    }
}

/// The text and emoji variation selectors.
fn is_variation_selector(character: char) -> bool {
    matches!(character, '\u{FE0E}' | '\u{FE0F}')
}

/// The tags that spell the region of a flag, and the one that ends them.
pub(crate) fn is_tag(character: char) -> bool {
    matches!(character, '\u{E0020}'..='\u{E007F}')
}

/// The blocks of emoji and other pictographs, a superset of them.
fn is_pictograph(character: char) -> bool {
    matches!(
        character,
        '\u{A9}' | '\u{AE}' | '\u{203C}'..='\u{3299}' | '\u{1F000}'..='\u{1FAFF}'
    ) && !character.is_alphabetic()
        && !character.is_whitespace()
        && !shows_nothing(character)
}

/// The blocks of the scripts whose letters take another shape beside a joiner: Arabic, Syriac, the
/// scripts of India and South-East Asia, and Mongolian.
fn shapes_with_joiners(character: char) -> bool {
    matches!(
        character,
        '\u{0600}'..='\u{109F}'
            | '\u{1780}'..='\u{18AF}'
            | '\u{A800}'..='\u{ABFF}'
            | '\u{10A00}'..='\u{11FFF}'
    )
}

/// The default ignorable code points of Unicode, which show nothing by themselves, and the blank
/// Braille pattern.
fn shows_nothing(character: char) -> bool {
    matches!(
        character,
        '\u{AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}'..='\u{1160}' | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}' | '\u{2800}' | '\u{3164}' | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF0}'..='\u{FFF8}' | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}' | '\u{E0000}'..='\u{E0FFF}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use unicode_normalization::UnicodeNormalization;

    fn both_forms(text: &str) -> bool {
        let verdict = all_retypable(text);
        for form in [text.nfc().collect::<String>(), text.nfd().collect()] {
            assert_eq!(all_retypable(&form), verdict, "{text:?}");
        }
        verdict
    }

    /// Story 11.1: what a member can type is shown as it is. What shows nothing, turns the text around it or is obeyed by a
    /// terminal is seen.
    #[test]
    fn a_name_at_a_terminal_has_nothing_unseen() {
        for name in ["Ella", "Noé 2", "می\u{200C}خواهم", "👨\u{200D}👩\u{200D}👧"] {
            assert_eq!(shown_at_terminal(name), name);
        }
        let controls = "\u{1b}\n\u{7f}\u{85}\u{61c}\u{200e}\u{202e}\u{2028}\u{2029}\u{2066}";
        let unseen = "\u{a0}\u{ad}\u{180e}\u{200b}\u{200d}\u{3164}\u{fe0f}\u{feff}\u{fff9}\u{fffa}\u{fffb}\u{e0041}";
        let unassigned = "\u{e000}\u{378}";
        for one in [controls, unseen, unassigned].concat().chars() {
            let shown = shown_at_terminal(&["No", &String::from(one), "e"].concat());
            assert_eq!(shown, "No\u{fffd}e", "{one:?}");
        }
        // The tags of a flag as well, which can spell what they like.
        let flag = "\u{1F3F4}\u{E0067}\u{E0062}\u{E007F}";
        assert!(all_retypable(flag));
        assert_eq!(shown_at_terminal(flag), "\u{1F3F4}\u{fffd}\u{fffd}\u{fffd}");
    }

    #[test]
    fn what_a_person_types_is_accepted() {
        for text in [
            "Éléphant, brouette n°5 !",
            "日本語\u{3000}パスワード",
            "파란기린이 우산을",
            // Persian with a non-joiner; Sinhala, Malayalam and Devanagari with a joiner.
            "می\u{200C}خواهم",
            "ශ\u{0DCA}\u{200D}රී",
            "അവന\u{0D4D}\u{200D}",
            "क\u{094D}\u{200D}ष",
            // A family, a heart on fire, a skin tone, a keycap, the flags of France and Scotland.
            "👨\u{200D}👩\u{200D}👧\u{200D}👦",
            "❤\u{FE0F}\u{200D}🔥",
            "👍🏽",
            "1\u{FE0F}\u{20E3}",
            "🇫🇷",
            "🏴\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}",
            "©\u{FE0F}",
        ] {
            assert!(both_forms(text), "{text:?}");
        }
    }

    #[test]
    fn what_a_person_cannot_see_or_type_again_is_refused() {
        for character in [
            '\u{0}',
            '\t',
            '\n',
            '\u{7F}',
            '\u{85}',
            '\u{A0}',
            '\u{202F}',
            '\u{2003}',
            '\u{2028}',
            '\u{AD}',
            '\u{034F}',
            '\u{200B}',
            '\u{200E}',
            '\u{202E}',
            '\u{2066}',
            '\u{FEFF}',
            '\u{3164}',
            '\u{2800}',
            '\u{E0101}',
            '\u{F8FF}',
            '\u{0378}',
        ] {
            for text in [format!("été{character}"), format!("{character}été 日👍")] {
                assert!(!both_forms(&text), "{text:?}");
            }
        }
    }

    /// A joiner, a selector or a tag where it changes nothing a person sees.
    #[test]
    fn an_invisible_character_out_of_its_place_is_refused() {
        for text in [
            "\u{200D}a",
            "a\u{200D}b",
            "é\u{200D}b",
            "é\u{200C}b",
            "œ\u{200D}",
            "д\u{200D}",
            "日\u{200D}",
            " \u{200D}",
            "👍\u{200C}",
            "👨\u{200D}\u{200D}👩",
            "a\u{FE0F}",
            "1\u{FE0F}",
            "1\u{FE0F}2",
            "a\u{E0067}",
            "👍\u{E0067}",
        ] {
            assert!(!both_forms(text), "{text:?}");
        }
    }

    /// Alone, no character but those named in the module's rule passes unless it is assigned and
    /// neither a control nor white space, whichever form it is typed in.
    #[test]
    fn every_scalar_value_gets_one_verdict_in_both_forms() {
        for character in '\0'..=char::MAX {
            let text = character.to_string();
            if both_forms(&text) && !matches!(character, ' ' | '\u{3000}') {
                assert!(
                    is_public_assigned(character)
                        && !character.is_control()
                        && !character.is_whitespace(),
                    "{character:?}"
                );
            }
        }
    }
}
