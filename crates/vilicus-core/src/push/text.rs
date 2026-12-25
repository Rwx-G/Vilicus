//! What a push says: one text for each severity and language, and a reference.
//!
//! The server of the destination stores it and shows it to whoever knows the topic, and so may the application on the
//! phone (D135). So it says of no alert what it is about, and carries nothing that opens or acknowledges anything.

use vilicus_types::Language;

use super::Severity;

/// Characters of a reference, which are read and typed by people: no `0`, `O`, `1`, `I`, `L`, `U`.
const ALPHABET: &[u8; 30] = b"23456789ABCDEFGHJKMNPQRSTVWXYZ";

/// How many a reference has.
pub(super) const REFERENCE_LEN: usize = 8;

/// The random name of one push. It redeems nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Reference([u8; REFERENCE_LEN]);

impl Reference {
    /// A new one, from `random`, whose bytes that would favour a character are passed over; `None` when too few are
    /// left.
    pub(super) fn of(random: &[u8]) -> Option<Self> {
        let whole = 256 / ALPHABET.len() * ALPHABET.len();
        let mut characters = random
            .iter()
            .map(|byte| usize::from(*byte))
            .filter(|byte| *byte < whole)
            .map(|byte| ALPHABET[byte % ALPHABET.len()]);
        let mut reference = [0; REFERENCE_LEN];
        for place in &mut reference {
            *place = characters.next()?;
        }
        Some(Self(reference))
    }

    /// Whether a person who typed `text` read this one: small letters count, and a space or a hyphen does not.
    pub(super) fn is_typed(&self, text: &str) -> bool {
        let is_kept = |byte: &u8| !matches!(byte, b' ' | b'-');
        text.bytes()
            .filter(is_kept)
            .map(|byte| byte.to_ascii_uppercase())
            .eq(self.0)
    }
}

impl std::fmt::Display for Reference {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0
            .iter()
            .try_for_each(|byte| write!(formatter, "{}", char::from(*byte)))
    }
}

/// The text of `severity`.
const fn generic(severity: Severity, language: Language) -> &'static str {
    match (severity, language) {
        (Severity::Ordinary, Language::French) => "Vilicus : quelque chose demande ton attention.",
        (Severity::Security, Language::French) => {
            "Vilicus : alerte de sécurité, ouvre l'application."
        }
        (Severity::Ordinary, Language::English) => "Vilicus: something needs your attention.",
        (Severity::Security, Language::English) => "Vilicus: security alert, open the application.",
    }
}

/// The most bytes of a [`body`].
pub(super) const BODY_MAX: usize = {
    let mut most = 0;
    let mut at = 0;
    while at < SEVERITIES.len() * LANGUAGES.len() {
        let severity = SEVERITIES[at % SEVERITIES.len()];
        let len = generic(severity, LANGUAGES[at / SEVERITIES.len()]).len();
        most = if len > most { len } else { most };
        at += 1;
    }
    most + REFERENCE_LEN + " ()".len()
};

const SEVERITIES: [Severity; 2] = [Severity::Ordinary, Severity::Security];
const LANGUAGES: [Language; 2] = [Language::French, Language::English];

/// The whole body of a push.
pub(super) fn body(severity: Severity, language: Language, reference: Reference) -> String {
    format!("{} ({reference})", generic(severity, language))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_is_the_text_of_its_severity_and_a_reference() {
        let reference = Reference::of(&[0, 1, 29, 30, 239, 240, 255, 8, 9, 10]).expect("enough");
        assert_eq!(reference.to_string(), "23Z2ZABC");
        for (severity, language, expected) in [
            (
                Severity::Ordinary,
                Language::French,
                "Vilicus : quelque chose demande ton attention. (23Z2ZABC)",
            ),
            (
                Severity::Security,
                Language::French,
                "Vilicus : alerte de sécurité, ouvre l'application. (23Z2ZABC)",
            ),
            (
                Severity::Ordinary,
                Language::English,
                "Vilicus: something needs your attention. (23Z2ZABC)",
            ),
            (
                Severity::Security,
                Language::English,
                "Vilicus: security alert, open the application. (23Z2ZABC)",
            ),
        ] {
            assert_eq!(body(severity, language, reference), expected);
        }
    }

    #[test]
    fn a_reference_is_recognised_as_a_person_types_it() {
        let reference = Reference::of(&[0, 1, 29, 0, 8, 9, 10, 11]).expect("enough");
        for typed in ["23Z2ABCD", "23z2abcd", " 23Z2-abcd "] {
            assert!(reference.is_typed(typed), "{typed}");
        }
        for typed in ["", "23Z2ABC", "23Z2ABCDD", "23Z2ABCE", "23Z2.ABCD"] {
            assert!(!reference.is_typed(typed), "{typed}");
        }
    }

    #[test]
    fn too_little_randomness_gives_no_reference() {
        assert_eq!(Reference::of(&[1; REFERENCE_LEN - 1]), None);
        assert_eq!(Reference::of(&[250; 64]), None);
    }
}
