//! A text read without the separators of characters written one by one (`p a s s e`).

use super::fold::Folded;

/// `text` without the separators that stand between two single characters.
pub(super) fn unspaced<T: Iterator<Item = Folded> + Clone>(text: T) -> Unspaced<T> {
    Unspaced { text, before: 0 }
}

/// The iterator [`unspaced`] gives; it reads two characters ahead in place.
#[derive(Clone)]
pub(super) struct Unspaced<T> {
    text: T,
    /// How many characters other than separators came since the last separator.
    before: usize,
}

fn separates(folded: Folded) -> bool {
    !folded.character.is_alphanumeric()
}

impl<T: Iterator<Item = Folded> + Clone> Iterator for Unspaced<T> {
    type Item = Folded;

    fn next(&mut self) -> Option<Folded> {
        loop {
            let folded = self.text.next()?;
            if !separates(folded) {
                self.before += 1;
                return Some(folded);
            }
            let mut ahead = self.text.clone();
            let single_after = ahead.next().is_some_and(|next| !separates(next))
                && ahead.next().is_none_or(separates);
            let spelled = self.before == 1 && single_after;
            self.before = 0;
            if !spelled {
                return Some(folded);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::fold::fold;
    use super::*;

    /// Only a separator with one character on each side goes; one beside a word stays.
    #[test]
    fn only_separators_between_single_characters_are_dropped() {
        for (text, read) in [
            ("p a s s", "pass"),
            ("p.a.s.s 123", "pass 123"),
            ("le a b chat", "le ab chat"),
            ("un chat noir", "un chat noir"),
            ("a--b", "a--b"),
        ] {
            let found: String = unspaced(fold(text))
                .map(|folded| folded.character)
                .collect();
            assert_eq!(found, read);
        }
    }
}
