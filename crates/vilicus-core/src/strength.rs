//! The strength check of a candidate passphrase, at enrollment and at a passphrase change (FR-7,
//! FR-110; Story 4.4, AC4). It runs in the Core, which is where the passphrase is derived from:
//! a browser may show a hint, never a verdict.
//!
//! [`check_passphrase_strength`] refuses a passphrase of fewer than
//! [`PASSPHRASE_MIN_CHARS`] characters, and one whose estimated guesses are below
//! 2^[`PASSPHRASE_MIN_GUESSES_LOG2`]. `vilicus-types` has the reasons of both values.
//!
//! # The estimate
//!
//! This is an estimator, not cryptography. An attacker is assumed to know this code and its lists,
//! and to try the most likely pieces first. The candidate is cut into pieces, each with the number
//! of guesses it costs, and the estimate is the product over the cheapest cut (a sum of logarithms,
//! found by dynamic programming). A piece is one of:
//!
//! - a listed French or English word or common password, at its rank, one bit more for each
//!   character substituted (`p4ssw0rd`);
//! - an unlisted word: a whole run of letters that reads like a word, at [`UNLISTED_WORD`]
//!   whatever its length up to a bound, so that one rare word never passes alone;
//! - a repeat of anything that came before, a sequence (`abcd`, `9753`) or a year;
//! - a single character, at a cost by its kind; spaces and a separator already used are free.
//!
//! Case and accents are ignored, but for the case of unlisted letters. The text is compared in
//! place, folded one character at a time.
//!
//! # What it does not see
//!
//! Keyboard walks beyond the listed ones, dates other than years, words spelled backwards, quotes,
//! song lines and titles made of enough words, names of a member's relatives, phrases already leaked
//! elsewhere, and languages other than French and English, whose words are all unlisted ones. Words
//! are costed as if drawn independently, so a grammatical sentence is worth less than its estimate.
//! Random text is undervalued rather than overvalued. An accepted passphrase is one this check
//! found no cheap way to guess, not one proved strong.
//!
//! # The candidate
//!
//! It is borrowed from the Core's buffer, and nothing here allocates, formats or logs it or a form
//! of it; a refusal holds no part of it (`tests/strength_allocation.rs` counts the allocations).
//! What the estimate keeps on the stack is one character at a time and, per position, a cost and
//! a repeat length, from which words could be inferred: they are overwritten before it returns, as
//! far as safe Rust can ask for it. Registers and spilled characters are not. Its time depends on
//! the candidate, which only its own author chose and waits for.

use std::fmt;
use std::hint::black_box;

use vilicus_types::{
    ClientFacingError, ErrorCode, MessageKey, PASSPHRASE_MAX_LEN, PASSPHRASE_MIN_CHARS,
    PASSPHRASE_MIN_GUESSES_LOG2, RetryClass,
};

mod cost;
mod fold;
#[cfg(test)]
mod tests;
mod words;

use cost::{BIT, Cost, log2};
use fold::{Fold, Folded, count_characters, fold};
use words::{WORDS, WordIndex};

/// Why a candidate passphrase was refused. It holds nothing of the candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PassphraseRefused {
    /// Fewer than `PASSPHRASE_MIN_CHARS` characters.
    TooShort,
    /// More than `PASSPHRASE_MAX_LEN` bytes.
    TooLong,
    /// Fewer estimated guesses than 2^`PASSPHRASE_MIN_GUESSES_LOG2`.
    TooGuessable,
}

impl fmt::Display for PassphraseRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::TooShort => "the passphrase is too short",
            Self::TooLong => "the passphrase is too long",
            Self::TooGuessable => "the passphrase is too easy to guess",
        })
    }
}

impl std::error::Error for PassphraseRefused {}

impl ClientFacingError for PassphraseRefused {
    fn code(&self) -> ErrorCode {
        match self {
            Self::TooShort => ErrorCode::from_static("passphrase.too_short"),
            Self::TooLong => ErrorCode::from_static("passphrase.too_long"),
            Self::TooGuessable => ErrorCode::from_static("passphrase.too_guessable"),
        }
    }

    fn message_key(&self) -> MessageKey {
        match self {
            Self::TooShort => MessageKey::from_static("error.passphrase.too_short"),
            Self::TooLong => MessageKey::from_static("error.passphrase.too_long"),
            Self::TooGuessable => MessageKey::from_static("error.passphrase.too_guessable"),
        }
    }

    fn retry_class(&self) -> RetryClass {
        RetryClass::NotRetryable
    }
}

/// Whether `candidate` is strong enough to be a member's passphrase. Canonically equivalent texts
/// of at most `PASSPHRASE_MAX_LEN` bytes get the same verdict. Its
/// time grows with the square of the length, tens of milliseconds at most at that length, and the
/// first check of the process also builds the word index: run it on the blocking pool.
///
/// ```
/// use vilicus_core::strength::{PassphraseRefused, check_passphrase_strength};
///
/// assert_eq!(check_passphrase_strength("motdepasse"), Err(PassphraseRefused::TooShort));
/// assert_eq!(check_passphrase_strength("Password123456!"), Err(PassphraseRefused::TooGuessable));
/// assert_eq!(check_passphrase_strength("girafe turquoise sous neuf parapluies"), Ok(()));
/// ```
pub fn check_passphrase_strength(candidate: &str) -> Result<(), PassphraseRefused> {
    if candidate.len() > PASSPHRASE_MAX_LEN {
        return Err(PassphraseRefused::TooLong);
    }
    if count_characters(candidate) < PASSPHRASE_MIN_CHARS {
        return Err(PassphraseRefused::TooShort);
    }
    if guesses(candidate) < PASSPHRASE_MIN_GUESSES_LOG2 * BIT {
        return Err(PassphraseRefused::TooGuessable);
    }
    Ok(())
}

/// A letter run that reads like a word but is in no list: the size of a large dictionary of a
/// language with its inflected forms, about a million.
const UNLISTED_WORD: Cost = 20 * BIT;
/// The longest run [`UNLISTED_WORD`] covers, for the Latin alphabet: a longer one is several words
/// written together, which the listed words cut better.
const UNLISTED_LATIN_WORD_MAX: usize = 16;
/// The same for other alphabets, which have no list to cut a run with, and where a Hangul syllable
/// counts up to three.
const UNLISTED_OTHER_WORD_MAX: usize = 24;
/// A year from 1900 to 2099, the most likely first.
const YEAR: Cost = 7 * BIT;
/// Choosing to repeat something, before how much of it.
const REPEAT: Cost = 2 * BIT;
/// The shortest repeat of something other than the character just before.
const REPEAT_MIN: usize = 4;
/// Where a sequence starts and which way it goes, before how long it is.
const SEQUENCE: Cost = 4 * BIT;
/// The shortest sequence.
const SEQUENCE_MIN: usize = 3;
/// The largest step between two characters of a sequence.
const SEQUENCE_STEP_MAX: u32 = 2;

/// What a character is to the estimate.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Digit,
    /// `a` to `z`, once folded.
    Latin,
    /// A letter of an alphabet that separates its words.
    OtherAlphabet,
    /// A letter of a script written without spaces, but for ideographs.
    Unspaced,
    Ideograph,
    Space,
    CommonSymbol,
    Symbol,
}

fn kind(character: char) -> Kind {
    match character {
        '0'..='9' => Kind::Digit,
        'a'..='z' => Kind::Latin,
        '.' | ',' | '-' | '_' | '\'' | '!' | '?' => Kind::CommonSymbol,
        _ if character.is_ascii() && character != ' ' => Kind::Symbol,
        _ if character.is_whitespace() => Kind::Space,
        // Thai, Lao, Tibetan, Myanmar, Khmer, then hiragana and katakana.
        '\u{0E00}'..='\u{109F}' | '\u{1780}'..='\u{17FF}' | '\u{3040}'..='\u{30FF}' => {
            Kind::Unspaced
        }
        '\u{3400}'..='\u{9FFF}' | '\u{F900}'..='\u{FAFF}' | '\u{20000}'..='\u{3FFFF}' => {
            Kind::Ideograph
        }
        _ if character.is_alphabetic() => Kind::OtherAlphabet,
        _ => Kind::Symbol,
    }
}

/// The cost of one character that no larger piece covers: ten digits; a letter a little below the
/// 4.7 bits of a uniform one, as unlisted text is seldom uniform, with one bit for upper case;
/// letters of the other alphabets as in running text, an ideograph among the common ones.
fn single(folded: Folded) -> Cost {
    match kind(folded.character) {
        Kind::Digit => log2(10),
        Kind::Latin => 4 * BIT + if folded.upper { BIT } else { 0 },
        Kind::OtherAlphabet | Kind::Unspaced => 3 * BIT,
        Kind::Ideograph => 6 * BIT,
        Kind::Space => 0,
        Kind::CommonSymbol => 3 * BIT,
        Kind::Symbol => 5 * BIT,
    }
}

/// What the estimate keeps per position, on the stack, overwritten on drop. A text of at most
/// `PASSPHRASE_MAX_LEN` bytes has at most as many folded characters (a test of [`fold`]).
struct Scratch {
    /// The cheapest cut of the characters before each position.
    cheapest: [Cost; PASSPHRASE_MAX_LEN + 1],
    /// How many characters from each position repeat ones that came before.
    repeats: [u16; PASSPHRASE_MAX_LEN + 1],
}

impl Drop for Scratch {
    fn drop(&mut self) {
        self.cheapest.fill(0);
        self.repeats.fill(0);
        // Without `unsafe` there is no volatile write; this asks the compiler to keep the fills.
        black_box(&mut *self);
    }
}

impl Scratch {
    fn new(text: &str) -> Self {
        let mut scratch = Self {
            cheapest: [Cost::MAX; PASSPHRASE_MAX_LEN + 1],
            repeats: [0; PASSPHRASE_MAX_LEN + 1],
        };
        scratch.cheapest[0] = 0;
        scratch.find_repeats(text);
        scratch
    }

    /// A piece of `len` characters from `start` that costs `cost`.
    fn piece(&mut self, start: usize, len: usize, cost: Cost) {
        let total = self.cheapest[start].saturating_add(cost);
        let end = &mut self.cheapest[start + len];
        *end = total.min(*end);
    }

    /// Fills `repeats` by reading the text against itself at every distance.
    fn find_repeats(&mut self, text: &str) {
        let mut later = fold(text);
        let mut distance = 0;
        while later.next().is_some() {
            distance += 1;
            let shortest = if distance == 1 { 1 } else { REPEAT_MIN };
            let mut position = distance;
            let mut run = 0;
            for (current, earlier) in later.clone().zip(fold(text)) {
                if current.character == earlier.character {
                    run += 1;
                } else {
                    self.repeated(position, run, shortest);
                    run = 0;
                }
                position += 1;
            }
            self.repeated(position, run, shortest);
        }
    }

    /// The `run` characters before `end` repeat earlier ones.
    fn repeated(&mut self, end: usize, run: usize, shortest: usize) {
        if run >= shortest {
            for (left, repeats) in (1_u16..).zip(self.repeats[end - run..end].iter_mut().rev()) {
                *repeats = left.max(*repeats);
            }
        }
    }
}

/// The estimated guesses for `text`, of at most `PASSPHRASE_MAX_LEN` bytes: the cost of its
/// cheapest cut into pieces.
fn guesses(text: &str) -> Cost {
    let words: &WordIndex = &WORDS;
    let mut scratch = Scratch::new(text);
    let mut position = 0;
    let mut rest = fold(text);
    let mut previous = None;
    let mut separator = None;
    loop {
        let here = rest.clone();
        let Some(folded) = rest.next() else { break };
        let kind_here = kind(folded.character);

        let mut cost = single(folded);
        if matches!(kind_here, Kind::CommonSymbol | Kind::Symbol) {
            if separator == Some(folded.character) {
                cost = 0;
            }
            separator = Some(folded.character);
        }
        scratch.piece(position, 1, cost);

        for len in 1..=scratch.repeats[position] {
            scratch.piece(position, usize::from(len), REPEAT + log2(u32::from(len)));
        }
        sequences(here.clone(), &mut |len| {
            scratch.piece(position, len, SEQUENCE + log2(len as u32));
        });
        if is_year(here.clone()) {
            scratch.piece(position, 4, YEAR);
        }
        words.starting(here.clone(), &mut |len, cost| {
            scratch.piece(position, len, cost);
        });
        if previous != Some(kind_here)
            && let Some(len) = unlisted_word(here, kind_here, words)
        {
            scratch.piece(position, len, UNLISTED_WORD);
        }

        previous = Some(kind_here);
        position += 1;
    }
    scratch.cheapest[position]
}

/// Calls `found` with each length at which `text` starts with a sequence of letters or digits.
fn sequences(text: Fold<'_>, found: &mut impl FnMut(usize)) {
    let mut step = None;
    let mut last: Option<char> = None;
    for (folded, len) in text.zip(1..) {
        let character = folded.character;
        if !character.is_alphanumeric() {
            return;
        }
        if let Some(last) = last {
            let this = i64::from(u32::from(character)) - i64::from(u32::from(last));
            if this == 0
                || this.unsigned_abs() > u64::from(SEQUENCE_STEP_MAX)
                || step.is_some_and(|step| step != this)
            {
                return;
            }
            step = Some(this);
        }
        last = Some(character);
        if len >= SEQUENCE_MIN {
            found(len);
        }
    }
}

/// Whether `text` starts with a year from 1900 to 2099.
fn is_year(text: Fold<'_>) -> bool {
    let mut digits = text.map(|folded| folded.character);
    matches!(
        (digits.next(), digits.next()),
        (Some('1'), Some('9')) | (Some('2'), Some('0'))
    ) && digits.next().is_some_and(|digit| digit.is_ascii_digit())
        && digits.next().is_some_and(|digit| digit.is_ascii_digit())
}

/// The length of the run of letters of `kind` that `text` starts with, when it reads like one word.
fn unlisted_word(text: Fold<'_>, kind_here: Kind, words: &WordIndex) -> Option<usize> {
    let longest = match kind_here {
        Kind::Latin => UNLISTED_LATIN_WORD_MAX,
        Kind::OtherAlphabet => UNLISTED_OTHER_WORD_MAX,
        _ => return None,
    };
    let mut len = 0;
    let mut last: Option<char> = None;
    for folded in text {
        if kind(folded.character) != kind_here {
            break;
        }
        if kind_here == Kind::Latin
            && last.is_some_and(|last| !words.is_common_pair(last, folded.character))
        {
            return None;
        }
        last = Some(folded.character);
        len += 1;
        if len > longest {
            return None;
        }
    }
    Some(len)
}
