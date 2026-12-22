//! The strength check of a candidate passphrase, at enrollment and at a passphrase change (FR-7,
//! FR-110; Story 4.4, AC4). It runs in the Core, which is where the passphrase is derived from:
//! a browser may show a hint, never a verdict.
//!
//! [`check_passphrase_strength`] is the one way to accept a new passphrase. What a passphrase may
//! be made of is [`CheckedPassphrase`]'s to say, here as at an unlock, so what this check accepts
//! an unlock accepts. It then refuses a passphrase of fewer than [`PASSPHRASE_MIN_CHARS`]
//! characters, and one whose estimated guesses are below 2^[`PASSPHRASE_MIN_GUESSES_LOG2`].
//! `vilicus-types` has the reasons of both values.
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
//! - an unlisted word: a whole run of letters that reads like a word, however long, at the one
//!   price of `UNLISTED_WORD`, so that a rare word never passes alone. A long run made mostly of
//!   listed words is several words written together, and is priced piece by piece;
//! - a repeat of anything that came before, a sequence (`abcd`, `9753`), keys side by side on a
//!   row of an AZERTY or QWERTY keyboard (`qsdfgh`), or a year;
//! - a single character, at a cost by its kind; spaces and a separator already used are free.
//!
//! Letters written one by one (`p a s s e`) are also read without what separates them, and the
//! lower estimate counts. Case and accents are ignored, but for the case of unlisted letters. An
//! emoji is one character whatever its code points, and so is a letter with its marks. The text is
//! compared in place, folded one character at a time.
//!
//! # What it does not see
//!
//! - Quotes, proverbs, song lines and titles made of enough words: they are priced as unrelated
//!   words, so well-known ones pass, some by 25 bits and more.
//! - Grammar and meaning: a sentence is worth less than its estimate.
//! - Keyboard walks other than along a row, dates other than years, words spelled backwards, a
//!   long unlisted word disguised with several digits, what relatives or a leak elsewhere tell.
//! - Languages other than French and English. A word in Latin letters is an unlisted one when its
//!   letter pairs are common in those two, and is priced letter by letter otherwise, as a long
//!   Welsh or Polish one is, which then passes alone. In another alphabet each word is an unlisted
//!   one, and so is a random string without a separator, which fails. Chinese, Japanese, Thai and the other scripts written without spaces have
//!   no word piece at all: each character has a low fixed price, set so that a common word costs
//!   about what its rank would, and a long greeting or proverb passes.
//!
//! Random text is undervalued rather than overvalued: 12 random letters and digits often fail, 16
//! seldom do. An accepted passphrase is one this check found no cheap way to guess, not one proved
//! strong.
//!
//! # The candidate
//!
//! It stays in the caller's buffer. Judging it allocates nothing, but for the word index the first
//! check of the process builds from the lists, and nothing here formats or logs it or a form of it;
//! a refusal holds no part of it (`tests/strength_allocation.rs` counts the allocations). What the
//! estimate keeps on the stack is one character at a time and, per position, a cost, a repeat
//! length and whether words end there, from which words could be inferred: they are overwritten
//! before it returns, as far as safe Rust can ask for it. Registers and spilled characters are not.
//! Its time depends on the candidate, which only its own author chose and waits for.

use std::fmt;
use std::hint::black_box;

use vilicus_types::{
    ClientFacingError, ErrorCode, MessageKey, PASSPHRASE_MAX_LEN, PASSPHRASE_MIN_CHARS,
    PASSPHRASE_MIN_GUESSES_LOG2, RetryClass,
};

use crate::unlock::{CheckedPassphrase, PassphraseUnusable};

mod cost;
mod fold;
mod spaced;
#[cfg(test)]
mod tests;
mod words;

use cost::{BIT, Cost, log2};
use fold::{Folded, fold};
use spaced::unspaced;
use words::{WORDS, WordIndex, substituted};

/// Why a candidate passphrase was refused. It holds nothing of the candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PassphraseRefused {
    /// No unlock would accept it either.
    Unusable(PassphraseUnusable),
    /// Fewer than `PASSPHRASE_MIN_CHARS` characters.
    TooShort,
    /// Fewer estimated guesses than 2^`PASSPHRASE_MIN_GUESSES_LOG2`.
    TooGuessable,
}

impl PassphraseRefused {
    /// The error code and the message key.
    fn names(self) -> (&'static str, &'static str) {
        match self {
            Self::Unusable(PassphraseUnusable::TooLong) => {
                ("passphrase.too_long", "error.passphrase.too_long")
            }
            Self::Unusable(PassphraseUnusable::Character) => {
                ("passphrase.character", "error.passphrase.character")
            }
            Self::Unusable(PassphraseUnusable::CombiningRun) => (
                "passphrase.combining_marks",
                "error.passphrase.combining_marks",
            ),
            Self::TooShort => ("passphrase.too_short", "error.passphrase.too_short"),
            Self::TooGuessable => ("passphrase.too_guessable", "error.passphrase.too_guessable"),
        }
    }
}

impl From<PassphraseUnusable> for PassphraseRefused {
    fn from(unusable: PassphraseUnusable) -> Self {
        Self::Unusable(unusable)
    }
}

impl fmt::Display for PassphraseRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Unusable(PassphraseUnusable::TooLong) => "the passphrase is too long",
            Self::Unusable(PassphraseUnusable::Character) => {
                "the passphrase holds a character that cannot be typed again"
            }
            Self::Unusable(PassphraseUnusable::CombiningRun) => {
                "the passphrase stacks too many combining marks"
            }
            Self::TooShort => "the passphrase is too short",
            Self::TooGuessable => "the passphrase is too easy to guess",
        })
    }
}

impl std::error::Error for PassphraseRefused {}

impl ClientFacingError for PassphraseRefused {
    fn code(&self) -> ErrorCode {
        ErrorCode::from_static(self.names().0)
    }

    fn message_key(&self) -> MessageKey {
        MessageKey::from_static(self.names().1)
    }

    fn retry_class(&self) -> RetryClass {
        RetryClass::NotRetryable
    }
}

/// `candidate` as a passphrase a wrapper may be written with, if it is strong enough to be a
/// member's. Every canonically equivalent text gets the same verdict. The time grows with the
/// square of the length, about a tenth of a second at the longest, and the first check of the
/// process also builds the word index: run it on the blocking pool.
///
/// ```
/// use vilicus_core::strength::{PassphraseRefused, check_passphrase_strength};
///
/// let refusal = |text: &str| check_passphrase_strength(text).err();
/// assert_eq!(refusal("motdepasse"), Some(PassphraseRefused::TooShort));
/// assert_eq!(refusal("Password123456!"), Some(PassphraseRefused::TooGuessable));
/// assert_eq!(refusal("girafe turquoise sous neuf parapluies"), None);
/// ```
pub fn check_passphrase_strength<P: AsRef<str>>(
    candidate: P,
) -> Result<CheckedPassphrase<P>, PassphraseRefused> {
    let checked = CheckedPassphrase::new(candidate)?;
    let text = checked.text();
    if count_characters(text) < PASSPHRASE_MIN_CHARS {
        return Err(PassphraseRefused::TooShort);
    }
    if estimate(text) < PASSPHRASE_MIN_GUESSES_LOG2 * BIT {
        return Err(PassphraseRefused::TooGuessable);
    }
    Ok(checked)
}

/// The characters a person counts in `text`.
fn count_characters(text: &str) -> usize {
    fold(text).filter(|folded| folded.counted).count()
}

/// The estimated guesses for `text`, a [`CheckedPassphrase`]'s: as it is written and, when it
/// spells letters one by one, as it reads.
fn estimate(text: &str) -> Cost {
    let written = guesses(fold(text));
    let read = unspaced(fold(text));
    if read.clone().count() + SPELLED_MIN <= fold(text).count() {
        written.min(guesses(read) + SPELLING)
    } else {
        written
    }
}

/// How many separators between single characters make a spelling.
const SPELLED_MIN: usize = 3;
/// Choosing to spell, and with what.
const SPELLING: Cost = 3 * BIT;
/// A letter run that reads like a word but is in no list: the size of a large dictionary of a
/// language with its inflected forms, about a million.
const UNLISTED_WORD: Cost = 20 * BIT;
/// A longer run is several words written together when listed words of at least
/// [`JOINED_WORD_MIN`] letters cover three quarters of it; a shorter one is priced as one word at
/// most.
const JOINED_WORDS_OVER: usize = 16;
/// Shorter listed words cut almost anything.
const JOINED_WORD_MIN: usize = 4;
/// The longest run in which digits and symbols read as the letters they replace: over it, a digit
/// is more often what separates two words.
const SUBSTITUTED_WORD_MAX: usize = 16;
/// A run reads like a word when at most one in this many of its letter pairs is uncommon; more
/// than half of those of a random string are.
const UNCOMMON_PAIRS: usize = 4;
/// The same for a run with substitutions, as random letters and digits read as letters too.
const UNCOMMON_PAIRS_SUBSTITUTED: usize = 8;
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
/// The shortest run of keys side by side: shorter ones are in many words.
const KEYS_MIN: usize = 4;
/// The letter rows of the French and English keyboards, priced as sequences.
const KEY_ROWS: [&str; 6] = [
    "azertyuiop",
    "qsdfghjklm",
    "wxcvbn",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
];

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
        _ if character.is_numeric() => Kind::Digit,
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
/// letters of the other alphabets as in running text; an emoji or a symbol among the few dozen
/// people pick most. Unspaced scripts are priced by the word a person picks, not by the size of
/// their character sets: five kana or Thai consonants make a common word, one of a thousand, and
/// four ideographs an idiom, one of the ten to twenty thousand of a dictionary.
fn single(folded: Folded) -> Cost {
    match kind(folded.character) {
        Kind::Digit => log2(10),
        Kind::Latin => 4 * BIT + if folded.upper { BIT } else { 0 },
        Kind::OtherAlphabet => 3 * BIT,
        Kind::Unspaced => 2 * BIT,
        Kind::Ideograph => 7 * BIT / 2,
        Kind::Space => 0,
        Kind::CommonSymbol => 3 * BIT,
        Kind::Symbol => 5 * BIT,
    }
}

/// What the estimate keeps per position, on the stack, overwritten on drop. A text has at most as
/// many folded characters as its canonical decomposition has bytes (a test of [`fold`]), and a
/// [`CheckedPassphrase`] at most `PASSPHRASE_MAX_LEN` of these.
struct Scratch {
    /// The cheapest cut of the characters before each position.
    cheapest: [Cost; PASSPHRASE_MAX_LEN + 1],
    /// How many characters from each position repeat ones that came before.
    repeats: [u16; PASSPHRASE_MAX_LEN + 1],
    /// How many letters of the run each position is in, up to it, listed words cover at most.
    covered: [u16; PASSPHRASE_MAX_LEN + 1],
}

impl Drop for Scratch {
    fn drop(&mut self) {
        self.cheapest.fill(0);
        self.repeats.fill(0);
        self.covered.fill(0);
        // Without `unsafe` there is no volatile write; this asks the compiler to keep the fills.
        black_box(&mut *self);
    }
}

impl Scratch {
    /// Before it holds anything of a text: moving it leaves no copy of one behind.
    fn new() -> Self {
        let mut cheapest = [Cost::MAX; PASSPHRASE_MAX_LEN + 1];
        cheapest[0] = 0;
        Self {
            cheapest,
            repeats: [0; PASSPHRASE_MAX_LEN + 1],
            covered: [0; PASSPHRASE_MAX_LEN + 1],
        }
    }

    /// A piece of `len` characters from `start` that costs `cost`.
    fn piece(&mut self, start: usize, len: usize, cost: Cost) {
        let total = self.cheapest[start].saturating_add(cost);
        let end = &mut self.cheapest[start + len];
        *end = total.min(*end);
    }

    /// The `len` characters from `start` add `letters` covered ones to those before.
    fn cover(&mut self, start: usize, len: usize, letters: usize) {
        let covered = self.covered[start] + letters as u16;
        let end = &mut self.covered[start + len];
        *end = covered.max(*end);
    }

    /// Fills `repeats` by reading the text against itself at every distance.
    fn find_repeats(&mut self, text: impl Iterator<Item = Folded> + Clone) {
        let mut later = text.clone();
        let mut distance = 0;
        while later.next().is_some() {
            distance += 1;
            let shortest = if distance == 1 { 1 } else { REPEAT_MIN };
            let mut position = distance;
            let mut run = 0;
            for (current, earlier) in later.clone().zip(text.clone()) {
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

    /// Prices `run`, which ends before `end`, as one unlisted word when it reads like one.
    fn unlisted_word(&mut self, run: &Run, end: usize) {
        let several =
            run.len > JOINED_WORDS_OVER && usize::from(self.covered[end]) * 4 >= run.len * 3;
        if run.reads_like_a_word() && !several {
            self.piece(
                end - run.len,
                run.len,
                UNLISTED_WORD + run.substitutions * BIT,
            );
        }
    }
}

/// The estimated guesses for `text`: the cost of its cheapest cut into pieces.
fn guesses(text: impl Iterator<Item = Folded> + Clone) -> Cost {
    let words: &WordIndex = &WORDS;
    let mut scratch = Scratch::new();
    scratch.find_repeats(text.clone());
    let mut position = 0;
    let mut rest = text;
    let mut separator = None;
    // The run of letters of one alphabet that ends here, and the run of letters and of characters
    // that stand for one.
    let mut letters = Run::default();
    let mut disguised = Run::default();
    loop {
        let here = rest.clone();
        let next = rest.next();
        let kind_here = next.map(|folded| kind(folded.character));

        if letters.len > 0 && letters.kind != kind_here {
            scratch.unlisted_word(&letters, position);
            letters = Run::default();
        }
        let read_as = next.and_then(|folded| disguised.letter(folded.character, words));
        if disguised.len > 0 && read_as.is_none() {
            if disguised.is_a_disguise() {
                scratch.unlisted_word(&disguised, position);
            }
            disguised = Run::default();
        }

        let (Some(folded), Some(kind_here)) = (next, kind_here) else {
            break;
        };
        if matches!(kind_here, Kind::Latin | Kind::OtherAlphabet) {
            if letters.len == 0 {
                scratch.covered[position] = 0;
            }
            scratch.cover(position, 1, 0);
            letters.push(kind_here, folded.character, false, words);
        }
        if let Some(letter) = read_as {
            disguised.push(Kind::Latin, letter, letter != folded.character, words);
        }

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
        let mut sequence = |len| scratch.piece(position, len, SEQUENCE + log2(len as u32));
        sequences(here.clone(), &mut sequence);
        key_rows(&here, &mut sequence);
        if is_year(here.clone()) {
            scratch.piece(position, 4, YEAR);
        }
        words.starting(here, &mut |len, cost| {
            scratch.piece(position, len, cost);
            if len >= JOINED_WORD_MIN {
                scratch.cover(position, len, len);
            }
        });

        position += 1;
    }
    scratch.cheapest[position]
}

/// A run of letters being read.
#[derive(Default)]
struct Run {
    kind: Option<Kind>,
    len: usize,
    last: Option<char>,
    uncommon_pairs: usize,
    substitutions: Cost,
}

impl Run {
    fn push(&mut self, kind: Kind, letter: char, substituted: bool, words: &WordIndex) {
        if kind == Kind::Latin
            && self
                .last
                .is_some_and(|last| !words.is_common_pair(last, letter))
        {
            self.uncommon_pairs += 1;
        }
        self.kind = Some(kind);
        self.last = Some(letter);
        self.len += 1;
        self.substitutions += Cost::from(substituted);
    }

    /// The Latin letter `character` is or stands for after this run, the likelier when it stands
    /// for several.
    fn letter(&self, character: char, words: &WordIndex) -> Option<char> {
        if kind(character) == Kind::Latin {
            return Some(character);
        }
        let mut choices = substituted(character).iter().copied().map(char::from);
        let first = choices.next()?;
        let common = |&letter: &char| {
            self.last
                .is_some_and(|last| words.is_common_pair(last, letter))
        };
        Some(
            choices
                .find(|letter| common(letter) && !common(&first))
                .unwrap_or(first),
        )
    }

    fn reads_like_a_word(&self) -> bool {
        let one_in = if self.substitutions == 0 {
            UNCOMMON_PAIRS
        } else {
            UNCOMMON_PAIRS_SUBSTITUTED
        };
        self.uncommon_pairs * one_in <= self.len.saturating_sub(1)
    }

    /// Whether this run is short enough, and enough of it letters, to be a word with characters
    /// substituted.
    fn is_a_disguise(&self) -> bool {
        self.substitutions > 0
            && self.len <= SUBSTITUTED_WORD_MAX
            && self.substitutions as usize * 2 <= self.len
    }
}

/// Calls `found` with each length at which `text` starts with keys side by side on a row, in
/// either direction.
fn key_rows(text: &(impl Iterator<Item = Folded> + Clone), found: &mut impl FnMut(usize)) {
    let Some(first) = text.clone().next().map(|folded| folded.character) else {
        return;
    };
    for row in KEY_ROWS {
        let Some(key) = row.chars().position(|key| key == first) else {
            continue;
        };
        let onward = row.chars().skip(key);
        let back = row.chars().rev().skip(row.len() - 1 - key);
        for len in [walked(text.clone(), onward), walked(text.clone(), back)] {
            for len in KEYS_MIN..=len {
                found(len);
            }
        }
    }
}

/// How many characters `text` shares with `keys`, from their start.
fn walked(text: impl Iterator<Item = Folded>, keys: impl Iterator<Item = char>) -> usize {
    text.zip(keys)
        .take_while(|(folded, key)| folded.character == *key)
        .count()
}

/// Calls `found` with each length at which `text` starts with a sequence of letters or digits.
fn sequences(text: impl Iterator<Item = Folded>, found: &mut impl FnMut(usize)) {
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
fn is_year(text: impl Iterator<Item = Folded>) -> bool {
    let mut digits = text.map(|folded| folded.character);
    matches!(
        (digits.next(), digits.next()),
        (Some('1'), Some('9')) | (Some('2'), Some('0'))
    ) && digits.next().is_some_and(|digit| digit.is_ascii_digit())
        && digits.next().is_some_and(|digit| digit.is_ascii_digit())
}
