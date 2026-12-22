//! The passphrase strength check of FR-7 and FR-110 (Story 4.4, AC4): how short and how guessable
//! a passphrase the Core still accepts at enrollment and at a passphrase change.
//!
//! What the threshold stands against is an attacker who holds a copy of `wrappers.db`, so the salt
//! and the wrapped key, and tries passphrases offline: no limiter, no backoff and no first factor
//! is in their way, only the cost of Argon2id. The arithmetic, whose device figure is an
//! `[ASSUMPTION]` and not a measurement:
//!
//! - one guess at the version 1 cost (`PASSPHRASE_ARGON2ID_MEMORY_KIB`, `PASSPHRASE_ARGON2ID_PASSES`)
//!   writes 1.1 GiB of blocks and reads at least as much back. A data-centre accelerator that
//!   moves 2 to 5 TB/s of memory is bound by that traffic to about 800 to 2 000 guesses each
//!   second, before any overhead: 1 000 is assumed;
//! - `doc/qa/argon2-review.md`, finding F4: an attacker who also recorded the memory accesses of an
//!   unlock saves a factor of about 2t, six at t = 3: 6 000 guesses each second;
//! - 2^45 guesses then take about 1 100 device-years, or 190 with that recording, and half of that
//!   on average.
//!
//! The threshold is therefore the margin F4 was accepted against. It is an estimate of guesses,
//! not of entropy: `vilicus_core::strength` states what it does not see.

/// The fewest characters of a passphrase, whatever they are. A character is one a person counts:
/// a letter and its combining marks are one, and so are a Hangul syllable, composed or not, and an
/// emoji, whatever its code points. Below it, the estimate would be the only defence of a short
/// string against patterns it does not know. Reaching it is not enough: the estimate undervalues
/// random text, so that about half of the random 12-character strings of letters and digits are
/// refused as too guessable, and a member is better advised of 16 such characters, or five words.
pub const PASSPHRASE_MIN_CHARS: usize = 12;

/// The fewest guesses the estimate must give a passphrase, as a power of two (the module's
/// documentation has the arithmetic). About what four words drawn at random from a list of a few
/// thousand give, about half of which pass; five such words pass, and four very common ones do not.
/// It is judged when a passphrase is chosen, never at an unlock, so raising it locks nobody out.
pub const PASSPHRASE_MIN_GUESSES_LOG2: u32 = 45;
