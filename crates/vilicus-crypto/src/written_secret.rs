//! The text form of a secret the Core generates and a person writes down, then types back: the
//! member recovery secret ([`Recovery`], Story 4.5), the backup secret ([`Backup`], Story 4.8) and
//! the admin recovery code ([`Administration`], Story 8.4), each a kind of its own. The order in which a new one is shown, re-typed and used is `ceremony.rs`'s.
//!
//! # Format
//!
//! [`SECRET_GROUPS`] groups of [`SECRET_GROUP_LEN`] symbols, printed with a hyphen between groups.
//!
//! - **Alphabet**: the 29 symbols of [`ALPHABET`], digits and capital letters. Of each set of
//!   characters a person confuses, one is a symbol, and the others ([`LOOK_ALIKES`]) are read as
//!   it, so every ASCII letter and digit reads as exactly one symbol. Letters are read in either
//!   case; hyphens and white space are skipped wherever they are. No word list and no
//!   translated text is part of it, so every member gets the same rendering.
//! - **Mark**: the first symbol names what the secret is for and the version of its format
//!   ([`SecretKind`]). Another kind of secret, or a later format, takes another mark, and a text
//!   under a mark the reader does not expect is refused. The mark is read last: a later format of
//!   another length, alphabet or check is refused as a wrong length or a mistyped group, so a
//!   reader of several formats chooses one by the mark first. The mark is part of what Argon2id
//!   takes, so the same symbols under two marks give two keys.
//! - **Entropy**: every symbol but the mark and the check symbols is drawn uniformly from the
//!   alphabet: 27 symbols, 131 bits. The build refuses fewer than 128 (D106 for the backup secret,
//!   D190 for the admin recovery code, `doc/key-management.md` section 3 for the recovery secret). Check symbols are computed from
//!   the others and count for nothing.
//! - **Check symbol**: the last symbol of each group, by the construction of ISBN-10 over the
//!   prime 29 instead of 11: a group of symbols of values `v` at number `n`, counted from 1, is
//!   valid when `n` plus the sum of `WEIGHTS[i] * v[i]` is 0 modulo 29.
//!
//! It is an error-detecting code, not cryptography: anyone can compute it, and it says nothing of
//! the secret that opens a wrapper.
//!
//! # What it detects
//!
//! 29 is prime, so a product is 0 modulo 29 only when a factor is. The weights are distinct, and no
//! one, two or more of them sum to 0 modulo 29. The tests check each line below over every value.
//! - One symbol typed as another changes the sum by a weight, never 0, times the difference of two
//!   values, never 0: always detected.
//! - One symbol misread as the same other one at several places of a group changes it by the sum of
//!   their weights, never 0, times that difference: always detected.
//! - Two different symbols of a group swapped change it by the difference of their weights, never
//!   0 since the weights are distinct, times the difference of the values: always detected.
//! - Two different symbols of two groups swapped are one wrong symbol in each: always detected.
//! - A group typed in another group's place changes the sum by the difference of the numbers:
//!   always detected, so groups cannot be exchanged or repeated.
//! - A symbol too many or too few changes the length: always refused.
//!
//! Nothing is claimed of any other miscopy of two or more symbols of one group: of all the values
//! two places of a group may take, one in 29 is valid. A miscopy that passes costs one derivation
//! and opens nothing.
//!
//! The error names the first group that fails and nothing within it. A code over the whole secret
//! would name no group, so there is none, and a failed length names none either.
//!
//! # Memory
//!
//! The symbols live in a slot of the locked pool's text class, are read and written under the guard
//! of a key operation only, and are wiped when the secret is dropped. Reading and writing a symbol
//! goes through the whole alphabet, so no table is indexed by a secret. That is not a claim of
//! constant time, which the compiler could undo; only the comparison of re-typed groups, by
//! aws-lc-rs, is one.
//!
//! A secret waits for a person, so at most [`WRITTEN_SECRET_LIMIT`] exist at once, each in one slot:
//! one more is refused ([`CryptoError::WrittenSecretsExhausted`]) before it takes a slot. The class
//! holds that many slots beyond those planned for the key texts of files, so secrets nobody
//! finishes typing never keep a file from being opened.

use std::marker::PhantomData;
use std::sync::atomic::{AtomicUsize, Ordering};

use zeroize::Zeroize;

use crate::aws_lc;
use crate::error::{CryptoError, WrittenSecretError};
use crate::memory::{TEXT_SLOT_LEN, TextSlot, WRITTEN_SECRET_LIMIT};

mod ceremony;

pub use ceremony::{
    AdminCode, BackupSecret, ConfirmedAdminCode, ConfirmedBackupSecret, ConfirmedRecoverySecret,
    ConfirmedSecret, NewAdminCode, NewBackupSecret, NewRecoverySecret, NewSecret, RETYPED_GROUPS,
    RecoverySecret, RetypeRefused, ShownAdminCode, ShownBackupSecret, ShownRecoverySecret,
    ShownSecret, TypedSecret,
};

#[cfg(test)]
pub(crate) mod tests;

/// Groups of a written secret.
pub const SECRET_GROUPS: usize = 7;

/// Symbols of a group, its check symbol included.
pub const SECRET_GROUP_LEN: usize = 5;

/// Bytes of a written secret as it is printed: its groups with a hyphen between two.
pub const SECRET_TEXT_LEN: usize = SYMBOLS + SECRET_GROUPS - 1;

/// Symbols of a written secret.
const SYMBOLS: usize = SECRET_GROUPS * SECRET_GROUP_LEN;

/// The symbols, each at its value.
const ALPHABET: [u8; 29] = *b"0123456789ACDEFGHJKMNPQRTVWXY";

/// The capital letters that are no symbol, each with the symbol it is read as.
const LOOK_ALIKES: [(u8, u8); 7] = [
    (b'O', b'0'),
    (b'I', b'1'),
    (b'L', b'1'),
    (b'Z', b'2'),
    (b'S', b'5'),
    (b'B', b'8'),
    (b'U', b'V'),
];

/// The prime the check symbols are computed modulo: one value per symbol.
const MODULUS: usize = ALPHABET.len();

/// The weight of each symbol of a group: distinct, and no one or more of them sum to 0 modulo
/// [`MODULUS`] (the module documentation). The check symbol's is -1, so its value is the rest of
/// the sum.
const WEIGHTS: [usize; SECRET_GROUP_LEN] = [2, 3, 4, 5, MODULUS - 1];

/// Bytes below this give each symbol equally often modulo [`MODULUS`]; the others are drawn again.
const UNIFORM_BELOW: usize = 256 / MODULUS * MODULUS;

/// Symbols drawn at random: all but the mark and one check symbol per group.
const RANDOM_SYMBOLS: usize = SYMBOLS - SECRET_GROUPS - 1;

/// The least entropy of a written secret, in bits.
const MIN_ENTROPY_BITS: u32 = 128;

/// Bytes of a typed text beyond which it is refused unread: room for a separator of several bytes
/// after each symbol.
const TYPED_TEXT_MAX_LEN: usize = 4 * SECRET_TEXT_LEN;

// A slot holds the symbols, then the printed form while it is lent.
const _: () = assert!(SYMBOLS + SECRET_TEXT_LEN <= TEXT_SLOT_LEN);
// Group numbers are distinct modulo the prime, so a group is valid at its own number only.
const _: () = assert!(SECRET_GROUPS < MODULUS);
const _: () = assert!(holds_bits(RANDOM_SYMBOLS, MIN_ENTROPY_BITS));

/// Whether `symbols` symbols of the alphabet take at least 2 to the power `bits` values.
const fn holds_bits(symbols: usize, bits: u32) -> bool {
    // Each halving of the count is rounded down, so the bits counted are never more than held.
    let mut held = 0;
    let mut count: u128 = 1;
    let mut index = 0;
    while index < symbols {
        count *= MODULUS as u128;
        while count >= 1 << 64 {
            count /= 2;
            held += 1;
        }
        index += 1;
    }
    held + count.ilog2() >= bits
}

/// The value a byte of the generator gives, uniform over the alphabet; `None` for a byte to draw
/// again.
const fn uniform_value(byte: u8) -> Option<usize> {
    if (byte as usize) < UNIFORM_BELOW {
        Some(byte as usize % MODULUS)
    } else {
        None
    }
}

/// The symbol of `value`.
fn symbol_of(value: usize) -> u8 {
    let mut found = 0;
    for (at, symbol) in ALPHABET.into_iter().enumerate() {
        found = if at == value { symbol } else { found };
    }
    found
}

/// The value of `symbol`, `None` when it is not one.
fn value_of(symbol: u8) -> Option<usize> {
    let mut found = None;
    for (value, candidate) in ALPHABET.into_iter().enumerate() {
        found = if candidate == symbol {
            Some(value)
        } else {
            found
        };
    }
    found
}

/// The symbol a typed `character` reads as; 0, which is no symbol, when it reads as none.
fn read_symbol(character: char) -> u8 {
    let typed = u8::try_from(character).unwrap_or(0).to_ascii_uppercase();
    let mut read = typed;
    for (look_alike, symbol) in LOOK_ALIKES {
        read = if typed == look_alike { symbol } else { read };
    }
    if value_of(read).is_some() { read } else { 0 }
}

/// The characters of `typed` that stand for symbols: neither hyphens nor white space.
fn typed_symbols(typed: &str) -> impl Iterator<Item = u8> + '_ {
    typed
        .chars()
        .filter(|character| *character != '-' && !character.is_whitespace())
        .map(read_symbol)
}

/// What the symbol of `value` at `position` of its group adds to the group's sum.
const fn contribution(position: usize, value: usize) -> usize {
    WEIGHTS[position] * value % MODULUS
}

/// The number of the group at `index`, as people and errors count them: from 1.
const fn group_number(index: usize) -> usize {
    index + 1
}

/// The sum of `symbols`, the first symbols of the group at `index`, with the group's number,
/// modulo [`MODULUS`]; `None` when one is not a symbol.
fn group_sum(index: usize, symbols: &[u8]) -> Option<usize> {
    let mut sum = Some(group_number(index));
    for (position, symbol) in symbols.iter().enumerate() {
        sum = sum
            .zip(value_of(*symbol))
            .map(|(sum, value)| sum + contribution(position, value));
    }
    sum.map(|sum| sum % MODULUS)
}

/// A symbol drawn uniformly by the CSPRNG every key of the crate is drawn from.
fn random_symbol() -> Result<u8, CryptoError> {
    loop {
        let mut byte = [0_u8];
        aws_lc::fill_random(&mut byte).map_err(|_| CryptoError::Random)?;
        if let Some(value) = uniform_value(byte[0]) {
            return Ok(symbol_of(value));
        }
    }
}

/// Writes a new secret of `mark` at the start of `out`.
fn write_new(mark: u8, out: &mut [u8]) -> Result<(), CryptoError> {
    for index in 0..SECRET_GROUPS {
        let start = index * SECRET_GROUP_LEN;
        let check = start + SECRET_GROUP_LEN - 1;
        for symbol in &mut out[start..check] {
            *symbol = random_symbol()?;
        }
        if index == 0 {
            out[start] = mark;
        }
        // The check symbol's weight is -1: the group sums to 0 when its value is the others' sum.
        let sum = group_sum(index, &out[start..check]).ok_or(CryptoError::Random)?;
        out[check] = symbol_of(sum);
    }
    Ok(())
}

/// Reads `typed` as a secret of `mark` into `out`, all zeroes, and checks it.
fn read_into(mark: u8, typed: &str, out: &mut [u8]) -> Result<(), WrittenSecretError> {
    let mut count = 0;
    for symbol in typed_symbols(typed) {
        if count == SYMBOLS {
            return Err(WrittenSecretError::Length);
        }
        out[count] = symbol;
        count += 1;
    }
    if count != SYMBOLS {
        return Err(WrittenSecretError::Length);
    }
    for (index, group) in out[..SYMBOLS]
        .as_chunks::<SECRET_GROUP_LEN>()
        .0
        .iter()
        .enumerate()
    {
        if group_sum(index, group) != Some(0) {
            return Err(WrittenSecretError::Group {
                group: group_number(index),
            });
        }
    }
    if out[0] != mark {
        return Err(WrittenSecretError::OtherSecret);
    }
    Ok(())
}

mod sealed {
    /// What tells one kind of written secret from another.
    pub trait Kind {
        /// The first symbol of the kind's secrets: a symbol of the alphabet, of one kind and one
        /// version of its format only.
        const MARK: u8;
    }
}

/// A kind of written secret. The types of a kind are its own, so a secret of one kind is never
/// used as one of another.
pub trait SecretKind: sealed::Kind {}

/// The member recovery secret (FR-14).
pub enum Recovery {}

impl sealed::Kind for Recovery {
    const MARK: u8 = b'R';
}

impl SecretKind for Recovery {}

/// The backup secret, from which the backup key pair is derived (FR-53, D106).
pub enum Backup {}

impl sealed::Kind for Backup {
    const MARK: u8 = b'K';
}

impl SecretKind for Backup {}

/// The admin recovery code, which protects no data: it lets root make another administrator (FR-5, D101).
pub enum Administration {}

impl sealed::Kind for Administration {
    const MARK: u8 = b'A';
}

impl SecretKind for Administration {}

// A secret of one kind is refused as one of another by its mark, before any derivation.
const _: () = {
    let recovery = <Recovery as sealed::Kind>::MARK;
    let backup = <Backup as sealed::Kind>::MARK;
    let administration = <Administration as sealed::Kind>::MARK;
    assert!(recovery != backup && recovery != administration && backup != administration);
};

/// How many written secrets exist, and how many may.
struct Places {
    taken: AtomicUsize,
    limit: usize,
}

/// The process's written secrets.
static PLACES: Places = Places::new(WRITTEN_SECRET_LIMIT);

impl Places {
    const fn new(limit: usize) -> Self {
        Self {
            taken: AtomicUsize::new(0),
            limit,
        }
    }

    fn take(&'static self) -> Result<Place, CryptoError> {
        self.taken
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |taken| {
                (taken < self.limit).then_some(taken + 1)
            })
            .map_err(|_| CryptoError::WrittenSecretsExhausted)?;
        Ok(Place { places: self })
    }
}

/// The right of one written secret to exist, given back when it is dropped.
struct Place {
    places: &'static Places,
}

impl Drop for Place {
    fn drop(&mut self) {
        self.places.taken.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A written secret of the kind `K` whose check symbols hold: its symbols, without hyphens, in a
/// slot of the locked pool, wiped when it is dropped. Not `Clone`, `Debug` or `Display`.
pub(crate) struct WrittenSecret<K: SecretKind> {
    symbols: TextSlot,
    // After the slot, so that the place is given back once the slot is free.
    _place: Place,
    kind: PhantomData<K>,
}

impl<K: SecretKind> WrittenSecret<K> {
    /// A new secret.
    fn generate() -> Result<Self, CryptoError> {
        let place = PLACES.take()?;
        let mut symbols = TextSlot::new()?;
        symbols.with_key_mut(|out| write_new(K::MARK, out))??;
        Ok(Self {
            symbols,
            _place: place,
            kind: PhantomData,
        })
    }

    /// The secret a person typed as `typed`, which is not copied but into the slot;
    /// [`CryptoError::WrittenSecret`] when it is mistyped or of another mark.
    fn read(typed: &str) -> Result<Self, CryptoError> {
        if typed.len() > TYPED_TEXT_MAX_LEN {
            return Err(WrittenSecretError::Length.into());
        }
        let place = PLACES.take()?;
        let mut symbols = TextSlot::new()?;
        symbols.with_key_mut(|out| read_into(K::MARK, typed, out))??;
        Ok(Self {
            symbols,
            _place: place,
            kind: PhantomData,
        })
    }

    /// Lends the symbols, without hyphens, to `operation`, under the guard of a key operation:
    /// what Argon2id takes.
    pub(crate) fn with_symbols<R>(
        &self,
        operation: impl FnOnce(&[u8]) -> R,
    ) -> Result<R, CryptoError> {
        Ok(self
            .symbols
            .with_key(|symbols| operation(&symbols[..SYMBOLS]))?)
    }

    /// Lends the secret as it is printed, [`SECRET_TEXT_LEN`] bytes of ASCII, to `operation`: built
    /// beside the symbols in their slot, and wiped when `operation` returns.
    fn with_printed_text<R>(
        &mut self,
        operation: impl FnOnce(&[u8]) -> R,
    ) -> Result<R, CryptoError> {
        Ok(self.symbols.with_key_mut(|slot| {
            let (symbols, rest) = slot.split_at_mut(SYMBOLS);
            let printed = &mut rest[..SECRET_TEXT_LEN];
            printed.fill(b'-');
            let (groups, _) = symbols.as_chunks::<SECRET_GROUP_LEN>();
            for (group, place) in groups.iter().zip(printed.chunks_mut(SECRET_GROUP_LEN + 1)) {
                place[..SECRET_GROUP_LEN].copy_from_slice(group);
            }
            let result = operation(printed);
            printed.zeroize();
            result
        })?)
    }

    /// Whether `typed` is the group at `index`, compared in constant time.
    fn group_is(&self, index: usize, typed: &str) -> Result<bool, CryptoError> {
        if typed.len() > TYPED_TEXT_MAX_LEN {
            return Ok(false);
        }
        self.with_symbols(|symbols| {
            let mut read = [0_u8; SECRET_GROUP_LEN];
            let mut count = 0;
            for symbol in typed_symbols(typed) {
                if let Some(place) = read.get_mut(count) {
                    *place = symbol;
                }
                count += 1;
            }
            let start = index * SECRET_GROUP_LEN;
            let same = aws_lc::equal(&read, &symbols[start..start + SECRET_GROUP_LEN]);
            same && count == SECRET_GROUP_LEN
        })
    }
}
