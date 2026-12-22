//! The written secret format (Story 4.5, AC1 and AC2): its alphabet, its entropy and what its check
//! symbols detect, over the whole code where the claim is "always", and through
//! [`WrittenSecret::read`] for every substitution and every swap of generated secrets.

use super::*;
use crate::memory::wiped;
use crate::test_support::key_memory;

const MARK: u8 = b'R';
const OTHER_MARK: u8 = b'K';

/// A secret computed from this format's documentation by a Python script, not by this module.
pub(crate) const VECTOR: &str = "R3AJD-T29H5-R18GV-Q07FH-PY6E7-NX5DX-MW4CK";

pub(crate) fn printed(secret: &WrittenSecret) -> String {
    secret
        .with_printed_text(|text| String::from_utf8(text.to_vec()).expect("ASCII"))
        .expect("not wiped")
}

fn generated() -> Vec<char> {
    key_memory();
    let secret = WrittenSecret::generate(MARK).expect("secret");
    printed(&secret).chars().filter(|c| *c != '-').collect()
}

fn refusal(symbols: &[char]) -> Option<WrittenSecretError> {
    let typed: String = symbols.iter().collect();
    match WrittenSecret::read(MARK, &typed) {
        Ok(_) => None,
        Err(CryptoError::WrittenSecret(error)) => Some(error),
        Err(error) => panic!("{error}"),
    }
}

/// AC1: every ASCII letter, in either case, and every digit reads as exactly one symbol, itself or
/// the one it looks like; nothing else reads as any.
#[test]
fn every_letter_and_digit_reads_as_one_symbol() {
    for (at, symbol) in ALPHABET.iter().enumerate() {
        assert!(!ALPHABET[..at].contains(symbol), "{symbol} twice");
        assert_eq!(value_of(*symbol), Some(at));
        assert_eq!(symbol_of(at), *symbol);
        assert_eq!(read_symbol(char::from(*symbol)), *symbol);
    }
    for (look_alike, symbol) in LOOK_ALIKES {
        assert!(!ALPHABET.contains(&look_alike));
        assert!(ALPHABET.contains(&symbol));
        assert_eq!(read_symbol(char::from(look_alike)), symbol);
    }
    for character in (0..=0x17f_u32).filter_map(char::from_u32) {
        let read = read_symbol(character);
        assert_eq!(
            read != 0,
            character.is_ascii_alphanumeric(),
            "{character:?}"
        );
        assert_eq!(read, read_symbol(character.to_ascii_lowercase()));
    }
}

/// AC2, the proof over the whole code: a group's sum is its number plus one contribution per
/// position, so it is enough that no substitution leaves a contribution unchanged, that no swap
/// leaves the sum of two contributions unchanged, and that no two groups have one number.
#[test]
fn the_code_detects_every_substitution_swap_and_misplaced_group() {
    for position in 0..SECRET_GROUP_LEN {
        for value in 0..MODULUS {
            for other in (0..MODULUS).filter(|other| *other != value) {
                assert_ne!(
                    contribution(position, value),
                    contribution(position, other),
                    "{value} typed as {other} at {position}"
                );
                for second in position + 1..SECRET_GROUP_LEN {
                    let written = contribution(position, value) + contribution(second, other);
                    let swapped = contribution(position, other) + contribution(second, value);
                    assert_ne!(
                        written % MODULUS,
                        swapped % MODULUS,
                        "{value} at {position} and {other} at {second}"
                    );
                }
            }
        }
    }
    for index in 0..SECRET_GROUPS {
        for other in (0..SECRET_GROUPS).filter(|other| *other != index) {
            assert_ne!(group_number(index) % MODULUS, group_number(other) % MODULUS);
        }
    }
    let symbols = *b"3AHN7";
    let values = symbols.map(|symbol| value_of(symbol).expect("a symbol"));
    let sum: usize = (0..SECRET_GROUP_LEN)
        .map(|position| contribution(position, values[position]))
        .sum();
    assert_eq!(group_sum(2, &symbols), Some((3 + sum) % MODULUS));
}

/// AC2 through the reader: in generated secrets, every symbol typed as every other one, and every
/// two different symbols swapped, wherever they are, is refused, and the error names the first
/// group the mistake is in.
#[test]
fn every_mistyped_or_swapped_symbol_of_a_secret_is_refused_by_its_group() {
    for _ in 0..2 {
        let secret = generated();
        assert_eq!(refusal(&secret), None);
        for at in 0..secret.len() {
            let failing = Some(WrittenSecretError::Group {
                group: group_number(at / SECRET_GROUP_LEN),
            });
            for symbol in ALPHABET.map(char::from) {
                if symbol != secret[at] {
                    let mut typed = secret.clone();
                    typed[at] = symbol;
                    assert_eq!(refusal(&typed), failing, "{symbol} at {at}");
                }
            }
            let mut typed = secret.clone();
            typed[at] = '?';
            assert_eq!(refusal(&typed), failing, "no symbol at {at}");
            for other in at + 1..secret.len() {
                if secret[at] != secret[other] {
                    let mut typed = secret.clone();
                    typed.swap(at, other);
                    assert_eq!(refusal(&typed), failing, "{at} and {other} swapped");
                }
            }
        }
    }
}

/// Two whole groups exchanged, or one typed twice, are refused by the first group out of place.
#[test]
fn a_group_out_of_place_is_refused() {
    let secret = generated();
    let groups: Vec<&[char]> = secret.chunks(SECRET_GROUP_LEN).collect();
    for first in 0..SECRET_GROUPS {
        for second in first + 1..SECRET_GROUPS {
            let mut exchanged = groups.clone();
            exchanged.swap(first, second);
            let mut repeated = groups.clone();
            repeated[second] = groups[first];
            for (typed, failing) in [(exchanged, first), (repeated, second)] {
                assert_eq!(
                    refusal(&typed.concat()),
                    Some(WrittenSecretError::Group {
                        group: group_number(failing)
                    })
                );
            }
        }
    }
}

/// The limit the documentation states: whatever two symbols of a group become, one result in 29
/// is valid.
#[test]
fn two_wrong_symbols_of_a_group_pass_one_time_in_twenty_nine() {
    for first in 0..SECRET_GROUP_LEN {
        for second in first + 1..SECRET_GROUP_LEN {
            let mut group = *b"3AHN7";
            let mut valid = 0;
            for one in ALPHABET {
                for other in ALPHABET {
                    group[first] = one;
                    group[second] = other;
                    valid += usize::from(group_sum(0, &group) == Some(0));
                }
            }
            assert_eq!(valid * 29, MODULUS * MODULUS, "{first} and {second}");
        }
    }
}

/// AC1: the documented counts, and a uniform draw: each symbol is given by equally many bytes.
#[test]
fn a_secret_holds_at_least_128_random_bits() {
    let mut given = [0; MODULUS];
    for byte in 0..=u8::MAX {
        if let Some(value) = uniform_value(byte) {
            given[value] += 1;
        }
    }
    assert!(given.iter().all(|count| *count == given[0] && *count > 0));
    assert_eq!(RANDOM_SYMBOLS, 27);
    assert!(holds_bits(RANDOM_SYMBOLS, 131));
    assert!(!holds_bits(RANDOM_SYMBOLS, 132));
    assert!(!holds_bits(RANDOM_SYMBOLS - 1, MIN_ENTROPY_BITS));
}

/// Each random symbol of a new secret is drawn: over many secrets every place but the mark takes
/// most of the alphabet, and no two secrets are the same.
#[test]
fn each_secret_is_new_in_every_place() {
    let secrets: Vec<Vec<char>> = (0..256).map(|_| generated()).collect();
    for at in 0..SYMBOLS {
        let mut seen: Vec<char> = secrets.iter().map(|secret| secret[at]).collect();
        seen.sort_unstable();
        seen.dedup();
        if at == 0 {
            assert_eq!(seen, [char::from(MARK)]);
        } else {
            assert!(seen.len() > MODULUS / 2, "place {at}: {seen:?}");
        }
    }
    let mut distinct = secrets.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), secrets.len());
}

/// The printed form, read back whatever the case, the look-alikes and the separators typed.
#[test]
fn a_secret_reads_back_however_it_is_typed() {
    key_memory();
    let read = WrittenSecret::read(MARK, VECTOR).expect("the vector");
    assert_eq!(printed(&read), VECTOR);
    assert_eq!(VECTOR.len(), SECRET_TEXT_LEN);

    let secret = WrittenSecret::generate(MARK).expect("secret");
    let text = printed(&secret);
    let mut look_alikes = text.clone();
    for (look_alike, symbol) in LOOK_ALIKES {
        look_alikes = look_alikes.replace(char::from(symbol), &char::from(look_alike).to_string());
    }
    let spaced: String = text.chars().flat_map(|c| [c, '\u{a0}']).collect();
    for typed in [
        text.to_lowercase(),
        text.replace('-', ""),
        text.replace('-', " \t\n"),
        format!("--{}--", text.replace('-', "")),
        look_alikes.to_lowercase(),
        look_alikes,
        spaced,
    ] {
        let read = WrittenSecret::read(MARK, &typed).expect("the same secret");
        assert_eq!(printed(&read), text, "{typed:?}");
    }
}

/// A symbol too many or too few is a wrong length, and a valid secret under another mark is
/// another secret.
#[test]
fn a_wrong_length_or_another_mark_is_refused() {
    let secret = generated();
    for typed in [
        &secret[..SYMBOLS - 1],
        &[secret.as_slice(), &['7']].concat(),
        &secret[..0],
    ] {
        assert_eq!(refusal(typed), Some(WrittenSecretError::Length));
    }
    let other = WrittenSecret::generate(OTHER_MARK).expect("secret");
    let text = printed(&other);
    assert!(WrittenSecret::read(OTHER_MARK, &text).is_ok());
    assert!(matches!(
        WrittenSecret::read(MARK, &text),
        Err(CryptoError::WrittenSecret(WrittenSecretError::OtherSecret))
    ));
}

/// AC2: no error says more than the group, whatever was typed.
#[test]
fn an_error_says_no_more_than_the_group() {
    let error = CryptoError::from(WrittenSecretError::Group { group: 3 });
    assert_eq!(error.to_string(), "group 3 of the secret is mistyped");
    assert_eq!(format!("{error:?}"), "WrittenSecret(Group { group: 3 })");
}

/// Every slot a secret and its printed form took is zeroes once dropped, on a refusal too.
#[test]
fn every_buffer_of_a_secret_is_wiped() {
    key_memory();
    wiped::take();
    let secret = WrittenSecret::generate(MARK).expect("secret");
    let text = printed(&secret);
    drop(secret);
    let slots = wiped::take();
    assert_eq!(slots.len(), 2, "the printed form's slot and the secret's");
    let swapped: String = text.chars().rev().collect();
    assert!(WrittenSecret::read(MARK, &swapped).is_err());
    let refused = wiped::take();
    assert_eq!(refused.len(), 1);
    assert!(
        slots
            .iter()
            .chain(&refused)
            .all(|(_, bytes)| bytes.iter().all(|byte| *byte == 0))
    );
}
