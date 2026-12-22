//! The written secret format (Story 4.5, AC1 and AC2): its alphabet, its entropy and what its check
//! symbols detect, over the whole code where the claim is "always", and through
//! [`WrittenSecret::read`] for every substitution and every swap of generated secrets.

use super::*;
use crate::memory::wiped;
use crate::test_support::written_secrets;

type Secret = WrittenSecret<Recovery>;

/// A secret computed from this format's documentation by a Python script, not by this module.
pub(crate) const VECTOR: &str = "R3AJ7-T29HX-R18GF-Q07F1-PY6EJ-NX5D4-MW4CN";

pub(crate) fn printed<K: SecretKind>(secret: &mut WrittenSecret<K>) -> String {
    secret
        .with_printed_text(|text| String::from_utf8(text.to_vec()).expect("ASCII"))
        .expect("not wiped")
}

fn generated() -> Vec<char> {
    let mut secret = Secret::generate().expect("secret");
    printed(&mut secret).chars().filter(|c| *c != '-').collect()
}

fn refusal(symbols: &[char]) -> Option<WrittenSecretError> {
    let typed: String = symbols.iter().collect();
    match Secret::read(&typed) {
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
/// position, so it is enough that no substitution leaves a contribution unchanged, that no
/// misreading of one symbol as another leaves the sum of the contributions of the places it is made
/// at unchanged, that no swap leaves the sum of two contributions unchanged, and that no two groups
/// have one number.
#[test]
fn the_code_detects_every_substitution_misreading_swap_and_misplaced_group() {
    for value in 0..MODULUS {
        for other in (0..MODULUS).filter(|other| *other != value) {
            // Each set of places of a group, as the bits of `places`: a set of one is a single
            // substitution, a larger one the same misreading at each of its places.
            for places in 1..1_usize << SECRET_GROUP_LEN {
                let sum = |symbol| {
                    (0..SECRET_GROUP_LEN)
                        .filter(|position| places >> position & 1 == 1)
                        .map(|position| contribution(position, symbol))
                        .sum::<usize>()
                };
                assert_ne!(
                    sum(value) % MODULUS,
                    sum(other) % MODULUS,
                    "{value} read as {other} at the places {places:#07b}"
                );
            }
        }
    }
    for position in 0..SECRET_GROUP_LEN {
        for value in 0..MODULUS {
            for other in (0..MODULUS).filter(|other| *other != value) {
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
    let _alone = written_secrets();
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

/// One symbol misread as the same other one wherever a secret has it, through the reader: refused by
/// the first group that has it. The groups made here begin and end with one symbol, the case the
/// weights of ISBN-10 itself, 1 first and -1 last, would let pass.
#[test]
fn a_symbol_misread_the_same_way_everywhere_is_refused() {
    let _alone = written_secrets();
    for _ in 0..2 {
        let mut made = 1;
        let mut secret = generated();
        for index in 1..SECRET_GROUPS {
            let start = index * SECRET_GROUP_LEN;
            for first in ALPHABET {
                let mut group = [0; SECRET_GROUP_LEN];
                group[0] = first;
                for place in 1..SECRET_GROUP_LEN - 1 {
                    group[place] = u8::try_from(secret[start + place]).expect("ASCII");
                }
                group[SECRET_GROUP_LEN - 1] = first;
                if group_sum(index, &group) == Some(0) {
                    secret[start..start + SECRET_GROUP_LEN].copy_from_slice(&group.map(char::from));
                    made += 1;
                }
            }
        }
        assert_eq!(made, SECRET_GROUPS, "every group but the mark's");
        assert_eq!(refusal(&secret), None);
        for symbol in ALPHABET.map(char::from) {
            let Some(at) = secret.iter().position(|has| *has == symbol) else {
                continue;
            };
            for other in ALPHABET.map(char::from) {
                if other != symbol {
                    let typed: Vec<char> = secret
                        .iter()
                        .map(|has| if *has == symbol { other } else { *has })
                        .collect();
                    assert_eq!(
                        refusal(&typed),
                        Some(WrittenSecretError::Group {
                            group: group_number(at / SECRET_GROUP_LEN)
                        }),
                        "{symbol} read as {other}"
                    );
                }
            }
        }
    }
}

/// Two whole groups exchanged, or one typed twice, are refused by the first group out of place.
#[test]
fn a_group_out_of_place_is_refused() {
    let _alone = written_secrets();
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

/// The limit the documentation states: of the values two places of a group may take, one in 29 is
/// valid.
#[test]
fn one_in_twenty_nine_values_of_two_places_is_valid() {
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
    let _alone = written_secrets();
    let secrets: Vec<Vec<char>> = (0..256).map(|_| generated()).collect();
    for at in 0..SYMBOLS {
        let mut seen: Vec<char> = secrets.iter().map(|secret| secret[at]).collect();
        seen.sort_unstable();
        seen.dedup();
        if at == 0 {
            assert_eq!(seen, ['R']);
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
    let _alone = written_secrets();
    let mut read = Secret::read(VECTOR).expect("the vector");
    assert_eq!(printed(&mut read), VECTOR);
    assert_eq!(VECTOR.len(), SECRET_TEXT_LEN);

    let mut secret = Secret::generate().expect("secret");
    let text = printed(&mut secret);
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
        let mut read = Secret::read(&typed).expect("the same secret");
        assert_eq!(printed(&mut read), text, "{typed:?}");
    }
}

/// A symbol too many or too few is a wrong length, and a valid secret under another mark is
/// another secret.
#[test]
fn a_wrong_length_or_another_mark_is_refused() {
    let _alone = written_secrets();
    let secret = generated();
    for typed in [
        &secret[..SYMBOLS - 1],
        &[secret.as_slice(), &['7']].concat(),
        &secret[..0],
    ] {
        assert_eq!(refusal(typed), Some(WrittenSecretError::Length));
    }
    let separators = |count| [secret.as_slice(), &vec!['-'; count]].concat();
    assert_eq!(refusal(&separators(TYPED_TEXT_MAX_LEN - SYMBOLS)), None);
    assert_eq!(
        refusal(&separators(TYPED_TEXT_MAX_LEN - SYMBOLS + 1)),
        Some(WrittenSecretError::Length),
        "refused unread, whatever it holds"
    );
    // Story 4.8: a backup secret typed as a recovery secret, and the reverse.
    let other_kind = CryptoError::WrittenSecret(WrittenSecretError::OtherSecret);
    let backup = printed(&mut WrittenSecret::<Backup>::generate().expect("secret"));
    assert!(WrittenSecret::<Backup>::read(&backup).is_ok());
    assert_eq!(Secret::read(&backup).err(), Some(other_kind));
    let recovery: String = secret.iter().collect();
    assert_eq!(
        WrittenSecret::<Backup>::read(&recovery).err(),
        Some(other_kind)
    );
}

/// AC2: no error says more than the group, whatever was typed.
#[test]
fn an_error_says_no_more_than_the_group() {
    let error = CryptoError::from(WrittenSecretError::Group { group: 3 });
    assert_eq!(error.to_string(), "group 3 of the secret is mistyped");
    assert_eq!(format!("{error:?}"), "WrittenSecret(Group { group: 3 })");
}

/// Every byte of the slot a secret and its printed form took is zero once dropped, on a refusal too,
/// and the printed form is wiped as soon as it was shown.
#[test]
fn every_buffer_of_a_secret_is_wiped() {
    let _alone = written_secrets();
    wiped::take();
    let mut secret = Secret::generate().expect("secret");
    let text = printed(&mut secret);
    secret
        .symbols
        .with_key(|slot| {
            assert!(slot[..SYMBOLS].iter().all(|byte| *byte != 0));
            assert!(slot[SYMBOLS..].iter().all(|byte| *byte == 0));
        })
        .expect("not wiped");
    drop(secret);
    let swapped: String = text.chars().rev().collect();
    assert!(Secret::read(&swapped).is_err());
    let slots = wiped::take();
    assert_eq!(slots.len(), 2, "the secret's, then the refused one's");
    for (_, bytes) in slots {
        assert_eq!(bytes, [0; TEXT_SLOT_LEN]);
    }
}

/// At the limit one more written secret is refused, whatever it is, and each one dropped, or refused
/// as mistyped, gives its place back.
#[test]
fn a_written_secret_beyond_the_limit_is_refused() {
    static TWO: Places = Places::new(2);
    let first = TWO.take().expect("the first");
    let _second = TWO.take().expect("the second");
    for _ in 0..2 {
        assert!(matches!(
            TWO.take(),
            Err(CryptoError::WrittenSecretsExhausted)
        ));
    }
    drop(first);
    let _third = TWO.take().expect("the place given back");
    assert!(TWO.take().is_err());

    let _alone = written_secrets();
    for _ in 0..=WRITTEN_SECRET_LIMIT {
        assert!(Secret::read("mistyped").is_err());
    }
    assert_eq!(PLACES.taken.load(Ordering::SeqCst), 0);
}
