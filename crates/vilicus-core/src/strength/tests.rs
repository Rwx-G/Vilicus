use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use unicode_normalization::UnicodeNormalization;

use super::words::LISTS;
use super::*;

const WEAK: [&str; 27] = [
    // Common passwords, dictionary words with simple suffixes, substitutions.
    "motdepasse2024!",
    "Motdepasse123456",
    "Password123456!",
    "p4ssw0rd p4ssw0rd",
    "azertyuiop123",
    "Marseille13013",
    "hippopotame2025!!",
    "h1pp0p0t4m3!!!",
    "Elephants1998?",
    // One unlisted word.
    "anticonstitutionnellement",
    "Anticonstitutionnellement1!",
    "достопримечательность",
    // Repeats and sequences.
    "aaaaaaaaaaaaaaaaaaaaaaa",
    "abcabcabcabcabcabcabc",
    "jetaimejetaimejetaime",
    "chocolat chocolat chocolat chocolat",
    "abcdefghijklmnopqrstuvwxyz",
    "987654321987654321",
    "абвгдежзийклмноп",
    // Several words, but common ones.
    "le petit chat de la maison",
    "je pense donc je suis",
    "to be or not to be that is the question",
    "allons enfants de la patrie",
    "i love you so much baby",
    "correct horse battery staple",
    "correcthorsebatterystaple",
    "                    a",
];

const STRONG: [&str; 14] = [
    "girafe turquoise sous neuf parapluies",
    "girafe-turquoise-parapluie-enclume",
    "grenouille violon cactus dimanche",
    "Éléphant, brouette, système, châtaigne, forêt",
    "velvet kettle orbit gravel mustard",
    "velvetkettleorbitgravelmustard",
    "seven otters juggle frozen teapots",
    "walrus lampe pickle grenier thunder",
    "xK7#pQ2vLm9zRt4&",
    "qzvxkwjhgtbnfpdr",
    "лошадь скрепка батарея зонтик",
    "ελέφαντας ομπρέλα κιθάρα",
    "正确的马电池订书钉紫色长颈鹿",
    "파란기린이 우산을 들고 춤춘다",
];

#[test]
fn weak_passphrases_are_refused_and_strong_ones_pass() {
    for text in WEAK {
        assert_eq!(
            check_passphrase_strength(text),
            Err(PassphraseRefused::TooGuessable),
            "{text}: {} sixteenths of a bit",
            guesses(text)
        );
    }
    for text in STRONG {
        assert_eq!(
            check_passphrase_strength(text),
            Ok(()),
            "{text}: {} sixteenths of a bit",
            guesses(text)
        );
    }
}

/// Each rule makes the candidate it is for cheaper than the same length without it.
#[test]
fn each_piece_costs_what_the_estimate_says() {
    let first = LISTS[0].1.lines().next().expect("a word");
    assert_eq!(guesses(first), BIT);
    for (text, cost) in [
        ("2019", YEAR),
        ("7777", log2(10) + REPEAT + log2(3)),
        ("пчжш", UNLISTED_WORD.min(4 * 3 * BIT)),
        ("зонтик", 6 * 3 * BIT),
        ("скрепка", UNLISTED_WORD),
        ("~~ ~~", 5 * BIT),
    ] {
        assert_eq!(guesses(text), cost, "{text}");
    }
    // A sequence, and a listed word whose letters are substituted, one bit each.
    assert_eq!(guesses("ghijklmnopqrst"), SEQUENCE + log2(14));
    assert_eq!(guesses("gr3n0uille"), guesses("grenouille") + 2 * BIT);
}

/// An entry costs no more than its rank in its list; each named one is in that list alone, so a
/// list that is not read shows here.
#[test]
fn a_listed_entry_costs_at_most_its_rank_in_each_list() {
    for (name, entry) in [
        ("fr.txt", "grenouille"),
        ("en.txt", "hippopotamus"),
        ("passwords.txt", "azertyuiop"),
    ] {
        for (list_name, list) in LISTS {
            let rank = list
                .lines()
                .zip(1_u32..)
                .find(|&(listed, _)| listed == entry);
            assert_eq!(rank.is_some(), list_name == name, "{entry} in {list_name}");
            if let Some((_, rank)) = rank {
                assert!(guesses(entry) <= log2(rank + 1), "{entry}");
            }
        }
    }
}

#[test]
fn canonically_equivalent_forms_get_the_same_estimate_and_verdict() {
    for text in WEAK
        .into_iter()
        .chain(STRONG)
        .chain(["ǖ Ǽ Å ế 각각각 œuvre", "é".repeat(12).as_str()])
    {
        let (composed, decomposed) = (
            text.nfc().collect::<String>(),
            text.nfd().collect::<String>(),
        );
        assert_eq!(guesses(&composed), guesses(&decomposed), "{text}");
        assert_eq!(
            check_passphrase_strength(&composed),
            check_passphrase_strength(&decomposed),
            "{text}"
        );
    }
}

#[test]
fn length_is_counted_in_characters_and_bounded_in_bytes() {
    let random = "xK7#pQ2vLm9zRt4&Wd8%";
    let shortest = &random[..PASSPHRASE_MIN_CHARS];
    assert_ne!(
        check_passphrase_strength(shortest),
        Err(PassphraseRefused::TooShort)
    );
    for short in ["", &shortest[1..], "éàùçôîêëüïâ", "각각각각각각각각각각각"]
    {
        for form in [short.nfc().collect::<String>(), short.nfd().collect()] {
            assert_eq!(
                check_passphrase_strength(&form),
                Err(PassphraseRefused::TooShort),
                "{form}"
            );
        }
    }
    let longest = random
        .repeat(PASSPHRASE_MAX_LEN)
        .split_at(PASSPHRASE_MAX_LEN)
        .0
        .to_owned();
    assert_eq!(check_passphrase_strength(&longest), Ok(()));
    assert_eq!(
        check_passphrase_strength(&(longest + "a")),
        Err(PassphraseRefused::TooLong)
    );
}

/// The estimate at the longest input stays bounded for the texts that make each part of it work
/// most. The bound is loose, for an unoptimized build on a busy machine: it catches a cost that
/// grows with the cube of the length, not a slow one.
#[test]
fn the_longest_candidates_are_judged_in_bounded_time() {
    black_box(&*WORDS);
    for piece in [
        "a",
        "1",
        "1!il",
        "s5$a4@",
        "ab",
        "é",
        "각",
        "가",
        "\u{1112}",
        "語",
        "les4mant5",
    ] {
        let text = piece.repeat(PASSPHRASE_MAX_LEN / piece.len());
        let start = Instant::now();
        black_box(guesses(&text));
        let elapsed = start.elapsed();
        println!("{piece}: {elapsed:?}");
        assert!(elapsed < Duration::from_secs(5), "{piece}: {elapsed:?}");
    }
}

#[test]
fn a_refusal_reaches_the_client_as_a_stable_message_key() {
    for (refused, code, key) in [
        (
            PassphraseRefused::TooShort,
            "passphrase.too_short",
            "error.passphrase.too_short",
        ),
        (
            PassphraseRefused::TooLong,
            "passphrase.too_long",
            "error.passphrase.too_long",
        ),
        (
            PassphraseRefused::TooGuessable,
            "passphrase.too_guessable",
            "error.passphrase.too_guessable",
        ),
    ] {
        let sent = refused.to_client_error();
        assert_eq!(sent.code.as_str(), code);
        assert_eq!(sent.message_key.as_str(), key);
        assert_eq!(sent.retry_class, RetryClass::NotRetryable);
    }
}

#[test]
fn every_listed_entry_is_folded_and_unique_in_its_list() {
    for (name, list) in LISTS {
        let mut seen = BTreeSet::new();
        for entry in list.lines() {
            assert!(!entry.is_empty() && entry.is_ascii(), "{name}: {entry}");
            assert!(
                fold(entry).map(|folded| folded.character).eq(entry.chars()),
                "{name}: {entry}"
            );
            assert!(seen.insert(entry), "{name}: {entry} twice");
        }
    }
}

/// `wordlists/` holds the files of its SHA256SUMS at their hashes and no other data; the README
/// records each hash, and each source hash the derivation script pins.
#[test]
fn the_word_lists_are_the_recorded_ones() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("wordlists");
    let read = |name: &str| fs::read_to_string(directory.join(name)).expect(name);
    let (sums, readme, script) = (read("SHA256SUMS"), read("README.md"), read("derive.py"));
    let mut listed = BTreeSet::from(["SHA256SUMS", "README.md", "derive.py"].map(String::from));
    for line in sums.lines() {
        let (expected, name) = line.split_once("  ").expect("`<sha256>  <name>`");
        let digest = vilicus_crypto::sha256(&fs::read(directory.join(name)).expect(name));
        assert_eq!(digest, vilicus_types::sha256_hex(expected), "{name}");
        assert!(
            readme.contains(expected),
            "README.md does not state the hash of {name}"
        );
        assert!(listed.insert(name.to_owned()), "{name} listed twice");
    }
    let present: BTreeSet<String> = fs::read_dir(&directory)
        .expect("wordlists")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("UTF-8")
        })
        .collect();
    assert_eq!(present, listed);
    for (name, _) in LISTS {
        assert!(listed.contains(name), "{name} is embedded but not recorded");
    }
    let pinned: Vec<&str> = script
        .split('"')
        .filter(|text| text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .collect();
    assert!(!pinned.is_empty());
    for source in pinned {
        assert!(
            readme.contains(source),
            "README.md does not state the source {source}"
        );
    }
}
