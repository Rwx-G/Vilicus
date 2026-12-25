use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use unicode_normalization::UnicodeNormalization;

use super::words::LISTS;
use super::*;

fn verdict(text: &str) -> Result<(), PassphraseRefused> {
    check_passphrase_strength(text).map(|_| ())
}

const WEAK: &[&str] = &[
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
    "otorhinolaryngologiste",
    "Otorhinolaryngologiste1998!",
    "supercalifragilisticexpialidocious",
    "hexakosioihexekontahexaphobia",
    "hippopotomonstrosesquippedaliophobia",
    "pneumonoultramicroscopicsilicovolcanoconiosis",
    "h1ppogr1ffe2024!",
    // Letters spelled one by one.
    "m o t d e p a s s e 1 2 3",
    "m.o.t.d.e.p.a.s.s.e.1.2.3",
    "m o t d e p a s s e 123456",
    // Keyboard rows.
    "azertyuiopqsdfghjklmwxcvbn",
    "nbvcxwmlkjhgfdsqpoiuytreza",
    "qwertyuiopasdfghjklzxcvbnm",
    // Emoji, digits and greetings of other scripts.
    "👨\u{200D}👩\u{200D}👧\u{200D}👦 et coucou toi",
    "۳۸۱۵۰۷۲۹۴۶۱۸",
    "あけましておめでとうございます",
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

const STRONG: &[&str] = &[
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
    "むらさきのきりん あおいかさ ふるいとけい さむいあさ",
    "파란기린이 우산을 들고 춤춘다",
];

#[test]
fn weak_passphrases_are_refused_and_strong_ones_pass() {
    for &text in WEAK {
        assert_eq!(
            verdict(text),
            Err(PassphraseRefused::TooGuessable),
            "{text}: {} sixteenths of a bit",
            estimate(text)
        );
    }
    for &text in STRONG {
        assert_eq!(
            verdict(text),
            Ok(()),
            "{text}: {} sixteenths of a bit",
            estimate(text)
        );
    }
}

/// Each rule makes the candidate it is for cheaper than the same length without it.
#[test]
fn each_piece_costs_what_the_estimate_says() {
    let first = LISTS[0].1.lines().next().expect("a word");
    assert_eq!(estimate(first), BIT);
    for (text, cost) in [
        ("2019", YEAR),
        ("7777", log2(10) + REPEAT + log2(3)),
        ("зонтик", 6 * 3 * BIT),
        ("скрепка", UNLISTED_WORD),
        ("~~ ~~", 5 * BIT),
        ("qsdfghjklm", SEQUENCE + log2(10)),
        ("lkjhgfds", SEQUENCE + log2(8)),
        ("👨\u{200D}👩\u{200D}👧\u{200D}👦", 5 * BIT),
        ("きりん", 3 * 2 * BIT),
        ("長颈鹿", 3 * (7 * BIT / 2)),
        ("۱۹۸۷", YEAR),
        ("otorhinolaryngologiste", UNLISTED_WORD),
        ("h1ppogr1ffe", UNLISTED_WORD + 2 * BIT),
    ] {
        assert_eq!(estimate(text), cost, "{text}");
    }
    // A sequence, and a listed word whose letters are substituted, one bit each.
    assert_eq!(estimate("ghijklmnopqrst"), SEQUENCE + log2(14));
    assert_eq!(estimate("gr3n0uille"), estimate("grenouille") + 2 * BIT);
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
                assert!(estimate(entry) <= log2(rank + 1), "{entry}");
            }
        }
    }
}

#[test]
fn canonically_equivalent_forms_get_the_same_estimate_and_verdict() {
    for text in WEAK
        .iter()
        .chain(STRONG)
        .copied()
        .chain(["ǖ Ǽ Å ế 각각각 œuvre", "é".repeat(12).as_str()])
    {
        let (composed, decomposed) = (
            text.nfc().collect::<String>(),
            text.nfd().collect::<String>(),
        );
        assert_eq!(estimate(&composed), estimate(&decomposed), "{text}");
        assert_eq!(verdict(&composed), verdict(&decomposed), "{text}");
    }
}

/// Every rule of `CheckedPassphrase` is this check's too, and what it accepts an unlock accepts, in
/// either canonical form: over texts that break each rule and random ones of every kind of
/// character.
#[test]
fn what_the_check_accepts_an_unlock_accepts() {
    const BASE: &str = "girafe turquoise sous neuf parapluies ";
    let long = |unit: &str, bytes: usize| {
        let filler = "xk7q2vmz".repeat(PASSPHRASE_MAX_LEN);
        let decomposed = unit.nfd().collect::<String>().len();
        format!("{BASE}{unit}{}", &filler[..bytes - BASE.len() - decomposed])
    };
    let refused = |unusable| Err(PassphraseRefused::Unusable(unusable));
    for (text, expected) in [
        (BASE.to_owned(), Ok(())),
        (long("é", PASSPHRASE_MAX_LEN), Ok(())),
        (
            long("é", PASSPHRASE_MAX_LEN + 1),
            refused(PassphraseUnusable::TooLong),
        ),
        // Shorter once decomposed than received, and the reverse.
        (long(&"\u{212A}".repeat(400), PASSPHRASE_MAX_LEN), Ok(())),
        (
            format!("{BASE}{}", "각".repeat(114)),
            refused(PassphraseUnusable::TooLong),
        ),
        (
            format!("{BASE}\u{F8FF}"),
            refused(PassphraseUnusable::Character),
        ),
        (
            format!("{BASE}\u{200B}"),
            refused(PassphraseUnusable::Character),
        ),
        (
            format!("{BASE}e\u{301}\u{301}\u{301}\u{301}"),
            refused(PassphraseUnusable::CombiningRun),
        ),
    ] {
        for form in [text.nfc().collect::<String>(), text.nfd().collect(), text] {
            assert_eq!(verdict(&form), expected, "{form}");
        }
    }

    let mut state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut random = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 16) as usize % below
    };
    // The last four are refused wherever they are.
    let kinds: Vec<char> = "aeTé7! \u{301}\u{323}각ｆœΐд語かก۳👍👨❤🏽🇫🏴\u{200C}\u{200D}\u{FE0F}\
                            \u{20E3}\u{E0067}\u{A0}\u{200B}\u{F8FF}\t"
        .chars()
        .collect();
    let (mut accepted, mut unusable) = (0, 0);
    for round in 0..4_000 {
        let (among, joiners) = match round % 4 {
            0 => (kinds.len(), true),
            1 => (kinds.len() - 4, true),
            _ => (kinds.len() - 9, false),
        };
        let text: String = (0..random(60))
            .map(|_| match random(40) {
                0 if joiners => char::from_u32(random(0x11_0000) as u32).unwrap_or('x'),
                _ => kinds[random(among)],
            })
            .collect();
        let judged = verdict(&text);
        match CheckedPassphrase::new(text.as_str()) {
            Ok(_) => assert!(
                !matches!(judged, Err(PassphraseRefused::Unusable(_))),
                "{text:?}"
            ),
            Err(reason) => {
                unusable += 1;
                assert_eq!(judged, refused(reason), "{text:?}");
            }
        }
        accepted += usize::from(judged.is_ok());
        for form in [text.nfc().collect::<String>(), text.nfd().collect()] {
            assert_eq!(verdict(&form), judged, "{text:?}");
        }
    }
    assert!(
        accepted > 100 && unusable > 100,
        "{accepted} accepted, {unusable} unusable"
    );
}

/// A long run of letters mostly made of listed words is several words, even with one unlisted;
/// another that reads like a word is one word, and a random one is neither.
#[test]
fn a_long_run_is_one_word_unless_listed_words_cover_it() {
    assert!(estimate("velvetkettleorbitgravelmustard") > 2 * UNLISTED_WORD);
    assert_eq!(
        estimate("supercalifragilisticexpialidocious"),
        UNLISTED_WORD
    );
    assert!(estimate("qzvxkwjhgtbnfpdrcmwx") > 3 * UNLISTED_WORD);
}

/// Letters spelled one by one cost what they spell, and a letter among words changes nothing.
#[test]
fn separators_between_single_letters_are_read_through() {
    assert_eq!(estimate("c h o c o l a t"), estimate("chocolat") + SPELLING);
    let words = "girafe a turquoise b parapluies";
    assert_eq!(estimate(words), guesses(fold(words)));
}

#[test]
fn length_is_counted_in_characters() {
    let random = "xK7#pQ2vLm9zRt4&Wd8%";
    let shortest = &random[..PASSPHRASE_MIN_CHARS];
    assert_ne!(verdict(shortest), Err(PassphraseRefused::TooShort));
    let family = "👨\u{200D}👩\u{200D}👧\u{200D}👦";
    for short in [
        "",
        &shortest[1..],
        "éàùçôîêëüïâ",
        "각각각각각각각각각각각",
        "œœœœœœœœœœœ",
        &format!("{family} coucou"),
        &family.repeat(11),
    ] {
        for form in [short.nfc().collect::<String>(), short.nfd().collect()] {
            assert_eq!(verdict(&form), Err(PassphraseRefused::TooShort), "{form}");
        }
    }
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
        "a b ",
        "각 ",
    ] {
        let text =
            piece.repeat(PASSPHRASE_MAX_LEN / piece.nfd().map(char::len_utf8).sum::<usize>());
        assert!(CheckedPassphrase::new(text.as_str()).is_ok(), "{piece}");
        let start = Instant::now();
        black_box(estimate(&text));
        let elapsed = start.elapsed();
        println!("{piece}: {elapsed:?}");
        assert!(elapsed < Duration::from_secs(5), "{piece}: {elapsed:?}");
    }
}

#[test]
fn a_refusal_reaches_the_client_as_a_stable_message_key() {
    let names = [
        (PassphraseUnusable::TooLong.into(), "too_long"),
        (PassphraseUnusable::Character.into(), "character"),
        (PassphraseUnusable::CombiningRun.into(), "combining_marks"),
        (PassphraseRefused::TooShort, "too_short"),
        (PassphraseRefused::TooGuessable, "too_guessable"),
    ];
    for (refused, name) in names {
        let sent = refused.to_client_error();
        assert_eq!(sent.code.as_str(), format!("passphrase.{name}"));
        assert_eq!(
            sent.message_key.as_str(),
            format!("error.passphrase.{name}")
        );
        assert_eq!(sent.retry_class, RetryClass::NotRetryable);
        // Story 7.4: no route sends them yet, so the check of the catalogs does not ask for them.
        for language in ["en", "fr"] {
            let catalog = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("../../web/src/text/{language}.ts"));
            let catalog = fs::read_to_string(catalog).expect("a catalog");
            let entry = format!("\n  \"{}\":", sent.message_key.as_str());
            assert_eq!(catalog.matches(&entry).count(), 1, "{language}: {name}");
        }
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
