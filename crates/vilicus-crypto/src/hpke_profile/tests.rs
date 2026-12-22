//! Story 4.6: the RFC 9180 vector through the Core's HPKE profile (AC2), the refusals of AC5 at the
//! level of the profile, and the usage rules of `doc/qa/hpke-review-0.15.3.md` this file can hold
//! (AC6: U1 to U7).

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use hpke::rand_core::Rng;

use super::*;
use crate::test_support::hex;

/// The subset of the CFRG vectors for the suite; `tests/data/hpke/SOURCE.txt` records its source.
const VECTORS: &str =
    include_str!("../../tests/data/hpke/rfc9180-base-x25519-sha256-aes256gcm.json");
const SHA256SUMS: &str = include_str!("../../tests/data/hpke/SHA256SUMS");

/// The string values of every `"name": "value"` of `json`, in order: the vector file is one
/// generated shape, so the crate's tests need no JSON parser (`oracles/hpke` reads it with one).
fn values<'a>(json: &'a str, name: &str) -> Vec<&'a str> {
    let key = format!("\"{name}\": \"");
    json.match_indices(&key)
        .map(|(index, _)| {
            let rest = &json[index + key.len()..];
            &rest[..rest.find('"').expect("closing quote")]
        })
        .collect()
}

fn value(name: &str) -> Vec<u8> {
    let found = values(VECTORS, name);
    assert_eq!(found.len(), 1, "one {name} in the subset");
    hex(found[0])
}

fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes.try_into().expect("the length of the field")
}

/// The clamping of RFC 7748, section 5, written out.
fn clamped(mut private_key: [u8; KEY_LEN]) -> [u8; KEY_LEN] {
    private_key[0] &= 0b1111_1000;
    private_key[31] = private_key[31] & 0b0111_1111 | 0b0100_0000;
    private_key
}

#[test]
fn the_vector_subset_is_the_recorded_file() {
    let (sum, name) = SHA256SUMS.trim_end().split_once("  ").expect("one line");
    assert_eq!(name, "rfc9180-base-x25519-sha256-aes256gcm.json");
    assert_eq!(crate::sha256(VECTORS.as_bytes()).to_vec(), hex(sum));
}

/// AC2: the published vector through the functions the Core wraps with: `DeriveKeyPair`, the
/// single-shot seal under the vector's ephemeral seed and the single-shot open. A single shot is
/// the first message of the vector's sequence.
#[test]
fn the_profile_matches_the_rfc_9180_vector() {
    for (ikm, private, public) in [("ikmR", "skRm", "pkRm"), ("ikmE", "skEm", "pkEm")] {
        let mut private_key = [0; KEY_LEN];
        let public_key = derive_key_pair(&array(&value(ikm)), &mut private_key);
        // The vector prints the output of `LabeledExpand`, and `SerializePrivateKey` clamps it.
        assert_eq!(private_key, clamped(array(&value(private))));
        assert_eq!(public_key.to_vec(), value(public));
        assert_eq!(public_key_of(&private_key), Ok(public_key));
    }

    let first = |name: &str| hex(values(VECTORS, name)[0]);
    let (info, aad, plaintext) = (value("info"), first("aad"), first("pt"));
    let mut in_out = plaintext.clone();
    let mut seed = FixedSeed::new(array(&value("ikmE")));
    let (encapsulated_key, tag) =
        seal(&array(&value("pkRm")), &info, &aad, &mut in_out, &mut seed).expect("seal");
    assert!(seed.is_drawn());
    assert_eq!(encapsulated_key.to_vec(), value("enc"));
    assert_eq!([in_out.as_slice(), &tag].concat(), first("ct"));

    open(
        &array(&value("skRm")),
        &encapsulated_key,
        &info,
        &aad,
        &mut in_out,
        &tag,
    )
    .expect("open");
    assert_eq!(in_out, plaintext);
}

/// AC2: the rest of the published vector, its whole message sequence and its exports, through the
/// `hpke` crate as this crate builds it. The Core never uses a context past its first message.
#[test]
fn the_pinned_crate_matches_the_whole_rfc_9180_vector() {
    let info = value("info");
    let recipient =
        <SuiteKem as Kem>::PublicKey::from_bytes(&value("pkRm")).expect("the public key");
    let (encapsulated, mut sender) = hpke::setup_sender_with_rng::<SuiteAead, SuiteKdf, SuiteKem>(
        &OpModeS::Base,
        &recipient,
        &info,
        &mut FixedSeed::new(array(&value("ikmE"))),
    )
    .expect("sender");
    let mut receiver = hpke::setup_receiver::<SuiteAead, SuiteKdf, SuiteKem>(
        &OpModeR::Base,
        &<SuiteKem as Kem>::PrivateKey::from_bytes(&value("skRm")).expect("the private key"),
        &encapsulated,
        &info,
    )
    .expect("receiver");

    let messages: Vec<[Vec<u8>; 3]> = values(VECTORS, "aad")
        .into_iter()
        .zip(values(VECTORS, "pt"))
        .zip(values(VECTORS, "ct"))
        .map(|((aad, plaintext), ciphertext)| [hex(aad), hex(plaintext), hex(ciphertext)])
        .collect();
    assert!(messages.len() > 1, "a sequence");
    assert_eq!(messages.len(), values(VECTORS, "nonce").len());
    for (sequence, [aad, plaintext, ciphertext]) in messages.iter().enumerate() {
        let sealed = sender.seal(plaintext, aad).expect("seal");
        assert_eq!(&sealed, ciphertext, "message {sequence}");
        let opened = receiver.open(ciphertext, aad).expect("open");
        assert_eq!(&opened, plaintext, "message {sequence}");
    }

    let exports = values(VECTORS, "exported_value");
    assert!(!exports.is_empty());
    for (context, expected) in values(VECTORS, "exporter_context").iter().zip(exports) {
        let expected = hex(expected);
        let mut exported = vec![0; expected.len()];
        receiver
            .export(&hex(context), &mut exported)
            .expect("export");
        assert_eq!(exported, expected);
    }
}

/// A recipient key pair and one sealed message.
struct Sealed {
    private_key: [u8; KEY_LEN],
    public_key: [u8; PUBLIC_KEY_LEN],
    encapsulated_key: [u8; PUBLIC_KEY_LEN],
    ciphertext: [u8; KEY_LEN],
    tag: [u8; TAG_LEN],
}

fn sealed() -> Sealed {
    let mut private_key = [0; KEY_LEN];
    let public_key = derive_key_pair(&[7; KEY_LEN], &mut private_key);
    let mut ciphertext = [0x42; KEY_LEN];
    let (encapsulated_key, tag) = seal(
        &public_key,
        b"info",
        b"aad",
        &mut ciphertext,
        &mut OsGenerator::new(),
    )
    .expect("seal");
    Sealed {
        private_key,
        public_key,
        encapsulated_key,
        ciphertext,
        tag,
    }
}

/// U6: every failed open is the same value, whichever check failed: the encapsulated key of small
/// order, refused before the AEAD, and each input the tag covers.
#[test]
fn every_refusal_is_the_same() {
    let good = sealed();
    let mut opened = good.ciphertext;
    assert_eq!(
        open(
            &good.private_key,
            &good.encapsulated_key,
            b"info",
            b"aad",
            &mut opened,
            &good.tag
        ),
        Ok(())
    );
    assert_eq!(opened, [0x42; KEY_LEN]);

    let small_order = [0; PUBLIC_KEY_LEN];
    let mut other_key = good.private_key;
    other_key[8] ^= 1;
    let mut other_tag = good.tag;
    other_tag[0] ^= 1;
    type Case<'a> = (&'a [u8; 32], &'a [u8; 32], &'a [u8], &'a [u8], &'a [u8; 16]);
    let cases: [Case; 6] = [
        (&good.private_key, &small_order, b"info", b"aad", &good.tag),
        (
            &good.private_key,
            &good.public_key,
            b"info",
            b"aad",
            &good.tag,
        ),
        (
            &other_key,
            &good.encapsulated_key,
            b"info",
            b"aad",
            &good.tag,
        ),
        (
            &good.private_key,
            &good.encapsulated_key,
            b"other",
            b"aad",
            &good.tag,
        ),
        (
            &good.private_key,
            &good.encapsulated_key,
            b"info",
            b"other",
            &good.tag,
        ),
        (
            &good.private_key,
            &good.encapsulated_key,
            b"info",
            b"aad",
            &other_tag,
        ),
    ];
    for (index, (private_key, encapsulated_key, info, aad, tag)) in cases.into_iter().enumerate() {
        let mut in_out = good.ciphertext;
        assert_eq!(
            open(private_key, encapsulated_key, info, aad, &mut in_out, tag),
            Err(Refused),
            "case {index}"
        );
        // The tag is checked before anything is decrypted.
        assert_eq!(in_out, good.ciphertext, "case {index}");
    }
}

/// Finding F6 and RFC 9180, section 7.1.4: the seven u-coordinates of small order, with bit 255
/// clear and set, give an all-zero shared secret whatever the private key, and are refused as an
/// encapsulated key and as a recipient's.
#[test]
fn every_encoding_of_a_small_order_point_is_refused() {
    let good = sealed();
    for encoding in [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ] {
        for bit_255 in [0, 0x80] {
            let mut point: [u8; PUBLIC_KEY_LEN] = array(&hex(encoding));
            point[31] |= bit_255;
            let parsed = <SuiteKem as Kem>::PublicKey::from_bytes(&point).expect("any 32 bytes");
            // Past the profile's canonical check, the crate itself refuses the point.
            assert!(
                hpke::single_shot_seal_inout_detached_with_rng::<SuiteAead, SuiteKdf, SuiteKem>(
                    &OpModeS::Base,
                    &parsed,
                    b"info",
                    [0; KEY_LEN].as_mut_slice().into(),
                    b"aad",
                    &mut OsGenerator::new(),
                )
                .is_err(),
                "{encoding} {bit_255}"
            );
            let sealed = seal(
                &point,
                b"info",
                b"aad",
                &mut [0; KEY_LEN],
                &mut OsGenerator::new(),
            );
            assert_eq!(sealed, Err(Refused), "{encoding} {bit_255}");
            let mut in_out = good.ciphertext;
            let opened = open(
                &good.private_key,
                &point,
                b"info",
                b"aad",
                &mut in_out,
                &good.tag,
            );
            assert_eq!(opened, Err(Refused), "{encoding} {bit_255}");
        }
    }
}

/// Finding F3: a private key is one key whether its clamped bits are set or not. Both forms have the
/// same public key and open the same seal, so a key stored before `hpke` clamped would still open.
#[test]
fn clamping_a_private_key_changes_nothing_it_does() {
    let good = sealed();
    assert_eq!(good.private_key, clamped(good.private_key));
    let mut unclamped = good.private_key;
    unclamped[0] |= 0b0000_0111;
    unclamped[31] ^= 0b1100_0000;
    assert_eq!(public_key_of(&unclamped), Ok(good.public_key));
    let mut in_out = good.ciphertext;
    open(
        &unclamped,
        &good.encapsulated_key,
        b"info",
        b"aad",
        &mut in_out,
        &good.tag,
    )
    .expect("open");
    assert_eq!(in_out, [0x42; KEY_LEN]);
}

/// Finding F13 and U8: a recipient key that is not canonical, or that is of small order, is refused
/// at the seal.
#[test]
fn a_recipient_key_no_wrap_would_open_with_is_refused() {
    let refuses = |public_key: &[u8; PUBLIC_KEY_LEN]| {
        seal(
            public_key,
            b"info",
            b"aad",
            &mut [0; KEY_LEN],
            &mut OsGenerator::new(),
        ) == Err(Refused)
    };
    let canonical = sealed().public_key;
    assert!(is_canonical(&canonical) && !refuses(&canonical));

    let mut high_bit = canonical;
    high_bit[31] |= 0x80;
    let mut below_prime = FIELD_PRIME_LE;
    below_prime[0] -= 1;
    let mut above_prime = FIELD_PRIME_LE;
    above_prime[0] += 1;
    assert!(is_canonical(&below_prime));
    for public_key in [high_bit, FIELD_PRIME_LE, above_prime, [0xff; 32]] {
        assert!(!is_canonical(&public_key));
        assert!(refuses(&public_key));
    }
    // The points 0 and p - 1 are canonical and of small order: HPKE's zero check refuses them.
    for public_key in [[0; 32], below_prime] {
        assert!(is_canonical(&public_key) && refuses(&public_key));
    }
}

/// The name of the environment variable that makes the test below the child it starts.
const ABORTING_CHILD: &str = "VILICUS_HPKE_ABORTING_CHILD";

/// U3: a draw the system refuses ends the process instead of leaving a buffer unfilled.
#[test]
fn a_failed_generator_aborts() {
    if std::env::var_os(ABORTING_CHILD).is_some() {
        let mut failing = OsGenerator {
            fill: |_| Err(CryptoError::Seal),
        };
        failing.fill_bytes(&mut [0; KEY_LEN]);
        return;
    }
    let child = Command::new(std::env::current_exe().expect("the test binary"))
        .args(["--exact", "hpke_profile::tests::a_failed_generator_aborts"])
        .env(ABORTING_CHILD, "1")
        .output()
        .expect("the child ran");
    assert_eq!(child.status.signal(), Some(libc::SIGABRT), "{child:?}");
}

/// U3: the generator fills the whole buffer from the system, and never the same way twice.
#[test]
fn the_generator_fills_every_draw_anew() {
    let mut draws = [[0_u8; 64]; 2];
    for draw in &mut draws {
        OsGenerator::new().fill_bytes(draw);
        assert!(draw.chunks(16).all(|part| part != [0; 16]));
    }
    assert_ne!(draws[0], draws[1]);
    assert_ne!(OsGenerator::new().next_u64(), OsGenerator::new().next_u64());
    assert_ne!(
        (OsGenerator::new().next_u32(), OsGenerator::new().next_u32()),
        (OsGenerator::new().next_u32(), OsGenerator::new().next_u32())
    );
}

/// Every Rust file of the crate outside its test modules, examples included, comments left out.
fn sources() -> Vec<(PathBuf, String)> {
    fn walk(directory: &Path, found: &mut Vec<(PathBuf, String)>) {
        for entry in fs::read_dir(directory).expect("source directory") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                walk(&path, found);
            } else if path.extension().is_some_and(|extension| extension == "rs")
                && path.file_name().is_some_and(|name| name != "tests.rs")
            {
                let text = fs::read_to_string(&path).expect("source file");
                let code: Vec<&str> = text
                    .lines()
                    .filter(|line| !line.trim_start().starts_with("//"))
                    .collect();
                found.push((path, code.join("\n")));
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    walk(&root.join("src"), &mut found);
    walk(&root.join("examples"), &mut found);
    found
}

/// The paths `code` takes from the crate `name`: every `name::...` that is not the end of a longer
/// path or identifier.
fn paths_from(code: &str, name: &str) -> Vec<String> {
    let start = format!("{name}::");
    code.match_indices(&start)
        .filter(|(index, _)| {
            !code[..*index].ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == ':')
        })
        .map(|(index, _)| {
            code[index..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == ':')
                .collect()
        })
        .collect()
}

/// Every place `code` names the crate `hpke` itself, whatever the syntax: a path, `use hpke as`,
/// `extern crate hpke`. `hpke_profile` is another word, and text between quotes names nothing.
fn names_hpke(code: &str) -> usize {
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    code.match_indices("hpke")
        .filter(|(index, word)| {
            let (before, rest) = (&code[..*index], &code[index + word.len()..]);
            let line = &before[before.rfind('\n').map_or(0, |end| end + 1)..];
            line.matches('"').count().is_multiple_of(2)
                && !before.ends_with(is_word)
                && !rest.starts_with(is_word)
        })
        .count()
}

/// The functions `code` names by a path, called or not: each lowercase last segment after a `::`.
fn functions_by_path(code: &str) -> BTreeSet<&str> {
    code.match_indices("::")
        .filter_map(|(index, colons)| {
            let rest = &code[index + colons.len()..];
            let end = rest.find(|c: char| !c.is_alphanumeric() && c != '_')?;
            let is_last = !rest[end..]
                .strip_prefix("::")
                .is_some_and(|next| next.starts_with(char::is_alphabetic));
            (rest.starts_with(|c: char| c.is_lowercase()) && is_last).then_some(&rest[..end])
        })
        .collect()
}

/// Every function the profile names by a path, of `hpke` or not, so that none is left to judge.
/// The crate's own are the key pair, the public key, the two in-place single-shot calls (U2, U3,
/// U5) and `from_bytes`; a context, which only a function off this list makes, has methods.
const PROFILE_FUNCTIONS: [&str; 10] = [
    "abort",
    "derive_keypair",
    "from_bytes",
    "from_le_bytes",
    "new",
    "os_random",
    "single_shot_open_inout_detached",
    "single_shot_seal_inout_detached_with_rng",
    "sk_to_pk",
    "zeroize",
];

/// Why `profile`, the source of the profile, breaks a usage rule; nothing when it breaks none. It
/// reads text: what a macro would write, or `include!` bring, it does not see.
fn profile_violations(profile: &str) -> Vec<String> {
    let mut violations = Vec::new();
    // The imports bring types and traits of the crate only, under their own names, and no other
    // module gets more than the generator traits from here.
    let (imports, code): (Vec<&str>, Vec<&str>) = profile
        .split_inclusive(';')
        .partition(|statement| statement.contains("use ") && names_hpke(statement) > 0);
    for import in imports {
        let names = import.rsplit("::").next().unwrap_or_default();
        for name in names.split(|c: char| !c.is_alphanumeric() && !"_*".contains(c)) {
            if name.starts_with(|c: char| c.is_lowercase() || c == '*') {
                violations.push(format!("imports {name}"));
            }
        }
        if import.contains("pub") && !import.contains("{CryptoRng, TryCryptoRng, TryRng}") {
            violations.push(format!("exports {import}"));
        }
    }
    let code: String = code
        .into_iter()
        .filter(|statement| !statement.trim_start().starts_with("use crate::"))
        .collect();
    for function in functions_by_path(&code) {
        if !PROFILE_FUNCTIONS.contains(&function) {
            violations.push(format!("uses {function}"));
        }
    }
    for mode in ["OpModeS::", "OpModeR::"] {
        for (index, _) in profile.match_indices(mode) {
            if !profile[index + mode.len()..].starts_with("Base,") {
                violations.push(format!("{mode} without Base"));
            }
        }
    }
    // D131: no object of the crate outlives a call, on the heap or anywhere else.
    for kept in [
        "Box<",
        "Vec<",
        "Rc<",
        "Arc<",
        "static ",
        "thread_local!",
        ".clone()",
    ] {
        if profile.contains(kept) {
            violations.push(format!("holds {kept}"));
        }
    }
    let lines: Vec<&str> = profile.lines().collect();
    for (index, line) in lines.iter().enumerate() {
        let builds_keys = ["derive_key_pair", "public_key_of", "seal", "open"]
            .iter()
            .any(|name| line.starts_with(&format!("pub(crate) fn {name}")));
        if builds_keys && lines[index - 1] != "#[inline(never)]" {
            violations.push(format!("inlinable: {line}"));
        }
    }
    violations
}

/// The file of the profile is the crate's only user of `hpke`, and follows the rules a source can
/// show.
#[test]
fn the_profile_is_the_only_user_of_hpke() {
    let mut profile = None;
    for (path, code) in sources() {
        if path.ends_with("src/hpke_profile.rs") {
            profile = Some(code);
        } else {
            assert_eq!(names_hpke(&code), 0, "{}", path.display());
        }
    }
    for user in [
        "use hpke as h;",
        "use hpke::*;",
        "extern crate hpke;",
        "::hpke::setup_sender()",
    ] {
        assert_eq!(names_hpke(user), 1, "{user}");
    }
    let profile = profile.expect("the profile");
    assert!(names_hpke(&profile) > 4, "the check reads it");
    assert_eq!(profile_violations(&profile), Vec::<String>::new());

    let after = |from: &str, to: &str| {
        let edited = profile.replacen(from, to, 1);
        assert_ne!(edited, profile, "{from} is in the profile");
        profile_violations(&edited)
    };
    for (from, to) in [
        (
            "hpke::single_shot_open_inout_detached",
            "hpke::single_shot_open",
        ),
        (
            "hpke::single_shot_seal_inout_detached_with_rng",
            "hpke::setup_sender_with_rng",
        ),
        (
            "use hpke::{Deserializable,",
            "use hpke::{setup_sender, Deserializable,",
        ),
        (
            "use hpke::{Deserializable,",
            "use hpke::{*, Deserializable,",
        ),
        (
            "use hpke::{Deserializable,",
            "use hpke as h;\nuse hpke::{Deserializable,",
        ),
        (
            "use hpke::{Deserializable,",
            "pub(crate) use hpke::{Deserializable,",
        ),
        ("SuiteKem::derive_keypair(", "SuiteKem::gen_keypair("),
        ("SuiteKem::sk_to_pk(", "SuiteKem::decap("),
        (
            "type SuiteAead",
            "const ENCAP: Encap = <SuiteKem as Kem>::encap_with_rng;\ntype SuiteAead",
        ),
        ("&OpModeS::Base,", "&OpModeS::Psk(bundle),"),
        ("&OpModeR::Base,", "&OpModeR::Auth(sender),"),
        ("#[inline(never)]\n", ""),
        ("type SuiteKem", "static KEPT: Kept = Kept;\ntype SuiteKem"),
        (
            "type SuiteKem",
            "struct Kept(Box<SuiteAead>);\ntype SuiteKem",
        ),
    ] {
        assert!(!after(from, to).is_empty(), "{from} replaced by {to}");
    }
}

/// U1: the crates the manifest names for their `zeroize` feature, those that sit below the line
/// citing that rule, are used by no code of the crate.
#[test]
fn the_feature_only_crates_are_never_named() {
    let manifest = include_str!("../../Cargo.toml");
    let start = manifest.find("# Usage rule U1 of").expect("the U1 lines");
    let feature_only: Vec<String> = manifest[start..]
        .lines()
        .skip_while(|line| line.starts_with('#'))
        .map_while(|line| line.strip_suffix(".workspace = true"))
        .map(|name| name.replace('-', "_"))
        .collect();
    assert!(feature_only.contains(&"aes_gcm".to_string()));
    for (path, code) in sources() {
        for name in &feature_only {
            assert_eq!(
                paths_from(&code, name),
                Vec::<String>::new(),
                "{}",
                path.display()
            );
        }
    }
}
