//! The two-way cross-test of the Core's HPKE profile (AC2), moved from
//! `spikes/hpke-review/tests/cross_test.rs`: 10 000 random cases per provider.
//!
//! For each case:
//! - the recipient's private key is `DeriveKeyPair` of random bytes on even cases, as a member's key
//!   is made, and raw random bytes on odd ones; both implementations compute the same public key;
//! - the Core seals and hpke-rs opens; hpke-rs, given the same ephemeral seed, seals to the same
//!   bytes;
//! - hpke-rs seals under another seed and the Core opens;
//! - one flipped bit in the ciphertext or tag, then one in the encapsulated key, is refused by both.
//!
//! The spike also compares exported secrets; the Core's profile exports none (`doc/qa/hpke-review-0.15.3.md`, U2).

use hpke_rs::{HpkePrivateKey, HpkePublicKey};
use vilicus_crypto::testing::hpke_buffers;

use crate::cases::{CaseRng, array};
use crate::provider::{Provider, independent, public_key};

const CASES: usize = 10_000;
const TAG_LEN: usize = 16;

struct Case {
    key_input: [u8; 32],
    derived: bool,
    info: Vec<u8>,
    additional_data: Vec<u8>,
    plaintext: Vec<u8>,
    seeds: [[u8; 32]; 2],
    ciphertext_bit: usize,
    encapsulated_key_bit: usize,
}

fn draw(rng: &mut CaseRng, index: usize) -> Case {
    let key_input = rng.array();
    // Short inputs, the empty one included, on a quarter of the cases.
    let mut len = || {
        let high = if rng.between(0, 3) == 0 { 8 } else { 256 };
        rng.between(0, high)
    };
    let (info_len, additional_data_len) = (len(), len());
    // Every tenth case carries 32 bytes, the size of a wrapped key.
    let plaintext_len = if index.is_multiple_of(10) {
        32
    } else {
        rng.between(0, 1500)
    };
    Case {
        key_input,
        derived: index.is_multiple_of(2),
        info: rng.bytes(info_len),
        additional_data: rng.bytes(additional_data_len),
        plaintext: rng.bytes(plaintext_len),
        seeds: [rng.array(), rng.array()],
        ciphertext_bit: rng.between(0, (plaintext_len + TAG_LEN) * 8 - 1),
        encapsulated_key_bit: rng.between(0, 32 * 8 - 1),
    }
}

fn flip(bytes: &[u8], bit: usize) -> Vec<u8> {
    let mut flipped = bytes.to_vec();
    flipped[bit / 8] ^= 1 << (bit % 8);
    flipped
}

#[derive(Default)]
struct Tally {
    opened_by_independent: usize,
    identical: usize,
    opened_by_core: usize,
    refused_by_both: usize,
}

/// The Core's open of a ciphertext followed by its tag.
fn core_open(
    private_key: &[u8; 32],
    encapsulated_key: &[u8],
    case: &Case,
    ciphertext_and_tag: &[u8],
) -> Option<Vec<u8>> {
    let (ciphertext, tag) = ciphertext_and_tag.split_at(ciphertext_and_tag.len() - TAG_LEN);
    let mut in_out = ciphertext.to_vec();
    let sealed = (array(encapsulated_key), array(tag));
    hpke_buffers::open(
        private_key,
        &sealed,
        &case.info,
        &case.additional_data,
        &mut in_out,
    )?;
    Some(in_out)
}

fn run_case<P: Provider>(at: &str, case: &Case, tally: &mut Tally) {
    let (private_key, recipient, independent_private) = if case.derived {
        let (private_key, recipient) = hpke_buffers::derive_key_pair(&case.key_input);
        let pair = independent::<P>(&[])
            .derive_key_pair(&case.key_input)
            .expect("hpke-rs DeriveKeyPair");
        assert_eq!(pair.public_key().as_slice(), recipient, "{at}: pkR");
        (private_key, recipient, pair.into_keys().0)
    } else {
        let recipient = hpke_buffers::public_key_of(&case.key_input).expect("a public key");
        assert_eq!(public_key::<P>(&case.key_input), recipient, "{at}: pkR");
        let independent_private = HpkePrivateKey::new(case.key_input.to_vec());
        (case.key_input, recipient, independent_private)
    };
    let independent_public = HpkePublicKey::new(recipient.to_vec());
    let independent_open = |encapsulated_key: &[u8], ciphertext_and_tag: &[u8]| {
        independent::<P>(&[])
            .open(
                encapsulated_key,
                &independent_private,
                &case.info,
                &case.additional_data,
                ciphertext_and_tag,
                None,
                None,
                None,
            )
            .ok()
    };
    let independent_seal = |seed: &[u8; 32]| {
        independent::<P>(seed)
            .seal(
                &independent_public,
                &case.info,
                &case.additional_data,
                &case.plaintext,
                None,
                None,
                None,
            )
            .unwrap_or_else(|error| panic!("{at}: hpke-rs seal: {error}"))
    };

    let mut in_out = case.plaintext.clone();
    let (encapsulated_key, tag) = hpke_buffers::seal(
        &recipient,
        &case.info,
        &case.additional_data,
        &mut in_out,
        case.seeds[0],
    )
    .unwrap_or_else(|| panic!("{at}: the Core's seal"));
    let sealed = [in_out.as_slice(), &tag].concat();
    assert_eq!(
        independent_open(&encapsulated_key, &sealed).as_ref(),
        Some(&case.plaintext),
        "{at}: hpke-rs opens the Core's seal"
    );
    tally.opened_by_independent += 1;

    assert_eq!(
        independent_seal(&case.seeds[0]),
        (encapsulated_key.to_vec(), sealed.clone()),
        "{at}: the same seed seals to the same bytes"
    );
    tally.identical += 1;

    let (other_encapsulated_key, other_sealed) = independent_seal(&case.seeds[1]);
    assert_eq!(
        core_open(&private_key, &other_encapsulated_key, case, &other_sealed).as_ref(),
        Some(&case.plaintext),
        "{at}: the Core opens hpke-rs's seal"
    );
    tally.opened_by_core += 1;

    for (what, encapsulated_key, sealed) in [
        (
            "ciphertext",
            encapsulated_key.to_vec(),
            flip(&sealed, case.ciphertext_bit),
        ),
        (
            "encapsulated key",
            flip(&encapsulated_key, case.encapsulated_key_bit),
            sealed.clone(),
        ),
    ] {
        assert_eq!(
            core_open(&private_key, &encapsulated_key, case, &sealed),
            None,
            "{at}: the Core accepted a flipped bit in the {what}"
        );
        assert_eq!(
            independent_open(&encapsulated_key, &sealed),
            None,
            "{at}: hpke-rs accepted a flipped bit in the {what}"
        );
        tally.refused_by_both += 1;
    }
}

pub fn run<P: Provider>(seed: u64) -> String {
    let mut rng = CaseRng::new(seed);
    let mut tally = Tally::default();
    for index in 0..CASES {
        let case = draw(&mut rng, index);
        let at = format!("{}, seed {seed:#018x}, case {index}", P::name());
        run_case::<P>(&at, &case, &mut tally);
    }
    format!(
        "{}, seed {seed:#018x}, {CASES} cases; Core to hpke-rs {}, hpke-rs to Core {}, \
         byte-identical seals {}, tampered values refused by both {}",
        P::name(),
        tally.opened_by_independent,
        tally.opened_by_core,
        tally.identical,
        tally.refused_by_both
    )
}
