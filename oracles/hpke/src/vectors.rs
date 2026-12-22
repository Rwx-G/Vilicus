//! The RFC 9180 vector of the suite (AC2): the subset `vilicus-crypto` tests with is the upstream
//! file's, the Core's profile matches it, and so does hpke-rs with each provider, so that the
//! cross-test compares two implementations that each match the published bytes.

use std::fs;

use hpke_rs::{HpkePrivateKey, HpkePublicKey};
use serde_json::Value;
use vilicus_crypto::testing::hpke_buffers;

use crate::cases::{array, hex};
use crate::provider::{Provider, independent};

const SUBSET: &str = include_str!(
    "../../../crates/vilicus-crypto/tests/data/hpke/rfc9180-base-x25519-sha256-aes256gcm.json"
);
/// The environment variable in which `run.sh` gives the path of the upstream file it downloaded, and
/// the file's SHA-256 (`crates/vilicus-crypto/tests/data/hpke/SOURCE.txt`).
const UPSTREAM: &str = "HPKE_UPSTREAM_VECTORS";
const UPSTREAM_SHA256: &str = "61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6";

fn vector() -> Value {
    let all: Value = serde_json::from_str(SUBSET).expect("the subset is JSON");
    let list = all.as_array().expect("a list");
    assert_eq!(list.len(), 1, "one base-mode vector of the suite");
    list[0].clone()
}

fn field(value: &Value, name: &str) -> Vec<u8> {
    hex(value[name]
        .as_str()
        .unwrap_or_else(|| panic!("field {name}")))
}

fn is_of_the_suite(value: &Value) -> bool {
    value["mode"] == 0 && value["kem_id"] == 0x20 && value["kdf_id"] == 1 && value["aead_id"] == 2
}

pub fn subset_is_upstream() -> String {
    let path = std::env::var_os(UPSTREAM).expect("the path of the upstream vectors");
    let bytes = fs::read(path).expect("the upstream vectors");
    assert_eq!(
        vilicus_crypto::sha256(&bytes).to_vec(),
        hex(UPSTREAM_SHA256)
    );
    let upstream: Value = serde_json::from_slice(&bytes).expect("the upstream vectors are JSON");
    let of_the_suite: Vec<Value> = upstream
        .as_array()
        .expect("a list")
        .iter()
        .filter(|value| is_of_the_suite(value))
        .cloned()
        .collect();
    let subset: Value = serde_json::from_str(SUBSET).expect("the subset is JSON");
    assert_eq!(Value::Array(of_the_suite), subset);
    "the subset is the upstream file's entries for the suite, value for value".to_string()
}

pub fn profile_matches() -> String {
    let v = vector();
    let (private_key, public_key) = hpke_buffers::derive_key_pair(&array(&field(&v, "ikmR")));
    // The vector prints the output of `LabeledExpand`, and `SerializePrivateKey` clamps it (RFC 9180,
    // section 7.1.2).
    let mut clamped: [u8; 32] = array(&field(&v, "skRm"));
    clamped[0] &= 0xf8;
    clamped[31] = clamped[31] & 0x7f | 0x40;
    assert_eq!(private_key, clamped);
    assert_eq!(public_key.to_vec(), field(&v, "pkRm"));
    let first = &v["encryptions"][0];
    let (info, aad) = (field(&v, "info"), field(first, "aad"));
    let mut in_out = field(first, "pt");
    let sealed = hpke_buffers::seal(
        &public_key,
        &info,
        &aad,
        &mut in_out,
        array(&field(&v, "ikmE")),
    )
    .expect("the Core's seal");
    assert_eq!(sealed.0.to_vec(), field(&v, "enc"));
    assert_eq!([in_out.as_slice(), &sealed.1].concat(), field(first, "ct"));
    hpke_buffers::open(&private_key, &sealed, &info, &aad, &mut in_out).expect("the Core's open");
    assert_eq!(in_out, field(first, "pt"));
    "the Core's key derivation, single-shot seal and open match the vector".to_string()
}

pub fn independent_matches<P: Provider>() -> String {
    let v = vector();
    let info = field(&v, "info");
    let mut hpke = independent::<P>(&field(&v, "ikmE"));
    let derived = hpke
        .derive_key_pair(&field(&v, "ikmR"))
        .expect("DeriveKeyPair");
    assert_eq!(derived.public_key().as_slice(), field(&v, "pkRm"));
    let (encapsulated_key, mut sender) = hpke
        .setup_sender(
            &HpkePublicKey::new(field(&v, "pkRm")),
            &info,
            None,
            None,
            None,
        )
        .expect("sender");
    assert_eq!(encapsulated_key, field(&v, "enc"));
    let mut receiver = hpke
        .setup_receiver(
            &encapsulated_key,
            &HpkePrivateKey::new(field(&v, "skRm")),
            &info,
            None,
            None,
            None,
        )
        .expect("receiver");
    let messages = v["encryptions"].as_array().expect("encryptions");
    assert!(!messages.is_empty());
    for (sequence, message) in messages.iter().enumerate() {
        let (aad, plaintext, ciphertext) = (
            field(message, "aad"),
            field(message, "pt"),
            field(message, "ct"),
        );
        assert_eq!(
            sender.seal(&aad, &plaintext).expect("seal"),
            ciphertext,
            "message {sequence}"
        );
        assert_eq!(
            receiver.open(&aad, &ciphertext).expect("open"),
            plaintext,
            "message {sequence}"
        );
    }
    format!("{} matches the {} messages", P::name(), messages.len())
}
