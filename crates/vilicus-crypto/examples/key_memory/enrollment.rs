//! The enrollment path of Story 4.7: an enrollment token, a household key and a member DEK planted in
//! slots go through every step of AD-36 and D121, from the token to the commitment. The default
//! shape runs the same derivations, MACs and seals on aws-lc-rs directly and keeps every object until
//! the drop. [`CHAIN`] is what both the default shape and the searched patterns are made from.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::hmac;
use vilicus_crypto::{
    ConfirmationKey, ENROLLMENT_TOKEN_LEN, EnrollmentToken, MemberKeyPairs, testing,
};

use crate::material::{
    self, Field, HOUSEHOLD, HOUSEHOLD_VERSION, Material, Pattern, ROOT, ROOT_VERSION, TOKEN,
    member, pattern,
};
use crate::subject::{NONCE, Result, asis_derive, measured, pause, planted_plain};

/// What a derived key is used for, which decides what else of it could be left in memory.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    Mac,
    Seal,
    Statement,
}

/// The keys the path plants, by pattern name: the token fills the start of its field.
const PLANTED: [(&str, Field, usize); 3] = [
    ("token", TOKEN, ENROLLMENT_TOKEN_LEN),
    ("hk", HOUSEHOLD, 32),
    ("dek", ROOT, 32),
];

/// Each derivation of the path: the key, its parent, its label, the version that joins the context
/// and whether the member does, and the use of the key. A parent comes before its children.
type Derived = (
    &'static str,
    &'static str,
    &'static str,
    bool,
    Option<u32>,
    Use,
);
const CHAIN: [Derived; 7] = [
    (
        "enrollment-key",
        "token",
        "vilicus/v1/enroll-auth/",
        true,
        None,
        Use::Mac,
    ),
    (
        "confirmation-key",
        "enrollment-key",
        "vilicus/v1/hk/confirm-key/",
        true,
        None,
        Use::Mac,
    ),
    (
        "enrollment-wrap-key",
        "hk",
        "vilicus/v1/hk/enroll-wrap/",
        true,
        Some(HOUSEHOLD_VERSION),
        Use::Seal,
    ),
    (
        "public-key-mac-key",
        "hk",
        "vilicus/v1/pubkey-mac/",
        true,
        Some(HOUSEHOLD_VERSION),
        Use::Mac,
    ),
    (
        "household-key-digest",
        "hk",
        "vilicus/v1/hk/digest/",
        false,
        Some(HOUSEHOLD_VERSION),
        Use::Statement,
    ),
    (
        "commitment-key",
        "dek",
        "vilicus/v1/dek/hk-commitment-key/",
        true,
        Some(ROOT_VERSION),
        Use::Mac,
    ),
    (
        "member-wrap-key",
        "dek",
        "vilicus/v1/dek/wrap-key/",
        true,
        Some(ROOT_VERSION),
        Use::Seal,
    ),
];

fn info(label: &str, with_member: bool, version: Option<u32>) -> Vec<u8> {
    let member = member().to_bytes();
    let version = version.map(u32::to_be_bytes);
    let mut parts: Vec<&[u8]> = Vec::new();
    if with_member {
        parts.push(&member);
    }
    parts.extend(version.as_ref().map(<[u8; 4]>::as_slice));
    material::hkdf_info(label, &parts)
}

/// The keys the product shape holds while live.
pub const HELD: [&str; 4] = ["token", "hk", "dek", "confirmation-key"];

/// Every planted and derived key of the path, the intermediates of each derivation, and the MAC
/// states or GHASH key each derived key gives.
pub fn patterns(material: &Material) -> io::Result<Vec<Pattern>> {
    let mut keys: Vec<(&str, Vec<u8>)> = PLANTED
        .iter()
        .map(|(name, field, len)| (*name, material.get(*field)[..*len].to_vec()))
        .collect();
    let mut patterns = Vec::new();
    for (name, parent, label, with_member, version, used) in CHAIN {
        let ikm = keys
            .iter()
            .find(|(known, _)| *known == parent)
            .map(|(_, key)| key.clone())
            .ok_or_else(|| io::Error::other(format!("{parent} comes after {name}")))?;
        let (_, key) =
            asis_derive(&ikm, &info(label, with_member, version)).map_err(material::other)?;
        match used {
            Use::Mac => patterns.extend(material::hmac_state_patterns(name, &key)),
            Use::Seal => {
                let key: [u8; 32] = key.as_slice().try_into().map_err(material::other)?;
                patterns.extend(material::aead_key(name, &key)?.split_off(1));
            }
            Use::Statement => {}
        }
        keys.push((name, key));
    }
    for (parent, key) in &keys {
        if CHAIN.iter().any(|(_, of, ..)| of == parent) {
            patterns.extend(material::hkdf_intermediates(parent, key));
        }
    }
    patterns.extend(keys.iter().map(|(name, key)| pattern(*name, key)));
    Ok(patterns)
}

/// The token of the material, read through a buffer the crate wipes.
fn token(file: &File) -> Result<EnrollmentToken> {
    let mut typed = [0; ENROLLMENT_TOKEN_LEN];
    file.read_exact_at(&mut typed, TOKEN.0)?;
    Ok(measured("read-token", || {
        EnrollmentToken::read(&mut typed)
    })?)
}

pub fn run(file: &File, core: bool) -> Result<()> {
    if core {
        product(file)?;
    } else {
        default_shape(file)?;
    }
    pause("DROPPED");
    Ok(())
}

fn product(file: &File) -> Result<()> {
    let at = material::wrap_identity().0;
    let hk = testing::household_key_from_file(file, HOUSEHOLD.0, HOUSEHOLD_VERSION)?;
    let dek = testing::member_dek_from_file(file, ROOT.0, member(), ROOT_VERSION)?;
    let key_pairs = measured("generate-key-pairs", || MemberKeyPairs::generate(member()))?;
    let public_keys = key_pairs.public_keys()?;
    let planted = token(file)?;
    let prepared = measured("prepare-enrollment", || {
        testing::prepare_enrollment_with(&hk, planted, member(), at)
    })?;
    let redeemed = measured("redeem-token", || {
        token(file)?
            .redeem(&prepared.token_check, &key_pairs, &dek, at)
            .map_err(Box::<dyn std::error::Error>::from)
    })?;
    let private_keys = measured("wrap-key-pairs", || key_pairs.wrap(&dek, at))?;
    measured("unwrap-key-pairs", || {
        MemberKeyPairs::unwrap(&private_keys, &dek)
    })?;
    let admitted = measured("admit", || {
        hk.admit(
            &public_keys,
            &prepared.enrollment_key,
            &redeemed.enrollment_tag,
            at,
        )
    })?;
    let open = || {
        key_pairs
            .member_key()
            .open_household_key(&admitted.household_key, &admitted.permanent_mac)
    };
    let k_conf = measured("unwrap-confirmation-key", || {
        ConfirmationKey::unwrap(&redeemed.confirmation_key, &dek)
    })?;
    let first = open()?;
    let received = measured("confirm-first-receipt", || {
        first.confirm_first_receipt(&k_conf, &admitted.confirmation_tag)
    })?;
    let commitment = measured("commit", || dek.commit_household_key(&received))?;
    let later = open()?;
    measured("confirm-commitment", || {
        later.confirm_commitment(&dek, &commitment)
    })?;
    pause("LIVE");
    drop((hk, dek, key_pairs, prepared, k_conf, received));
    Ok(())
}

fn default_shape(file: &File) -> Result<()> {
    let mut planted = Vec::new();
    for (name, field, len) in PLANTED {
        planted.push((name, planted_plain(file, field, name)?, len));
    }
    let mut prks = Vec::new();
    let mut keys: Vec<(&str, Vec<u8>)> = Vec::new();
    let mut macs = Vec::new();
    let mut seals = Vec::new();
    for (name, parent, label, with_member, version, used) in CHAIN {
        let info = info(label, with_member, version);
        let ikm = planted
            .iter()
            .map(|(known, heap, len)| (*known, &heap[32..32 + len]))
            .chain(keys.iter().map(|(known, key)| (*known, key.as_slice())))
            .find(|(known, _)| *known == parent)
            .map(|(_, key)| key)
            .ok_or("a parent comes after its child")?;
        let (prk, key) = asis_derive(ikm, &info)?;
        match used {
            Use::Mac => {
                let mac = hmac::Key::new(hmac::HMAC_SHA256, &key);
                std::hint::black_box(hmac::sign(&mac, &info));
                macs.push(mac);
            }
            Use::Seal => {
                let seal =
                    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).map_err(material::other)?);
                let mut sealed = key.clone();
                let tag = seal
                    .seal_in_place_separate_tag(
                        Nonce::assume_unique_for_key(NONCE),
                        Aad::empty(),
                        &mut sealed,
                    )
                    .map_err(material::other)?;
                seals.push((seal, sealed, tag));
            }
            Use::Statement => {}
        }
        prks.push(prk);
        keys.push((name, key));
    }
    pause("LIVE");
    drop((planted, prks, keys, macs, seals));
    Ok(())
}
