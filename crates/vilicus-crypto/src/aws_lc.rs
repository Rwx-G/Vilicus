//! Every call this crate makes into aws-lc-rs, the source of its primitives (AD-18, D28).
//!
//! A live aws-lc-rs key object keeps a copy of what it was built from in heap memory that the
//! Core neither wipes nor locks: the AEAD key and its GHASH key, the HKDF input (Story 1.10,
//! `*-asis-key-object-on-unlocked-heap`). So each function here is lent the key bytes, builds
//! the objects it needs, runs one operation and drops them before it returns, and is never
//! inlined into its caller (D131). No signature names an aws-lc-rs key object, so none can
//! outlive its operation; `key_objects_live_for_one_operation` in `tests.rs` holds this file to
//! that shape, and no other source file of the crate names aws-lc-rs. That test reads the text
//! of the file: it refuses the ways out it knows (renames, re-exports, statics, `impl` and `dyn`
//! signatures, generic functions), and review covers the others.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::error::Unspecified;
use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
use aws_lc_rs::hmac::{Context, HMAC_SHA256, Key};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED, EcdsaKeyPair,
    KeyPair, ParsedPublicKey, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents,
    UnparsedPublicKey,
};
use aws_lc_rs::{aead, constant_time, digest, rand};
use vilicus_types::SHA256_LEN;

use crate::KEY_LEN;

/// Bytes of an AES-256-GCM nonce: 96 bits.
pub(crate) const NONCE_LEN: usize = aead::NONCE_LEN;

/// Bytes of an AES-256-GCM tag: 128 bits.
pub(crate) const TAG_LEN: usize = aead::MAX_TAG_LEN;

/// Bytes of an HMAC-SHA-256 tag: 256 bits.
pub(crate) const HMAC_SHA256_LEN: usize = digest::SHA256_OUTPUT_LEN;

/// Bytes of a P-256 public key: an uncompressed point.
pub(crate) const P256_PUBLIC_KEY_LEN: usize = 65;

/// Bytes of a P-256 signature in its fixed form.
pub(crate) const P256_FIXED_SIGNATURE_LEN: usize = 64;

#[cfg(test)]
mod tests;

/// The SHA-256 digest of `data`.
#[inline(never)]
pub(crate) fn sha256(data: &[u8]) -> [u8; SHA256_LEN] {
    let digest = digest::digest(&digest::SHA256, data);
    let mut bytes = [0; SHA256_LEN];
    bytes.copy_from_slice(digest.as_ref());
    bytes
}

/// Fills `out` from the CSPRNG of aws-lc-rs.
#[inline(never)]
pub(crate) fn fill_random(out: &mut [u8]) -> Result<(), Unspecified> {
    rand::fill(out)
}

/// Whether `left` and `right` hold the same bytes, compared in constant time.
#[inline(never)]
pub(crate) fn equal(left: &[u8], right: &[u8]) -> bool {
    constant_time::verify_slices_are_equal(left, right).is_ok()
}

/// Seals `in_out` in place with AES-256-GCM under `key`, `nonce` and the additional data `aad`,
/// and returns the tag.
#[inline(never)]
pub(crate) fn seal_aes_256_gcm(
    key: &[u8; KEY_LEN],
    nonce: [u8; NONCE_LEN],
    aad: &[u8],
    in_out: &mut [u8],
) -> Result<[u8; TAG_LEN], Unspecified> {
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key)?);
    let tag = key.seal_in_place_separate_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        in_out,
    )?;
    let mut bytes = [0; TAG_LEN];
    bytes.copy_from_slice(tag.as_ref());
    Ok(bytes)
}

/// Opens `ciphertext` and `tag` with AES-256-GCM under `key`, `nonce` and the additional data
/// `aad`, writing the plaintext into `out`, which is as long as `ciphertext`. On failure `out`
/// may hold anything, and the caller wipes it.
#[inline(never)]
pub(crate) fn open_aes_256_gcm(
    key: &[u8; KEY_LEN],
    nonce: [u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_LEN],
    out: &mut [u8],
) -> Result<(), Unspecified> {
    let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key)?);
    key.open_separate_gather(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        ciphertext,
        tag,
        out,
    )
}

/// HKDF-SHA-256 of `ikm` with no salt and the concatenation of `info` as its info, into `out`.
#[inline(never)]
pub(crate) fn hkdf_sha256(
    ikm: &[u8],
    info: &[&[u8]],
    out: &mut [u8; KEY_LEN],
) -> Result<(), Unspecified> {
    let prk = Salt::new(HKDF_SHA256, &[]).extract(ikm);
    prk.expand(info, HKDF_SHA256)?.fill(out)
}

/// HMAC-SHA-256 under `key` of the concatenation of `message`, given in parts.
#[inline(never)]
pub(crate) fn hmac_sha256(key: &[u8; KEY_LEN], message: &[&[u8]]) -> [u8; HMAC_SHA256_LEN] {
    let key = Key::new(HMAC_SHA256, key);
    let mut context = Context::with_key(&key);
    for part in message {
        context.update(part);
    }
    let mut tag = [0; HMAC_SHA256_LEN];
    tag.copy_from_slice(context.sign().as_ref());
    tag
}

/// Whether `tag` is the HMAC-SHA-256 under `key` of the concatenation of `message`, compared in
/// constant time.
#[inline(never)]
pub(crate) fn verify_hmac_sha256(
    key: &[u8; KEY_LEN],
    message: &[&[u8]],
    tag: &[u8; HMAC_SHA256_LEN],
) -> Result<(), Unspecified> {
    let key = Key::new(HMAC_SHA256, key);
    let mut context = Context::with_key(&key);
    for part in message {
        context.update(part);
    }
    constant_time::verify_slices_are_equal(context.sign().as_ref(), tag)
}

/// The public key of `private_key`, an RFC 5915 `ECPrivateKey` on P-256. A scalar that is zero, or not below
/// the order of the curve, is refused.
#[inline(never)]
pub(crate) fn p256_public_key(
    private_key: &[u8],
) -> Result<[u8; P256_PUBLIC_KEY_LEN], Unspecified> {
    let key = EcdsaKeyPair::from_private_key_der(&ECDSA_P256_SHA256_ASN1_SIGNING, private_key)
        .map_err(|_| Unspecified)?;
    key.public_key()
        .as_ref()
        .try_into()
        .map_err(|_| Unspecified)
}

/// The ECDSA signature of `message` with P-256 and SHA-256 under `private_key`, an RFC 5915 `ECPrivateKey`:
/// in DER, as X.509 carries it.
#[inline(never)]
pub(crate) fn sign_p256_sha256(private_key: &[u8], message: &[u8]) -> Result<Vec<u8>, Unspecified> {
    let key = EcdsaKeyPair::from_private_key_der(&ECDSA_P256_SHA256_ASN1_SIGNING, private_key)
        .map_err(|_| Unspecified)?;
    let signature = key.sign(&SystemRandom::new(), message)?;
    Ok(signature.as_ref().to_vec())
}

/// Whether `point`, uncompressed, is a public key of P-256: on the curve, with both coordinates in the field.
#[inline(never)]
pub(crate) fn is_p256_public_key(point: &[u8; P256_PUBLIC_KEY_LEN]) -> bool {
    ParsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point).is_ok()
}

/// Whether `signature`, in DER, is one of `message` with ECDSA, P-256 and SHA-256 under the public key `point`.
#[inline(never)]
pub(crate) fn verify_p256_sha256(
    point: &[u8; P256_PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Unspecified> {
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point).verify(message, signature)
}

/// The same for a `signature` that is its two numbers, each of 32 bytes, one after the other.
#[inline(never)]
pub(crate) fn verify_p256_sha256_fixed(
    point: &[u8; P256_PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; P256_FIXED_SIGNATURE_LEN],
) -> Result<(), Unspecified> {
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point).verify(message, signature)
}

/// Whether the library reads an RSA public key in `modulus` and `exponent`, big-endian without a leading zero.
#[inline(never)]
pub(crate) fn is_rsa_public_key(modulus: &[u8], exponent: &[u8]) -> bool {
    RsaPublicKeyComponents {
        n: modulus,
        e: exponent,
    }
    .to_parsed_public_key(&RSA_PKCS1_2048_8192_SHA256)
    .is_ok()
}

/// Whether `signature` is one of `message` with RSASSA-PKCS1-v1_5 and SHA-256 under the public key of `modulus`,
/// of 2048 bits at least, and `exponent`.
#[inline(never)]
pub(crate) fn verify_rsa_pkcs1_sha256(
    modulus: &[u8],
    exponent: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Unspecified> {
    RsaPublicKeyComponents {
        n: modulus,
        e: exponent,
    }
    .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
}
