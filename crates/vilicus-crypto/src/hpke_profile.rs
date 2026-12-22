//! The one HPKE profile of the Core (spine AD-18, RFC 9180): base mode, DHKEM(X25519,
//! HKDF-SHA256), HKDF-SHA256, AES-256-GCM, single-shot only, under the usage rules of
//! `doc/qa/hpke-review-0.15.3.md` section 7, cited here by number.
//!
//! It is the crate's only file that names the `hpke` crate, and its functions fix the suite and the
//! mode, so no caller picks another (U2). The crate's private keys, contexts and AES-GCM objects
//! live in the frames of these functions and in no struct, static or heap buffer, and every one of
//! them runs inside a guarded call of the key memory, whose scrub overwrites those frames (D131):
//! the callers lend them the bytes of locked slots. `the_profile_is_the_only_user_of_hpke` holds
//! the source to this.

use std::convert::Infallible;

use hpke::aead::{Aead, AeadTag, AesGcm256};
use hpke::kdf::{HkdfSha256, Kdf};
use hpke::kem::X25519HkdfSha256;
pub(crate) use hpke::rand_core::{CryptoRng, TryCryptoRng, TryRng};
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};

use crate::error::CryptoError;
use crate::key::KEY_LEN;
use crate::memory;

type SuiteKem = X25519HkdfSha256;
type SuiteKdf = HkdfSha256;
type SuiteAead = AesGcm256;

/// The HPKE identifier of DHKEM(X25519, HKDF-SHA256) (RFC 9180, section 7.1).
pub(crate) const KEM_X25519_HKDF_SHA256: u16 = 0x0020;
/// The HPKE identifier of HKDF-SHA256 (section 7.2).
pub(crate) const KDF_HKDF_SHA256: u16 = 0x0001;
/// The HPKE identifier of AES-256-GCM (section 7.3).
pub(crate) const AEAD_AES_256_GCM: u16 = 0x0002;

// The identifiers the Core stores are those of the suite it computes with.
const _: () = assert!(
    KEM_X25519_HKDF_SHA256 == <SuiteKem as Kem>::KEM_ID
        && KDF_HKDF_SHA256 == <SuiteKdf as Kdf>::KDF_ID
        && AEAD_AES_256_GCM == <SuiteAead as Aead>::AEAD_ID
);

/// Bytes of an X25519 public key and of an encapsulated key, the ephemeral public key.
pub(crate) const PUBLIC_KEY_LEN: usize = 32;
/// Bytes of the AEAD tag.
pub(crate) const TAG_LEN: usize = 16;

/// The X25519 field prime 2^255 - 19, little-endian.
const FIELD_PRIME_LE: [u8; PUBLIC_KEY_LEN] = {
    let mut prime = [0xff; PUBLIC_KEY_LEN];
    prime[0] = 0xed;
    prime[PUBLIC_KEY_LEN - 1] = 0x7f;
    prime
};

/// The one outcome of a failed HPKE operation (U6): the crate's error, which would tell a refused
/// encapsulated key from a refused tag, goes no further than this module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Refused;

/// The generator of the ephemeral key of a seal (U3): `getrandom(2)`, never a seeded generator.
/// `hpke` takes a generator that cannot report a failure, and a seal from an unfilled buffer would
/// repeat its key and nonce, so a failure aborts the process. The crate's own generator, behind its
/// `getrandom` feature, would panic instead, and that feature stays off.
pub(crate) struct OsGenerator {
    /// `memory::os_random`; only the test of the abort gives another.
    fill: fn(&mut [u8]) -> Result<(), CryptoError>,
}

impl OsGenerator {
    pub(crate) fn new() -> Self {
        Self {
            fill: memory::os_random,
        }
    }
}

impl TryRng for OsGenerator {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
        if (self.fill)(out).is_err() {
            std::process::abort();
        }
        Ok(())
    }
}

impl TryCryptoRng for OsGenerator {}

/// Serves the 32 bytes it was given as the one draw of a seal, then panics: how the tests, the
/// oracle of `oracles/hpke` and the key memory harness fix a seal's ephemeral key.
#[cfg(any(test, feature = "testing"))]
pub(crate) struct FixedSeed(Option<[u8; 32]>);

#[cfg(any(test, feature = "testing"))]
impl FixedSeed {
    pub(crate) fn new(seed: [u8; 32]) -> Self {
        Self(Some(seed))
    }

    /// Whether the seed was drawn.
    pub(crate) fn is_drawn(&self) -> bool {
        self.0.is_none()
    }
}

#[cfg(any(test, feature = "testing"))]
impl TryRng for FixedSeed {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        panic!("a seal draws its seed in one call")
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        panic!("a seal draws its seed in one call")
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
        let mut seed = self.0.take().expect("a seal draws one seed");
        out.copy_from_slice(&seed);
        zeroize::Zeroize::zeroize(&mut seed);
        Ok(())
    }
}

#[cfg(any(test, feature = "testing"))]
impl TryCryptoRng for FixedSeed {}

/// Whether `public_key` is the canonical encoding of an X25519 u-coordinate: bit 255 clear and a
/// value below the field prime. HPKE binds the bytes of the recipient's key, and the recipient binds
/// the canonical bytes it computes from its private key, so a seal to any other encoding would
/// never open (finding F13).
pub(crate) fn is_canonical(public_key: &[u8; PUBLIC_KEY_LEN]) -> bool {
    public_key.iter().rev().lt(FIELD_PRIME_LE.iter().rev())
}

/// RFC 9180's `DeriveKeyPair`: writes the private key derived from `ikm` into `private_key`, clamped
/// as section 7.1.2 asks (finding F3), and returns its public key. The input is 32 bytes, never less
/// (U4).
#[inline(never)]
pub(crate) fn derive_key_pair(
    ikm: &[u8; KEY_LEN],
    private_key: &mut [u8; KEY_LEN],
) -> [u8; PUBLIC_KEY_LEN] {
    let (derived, public_key) = SuiteKem::derive_keypair(ikm);
    derived.write_exact(private_key);
    let mut public_key_bytes = [0; PUBLIC_KEY_LEN];
    public_key.write_exact(&mut public_key_bytes);
    public_key_bytes
}

/// The public key of `private_key`.
#[inline(never)]
pub(crate) fn public_key_of(private_key: &[u8; KEY_LEN]) -> Result<[u8; PUBLIC_KEY_LEN], Refused> {
    let private_key =
        <SuiteKem as Kem>::PrivateKey::from_bytes(private_key).map_err(|_| Refused)?;
    let mut public_key = [0; PUBLIC_KEY_LEN];
    SuiteKem::sk_to_pk(&private_key).write_exact(&mut public_key);
    Ok(public_key)
}

/// Seals `in_out` in place to `recipient` under a fresh ephemeral key, the one 32-byte draw from
/// `generator`, and returns the encapsulated key and the tag. `info` must hold a value unique to
/// this seal (U3b). A recipient key that is not canonical, or of small order, is refused.
#[inline(never)]
pub(crate) fn seal<R: CryptoRng>(
    recipient: &[u8; PUBLIC_KEY_LEN],
    info: &[u8],
    additional_data: &[u8],
    in_out: &mut [u8],
    generator: &mut R,
) -> Result<([u8; PUBLIC_KEY_LEN], [u8; TAG_LEN]), Refused> {
    if !is_canonical(recipient) {
        return Err(Refused);
    }
    let recipient = <SuiteKem as Kem>::PublicKey::from_bytes(recipient).map_err(|_| Refused)?;
    let (encapsulated, sealed_tag) =
        hpke::single_shot_seal_inout_detached_with_rng::<SuiteAead, SuiteKdf, SuiteKem>(
            &OpModeS::Base,
            &recipient,
            info,
            in_out.into(),
            additional_data,
            generator,
        )
        .map_err(|_| Refused)?;
    let mut encapsulated_key = [0; PUBLIC_KEY_LEN];
    encapsulated.write_exact(&mut encapsulated_key);
    let mut tag = [0; TAG_LEN];
    sealed_tag.write_exact(&mut tag);
    Ok((encapsulated_key, tag))
}

/// Opens `in_out`, a ciphertext, in place with `private_key` (U5). On a refusal its bytes are
/// unspecified, and the caller wipes them.
#[inline(never)]
pub(crate) fn open(
    private_key: &[u8; KEY_LEN],
    encapsulated_key: &[u8; PUBLIC_KEY_LEN],
    info: &[u8],
    additional_data: &[u8],
    in_out: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), Refused> {
    let private_key =
        <SuiteKem as Kem>::PrivateKey::from_bytes(private_key).map_err(|_| Refused)?;
    let encapsulated_key =
        <SuiteKem as Kem>::EncappedKey::from_bytes(encapsulated_key).map_err(|_| Refused)?;
    let tag = AeadTag::<SuiteAead>::from_bytes(tag).map_err(|_| Refused)?;
    hpke::single_shot_open_inout_detached::<SuiteAead, SuiteKdf, SuiteKem>(
        &OpModeR::Base,
        &private_key,
        &encapsulated_key,
        info,
        in_out.into(),
        additional_data,
        &tag,
    )
    .map_err(|_| Refused)
}

#[cfg(test)]
mod tests;
