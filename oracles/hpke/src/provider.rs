//! hpke-rs with a fixed ephemeral seed, on its RustCrypto and libcrux providers (moved from
//! `spikes/hpke-review/tests/common/mod.rs`).

use std::collections::VecDeque;
use std::convert::Infallible;

use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs::{Hpke, Mode};
use hpke_rs_crypto::HpkeCrypto;
#[cfg(feature = "rustcrypto")]
use hpke_rs_crypto::error::Error;
#[cfg(feature = "rustcrypto")]
use hpke_rs_crypto::types::{SingleStageKdfAlgorithm, TwoStageKdfAlgorithm};
use hpke_rs_libcrux::HpkeLibcrux;
#[cfg(feature = "rustcrypto")]
use hpke_rs_rust_crypto::HpkeRustCrypto;

/// Randomness that serves exactly the bytes it was loaded with, then panics. Both
/// implementations derive the HPKE ephemeral key pair as `DeriveKeyPair(32 random bytes)`, so
/// loading the same 32 bytes into each fixes the same ephemeral key, which is how the RFC 9180
/// vectors (`ikmE`) and the byte-for-byte comparison of the cross-test drive them. It is marked
/// as a cryptographic generator for the crates' trait bounds only, in tests only.
pub struct QueuedBytes(VecDeque<u8>);

impl QueuedBytes {
    pub fn new(bytes: &[u8]) -> Self {
        QueuedBytes(bytes.iter().copied().collect())
    }

    fn serve(&mut self, dst: &mut [u8]) {
        assert!(
            dst.len() <= self.0.len(),
            "implementation drew {} random bytes, {} were queued",
            dst.len(),
            self.0.len()
        );
        for byte in dst.iter_mut() {
            *byte = self.0.pop_front().expect("length checked above");
        }
    }

    fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut bytes = [0; N];
        self.serve(&mut bytes);
        bytes
    }
}

impl hpke_rs_crypto::TryRng for QueuedBytes {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(u32::from_le_bytes(self.array()))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(u64::from_le_bytes(self.array()))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.serve(dst);
        Ok(())
    }
}

impl hpke_rs_crypto::TryCryptoRng for QueuedBytes {}

/// The RustCrypto provider of hpke-rs with its randomness replaced by `QueuedBytes`. Every
/// primitive is delegated unchanged to `HpkeRustCrypto`; only the source of the ephemeral seed
/// differs. The two randomized KEM entry points serve no DH KEM, which draws its seed through
/// `Hpke::random`, so they refuse here.
#[cfg(feature = "rustcrypto")]
#[derive(Debug)]
pub struct SeededRustCrypto;

#[cfg(feature = "rustcrypto")]
impl HpkeCrypto for SeededRustCrypto {
    type HpkePrng = QueuedBytes;

    fn name() -> String {
        format!("{} with queued randomness", HpkeRustCrypto::name())
    }

    fn supports_kdf(alg: KdfAlgorithm) -> Result<(), Error> {
        HpkeRustCrypto::supports_kdf(alg)
    }

    fn supports_kem(alg: KemAlgorithm) -> Result<(), Error> {
        HpkeRustCrypto::supports_kem(alg)
    }

    fn supports_aead(alg: AeadAlgorithm) -> Result<(), Error> {
        HpkeRustCrypto::supports_aead(alg)
    }

    fn kdf_extract(alg: TwoStageKdfAlgorithm, salt: &[u8], ikm: &[u8]) -> Result<Vec<u8>, Error> {
        HpkeRustCrypto::kdf_extract(alg, salt, ikm)
    }

    fn kdf_expand(
        alg: TwoStageKdfAlgorithm,
        prk: &[u8],
        info: &[u8],
        output_size: usize,
    ) -> Result<Vec<u8>, Error> {
        HpkeRustCrypto::kdf_expand(alg, prk, info, output_size)
    }

    fn kdf_derive(alg: SingleStageKdfAlgorithm, ikm: &[u8], l: usize) -> Result<Vec<u8>, Error> {
        HpkeRustCrypto::kdf_derive(alg, ikm, l)
    }

    fn dh(alg: KemAlgorithm, pk: &[u8], sk: &[u8]) -> Result<Vec<u8>, Error> {
        HpkeRustCrypto::dh(alg, pk, sk)
    }

    fn secret_to_public(alg: KemAlgorithm, sk: &[u8]) -> Result<Vec<u8>, Error> {
        HpkeRustCrypto::secret_to_public(alg, sk)
    }

    fn kem_key_gen(
        _alg: KemAlgorithm,
        _prng: &mut Self::HpkePrng,
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        Err(Error::UnsupportedKemOperation)
    }

    fn kem_key_gen_derand(alg: KemAlgorithm, seed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Error> {
        HpkeRustCrypto::kem_key_gen_derand(alg, seed)
    }

    fn kem_encaps(
        _alg: KemAlgorithm,
        _pk_r: &[u8],
        _prng: &mut Self::HpkePrng,
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        Err(Error::UnsupportedKemOperation)
    }

    fn kem_encaps_derand(
        alg: KemAlgorithm,
        pk_r: &[u8],
        randomness: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), Error> {
        HpkeRustCrypto::kem_encaps_derand(alg, pk_r, randomness)
    }

    fn kem_decaps(alg: KemAlgorithm, ct: &[u8], sk_r: &[u8]) -> Result<Vec<u8>, Error> {
        HpkeRustCrypto::kem_decaps(alg, ct, sk_r)
    }

    fn dh_validate_sk(alg: KemAlgorithm, sk: &[u8]) -> Result<Vec<u8>, Error> {
        HpkeRustCrypto::dh_validate_sk(alg, sk)
    }

    fn aead_seal(
        alg: AeadAlgorithm,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        msg: &[u8],
    ) -> Result<Vec<u8>, Error> {
        HpkeRustCrypto::aead_seal(alg, key, nonce, aad, msg)
    }

    fn aead_open(
        alg: AeadAlgorithm,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        msg: &[u8],
    ) -> Result<Vec<u8>, Error> {
        HpkeRustCrypto::aead_open(alg, key, nonce, aad, msg)
    }
}

/// The libcrux provider of hpke-rs, with `QueuedBytes` as its randomness: X25519, AES-GCM,
/// HKDF and SHA-256 from libcrux, outside the dalek and RustCrypto lineage of `hpke`.
pub type SeededLibcrux = HpkeLibcrux<QueuedBytes>;

/// A provider whose ephemeral seed the oracle fixes.
pub trait Provider: HpkeCrypto<HpkePrng = QueuedBytes> + 'static {}

impl<P: HpkeCrypto<HpkePrng = QueuedBytes> + 'static> Provider for P {}

/// An hpke-rs instance on provider `P` for the suite of spine AD-18 in base mode, whose next
/// ephemeral seed is `seed`.
pub fn independent<P: Provider>(seed: &[u8]) -> Hpke<P> {
    Hpke::new_with_rng(
        Mode::Base,
        KemAlgorithm::DhKem25519,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::Aes256Gcm,
        QueuedBytes::new(seed),
    )
}

/// The public key provider `P` computes for a raw private key.
pub fn public_key<P: Provider>(private_key: &[u8]) -> Vec<u8> {
    P::secret_to_public(KemAlgorithm::DhKem25519, private_key).expect("X25519 public key")
}
