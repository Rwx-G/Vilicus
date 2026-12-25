//! The signatures of paired devices (D35, D122; Story 7.7): whether one was made with the private key of a device.
//!
//! WebCrypto gives a public key as an uncompressed point (`exportKey('raw')`) and a signature of ECDSA as its two
//! numbers one after the other, so these are the forms here. Nothing of it is secret. A valid signature has a second
//! form that is valid as well, so none is ever taken for the name of what it signs, nor to tell a repetition by.

use core::fmt;

use crate::aws_lc;
use crate::passkey_signature::InvalidSignature;

/// Bytes of the public key of a device: an uncompressed point of P-256.
pub const DEVICE_KEY_LEN: usize = aws_lc::P256_PUBLIC_KEY_LEN;

/// Bytes of the signature of a device.
pub const DEVICE_SIGNATURE_LEN: usize = aws_lc::P256_FIXED_SIGNATURE_LEN;

/// What an uncompressed point starts with (SEC 1, section 2.3.3).
const UNCOMPRESSED: u8 = 4;

/// The public key of a device, which is on the curve.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DevicePublicKey([u8; DEVICE_KEY_LEN]);

impl DevicePublicKey {
    /// The key of these bytes, if they are one.
    pub fn read(bytes: &[u8]) -> Option<Self> {
        // The library reads the hybrid forms of a point as well, which would be other bytes for the same key.
        let bytes: [u8; DEVICE_KEY_LEN] = bytes.try_into().ok()?;
        (bytes[0] == UNCOMPRESSED && aws_lc::is_p256_public_key(&bytes)).then_some(Self(bytes))
    }

    /// Its bytes.
    pub const fn as_bytes(&self) -> &[u8; DEVICE_KEY_LEN] {
        &self.0
    }

    /// Accepts `signature` when this key made it over exactly `message`, with ECDSA and SHA-256.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        let signature = signature.try_into().map_err(|_| InvalidSignature)?;
        aws_lc::verify_p256_sha256_fixed(&self.0, message, signature).map_err(|_| InvalidSignature)
    }
}

impl fmt::Debug for DevicePublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DevicePublicKey")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::hex;

    /// The key and the signature of RFC 6979, appendix A.2.5, with SHA-256 over `sample`.
    const KEY: &str = "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
                       7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";
    const R: &str = "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716";
    const S: &str = "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8";
    /// The order of the curve without `S`: the second form of the same signature.
    const OTHER_S: &str = "0834e36ad29a83bf2bc9385e491d6099c8fdf9d1ed67aa7ea5f51f93782857a9";
    const MESSAGE: &[u8] = b"sample";

    fn key() -> DevicePublicKey {
        DevicePublicKey::read(&hex(KEY)).expect("a key")
    }

    #[test]
    fn the_known_signature_is_accepted_for_its_message_in_both_of_its_forms() {
        for s in [S, OTHER_S] {
            let signature = hex(&format!("{R}{s}"));
            assert_eq!(key().verify(MESSAGE, &signature), Ok(()));
            assert_eq!(key().verify(b"test", &signature), Err(InvalidSignature));
        }
    }

    #[test]
    fn a_signature_changed_anywhere_or_of_another_length_is_refused() {
        let signature = hex(&format!("{R}{S}"));
        for bit in 0..signature.len() * 8 {
            let mut changed = signature.clone();
            changed[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(
                key().verify(MESSAGE, &changed),
                Err(InvalidSignature),
                "{bit}"
            );
        }
        for len in 0..signature.len() {
            let shorter = &signature[..len];
            assert_eq!(
                key().verify(MESSAGE, shorter),
                Err(InvalidSignature),
                "{len}"
            );
        }
        let longer = [&signature[..], &[0]].concat();
        let in_der = hex(&format!("3046022100{R}022100{S}"));
        let numbers = |r: &str, s: &str| hex(&format!("{r}{s}"));
        let zero = "00".repeat(32);
        for other in [
            longer,
            in_der,
            numbers(&zero, &zero),
            numbers(R, &zero),
            numbers(&zero, S),
        ] {
            assert_eq!(key().verify(MESSAGE, &other), Err(InvalidSignature));
        }
    }

    /// One form of a key is taken, so that one key is never two devices.
    #[test]
    fn what_is_no_uncompressed_point_of_the_curve_is_no_key() {
        let whole = hex(KEY);
        assert_eq!(key().as_bytes()[..], whole);
        let mut off = whole.clone();
        off[64] ^= 1;
        let mut hybrid = whole.clone();
        // Its second coordinate is odd.
        hybrid[0] = 7;
        let compressed = [&[3], &whole[1..33]].concat();
        let longer = [&whole[..], &[0]].concat();
        let shorter = whole[..64].to_vec();
        for other in [
            off,
            hybrid,
            compressed,
            longer,
            shorter,
            vec![0; 65],
            vec![0],
            Vec::new(),
        ] {
            assert_eq!(DevicePublicKey::read(&other), None, "{other:02x?}");
        }
        assert_eq!(format!("{:?}", key()), "DevicePublicKey");
    }
}
