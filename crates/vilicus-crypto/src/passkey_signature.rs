//! The signatures of passkeys (Story 7.6, FR-10): whether one was made with the private key of a credential.
//!
//! Nothing here is secret: a public key, what was signed and a signature. A valid signature of ECDSA has a
//! second form that is valid as well, so no signature is ever taken for the name of what it signs.

use core::fmt;

use crate::aws_lc;

/// Bytes of a coordinate of P-256.
const COORDINATE_LEN: usize = 32;

/// The public key of a passkey, lent for one verification.
#[derive(Clone, Copy, Debug)]
pub enum PasskeyPublicKey<'a> {
    /// ECDSA with P-256 and SHA-256, its signature in DER: ES256 of WebAuthn.
    P256 {
        /// The first coordinate of the point, big-endian.
        x: &'a [u8; COORDINATE_LEN],
        /// The second.
        y: &'a [u8; COORDINATE_LEN],
    },
    /// RSASSA-PKCS1-v1_5 with SHA-256, of a modulus of 2048 bits at least: RS256 of WebAuthn.
    Rsa {
        /// The modulus, big-endian, without a leading zero.
        modulus: &'a [u8],
        /// The public exponent, written the same way.
        exponent: &'a [u8],
    },
}

/// A signature that the key did not make, or a key that is none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidSignature;

impl fmt::Display for InvalidSignature {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("not a signature of this key")
    }
}

impl std::error::Error for InvalidSignature {}

impl PasskeyPublicKey<'_> {
    /// Whether the library takes it for a key: a point that is on the curve, or two numbers of RSA it reads. It
    /// looks at those of RSA themselves, such as the size of the modulus, when it verifies.
    #[must_use]
    pub fn is_a_key(&self) -> bool {
        match self {
            Self::P256 { x, y } => aws_lc::is_p256_public_key(&point(x, y)),
            Self::Rsa { modulus, exponent } => aws_lc::is_rsa_public_key(modulus, exponent),
        }
    }

    /// Accepts `signature` when this key made it over exactly `message`.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        match self {
            Self::P256 { x, y } => aws_lc::verify_p256_sha256(&point(x, y), message, signature),
            Self::Rsa { modulus, exponent } => {
                aws_lc::verify_rsa_pkcs1_sha256(modulus, exponent, message, signature)
            }
        }
        .map_err(|_| InvalidSignature)
    }
}

/// The point of these coordinates, uncompressed (SEC 1, section 2.3.3).
fn point(x: &[u8; COORDINATE_LEN], y: &[u8; COORDINATE_LEN]) -> [u8; aws_lc::P256_PUBLIC_KEY_LEN] {
    const UNCOMPRESSED: u8 = 4;
    let mut point = [UNCOMPRESSED; aws_lc::P256_PUBLIC_KEY_LEN];
    point[1..=COORDINATE_LEN].copy_from_slice(x);
    point[1 + COORDINATE_LEN..].copy_from_slice(y);
    point
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::hex;

    /// The key and the signature of RFC 6979, appendix A.2.5, with SHA-256 over `sample`.
    const X: &str = "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6";
    const Y: &str = "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";
    const R: &str = "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716";
    const S: &str = "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8";
    const MESSAGE: &[u8] = b"sample";

    fn coordinates() -> ([u8; 32], [u8; 32]) {
        let of = |text| hex(text).try_into().expect("32 bytes");
        (of(X), of(Y))
    }

    /// Both numbers have their high bit set, so DER gives each a leading zero.
    fn signature() -> Vec<u8> {
        hex(&format!("3046022100{R}022100{S}"))
    }

    #[test]
    fn the_known_signature_is_accepted_for_its_message_and_key_alone() {
        let (x, y) = coordinates();
        let key = PasskeyPublicKey::P256 { x: &x, y: &y };
        assert!(key.is_a_key());
        assert_eq!(key.verify(MESSAGE, &signature()), Ok(()));
        assert_eq!(key.verify(b"test", &signature()), Err(InvalidSignature));
        assert_eq!(key.verify(b"", &signature()), Err(InvalidSignature));
        // The key of the base point, whose private key is 1.
        let of = |text| <[u8; 32]>::try_from(hex(text)).expect("32 bytes");
        let other_x = of("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296");
        let other_y = of("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");
        let other = PasskeyPublicKey::P256 {
            x: &other_x,
            y: &other_y,
        };
        assert!(other.is_a_key());
        assert_eq!(other.verify(MESSAGE, &signature()), Err(InvalidSignature));
    }

    #[test]
    fn a_signature_changed_anywhere_is_refused() {
        let (x, y) = coordinates();
        let key = PasskeyPublicKey::P256 { x: &x, y: &y };
        let signature = signature();
        for bit in 0..signature.len() * 8 {
            let mut changed = signature.clone();
            changed[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(
                key.verify(MESSAGE, &changed),
                Err(InvalidSignature),
                "{bit}"
            );
        }
        for len in 0..signature.len() {
            assert_eq!(
                key.verify(MESSAGE, &signature[..len]),
                Err(InvalidSignature)
            );
        }
    }

    /// DER has one way to write a signature, and the two numbers bare are none.
    #[test]
    fn a_signature_that_is_not_der_is_refused() {
        let (x, y) = coordinates();
        let key = PasskeyPublicKey::P256 { x: &x, y: &y };
        for (case, text) in [
            ("bare numbers", format!("{R}{S}")),
            ("bytes after it", format!("3046022100{R}022100{S}00")),
            (
                "a byte in it after the numbers",
                format!("3047022100{R}022100{S}00"),
            ),
            ("a long length", format!("308146022100{R}022100{S}")),
            ("a zero too many", format!("304702220000{R}022100{S}")),
            ("a negative number", format!("30450220{R}022100{S}")),
            ("two zeros", "3006020100020100".to_owned()),
        ] {
            assert_eq!(
                key.verify(MESSAGE, &hex(&text)),
                Err(InvalidSignature),
                "{case}"
            );
        }
    }

    #[test]
    fn a_point_off_the_curve_is_no_key() {
        let (x, y) = coordinates();
        // The field's prime: a coordinate that is not below it is refused, not reduced.
        let prime = hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
        let prime: [u8; 32] = prime.try_into().expect("32 bytes");
        let mut off = y;
        off[31] ^= 1;
        for (x, y) in [(x, off), (y, x), ([0; 32], [0; 32]), (prime, y), (x, prime)] {
            let key = PasskeyPublicKey::P256 { x: &x, y: &y };
            assert!(!key.is_a_key());
            assert_eq!(key.verify(MESSAGE, &signature()), Err(InvalidSignature));
        }
    }

    /// A signature of OpenSSL 3.5's `dgst -sha256 -sign` with a key of its `genrsa`, over `sample`.
    #[test]
    fn an_rsa_signature_of_another_library_is_accepted_and_no_change_of_it() {
        let modulus = hex(include_str!("passkey_signature/rsa-2048-modulus.hex").trim());
        let signature = hex(include_str!("passkey_signature/rsa-2048-signature.hex").trim());
        let exponent = [1, 0, 1];
        let key = PasskeyPublicKey::Rsa {
            modulus: &modulus,
            exponent: &exponent,
        };
        assert!(key.is_a_key());
        assert_eq!(key.verify(MESSAGE, &signature), Ok(()));
        assert_eq!(key.verify(b"test", &signature), Err(InvalidSignature));
        for byte in 0..signature.len() {
            let mut changed = signature.clone();
            changed[byte] ^= 1;
            assert_eq!(key.verify(MESSAGE, &changed), Err(InvalidSignature));
        }
        assert_eq!(key.verify(MESSAGE, &signature[1..]), Err(InvalidSignature));
        // With the exponent 1, the padded digest of a message is its own signature.
        let digest_info = [
            hex("3031300d060960864801650304020105000420"),
            aws_lc::sha256(MESSAGE).to_vec(),
        ]
        .concat();
        let mut forged = vec![0xff; modulus.len()];
        forged[..2].copy_from_slice(&[0, 1]);
        let start = modulus.len() - digest_info.len();
        forged[start - 1] = 0;
        forged[start..].copy_from_slice(&digest_info);
        let own_message = PasskeyPublicKey::Rsa {
            modulus: &modulus,
            exponent: &[1],
        };
        assert_eq!(own_message.verify(MESSAGE, &forged), Err(InvalidSignature));
    }

    #[test]
    fn numbers_that_are_none_of_rsa_are_no_key() {
        let modulus = hex(include_str!("passkey_signature/rsa-2048-modulus.hex").trim());
        let none: [(&[u8], &[u8]); 3] = [(&[], &[1, 0, 1]), (&modulus, &[]), (&[0], &[1, 0, 1])];
        for (modulus, exponent) in none {
            assert!(!PasskeyPublicKey::Rsa { modulus, exponent }.is_a_key());
        }
    }

    /// Of the same library, with a key that is too short and a signature that is right.
    #[test]
    fn an_rsa_key_of_1024_bits_signs_nothing() {
        let modulus = hex(include_str!("passkey_signature/rsa-1024-modulus.hex").trim());
        let signature = hex(include_str!("passkey_signature/rsa-1024-signature.hex").trim());
        let key = PasskeyPublicKey::Rsa {
            modulus: &modulus,
            exponent: &[1, 0, 1],
        };
        assert_eq!(key.verify(MESSAGE, &signature), Err(InvalidSignature));
    }
}
