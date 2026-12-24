//! The temporary certificate of an instance that is not set up yet (spine AD-22, D138; Story 7.1).
//!
//! Until the instance has its own certificate, the household's first administrator opens the setup page by the
//! host's address. The certificate made here lets them check that they reached this host: the Core prints its
//! fingerprint where only the operator reads it. It is self-signed, names the addresses of the host and no
//! host name, since any name in it could be mistaken for that of an instance that is set up, and is kept
//! in memory alone: a Core that starts again makes another.
//!
//! The DER is written here, with no encoder of another crate: one shape of certificate (RFC 5280), every field
//! of which is fixed but the public key, the serial number, the validity and the addresses. The signature is
//! aws-lc-rs's.
//!
//! The private key is a P-256 scalar in a slot of the key pool. It is the one key of this crate whose bytes
//! are lent out ([`SetupCertificate::with_private_key`]): the Gateway ends TLS with it and is another
//! process. It protects the setup page and nothing of the household's.

use std::net::IpAddr;

use vilicus_types::{SHA256_LEN, UtcMillis};

use crate::aws_lc::{self, P256_PUBLIC_KEY_LEN};
use crate::error::CryptoError;
use crate::key::{KEY_LEN, SymmetricKey};

const DAY: i64 = 24 * 60 * 60 * 1000;

/// How long a temporary certificate is valid, from when it is made. `[ASSUMPTION]`.
pub const SETUP_CERTIFICATE_LIFE_MILLIS: i64 = 30 * DAY;

/// How long before it is made its validity begins: the clock of a browser may be late.
const BACKDATED: i64 = DAY;

const SERIAL_LEN: usize = 16;

/// The name of the subject and of the issuer. Not one a client looks up.
const SUBJECT: &[u8] = b"Vilicus setup";

/// The DER before and after the scalar in an RFC 5915 `ECPrivateKey` that names its curve and leaves the
/// public key out.
const EC_PRIVATE_KEY_START: [u8; 7] = [0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
const EC_PRIVATE_KEY_END: [u8; 12] = [
    0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
];
const EC_PRIVATE_KEY_LEN: usize = EC_PRIVATE_KEY_START.len() + KEY_LEN + EC_PRIVATE_KEY_END.len();

/// The object identifiers of a temporary certificate, as DER holds their content.
mod oid {
    pub(super) const ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    pub(super) const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    pub(super) const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    pub(super) const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
    pub(super) const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
    pub(super) const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
    pub(super) const EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
    pub(super) const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
    pub(super) const SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
}

/// DER tags.
mod tag {
    pub(super) const BOOLEAN: u8 = 0x01;
    pub(super) const INTEGER: u8 = 0x02;
    pub(super) const BIT_STRING: u8 = 0x03;
    pub(super) const OCTET_STRING: u8 = 0x04;
    pub(super) const OBJECT_IDENTIFIER: u8 = 0x06;
    pub(super) const UTF8_STRING: u8 = 0x0c;
    pub(super) const UTC_TIME: u8 = 0x17;
    pub(super) const GENERALIZED_TIME: u8 = 0x18;
    pub(super) const SEQUENCE: u8 = 0x30;
    pub(super) const SET: u8 = 0x31;
    /// `iPAddress`, in a `GeneralName`.
    pub(super) const IP_ADDRESS: u8 = 0x87;
    /// `[0]` and `[3]`, explicit.
    pub(super) const VERSION: u8 = 0xa0;
    pub(super) const EXTENSIONS: u8 = 0xa3;
}

/// One DER value: `tag`, the length, then `parts`.
fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let len: usize = parts.iter().map(|part| part.len()).sum();
    let mut value = vec![tag];
    if let Ok(short) = u8::try_from(len)
        && short < 0x80
    {
        value.push(short);
    } else {
        let bytes = len.to_be_bytes();
        let zeroes = bytes.iter().take_while(|byte| **byte == 0).count();
        let bytes = &bytes[zeroes..];
        // At most the 8 bytes of a `usize`.
        value.push(0x80 | bytes.len().to_le_bytes()[0]);
        value.extend_from_slice(bytes);
    }
    for part in parts {
        value.extend_from_slice(part);
    }
    value
}

/// `at` as RFC 5280 (section 4.1.2.5) writes it: `UTCTime` through 2049, `GeneralizedTime` from 2050.
fn time(at: UtcMillis) -> Vec<u8> {
    // `YYYY-MM-DDTHH:MM:SS`, less what is no digit.
    let text = at.to_string();
    let digits: Vec<u8> = text.bytes().take(19).filter(u8::is_ascii_digit).collect();
    if (b"1950".as_slice()..b"2050").contains(&&digits[..4]) {
        der(tag::UTC_TIME, &[&digits[2..], b"Z"])
    } else {
        der(tag::GENERALIZED_TIME, &[&digits, b"Z"])
    }
}

fn extension(id: &[u8], is_critical: bool, value: &[u8]) -> Vec<u8> {
    let critical = if is_critical {
        der(tag::BOOLEAN, &[&[0xff]])
    } else {
        Vec::new()
    };
    der(
        tag::SEQUENCE,
        &[
            &der(tag::OBJECT_IDENTIFIER, &[id]),
            &critical,
            &der(tag::OCTET_STRING, &[value]),
        ],
    )
}

/// What a temporary certificate signs: its `TBSCertificate`.
fn to_be_signed(
    public_key: &[u8; P256_PUBLIC_KEY_LEN],
    serial: &[u8; SERIAL_LEN],
    (not_before, not_after): (UtcMillis, UtcMillis),
    addresses: &[IpAddr],
) -> Vec<u8> {
    let name = der(
        tag::SEQUENCE,
        &[&der(
            tag::SET,
            &[&der(
                tag::SEQUENCE,
                &[
                    &der(tag::OBJECT_IDENTIFIER, &[oid::COMMON_NAME]),
                    &der(tag::UTF8_STRING, &[SUBJECT]),
                ],
            )],
        )],
    );
    let subject_public_key = der(
        tag::SEQUENCE,
        &[
            &der(
                tag::SEQUENCE,
                &[
                    &der(tag::OBJECT_IDENTIFIER, &[oid::EC_PUBLIC_KEY]),
                    &der(tag::OBJECT_IDENTIFIER, &[oid::P256]),
                ],
            ),
            &der(tag::BIT_STRING, &[&[0], public_key]),
        ],
    );
    let alternative_names: Vec<u8> = addresses
        .iter()
        .flat_map(|address| match address {
            IpAddr::V4(address) => der(tag::IP_ADDRESS, &[&address.octets()]),
            IpAddr::V6(address) => der(tag::IP_ADDRESS, &[&address.octets()]),
        })
        .collect();
    let server_auth = der(tag::OBJECT_IDENTIFIER, &[oid::SERVER_AUTH]);
    let extensions = [
        // Not a certificate authority: an empty sequence.
        extension(oid::BASIC_CONSTRAINTS, true, &der(tag::SEQUENCE, &[])),
        // `digitalSignature` alone.
        extension(oid::KEY_USAGE, true, &der(tag::BIT_STRING, &[&[7, 0x80]])),
        extension(
            oid::EXTENDED_KEY_USAGE,
            false,
            &der(tag::SEQUENCE, &[&server_auth]),
        ),
        extension(
            oid::SUBJECT_ALT_NAME,
            false,
            &der(tag::SEQUENCE, &[&alternative_names]),
        ),
    ]
    .concat();
    der(
        tag::SEQUENCE,
        &[
            // Version 3.
            &der(tag::VERSION, &[&der(tag::INTEGER, &[&[2]])]),
            &der(tag::INTEGER, &[serial]),
            &signature_algorithm(),
            &name,
            &der(tag::SEQUENCE, &[&time(not_before), &time(not_after)]),
            &name,
            &subject_public_key,
            &der(tag::EXTENSIONS, &[&der(tag::SEQUENCE, &[&extensions])]),
        ],
    )
}

fn signature_algorithm() -> Vec<u8> {
    der(
        tag::SEQUENCE,
        &[&der(tag::OBJECT_IDENTIFIER, &[oid::ECDSA_WITH_SHA256])],
    )
}

/// The RFC 5915 form of `scalar`, on the stack of a guarded call.
fn ec_private_key(scalar: &[u8; KEY_LEN]) -> [u8; EC_PRIVATE_KEY_LEN] {
    let mut encoded = [0; EC_PRIVATE_KEY_LEN];
    let (start, rest) = encoded.split_at_mut(EC_PRIVATE_KEY_START.len());
    let (key, end) = rest.split_at_mut(KEY_LEN);
    start.copy_from_slice(&EC_PRIVATE_KEY_START);
    key.copy_from_slice(scalar);
    end.copy_from_slice(&EC_PRIVATE_KEY_END);
    encoded
}

/// A temporary certificate and its private key. Neither `Clone` nor `Debug`: the key is wiped as it is dropped.
///
/// ```
/// # vilicus_crypto::harden_process()?;
/// # vilicus_crypto::lock_key_memory()?;
/// use vilicus_crypto::SetupCertificate;
/// use vilicus_types::UtcMillis;
///
/// let now = UtcMillis::parse_rfc3339("2026-12-24T10:00:00Z").expect("a date");
/// let made = SetupCertificate::issue(&["192.0.2.10".parse().expect("an address")], now)?;
/// assert_eq!(made.fingerprint(), vilicus_crypto::sha256(made.certificate()));
/// assert!(made.is_valid_for_a_day(now));
/// # Ok::<(), vilicus_crypto::CryptoError>(())
/// ```
pub struct SetupCertificate {
    key: SymmetricKey,
    certificate: Vec<u8>,
    not_after: UtcMillis,
}

impl SetupCertificate {
    /// A new key and its certificate, made `now` for `addresses`, valid for
    /// [`SETUP_CERTIFICATE_LIFE_MILLIS`].
    pub fn issue(addresses: &[IpAddr], now: UtcMillis) -> Result<Self, CryptoError> {
        let mut serial = [0; SERIAL_LEN];
        aws_lc::fill_random(&mut serial).map_err(|_| CryptoError::Random)?;
        // Positive, and as long whatever was drawn.
        serial[0] = serial[0] & 0x7f | 0x40;
        // 32 random bytes are no P-256 scalar once in about 2^32: the caller then tries again.
        Self::with_key(SymmetricKey::generate()?, &serial, addresses, now)
    }

    fn with_key(
        key: SymmetricKey,
        serial: &[u8; SERIAL_LEN],
        addresses: &[IpAddr],
        now: UtcMillis,
    ) -> Result<Self, CryptoError> {
        let after = |millis: i64| {
            UtcMillis::from_millis(now.as_millis().saturating_add(millis))
                .map_err(|_| CryptoError::CreationTime)
        };
        let (not_before, not_after) = (after(-BACKDATED)?, after(SETUP_CERTIFICATE_LIFE_MILLIS)?);
        let public_key = key
            .slot()
            .with_key(|scalar| aws_lc::p256_public_key(&ec_private_key(scalar)))?
            .map_err(|_| CryptoError::Derive)?;
        let signed = to_be_signed(&public_key, serial, (not_before, not_after), addresses);
        let signature = key
            .slot()
            .with_key(|scalar| aws_lc::sign_p256_sha256(&ec_private_key(scalar), &signed))?
            .map_err(|_| CryptoError::Sign)?;
        let certificate = der(
            tag::SEQUENCE,
            &[
                &signed,
                &signature_algorithm(),
                &der(tag::BIT_STRING, &[&[0], &signature]),
            ],
        );
        Ok(Self {
            key,
            certificate,
            not_after,
        })
    }

    /// The certificate, in DER.
    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    /// The SHA-256 digest of the certificate, which browsers show.
    pub fn fingerprint(&self) -> [u8; SHA256_LEN] {
        aws_lc::sha256(&self.certificate)
    }

    /// Whether it is still valid a day after `now`, and already valid `now`.
    pub fn is_valid_for_a_day(&self, now: UtcMillis) -> bool {
        let until = self.not_after.as_millis();
        let since = until - SETUP_CERTIFICATE_LIFE_MILLIS - BACKDATED;
        (since..until - DAY).contains(&now.as_millis())
    }

    /// Lends the private key to `operation`, as an RFC 5915 `ECPrivateKey` in DER, under the guard of a key
    /// operation: what `operation` copies elsewhere is its own to answer for.
    pub fn with_private_key<R>(
        &self,
        operation: impl FnOnce(&[u8]) -> R,
    ) -> Result<R, CryptoError> {
        Ok(self
            .key
            .slot()
            .with_key(|scalar| operation(&ec_private_key(scalar)))?)
    }

    /// One whose key the key memory harness planted.
    #[cfg(feature = "testing")]
    pub(crate) fn planted(
        key: SymmetricKey,
        addresses: &[IpAddr],
        now: UtcMillis,
    ) -> Result<Self, CryptoError> {
        Self::with_key(key, &[0x40; SERIAL_LEN], addresses, now)
    }
}

#[cfg(test)]
mod tests;
