//! What a browser hands back from a passkey ceremony, read under bounds (AD-8, FR-10; Story 7.6): the client
//! data, the authenticator data, the attestation object and the key of a credential, as WebAuthn Level 3 writes
//! them.
//!
//! These readers say what the bytes hold. Whether a ceremony is accepted is the Core's to say, which alone has
//! the challenge, the name of the instance and the keys: nothing read here is true before it has checked it.
//!
//! The CBOR of an authenticator is held to the CTAP2 canonical form by a decoder of its own (`cbor`). The client
//! data is JSON that browsers extend as they like, so a member this does not know is passed over, and one it does
//! know may be there once.

use core::fmt;

use serde::Deserialize;

mod cbor;
#[cfg(test)]
mod tests;

use cbor::Item;

use crate::client::base64url;

/// Longest client data read. The members Level 3 names, at the longest name an instance can have, take less
/// than a third of it.
pub const MAX_CLIENT_DATA_LEN: usize = 2048;

/// Longest attestation object read: the longest credential id, the longest key and a signature of that key
/// leave more than a third of it to what an authenticator adds of its own.
pub const MAX_ATTESTATION_OBJECT_LEN: usize = 4096;

/// Longest authenticator data of an assertion read: it has no credential, only what extensions say.
pub const MAX_AUTHENTICATOR_DATA_LEN: usize = 1024;

/// Longest signature of an assertion: that of the longest RSA key.
pub const MAX_SIGNATURE_LEN: usize = MAX_MODULUS_LEN;

/// Shortest credential id Level 3 lets an authenticator make (section 4).
pub const MIN_CREDENTIAL_ID_LEN: usize = 16;

/// Longest credential id Level 3 allows (section 6.5.1).
pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;

/// Bits of the smallest RSA modulus accepted: the library verifies nothing with a smaller one.
const MIN_MODULUS_BITS: usize = 2048;

/// Bytes of it.
const MIN_MODULUS_LEN: usize = MIN_MODULUS_BITS / 8;

/// Bytes of the largest RSA modulus accepted: 4096 bits.
const MAX_MODULUS_LEN: usize = 512;

/// The one public exponent accepted, 65537, big-endian.
pub const RSA_EXPONENT: [u8; 3] = [1, 0, 1];

/// Bytes of a coordinate of P-256.
const COORDINATE_LEN: usize = 32;

/// Bytes of a hash of a relying party's id.
const RP_ID_HASH_LEN: usize = 32;

/// Bytes of the model of an authenticator, which nothing reads: without attestation it is not vouched for.
const AAGUID_LEN: usize = 16;

/// Why bytes of a ceremony are not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unreadable {
    /// Longer than the bound of what it is.
    TooLong,
    /// Shorter than what its form always has.
    TooShort,
    /// Not CBOR in the CTAP2 canonical form.
    Cbor,
    /// The keys of a CBOR map are out of order, or one is there twice.
    KeyOrder,
    /// Bytes follow what is read.
    TrailingBytes,
    /// The client data is not a JSON object with a type, a challenge and an origin, each once.
    ClientData,
    /// The attestation object does not have its three members and no other.
    AttestationObject,
    /// An attestation in a form other than none and self attestation.
    AttestationFormat,
    /// A credential id shorter or longer than Level 3 allows.
    CredentialIdLength,
    /// The key of a credential is for an algorithm that is not in [`Algorithm`].
    Algorithm,
    /// The key of a credential does not have the parameters of its algorithm, or has others.
    Key,
}

impl fmt::Display for Unreadable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::TooLong => "too long",
            Self::TooShort => "too short",
            Self::Cbor => "not CBOR in the CTAP2 canonical form",
            Self::KeyOrder => "a CBOR map with a key out of order or twice",
            Self::TrailingBytes => "bytes after the end",
            Self::ClientData => "not client data",
            Self::AttestationObject => "not an attestation object",
            Self::AttestationFormat => "an attestation in an unsupported form",
            Self::CredentialIdLength => "a credential id of an impossible length",
            Self::Algorithm => "a key of an unsupported algorithm",
            Self::Key => "a key without the parameters of its algorithm",
        })
    }
}

impl std::error::Error for Unreadable {}

/// The signature algorithms a passkey may have, the preferred one first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    /// ECDSA with P-256 and SHA-256, which passkeys have but for those of [`Self::Rs256`].
    Es256,
    /// RSASSA-PKCS1-v1_5 with SHA-256: the keys Windows Hello makes in a TPM.
    Rs256,
}

impl Algorithm {
    /// Every algorithm, in the order a registration offers them.
    pub const ALL: &'static [Self] = &[Self::Es256, Self::Rs256];

    /// Its number in the COSE registry of IANA.
    pub const fn cose_id(self) -> i64 {
        match self {
            Self::Es256 => -7,
            Self::Rs256 => -257,
        }
    }

    fn of_cose_id(id: i64) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|known| known.cose_id() == id)
    }
}

/// The client data of a ceremony: what the browser says it did.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ClientData {
    /// The ceremony: [`Self::CREATE`] or [`Self::GET`].
    #[serde(rename = "type")]
    pub ceremony: String,
    /// The challenge it was given, in base64url without padding.
    pub challenge: String,
    /// The origin of the page that asked.
    pub origin: String,
    /// Whether that page was in a frame of a page of another origin.
    #[serde(rename = "crossOrigin", default)]
    pub is_cross_origin: bool,
    /// The origin of the outermost page, when that page was in a frame of another origin.
    #[serde(rename = "topOrigin", default, deserialize_with = "present")]
    pub top_origin: Option<String>,
}

/// A member that is there has a value: `null` is not one.
fn present<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

impl ClientData {
    /// The type of a registration.
    pub const CREATE: &'static str = "webauthn.create";
    /// The type of an assertion.
    pub const GET: &'static str = "webauthn.get";

    /// Whether the challenge is `challenge`, in the one text it has.
    pub fn has_challenge(&self, challenge: &[u8]) -> bool {
        self.challenge == base64url(challenge)
    }
}

/// The authenticator data: what the authenticator says it did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatorData {
    /// The SHA-256 digest of the id of the relying party it answered.
    pub rp_id_hash: [u8; RP_ID_HASH_LEN],
    /// Somebody was there (UP).
    pub user_present: bool,
    /// The authenticator verified who (UV), with a PIN, a fingerprint or the like.
    pub user_verified: bool,
    /// The credential may be copied to other devices (BE).
    pub backup_eligible: bool,
    /// The credential is copied (BS).
    pub backed_up: bool,
    /// The signature counter: zero in an authenticator that keeps none.
    pub sign_count: u32,
    /// The credential made, which a registration has and an assertion has not.
    pub credential: Option<NewCredential>,
}

/// A credential an authenticator just made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewCredential {
    /// Its id, which the authenticator chose.
    pub id: Vec<u8>,
    /// Its public key.
    pub key: CredentialKey,
}

/// The public key of a credential, with the COSE bytes it was read from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialKey {
    parameters: KeyParameters,
    cose: Vec<u8>,
}

/// The numbers of a public key, by its algorithm. Whether they make a key is for the library that verifies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyParameters {
    /// A point of P-256, by its coordinates.
    Es256 {
        /// The first coordinate, big-endian.
        x: [u8; COORDINATE_LEN],
        /// The second.
        y: [u8; COORDINATE_LEN],
    },
    /// An RSA key whose public exponent is [`RSA_EXPONENT`].
    Rs256 {
        /// The modulus, big-endian, without a leading zero.
        modulus: Vec<u8>,
    },
}

impl CredentialKey {
    /// The numbers of the key.
    pub fn parameters(&self) -> &KeyParameters {
        &self.parameters
    }

    /// The algorithm it is for.
    pub fn algorithm(&self) -> Algorithm {
        match self.parameters {
            KeyParameters::Es256 { .. } => Algorithm::Es256,
            KeyParameters::Rs256 { .. } => Algorithm::Rs256,
        }
    }

    /// The key as COSE writes it, which [`read_credential_key`] reads again.
    pub fn as_cose(&self) -> &[u8] {
        &self.cose
    }
}

/// An attestation object: a new credential, and what vouches for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationObject {
    /// The authenticator data, as the authenticator wrote and signed it.
    pub signed_data: Vec<u8>,
    /// The same, read.
    pub data: AuthenticatorData,
    /// What vouches for it.
    pub statement: AttestationStatement,
}

/// What vouches for a new credential. A registration asks for no attestation, so a browser leaves one of these.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttestationStatement {
    /// Nothing.
    None,
    /// A signature with the key of the credential itself, which a browser may pass on without being asked.
    SelfSigned(Vec<u8>),
}

/// Reads the client data of a ceremony. A leading byte order mark is passed over, as Level 3 has it.
pub fn read_client_data(bytes: &[u8]) -> Result<ClientData, Unreadable> {
    if bytes.len() > MAX_CLIENT_DATA_LEN {
        return Err(Unreadable::TooLong);
    }
    // The JSON reader does not look at the bytes of a member it passes over.
    let text = core::str::from_utf8(bytes).map_err(|_| Unreadable::ClientData)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // A derived reader also takes the members from an array, in order.
    if !text.trim_ascii_start().starts_with('{') {
        return Err(Unreadable::ClientData);
    }
    serde_json::from_str(text).map_err(|_| Unreadable::ClientData)
}

/// Reads the authenticator data of an assertion, or of a registration out of its attestation object.
pub fn read_authenticator_data(bytes: &[u8]) -> Result<AuthenticatorData, Unreadable> {
    if bytes.len() > MAX_AUTHENTICATOR_DATA_LEN {
        return Err(Unreadable::TooLong);
    }
    authenticator_data(bytes)
}

fn authenticator_data(bytes: &[u8]) -> Result<AuthenticatorData, Unreadable> {
    const USER_PRESENT: u8 = 1 << 0;
    const USER_VERIFIED: u8 = 1 << 2;
    const BACKUP_ELIGIBLE: u8 = 1 << 3;
    const BACKED_UP: u8 = 1 << 4;
    const ATTESTED_CREDENTIAL: u8 = 1 << 6;
    const EXTENSIONS: u8 = 1 << 7;

    let (rp_id_hash, rest) = split::<RP_ID_HASH_LEN>(bytes)?;
    let ([flags], rest) = split::<1>(rest)?;
    let (sign_count, mut rest) = split::<4>(rest)?;
    let has = |flag| flags & flag != 0;
    let credential = if has(ATTESTED_CREDENTIAL) {
        let (credential, after) = attested_credential(rest)?;
        rest = after;
        Some(credential)
    } else {
        None
    };
    if has(EXTENSIONS) {
        let (extensions, len) = cbor::read_first(rest)?;
        if !matches!(extensions, Item::Map(_)) {
            return Err(Unreadable::Cbor);
        }
        rest = &rest[len..];
    }
    if !rest.is_empty() {
        return Err(Unreadable::TrailingBytes);
    }
    Ok(AuthenticatorData {
        rp_id_hash,
        user_present: has(USER_PRESENT),
        user_verified: has(USER_VERIFIED),
        backup_eligible: has(BACKUP_ELIGIBLE),
        backed_up: has(BACKED_UP),
        sign_count: u32::from_be_bytes(sign_count),
        credential,
    })
}

fn split<const N: usize>(bytes: &[u8]) -> Result<([u8; N], &[u8]), Unreadable> {
    let (first, rest) = bytes.split_first_chunk().ok_or(Unreadable::TooShort)?;
    Ok((*first, rest))
}

fn attested_credential(bytes: &[u8]) -> Result<(NewCredential, &[u8]), Unreadable> {
    let (_, rest) = split::<AAGUID_LEN>(bytes)?;
    let (id_len, rest) = split::<2>(rest)?;
    let id_len = usize::from(u16::from_be_bytes(id_len));
    if !(MIN_CREDENTIAL_ID_LEN..=MAX_CREDENTIAL_ID_LEN).contains(&id_len) {
        return Err(Unreadable::CredentialIdLength);
    }
    let (id, rest) = rest.split_at_checked(id_len).ok_or(Unreadable::TooShort)?;
    let (key, key_len) = cbor::read_first(rest)?;
    let (cose, rest) = rest.split_at(key_len);
    let credential = NewCredential {
        id: id.to_vec(),
        key: CredentialKey {
            parameters: key_parameters(&key)?,
            cose: cose.to_vec(),
        },
    };
    Ok((credential, rest))
}

/// Reads the key of a credential from its COSE bytes.
pub fn read_credential_key(cose: &[u8]) -> Result<CredentialKey, Unreadable> {
    if cose.len() > MAX_ATTESTATION_OBJECT_LEN {
        return Err(Unreadable::TooLong);
    }
    Ok(CredentialKey {
        parameters: key_parameters(&cbor::read_only(cose)?)?,
        cose: cose.to_vec(),
    })
}

/// The numbers of a COSE key (RFC 9052, RFC 9053 and RFC 8230) that has the parameters its algorithm needs and,
/// as Level 3 has it (section 6.5.1), no other.
fn key_parameters(key: &Item<'_>) -> Result<KeyParameters, Unreadable> {
    const KEY_TYPE: i64 = 1;
    const ALGORITHM: i64 = 3;
    const ELLIPTIC_CURVE_KEY: i64 = 2;
    const RSA_KEY: i64 = 3;
    const P256: i64 = 1;

    let Item::Map(entries) = key else {
        return Err(Unreadable::Key);
    };
    let parameter = |label| {
        entries
            .iter()
            .find_map(|(key, value)| (*key == Item::Integer(label)).then_some(value))
    };
    let Some(Item::Integer(algorithm)) = parameter(ALGORITHM) else {
        return Err(Unreadable::Algorithm);
    };
    match Algorithm::of_cose_id(*algorithm).ok_or(Unreadable::Algorithm)? {
        Algorithm::Es256 => match (
            entries.len(),
            parameter(KEY_TYPE),
            parameter(-1),
            parameter(-2),
            parameter(-3),
        ) {
            (
                5,
                Some(Item::Integer(ELLIPTIC_CURVE_KEY)),
                Some(Item::Integer(P256)),
                Some(Item::Bytes(x)),
                Some(Item::Bytes(y)),
            ) => Ok(KeyParameters::Es256 {
                x: (*x).try_into().map_err(|_| Unreadable::Key)?,
                y: (*y).try_into().map_err(|_| Unreadable::Key)?,
            }),
            _ => Err(Unreadable::Key),
        },
        Algorithm::Rs256 => match (
            entries.len(),
            parameter(KEY_TYPE),
            parameter(-1),
            parameter(-2),
        ) {
            (
                4,
                Some(Item::Integer(RSA_KEY)),
                Some(Item::Bytes(modulus)),
                Some(Item::Bytes(exponent)),
            ) if (MIN_MODULUS_LEN..=MAX_MODULUS_LEN).contains(&modulus.len())
                && modulus[0] != 0
                && modulus.len() * 8 - modulus[0].leading_zeros() as usize >= MIN_MODULUS_BITS
                // A product of two odd primes is odd.
                && modulus[modulus.len() - 1] % 2 == 1
                && *exponent == RSA_EXPONENT.as_slice() =>
            {
                Ok(KeyParameters::Rs256 {
                    modulus: modulus.to_vec(),
                })
            }
            _ => Err(Unreadable::Key),
        },
    }
}

/// Reads an attestation object.
pub fn read_attestation_object(bytes: &[u8]) -> Result<AttestationObject, Unreadable> {
    if bytes.len() > MAX_ATTESTATION_OBJECT_LEN {
        return Err(Unreadable::TooLong);
    }
    let Item::Map(members) = cbor::read_only(bytes)? else {
        return Err(Unreadable::AttestationObject);
    };
    // In the order of the canonical form, which the decoder holds them to.
    let [
        (Item::Text("fmt"), Item::Text(format)),
        (Item::Text("attStmt"), Item::Map(statement)),
        (Item::Text("authData"), Item::Bytes(signed_data)),
    ] = members.as_slice()
    else {
        return Err(Unreadable::AttestationObject);
    };
    let data = authenticator_data(signed_data)?;
    let statement = match (*format, statement.as_slice()) {
        ("none", []) => AttestationStatement::None,
        (
            "packed",
            [
                (Item::Text("alg"), Item::Integer(algorithm)),
                (Item::Text("sig"), Item::Bytes(signature)),
            ],
        ) if data
            .credential
            .as_ref()
            .is_some_and(|credential| credential.key.algorithm().cose_id() == *algorithm) =>
        {
            AttestationStatement::SelfSigned(signature.to_vec())
        }
        _ => return Err(Unreadable::AttestationFormat),
    };
    Ok(AttestationObject {
        signed_data: signed_data.to_vec(),
        data,
        statement,
    })
}
