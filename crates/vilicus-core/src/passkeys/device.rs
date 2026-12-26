//! What a paired device signs, verified (AD-21, D122, D184; Story 7.7).
//!
//! The browser holds a key pair whose private half WebCrypto gives to nobody. A session belongs to one device from
//! its first moment ([`Bound`]), and each of its requests is signed by it ([`has_signed`]). The bytes are those of
//! [`vilicus_proto::signed`]. Nothing here keeps state: that a nonce is good once and in time, and that a counter
//! goes up, is for [`super::access`] to see to.

use vilicus_crypto::{DevicePublicKey, sha256};
use vilicus_proto::signed::{
    SESSION_ID_LEN, SignedRequest, possession_bytes, request_bytes, session_bytes,
};
use vilicus_storage::DeviceRow;
use vilicus_types::Id;

/// A device of a member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Device {
    pub(super) id: Id,
    pub(super) member: Id,
    pub(super) key: DevicePublicKey,
}

impl Device {
    /// The device of a row, whose key the Core verified as it stored it.
    pub(super) fn of(row: &DeviceRow) -> Option<Self> {
        Some(Self {
            id: row.id,
            member: row.member,
            key: DevicePublicKey::read(&row.public_key)?,
        })
    }
}

#[cfg(test)]
impl Device {
    /// One of `member`, with a key of its own that nobody signs with.
    pub(super) fn for_tests(member: Id) -> Self {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("a key");
        let key = DevicePublicKey::read(pair.public_key().as_ref()).expect("a key");
        Self {
            id: crate::passkeys::access::tests::new_id(),
            member,
            key,
        }
    }
}

/// A device that just signed what the Core gave it: what a session is opened for. [`bound`] gives one, and [`paired`].
#[derive(Debug)]
pub(super) struct Bound(Device);

impl Bound {
    pub(super) const fn device(&self) -> &Device {
        &self.0
    }

    /// One that signed nothing, for the tests of the sessions.
    #[cfg(test)]
    pub(super) const fn for_tests(device: Device) -> Self {
        Self(device)
    }
}

/// `device`, when `signature` is its own over `nonce`.
pub(super) fn bound(device: Device, nonce: &[u8], signature: &[u8]) -> Option<Bound> {
    let signed = session_bytes(device.id, nonce);
    let verified = device.key.verify(&signed, signature);
    verified.is_ok().then_some(Bound(device))
}

/// The device `id` of `member`, when `proof` shows that whoever sends its `key` holds the private half, as [`new_key`]
/// looks at it: the session of whoever is being enrolled is for it.
pub(super) fn paired(
    (id, member): (Id, Id),
    context: &[u8],
    key: &[u8],
    proof: &[u8],
) -> Option<Bound> {
    let key = new_key(context, key, proof)?;
    Some(Bound(Device { id, member, key }))
}

/// The key of a new device, when `proof` shows that whoever sends it holds its private half, in the pairing of
/// `context`: a key that is seen on its way cannot be registered by who saw it, nor one be registered in a pairing
/// that it was not made for.
pub(super) fn new_key(context: &[u8], key: &[u8], proof: &[u8]) -> Option<DevicePublicKey> {
    let read = DevicePublicKey::read(key)?;
    let verified = read.verify(&possession_bytes(context, key), proof);
    verified.is_ok().then_some(read)
}

/// Whether `key` signed `signed` as it came, in the session of the id `session`.
pub(super) fn has_signed(
    key: &DevicePublicKey,
    session: &[u8; SESSION_ID_LEN],
    signed: &SignedRequest,
) -> bool {
    let hash = sha256(&signed.body);
    let bytes = request_bytes(session, signed.counter, &signed.method, &signed.path, &hash);
    key.verify(&bytes, signed.signature.as_bytes()).is_ok()
}

#[cfg(test)]
mod tests {
    use vilicus_proto::session::SessionSecret;
    use vilicus_proto::signed::{COUNTER_HEADER, RequestSignature, SIGNATURE_HEADER, read_counter};

    use super::*;

    /// The members of the vectors for the clients of other languages, in their order. The file has one on each line.
    fn vectors() -> Vec<(String, String)> {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../vilicus-proto/tests/data/device/signatures.json"
        );
        let file = std::fs::read_to_string(path).expect("the vectors");
        let member = |line: &str| {
            let (name, value) = line.trim().split_once("\": ")?;
            let value = value.trim_end_matches(',').trim_matches('"');
            Some((name.trim_start_matches('"').to_owned(), value.to_owned()))
        };
        file.lines().filter_map(member).collect()
    }

    fn bytes_of(hex: &str) -> Vec<u8> {
        let digits = |at| u8::from_str_radix(&hex[at..at + 2], 16).expect("hexadecimal");
        (0..hex.len()).step_by(2).map(digits).collect()
    }

    /// AC1, AC2 and AC8: signatures that another library made of the bytes of D184 are taken, and one of their hash is
    /// not. The clients are built by that file.
    #[test]
    fn what_another_library_signed_is_taken() {
        let vectors = vectors();
        let of = |name: &str| {
            let named = vectors.iter().filter(|(of, _)| of == name);
            named.map(|(_, value)| bytes_of(value)).collect::<Vec<_>>()
        };
        let text = |name: &str| {
            let named = vectors.iter().filter(|(of, _)| of == name);
            named.map(|(_, value)| value.as_str()).collect::<Vec<_>>()
        };
        let public_key = &of("public_key")[0];
        let session = of("session")[0].as_slice().try_into().expect("an id");
        let [opening_at, possession_at] = [text("counter").len(), text("counter").len() + 1];
        let (made, signatures) = (of("bytes"), of("signature"));
        let key = DevicePublicKey::read(public_key).expect("a key");
        assert!(opening_at > 0);
        for at in 0..opening_at {
            let mut request = SignedRequest {
                session: SessionSecret::from_bytes([0; 16]),
                counter: text("counter")[at].parse().expect("a counter"),
                signature: RequestSignature::from_bytes(
                    signatures[at].as_slice().try_into().expect("64 bytes"),
                ),
                method: text("method")[at].into(),
                path: text("path")[at].into(),
                body: of("body")[at].clone(),
            };
            let hash = sha256(&request.body);
            let (method, path) = (&request.method, &request.path);
            let bytes = request_bytes(&session, request.counter, method, path, &hash);
            assert_eq!(bytes, made[at]);
            assert!(has_signed(&key, &session, &request));
            request.counter -= 1;
            assert!(!has_signed(&key, &session, &request));
        }
        let first = text("counter")[0].parse::<u64>().expect("a counter");
        assert_eq!(read_counter(text(COUNTER_HEADER)[0]), Some(first));
        let sent = RequestSignature::from_text(text(SIGNATURE_HEADER)[0]).expect("a signature");
        assert_eq!(sent.as_bytes().as_slice(), signatures[0]);
        let twice = &of("hashed_twice")[0];
        assert!(key.verify(&sha256(&made[0]), twice).is_ok());
        assert!(key.verify(&made[0], twice).is_err());

        let device = Device {
            id: Id::parse(text("device")[0]).expect("an id"),
            ..Device::for_tests(crate::record::tests_call::ella())
        };
        let nonce = &of("nonce")[0];
        assert_eq!(session_bytes(device.id, nonce), made[opening_at]);
        let signed_by = DevicePublicKey::read(public_key).expect("a key");
        let device = Device {
            key: signed_by,
            ..device
        };
        assert!(bound(device, nonce, &signatures[opening_at]).is_some());

        let context = &of("context")[0];
        assert_eq!(possession_bytes(context, public_key), made[possession_at]);
        assert!(new_key(context, public_key, &signatures[possession_at]).is_some());
    }
}
