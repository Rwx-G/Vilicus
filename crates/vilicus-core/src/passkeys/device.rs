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

/// A device that just signed a nonce of the Core: what a session is opened for. Only [`bound`] gives one.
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
