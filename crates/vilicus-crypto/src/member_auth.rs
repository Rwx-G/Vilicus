//! The authentication of a member's public keys and of the household key they receive
//! (`doc/key-management.md` section 2, spine AD-36, D74, D119, D121): what a party that writes
//! `wrappers.db` without the household key cannot produce.
//!
//! Each step of a member's enrollment is one call here, given the values it checks and returning the
//! ones it stores, so no caller holds an enrollment authentication key:
//!
//! 1. [`HouseholdKey::prepare_enrollment`], at `member add`: a token, its check, and the enrollment
//!    authentication key wrapped under the household key.
//! 2. [`EnrollmentToken::redeem`], at enrollment: the token checked and spent, the enrollment tag of
//!    the new public keys, and the confirmation key wrapped under the member's DEK.
//! 3. [`HouseholdKey::admit`], at an adult's unlock: the tag verified, then the permanent MAC, the
//!    household key wrap and the confirmation tag.
//! 4. [`UnconfirmedHouseholdKey::confirm_first_receipt`](crate::UnconfirmedHouseholdKey::confirm_first_receipt),
//!    at the member's first unlock, then [`MemberDek::commit_household_key`]; at each later one,
//!    [`UnconfirmedHouseholdKey::confirm_commitment`](crate::UnconfirmedHouseholdKey::confirm_commitment).
//!
//! The first member has no token: [`FoundedHousehold::create`] makes the household key with the values
//! of step 3 and 4 in one call.
//!
//! Every tag is HMAC-SHA-256 and every comparison is in constant time.

use vilicus_types::{Id, UtcMillis};
use zeroize::Zeroize;

use crate::aws_lc::{self, HMAC_SHA256_LEN};
use crate::derive::{Label, derive_key_from_first, info_parts};
use crate::error::{CryptoError, WrapperError};
use crate::hierarchy::sealed::{HoldsKey, Token};
use crate::hierarchy::{
    COMMITMENT_KEY, CONFIRMATION_KEY, Derivation, ENROLLMENT_KEY, ENROLLMENT_TOKEN_CHECK,
    ENROLLMENT_WRAP_KEY, HOUSEHOLD_KEY_DIGEST, HouseholdKey, MEMBER_WRAP_KEY, MemberDek,
    PUBLIC_KEY_MAC_KEY, PartitionRoot, Role, derive_child, wrap_context,
};
use crate::household_wrap::{
    MEMBER_PUBLIC_KEY_LEN, MemberPrivateKey, MemberPublicKey, PublicKeyWrapper, check_version,
};
use crate::key::{KEY_LEN, Slot, SymmetricKey};
use crate::wrapper::{Kdf, KekDerivation, Reader, WrapParams, Wrapper};
use crate::wrapper_set::MAC_HMAC_SHA256;

/// Bytes of an enrollment token: 128 random bits (D74).
pub const ENROLLMENT_TOKEN_LEN: usize = 16;

/// The format version of the stored tags, commitment and token check of this module.
pub const MEMBER_AUTH_VERSION: u16 = 1;

/// The algorithm identifier of a stored token check, HKDF-SHA-256, in the numbering of
/// [`MAC_HMAC_SHA256`], so that no stored tag reads as a check.
const CHECK_HKDF_SHA256: u16 = 0x0002;

/// The start of the message of a confirmation tag (D121).
pub(crate) const CONFIRMATION: Label = crate::label!("vilicus/v1/hk/confirm/");

/// The start of the message of a commitment to the household key (D121).
pub(crate) const COMMITMENT: Label = crate::label!("vilicus/v1/dek/hk-commitment/");

/// The purposes of the wrappers this module makes.
pub(crate) const ENROLLMENT_KEY_WRAP: Label = crate::label!("vilicus/v1/wrap/enrollment-key");
pub(crate) const CONFIRMATION_KEY_WRAP: Label = crate::label!("vilicus/v1/wrap/confirmation-key");
pub(crate) const MEMBER_PRIVATE_KEY_WRAP: Label =
    crate::label!("vilicus/v1/wrap/member-private-key");
pub(crate) const INBOX_PRIVATE_KEY_WRAP: Label = crate::label!("vilicus/v1/wrap/inbox-private-key");

/// The public key of a member's personal inbox. A type of its own, so that it never stands where the
/// key that receives the household key does; its stored form is a [`MemberPublicKey`]'s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InboxPublicKey(MemberPublicKey);

impl InboxPublicKey {
    /// The stored form, as [`MemberPublicKey::to_bytes`] lays it out.
    pub fn to_bytes(&self) -> [u8; MEMBER_PUBLIC_KEY_LEN] {
        self.0.to_bytes()
    }

    /// Reads a stored inbox public key, with the refusals of [`MemberPublicKey::from_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WrapperError> {
        MemberPublicKey::from_bytes(bytes).map(Self)
    }
}

/// The two public keys of one member, which the MACs of AD-36 cover together. They say nothing of who
/// made them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberPublicKeys {
    /// The member.
    pub member: Id,
    /// The key the household key is wrapped to.
    pub member_key: MemberPublicKey,
    /// The key of the member's personal inbox.
    pub inbox_key: InboxPublicKey,
}

impl MemberPublicKeys {
    /// The input of the enrollment tag and of the permanent MAC (D119): the member id and both public
    /// keys as stored, each preceded by its length as a `u16` big-endian. The two MACs have a key
    /// each, so the input carries no label.
    fn mac_input(&self) -> Vec<u8> {
        const KEY_FIELD_LEN: [u8; 2] = (MEMBER_PUBLIC_KEY_LEN as u16).to_be_bytes();
        [
            &16_u16.to_be_bytes()[..],
            &self.member.to_bytes(),
            &KEY_FIELD_LEN,
            &self.member_key.to_bytes(),
            &KEY_FIELD_LEN,
            &self.inbox_key.to_bytes(),
        ]
        .concat()
    }
}

/// The X25519 private key of a member's personal inbox. Not `Clone`, `Debug` or `Display`; its slot is
/// wiped when it is dropped.
pub struct InboxPrivateKey(MemberPrivateKey);

impl HoldsKey for InboxPrivateKey {
    const ROLE: Option<Role> = Some(Role::InboxPrivateKey);

    fn symmetric(&self, token: Token) -> &SymmetricKey {
        self.0.symmetric(token)
    }
}

impl InboxPrivateKey {
    /// The public key of this private key.
    pub fn public_key(&self) -> Result<InboxPublicKey, CryptoError> {
        self.0.public_key().map(InboxPublicKey)
    }
}

/// The key pairs of one member, made by the Core during the enrollment (D74).
pub struct MemberKeyPairs {
    member_key: MemberPrivateKey,
    inbox_key: InboxPrivateKey,
}

/// The two private keys of a member, each wrapped under a key derived from their DEK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedPrivateKeys {
    /// The wrapped [`MemberPrivateKey`].
    pub member_key: Wrapper,
    /// The wrapped [`InboxPrivateKey`].
    pub inbox_key: Wrapper,
}

impl MemberKeyPairs {
    /// New key pairs of `member`.
    pub fn generate(member: Id) -> Result<Self, CryptoError> {
        Ok(Self {
            member_key: MemberPrivateKey::generate(member)?,
            inbox_key: InboxPrivateKey(MemberPrivateKey::generate(member)?),
        })
    }

    /// The member they belong to.
    pub fn member(&self) -> Id {
        self.member_key.member()
    }

    /// The private key that opens the member's household key wraps.
    pub fn member_key(&self) -> &MemberPrivateKey {
        &self.member_key
    }

    /// The private key of the member's personal inbox.
    pub fn inbox_key(&self) -> &InboxPrivateKey {
        &self.inbox_key
    }

    /// Their public keys, computed from the private ones.
    pub fn public_keys(&self) -> Result<MemberPublicKeys, CryptoError> {
        Ok(MemberPublicKeys {
            member: self.member(),
            member_key: self.member_key.public_key()?,
            inbox_key: self.inbox_key.public_key()?,
        })
    }

    /// Wraps both private keys for `dek`'s member, whose they must be.
    pub fn wrap(
        &self,
        dek: &MemberDek,
        created_at: UtcMillis,
    ) -> Result<WrappedPrivateKeys, CryptoError> {
        same_member(self.member(), dek.member())?;
        let wrap = |key: &MemberPrivateKey, purpose| {
            wrap_under_dek(dek, key.symmetric_key(), purpose, created_at)
        };
        Ok(WrappedPrivateKeys {
            member_key: wrap(&self.member_key, MEMBER_PRIVATE_KEY_WRAP)?,
            inbox_key: wrap(&self.inbox_key.0, INBOX_PRIVATE_KEY_WRAP)?,
        })
    }

    /// Opens the private keys `wrapped` for `dek`: a wrapper of another member, DEK version or
    /// purpose, or an edited one, is [`CryptoError::Open`].
    pub fn unwrap(wrapped: &WrappedPrivateKeys, dek: &MemberDek) -> Result<Self, CryptoError> {
        let unwrap = |wrapper, purpose| {
            unwrap_under_dek(dek, wrapper, purpose)
                .map(|key| MemberPrivateKey::from_key(key, dek.member()))
        };
        Ok(Self {
            member_key: unwrap(&wrapped.member_key, MEMBER_PRIVATE_KEY_WRAP)?,
            inbox_key: InboxPrivateKey(unwrap(&wrapped.inbox_key, INBOX_PRIVATE_KEY_WRAP)?),
        })
    }
}

fn same_member(one: Id, other: Id) -> Result<(), CryptoError> {
    if one == other {
        Ok(())
    } else {
        Err(CryptoError::OtherMember)
    }
}

/// The key of `$parent`, a `$parent_type`, under `$derivation`, bound to `$member` and to the
/// parent's version.
macro_rules! derive_for_member {
    ($parent:expr, $parent_type:ty, $derivation:expr, $member:expr) => {
        derive_child!(
            $parent,
            $parent_type,
            $derivation,
            &[
                &$member.to_bytes(),
                &PartitionRoot::version($parent).to_be_bytes()
            ]
        )
    };
}

fn wrap_under_dek(
    dek: &MemberDek,
    key: &SymmetricKey,
    purpose: Label,
    created_at: UtcMillis,
) -> Result<Wrapper, CryptoError> {
    Wrapper::wrap_key(
        &dek.wrapping_key()?,
        key,
        purpose,
        WrapParams::under_a_derived_key(Vec::new(), created_at)?,
        &wrap_context(dek.member(), dek.version()),
    )
}

fn unwrap_under_dek(
    dek: &MemberDek,
    wrapper: &Wrapper,
    purpose: Label,
) -> Result<SymmetricKey, CryptoError> {
    wrapper.unwrap_key(
        &dek.wrapping_key()?,
        purpose,
        &wrap_context(dek.member(), dek.version()),
    )
}

/// The HMAC-SHA-256 tag of `message` under `key`.
fn tag(key: &SymmetricKey, message: &[&[u8]]) -> Result<[u8; HMAC_SHA256_LEN], CryptoError> {
    Ok(key
        .slot()
        .with_key(|key| aws_lc::hmac_sha256(key, message))?)
}

/// Checks `tag` over `message` under `key`, in constant time ([`CryptoError::Mac`]).
fn verify(
    key: &SymmetricKey,
    message: &[&[u8]],
    tag: &[u8; HMAC_SHA256_LEN],
) -> Result<(), CryptoError> {
    key.slot()
        .with_key(|key| aws_lc::verify_hmac_sha256(key, message, tag))?
        .map_err(|_| CryptoError::Mac)
}

fn same_version(stated: u32, household_key: &HouseholdKey) -> Result<(), CryptoError> {
    let held = household_key.version();
    if stated == held {
        Ok(())
    } else {
        Err(CryptoError::HouseholdKeyVersion { stated, held })
    }
}

/// A stored value of this module without a household key version: its format version and algorithm
/// identifier, each a `u16` big-endian, then 32 bytes.
macro_rules! stored_value {
    ($(#[$doc:meta])* $name:ident, $algorithm:expr) => {
        $(#[$doc])*
        ///
        /// Stored as its format version, its algorithm identifier (2 bytes each, big-endian) and 32
        /// bytes.
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $name([u8; HMAC_SHA256_LEN]);

        impl $name {
            /// The stored form.
            pub fn to_bytes(&self) -> Vec<u8> {
                [&stored_header($algorithm)[..], &self.0].concat()
            }

            /// Reads the stored form; another version, algorithm or length is refused.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, WrapperError> {
                let mut reader = Reader(bytes);
                read_header(&mut reader, $algorithm)?;
                let value = reader.array()?;
                reader.end()?;
                Ok(Self(value))
            }
        }
    };
}

/// A stored tag of this module that states the household key version it was made at.
macro_rules! versioned_tag {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        ///
        /// Stored as its format version, its algorithm identifier (2 bytes each), the household key
        /// version (4), all big-endian, and the tag (32).
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $name {
            household_key_version: u32,
            tag: [u8; HMAC_SHA256_LEN],
        }

        impl $name {
            /// The household key version it was made at.
            pub fn household_key_version(&self) -> u32 {
                self.household_key_version
            }

            /// The stored form.
            pub fn to_bytes(&self) -> Vec<u8> {
                [
                    &stored_header(MAC_HMAC_SHA256)[..],
                    &self.household_key_version.to_be_bytes(),
                    &self.tag,
                ]
                .concat()
            }

            /// Reads the stored form; another version, algorithm or length is refused.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, WrapperError> {
                let mut reader = Reader(bytes);
                read_header(&mut reader, MAC_HMAC_SHA256)?;
                let household_key_version = reader.u32()?;
                let tag = reader.array()?;
                reader.end()?;
                Ok(Self {
                    household_key_version,
                    tag,
                })
            }
        }
    };
}

fn stored_header(algorithm: u16) -> [u8; 4] {
    let [v0, v1] = MEMBER_AUTH_VERSION.to_be_bytes();
    let [a0, a1] = algorithm.to_be_bytes();
    [v0, v1, a0, a1]
}

fn read_header(reader: &mut Reader<'_>, algorithm: u16) -> Result<(), WrapperError> {
    check_version(reader.u16()?, MEMBER_AUTH_VERSION)?;
    match reader.u16()? {
        id if id == algorithm => Ok(()),
        id => Err(WrapperError::UnknownMacAlgorithm { id }),
    }
}

stored_value! {
    /// What an enrollment token is checked against: derived from it under a label of its own, so it
    /// gives neither the token nor the enrollment authentication key.
    TokenCheck, CHECK_HKDF_SHA256
}

stored_value! {
    /// The tag of a new member's public keys under the enrollment authentication key.
    EnrollmentTag, MAC_HMAC_SHA256
}

versioned_tag! {
    /// The permanent MAC of a member's public keys, under a key derived from the household key of the
    /// version it states (AD-36). Only [`HouseholdKey::admit`] and [`FoundedHousehold::create`] make
    /// one; one read from storage authenticates nothing until [`HouseholdKey::authenticate`] checks
    /// it.
    PermanentMac
}

versioned_tag! {
    /// What confirms to a member the household key of their first receipt: a tag under a key only the
    /// holder of their enrollment token could derive (D121).
    ConfirmationTag
}

versioned_tag! {
    /// A member's commitment to the household key they confirmed, under a key derived from their DEK:
    /// what every later unlock holds an opened household key to (D121).
    HouseholdKeyCommitment
}

impl PermanentMac {
    /// The tag, the additional data of the household key wrap made next to it.
    pub(crate) fn tag(&self) -> &[u8; HMAC_SHA256_LEN] {
        &self.tag
    }

    #[cfg(test)]
    pub(crate) fn planted(household_key_version: u32, tag: [u8; HMAC_SHA256_LEN]) -> Self {
        Self {
            household_key_version,
            tag,
        }
    }
}

/// An enrollment token (D74): 128 random bits, printed once by `vilicus member add` and typed back by
/// the new member. Its text is the enrollment story's. Not `Clone`, `Debug` or `Display`; its slot is
/// wiped when it is dropped.
pub struct EnrollmentToken {
    // The token fills the start of the slot; the rest stays zero and enters no derivation.
    padded: SymmetricKey,
}

/// The key derived from the token `$token` under `$derivation`, bound to `$member`.
macro_rules! derive_from_token {
    ($token:expr, $derivation:expr, $member:expr) => {{
        const DERIVATION: Derivation = $derivation;
        const {
            assert!(DERIVATION.parent.is(Role::EnrollmentToken));
        };
        derive_key_from_first::<ENROLLMENT_TOKEN_LEN>(
            &$token.padded,
            DERIVATION.label,
            &[&$member.to_bytes()],
        )
    }};
}

impl EnrollmentToken {
    fn generate() -> Result<Self, CryptoError> {
        let mut slot = Slot::new()?;
        slot.with_key_mut(|bytes| aws_lc::fill_random(&mut bytes[..ENROLLMENT_TOKEN_LEN]))?
            .map_err(|_| CryptoError::Random)?;
        Ok(Self {
            padded: SymmetricKey::from_slot(slot),
        })
    }

    /// The token whose bytes a member typed back; `typed` is wiped.
    pub fn read(typed: &mut [u8; ENROLLMENT_TOKEN_LEN]) -> Result<Self, CryptoError> {
        let read = Slot::new().and_then(|mut slot| {
            slot.with_key_mut(|bytes| bytes[..ENROLLMENT_TOKEN_LEN].copy_from_slice(typed))?;
            Ok(Self {
                padded: SymmetricKey::from_slot(slot),
            })
        });
        typed.zeroize();
        read
    }

    /// Lends the token's bytes to `print`, which shows them to the authorizing adult.
    pub fn show<R>(
        &self,
        print: impl FnOnce(&[u8; ENROLLMENT_TOKEN_LEN]) -> R,
    ) -> Result<R, CryptoError> {
        Ok(self
            .padded
            .slot()
            .with_key(|bytes| print(&bytes.as_chunks::<ENROLLMENT_TOKEN_LEN>().0[0]))?)
    }

    fn check(&self, member: Id) -> Result<TokenCheck, CryptoError> {
        let check = derive_from_token!(self, ENROLLMENT_TOKEN_CHECK, member)?;
        Ok(TokenCheck(check.slot().with_key(|bytes| *bytes)?))
    }

    fn enrollment_key(&self, member: Id) -> Result<EnrollmentKey, CryptoError> {
        Ok(EnrollmentKey {
            key: derive_from_token!(self, ENROLLMENT_KEY, member)?,
            member,
        })
    }

    /// Spends the token for the member of `key_pairs` and `dek`: checks it against `check`, in
    /// constant time ([`CryptoError::TokenRefused`]), then tags the new public keys and wraps the
    /// confirmation key under the DEK. The token and the enrollment authentication key are wiped
    /// when this returns; the caller erases the stored check with the write that stores the result,
    /// which is what makes the token single use.
    pub fn redeem(
        self,
        check: &TokenCheck,
        key_pairs: &MemberKeyPairs,
        dek: &MemberDek,
        created_at: UtcMillis,
    ) -> Result<RedeemedToken, CryptoError> {
        let member = key_pairs.member();
        same_member(member, dek.member())?;
        if !aws_lc::equal(&self.check(member)?.0, &check.0) {
            return Err(CryptoError::TokenRefused);
        }
        let enrollment_key = self.enrollment_key(member)?;
        Ok(RedeemedToken {
            enrollment_tag: enrollment_key.tag(&key_pairs.public_keys()?)?,
            confirmation_key: enrollment_key.confirmation_key()?.wrap(dek, created_at)?,
        })
    }
}

/// What [`EnrollmentToken::redeem`] leaves of a token, stored next to the new public keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedeemedToken {
    /// The tag of the new member's public keys.
    pub enrollment_tag: EnrollmentTag,
    /// The confirmation key, wrapped under the member's DEK.
    pub confirmation_key: Wrapper,
}

/// The enrollment authentication key of one member: derived from their token, and held by the Core
/// only while it runs a step of the enrollment.
struct EnrollmentKey {
    key: SymmetricKey,
    member: Id,
}

impl HoldsKey for EnrollmentKey {
    const ROLE: Option<Role> = Some(Role::EnrollmentKey);

    fn symmetric(&self, _: Token) -> &SymmetricKey {
        &self.key
    }
}

impl EnrollmentKey {
    fn tag(&self, public_keys: &MemberPublicKeys) -> Result<EnrollmentTag, CryptoError> {
        tag(&self.key, &[&public_keys.mac_input()]).map(EnrollmentTag)
    }

    fn verify(
        &self,
        public_keys: &MemberPublicKeys,
        enrollment_tag: &EnrollmentTag,
    ) -> Result<(), CryptoError> {
        verify(&self.key, &[&public_keys.mac_input()], &enrollment_tag.0)
    }

    fn confirmation_key(&self) -> Result<ConfirmationKey, CryptoError> {
        Ok(ConfirmationKey {
            key: derive_child!(self, Self, CONFIRMATION_KEY, &[&self.member.to_bytes()])?,
            member: self.member,
        })
    }
}

/// An enrollment authentication key wrapped under a key derived from the household key: a [`Wrapper`]
/// whose key reference is the household key version, a `u32` big-endian, which its additional data
/// binds with the member. The version is read without the household key, so a wrap made before a
/// rotation is told from an edited one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollmentKeyWrap {
    wrapper: Wrapper,
    household_key_version: u32,
}

impl EnrollmentKeyWrap {
    /// The household key version it was made under.
    pub fn household_key_version(&self) -> u32 {
        self.household_key_version
    }

    /// When it was made, at `member add`.
    pub fn created_at(&self) -> UtcMillis {
        self.wrapper.created_at()
    }

    /// The stored form, a [`Wrapper`]'s.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.wrapper.to_bytes()
    }

    /// Reads the stored form: a wrapper whose KEK is derived from a key, and whose reference is one
    /// household key version.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WrapperError> {
        let wrapper = Wrapper::from_bytes(bytes)?;
        if wrapper.kdf() != Kdf::None {
            return Err(WrapperError::UnknownKdf {
                id: wrapper.kdf().id(),
            });
        }
        if wrapper.kek_derivation() != KekDerivation::HkdfSha256 {
            return Err(WrapperError::UnknownKekDerivation {
                id: wrapper.kek_derivation().id(),
            });
        }
        let mut reference = Reader(wrapper.kek_reference());
        let household_key_version = reader_version(&mut reference)?;
        Ok(Self {
            wrapper,
            household_key_version,
        })
    }
}

fn reader_version(reference: &mut Reader<'_>) -> Result<u32, WrapperError> {
    let version = reference.u32()?;
    reference.end()?;
    Ok(version)
}

/// `K_conf` (D121): what a new member confirms their first household key with. Not `Clone`, `Debug`
/// or `Display`; its slot is wiped when it is dropped.
pub struct ConfirmationKey {
    key: SymmetricKey,
    member: Id,
}

impl ConfirmationKey {
    /// Wraps the key under one derived from `dek`, its member's.
    pub fn wrap(&self, dek: &MemberDek, created_at: UtcMillis) -> Result<Wrapper, CryptoError> {
        same_member(self.member, dek.member())?;
        wrap_under_dek(dek, &self.key, CONFIRMATION_KEY_WRAP, created_at)
    }

    /// Opens the confirmation key of `dek`'s member: another member's, or an edited wrapper, is
    /// [`CryptoError::Open`].
    pub fn unwrap(wrapper: &Wrapper, dek: &MemberDek) -> Result<Self, CryptoError> {
        Ok(Self {
            key: unwrap_under_dek(dek, wrapper, CONFIRMATION_KEY_WRAP)?,
            member: dek.member(),
        })
    }

    fn tag(&self, household_key: &HouseholdKey) -> Result<ConfirmationTag, CryptoError> {
        Ok(ConfirmationTag {
            household_key_version: household_key.version(),
            tag: statement(CONFIRMATION, self.member, household_key, |message| {
                tag(&self.key, message)
            })?,
        })
    }

    /// Checks that `confirmation` was made for `household_key` and this key's member.
    pub(crate) fn verify(
        &self,
        household_key: &HouseholdKey,
        confirmation: &ConfirmationTag,
    ) -> Result<(), CryptoError> {
        same_version(confirmation.household_key_version, household_key)?;
        statement(CONFIRMATION, self.member, household_key, |message| {
            verify(&self.key, message, &confirmation.tag)
        })
    }
}

/// Runs `operation` on the statement that `household_key` is `member`'s: `label` and its end byte,
/// then the member id, the household key version and `C(HK)`, each preceded by its length, as in every
/// `info` of the crate (D153).
fn statement<R>(
    label: Label,
    member: Id,
    household_key: &HouseholdKey,
    operation: impl FnOnce(&[&[u8]]) -> Result<R, CryptoError>,
) -> Result<R, CryptoError> {
    let version = household_key.version().to_be_bytes();
    household_key.digest()?.slot().with_key(|digest| {
        let mut lengths = Vec::new();
        operation(&info_parts(
            label,
            &[&member.to_bytes(), &version, digest],
            &mut lengths,
        )?)
    })?
}

impl MemberDek {
    fn wrapping_key(&self) -> Result<SymmetricKey, CryptoError> {
        derive_for_member!(self, Self, MEMBER_WRAP_KEY, self.member())
    }

    fn commitment_key(&self) -> Result<SymmetricKey, CryptoError> {
        derive_for_member!(self, Self, COMMITMENT_KEY, self.member())
    }

    /// This member's commitment to `household_key`, a confirmed one: made at their first receipt, and
    /// again under each new DEK in the write that replaces the old one (D121).
    pub fn commit_household_key(
        &self,
        household_key: &HouseholdKey,
    ) -> Result<HouseholdKeyCommitment, CryptoError> {
        let key = self.commitment_key()?;
        Ok(HouseholdKeyCommitment {
            household_key_version: household_key.version(),
            tag: statement(COMMITMENT, self.member(), household_key, |message| {
                tag(&key, message)
            })?,
        })
    }

    /// Checks that `commitment` is this member's to `household_key`:
    /// [`CryptoError::HouseholdKeyVersion`] for another version, [`CryptoError::Mac`] for another key
    /// or member.
    pub fn verify_commitment(
        &self,
        household_key: &HouseholdKey,
        commitment: &HouseholdKeyCommitment,
    ) -> Result<(), CryptoError> {
        same_version(commitment.household_key_version, household_key)?;
        let key = self.commitment_key()?;
        statement(COMMITMENT, self.member(), household_key, |message| {
            verify(&key, message, &commitment.tag)
        })
    }
}

/// What `vilicus member add` makes for a new member ([`HouseholdKey::prepare_enrollment`]).
pub struct PreparedEnrollment {
    /// The token, shown once.
    pub token: EnrollmentToken,
    /// What the token is checked against.
    pub token_check: TokenCheck,
    /// The enrollment authentication key, wrapped under the household key.
    pub enrollment_key: EnrollmentKeyWrap,
}

/// What a member receives with the household key ([`HouseholdKey::admit`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedMember {
    /// The permanent MAC of their public keys.
    pub permanent_mac: PermanentMac,
    /// The household key wrapped to their member public key, next to that MAC.
    pub household_key: PublicKeyWrapper,
    /// The tag that confirms the household key to them.
    pub confirmation_tag: ConfirmationTag,
}

impl HouseholdKey {
    fn enrollment_wrap_key(&self, member: Id) -> Result<SymmetricKey, CryptoError> {
        derive_for_member!(self, Self, ENROLLMENT_WRAP_KEY, member)
    }

    fn public_key_mac_key(&self, member: Id) -> Result<SymmetricKey, CryptoError> {
        derive_for_member!(self, Self, PUBLIC_KEY_MAC_KEY, member)
    }

    /// `C(HK)`: what a confirmation or a commitment says of this key, which does not give it.
    fn digest(&self) -> Result<SymmetricKey, CryptoError> {
        derive_child!(
            self,
            Self,
            HOUSEHOLD_KEY_DIGEST,
            &[&self.version().to_be_bytes()]
        )
    }

    /// Prepares the enrollment of `member`: a new token, its check, and the enrollment authentication
    /// key it gives, wrapped under this household key.
    pub fn prepare_enrollment(
        &self,
        member: Id,
        created_at: UtcMillis,
    ) -> Result<PreparedEnrollment, CryptoError> {
        self.prepare_enrollment_with(EnrollmentToken::generate()?, member, created_at)
    }

    /// [`prepare_enrollment`](Self::prepare_enrollment) with a given token, for the harness that plants
    /// it.
    pub(crate) fn prepare_enrollment_with(
        &self,
        token: EnrollmentToken,
        member: Id,
        created_at: UtcMillis,
    ) -> Result<PreparedEnrollment, CryptoError> {
        let version = self.version();
        let wrapper = Wrapper::wrap_key(
            &self.enrollment_wrap_key(member)?,
            &token.enrollment_key(member)?.key,
            ENROLLMENT_KEY_WRAP,
            WrapParams::under_a_derived_key(version.to_be_bytes().to_vec(), created_at)?,
            &wrap_context(member, version),
        )?;
        Ok(PreparedEnrollment {
            token_check: token.check(member)?,
            token,
            enrollment_key: EnrollmentKeyWrap {
                wrapper,
                household_key_version: version,
            },
        })
    }

    /// Admits the member of `public_keys`: opens their enrollment authentication key, verifies
    /// `enrollment_tag` over the keys, and only then makes their permanent MAC, wraps this household
    /// key to them and tags it for them.
    ///
    /// [`CryptoError::HouseholdKeyVersion`] for an enrollment prepared under another version, which is
    /// stale and not tampering; [`CryptoError::Open`] for an enrollment key wrap that was edited or is
    /// another member's; [`CryptoError::Mac`] for a public key or a tag that was changed.
    pub fn admit(
        &self,
        public_keys: &MemberPublicKeys,
        enrollment_key: &EnrollmentKeyWrap,
        enrollment_tag: &EnrollmentTag,
        created_at: UtcMillis,
    ) -> Result<AdmittedMember, CryptoError> {
        let member = public_keys.member;
        same_version(enrollment_key.household_key_version, self)?;
        let enrollment_key = EnrollmentKey {
            key: enrollment_key.wrapper.unwrap_key(
                &self.enrollment_wrap_key(member)?,
                ENROLLMENT_KEY_WRAP,
                &wrap_context(member, self.version()),
            )?,
            member,
        };
        enrollment_key.verify(public_keys, enrollment_tag)?;
        let permanent_mac = self.permanent_mac(public_keys)?;
        let household_key = self
            .authenticate(public_keys, &permanent_mac)?
            .wrap_household_key(created_at)?;
        Ok(AdmittedMember {
            permanent_mac,
            household_key,
            confirmation_tag: enrollment_key.confirmation_key()?.tag(self)?,
        })
    }

    pub(crate) fn permanent_mac(
        &self,
        public_keys: &MemberPublicKeys,
    ) -> Result<PermanentMac, CryptoError> {
        let key = self.public_key_mac_key(public_keys.member)?;
        Ok(PermanentMac {
            household_key_version: self.version(),
            tag: tag(&key, &[&public_keys.mac_input()])?,
        })
    }

    /// Checks `permanent_mac` over `public_keys` under this household key, at its version.
    pub(crate) fn verify_permanent_mac(
        &self,
        public_keys: &MemberPublicKeys,
        permanent_mac: &PermanentMac,
    ) -> Result<(), CryptoError> {
        same_version(permanent_mac.household_key_version, self)?;
        let key = self.public_key_mac_key(public_keys.member)?;
        verify(&key, &[&public_keys.mac_input()], &permanent_mac.tag)
    }
}

/// A new household and what its first member stores (FR-7, D74): with no token, the household key is
/// created in the call that authenticates the keys it is wrapped to, so no other key ever is.
pub struct FoundedHousehold {
    /// The household key.
    pub household_key: HouseholdKey,
    /// The permanent MAC of the first member's public keys.
    pub permanent_mac: PermanentMac,
    /// The household key wrapped to the first member.
    pub wrapped: PublicKeyWrapper,
    /// The first member's commitment to it.
    pub commitment: HouseholdKeyCommitment,
}

impl FoundedHousehold {
    /// Creates the household key, at version `version`, for the member of `key_pairs` and `dek`.
    ///
    /// ```
    /// use vilicus_crypto::{FoundedHousehold, MemberDek, MemberKeyPairs};
    /// # vilicus_crypto::harden_process()?;
    /// # vilicus_crypto::lock_key_memory()?;
    /// let member = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f".parse()?;
    /// let created_at = vilicus_types::UtcMillis::from_millis(1_793_577_600_000)?;
    /// let dek = MemberDek::generate(member, 1)?;
    /// let key_pairs = MemberKeyPairs::generate(member)?;
    /// let founded = FoundedHousehold::create(1, &key_pairs, &dek, created_at)?;
    ///
    /// let household_key = key_pairs
    ///     .member_key()
    ///     .open_household_key(&founded.wrapped, &founded.permanent_mac)?
    ///     .confirm_commitment(&dek, &founded.commitment)?;
    /// household_key.authenticate(&key_pairs.public_keys()?, &founded.permanent_mac)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn create(
        version: u32,
        key_pairs: &MemberKeyPairs,
        dek: &MemberDek,
        created_at: UtcMillis,
    ) -> Result<Self, CryptoError> {
        same_member(key_pairs.member(), dek.member())?;
        let public_keys = key_pairs.public_keys()?;
        let household_key = HouseholdKey::generate(version)?;
        let permanent_mac = household_key.permanent_mac(&public_keys)?;
        let wrapped = household_key
            .authenticate(&public_keys, &permanent_mac)?
            .wrap_household_key(created_at)?;
        let commitment = dek.commit_household_key(&household_key)?;
        Ok(Self {
            household_key,
            permanent_mac,
            wrapped,
            commitment,
        })
    }
}

const _: () = assert!(KEY_LEN == HMAC_SHA256_LEN);

#[cfg(test)]
pub(crate) mod tests;
