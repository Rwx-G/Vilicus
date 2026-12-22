//! The household key's wrap to a member public key with HPKE (`doc/key-management.md` sections 2
//! and 9, spine AD-18 and AD-36), over the one profile of `hpke_profile`.
//!
//! HPKE base mode authenticates neither side, so the types carry what must happen around it
//! (`doc/qa/hpke-review-0.15.3.md`, U8 and U10):
//! - a wrap is made only from an [`AuthenticatedRecipient`], a member public key whose permanent
//!   MAC verified under the household key being wrapped, which the recipient borrows:
//!   [`HouseholdKey::authenticate`] is the one way to it;
//! - an opened wrap is an [`UnconfirmedHouseholdKey`], which derives nothing and opens nothing before
//!   one of its two confirmations turns it into a [`HouseholdKey`] (D121).
//!
//! The values those checks read are `member_auth`'s.

use vilicus_types::{Id, UtcMillis};

use crate::derive::{Label, info_parts};
use crate::error::{CryptoError, WrapperError};
use crate::hierarchy::sealed::{HoldsKey, Token, token};
use crate::hierarchy::{HouseholdKey, MemberDek, PartitionRoot, Role};
use crate::hpke_profile::{
    self, AEAD_AES_256_GCM, CryptoRng, KDF_HKDF_SHA256, KEM_X25519_HKDF_SHA256, OsGenerator,
    PUBLIC_KEY_LEN, TAG_LEN,
};
use crate::key::{KEY_LEN, Slot, SymmetricKey};
use crate::member_auth::{
    ConfirmationKey, ConfirmationTag, HouseholdKeyCommitment, MemberPublicKeys, PermanentMac,
};
use crate::wrapper::{Reader, new_wrapper_id};

/// The format version of a stored member public key this Core writes and reads.
pub const MEMBER_PUBLIC_KEY_VERSION: u16 = 1;

/// Bytes of a stored member public key: its format version, its KEM identifier and the key.
pub const MEMBER_PUBLIC_KEY_LEN: usize = 2 + 2 + PUBLIC_KEY_LEN;

/// The format version of the public-key wrapper this Core writes and reads. It fixes HPKE's base
/// mode; another mode would be another version.
pub const PUBLIC_KEY_WRAPPER_VERSION: u16 = 1;

/// The start of the HPKE `info` of a household key wrap.
pub(crate) const HOUSEHOLD_KEY_WRAP: Label = crate::label!("vilicus/v1/hk/wrap/");

/// Bytes of a public-key wrapper before the encapsulated key.
const HEADER_LEN: usize = 4 * 2 + 8 + 16;

/// A member's X25519 public key, to which the household key is wrapped. It is not secret, and it
/// says nothing about who made it: an [`AuthenticatedRecipient`] does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberPublicKey([u8; PUBLIC_KEY_LEN]);

impl MemberPublicKey {
    /// The stored form: the format version and the HPKE KEM identifier, each a `u16` big-endian,
    /// then the key. The MACs of AD-36 cover this form.
    pub fn to_bytes(&self) -> [u8; MEMBER_PUBLIC_KEY_LEN] {
        let mut bytes = [0; MEMBER_PUBLIC_KEY_LEN];
        bytes[..2].copy_from_slice(&MEMBER_PUBLIC_KEY_VERSION.to_be_bytes());
        bytes[2..4].copy_from_slice(&KEM_X25519_HKDF_SHA256.to_be_bytes());
        bytes[4..].copy_from_slice(&self.0);
        bytes
    }

    /// Reads a public key encoded by [`to_bytes`](Self::to_bytes). Another version or KEM, another
    /// length, and a key that is not the canonical encoding of its X25519 value, to which a wrap
    /// would never open, are refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WrapperError> {
        let mut reader = Reader(bytes);
        check_version(reader.u16()?, MEMBER_PUBLIC_KEY_VERSION)?;
        check_kem(reader.u16()?)?;
        let public_key = reader.array()?;
        reader.end()?;
        if !hpke_profile::is_canonical(&public_key) {
            return Err(WrapperError::NonCanonicalPublicKey);
        }
        Ok(Self(public_key))
    }
}

/// Refuses any format version but `current`, the only one there is.
pub(crate) fn check_version(version: u16, current: u16) -> Result<(), WrapperError> {
    match version.cmp(&current) {
        core::cmp::Ordering::Less => Err(WrapperError::OlderThanAccepted { version }),
        core::cmp::Ordering::Equal => Ok(()),
        core::cmp::Ordering::Greater => Err(WrapperError::UnknownVersion { version }),
    }
}

fn check_kem(id: u16) -> Result<(), WrapperError> {
    if id == KEM_X25519_HKDF_SHA256 {
        Ok(())
    } else {
        Err(WrapperError::UnknownKem { id })
    }
}

/// A member's X25519 private key, which opens the household key wraps made to its public key. Not
/// `Clone`, `Debug` or `Display`, and without equality, which the Core never needs
/// (`doc/qa/hpke-review-0.15.3.md`, U7); its slot is wiped when it is dropped.
///
/// ```compile_fail,E0369
/// fn same(one: &vilicus_crypto::MemberPrivateKey, other: &vilicus_crypto::MemberPrivateKey) -> bool {
///     *one == *other
/// }
/// ```
pub struct MemberPrivateKey {
    key: SymmetricKey,
    member: Id,
}

impl HoldsKey for MemberPrivateKey {
    const ROLE: Option<Role> = Some(Role::MemberPrivateKey);

    fn symmetric(&self, _: Token) -> &SymmetricKey {
        &self.key
    }
}

impl MemberPrivateKey {
    /// A new private key of `member`: RFC 9180's `DeriveKeyPair` over 32 bytes of the CSPRNG of
    /// aws-lc-rs, the input and the key each in a slot of the locked pool.
    ///
    /// ```
    /// use vilicus_crypto::{MemberPrivateKey, MemberPublicKey};
    /// # vilicus_crypto::harden_process()?;
    /// # vilicus_crypto::lock_key_memory()?;
    /// let member = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f".parse()?;
    /// let private_key = MemberPrivateKey::generate(member)?;
    /// let stored = private_key.public_key()?.to_bytes();
    /// assert_eq!(MemberPublicKey::from_bytes(&stored)?, private_key.public_key()?);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn generate(member: Id) -> Result<Self, CryptoError> {
        Self::derive(&SymmetricKey::generate()?, member)
    }

    /// The private key `DeriveKeyPair` gives for `input`.
    pub(crate) fn derive(input: &SymmetricKey, member: Id) -> Result<Self, CryptoError> {
        let mut private_key = Slot::new()?;
        input.slot().with_key(|ikm| {
            private_key.with_key_mut(|out| hpke_profile::derive_key_pair(ikm, out))
        })??;
        Ok(Self::from_key(SymmetricKey::from_slot(private_key), member))
    }

    pub(crate) fn from_key(key: SymmetricKey, member: Id) -> Self {
        Self { key, member }
    }

    pub(crate) fn symmetric_key(&self) -> &SymmetricKey {
        &self.key
    }

    /// The member this private key belongs to.
    pub fn member(&self) -> Id {
        self.member
    }

    /// The public key of this private key.
    pub fn public_key(&self) -> Result<MemberPublicKey, CryptoError> {
        self.key
            .slot()
            .with_key(hpke_profile::public_key_of)?
            .map(MemberPublicKey)
            .map_err(|_| CryptoError::Derive)
    }

    /// Opens `wrapper` as this member's wrap of the household key of the version `permanent_mac`
    /// states, made next to that MAC, straight into a slot of the locked pool. Another private key,
    /// member, version or MAC, or an edited wrapper is [`CryptoError::Open`], which does not tell them apart (review of `hpke`, U6), and the slot is
    /// wiped.
    ///
    /// Anyone who has the member's public key can make a wrap that opens, so the result is
    /// unconfirmed.
    pub fn open_household_key(
        &self,
        wrapper: &PublicKeyWrapper,
        permanent_mac: &PermanentMac,
    ) -> Result<UnconfirmedHouseholdKey, CryptoError> {
        let household_key_version = permanent_mac.household_key_version();
        let info = wrap_info(self.member, household_key_version, &wrapper.header())?;
        let mut opened = Slot::new()?;
        self.key
            .slot()
            .with_key(|private_key| {
                opened.with_key_mut(|in_out| {
                    in_out.copy_from_slice(&wrapper.ciphertext);
                    hpke_profile::open(
                        private_key,
                        &wrapper.encapsulated_key,
                        &info,
                        permanent_mac.tag(),
                        in_out,
                        &wrapper.tag,
                    )
                })
            })??
            .map_err(|_| CryptoError::Open)?;
        Ok(UnconfirmedHouseholdKey {
            opened: HouseholdKey::from_key(SymmetricKey::from_slot(opened), household_key_version),
        })
    }
}

/// A household key opened from a wrap and not confirmed yet: whoever wrote the wrap chose it
/// (review of `hpke`, F12). It gives its version and nothing else, no file key, no set MAC key and no
/// wrap, until it is confirmed against what a disk writer could not have produced (D121), which turns
/// it into a [`HouseholdKey`]. Its slot is wiped when it is dropped, and so is that of a key whose
/// confirmation fails.
///
/// ```compile_fail,E0599
/// use vilicus_crypto::{PartitionRoot, UnconfirmedHouseholdKey};
/// fn derive(key: &UnconfirmedHouseholdKey) {
///     let _ = key.file_key(&vilicus_types::ModuleName::from_static("tasks"), 0);
/// }
/// ```
pub struct UnconfirmedHouseholdKey {
    opened: HouseholdKey,
}

impl UnconfirmedHouseholdKey {
    /// The version the wrap was opened as.
    pub fn version(&self) -> u32 {
        self.opened.version()
    }

    /// Confirms the key at the member's first receipt, by the tag the adult who admitted them made
    /// under `key`, which only the holder of the member's enrollment token could derive:
    /// [`CryptoError::HouseholdKeyVersion`] for a tag of another version, [`CryptoError::Mac`] for a
    /// key that adult did not wrap. The member then commits to the key
    /// ([`MemberDek::commit_household_key`]) and `key` and the tag are erased.
    pub fn confirm_first_receipt(
        self,
        key: &ConfirmationKey,
        tag: &ConfirmationTag,
    ) -> Result<HouseholdKey, CryptoError> {
        key.verify(&self.opened, tag)?;
        Ok(self.opened)
    }

    /// Confirms the key at every later unlock, by the member's own commitment to it under `dek`, with
    /// the refusals of [`MemberDek::verify_commitment`].
    pub fn confirm_commitment(
        self,
        dek: &MemberDek,
        commitment: &HouseholdKeyCommitment,
    ) -> Result<HouseholdKey, CryptoError> {
        dek.verify_commitment(&self.opened, commitment)?;
        Ok(self.opened)
    }
}

/// A member public key that may receive the household key it borrows: its permanent MAC verified
/// under that key, and so at its version (AD-36; review of `hpke`, U8). [`HouseholdKey::authenticate`]
/// makes it, and nothing else does.
///
/// ```compile_fail,E0451
/// use vilicus_crypto::{AuthenticatedRecipient, HouseholdKey, MemberPublicKeys, PermanentMac};
/// fn forge(household_key: &HouseholdKey, public_keys: MemberPublicKeys, permanent_mac: PermanentMac) {
///     let _ = AuthenticatedRecipient { household_key, public_keys, permanent_mac };
/// }
/// ```
pub struct AuthenticatedRecipient<'a> {
    household_key: &'a HouseholdKey,
    public_keys: MemberPublicKeys,
    permanent_mac: PermanentMac,
}

impl HouseholdKey {
    /// The member of `public_keys` as one this household key may be wrapped to, once `permanent_mac`
    /// verifies over both keys under it, in constant time: [`CryptoError::HouseholdKeyVersion`] for a
    /// MAC of another version, [`CryptoError::Mac`] for a key or a MAC that was changed.
    pub fn authenticate(
        &self,
        public_keys: &MemberPublicKeys,
        permanent_mac: &PermanentMac,
    ) -> Result<AuthenticatedRecipient<'_>, CryptoError> {
        self.verify_permanent_mac(public_keys, permanent_mac)?;
        Ok(AuthenticatedRecipient {
            household_key: self,
            public_keys: *public_keys,
            permanent_mac: permanent_mac.clone(),
        })
    }
}

impl AuthenticatedRecipient<'_> {
    /// Wraps the household key to this recipient with one HPKE single-shot seal under a fresh
    /// ephemeral key, the permanent MAC tag as additional data. Its `info` is
    /// `vilicus/v1/hk/wrap/`, the member, the household key version and the wrapper's whole header,
    /// so the wrap opens only for this member, version and MAC, and only with its own id and
    /// creation time.
    ///
    /// The wrapper's id is made here, from `created_at` and the operating system's generator, so
    /// two seals share an `info` only when both repeat (review of `hpke`, U3b). A generator that
    /// repeats, in a snapshot restored twice, repeats the id's random bits with the ephemeral
    /// seed: `created_at`, in milliseconds, is then all that separates two wraps for one member and
    /// version. If it repeats too, the two seals use one AEAD key and nonce. Equal household keys
    /// give equal wrappers; different ones would show the XOR of the two keys.
    pub fn wrap_household_key(
        &self,
        created_at: UtcMillis,
    ) -> Result<PublicKeyWrapper, CryptoError> {
        let id = new_wrapper_id(created_at)?;
        self.wrap_with(created_at, id, &mut OsGenerator::new())
    }

    /// [`wrap_household_key`](Self::wrap_household_key) with a given id and generator, for the
    /// tests that fix them.
    pub(crate) fn wrap_with<R: CryptoRng>(
        &self,
        created_at: UtcMillis,
        id: Id,
        generator: &mut R,
    ) -> Result<PublicKeyWrapper, CryptoError> {
        let mut wrapper = PublicKeyWrapper {
            created_at,
            id,
            encapsulated_key: [0; PUBLIC_KEY_LEN],
            ciphertext: [0; KEY_LEN],
            tag: [0; TAG_LEN],
        };
        let info = wrap_info(
            self.public_keys.member,
            self.household_key.version(),
            &wrapper.header(),
        )?;
        // The key is sealed in place in a slot, so a failed seal leaves no copy of it behind; the
        // ciphertext leaves the slot in the same guarded call.
        let mut sealed = Slot::new()?;
        let (encapsulated_key, ciphertext, tag) = self
            .household_key
            .symmetric(token())
            .slot()
            .with_key(|household_key| {
                sealed.with_key_mut(|in_out| {
                    in_out.copy_from_slice(household_key);
                    hpke_profile::seal(
                        &self.public_keys.member_key.0,
                        &info,
                        self.permanent_mac.tag(),
                        in_out,
                        generator,
                    )
                    .map(|(encapsulated_key, tag)| (encapsulated_key, *in_out, tag))
                })
            })??
            .map_err(|_| CryptoError::Seal)?;
        wrapper.encapsulated_key = encapsulated_key;
        wrapper.ciphertext = ciphertext;
        wrapper.tag = tag;
        Ok(wrapper)
    }
}

/// The HPKE `info` of a household key wrap: the label and its end byte, then the member id, the
/// household key version and the wrapper's header, each preceded by its length, as in every other
/// `info` of the crate (D153).
fn wrap_info(
    member: Id,
    household_key_version: u32,
    header: &[u8; HEADER_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let mut lengths = Vec::new();
    let member = member.to_bytes();
    let version = household_key_version.to_be_bytes();
    let context: [&[u8]; 3] = [&member, &version, header];
    Ok(info_parts(HOUSEHOLD_KEY_WRAP, &context, &mut lengths)?.concat())
}

/// A key wrapped to a public key with HPKE (`doc/key-management.md` section 9), as stored: what an
/// [`AuthenticatedRecipient`] makes of the household key and a [`MemberPrivateKey`] opens.
///
/// Its encoding is these fields in this order, every integer big-endian: the format version, the
/// HPKE identifiers of the KEM, the KDF and the AEAD (2 bytes each), the creation time in UTC
/// milliseconds since the Unix epoch, signed (8), the wrapper id, a UUIDv7 (16), the encapsulated
/// key (32), the ciphertext of the key (32) and the tag (16).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyWrapper {
    created_at: UtcMillis,
    id: Id,
    encapsulated_key: [u8; PUBLIC_KEY_LEN],
    ciphertext: [u8; KEY_LEN],
    tag: [u8; TAG_LEN],
}

impl PublicKeyWrapper {
    /// The stored form.
    pub fn to_bytes(&self) -> Vec<u8> {
        [
            self.header().as_slice(),
            &self.encapsulated_key,
            &self.ciphertext,
            &self.tag,
        ]
        .concat()
    }

    /// Reads a wrapper encoded by [`to_bytes`](Self::to_bytes). Another format version, an
    /// algorithm identifier that is not the suite's and any malformed field are refused, never read
    /// another way.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WrapperError> {
        let mut reader = Reader(bytes);
        check_version(reader.u16()?, PUBLIC_KEY_WRAPPER_VERSION)?;
        check_kem(reader.u16()?)?;
        match reader.u16()? {
            KDF_HKDF_SHA256 => {}
            id => return Err(WrapperError::UnknownKdf { id }),
        }
        match reader.u16()? {
            AEAD_AES_256_GCM => {}
            id => return Err(WrapperError::UnknownAead { id }),
        }
        let created_at = UtcMillis::from_millis(i64::from_be_bytes(reader.array()?))
            .map_err(|_| WrapperError::InvalidCreationTime)?;
        let id = Id::from_bytes(reader.array()?).map_err(|_| WrapperError::InvalidId)?;
        let wrapper = Self {
            created_at,
            id,
            encapsulated_key: reader.array()?,
            ciphertext: reader.array()?,
            tag: reader.array()?,
        };
        reader.end()?;
        Ok(wrapper)
    }

    /// When the wrapper was made.
    pub fn created_at(&self) -> UtcMillis {
        self.created_at
    }

    /// The wrapper's id.
    pub fn id(&self) -> Id {
        self.id
    }

    /// Every field before the encapsulated key, encoded.
    fn header(&self) -> [u8; HEADER_LEN] {
        let mut header = [0; HEADER_LEN];
        for (field, id) in header.as_chunks_mut::<2>().0.iter_mut().zip([
            PUBLIC_KEY_WRAPPER_VERSION,
            KEM_X25519_HKDF_SHA256,
            KDF_HKDF_SHA256,
            AEAD_AES_256_GCM,
        ]) {
            *field = id.to_be_bytes();
        }
        header[8..16].copy_from_slice(&self.created_at.as_millis().to_be_bytes());
        header[16..].copy_from_slice(&self.id.to_bytes());
        header
    }
}

#[cfg(test)]
pub(crate) mod tests;
