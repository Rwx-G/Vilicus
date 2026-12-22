//! What a backup carries sealed to the backup public key (Story 4.8, spine AD-31, D106, D163): the
//! instance key, the audit key, the passphrase wrappers and the file names, each in a [`BackupSeal`],
//! one HPKE single-shot seal over the profile of `hpke_profile`.
//!
//! # What a seal is bound to
//!
//! The HPKE `info` is the label [`BACKUP_SEAL`] and its end byte, then the seal's header and its
//! commitment, each preceded by its length (D153). The header holds the format version, the suite,
//! the cost of the backup key, the item ([`BackupItem`], its kind and its number), the backup
//! ([`BackupRun`], its sequence number and creation time), the seal's id and the length of the
//! content. So a seal opens as the item it was made for, in the backup it was made for, and nowhere
//! else. The additional data is empty.
//!
//! # A generator that repeats
//!
//! A virtual machine restored twice from one snapshot may draw the same ephemeral seed twice (review
//! of `hpke`, F8 and U3b). HPKE then derives the same shared secret for one recipient, and only the
//! `info` separates the two AEAD keys and nonces. The seal's id is drawn from the same generator, and
//! the sequence number is part of the snapshot, so both repeat with it. The creation time usually
//! differs, but a machine resumed with its memory may start from the snapshot's clock, so it may
//! repeat as well. What separates two contents in every case is the **commitment**: HMAC-SHA-256,
//! under a key derived from the instance key or the audit key, of the label [`BACKUP_COMMITMENT`],
//! the header and the content.
//!
//! | The generator repeats, and | What repeats | What it shows |
//! |---|---|---|
//! | the header differs | the encapsulated key | that the generator repeated |
//! | the header is the same, the content differs | the encapsulated key and the header | also that the two contents differ |
//! | the header and the content are the same | the whole seal | also that the two contents are equal |
//!
//! In the first two cases the `info` differs, so the AEAD key and nonce do; in the last one the same
//! plaintext is sealed twice to the same bytes. One AEAD key and nonce would seal two plaintexts only
//! if two commitments were equal: a collision of HMAC-SHA-256, under one key for two wrappers or two
//! names, across two keys for two instance keys or two audit keys.
//!
//! A commitment stands in clear beside the seal, since the reader needs it to rebuild the `info`. A
//! plain hash would let anyone test a guess of a file name against it. This one takes a key that the
//! backup holds only inside its own seals, so without the instance key it says nothing of the content.
//! It also covers the header, so equal contents of two backups, a passphrase wrapper that did not
//! change among them, do not have equal commitments. Whoever holds the instance key can test a guess,
//! and with that key opens `core.db`, which says as much.
//!
//! The two keys are not in the message of their own commitment: the commitment key derives from them,
//! so it already differs when they do, and no key authenticates a message that holds its own parent.
//!
//! # What a seal does not show
//!
//! HPKE's base mode authenticates no sender (F12): whoever has the public key can make a seal that
//! opens. The commitment does not change that, since a forger seals an instance key of their own and
//! commits with it, and opening does not check it. So the keys open as [`UnconfirmedInstanceKey`] and
//! [`UnconfirmedAuditKey`], which do nothing until the restore (Story 12.4) confirms them against the
//! manifest and what the remote sink holds (U10), and the rest as [`UnconfirmedBackupData`].
//!
//! A seal speaks for itself only. An item left out, the last ones cut off, or one present twice does
//! not show in the others: that is for the manifest to state and for the restore to check. The backup
//! and the item number an opening asks for come from there too, since taken from the seal they would
//! be compared with themselves.
//!
//! A ciphertext is as long as its content, so a sealed file name shows its length: who gives the
//! names pads them if that matters.

use vilicus_types::{Id, UtcMillis};
use zeroize::{Zeroize, Zeroizing};

use crate::aws_lc::{self, HMAC_SHA256_LEN};
use crate::backup_key::{
    BackupCost, BackupPrivateKey, BackupPublicKey, COST_LEN, encode_cost, read_cost,
};
use crate::derive::{Label, info_parts};
use crate::error::{CryptoError, WrapperError};
use crate::hierarchy::sealed::{HoldsKey, token};
use crate::hierarchy::{AuditKey, BackupCommitmentKey, InstanceKey};
use crate::hpke_profile::{
    self, AEAD_AES_256_GCM, CryptoRng, KDF_HKDF_SHA256, KEM_X25519_HKDF_SHA256, OsGenerator,
    PUBLIC_KEY_LEN, TAG_LEN,
};
use crate::key::{KEY_LEN, Slot, SymmetricKey};
use crate::memory;
use crate::wrapper::Reader;

/// The format version of a backup seal this Core writes and reads. It fixes HPKE's base mode and the
/// commitment's HMAC-SHA-256.
pub const BACKUP_SEAL_VERSION: u16 = 1;

/// The start of the HPKE `info` of a backup seal.
pub(crate) const BACKUP_SEAL: Label = crate::label!("vilicus/v1/backup/seal");

/// The start of the message of a commitment.
pub(crate) const BACKUP_COMMITMENT: Label = crate::label!("vilicus/v1/backup/commitment");

/// Bytes of a seal before its commitment.
const HEADER_LEN: usize = 4 * 2 + COST_LEN + 2 + 8 + 8 + 8 + 16 + 2;

/// The backup a seal belongs to: its monotonic sequence number, and when it was started. The Core
/// chooses both, and a reader takes them from the manifest, never from the seal it opens. After a
/// restored snapshot two backups may have one sequence number, and even one creation time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupRun {
    /// The backup sequence number.
    pub sequence_number: u64,
    /// When the backup was started.
    pub created_at: UtcMillis,
}

/// What a backup seal holds. A seal opens as its own item only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupItem {
    /// The instance key.
    InstanceKey {
        /// Its version.
        version: u32,
    },
    /// The audit key.
    AuditKey,
    /// A passphrase wrapper.
    PassphraseWrapper {
        /// Its number among the backup's, from 0.
        number: u64,
    },
    /// A file name.
    FileName {
        /// Its number among the backup's, from 0.
        number: u64,
    },
}

impl BackupItem {
    /// The kind and the number a header holds.
    const fn encoded(self) -> (u16, u64) {
        match self {
            Self::InstanceKey { version } => (1, version as u64),
            Self::AuditKey => (2, 0),
            Self::PassphraseWrapper { number } => (3, number),
            Self::FileName { number } => (4, number),
        }
    }

    fn from_encoded(kind: u16, number: u64) -> Result<Self, WrapperError> {
        let unknown = WrapperError::UnknownBackupItem { kind, number };
        match (kind, number) {
            (1, version) => Ok(Self::InstanceKey {
                version: u32::try_from(version).map_err(|_| unknown)?,
            }),
            (2, 0) => Ok(Self::AuditKey),
            (3, number) => Ok(Self::PassphraseWrapper { number }),
            (4, number) => Ok(Self::FileName { number }),
            _ => Err(unknown),
        }
    }
}

/// One item of a backup, sealed to the backup public key: what a [`BackupSealer`] or
/// [`AuditKey::seal_for_backup`] makes and a [`BackupPrivateKey`] opens.
///
/// Its encoding is these fields in this order, every integer big-endian: the format version, the HPKE
/// identifiers of the KEM, the KDF and the AEAD (2 bytes each); the Argon2 version, m in KiB, t and p
/// of the backup key (4 each); the kind of item (2) and its number (8); the backup's sequence number
/// (8) and creation time, in UTC milliseconds since the Unix epoch, signed (8); the seal's id, a
/// UUIDv7 (16); the length of the content (2); the commitment (32); the encapsulated key (32); the
/// ciphertext, of that length; the tag (16).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupSeal {
    cost: BackupCost,
    item: BackupItem,
    run: BackupRun,
    id: Id,
    content_len: u16,
    commitment: [u8; HMAC_SHA256_LEN],
    encapsulated_key: [u8; PUBLIC_KEY_LEN],
    ciphertext: Vec<u8>,
    tag: [u8; TAG_LEN],
}

impl BackupSeal {
    /// The cost to derive the backup private key with
    /// ([`derive_backup_private_key`](crate::derive_backup_private_key)), within the bounds of the
    /// format version. Nothing vouches for it before the seal opens. The seals of one backup state one
    /// cost, and a private key opens no seal that states another than its own, so a restore derives
    /// once.
    pub fn derivation_cost(&self) -> BackupCost {
        self.cost
    }

    /// The item the seal states it holds, which its opening checks.
    pub fn item(&self) -> BackupItem {
        self.item
    }

    /// The backup the seal states it belongs to, which its opening checks.
    pub fn run(&self) -> BackupRun {
        self.run
    }

    /// The seal's id.
    pub fn id(&self) -> Id {
        self.id
    }

    /// The stored form.
    pub fn to_bytes(&self) -> Vec<u8> {
        [
            self.header().as_slice(),
            &self.commitment,
            &self.encapsulated_key,
            &self.ciphertext,
            &self.tag,
        ]
        .concat()
    }

    /// Reads a seal encoded by [`to_bytes`](Self::to_bytes). Another format version, an algorithm that
    /// is not the suite's, a cost outside the bounds of this version, an unknown item and any
    /// malformed field are refused.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WrapperError> {
        let mut reader = Reader(bytes);
        match reader.u16()? {
            BACKUP_SEAL_VERSION => {}
            0 => return Err(WrapperError::OlderThanAccepted { version: 0 }),
            version => return Err(WrapperError::UnknownVersion { version }),
        }
        match reader.u16()? {
            KEM_X25519_HKDF_SHA256 => {}
            id => return Err(WrapperError::UnknownKem { id }),
        }
        match reader.u16()? {
            KDF_HKDF_SHA256 => {}
            id => return Err(WrapperError::UnknownKdf { id }),
        }
        match reader.u16()? {
            AEAD_AES_256_GCM => {}
            id => return Err(WrapperError::UnknownAead { id }),
        }
        let cost = read_cost(&mut reader)?;
        let item = BackupItem::from_encoded(reader.u16()?, u64::from_be_bytes(reader.array()?))?;
        let run = BackupRun {
            sequence_number: u64::from_be_bytes(reader.array()?),
            created_at: UtcMillis::from_millis(i64::from_be_bytes(reader.array()?))
                .map_err(|_| WrapperError::InvalidCreationTime)?,
        };
        let id = Id::from_bytes(reader.array()?).map_err(|_| WrapperError::InvalidId)?;
        let content_len = reader.u16()?;
        let seal = Self {
            cost,
            item,
            run,
            id,
            content_len,
            commitment: reader.array()?,
            encapsulated_key: reader.array()?,
            ciphertext: reader.take(usize::from(content_len))?.to_vec(),
            tag: reader.array()?,
        };
        reader.end()?;
        Ok(seal)
    }

    /// Every field before the commitment, encoded.
    fn header(&self) -> [u8; HEADER_LEN] {
        let (kind, number) = self.item.encoded();
        let mut header = [0; HEADER_LEN];
        let mut rest = header.as_mut_slice();
        for field in [
            BACKUP_SEAL_VERSION.to_be_bytes().as_slice(),
            &KEM_X25519_HKDF_SHA256.to_be_bytes(),
            &KDF_HKDF_SHA256.to_be_bytes(),
            &AEAD_AES_256_GCM.to_be_bytes(),
            &encode_cost(&self.cost),
            &kind.to_be_bytes(),
            &number.to_be_bytes(),
            &self.run.sequence_number.to_be_bytes(),
            &self.run.created_at.as_millis().to_be_bytes(),
            &self.id.to_bytes(),
            &self.content_len.to_be_bytes(),
        ] {
            let (place, after) = rest.split_at_mut(field.len());
            place.copy_from_slice(field);
            rest = after;
        }
        header
    }

    /// The HPKE `info` of this seal.
    fn info(&self) -> Result<Vec<u8>, CryptoError> {
        let header = self.header();
        let mut lengths = Vec::new();
        Ok(info_parts(BACKUP_SEAL, &[&header, &self.commitment], &mut lengths)?.concat())
    }

    /// The commitment to this seal's header and to `content`, `None` for the keys, under
    /// `commitment_key` (the module documentation).
    fn commitment_of(
        &self,
        commitment_key: &[u8; KEY_LEN],
        content: Option<&[u8]>,
    ) -> Result<[u8; HMAC_SHA256_LEN], CryptoError> {
        let header = self.header();
        let mut context = vec![header.as_slice()];
        context.extend(content);
        let mut lengths = Vec::new();
        let message = info_parts(BACKUP_COMMITMENT, &context, &mut lengths)?;
        Ok(aws_lc::hmac_sha256(commitment_key, &message))
    }

    /// Commits to `content`, then seals `in_out` in place to `to`, inside the guarded call that lends
    /// `commitment_key`; the ciphertext stays in `in_out`.
    fn seal<R: CryptoRng>(
        &mut self,
        to: &BackupPublicKey,
        commitment_key: &[u8; KEY_LEN],
        content: Option<&[u8]>,
        in_out: &mut [u8],
        generator: &mut R,
    ) -> Result<(), CryptoError> {
        self.commitment = self.commitment_of(commitment_key, content)?;
        let info = self.info()?;
        (self.encapsulated_key, self.tag) =
            hpke_profile::seal(&to.key, &info, &[], in_out, generator)
                .map_err(|_| CryptoError::Seal)?;
        Ok(())
    }
}

/// What a seal is made for: its recipient, its backup and its id.
#[derive(Clone, Copy)]
struct Target<'a> {
    to: &'a BackupPublicKey,
    run: BackupRun,
    id: Id,
}

impl Target<'_> {
    /// The seal of `item`, with nothing sealed yet.
    fn draft(&self, item: BackupItem, content_len: usize) -> Result<BackupSeal, CryptoError> {
        Ok(BackupSeal {
            cost: self.to.derivation_cost(),
            item,
            run: self.run,
            id: self.id,
            content_len: u16::try_from(content_len)
                .map_err(|_| CryptoError::ContextPartTooLong { len: content_len })?,
            commitment: [0; HMAC_SHA256_LEN],
            encapsulated_key: [0; PUBLIC_KEY_LEN],
            ciphertext: Vec::new(),
            tag: [0; TAG_LEN],
        })
    }

    /// Seals `key` as `item`, in place in a slot, so a failed seal leaves no copy of it behind; the
    /// ciphertext leaves the slot in the same guarded call.
    fn seal_key<R: CryptoRng>(
        &self,
        item: BackupItem,
        key: &SymmetricKey,
        commitment_key: &BackupCommitmentKey,
        generator: &mut R,
    ) -> Result<BackupSeal, CryptoError> {
        let mut seal = self.draft(item, KEY_LEN)?;
        let mut sealed = Slot::new()?;
        let ciphertext = commitment_key.symmetric(token()).slot().with_key(
            |commitment_key| -> Result<[u8; KEY_LEN], CryptoError> {
                key.slot().with_key(|key| {
                    sealed.with_key_mut(|in_out| {
                        in_out.copy_from_slice(key);
                        seal.seal(self.to, commitment_key, None, in_out, generator)?;
                        Ok(*in_out)
                    })
                })??
            },
        )??;
        seal.ciphertext = ciphertext.to_vec();
        Ok(seal)
    }

    /// Seals `content` as `item`.
    fn seal_data<R: CryptoRng>(
        &self,
        item: BackupItem,
        content: &[u8],
        commitment_key: &BackupCommitmentKey,
        generator: &mut R,
    ) -> Result<BackupSeal, CryptoError> {
        let mut seal = self.draft(item, content.len())?;
        let mut in_out = content.to_vec();
        let sealed = commitment_key
            .symmetric(token())
            .slot()
            .with_key(|commitment_key| {
                seal.seal(
                    self.to,
                    commitment_key,
                    Some(content),
                    &mut in_out,
                    generator,
                )
            })
            .map_err(CryptoError::from)
            .flatten();
        if let Err(error) = sealed {
            in_out.zeroize();
            return Err(error);
        }
        seal.ciphertext = in_out;
        Ok(seal)
    }
}

/// A new id of a seal of `run`, from its creation time and the operating system's generator.
fn new_id(run: BackupRun) -> Result<Id, CryptoError> {
    let mut random = [0; 10];
    memory::os_random(&mut random)?;
    Id::new_v7(run.created_at, random).map_err(|_| CryptoError::CreationTime)
}

/// Seals the rest of what the Core puts in one backup, once [`InstanceKey::seal_for_backup`] sealed
/// the instance key: as many passphrase wrappers and file names as the backup has, each numbered in
/// the order it is given. No two seals of one sealer have one item. A second sealer of the same
/// backup would number from 0 again, so the caller makes one per backup, and a retry sends the same
/// seals or is another backup.
///
/// ```no_run
/// use vilicus_crypto::{BackupPublicKey, BackupRun, CryptoError, InstanceKey};
///
/// fn seals(
///     instance: &InstanceKey,
///     to: &BackupPublicKey,
///     run: BackupRun,
///     wrapper: &[u8],
/// ) -> Result<Vec<Vec<u8>>, CryptoError> {
///     let (instance_key, mut sealer) = instance.seal_for_backup(to, run)?;
///     Ok(vec![
///         instance_key.to_bytes(),
///         sealer.passphrase_wrapper(wrapper)?.to_bytes(),
///         sealer.file_name("household/tasks.db".as_bytes())?.to_bytes(),
///     ])
/// }
/// ```
pub struct BackupSealer {
    commitment_key: BackupCommitmentKey,
    to: BackupPublicKey,
    run: BackupRun,
    passphrase_wrappers: u64,
    file_names: u64,
}

impl InstanceKey {
    /// Seals the instance key, with its version, for the backup `run` to `to`, and returns with it
    /// what seals the Core's other items of that backup.
    pub fn seal_for_backup(
        &self,
        to: &BackupPublicKey,
        run: BackupRun,
    ) -> Result<(BackupSeal, BackupSealer), CryptoError> {
        self.seal_for_backup_with(to, run, new_id(run)?, &mut OsGenerator::new())
    }

    /// [`seal_for_backup`](Self::seal_for_backup) with a given id and generator.
    pub(crate) fn seal_for_backup_with<R: CryptoRng>(
        &self,
        to: &BackupPublicKey,
        run: BackupRun,
        id: Id,
        generator: &mut R,
    ) -> Result<(BackupSeal, BackupSealer), CryptoError> {
        let commitment_key = self.backup_commitment_key()?;
        let item = BackupItem::InstanceKey {
            version: self.version(),
        };
        let key = self.symmetric(token());
        let seal = Target { to, run, id }.seal_key(item, key, &commitment_key, generator)?;
        let sealer = BackupSealer {
            commitment_key,
            to: *to,
            run,
            passphrase_wrappers: 0,
            file_names: 0,
        };
        Ok((seal, sealer))
    }
}

impl BackupSealer {
    /// Seals the next passphrase wrapper, `wrapper` as the backup's reader expects it, at most
    /// `u16::MAX` bytes.
    pub fn passphrase_wrapper(&mut self, wrapper: &[u8]) -> Result<BackupSeal, CryptoError> {
        let item = BackupItem::PassphraseWrapper {
            number: self.passphrase_wrappers,
        };
        let seal = self.data_with(item, wrapper, new_id(self.run)?, &mut OsGenerator::new())?;
        self.passphrase_wrappers += 1;
        Ok(seal)
    }

    /// Seals the next file name, at most `u16::MAX` bytes. The seal shows its length.
    pub fn file_name(&mut self, name: &[u8]) -> Result<BackupSeal, CryptoError> {
        let item = BackupItem::FileName {
            number: self.file_names,
        };
        let seal = self.data_with(item, name, new_id(self.run)?, &mut OsGenerator::new())?;
        self.file_names += 1;
        Ok(seal)
    }

    /// The seal of `content` as `item`, a passphrase wrapper or a file name, with a given id and
    /// generator.
    pub(crate) fn data_with<R: CryptoRng>(
        &self,
        item: BackupItem,
        content: &[u8],
        id: Id,
        generator: &mut R,
    ) -> Result<BackupSeal, CryptoError> {
        let target = Target {
            to: &self.to,
            run: self.run,
            id,
        };
        target.seal_data(item, content, &self.commitment_key, generator)
    }
}

impl AuditKey {
    /// Seals the audit key for the backup `run` to `to`: what the audit writer returns.
    pub fn seal_for_backup(
        &self,
        to: &BackupPublicKey,
        run: BackupRun,
    ) -> Result<BackupSeal, CryptoError> {
        self.seal_for_backup_with(to, run, new_id(run)?, &mut OsGenerator::new())
    }

    /// [`seal_for_backup`](Self::seal_for_backup) with a given id and generator.
    pub(crate) fn seal_for_backup_with<R: CryptoRng>(
        &self,
        to: &BackupPublicKey,
        run: BackupRun,
        id: Id,
        generator: &mut R,
    ) -> Result<BackupSeal, CryptoError> {
        let commitment_key = self.backup_commitment_key()?;
        let key = self.symmetric(token());
        Target { to, run, id }.seal_key(BackupItem::AuditKey, key, &commitment_key, generator)
    }
}

impl BackupPrivateKey {
    /// Opens `seal` as the instance key of the backup `run`, straight into a slot of the locked pool.
    /// Another private key, item, backup or stated cost, or an edited seal is [`CryptoError::Open`],
    /// which does not tell them apart (review of `hpke`, U6), and the slot is wiped. `run` comes from
    /// the manifest, never from `seal`.
    pub fn open_instance_key(
        &self,
        seal: &BackupSeal,
        run: BackupRun,
    ) -> Result<UnconfirmedInstanceKey, CryptoError> {
        let BackupItem::InstanceKey { version } = seal.item else {
            return Err(CryptoError::Open);
        };
        let key = self.open_key(seal, run)?;
        Ok(UnconfirmedInstanceKey { key, version })
    }

    /// Opens `seal` as the audit key of the backup `run`, as
    /// [`open_instance_key`](Self::open_instance_key) opens the instance key.
    pub fn open_audit_key(
        &self,
        seal: &BackupSeal,
        run: BackupRun,
    ) -> Result<UnconfirmedAuditKey, CryptoError> {
        if seal.item != BackupItem::AuditKey {
            return Err(CryptoError::Open);
        }
        let key = self.open_key(seal, run)?;
        Ok(UnconfirmedAuditKey { key })
    }

    /// Opens `seal` as the passphrase wrapper `number` of the backup `run`, refused as
    /// [`open_instance_key`](Self::open_instance_key) refuses.
    pub fn open_passphrase_wrapper(
        &self,
        seal: &BackupSeal,
        run: BackupRun,
        number: u64,
    ) -> Result<UnconfirmedBackupData, CryptoError> {
        self.open_data(seal, run, BackupItem::PassphraseWrapper { number })
    }

    /// Opens `seal` as the file name `number` of the backup `run`, refused as
    /// [`open_instance_key`](Self::open_instance_key) refuses.
    pub fn open_file_name(
        &self,
        seal: &BackupSeal,
        run: BackupRun,
        number: u64,
    ) -> Result<UnconfirmedBackupData, CryptoError> {
        self.open_data(seal, run, BackupItem::FileName { number })
    }

    fn open_key(&self, seal: &BackupSeal, run: BackupRun) -> Result<SymmetricKey, CryptoError> {
        if seal.ciphertext.len() != KEY_LEN {
            return Err(CryptoError::Open);
        }
        let mut opened = Slot::new()?;
        opened.with_key_mut(|in_out| {
            in_out.copy_from_slice(&seal.ciphertext);
            self.open(seal, run, in_out)
        })??;
        Ok(SymmetricKey::from_slot(opened))
    }

    fn open_data(
        &self,
        seal: &BackupSeal,
        run: BackupRun,
        item: BackupItem,
    ) -> Result<UnconfirmedBackupData, CryptoError> {
        if seal.item != item {
            return Err(CryptoError::Open);
        }
        let mut in_out = Zeroizing::new(seal.ciphertext.clone());
        self.open(seal, run, &mut in_out)?;
        Ok(UnconfirmedBackupData(in_out))
    }

    /// Opens `in_out`, the ciphertext of `seal`, in place.
    fn open(
        &self,
        seal: &BackupSeal,
        run: BackupRun,
        in_out: &mut [u8],
    ) -> Result<(), CryptoError> {
        if seal.run != run || seal.cost != self.cost() {
            return Err(CryptoError::Open);
        }
        let info = seal.info()?;
        self.key
            .slot()
            .with_key(|private_key| {
                hpke_profile::open(
                    private_key,
                    &seal.encapsulated_key,
                    &info,
                    &[],
                    in_out,
                    &seal.tag,
                )
            })?
            .map_err(|_| CryptoError::Open)
    }
}

/// An instance key opened from a backup and not confirmed yet: whoever has the backup public key can
/// have sealed it. It gives its version and nothing else until the restore confirms it (Story 12.4).
/// Its slot is wiped when it is dropped. The first block compiles and the second, which differs by the
/// type of the key alone, does not.
///
/// ```
/// fn derive(key: &vilicus_crypto::InstanceKey) {
///     let _ = key.core_metadata_key();
/// }
/// ```
///
/// ```compile_fail,E0599
/// fn derive(key: &vilicus_crypto::UnconfirmedInstanceKey) {
///     let _ = key.core_metadata_key();
/// }
/// ```
pub struct UnconfirmedInstanceKey {
    #[cfg_attr(
        not(any(test, feature = "testing")),
        allow(
            dead_code,
            reason = "story 12.4's confirmation is the only product code that will read it"
        )
    )]
    key: SymmetricKey,
    version: u32,
}

impl UnconfirmedInstanceKey {
    /// The version the key was sealed with.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Takes the key as confirmed, which no product code can do before Story 12.4.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn assume_confirmed(self) -> InstanceKey {
        InstanceKey::from_key(self.key, self.version)
    }
}

/// An audit key opened from a backup and not confirmed yet, as [`UnconfirmedInstanceKey`] is.
///
/// ```
/// fn derive(key: &vilicus_crypto::AuditKey) {
///     let _ = key.database_key();
/// }
/// ```
///
/// ```compile_fail,E0599
/// fn derive(key: &vilicus_crypto::UnconfirmedAuditKey) {
///     let _ = key.database_key();
/// }
/// ```
pub struct UnconfirmedAuditKey {
    #[cfg_attr(
        not(any(test, feature = "testing")),
        allow(
            dead_code,
            reason = "story 12.4's confirmation is the only product code that will read it"
        )
    )]
    key: SymmetricKey,
}

impl UnconfirmedAuditKey {
    /// Takes the key as confirmed, which no product code can do before Story 12.4.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn assume_confirmed(self) -> AuditKey {
        AuditKey::from_key(self.key)
    }
}

/// A passphrase wrapper or a file name opened from a backup: like the keys, anyone who has the backup
/// public key can have sealed it. It is not a key, so it is in ordinary memory, wiped when it is
/// dropped, but outside the host neither may show (D106): it is not `Clone` or `Debug`. In each pair
/// the first block compiles and the second, which differs by the type alone, does not.
///
/// ```
/// fn log(data: &vilicus_crypto::BackupSeal) {
///     println!("{data:?}");
/// }
/// ```
///
/// ```compile_fail,E0277
/// fn log(data: &vilicus_crypto::UnconfirmedBackupData) {
///     println!("{data:?}");
/// }
/// ```
///
/// ```
/// fn is_clone(_: &impl Clone) {}
/// fn copy(data: &vilicus_crypto::BackupSeal) {
///     is_clone(data);
/// }
/// ```
///
/// ```compile_fail,E0277
/// fn is_clone(_: &impl Clone) {}
/// fn copy(data: &vilicus_crypto::UnconfirmedBackupData) {
///     is_clone(data);
/// }
/// ```
pub struct UnconfirmedBackupData(Zeroizing<Vec<u8>>);

impl UnconfirmedBackupData {
    /// The content, to be read as untrusted input until the manifest is verified.
    pub fn unconfirmed(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(feature = "testing")]
pub mod testing;
#[cfg(test)]
mod tests;
