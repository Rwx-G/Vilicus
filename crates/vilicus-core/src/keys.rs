//! The key hierarchy at work in the Core (spine AD-4, AD-5, `doc/key-management.md` section 2):
//! each module file keyed from its partition's root at the key epoch its sidecar names, the key
//! text lent from the locked pool for the call that keys each connection, and `wrappers.db`
//! authenticated as a whole (gate AD36-1).
//!
//! A module receives none of this: its code is handed the record port of its call, over a handle
//! the Core opened in the module's own partition, never a key, a key text or a path to one.
//!
//! The Core itself names a role key only as the type it is: `vilicus_crypto::Key` reaches no key
//! bytes, and no derivation from an arbitrary key is exported, so the Core cannot derive one
//! role's key from another's (story 4.3 review, M1). Each check below is a pair, so that the
//! failing half can fail for one reason only: the first compiles, the second differs from it by
//! the one call or name that must not exist outside `vilicus-crypto`. Rustdoc does not check the
//! error code of a `compile_fail` test on stable; the pair is what pins the reason.
//!
//! ```
//! fn leak<K: vilicus_crypto::Key>(_key: &K) -> &vilicus_crypto::SymmetricKey {
//!     todo!()
//! }
//! ```
//!
//! ```compile_fail
//! fn leak<K: vilicus_crypto::Key>(key: &K) -> &vilicus_crypto::SymmetricKey {
//!     key.symmetric()
//! }
//! ```
//!
//! ```
//! use vilicus_crypto::Label as _;
//! ```
//!
//! ```compile_fail
//! use vilicus_crypto::derive_key as _;
//! ```

use core::cmp::Ordering;
use core::fmt;
use std::path::Path;

use vilicus_crypto::{
    CryptoError, FileKey, Kdf, KekDerivation, MemberDek, PartitionRoot, SymmetricKey, WrapParams,
    Wrapper, WrapperError, WrapperSetKey, WrapperSetMac,
};
use vilicus_storage::{
    DekWrapperRow, FileKeying, Handle, HouseholdAccess, KekKind, KeyEpoch, ModuleFile,
    OwnHouseholdRecords, PrivateKeyRow, PublicKeyKind, PublicKeyRow, Role, WrapperChange,
    WrapperSet, WrapperSnapshot, WrapperStore, WrapperWrite, Write,
};
use vilicus_types::{Id, Partition, UtcMillis};

use crate::alert::AdultsAlert;

/// Why the Core did not key a file, or refused `wrappers.db`.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyError {
    /// The key was derived for another partition than the file's.
    OtherPartition {
        /// The partition of the key's root.
        key: Partition,
        /// The partition the file belongs to.
        file: Partition,
    },
    /// The key was derived for another module than the file's.
    OtherModule,
    /// The file's sidecar names another key epoch than the key's: the key of that epoch is the
    /// one that opens it.
    OtherEpoch {
        /// The epoch the key was derived for.
        key: KeyEpoch,
        /// The epoch the sidecar names.
        file: KeyEpoch,
    },
    /// `wrappers.db` holds an older counter than the copy `core.db` keeps: an older file, or one
    /// whose counter was lowered, was put in its place.
    RolledBack {
        /// The counter `wrappers.db` holds.
        wrappers: u64,
        /// The copy `core.db` keeps.
        core: u64,
    },
    /// `wrappers.db` holds records but no MAC, or a MAC at counter 0: no write of the Core leaves
    /// that state.
    Unsealed,
    /// The MAC of the `wrappers.db` record set does not verify: a record was deleted, added or
    /// edited, or the counter changed, since the Core last wrote it.
    SetMac(CryptoError),
    /// `wrappers.db` is no longer the file a write was prepared from, though its MAC holds: an older
    /// one, an emptied one, or another one at the same counter was put in its place meanwhile.
    Replaced {
        /// The counter of the set the write was prepared from.
        read: u64,
        /// The counter found under the write's lock.
        found: u64,
    },
    /// A write gives an enrolled member a new DEK version without what the old DEK protects, or
    /// leaves them wrappers of two versions: they could not unlock any more.
    PartialDekChange {
        /// The member.
        member: Id,
    },
    /// A stored value of `wrappers.db` is not one this Core reads.
    Format(WrapperError),
    /// A key operation failed.
    Crypto(CryptoError),
    /// The storage layer failed.
    Storage(vilicus_storage::Error),
}

impl fmt::Display for KeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OtherPartition { key, file } => write!(
                formatter,
                "a key of partition {key} cannot key a file of partition {file}"
            ),
            Self::OtherModule => formatter.write_str("the key was derived for another module"),
            Self::OtherEpoch { key, file } => write!(
                formatter,
                "the key is of epoch ({key}), the file's sidecar names ({file})"
            ),
            Self::RolledBack { wrappers, core } => write!(
                formatter,
                "wrappers.db holds counter {wrappers}, older than core.db's copy {core}"
            ),
            Self::Unsealed => formatter.write_str("wrappers.db holds records but no MAC"),
            Self::SetMac(error) => write!(formatter, "the wrappers.db set MAC: {error}"),
            Self::Replaced { read, found } => write!(
                formatter,
                "wrappers.db was replaced: read at counter {read}, found at {found} when writing"
            ),
            Self::PartialDekChange { member } => write!(
                formatter,
                "a new DEK of member {member} without the keys and the commitment under it"
            ),
            Self::Format(error) => write!(formatter, "a wrappers.db value: {error}"),
            Self::Crypto(error) => write!(formatter, "{error}"),
            Self::Storage(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for KeyError {}

impl KeyError {
    /// Whether only a change of `wrappers.db` behind the Core's back explains this failure of its
    /// reads and writes: its MAC, counter, schema or a value, and every SQLite error that does not
    /// come from the state of the host, a corrupt page or a value of another type among them.
    ///
    /// Whoever writes the disk can also make the host fail, by a permission or a truncated file:
    /// such a failure stays an error of the host, and refuses all the same.
    pub fn shows_tampering(&self) -> bool {
        use vilicus_storage::Error;
        match self {
            Self::RolledBack { .. }
            | Self::Unsealed
            | Self::Replaced { .. }
            | Self::SetMac(CryptoError::Mac | CryptoError::HouseholdKeyVersion { .. })
            | Self::Format(_) => true,
            Self::Storage(error) => match error {
                Error::WrappersSchemaChanged
                | Error::WrappersSchemaVersion { .. }
                | Error::MalformedWrapperRow
                | Error::NotAWrapperFile(_)
                | Error::Refused(_) => true,
                Error::Sqlite(_) => !error.is_environmental(),
                _ => false,
            },
            _ => false,
        }
    }

    /// The alert for every adult when `wrappers.db` is refused outside any member's step on its record
    /// set: at [`Wrappers::open`], for whoever opens it, the Core as it starts, and at an unlock or a
    /// recovery ([`UnlockRefused::alert`](crate::unlock::UnlockRefused::alert),
    /// [`RecoveryRefused::alert`](crate::recovery::RecoveryRefused::alert)). A missing file is none by
    /// itself: the caller whose `core.db` keeps a counter above 0 knows that there was one.
    pub fn alert(&self) -> Option<AdultsAlert> {
        self.shows_tampering()
            .then_some(AdultsAlert::WrappersRefused)
    }
}

impl From<vilicus_storage::Error> for KeyError {
    fn from(error: vilicus_storage::Error) -> Self {
        Self::Storage(error)
    }
}

impl From<CryptoError> for KeyError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error)
    }
}

/// The key epoch a file key was derived for.
pub fn epoch_of(key: &FileKey) -> KeyEpoch {
    KeyEpoch {
        partition_root_version: key.partition_root_version(),
        generation: key.generation(),
    }
}

/// The key of `file` under `root` at the epoch its sidecar names (AD-5): HKDF-SHA-256 under
/// `vilicus/v1/db/` with the module, the partition and the epoch. Refused when the root opens
/// another partition, or when the sidecar names another version of the root, whose key this root
/// is not.
pub fn file_key(root: &impl PartitionRoot, file: &ModuleFile) -> Result<FileKey, KeyError> {
    if root.partition() != file.partition() {
        return Err(KeyError::OtherPartition {
            key: root.partition(),
            file: file.partition(),
        });
    }
    let epoch = vilicus_storage::read_epoch(file)?;
    let key = root.file_key(file.module(), epoch.generation)?;
    if epoch.partition_root_version != root.version() {
        return Err(KeyError::OtherEpoch {
            key: epoch_of(&key),
            file: epoch,
        });
    }
    Ok(key)
}

/// A file key lent to the storage layer: the key text `vilicus-crypto` writes in a slot of the
/// locked pool's text class and lends under the guard of a key operation, for the one call that
/// keys a connection (D154). A key memory that refuses the text is
/// [`vilicus_storage::Error::KeyUnavailable`].
pub struct KeyText<'k> {
    key: &'k FileKey,
}

impl<'k> KeyText<'k> {
    /// The key text of `key` for `file`: refused unless `key` was derived for `file`'s module and
    /// partition. The epoch is checked when the file opens ([`open_file`]) or is created
    /// ([`create_file`]).
    pub fn for_file(key: &'k FileKey, file: &ModuleFile) -> Result<Self, KeyError> {
        if key.partition() != file.partition() {
            return Err(KeyError::OtherPartition {
                key: key.partition(),
                file: file.partition(),
            });
        }
        if key.module() != file.module() {
            return Err(KeyError::OtherModule);
        }
        Ok(Self { key })
    }
}

impl FileKeying for KeyText<'_> {
    fn lend_key_text(
        &self,
        key_with: &mut dyn FnMut(&[u8]) -> vilicus_storage::Result<()>,
    ) -> vilicus_storage::Result<()> {
        self.key
            .with_sqlcipher_key_text(|text| key_with(text))
            .map_err(|_| vilicus_storage::Error::KeyUnavailable)?
    }
}

/// A file key kept for the threads that open its file for as long as its partition is unlocked
/// ([`ScopeFile`](crate::execution::ScopeFile)): it lends its text as [`KeyText`] does.
pub struct HeldFileKey(FileKey);

impl HeldFileKey {
    /// `key` for `file`, refused as [`KeyText::for_file`] refuses it.
    pub fn for_file(key: FileKey, file: &ModuleFile) -> Result<Self, KeyError> {
        KeyText::for_file(&key, file)?;
        Ok(Self(key))
    }
}

impl FileKeying for HeldFileKey {
    fn lend_key_text(
        &self,
        key_with: &mut dyn FnMut(&[u8]) -> vilicus_storage::Result<()>,
    ) -> vilicus_storage::Result<()> {
        KeyText { key: &self.0 }.lend_key_text(key_with)
    }
}

/// Opens `file` in role `R` with `key`: the key text is lent for the call that keys the connection,
/// and the file's epoch, the sidecar's as checked against `_meta`, must be the one `key` was
/// derived for, or the handle is closed and the open refused ([`KeyError::OtherEpoch`]).
pub fn open_file<R: Role>(file: &ModuleFile, key: &FileKey) -> Result<Handle<R>, KeyError> {
    let handle = vilicus_storage::open::<R>(file, &KeyText::for_file(key, file)?)?;
    if handle.epoch() != epoch_of(key) {
        let found = handle.epoch();
        handle.close()?;
        return Err(KeyError::OtherEpoch {
            key: epoch_of(key),
            file: found,
        });
    }
    Ok(handle)
}

/// Creates `file` under `key`, at the epoch `key` was derived for, written in the sidecar and in
/// `_meta` (AD-5).
pub fn create_file(file: &ModuleFile, key: &FileKey) -> Result<Handle<Write>, KeyError> {
    Ok(vilicus_storage::create(
        file,
        &KeyText::for_file(key, file)?,
        epoch_of(key),
    )?)
}

/// Re-keys the file of `handle` under `key`, at the epoch `key` was derived for, written in the
/// sidecar and in `_meta` ([`Handle::rekey`]).
pub fn rekey_file(handle: &mut Handle<Write>, key: &FileKey) -> Result<(), KeyError> {
    let keying = KeyText::for_file(key, handle.file())?;
    Ok(handle.rekey(&keying, epoch_of(key))?)
}

/// What the cross-check of the `wrappers.db` counter with the copy `core.db` keeps found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CounterCheck {
    /// The counters agree.
    Matches,
    /// `core.db` keeps no copy: it, or the instance key that opens it, is lost. Member DEKs still
    /// unwrap from `wrappers.db` (AD-4); the set MAC is then the only check of the set.
    Unchecked,
    /// `wrappers.db` is ahead of the copy, its set MAC verified: by one, a write whose copy a
    /// crash kept from `core.db`; by more, a `core.db` rolled back. The Core then updates its copy.
    Ahead {
        /// By how many writes.
        by: u64,
    },
}

/// The cross-check of `counter`, the one of `wrappers.db`, with `core_copy`, `core.db`'s copy.
fn counter_check(counter: u64, core_copy: Option<u64>) -> Result<CounterCheck, KeyError> {
    match core_copy {
        None => Ok(CounterCheck::Unchecked),
        Some(core) if counter < core => Err(KeyError::RolledBack {
            wrappers: counter,
            core,
        }),
        Some(core) if counter == core => Ok(CounterCheck::Matches),
        Some(core) => Ok(CounterCheck::Ahead { by: counter - core }),
    }
}

/// Checks `set`'s MAC under `set_key`: a fresh file, at counter 0 with no MAC, holds no record of a
/// member; any other state holds a MAC that verifies over its counter and every
/// record, the schema's included.
fn verify_set(set: &WrapperSet, set_key: &WrapperSetKey) -> Result<(), KeyError> {
    match (set.counter, &set.mac) {
        (0, None) if !set.holds_member_records => Ok(()),
        (0, _) | (_, None) => Err(KeyError::Unsealed),
        (counter, Some(stored)) => {
            let mac = WrapperSetMac::from_bytes(stored).map_err(KeyError::Format)?;
            set_key
                .verify(&mac, counter, &set.record_slices())
                .map_err(KeyError::SetMac)
        }
    }
}

/// Opens `row`'s wrapper with `kek` as its member's DEK of its version.
fn unwrap_row(row: &DekWrapperRow, kek: &SymmetricKey) -> Result<MemberDek, KeyError> {
    let wrapper = Wrapper::from_bytes(&row.wrapper).map_err(KeyError::Format)?;
    Ok(MemberDek::unwrap(
        &wrapper,
        kek,
        row.member,
        row.dek_version,
    )?)
}

/// A member's DEK with the row whose wrapper it was opened from, read before the set could be
/// verified: the household key it leads to verifies the set, and the row is then held to it
/// ([`member_keys::receive_household_key`](crate::member_keys::receive_household_key)), so that a
/// wrapper put back for the time of an unlock is seen.
pub struct OpenedDek {
    dek: MemberDek,
    row: DekWrapperRow,
}

impl OpenedDek {
    pub(crate) fn new(dek: MemberDek, row: DekWrapperRow) -> Self {
        Self { dek, row }
    }

    /// The DEK.
    pub fn dek(&self) -> &MemberDek {
        &self.dek
    }

    /// The DEK alone.
    pub(crate) fn into_dek(self) -> MemberDek {
        self.dek
    }

    /// The row it was opened from.
    pub fn row(&self) -> &DekWrapperRow {
        &self.row
    }
}

/// `wrappers.db`, opened by the Core: its record set authenticated by a monotonic counter, the MAC
/// of the set under a key derived from the household key, and the cross-check of the counter with
/// `core.db` (gate AD36-1, owner approval).
///
/// Its records are read through [`Verified`] only, once the set's MAC and counter are checked,
/// with one exception: the unlocking member's own rows, their DEK wrapper
/// ([`unwrap_own_dek`](Self::unwrap_own_dek)), then their wrapped private keys and household access
/// ([`member_keys::receive_household_key`](crate::member_keys::receive_household_key)), read before
/// the Core holds the household key that checks the set, since the household key is reached only
/// through them. Nothing the Core does with them before the check reaches another record of the set.
pub struct Wrappers {
    store: WrapperStore,
}

impl fmt::Debug for Wrappers {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Wrappers")
            .field("store", &self.store)
            .finish()
    }
}

/// `wrappers.db`'s record set, its MAC verified and its counter cross-checked, all read in one
/// transaction: the records the Core reads, which are those the check covered.
#[derive(Debug)]
pub struct Verified {
    snapshot: WrapperSnapshot,
    counter_check: CounterCheck,
}

impl Verified {
    /// The counter the set verified at.
    pub fn counter(&self) -> u64 {
        self.snapshot.set.counter
    }

    /// What the cross-check with `core.db`'s copy found.
    pub fn counter_check(&self) -> CounterCheck {
        self.counter_check
    }

    /// Unwraps `member`'s DEK from its wrapper under `kind` with `kek`; `None` when the member
    /// has no wrapper of that kind.
    pub fn unwrap_member_dek(
        &self,
        member: Id,
        kind: KekKind,
        kek: &SymmetricKey,
    ) -> Result<Option<MemberDek>, KeyError> {
        self.snapshot
            .dek_wrappers
            .iter()
            .find(|row| row.member == member && row.kek == kind)
            .map(|row| unwrap_row(row, kek))
            .transpose()
    }

    /// Every member public key of the set.
    pub fn public_keys(&self) -> &[PublicKeyRow] {
        &self.snapshot.public_keys
    }

    /// The household access of `member`, if they have any.
    pub fn household_access(&self, member: Id) -> Option<&HouseholdAccess> {
        self.snapshot
            .household_access
            .iter()
            .find(|row| row.member == member)
            .map(|row| &row.access)
    }

    /// The members enrolled and waiting for an unlocked adult to admit them
    /// ([`member_keys::admit_member`](crate::member_keys::admit_member)). A row is no proof that its
    /// member is to be admitted: `core.db` says who is, a veto and a suspension included.
    pub fn awaiting_household_key(&self) -> impl Iterator<Item = Id> {
        self.snapshot
            .household_access
            .iter()
            .filter(|row| matches!(row.access, HouseholdAccess::AwaitingHouseholdKey { .. }))
            .map(|row| row.member)
    }

    /// The members whose enrollment was prepared and not made. Unless the Core holds it, such a row enrolls nobody
    /// ([`member_keys::remove_unused_enrollment`](crate::member_keys::remove_unused_enrollment)).
    pub(crate) fn awaiting_enrollment(&self) -> impl Iterator<Item = Id> {
        self.snapshot
            .household_access
            .iter()
            .filter(|row| matches!(row.access, HouseholdAccess::AwaitingEnrollment { .. }))
            .map(|row| row.member)
    }

    /// The wrapped private keys of `member`.
    pub(crate) fn private_keys(&self, member: Id) -> Vec<PrivateKeyRow> {
        self.snapshot
            .private_keys
            .iter()
            .filter(|row| row.member == member)
            .cloned()
            .collect()
    }

    /// Whether the set holds `row` as it is.
    pub(crate) fn holds_dek_wrapper(&self, row: &DekWrapperRow) -> bool {
        self.snapshot.dek_wrappers.contains(row)
    }

    /// Refuses `changes` that would leave an enrolled member with DEK wrappers of two versions, or of
    /// a new version without changes of their private keys and household access. It sees that the
    /// changes are there, not that they were made under the new DEK: `dek_rotation_changes` makes
    /// them.
    fn check_dek_changes(&self, changes: &[WrapperChange]) -> Result<(), KeyError> {
        let enrolled = |member| !self.private_keys(member).is_empty();
        for member in changes.iter().filter_map(changed_dek_member) {
            if !enrolled(member) {
                continue;
            }
            let mut versions: Vec<(KekKind, u32)> = self
                .snapshot
                .dek_wrappers
                .iter()
                .filter(|row| row.member == member)
                .map(|row| (row.kek, row.dek_version))
                .collect();
            let before = versions.clone();
            for change in changes {
                match change {
                    WrapperChange::PutDekWrapper(row)
                    | WrapperChange::InsertDekWrapper(row)
                    | WrapperChange::ReplaceDekWrapper { row, .. }
                        if row.member == member =>
                    {
                        versions.retain(|(kek, _)| *kek != row.kek);
                        versions.push((row.kek, row.dek_version));
                    }
                    WrapperChange::RemoveDekWrapper { member: of, kek } if *of == member => {
                        versions.retain(|(kind, _)| kind != kek);
                    }
                    _ => {}
                }
            }
            let one_version = versions.windows(2).all(|pair| pair[0].1 == pair[1].1);
            let is_new =
                |(_, version): &(KekKind, u32)| before.iter().all(|(_, old)| old != version);
            let moved = PublicKeyKind::ALL.iter().all(|kind| {
                changes.iter().any(|change| {
                    matches!(change, WrapperChange::ReplacePrivateKey { row, .. }
                        if row.member == member && row.kind == *kind)
                })
            }) && changes.iter().any(|change| {
                matches!(change, WrapperChange::ReplaceHouseholdAccess { member: of, .. }
                    if *of == member)
            });
            if !one_version || (versions.iter().any(is_new) && !moved) {
                return Err(KeyError::PartialDekChange { member });
            }
        }
        Ok(())
    }

    /// Whether the set holds any record of `member`.
    pub(crate) fn holds_member(&self, member: Id) -> bool {
        self.household_access(member).is_some() || !self.key_removals(member).is_empty()
    }

    /// The changes that remove every DEK wrapper and key of `member`.
    pub(crate) fn key_removals(&self, member: Id) -> Vec<WrapperChange> {
        let WrapperSnapshot {
            dek_wrappers,
            public_keys,
            private_keys,
            ..
        } = &self.snapshot;
        let dek_wrappers = dek_wrappers.iter().filter(|row| row.member == member);
        let public_keys = public_keys.iter().filter(|row| row.member == member);
        let private_keys = private_keys.iter().filter(|row| row.member == member);
        dek_wrappers
            .map(|row| WrapperChange::RemoveDekWrapper {
                member,
                kek: row.kek,
            })
            .chain(public_keys.map(|row| WrapperChange::RemovePublicKey {
                member,
                kind: row.kind,
            }))
            .chain(private_keys.map(|row| WrapperChange::RemovePrivateKey {
                member,
                kind: row.kind,
            }))
            .collect()
    }
}

/// The member whose DEK wrappers `change` changes.
fn changed_dek_member(change: &WrapperChange) -> Option<Id> {
    match change {
        WrapperChange::PutDekWrapper(row)
        | WrapperChange::InsertDekWrapper(row)
        | WrapperChange::ReplaceDekWrapper { row, .. } => Some(row.member),
        WrapperChange::RemoveDekWrapper { member, .. } => Some(*member),
        _ => None,
    }
}

impl Wrappers {
    /// Creates `wrappers.db` in `directory`, empty, at counter 0.
    pub fn create(directory: &Path) -> Result<Self, KeyError> {
        Ok(Self {
            store: vilicus_storage::create_wrappers(directory)?,
        })
    }

    /// Opens `wrappers.db` in `directory`; nothing of the instance is needed. The caller raises the
    /// alert of a refusal ([`KeyError::alert`]).
    pub fn open(directory: &Path) -> Result<Self, KeyError> {
        Ok(Self {
            store: vilicus_storage::open_wrappers(directory)?,
        })
    }

    /// The set and its rows, read in one transaction, its MAC verified under `set_key`, the
    /// household key's, then its counter cross-checked with `core_copy`, the copy `core.db` keeps
    /// (`None` when `core.db` or the instance key is lost): an older counter is
    /// [`KeyError::RolledBack`], even under a MAC that holds for it.
    pub fn open_verified(
        &self,
        set_key: &WrapperSetKey,
        core_copy: Option<u64>,
    ) -> Result<Verified, KeyError> {
        let snapshot = self.store.snapshot()?;
        verify_set(&snapshot.set, set_key)?;
        let counter_check = counter_check(snapshot.set.counter, core_copy)?;
        Ok(Verified {
            snapshot,
            counter_check,
        })
    }

    /// Unwraps the unlocking member's own DEK from its wrapper under `kind` with `kek`, before the
    /// set is verified: no key of the instance and nothing of `core.db` is needed (AD-4,
    /// `doc/architecture.md` section 5.2). The one read outside [`Verified`] (the type's
    /// documentation); `None` when the member has no wrapper of that kind.
    pub fn unwrap_own_dek(
        &self,
        member: Id,
        kind: KekKind,
        kek: &SymmetricKey,
    ) -> Result<Option<OpenedDek>, KeyError> {
        self.store
            .own_dek_wrapper(member, kind)?
            .map(|row| Ok(OpenedDek::new(unwrap_row(&row, kek)?, row)))
            .transpose()
    }

    /// The unlocking member's own DEK wrapper under `kind`, as stored, before the set is verified:
    /// the same one read as [`unwrap_own_dek`](Self::unwrap_own_dek)'s, for a passphrase unlock
    /// that checks its header's cost before it derives the KEK (story 4.4). `None` when the member
    /// has no wrapper of that kind.
    pub fn own_dek_wrapper(
        &self,
        member: Id,
        kind: KekKind,
    ) -> Result<Option<DekWrapperRow>, KeyError> {
        Ok(self.store.own_dek_wrapper(member, kind)?)
    }

    /// The counter in the file, whose MAC nothing here checks: enough to know a file that is older than another.
    pub(crate) fn counter(&self) -> Result<u64, KeyError> {
        Ok(self.store.snapshot()?.set.counter)
    }

    /// Whether the file is as [`create`](Self::create) made it: no write, no record.
    pub(crate) fn is_fresh(&self) -> Result<bool, KeyError> {
        let set = self.store.snapshot()?.set;
        Ok(set.counter == 0 && set.mac.is_none() && !set.holds_member_records)
    }

    /// The unlocking member's own household access and wrapped private keys, before the set is
    /// verified ([`member_keys::receive_household_key`](crate::member_keys::receive_household_key),
    /// which then holds them to the verified set).
    pub(crate) fn own_household_records(
        &self,
        member: Id,
    ) -> Result<OwnHouseholdRecords, KeyError> {
        Ok(self.store.own_household_records(member)?)
    }

    /// Applies `changes`, prepared from what `read` holds, in one transaction, whose lock keeps the
    /// file still while it checks that the set verifies under `verify_key` and is the one of `read`,
    /// counter and MAC: so no write seals a set changed behind the Core's back, nor an older or an
    /// emptied file put back since the counter was compared with `core.db`'s copy
    /// ([`KeyError::Replaced`]). A set with a higher counter is a later write of the Core itself: the
    /// changes are prepared again (`WrapperSuperseded`).
    ///
    /// It then raises the counter and seals the new set under `seal_key`: the same key for a write, the
    /// next household key version's for the rewrite of a rotation. Returns the new counter, which the
    /// Core then copies into `core.db`, with the failure of the checkpoint after the commit, if any:
    /// the write is durable either way.
    ///
    /// Changes that would part an enrolled member from what their DEK protects are refused before
    /// anything is written ([`KeyError::PartialDekChange`]).
    pub fn write(
        &mut self,
        read: &Verified,
        verify_key: &WrapperSetKey,
        seal_key: &WrapperSetKey,
        changes: &[WrapperChange],
    ) -> Result<WrapperWrite, KeyError> {
        read.check_dek_changes(changes)?;
        let read = &read.snapshot.set;
        self.store.write(
            changes,
            |set| {
                verify_set(set, verify_key)?;
                match set.counter.cmp(&read.counter) {
                    Ordering::Equal if set.mac == read.mac => Ok(()),
                    Ordering::Greater => Err(vilicus_storage::Error::WrapperSuperseded.into()),
                    _ => Err(KeyError::Replaced {
                        read: read.counter,
                        found: set.counter,
                    }),
                }
            },
            |counter, records| Ok(seal_key.seal(counter, records)?.to_bytes().to_vec()),
        )
    }

    /// [`write`](Self::write) of changes prepared from the set as it is now.
    #[cfg(test)]
    pub(crate) fn write_now(
        &mut self,
        verify_key: &WrapperSetKey,
        seal_key: &WrapperSetKey,
        changes: &[WrapperChange],
    ) -> Result<WrapperWrite, KeyError> {
        let read = self.open_verified(verify_key, None)?;
        self.write(&read, verify_key, seal_key, changes)
    }

    /// The change that writes `dek`'s wrapper under `kek`, a KEK of kind `kind` obtained as `kdf`
    /// and `kek_derivation` state, with the salt or credential reference `kek_reference`, made at
    /// `created_at` with the id `wrapper_id`.
    #[allow(clippy::too_many_arguments)] // Each is a field of the wrapper or of its row.
    pub fn dek_wrapper_change(
        dek: &MemberDek,
        kind: KekKind,
        kek: &SymmetricKey,
        kdf: Kdf,
        kek_derivation: KekDerivation,
        kek_reference: Vec<u8>,
        created_at: UtcMillis,
        wrapper_id: Id,
    ) -> Result<WrapperChange, KeyError> {
        Self::dek_wrapper_row(
            dek,
            kind,
            kek,
            kdf,
            kek_derivation,
            kek_reference,
            created_at,
            wrapper_id,
        )
        .map(WrapperChange::PutDekWrapper)
    }

    /// The row [`dek_wrapper_change`](Self::dek_wrapper_change) writes.
    #[allow(clippy::too_many_arguments)] // Each is a field of the wrapper or of its row.
    pub(crate) fn dek_wrapper_row(
        dek: &MemberDek,
        kind: KekKind,
        kek: &SymmetricKey,
        kdf: Kdf,
        kek_derivation: KekDerivation,
        kek_reference: Vec<u8>,
        created_at: UtcMillis,
        wrapper_id: Id,
    ) -> Result<DekWrapperRow, KeyError> {
        let params = WrapParams::new(kdf, kek_derivation, kek_reference, created_at, wrapper_id)?;
        Ok(DekWrapperRow {
            member: dek.member(),
            kek: kind,
            dek_version: dek.version(),
            wrapper: dek.wrap(kek, params)?.to_bytes(),
        })
    }

    /// Closes `wrappers.db`.
    pub fn close(self) -> Result<(), KeyError> {
        Ok(self.store.close()?)
    }
}

#[cfg(test)]
pub(crate) mod tests;
