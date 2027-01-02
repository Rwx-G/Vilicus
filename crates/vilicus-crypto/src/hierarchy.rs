//! The key hierarchy (`doc/key-management.md` section 2, spine AD-4 and AD-5): one type per role
//! a key plays, and every derivation from one role to another, each under its versioned label.
//!
//! The roles and their derivations are declared once, in [`DERIVATIONS`]; each derivation of the
//! code is made through [`derive_child!`], which refuses at build time a parent whose role its
//! registry entry does not name. The child role an entry names is checked by the tests, which run
//! every entry and read the role of the key it produced (`every_derivation_produces_its_child`).
//! A key's bytes never leave the crate: [`Key`] names a key type, and its key is reachable only
//! with a [`Token`](sealed::Token) that the crate alone can make. A module file's key derives from its partition's root only,
//! with the module, the partition and the key epoch in its context, so no key of one file opens
//! another, and no key the instance key reaches opens a personal or household file (D3, D9).

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::path::Path;

use vilicus_types::{Id, ModuleName, Partition};

use crate::audit_chain::AuditChainKey;
use crate::audit_parameters::AuditParametersKey;
use crate::audit_sink::AuditSinkKey;
use crate::audit_spool::AuditSpoolKey;
use crate::aws_lc;
use crate::core_rows::CoreRowsKey;
use crate::derive::Label;
use crate::error::CryptoError;
use crate::key::{Slot, SymmetricKey};
use crate::plugin_state::PluginStateRoot;
use crate::wrapper::{WrapParams, Wrapper};
use crate::wrapper_set::WrapperSetKey;

/// The kinds of partition a file key belongs to (AD-5, AD-37).
// Public in a private module: the sealed trait of the key types names it, and nothing outside the
// crate can.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartitionKind {
    /// A member's personal partition, under the member's DEK.
    Personal,
    /// The household partition, under the household key.
    Household,
    /// The home partition, under the home partition root.
    Home,
}

impl PartitionKind {
    #[cfg(test)]
    pub(crate) const fn of(partition: Partition) -> Self {
        match partition {
            Partition::Member(_) => Self::Personal,
            Partition::Household => Self::Household,
            Partition::Home => Self::Home,
        }
    }

    const fn is(self, other: Self) -> bool {
        matches!(
            (self, other),
            (Self::Personal, Self::Personal)
                | (Self::Household, Self::Household)
                | (Self::Home, Self::Home)
        )
    }
}

/// The role a key plays in the hierarchy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The instance key, from the Core's systemd credential (D9).
    InstanceKey,
    /// The audit key, from the audit writer's credential (D114).
    AuditKey,
    /// A member's DEK, the root of their personal partition (D4).
    MemberDek,
    /// The household key, the root of the household partition.
    HouseholdKey,
    /// The root of the home partition, derived from the instance key (D53).
    HomePartitionRoot,
    /// The SQLCipher key of `core.db`, derived from the instance key (D9).
    CoreMetadataKey,
    /// The MAC key of the rows of `core.db` that must agree, derived from the instance key.
    CoreRowsKey,
    /// The key of the parameters in audit entries, derived from the instance key (D176).
    AuditParametersKey,
    /// The key that seals the entries of the Core's audit spool, derived from the instance key.
    AuditSpoolKey,
    /// The key that seals the records for the remote audit sink, derived from the instance key (D192).
    AuditSinkKey,
    /// The root of the state stores of one owner's plugins, derived from the instance key or a member's DEK (D95).
    PluginStateRoot,
    /// The SQLCipher key of the state store of one plugin (D95).
    PluginStateKey,
    /// The private key of the temporary certificate, drawn at random (D138, D177).
    SetupCertificateKey,
    /// The key of the challenges of logins, drawn at random (D183).
    LoginChallengeKey,
    /// The SQLCipher key of `audit.db`, derived from the audit key (D114).
    AuditDatabaseKey,
    /// The key of the audit log's hash chain, derived from the audit key (D22).
    AuditChainKey,
    /// The SQLCipher key of one module file of a partition of the given kind (D3).
    FileKey(PartitionKind),
    /// The MAC key of the `wrappers.db` record set, derived from the household key.
    WrapperSetKey,
    /// A member's X25519 private key, which opens the household key wraps made to them.
    MemberPrivateKey,
    /// The X25519 private key of a member's personal inbox.
    InboxPrivateKey,
    /// The key that wraps a member's private keys, derived from their DEK.
    MemberWrapKey,
    /// An enrollment token, 128 random bits (D74).
    EnrollmentToken,
    /// The value an enrollment token is checked against, derived from it.
    EnrollmentTokenCheck,
    /// The enrollment authentication key, derived from the token (AD-36).
    EnrollmentKey,
    /// The key that wraps an enrollment authentication key, derived from the household key.
    EnrollmentWrapKey,
    /// The MAC key of one member's public keys, derived from the household key (AD-36).
    PublicKeyMacKey,
    /// `C(HK)`, what a commitment says of the household key (D121).
    HouseholdKeyDigest,
    /// The key of a member's commitment to the household key, derived from their DEK (D121).
    CommitmentKey,
    /// The key of the commitments in a backup's seals, derived from the instance key or the audit key.
    BackupCommitmentKey,
    /// The backup private key, derived from the backup secret and from no key of the hierarchy.
    BackupPrivateKey,
}

impl Role {
    pub(crate) const fn is(self, other: Self) -> bool {
        match (self, other) {
            (Self::FileKey(kind), Self::FileKey(other)) => kind.is(other),
            (Self::InstanceKey, Self::InstanceKey)
            | (Self::AuditKey, Self::AuditKey)
            | (Self::MemberDek, Self::MemberDek)
            | (Self::HouseholdKey, Self::HouseholdKey)
            | (Self::HomePartitionRoot, Self::HomePartitionRoot)
            | (Self::CoreMetadataKey, Self::CoreMetadataKey)
            | (Self::CoreRowsKey, Self::CoreRowsKey)
            | (Self::AuditParametersKey, Self::AuditParametersKey)
            | (Self::AuditSpoolKey, Self::AuditSpoolKey)
            | (Self::AuditSinkKey, Self::AuditSinkKey)
            | (Self::PluginStateRoot, Self::PluginStateRoot)
            | (Self::PluginStateKey, Self::PluginStateKey)
            | (Self::SetupCertificateKey, Self::SetupCertificateKey)
            | (Self::LoginChallengeKey, Self::LoginChallengeKey)
            | (Self::AuditDatabaseKey, Self::AuditDatabaseKey)
            | (Self::AuditChainKey, Self::AuditChainKey)
            | (Self::WrapperSetKey, Self::WrapperSetKey)
            | (Self::MemberPrivateKey, Self::MemberPrivateKey)
            | (Self::InboxPrivateKey, Self::InboxPrivateKey)
            | (Self::MemberWrapKey, Self::MemberWrapKey)
            | (Self::EnrollmentToken, Self::EnrollmentToken)
            | (Self::EnrollmentTokenCheck, Self::EnrollmentTokenCheck)
            | (Self::EnrollmentKey, Self::EnrollmentKey)
            | (Self::EnrollmentWrapKey, Self::EnrollmentWrapKey)
            | (Self::PublicKeyMacKey, Self::PublicKeyMacKey)
            | (Self::HouseholdKeyDigest, Self::HouseholdKeyDigest)
            | (Self::CommitmentKey, Self::CommitmentKey)
            | (Self::BackupCommitmentKey, Self::BackupCommitmentKey)
            | (Self::BackupPrivateKey, Self::BackupPrivateKey) => true,
            _ => false,
        }
    }
}

/// One derivation of the hierarchy: HKDF-SHA-256 from a key of role `parent` under `label` (with
/// the context its call gives), into a key of role `child`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Derivation {
    pub(crate) label: Label,
    pub(crate) parent: Role,
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "the child role is the tests' to check against the produced key"
        )
    )]
    pub(crate) child: Role,
}

/// The label of every module file key: the module, the partition and the key epoch follow it in
/// the context (`doc/key-management.md` section 2, `vilicus/v1/db/<module>/<partition>/<generation>`).
const FILE_KEY_LABEL: Label = crate::label!("vilicus/v1/db/");

/// The home partition root, from the instance key (D53).
pub(crate) const HOME_PARTITION_ROOT: Derivation = Derivation {
    label: crate::label!("vilicus/v1/partition/home"),
    parent: Role::InstanceKey,
    child: Role::HomePartitionRoot,
};

/// The key of `core.db`, from the instance key (D9).
pub(crate) const CORE_METADATA_KEY: Derivation = Derivation {
    label: crate::label!("vilicus/v1/core/db"),
    parent: Role::InstanceKey,
    child: Role::CoreMetadataKey,
};

/// The MAC key of the rows of `core.db` that must agree, from the instance key.
pub(crate) const CORE_ROWS_KEY: Derivation = Derivation {
    label: crate::label!("vilicus/v1/core/rows-mac"),
    parent: Role::InstanceKey,
    child: Role::CoreRowsKey,
};

/// The key of the parameters in audit entries, from the instance key (D176).
pub(crate) const AUDIT_PARAMETERS_KEY: Derivation = Derivation {
    label: crate::label!("vilicus/v1/audit/parameters-mac"),
    parent: Role::InstanceKey,
    child: Role::AuditParametersKey,
};

/// The key that seals the entries of the Core's audit spool, from the instance key.
pub(crate) const AUDIT_SPOOL_KEY: Derivation = Derivation {
    label: crate::label!("vilicus/v1/core/audit-spool"),
    parent: Role::InstanceKey,
    child: Role::AuditSpoolKey,
};

/// The key that seals the records for the remote audit sink, from the instance key (D192).
pub(crate) const AUDIT_SINK_KEY: Derivation = Derivation {
    label: crate::label!("vilicus/v1/core/audit-sink"),
    parent: Role::InstanceKey,
    child: Role::AuditSinkKey,
};

/// The key of `audit.db`, from the audit key (D114).
pub(crate) const AUDIT_DATABASE_KEY: Derivation = Derivation {
    label: crate::label!("vilicus/v1/audit/db"),
    parent: Role::AuditKey,
    child: Role::AuditDatabaseKey,
};

/// The key of the audit log's hash chain, from the audit key (D22).
pub(crate) const AUDIT_CHAIN_KEY: Derivation = Derivation {
    label: crate::label!("vilicus/v1/audit/chain-mac"),
    parent: Role::AuditKey,
    child: Role::AuditChainKey,
};

/// The key of a module file of a member's personal partition, from the member's DEK.
pub(crate) const PERSONAL_FILE_KEY: Derivation = Derivation {
    label: FILE_KEY_LABEL,
    parent: Role::MemberDek,
    child: Role::FileKey(PartitionKind::Personal),
};

/// The key of a module file of the household partition, from the household key.
pub(crate) const HOUSEHOLD_FILE_KEY: Derivation = Derivation {
    label: FILE_KEY_LABEL,
    parent: Role::HouseholdKey,
    child: Role::FileKey(PartitionKind::Household),
};

/// The key of a module file of the home partition, from the home partition root.
pub(crate) const HOME_FILE_KEY: Derivation = Derivation {
    label: FILE_KEY_LABEL,
    parent: Role::HomePartitionRoot,
    child: Role::FileKey(PartitionKind::Home),
};

/// The MAC key of the `wrappers.db` record set, from the household key, with its version in the
/// context (gate AD36-1).
pub(crate) const WRAPPER_SET_KEY: Derivation = Derivation {
    label: crate::label!("vilicus/v1/hk/wrappers-set-mac/"),
    parent: Role::HouseholdKey,
    child: Role::WrapperSetKey,
};

/// The value an enrollment token is checked against, from the token, with the member in the context.
pub(crate) const ENROLLMENT_TOKEN_CHECK: Derivation = Derivation {
    label: crate::label!("vilicus/v1/enroll-token-check/"),
    parent: Role::EnrollmentToken,
    child: Role::EnrollmentTokenCheck,
};

/// The enrollment authentication key, from the enrollment token, with the member in the context.
pub(crate) const ENROLLMENT_KEY: Derivation = Derivation {
    label: crate::label!("vilicus/v1/enroll-auth/"),
    parent: Role::EnrollmentToken,
    child: Role::EnrollmentKey,
};

/// The key that wraps an enrollment authentication key, from the household key, with the member and
/// the household key version in the context.
pub(crate) const ENROLLMENT_WRAP_KEY: Derivation = Derivation {
    label: crate::label!("vilicus/v1/hk/enroll-wrap/"),
    parent: Role::HouseholdKey,
    child: Role::EnrollmentWrapKey,
};

/// The key of a member's permanent MAC, from the household key, with the member and the household
/// key version in the context.
pub(crate) const PUBLIC_KEY_MAC_KEY: Derivation = Derivation {
    label: crate::label!("vilicus/v1/pubkey-mac/"),
    parent: Role::HouseholdKey,
    child: Role::PublicKeyMacKey,
};

/// `C(HK)`, from the household key, with its version in the context.
pub(crate) const HOUSEHOLD_KEY_DIGEST: Derivation = Derivation {
    label: crate::label!("vilicus/v1/hk/digest/"),
    parent: Role::HouseholdKey,
    child: Role::HouseholdKeyDigest,
};

/// The key of a member's commitment to the household key, from their DEK, with the member and the DEK
/// version in the context.
pub(crate) const COMMITMENT_KEY: Derivation = Derivation {
    label: crate::label!("vilicus/v1/dek/hk-commitment-key/"),
    parent: Role::MemberDek,
    child: Role::CommitmentKey,
};

/// The key that wraps a member's private keys, from their DEK, with the member and the
/// DEK version in the context.
pub(crate) const MEMBER_WRAP_KEY: Derivation = Derivation {
    label: crate::label!("vilicus/v1/dek/wrap-key/"),
    parent: Role::MemberDek,
    child: Role::MemberWrapKey,
};

/// The label of a backup commitment key, whichever key it derives from.
const BACKUP_COMMITMENT_KEY_LABEL: Label = crate::label!("vilicus/v1/backup/commitment-key");

/// The key of the backup seal commitments of the instance's Core, from the instance key (D163).
pub(crate) const INSTANCE_BACKUP_COMMITMENT_KEY: Derivation = Derivation {
    label: BACKUP_COMMITMENT_KEY_LABEL,
    parent: Role::InstanceKey,
    child: Role::BackupCommitmentKey,
};

/// The key of the audit writer's backup seal commitment, from the audit key (D163).
pub(crate) const AUDIT_BACKUP_COMMITMENT_KEY: Derivation = Derivation {
    label: BACKUP_COMMITMENT_KEY_LABEL,
    parent: Role::AuditKey,
    child: Role::BackupCommitmentKey,
};

/// The label of the root of the state stores of plugins, whichever key it derives from.
const PLUGIN_STATE_ROOT_LABEL: Label = crate::label!("vilicus/v1/plugin/state-root");

/// The root of the state stores of the household's plugins, from the instance key (D95).
pub(crate) const INSTANCE_PLUGIN_STATE_ROOT: Derivation = Derivation {
    label: PLUGIN_STATE_ROOT_LABEL,
    parent: Role::InstanceKey,
    child: Role::PluginStateRoot,
};

/// The root of the state stores of a member's plugins, from their DEK, with the member and the DEK version in the
/// context (D95).
pub(crate) const MEMBER_PLUGIN_STATE_ROOT: Derivation = Derivation {
    label: PLUGIN_STATE_ROOT_LABEL,
    parent: Role::MemberDek,
    child: Role::PluginStateRoot,
};

/// The key of the state store of one plugin, from the root of its owner.
pub(crate) const PLUGIN_STATE_KEY: Derivation = Derivation {
    label: crate::label!("vilicus/v1/plugin/state/"),
    parent: Role::PluginStateRoot,
    child: Role::PluginStateKey,
};

/// Every derivation of the hierarchy. `every_derivation_is_registered` fails on a `Derivation`
/// of the source that is not here; the tests read it, and each derivation of the code is checked
/// against its own entry when the crate is built ([`derive_child!`]).
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "the registry is read by the tests; the build checks each entry"
    )
)]
pub(crate) const DERIVATIONS: [Derivation; 24] = [
    HOME_PARTITION_ROOT,
    CORE_METADATA_KEY,
    CORE_ROWS_KEY,
    AUDIT_PARAMETERS_KEY,
    AUDIT_SPOOL_KEY,
    AUDIT_SINK_KEY,
    AUDIT_DATABASE_KEY,
    AUDIT_CHAIN_KEY,
    PERSONAL_FILE_KEY,
    HOUSEHOLD_FILE_KEY,
    HOME_FILE_KEY,
    WRAPPER_SET_KEY,
    ENROLLMENT_TOKEN_CHECK,
    ENROLLMENT_KEY,
    ENROLLMENT_WRAP_KEY,
    PUBLIC_KEY_MAC_KEY,
    HOUSEHOLD_KEY_DIGEST,
    COMMITMENT_KEY,
    MEMBER_WRAP_KEY,
    INSTANCE_BACKUP_COMMITMENT_KEY,
    AUDIT_BACKUP_COMMITMENT_KEY,
    INSTANCE_PLUGIN_STATE_ROOT,
    MEMBER_PLUGIN_STATE_ROOT,
    PLUGIN_STATE_KEY,
];

/// The purpose a member DEK wrapper is bound to; its context is the member and the DEK version.
pub(crate) const MEMBER_DEK_WRAP: Label = crate::label!("vilicus/v1/wrap/member-dek");

pub(crate) mod sealed {
    use super::Role;
    use crate::key::SymmetricKey;

    /// What a call to [`HoldsKey::symmetric`] needs: a value only this crate makes, so that a key
    /// type's key is unreachable outside it, even through a generic bound on [`Key`](super::Key)
    /// (story 4.3 review, M1).
    pub struct Token(());

    /// The token of the crate's own calls.
    pub(crate) const fn token() -> Token {
        Token(())
    }

    /// A key type of the hierarchy: its role and the key it holds, private to the crate.
    pub trait HoldsKey {
        /// The role of every key of this type, as a parent of [`DERIVATIONS`](super::DERIVATIONS);
        /// `None` for a type that is no parent there.
        const ROLE: Option<Role>;

        /// The key, for the crate's own operations.
        fn symmetric(&self, token: Token) -> &SymmetricKey;
    }
}

use sealed::{HoldsKey, Token};

/// A key type of the crate: [`SymmetricKey`] and every role of the hierarchy. Sealed: only this
/// crate defines key types (spine AD-4), and only it reaches the key a type holds, so a role key
/// cannot be handed to an operation of another role outside the crate.
pub trait Key: HoldsKey {}

impl<K: HoldsKey> Key for K {}

impl HoldsKey for SymmetricKey {
    const ROLE: Option<Role> = None;

    fn symmetric(&self, _: Token) -> &SymmetricKey {
        self
    }
}

pub(crate) const fn has_role(declared: Option<Role>, role: Role) -> bool {
    match declared {
        Some(declared) => declared.is(role),
        None => false,
    }
}

/// The key derived from `$parent`, a `$parent_type`, under `$derivation` and `$context`. The build
/// fails when `$derivation` names another parent role than `$parent_type`'s; the child role the
/// entry names is the tests' to check (the module documentation).
macro_rules! derive_child {
    ($parent:expr, $parent_type:ty, $derivation:expr, $context:expr) => {{
        const {
            assert!(
                $crate::hierarchy::has_role(
                    <$parent_type as $crate::hierarchy::sealed::HoldsKey>::ROLE,
                    $derivation.parent
                ),
                "a derivation from a parent role its registry entry does not name"
            );
        };
        $crate::derive::derive_key(
            $crate::hierarchy::sealed::HoldsKey::symmetric(
                $parent,
                $crate::hierarchy::sealed::token(),
            ),
            $derivation.label,
            $context,
        )
    }};
}

pub(crate) use derive_child;

/// Reads a 256-bit key from the credential file at `path` straight into a slot of the pool, so
/// that no other copy of it exists in the process: the file must hold exactly 32 bytes.
fn key_from_credential(path: &Path) -> Result<SymmetricKey, CryptoError> {
    let errno = |error: std::io::Error| CryptoError::Credential {
        errno: error.raw_os_error().unwrap_or(0),
    };
    key_from(&mut File::open(path).map_err(errno)?)
}

/// Reads a 256-bit key from `source`, all of which it must be, as [`key_from_credential`] does.
fn key_from(source: &mut dyn Read) -> Result<SymmetricKey, CryptoError> {
    let errno = |error: std::io::Error| CryptoError::Credential {
        errno: error.raw_os_error().unwrap_or(0),
    };
    let mut slot = Slot::new()?;
    slot.with_key_mut(|bytes| source.read_exact(bytes))?
        .map_err(|error| match error.kind() {
            ErrorKind::UnexpectedEof => CryptoError::CredentialLength,
            _ => errno(error),
        })?;
    let mut past_the_key = [0_u8; 1];
    match source.read(&mut past_the_key) {
        Ok(0) => Ok(SymmetricKey::from_slot(slot)),
        Ok(_) => Err(CryptoError::CredentialLength),
        Err(error) => Err(errno(error)),
    }
}

/// A key made for the credential of one unit: the instance key or the audit key of a new instance
/// (D96, D170). Its bytes leave the process once, to what seals them for this host, and the key ends
/// there: whoever needs it reads the credential back, which so proves that it opens. One that is sealed again
/// under another secret of the host goes the same way (D197).
pub struct NewCredentialKey(SymmetricKey);

impl NewCredentialKey {
    /// A new random key.
    pub fn generate() -> Result<Self, CryptoError> {
        SymmetricKey::generate().map(Self)
    }

    /// The key of a credential that is to be sealed again, as [`InstanceKey::from_opened_credential`] reads it.
    pub fn from_opened_credential(opened: &mut dyn Read) -> Result<Self, CryptoError> {
        key_from(opened).map(Self)
    }

    /// Whether `other` is the same key, compared in constant time.
    pub fn is_same_as(&self, other: &Self) -> Result<bool, CryptoError> {
        let (one, other) = (self.0.slot(), other.0.slot());
        Ok(one.with_key(|one| other.with_key(|other| aws_lc::equal(one, other)))??)
    }

    #[cfg(feature = "testing")]
    pub(crate) fn planted(key: SymmetricKey) -> Self {
        Self(key)
    }

    /// Writes the 32 bytes into `sealer`, a pipe to the program that seals them, and wipes the key.
    pub fn hand_to(self, sealer: &mut dyn Write) -> Result<(), CryptoError> {
        self.0
            .slot()
            .with_key(|bytes| sealer.write_all(bytes))?
            .map_err(|error| CryptoError::Credential {
                errno: error.raw_os_error().unwrap_or(0),
            })
    }
}

/// The instance key (D9): the root of the home partition and the key of `core.db`'s metadata.
/// Nothing derived from it opens a personal or household partition file. Not `Clone`, `Debug` or
/// `Display`; its slot is wiped when it is dropped.
pub struct InstanceKey {
    key: SymmetricKey,
    version: u32,
}

impl HoldsKey for InstanceKey {
    const ROLE: Option<Role> = Some(Role::InstanceKey);

    fn symmetric(&self, _: Token) -> &SymmetricKey {
        &self.key
    }
}

impl InstanceKey {
    /// The instance key of version `version`, read from the Core's systemd credential at `path`
    /// straight into a slot of the locked pool, after the Core's start order
    /// ([`start_key_memory`](crate::start_key_memory)): [`CryptoError::KeyMemory`] while no pool
    /// is locked, [`CryptoError::Credential`] when the file cannot be read, and
    /// [`CryptoError::CredentialLength`] unless it holds exactly 32 bytes.
    pub fn from_credential(path: &Path, version: u32) -> Result<Self, CryptoError> {
        Ok(Self {
            key: key_from_credential(path)?,
            version,
        })
    }

    /// The instance key of version `version`, read from what the program that opens its credential
    /// writes, as [`from_credential`](Self::from_credential) reads it from the file.
    pub fn from_opened_credential(
        opened: &mut dyn Read,
        version: u32,
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            key: key_from(opened)?,
            version,
        })
    }

    /// The version of the instance key, which its home partition root carries.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// The root of the home partition, `vilicus/v1/partition/home` (D53): it carries the instance
    /// key's version.
    pub fn home_partition_root(&self) -> Result<HomePartitionRoot, CryptoError> {
        let key = derive_child!(self, Self, HOME_PARTITION_ROOT, &[])?;
        Ok(HomePartitionRoot {
            key,
            version: self.version,
        })
    }

    /// The SQLCipher key of `core.db`, `vilicus/v1/core/db` (D9).
    pub fn core_metadata_key(&self) -> Result<DatabaseKey, CryptoError> {
        let key = derive_child!(self, Self, CORE_METADATA_KEY, &[])?;
        Ok(DatabaseKey {
            key,
            database: Database::CoreMetadata,
        })
    }

    /// The MAC key of the rows of `core.db` that must agree, `vilicus/v1/core/rows-mac`. It outlives the
    /// wipe of SIGTERM ([`CoreRowsKey`]).
    pub fn core_rows_key(&self) -> Result<CoreRowsKey, CryptoError> {
        let key = derive_child!(self, Self, CORE_ROWS_KEY, &[])?;
        Ok(CoreRowsKey::from_key(key.keep_through_stop()?))
    }

    /// The key of the parameters in audit entries, `vilicus/v1/audit/parameters-mac` (D176). The Core alone
    /// holds it, never the audit writer. It outlives the wipe of SIGTERM ([`AuditParametersKey`]).
    pub fn audit_parameters_key(&self) -> Result<AuditParametersKey, CryptoError> {
        let key = derive_child!(self, Self, AUDIT_PARAMETERS_KEY, &[])?;
        Ok(AuditParametersKey::from_key(key.keep_through_stop()?))
    }

    /// The key that seals the entries of the Core's audit spool, `vilicus/v1/core/audit-spool`.
    pub fn audit_spool_key(&self) -> Result<AuditSpoolKey, CryptoError> {
        derive_child!(self, Self, AUDIT_SPOOL_KEY, &[]).map(AuditSpoolKey::from_key)
    }

    /// The key that seals the records for the remote audit sink, `vilicus/v1/core/audit-sink` (D192). It outlives the
    /// wipe of SIGTERM ([`AuditSinkKey`]).
    pub fn audit_sink_key(&self) -> Result<AuditSinkKey, CryptoError> {
        let key = derive_child!(self, Self, AUDIT_SINK_KEY, &[])?;
        Ok(AuditSinkKey::from_key(key.keep_through_stop()?))
    }

    /// The root of the state stores of the plugins the household owns, `vilicus/v1/plugin/state-root` (D95).
    pub fn plugin_state_root(&self) -> Result<PluginStateRoot, CryptoError> {
        let key = derive_child!(self, Self, INSTANCE_PLUGIN_STATE_ROOT, &[])?;
        Ok(PluginStateRoot::from_key(
            key,
            Partition::Home,
            self.version,
        ))
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn from_key(key: SymmetricKey, version: u32) -> Self {
        Self { key, version }
    }

    /// The key of the commitments of the backup seals made with this key at hand.
    pub(crate) fn backup_commitment_key(&self) -> Result<BackupCommitmentKey, CryptoError> {
        let key = derive_child!(self, Self, INSTANCE_BACKUP_COMMITMENT_KEY, &[])?;
        Ok(BackupCommitmentKey { key })
    }
}

/// The audit key (D114): the key of `audit.db` and of the audit log's hash chain, and later of the
/// backup manifest's MAC. Not `Clone`, `Debug` or `Display`; its slot is wiped when it is dropped.
pub struct AuditKey {
    key: SymmetricKey,
}

impl HoldsKey for AuditKey {
    const ROLE: Option<Role> = Some(Role::AuditKey);

    fn symmetric(&self, _: Token) -> &SymmetricKey {
        &self.key
    }
}

impl AuditKey {
    /// The audit key, read from the audit writer's credential at `path` as
    /// [`InstanceKey::from_credential`] reads the instance key.
    pub fn from_credential(path: &Path) -> Result<Self, CryptoError> {
        Ok(Self {
            key: key_from_credential(path)?,
        })
    }

    /// The audit key, as [`InstanceKey::from_opened_credential`] reads the instance key.
    pub fn from_opened_credential(opened: &mut dyn Read) -> Result<Self, CryptoError> {
        Ok(Self {
            key: key_from(opened)?,
        })
    }

    /// The SQLCipher key of `audit.db`, `vilicus/v1/audit/db` (D114).
    pub fn database_key(&self) -> Result<DatabaseKey, CryptoError> {
        let key = derive_child!(self, Self, AUDIT_DATABASE_KEY, &[])?;
        Ok(DatabaseKey {
            key,
            database: Database::Audit,
        })
    }

    /// The key of the audit log's hash chain, `vilicus/v1/audit/chain-mac` (D22). It outlives the wipe of
    /// SIGTERM ([`AuditChainKey`]).
    pub fn chain_key(&self) -> Result<AuditChainKey, CryptoError> {
        let key = derive_child!(self, Self, AUDIT_CHAIN_KEY, &[])?;
        Ok(AuditChainKey::from_key(key.keep_through_stop()?))
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn from_key(key: SymmetricKey) -> Self {
        Self { key }
    }

    /// The key of the commitments of the backup seals made with this key at hand.
    pub(crate) fn backup_commitment_key(&self) -> Result<BackupCommitmentKey, CryptoError> {
        let key = derive_child!(self, Self, AUDIT_BACKUP_COMMITMENT_KEY, &[])?;
        Ok(BackupCommitmentKey { key })
    }
}

/// The key of the commitments in the seals of a backup (`backup_seal.rs`). Its slot is wiped when it
/// is dropped.
pub(crate) struct BackupCommitmentKey {
    key: SymmetricKey,
}

impl HoldsKey for BackupCommitmentKey {
    const ROLE: Option<Role> = Some(Role::BackupCommitmentKey);

    fn symmetric(&self, _: Token) -> &SymmetricKey {
        &self.key
    }
}

/// A partition root (`doc/key-management.md` section 2): the member DEK of a personal partition,
/// the household key, or the home partition root. The key of each module file of its partition
/// derives from it ([`file_key`](Self::file_key)). Sealed: the roots are this crate's types.
pub trait PartitionRoot: HoldsKey {
    /// The partition this root opens.
    fn partition(&self) -> Partition;

    /// The version of this root, the first half of a file's key epoch.
    fn version(&self) -> u32;

    /// The SQLCipher key of `module`'s file of this root's partition at `generation`, derived with
    /// HKDF-SHA-256 under `vilicus/v1/db/`, the context being the module's name, the partition (a
    /// kind byte, then the member id for a personal partition), this root's version and the
    /// generation, each a `u32` big-endian. No other module, partition, root version or generation
    /// derives the same key.
    ///
    /// ```
    /// use vilicus_crypto::{MemberDek, PartitionRoot};
    /// use vilicus_types::{ModuleName, Partition};
    /// # vilicus_crypto::harden_process()?;
    /// # vilicus_crypto::lock_key_memory()?;
    /// let member = "017f22e2-79b0-7cc3-98c4-dc0c0c07398f".parse()?;
    /// let dek = MemberDek::generate(member, 1)?;
    /// let key = dek.file_key(&ModuleName::from_static("tasks"), 0)?;
    /// assert_eq!(key.partition(), Partition::Member(member));
    /// assert_eq!((key.partition_root_version(), key.generation()), (1, 0));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    fn file_key(&self, module: &ModuleName, generation: u32) -> Result<FileKey, CryptoError>;
}

/// The parts of a module file key's context after the module's name: the partition, encoded as a
/// kind byte then, for a personal partition, the member id (the first `len` bytes of the array),
/// the root version and the generation.
pub(crate) fn file_key_context(
    partition: Partition,
    version: u32,
    generation: u32,
) -> ([u8; 17], usize, [u8; 4], [u8; 4]) {
    let mut encoded = [0_u8; 17];
    let len = match partition {
        Partition::Household => {
            encoded[0] = 0x01;
            1
        }
        Partition::Home => {
            encoded[0] = 0x02;
            1
        }
        Partition::Member(member) => {
            encoded[0] = 0x03;
            encoded[1..].copy_from_slice(&member.to_bytes());
            17
        }
    };
    (
        encoded,
        len,
        version.to_be_bytes(),
        generation.to_be_bytes(),
    )
}

/// The file key of `$root`, a `$root_type`, under `$derivation`, for `$module` at `$generation`.
macro_rules! file_key_of {
    ($root:expr, $root_type:ty, $derivation:expr, $module:expr, $generation:expr) => {{
        let partition = $root.partition();
        let version = $root.version();
        let (encoded, len, version_bytes, generation_bytes) =
            file_key_context(partition, version, $generation);
        let key = derive_child!(
            $root,
            $root_type,
            $derivation,
            &[
                $module.as_str().as_bytes(),
                &encoded[..len],
                &version_bytes,
                &generation_bytes
            ]
        )?;
        Ok(FileKey {
            key,
            module: $module.clone(),
            partition,
            partition_root_version: version,
            generation: $generation,
        })
    }};
}

/// A member's DEK (D4): the root of their personal partition, wrapped once per KEK in
/// `wrappers.db`. Not `Clone`, `Debug` or `Display`; its slot is wiped when it is dropped.
pub struct MemberDek {
    key: SymmetricKey,
    member: Id,
    version: u32,
}

impl HoldsKey for MemberDek {
    const ROLE: Option<Role> = Some(Role::MemberDek);

    fn symmetric(&self, _: Token) -> &SymmetricKey {
        &self.key
    }
}

impl MemberDek {
    /// A new DEK of version `version` for `member`, drawn from the CSPRNG of aws-lc-rs into a slot
    /// of the locked pool (`doc/key-management.md` section 3, step 4).
    pub fn generate(member: Id, version: u32) -> Result<Self, CryptoError> {
        Ok(Self {
            key: SymmetricKey::generate()?,
            member,
            version,
        })
    }

    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn from_key(key: SymmetricKey, member: Id, version: u32) -> Self {
        Self {
            key,
            member,
            version,
        }
    }

    /// The member whose personal partition this DEK opens.
    pub fn member(&self) -> Id {
        self.member
    }

    /// The root of the state stores of the plugins this member owns, `vilicus/v1/plugin/state-root` with the member and
    /// the DEK version in the context (D95).
    pub fn plugin_state_root(&self) -> Result<PluginStateRoot, CryptoError> {
        let (member, version) = (self.member.to_bytes(), self.version.to_be_bytes());
        let key = derive_child!(self, Self, MEMBER_PLUGIN_STATE_ROOT, &[&member, &version])?;
        let partition = Partition::Member(self.member);
        Ok(PluginStateRoot::from_key(key, partition, self.version))
    }

    /// Wraps this DEK under `kek` with `params`, for the purpose `vilicus/v1/wrap/member-dek`, bound
    /// to the member and the DEK version: a wrapper opens only as this member's DEK of this version.
    pub fn wrap(&self, kek: &SymmetricKey, params: WrapParams) -> Result<Wrapper, CryptoError> {
        Wrapper::wrap_key(
            kek,
            &self.key,
            MEMBER_DEK_WRAP,
            params,
            &wrap_context(self.member, self.version),
        )
    }

    /// Opens `wrapper` with `kek` as `member`'s DEK of version `version`: a wrong KEK, another
    /// member or version, or an edited wrapper is [`CryptoError::Open`].
    pub fn unwrap(
        wrapper: &Wrapper,
        kek: &SymmetricKey,
        member: Id,
        version: u32,
    ) -> Result<Self, CryptoError> {
        let key = wrapper.unwrap_key(kek, MEMBER_DEK_WRAP, &wrap_context(member, version))?;
        Ok(Self {
            key,
            member,
            version,
        })
    }
}

impl PartitionRoot for MemberDek {
    fn partition(&self) -> Partition {
        Partition::Member(self.member)
    }

    fn version(&self) -> u32 {
        self.version
    }

    fn file_key(&self, module: &ModuleName, generation: u32) -> Result<FileKey, CryptoError> {
        file_key_of!(self, Self, PERSONAL_FILE_KEY, module, generation)
    }
}

/// The context of a wrapper of one member's key: the member id, then the version of the key it is
/// bound to, as a `u32` big-endian.
pub(crate) fn wrap_context(member: Id, version: u32) -> [u8; 20] {
    let mut context = [0_u8; 20];
    context[..16].copy_from_slice(&member.to_bytes());
    context[16..].copy_from_slice(&version.to_be_bytes());
    context
}

/// The household key (HK): the root of the household partition, versioned. It exists in the locked
/// pool and, wrapped to each adult's public key with HPKE, in `wrappers.db`
/// ([`AuthenticatedRecipient`](crate::AuthenticatedRecipient)). Not `Clone`, `Debug` or `Display`;
/// its slot is wiped when it is dropped.
pub struct HouseholdKey {
    key: SymmetricKey,
    version: u32,
}

impl HoldsKey for HouseholdKey {
    const ROLE: Option<Role> = Some(Role::HouseholdKey);

    fn symmetric(&self, _: Token) -> &SymmetricKey {
        &self.key
    }
}

impl HouseholdKey {
    /// A new household key of version `version`: 256 bits drawn from the CSPRNG of aws-lc-rs into a
    /// slot of the locked pool (`doc/key-management.md` section 2).
    ///
    /// ```
    /// use vilicus_crypto::{HouseholdKey, PartitionRoot};
    /// # vilicus_crypto::harden_process()?;
    /// # vilicus_crypto::lock_key_memory()?;
    /// let household_key = HouseholdKey::generate(1)?;
    /// assert_eq!(household_key.version(), 1);
    /// # Ok::<(), vilicus_crypto::CryptoError>(())
    /// ```
    pub fn generate(version: u32) -> Result<Self, CryptoError> {
        Ok(Self {
            key: SymmetricKey::generate()?,
            version,
        })
    }

    /// The household key of `version` whose bytes are `key`: outside the tests, one opened from a wrap,
    /// which stays an [`UnconfirmedHouseholdKey`](crate::UnconfirmedHouseholdKey) until it is
    /// confirmed.
    pub(crate) fn from_key(key: SymmetricKey, version: u32) -> Self {
        Self { key, version }
    }

    /// The MAC key of the `wrappers.db` record set under this household key,
    /// `vilicus/v1/hk/wrappers-set-mac/` with the household key version in its context (gate
    /// AD36-1).
    pub fn wrapper_set_key(&self) -> Result<WrapperSetKey, CryptoError> {
        let key = derive_child!(self, Self, WRAPPER_SET_KEY, &[&self.version.to_be_bytes()])?;
        Ok(WrapperSetKey::from_key(key, self.version))
    }
}

impl PartitionRoot for HouseholdKey {
    fn partition(&self) -> Partition {
        Partition::Household
    }

    fn version(&self) -> u32 {
        self.version
    }

    fn file_key(&self, module: &ModuleName, generation: u32) -> Result<FileKey, CryptoError> {
        file_key_of!(self, Self, HOUSEHOLD_FILE_KEY, module, generation)
    }
}

/// The root of the home partition (D53), derived from the instance key, so the house runs while
/// every member is locked. Not `Clone`, `Debug` or `Display`; its slot is wiped when it is dropped.
pub struct HomePartitionRoot {
    key: SymmetricKey,
    version: u32,
}

impl HoldsKey for HomePartitionRoot {
    const ROLE: Option<Role> = Some(Role::HomePartitionRoot);

    fn symmetric(&self, _: Token) -> &SymmetricKey {
        &self.key
    }
}

impl PartitionRoot for HomePartitionRoot {
    fn partition(&self) -> Partition {
        Partition::Home
    }

    fn version(&self) -> u32 {
        self.version
    }

    fn file_key(&self, module: &ModuleName, generation: u32) -> Result<FileKey, CryptoError> {
        file_key_of!(self, Self, HOME_FILE_KEY, module, generation)
    }
}

/// The SQLCipher key of one module file, `<module>.<partition>.db`, at one key epoch (D3, AD-5):
/// what the Core keys the file's connections with, through
/// [`with_sqlcipher_key_text`](Self::with_sqlcipher_key_text). Not `Clone`, `Debug` or `Display`;
/// its slot is wiped when it is dropped.
pub struct FileKey {
    key: SymmetricKey,
    module: ModuleName,
    partition: Partition,
    partition_root_version: u32,
    generation: u32,
}

impl HoldsKey for FileKey {
    const ROLE: Option<Role> = None;

    fn symmetric(&self, _: Token) -> &SymmetricKey {
        &self.key
    }
}

impl FileKey {
    /// The module whose file this key opens.
    pub fn module(&self) -> &ModuleName {
        &self.module
    }

    /// The partition whose file this key opens.
    pub fn partition(&self) -> Partition {
        self.partition
    }

    /// The version of the partition root this key derives from: the first half of its key epoch.
    pub fn partition_root_version(&self) -> u32 {
        self.partition_root_version
    }

    /// The file generation this key derives for: the second half of its key epoch.
    pub fn generation(&self) -> u32 {
        self.generation
    }

    #[cfg(test)]
    pub(crate) fn role(&self) -> Role {
        Role::FileKey(PartitionKind::of(self.partition))
    }

    /// Lends SQLCipher's raw key text of this key to `operation`, as
    /// [`SymmetricKey::with_sqlcipher_key_text`] does.
    pub fn with_sqlcipher_key_text<R>(
        &self,
        operation: impl FnOnce(&[u8]) -> R,
    ) -> Result<R, CryptoError> {
        self.key.with_sqlcipher_key_text(operation)
    }
}

/// The Core databases that are not module files, each keyed from a key of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Database {
    /// `core.db`, under the instance key (D9).
    CoreMetadata,
    /// `audit.db`, under the audit key (D114).
    Audit,
}

/// The SQLCipher key of `core.db` or `audit.db`. Not `Clone`, `Debug` or `Display`; its slot is
/// wiped when it is dropped.
pub struct DatabaseKey {
    key: SymmetricKey,
    database: Database,
}

impl HoldsKey for DatabaseKey {
    const ROLE: Option<Role> = None;

    fn symmetric(&self, _: Token) -> &SymmetricKey {
        &self.key
    }
}

impl DatabaseKey {
    /// The database this key opens.
    pub fn database(&self) -> Database {
        self.database
    }

    /// Lends SQLCipher's raw key text of this key to `operation`, as
    /// [`SymmetricKey::with_sqlcipher_key_text`] does.
    pub fn with_sqlcipher_key_text<R>(
        &self,
        operation: impl FnOnce(&[u8]) -> R,
    ) -> Result<R, CryptoError> {
        self.key.with_sqlcipher_key_text(operation)
    }
}

#[cfg(test)]
mod tests;
