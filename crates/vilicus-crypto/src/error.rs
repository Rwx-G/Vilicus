//! The errors of the crate: a refused key operation, a refused wrapper encoding, and key memory
//! that could not be set up or handed out.

use core::fmt;

/// A key operation that did not complete. No variant carries key material or says more than
/// which step failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// The CSPRNG of aws-lc-rs failed to fill a key or a nonce, or the operating system's
    /// generator a salt.
    Random,
    /// The secret is longer than any passphrase the Core accepts
    /// ([`SecretText::MAX_LEN`](crate::SecretText::MAX_LEN)).
    SecretTooLong,
    /// AES-256-GCM, or HPKE for a wrap to a public key, refused to seal.
    Seal,
    /// ECDSA refused to sign.
    Sign,
    /// The wrapper did not open: a wrong key, another context, or a wrapper whose bytes were
    /// changed. AES-256-GCM does not tell these apart, and neither does this error, for HPKE
    /// wrappers too.
    Open,
    /// HKDF-SHA-256 refused to derive, or the public key of a private key could not be computed.
    Derive,
    /// A part of a derivation's context is longer than `u16::MAX` bytes, the most its length
    /// prefix holds.
    ContextPartTooLong {
        /// Its length in bytes.
        len: usize,
    },
    /// A wrapper was made or opened with an empty context, which would let two wrappers of one
    /// purpose under one KEK open in each other's place.
    EmptyContext,
    /// The salt or credential reference given to a new wrapper is longer than
    /// [`MAX_KEK_REFERENCE_LEN`](crate::MAX_KEK_REFERENCE_LEN).
    KekReferenceTooLong {
        /// Its length in bytes.
        len: usize,
    },
    /// The key pool gave no slot for the key or for a working buffer of the operation.
    KeyMemory(KeyMemoryError),
    /// A key's credential file could not be opened or read.
    Credential {
        /// The `errno` of the failed call, 0 when the system gave none.
        errno: i32,
    },
    /// A key's credential file does not hold exactly one 256-bit key.
    CredentialLength,
    /// A record of a MAC's input is longer than `u32::MAX` bytes, or the input holds more than
    /// `u32::MAX` records: the most their `u32` length or count holds.
    MacInputTooLong {
        /// The length or the count.
        len: usize,
    },
    /// A MAC did not verify: the authenticated bytes, the key or the tag differ from those it was
    /// computed with. The check does not tell these apart, and neither does this error.
    Mac,
    /// A MAC, or a wrap made under a household key, states another version than the household key it
    /// is checked or opened with.
    HouseholdKeyVersion {
        /// The version the value states.
        stated: u32,
        /// The version of the key it is checked with.
        held: u32,
    },
    /// An Argon2id cost is below the floor or above the ceiling of D128, or one the `argon2` crate
    /// refuses: refused before the derivation is queued.
    Argon2idCost {
        /// m, in KiB.
        memory_kib: u32,
        /// t.
        passes: u32,
        /// p.
        lanes: u32,
    },
    /// A wrapper names another KDF than Argon2id where a passphrase KEK is derived.
    NotArgon2id,
    /// A passphrase is longer than `vilicus_types::PASSPHRASE_MAX_LEN` bytes, or its NFC form
    /// longer than the derivation's buffer.
    PassphraseTooLong,
    /// A salt is not as long as the derivation requires.
    SaltLength {
        /// Its length in bytes.
        len: usize,
    },
    /// The Argon2id limiter admitted no derivation within `vilicus_types::ARGON2ID_QUEUE_WAIT`:
    /// retryable. The time waited is not part of the error, so it never reaches a client.
    Argon2idBusy,
    /// A derivation was given the permit of another cost than its own.
    PermitMismatch,
    /// A typed secret is not one the Core could have printed.
    WrittenSecret(WrittenSecretError),
    /// As many written secrets as the crate holds at once are waiting for a person already: retry
    /// once one is finished or given up.
    WrittenSecretsExhausted,
    /// The `argon2` crate refused a derivation: never expected once the cost, the salt and the
    /// buffer are checked, and never retried.
    Argon2id,
    /// The creation time of a wrap whose id the crate makes is before the Unix epoch, which that id
    /// cannot hold.
    CreationTime,
    /// An enrollment token is not the one its member was added with: a wrong one, or another
    /// member's.
    TokenRefused,
    /// Two values of one operation belong to two members, such as the key pairs of one and the DEK
    /// of another.
    OtherMember,
}

impl From<KeyMemoryError> for CryptoError {
    fn from(error: KeyMemoryError) -> Self {
        Self::KeyMemory(error)
    }
}

impl From<WrittenSecretError> for CryptoError {
    fn from(error: WrittenSecretError) -> Self {
        Self::WrittenSecret(error)
    }
}

impl fmt::Display for CryptoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Random => formatter.write_str("the CSPRNG failed"),
            Self::SecretTooLong => formatter.write_str("the secret is too long"),
            Self::Seal => formatter.write_str("the wrap could not be sealed"),
            Self::Sign => formatter.write_str("the signature could not be made"),
            Self::Open => formatter.write_str("the wrapper did not open"),
            Self::Derive => formatter.write_str("the key could not be derived"),
            Self::ContextPartTooLong { len } => {
                write!(
                    formatter,
                    "derivation context part of {len} bytes is too long"
                )
            }
            Self::EmptyContext => formatter.write_str("a wrapper's context is empty"),
            Self::KekReferenceTooLong { len } => {
                write!(
                    formatter,
                    "salt or credential reference of {len} bytes is too long"
                )
            }
            Self::KeyMemory(error) => write!(formatter, "{error}"),
            Self::Credential { errno } => {
                write!(
                    formatter,
                    "the key's credential could not be read (errno {errno})"
                )
            }
            Self::CredentialLength => {
                formatter.write_str("the key's credential does not hold exactly one 256-bit key")
            }
            Self::MacInputTooLong { len } => {
                write!(
                    formatter,
                    "MAC input part or record count of {len} is too long"
                )
            }
            Self::Mac => formatter.write_str("the MAC did not verify"),
            Self::HouseholdKeyVersion { stated, held } => write!(
                formatter,
                "the value states household key version {stated}, the key is version {held}"
            ),
            Self::Argon2idCost {
                memory_kib,
                passes,
                lanes,
            } => write!(
                formatter,
                "the Argon2id cost m = {memory_kib} KiB, t = {passes}, p = {lanes} is outside the \
                 floor and ceiling"
            ),
            Self::NotArgon2id => formatter.write_str("the wrapper's KDF is not Argon2id"),
            Self::PassphraseTooLong => formatter.write_str("the passphrase is too long"),
            Self::SaltLength { len } => write!(formatter, "a salt of {len} bytes is refused"),
            Self::Argon2idBusy => {
                formatter.write_str("no Argon2id derivation could start in time: retry later")
            }
            Self::PermitMismatch => {
                formatter.write_str("the derivation permit was admitted for another cost")
            }
            Self::WrittenSecret(error) => write!(formatter, "{error}"),
            Self::WrittenSecretsExhausted => {
                formatter.write_str("too many written secrets are in use: retry later")
            }
            Self::Argon2id => formatter.write_str("the Argon2id derivation was refused"),
            Self::CreationTime => {
                formatter.write_str("the wrap's creation time is before the Unix epoch")
            }
            Self::TokenRefused => formatter.write_str("the enrollment token was refused"),
            Self::OtherMember => formatter.write_str("the values belong to two members"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Why a typed secret was refused: found from its text alone, before anything is derived from it.
/// It says no more than the group to look at again, never a position in it or what was typed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WrittenSecretError {
    /// It does not have as many symbols as a secret has, or is far too long to be one.
    Length,
    /// A group is mistyped: the first whose check symbol does not hold, or, when a new secret is
    /// re-typed, the first that differs from the secret.
    Group {
        /// The group's number, from 1.
        group: usize,
    },
    /// Its length and check symbols are a secret's, but its mark is another's: a secret of another
    /// kind, or of a later format of the same length and check. A format that changes either is
    /// refused as [`Length`](Self::Length) or [`Group`](Self::Group).
    OtherSecret,
}

impl fmt::Display for WrittenSecretError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length => formatter.write_str("the secret does not have the expected length"),
            Self::Group { group } => write!(formatter, "group {group} of the secret is mistyped"),
            Self::OtherSecret => formatter.write_str("this is not a secret of the expected kind"),
        }
    }
}

impl std::error::Error for WrittenSecretError {}

/// Key memory that could not be set up at the Core's start, or a slot the pool could not hand
/// out (spine AD-4, D131). Each start error stops the Core: none is answered by keeping keys
/// in unlocked memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyMemoryError {
    /// `PR_SET_DUMPABLE` 0, `RLIMIT_CORE` 0 or reading them back failed.
    Harden {
        /// The `errno` of the failed call.
        errno: i32,
    },
    /// The key pool was asked for in a process that is still dumpable or may write a core file:
    /// [`harden_process`](crate::harden_process) comes first.
    NotHardened,
    /// The process holds `CAP_IPC_LOCK`, which the Core's unit never grants: with it,
    /// `LimitMEMLOCK` bounds nothing.
    CapIpcLock,
    /// `/proc/self/status` could not be read or did not hold the field asked for.
    ProcessStatus {
        /// The `errno` of the failed read, 0 for a missing or unreadable field.
        errno: i32,
    },
    /// Mapping the pool or protecting its guard pages failed.
    Map {
        /// The `errno` of the failed call.
        errno: i32,
    },
    /// An `madvise` of the pool failed.
    Advise {
        /// The advice refused.
        advice: &'static str,
        /// The `errno` of the failed call.
        errno: i32,
    },
    /// `mlock` refused the pool: the Core's `LimitMEMLOCK` is below the pool's size.
    Lock {
        /// The pool's size in bytes, what `mlock` was asked to lock.
        bytes: usize,
        /// The `errno` of the failed call.
        errno: i32,
    },
    /// `mlock` refused the working memory of an Argon2id derivation: the Core's `LimitMEMLOCK`
    /// does not cover the key pool and the Argon2id memory budget. The derivation does not run.
    WorkingMemoryLock {
        /// The working memory's size in bytes, what `mlock` was asked to lock.
        bytes: usize,
        /// The `errno` of the failed call.
        errno: i32,
    },
    /// The process already has its key pool.
    AlreadyLocked,
    /// Blocking SIGTERM, opening its signalfd or starting the thread that takes it failed.
    Sigterm {
        /// The error number of the failed call.
        errno: i32,
    },
    /// SIGTERM was to be blocked while other threads run, which would still receive it.
    ThreadsRunning {
        /// The process's thread count.
        threads: usize,
    },
    /// No key pool is locked yet, so no key can be created.
    NotLocked,
    /// Every slot of the pool is in use.
    Exhausted,
    /// The pool was wiped as the process ends; it hands out no slot.
    Wiped,
}

impl fmt::Display for KeyMemoryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Harden { errno } => {
                write!(
                    formatter,
                    "the process could not be made non-dumpable (errno {errno})"
                )
            }
            Self::NotHardened => formatter.write_str(
                "the key pool needs a non-dumpable process with RLIMIT_CORE 0: harden it first",
            ),
            Self::CapIpcLock => formatter
                .write_str("the process holds CAP_IPC_LOCK, which the Core's unit never grants"),
            Self::ProcessStatus { errno } => {
                write!(
                    formatter,
                    "/proc/self/status could not be read (errno {errno})"
                )
            }
            Self::Map { errno } => write!(
                formatter,
                "the key pool could not be mapped (errno {errno})"
            ),
            Self::Advise { advice, errno } => {
                write!(formatter, "{advice} of the key pool failed (errno {errno})")
            }
            Self::Lock { bytes, errno } => write!(
                formatter,
                "mlock refused the key pool of {bytes} bytes (errno {errno}): the Core's \
                 LimitMEMLOCK must cover it, and it does not start on unlocked memory"
            ),
            Self::WorkingMemoryLock { bytes, errno } => write!(
                formatter,
                "mlock refused {bytes} bytes of Argon2id working memory or of a secret (errno \
                 {errno}): the Core's LimitMEMLOCK must cover the key pool and the Argon2id memory \
                 budget, and neither is held in unlocked memory"
            ),
            Self::AlreadyLocked => formatter.write_str("the process already has its key pool"),
            Self::Sigterm { errno } => {
                write!(
                    formatter,
                    "SIGTERM could not be taken on a thread of its own (errno {errno})"
                )
            }
            Self::ThreadsRunning { threads } => write!(
                formatter,
                "SIGTERM must be blocked while the process has one thread, not {threads}"
            ),
            Self::NotLocked => formatter.write_str("no key pool is locked"),
            Self::Exhausted => formatter.write_str("every slot of the key pool is in use"),
            Self::Wiped => formatter.write_str("the key pool was wiped"),
        }
    }
}

impl std::error::Error for KeyMemoryError {}

/// A refused encoding of a stored value of the crate, a wrapper or a wrapper set MAC. A refused
/// value is never repaired, read under another version or checked with other algorithms than it
/// names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WrapperError {
    /// The bytes end before the wrapper does.
    Truncated,
    /// Bytes follow the end of the wrapper.
    TrailingBytes,
    /// The format version is older than
    /// [`OLDEST_ACCEPTED_FORMAT_VERSION`](crate::OLDEST_ACCEPTED_FORMAT_VERSION): a downgrade.
    OlderThanAccepted {
        /// The version the bytes state.
        version: u16,
    },
    /// The format version is newer than [`FORMAT_VERSION`](crate::FORMAT_VERSION).
    UnknownVersion {
        /// The version the bytes state.
        version: u16,
    },
    /// The KDF identifier names no KDF of the format version.
    UnknownKdf {
        /// The identifier the bytes state.
        id: u16,
    },
    /// The KEK derivation identifier names no derivation of the format version.
    UnknownKekDerivation {
        /// The identifier the bytes state.
        id: u16,
    },
    /// The AEAD identifier names no AEAD of the format version.
    UnknownAead {
        /// The identifier the bytes state.
        id: u16,
    },
    /// The Argon2 version of an Argon2id KDF is not 0x13, the one the suite uses.
    UnknownArgon2Version {
        /// The version the bytes state.
        version: u32,
    },
    /// The salt or credential reference is longer than
    /// [`MAX_KEK_REFERENCE_LEN`](crate::MAX_KEK_REFERENCE_LEN).
    KekReferenceTooLong {
        /// The length the bytes state.
        len: usize,
    },
    /// The creation time is outside the instants `vilicus_types::UtcMillis` holds.
    InvalidCreationTime,
    /// The wrapper id is not a UUIDv7.
    InvalidId,
    /// The MAC algorithm identifier of a stored MAC names no algorithm of its format version.
    UnknownMacAlgorithm {
        /// The identifier the bytes state.
        id: u16,
    },
    /// The HPKE KEM identifier of a public key or a public-key wrapper is not the suite's.
    UnknownKem {
        /// The identifier the bytes state.
        id: u16,
    },
    /// The public key is not the canonical encoding of its X25519 value: a wrap to it would never
    /// open.
    NonCanonicalPublicKey,
    /// The Argon2id cost stated beside the backup public key or in a backup seal is outside the
    /// bounds of its format version, or one the `argon2` crate refuses.
    BackupKeyCost {
        /// m, in KiB.
        memory_kib: u32,
        /// t.
        passes: u32,
        /// p.
        lanes: u32,
    },
    /// A backup seal states an item kind, or an item number, its format version does not define.
    UnknownBackupItem {
        /// The kind the bytes state.
        kind: u16,
        /// The number the bytes state.
        number: u64,
    },
}

impl fmt::Display for WrapperError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => formatter.write_str("wrapper truncated"),
            Self::TrailingBytes => formatter.write_str("bytes after the end of the wrapper"),
            Self::OlderThanAccepted { version } => {
                write!(
                    formatter,
                    "wrapper format version {version} is older than accepted"
                )
            }
            Self::UnknownVersion { version } => {
                write!(formatter, "unknown wrapper format version {version}")
            }
            Self::UnknownKdf { id } => write!(formatter, "unknown KDF identifier {id:#06x}"),
            Self::UnknownKekDerivation { id } => {
                write!(formatter, "unknown KEK derivation identifier {id:#06x}")
            }
            Self::UnknownAead { id } => write!(formatter, "unknown AEAD identifier {id:#06x}"),
            Self::UnknownArgon2Version { version } => {
                write!(formatter, "unknown Argon2 version {version:#x}")
            }
            Self::KekReferenceTooLong { len } => {
                write!(
                    formatter,
                    "salt or credential reference of {len} bytes is too long"
                )
            }
            Self::InvalidCreationTime => formatter.write_str("wrapper creation time out of range"),
            Self::InvalidId => formatter.write_str("wrapper id is not a UUIDv7"),
            Self::UnknownMacAlgorithm { id } => {
                write!(formatter, "unknown MAC algorithm identifier {id:#06x}")
            }
            Self::UnknownKem { id } => write!(formatter, "unknown KEM identifier {id:#06x}"),
            Self::NonCanonicalPublicKey => {
                formatter.write_str("the public key is not canonically encoded")
            }
            Self::BackupKeyCost {
                memory_kib,
                passes,
                lanes,
            } => write!(
                formatter,
                "the backup key's Argon2id cost m = {memory_kib} KiB, t = {passes}, p = {lanes} is \
                 outside the bounds of its format version"
            ),
            Self::UnknownBackupItem { kind, number } => {
                write!(
                    formatter,
                    "unknown backup item {number} of kind {kind:#06x}"
                )
            }
        }
    }
}

impl std::error::Error for WrapperError {}
