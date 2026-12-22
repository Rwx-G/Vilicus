//! The recovery wrapper of a member's DEK (FR-14, D6, D39; Story 4.5): written when a recovery
//! secret is issued, opened when the member types it back.
//!
//! The secret itself, its text, its one display and its partial re-typing are `vilicus-crypto`'s
//! ([`NewRecoverySecret`](vilicus_crypto::NewRecoverySecret)). A [`RecoverySecret`] is one a member
//! typed back, its check symbols valid, so nothing here takes a mistyped one; a
//! [`ConfirmedRecoverySecret`] is a new one whose asked groups were re-typed, and only that one is
//! wrapped. Every derivation spends an admission of the one Argon2id limiter (D128), at a cost held
//! to the same floor and ceiling as a passphrase's.
//!
//! To issue a secret: the member's stored recovery wrapper is read ([`Wrappers::own_dek_wrapper`]),
//! the new secret is generated, shown and confirmed, a derivation of
//! [`current_cost`] is admitted, then [`recovery_wrapper_change`]
//! derives and wraps on a thread of the blocking pool, and [`Wrappers::write`] commits the change.
//!
//! To open one: [`prepare_recovery`], which holds the member's one request in flight, its
//! [`admission`](PreparedRecovery::admission), then [`open`](PreparedRecovery::open) on a thread of
//! the blocking pool.
//!
//! What stands around an attempt is not here: who may start one, its rate limit and its audit, the
//! waiting period and the alerts are stories 9.13 and 9.14's.

use std::fmt;
use std::future::Future;
use std::time::Duration;

use vilicus_crypto::{
    Admission, CheckedCost, ConfirmedRecoverySecret, CryptoError, DerivationPermit, Kdf,
    KekDerivation, MemberDek, PartitionRoot, RecoverySecret, Wrapper, admit_derivation,
    derive_new_recovery_kek, derive_recovery_kek, passphrase_salt,
};
use vilicus_storage::{DekWrapperRow, KekKind, WrapperChange};
use vilicus_types::{Id, PASSPHRASE_SALT_LEN, UtcMillis};

use crate::alert::AdultsAlert;
use crate::keys::{KeyError, OpenedDek, Wrappers};
use crate::unlock::{UnlockGate, UnlockTicket, current_cost};

#[cfg(test)]
mod tests;

/// Why a recovery secret opened or wrapped no DEK.
#[derive(Debug)]
#[non_exhaustive]
pub enum RecoveryRefused {
    /// The member has no recovery wrapper.
    NoRecoveryWrapper,
    /// The recovery wrapper is not derived by Argon2id, or its salt is not 16 bytes.
    NotARecoveryWrapper,
    /// The wrapper header's cost is below the floor or above the ceiling (D128).
    Cost(CryptoError),
    /// The member has another unlock or recovery in flight (D128).
    InFlight,
    /// The DEK to wrap is older than the one the member's recovery wrapper holds.
    StaleDek,
    /// The limiter admitted no derivation in time: retryable, and the time waited is not said.
    Busy,
    /// The secret is well formed but does not open the DEK: another member's, or a replaced one.
    WrongSecret,
    /// A key operation failed.
    Crypto(CryptoError),
    /// `wrappers.db` was refused or failed.
    Keys(KeyError),
}

impl RecoveryRefused {
    /// The alert for every adult, when the member's DEK wrapper is one no Core writes or `wrappers.db`
    /// shows tampering. The recovery's caller raises it. An edited wrapper that keeps its form gives none:
    /// it opens no better than with a wrong secret, and cannot be told from one.
    pub fn alert(&self) -> Option<AdultsAlert> {
        match self {
            Self::NotARecoveryWrapper | Self::Cost(_) => Some(AdultsAlert::WrappersRefused),
            Self::Keys(error) => error.alert(),
            _ => None,
        }
    }
}

impl fmt::Display for RecoveryRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoRecoveryWrapper => formatter.write_str("the member has no recovery secret"),
            Self::NotARecoveryWrapper => {
                formatter.write_str("the recovery wrapper is not an Argon2id wrapper")
            }
            Self::Cost(error) | Self::Crypto(error) => write!(formatter, "{error}"),
            Self::InFlight => formatter.write_str("another request of this member is in flight"),
            Self::StaleDek => formatter.write_str("the member's key was replaced meanwhile"),
            Self::Busy => formatter.write_str("no derivation could start in time: retry later"),
            Self::WrongSecret => formatter.write_str("the recovery secret did not open the key"),
            Self::Keys(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for RecoveryRefused {}

impl From<KeyError> for RecoveryRefused {
    fn from(error: KeyError) -> Self {
        Self::Keys(error)
    }
}

impl From<CryptoError> for RecoveryRefused {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::Argon2idBusy => Self::Busy,
            other => Self::Crypto(other),
        }
    }
}

/// A recovery secret and the member's recovery wrapper it is tried on, its header checked: what is
/// left is the derivation. It is the member's one request in flight until it is dropped.
pub struct PreparedRecovery<'g> {
    _ticket: UnlockTicket<'g>,
    secret: RecoverySecret,
    row: DekWrapperRow,
    wrapper: Wrapper,
    cost: CheckedCost,
    salt: [u8; PASSPHRASE_SALT_LEN],
}

/// Reads `member`'s recovery wrapper from `wrappers` and checks its header, before anything is
/// queued: the cost within the floor and the ceiling, the salt 16 bytes. `secret` passed its check
/// symbols when it was read. Refused while `gate` has another unlock or recovery of `member` in
/// flight, so one member's recoveries never fill the limiter's queue (D128).
pub fn prepare_recovery<'g>(
    gate: &'g UnlockGate,
    member: Id,
    secret: RecoverySecret,
    wrappers: &Wrappers,
) -> Result<PreparedRecovery<'g>, RecoveryRefused> {
    let row = wrappers
        .own_dek_wrapper(member, KekKind::Recovery)?
        .ok_or(RecoveryRefused::NoRecoveryWrapper)?;
    let ticket = gate
        .begin_recovery(member)
        .ok_or(RecoveryRefused::InFlight)?;
    let wrapper = Wrapper::from_bytes(&row.wrapper).map_err(KeyError::Format)?;
    let Kdf::Argon2id(params) = wrapper.kdf() else {
        return Err(RecoveryRefused::NotARecoveryWrapper);
    };
    let salt = wrapper
        .kek_reference()
        .try_into()
        .map_err(|_| RecoveryRefused::NotARecoveryWrapper)?;
    let cost = CheckedCost::new(params).map_err(RecoveryRefused::Cost)?;
    Ok(PreparedRecovery {
        _ticket: ticket,
        secret,
        row,
        wrapper,
        cost,
        salt,
    })
}

impl PreparedRecovery<'_> {
    /// The limiter's admission of this derivation, with `sleep`, the runtime's timer, for the wait
    /// bound ([`admit_derivation`]).
    pub fn admission<T: Future<Output = ()>>(
        &self,
        sleep: impl FnOnce(Duration) -> T,
    ) -> Admission<'static, T> {
        admit_derivation(&self.cost, sleep)
    }

    /// Derives the recovery KEK, spending `permit`, and opens the member's DEK with it, on a thread
    /// of the blocking pool. The secret is wiped whatever the outcome; one that does not open the
    /// DEK is [`RecoveryRefused::WrongSecret`].
    pub fn open(self, permit: DerivationPermit<'_>) -> Result<OpenedDek, RecoveryRefused> {
        let kek = derive_recovery_kek(permit, &self.cost, &self.secret, &self.salt)?;
        match MemberDek::unwrap(&self.wrapper, &kek, self.row.member, self.row.dek_version) {
            Ok(dek) => Ok(OpenedDek::new(dek, self.row)),
            Err(CryptoError::Open) => Err(RecoveryRefused::WrongSecret),
            Err(other) => Err(other.into()),
        }
    }
}

/// The change that makes `secret` the recovery secret of `dek`'s member: `dek` wrapped under the
/// KEK Argon2id derives from it at the current cost with a new salt, spending `permit`, an
/// admission of [`current_cost`]. The secret is wiped before this returns, and nothing but the KEK's
/// wrapper is kept of it.
///
/// `previous` is the member's recovery wrapper as it was read when the secret was issued, `None`
/// when they had none. A member has one recovery wrapper, so the write that commits the change
/// removes the previous one in the same statement, and the secret it was made from opens nothing any
/// more (AC5). The change is conditional on what was read: it replaces that wrapper and no other
/// ([`WrapperChange::ReplaceDekWrapper`]), or is the first while there is still none
/// ([`WrapperChange::InsertDekWrapper`]). So of two secrets issued at once the second write is
/// refused (`WrapperSuperseded`), and its member is told that the paper in their hand is worthless,
/// where an unconditional write would silently void the first paper.
///
/// `dek` must be at least as new as the one `previous` holds, or the change is refused
/// ([`RecoveryRefused::StaleDek`]) before anything is derived: with the condition above, a DEK
/// replaced meanwhile is never put back over a newer one. A first wrapper has no version to be held
/// to here.
///
/// A secret typed back is not one to wrap, even the one the member just recovered with:
///
/// ```compile_fail,E0308
/// use vilicus_core::recovery::recovery_wrapper_change;
/// use vilicus_crypto::{DerivationPermit, MemberDek, RecoverySecret};
/// use vilicus_types::{Id, UtcMillis};
///
/// fn again(permit: DerivationPermit<'_>, dek: &MemberDek, typed: RecoverySecret, at: UtcMillis, id: Id) {
///     let _change = recovery_wrapper_change(permit, dek, typed, None, at, id);
/// }
/// ```
pub fn recovery_wrapper_change(
    permit: DerivationPermit<'_>,
    dek: &MemberDek,
    secret: ConfirmedRecoverySecret,
    previous: Option<DekWrapperRow>,
    created_at: UtcMillis,
    wrapper_id: Id,
) -> Result<WrapperChange, RecoveryRefused> {
    if previous
        .as_ref()
        .is_some_and(|previous| previous.dek_version > dek.version())
    {
        return Err(RecoveryRefused::StaleDek);
    }
    let cost = current_cost()?;
    let salt = passphrase_salt()?;
    let kek = derive_new_recovery_kek(permit, &cost, &secret, &salt)?;
    drop(secret);
    let row = Wrappers::dek_wrapper_row(
        dek,
        KekKind::Recovery,
        &kek,
        Kdf::Argon2id(cost.params()),
        KekDerivation::Direct,
        salt.to_vec(),
        created_at,
        wrapper_id,
    )?;
    Ok(replacing(row, previous))
}

/// The change that writes `row` in place of `previous`, or as the first, if that is still so.
fn replacing(row: DekWrapperRow, previous: Option<DekWrapperRow>) -> WrapperChange {
    match previous {
        Some(previous) => WrapperChange::ReplaceDekWrapper {
            row,
            replaces: previous.wrapper,
        },
        None => WrapperChange::InsertDekWrapper(row),
    }
}
