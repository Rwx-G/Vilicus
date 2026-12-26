//! The steps of a written secret, held by types so that none is skipped by mistake (FR-7, FR-14).
//!
//! A [`NewSecret`] can only be shown; showing it gives a [`ShownSecret`], which can only be
//! confirmed, by re-typing the groups it asks for; that gives a [`ConfirmedSecret`], the only type
//! something new is protected with. A secret read back from paper is a [`TypedSecret`], which
//! opens what an earlier one protected, and is never shown and never taken for a new one: its check
//! symbols hold, which anyone can compute, so nothing says that the Core generated it.
//!
//! For the recovery secret (D6, D39; `doc/key-management.md` sections 3 and 6), a KEK that wraps
//! comes from a [`ConfirmedRecoverySecret`]
//! ([`derive_new_recovery_kek`](crate::derive_new_recovery_kek)) and one that opens from a
//! [`RecoverySecret`] ([`derive_recovery_kek`](crate::derive_recovery_kek)). The types say that the
//! asked groups reached the Core again, not that a person read them from paper: a caller that kept
//! the text it was lent could send them itself.
//!
//! For the backup secret (D106), the public key a host backs up to comes from a
//! [`ConfirmedBackupSecret`]
//! ([`derive_new_backup_public_key`](crate::derive_new_backup_public_key)) and nothing else, and the
//! private key of a restore, which gives no public key, from a [`BackupSecret`]
//! ([`derive_backup_private_key`](crate::derive_backup_private_key)).
//!
//! For the admin recovery code (D101), the hash a host stores comes from a [`ConfirmedAdminCode`]
//! ([`AdminCodeHash::of_new`](crate::AdminCodeHash::of_new)), and an [`AdminCode`] is what root types
//! back.
//!
//! **Where a secret leaves the crate.** It must reach the person once, so [`NewSecret::show`] lends
//! its text to the caller. Until then and from then on it is in the locked pool, and the crate never
//! writes it anywhere else but in the locked working memory of its derivation. What the caller does
//! with the lent text, the frame to the client, the page, the paper, is outside the crate's claim
//! (`doc/key-management.md` section 3), as is the buffer a typed secret arrives in, which its owner
//! wipes.

use super::{Administration, Backup, Recovery, SECRET_GROUPS, SecretKind, WrittenSecret};
use crate::error::{CryptoError, WrittenSecretError};
use crate::memory::os_random;

#[cfg(test)]
mod tests;

/// A new recovery secret.
pub type NewRecoverySecret = NewSecret<Recovery>;

/// A recovery secret shown to its member and not yet confirmed.
pub type ShownRecoverySecret = ShownSecret<Recovery>;

/// A new recovery secret whose asked groups its member re-typed: what a recovery wrapper is made
/// from.
pub type ConfirmedRecoverySecret = ConfirmedSecret<Recovery>;

/// A recovery secret a member typed back: what a recovery wrapper is opened with.
pub type RecoverySecret = TypedSecret<Recovery>;

/// A new backup secret.
pub type NewBackupSecret = NewSecret<Backup>;

/// A backup secret shown to the instance admin and not yet confirmed.
pub type ShownBackupSecret = ShownSecret<Backup>;

/// A new backup secret whose asked groups the instance admin re-typed: what the backup public key is
/// derived from.
pub type ConfirmedBackupSecret = ConfirmedSecret<Backup>;

/// A backup secret typed back at a restore or a content check. A recovery secret is not one, and is
/// refused by its mark before anything is derived from it, as this one is in the other's place.
pub type BackupSecret = TypedSecret<Backup>;

/// A new admin recovery code.
pub type NewAdminCode = NewSecret<Administration>;

/// An admin recovery code shown at the host and not yet confirmed.
pub type ShownAdminCode = ShownSecret<Administration>;

/// A new admin recovery code whose asked groups were re-typed: what its stored hash is made from.
pub type ConfirmedAdminCode = ConfirmedSecret<Administration>;

/// An admin recovery code typed back at the host. A secret of another kind is not one.
pub type AdminCode = TypedSecret<Administration>;

/// Groups of a new secret the person re-types to show it was copied (FR-7, D160).
pub const RETYPED_GROUPS: usize = 3;

const _: () = assert!(RETYPED_GROUPS > 0 && RETYPED_GROUPS < SECRET_GROUPS);
const _: () = assert!(SECRET_GROUPS <= u8::BITS as usize);

/// The numbers, from 1 and ascending, of the groups the set bits of `byte` choose; `None` when it
/// chooses another count than [`RETYPED_GROUPS`]. Every choice of groups is given by equally many
/// bytes, so a uniform byte, drawn again until it gives one, chooses uniformly.
fn groups_of(byte: u8) -> Option<[usize; RETYPED_GROUPS]> {
    let mut groups = [0; RETYPED_GROUPS];
    let mut count = 0;
    for index in (0..SECRET_GROUPS).filter(|index| byte >> index & 1 == 1) {
        *groups.get_mut(count)? = index + 1;
        count += 1;
    }
    (count == RETYPED_GROUPS).then_some(groups)
}

/// A uniform choice of [`RETYPED_GROUPS`] groups by the operating system's generator.
fn random_groups() -> Result<[usize; RETYPED_GROUPS], CryptoError> {
    loop {
        let mut byte = [0_u8];
        os_random(&mut byte)?;
        if let Some(groups) = groups_of(byte[0]) {
            return Ok(groups);
        }
    }
}

/// A new secret nobody has seen yet, in a slot of the locked pool. Not `Clone` or `Debug`.
///
/// ```
/// use vilicus_crypto::{NewRecoverySecret, SECRET_TEXT_LEN};
/// # vilicus_crypto::harden_process()?;
/// # vilicus_crypto::lock_key_memory()?;
///
/// let (shown, len) = NewRecoverySecret::generate()?.show(|text| text.len())?;
/// assert_eq!(len, SECRET_TEXT_LEN);
/// assert!(shown.confirm(["", "", ""]).is_err());
/// # Ok::<(), vilicus_crypto::CryptoError>(())
/// ```
///
/// It is shown once:
///
/// ```compile_fail,E0382
/// let secret = vilicus_crypto::NewRecoverySecret::generate()?;
/// let _shown = secret.show(|_| ())?;
/// let _again = secret.show(|_| ())?;
/// # Ok::<(), vilicus_crypto::CryptoError>(())
/// ```
///
/// and never formatted:
///
/// ```compile_fail,E0277
/// let secret = vilicus_crypto::NewRecoverySecret::generate()?;
/// println!("{secret:?}");
/// # Ok::<(), vilicus_crypto::CryptoError>(())
/// ```
pub struct NewSecret<K: SecretKind> {
    secret: WrittenSecret<K>,
}

impl<K: SecretKind> NewSecret<K> {
    /// A new random secret; [`CryptoError::WrittenSecretsExhausted`] when too many are waiting for
    /// a person already.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self {
            secret: WrittenSecret::generate()?,
        })
    }

    /// Lends the secret as it is printed, ASCII, to `show`, the one time it leaves the crate (the
    /// module documentation), under the guard of a key operation, and returns what `show` returned
    /// with the secret to confirm, its groups to re-type chosen at random. When it fails the secret
    /// is wiped, and the person is given another.
    pub fn show<R>(
        mut self,
        show: impl FnOnce(&[u8]) -> R,
    ) -> Result<(ShownSecret<K>, R), CryptoError> {
        let asked = random_groups()?;
        let shown = self.secret.with_printed_text(show)?;
        Ok((
            ShownSecret {
                secret: self.secret,
                asked,
            },
            shown,
        ))
    }

    /// The new secret whose text is `text`, for the key memory harness, which looks for a secret it
    /// knows.
    #[cfg(feature = "testing")]
    pub(crate) fn planted(text: &str) -> Result<Self, CryptoError> {
        Ok(Self {
            secret: WrittenSecret::read(text)?,
        })
    }
}

/// A secret shown to the person, waiting for them to re-type the groups it asks for. Not `Clone` or
/// `Debug`; it cannot be shown again.
///
/// ```compile_fail,E0599
/// let (shown, ()) = vilicus_crypto::NewRecoverySecret::generate()?.show(|_| ())?;
/// let _again = shown.show(|_| ())?;
/// # Ok::<(), vilicus_crypto::CryptoError>(())
/// ```
///
/// No KEK is derived from it before it is confirmed:
///
/// ```compile_fail,E0308
/// use vilicus_crypto::{CheckedCost, DerivationPermit, ShownRecoverySecret, derive_new_recovery_kek};
///
/// fn early(permit: DerivationPermit<'_>, cost: &CheckedCost, shown: &ShownRecoverySecret) {
///     let _kek = derive_new_recovery_kek(permit, cost, shown, &[0; 16]);
/// }
/// ```
pub struct ShownSecret<K: SecretKind> {
    secret: WrittenSecret<K>,
    asked: [usize; RETYPED_GROUPS],
}

impl<K: SecretKind> ShownSecret<K> {
    /// The numbers of the groups to re-type, from 1 and ascending.
    pub fn asked_groups(&self) -> [usize; RETYPED_GROUPS] {
        self.asked
    }

    /// Checks `typed`, one text per group of [`asked_groups`](Self::asked_groups) in that order,
    /// against those groups alone, each compared in constant time. The refusal names the first group
    /// that differs, and gives the secret back so that the person may type the same groups again.
    pub fn confirm(
        self,
        typed: [&str; RETYPED_GROUPS],
    ) -> Result<ConfirmedSecret<K>, RetypeRefused<K>> {
        for (group, typed) in self.asked.into_iter().zip(typed) {
            let error = match self.secret.group_is(group - 1, typed) {
                Ok(true) => continue,
                Ok(false) => WrittenSecretError::Group { group }.into(),
                Err(error) => error,
            };
            return Err(RetypeRefused { error, shown: self });
        }
        Ok(ConfirmedSecret {
            secret: self.secret,
        })
    }
}

/// Why a new secret was not confirmed, and the secret, still to confirm.
pub struct RetypeRefused<K: SecretKind> {
    /// [`WrittenSecretError::Group`] for the first group that differs, or a key memory failure.
    pub error: CryptoError,
    /// The secret, which asks for the same groups.
    pub shown: ShownSecret<K>,
}

/// A new secret whose asked groups were re-typed: the only one something new is protected with. In
/// a slot of the locked pool, wiped when it is dropped. Not `Clone` or `Debug`.
///
/// A secret read back is not one, so the secret a member just recovered with cannot be wrapped again
/// in place of their new one:
///
/// ```compile_fail,E0308
/// use vilicus_crypto::{CheckedCost, DerivationPermit, RecoverySecret, derive_new_recovery_kek};
///
/// fn again(permit: DerivationPermit<'_>, cost: &CheckedCost, typed: &RecoverySecret) {
///     let _kek = derive_new_recovery_kek(permit, cost, typed, &[0; 16]);
/// }
/// ```
pub struct ConfirmedSecret<K: SecretKind> {
    secret: WrittenSecret<K>,
}

impl<K: SecretKind> ConfirmedSecret<K> {
    /// The secret, for its derivation.
    pub(crate) fn written(&self) -> &WrittenSecret<K> {
        &self.secret
    }
}

/// A secret read back from what a person typed, its check symbols valid: it opens what an earlier
/// one protects. In a slot of the locked pool, wiped when it is dropped. Not `Clone` or `Debug`.
///
/// ```compile_fail,E0277
/// fn log(secret: &vilicus_crypto::RecoverySecret) {
///     println!("{secret:?}");
/// }
/// ```
pub struct TypedSecret<K: SecretKind> {
    secret: WrittenSecret<K>,
}

impl<K: SecretKind> TypedSecret<K> {
    /// The secret a person typed as `typed`: letters in either case, look-alike characters read as
    /// the symbol they stand for, hyphens and white space anywhere. A mistyped secret is refused
    /// here ([`CryptoError::WrittenSecret`]), before anything is derived from it, since a derivation
    /// takes only a checked type; one far longer than a secret is refused unread. `typed` stays the
    /// caller's to wipe.
    ///
    /// ```
    /// use vilicus_crypto::{CryptoError, RecoverySecret, WrittenSecretError};
    /// # vilicus_crypto::harden_process()?;
    /// # vilicus_crypto::lock_key_memory()?;
    ///
    /// assert!(matches!(
    ///     RecoverySecret::read("not a recovery secret"),
    ///     Err(CryptoError::WrittenSecret(WrittenSecretError::Length))
    /// ));
    /// # Ok::<(), CryptoError>(())
    /// ```
    pub fn read(typed: &str) -> Result<Self, CryptoError> {
        Ok(Self {
            secret: WrittenSecret::read(typed)?,
        })
    }

    /// The secret, for its derivation.
    pub(crate) fn written(&self) -> &WrittenSecret<K> {
        &self.secret
    }
}
