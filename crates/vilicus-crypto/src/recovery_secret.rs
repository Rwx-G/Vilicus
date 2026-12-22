//! The member recovery secret (FR-14, FR-110, D6, D39; `doc/key-management.md` sections 3 and 6):
//! generated once, shown once, re-typed in part, then stretched into the recovery KEK. Its text
//! form is `written_secret.rs`'s.
//!
//! The types hold the order of an enrollment. A [`NewRecoverySecret`] can only be shown; showing it
//! gives a [`ShownRecoverySecret`], which can only be confirmed, by re-typing the groups it asks
//! for; that gives the [`RecoverySecret`] a KEK is derived from
//! ([`derive_recovery_kek`](crate::derive_recovery_kek)). So no wrapper is made from a secret nobody
//! re-typed, and no secret is shown twice. A secret a member typed is a [`RecoverySecret`] at once,
//! if its check symbols hold, and can never be shown.
//!
//! **Where it leaves the crate.** The secret must reach the member once, so
//! [`NewRecoverySecret::show`] lends its text to the caller. Until then and from then on it is in
//! the locked pool, and the crate never writes it anywhere else. What the caller does with the lent
//! text, the frame to the client, the page, the paper, is outside the crate's claim
//! (`doc/key-management.md` section 3), as is the buffer a typed secret arrives in, which its owner
//! wipes.

use crate::error::{CryptoError, WrittenSecretError};
use crate::memory::os_random;
use crate::written_secret::{SECRET_GROUPS, WrittenSecret};

#[cfg(test)]
mod tests;

/// The first symbol of a recovery secret of this format; a later format takes another.
pub(crate) const RECOVERY_MARK: u8 = b'R';

/// Groups of a new recovery secret the member re-types to show it was copied (FR-7,
/// `[ASSUMPTION]`).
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

/// A new recovery secret nobody has seen yet, in a slot of the locked pool. Not `Clone` or `Debug`.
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
pub struct NewRecoverySecret {
    secret: WrittenSecret,
}

impl NewRecoverySecret {
    /// A new random recovery secret.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self {
            secret: WrittenSecret::generate(RECOVERY_MARK)?,
        })
    }

    /// Lends the secret as it is printed, ASCII, to `show`, the one time it leaves the crate (the
    /// module documentation), under the guard of a key operation, and returns what `show` returned
    /// with the secret to confirm, its groups to re-type chosen at random. When it fails the secret
    /// is wiped, and the member is given another.
    pub fn show<R>(
        self,
        show: impl FnOnce(&[u8]) -> R,
    ) -> Result<(ShownRecoverySecret, R), CryptoError> {
        let asked = random_groups()?;
        let shown = self.secret.with_printed_text(show)?;
        Ok((
            ShownRecoverySecret {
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
            secret: WrittenSecret::read(RECOVERY_MARK, text)?,
        })
    }
}

/// A recovery secret shown to the member, waiting for them to re-type the groups it asks for. Not
/// `Clone` or `Debug`; it cannot be shown again.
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
/// use vilicus_crypto::{CheckedCost, DerivationPermit, ShownRecoverySecret, derive_recovery_kek};
///
/// fn early(permit: DerivationPermit<'_>, cost: &CheckedCost, shown: &ShownRecoverySecret) {
///     let _kek = derive_recovery_kek(permit, cost, shown, &[0; 16]);
/// }
/// ```
pub struct ShownRecoverySecret {
    secret: WrittenSecret,
    asked: [usize; RETYPED_GROUPS],
}

impl ShownRecoverySecret {
    /// The numbers of the groups the member re-types, from 1 and ascending.
    pub fn asked_groups(&self) -> [usize; RETYPED_GROUPS] {
        self.asked
    }

    /// Checks `typed`, one text per group of [`asked_groups`](Self::asked_groups) in that order,
    /// against those groups alone, each compared in constant time. The refusal names the first group
    /// that differs, and gives the secret back so that the member may type the same groups again.
    pub fn confirm(self, typed: [&str; RETYPED_GROUPS]) -> Result<RecoverySecret, RetypeRefused> {
        for (group, typed) in self.asked.into_iter().zip(typed) {
            let error = match self.secret.group_is(group - 1, typed) {
                Ok(true) => continue,
                Ok(false) => WrittenSecretError::Group { group }.into(),
                Err(error) => error,
            };
            return Err(RetypeRefused { error, shown: self });
        }
        Ok(RecoverySecret {
            secret: self.secret,
        })
    }
}

/// Why a new recovery secret was not confirmed, and the secret, still to confirm.
pub struct RetypeRefused {
    /// [`WrittenSecretError::Group`] for the first group that differs, or a key memory failure.
    pub error: CryptoError,
    /// The secret, which asks for the same groups.
    pub shown: ShownRecoverySecret,
}

/// A recovery secret a KEK may be derived from: one the member typed, its check symbols valid, or a
/// new one they confirmed. In a slot of the locked pool, wiped when it is dropped. Not `Clone` or
/// `Debug`.
///
/// ```compile_fail,E0277
/// fn log(secret: &vilicus_crypto::RecoverySecret) {
///     println!("{secret:?}");
/// }
/// ```
pub struct RecoverySecret {
    secret: WrittenSecret,
}

impl RecoverySecret {
    /// The recovery secret a member typed as `typed`: letters in either case, look-alike characters
    /// read as the symbol they stand for, hyphens and white space anywhere. A mistyped secret is
    /// refused here ([`CryptoError::WrittenSecret`]), before anything is derived from it, since a
    /// derivation takes only this type. `typed` stays the caller's to wipe.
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
            secret: WrittenSecret::read(RECOVERY_MARK, typed)?,
        })
    }

    /// Lends the symbols to `derive`, under the guard of a key operation: the input of Argon2id.
    pub(crate) fn with_symbols<R>(
        &self,
        derive: impl FnOnce(&[u8]) -> R,
    ) -> Result<R, CryptoError> {
        self.secret.with_symbols(derive)
    }
}
