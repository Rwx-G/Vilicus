//! The household key and the members who receive it (FR-7, FR-8, spine AD-36, D74, D119, D121,
//! `doc/key-management.md` section 2): each step from `member add` to a confirmed household key, over
//! the rows of `wrappers.db`.
//!
//! Each step is one transaction on `wrappers.db` (gate AD36-1): the set verified under the household
//! key and cross-checked with `core.db`'s counter, the values of the step before read from that
//! verified set, and the change applied only over the exact row that was read. What a step refuses,
//! it writes nothing for.
//!
//! A member's own unlock is the exception in the order of its checks, not in their number
//! ([`receive_household_key`]): the household key that verifies the set is the one it opens, so it
//! reads its own rows first, confirms the key against what the member's DEK holds, and only then
//! verifies the set, its own rows among it, under a key the member has confirmed.
//!
//! Every step needs an unlocked adult or the unlocking member: a party without the household key
//! cannot seal the set (D155). When a step runs, its delay and who may call it are the enrollment
//! ceremonies'; delivering [`AdultsAlert`] is the alert path's.

use core::fmt;

use vilicus_crypto::{
    ConfirmationKey, ConfirmationTag, CryptoError, EnrollmentKeyWrap, EnrollmentTag,
    EnrollmentToken, FoundedHousehold, HouseholdKey, HouseholdKeyCommitment, InboxPublicKey,
    MemberDek, MemberKeyPairs, MemberPublicKey, MemberPublicKeys, PartitionRoot, PermanentMac,
    PublicKeyWrapper, TokenCheck, WrappedPrivateKeys, Wrapper, WrapperError,
};
use vilicus_storage::{
    HouseholdAccess, HouseholdAccessRow, OwnHouseholdRecords, PrivateKeyRow, PublicKeyKind,
    PublicKeyRow, WrapperChange, WrapperWrite,
};
use vilicus_types::{Id, UtcMillis};

use crate::alert::{AdultsAlert, MemberKeyCheck};
use crate::keys::{CounterCheck, KeyError, Verified, Wrappers};

/// The generation of the key pairs an enrollment makes.
const FIRST_GENERATION: u32 = 0;

/// Why a step was refused.
#[derive(Debug)]
#[non_exhaustive]
pub enum MemberKeyRefused {
    /// A check that only a change of `wrappers.db` behind the Core's back makes fail: every adult is
    /// to be told.
    Tampering {
        /// The alert for every adult.
        alert: AdultsAlert,
        /// What failed.
        error: KeyError,
    },
    /// The value was made under another version of the household key: the household key was rotated
    /// since, nothing was tampered with, and the member is added again (D119).
    Stale {
        /// The version the value was made under.
        made_under: u32,
        /// The version of the unlocked adult's household key.
        held: u32,
    },
    /// The enrollment token is not the one shown for this member.
    TokenRefused,
    /// `wrappers.db` already holds a household.
    HouseholdExists,
    /// The member already has household access, or an enrollment under way.
    MemberExists,
    /// The member has no enrollment waiting for this step: none was prepared, or it was already
    /// done, which makes a token single use.
    NotAwaited,
    /// The member enrolled, and no adult has wrapped the household key to them yet.
    HouseholdKeyNotWrapped,
    /// The member has no household access.
    NoHouseholdAccess,
    /// The DEK wrappers given for an enrollment are none, or not first wrappers of the member's DEK:
    /// the member could not unlock what the enrollment writes.
    DekWrappers,
    /// The operation failed for a reason that shows no tampering.
    Keys(KeyError),
}

impl MemberKeyRefused {
    /// The alert for every adult, when the refusal carries one.
    pub fn alert(&self) -> Option<&AdultsAlert> {
        match self {
            Self::Tampering { alert, .. } => Some(alert),
            _ => None,
        }
    }

    fn tampering(member: Id, check: MemberKeyCheck, error: KeyError) -> Self {
        Self::Tampering {
            alert: AdultsAlert::MemberKeyRefused { member, check },
            error,
        }
    }
}

impl fmt::Display for MemberKeyRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tampering { alert, error } => write!(formatter, "{alert}: {error}"),
            Self::Stale { made_under, held } => write!(
                formatter,
                "made under household key version {made_under}, the version held is {held}: the \
                 member is to be added again"
            ),
            Self::TokenRefused => formatter.write_str("the enrollment token is refused"),
            Self::HouseholdExists => formatter.write_str("wrappers.db already holds a household"),
            Self::MemberExists => {
                formatter.write_str("the member already has household access or an enrollment")
            }
            Self::NotAwaited => {
                formatter.write_str("no enrollment of the member waits for this step")
            }
            Self::HouseholdKeyNotWrapped => {
                formatter.write_str("no adult has wrapped the household key to the member yet")
            }
            Self::NoHouseholdAccess => formatter.write_str("the member has no household access"),
            Self::DekWrappers => {
                formatter.write_str("an enrollment needs first wrappers of the member's DEK")
            }
            Self::Keys(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for MemberKeyRefused {}

impl From<KeyError> for MemberKeyRefused {
    fn from(error: KeyError) -> Self {
        Self::Keys(error)
    }
}

impl From<CryptoError> for MemberKeyRefused {
    fn from(error: CryptoError) -> Self {
        Self::Keys(KeyError::Crypto(error))
    }
}

type Result<T> = core::result::Result<T, MemberKeyRefused>;

/// Refusals of one member's values, each named by the check that failed.
#[derive(Clone, Copy)]
struct Refusals {
    member: Id,
}

impl Refusals {
    /// `error` of the crypto check `check`: what does not verify or open is tampering, another
    /// household key version is stale, and a failure of the Core itself is neither.
    fn crypto(self, check: MemberKeyCheck) -> impl Fn(CryptoError) -> MemberKeyRefused {
        move |error| match error {
            CryptoError::HouseholdKeyVersion { stated, held } => MemberKeyRefused::Stale {
                made_under: stated,
                held,
            },
            CryptoError::Mac | CryptoError::Open => {
                MemberKeyRefused::tampering(self.member, check, KeyError::Crypto(error))
            }
            CryptoError::TokenRefused => MemberKeyRefused::TokenRefused,
            other => other.into(),
        }
    }

    /// As [`crypto`](Self::crypto), for the household key a member's own unlock opened: one of
    /// another version than the member confirmed is a key they did not confirm (D121). No rotation
    /// has a way to confirm a new version yet (R55).
    fn receipt(self, check: MemberKeyCheck) -> impl Fn(CryptoError) -> MemberKeyRefused {
        move |error| match error {
            CryptoError::HouseholdKeyVersion { .. } => {
                MemberKeyRefused::tampering(self.member, check, KeyError::Crypto(error))
            }
            other => self.crypto(check)(other),
        }
    }

    /// A stored value the Core never writes.
    fn format(self, check: MemberKeyCheck) -> impl Fn(WrapperError) -> MemberKeyRefused {
        move |error| MemberKeyRefused::tampering(self.member, check, KeyError::Format(error))
    }

    /// `error` of a read or a write of the record set.
    fn set(self) -> impl Fn(KeyError) -> MemberKeyRefused {
        use vilicus_storage::Error;
        move |error| match error {
            KeyError::RolledBack { .. }
            | KeyError::Unsealed
            | KeyError::SetMac(CryptoError::Mac | CryptoError::HouseholdKeyVersion { .. })
            | KeyError::Format(_)
            | KeyError::Storage(Error::WrappersSchemaChanged | Error::MalformedWrapperRow) => {
                MemberKeyRefused::tampering(self.member, MemberKeyCheck::RecordSet, error)
            }
            other => other.into(),
        }
    }
}

/// The set verified under `household_key`, as a step of an unlocked adult reads it.
fn verified(
    wrappers: &Wrappers,
    household_key: &HouseholdKey,
    core_copy: Option<u64>,
    member: Id,
) -> Result<Verified> {
    let set_key = household_key.wrapper_set_key()?;
    wrappers
        .open_verified(&set_key, core_copy)
        .map_err(Refusals { member }.set())
}

/// Writes `changes`, the set verified and sealed under `household_key`.
fn write(
    wrappers: &mut Wrappers,
    household_key: &HouseholdKey,
    member: Id,
    changes: &[WrapperChange],
) -> Result<WrapperWrite> {
    let set_key = household_key.wrapper_set_key()?;
    wrappers
        .write(&set_key, &set_key, changes)
        .map_err(Refusals { member }.set())
}

/// The first DEK wrappers of `dek`'s member among an enrollment's changes: at least one, each of this
/// DEK, each written only where the member has none.
fn first_dek_wrappers(dek: &MemberDek, changes: Vec<WrapperChange>) -> Result<Vec<WrapperChange>> {
    if changes.is_empty() {
        return Err(MemberKeyRefused::DekWrappers);
    }
    changes
        .into_iter()
        .map(|change| match change {
            WrapperChange::PutDekWrapper(row) | WrapperChange::InsertDekWrapper(row)
                if row.member == dek.member() && row.dek_version == dek.version() =>
            {
                Ok(WrapperChange::InsertDekWrapper(row))
            }
            _ => Err(MemberKeyRefused::DekWrappers),
        })
        .collect()
}

/// The changes that write the new key pairs of `dek`'s member.
fn first_key_pairs(
    key_pairs: &MemberKeyPairs,
    dek: &MemberDek,
    created_at: UtcMillis,
) -> Result<[WrapperChange; 4]> {
    let member = dek.member();
    let public_keys = key_pairs.public_keys()?;
    let private_keys = key_pairs.wrap(dek, created_at)?;
    let public_key = |kind, public_key: &[u8]| {
        WrapperChange::InsertPublicKey(PublicKeyRow {
            member,
            kind,
            generation: FIRST_GENERATION,
            public_key: public_key.to_vec(),
        })
    };
    let private_key = |kind, wrapper: Wrapper| {
        WrapperChange::InsertPrivateKey(PrivateKeyRow {
            member,
            kind,
            wrapper: wrapper.to_bytes(),
        })
    };
    Ok([
        public_key(PublicKeyKind::Member, &public_keys.member_key.to_bytes()),
        public_key(PublicKeyKind::Inbox, &public_keys.inbox_key.to_bytes()),
        private_key(PublicKeyKind::Member, private_keys.member_key),
        private_key(PublicKeyKind::Inbox, private_keys.inbox_key),
    ])
}

/// The public keys the verified set holds for `member`, both of them.
fn stored_public_keys(set: &Verified, member: Id) -> Result<MemberPublicKeys> {
    let stored = |kind| {
        set.public_keys()
            .iter()
            .find(|row| row.member == member && row.kind == kind)
            .map_or(&[][..], |row| &row.public_key)
    };
    let refused = Refusals { member }.format(MemberKeyCheck::PublicKeys);
    Ok(MemberPublicKeys {
        member,
        member_key: MemberPublicKey::from_bytes(stored(PublicKeyKind::Member)).map_err(&refused)?,
        inbox_key: InboxPublicKey::from_bytes(stored(PublicKeyKind::Inbox)).map_err(&refused)?,
    })
}

/// The household key a first member created, and the write that stored their rows.
pub struct Founded {
    /// The household key, at version 1.
    pub household_key: HouseholdKey,
    /// The write, whose counter the Core copies into `core.db`.
    pub written: WrapperWrite,
}

/// Creates the household key with the first member's key pairs, in the empty `wrappers.db`, and writes
/// everything the member needs to unlock again in one transaction (FR-7, D74, D121): their DEK
/// wrappers, their keys, the permanent MAC, the household key wrapped to them and their commitment to
/// it.
///
/// `dek_wrappers` are the changes [`passphrase_wrapper_change`](crate::unlock::passphrase_wrapper_change)
/// and [`recovery_wrapper_change`](crate::recovery::recovery_wrapper_change) made for `dek`.
/// `core_copy` is the counter `core.db` keeps: a `wrappers.db` put back to empty beside a household
/// `core.db` knows is a rollback, refused with its alert.
pub fn found_household(
    wrappers: &mut Wrappers,
    core_copy: Option<u64>,
    dek: &MemberDek,
    dek_wrappers: Vec<WrapperChange>,
    created_at: UtcMillis,
) -> Result<Founded> {
    let member = dek.member();
    if !wrappers.is_fresh().map_err(Refusals { member }.set())? {
        return Err(MemberKeyRefused::HouseholdExists);
    }
    let mut changes = first_dek_wrappers(dek, dek_wrappers)?;
    let key_pairs = MemberKeyPairs::generate(member)?;
    let founded = FoundedHousehold::create(1, &key_pairs, dek, created_at)?;
    verified(wrappers, &founded.household_key, core_copy, member)?;
    changes.extend(first_key_pairs(&key_pairs, dek, created_at)?);
    changes.push(WrapperChange::InsertHouseholdAccess(HouseholdAccessRow {
        member,
        access: HouseholdAccess::Active {
            permanent_mac: founded.permanent_mac.to_bytes(),
            household_key: founded.wrapped.to_bytes(),
            commitment: founded.commitment.to_bytes(),
        },
    }));
    let written = write(wrappers, &founded.household_key, member, &changes)?;
    Ok(Founded {
        household_key: founded.household_key,
        written,
    })
}

/// What `member add` gives back.
pub struct AddedMember {
    /// The enrollment token, to show once ([`EnrollmentToken::show`]).
    pub token: EnrollmentToken,
    /// The write, whose counter the Core copies into `core.db`.
    pub written: WrapperWrite,
}

/// Prepares the enrollment of `member`, a new id, with the unlocked adult's household key (step 2 of
/// the construction): only a check of the token and the enrollment authentication key, wrapped under
/// the household key, are stored.
pub fn add_member(
    wrappers: &mut Wrappers,
    household_key: &HouseholdKey,
    core_copy: Option<u64>,
    member: Id,
    created_at: UtcMillis,
) -> Result<AddedMember> {
    let set = verified(wrappers, household_key, core_copy, member)?;
    if set.holds_member(member) {
        return Err(MemberKeyRefused::MemberExists);
    }
    let prepared = household_key.prepare_enrollment(member, created_at)?;
    let change = WrapperChange::InsertHouseholdAccess(HouseholdAccessRow {
        member,
        access: HouseholdAccess::AwaitingEnrollment {
            token_check: prepared.token_check.to_bytes(),
            enrollment_key: prepared.enrollment_key.to_bytes(),
        },
    });
    let written = write(wrappers, household_key, member, &[change])?;
    Ok(AddedMember {
        token: prepared.token,
        written,
    })
}

/// Enrolls `dek`'s member with their `token` (step 3): makes their key pairs, tags the public keys
/// under the enrollment authentication key, and stores them with the member's DEK wrappers and the
/// wrapped confirmation key. The token check is erased by the same write, so a token works once.
///
/// `household_key` is that of any unlocked adult: it seals the set, and nothing else of it is used.
/// The expiry of the token is the caller's to check, before this.
pub fn enroll(
    wrappers: &mut Wrappers,
    household_key: &HouseholdKey,
    core_copy: Option<u64>,
    token: EnrollmentToken,
    dek: &MemberDek,
    dek_wrappers: Vec<WrapperChange>,
    created_at: UtcMillis,
) -> Result<WrapperWrite> {
    let member = dek.member();
    let refusals = Refusals { member };
    let set = verified(wrappers, household_key, core_copy, member)?;
    let Some(
        from @ HouseholdAccess::AwaitingEnrollment {
            token_check,
            enrollment_key,
        },
    ) = set.household_access(member)
    else {
        return Err(MemberKeyRefused::NotAwaited);
    };
    let token_check = TokenCheck::from_bytes(token_check)
        .map_err(refusals.format(MemberKeyCheck::EnrollmentKey))?;
    let mut changes = first_dek_wrappers(dek, dek_wrappers)?;
    let key_pairs = MemberKeyPairs::generate(member)?;
    let redeemed = token
        .redeem(&token_check, &key_pairs, dek, created_at)
        .map_err(refusals.crypto(MemberKeyCheck::EnrollmentKey))?;
    changes.extend(first_key_pairs(&key_pairs, dek, created_at)?);
    changes.push(WrapperChange::ReplaceHouseholdAccess {
        member,
        from: from.clone(),
        to: HouseholdAccess::AwaitingHouseholdKey {
            enrollment_key: enrollment_key.clone(),
            enrollment_tag: redeemed.enrollment_tag.to_bytes(),
            confirmation_key: redeemed.confirmation_key.to_bytes(),
        },
    });
    write(wrappers, household_key, member, &changes)
}

/// Admits `member`, enrolled and waiting, with the unlocked adult's household key (step 4): verifies
/// the enrollment tag over the stored public keys, and only then writes their permanent MAC, the
/// household key wrapped to them and the confirmation tag, and erases the enrollment key and its tag.
///
/// Which waiting members an unlock admits, once their delay has passed, is the caller's to decide,
/// one call each: a refused member keeps no other from being admitted.
pub fn admit_member(
    wrappers: &mut Wrappers,
    household_key: &HouseholdKey,
    core_copy: Option<u64>,
    member: Id,
    created_at: UtcMillis,
) -> Result<WrapperWrite> {
    let refusals = Refusals { member };
    let set = verified(wrappers, household_key, core_copy, member)?;
    let Some(
        from @ HouseholdAccess::AwaitingHouseholdKey {
            enrollment_key,
            enrollment_tag,
            confirmation_key,
        },
    ) = set.household_access(member)
    else {
        return Err(MemberKeyRefused::NotAwaited);
    };
    let public_keys = stored_public_keys(&set, member)?;
    let enrollment_key = EnrollmentKeyWrap::from_bytes(enrollment_key)
        .map_err(refusals.format(MemberKeyCheck::EnrollmentKey))?;
    let enrollment_tag = EnrollmentTag::from_bytes(enrollment_tag)
        .map_err(refusals.format(MemberKeyCheck::PublicKeys))?;
    let admitted = household_key
        .admit(&public_keys, &enrollment_key, &enrollment_tag, created_at)
        .map_err(|error| {
            let check = if error == CryptoError::Open {
                MemberKeyCheck::EnrollmentKey
            } else {
                MemberKeyCheck::PublicKeys
            };
            refusals.crypto(check)(error)
        })?;
    let change = WrapperChange::ReplaceHouseholdAccess {
        member,
        from: from.clone(),
        to: HouseholdAccess::AwaitingFirstReceipt {
            permanent_mac: admitted.permanent_mac.to_bytes(),
            household_key: admitted.household_key.to_bytes(),
            confirmation_key: confirmation_key.clone(),
            confirmation_tag: admitted.confirmation_tag.to_bytes(),
        },
    };
    write(wrappers, household_key, member, &[change])
}

/// Wraps the household key again to an admitted `member`, once the permanent MAC of their public keys
/// verifies under it: every wrap after the first (AD-36). The MAC, and what confirms the key to the
/// member, stay as they are: it is the same household key, at the same version.
pub fn rewrap_household_key(
    wrappers: &mut Wrappers,
    household_key: &HouseholdKey,
    core_copy: Option<u64>,
    member: Id,
    created_at: UtcMillis,
) -> Result<WrapperWrite> {
    let refusals = Refusals { member };
    let set = verified(wrappers, household_key, core_copy, member)?;
    let from = set
        .household_access(member)
        .ok_or(MemberKeyRefused::NoHouseholdAccess)?;
    let mut to = from.clone();
    let (HouseholdAccess::AwaitingFirstReceipt {
        permanent_mac,
        household_key: wrapped,
        ..
    }
    | HouseholdAccess::Active {
        permanent_mac,
        household_key: wrapped,
        ..
    }) = &mut to
    else {
        return Err(MemberKeyRefused::HouseholdKeyNotWrapped);
    };
    let check = MemberKeyCheck::PermanentMac;
    let permanent_mac = PermanentMac::from_bytes(permanent_mac).map_err(refusals.format(check))?;
    *wrapped = household_key
        .authenticate(&stored_public_keys(&set, member)?, &permanent_mac)
        .map_err(refusals.crypto(check))?
        .wrap_household_key(created_at)?
        .to_bytes();
    let change = WrapperChange::ReplaceHouseholdAccess {
        member,
        from: from.clone(),
        to,
    };
    write(wrappers, household_key, member, &[change])
}

/// The household key a member's unlock received and confirmed.
#[derive(Debug)]
pub struct Received {
    /// What the cross-check of the set's counter with `core.db`'s copy found.
    pub counter_check: CounterCheck,
    /// The write of a first receipt, whose counter the Core copies into `core.db`; `None` at every
    /// later unlock.
    pub written: Option<WrapperWrite>,
}

/// Opens the household key for the member whose passphrase just opened `dek`, and confirms it before
/// anything is done with it (D121): by the confirmation tag at their first receipt, by their own
/// commitment at every later unlock. The key then verifies the whole set, in which the rows this read
/// must stand unchanged, and the member's own public keys and permanent MAC. A first receipt writes
/// the commitment and erases the confirmation key and its tag, in one write.
///
/// A member at their first receipt is one whose row says so: with neither a confirmation tag nor a
/// commitment, no key is accepted.
///
/// [`MemberKeyRefused::NoHouseholdAccess`] says that the member has no row of access, and is no alert
/// by itself: a member may have none, and with no household key at hand nothing here can tell a
/// removed row from one that never was. The caller that knows the member had access raises it.
pub fn receive_household_key(
    wrappers: &mut Wrappers,
    core_copy: Option<u64>,
    dek: &MemberDek,
) -> Result<(HouseholdKey, Received)> {
    let member = dek.member();
    let refusals = Refusals { member };
    let own = wrappers
        .own_household_records(member)
        .map_err(refusals.set())?;
    let access = own
        .access
        .as_ref()
        .ok_or(MemberKeyRefused::NoHouseholdAccess)?;
    let (HouseholdAccess::AwaitingFirstReceipt {
        permanent_mac,
        household_key: wrapped,
        ..
    }
    | HouseholdAccess::Active {
        permanent_mac,
        household_key: wrapped,
        ..
    }) = access
    else {
        return Err(MemberKeyRefused::HouseholdKeyNotWrapped);
    };
    let key_pairs = open_private_keys(&own.private_keys, dek)?;
    let stored_mac = PermanentMac::from_bytes(permanent_mac)
        .map_err(refusals.format(MemberKeyCheck::PermanentMac))?;
    let wrapper = PublicKeyWrapper::from_bytes(wrapped)
        .map_err(refusals.format(MemberKeyCheck::HouseholdKeyWrap))?;
    let opened = key_pairs
        .member_key()
        .open_household_key(&wrapper, &stored_mac)
        .map_err(refusals.receipt(MemberKeyCheck::HouseholdKeyWrap))?;

    let mut confirmed_now = false;
    let household_key = match access {
        HouseholdAccess::AwaitingFirstReceipt {
            confirmation_key,
            confirmation_tag,
            ..
        } => {
            let check = MemberKeyCheck::Confirmation;
            let key = Wrapper::from_bytes(confirmation_key).map_err(refusals.format(check))?;
            let key = ConfirmationKey::unwrap(&key, dek).map_err(refusals.receipt(check))?;
            let tag =
                ConfirmationTag::from_bytes(confirmation_tag).map_err(refusals.format(check))?;
            confirmed_now = true;
            opened
                .confirm_first_receipt(&key, &tag)
                .map_err(refusals.receipt(check))?
        }
        HouseholdAccess::Active { commitment, .. } => {
            let check = MemberKeyCheck::Commitment;
            let commitment =
                HouseholdKeyCommitment::from_bytes(commitment).map_err(refusals.format(check))?;
            opened
                .confirm_commitment(dek, &commitment)
                .map_err(refusals.receipt(check))?
        }
        _ => return Err(MemberKeyRefused::HouseholdKeyNotWrapped),
    };

    let set = verified(wrappers, &household_key, core_copy, member)?;
    held_to_the_set(&set, member, &own)?;
    let public_keys = stored_public_keys(&set, member)?;
    if public_keys != key_pairs.public_keys()? {
        return Err(MemberKeyRefused::tampering(
            member,
            MemberKeyCheck::PublicKeys,
            KeyError::Crypto(CryptoError::Mac),
        ));
    }
    household_key
        .authenticate(&public_keys, &stored_mac)
        .map_err(refusals.receipt(MemberKeyCheck::PermanentMac))?;

    let written = if confirmed_now {
        let change = WrapperChange::ReplaceHouseholdAccess {
            member,
            from: access.clone(),
            to: HouseholdAccess::Active {
                permanent_mac: permanent_mac.clone(),
                household_key: wrapped.clone(),
                commitment: dek.commit_household_key(&household_key)?.to_bytes(),
            },
        };
        Some(write(wrappers, &household_key, member, &[change])?)
    } else {
        None
    };
    Ok((
        household_key,
        Received {
            counter_check: set.counter_check(),
            written,
        },
    ))
}

/// Refuses `own`, what `member`'s unlock read before it could verify the set, unless the verified set
/// holds the same: a row changed for the first read and put back for the second is seen.
fn held_to_the_set(set: &Verified, member: Id, own: &OwnHouseholdRecords) -> Result<()> {
    if set.household_access(member) == own.access.as_ref()
        && set.private_keys(member) == own.private_keys
    {
        Ok(())
    } else {
        Err(MemberKeyRefused::tampering(
            member,
            MemberKeyCheck::RecordSet,
            KeyError::SetMac(CryptoError::Mac),
        ))
    }
}

/// The key pairs of `dek`'s member, from both of their `rows`.
fn open_private_keys(rows: &[PrivateKeyRow], dek: &MemberDek) -> Result<MemberKeyPairs> {
    let refusals = Refusals {
        member: dek.member(),
    };
    let check = MemberKeyCheck::PrivateKeys;
    let stored = |kind| {
        let row = rows.iter().find(|row| row.kind == kind);
        Wrapper::from_bytes(row.map_or(&[][..], |row| &row.wrapper)).map_err(refusals.format(check))
    };
    let wrapped = WrappedPrivateKeys {
        member_key: stored(PublicKeyKind::Member)?,
        inbox_key: stored(PublicKeyKind::Inbox)?,
    };
    MemberKeyPairs::unwrap(&wrapped, dek).map_err(refusals.crypto(check))
}

/// Cancels the enrollment of `member`, not admitted yet (an expired token, a veto): removes every row
/// it wrote, so that nothing of it can be admitted later. An admitted member is removed by a rotation
/// of the household key, not by this.
pub fn cancel_enrollment(
    wrappers: &mut Wrappers,
    household_key: &HouseholdKey,
    core_copy: Option<u64>,
    member: Id,
) -> Result<WrapperWrite> {
    let set = verified(wrappers, household_key, core_copy, member)?;
    let Some(
        from @ (HouseholdAccess::AwaitingEnrollment { .. }
        | HouseholdAccess::AwaitingHouseholdKey { .. }),
    ) = set.household_access(member)
    else {
        return Err(MemberKeyRefused::NotAwaited);
    };
    let mut changes = set.key_removals(member);
    changes.push(WrapperChange::RemoveHouseholdAccess {
        member,
        from: from.clone(),
    });
    write(wrappers, household_key, member, &changes)
}

/// The changes that move what a member's DEK protects here from `dek` to `next`, for the one write
/// that replaces that DEK's wrappers (D121): their private keys, and their commitment to the household
/// key or, before their first receipt, their confirmation key. `household_key` must be the one the
/// member confirmed: a commitment that does not hold for it is refused, never made again.
pub fn dek_rotation_changes(
    set: &Verified,
    household_key: &HouseholdKey,
    dek: &MemberDek,
    next: &MemberDek,
    created_at: UtcMillis,
) -> Result<Vec<WrapperChange>> {
    let member = dek.member();
    let refusals = Refusals { member };
    let from = set
        .household_access(member)
        .ok_or(MemberKeyRefused::NoHouseholdAccess)?;
    let mut to = from.clone();
    match &mut to {
        HouseholdAccess::AwaitingEnrollment { .. } => return Err(MemberKeyRefused::NotAwaited),
        HouseholdAccess::AwaitingHouseholdKey {
            confirmation_key, ..
        }
        | HouseholdAccess::AwaitingFirstReceipt {
            confirmation_key, ..
        } => {
            let check = MemberKeyCheck::Confirmation;
            let wrapper = Wrapper::from_bytes(confirmation_key).map_err(refusals.format(check))?;
            *confirmation_key = ConfirmationKey::unwrap(&wrapper, dek)
                .map_err(refusals.crypto(check))?
                .wrap(next, created_at)?
                .to_bytes();
        }
        HouseholdAccess::Active { commitment, .. } => {
            let check = MemberKeyCheck::Commitment;
            let confirmed =
                HouseholdKeyCommitment::from_bytes(commitment).map_err(refusals.format(check))?;
            dek.verify_commitment(household_key, &confirmed)
                .map_err(refusals.receipt(check))?;
            *commitment = next.commit_household_key(household_key)?.to_bytes();
        }
    }
    let rows = set.private_keys(member);
    let wrapped = open_private_keys(&rows, dek)?.wrap(next, created_at)?;
    let mut changes: Vec<WrapperChange> = rows
        .into_iter()
        .map(|row| {
            let wrapper = match row.kind {
                PublicKeyKind::Member => &wrapped.member_key,
                PublicKeyKind::Inbox => &wrapped.inbox_key,
            };
            WrapperChange::ReplacePrivateKey {
                row: PrivateKeyRow {
                    wrapper: wrapper.to_bytes(),
                    ..row
                },
                replaces: row.wrapper,
            }
        })
        .collect();
    changes.push(WrapperChange::ReplaceHouseholdAccess {
        member,
        from: from.clone(),
        to,
    });
    Ok(changes)
}

#[cfg(test)]
mod tests;
