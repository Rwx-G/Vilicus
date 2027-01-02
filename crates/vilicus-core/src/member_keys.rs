//! The household key and the members who receive it (FR-7, FR-8, spine AD-36, D74, D119, D121,
//! `doc/key-management.md` section 2): each step from `member add` to a confirmed household key, over
//! the rows of `wrappers.db`.
//!
//! Each step reads the set in one transaction, verified under the household key and cross-checked with
//! `core.db`'s counter (gate AD36-1), and writes in a second one that goes on only if the set, its
//! counter and its MAC are still the ones read, and only over the exact row that was read
//! ([`Wrappers::write`]). What a step refuses, it writes nothing for.
//!
//! A new member is committed to the household key when they enroll ([`enroll`]), under their own DEK,
//! before anything is wrapped to them. Their unlocks, the first included, take no other key.
//!
//! A member's own unlock is the exception in the order of its checks, not in their number
//! ([`receive_household_key`]): the household key that verifies the set is the one it opens, so it
//! reads its own rows first, confirms the key against the member's commitment, and only then verifies
//! the set, its own rows among it, under a key the member has confirmed.
//!
//! No party without the household key can seal the set (D155), and a new member has none: between
//! `member add` and their enrollment, the Core holds what the enrollment needs of the authorizing
//! adult's ([`HeldEnrollment`]). When a step runs, its delay and who may call it are the enrollment
//! ceremonies'; delivering [`AdultsAlert`] is the alert path's.

use core::fmt;

use vilicus_crypto::{
    CryptoError, EnrollmentKeyWrap, EnrollmentTag, EnrollmentToken, FoundedHousehold, HouseholdKey,
    HouseholdKeyCommitment, InboxPublicKey, MemberDek, MemberKeyPairs, MemberPublicKey,
    MemberPublicKeys, PartitionRoot, PendingEnrollment, PermanentMac, PublicKeyWrapper,
    WrappedPrivateKeys, Wrapper, WrapperError, WrapperSetKey,
};
use vilicus_storage::{
    DekWrapperRow, HouseholdAccess, HouseholdAccessRow, OwnHouseholdRecords, PrivateKeyRow,
    PublicKeyKind, PublicKeyRow, WrapperChange, WrapperWrite,
};
use vilicus_types::{Id, UtcMillis};

use crate::alert::{AdultsAlert, MemberKeyCheck};
use crate::keys::{CounterCheck, KeyError, OpenedDek, Verified, Wrappers};

/// The generation of the key pairs an enrollment makes.
const FIRST_GENERATION: u32 = 0;

/// The version of the household key [`found_household`] creates: the first member's
/// [`LastConfirmedVersion`], which the caller stores in `core.db` before it calls that function.
pub const FIRST_HOUSEHOLD_KEY_VERSION: u32 = 1;

/// How long after `member add` an enrollment is accepted, in milliseconds (FR-8). The ceremony checks
/// it on the monotonic clock; [`enroll`] checks it again on the times it is given.
const ENROLLMENT_LIFETIME_MILLIS: i64 = 15 * 60 * 1000;

/// Why a step was refused.
#[derive(Debug)]
#[non_exhaustive]
pub enum MemberKeyRefused {
    /// A check that only a change of `wrappers.db` behind the Core's back makes fail: every adult is
    /// to be told.
    Tampering {
        /// The alert for every adult.
        alert: Box<AdultsAlert>,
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
    /// The enrollment is older than a token lives, or the clock went back before it.
    TokenExpired,
    /// The Core holds an enrollment already: it is spent or cancelled before another is prepared.
    EnrollmentUnderWay,
    /// The Core holds no enrollment, or another one than the DEK or the stored row belongs to: a
    /// restart, a cancellation or a later `member add` ended the one the token was shown for.
    OtherEnrollment,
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
    /// The new DEK of a rotation does not have a higher version than the one it replaces.
    DekVersion,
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
            alert: Box::new(AdultsAlert::MemberKeyRefused { member, check }),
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
            Self::TokenExpired => formatter.write_str("the enrollment token has expired"),
            Self::EnrollmentUnderWay => {
                formatter.write_str("another enrollment is under way: spend it or cancel it first")
            }
            Self::OtherEnrollment => {
                formatter.write_str("the enrollment this token was shown for is over")
            }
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
            Self::DekVersion => {
                formatter.write_str("a new DEK needs a higher version than the one it replaces")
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
    /// another version than the member is committed to is a key they did not commit to (D121). No
    /// rotation has a way to commit them to a new version yet (R55).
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
        move |error| {
            if error.shows_tampering() {
                MemberKeyRefused::tampering(self.member, MemberKeyCheck::RecordSet, error)
            } else {
                error.into()
            }
        }
    }
}

/// The set verified under `set_key`, as a step reads it.
fn verified(
    wrappers: &Wrappers,
    set_key: &WrapperSetKey,
    core_copy: Option<u64>,
    member: Id,
) -> Result<Verified> {
    wrappers
        .open_verified(set_key, core_copy)
        .map_err(Refusals { member }.set())
}

/// Writes `changes`, prepared from `read`, the set verified and sealed under `set_key`.
fn write(
    wrappers: &mut Wrappers,
    read: &Verified,
    set_key: &WrapperSetKey,
    member: Id,
    changes: &[WrapperChange],
) -> Result<WrapperWrite> {
    wrappers
        .write(read, set_key, set_key, changes)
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
    /// The household key, at [`FIRST_HOUSEHOLD_KEY_VERSION`].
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
/// `core.db` knows is a rollback, refused with its alert. [`FIRST_HOUSEHOLD_KEY_VERSION`] is stored in
/// `core.db` before this, for the reason [`enroll`] gives.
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
    let founded =
        FoundedHousehold::create(FIRST_HOUSEHOLD_KEY_VERSION, &key_pairs, dek, created_at)?;
    let set_key = founded.household_key.wrapper_set_key()?;
    let set = verified(wrappers, &set_key, core_copy, member)?;
    changes.extend(first_key_pairs(&key_pairs, dek, created_at)?);
    changes.push(WrapperChange::InsertHouseholdAccess(HouseholdAccessRow {
        member,
        access: HouseholdAccess::Active {
            permanent_mac: founded.permanent_mac.to_bytes(),
            household_key: founded.wrapped.to_bytes(),
            commitment: founded.commitment.to_bytes(),
        },
    }));
    let written = write(wrappers, &set, &set_key, member, &changes)?;
    Ok(Founded {
        household_key: founded.household_key,
        written,
    })
}

/// The one enrollment the Core holds between `member add` and the new member's own enrollment: of the
/// authorizing adult's household key, the key that seals the record set and what commits the new
/// member to it, never the household key. An instance keeps one of these, so at most one enrollment
/// is under way.
///
/// It lives in memory only. [`enroll`] and the cancellations empty it; the caller does at a lock and at
/// a rotation of the household key ([`clear`](Self::clear)), and a restart does by itself. The row it
/// was stored with then enrolls nobody, and is removed at the next adult's unlock
/// ([`remove_unused_enrollment`]).
#[derive(Default)]
pub struct HeldEnrollment {
    pending: Option<PendingEnrollment>,
}

impl HeldEnrollment {
    /// The member whose enrollment is under way.
    pub fn member(&self) -> Option<Id> {
        self.pending.as_ref().map(PendingEnrollment::member)
    }

    /// The household key version the member will be committed to, which the caller stores in `core.db` as
    /// their [`LastConfirmedVersion`] before it calls [`enroll`].
    pub fn household_key_version(&self) -> Option<u32> {
        self.pending
            .as_ref()
            .map(PendingEnrollment::household_key_version)
    }

    /// Checks, in constant time and without spending it, that `token` is the one shown for the
    /// enrollment under way, and that at `now` it has not expired. The enrollment page calls it first,
    /// under its limit on attempts: only a token that passes is worth the two derivations an
    /// enrollment needs. [`enroll`] checks both again.
    pub fn check_token(&self, token: &EnrollmentToken, now: UtcMillis) -> Result<()> {
        let pending = self
            .pending
            .as_ref()
            .ok_or(MemberKeyRefused::OtherEnrollment)?;
        not_expired(pending, now)?;
        let refusals = Refusals {
            member: pending.member(),
        };
        pending
            .check_token(token)
            .map_err(refusals.crypto(MemberKeyCheck::EnrollmentKey))
    }

    /// Drops the enrollment under way, whose keys are wiped.
    pub fn clear(&mut self) {
        self.pending = None;
    }
}

/// Refuses `pending` at `now` when it is older than a token lives, or was prepared after `now`.
fn not_expired(pending: &PendingEnrollment, now: UtcMillis) -> Result<()> {
    let age = now.as_millis() - pending.created_at().as_millis();
    if (0..=ENROLLMENT_LIFETIME_MILLIS).contains(&age) {
        Ok(())
    } else {
        Err(MemberKeyRefused::TokenExpired)
    }
}

/// The stage 1 row of `pending`.
fn awaiting_enrollment(pending: &PendingEnrollment) -> HouseholdAccess {
    HouseholdAccess::AwaitingEnrollment {
        token_check: pending.token_check().to_bytes(),
        enrollment_key: pending.enrollment_key().to_bytes(),
    }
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
/// the household key, are stored; `held`, which must be empty, takes what the enrollment needs.
pub fn add_member(
    wrappers: &mut Wrappers,
    held: &mut HeldEnrollment,
    household_key: &HouseholdKey,
    core_copy: Option<u64>,
    member: Id,
    created_at: UtcMillis,
) -> Result<AddedMember> {
    if held.pending.is_some() {
        return Err(MemberKeyRefused::EnrollmentUnderWay);
    }
    let set_key = household_key.wrapper_set_key()?;
    let set = verified(wrappers, &set_key, core_copy, member)?;
    if set.holds_member(member) {
        return Err(MemberKeyRefused::MemberExists);
    }
    let prepared = household_key.prepare_enrollment(member, created_at)?;
    let change = WrapperChange::InsertHouseholdAccess(HouseholdAccessRow {
        member,
        access: awaiting_enrollment(&prepared.pending),
    });
    let written = write(wrappers, &set, &set_key, member, &[change])?;
    held.pending = Some(prepared.pending);
    Ok(AddedMember {
        token: prepared.token,
        written,
    })
}

/// Enrolls `dek`'s member with their `token` (step 3): makes their key pairs, tags the public keys
/// under the enrollment authentication key, commits the member to the household key, and stores all
/// of it with their DEK wrappers. The token check is erased by the same write and `held` is emptied,
/// so a token works once.
///
/// The enrollment `held` holds must be this member's, and the stored row the very one it was made
/// with; it must be no older than a token lives, until this call and not only when the token was first
/// typed. A refusal leaves it in place: a mistyped token can be typed again. How often, and the expiry
/// on the monotonic clock, are the caller's to check, before this ([`HeldEnrollment::check_token`]).
///
/// The caller first stores [`HeldEnrollment::household_key_version`] in `core.db` as the member's
/// [`LastConfirmedVersion`], in place of any value there. The two files share no transaction, and in
/// the other order a crash between them would leave a member who can unlock and whose version nobody
/// can state. In this order it leaves a version for a member who has no DEK, so no unlock reads it,
/// and the next enrollment of that member replaces it before it commits: replaces, not raises, since
/// what counts is the household key that enrollment commits them to.
pub fn enroll(
    wrappers: &mut Wrappers,
    held: &mut HeldEnrollment,
    core_copy: Option<u64>,
    token: EnrollmentToken,
    dek: &MemberDek,
    dek_wrappers: Vec<WrapperChange>,
    created_at: UtcMillis,
) -> Result<WrapperWrite> {
    let member = dek.member();
    let pending = held
        .pending
        .as_ref()
        .filter(|pending| pending.member() == member)
        .ok_or(MemberKeyRefused::OtherEnrollment)?;
    not_expired(pending, created_at)?;
    let set = verified(wrappers, pending.set_key(), core_copy, member)?;
    let from = match set.household_access(member) {
        Some(from) if *from == awaiting_enrollment(pending) => from,
        Some(HouseholdAccess::AwaitingEnrollment { .. }) => {
            return Err(MemberKeyRefused::OtherEnrollment);
        }
        _ => return Err(MemberKeyRefused::NotAwaited),
    };
    let mut changes = first_dek_wrappers(dek, dek_wrappers)?;
    let key_pairs = MemberKeyPairs::generate(member)?;
    let redeemed = pending
        .redeem(token, &key_pairs, dek)
        .map_err(Refusals { member }.crypto(MemberKeyCheck::EnrollmentKey))?;
    changes.extend(first_key_pairs(&key_pairs, dek, created_at)?);
    changes.push(WrapperChange::ReplaceHouseholdAccess {
        member,
        from: from.clone(),
        to: HouseholdAccess::AwaitingHouseholdKey {
            enrollment_key: pending.enrollment_key().to_bytes(),
            enrollment_tag: redeemed.enrollment_tag.to_bytes(),
            commitment: redeemed.commitment.to_bytes(),
        },
    });
    let written = write(wrappers, &set, pending.set_key(), member, &changes)?;
    held.clear();
    Ok(written)
}

/// Cancels the enrollment `held` holds, whose token expired: removes its row and drops it, whatever
/// becomes of the write, since without it the row enrolls nobody.
pub fn cancel_held_enrollment(
    wrappers: &mut Wrappers,
    held: &mut HeldEnrollment,
    core_copy: Option<u64>,
) -> Result<WrapperWrite> {
    let pending = held
        .pending
        .take()
        .ok_or(MemberKeyRefused::OtherEnrollment)?;
    let member = pending.member();
    let set = verified(wrappers, pending.set_key(), core_copy, member)?;
    let from = awaiting_enrollment(&pending);
    if set.household_access(member) != Some(&from) {
        return Err(MemberKeyRefused::OtherEnrollment);
    }
    let change = WrapperChange::RemoveHouseholdAccess { member, from };
    write(wrappers, &set, pending.set_key(), member, &[change])
}

/// Admits `member`, enrolled and waiting, with the unlocked adult's household key (step 4): verifies
/// the enrollment tag over the stored public keys, and only then writes their permanent MAC and the
/// household key wrapped to them, and erases the enrollment key and its tag. The member's commitment
/// stays as it is: only their DEK can check it, which their next unlock does.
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
    let set_key = household_key.wrapper_set_key()?;
    let set = verified(wrappers, &set_key, core_copy, member)?;
    let Some(
        from @ HouseholdAccess::AwaitingHouseholdKey {
            enrollment_key,
            enrollment_tag,
            commitment,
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
        to: HouseholdAccess::Active {
            permanent_mac: admitted.permanent_mac.to_bytes(),
            household_key: admitted.household_key.to_bytes(),
            commitment: commitment.clone(),
        },
    };
    write(wrappers, &set, &set_key, member, &[change])
}

/// Wraps the household key again to an admitted `member`, once the permanent MAC of their public keys
/// verifies under it: every wrap after the first (AD-36). The MAC and the member's commitment
/// stay as they are: it is the same household key, at the same version.
pub fn rewrap_household_key(
    wrappers: &mut Wrappers,
    household_key: &HouseholdKey,
    core_copy: Option<u64>,
    member: Id,
    created_at: UtcMillis,
) -> Result<WrapperWrite> {
    let refusals = Refusals { member };
    let set_key = household_key.wrapper_set_key()?;
    let set = verified(wrappers, &set_key, core_copy, member)?;
    let from = set
        .household_access(member)
        .ok_or(MemberKeyRefused::NoHouseholdAccess)?;
    let mut to = from.clone();
    let HouseholdAccess::Active {
        permanent_mac,
        household_key: wrapped,
        ..
    } = &mut to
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
    write(wrappers, &set, &set_key, member, &[change])
}

/// The household key version `core.db` keeps for a member: the last one they confirmed, below which no
/// wrap and no commitment is accepted. It is what stops an older commitment, which still holds for the
/// household key it was made for, once a rotation has left that key behind.
///
/// It is stored just before the member's enrollment commits ([`HeldEnrollment::household_key_version`],
/// or [`FIRST_HOUSEHOLD_KEY_VERSION`]), in place of any other
/// ([`replace_confirmed_version`](crate::core_db::CoreDb::replace_confirmed_version)), and raised
/// ([`raise_confirmed_version`](crate::core_db::CoreDb::raise_confirmed_version)) by an unlock to the version of the household key
/// [`receive_household_key`] returned, after it returned and before a household file is opened. Before
/// the return the version is only what the file states, and storing it could shut the member out. A
/// crash in between keeps the lower version, below the one the commitment is at: the next unlock is
/// accepted and raises it, and until then the member is where they were before this one. An admission
/// changes nothing, and a rotation raises it only through that unlock. There is no default: a caller
/// without `core.db` says so, and says it until an accepted unlock gave a version to store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LastConfirmedVersion {
    /// The version `core.db` keeps.
    Known(u32),
    /// `core.db`, or the instance key that opens it, is lost, and no version is known: an older
    /// household key would not be told from the current one.
    CoreDbLost,
}

/// Opens the household key for the member whose secret just opened `opened`, and confirms it before
/// anything is done with it (D121): at the first unlock as at every other, by the member's own
/// commitment, made at their enrollment. The key then verifies the whole set, in which the rows this
/// read, the DEK wrapper of the unlock among them, must stand unchanged, and the member's own public
/// keys and permanent MAC. A wrap or a commitment that states a version below `last_confirmed` is
/// refused. Nothing is written.
///
/// [`MemberKeyRefused::NoHouseholdAccess`] says that the member has no row of access, and is no alert
/// by itself: a member may have none, and with no household key at hand nothing here can tell a
/// removed row from one that never was. The caller that knows the member had access raises it.
pub fn receive_household_key(
    wrappers: &Wrappers,
    core_copy: Option<u64>,
    last_confirmed: LastConfirmedVersion,
    opened: &OpenedDek,
) -> Result<(HouseholdKey, CounterCheck)> {
    let (household_key, set) = receive_with_set(wrappers, core_copy, last_confirmed, opened)?;
    Ok((household_key, set.counter_check()))
}

/// The same, with the verified set, to which the copy of the counter is brought
/// ([`CoreDb::settle_wrapper_counter`](crate::core_db::CoreDb::settle_wrapper_counter)).
pub(crate) fn receive_with_set(
    wrappers: &Wrappers,
    core_copy: Option<u64>,
    last_confirmed: LastConfirmedVersion,
    opened: &OpenedDek,
) -> Result<(HouseholdKey, Verified)> {
    let own = wrappers
        .own_household_records(opened.dek().member())
        .map_err(
            Refusals {
                member: opened.dek().member(),
            }
            .set(),
        )?;
    receive(
        wrappers,
        core_copy,
        last_confirmed,
        opened.dek(),
        opened.row(),
        &own,
    )
}

/// [`receive_household_key`] once `own` was read, `dek` having been opened from `dek_row`.
fn receive(
    wrappers: &Wrappers,
    core_copy: Option<u64>,
    last_confirmed: LastConfirmedVersion,
    dek: &MemberDek,
    dek_row: &DekWrapperRow,
    own: &OwnHouseholdRecords,
) -> Result<(HouseholdKey, Verified)> {
    let member = dek.member();
    let refusals = Refusals { member };
    let access = own
        .access
        .as_ref()
        .ok_or(MemberKeyRefused::NoHouseholdAccess)?;
    let (permanent_mac, wrapped, commitment) = match access {
        HouseholdAccess::Active {
            permanent_mac,
            household_key,
            commitment,
        } => (permanent_mac, household_key, commitment),
        HouseholdAccess::AwaitingHouseholdKey { .. } => {
            return Err(MemberKeyRefused::HouseholdKeyNotWrapped);
        }
        // One write stores a member's DEK wrappers and commits them: whoever has a DEK to open is past
        // this stage.
        HouseholdAccess::AwaitingEnrollment { .. } => {
            return Err(MemberKeyRefused::tampering(
                member,
                MemberKeyCheck::Commitment,
                KeyError::Storage(vilicus_storage::Error::MalformedWrapperRow),
            ));
        }
    };
    let stored_mac = PermanentMac::from_bytes(permanent_mac)
        .map_err(refusals.format(MemberKeyCheck::PermanentMac))?;
    let commitment = HouseholdKeyCommitment::from_bytes(commitment)
        .map_err(refusals.format(MemberKeyCheck::Commitment))?;
    for stated in [
        stored_mac.household_key_version(),
        commitment.household_key_version(),
    ] {
        not_below(last_confirmed, stated)
            .map_err(refusals.receipt(MemberKeyCheck::HouseholdKeyVersion))?;
    }
    let wrapper = PublicKeyWrapper::from_bytes(wrapped)
        .map_err(refusals.format(MemberKeyCheck::HouseholdKeyWrap))?;
    let key_pairs = open_private_keys(&own.private_keys, dek)?;
    let household_key = key_pairs
        .member_key()
        .open_household_key(&wrapper, &stored_mac)
        .map_err(refusals.receipt(MemberKeyCheck::HouseholdKeyWrap))?
        .confirm_commitment(dek, &commitment)
        .map_err(refusals.receipt(MemberKeyCheck::Commitment))?;

    let set = verified(
        wrappers,
        &household_key.wrapper_set_key()?,
        core_copy,
        member,
    )?;
    held_to_the_set(&set, member, own, dek_row)?;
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
    Ok((household_key, set))
}

/// Refuses a household key version `stated` that is older than the last one the member confirmed.
fn not_below(
    last_confirmed: LastConfirmedVersion,
    stated: u32,
) -> core::result::Result<(), CryptoError> {
    match last_confirmed {
        LastConfirmedVersion::Known(held) if stated < held => {
            Err(CryptoError::HouseholdKeyVersion { stated, held })
        }
        LastConfirmedVersion::Known(_) | LastConfirmedVersion::CoreDbLost => Ok(()),
    }
}

/// Refuses `own` and `dek_row`, what `member`'s unlock read before it could verify the set, unless the
/// verified set holds the same: a row changed for the first read and put back for the second is seen,
/// a replaced DEK wrapper put back for the time of the unlock among them.
fn held_to_the_set(
    set: &Verified,
    member: Id,
    own: &OwnHouseholdRecords,
    dek_row: &DekWrapperRow,
) -> Result<()> {
    if set.household_access(member) == own.access.as_ref()
        && set.private_keys(member) == own.private_keys
        && set.holds_dek_wrapper(dek_row)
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

/// Cancels the enrollment of `member`, not admitted yet (a veto): removes every
/// row it wrote, so that nothing of it can be admitted later, and drops it from `held`. An admitted
/// member is removed by a rotation of the household key, not by this.
pub fn cancel_enrollment(
    wrappers: &mut Wrappers,
    held: &mut HeldEnrollment,
    household_key: &HouseholdKey,
    core_copy: Option<u64>,
    member: Id,
) -> Result<WrapperWrite> {
    if held.member() == Some(member) {
        held.clear();
    }
    let set_key = household_key.wrapper_set_key()?;
    let set = verified(wrappers, &set_key, core_copy, member)?;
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
    write(wrappers, &set, &set_key, member, &changes)
}

/// Whether the household key is wrapped to `member`, in a set that `household_key` seals.
pub(crate) fn is_admitted(
    wrappers: &Wrappers,
    household_key: &HouseholdKey,
    core_copy: Option<u64>,
    member: Id,
) -> Result<bool> {
    let set_key = household_key.wrapper_set_key()?;
    let set = verified(wrappers, &set_key, core_copy, member)?;
    let access = set.household_access(member);
    Ok(matches!(access, Some(HouseholdAccess::Active { .. })))
}

/// Removes every row of `member`, whom an adult refused before they were given the household key: `core.db` says so, and
/// nothing here does. The key may be wrapped to them, if the Core ended before `core.db` had that they are admitted, and
/// they never had it then. So this is no removal of a member who did, which takes a rotation.
pub(crate) fn remove_refused(
    wrappers: &mut Wrappers,
    household_key: &HouseholdKey,
    core_copy: Option<u64>,
    member: Id,
) -> Result<WrapperWrite> {
    let set_key = household_key.wrapper_set_key()?;
    let set = verified(wrappers, &set_key, core_copy, member)?;
    let Some(from) = set.household_access(member) else {
        return Err(MemberKeyRefused::NotAwaited);
    };
    let mut changes = set.key_removals(member);
    changes.push(WrapperChange::RemoveHouseholdAccess {
        member,
        from: from.clone(),
    });
    write(wrappers, &set, &set_key, member, &changes)
}

/// Removes the row of `member`, whose enrollment nobody can go on with, if it never was done: what a
/// restart or a lock left. Someone who enrolled since has keys that nothing else has, and is refused
/// here ([`MemberKeyRefused::NotAwaited`]), by the very set that the write replaces.
pub fn remove_unused_enrollment(
    wrappers: &mut Wrappers,
    household_key: &HouseholdKey,
    core_copy: Option<u64>,
    member: Id,
) -> Result<WrapperWrite> {
    let set_key = household_key.wrapper_set_key()?;
    let set = verified(wrappers, &set_key, core_copy, member)?;
    let Some(from @ HouseholdAccess::AwaitingEnrollment { .. }) = set.household_access(member)
    else {
        return Err(MemberKeyRefused::NotAwaited);
    };
    let change = WrapperChange::RemoveHouseholdAccess {
        member,
        from: from.clone(),
    };
    write(wrappers, &set, &set_key, member, &[change])
}

/// The changes that move what a member's DEK protects here from `dek` to `next`, for the one write
/// that replaces that DEK's wrappers, which [`Wrappers::write`] refuses without them (D121): their
/// private keys, and their commitment to `household_key`. A commitment that does not hold for that
/// key is refused, never made again: for a member not admitted yet, one of another version is an
/// enrollment made stale by a rotation.
pub fn dek_rotation_changes(
    set: &Verified,
    household_key: &HouseholdKey,
    dek: &MemberDek,
    next: &MemberDek,
    created_at: UtcMillis,
) -> Result<Vec<WrapperChange>> {
    let member = dek.member();
    if next.version() <= dek.version() {
        return Err(MemberKeyRefused::DekVersion);
    }
    let refusals = Refusals { member };
    let from = set
        .household_access(member)
        .ok_or(MemberKeyRefused::NoHouseholdAccess)?;
    let mut to = from.clone();
    let check = MemberKeyCheck::Commitment;
    let waiting = matches!(from, HouseholdAccess::AwaitingHouseholdKey { .. });
    let (HouseholdAccess::AwaitingHouseholdKey { commitment, .. }
    | HouseholdAccess::Active { commitment, .. }) = &mut to
    else {
        return Err(MemberKeyRefused::NotAwaited);
    };
    let stored = HouseholdKeyCommitment::from_bytes(commitment).map_err(refusals.format(check))?;
    dek.verify_commitment(household_key, &stored)
        .map_err(|error| {
            if waiting {
                refusals.crypto(check)(error)
            } else {
                refusals.receipt(check)(error)
            }
        })?;
    *commitment = next.commit_household_key(household_key)?.to_bytes();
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
