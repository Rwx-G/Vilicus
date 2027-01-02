//! Passphrase unlock (FR-11, AD-9, D128; Story 4.4): a member's passphrase opens their DEK through
//! an Argon2id KEK, only once their first factor has succeeded, through the one limiter of the
//! Core's Argon2id derivations, one request in flight per member from their browsers and one from the
//! host, and with a growing delay after each failed passphrase.
//!
//! An unlock runs in four steps:
//!
//! 1. [`prepare`]: refused without a successful first factor of this member
//!    ([`UnlockRefused::NoFirstFactor`], [`UnlockRefused::FirstFactorOfAnotherMember`]), while the
//!    member has another request in flight on the same side or is in their delay, for a passphrase
//!    [`CheckedPassphrase`] refuses, and for a wrapper header whose cost is outside the floor and
//!    the ceiling or whose salt is not 16 bytes. Nothing is queued and no Argon2id runs before all
//!    of these pass.
//! 2. [`Prepared::admission`], awaited on an async worker: the limiter's admission, or a retryable
//!    refusal after `ARGON2ID_QUEUE_WAIT`; no thread waits in the queue.
//! 3. [`Prepared::unlock`], on a thread of the blocking pool, spending the admission: the
//!    derivation over the checked passphrase normalised to NFC, then the DEK opened. A wrong
//!    passphrase starts the member's delay, counted from the end of the derivation.
//! 4. When the header's cost is not the current one, [`Unlocked::rewrap`] under a second
//!    admission: the wrapper rewritten at the current cost under the same passphrase, so that an
//!    unlock at an older cost costs two derivations (D128). It replaces the wrapper this unlock
//!    read and no other, so a passphrase changed meanwhile stays changed.
//!
//! The unlock owns its passphrase, whatever holds it: the Core moves in the buffer it received it
//! in, which wipes itself when dropped, so that step 3 moves to a thread of the blocking pool
//! without a copy of the passphrase.
//!
//! A first factor is good for one request, and an admission for the derivation it admits: neither is
//! `Clone`, and each is taken by value. A session of the web client gives one for each try, and at most
//! [`PASSPHRASE_TRIES`] in a row for one passkey (D198). The first block below
//! compiles; the second, which differs by a second use of the same factor, does not.
//!
//! ```
//! use std::time::Instant;
//! use vilicus_core::unlock::{FirstFactor, UnlockGate};
//! use vilicus_types::Id;
//!
//! fn once(gate: &UnlockGate, factor: FirstFactor, member: Id) {
//!     let _ticket = gate.begin(member, Some(factor), Instant::now());
//! }
//! ```
//!
//! ```compile_fail
//! use std::time::Instant;
//! use vilicus_core::unlock::{FirstFactor, UnlockGate};
//! use vilicus_types::Id;
//!
//! fn twice(gate: &UnlockGate, factor: FirstFactor, member: Id) {
//!     let _ticket = gate.begin(member, Some(factor), Instant::now());
//!     let _replayed = gate.begin(member, Some(factor), Instant::now());
//! }
//! ```
//!
//! The web client, `vilicus unlock` at the host, and an adult who adds another one there, all unlock this way
//! (`passkeys/access/unlocking.rs`, `passkeys/access/adding.rs`).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use unicode_normalization::char::decompose_canonical;
use vilicus_crypto::{
    Admission, Argon2idParams, CheckedCost, CryptoError, DerivationPermit, Kdf, KekDerivation,
    MemberDek, Wrapper, admit_derivation, derive_passphrase_kek, passphrase_salt,
};
use vilicus_storage::{DekWrapperRow, KekKind, WrapperChange};
use vilicus_types::{
    Id, PASSPHRASE_BACKOFF_BASE, PASSPHRASE_BACKOFF_MAX, PASSPHRASE_MAX_LEN, PASSPHRASE_SALT_LEN,
    UtcMillis,
};

use crate::alert::AdultsAlert;
use crate::keys::{KeyError, OpenedDek, Wrappers};

pub(crate) mod characters;
pub mod nfc;
#[cfg(test)]
mod tests;

/// How many tries of the passphrase one passkey is good for, a login or the proof of a session. A right
/// passphrase begins the count anew (D198).
pub const PASSPHRASE_TRIES: u8 = 5;

/// The first factor an unlock request carries, once it succeeded: a passkey in a web session, for the member
/// it authenticated, or root at the host, for the member they named. Only those paths make one. Not `Clone`:
/// [`UnlockGate::begin`] spends it, and whoever makes them counts them.
pub struct FirstFactor {
    member: Id,
    kind: FirstFactorKind,
    device: Option<Id>,
}

/// How the first factor succeeded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FirstFactorKind {
    /// A passkey in the web client.
    PasskeyLogin,
    /// Root at the host, through the admin socket: that a member sits there, their passphrase alone says.
    HostCli,
}

impl FirstFactor {
    /// The member this first factor authenticated.
    pub fn member(&self) -> Id {
        self.member
    }

    /// How this first factor succeeded.
    pub fn kind(&self) -> FirstFactorKind {
        self.kind
    }

    /// That of a session of `member` on `device`, for one try. The table of the sessions alone makes it, and counts
    /// them.
    pub(crate) fn of_session(member: Id, device: Id) -> Self {
        Self {
            member,
            kind: FirstFactorKind::PasskeyLogin,
            device: Some(device),
        }
    }

    /// That of root at the host, who has a member type the passphrase of `member`, for one try. The administration
    /// socket alone leads here. Every try there has one delay, which is no browser's (D203).
    pub(crate) const fn at_host(member: Id) -> Self {
        Self {
            member,
            kind: FirstFactorKind::HostCli,
            device: None,
        }
    }

    /// That of a browser that brought the token `attempt`, which root was given for the passphrase of `member`. It waits
    /// for nobody who unlocks in a session, and after a wrong passphrase of its own alone (D221).
    pub(crate) const fn by_token(member: Id, attempt: Id) -> Self {
        Self {
            member,
            kind: FirstFactorKind::HostCli,
            device: Some(attempt),
        }
    }

    /// A first factor of `member` for the tests of the derivations, which have no session.
    #[cfg(any(test, feature = "testing"))]
    pub fn for_tests(member: Id, kind: FirstFactorKind) -> Self {
        Self {
            member,
            kind,
            device: None,
        }
    }
}

/// Why an unlock was refused before any Argon2id ran, or why it did not open the DEK.
#[derive(Debug)]
#[non_exhaustive]
pub enum UnlockRefused {
    /// The request carries no successful first factor (AD-9).
    NoFirstFactor,
    /// The request's first factor authenticated another member than the one it unlocks.
    FirstFactorOfAnotherMember,
    /// The member has another unlock in flight (D128).
    InFlight,
    /// The member's delay after a failed passphrase has not passed (D128).
    Backoff,
    /// The passphrase's canonical decomposition is longer than `PASSPHRASE_MAX_LEN` bytes.
    PassphraseTooLong,
    /// The passphrase's canonical decomposition has a run of more than
    /// `PASSPHRASE_MAX_COMBINING_RUN` combining marks.
    PassphraseCombiningRun,
    /// The passphrase holds a character its member could not see or type again, or one without a
    /// fixed meaning ([`PassphraseUnusable::Character`]).
    PassphraseCharacter,
    /// The member has no passphrase wrapper.
    NoPassphraseWrapper,
    /// The passphrase wrapper is not derived by Argon2id, or its salt is not 16 bytes.
    NotAPassphraseWrapper,
    /// The wrapper header's cost is below the floor or above the ceiling (D128).
    Cost(CryptoError),
    /// The limiter admitted no derivation in time: retryable, and the time waited is not said.
    Busy,
    /// The passphrase did not open the DEK. The member's delay starts or doubles.
    WrongPassphrase,
    /// A key operation failed.
    Crypto(CryptoError),
    /// `wrappers.db` was refused or failed.
    Keys(KeyError),
}

impl UnlockRefused {
    /// The alert for every adult, when the member's DEK wrapper is one no Core writes or `wrappers.db`
    /// shows tampering. The unlock's caller raises it. An edited wrapper that keeps its form gives none:
    /// it opens no better than with a wrong secret, and cannot be told from one.
    pub fn alert(&self) -> Option<AdultsAlert> {
        match self {
            Self::NotAPassphraseWrapper | Self::Cost(_) => Some(AdultsAlert::WrappersRefused),
            Self::Keys(error) => error.alert(),
            _ => None,
        }
    }
}

impl fmt::Display for UnlockRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoFirstFactor => formatter.write_str("no successful first factor"),
            Self::FirstFactorOfAnotherMember => {
                formatter.write_str("the first factor authenticated another member")
            }
            Self::InFlight => formatter.write_str("another unlock of this member is in flight"),
            Self::Backoff => formatter.write_str("too soon after a failed passphrase"),
            Self::PassphraseTooLong => formatter.write_str("the passphrase is too long"),
            Self::PassphraseCombiningRun => {
                formatter.write_str("the passphrase stacks too many combining marks")
            }
            Self::PassphraseCharacter => {
                formatter.write_str("the passphrase holds a character that cannot be typed again")
            }
            Self::NoPassphraseWrapper => formatter.write_str("the member has no passphrase"),
            Self::NotAPassphraseWrapper => {
                formatter.write_str("the passphrase wrapper is not an Argon2id wrapper")
            }
            Self::Cost(error) | Self::Crypto(error) => write!(formatter, "{error}"),
            Self::Busy => formatter.write_str("no unlock could start in time: retry later"),
            Self::WrongPassphrase => formatter.write_str("the passphrase did not open the key"),
            Self::Keys(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for UnlockRefused {}

impl From<KeyError> for UnlockRefused {
    fn from(error: KeyError) -> Self {
        Self::Keys(error)
    }
}

impl From<CryptoError> for UnlockRefused {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::Argon2idBusy => Self::Busy,
            other => Self::Crypto(other),
        }
    }
}

/// Why no passphrase wrapper can be derived from a text, whatever its strength.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassphraseUnusable {
    /// Its canonical decomposition is longer than `PASSPHRASE_MAX_LEN` bytes.
    TooLong,
    /// It holds a character its member could not see or type again: an invisible one, a control,
    /// white space that is not a space, or one private or unassigned in Unicode.
    Character,
    /// Its canonical decomposition has a run of more than `PASSPHRASE_MAX_COMBINING_RUN` combining
    /// marks.
    CombiningRun,
}

impl From<PassphraseUnusable> for UnlockRefused {
    fn from(unusable: PassphraseUnusable) -> Self {
        match unusable {
            PassphraseUnusable::TooLong => Self::PassphraseTooLong,
            PassphraseUnusable::Character => Self::PassphraseCharacter,
            PassphraseUnusable::CombiningRun => Self::PassphraseCombiningRun,
        }
    }
}

/// A passphrase the Core accepts to derive from, at enrollment, at a passphrase change and at
/// unlock alike (`doc/qa/argon2-review.md`, U6; review L1, L-D, I-A). Its canonical decomposition
/// is at most [`PASSPHRASE_MAX_LEN`] bytes and has no run of more than
/// [`PASSPHRASE_MAX_COMBINING_RUN`](vilicus_types::PASSPHRASE_MAX_COMBINING_RUN) combining marks,
/// so that its NFC form is computed on the stack ([`nfc`]); every canonically equivalent form gets
/// the same verdict on both. Every character is one Unicode has assigned, whose normalisation no
/// later version of the tables changes, so a passphrase accepted once stays the same passphrase,
/// and one its member can see and type again (`unlock/characters.rs`). These are the only rules on
/// what a passphrase may be made of: [`crate::strength`] judges a `CheckedPassphrase`.
///
/// `P` holds the text and never changes it: the Core's own buffer, which wipes itself when
/// dropped, or a borrow of one. The passphrase is never copied out of it, and this type has no
/// `Debug`.
pub struct CheckedPassphrase<P> {
    text: P,
}

/// The most times longer a text is than its canonical decomposition, in bytes of UTF-8; the tests
/// hold it to every Unicode scalar value.
const MAX_DECOMPOSITION_SHRINK: usize = 3;

/// The CLI sends any text this check accepts (Story 5.6).
const _: () =
    assert!(vilicus_crypto::SecretText::MAX_LEN >= MAX_DECOMPOSITION_SHRINK * PASSPHRASE_MAX_LEN);

/// The length of `text`'s canonical decomposition, in bytes of UTF-8.
fn decomposed_len(text: &str) -> usize {
    let mut len = 0;
    for character in text.chars() {
        decompose_canonical(character, |part| len += part.len_utf8());
    }
    len
}

impl<P: AsRef<str>> CheckedPassphrase<P> {
    /// `text` checked.
    pub fn new(text: P) -> Result<Self, PassphraseUnusable> {
        // The first bound refuses no text the second accepts; it caps the work on what was received.
        let received = text.as_ref();
        if received.len() > MAX_DECOMPOSITION_SHRINK * PASSPHRASE_MAX_LEN
            || decomposed_len(received) > PASSPHRASE_MAX_LEN
        {
            return Err(PassphraseUnusable::TooLong);
        }
        if !characters::all_retypable(received) {
            return Err(PassphraseUnusable::Character);
        }
        if !nfc::within_combining_bound(received) {
            return Err(PassphraseUnusable::CombiningRun);
        }
        Ok(Self { text })
    }

    /// The text, for the strength check, which reads it in place.
    pub(crate) fn text(&self) -> &str {
        self.text.as_ref()
    }

    /// Whether `other` is the same passphrase, however its characters are composed.
    pub(crate) fn is_same_as<O: AsRef<str>>(&self, other: &CheckedPassphrase<O>) -> bool {
        self.nfc().eq(other.nfc())
    }

    /// The passphrase's characters in NFC, as the derivation takes them.
    fn nfc(&self) -> impl Iterator<Item = char> + '_ {
        nfc::nfc(self.text.as_ref())
    }
}

/// What the gate keeps of a member between their unlock requests.
#[derive(Default)]
struct MemberState {
    /// By how the first factor succeeded: whoever unlocks in a loop from a browser of the member keeps no command of root
    /// out, and least of all the one that ends it (D208).
    in_flight: HashSet<FirstFactorKind>,
    /// By the device they unlock from, and `None` for the host: whoever types wrong passphrases in one browser of a
    /// member holds none of their others up (D198).
    delays: HashMap<Option<Id>, Delay>,
}

#[derive(Clone, Copy)]
struct Delay {
    /// Failed passphrases since the last successful unlock.
    failures: u32,
    /// When the member may try again.
    retry_at: Instant,
}

/// The state of passphrase unlocks and recoveries: one request in flight per member from the browsers and one from the
/// host, and the delay after a failed passphrase, for each member and device (D128, D198, D208). Each clone is the same one.
#[derive(Clone, Default)]
pub struct UnlockGate {
    members: Arc<Mutex<HashMap<Id, MemberState>>>,
}

impl UnlockGate {
    /// A gate with no member state.
    pub fn new() -> Self {
        Self::default()
    }

    fn members(&self) -> MutexGuard<'_, HashMap<Id, MemberState>> {
        self.members.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Admits a request of `member` at `now`, spending `first_factor`: refused without one, with
    /// one of another member, while another of the member's requests is in flight on the same side, and
    /// before the member's delay has passed. The ticket marks the request in flight until it is dropped.
    pub fn begin(
        &self,
        member: Id,
        first_factor: Option<FirstFactor>,
        now: Instant,
    ) -> Result<UnlockTicket, UnlockRefused> {
        let Some(first_factor) = first_factor else {
            return Err(UnlockRefused::NoFirstFactor);
        };
        if first_factor.member != member {
            return Err(UnlockRefused::FirstFactorOfAnotherMember);
        }
        let mut members = self.members();
        // Reached only with a first factor of this member, so only an authenticated member makes
        // an entry here: at most one per member of the household, with a delay for each of their devices.
        // Entries stay for the life of the process, and the delays are lost when the Core restarts
        // (accepted, D156).
        let state = members.entry(member).or_default();
        if state.in_flight.contains(&first_factor.kind) {
            return Err(UnlockRefused::InFlight);
        }
        let delay = state.delays.get(&first_factor.device);
        if delay.is_some_and(|delay| now < delay.retry_at) {
            return Err(UnlockRefused::Backoff);
        }
        state.in_flight.insert(first_factor.kind);
        Ok(UnlockTicket {
            gate: self.clone(),
            member,
            kind: first_factor.kind,
            device: first_factor.device,
        })
    }

    /// Marks a recovery of `member` in flight, as [`begin`](Self::begin) marks an unlock: `None`
    /// while another request of the member from a browser is, which is where a recovery comes from. The delay after a failed passphrase holds no recovery
    /// back, which is for a member who lost it. The caller has read a wrapper of `member`, so an
    /// entry is still at most one per member of the household.
    pub(crate) fn begin_recovery(&self, member: Id) -> Option<UnlockTicket> {
        let mut members = self.members();
        let state = members.entry(member).or_default();
        let kind = FirstFactorKind::PasskeyLogin;
        if !state.in_flight.insert(kind) {
            return None;
        }
        Some(UnlockTicket {
            gate: self.clone(),
            member,
            kind,
            device: None,
        })
    }

    /// Marks a request of `member` in flight on both sides, while the passphrase or the keys of the member change: `None`,
    /// and nothing is marked, while one is on either. It holds no delay back and has none.
    pub(crate) fn begin_change(&self, member: Id) -> Option<[UnlockTicket; 2]> {
        let mut members = self.members();
        let state = members.entry(member).or_default();
        if !state.in_flight.is_empty() {
            return None;
        }
        let kinds = [FirstFactorKind::PasskeyLogin, FirstFactorKind::HostCli];
        state.in_flight.extend(kinds);
        Some(kinds.map(|kind| UnlockTicket {
            gate: self.clone(),
            member,
            kind,
            device: None,
        }))
    }

    /// How many wrong passphrases were typed for `member` at the host in a row, since the last right one there.
    pub(crate) fn failures_at_host(&self, member: Id) -> u32 {
        let members = self.members();
        let delay = members
            .get(&member)
            .and_then(|state| state.delays.get(&None));
        delay.map_or(0, |delay| delay.failures)
    }

    /// Has `time` of every delay pass.
    #[cfg(test)]
    pub(crate) fn pass_for_tests(&self, time: Duration) {
        for delay in self
            .members()
            .values_mut()
            .flat_map(|state| state.delays.values_mut())
        {
            // One that the clock of this host cannot express is over.
            delay.retry_at = delay
                .retry_at
                .checked_sub(time)
                .unwrap_or_else(Instant::now);
        }
    }

    /// Has every delay last for `time` more.
    #[cfg(test)]
    pub(crate) fn put_off_for_tests(&self, time: Duration) {
        for state in self.members().values_mut() {
            for delay in state.delays.values_mut() {
                delay.retry_at += time;
            }
        }
    }

    /// Whether an unlock of `member` is under way.
    #[cfg(test)]
    pub(crate) fn is_in_flight_for_tests(&self, member: Id) -> bool {
        self.members()
            .get(&member)
            .is_some_and(|state| !state.in_flight.is_empty())
    }

    /// How many members the gate keeps a state for.
    #[cfg(test)]
    fn members_known(&self) -> usize {
        self.members().len()
    }
}

/// The delay after the `failures`-th failed passphrase in a row: the base, doubled for each
/// failure after the first, at most the maximum.
pub fn backoff_after(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(31);
    PASSPHRASE_BACKOFF_BASE
        .saturating_mul(1 << doublings)
        .min(PASSPHRASE_BACKOFF_MAX)
}

/// One member's unlock or recovery in flight; the member's next request on the same side is refused while it lives.
pub struct UnlockTicket {
    gate: UnlockGate,
    member: Id,
    kind: FirstFactorKind,
    device: Option<Id>,
}

impl UnlockTicket {
    /// The member of the request.
    pub fn member(&self) -> Id {
        self.member
    }

    fn record(&self, opened: bool, now: Instant) {
        let mut members = self.gate.members();
        let state = members.entry(self.member).or_default();
        if opened {
            state.delays.remove(&self.device);
        } else {
            let before = state.delays.get(&self.device);
            let failures = before.map_or(0, |delay| delay.failures).saturating_add(1);
            let retry_at = now + backoff_after(failures);
            state
                .delays
                .insert(self.device, Delay { failures, retry_at });
        }
    }
}

impl Drop for UnlockTicket {
    fn drop(&mut self) {
        if let Some(state) = self.gate.members().get_mut(&self.member) {
            state.in_flight.remove(&self.kind);
        }
    }
}

/// An unlock that passed every check made before the queue: its ticket, the checked passphrase,
/// the member's passphrase wrapper and the cost and salt its header states.
pub struct Prepared<P> {
    ticket: UnlockTicket,
    passphrase: CheckedPassphrase<P>,
    row: DekWrapperRow,
    wrapper: Wrapper,
    cost: CheckedCost,
    salt: [u8; PASSPHRASE_SALT_LEN],
}

/// Step 1: checks a passphrase unlock of `member`, received at `now` with `first_factor`, before
/// anything is queued: the first factor, the member's request in flight and delay, the passphrase
/// ([`CheckedPassphrase`]), then the member's own passphrase wrapper in `wrappers` and its header,
/// whose cost must be within the floor and the ceiling and whose salt must be 16 bytes. The
/// unlock then derives from this passphrase and no other.
pub fn prepare<P: AsRef<str>>(
    gate: &UnlockGate,
    member: Id,
    first_factor: Option<FirstFactor>,
    passphrase: P,
    wrappers: &Wrappers,
    now: Instant,
) -> Result<Prepared<P>, UnlockRefused> {
    let ticket = gate.begin(member, first_factor, now)?;
    let passphrase = CheckedPassphrase::new(passphrase)?;
    let row = wrappers
        .own_dek_wrapper(member, KekKind::Passphrase)?
        .ok_or(UnlockRefused::NoPassphraseWrapper)?;
    let wrapper = Wrapper::from_bytes(&row.wrapper).map_err(KeyError::Format)?;
    let Kdf::Argon2id(params) = wrapper.kdf() else {
        return Err(UnlockRefused::NotAPassphraseWrapper);
    };
    let salt: [u8; PASSPHRASE_SALT_LEN] = wrapper
        .kek_reference()
        .try_into()
        .map_err(|_| UnlockRefused::NotAPassphraseWrapper)?;
    let cost = CheckedCost::new(params).map_err(UnlockRefused::Cost)?;
    Ok(Prepared {
        ticket,
        passphrase,
        row,
        wrapper,
        cost,
        salt,
    })
}

impl<P: AsRef<str>> Prepared<P> {
    /// Step 2: the limiter's admission of this unlock's derivation, with `sleep`, the runtime's
    /// timer, for the wait bound; awaited at once ([`admit_derivation`]).
    pub fn admission<T: Future<Output = ()>>(
        &self,
        sleep: impl FnOnce(Duration) -> T,
    ) -> Admission<'static, T> {
        admit_derivation(&self.cost, sleep)
    }

    /// The cost the header states, which the derivation uses.
    pub fn cost(&self) -> CheckedCost {
        self.cost
    }

    /// Step 3, on a thread of the blocking pool: the KEK derived from the checked passphrase,
    /// normalised to NFC, spending `permit`, then the member's DEK opened with it. A passphrase that
    /// does not open it is [`UnlockRefused::WrongPassphrase`] and starts or doubles the member's
    /// delay from the end of the derivation, so that no time spent queued or deriving counts in
    /// it; a success clears it.
    pub fn unlock(self, permit: DerivationPermit<'_>) -> Result<Unlocked<P>, UnlockRefused> {
        let kek = derive_passphrase_kek(permit, &self.cost, self.passphrase.nfc(), &self.salt)?;
        let opened = MemberDek::unwrap(&self.wrapper, &kek, self.row.member, self.row.dek_version);
        drop(kek);
        match opened {
            Ok(dek) => {
                self.ticket.record(true, Instant::now());
                Ok(Unlocked {
                    ticket: self.ticket,
                    passphrase: self.passphrase,
                    opened: OpenedDek::new(dek, self.row),
                    outdated: self.cost.params() != Argon2idParams::PASSPHRASE_V1,
                })
            }
            Err(CryptoError::Open) => {
                self.ticket.record(false, Instant::now());
                Err(UnlockRefused::WrongPassphrase)
            }
            Err(other) => Err(other.into()),
        }
    }
}

/// A member's DEK opened by their passphrase; the request stays in flight while this lives.
pub struct Unlocked<P> {
    ticket: UnlockTicket,
    passphrase: CheckedPassphrase<P>,
    opened: OpenedDek,
    outdated: bool,
}

impl<P: AsRef<str>> Unlocked<P> {
    /// The member's DEK.
    pub fn dek(&self) -> &MemberDek {
        self.opened.dek()
    }

    /// The DEK with the row it was opened from, as the member's receipt of the household key takes it
    /// ([`receive_household_key`](crate::member_keys::receive_household_key)).
    pub fn opened(&self) -> &OpenedDek {
        &self.opened
    }

    /// The same, ending the request. A caller about to receive the household key keeps the request and
    /// borrows ([`opened`](Self::opened)): the member's wrapper, changed by another of their requests
    /// before the receipt, would show there as tampering.
    pub fn into_opened(self) -> OpenedDek {
        self.opened
    }

    /// The same, with the request, which is in flight until it is dropped. The passphrase goes.
    pub(crate) fn into_parts(self) -> (OpenedDek, UnlockTicket) {
        (self.opened, self.ticket)
    }

    /// Whether the wrapper was written at another cost than the current one, and is rewritten at
    /// this unlock (step 4).
    pub fn needs_rewrap(&self) -> bool {
        self.outdated
    }

    /// The member of the unlock.
    pub fn member(&self) -> Id {
        self.ticket.member()
    }

    /// Step 4, on a thread of the blocking pool, spending `permit`, an admission of the current
    /// cost: the change that rewrites the member's passphrase wrapper at the current cost under a
    /// new salt and the passphrase that opened it, made at `created_at` with the id `wrapper_id`.
    /// The caller writes it into `wrappers.db` with the household key's set key; the write is refused
    /// (`WrapperSuperseded`) when the wrapper this unlock opened is no longer the stored one, a
    /// passphrase change having replaced it, and the caller then keeps what is stored.
    pub fn rewrap(
        &self,
        permit: DerivationPermit<'_>,
        created_at: UtcMillis,
        wrapper_id: Id,
    ) -> Result<WrapperChange, UnlockRefused> {
        let row =
            passphrase_wrapper_row(permit, self.dek(), &self.passphrase, created_at, wrapper_id)?;
        Ok(WrapperChange::ReplaceDekWrapper {
            row,
            replaces: self.opened.row().wrapper.clone(),
        })
    }
}

/// The current cost of a passphrase wrapper, the version 1 cost of D128, as the limiter admits it:
/// for the admission of a wrapper's write (enrollment, a passphrase change, a rewrap).
pub fn current_cost() -> Result<CheckedCost, CryptoError> {
    CheckedCost::new(Argon2idParams::PASSPHRASE_V1)
}

/// The change that writes `dek`'s passphrase wrapper at the current cost (AC5 of story 4.4):
/// Argon2id version 0x13 with the constants of `vilicus-types`, a new 16-byte salt of the operating
/// system's generator and a 32-byte KEK, over `passphrase` normalised to NFC and encoded as UTF-8,
/// spending `permit`, an admission of [`current_cost`]. The passphrase passed the same checks as at
/// unlock, so a passphrase written here is one an unlock accepts. The KEK is used for the wrap and
/// dropped.
pub fn passphrase_wrapper_change<P: AsRef<str>>(
    permit: DerivationPermit<'_>,
    dek: &MemberDek,
    passphrase: &CheckedPassphrase<P>,
    created_at: UtcMillis,
    wrapper_id: Id,
) -> Result<WrapperChange, UnlockRefused> {
    passphrase_wrapper_row(permit, dek, passphrase, created_at, wrapper_id)
        .map(WrapperChange::PutDekWrapper)
}

fn passphrase_wrapper_row<P: AsRef<str>>(
    permit: DerivationPermit<'_>,
    dek: &MemberDek,
    passphrase: &CheckedPassphrase<P>,
    created_at: UtcMillis,
    wrapper_id: Id,
) -> Result<DekWrapperRow, UnlockRefused> {
    let cost = current_cost()?;
    let salt = passphrase_salt()?;
    let kek = derive_passphrase_kek(permit, &cost, passphrase.nfc(), &salt)?;
    Ok(Wrappers::dek_wrapper_row(
        dek,
        KekKind::Passphrase,
        &kek,
        Kdf::Argon2id(cost.params()),
        KekDerivation::Direct,
        salt.to_vec(),
        created_at,
        wrapper_id,
    )?)
}
