//! Who comes in, and what they confirm (FR-10, D183; Story 7.6): the ceremonies of the running Core.
//!
//! # A login
//!
//! Anybody who reaches the instance may ask for a challenge, so the Core keeps nothing of one: it is made of a
//! number, of the moment and of a key of this run ([`LoginChallengeKey`]), and is made again from what the browser
//! brings back. Only a login that succeeded is remembered, until its challenge is over, so that it is good once.
//! No member is named before the passkey says who it is, and every refusal of a passkey reads the same to the
//! client: whoever tries learns of no member.
//!
//! The checks of an assertion and the storing of its signature counter are one job of the one writer of `core.db`,
//! so two assertions of one counter are never both accepted, whichever ceremonies they are of. A passkey the Core
//! does not know is refused before that, from memory: whoever sends them keeps the writer from nobody.
//!
//! A login comes from a paired device, which signs a nonce that is made as the challenge is, for that device and for
//! [`DEVICE_NONCE_LIFETIME`], and is good once ([`Access::begin_device_login`], D184). The passkey must be of the
//! member the device is paired with. The session belongs to the device from then on, whose key alone opens none.
//!
//! # A request of a session
//!
//! [`Access::admit`] alone lets one in, and gives an [`Admitted`], which all that a session does here takes: the
//! cookie by itself does nothing (`requests`). How a device is paired, listed and removed is in `devices`.
//!
//! # A registration
//!
//! A member who is signed in adds a passkey to theirs in `account`.
//!
//! [`Access::begin_registration`] and [`Access::finish_registration`] add a passkey to a member. **No route leads
//! to them.** Whoever calls them has settled that the member may have another passkey: by an enrollment token (Stories
//! 9.1, 9.9), or a step-up. Nothing here can tell.
//!
//! The first passkey of the instance, that of its first administrator (Story 8.4), has two calls of its own:
//! [`Access::begin_first_registration`] and [`Access::finish_first_registration`]. It belongs to the browser that has
//! the setup, from its beginning until it is stored, and is the first or is not stored. The key of that browser, who
//! the administrator is, the end of the bootstrap and the audit entry are in its transaction (D185, D190): without a
//! paired device a passkey opens no session. The other two calls store nothing before that.
//!
//! What the instance needs after that is in [`finishing`], and how the passkey is checked without a login in `checking`.
//!
//! # What the audit log has
//!
//! Every login that succeeds and every logout. One that fails too, up to [`ENTRIES_AT_ONCE`] and then one each
//! [`ENTRY_EVERY`]: past that the Core counts them, and says how many in its log. Nobody is kept from trying, since
//! a limit on attempts would let whoever tries lock the household out, and no number of attempts guesses a
//! signature.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::MappedMutexGuard;
use vilicus_crypto::{CryptoError, LOGIN_NONCE_LEN, LoginChallengeKey, os_random};
use vilicus_proto::audit::AuditOutcome;
use vilicus_proto::client::{
    ApiError, DeviceList, DeviceNonce, DeviceProof, DeviceToRemove, ListedDevice, LoggedIn, Login,
    LoginChallenge, MadePasskey, PasskeyAssertion, RemovedDevice, SessionState, StepUp,
    StepUpPrompt,
};
use vilicus_proto::gateway::NewSession;
use vilicus_proto::session::SessionSecret;
use vilicus_proto::signed::SESSION_ID_LEN;
use vilicus_proto::webauthn::{Algorithm, read_credential_key};
use vilicus_proto::wire::ByteString;
use vilicus_storage::{
    AdditionRow, AdministratorRow, AlertRecipient, CoreTables, DeviceRow, MemberRow, PasskeyRow,
};
use vilicus_types::{
    ActionName, CallId, ClientFacingError, DEVICE_NONCE_LIFETIME, Id, InstanceName,
    PASSKEY_PROMPT_TIMEOUT, SESSION_PROOF, Tier, UtcMillis,
};

use super::CEREMONY_LIFETIME;
use super::ceremony::{
    Accepted, Assertion, Challenge, Passkey, Refusal, Registering, Registration, RelyingParty,
    SignIn, Stored, USER_HANDLE_LEN, UserHandle,
};
use super::changes::Streams;
use super::device::{self, Bound, Device};
use super::sessions::{SessionHandle, Sessions};
use super::step_up::{NotDone, NotTaken, Requests, StepUpAction, Undone};
use super::tickets::Tickets;
use crate::alert::{AdultsAlert, Alert, Alerts, InstanceAdminAlert, queue};
use crate::audit::{Authentication, Event, OwedEntry, Standing, Trail};
use crate::bootstrap::administrator::{FINISH_COMMAND, new_id};
use crate::bootstrap::redemption::Redemption;
use crate::bootstrap::{Bootstrap, Hold, SetupSession};
use crate::clock::Clocks;
use crate::core_db::{
    AlertMarks, CoreDb, CoreDbError, Opening, keep_entry, record_owed, record_owed_as,
};
use crate::execution::{BlockingPool, DeriveError};
use crate::household::{Closing, Household, Openings};
use crate::log;
use crate::push::destinations::Destinations;
use crate::tokens::Tokens;
use crate::unlock::UnlockGate;

use adding::Adding;
use enrolling::Enrolling;
use finishing::Finishing;
use from_host::{FromHost, Word};
use pairing::Pairing;
use passphrase::{Changing, Settling};
use recovery::{RECOVER_ADMINISTRATOR, WrongInARow};
use reenrolling::Reenrolling;
use unchecked::{SignedOut, Unchecked};

mod account;
pub(crate) mod adding;
pub(crate) mod admitting;
mod checking;
mod devices;
pub(crate) mod enrolling;
pub(crate) mod finishing;
pub(crate) mod from_host;
pub(crate) mod kill_switch;
pub(crate) mod pairing;
mod passphrase;
pub(crate) mod recovery;
pub(crate) mod reenrolling;
mod requests;
mod streams;
pub(crate) mod suspending;
mod unchecked;
pub(crate) mod unlocking;

pub use requests::Admitted;

/// Entries of failures in the audit log before they are spaced, for each of the [`Counted`]. `[ASSUMPTION]`.
pub(crate) const ENTRIES_AT_ONCE: u32 = 30;

/// The time between two of them from then on. `[ASSUMPTION]`.
pub(crate) const ENTRY_EVERY: Duration = Duration::from_secs(60);

/// Registrations begun and not finished. The oldest goes for another. `[ASSUMPTION]`.
const REGISTRATIONS_AT_ONCE: usize = 16;

/// Logins of one device in the time of a nonce. `[ASSUMPTION]`: nobody logs in as often, and whoever has the key of
/// the device fills no more memory.
const LOGINS_OF_ONE_DEVICE: usize = 16;

/// Bytes of a token: a number drawn at random, then its moment.
const TOKEN_LEN: usize = LOGIN_NONCE_LEN + size_of::<u64>();

type LoginNonce = [u8; LOGIN_NONCE_LEN];

/// The making of the first administrator, in the audit log.
const MAKE_ADMINISTRATOR: ActionName = ActionName::from_static("administrator.create");

/// Id of a registration.
pub type RegistrationId = [u8; 16];

/// What a browser gives `navigator.credentials.create`. The page asks for a passkey that is discoverable
/// (`residentKey: "required"`), with the member verified and no attestation: one that is not could be registered,
/// and would not say whose it is when it signs in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrationPrompt {
    /// Comes back with what the browser gave.
    pub id: RegistrationId,
    /// What the passkey is made for.
    pub challenge: Challenge<Registering>,
    /// The algorithms its key may have, by their COSE ids, the preferred one first: the browser is offered these
    /// and no other.
    pub algorithms: Vec<i64>,
    /// The relying party.
    pub rp_id: String,
    /// The user handle of the member.
    pub user_handle: UserHandle,
    /// The credential ids of the passkeys the member has: the authenticators that hold one offer no other.
    pub held: Vec<Vec<u8>>,
}

/// What of `core.db` every ceremony needs. The Core alone writes it, here, so it is as the file is.
struct Known {
    name: Option<InstanceName>,
    credentials: HashSet<Vec<u8>>,
    devices: Vec<Device>,
    administrator: Option<AdministratorRow>,
    members: Vec<MemberRow>,
    /// Those who were added and have no key of the household yet ([`adding`]).
    additions: Vec<AdditionRow>,
    suspended: Vec<Id>,
    /// Whether an account waits to be stored still: `wrappers.db` could not be read ([`enrolling`]).
    is_unsettled: bool,
    /// Whether the data directory has a household all the same, while there is no member ([`enrolling`]).
    has_other_household: bool,
}

impl Known {
    fn read(tables: &CoreTables<'_>) -> Result<Self, vilicus_storage::Error> {
        let rows = tables.passkeys()?;
        Ok(Self {
            name: tables.instance_name()?,
            credentials: rows.into_iter().map(|row| row.credential_id).collect(),
            // One that is not read back can sign nothing.
            devices: tables.devices()?.iter().filter_map(Device::of).collect(),
            administrator: tables.administrator()?,
            members: tables.members()?,
            additions: tables.additions()?,
            suspended: tables.suspended_members()?,
            is_unsettled: tables.enrollment_intent()?.is_some(),
            has_other_household: false,
        })
    }
}

struct Begun {
    id: RegistrationId,
    member: Id,
    user_handle: UserHandle,
    challenge: Challenge<Registering>,
    begun: Duration,
    /// For the passkey of the administrator alone, the first one or the one they come back with.
    first: Option<OfSetup>,
}

/// The setup whose browser began a registration, or the recovery.
#[derive(Clone, Copy)]
struct OfSetup {
    session: SetupSession,
    /// The id this browser has as a device, once the passkey is stored.
    device: Id,
}

/// Which registration `made` answers.
fn registration_of(made: &MadePasskey) -> Result<RegistrationId, ApiError> {
    let id = made.registration.0.as_slice().try_into();
    id.map_err(|_| ApiError::RegistrationExpired)
}

/// Who may make the administrator a passkey.
enum By {
    /// The browser that has the setup: it is the first one.
    Setup(Hold),
    /// The browser that brought an admin token: it takes the place of those there are ([`recovery`]).
    Recovery(SetupSession),
}

impl By {
    fn session(&self) -> SetupSession {
        match self {
            Self::Setup(hold) => hold.session(),
            Self::Recovery(session) => *session,
        }
    }
}

/// What comes with the passkey of the administrator.
struct First {
    by: By,
    device_key: Vec<u8>,
    device_proof: Vec<u8>,
}

/// What is stored with the passkey of the administrator.
struct WithFirst {
    administrator: AdministratorRow,
    device: DeviceRow,
    owed: OwedEntry,
}

/// What became of a passkey that was to be stored.
enum Kept {
    /// It is stored, and what there was is there still.
    Added,
    /// It is stored in the place of what the administrator had. This is what there is now.
    Recovered(Box<Known>),
    /// Another one has its credential id.
    KnownBefore,
    /// It is not stored: its member is suspended.
    Suspended,
}

/// Whose failures are counted together. A stranger takes no room from a member, and whoever has a stolen cookie takes
/// none from what its member confirms or registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Counted {
    /// The admin tokens, which anybody may send.
    Recoveries,
    /// The enrollment tokens, for the same reason.
    Enrollments,
    /// The pairing codes that a browser brings, for the same reason.
    Pairings,
    /// The tokens of a re-enrollment, for the same reason.
    Reenrollments,
    /// The logins, whoever makes them and whomever their passkey is of: anybody may send the id of one.
    Logins,
    /// The checks of the administrator's passkey, for the same reason. They take no room from the logins.
    Checks,
    /// What a browser with such a token tries as the member. Whoever has a session of theirs takes no room from it.
    Reenrolling(Id),
    /// The requests in the sessions of a member that were not signed as they must be.
    Requests(Id),
    /// The passphrases for a member at the host that were not looked at, which whoever is there can have many of. They
    /// take no room from what the member tries in a browser.
    AtHost(Id),
    /// Those that were wrong: each has its entry, since the delay lets fewer through than there is room for.
    WrongAtHost(Id),
    /// The times that somebody triggered the kill switch, which a session does without a passkey.
    KillSwitch(Id),
    /// Everything else a member tries.
    Of(Id),
    /// The same of nobody that is known.
    OfNobody,
}

/// Entries of failures that may be sent now.
pub(crate) struct Entries {
    left: u32,
    since: Duration,
    /// Failures that had none.
    without: u64,
}

/// Whether a failure has an entry.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Entry {
    /// It has, and so many before it had none.
    Recorded {
        without: u64,
    },
    /// It has none, and the one before had.
    FirstWithout,
    Without,
}

impl Entries {
    pub(crate) fn new(now: Duration) -> Self {
        Self {
            left: ENTRIES_AT_ONCE,
            since: now,
            without: 0,
        }
    }

    /// Whether a failure at `now` has an entry.
    pub(crate) fn next(&mut self, now: Duration) -> Entry {
        while self.left < ENTRIES_AT_ONCE && now.saturating_sub(self.since) >= ENTRY_EVERY {
            self.left += 1;
            self.since += ENTRY_EVERY;
        }
        if self.left == 0 {
            self.without += 1;
            return if self.without == 1 {
                Entry::FirstWithout
            } else {
                Entry::Without
            };
        }
        if self.left == ENTRIES_AT_ONCE {
            self.since = now;
        }
        self.left -= 1;
        Entry::Recorded {
            without: std::mem::take(&mut self.without),
        }
    }
}

struct State {
    /// Made for the first login.
    key: Option<LoginChallengeKey>,
    /// The logins that succeeded and whose challenge is not over, the oldest first.
    spent: VecDeque<(LoginNonce, u64)>,
    /// The nonces that a device signed and that are not over, the oldest first.
    signed: VecDeque<(Id, LoginNonce, u64)>,
    sessions: Sessions,
    /// How often sessions were ended for their member.
    endings: u64,
    requests: Requests,
    tickets: Tickets,
    streams: Streams,
    /// The [news](CoreDb::clock_news) of the clock that the streams were told of.
    clock_news: u64,
    /// The [news](CoreDb::alert_news) of the alerts that the streams were told of.
    alert_marks: AlertMarks,
    registering: VecDeque<Begun>,
    finishing: Finishing,
    redemption: Redemption,
    wrong_codes: WrongInARow,
    enrolling: Enrolling,
    from_host: FromHost,
    changing: Changing,
    pairing: Pairing,
    /// Of whoever root has yet to see.
    signed_out: SignedOut,
    adding: Adding,
    reenrolling: Reenrolling,
    entries: HashMap<Counted, Entries>,
    /// When the adults were last told that a counter of this member did not go up.
    counters_told: HashMap<Id, Duration>,
}

impl State {
    fn is_spent(&self, nonce: &LoginNonce) -> bool {
        self.spent.iter().any(|(spent, _)| spent == nonce)
    }

    /// Uses up the challenge of `nonce`, given at `at`. False when it is over, or was used: another ceremony with it
    /// may have ended since it was looked at.
    fn spend(&mut self, nonce: &LoginNonce, at: u64, now: Duration) -> bool {
        let now = millis(now);
        self.spent.retain(|(_, begun)| !is_over(*begun, now));
        if is_over(at, now) || self.is_spent(nonce) {
            return false;
        }
        self.spent.push_back((*nonce, at));
        true
    }

    /// Forgets what waits in sessions that are over, and ends their streams.
    fn forget_ended(&mut self, now: Duration) {
        let lasting = self.sessions.handles(now);
        self.requests.keep_of(|session| lasting.contains(session));
        self.tickets.keep_of(|session| lasting.contains(session));
        self.streams.keep_of(|session| lasting.contains(session));
        self.finishing.keep_of(|session| lasting.contains(session));
        self.changing
            .keep_of(|session| lasting.contains(session), now);
        let from_host = &mut self.from_host;
        let lasts = |by| match by {
            Word::InSession(session) => lasting.contains(&session),
            Word::AtHost(session) => from_host.is_held_by(session, now),
        };
        self.enrolling.keep_of(lasts, now);
        self.reenrolling.forget_ended(now);
    }

    /// Whoever has a token that the admin recovery code gave, or brought one, does nothing with it any more.
    fn end_tokens(&mut self) {
        self.redemption.end();
        self.from_host.end();
    }
}

struct Shared {
    core_db: Arc<Opening>,
    trail: Trail,
    alerts: Arc<Alerts>,
    clocks: Arc<dyn Clocks>,
    /// Derives from the secrets that are written down.
    pool: BlockingPool,
    /// `None` until it was read. Held while the file is written, so that it never says less than it.
    known: tokio::sync::Mutex<Option<Known>>,
    state: Mutex<State>,
    /// Held while the passkey of the administrator is stored, and while its registration begins.
    first: tokio::sync::Mutex<()>,
    /// Held while an admin recovery code is looked at.
    redeeming: tokio::sync::Mutex<()>,
    destinations: Destinations,
    household: Household,
    tokens: Tokens,
    /// The unlocks under way, and who waits after a wrong passphrase.
    unlocks: UnlockGate,
    /// Whether the unlock windows of the process before are ended.
    has_ended_windows: AtomicBool,
    /// Held while a step of an enrollment is done: there is one enrollment, and its steps come one after the other.
    step: tokio::sync::Mutex<()>,
    /// The same for a re-enrollment ([`reenrolling`]), which keeps no enrollment waiting.
    coming_back: tokio::sync::Mutex<()>,
}

/// The logins, the sessions and the step-ups of the Core. Each clone is the same one.
#[derive(Clone)]
pub struct Access(Arc<Shared>);

/// The same for an action that waits here to be confirmed: what it is lent keeps nothing of the Core that ends.
struct Lent(Weak<Shared>);

impl Lent {
    fn access(&self) -> Result<Access, Undone> {
        self.0.upgrade().map(Access).ok_or(NotDone)
    }
}

/// Why an attempt failed, and whose passkey it was made with, if one the Core knows.
struct Failed {
    member: Option<Id>,
    told: ApiError,
    outcome: AuditOutcome,
}

impl Failed {
    fn new(told: ApiError) -> Self {
        Self {
            member: None,
            told,
            outcome: AuditOutcome::Refused(told.code()),
        }
    }

    /// The member is suspended, which only the audit log says: the client is told `told`, as for any other refusal.
    fn suspended(told: ApiError) -> Self {
        Self {
            member: None,
            told,
            outcome: AuditOutcome::Refused(Refusal::Suspended.code()),
        }
    }

    /// Whether it is of a member who is suspended.
    fn is_of_suspended(&self) -> bool {
        self.outcome == AuditOutcome::Refused(Refusal::Suspended.code())
    }

    /// What `refusal` of an assertion tells: `told`, whatever is wrong, unless the passkey itself signed and its
    /// member has to register it again. Only its holder reads that.
    fn by_assertion(refusal: Refusal, member: Option<Id>, told: ApiError) -> Self {
        let told = match refusal {
            Refusal::BackupEligibility => ApiError::PasskeyChanged,
            _ => told,
        };
        Self::by(refusal, member, told)
    }

    fn by(refusal: Refusal, member: Option<Id>, told: ApiError) -> Self {
        Self {
            member,
            told,
            outcome: AuditOutcome::Refused(refusal.code()),
        }
    }
}

impl From<CoreDbError> for Failed {
    fn from(_: CoreDbError) -> Self {
        let told = ApiError::StorageUnavailable;
        Self {
            member: None,
            told,
            outcome: AuditOutcome::Failed(told.code()),
        }
    }
}

fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

fn is_over(begun: u64, now: u64) -> bool {
    is_older(begun, now, CEREMONY_LIFETIME)
}

fn is_older(begun: u64, now: u64, lifetime: Duration) -> bool {
    // One from later than now was made by no Core that runs.
    now.checked_sub(begun)
        .is_none_or(|age| age >= millis(lifetime))
}

/// The number and the moment of a token, if it has the form of one.
fn read_token(token: &ByteString) -> Option<(LoginNonce, u64)> {
    let token: &[u8; TOKEN_LEN] = token.0.as_slice().try_into().ok()?;
    let (nonce, at) = token.split_at(LOGIN_NONCE_LEN);
    let at = at.try_into().ok()?;
    Some((nonce.try_into().ok()?, u64::from_be_bytes(at)))
}

fn timeout_seconds() -> u16 {
    u16::try_from(PASSKEY_PROMPT_TIMEOUT.as_secs()).unwrap_or(u16::MAX)
}

fn passkey_of(row: &PasskeyRow) -> Option<Passkey> {
    Some(Passkey {
        credential_id: row.credential_id.clone(),
        user_handle: row.user_handle,
        key: read_credential_key(&row.public_key).ok()?,
        sign_count: row.sign_count,
        backup_eligible: row.backup_eligible,
        backed_up: row.backed_up,
    })
}

/// Whether `held` and `row` are not of one member with one user handle, nor of two with two.
fn is_apart(held: &PasskeyRow, row: &PasskeyRow) -> bool {
    (held.member == row.member) != (held.user_handle == row.user_handle)
}

/// What the file and an assertion came to: whose passkey it is and that its use is stored, or why it is refused.
type Verified<P> = Result<(Id, Stored<P>), (Option<Id>, Refusal)>;

fn given(assertion: &PasskeyAssertion) -> Assertion<'_> {
    Assertion {
        credential_id: &assertion.credential_id.0,
        client_data: &assertion.client_data.0,
        authenticator_data: &assertion.authenticator_data.0,
        signature: &assertion.signature.0,
        user_handle: &assertion.user_handle.0,
    }
}

/// Verifies `assertion` with `verify`, which has the passkeys of the file, and stores the counter it brings. A member who
/// is suspended is refused here, in the transaction that would store it: a suspension that is stored before it ends it,
/// and one that is stored after it ends what came of it.
fn verified<P>(
    tables: &CoreTables<'_>,
    assertion: &PasskeyAssertion,
    verify: impl FnOnce(&[PasskeyRow], &[Passkey]) -> Result<Accepted<P>, Refusal>,
) -> Result<Verified<P>, vilicus_storage::Error> {
    let rows = tables.passkeys()?;
    let used = rows
        .iter()
        .find(|row| row.credential_id == assertion.credential_id.0);
    let whose = used.map(|row| row.member);
    // One that is not read back can sign nothing.
    let passkeys: Vec<Passkey> = used.and_then(passkey_of).into_iter().collect();
    let accepted = match verify(&rows, &passkeys) {
        Ok(accepted) => accepted,
        Err(refusal) => return Ok(Err((whose, refusal))),
    };
    if let Some(member) = whose
        && tables.is_suspended(member)?
    {
        return Ok(Err((whose, Refusal::Suspended)));
    }
    let stored = accepted.store(|passkey| {
        tables.passkey_used(
            &passkey.credential_id,
            passkey.sign_count,
            passkey.backed_up,
        )
    })?;
    Ok(whose
        .map(|member| (member, stored))
        .ok_or((None, Refusal::UnknownCredential)))
}

impl Access {
    /// Over what `core_db` holds once it is open. `trail` has its entries, `alerts` what the adults are told, and
    /// `clocks` its times. What takes the processor for long runs in `pool`.
    pub(crate) fn new(
        core_db: Arc<Opening>,
        trail: Trail,
        alerts: Arc<Alerts>,
        clocks: Arc<dyn Clocks>,
        pool: BlockingPool,
    ) -> Self {
        Self(Arc::new(Shared {
            household: Household::new(Arc::clone(&clocks), Arc::clone(&core_db), trail.clone()),
            tokens: Tokens::new(Arc::clone(&clocks), trail.clone()),
            unlocks: UnlockGate::new(),
            has_ended_windows: AtomicBool::new(false),
            core_db,
            trail,
            alerts,
            clocks,
            pool,
            step: tokio::sync::Mutex::default(),
            coming_back: tokio::sync::Mutex::default(),
            known: tokio::sync::Mutex::default(),
            first: tokio::sync::Mutex::default(),
            redeeming: tokio::sync::Mutex::default(),
            destinations: Destinations::default(),
            state: Mutex::new(State {
                key: None,
                spent: VecDeque::new(),
                signed: VecDeque::new(),
                sessions: Sessions::default(),
                endings: 0,
                requests: Requests::default(),
                tickets: Tickets::default(),
                streams: Streams::default(),
                clock_news: 0,
                alert_marks: AlertMarks::default(),
                registering: VecDeque::new(),
                finishing: Finishing::default(),
                redemption: Redemption::default(),
                wrong_codes: WrongInARow::default(),
                enrolling: Enrolling::default(),
                from_host: FromHost::default(),
                changing: Changing::default(),
                pairing: Pairing::default(),
                signed_out: SignedOut::default(),
                adding: Adding::default(),
                reenrolling: Reenrolling::default(),
                entries: HashMap::new(),
                counters_told: HashMap::new(),
            }),
        }))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> Duration {
        self.0.clocks.read().monotonic
    }

    fn core_db(&self) -> Result<&CoreDb, ApiError> {
        self.0.core_db.get().ok_or(ApiError::StorageUnavailable)
    }

    /// Where a destination for notifications is tested and confirmed.
    pub fn destinations(&self) -> &Destinations {
        &self.0.destinations
    }

    /// The capability tokens that act for the members.
    pub fn tokens(&self) -> &Tokens {
        &self.0.tokens
    }

    /// What the members unlocked.
    pub(crate) fn household(&self) -> &Household {
        &self.0.household
    }

    /// Whom the notifications for `by` are addressed to: the instance admin has a destination of their own.
    pub async fn recipient(&self, by: &Admitted) -> Result<AlertRecipient, ApiError> {
        let member = by.member;
        let core_db = self.0.core_db.get().ok_or(ApiError::StorageUnavailable)?;
        let recipient = core_db.passkeys(move |tables| queue::recipient_of(tables, member));
        recipient.await.map_err(|_| ApiError::StorageUnavailable)
    }

    /// `core.db`, for an action that a member confirms here.
    pub(crate) fn core_db_opening(&self) -> Arc<Opening> {
        Arc::clone(&self.0.core_db)
    }

    /// What the file has, read once. Whoever writes the file holds this until it changed here too.
    async fn known(&self) -> Result<MappedMutexGuard<'_, Known>, ApiError> {
        let core_db = self.core_db()?;
        let mut known = self.0.known.lock().await;
        if known.is_none() {
            // Nobody logs in before this, so nobody has a window of this process yet.
            if !self.0.has_ended_windows.load(Ordering::Relaxed) {
                let ended = self.household().end_former_windows(core_db).await;
                ended.map_err(|_| ApiError::StorageUnavailable)?;
                self.0.has_ended_windows.store(true, Ordering::Relaxed);
            }
            // Before anything is read: an account that was about to be stored is, or is not.
            self.settle_enrollment(core_db).await?;
            self.settle_passphrases(core_db, Settling::LeftOver).await?;
            // Nobody begins to be added while this is locked.
            let (held, at) = (self.state().adding.member(), self.0.clocks.read().wall);
            let read = core_db.passkeys(move |tables| {
                adding::forget_left(tables, held, at)?;
                Ok((Known::read(tables)?, tables.kill_switch()?))
            });
            let (mut read, stopped) = read.await.map_err(|_| ApiError::StorageUnavailable)?;
            // First: nobody has a token before the next line, and nobody after it where the kill switch holds.
            if let Some(stopped) = stopped {
                self.0.tokens.was_stopped(stopped.id);
            }
            // Whoever suspends somebody holds `known` too, so this is never the older word.
            // Nobody acts for somebody who was refused either, while their keys are still to go.
            let refused = read.additions.iter().filter(|row| row.refused.is_some());
            let barred = read
                .suspended
                .iter()
                .copied()
                .chain(refused.map(|row| row.member));
            self.0.tokens.suspended_are(barred);
            if read.members.is_empty() && !read.is_unsettled {
                read.has_other_household = self.has_other_household().await.unwrap_or(false);
                if read.has_other_household {
                    self.0
                        .alerts
                        .raise(crate::alert::InstanceAdminAlert::HouseholdUnknown);
                }
            }
            *known = Some(read);
        }
        tokio::sync::MutexGuard::try_map(known, Option::as_mut)
            .map_err(|_| ApiError::StorageUnavailable)
    }

    /// Reads what there is as the Core starts, before anybody asks: an enrollment that was cut short is settled, and the
    /// administrator is told of a household that `core.db` does not know.
    pub(crate) async fn look(&self) -> Result<(), ApiError> {
        self.known().await.map(drop)
    }

    fn lent(&self) -> Lent {
        Lent(Arc::downgrade(&self.0))
    }

    /// The name of the instance, once it has one.
    pub async fn instance_name(&self) -> Result<Option<InstanceName>, ApiError> {
        Ok(self.known().await?.name.clone())
    }

    /// Gives the instance its name (Story 8.3), to which every passkey is bound from then on. Those made for another
    /// name are refused by their relying party: a renaming has each member enroll again (Story 8.x, `vilicus
    /// instance rename`).
    pub async fn name_instance(&self, name: InstanceName) -> Result<(), ApiError> {
        self.renamed(move |tables| tables.set_instance_name(&name))
            .await
    }

    /// Runs `work`, which may change the name of the instance, in one transaction of `core.db`.
    pub(crate) async fn renamed<T: Send + 'static>(
        &self,
        work: impl FnOnce(&CoreTables<'_>) -> Result<T, vilicus_storage::Error> + Send + 'static,
    ) -> Result<T, ApiError> {
        let core_db = self.core_db()?;
        let mut known = self.known().await?;
        let done = core_db.passkeys(move |tables| Ok((work(tables)?, tables.instance_name()?)));
        let (done, name) = done.await.map_err(|_| ApiError::StorageUnavailable)?;
        known.name = name;
        Ok(done)
    }

    /// The relying party the instance is. There is none before it has its name, and no ceremony without one.
    async fn relying_party(&self) -> Result<RelyingParty, ApiError> {
        let name = self.instance_name().await?;
        name.map(RelyingParty::new).ok_or(ApiError::NoInstanceName)
    }

    /// What `make` makes with the key of this run.
    fn with_key<T>(
        &self,
        make: impl FnOnce(&LoginChallengeKey) -> Result<T, CryptoError>,
    ) -> Result<T, ApiError> {
        let mut state = self.state();
        if state.key.is_none() {
            let key = LoginChallengeKey::generate().map_err(|_| ApiError::StorageUnavailable)?;
            state.key = Some(key);
        }
        let key = state.key.as_ref().ok_or(ApiError::StorageUnavailable)?;
        make(key).map_err(|_| ApiError::StorageUnavailable)
    }

    /// The token of something that begins now, and what `make` makes of its number and its moment.
    fn begin<T>(
        &self,
        make: impl FnOnce(&LoginChallengeKey, &LoginNonce, u64) -> Result<T, CryptoError>,
    ) -> Result<(ByteString, T), ApiError> {
        let mut nonce = LoginNonce::default();
        os_random(&mut nonce).map_err(|_| ApiError::StorageUnavailable)?;
        let at = millis(self.now());
        let made = self.with_key(|key| make(key, &nonce, at))?;
        Ok((ByteString([&nonce[..], &at.to_be_bytes()].concat()), made))
    }

    /// Begins a ceremony whose challenge `make` makes.
    async fn begin_ceremony<P>(
        &self,
        make: impl FnOnce(&LoginChallengeKey, &LoginNonce, u64) -> Result<Challenge<P>, CryptoError>,
    ) -> Result<LoginChallenge, ApiError> {
        let party = self.relying_party().await?;
        let (token, challenge) = self.begin(make)?;
        Ok(LoginChallenge {
            token,
            challenge: ByteString(challenge.as_bytes().to_vec()),
            rp_id: party.id().to_owned(),
            timeout_seconds: timeout_seconds(),
        })
    }

    /// Begins a login.
    pub(crate) async fn begin_login(&self) -> Result<LoginChallenge, ApiError> {
        self.begin_ceremony(Challenge::<SignIn>::of).await
    }

    /// Gives the device `device` what it signs in a login. Nothing says here whether there is such a device. The login
    /// does, since a browser has to know that it is paired no more; the id of a device is no secret, and hard to guess.
    pub(crate) fn begin_device_login(&self, device: Id) -> Result<DeviceNonce, ApiError> {
        let id = device.to_bytes();
        let (token, nonce) = self.begin(|key, nonce, at| key.device_nonce(&id, nonce, at))?;
        Ok(DeviceNonce {
            token,
            nonce: ByteString(nonce.to_vec()),
        })
    }

    /// That `proof` is of a paired device, for a nonce of its own that is not over and that it did not sign before.
    async fn bound(&self, proof: &DeviceProof) -> Result<Bound, Failed> {
        let expired = || Failed::new(ApiError::LoginExpired);
        let (nonce, at) = read_token(&proof.token).ok_or_else(expired)?;
        let id = proof.device;
        let known = self.known().await.map_err(Failed::new)?;
        let mut device = known.devices.iter().find(|device| device.id == id).copied();
        let is_unsettled = known.is_unsettled;
        drop(known);
        if device.is_none() && is_unsettled {
            // It may be of the member whose account waits to be stored. A stranger has the files read again with it, at
            // the rate of the logins, for as long as that rare state lasts.
            let known = self.settled_again().await.map_err(Failed::new)?;
            device = known.devices.iter().find(|device| device.id == id).copied();
            if device.is_none() && known.is_unsettled {
                // Whether somebody has it is not known. It is the same for every device that is not.
                return Err(Failed::new(ApiError::StorageUnavailable));
            }
        }
        let device = device.ok_or_else(|| Failed::new(ApiError::DeviceNotPaired))?;
        let given = self.with_key(|key| key.device_nonce(&id.to_bytes(), &nonce, at));
        let given = given.map_err(Failed::new)?;
        let bound = device::bound(device, &given, &proof.signature.0);
        let bound = bound.ok_or_else(|| Failed::new(ApiError::DeviceRefused))?;
        let now = millis(self.now());
        let mut state = self.state();
        let is_over = |at| is_older(at, now, DEVICE_NONCE_LIFETIME);
        state.signed.retain(|(_, _, at)| !is_over(*at));
        if is_over(at) || state.signed.iter().any(|(_, signed, _)| *signed == nonce) {
            return Err(expired());
        }
        let of_device = state.signed.iter().filter(|(device, _, _)| *device == id);
        if of_device.count() >= LOGINS_OF_ONE_DEVICE {
            return Err(Failed::new(ApiError::Busy));
        }
        state.signed.push_back((id, nonce, at));
        Ok(bound)
    }

    /// Ends a login: a session, or the one refusal of all that is wrong with a passkey.
    pub(crate) async fn login(&self, login: &Login) -> Result<NewSession, ApiError> {
        match self.try_login(login).await {
            Ok((member, secret, id)) => {
                let done = AuditOutcome::Done;
                self.0
                    .trail
                    .authenticated(Some(member), Authentication::Login, done)
                    .await;
                let state = self.state_in(SessionHandle::of(&secret), member).await?;
                Ok(NewSession {
                    secret,
                    told: LoggedIn {
                        session: ByteString(id.to_vec()),
                        state,
                    },
                })
            }
            Err(failed) => Err(self.failed(Authentication::Login, failed)),
        }
    }

    async fn try_login(
        &self,
        login: &Login,
    ) -> Result<(Id, SessionSecret, [u8; SESSION_ID_LEN]), Failed> {
        let party = self.relying_party().await.map_err(Failed::new)?;
        // Before the device is looked for: whoever removes one meanwhile ends this login too.
        let endings = self.state().endings;
        let bound = self.bound(&login.device).await?;
        let (nonce, at) = self.unspent(&login.token)?;
        let challenge = self.with_key(|key| Challenge::<SignIn>::of(key, &nonce, at));
        let challenge = challenge.map_err(Failed::new)?;
        let known = self.known().await.map_err(Failed::new)?;
        let is_known = known.credentials.contains(&login.assertion.credential_id.0);
        drop(known);
        let refused = |(member, refusal)| {
            // The passkey signed, and is of another member than the device.
            let told = match refusal {
                Refusal::OtherMember => ApiError::DeviceOtherMember,
                _ => ApiError::LoginRefused,
            };
            self.refused(refusal, member, told)
        };
        if !is_known {
            return Err(refused((None, Refusal::UnknownCredential)));
        }
        let assertion = login.assertion.clone();
        let device = *bound.device();
        let of_device = device.member;
        let core_db = self.core_db().map_err(Failed::new)?;
        let unchecked = core_db.passkeys(move |tables| Unchecked::of(tables, &device));
        self.may_sign_in(&unchecked.await?, at)
            .map_err(|told| Failed {
                member: Some(of_device),
                ..Failed::new(told)
            })?;
        let at_wall = self.0.clocks.read().wall;
        let (member, stored) = core_db
            .passkeys(move |tables| {
                let verified = verified(tables, &assertion, |rows, passkeys| {
                    let accepted = party.verify_sign_in(&challenge, passkeys, given(&assertion))?;
                    // Before its counter is stored: nothing is done with it.
                    let is_of_device = |row: &PasskeyRow| {
                        row.credential_id == assertion.credential_id.0 && row.member == of_device
                    };
                    let is_of_device = rows.iter().any(is_of_device);
                    is_of_device.then_some(accepted).ok_or(Refusal::OtherMember)
                })?;
                if verified.is_ok() {
                    tables.passkey_signed_in(&assertion.credential_id.0, at_wall)?;
                    tables.device_signed_in(device.id, at_wall)?;
                }
                Ok(verified)
            })
            .await?
            .map_err(refused)?;
        let now = self.now();
        let mut state = self.state();
        // The passkey or the device may have been taken away since it was read, with the sessions of its member.
        if state.endings != endings || !state.spend(&nonce, at, now) {
            return Err(Failed {
                member: Some(member),
                ..Failed::new(ApiError::LoginExpired)
            });
        }
        let opened = state.sessions.open(&bound, stored, now);
        let (secret, id) = opened.map_err(|_| Failed::new(ApiError::StorageUnavailable))?;
        // What waited in the session that this one takes the place of, and in those that ended by themselves.
        state.forget_ended(now);
        Ok((member, secret, id))
    }

    /// The number and the moment of the token of a ceremony that is not over, and of which none succeeded.
    fn unspent(&self, token: &ByteString) -> Result<(LoginNonce, u64), Failed> {
        let expired = || Failed::new(ApiError::LoginExpired);
        let (nonce, at) = read_token(token).ok_or_else(expired)?;
        let now = millis(self.now());
        if is_over(at, now) || self.state().is_spent(&nonce) {
            return Err(expired());
        }
        Ok((nonce, at))
    }

    /// The failure of an assertion. A counter that did not go up may be that of a copy of the passkey, which the
    /// adults are told, once in a while for each member: whoever has the passkey can do it over and over.
    fn refused(&self, refusal: Refusal, member: Option<Id>, told: ApiError) -> Failed {
        if let (Refusal::Counter, Some(member)) = (refusal, member) {
            let now = self.now();
            let mut state = self.state();
            let before = state.counters_told.get(&member);
            if before.is_none_or(|before| now.saturating_sub(*before) >= ENTRY_EVERY) {
                state.counters_told.insert(member, now);
                drop(state);
                self.0.alerts.raise(AdultsAlert::PasskeyCounter { member });
            }
        }
        Failed::by_assertion(refusal, member, told)
    }

    /// Records a failure, and gives what the client is told of it, which does not wait for the entry.
    fn failed(&self, how: Authentication, failed: Failed) -> ApiError {
        let of = match (how, failed.member) {
            (Authentication::Login, _) => Counted::Logins,
            (Authentication::PasskeyCheck, _) => Counted::Checks,
            (Authentication::AdminRecovery, _) => Counted::Recoveries,
            (Authentication::EnrollmentOpened, _) => Counted::Enrollments,
            (Authentication::PairingOpened, _) => Counted::Pairings,
            (Authentication::ReenrollmentOpened, _) => Counted::Reenrollments,
            (Authentication::Reenrolled, Some(member)) => Counted::Reenrolling(member),
            (Authentication::Request, Some(member)) => Counted::Requests(member),
            (_, Some(member)) => Counted::Of(member),
            (_, None) => Counted::OfNobody,
        };
        self.failed_among(of, how, failed)
    }

    /// The same, counted with those of `of`.
    fn failed_among(&self, of: Counted, how: Authentication, failed: Failed) -> ApiError {
        if self.has_entry(of) {
            let trail = &self.0.trail;
            drop(trail.authenticating(failed.member, how, failed.outcome));
        }
        failed.told
    }

    /// Whether what happened now has an entry in the audit log, counted with those of `of`. The log of the Core says when
    /// there were too many.
    fn has_entry(&self, of: Counted) -> bool {
        let now = self.now();
        let entry = {
            let mut state = self.state();
            let entries = state.entries.entry(of);
            entries.or_insert_with(|| Entries::new(now)).next(now)
        };
        match entry {
            Entry::Recorded { without } => {
                if without > 0 {
                    log::line(format_args!(
                        "{without} failed logins, or attempts of one member, have no entry in the audit log: \
                         there were too many"
                    ));
                }
                true
            }
            Entry::FirstWithout => {
                log::line(format_args!(
                    "too many logins, or attempts of one member, fail for each to have its entry in the audit log"
                ));
                false
            }
            Entry::Without => false,
        }
    }

    /// Ends the session `by` was let into, if it lasts. What its member unlocked stays so.
    pub(crate) async fn logout(&self, by: &Admitted) {
        let now = self.now();
        let ended = {
            let mut state = self.state();
            let ended = state.sessions.end(by.handle, now);
            state.forget_ended(now);
            ended
        };
        // Nobody logged in to be enrolled.
        if let Some(session) = ended.filter(|session| !session.is_enrolling) {
            let done = AuditOutcome::Done;
            self.0
                .trail
                .authenticated(Some(session.member), Authentication::Logout, done)
                .await;
        }
    }

    /// Ends every session of `member`, with the requests that wait in them, and what was begun and is not done: a
    /// login, the registration of a passkey and the pairing of a browser, by which whoever is thrown out would come back.
    /// Every capability token that acts for them is revoked too. It is for a suspension, a new enrollment, a recovery, or a passkey that is
    /// removed (Stories 8.x and 9.x). Whoever calls it records why. It bars no login that comes after: a member who may
    /// have none is refused where one is verified ([`verified`]), and gets no token after [`Tokens::suspend`].
    pub fn end_sessions_of(&self, member: Id) -> usize {
        self.end_sessions(member, None)
    }

    /// The same, but for the session `kept`, in which the member asked for it.
    fn end_sessions(&self, member: Id, kept: Option<SessionHandle>) -> usize {
        let now = self.now();
        let mut state = self.state();
        state.endings += 1;
        state.registering.retain(|begun| begun.member != member);
        state.pairing.end_of(member);
        state.signed_out.forget(Unchecked::Member(member));
        if kept.is_none() {
            // What a member does in a session of theirs ends no re-enrollment: somebody else may have that session.
            state.reenrolling.end_of(member);
        }
        let ended = state
            .sessions
            .end_all(|session| session.member == member && Some(session.handle) != kept);
        state.forget_ended(now);
        drop(state);
        self.0.tokens.revoke_all_of(member);
        ended
    }

    /// Asks the member of the session `by` was let into to confirm `action`, which runs with `context` once they did,
    /// and not before. The story that has an action of tier H on a route calls this, and answers with the prompt.
    pub async fn begin_step_up<A: StepUpAction>(
        &self,
        by: &Admitted,
        action: A,
        context: A::Context,
    ) -> Result<StepUpPrompt, ApiError> {
        let party = self.relying_party().await?;
        let now = self.now();
        let mut state = self.state();
        let State {
            sessions, requests, ..
        } = &mut *state;
        let session = sessions
            .look(by.handle, now)
            .ok_or(ApiError::SessionEnded)?;
        let prompt = requests.make(&session, action, context, now)?;
        Ok(StepUpPrompt {
            request_id: ByteString(prompt.id.to_vec()),
            request: ByteString(prompt.request),
            challenge: ByteString(prompt.challenge.as_bytes().to_vec()),
            rp_id: party.id().to_owned(),
            timeout_seconds: timeout_seconds(),
        })
    }

    /// Executes the request that `step_up` confirms, in the session `by` was let into.
    ///
    /// The order of the checks is D124's: the session, then [`Requests::take`], then the assertion and its
    /// counter. The audit log is asked for room first, since the action does not run without its entry, and
    /// a request is not spent for that.
    pub(crate) async fn step_up(
        &self,
        by: &Admitted,
        step_up: &StepUp,
        call: CallId,
    ) -> Result<(), ApiError> {
        let Admitted { handle, member } = *by;
        let party = self.relying_party().await?;
        let ready = self.0.trail.ready(Tier::HumanOnly, Standing::Ordinary);
        ready.await.map_err(|_| ApiError::NotRecorded)?;
        let of_member = |failed| Failed {
            member: Some(member),
            ..failed
        };
        let refused = |failed| Err(self.failed(Authentication::StepUp, of_member(failed)));
        let id = &step_up.request_id.0;
        let taken = {
            let now = self.now();
            let mut state = self.state();
            let State {
                sessions, requests, ..
            } = &mut *state;
            let session = sessions.look(handle, now).ok_or(ApiError::SessionEnded)?;
            requests.take(&session, id, &step_up.request_hash.0, call, now)
        };
        let taken = match taken {
            Ok(taken) => taken,
            Err(NotTaken::Repeated(ended)) => return ended,
            Err(NotTaken::Refused(error)) => return refused(Failed::new(error)),
        };
        let challenge = taken.challenge;
        let stored = self
            .of_member(
                member,
                &step_up.assertion,
                ApiError::StepUpRefused,
                move |own, passkeys, assertion| {
                    party.verify_step_up(&challenge, own, passkeys, assertion)
                },
            )
            .await;
        // The session may have ended while the assertion was looked at; if not, the passkey proves it too.
        let proven = stored.and_then(|stored| {
            let proven = self.proven_by(&stored, handle);
            proven.map(|()| stored).map_err(Failed::new)
        });
        let ended = match proven {
            Err(failed) => refused(failed),
            Ok(stored) => {
                let audited = taken.audited();
                let (outcome, ended) = match taken.run(&stored).await {
                    Ok(()) => (AuditOutcome::Done, Ok(())),
                    Err(undone) => {
                        let failed = undone.told();
                        (AuditOutcome::Failed(failed.code()), Err(failed))
                    }
                };
                let recorded = self.0.trail.record(Event::Confirmed {
                    member,
                    audited: &audited,
                    outcome,
                });
                match recorded.await {
                    Err(_) if ended.is_ok() => Err(ApiError::StepUpUnrecorded),
                    _ => ended,
                }
            }
        };
        self.state().requests.ended(id, ended);
        ended
    }

    /// Has `stored` prove the session of `handle`, if it lasts.
    fn proven_by<P>(&self, stored: &Stored<P>, handle: SessionHandle) -> Result<(), ApiError> {
        let now = self.now();
        match self.state().sessions.prove(handle, stored, now) {
            Ok(true) => Ok(()),
            Ok(false) => Err(ApiError::SessionEnded),
            Err(_) => Err(ApiError::StorageUnavailable),
        }
    }

    /// That `assertion` is of a passkey of `member`, which `verify` verifies by their user handle. A refusal is told
    /// as `told`.
    async fn of_member<P: Send + 'static>(
        &self,
        member: Id,
        assertion: &PasskeyAssertion,
        told: ApiError,
        verify: impl FnOnce(&UserHandle, &[Passkey], Assertion<'_>) -> Result<Accepted<P>, Refusal>
        + Send
        + 'static,
    ) -> Result<Stored<P>, Failed> {
        let assertion = assertion.clone();
        let core_db = self.core_db().map_err(Failed::new)?;
        let verified = core_db
            .passkeys(move |tables| {
                verified(tables, &assertion, |rows, passkeys| {
                    // Without a passkey they have no user handle, and nothing to confirm with.
                    let own = rows.iter().find(|row| row.member == member);
                    let own = own.ok_or(Refusal::UnknownCredential)?;
                    verify(&own.user_handle, passkeys, given(&assertion))
                })
            })
            .await?;
        verified
            .map(|(_, stored)| stored)
            // Whose passkey it was, if another's, is not who failed: that is the member of the session.
            .map_err(|(_, refusal)| self.refused(refusal, Some(member), told))
    }

    /// Begins the registration of a passkey for `member`. The caller has settled that they may (the module
    /// documentation).
    pub async fn begin_registration(&self, member: Id) -> Result<RegistrationPrompt, ApiError> {
        self.begin_to_register(member, None).await
    }

    /// Begins the registration of the first passkey, for the administrator `member`, by the browser that shows
    /// `secret` and has the setup. The id is the one that browser has as a device from then on.
    ///
    /// The one before is over: a browser that began again has the key of its later try alone, and the earlier one, still
    /// on its way, would be stored with a key that no browser has.
    pub async fn begin_first_registration(
        &self,
        bootstrap: &Bootstrap,
        secret: &SessionSecret,
        member: Id,
    ) -> Result<(RegistrationPrompt, Id), ApiError> {
        let _alone = self.0.first.lock().await;
        let hold = bootstrap.hold(secret).await?;
        // Before the browser makes a passkey that would then not be stored.
        self.may_be_recorded().await.map_err(|failed| failed.told)?;
        let first = OfSetup {
            session: hold.ok_or(ApiError::SetupSessionEnded)?.session(),
            device: new_id(self.0.clocks.read().wall)?,
        };
        let prompt = self.begin_to_register(member, Some(first)).await?;
        Ok((prompt, first.device))
    }

    async fn begin_to_register(
        &self,
        member: Id,
        first: Option<OfSetup>,
    ) -> Result<RegistrationPrompt, ApiError> {
        let endings = self.state().endings;
        let (begun, prompt) = self.new_registration(member, first).await?;
        let mut state = self.state();
        if state.endings != endings {
            return Err(ApiError::RegistrationExpired);
        }
        // One of a member, and one of the setup: whoever begins again and again takes no place of anybody else.
        let is_setup = first.is_some();
        state.registering.retain(|begun| {
            begun.first.is_some() != is_setup || (!is_setup && begun.member != member)
        });
        if state.registering.len() >= REGISTRATIONS_AT_ONCE {
            state.registering.pop_front();
        }
        state.registering.push_back(begun);
        Ok(prompt)
    }

    /// A registration for `member`, which whoever asks keeps, and what the browser is given for it.
    async fn new_registration(
        &self,
        member: Id,
        first: Option<OfSetup>,
    ) -> Result<(Begun, RegistrationPrompt), ApiError> {
        let party = self.relying_party().await?;
        let core_db = self.core_db()?;
        let rows = core_db
            .passkeys(|tables| tables.passkeys())
            .await
            .map_err(|_| ApiError::StorageUnavailable)?;
        let of_member: Vec<PasskeyRow> = rows
            .into_iter()
            .filter(|row| row.member == member)
            .collect();
        let unavailable = |_| ApiError::StorageUnavailable;
        let challenge = Challenge::<Registering>::draw().map_err(unavailable)?;
        let (mut id, mut user_handle) = ([0; 16], [0; USER_HANDLE_LEN]);
        os_random(&mut id).map_err(unavailable)?;
        os_random(&mut user_handle).map_err(unavailable)?;
        // An administrator who comes back has another handle: an authenticator that has their passkey would else put the
        // new one in its place before the Core stored it, and leave them neither when it does not.
        if first.is_none()
            && let Some(row) = of_member.first()
        {
            user_handle = row.user_handle;
        }
        let begun = Begun {
            id,
            member,
            user_handle,
            challenge,
            begun: self.now(),
            first,
        };
        let prompt = RegistrationPrompt {
            id,
            challenge,
            algorithms: Algorithm::ALL
                .iter()
                .map(|algorithm| algorithm.cose_id())
                .collect(),
            rp_id: party.id().to_owned(),
            user_handle,
            held: of_member.into_iter().map(|row| row.credential_id).collect(),
        };
        Ok((begun, prompt))
    }

    /// Ends the registration `id`, which is spent by it, and stores the passkey.
    pub async fn finish_registration(
        &self,
        id: &RegistrationId,
        client_data: &[u8],
        attestation_object: &[u8],
    ) -> Result<(), ApiError> {
        self.finish(id, None, client_data, attestation_object).await
    }

    /// Ends the registration of the first passkey, by the browser that began it, and the bootstrap with it. That browser
    /// is paired in the same transaction: a key it does not show to hold, for this registration, refuses all of it. So
    /// does a browser that has the setup no more, up to the moment it is stored, and a first passkey that is there
    /// already.
    ///
    /// It goes on to its end when whoever asked is gone: the setup is not left open beside a stored passkey.
    pub async fn finish_first_registration(
        &self,
        bootstrap: &Bootstrap,
        secret: &SessionSecret,
        made: MadePasskey,
    ) -> Result<(), ApiError> {
        let hold = bootstrap.hold(secret).await?;
        let hold = hold.ok_or(ApiError::SetupSessionEnded)?;
        self.finish_with(By::Setup(hold), made).await
    }

    /// Ends the registration of a passkey of the administrator, for whoever is `by`.
    async fn finish_with(&self, by: By, made: MadePasskey) -> Result<(), ApiError> {
        let id = registration_of(&made)?;
        let first = First {
            by,
            device_key: made.device_key.0,
            device_proof: made.device_proof.0,
        };
        let access = self.clone();
        let (client_data, object) = (made.client_data.0, made.attestation_object.0);
        let finished = tokio::spawn(async move {
            let _alone = access.0.first.lock().await;
            access.finish(&id, Some(first), &client_data, &object).await
        });
        finished.await.unwrap_or(Err(ApiError::OutcomeUnknown))
    }

    async fn finish(
        &self,
        id: &RegistrationId,
        first: Option<First>,
        client_data: &[u8],
        attestation_object: &[u8],
    ) -> Result<(), ApiError> {
        let setup = first.as_ref().map(|first| first.by.session());
        let party = self.relying_party().await?;
        let (begun, endings) = {
            let mut state = self.state();
            let is_it =
                |one: &Begun| one.id == *id && one.first.map(|first| first.session) == setup;
            let place = state.registering.iter().position(is_it);
            let begun = place.and_then(|place| state.registering.remove(place));
            (begun, state.endings)
        };
        let begun = begun.ok_or(ApiError::RegistrationExpired)?;
        let (member, is_first) = (begun.member, first.is_some());
        let how = Authentication::PasskeyAdded;
        let registered = self
            .try_registration(
                &party,
                begun,
                first,
                endings,
                client_data,
                attestation_object,
            )
            .await;
        let outcome = match registered {
            Ok(()) => AuditOutcome::Done,
            Err(failed) => {
                return Err(self.failed(
                    how,
                    Failed {
                        member: Some(member),
                        ..failed
                    },
                ));
            }
        };
        // That of the first is recorded from its transaction.
        if !is_first {
            let trail = &self.0.trail;
            trail.authenticated(Some(member), how, outcome).await;
        }
        Ok(())
    }

    /// The administrator, the device and the entry that are stored with their passkey, whose registration `begun` was,
    /// at `at`.
    async fn with_first(
        &self,
        begun: &Begun,
        device: Id,
        first: &First,
        at: UtcMillis,
    ) -> Result<WithFirst, Failed> {
        let key = device::new_key(&begun.id, &first.device_key, &first.device_proof);
        let key = key.ok_or_else(|| Failed::new(ApiError::DeviceRefused))?;
        let owed = match &first.by {
            By::Setup(hold) => hold.entry(MAKE_ADMINISTRATOR, &begun.member).await,
            By::Recovery(_) => {
                self.entry_of_step(begun.member, RECOVER_ADMINISTRATOR, &begun.member)
                    .await
            }
        };
        Ok(WithFirst {
            administrator: AdministratorRow::new(begun.member, at),
            device: DeviceRow {
                id: device,
                member: begun.member,
                public_key: *key.as_bytes(),
                registered_at: at,
                signed_in_at: None,
            },
            owed: owed.map_err(Failed::new)?,
        })
    }

    /// Whether there is room for the entry of something that does not happen without one.
    async fn may_be_recorded(&self) -> Result<(), Failed> {
        let ready = self.0.trail.ready(Tier::HumanOnly, Standing::Ordinary);
        ready.await.map_err(|_| Failed::new(ApiError::NotRecorded))
    }

    async fn try_registration(
        &self,
        party: &RelyingParty,
        begun: Begun,
        first: Option<First>,
        endings: u64,
        client_data: &[u8],
        attestation_object: &[u8],
    ) -> Result<(), Failed> {
        if is_over(millis(begun.begun), millis(self.now())) {
            return Err(Failed::new(ApiError::RegistrationExpired));
        }
        let registration = begun.id;
        let refused =
            |refusal| Failed::by(refusal, Some(begun.member), ApiError::RegistrationRefused);
        let passkey = party
            .verify_registration(
                &begun.challenge,
                begun.user_handle,
                Registration {
                    client_data,
                    attestation_object,
                },
            )
            .map_err(refused)?;
        self.may_be_recorded().await?;
        let at = self.0.clocks.read().wall;
        let first = match (begun.first, first) {
            (Some(of_setup), Some(first)) => {
                let with = self.with_first(&begun, of_setup.device, &first, at).await?;
                Some(Arc::new((first.by, with)))
            }
            _ => None,
        };
        let credential = passkey.credential_id.clone();
        let row = move |registered_at| PasskeyRow {
            member: begun.member,
            user_handle: begun.user_handle,
            credential_id: passkey.credential_id,
            public_key: passkey.key.as_cose().to_vec(),
            sign_count: passkey.sign_count,
            backup_eligible: passkey.backup_eligible,
            backed_up: passkey.backed_up,
            registered_at,
            signed_in_at: None,
        };
        let mut known = self.known().await.map_err(Failed::new)?;
        let core_db = self.core_db().map_err(Failed::new)?;
        let access = self.clone();
        let of_setup = first.clone();
        let is_stored = core_db
            .passkeys(move |tables| {
                // Here, where nothing comes between: whoever ends the sessions of a member before this leaves no
                // passkey behind, and one that is stored already is found by whoever removes them.
                if access.state().endings != endings {
                    return Ok(Err(ApiError::RegistrationExpired));
                }
                let has_ended = tables.has_bootstrap_ended()?;
                match of_setup.as_deref() {
                    Some((By::Setup(_), _)) if has_ended => return Ok(Err(ApiError::NotFound)),
                    // Root took the setup back meanwhile, or its time ended.
                    Some((By::Setup(hold), _)) if !hold.stands() => {
                        return Ok(Err(ApiError::SetupSessionEnded));
                    }
                    Some((By::Recovery(session), with)) => {
                        let row = row(tables.moment(at)?);
                        return access.recovered(tables, *session, &row, with, at);
                    }
                    None if !has_ended => return Ok(Err(ApiError::RegistrationRefused)),
                    _ => {}
                }
                let row = row(tables.moment(at)?);
                if tables.is_suspended(row.member)? {
                    return Ok(Ok(Kept::Suspended));
                }
                // One handle for one member: two first registrations at once drew two.
                if tables.passkeys()?.iter().any(|held| is_apart(held, &row)) {
                    return Ok(Ok(Kept::KnownBefore));
                }
                let Some(first) = &of_setup else {
                    let is_stored = tables.insert_passkey(&row)?;
                    return Ok(Ok(if is_stored {
                        Kept::Added
                    } else {
                        Kept::KnownBefore
                    }));
                };
                let (_, with) = &**first;
                // All of it or nothing: what is there already is of nobody who could sign in, and says that this file
                // is not what it should be.
                let is_empty = tables.passkeys()?.is_empty()
                    && tables.devices()?.is_empty()
                    && tables.administrator()?.is_none();
                if !is_empty {
                    return Ok(Err(ApiError::RegistrationRefused));
                }
                tables.insert_passkey(&row)?;
                tables.insert_device(&with.device)?;
                tables.insert_administrator(&with.administrator)?;
                tables.end_bootstrap(at)?;
                keep_entry(tables, &with.owed)?;
                Ok(Ok(Kept::Added))
            })
            .await?;
        match is_stored {
            Ok(Kept::Added) => {}
            Ok(Kept::Recovered(now)) => {
                *known = *now;
                if let Some((By::Recovery(session), _)) = first.as_deref() {
                    let mut state = self.state();
                    state.redemption.recovered(*session, registration);
                }
            }
            Ok(Kept::KnownBefore) => return Err(refused(Refusal::KnownCredential)),
            Ok(Kept::Suspended) => return Err(refused(Refusal::Suspended)),
            Err(over) => return Err(Failed::new(over)),
        }
        known.credentials.insert(credential);
        if let Some((By::Recovery(_), with)) = first.as_deref() {
            drop(known);
            log::line(format_args!(
                "the administrator of this instance has another passkey, made with the admin recovery code. Run \
                 `{FINISH_COMMAND}` as root: it checks that the passkey is yours, and makes the next code"
            ));
            let core_db = self.core_db().map_err(Failed::new)?;
            record_owed(&self.0.trail, core_db, &with.owed).await;
        } else if let Some((By::Setup(hold), with)) = first.as_deref() {
            // The key was read before it was stored.
            known.devices.extend(Device::of(&with.device));
            known.administrator = Some(with.administrator.clone());
            drop(known);
            hold.ended().await;
            hold.record(&with.owed).await;
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests;
