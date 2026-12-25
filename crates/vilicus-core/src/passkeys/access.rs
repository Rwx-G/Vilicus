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
//! # A registration
//!
//! [`Access::begin_registration`] and [`Access::finish_registration`] add a passkey to a member. **No route leads
//! to them.** Whoever calls them has settled that the member may have another passkey: by an enrolment token (Stories
//! 9.1, 9.9), or a step-up. Nothing here can tell.
//!
//! The first passkey of the instance, that of its first administrator (Story 8.4), has two calls of its own:
//! [`Access::begin_first_registration`] and [`Access::finish_first_registration`]. It belongs to the browser that has
//! the setup, from its beginning until it is stored, and is the first or is not stored; the bootstrap ends in its
//! transaction (D185). The other two store nothing before that.
//!
//! # What the audit log has
//!
//! Every login that succeeds and every logout. One that fails too, up to [`ENTRIES_AT_ONCE`] and then one each
//! [`ENTRY_EVERY`]: past that the Core counts them, and says how many in its log. Nobody is kept from trying, since
//! a limit on attempts would let whoever tries lock the household out, and no number of attempts guesses a
//! signature.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::MappedMutexGuard;
use vilicus_crypto::{LOGIN_NONCE_LEN, LoginChallengeKey, os_random};
use vilicus_proto::audit::AuditOutcome;
use vilicus_proto::client::{
    ApiError, Login, LoginChallenge, PasskeyAssertion, SessionState, StepUp, StepUpPrompt,
};
use vilicus_proto::gateway::NewSession;
use vilicus_proto::session::SessionSecret;
use vilicus_proto::webauthn::{Algorithm, read_credential_key};
use vilicus_proto::wire::ByteString;
use vilicus_storage::{CoreTables, PasskeyRow};
use vilicus_types::{CallId, ClientFacingError, Id, InstanceName, PASSKEY_PROMPT_TIMEOUT, Tier};

use super::CEREMONY_LIFETIME;
use super::ceremony::{
    self, Accepted, Assertion, Challenge, Passkey, Refusal, Registering, Registration,
    RelyingParty, SignIn, Stored, USER_HANDLE_LEN, UserHandle,
};
use super::sessions::{SessionHandle, Sessions};
use super::step_up::{NotTaken, Requests, StepUpAction};
use crate::alert::{AdultsAlert, Alerts};
use crate::audit::{Authentication, Event, Standing, Trail};
use crate::bootstrap::{Bootstrap, Hold, SetupSession};
use crate::clock::Clocks;
use crate::core_db::{CoreDb, CoreDbError, Opening};
use crate::log;

/// Entries of failures in the audit log before they are spaced: of the logins together, whoever makes them, and of
/// what each member confirms or registers. A stranger then takes no room from a member. `[ASSUMPTION]`.
pub(crate) const ENTRIES_AT_ONCE: u32 = 30;

/// The time between two of them from then on. `[ASSUMPTION]`.
const ENTRY_EVERY: Duration = Duration::from_secs(60);

/// Registrations begun and not finished. The oldest goes for another. `[ASSUMPTION]`.
const REGISTRATIONS_AT_ONCE: usize = 16;

/// Bytes of a token: the number of the login, then its moment.
const TOKEN_LEN: usize = LOGIN_NONCE_LEN + size_of::<u64>();

type LoginNonce = [u8; LOGIN_NONCE_LEN];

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
}

struct Begun {
    id: RegistrationId,
    member: Id,
    user_handle: UserHandle,
    challenge: Challenge<Registering>,
    begun: Duration,
    /// The setup whose browser began it, for the first passkey alone.
    setup: Option<SetupSession>,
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
    sessions: Sessions,
    /// How often sessions were ended for their member.
    endings: u64,
    requests: Requests,
    registering: VecDeque<Begun>,
    /// Those of the logins under `None`, and those of each member apart.
    entries: HashMap<Option<Id>, Entries>,
    /// When the adults were last told that a counter of this member did not go up.
    counters_told: HashMap<Id, Duration>,
}

struct Shared {
    core_db: Arc<Opening>,
    trail: Trail,
    alerts: Arc<Alerts>,
    clocks: Arc<dyn Clocks>,
    /// `None` until it was read. Held while the file is written, so that it never says less than it.
    known: tokio::sync::Mutex<Option<Known>>,
    state: Mutex<State>,
}

/// The logins, the sessions and the step-ups of the Core. Each clone is the same one.
#[derive(Clone)]
pub struct Access(Arc<Shared>);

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
    // One from later than now was made by no Core that runs.
    now.checked_sub(begun)
        .is_none_or(|age| age >= millis(CEREMONY_LIFETIME))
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

/// Verifies `assertion` with `verify`, which has the passkeys of the file, and stores the counter it brings.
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
    /// `clocks` its times.
    pub(crate) fn new(
        core_db: Arc<Opening>,
        trail: Trail,
        alerts: Arc<Alerts>,
        clocks: Arc<dyn Clocks>,
    ) -> Self {
        Self(Arc::new(Shared {
            core_db,
            trail,
            alerts,
            clocks,
            known: tokio::sync::Mutex::default(),
            state: Mutex::new(State {
                key: None,
                spent: VecDeque::new(),
                sessions: Sessions::default(),
                endings: 0,
                requests: Requests::default(),
                registering: VecDeque::new(),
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

    /// What the file has, read once. Whoever writes the file holds this until it changed here too.
    async fn known(&self) -> Result<MappedMutexGuard<'_, Known>, ApiError> {
        let core_db = self.core_db()?;
        let mut known = self.0.known.lock().await;
        if known.is_none() {
            let read = core_db.passkeys(|tables| {
                let rows = tables.passkeys()?;
                Ok(Known {
                    name: tables.instance_name()?,
                    credentials: rows.into_iter().map(|row| row.credential_id).collect(),
                })
            });
            *known = Some(read.await.map_err(|_| ApiError::StorageUnavailable)?);
        }
        tokio::sync::MutexGuard::try_map(known, Option::as_mut)
            .map_err(|_| ApiError::StorageUnavailable)
    }

    /// The name of the instance, once it has one.
    pub async fn instance_name(&self) -> Result<Option<InstanceName>, ApiError> {
        Ok(self.known().await?.name.clone())
    }

    /// Gives the instance its name (Story 8.3), to which every passkey is bound from then on. Those made for another
    /// name are refused by their relying party: a renaming has each member enrol again (Story 8.x, `vilicus
    /// instance rename`).
    pub async fn name_instance(&self, name: InstanceName) -> Result<(), ApiError> {
        let core_db = self.core_db()?;
        let mut known = self.known().await?;
        let stored = name.clone();
        core_db
            .passkeys(move |tables| tables.set_instance_name(&stored))
            .await
            .map_err(|_| ApiError::StorageUnavailable)?;
        known.name = Some(name);
        Ok(())
    }

    /// The relying party the instance is. There is none before it has its name, and no ceremony without one.
    async fn relying_party(&self) -> Result<RelyingParty, ApiError> {
        let name = self.instance_name().await?;
        name.map(RelyingParty::new).ok_or(ApiError::NoInstanceName)
    }

    /// The challenge of the login `nonce`, given at `at`.
    fn login_challenge_of(
        &self,
        nonce: &LoginNonce,
        at: u64,
    ) -> Result<Challenge<SignIn>, ApiError> {
        let mut state = self.state();
        if state.key.is_none() {
            let key = LoginChallengeKey::generate().map_err(|_| ApiError::StorageUnavailable)?;
            state.key = Some(key);
        }
        let key = state.key.as_ref().ok_or(ApiError::StorageUnavailable)?;
        Challenge::<SignIn>::of(key, nonce, at).map_err(|_| ApiError::StorageUnavailable)
    }

    /// Begins a login.
    pub(crate) async fn begin_login(&self) -> Result<LoginChallenge, ApiError> {
        let party = self.relying_party().await?;
        let mut nonce = LoginNonce::default();
        os_random(&mut nonce).map_err(|_| ApiError::StorageUnavailable)?;
        let at = millis(self.now());
        let challenge = self.login_challenge_of(&nonce, at)?;
        Ok(LoginChallenge {
            token: ByteString([&nonce[..], &at.to_be_bytes()].concat()),
            challenge: ByteString(challenge.as_bytes().to_vec()),
            rp_id: party.id().to_owned(),
            timeout_seconds: timeout_seconds(),
        })
    }

    /// Ends a login: a session, or the one refusal of all that is wrong with a passkey.
    pub(crate) async fn login(&self, login: &Login) -> Result<NewSession, ApiError> {
        match self.try_login(login).await {
            Ok((member, secret)) => {
                let done = AuditOutcome::Done;
                self.0
                    .trail
                    .authenticated(Some(member), Authentication::Login, done)
                    .await;
                Ok(NewSession {
                    secret,
                    state: SessionState { member },
                })
            }
            Err(failed) => Err(self.failed(Authentication::Login, failed)),
        }
    }

    async fn try_login(&self, login: &Login) -> Result<(Id, SessionSecret), Failed> {
        let party = self.relying_party().await.map_err(Failed::new)?;
        let token: &[u8; TOKEN_LEN] = login
            .token
            .0
            .as_slice()
            .try_into()
            .map_err(|_| Failed::new(ApiError::LoginExpired))?;
        let (nonce, at) = token.split_at(LOGIN_NONCE_LEN);
        let (mut own_nonce, mut own_at) = (LoginNonce::default(), [0; size_of::<u64>()]);
        own_nonce.copy_from_slice(nonce);
        own_at.copy_from_slice(at);
        let (nonce, at) = (own_nonce, u64::from_be_bytes(own_at));
        if is_over(at, millis(self.now())) || self.is_spent(&nonce) {
            return Err(Failed::new(ApiError::LoginExpired));
        }
        let challenge = self.login_challenge_of(&nonce, at).map_err(Failed::new)?;
        let known = self.known().await.map_err(Failed::new)?;
        let is_known = known.credentials.contains(&login.assertion.credential_id.0);
        drop(known);
        let refused = |(member, refusal)| self.refused(refusal, member, ApiError::LoginRefused);
        if !is_known {
            return Err(refused((None, Refusal::UnknownCredential)));
        }
        let assertion = login.assertion.clone();
        let endings = self.state().endings;
        let core_db = self.core_db().map_err(Failed::new)?;
        let (member, stored) = core_db
            .passkeys(move |tables| {
                verified(tables, &assertion, |_, passkeys| {
                    party.verify_sign_in(&challenge, passkeys, given(&assertion))
                })
            })
            .await?
            .map_err(refused)?;
        let now = self.now();
        let mut state = self.state();
        // Again, under the lock it is spent under: another login of this challenge may have come in meanwhile.
        state
            .spent
            .retain(|(_, begun)| !is_over(*begun, millis(now)));
        // The passkey may have been taken away since it was read, with the sessions of its member.
        if is_over(at, millis(now))
            || state.endings != endings
            || state.spent.iter().any(|(spent, _)| *spent == nonce)
        {
            return Err(Failed {
                member: Some(member),
                ..Failed::new(ApiError::LoginExpired)
            });
        }
        state.spent.push_back((nonce, at));
        let secret = state.sessions.open(member, stored, now);
        let secret = secret.map_err(|_| Failed::new(ApiError::StorageUnavailable))?;
        Ok((member, secret))
    }

    fn is_spent(&self, nonce: &LoginNonce) -> bool {
        self.state().spent.iter().any(|(spent, _)| spent == nonce)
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
        let now = self.now();
        // A login has no member yet, whomever its passkey is of: anybody may send the id of one.
        let of = match how {
            Authentication::Login => None,
            _ => failed.member,
        };
        let entry = {
            let mut state = self.state();
            let entries = state.entries.entry(of);
            entries.or_insert_with(|| Entries::new(now)).next(now)
        };
        match entry {
            Entry::Recorded { without } => {
                if without > 0 {
                    log::line(format_args!(
                        "{without} failed logins, or confirmations of one member, have no entry in the audit \
                         log: there were too many"
                    ));
                }
                let trail = &self.0.trail;
                drop(trail.authenticating(failed.member, how, failed.outcome));
            }
            Entry::FirstWithout => log::line(format_args!(
                "too many logins, or confirmations of one member, fail for each to have its entry in the audit \
                 log"
            )),
            Entry::Without => {}
        }
        failed.told
    }

    /// Who is logged in with `secret`. It is no use of the session.
    pub(crate) fn session(&self, secret: &SessionSecret) -> Result<SessionState, ApiError> {
        let now = self.now();
        let session = self.state().sessions.look(SessionHandle::of(secret), now);
        let session = session.ok_or(ApiError::SessionEnded)?;
        Ok(SessionState {
            member: session.member,
        })
    }

    /// Ends the session of `secret`, if it lasts. What its member unlocked stays so.
    pub(crate) async fn logout(&self, secret: &SessionSecret) {
        let now = self.now();
        let handle = SessionHandle::of(secret);
        let ended = {
            let mut state = self.state();
            state.requests.keep_of(|session| *session != handle);
            state.sessions.end(handle, now)
        };
        if let Some(session) = ended {
            let done = AuditOutcome::Done;
            self.0
                .trail
                .authenticated(Some(session.member), Authentication::Logout, done)
                .await;
        }
    }

    /// Ends every session of `member`, with the requests that wait in them, and what was begun and is not done: a
    /// login and the registration of a passkey, by which whoever is thrown out would come back. It is for a
    /// suspension, a new enrolment, a recovery, or a passkey that is removed (Stories 8.x and 9.x). Whoever calls it
    /// records why. It bars no login that comes after: a member who may have none is refused where one is verified
    /// (Story 9.10).
    pub fn end_sessions_of(&self, member: Id) -> usize {
        let now = self.now();
        let mut state = self.state();
        state.endings += 1;
        state.registering.retain(|begun| begun.member != member);
        let ended = state.sessions.end_all_of(member);
        let State {
            sessions, requests, ..
        } = &mut *state;
        let lasting = sessions.handles(now);
        requests.keep_of(|session| lasting.contains(session));
        ended
    }

    /// Asks the member of the session `secret` to confirm `action`, which runs with `context` once they did, and
    /// not before. The story that has an action of tier H on a route calls this, and answers with the prompt.
    pub async fn begin_step_up<A: StepUpAction>(
        &self,
        secret: &SessionSecret,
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
            .used(SessionHandle::of(secret), now)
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

    /// Executes the request that `step_up` confirms, in the session `secret`.
    ///
    /// The order of the checks is D124's: the session, then [`Requests::take`], then the assertion and its
    /// counter. The audit log is asked for room first, since the action does not run without its entry, and
    /// a request is not spent for that.
    pub(crate) async fn step_up(
        &self,
        secret: &SessionSecret,
        step_up: &StepUp,
        call: CallId,
    ) -> Result<(), ApiError> {
        let handle = SessionHandle::of(secret);
        let now = self.now();
        // Nobody known: the client is told, and there is nobody to say it of.
        let session = self.state().sessions.used(handle, now);
        let member = session.ok_or(ApiError::SessionEnded)?.member;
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
        let ended = match self
            .confirmed(&party, &taken.challenge, member, step_up)
            .await
        {
            Err(failed) => refused(failed),
            // It may have ended while the assertion was looked at.
            Ok(_) if self.session(secret).is_err() => refused(Failed::new(ApiError::SessionEnded)),
            Ok(stored) => {
                let audited = taken.audited();
                let (outcome, ended) = match taken.run(stored).await {
                    Ok(()) => (AuditOutcome::Done, Ok(())),
                    Err(_) => {
                        let failed = ApiError::StepUpFailed;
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

    /// That `step_up` has the assertion of a passkey of `member` for `challenge`.
    async fn confirmed(
        &self,
        party: &RelyingParty,
        challenge: &Challenge<ceremony::StepUp>,
        member: Id,
        step_up: &StepUp,
    ) -> Result<Stored<ceremony::StepUp>, Failed> {
        let (party, challenge) = (party.clone(), *challenge);
        let assertion = step_up.assertion.clone();
        let core_db = self.core_db().map_err(Failed::new)?;
        let verified = core_db
            .passkeys(move |tables| {
                verified(tables, &assertion, |rows, passkeys| {
                    // Without a passkey they have no user handle, and nothing to confirm with.
                    let own = rows.iter().find(|row| row.member == member);
                    let own = own.ok_or(Refusal::UnknownCredential)?;
                    party.verify_step_up(&challenge, &own.user_handle, passkeys, given(&assertion))
                })
            })
            .await?;
        verified
            .map(|(_, stored)| stored)
            // Whose passkey it was, if another's, is not who failed: that is the member of the session.
            .map_err(|(_, refusal)| self.refused(refusal, Some(member), ApiError::StepUpRefused))
    }

    /// Begins the registration of a passkey for `member`. The caller has settled that they may (the module
    /// documentation).
    pub async fn begin_registration(&self, member: Id) -> Result<RegistrationPrompt, ApiError> {
        self.begin(member, None).await
    }

    /// Begins the registration of the first passkey, for the administrator `member`, by the browser that shows
    /// `secret` and has the setup.
    pub async fn begin_first_registration(
        &self,
        bootstrap: &Bootstrap,
        secret: &SessionSecret,
        member: Id,
    ) -> Result<RegistrationPrompt, ApiError> {
        let hold = bootstrap.hold(secret).await?;
        let hold = hold.ok_or(ApiError::RegistrationExpired)?;
        self.begin(member, Some(hold.session())).await
    }

    async fn begin(
        &self,
        member: Id,
        setup: Option<SetupSession>,
    ) -> Result<RegistrationPrompt, ApiError> {
        let endings = self.state().endings;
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
        if let Some(row) = of_member.first() {
            user_handle = row.user_handle;
        }
        let begun = self.now();
        let mut state = self.state();
        if state.endings != endings {
            return Err(ApiError::RegistrationExpired);
        }
        if state.registering.len() >= REGISTRATIONS_AT_ONCE {
            state.registering.pop_front();
        }
        state.registering.push_back(Begun {
            id,
            member,
            user_handle,
            challenge,
            begun,
            setup,
        });
        Ok(RegistrationPrompt {
            id,
            challenge,
            algorithms: Algorithm::ALL
                .iter()
                .map(|algorithm| algorithm.cose_id())
                .collect(),
            rp_id: party.id().to_owned(),
            user_handle,
            held: of_member.into_iter().map(|row| row.credential_id).collect(),
        })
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

    /// Ends the registration `id` of the first passkey, by the browser that began it, and the bootstrap with it. It
    /// is refused when that browser has the setup no more, up to the moment it is stored, and when there is a first
    /// passkey already.
    ///
    /// It goes on to its end when whoever asked is gone: the setup is not left open beside a stored passkey.
    pub async fn finish_first_registration(
        &self,
        bootstrap: &Bootstrap,
        secret: &SessionSecret,
        id: &RegistrationId,
        client_data: Vec<u8>,
        attestation_object: Vec<u8>,
    ) -> Result<(), ApiError> {
        let hold = bootstrap.hold(secret).await?;
        let hold = hold.ok_or(ApiError::RegistrationExpired)?;
        let (access, id) = (self.clone(), *id);
        let finished = tokio::spawn(async move {
            access
                .finish(&id, Some(hold), &client_data, &attestation_object)
                .await
        });
        finished.await.unwrap_or(Err(ApiError::OutcomeUnknown))
    }

    async fn finish(
        &self,
        id: &RegistrationId,
        first: Option<Hold>,
        client_data: &[u8],
        attestation_object: &[u8],
    ) -> Result<(), ApiError> {
        let setup = first.as_ref().map(Hold::session);
        let party = self.relying_party().await?;
        let (begun, endings) = {
            let mut state = self.state();
            let is_it = |one: &Begun| one.id == *id && one.setup == setup;
            let place = state.registering.iter().position(is_it);
            let begun = place.and_then(|place| state.registering.remove(place));
            (begun, state.endings)
        };
        let begun = begun.ok_or(ApiError::RegistrationExpired)?;
        let member = begun.member;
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
        let trail = &self.0.trail;
        trail.authenticated(Some(member), how, outcome).await;
        Ok(())
    }

    async fn try_registration(
        &self,
        party: &RelyingParty,
        begun: Begun,
        first: Option<Hold>,
        endings: u64,
        client_data: &[u8],
        attestation_object: &[u8],
    ) -> Result<(), Failed> {
        if is_over(millis(begun.begun), millis(self.now())) {
            return Err(Failed::new(ApiError::RegistrationExpired));
        }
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
        self.0
            .trail
            .ready(Tier::HumanOnly, Standing::Ordinary)
            .await
            .map_err(|_| Failed::new(ApiError::NotRecorded))?;
        let row = PasskeyRow {
            member: begun.member,
            user_handle: begun.user_handle,
            credential_id: passkey.credential_id,
            public_key: passkey.key.as_cose().to_vec(),
            sign_count: passkey.sign_count,
            backup_eligible: passkey.backup_eligible,
            backed_up: passkey.backed_up,
            registered_at: self.0.clocks.read().wall,
        };
        let mut known = self.known().await.map_err(Failed::new)?;
        let credential = row.credential_id.clone();
        let core_db = self.core_db().map_err(Failed::new)?;
        let access = self.clone();
        let first = first.map(Arc::new);
        let of_setup = first.clone();
        let is_stored = core_db
            .passkeys(move |tables| {
                // Here, where nothing comes between: whoever ends the sessions of a member before this leaves no
                // passkey behind, and one that is stored already is found by whoever removes them.
                if access.state().endings != endings {
                    return Ok(Err(ApiError::RegistrationExpired));
                }
                let has_ended = tables.has_bootstrap_ended()?;
                match &of_setup {
                    Some(_) if has_ended => return Ok(Err(ApiError::NotFound)),
                    // Root took the setup back meanwhile, or its time ended.
                    Some(hold) if !hold.stands() => return Ok(Err(ApiError::RegistrationExpired)),
                    None if !has_ended => return Ok(Err(ApiError::RegistrationRefused)),
                    _ => {}
                }
                // One handle for one member: two first registrations at once drew two.
                let is_apart = |held: &PasskeyRow| {
                    (held.member == row.member) != (held.user_handle == row.user_handle)
                };
                if tables.passkeys()?.iter().any(is_apart) {
                    return Ok(Ok(false));
                }
                let is_stored = tables.insert_passkey(&row)?;
                if is_stored && of_setup.is_some() {
                    tables.end_bootstrap(row.registered_at)?;
                }
                Ok(Ok(is_stored))
            })
            .await?;
        match is_stored {
            Ok(true) => {}
            Ok(false) => return Err(refused(Refusal::KnownCredential)),
            Err(over) => return Err(Failed::new(over)),
        }
        known.credentials.insert(credential);
        if let Some(hold) = first {
            hold.ended().await;
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests;
