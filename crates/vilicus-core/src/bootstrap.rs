//! The first start of an instance, until it has its first administrator (PRD FR-4; D32, D76, D185; Story 8.2).
//!
//! # The token
//!
//! While the bootstrap is pending, whoever sets the instance up shows first that they can read this host: they type
//! the bootstrap token, 128 random bits, into the setup page. The Core draws one as it finds out that the bootstrap
//! is pending and that the instance has no name yet, so at each of its starts until then, and writes it to its log, which
//! is the one token a log of the Core has. With its name the instance may be reached from further away, by a proxy, so
//! nothing opens its setup from then on unless root asked for it.
//! Root has another one made with `vilicus bootstrap token`. There is one at most. It is good once, for
//! [`ONE_TIME_TOKEN_LIFETIME`], and is in memory alone: neither a restart nor a power cut leaves one behind.
//!
//! It is kept as it is while it waits, since `vilicus status` shows it, and as a hash afterwards, so that whoever
//! comes with it later is told why it is no good.
//!
//! # The session of the setup
//!
//! The browser that gave the token has the setup, alone, by a secret of which the Core keeps a hash. It ends after
//! [`SESSION_IDLE`] without a step, after [`SESSION_LIFETIME`] whatever it did, with the process, and when root has
//! another token made: that is the way to take the setup back from whoever used the token first. A step of the setup asks for it with [`Bootstrap::hold`], and asks again, with
//! [`Hold::stands`], in the job of `core.db` that stores what it did. Root's token takes its place in such a job as
//! well, so what the browser before did is stored earlier, and seen, or is refused.
//!
//! A step prolongs it once it is done ([`Bootstrap::prolong`]); to look at how far the setup is does not. What a step
//! did is in `core.db`, so that a setup that was left goes on where it was, a week later or after a power cut, with a
//! new token. The first steps, which give the instance its name, are in [`name`].
//!
//! # Wrong tokens
//!
//! The right one is taken however many wrong ones came before: a limit here would let whoever is on the network shut
//! the operator out, and nobody guesses 128 bits. The Gateway limits the attempts of each address, and the audit
//! log has an entry for so many of them, as for logins ([`Entries`]).
//!
//! # The end
//!
//! The bootstrap ends once, with a row of `core.db` that is written in the transaction of the first passkey
//! ([`CoreTables::end_bootstrap`]), so that there is never the one without the other. Whoever stores that passkey then
//! takes the setup from its browser ([`Hold::ended`]). The empty file [`ENDED_FILE`] beside `core.db` says the same: a `core.db` that is
//! lost, or is put back from before, does not open the setup again. Nor does one beside the `wrappers.db` of a
//! household, which has members. Whichever of these is there, the row and the file are made if they are missing. As
//! long as it cannot be read, the bootstrap is neither pending nor over: nobody gets a token, and the Gateway takes
//! private peers alone.

use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use vilicus_crypto::{os_random, sha256};
use vilicus_proto::admin::TokenStatus;
use vilicus_proto::audit::AuditOutcome;
use vilicus_proto::client::{ApiError, InstanceState, SetupCode};
use vilicus_proto::one_time_token::{ONE_TIME_TOKEN_LEN, OneTimeToken};
use vilicus_proto::session::{SESSION_SECRET_LEN, SessionSecret};
use vilicus_proto::wire::Wire;
use vilicus_storage::{CORE_FILE_NAME, CoreTables, WRAPPERS_FILE_NAME};
use vilicus_types::{
    ActionName, ClientFacingError, ONE_TIME_TOKEN_LIFETIME, SESSION_IDLE, SESSION_LIFETIME,
    SHA256_LEN, Tier, UtcMillis,
};

use self::name::SETUP_ENDED_FILE;
use crate::audit::{Audited, Authentication, Event, OwedEntry, Standing, Trail};
use crate::clock::Clocks;
use crate::core_db::{CoreDb, Opening, record_owed};
use crate::log;
use crate::passkeys::access::{Entries, Entry};

pub(crate) mod administrator;
pub(crate) mod name;
pub(crate) mod redemption;

/// The command that has another token made, as the Core's log names it.
pub const TOKEN_COMMAND: &str = "vilicus bootstrap token";

/// The empty file of the data directory that says that the bootstrap ended.
pub const ENDED_FILE: &str = "bootstrap-ended";

/// The domains of the hashes, which each digest starts with (D124).
const TOKEN_DOMAIN: &[u8] = b"vilicus/v1/bootstrap-token";
const SESSION_DOMAIN: &[u8] = b"vilicus/v1/setup-session";

/// Length of a mark, in bytes ([`name`]).
const MARK_LEN: usize = 32;

/// Tokens that are over and still known. `[ASSUMPTION]`: root makes fewer during one setup.
const OVER_KNOWN: usize = 16;

/// Time between two looks at `core.db` until it says how the bootstrap stands.
const LOOK_AGAIN: Duration = Duration::from_secs(1);

type Hash = [u8; SHA256_LEN];

/// What stands for `secret`. How long a comparison of two of these takes says nothing of a secret that would match.
fn hash(domain: &[u8], secret: &[u8]) -> Hash {
    sha256(&[domain, secret].concat())
}

struct Waiting {
    token: OneTimeToken,
    made: Duration,
}

struct Session {
    secret: Hash,
    since: UtcMillis,
    opened: Duration,
    /// When it was opened, or its last step was done.
    used: Duration,
    /// What shows that its browser reached the instance under the name chosen last; `None` when none could be drawn.
    mark: Option<[u8; MARK_LEN]>,
}

/// A mark nobody was told yet.
fn draw_mark() -> Option<[u8; MARK_LEN]> {
    let mut mark = [0; MARK_LEN];
    os_random(&mut mark).ok().map(|()| mark)
}

/// The session of a setup, by what stands for its secret.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct SetupSession(Hash);

impl SetupSession {
    /// That of the browser that shows `secret`.
    pub(crate) fn of(secret: &SessionSecret) -> Self {
        Self(hash(SESSION_DOMAIN, secret.as_bytes()))
    }
}

/// The setup as one browser had it when it asked for a step.
pub(crate) struct Hold {
    bootstrap: Bootstrap,
    session: SetupSession,
}

impl Hold {
    pub(crate) fn session(&self) -> SetupSession {
        self.session
    }

    /// Whether that browser has the setup still. For the job of `core.db` that stores a step: until it ended, root
    /// takes the setup from nobody.
    pub(crate) fn stands(&self) -> bool {
        self.bootstrap.is_held_by(self.session)
    }

    /// The entry of the step `action` with `parameters` ([`Bootstrap::entry`]).
    pub(crate) async fn entry(
        &self,
        action: ActionName,
        parameters: &impl Wire,
    ) -> Result<OwedEntry, ApiError> {
        self.bootstrap.entry(action, parameters).await
    }

    /// Has the audit log take the entry of a step that is done ([`Bootstrap::record`]).
    pub(crate) async fn record(&self, owed: &OwedEntry) {
        self.bootstrap.record(owed).await;
    }

    /// Takes the setup from its browser: the first passkey is stored.
    pub(crate) async fn ended(&self) {
        // Which makes the file as well.
        let looked = self.bootstrap.look().await;
        *self.bootstrap.stage() = Stage::Ended;
        if looked.is_err() {
            log::line(format_args!(
                "this instance is set up, and {ENDED_FILE} is made at the next start"
            ));
        }
    }
}

/// Who may set the instance up.
#[derive(Default)]
enum Holder {
    /// Nobody, until root has a token made.
    #[default]
    Nobody,
    /// Whoever brings this token.
    Bearer(Waiting),
    /// The browser with this session.
    Browser(Session),
}

/// Why a token is good for nothing any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Over {
    Used,
    /// Its time ended, or another one was made.
    Expired,
}

struct Pending {
    holder: Holder,
    /// The tokens of this run that are over, the oldest first.
    over: VecDeque<(Hash, Over)>,
    entries: Entries,
}

impl Pending {
    fn new(now: Duration) -> Self {
        Self {
            holder: Holder::Nobody,
            over: VecDeque::new(),
            entries: Entries::new(now),
        }
    }

    /// Who has the setup at `now`: a token or a session that is over has nothing.
    fn holder(&mut self, now: Duration) -> &mut Holder {
        let is_over = match &self.holder {
            Holder::Nobody => false,
            Holder::Bearer(waiting) => now.saturating_sub(waiting.made) >= ONE_TIME_TOKEN_LIFETIME,
            Holder::Browser(session) => {
                now.saturating_sub(session.used) >= SESSION_IDLE
                    || now.saturating_sub(session.opened) >= SESSION_LIFETIME
            }
        };
        if is_over {
            self.replace(Holder::Nobody, Over::Expired);
        }
        &mut self.holder
    }

    /// Gives the setup to `holder`. A token that waited is over, for the reason `why`.
    fn replace(&mut self, holder: Holder, why: Over) {
        if let Holder::Bearer(waiting) = std::mem::replace(&mut self.holder, holder) {
            if self.over.len() >= OVER_KNOWN {
                self.over.pop_front();
            }
            let token = hash(TOKEN_DOMAIN, waiting.token.as_bytes());
            self.over.push_back((token, why));
        }
    }

    /// Whether `typed` is the token that waits.
    fn check(&mut self, typed: Option<&OneTimeToken>, now: Duration) -> Result<(), ApiError> {
        let typed = typed.ok_or(ApiError::SetupCodeMistyped)?;
        let typed = hash(TOKEN_DOMAIN, typed.as_bytes());
        // As much work when none waits, so that how long it takes does not say so.
        let (waits, token) = match self.holder(now) {
            Holder::Bearer(waiting) => (true, *waiting.token.as_bytes()),
            Holder::Nobody | Holder::Browser(_) => (false, [0; ONE_TIME_TOKEN_LEN]),
        };
        let is_it = hash(TOKEN_DOMAIN, &token) == typed;
        if is_it && waits {
            return Ok(());
        }
        let known = self.over.iter().find(|(token, _)| *token == typed);
        Err(match known {
            Some((_, Over::Used)) => ApiError::SetupCodeUsed,
            Some((_, Over::Expired)) => ApiError::SetupCodeExpired,
            None => ApiError::SetupCodeRefused,
        })
    }

    /// Has `token` wait from `now` on, in the place of whatever there is.
    fn wait_for(&mut self, token: OneTimeToken, now: Duration) {
        let waiting = Waiting { token, made: now };
        self.replace(Holder::Bearer(waiting), Over::Expired);
    }
}

/// Draws a token, which is good for nothing until it waits.
pub(crate) fn draw() -> Result<OneTimeToken, NoToken> {
    let mut bytes = [0; ONE_TIME_TOKEN_LEN];
    os_random(&mut bytes).map_err(|_| NoToken::NotDrawn)?;
    Ok(OneTimeToken::from_bytes(bytes))
}

enum Stage {
    /// Nothing says yet how the bootstrap stands.
    Unknown,
    Pending(Pending),
    Ended,
}

/// Why there is no token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NoToken {
    /// How the bootstrap stands cannot be read.
    Unknown,
    /// The bootstrap ended.
    Ended,
    /// The host gave no random number.
    NotDrawn,
}

struct Shared {
    core_db: Arc<Opening>,
    trail: Trail,
    data: PathBuf,
    clocks: Arc<dyn Clocks>,
    stage: Mutex<Stage>,
}

/// The bootstrap of the instance. Each clone is the same one.
#[derive(Clone)]
pub struct Bootstrap(Arc<Shared>);

impl Bootstrap {
    /// That of the instance in the directory `data`, whose `core.db` `core_db` holds once it is open.
    pub(crate) fn new(
        core_db: Arc<Opening>,
        trail: Trail,
        data: PathBuf,
        clocks: Arc<dyn Clocks>,
    ) -> Self {
        Self(Arc::new(Shared {
            core_db,
            trail,
            data,
            clocks,
            stage: Mutex::new(Stage::Unknown),
        }))
    }

    fn stage(&self) -> MutexGuard<'_, Stage> {
        self.0.stage.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> Duration {
        self.0.clocks.read().monotonic
    }

    /// Finds out how the bootstrap stands, however long `core.db` takes to open, and tells the operator the first
    /// token.
    pub(crate) async fn begin(self) {
        let mut is_told = false;
        while self.look().await.is_err() {
            // That core.db is not open is said where it is opened.
            if self.0.core_db.get().is_some() && !is_told {
                is_told = true;
                log::line(format_args!(
                    "whether this instance is set up cannot be read from {}, so nobody can set it up: it is looked \
                     at again and again",
                    self.0.data.display()
                ));
            }
            tokio::time::sleep(LOOK_AGAIN).await;
        }
    }

    /// Reads how the bootstrap stands. Whoever has the setup loses it when it ended.
    pub(crate) async fn look(&self) -> Result<(), ApiError> {
        if matches!(*self.stage(), Stage::Ended) {
            return Ok(());
        }
        let core_db = self.0.core_db.get();
        let core_db = core_db.ok_or(ApiError::StorageUnavailable)?;
        let (data, now) = (self.0.data.clone(), self.0.clocks.read().wall);
        let read = core_db.bootstrap(move |tables| {
            Ok((
                has_ended(tables, &data, now)?,
                tables.instance_name()?.is_some(),
            ))
        });
        let (has_ended, is_named) = read.await.map_err(|_| ApiError::StorageUnavailable)?;
        let now = self.now();
        let mut stage = self.stage();
        if has_ended {
            *stage = Stage::Ended;
        } else if matches!(*stage, Stage::Unknown) {
            let mut pending = Pending::new(now);
            match (!is_named).then(draw) {
                None => log::line(format_args!(
                    "this instance has its name and no administrator yet. Run `{TOKEN_COMMAND}` as root for a code \
                     that opens its setup there"
                )),
                Some(Ok(token)) => {
                    tell(&token);
                    pending.wait_for(token, now);
                }
                Some(Err(_)) => log::line(format_args!(
                    "no setup code could be drawn: run `{TOKEN_COMMAND}` as root for one"
                )),
            }
            *stage = Stage::Pending(pending);
        }
        Ok(())
    }

    /// What anybody who reaches the instance may know of it.
    pub(crate) fn instance(&self) -> Result<InstanceState, ApiError> {
        match *self.stage() {
            // Root did not make the instance yet, so nobody set it up. Of one that is there it cannot be told.
            Stage::Unknown if has_nothing(&self.0.data) => Ok(InstanceState {
                bootstrap_complete: false,
                is_proxy_silent: None,
                is_unconfirmed: None,
            }),
            Stage::Unknown => Err(ApiError::StorageUnavailable),
            Stage::Pending(_) => Ok(InstanceState {
                bootstrap_complete: false,
                is_proxy_silent: None,
                is_unconfirmed: None,
            }),
            Stage::Ended => Ok(InstanceState {
                bootstrap_complete: true,
                is_proxy_silent: None,
                is_unconfirmed: None,
            }),
        }
    }

    /// Whether the bootstrap is known to be pending.
    fn is_pending(&self) -> bool {
        matches!(*self.stage(), Stage::Pending(_))
    }

    /// The data directory.
    pub(crate) fn data(&self) -> &Path {
        &self.0.data
    }

    /// The `core.db` of the instance, once it is open.
    pub(crate) fn core_db(&self) -> Option<&CoreDb> {
        self.0.core_db.get()
    }

    /// Whether the bootstrap is known to have ended.
    pub(crate) fn is_complete(&self) -> bool {
        matches!(*self.stage(), Stage::Ended)
    }

    /// Has the instance taken for one whose bootstrap ended, whatever its files say.
    #[cfg(feature = "testing")]
    pub(crate) fn skip(&self) {
        *self.stage() = Stage::Ended;
    }

    /// Has `core.db`, which is open, say that the bootstrap ended, as the first passkey does.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) async fn end_in_core_db(&self) -> Result<(), crate::core_db::CoreDbError> {
        let now = self.0.clocks.read().wall;
        let core_db = self.0.core_db.get();
        let core_db = core_db.ok_or(crate::core_db::CoreDbError::Closed)?;
        core_db
            .bootstrap(move |tables| tables.end_bootstrap(now))
            .await
    }

    /// Does `work` with a bootstrap that is pending at a moment, which it is given.
    fn pending<T>(&self, work: impl FnOnce(&mut Pending, Duration) -> T) -> Result<T, ApiError> {
        let now = self.now();
        match &mut *self.stage() {
            Stage::Unknown => Err(ApiError::StorageUnavailable),
            Stage::Pending(pending) => Ok(work(pending, now)),
            // There is no setup any more, as there is no such path.
            Stage::Ended => Err(ApiError::NotFound),
        }
    }

    /// Whether the browser that shows `secret`, or nothing, has the setup. It is no use of its session.
    pub(crate) fn has_the_setup(&self, secret: Option<&SessionSecret>) -> Result<bool, ApiError> {
        let shown = secret.map(|secret| hash(SESSION_DOMAIN, secret.as_bytes()));
        self.pending(|pending, now| {
            matches!(pending.holder(now), Holder::Browser(held) if Some(held.secret) == shown)
        })
    }

    /// Does `work` with `session` and the moment, when it has the setup.
    fn session<T>(
        &self,
        session: SetupSession,
        work: impl FnOnce(&mut Session, Duration) -> T,
    ) -> Option<T> {
        let done = self.pending(|pending, now| match pending.holder(now) {
            Holder::Browser(held) if held.secret == session.0 => Some(work(held, now)),
            _ => None,
        });
        done.ok().flatten()
    }

    fn is_held_by(&self, session: SetupSession) -> bool {
        self.session(session, |_, _| ()).is_some()
    }

    /// A step of `session` is done, so it has [`SESSION_IDLE`] again.
    fn prolong(&self, session: SetupSession) {
        self.session(session, |held, now| held.used = now);
    }

    /// What shows that the browser that has the setup reached the instance under its chosen name.
    fn mark(&self) -> Option<[u8; MARK_LEN]> {
        let mark = self.pending(|pending, now| match pending.holder(now) {
            Holder::Browser(session) => session.mark,
            _ => None,
        });
        mark.ok().flatten()
    }

    /// Gives `session` another mark. The one before is good for nothing.
    fn spend_mark(&self, session: SetupSession) -> Option<[u8; MARK_LEN]> {
        let spent = self.session(session, |held, _| {
            std::mem::replace(&mut held.mark, draw_mark())
        });
        spent.flatten()
    }

    /// Whether `given` is the mark of `session`, which is spent by it.
    fn take_mark(&self, session: SetupSession, given: &[u8]) -> bool {
        // By their hashes: how long it takes says nothing of a mark that would match.
        self.spend_mark(session)
            .is_some_and(|mark| hash(SESSION_DOMAIN, &mark) == hash(SESSION_DOMAIN, given))
    }

    /// The entry of a step with `parameters`, once the audit log has room for it.
    async fn entry(
        &self,
        action: ActionName,
        parameters: &impl Wire,
    ) -> Result<OwedEntry, ApiError> {
        let trail = &self.0.trail;
        let ready = trail.ready(Tier::HumanOnly, Standing::Ordinary);
        ready.await.map_err(|_| ApiError::NotRecorded)?;
        let audited =
            Audited::new(action, Tier::HumanOnly, parameters).map_err(|_| ApiError::NotRecorded)?;
        let step = Event::SetupStep {
            member: None,
            audited: &audited,
            outcome: AuditOutcome::Done,
        };
        trail.made(step).map_err(|_| ApiError::NotRecorded)
    }

    /// Has the audit log take the entry of a step that is done, which `core.db` keeps until it did.
    async fn record(&self, owed: &OwedEntry) {
        match self.0.core_db.get() {
            Some(core_db) => record_owed(&self.0.trail, core_db, owed).await,
            None => self.0.trail.owes_core_entry(),
        }
    }

    /// Takes the setup from whoever has it, or could have it by a token.
    fn take_back(&self) -> Result<(), NoToken> {
        match &mut *self.stage() {
            Stage::Unknown => Err(NoToken::Unknown),
            Stage::Ended => Err(NoToken::Ended),
            Stage::Pending(pending) => {
                pending.replace(Holder::Nobody, Over::Expired);
                Ok(())
            }
        }
    }

    /// The setup for a step of the browser that shows `secret`, or `None` when it does not have it. It reads first
    /// whether the bootstrap ended.
    pub(crate) async fn hold(&self, secret: &SessionSecret) -> Result<Option<Hold>, ApiError> {
        self.look().await?;
        if self.is_complete() {
            return Err(ApiError::NotFound);
        }
        let hold = Hold {
            bootstrap: self.clone(),
            session: SetupSession::of(secret),
        };
        Ok(hold.stands().then_some(hold))
    }

    /// Opens the setup for the browser that brings `code`, which is spent by it.
    ///
    /// The audit log is asked for room before the token is spent, and `core.db` whether the bootstrap ended after
    /// all, and neither for a token that is refused. Of two browsers with one token the first to be here gets the
    /// setup.
    pub(crate) async fn open(&self, code: &SetupCode) -> Result<SessionSecret, ApiError> {
        let typed = OneTimeToken::from_text(&code.code);
        self.checked(typed.as_ref())?;
        let ready = self.0.trail.ready(Tier::HumanOnly, Standing::Ordinary);
        ready.await.map_err(|_| ApiError::NotRecorded)?;
        self.look().await?;
        let mut secret = [0; SESSION_SECRET_LEN];
        os_random(&mut secret).map_err(|_| ApiError::StorageUnavailable)?;
        let since = self.0.clocks.read().wall;
        let opened = self.pending(|pending, now| {
            pending.check(typed.as_ref(), now)?;
            let session = Session {
                secret: hash(SESSION_DOMAIN, &secret),
                since,
                opened: now,
                used: now,
                mark: draw_mark(),
            };
            pending.replace(Holder::Browser(session), Over::Used);
            Ok(())
        })?;
        opened.map_err(|refused| self.refused(refused))?;
        log::line(format_args!(
            "the setup code was used: a browser has the setup of this instance now. If it is not yours, run \
             `{TOKEN_COMMAND}` as root, which ends its setup"
        ));
        let done = AuditOutcome::Done;
        self.0
            .trail
            .authenticated(None, Authentication::Setup, done)
            .await;
        Ok(SessionSecret::from_bytes(secret))
    }

    fn checked(&self, typed: Option<&OneTimeToken>) -> Result<(), ApiError> {
        self.pending(|pending, now| pending.check(typed, now))?
            .map_err(|refused| self.refused(refused))
    }

    /// Records that a token was refused, and gives what the client is told of it, which does not wait for the entry.
    fn refused(&self, refused: ApiError) -> ApiError {
        match self.pending(|pending, now| pending.entries.next(now)) {
            Ok(Entry::Recorded { without }) => {
                if without > 0 {
                    log::line(format_args!(
                        "{without} setup codes that were refused have no entry in the audit log: there were too \
                         many"
                    ));
                }
                let outcome = AuditOutcome::Refused(refused.code());
                let trail = &self.0.trail;
                drop(trail.authenticating(None, Authentication::Setup, outcome));
            }
            Ok(Entry::FirstWithout) => log::line(format_args!(
                "too many setup codes are refused for each to have its entry in the audit log"
            )),
            Ok(Entry::Without) | Err(_) => {}
        }
        refused
    }

    /// Where the token stands, for root on this host; `None` once the bootstrap ended.
    pub(crate) fn status(&self) -> Result<Option<TokenStatus>, NoToken> {
        let now = self.now();
        match &mut *self.stage() {
            Stage::Unknown => Err(NoToken::Unknown),
            Stage::Pending(pending) => Ok(Some(match pending.holder(now) {
                Holder::Nobody => TokenStatus::None,
                Holder::Bearer(waiting) => TokenStatus::Waiting {
                    token: waiting.token.clone(),
                    seconds_left: ONE_TIME_TOKEN_LIFETIME
                        .saturating_sub(now.saturating_sub(waiting.made))
                        .as_secs(),
                },
                Holder::Browser(session) => TokenStatus::InUse {
                    since: session.since,
                },
            })),
            Stage::Ended => Ok(None),
        }
    }

    /// Has `token` wait, for root on this host. The one before, and the setup of whoever used it, are over. It is for
    /// the terminal of root, and the log does not have it.
    ///
    /// It is a job of `core.db`, so that no step of that setup is half stored meanwhile ([`Hold::stands`]).
    pub(crate) async fn wait_for(&self, token: OneTimeToken) -> Result<(), NoToken> {
        let core_db = self.0.core_db.get().ok_or(NoToken::Unknown)?;
        let bootstrap = self.clone();
        let waits = core_db.bootstrap(move |tables| {
            if tables.has_bootstrap_ended()? {
                return Ok(Err(NoToken::Ended));
            }
            let now = bootstrap.now();
            Ok(match &mut *bootstrap.stage() {
                Stage::Unknown => Err(NoToken::Unknown),
                Stage::Ended => Err(NoToken::Ended),
                Stage::Pending(pending) => {
                    pending.wait_for(token, now);
                    Ok(())
                }
            })
        });
        waits.await.map_err(|_| NoToken::Unknown)??;
        log::line(format_args!(
            "root had another setup code made: the one before, and what was open with it, are over"
        ));
        Ok(())
    }
}

/// Tells the operator the first token of this run.
fn tell(token: &OneTimeToken) {
    log::line(format_args!(
        "this instance is not set up. Its setup page asks for this setup code: {}  It is good once, for {} minutes. \
         `vilicus status`, as root, shows it with the address of the page, and `{TOKEN_COMMAND}` makes another one",
        token.to_text(),
        ONE_TIME_TOKEN_LIFETIME.as_secs() / 60
    ));
}

/// Whether the bootstrap of the instance in the directory `data` ended, by what is there of it. What says so and is
/// missing is made.
fn has_ended(
    tables: &CoreTables<'_>,
    data: &Path,
    now: UtcMillis,
) -> Result<bool, vilicus_storage::Error> {
    let file = data.join(ENDED_FILE);
    let is_in_core_db = tables.has_bootstrap_ended()?;
    let has_file = is_there(&file)?;
    if !is_in_core_db && !has_file && !is_there(&data.join(WRAPPERS_FILE_NAME))? {
        return Ok(false);
    }
    if !is_in_core_db {
        log::line(format_args!(
            "core.db does not say that this instance was set up, and what is beside it does: it stays closed to \
             another setup. An older core.db was put back, or a new one made"
        ));
        tables.end_bootstrap(now)?;
    }
    if !has_file && let Err(error) = make_file(&file) {
        log::line(format_args!(
            "{} could not be made, and is tried again at the next start: {error}",
            file.display()
        ));
    }
    Ok(true)
}

/// Whether something has this name, a link that leads nowhere included.
fn is_there(path: &Path) -> io::Result<bool> {
    match path.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Whether the directory `data` can be read and has nothing of an instance.
fn has_nothing(data: &Path) -> bool {
    [
        CORE_FILE_NAME,
        WRAPPERS_FILE_NAME,
        ENDED_FILE,
        SETUP_ENDED_FILE,
    ]
    .iter()
    .all(|name| matches!(is_there(&data.join(name)), Ok(false)))
}

fn make_file(path: &Path) -> io::Result<()> {
    let mut options = OpenOptions::new();
    let made = options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    made.sync_all()?;
    match path.parent() {
        Some(directory) => std::fs::File::open(directory)?.sync_all(),
        None => Ok(()),
    }
}

#[cfg(test)]
pub(crate) mod tests;
