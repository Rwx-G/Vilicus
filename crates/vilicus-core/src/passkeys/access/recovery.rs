//! How the administrator comes back without their passkey (PRD FR-5; D5, D101, D128, D191; Story 8.5).
//!
//! # At the host
//!
//! Root brings the admin recovery code to the Core, over the administration socket and nowhere else
//! ([`Access::redeem`]). It is looked at one try after the other, through the one limiter of Argon2id, so tries never
//! hold more than one of its two places and the members go on unlocking. After a wrong one the next waits, twice as long
//! each time up to [`PASSPHRASE_BACKOFF_MAX`](vilicus_types::PASSPHRASE_BACKOFF_MAX), and never for good. A right one
//! gives an admin token ([`Redemption`]). It says that whoever is root also has the paper. It is no secret from root, who
//! can write what stands for the code.
//!
//! # In the browser
//!
//! The browser that brings the token makes a passkey and a key of its own ([`Access::open_recovery`],
//! [`Access::begin_recovery`], [`Access::finish_recovery`]). One transaction stores both in the place of every passkey
//! and device the administrator had, with the audit entry and the alert to every adult, and their sessions end in it
//! with all that waits in them. Before it nothing changed, so whatever is lost on the way loses nobody anything.
//!
//! The account of the administrator is no member's (`doc/architecture.md`, section 7), so nobody's passkeys, devices or
//! sessions are touched but theirs, and no key and no data comes with it.
//!
//! # After it
//!
//! The recovery code is the open step of the administrator again ([`finishing::open_step`]), who can do nothing before
//! root did it: a Gateway that was taken over could have stored a passkey of its own, and the check of that step is what
//! finds out, unless that Gateway also left something in the browser that shows the number (R165). The code that was used
//! is good until the next one is written down, so root can begin again then. A token is over as root begins that step, and
//! no passkey that is stored beside it counts as checked.

use vilicus_crypto::{AdminCode, AdminCodeHash, SecretText};
use vilicus_proto::admin::{AdminToken, WrongCodes};
use vilicus_proto::client::{NewPasskey, RecoveryStep, SetupCode};
use vilicus_proto::one_time_token::OneTimeToken;
use vilicus_proto::session::SESSION_SECRET_LEN;
use vilicus_types::{ARGON2ID_QUEUE_WAIT, ONE_TIME_TOKEN_LIFETIME};

use super::*;
use crate::bootstrap::administrator::new_passkey;
use crate::bootstrap::draw;
use crate::clock::ClockReading;
use crate::execution::DeriveError;
use crate::unlock::backoff_after;

/// The command that brings the code, as the Core's log names it.
pub const RECOVER_COMMAND: &str = "vilicus admin recover";

/// The page that takes the token, under the name of the instance.
pub const RECOVERY_PAGE: &str = "/admin-recovery";

/// The new passkey of an administrator who came back, in the audit log.
pub(super) const RECOVER_ADMINISTRATOR: ActionName =
    ActionName::from_static("administrator.recovered");

/// Why the code was not looked at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CannotRecover {
    /// `core.db` could not be read or written, or the check could not be made.
    Unavailable,
    /// The instance has no administrator.
    NoAdministrator,
    /// The administrator has no code yet.
    NoCode,
    /// It is mistyped: no code has that form.
    Mistyped,
    /// Too many tries, or unlocks, are under way.
    Busy,
    /// The host gave no random number for a token.
    NoToken,
}

impl From<ApiError> for CannotRecover {
    fn from(_: ApiError) -> Self {
        Self::Unavailable
    }
}

/// What a code that was looked at gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Redeemed {
    Token(AdminToken),
    Refused(WrongCodes),
}

/// The wrong codes in a row.
#[derive(Default)]
pub(super) struct WrongInARow {
    count: u32,
    /// Until when no other is looked at.
    until: Duration,
}

impl WrongInARow {
    pub(super) fn add(&mut self, now: Duration) {
        self.count = self.count.saturating_add(1);
        self.until = now + backoff_after(self.count);
    }

    /// What is told of them at `now`.
    fn told(&self, was_checked: bool, now: Duration) -> WrongCodes {
        let left = self.until.saturating_sub(now);
        WrongCodes {
            was_checked,
            count: u64::from(self.count),
            // Whoever waits as long as they were told has waited long enough.
            seconds_to_wait: left.as_secs() + u64::from(left.subsec_nanos() > 0),
        }
    }
}

impl Access {
    /// The hash of the code of the administrator, as it is stored.
    fn stored_code(known: &Known) -> Result<Vec<u8>, CannotRecover> {
        let administrator = known.administrator.as_ref();
        let administrator = administrator.ok_or(CannotRecover::NoAdministrator)?;
        let code = administrator.recovery_code.as_ref();
        code.map(|(hash, _)| hash.clone())
            .ok_or(CannotRecover::NoCode)
    }

    /// Has root, who typed `typed` as the admin recovery code, have an admin token if it is that. `owed` is the entry of
    /// a token that is made.
    pub(crate) async fn redeem(
        &self,
        typed: SecretText,
        owed: OwedEntry,
    ) -> Result<Redeemed, CannotRecover> {
        let waits = |state: &mut State, token, now: ClockReading| {
            state.redemption.wait_for(token, now.monotonic, now.wall);
        };
        self.token_for(typed, owed, |_| Ok(()), waits).await
    }

    /// The same for a token that `waits` has wait, if it is `due` once the code was found right: looking at it takes a
    /// while, and what is stored may change meanwhile.
    pub(super) async fn token_for<E: From<CannotRecover>>(
        &self,
        typed: SecretText,
        owed: OwedEntry,
        due: impl FnOnce(&Known) -> Result<(), E>,
        waits: impl FnOnce(&mut State, OneTimeToken, ClockReading),
    ) -> Result<Redeemed, E> {
        let known = self.known().await.map_err(CannotRecover::from)?;
        let stored = Self::stored_code(&known)?;
        drop(known);
        let hash = AdminCodeHash::from_bytes(&stored).map_err(|_| CannotRecover::Unavailable)?;
        let code = AdminCode::read(typed.as_ref()).map_err(|error| match error {
            CryptoError::WrittenSecret(_) => CannotRecover::Mistyped,
            _ => CannotRecover::Busy,
        })?;
        drop(typed);
        let alone = tokio::time::timeout(ARGON2ID_QUEUE_WAIT, self.0.redeeming.lock());
        let _alone = alone.await.map_err(|_| CannotRecover::Busy)?;
        let now = self.now();
        let too_soon = {
            let wrong = &self.state().wrong_codes;
            (now < wrong.until).then(|| wrong.told(false, now))
        };
        if let Some(told) = too_soon {
            return Ok(Redeemed::Refused(told));
        }
        let cost = hash.cost();
        let admission = cost.admit_derivation(tokio::time::sleep);
        let checked = self
            .0
            .pool
            .derive(admission, move |permit| hash.is_of(permit, &code));
        let is_it = match checked.await {
            Ok(Ok(is_it)) => is_it,
            Err(DeriveError::NotAdmitted(_)) => return Err(CannotRecover::Busy.into()),
            Ok(Err(_)) | Err(_) => return Err(CannotRecover::Unavailable.into()),
        };
        if !is_it {
            let now = self.now();
            let mut state = self.state();
            state.wrong_codes.add(now);
            return Ok(Redeemed::Refused(state.wrong_codes.told(true, now)));
        }
        // Held to the end: no other code is stored meanwhile, and no step of the setup opens.
        let known = self.known().await.map_err(CannotRecover::from)?;
        if Self::stored_code(&known)? != stored {
            return Err(CannotRecover::Busy.into());
        }
        due(&known)?;
        let token = draw().map_err(|_| CannotRecover::NoToken)?;
        // Its entry first: the token is in memory alone, and a crash after it leaves none.
        let core_db = self.core_db().map_err(CannotRecover::from)?;
        let owes = core_db.owe(owed).await;
        owes.map_err(|_| CannotRecover::Unavailable)?;
        let read = self.0.clocks.read();
        let mut state = self.state();
        state.wrong_codes = WrongInARow::default();
        waits(&mut state, token.clone(), read);
        Ok(Redeemed::Token(AdminToken {
            token,
            seconds_left: ONE_TIME_TOKEN_LIFETIME.as_secs(),
        }))
    }

    /// Has the browser that brings `code`, which is spent by it, make the administrator another passkey.
    pub(crate) async fn open_recovery(&self, code: &SetupCode) -> Result<SessionSecret, ApiError> {
        match self.brought(code, |state| &mut state.redemption).await {
            Ok(secret) => {
                log::line(format_args!(
                    "the admin token was used: a browser may make the administrator another passkey now. If it is not \
                     yours, run `{RECOVER_COMMAND}` as root, which takes that from it"
                ));
                let (how, done) = (Authentication::AdminRecovery, AuditOutcome::Done);
                self.0.trail.authenticated(None, how, done).await;
                Ok(secret)
            }
            Err(told) => Err(self.failed(Authentication::AdminRecovery, Failed::new(told))),
        }
    }

    /// Spends the token that waits in what `of` gives, if `code` is that, for the browser that shows the secret from now
    /// on.
    pub(super) async fn brought(
        &self,
        code: &SetupCode,
        of: fn(&mut State) -> &mut Redemption,
    ) -> Result<SessionSecret, ApiError> {
        let typed = OneTimeToken::from_text(&code.code);
        let now = self.now();
        of(&mut self.state()).check(typed.as_ref(), now)?;
        // For the right one alone, so that no answer to another says how the audit log is.
        self.may_be_recorded().await.map_err(|failed| failed.told)?;
        let mut secret = [0; SESSION_SECRET_LEN];
        os_random(&mut secret).map_err(|_| ApiError::StorageUnavailable)?;
        let secret = SessionSecret::from_bytes(secret);
        let read = self.0.clocks.read();
        let mut state = self.state();
        of(&mut state).open(typed.as_ref(), &secret, read.monotonic, read.wall)?;
        Ok(secret)
    }

    /// Whether the browser of `session` may make the administrator another passkey.
    pub(super) fn has_recovery(&self, session: SetupSession) -> bool {
        let now = self.now();
        self.state().redemption.is_held_by(session, now)
    }

    /// Begins the registration of that passkey, by the browser that shows `secret`. The one before is over.
    pub(crate) async fn begin_recovery(
        &self,
        secret: &SessionSecret,
    ) -> Result<NewPasskey, ApiError> {
        let _alone = self.0.first.lock().await;
        let session = SetupSession::of(secret);
        if !self.has_recovery(session) {
            return Err(ApiError::SetupSessionEnded);
        }
        // Before the browser makes a passkey that would then not be stored.
        self.may_be_recorded().await.map_err(|failed| failed.told)?;
        let administrator = self.known().await?.administrator.clone();
        let member = administrator.ok_or(ApiError::SetupSessionEnded)?.member;
        let device = new_id(self.0.clocks.read().wall)?;
        let of_setup = OfSetup { session, device };
        let prompt = self.begin_to_register(member, Some(of_setup)).await?;
        Ok(new_passkey(prompt, device))
    }

    /// Stores what the browser that shows `secret` made, in the place of what the administrator had. It goes on to its
    /// end when whoever asked is gone. A browser that had no answer sends the same again: it is told that it is done if it
    /// is, until root has another token made or the Core ends. Another passkey of the same browser, made in a second tab,
    /// is not told so: it was not stored.
    pub(crate) async fn finish_recovery(
        &self,
        secret: &SessionSecret,
        made: MadePasskey,
    ) -> Result<RecoveryStep, ApiError> {
        let session = SetupSession::of(secret);
        let registration = registration_of(&made)?;
        let finished = if self.has_recovery(session) {
            self.finish_with(By::Recovery(session), made).await
        } else {
            Err(ApiError::SetupSessionEnded)
        };
        // Looked at last: the one before may have been under way.
        match finished {
            Err(refused) if !self.state().redemption.has_recovered(session, registration) => {
                Err(refused)
            }
            _ => Ok(RecoveryStep::Recovered),
        }
    }

    /// Ends all that the administrator `member` had open, with what waits in it, what was shown to finish their setup, and
    /// the enrollment that was begun in one of their sessions and is not stored: it may be of whoever took the role. For
    /// the job that stores what they come back with, so that nothing is left between the two.
    fn end_the_former(&self, member: Id) {
        self.end_sessions_of(member);
        let mut state = self.state();
        state.finishing = Finishing::default();
        state.sessions.end_all(|session| session.is_enrolling);
        state.enrolling = Enrolling::default();
        state.from_host.end();
        // Whoever comes back has the same id, and may not read the list before root checked them.
        state.streams.member_list_is_read_by_nobody();
    }

    /// Stores what the administrator comes back with, in the job of `core.db` that `tables` is of. Their sessions end
    /// with it, so that nothing of what they had is left once it is stored.
    pub(super) fn recovered(
        &self,
        tables: &CoreTables<'_>,
        session: SetupSession,
        passkey: &PasskeyRow,
        with: &WithFirst,
        at: UtcMillis,
    ) -> Result<Result<Kept, ApiError>, vilicus_storage::Error> {
        // Root had another token made meanwhile, or its time ended.
        if !self.has_recovery(session) {
            return Ok(Err(ApiError::SetupSessionEnded));
        }
        if !tables.recover_administrator(passkey, &with.device, at)? {
            return Ok(Ok(Kept::KnownBefore));
        }
        let alert = Alert::from(AdultsAlert::AdministratorRecovered { at });
        queue::raise(tables, &alert, 1, at)?;
        keep_entry(tables, &with.owed)?;
        let now = Known::read(tables)?;
        self.end_the_former(passkey.member);
        Ok(Ok(Kept::Recovered(Box::new(now))))
    }

    /// Refuses a request that could change or show anything of the instance, of an administrator whom root did not
    /// check yet (the module documentation). To them there is no such thing.
    pub(crate) async fn is_checked(&self, by: &Admitted) -> Result<(), ApiError> {
        let known = self.known().await?;
        let own = known.administrator.as_ref();
        let own = own.filter(|own| own.member == by.member);
        let is_unchecked = own.is_some_and(finishing::is_unchecked);
        (!is_unchecked).then_some(()).ok_or(ApiError::NotFound)
    }
}
