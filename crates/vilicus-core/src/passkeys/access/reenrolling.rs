//! A member who lost every passkey and kept their passphrase comes back (PRD FR-108; D77, D105, D188, D221; Story 9.12).
//!
//! # At the host
//!
//! Root names the member, and the member types their own passphrase there ([`Access::begin_reenrollment`]). It opens their
//! key as for a pairing (`pairing`), and the key is dropped. A token waits then, in memory alone, good once and for
//! [`ONE_TIME_TOKEN_LIFETIME`]. One re-enrollment is under way at most in the instance: the next token ends the one before,
//! with what its browser did.
//!
//! # In the browser
//!
//! The browser that brings the token has what is left of [`SESSION_IDLE`](vilicus_types::SESSION_IDLE) for these steps,
//! in this order, and a page that was loaded again asks which one is next:
//!
//! 1. The passphrase again, in a few tries: whoever read the token off a screen has not got it.
//! 2. A passkey, and the key of the browser. It can be made anew until the end.
//! 3. A test of where the member is alerted, or wants to be (D105).
//! 4. What stays of what they had. Nothing does that they do not choose.
//!
//! # All at once
//!
//! Nothing of this is in a file before the fourth step, and what was there is as good as before until then: whoever stops
//! on the way, and a Core that ends, leave the member where they were. Then one transaction stores the passkey and the
//! browser, removes the others, sets the destination, and has the alert and the entry ([`Access::complete_reenrollment`]).
//! In it, after all that can fail but the commit, the sessions end with what waits in them, and the unlock window.
//! The passkey is stored before the others go, so at no moment has the member none: who has none is told of nothing, and
//! what waits for them would be forgotten (`queue::forget_gone`).
//!
//! When the commit fails after that, the sessions are over and the re-enrollment too, and the ways in are as before.
//!
//! The browser is one that root has yet to check, as one that was paired from the host is ([`unchecked`]): a false page
//! could have taken the token and the passphrase, and sent a key of its own. The member signs in through a Gateway that was
//! started again, and root says that they saw it.
//!
//! # What ends one
//!
//! Whatever ends every session of the member, a passphrase that changes, root who says so, the next token, and the time.
//! What is refused to a member by `core.db` is asked before the passphrase, in the job that lets the token wait, and in
//! the last transaction once more ([`may_come_back`]). The removal of a passkey or a device by its member ends none: whoever
//! has one of their browsers could then keep them out. The kill switch ends none, and what it stopped stays stopped: it
//! keeps nobody from their own account (D218).

use vilicus_crypto::SecretText;
use vilicus_proto::admin::{AdminToken, AdminTokenState, HostEnrollment};
use vilicus_proto::client::{
    AnotherPasskey, KeptWaysIn, Reenrollment, ReenrollmentChoice, ReenrollmentDestination,
    ReenrollmentPasskey, ReenrollmentStep, ReenrollmentTest, SetupCode, TypedPassphrase,
    TypedReference,
};
use vilicus_proto::gateway::NewReenrollment;
use vilicus_storage::{PushDestinationRow, WipedText};
use vilicus_types::ONE_TIME_TOKEN_LIFETIME;

use super::account::{own_destination, own_passkey};
use super::adding::seconds;
use super::devices::listed;
use super::enrolling::secret;
use super::finishing::{destination_of, told_of, told_of_destination};
use super::pairing::{may_be_paired, ways_in};
use super::unlocking::{NotOpened, NotUnlocked};
use super::*;
use crate::bootstrap::administrator::passkey_algorithms;
use crate::bootstrap::draw;
use crate::push::{self, former};
use crate::unlock::{FirstFactor, PASSPHRASE_TRIES, UnlockRefused};

/// The command that gives the token.
pub const REENROLL_COMMAND: &str = "vilicus member reenroll";

/// The page that takes it, under the name of the instance.
pub const REENROLLMENT_PAGE: &str = "/reenroll";

/// What the browser that brought the token waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Due {
    Passphrase,
    Passkey,
    Destination,
    Keep,
    Done,
}

/// What is stored of the browser and its passkey, once all is done.
#[derive(Clone)]
struct MadeHere {
    /// But for when it is registered.
    passkey: PasskeyRow,
    device: DeviceRow,
}

/// A re-enrollment, from its token on.
struct Attempt {
    /// It names the attempt, and the browser as a device once it is stored. The delay after a wrong passphrase is under it
    /// too: a wrong one here holds nobody up elsewhere, and none elsewhere does here.
    id: Id,
    member: Id,
    /// Wrong passphrases that are left in the browser.
    tries_left: u8,
    is_proven: bool,
    registering: Option<Begun>,
    made: Option<MadeHere>,
    /// Where the last test went that was begun here. Another one of the same member may be under way, in a session.
    tested: Option<PushDestinationRow>,
    confirmed: Option<PushDestinationRow>,
    is_done: bool,
}

impl Attempt {
    fn new(id: Id, member: Id) -> Self {
        Self {
            id,
            member,
            tries_left: PASSPHRASE_TRIES,
            is_proven: false,
            registering: None,
            made: None,
            tested: None,
            confirmed: None,
            is_done: false,
        }
    }

    const fn due(&self) -> Due {
        if self.is_done {
            Due::Done
        } else if !self.is_proven {
            Due::Passphrase
        } else if self.made.is_none() {
            Due::Passkey
        } else if self.confirmed.is_none() {
            Due::Destination
        } else {
            Due::Keep
        }
    }
}

/// The re-enrollment that is under way, if one is.
#[derive(Default)]
pub(super) struct Reenrolling {
    redemption: Redemption,
    attempt: Option<Attempt>,
}

impl Reenrolling {
    /// Ends the one of `member`. One that is done has nothing left that could end.
    pub(super) fn end_of(&mut self, member: Id) {
        let is_it = |one: &Attempt| one.member == member && !one.is_done;
        if self.attempt.as_ref().is_some_and(is_it) {
            self.end();
        }
    }

    fn end(&mut self) {
        self.redemption.end();
        self.attempt = None;
    }

    /// Forgets what was made in one whose time is over.
    pub(super) fn forget_ended(&mut self, now: Duration) {
        let status = self.redemption.status(now);
        if status.is_none_or(|token| token.state == AdminTokenState::Over) {
            self.attempt = None;
        }
    }

    /// The one that the browser of `session` brought the token of.
    fn held_by(&mut self, session: SetupSession, now: Duration) -> Option<&mut Attempt> {
        let is_held = self.redemption.is_held_by(session, now);
        self.attempt.as_mut().filter(|_| is_held)
    }
}

/// What a step works on: a later look finds the same attempt by its id, or none.
#[derive(Clone, Copy)]
struct Held {
    session: SetupSession,
    id: Id,
    member: Id,
}

/// Why root gets no token, or why the member who was given one does not come back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CannotReenroll {
    /// As for an unlock at the host.
    NotUnlocked(NotUnlocked),
    /// It is the account of the administration, which its recovery code gives back (FR-5).
    Administrator,
    /// Root has yet to see who the first member is. Nothing of their account changes before (D207).
    FirstUnchecked,
    /// The same of an adult who was added.
    AddedUnchecked,
    /// The host gave no random number.
    NoToken,
}

impl From<ApiError> for CannotReenroll {
    fn from(error: ApiError) -> Self {
        Self::NotUnlocked(error.into())
    }
}

impl CannotReenroll {
    /// As the audit log has it of a member who was refused. The client learns nothing of it.
    fn failed(self, told: ApiError) -> Failed {
        match self {
            Self::NotUnlocked(NotUnlocked::Suspended) => Failed::suspended(told),
            Self::NotUnlocked(NotUnlocked::Other(why)) => Failed {
                told,
                ..Failed::new(why)
            },
            Self::Administrator | Self::FirstUnchecked | Self::AddedUnchecked | Self::NoToken => {
                Failed {
                    told,
                    ..Failed::new(ApiError::AccountBeingChecked)
                }
            }
        }
    }
}

/// Whether `member` may come back as `tables` are now.
fn may_come_back(
    tables: &CoreTables<'_>,
    member: Id,
) -> vilicus_storage::Result<Result<(), CannotReenroll>> {
    let administrator = tables.administrator()?;
    if administrator
        .as_ref()
        .is_some_and(|own| own.member == member)
    {
        return Ok(Err(CannotReenroll::Administrator));
    }
    if let Err(refused) = may_be_paired(tables, member)? {
        return Ok(Err(CannotReenroll::NotUnlocked(refused)));
    }
    if administrator.is_some_and(|own| own.unchecked_member == Some(member)) {
        return Ok(Err(CannotReenroll::FirstUnchecked));
    }
    let is_unchecked = Unchecked::all(tables)?.contains(&Unchecked::Member(member));
    Ok(if is_unchecked {
        Err(CannotReenroll::AddedUnchecked)
    } else {
        Ok(())
    })
}

/// What a member had before, as far as they may keep it: a browser that nobody checked yet is not offered.
fn ways_to_keep(
    tables: &CoreTables<'_>,
    member: Id,
) -> vilicus_storage::Result<(Vec<PasskeyRow>, Vec<DeviceRow>)> {
    let (mut passkeys, mut devices) = (tables.passkeys()?, tables.devices()?);
    let unchecked = tables.unchecked_devices()?;
    passkeys.retain(|row| row.member == member);
    devices.retain(|row| row.member == member && !unchecked.iter().any(|one| one.id == row.id));
    Ok((passkeys, devices))
}

/// What became of the last transaction.
enum Stored {
    Done(Box<Known>),
    /// The member may not come back any more.
    Refused(CannotReenroll),
    /// Somebody ended it meanwhile.
    Ended,
    /// Nothing goes there any more. Another test is made.
    Destination(ApiError),
    /// The passkey, or the key of the browser, is one that the Core has. Another one is made.
    Made(Failed),
    /// What is to stay is not there any more. The list is shown anew.
    Kept,
}

/// Stores the `passkey` and the `device` of `member`, and then removes what of theirs is neither that nor in `kept`. Gives
/// how many passkeys and devices that were; `None` when one of `kept` is not theirs to keep, and nothing is written then.
fn replace_ways_in(
    tables: &CoreTables<'_>,
    member: Id,
    kept: &KeptWaysIn,
    (passkey, device): (&PasskeyRow, &DeviceRow),
) -> vilicus_storage::Result<Option<(u32, u32)>> {
    let (passkeys, devices) = ways_to_keep(tables, member)?;
    let has_passkey = |id: &ByteString| passkeys.iter().any(|row| row.credential_id == id.0);
    let has_device = |id: &Id| devices.iter().any(|row| row.id == *id);
    if !kept.passkeys.iter().all(has_passkey) || !kept.devices.iter().all(has_device) {
        return Ok(None);
    }
    if !tables.insert_passkey(passkey)? || !tables.insert_device(device)? {
        let error = std::io::Error::other("the passkey or the device is there already");
        return Err(vilicus_storage::Error::Io(error));
    }
    tables.set_device_unchecked(device.id, true)?;
    let (mut of_passkeys, mut of_devices) = (0, 0);
    for row in tables.passkeys()? {
        let stays = row.credential_id == passkey.credential_id
            || kept.passkeys.iter().any(|id| id.0 == row.credential_id);
        if row.member == member && !stays {
            tables.remove_passkey(&row.credential_id)?;
            of_passkeys += 1;
        }
    }
    for row in tables.devices()? {
        let stays = row.id == device.id || kept.devices.contains(&row.id);
        if row.member == member && !stays {
            tables.remove_device(row.id)?;
            of_devices += 1;
        }
    }
    Ok(Some((of_passkeys, of_devices)))
}

impl Access {
    /// Has the token of a re-enrollment wait for `member`, whose `passphrase` was typed at the host. `owed` is the entry of
    /// the command. The re-enrollment before is over, whosever it was, and changed nothing.
    pub(crate) async fn begin_reenrollment(
        &self,
        member: Id,
        passphrase: SecretText,
        owed: OwedEntry,
    ) -> Result<AdminToken, CannotReenroll> {
        let core_db = self.core_db()?;
        let unavailable = |_| ApiError::StorageUnavailable;
        // No derivation, and no wrong passphrase, for what is refused in any case.
        let may = core_db.passkeys(move |tables| may_come_back(tables, member));
        may.await.map_err(unavailable)??;
        let factor = FirstFactor::at_host(member);
        let opened = self.opens_key_of(member, factor, passphrase).await;
        // Held until the token waits: the passphrase is the same until then.
        let _in_flight = opened.map_err(|refused| {
            let (of, failed) = self.not_opened_for(member, refused);
            self.failed_among(of, Authentication::AuthorizedReenrollment, failed)
        })?;
        let read = self.0.clocks.read();
        let id = new_id(read.wall).map_err(|_| CannotReenroll::NoToken)?;
        let token = draw().map_err(|_| CannotReenroll::NoToken)?;
        let (access, waiting) = (self.clone(), token.clone());
        let stored = core_db.passkeys(move |tables| {
            // Whoever is shut out while the passphrase was looked at, before this or after it, is here or ends the token.
            if let Err(refused) = may_come_back(tables, member)? {
                return Ok(Err(refused));
            }
            keep_entry(tables, &owed)?;
            let reenrolling = &mut access.state().reenrolling;
            reenrolling
                .redemption
                .wait_for(waiting, read.monotonic, read.wall);
            reenrolling.attempt = Some(Attempt::new(id, member));
            Ok(Ok(()))
        });
        stored.await.map_err(unavailable)??;
        Ok(AdminToken {
            token,
            seconds_left: ONE_TIME_TOKEN_LIFETIME.as_secs(),
        })
    }

    /// How far the re-enrollment is that root began.
    pub(crate) fn reenrollment_stands(&self) -> HostEnrollment {
        let now = self.now();
        let mut state = self.state();
        state.reenrolling.forget_ended(now);
        let Reenrolling {
            redemption,
            attempt,
        } = &mut state.reenrolling;
        let token = redemption.status(now).map(|token| token.state);
        match (token, attempt.as_ref().map(Attempt::due)) {
            (Some(AdminTokenState::Waiting), _) => HostEnrollment::Waiting,
            (Some(AdminTokenState::InUse), Some(Due::Passphrase)) => HostEnrollment::InUse,
            (Some(AdminTokenState::InUse), Some(Due::Passkey | Due::Destination | Due::Keep)) => {
                HostEnrollment::Enrolling
            }
            (Some(AdminTokenState::InUse), Some(Due::Done) | None)
            | (Some(AdminTokenState::Over) | None, _) => HostEnrollment::Nothing,
        }
    }

    /// Whom it is of.
    pub(crate) fn reenrollment_under_way(&self) -> Option<Id> {
        let now = self.now();
        let mut state = self.state();
        state.reenrolling.forget_ended(now);
        let attempt = state.reenrolling.attempt.as_ref();
        attempt
            .filter(|one| !one.is_done)
            .map(|attempt| attempt.member)
    }

    /// Ends it, by the word of root. One whose last transaction runs already goes on to its end.
    pub(crate) fn end_reenrollment(&self) {
        let mut state = self.state();
        if let Some(member) = state.reenrolling.attempt.as_ref().map(|one| one.member) {
            state.reenrolling.end_of(member);
        }
    }

    /// Has the browser that brings `code`, which is spent by it, go on with the re-enrollment.
    pub(crate) async fn open_reenrollment(
        &self,
        code: &SetupCode,
    ) -> Result<NewReenrollment, ApiError> {
        let how = Authentication::ReenrollmentOpened;
        let brought = self.brought(code, |state| &mut state.reenrolling.redemption);
        let secret = brought
            .await
            .map_err(|told| self.failed(how, Failed::new(told)))?;
        let held = self.reenrollment_of(&secret)?.0;
        log::line(format_args!(
            "the token of a re-enrollment was used: a browser may go on with it now, and needs the passphrase of the \
             member. If it is not theirs, run `{REENROLL_COMMAND}` as root, which takes that from it"
        ));
        let done = AuditOutcome::Done;
        let trail = &self.0.trail;
        trail.authenticated(Some(held.member), how, done).await;
        let state = self.reenrollment_state(held).await?;
        Ok(NewReenrollment { secret, state })
    }

    /// The re-enrollment of the browser that shows `secret`, and what it waits for.
    fn reenrollment_of(&self, secret: &SessionSecret) -> Result<(Held, Due), ApiError> {
        let (session, now) = (SetupSession::of(secret), self.now());
        let mut state = self.state();
        let attempt = state.reenrolling.held_by(session, now);
        let attempt = attempt.ok_or(ApiError::SetupSessionEnded)?;
        let held = Held {
            session,
            id: attempt.id,
            member: attempt.member,
        };
        Ok((held, attempt.due()))
    }

    /// The same, when it waits for `due`.
    fn reenrollment_at(&self, secret: &SessionSecret, due: Due) -> Result<Held, ApiError> {
        let (held, is_due) = self.reenrollment_of(secret)?;
        (is_due == due).then_some(held).ok_or(ApiError::NotFound)
    }

    /// Runs `work` on the attempt of `held`, if it goes on.
    fn on_attempt<T>(
        &self,
        held: Held,
        work: impl FnOnce(&mut Attempt) -> T,
    ) -> Result<T, ApiError> {
        let now = self.now();
        let mut state = self.state();
        let attempt = state.reenrolling.held_by(held.session, now);
        let attempt = attempt.filter(|one| one.id == held.id);
        attempt.map(work).ok_or(ApiError::SetupSessionEnded)
    }

    /// Records that a step failed, and gives what the client is told of it.
    fn not_reenrolled(&self, member: Id, failed: Failed) -> ApiError {
        let failed = Failed {
            member: Some(member),
            ..failed
        };
        self.failed(Authentication::Reenrolled, failed)
    }

    /// How far the re-enrollment of the browser that shows `secret` is.
    pub(crate) async fn reenrollment(
        &self,
        secret: &SessionSecret,
    ) -> Result<Reenrollment, ApiError> {
        // Not in the middle of a step, which a page that was loaded again would take for the one before it.
        let _alone = self.0.coming_back.lock().await;
        let (held, _) = self.reenrollment_of(secret)?;
        self.reenrollment_state(held).await
    }

    async fn reenrollment_state(&self, held: Held) -> Result<Reenrollment, ApiError> {
        let member = held.member;
        let named = {
            let known = self.known().await?;
            let row = known.members.iter().find(|row| row.id == member);
            row.map(|row| (row.name.clone(), row.language))
        };
        let (name, language) = named.ok_or(ApiError::SetupSessionEnded)?;
        let step = match self.on_attempt(held, |attempt| attempt.due())? {
            Due::Passphrase => ReenrollmentStep::Passphrase,
            Due::Passkey => ReenrollmentStep::Passkey,
            Due::Destination => {
                let stored = self.stored_destination(member).await?;
                ReenrollmentStep::Destination(ReenrollmentDestination {
                    stored: stored.map(own_destination),
                    server: self.server_of_admin().await?,
                })
            }
            Due::Keep => ReenrollmentStep::Keep(self.choice_of(member).await?),
            Due::Done => ReenrollmentStep::Done,
        };
        let now = self.now();
        let left = self.state().reenrolling.redemption.left(held.session, now);
        Ok(Reenrollment {
            name,
            language,
            seconds_left: seconds(left.ok_or(ApiError::SetupSessionEnded)?),
            step,
        })
    }

    /// Where `member` is alerted.
    async fn stored_destination(&self, member: Id) -> Result<Option<PushDestinationRow>, ApiError> {
        let read = self
            .core_db()?
            .passkeys(|tables| tables.push_destinations());
        let mut rows = read
            .await
            .map_err(|_| ApiError::StorageUnavailable)?
            .into_iter();
        let own = AlertRecipient::Member(member);
        Ok(rows.find(|row| row.recipient == own && !row.is_second))
    }

    async fn choice_of(&self, member: Id) -> Result<ReenrollmentChoice, ApiError> {
        let read = self
            .core_db()?
            .passkeys(move |tables| ways_to_keep(tables, member));
        let (passkeys, devices) = read.await.map_err(|_| ApiError::StorageUnavailable)?;
        let now = self.now();
        let state = self.state();
        let devices = devices
            .into_iter()
            .map(|row| listed(&row, &state.sessions, now, None));
        Ok(ReenrollmentChoice {
            passkeys: passkeys.into_iter().map(own_passkey).collect(),
            devices: devices.collect(),
        })
    }

    /// Looks at the passphrase that was typed in the browser that shows `secret`. Each wrong one has its entry, and the last
    /// of them ends the re-enrollment.
    pub(crate) async fn prove_reenrollment(
        &self,
        shown: &SessionSecret,
        typed: TypedPassphrase,
    ) -> Result<Reenrollment, ApiError> {
        let _alone = self.0.coming_back.lock().await;
        let held = self.reenrollment_at(shown, Due::Passphrase)?;
        let passphrase =
            secret(WipedText::new(typed.passphrase)).map_err(|refused| match refused {
                ApiError::PassphraseTooLong => ApiError::PassphraseRefused,
                other => other,
            })?;
        let factor = FirstFactor::by_token(held.member, held.id);
        // Held until it is stored that the passphrase was right, so that it is the same until then.
        let in_flight = self.opens_key_of(held.member, factor, passphrase).await;
        let _in_flight = match in_flight {
            Ok(in_flight) => in_flight,
            Err(refused) => {
                let is_wrong = matches!(
                    refused,
                    NotOpened::Passphrase(UnlockRefused::WrongPassphrase)
                );
                let failed = match refused {
                    NotOpened::Passphrase(refused) => self.not_opened(refused),
                    NotOpened::Household(failed) => failed,
                };
                let has_more = !is_wrong
                    || self.on_attempt(held, |attempt| {
                        attempt.tries_left = attempt.tries_left.saturating_sub(1);
                        attempt.tries_left > 0
                    })?;
                let told = if has_more {
                    failed.told
                } else {
                    self.state().reenrolling.end_of(held.member);
                    ApiError::PassphraseTriesUsed
                };
                return Err(self.not_reenrolled(held.member, Failed { told, ..failed }));
            }
        };
        self.on_attempt(held, |attempt| attempt.is_proven = true)?;
        self.reenrollment_state(held).await
    }

    /// Begins the passkey, for the browser that shows `secret`. The one it made before is over.
    pub(crate) async fn begin_reenrollment_passkey(
        &self,
        secret: &SessionSecret,
    ) -> Result<ReenrollmentPasskey, ApiError> {
        let _alone = self.0.coming_back.lock().await;
        let (held, due) = self.reenrollment_of(secret)?;
        if matches!(due, Due::Passphrase | Due::Done) {
            return Err(ApiError::NotFound);
        }
        // Before the browser makes a passkey that would then not be stored.
        self.may_be_recorded().await.map_err(|failed| failed.told)?;
        let (begun, prompt) = self.new_registration(held.member, None).await?;
        self.on_attempt(held, |attempt| {
            attempt.registering = Some(begun);
            attempt.made = None;
        })?;
        Ok(ReenrollmentPasskey {
            asked: AnotherPasskey {
                registration: ByteString(prompt.id.to_vec()),
                challenge: ByteString(prompt.challenge.as_bytes().to_vec()),
                rp_id: prompt.rp_id,
                user_handle: ByteString(prompt.user_handle.to_vec()),
                algorithms: passkey_algorithms(),
                held: prompt.held.into_iter().map(ByteString).collect(),
                timeout_seconds: timeout_seconds(),
            },
            device: held.id,
        })
    }

    /// Takes the passkey and the key of the browser that shows `secret`. Nothing is stored yet.
    pub(crate) async fn take_reenrollment_passkey(
        &self,
        secret: &SessionSecret,
        made: MadePasskey,
    ) -> Result<Reenrollment, ApiError> {
        let _alone = self.0.coming_back.lock().await;
        let held = self.reenrollment_at(secret, Due::Passkey)?;
        let looked = self.look_at_new_passkey(held, &made).await;
        let made = looked.map_err(|failed| self.not_reenrolled(held.member, failed))?;
        self.on_attempt(held, |attempt| attempt.made = Some(made))?;
        self.reenrollment_state(held).await
    }

    async fn look_at_new_passkey(
        &self,
        held: Held,
        made: &MadePasskey,
    ) -> Result<MadeHere, Failed> {
        let expired = || Failed::new(ApiError::RegistrationExpired);
        let registration = registration_of(made).map_err(Failed::new)?;
        let begun = self.on_attempt(held, |attempt| {
            attempt.registering.take_if(|one| one.id == registration)
        });
        let begun = begun.map_err(Failed::new)?.ok_or_else(expired)?;
        if is_over(millis(begun.begun), millis(self.now())) {
            return Err(expired());
        }
        let party = self.relying_party().await.map_err(Failed::new)?;
        let refused = |why| Failed::by(why, None, ApiError::RegistrationRefused);
        let brought = Registration {
            client_data: &made.client_data.0,
            attestation_object: &made.attestation_object.0,
        };
        let passkey = party.verify_registration(&begun.challenge, begun.user_handle, brought);
        let passkey = passkey.map_err(refused)?;
        let known = self.known().await.map_err(Failed::new)?;
        if known.credentials.contains(&passkey.credential_id) {
            return Err(refused(Refusal::KnownCredential));
        }
        drop(known);
        let (key, proof) = (&made.device_key.0, &made.device_proof.0);
        let key = device::new_key(&registration, key, proof);
        let key = key.ok_or_else(|| Failed::new(ApiError::DeviceRefused))?;
        let at = self.moment().await.map_err(Failed::new)?;
        Ok(MadeHere {
            passkey: PasskeyRow {
                member: held.member,
                user_handle: begun.user_handle,
                credential_id: passkey.credential_id,
                public_key: passkey.key.as_cose().to_vec(),
                sign_count: passkey.sign_count,
                backup_eligible: passkey.backup_eligible,
                backed_up: passkey.backed_up,
                registered_at: at,
                signed_in_at: None,
            },
            device: DeviceRow {
                id: held.id,
                member: held.member,
                public_key: *key.as_bytes(),
                registered_at: at.wall,
                signed_in_at: None,
            },
        })
    }

    /// Has a test sent to where the member is alerted, or to where they want to be.
    pub(crate) async fn test_reenrollment_destination(
        &self,
        secret: &SessionSecret,
        asked: ReenrollmentTest,
    ) -> Result<Reenrollment, ApiError> {
        let _alone = self.0.coming_back.lock().await;
        let held = self.reenrollment_at(secret, Due::Destination)?;
        let row: PushDestinationRow = match asked {
            ReenrollmentTest::Stored => {
                let stored = self.stored_destination(held.member).await?;
                stored.ok_or(ApiError::NotFound)?
            }
            ReenrollmentTest::Another(given) => {
                destination_of(AlertRecipient::Member(held.member), &given).into()
            }
        };
        self.on_attempt(held, |attempt| attempt.tested = Some(row.clone()))?;
        let tested = self.destinations().test(row.into()).await;
        tested.map_err(told_of)?;
        self.reenrollment_state(held).await
    }

    /// Takes the reference of that test. Nothing is stored of the destination yet.
    pub(crate) async fn confirm_reenrollment_destination(
        &self,
        secret: &SessionSecret,
        typed: &TypedReference,
    ) -> Result<Reenrollment, ApiError> {
        let _alone = self.0.coming_back.lock().await;
        let held = self.reenrollment_at(secret, Due::Destination)?;
        let recipient = AlertRecipient::Member(held.member);
        let row = self
            .destinations()
            .confirm_unstored(recipient, false, &typed.reference)
            .map_err(told_of)?;
        let place = |row: &PushDestinationRow| (row.host.clone(), row.port, row.topic.clone());
        self.on_attempt(held, |attempt| {
            // The test of somebody in a session of the same member took the place of this one.
            if attempt.tested.take().map(|one| place(&one)) != Some(place(&row)) {
                return Err(ApiError::PushTestOver);
            }
            attempt.confirmed = Some(row);
            Ok(())
        })??;
        self.reenrollment_state(held).await
    }

    /// Ends the re-enrollment of the browser that shows `secret`, with what of the member is to stay (the module
    /// documentation). A browser that had no answer is told so when it asks again. Whoever calls it has it run to its end.
    pub(crate) async fn complete_reenrollment(
        &self,
        secret: &SessionSecret,
        kept: KeptWaysIn,
    ) -> Result<Reenrollment, ApiError> {
        let _alone = self.0.coming_back.lock().await;
        let (held, due) = self.reenrollment_of(secret)?;
        match due {
            Due::Done => {}
            Due::Keep => {
                let stored = self.store_reenrollment(held, kept).await;
                stored.map_err(|failed| self.not_reenrolled(held.member, failed))?;
            }
            Due::Passphrase | Due::Passkey | Due::Destination => return Err(ApiError::NotFound),
        }
        self.reenrollment_state(held).await
    }

    async fn store_reenrollment(&self, held: Held, kept: KeptWaysIn) -> Result<(), Failed> {
        let member = held.member;
        self.may_be_recorded().await?;
        let whole = self.on_attempt(held, |attempt| {
            attempt.made.clone().zip(attempt.confirmed.clone())
        });
        let whole = whole.map_err(Failed::new)?;
        let (made, destination) = whole.ok_or_else(|| Failed::new(ApiError::NotFound))?;
        let done = self.0.trail.made(Event::Authentication {
            member: Some(member),
            how: Authentication::Reenrolled,
            outcome: AuditOutcome::Done,
        });
        let owed = done.map_err(|_| Failed::new(ApiError::NotRecorded))?;
        let core_db = self.core_db().map_err(Failed::new)?;
        let mut known = self.known().await.map_err(Failed::new)?;
        let (access, entry) = (self.clone(), owed.clone());
        let locked = Arc::new(Mutex::new(None));
        let lock = Arc::clone(&locked);
        // Each refusal comes before the first thing that is written: what it gives is committed.
        let stored = core_db.transaction(move |tables, at| {
            if access.on_attempt(held, |attempt| attempt.due()) != Ok(Due::Keep) {
                return Ok(Stored::Ended);
            }
            if let Err(refused) = may_come_back(tables, member)? {
                return Ok(Stored::Refused(refused));
            }
            // The server may have been taken off the list of the private ones since the test.
            if let Err(refused) = push::check(&destination, &tables.private_destinations()?) {
                return Ok(Stored::Destination(told_of_destination(refused)));
            }
            let passkey = PasskeyRow {
                registered_at: tables.moment(at)?,
                ..made.passkey.clone()
            };
            let refused = |why| Failed::by(why, None, ApiError::RegistrationRefused);
            let passkeys = tables.passkeys()?;
            let is_known = passkeys
                .iter()
                .any(|row| is_apart(row, &passkey) || row.credential_id == passkey.credential_id);
            if is_known {
                return Ok(Stored::Made(refused(Refusal::KnownCredential)));
            }
            let is_paired = |row: &DeviceRow| row.public_key == made.device.public_key;
            if tables.devices()?.iter().any(is_paired) {
                return Ok(Stored::Made(Failed::new(ApiError::DeviceRefused)));
            }
            let new = (&passkey, &made.device);
            let Some((revoked_passkeys, revoked_devices)) =
                replace_ways_in(tables, member, &kept, new)?
            else {
                return Ok(Stored::Kept);
            };
            let confirmed = PushDestinationRow {
                confirmed_at: at,
                failing_since: None,
                ..destination
            };
            former::replaced(tables, &confirmed, at)?;
            tables.set_push_destination(&confirmed)?;
            // Somebody else may have had a session of theirs, and have marked what tells of it.
            tables.forget_alerts_seen(AlertRecipient::Member(member))?;
            let counts = ways_in(tables, member)?;
            let told = AdultsAlert::MemberReenrolled {
                member,
                revoked_passkeys,
                revoked_devices,
                passkeys: counts.passkeys,
                devices: counts.devices,
                at,
            };
            queue::raise(tables, &told.into(), 1, at)?;
            keep_entry(tables, &entry)?;
            let known = Known::read(tables)?;
            // Last, when nothing but the commit can fail. No job comes between this and the commit.
            if access
                .on_attempt(held, |attempt| attempt.is_done = true)
                .is_err()
            {
                // Its time ended, or root ended it, as the lines above ran.
                return Err(vilicus_storage::Error::Io(std::io::Error::other(
                    "the re-enrollment ended meanwhile",
                )));
            }
            access.end_sessions_of(member);
            *lock.lock().unwrap_or_else(PoisonError::into_inner) =
                access.household().begin_to_lock(member);
            Ok(Stored::Done(Box::new(known)))
        });
        let stored = stored.await;
        // Whatever became of the commit: who was locked has the end of their window stored.
        let closing = locked.lock().unwrap_or_else(PoisonError::into_inner).take();
        let ended = self.stored_as(held, &mut known, stored);
        drop(known);
        if ended.is_ok() {
            self.account_changed(member);
        }
        if ended.is_ok() || closing.is_some() {
            self.member_list_changed();
        }
        if let Some(closing) = closing {
            let how = Authentication::WindowEnded;
            self.household().finish_locking(closing, how).await;
        }
        ended?;
        log::line(format_args!(
            "member {member} was enrolled again, with another passkey and browser. `{REENROLL_COMMAND}` goes on as root: \
             they sign in there only once it checked that they do"
        ));
        record_owed(&self.0.trail, core_db, &owed).await;
        Ok(())
    }

    /// Has the memory be as `stored` left the file.
    fn stored_as(
        &self,
        held: Held,
        known: &mut Known,
        stored: Result<Stored, CoreDbError>,
    ) -> Result<(), Failed> {
        // One that ended meanwhile has nothing to go back to.
        let back_to = |to: fn(&mut Attempt)| {
            let _ = self.on_attempt(held, to);
        };
        match stored {
            Ok(Stored::Done(now)) => {
                *known = *now;
                Ok(())
            }
            Ok(Stored::Refused(refused)) => {
                self.state().reenrolling.end_of(held.member);
                Err(refused.failed(ApiError::SetupSessionEnded))
            }
            Ok(Stored::Ended) => Err(Failed::new(ApiError::SetupSessionEnded)),
            Ok(Stored::Destination(told)) => {
                back_to(|attempt| attempt.confirmed = None);
                Err(Failed::new(told))
            }
            Ok(Stored::Made(failed)) => {
                back_to(|attempt| attempt.made = None);
                Err(failed)
            }
            Ok(Stored::Kept) => Err(Failed::new(ApiError::NotFound)),
            Err(error) => {
                let mut state = self.state();
                let attempt = state.reenrolling.attempt.as_ref();
                // The sessions may have ended for it: it is begun anew, and says nothing of what was not stored.
                if attempt.is_some_and(|one| one.id == held.id && one.is_done) {
                    state.reenrolling.end();
                }
                drop(state);
                Err(error.into())
            }
        }
    }
}

#[cfg(test)]
impl Reenrolling {
    /// Whether nothing of one is kept in memory.
    pub(super) fn is_none_for_tests(&self) -> bool {
        self.attempt.is_none()
    }
}
