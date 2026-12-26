//! What an instance needs once it has its administrator (FR-4, FR-5; D101, D106, D190; Story 8.4).
//!
//! # The order
//!
//! The admin recovery code, the out-of-browser destination, the backup secret. What is done is in `core.db`
//! ([`open_step`]), so a step is open until it is done whole, whatever is lost meanwhile, and none is left out.
//!
//! After a recovery the destination is confirmed once more, by a test of the one there is or of another (D196): it may be
//! on the device that was lost. That step takes nothing from the administrator, whose alerts go where they went meanwhile,
//! since the server there can be away for days. It is the last one, so that it holds up no other.
//!
//! # The code, and who the administrator is
//!
//! A Gateway that was taken over as the passkey was made could have stored one of its own. So root has the Gateway
//! started again and then has the Core end every session ([`Access::begin_to_finish`]). A session that is opened from
//! then on shows a number, which root types at the host ([`Access::admin_code`]): it says that the browser the operator
//! sits at is signed in, and not that somebody is. Only then there is a code, which goes to root and to no browser, and
//! its hash is stored once groups of it were typed back ([`Access::keep_admin_code`]).
//!
//! The number, the code and the backup secret are in memory alone until then: a restart of the Core ends the try.
//!
//! # The backup secret
//!
//! It is told once, to the session that asked, and what is stored is the public key, once groups of it were typed back.
//! One that was shown and not confirmed goes for another.

use vilicus_crypto::{
    AdminCodeHash, BackupPublicKey, ConfirmedSecret, NewSecret, RETYPED_GROUPS, SecretKind,
    ShownAdminCode, ShownBackupSecret, admit_derivation, derive_new_backup_public_key,
};
use vilicus_proto::admin::{AdministratorStatus, OpenStep, PasskeyStatus};
use vilicus_proto::client::{
    DestinationNext, PushDestination, RetypedGroups, ServerStep, SetupStep, ShownSecret,
    TypedReference,
};
use vilicus_proto::value::Cbor;
use vilicus_proto::wire::{self, DecodeError, Fields, Wire};
use vilicus_storage::{PushDestinationRow, WipedText};

use super::*;
use crate::audit::Audited;
use crate::core_db::record_owed;
use crate::passkeys::step_up::{Done, NotDone};
use crate::push::destinations::NewDestination;
use crate::push::receipt::NotConfirmed;
use crate::push::{self, DestinationRefused};
use crate::unlock::current_cost;

/// The steps in the audit log.
const DESTINATION: ActionName = ActionName::from_static("administrator.destination");
const BACKUP_SECRET: ActionName = ActionName::from_static("backup.secret");

/// The number of a session has as many digits.
const NUMBER_DIGITS: usize = 6;
const NUMBERS: u32 = 1_000_000;

/// Why root does not finish the setup now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CannotFinish {
    /// `core.db` could not be read or written.
    Unavailable,
    /// The instance has no administrator yet.
    NoAdministrator,
    /// The administrator has their recovery code.
    HasCode,
    /// Root did not begin, or the Core was started again or the administrator came back since.
    NotBegun,
    /// No session has that number.
    OtherNumber,
    /// What was typed is not what the code has there. It still waits.
    NotCopied,
    /// The host gave no code, or could not make its hash.
    NoCode,
}

impl From<ApiError> for CannotFinish {
    fn from(_: ApiError) -> Self {
        Self::Unavailable
    }
}

/// The change of where the administrator is alerted. It has the test sent there, and nothing changes before that arrived.
struct ChangeDestination(PushDestination);

impl Wire for ChangeDestination {
    fn to_cbor(&self) -> Cbor {
        self.0.to_cbor()
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        PushDestination::from_cbor(value).map(Self)
    }
}

impl StepUpAction for ChangeDestination {
    const NAME: ActionName = ActionName::from_static("administrator.change_destination");
    type Context = Destinations;

    fn run(self, _: Id, destinations: Destinations) -> Done<'static> {
        Box::pin(async move {
            let sent = destinations.test(destination_of(&self.0));
            sent.await.map_err(|_| NotDone)
        })
    }
}

/// The replacement of the admin recovery code (Story 8.5, AC6). It opens the step of the code again, which root
/// finishes at the host: neither can do it alone. The code there is stays good until the next one is written down.
struct ReplaceCode;

impl Wire for ReplaceCode {
    fn to_cbor(&self) -> Cbor {
        wire::record([])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        Fields::open(value, "ReplaceCode")?.finish()?;
        Ok(Self)
    }
}

impl StepUpAction for ReplaceCode {
    const NAME: ActionName = ActionName::from_static("administrator.replace_code");
    type Context = Access;

    fn run(self, member: Id, access: Access) -> Done<'static> {
        Box::pin(async move { access.replace_code(member).await.map_err(|_| NotDone) })
    }
}

fn destination_of(given: &PushDestination) -> NewDestination {
    NewDestination {
        recipient: AlertRecipient::InstanceAdmin,
        is_second: false,
        host: given.host.clone(),
        port: given.port,
        topic: given.topic.clone(),
        token: given.token.clone().map(WipedText::new),
        language: given.language,
    }
}

/// What the administrator is told of a test that did not go, or of a reference that confirms nothing.
fn told_of(why: NotConfirmed) -> ApiError {
    match why {
        NotConfirmed::Destination(refused) => told_of_destination(refused),
        NotConfirmed::TooMany => ApiError::PushTooMany,
        NotConfirmed::NotSent => ApiError::PushNotSent,
        NotConfirmed::NoTest => ApiError::PushTestOver,
        NotConfirmed::WrongReference => ApiError::PushReferenceRefused,
        NotConfirmed::NotStored => ApiError::StorageUnavailable,
    }
}

fn told_of_destination(refused: DestinationRefused) -> ApiError {
    match refused {
        DestinationRefused::Host | DestinationRefused::Port => ApiError::PushHostRefused,
        DestinationRefused::Topic => ApiError::PushTopicRefused,
        DestinationRefused::Token => ApiError::PushTokenRefused,
        DestinationRefused::Guessable => ApiError::PushTopicGuessable,
    }
}

/// What waits for a person, until the setup is finished.
#[derive(Default)]
pub(super) struct Finishing {
    /// The number of each session that asked, once root began.
    numbers: Option<Vec<(SessionHandle, String)>>,
    /// When the administrator whom root checks came back, if they did.
    recovered_at: Option<UtcMillis>,
    code: Option<ShownAdminCode>,
    backup: Option<(SessionHandle, ShownBackupSecret)>,
}

impl Finishing {
    /// Forgets what waits in the sessions that `lasts` does not hold for.
    pub(super) fn keep_of(&mut self, lasts: impl Fn(&SessionHandle) -> bool) {
        if let Some(numbers) = &mut self.numbers {
            numbers.retain(|(session, _)| lasts(session));
        }
        self.backup = self.backup.take().filter(|(session, _)| lasts(session));
    }

    /// The number of `session`, once root began.
    fn number_of(&mut self, session: SessionHandle) -> Result<Option<String>, CryptoError> {
        let Some(numbers) = &mut self.numbers else {
            return Ok(None);
        };
        if let Some((_, number)) = numbers.iter().find(|(of, _)| *of == session) {
            return Ok(Some(number.clone()));
        }
        loop {
            let mut drawn = [0; size_of::<u32>()];
            os_random(&mut drawn)?;
            let number = u32::from_be_bytes(drawn) % NUMBERS;
            let number = format!("{number:0NUMBER_DIGITS$}");
            // Two sessions never show the same.
            if numbers.iter().all(|(_, other)| *other != number) {
                numbers.push((session, number.clone()));
                return Ok(Some(number));
            }
        }
    }
}

/// Whether root did not look yet at who `administrator` is: there is no code of theirs, or they came back with it.
pub(crate) fn is_unchecked(administrator: &AdministratorRow) -> bool {
    administrator.recovery_code.is_none() || administrator.recovered_at.is_some()
}

/// What the setup of the instance of `administrator` waits for.
pub(crate) fn open_step(administrator: &AdministratorRow) -> Option<OpenStep> {
    if is_unchecked(administrator) || administrator.replacing_at.is_some() {
        Some(OpenStep::RecoveryCode)
    } else if administrator.destination_at.is_none() {
        Some(OpenStep::Destination)
    } else if administrator.backup_key.is_none() {
        Some(OpenStep::BackupSecret)
    } else if administrator.destination_again_at.is_some() {
        Some(OpenStep::DestinationAgain)
    } else {
        None
    }
}

/// Whether `administrator` has a code that is not being replaced already.
fn can_replace(administrator: &AdministratorRow) -> bool {
    open_step(administrator) != Some(OpenStep::RecoveryCode)
}

/// A new secret as it is told, once, and what waits for its groups.
fn told<K: SecretKind>() -> Result<(ShownSecret, vilicus_crypto::ShownSecret<K>), CryptoError> {
    let (shown, text) = NewSecret::<K>::generate()?.show(<[u8]>::to_vec)?;
    let groups = shown.asked_groups().into_iter();
    let told = ShownSecret {
        secret: text.into_iter().map(char::from).collect(),
        groups: groups
            .filter_map(|group| u16::try_from(group).ok())
            .collect(),
    };
    Ok((told, shown))
}

/// `shown`, whose asked groups `typed` has, or `shown` again.
fn confirmed<K: SecretKind>(
    shown: vilicus_crypto::ShownSecret<K>,
    typed: &RetypedGroups,
) -> Result<ConfirmedSecret<K>, vilicus_crypto::ShownSecret<K>> {
    let groups: Vec<&str> = typed.groups.iter().map(String::as_str).collect();
    match <[&str; RETYPED_GROUPS]>::try_from(groups) {
        Ok(groups) => shown.confirm(groups).map_err(|refused| refused.shown),
        Err(_) => Err(shown),
    }
}

impl Access {
    /// Who is logged in with `session`, and what the setup waits for if it is the administrator.
    pub(super) async fn state_in(
        &self,
        session: SessionHandle,
        member: Id,
    ) -> Result<SessionState, ApiError> {
        let step = {
            let known = self.known().await?;
            let own = known.administrator.as_ref();
            let own = own.filter(|own| own.member == member);
            own.map(|own| (open_step(own), own.recovery_code.is_some()))
        };
        let setup = match step {
            None => None,
            Some((Some(OpenStep::RecoveryCode), has_code)) => {
                let number = self.state().finishing.number_of(session);
                let number = number.map_err(|_| ApiError::StorageUnavailable)?;
                Some(SetupStep::Server(ServerStep { number, has_code }))
            }
            Some((Some(OpenStep::Destination), _)) => Some(SetupStep::Destination),
            Some((Some(OpenStep::BackupSecret), _)) => Some(SetupStep::BackupSecret),
            Some((Some(OpenStep::DestinationAgain), _)) => Some(SetupStep::DestinationAgain),
            Some((None, _)) => Some(SetupStep::FirstMember),
        };
        Ok(SessionState {
            setup,
            ..state_of(member)
        })
    }

    /// True while root did not confirm that the first administrator is the operator, which has them make their recovery
    /// code; `None` otherwise, and when it cannot be told. It is told to anybody, so it says nothing of a recovery, or of a
    /// code that is replaced: there may be a household then, whose members sign in as ever.
    pub(crate) async fn is_unconfirmed(&self) -> Option<bool> {
        let known = self.known().await.ok()?;
        let has_no_code = known.administrator.as_ref()?.recovery_code.is_none();
        has_no_code.then_some(true)
    }

    /// How the administrator stands, for root; `None` before there is one.
    pub(crate) async fn administrator(&self) -> Result<Option<AdministratorStatus>, ApiError> {
        let read = self.core_db()?.passkeys(|tables| {
            let administrator = tables.administrator()?;
            let others = (tables.passkeys()?, tables.instance_name()?);
            Ok(administrator.zip(Some(others)))
        });
        let read = read.await.map_err(|_| ApiError::StorageUnavailable)?;
        let read_at = self.0.clocks.read();
        let now = read_at.wall;
        let token = self.state().redemption.status(read_at.monotonic);
        Ok(
            read.map(|(administrator, (passkeys, name))| AdministratorStatus {
                made_at: administrator.made_at,
                now,
                name,
                open: open_step(&administrator),
                passkeys: passkeys
                    .into_iter()
                    .filter(|passkey| passkey.member == administrator.member)
                    .map(|passkey| PasskeyStatus {
                        registered_at: passkey.registered_at,
                        signed_in_at: passkey.signed_in_at,
                    })
                    .collect(),
                recovered_at: administrator.recovered_at,
                replacing_at: administrator.replacing_at,
                destination_again_at: administrator.destination_again_at,
                token,
            }),
        )
    }

    /// Root began to finish the setup, and had the Gateway started again before: whoever is signed in, and whoever is
    /// about to be, signs in again. A code that was shown before is over, and so is an admin token with what a browser
    /// has of it: nobody stores another passkey beside the one that root checks now.
    pub(crate) async fn begin_to_finish(&self) -> Result<(), CannotFinish> {
        // Held to the end: the code is not stored meanwhile.
        let known = self.known().await?;
        let administrator = known.administrator.as_ref();
        let administrator = administrator.ok_or(CannotFinish::NoAdministrator)?;
        if open_step(administrator) != Some(OpenStep::RecoveryCode) {
            return Err(CannotFinish::HasCode);
        }
        let now = self.now();
        let mut state = self.state();
        state.endings += 1;
        state.registering.clear();
        state.sessions.end_all(|_| true);
        state.forget_ended(now);
        state.redemption.end();
        state.finishing = Finishing {
            numbers: Some(Vec::new()),
            recovered_at: administrator.recovered_at,
            ..Finishing::default()
        };
        Ok(())
    }

    /// A new admin recovery code, for root, who typed the `number` that the browser of the operator shows. Nothing is
    /// stored of it yet.
    pub(crate) fn admin_code(&self, number: &str) -> Result<ShownSecret, CannotFinish> {
        let now = self.now();
        let mut state = self.state();
        // Those that ended by themselves say nothing any more.
        state.forget_ended(now);
        let numbers = state.finishing.numbers.as_ref();
        let mut numbers = numbers.ok_or(CannotFinish::NotBegun)?.iter();
        if !numbers.any(|(_, shown)| shown == number) {
            return Err(CannotFinish::OtherNumber);
        }
        // The one before gives its place in the key memory back first.
        state.finishing.code = None;
        let (told, shown) = told().map_err(|_| CannotFinish::NoCode)?;
        state.finishing.code = Some(shown);
        Ok(told)
    }

    /// Stores the hash of the code that root was shown, whose asked groups `typed` has, with the entry `owed`. It is that
    /// of the administrator whom root checked: not of one who came back while the hash was made.
    pub(crate) async fn keep_admin_code(
        &self,
        typed: &RetypedGroups,
        owed: OwedEntry,
    ) -> Result<(), CannotFinish> {
        let (shown, checked) = {
            let finishing = &mut self.state().finishing;
            (finishing.code.take(), finishing.recovered_at)
        };
        let code = match confirmed(shown.ok_or(CannotFinish::NotBegun)?, typed) {
            Ok(code) => code,
            Err(shown) => {
                self.state().finishing.code.get_or_insert(shown);
                return Err(CannotFinish::NotCopied);
            }
        };
        let cost = current_cost().map_err(|_| CannotFinish::NoCode)?;
        let admission = admit_derivation(&cost, tokio::time::sleep);
        let hash = self.0.pool.derive(admission, move |permit| {
            AdminCodeHash::of_new(permit, &cost, &code)
        });
        let hash = match hash.await {
            Ok(Ok(hash)) => hash.to_bytes(),
            _ => return Err(CannotFinish::NoCode),
        };
        let at = self.0.clocks.read().wall;
        let access = self.clone();
        let kept = self.does_step(OpenStep::RecoveryCode, owed, move |tables| {
            let now = tables.administrator()?.and_then(|own| own.recovered_at);
            if now != checked {
                return Ok(false);
            }
            tables.set_recovery_code(&hash, at)?;
            // A token that the code before gave is over with it.
            access.state().redemption.end();
            Ok(true)
        });
        if !kept.await? {
            return Err(CannotFinish::NotBegun);
        }
        self.state().finishing.numbers = None;
        Ok(())
    }

    /// Asks the administrator in the session `by` was let into to confirm that their recovery code is replaced.
    pub(crate) async fn begin_to_replace_code(
        &self,
        by: &Admitted,
    ) -> Result<StepUpPrompt, ApiError> {
        let can_be = {
            let known = self.known().await?;
            let own = known.administrator.as_ref();
            own.filter(|own| own.member == by.member)
                .is_some_and(can_replace)
        };
        if !can_be {
            return Err(ApiError::NotFound);
        }
        self.begin_step_up(by, ReplaceCode, self.clone()).await
    }

    /// Opens the step of the code again, for `member`, and has every adult told, in one transaction.
    async fn replace_code(&self, member: Id) -> Result<(), ApiError> {
        let at = self.0.clocks.read().wall;
        let mut known = self.known().await?;
        let opened = self.core_db()?.passkeys(move |tables| {
            let own = tables.administrator()?.filter(|own| own.member == member);
            // They may have come back meanwhile, or asked for it twice.
            if !own.as_ref().is_some_and(can_replace) {
                return Ok(None);
            }
            tables.replace_recovery_code(at)?;
            let alert = Alert::from(AdultsAlert::AdminCodeReplacing { at });
            queue::raise(tables, &alert, 1, at)?;
            tables.administrator()
        });
        let opened = opened.await.map_err(|_| ApiError::StorageUnavailable)?;
        known.administrator = Some(opened.ok_or(ApiError::NotFound)?);
        Ok(())
    }

    /// Has `change` do the step `due` of the administrator, with the entry `owed`, in one transaction. False when it is
    /// not the open one, or when `change` changed nothing and says so.
    pub(super) async fn does_step(
        &self,
        due: OpenStep,
        owed: OwedEntry,
        change: impl FnOnce(&CoreTables<'_>) -> Result<bool, vilicus_storage::Error> + Send + 'static,
    ) -> Result<bool, ApiError> {
        let mut known = self.known().await?;
        let done = self.core_db()?.passkeys(move |tables| {
            let administrator = tables.administrator()?;
            if administrator.as_ref().and_then(open_step) != Some(due) {
                return Ok(None);
            }
            if !change(tables)? {
                return Ok(None);
            }
            keep_entry(tables, &owed)?;
            tables.administrator()
        });
        let done = done.await.map_err(|_| ApiError::StorageUnavailable)?;
        let is_done = done.is_some();
        if is_done {
            known.administrator = done;
        }
        Ok(is_done)
    }

    /// Whether `due` is what the setup waits for, and `member` its administrator. To anybody else, and at any other
    /// time, there is no such step.
    async fn is_due(&self, member: Id, due: OpenStep) -> Result<(), ApiError> {
        let known = self.known().await?;
        let own = known.administrator.as_ref();
        let own = own.filter(|own| own.member == member);
        let is_due = own.and_then(open_step) == Some(due);
        is_due.then_some(()).ok_or(ApiError::NotFound)
    }

    /// The entry of the step `action` of `member` with `parameters`, once the audit log has room for it.
    pub(super) async fn entry_of_step(
        &self,
        member: Id,
        action: ActionName,
        parameters: &impl Wire,
    ) -> Result<OwedEntry, ApiError> {
        self.may_be_recorded().await.map_err(|failed| failed.told)?;
        let audited = Audited::new(action, Tier::HumanOnly, parameters);
        let audited = audited.map_err(|_| ApiError::NotRecorded)?;
        let step = Event::SetupStep {
            member: Some(member),
            audited: &audited,
            outcome: AuditOutcome::Done,
        };
        self.0.trail.made(step).map_err(|_| ApiError::NotRecorded)
    }

    /// Has a test sent to `given`, for the administrator in the session `by` was let into. Where they have a
    /// destination already, they confirm the change first, and the test goes as they do (AC7).
    pub(crate) async fn test_destination(
        &self,
        by: &Admitted,
        given: PushDestination,
    ) -> Result<DestinationNext, ApiError> {
        let is_first = self.has_no_destination(by.member).await?;
        let destinations = self.destinations();
        let new = destination_of(&given);
        if is_first {
            destinations.test(new).await.map_err(told_of)?;
            return Ok(DestinationNext::Typed);
        }
        // What would not be sent to is not asked about either.
        let named = self
            .core_db()?
            .passkeys(|tables| tables.private_destinations());
        let named = named.await.map_err(|_| ApiError::StorageUnavailable)?;
        push::check(&new.into(), &named).map_err(told_of_destination)?;
        let prompt = self.begin_step_up(by, ChangeDestination(given), destinations.clone());
        prompt.await.map(DestinationNext::Confirmed)
    }

    /// Has a test sent to where the administrator in the session `by` was let into is alerted, once they came back. It
    /// changes nothing, so nothing is confirmed before it.
    pub(crate) async fn test_destination_again(
        &self,
        by: &Admitted,
    ) -> Result<DestinationNext, ApiError> {
        self.is_due(by.member, OpenStep::DestinationAgain).await?;
        let read = self
            .core_db()?
            .passkeys(|tables| tables.push_destinations());
        let found = read.await.map_err(|_| ApiError::StorageUnavailable)?;
        let is_theirs = |row: &PushDestinationRow| {
            row.recipient == AlertRecipient::InstanceAdmin && !row.is_second
        };
        let theirs = found.into_iter().find(is_theirs);
        let theirs = theirs.ok_or(ApiError::NotFound)?;
        let sent = self.destinations().test(theirs.into());
        sent.await.map_err(told_of)?;
        Ok(DestinationNext::Typed)
    }

    /// Keeps the destination whose test shows what the administrator `typed`, in place of the one they had, with its
    /// entry and the step of the setup: all of it, or nothing.
    pub(crate) async fn keep_destination(
        &self,
        by: &Admitted,
        typed: &TypedReference,
    ) -> Result<SessionState, ApiError> {
        let member = by.member;
        self.has_no_destination(member).await?;
        let owed = self.entry_of_step(member, DESTINATION, &member).await?;
        let (at, entry) = (self.0.clocks.read().wall, owed.clone());
        let along = Box::new(move |tables: &CoreTables<'_>| {
            tables.set_destination_confirmed(at)?;
            keep_entry(tables, &entry)
        });
        let destinations = self.destinations();
        let admin = AlertRecipient::InstanceAdmin;
        let kept = destinations.confirm_with(admin, false, &typed.reference, along);
        kept.await.map_err(told_of)?;
        // The step is done, and is read again.
        *self.0.known.lock().await = None;
        record_owed(&self.0.trail, self.core_db()?, &owed).await;
        self.state_in(by.handle, member).await
    }

    /// Whether the administrator `member` has no destination yet. To anybody else, and before the admin recovery code,
    /// there is no such thing.
    async fn has_no_destination(&self, member: Id) -> Result<bool, ApiError> {
        let known = self.known().await?;
        let own = known.administrator.as_ref();
        let own = own.filter(|own| own.member == member);
        let own = own.filter(|own| own.recovery_code.is_some());
        own.map(|own| own.destination_at.is_none())
            .ok_or(ApiError::NotFound)
    }

    /// A new backup secret, for the administrator in the session `by` was let into.
    pub(crate) async fn begin_backup_secret(&self, by: &Admitted) -> Result<ShownSecret, ApiError> {
        self.is_due(by.member, OpenStep::BackupSecret).await?;
        let mut state = self.state();
        state.finishing.backup = None;
        let (told, shown) = told().map_err(|_| ApiError::StorageUnavailable)?;
        state.finishing.backup = Some((by.handle, shown));
        Ok(told)
    }

    /// Stores the public key of the backup secret that the session `by` was let into was shown, whose asked groups
    /// `typed` has.
    pub(crate) async fn keep_backup_secret(
        &self,
        by: &Admitted,
        typed: &RetypedGroups,
    ) -> Result<SessionState, ApiError> {
        self.is_due(by.member, OpenStep::BackupSecret).await?;
        let shown = {
            let mut state = self.state();
            let backup = &mut state.finishing.backup;
            backup.take_if(|(session, _)| *session == by.handle)
        };
        let (session, shown) = shown.ok_or(ApiError::SecretOver)?;
        let secret = match confirmed(shown, typed) {
            Ok(secret) => secret,
            Err(shown) => {
                let mut state = self.state();
                state.finishing.backup.get_or_insert((session, shown));
                return Err(ApiError::SecretNotCopied);
            }
        };
        // From here on the secret is over, and what fails has the administrator write another one down.
        let cost = current_cost().map_err(|_| ApiError::SecretOver)?;
        let admission = admit_derivation(&cost, tokio::time::sleep);
        let key = self.0.pool.derive(admission, move |permit| {
            derive_new_backup_public_key(permit, &cost, &secret)
        });
        let key: BackupPublicKey = match key.await {
            Ok(Ok(key)) => key,
            _ => return Err(ApiError::SecretOver),
        };
        let key = ByteString(key.to_bytes().to_vec());
        let owed = self.entry_of_step(by.member, BACKUP_SECRET, &key).await;
        let owed = owed.map_err(|_| ApiError::SecretOver)?;
        let (at, kept) = (self.0.clocks.read().wall, owed.clone());
        let done = self.does_step(OpenStep::BackupSecret, kept, move |tables| {
            tables.set_backup_key(&key.0, at).map(|()| true)
        });
        if !done.await? {
            return Err(ApiError::NotFound);
        }
        record_owed(&self.0.trail, self.core_db()?, &owed).await;
        self.state_in(by.handle, by.member).await
    }
}
