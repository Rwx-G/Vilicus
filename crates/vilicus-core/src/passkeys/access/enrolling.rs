//! How somebody becomes a member of the household (FR-6, FR-7, FR-110; D74, D101, D193; Story 9.1).
//!
//! # The order
//!
//! The administrator says who it is, and the browser makes a passkey and a key of its own for the new account. From then
//! on it has a session in which that account is made and nothing else is done: the passphrase, the recovery secret, the
//! destination. The session of the administrator ends with its beginning.
//!
//! The first member founds the household, which nothing undoes. So the administrator confirms it with their passkey, bound to
//! the name that was typed ([`EnrollFirst`]), and only then the browser makes the passkey of the member. Root can begin it
//! at the host instead ([`super::from_host`]).
//!
//! Another adult comes by the host alone, on the word of one there is ([`super::adding`]). What they do in the browser is
//! the same. They found nothing: what is written at the end is their own, and no key of the household is.
//!
//! All of it is in memory until the last step. An enrollment that is left, by a page that is closed, a time that is over
//! or a Core that stops, leaves nothing. The passphrase and the recovery secret are made into wrappers of the member's
//! key as they come, and are gone then.
//!
//! # What is written, and when
//!
//! `core.db` and `wrappers.db` have no transaction in common. So `core.db` has the whole account first as an intent,
//! with the counter and the household key version it will have; then `wrappers.db` has the keys; then `core.db` makes the
//! account of the intent. [`Access::settle_enrollment`] decides whenever it finds an intent, in this process or in the
//! next: with the keys the account is made, and without them the intent goes. The write of `wrappers.db` is the point
//! from which there is no way back: the recovery secret is on paper by then, and to take the keys away would leave
//! somebody with a paper that opens nothing.
//!
//! The intent has nothing that opens a key. An empty `wrappers.db` is made before it, so that no Core that starts finds
//! a counter without the file it counts.
//!
//! # A household that `core.db` does not know
//!
//! `core.db` may have no member while the data directory has the keys of a household, or files of its partition: one of them
//! was put back from a backup without the other. Nobody is enrolled beside it, before anything is asked of them: a paper
//! written now would open nothing. The administrator is told as the Core finds it, and sees it in place of the step.

use std::io;

use vilicus_crypto::{
    HouseholdKey, MemberDek, Recovery, SecretText, ShownRecoverySecret, admit_derivation,
};
use vilicus_proto::admin::HostEnrollment;
use vilicus_proto::client::{
    Account, DestinationNext, DestinationStep, EnrollmentStep, MemberAccount, NewMember,
    NewPasskey, NewPassphrase, PushDestination, PushServer, RetypedGroups, SessionState,
    ShownSecret, TypedReference, normalized,
};
use vilicus_proto::health::FirstMember;
use vilicus_proto::value::Cbor;
use vilicus_proto::wire::{DecodeError, Wire};
use vilicus_storage::{
    EnrollmentIntentRow, KekKind, Moment, Partition, PushDestinationRow, WipedText, WrapperChange,
    WrapperCounterRow,
};
use vilicus_types::{Language, UtcMillis};

use super::adding::seconds;
use super::finishing::{
    confirmed, destination_of, open_step, proof_minutes, told, told_of, told_of_destination,
};
use super::from_host::Word;
use super::unchecked::UNCHECKED_SESSION;
use super::*;
use crate::alert::{InstanceAdminAlert, queue};
use crate::bootstrap::administrator;
use crate::core_db::record_owed;
use crate::deadlines::UnlockWindowLength;
use crate::keys::{KeyError, Wrappers};
use crate::member_keys::{FIRST_HOUSEHOLD_KEY_VERSION, MemberKeyRefused, found_household};
use crate::passkeys::step_up::Done;
use crate::push;
use crate::recovery::recovery_wrapper_change;
use crate::strength::{PassphraseRefused, check_passphrase_strength};
use crate::unlock::characters::all_retypable;
use crate::unlock::nfc::within_combining_bound;
use crate::unlock::{PassphraseUnusable, current_cost, passphrase_wrapper_change};

/// The most characters of the name of a member. `[ASSUMPTION]`: it is shown on one line of a phone.
pub(super) const NAME_MAX_CHARS: usize = 40;

/// The version of the first key of a member.
const FIRST_DEK_VERSION: u32 = 1;

/// Who is being enrolled, if somebody is: one at a time.
#[derive(Default)]
pub(super) struct Enrolling(Option<Enrollment>);

struct Enrollment {
    member: Id,
    name: String,
    language: Language,
    /// Whether root had it begun.
    is_from_host: bool,
    stage: Stage,
}

enum Stage {
    /// It was confirmed `by` this, at `begun`. No passkey is asked for yet.
    Confirmed { by: Word, begun: Duration },
    /// The browser makes the passkey.
    Passkey {
        by: Word,
        registration: RegistrationId,
        user_handle: UserHandle,
        challenge: Challenge<Registering>,
        /// When it was confirmed. Asking again, or for another passkey, gives no more time.
        begun: Duration,
        device: Id,
    },
    /// It is made, and the session of the enrollment is open.
    Open(Box<InSession>),
}

struct InSession {
    session: SessionHandle,
    passkey: PasskeyRow,
    device: DeviceRow,
    keys: Keys,
    destination: Option<PushDestinationRow>,
}

/// What the member unlocks with. Each change holds the key of the member as it is wrapped alone.
#[derive(Default)]
struct Keys {
    dek: Option<Arc<MemberDek>>,
    passphrase: Option<WrapperChange>,
    shown: Option<ShownRecoverySecret>,
    recovery: Option<WrapperChange>,
}

/// What an enrollment waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Due {
    Passphrase,
    RecoverySecret,
    Destination,
}

impl InSession {
    fn due(&self) -> Due {
        if self.keys.passphrase.is_none() {
            Due::Passphrase
        } else if self.keys.recovery.is_none() {
            Due::RecoverySecret
        } else {
            Due::Destination
        }
    }
}

impl Enrolling {
    /// Forgets the enrollment, when `lasts` does not hold for its session or the passkey was not made in time.
    pub(super) fn keep_of(&mut self, mut lasts: impl FnMut(Word) -> bool, now: Duration) {
        self.0 = self.0.take().filter(|one| match &one.stage {
            Stage::Confirmed { by, begun } | Stage::Passkey { by, begun, .. } => {
                lasts(*by) && !is_over(millis(*begun), millis(now))
            }
            Stage::Open(open) => lasts(Word::InSession(open.session)),
        });
    }

    /// What the browser is asked to make a passkey for.
    #[cfg(test)]
    pub(super) fn prompt_for_tests(&self, rp_id: String) -> Option<RegistrationPrompt> {
        match self.0.as_ref()?.stage {
            Stage::Passkey {
                registration,
                user_handle,
                challenge,
                ..
            } => Some(RegistrationPrompt {
                id: registration,
                challenge,
                algorithms: Vec::new(),
                rp_id,
                user_handle,
                held: Vec::new(),
            }),
            Stage::Confirmed { .. } | Stage::Open(_) => None,
        }
    }

    /// How far it is: none, the passkey, and then each step.
    #[cfg(test)]
    pub(super) fn step_for_tests(&self) -> Option<u8> {
        self.0.as_ref().map(|one| match &one.stage {
            Stage::Confirmed { .. } | Stage::Passkey { .. } => 0,
            Stage::Open(open) => 1 + open.due() as u8,
        })
    }

    /// The reference was typed.
    #[cfg(test)]
    pub(super) fn confirmed_for_tests(&mut self, row: PushDestinationRow) {
        if let Some(Stage::Open(open)) = self.0.as_mut().map(|one| &mut one.stage) {
            open.destination = Some(row);
        }
    }

    fn open(&mut self, session: SessionHandle) -> Option<(&Enrollment, &InSession)> {
        let one = self.0.as_ref()?;
        match &one.stage {
            Stage::Open(open) if open.session == session => Some((one, open)),
            _ => None,
        }
    }

    /// Whether `member` made their passkey, and goes on.
    pub(super) fn is_of(&self, member: Id) -> bool {
        let one = self.0.as_ref();
        one.is_some_and(|one| one.member == member && matches!(one.stage, Stage::Open(_)))
    }

    /// Forgets the enrollment if it is that of `member`.
    pub(super) fn end_of(&mut self, member: Id) {
        self.0.take_if(|one| one.member == member);
    }

    /// Whether somebody goes on who made their passkey with a token of root.
    pub(super) fn is_open_from_host(&self) -> bool {
        let one = self.0.as_ref();
        one.is_some_and(|one| one.is_from_host && matches!(one.stage, Stage::Open(_)))
    }

    /// The enrollment of `session`, when it waits for `due`. There is no such step otherwise.
    fn at(&mut self, session: SessionHandle, due: Due) -> Result<&mut InSession, ApiError> {
        match self.0.as_mut().map(|one| &mut one.stage) {
            Some(Stage::Open(open)) if open.session == session && open.due() == due => Ok(open),
            _ => Err(ApiError::NotFound),
        }
    }
}

/// How many letters and digits a one-time token has at least, which is shorter than what is written on paper.
const CODE_MIN_CHARS: usize = 28;

/// Whether `name` looks like a token or a code, which somebody typed at the wrong place: it would be shown, and stored.
fn looks_like_a_code(name: &str) -> bool {
    let counted = || {
        name.chars()
            .filter(|one| !one.is_whitespace() && *one != '-')
    };
    counted().count() >= CODE_MIN_CHARS
        && counted().all(|one| one.is_ascii_alphanumeric())
        && counted().any(|one| one.is_ascii_digit())
}

/// The name of a member as it is stored: in one form, without spaces around it. The others see it, so it shows
/// something, and all of it.
pub(super) fn checked_name(given: &str) -> Result<String, ApiError> {
    let name = normalized(given.trim());
    let is_shown = !name.is_empty()
        && name.chars().count() <= NAME_MAX_CHARS
        && within_combining_bound(&name)
        && all_retypable(&name)
        && !looks_like_a_code(&name);
    is_shown.then_some(name).ok_or(ApiError::MemberNameRefused)
}

pub(super) fn told_of_passphrase(refused: PassphraseRefused) -> ApiError {
    match refused {
        PassphraseRefused::TooShort => ApiError::PassphraseTooShort,
        PassphraseRefused::TooGuessable => ApiError::PassphraseGuessable,
        PassphraseRefused::Unusable(PassphraseUnusable::TooLong) => ApiError::PassphraseTooLong,
        PassphraseRefused::Unusable(
            PassphraseUnusable::Character | PassphraseUnusable::CombiningRun,
        ) => ApiError::PassphraseCharacter,
    }
}

/// `text` in the locked memory of a secret. What it came in is wiped.
pub(super) fn secret(text: WipedText) -> Result<SecretText, ApiError> {
    let unavailable = |_| ApiError::StorageUnavailable;
    if text.len() > SecretText::MAX_LEN {
        return Err(ApiError::PassphraseTooLong);
    }
    let mut incoming = SecretText::incoming(text.len()).map_err(unavailable)?;
    incoming.space().copy_from_slice(text.as_bytes());
    incoming.advance(text.len());
    incoming.finish().ok_or(ApiError::StorageUnavailable)
}

/// Why no household is founded in a data directory.
#[derive(Debug)]
pub(super) enum NotFresh {
    /// It has one.
    OtherHousehold,
    /// It could not be read, or `wrappers.db` could not be made.
    Unreadable(KeyError),
}

impl NotFresh {
    const fn told(&self) -> ApiError {
        match self {
            Self::OtherHousehold => ApiError::OtherHousehold,
            Self::Unreadable(_) => ApiError::StorageUnavailable,
        }
    }
}

impl std::fmt::Display for NotFresh {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OtherHousehold => {
                formatter.write_str("the data directory has a household that core.db does not know")
            }
            Self::Unreadable(error) => error.fmt(formatter),
        }
    }
}

/// `wrappers.db` in `data`, which is made where there is none, without a write in it yet. There is no file of a household
/// beside it either: its key would be another.
pub(super) fn fresh_wrappers(data: &std::path::Path) -> Result<Wrappers, NotFresh> {
    if has_household(data)? {
        return Err(NotFresh::OtherHousehold);
    }
    let wrappers = match Wrappers::open(data) {
        Err(error) if is_missing(&error) => Wrappers::create(data),
        opened => opened,
    };
    wrappers.map_err(NotFresh::Unreadable)
}

/// Whether `data` has the keys of a household, or a file of its partition.
fn has_household(data: &std::path::Path) -> Result<bool, NotFresh> {
    let unreadable = |error| NotFresh::Unreadable(error);
    let has_keys = match Wrappers::open(data) {
        Err(error) if is_missing(&error) => false,
        Err(error) => return Err(unreadable(error)),
        Ok(wrappers) => !wrappers.is_fresh().map_err(unreadable)?,
    };
    if has_keys {
        return Ok(true);
    }
    let of_household = format!(".{}.db", Partition::Household);
    let io = |error| unreadable(KeyError::Storage(vilicus_storage::Error::Io(error)));
    for file in std::fs::read_dir(data).map_err(io)? {
        let name = file.map_err(io)?.file_name();
        if name.to_string_lossy().ends_with(&of_household) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The enrollment of the first member, as the administrator confirms it: the name as it is stored, and the language.
struct EnrollFirst(NewMember);

impl Wire for EnrollFirst {
    fn to_cbor(&self) -> Cbor {
        self.0.to_cbor()
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        NewMember::from_cbor(value).map(Self)
    }
}

impl StepUpAction for EnrollFirst {
    const NAME: ActionName = ActionName::from_static("administrator.enroll_member");
    /// With the session it is confirmed in.
    type Context = (Lent, SessionHandle);

    fn run(self, member: Id, (lent, by): (Lent, SessionHandle)) -> Done<'static> {
        Box::pin(async move {
            let access = lent.access()?;
            let begun = access.enrollment_confirmed(by, member, self.0);
            begun.await.map_err(|_| NotDone)
        })
    }
}

fn is_missing(error: &KeyError) -> bool {
    matches!(error, KeyError::Storage(vilicus_storage::Error::Io(error))
        if error.kind() == io::ErrorKind::NotFound)
}

/// Whether `wrappers.db` in `data` has the key of `member`. The set is not verified: that takes a key which only their
/// passphrase opens. Whoever writes that file can have an account made of which nobody opens the data, or have one
/// forgotten; they could take the file away as well.
fn has_keys(data: &std::path::Path, member: Id) -> Result<bool, KeyError> {
    let wrappers = match Wrappers::open(data) {
        Err(error) if is_missing(&error) => return Ok(false),
        opened => opened?,
    };
    let own = wrappers.own_dek_wrapper(member, KekKind::Passphrase)?;
    wrappers.close()?;
    Ok(own.is_some())
}

/// What an account that was stored came with.
pub(super) enum StoredNow {
    /// The household, which it founded.
    Founded(HouseholdKey),
    /// No key of the household: the member was added to it.
    Added,
    /// It was stored before, and the answer was lost.
    Before,
}

/// Why `intent` is not to be stored, whoever it is of, if something is against it.
pub(super) fn told_of_unstorable(
    tables: &CoreTables<'_>,
    intent: &EnrollmentIntentRow,
) -> vilicus_storage::Result<Option<ApiError>> {
    // The server may have been taken off the list of the private ones since the test.
    let named = tables.private_destinations()?;
    if let Err(refused) = push::check(intent.destination(), &named) {
        return Ok(Some(told_of_destination(refused)));
    }
    let is_of_another = |row: &PasskeyRow| {
        row.credential_id == intent.passkey().credential_id
            || row.user_handle == intent.passkey().user_handle
    };
    let is_known = tables.passkeys()?.iter().any(is_of_another);
    Ok(is_known.then_some(ApiError::RegistrationRefused))
}

/// Forgets the account that was to be stored, and what `core.db` says of keys that were never written.
fn undo(tables: &CoreTables<'_>, intent: &EnrollmentIntentRow) -> vilicus_storage::Result<()> {
    let counter = tables.wrapper_counter()?;
    tables.set_wrapper_counter(WrapperCounterRow {
        intended: None,
        ..counter
    })?;
    tables.remove_household_key_version(intent.member().id)?;
    tables.remove_enrollment_intent()
}

/// Makes the account of `intent`, whose keys are written, with the entries `owed` and what the members and the
/// administrator are told, `now`.
fn make_account(
    tables: &CoreTables<'_>,
    intent: &EnrollmentIntentRow,
    owed: &[OwedEntry],
    now: UtcMillis,
) -> vilicus_storage::Result<()> {
    let (member, at) = (intent.member().id, intent.member().enrolled_at);
    let is_new = tables.insert_member(intent.member())?
        && tables.insert_passkey(intent.passkey())?
        && tables.insert_device(intent.device())?;
    if !is_new {
        // Looked at before the intent was stored. An intent that was put back is not made half an account of.
        let error = io::Error::other("the account of an intent is there already, or a part of it");
        return Err(vilicus_storage::Error::Io(error));
    }
    tables.set_push_destination(intent.destination())?;
    let counter = tables.wrapper_counter()?;
    tables.set_wrapper_counter(WrapperCounterRow {
        confirmed: counter.intended.or(counter.confirmed),
        intended: None,
    })?;
    for entry in owed {
        keep_entry(tables, entry)?;
    }
    let count = |of: usize| u32::try_from(of).unwrap_or(u32::MAX);
    let passkeys = tables.passkeys()?;
    let devices = tables.devices()?;
    let passkeys = count(passkeys.iter().filter(|row| row.member == member).count());
    let devices = count(devices.iter().filter(|row| row.member == member).count());
    let additions = tables.additions()?;
    if let Some(addition) = additions.iter().find(|row| row.member == member) {
        // The delay before they are admitted counts from now on, as the adults are told now (Story 9.6).
        let registered = intent.passkey().registered_at;
        tables.set_addition_enrolled(member, registered, tables.moment(now)?)?;
        let added = AdultsAlert::AdultAdded {
            member,
            by: addition.added_by,
            passkeys,
            devices,
        };
        queue::raise(tables, &added.into(), 1, at)?;
        return tables.remove_enrollment_intent();
    }
    let enrolled = AdultsAlert::MemberEnrolled {
        member,
        passkeys,
        devices,
        from_host: intent.is_from_host(),
    };
    queue::raise(tables, &enrolled.into(), 1, at)?;
    let told = InstanceAdminAlert::MemberEnrolled {
        member,
        from_host: intent.is_from_host(),
    };
    queue::raise(tables, &told.into(), 1, at)?;
    if intent.is_from_host() {
        tables.set_unchecked_member(Some(member))?;
    }
    tables.remove_enrollment_intent()
}

pub(super) fn minutes_of(window: UnlockWindowLength) -> u16 {
    u16::try_from(window.as_duration().as_secs().div_ceil(60)).unwrap_or(u16::MAX)
}

impl Access {
    /// The window that is proposed to a member, and that a new one begins with.
    pub(super) async fn proposed_window(&self) -> Result<UnlockWindowLength, ApiError> {
        let policy = self.core_db()?.policy().await;
        let policy = policy.map_err(|_| ApiError::StorageUnavailable)?;
        Ok(policy.proposed_unlock_window)
    }

    /// Who a session of `member` is told that it is of.
    pub(super) fn account_of(
        &self,
        known: &Known,
        member: Id,
        proposed: UnlockWindowLength,
    ) -> Account {
        let row = known.members.iter().find(|row| row.id == member);
        // Without a row they were registered by `begin_registration` alone, which no route leads to.
        let (name, language) = row.map_or((member.to_string(), Language::English), |row| {
            (row.name.clone(), row.language)
        });
        // The last minute is one still.
        let left = self.household().left(member);
        let minutes = left.map(|left| left.as_secs().div_ceil(60).max(1));
        Account::Member(MemberAccount {
            name,
            language,
            unlocked_minutes: minutes.map(|minutes| u16::try_from(minutes).unwrap_or(u16::MAX)),
            window_minutes: minutes_of(proposed),
            has_household: !known.is_waiting(member),
        })
    }

    /// How far the enrollment of `session` is, if somebody is enrolled in it.
    pub(super) async fn enrolling_in(
        &self,
        session: SessionHandle,
    ) -> Result<Option<SessionState>, ApiError> {
        if self.state().enrolling.open(session).is_none() {
            return Ok(None);
        }
        let proposed = self.proposed_window().await?;
        let (state, due) = {
            let now = self.now();
            let mut state = self.state();
            let State {
                enrolling, adding, ..
            } = &mut *state;
            let Some((one, open)) = enrolling.open(session) else {
                return Ok(None);
            };
            let told = SessionState {
                member: one.member,
                account: Account::Member(MemberAccount {
                    name: one.name.clone(),
                    language: one.language,
                    unlocked_minutes: None,
                    window_minutes: minutes_of(proposed),
                    has_household: !adding.is_of(one.member),
                }),
                proof_minutes: proof_minutes(),
                setup: None,
                enrollment: None,
                enrollment_seconds_left: adding.left(one.member, now).map(seconds),
                notices: Vec::new(),
            };
            (told, open.due())
        };
        let step = match due {
            Due::Passphrase => EnrollmentStep::Passphrase,
            Due::RecoverySecret => EnrollmentStep::RecoverySecret,
            Due::Destination => EnrollmentStep::Destination(DestinationStep {
                server: self.server_of_admin().await?,
            }),
        };
        Ok(Some(SessionState {
            enrollment: Some(step),
            ..state
        }))
    }

    /// The push server of the administrator, which most households have for everybody.
    async fn server_of_admin(&self) -> Result<Option<PushServer>, ApiError> {
        let read = self
            .core_db()?
            .passkeys(|tables| tables.push_destinations());
        let rows = read.await.map_err(|_| ApiError::StorageUnavailable)?;
        let mut rows = rows.into_iter();
        let own = rows.find(|row| row.recipient == AlertRecipient::InstanceAdmin && !row.is_second);
        Ok(own.map(|row| PushServer {
            host: row.host,
            port: row.port,
        }))
    }

    /// What the file has. An account that waits to be stored is looked at again: what kept `wrappers.db` from being read
    /// may be over.
    pub(super) async fn settled_again(&self) -> Result<MappedMutexGuard<'_, Known>, ApiError> {
        if self.known().await?.is_unsettled {
            *self.0.known.lock().await = None;
        }
        self.known().await
    }

    /// Whether the first member is enrolled now, by the administrator `member`: the setup waits for it. To anybody else,
    /// and once there is a household, there is no such thing.
    async fn is_first_member_due(&self, member: Id) -> Result<(), ApiError> {
        let due = self.first_member_due(Some(member)).await;
        due.map_err(ApiError::from)
    }

    /// What the first member waits for, for whoever asks at the host. It enrolls nobody, and alerts nobody.
    pub(crate) async fn first_member(&self) -> Result<Option<FirstMember>, ApiError> {
        // An enrollment that is being stored holds this until it is.
        let known = self.known().await?;
        let own = known.administrator.as_ref();
        if !known.members.is_empty() {
            let unchecked = own.and_then(|own| own.unchecked_member);
            return Ok(unchecked.map(|_| FirstMember::Unchecked));
        }
        if known.is_unsettled {
            return Ok(Some(FirstMember::Unsettled));
        }
        let is_due = own.is_some_and(|own| open_step(own).is_none());
        drop(known);
        // Looked at now, as for whoever begins an enrollment.
        if self.has_other_household().await? {
            return Ok(Some(FirstMember::OtherHousehold));
        }
        Ok(match self.host_enrollment() {
            HostEnrollment::Nothing => is_due.then_some(FirstMember::Due),
            HostEnrollment::Waiting => Some(FirstMember::TokenWaits),
            HostEnrollment::InUse => Some(FirstMember::TokenInUse),
            HostEnrollment::Enrolling => Some(FirstMember::Enrolling),
        })
    }

    /// Whether the data directory has a household. It is asked while `core.db` has no member.
    pub(super) async fn has_other_household(&self) -> Result<bool, ApiError> {
        let Some(data) = self.household().data().map(std::path::Path::to_owned) else {
            return Ok(false);
        };
        let looked = self.0.pool.run(move || has_household(&data)).await;
        looked
            .map_err(|_| ApiError::StorageUnavailable)?
            .map_err(|refused| {
                log::line(format_args!(
                    "whether there is a household cannot be said: {refused}"
                ));
                refused.told()
            })
    }

    /// Asks the administrator in the session `by` was let into to confirm the enrollment of the first member.
    pub(crate) async fn begin_enrollment(
        &self,
        by: &Admitted,
        new: NewMember,
    ) -> Result<StepUpPrompt, ApiError> {
        self.is_first_member_due(by.member).await?;
        let new = NewMember {
            name: checked_name(&new.name)?,
            ..new
        };
        let context = (self.lent(), by.handle);
        self.begin_step_up(by, EnrollFirst(new), context).await
    }

    /// The administrator `administrator` confirmed the enrollment of `new` in the session `by`. The one before is over, with
    /// the session it had.
    async fn enrollment_confirmed(
        &self,
        by: SessionHandle,
        administrator: Id,
        new: NewMember,
    ) -> Result<(), ApiError> {
        let _alone = self.0.step.lock().await;
        // It may have waited for a while.
        self.is_first_member_due(administrator).await?;
        let member = administrator::new_id(self.0.clocks.read().wall)?;
        let begun = self.now();
        let mut state = self.state();
        state.sessions.end_all(|session| session.is_enrolling);
        state.from_host.end();
        state.enrolling = Enrolling(Some(Enrollment {
            member,
            name: new.name,
            language: new.language,
            is_from_host: false,
            stage: Stage::Confirmed {
                by: Word::InSession(by),
                begun,
            },
        }));
        state.forget_ended(begun);
        Ok(())
    }

    /// Begins the passkey of the member whose enrollment was confirmed in the session `by` was let into, or begins it
    /// again when none was made.
    pub(crate) async fn begin_member_passkey(&self, by: &Admitted) -> Result<NewPasskey, ApiError> {
        let _alone = self.0.step.lock().await;
        let confirmed = {
            let now = self.now();
            let mut state = self.state();
            state.forget_ended(now);
            let one = state.enrolling.0.as_ref();
            one.and_then(|one| {
                let confirmed = match &one.stage {
                    Stage::Confirmed { by, begun } | Stage::Passkey { by, begun, .. } => {
                        (*by, *begun)
                    }
                    Stage::Open(_) => return None,
                };
                let named = (one.member, one.name.clone(), one.language);
                (confirmed.0 == Word::InSession(by.handle)).then_some((confirmed, named))
            })
        };
        let (confirmed, named) = confirmed.ok_or(ApiError::RegistrationExpired)?;
        self.begin_with_passkey(confirmed, named).await
    }

    /// Has the browser that has the word of `by` make the passkey of `member`. Whoever calls it has settled that they may
    /// be enrolled, at `begun`, which is all that sets the enrollment of the first member apart from another.
    pub(super) async fn begin_with_passkey(
        &self,
        (by, begun): (Word, Duration),
        (member, name, language): (Id, String, Language),
    ) -> Result<NewPasskey, ApiError> {
        let party = self.relying_party().await?;
        let unavailable = |_| ApiError::StorageUnavailable;
        let challenge = Challenge::<Registering>::draw().map_err(unavailable)?;
        let (mut id, mut user_handle) = ([0; 16], [0; USER_HANDLE_LEN]);
        os_random(&mut id).map_err(unavailable)?;
        os_random(&mut user_handle).map_err(unavailable)?;
        let device = administrator::new_id(self.0.clocks.read().wall)?;
        let prompt = RegistrationPrompt {
            id,
            challenge,
            algorithms: Algorithm::ALL.iter().map(|one| one.cose_id()).collect(),
            rp_id: party.id().to_owned(),
            user_handle,
            held: Vec::new(),
        };
        self.state().enrolling = Enrolling(Some(Enrollment {
            member,
            name: name.clone(),
            language,
            is_from_host: by.is_from_host(),
            stage: Stage::Passkey {
                by,
                registration: id,
                user_handle,
                challenge,
                begun,
                device,
            },
        }));
        Ok(NewPasskey {
            name: Some(name),
            ..administrator::new_passkey(prompt, device)
        })
    }

    /// Takes the passkey of the new member and the key of their browser, and opens the session in which they are
    /// enrolled, in the place of the one `by` was let into. An enrollment has one passkey: with it this step is over.
    pub(crate) async fn open_enrollment(
        &self,
        by: &Admitted,
        made: MadePasskey,
    ) -> Result<NewSession, ApiError> {
        self.open_on(Word::InSession(by.handle), Some(by.member), made)
            .await
    }

    /// The same on the word of `by`. The audit log names `failing` if it fails.
    pub(super) async fn open_on(
        &self,
        by: Word,
        failing: Option<Id>,
        made: MadePasskey,
    ) -> Result<NewSession, ApiError> {
        let _alone = self.0.step.lock().await;
        let begun = {
            let mut state = self.state();
            let mut confirmed_at = None;
            let is_it = |one: &mut Enrollment| match &one.stage {
                Stage::Passkey {
                    by: begun_by,
                    registration,
                    begun,
                    ..
                } if *begun_by == by && registration[..] == made.registration.0[..] => {
                    confirmed_at = Some(*begun);
                    true
                }
                _ => false,
            };
            state.enrolling.0.take_if(is_it).zip(confirmed_at)
        };
        let (begun, confirmed_at) = begun.ok_or(ApiError::RegistrationExpired)?;
        let member = begun.member;
        let confirmed = (begun.name.clone(), begun.language);
        match self.try_open(by, begun, made).await {
            Ok((secret, id)) => {
                let state = self.state_in(SessionHandle::of(&secret), member).await?;
                let session = ByteString(id.to_vec());
                Ok(NewSession {
                    secret,
                    told: LoggedIn { session, state },
                })
            }
            // Nobody else has done anything yet: it is the administrator who failed. What they confirmed stands, and
            // the browser may make another passkey.
            Err(failed) => {
                let (name, language) = confirmed;
                let stage = Stage::Confirmed {
                    by,
                    begun: confirmed_at,
                };
                self.state().enrolling = Enrolling(Some(Enrollment {
                    member,
                    name,
                    language,
                    is_from_host: by.is_from_host(),
                    stage,
                }));
                Err(self.failed(
                    Authentication::PasskeyAdded,
                    Failed {
                        member: failing,
                        ..failed
                    },
                ))
            }
        }
    }

    async fn try_open(
        &self,
        by: Word,
        one: Enrollment,
        made: MadePasskey,
    ) -> Result<(SessionSecret, [u8; SESSION_ID_LEN]), Failed> {
        let expired = || Failed::new(ApiError::RegistrationExpired);
        let Stage::Passkey {
            registration,
            user_handle,
            challenge,
            begun,
            device,
            ..
        } = one.stage
        else {
            return Err(expired());
        };
        if is_over(millis(begun), millis(self.now())) {
            return Err(expired());
        }
        let party = self.relying_party().await.map_err(Failed::new)?;
        let refused = |why| Failed::by(why, None, ApiError::RegistrationRefused);
        let brought = Registration {
            client_data: &made.client_data.0,
            attestation_object: &made.attestation_object.0,
        };
        let passkey = party.verify_registration(&challenge, user_handle, brought);
        let passkey = passkey.map_err(refused)?;
        let known = self.known().await.map_err(Failed::new)?;
        if known.credentials.contains(&passkey.credential_id) {
            return Err(refused(Refusal::KnownCredential));
        }
        drop(known);
        let (key, proof) = (&made.device_key.0, &made.device_proof.0);
        let bound = device::paired((device, one.member), &registration, key, proof);
        let bound = bound.ok_or_else(|| Failed::new(ApiError::DeviceRefused))?;
        let at = self.moment().await.map_err(Failed::new)?;
        let now = self.now();
        let rows = (
            PasskeyRow {
                member: one.member,
                user_handle,
                credential_id: passkey.credential_id.clone(),
                public_key: passkey.key.as_cose().to_vec(),
                sign_count: passkey.sign_count,
                backup_eligible: passkey.backup_eligible,
                backed_up: passkey.backed_up,
                registered_at: at,
                signed_in_at: None,
            },
            DeviceRow {
                id: device,
                member: one.member,
                public_key: *bound.device().key.as_bytes(),
                registered_at: at.wall,
                signed_in_at: None,
            },
        );
        let mut state = self.state();
        // Whoever ended the session of the administrator meanwhile, or took the token back, ended this too.
        by.ends(&mut state, now).map_err(Failed::new)?;
        let opened = state.sessions.open_enrolling(&bound, &passkey, now);
        let (secret, id) = opened.map_err(|_| Failed::new(ApiError::StorageUnavailable))?;
        let (passkey, device) = rows;
        state.enrolling = Enrolling(Some(Enrollment {
            stage: Stage::Open(Box::new(InSession {
                session: SessionHandle::of(&secret),
                passkey,
                device,
                keys: Keys::default(),
                destination: None,
            })),
            ..one
        }));
        state.forget_ended(now);
        Ok((secret, id))
    }

    /// Runs `work` on the enrollment of the session `by` was let into, when it waits for `due`.
    fn at_step<T>(
        &self,
        by: &Admitted,
        due: Due,
        work: impl FnOnce(&mut InSession) -> T,
    ) -> Result<T, ApiError> {
        self.state().enrolling.at(by.handle, due).map(work)
    }

    /// Takes the passphrase of the new member, when nobody would guess it: their key is made, and wrapped under it.
    pub(crate) async fn set_passphrase(
        &self,
        by: &Admitted,
        chosen: NewPassphrase,
    ) -> Result<SessionState, ApiError> {
        let _alone = self.0.step.lock().await;
        let passphrase = secret(WipedText::new(chosen.passphrase))?;
        self.at_step(by, Due::Passphrase, |_| ())?;
        let checked = self
            .0
            .pool
            .run(move || check_passphrase_strength(passphrase));
        let checked = checked.await.map_err(|_| ApiError::StorageUnavailable)?;
        let checked = checked.map_err(told_of_passphrase)?;
        let unavailable = |_| ApiError::StorageUnavailable;
        let dek = MemberDek::generate(by.member, FIRST_DEK_VERSION).map_err(unavailable)?;
        let dek = Arc::new(dek);
        let (at, own) = (self.0.clocks.read().wall, Arc::clone(&dek));
        let id = administrator::new_id(at)?;
        let cost = current_cost().map_err(unavailable)?;
        let admission = admit_derivation(&cost, tokio::time::sleep);
        let wrapped = self.0.pool.derive(admission, move |permit| {
            passphrase_wrapper_change(permit, &own, &checked, at, id)
        });
        // The derivations of others are ahead: it is sent again.
        let wrapped = wrapped.await.map_err(|_| ApiError::Busy)?;
        let wrapped = wrapped.map_err(|_| ApiError::StorageUnavailable)?;
        self.at_step(by, Due::Passphrase, move |open| {
            open.keys.dek = Some(dek);
            open.keys.passphrase = Some(wrapped);
        })?;
        self.state_in(by.handle, by.member).await
    }

    /// A new recovery secret for the member who is enrolled in the session `by` was let into.
    pub(crate) async fn begin_recovery_secret(
        &self,
        by: &Admitted,
    ) -> Result<ShownSecret, ApiError> {
        let _alone = self.0.step.lock().await;
        self.at_step(by, Due::RecoverySecret, |open| {
            // The one before gives its place in the key memory back first.
            open.keys.shown = None;
            let (secret, shown) = told::<Recovery>().map_err(|_| ApiError::StorageUnavailable)?;
            open.keys.shown = Some(shown);
            Ok(secret)
        })?
    }

    /// Wraps the key of the member under the recovery secret that was shown, whose asked groups `typed` has. It is told
    /// to nobody again.
    pub(crate) async fn keep_recovery_secret(
        &self,
        by: &Admitted,
        typed: &RetypedGroups,
    ) -> Result<SessionState, ApiError> {
        let _alone = self.0.step.lock().await;
        let taken = self.at_step(by, Due::RecoverySecret, |open| {
            let shown = open.keys.shown.take().ok_or(ApiError::SecretOver)?;
            match confirmed(shown, typed) {
                Ok(secret) => Ok((secret, open.keys.dek.clone())),
                Err(shown) => {
                    open.keys.shown = Some(shown);
                    Err(ApiError::SecretNotCopied)
                }
            }
        })?;
        let (secret, dek) = taken?;
        // From here on the secret is over, and what fails has the member write another one down.
        let over = |_| ApiError::SecretOver;
        let dek = dek.ok_or(ApiError::SecretOver)?;
        let at = self.0.clocks.read().wall;
        let id = administrator::new_id(at).map_err(over)?;
        let cost = current_cost().map_err(|_| ApiError::SecretOver)?;
        let admission = admit_derivation(&cost, tokio::time::sleep);
        let wrapped = self.0.pool.derive(admission, move |permit| {
            recovery_wrapper_change(permit, &dek, secret, None, at, id)
        });
        let wrapped = wrapped.await.map_err(|_| ApiError::SecretOver)?;
        let wrapped = wrapped.map_err(|_| ApiError::SecretOver)?;
        self.at_step(by, Due::RecoverySecret, move |open| {
            open.keys.recovery = Some(wrapped);
        })?;
        self.state_in(by.handle, by.member).await
    }

    /// Has a test sent to `given`, for the member who is enrolled in the session `by` was let into.
    pub(crate) async fn test_member_destination(
        &self,
        by: &Admitted,
        given: &PushDestination,
    ) -> Result<DestinationNext, ApiError> {
        let _alone = self.0.step.lock().await;
        // One that was confirmed, and could not be stored, goes for another.
        self.at_step(by, Due::Destination, |open| open.destination = None)?;
        let new = destination_of(AlertRecipient::Member(by.member), given);
        self.destinations().test(new).await.map_err(told_of)?;
        Ok(DestinationNext::Typed)
    }

    /// Takes the reference of the test, and stores the member with all that was made for them (the module
    /// documentation). They are signed in and unlocked then.
    pub(crate) async fn finish_enrollment(
        &self,
        by: &Admitted,
        typed: &TypedReference,
    ) -> Result<SessionState, ApiError> {
        let _alone = self.0.step.lock().await;
        let member = by.member;
        let since = self.household().asked(member);
        if self.at_step(by, Due::Destination, |open| open.destination.is_none())? {
            let recipient = AlertRecipient::Member(member);
            let destinations = self.destinations();
            let row = destinations.confirm_unstored(recipient, false, &typed.reference);
            let row = row.map_err(told_of)?;
            self.at_step(by, Due::Destination, move |open| {
                open.destination = Some(row);
            })?;
        }
        let stored = self.store_enrolled(by).await?;
        let is_unchecked = self.is_unchecked(member).await;
        let now = self.now();
        let must_end = is_unchecked.then_some(now + UNCHECKED_SESSION);
        let one = {
            let mut state = self.state();
            state.sessions.is_of_a_member(by.handle, must_end, now);
            state.enrolling.0.take()
        };
        let dek = one.and_then(|one| match one.stage {
            Stage::Open(open) => open.keys.dek,
            Stage::Confirmed { .. } | Stage::Passkey { .. } => None,
        });
        let household_key = match stored {
            StoredNow::Founded(household_key) => Some(Some(household_key)),
            StoredNow::Added => Some(None),
            StoredNow::Before => None,
        };
        // A member whose keys are written and who is not unlocked now unlocks with the passphrase (Story 9.3).
        if let Some((dek, household_key)) = dek.zip(household_key)
            && let Ok(length) = self.proposed_window().await
            && let unlocked = self.household().unlock(dek, household_key, length, since)
            && let Ok(Some(openings)) = unlocked.await
        {
            self.open_in_the_background(member, openings);
        }
        self.member_list_changed();
        self.state_in(by.handle, member).await
    }

    /// Stores who is enrolled in the session `by` was let into, or nothing of them.
    pub(super) async fn store_enrolled(&self, by: &Admitted) -> Result<StoredNow, ApiError> {
        let unavailable = || ApiError::StorageUnavailable;
        let member = by.member;
        self.may_be_recorded().await.map_err(|failed| failed.told)?;
        if self.is_stored(member).await? {
            return Ok(StoredNow::Before);
        }
        // The time of an addition may have ended since the request was let in: it is over with what the session had then.
        self.look_at_addition();
        self.lasting(by)?;
        let at = self.moment().await?;
        let (intent, dek, changes) = self.whole(by, at)?;
        if self.state().adding.is_of(member) {
            let added = self.store_added(intent, dek, changes).await;
            return added.map(|()| StoredNow::Added);
        }
        let at = at.wall;
        let data = self.household().data().ok_or_else(unavailable)?.to_owned();
        let log_it = |why: &dyn std::fmt::Display| {
            log::line(format_args!("wrappers.db takes no first member: {why}"));
        };
        let wrappers = self.0.pool.run(move || fresh_wrappers(&data));
        let wrappers = wrappers.await.map_err(|_| unavailable())?;
        let wrappers = wrappers.map_err(|refused| {
            log_it(&refused);
            refused.told()
        })?;
        // Held until the file is as it is known again: nobody signs in by half of it.
        let mut known = self.0.known.lock().await;
        *known = None;
        let core_copy = self.intend(intent).await?;
        let founded = self.0.pool.run(move || {
            let mut wrappers = wrappers;
            let founded = found_household(&mut wrappers, core_copy, &dek, changes, at);
            let founded = founded?;
            if let Err(error) = wrappers.close() {
                // It is written: what is in the log beside it is taken in at the next opening.
                log::line(format_args!("wrappers.db: {error}"));
            }
            Ok::<_, MemberKeyRefused>(founded.household_key)
        });
        let founded = founded.await.map_err(|_| unavailable())?;
        drop(known);
        let founded = founded.map_err(|refused| {
            log_it(&refused);
            if let Some(alert) = refused.alert() {
                self.0.alerts.raise(alert.clone());
            }
        });
        // What the file has decides, and not how the write says that it ended.
        if self.is_stored(member).await? {
            Ok(founded.map_or(StoredNow::Before, StoredNow::Founded))
        } else {
            Err(ApiError::StorageUnavailable)
        }
    }

    /// The account of who is enrolled in the session `by` was let into, a member since `at`, their key, and what wraps
    /// it.
    pub(super) fn whole(
        &self,
        by: &Admitted,
        at: Moment,
    ) -> Result<(EnrollmentIntentRow, Arc<MemberDek>, Vec<WrapperChange>), ApiError> {
        let mut state = self.state();
        let (one, open) = state.enrolling.open(by.handle).ok_or(ApiError::NotFound)?;
        let row = MemberRow {
            id: one.member,
            name: one.name.clone(),
            language: one.language,
            enrolled_at: at.wall,
        };
        let destination = open.destination.clone().ok_or(ApiError::NotFound)?;
        let passkey = PasskeyRow {
            registered_at: at,
            ..open.passkey.clone()
        };
        let device = open.device.clone();
        let keys = &open.keys;
        let changes = [&keys.passphrase, &keys.recovery].map(Clone::clone);
        Ok((
            EnrollmentIntentRow::new(row, passkey, device, destination, one.is_from_host),
            keys.dek.clone().ok_or(ApiError::NotFound)?,
            changes.into_iter().flatten().collect(),
        ))
    }

    /// Now, as `core.db` counts from it.
    async fn moment(&self) -> Result<Moment, ApiError> {
        let at = self.0.clocks.read().wall;
        let read = self.core_db()?.passkeys(move |tables| tables.moment(at));
        read.await.map_err(|_| ApiError::StorageUnavailable)
    }

    pub(super) async fn is_stored(&self, member: Id) -> Result<bool, ApiError> {
        let known = self.settled_again().await?;
        if known.is_unsettled {
            return Err(ApiError::StorageUnavailable);
        }
        Ok(known.members.iter().any(|row| row.id == member))
    }

    /// Stores `intent` with what `core.db` has to say of the keys before they are written. Gives the counter that
    /// `wrappers.db` is at.
    pub(super) async fn intend(
        &self,
        intent: EnrollmentIntentRow,
    ) -> Result<Option<u64>, ApiError> {
        let member = intent.member().id;
        let stored = self.core_db()?.passkeys(move |tables| {
            // The keys were derived meanwhile, and the administrator may have lost the instance to whoever recovers it.
            let own = tables.administrator()?;
            if own.is_none_or(|own| open_step(&own).is_some()) {
                return Ok(Err(ApiError::NotFound));
            }
            if let Some(refused) = told_of_unstorable(tables, &intent)? {
                return Ok(Err(refused));
            }
            if !tables.members()?.is_empty() {
                return Ok(Err(ApiError::RegistrationRefused));
            }
            let counter = tables.wrapper_counter()?;
            let last = counter.confirmed.unwrap_or(0);
            tables.set_wrapper_counter(WrapperCounterRow {
                intended: Some(last + 1),
                ..counter
            })?;
            tables.replace_household_key_version(member, FIRST_HOUSEHOLD_KEY_VERSION)?;
            let is_first = tables.insert_enrollment_intent(&intent)?;
            debug_assert!(is_first, "one that was there was settled");
            Ok(Ok(counter.confirmed))
        });
        stored.await.map_err(|_| ApiError::StorageUnavailable)?
    }

    /// Settles the account that was about to be stored, if one was (the module documentation). When it cannot be said now
    /// whether its keys are written it stays, and is looked at again as the Core starts or somebody is to be enrolled.
    pub(super) async fn settle_enrollment(&self, core_db: &CoreDb) -> Result<(), ApiError> {
        let read = core_db.passkeys(|tables| tables.enrollment_intent()).await;
        let Some(intent) = read.map_err(|_| ApiError::StorageUnavailable)? else {
            return Ok(());
        };
        let member = intent.member().id;
        let Some(data) = self.household().data().map(std::path::Path::to_owned) else {
            return Ok(());
        };
        let has_keys = self.0.pool.run(move || has_keys(&data, member)).await;
        let has_keys = match has_keys {
            Ok(Ok(has_keys)) => has_keys,
            Ok(Err(error)) => {
                log::line(format_args!(
                    "whether member {member} is enrolled cannot be said, since wrappers.db cannot be read: {error}"
                ));
                return Ok(());
            }
            Err(_) => return Ok(()),
        };
        let mut owed = Vec::new();
        if has_keys {
            let enrolled = if intent.is_from_host() {
                Authentication::EnrolledFromHost
            } else {
                Authentication::Enrolled
            };
            for how in [enrolled, Authentication::DeviceAdded] {
                let done = Event::Authentication {
                    member: Some(member),
                    how,
                    outcome: AuditOutcome::Done,
                };
                let made = self.0.trail.made(done);
                owed.push(made.map_err(|_| ApiError::NotRecorded)?);
            }
        }
        let (kept, clocks) = (owed.clone(), Arc::clone(&self.0.clocks));
        let settled = core_db.passkeys(move |tables| {
            if has_keys {
                make_account(tables, &intent, &kept, clocks.read().wall)
            } else {
                undo(tables, &intent)
            }
        });
        settled.await.map_err(|_| ApiError::StorageUnavailable)?;
        if has_keys {
            self.member_list_changed();
        }
        for entry in &owed {
            record_owed(&self.0.trail, core_db, entry).await;
        }
        Ok(())
    }

    /// Forgets the enrollment that was left, with what an addition that is over had, and locks the members whose time is
    /// over. The main loop of the Core calls it at each of its turns.
    pub(crate) fn turn(&self, runtime: &tokio::runtime::Handle) {
        let now = self.now();
        self.state().forget_ended(now);
        self.look_at_addition();
        if self.has_ended_additions() {
            let access = self.clone();
            runtime.spawn(async move {
                let _alone = access.0.step.lock().await;
                access.forget_ended_additions().await;
            });
        }
        if self.household().has_windows() {
            let access = self.clone();
            runtime.spawn(async move {
                for closing in access.household().take_ended().await {
                    access.end_window(closing, Authentication::WindowEnded);
                }
            });
        }
    }
}
