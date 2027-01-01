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
//! started again and then has the Core end every session ([`Access::begin_to_finish`]). The operator then has their
//! passkey checked in a window that has nothing of the old Gateway, which shows a number (`checking`), and root types it
//! at the host ([`Access::admin_code`]). Only then there is a code, which goes to root and to no browser, and its hash is
//! stored once groups of it were typed back ([`Access::keep_admin_code`]).
//!
//! Where the passkey cannot be used in such a window, root has the check passed over ([`Access::pass_over_check`]). A
//! session shows a number from then on, in the browser that the old Gateway served too. Nobody can say whose session it
//! is then, so the adults and the instance admin are told, and `vilicus status` says it until a code is made with the
//! check. An operator who says that the page refused their passkey has no such way until root begins again: it is what
//! somebody sees whose passkey is not the one that is stored. The Core sees refusals too, and anybody can cause them, so
//! they are told to root and close nothing.
//!
//! The number says nothing of the browser that is stored with the passkey. So the last thing root's command does is to see
//! the operator sign in with it, and until then, or until root goes on without, the setup waits ([`OpenStep::SignIn`]).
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
    Account, DestinationNext, PushDestination, RetypedGroups, ServerStep, SetupStep, ShownSecret,
    TypedReference,
};
use vilicus_proto::value::Cbor;
use vilicus_proto::wire::{self, DecodeError, Fields, Wire};
use vilicus_storage::{PushDestinationRow, WipedText};

use super::checking::Check;
use super::*;
use crate::alert::InstanceAdminAlert;
use crate::audit::Audited;
use crate::core_db::record_owed;
use crate::passkeys::step_up::Done;
use crate::push::destinations::NewDestination;
use crate::push::receipt::NotConfirmed;
use crate::push::{self, DestinationRefused};
use crate::unlock::current_cost;

/// The steps in the audit log.
const DESTINATION: ActionName = ActionName::from_static("administrator.destination");
const MEMBER_DESTINATION: ActionName = ActionName::from_static("member.destination");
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
    /// No check and no session that counts has that number.
    OtherNumber,
    /// The operator's passkey was refused in the check, so it is not passed over now.
    CheckRefused,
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

/// The change of where somebody is alerted, the administrator or a member. It has the test sent there, and nothing changes
/// before that arrived.
struct ChangeDestination<const OF_ADMIN: bool>(PushDestination);

impl<const OF_ADMIN: bool> Wire for ChangeDestination<OF_ADMIN> {
    fn to_cbor(&self) -> Cbor {
        self.0.to_cbor()
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        PushDestination::from_cbor(value).map(Self)
    }
}

impl<const OF_ADMIN: bool> StepUpAction for ChangeDestination<OF_ADMIN> {
    const NAME: ActionName = if OF_ADMIN {
        ActionName::from_static("administrator.change_destination")
    } else {
        ActionName::from_static("member.change_destination")
    };
    type Context = Destinations;

    fn run(self, member: Id, destinations: Destinations) -> Done<'static> {
        Box::pin(async move {
            let recipient = if OF_ADMIN {
                AlertRecipient::InstanceAdmin
            } else {
                AlertRecipient::Member(member)
            };
            let sent = destinations.test(destination_of(recipient, &self.0));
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
    type Context = Lent;

    fn run(self, member: Id, lent: Lent) -> Done<'static> {
        Box::pin(async move {
            let replaced = lent.access()?.replace_code(member).await;
            replaced.map_err(|_| NotDone)
        })
    }
}

/// `given`, as where `recipient` is alerted first.
pub(super) fn destination_of(recipient: AlertRecipient, given: &PushDestination) -> NewDestination {
    NewDestination {
        recipient,
        is_second: false,
        host: given.host.clone(),
        port: given.port,
        topic: given.topic.clone(),
        token: given.token.clone().map(WipedText::new),
        language: given.language,
    }
}

/// What somebody is told of a test that did not go, or of a reference that confirms nothing.
pub(super) fn told_of(why: NotConfirmed) -> ApiError {
    match why {
        NotConfirmed::Destination(refused) => told_of_destination(refused),
        NotConfirmed::TooMany => ApiError::PushTooMany,
        NotConfirmed::NotSent => ApiError::PushNotSent,
        NotConfirmed::NoTest => ApiError::PushTestOver,
        NotConfirmed::WrongReference => ApiError::PushReferenceRefused,
        NotConfirmed::NotStored => ApiError::StorageUnavailable,
    }
}

pub(super) fn told_of_destination(refused: DestinationRefused) -> ApiError {
    match refused {
        DestinationRefused::Host | DestinationRefused::Port => ApiError::PushHostRefused,
        DestinationRefused::Topic => ApiError::PushTopicRefused,
        DestinationRefused::Token => ApiError::PushTokenRefused,
        DestinationRefused::Guessable => ApiError::PushTopicGuessable,
    }
}

/// How often somebody shows that it is still them.
pub(super) fn proof_minutes() -> u16 {
    u16::try_from(SESSION_PROOF.as_secs() / 60).unwrap_or(u16::MAX)
}

/// What waits for a person, until the setup is finished.
#[derive(Default)]
pub(super) struct Finishing {
    /// The number of each session that asked, once root began and the check was passed over.
    numbers: Vec<(SessionHandle, String)>,
    /// What root waits for since they began; `None` when nobody finishes anything.
    pub(super) check: Option<Check>,
    /// When the operator last said that their passkey was refused in the check. It outlasts the command, and a check that
    /// succeeds ends it.
    pub(super) refused_at: Option<UtcMillis>,
    /// When the administrator whom root checks came back, if they did.
    recovered_at: Option<UtcMillis>,
    code: Option<Shown>,
    backup: Option<(SessionHandle, ShownBackupSecret)>,
}

/// The code that root was shown.
struct Shown {
    code: ShownAdminCode,
    /// It was given for the number of a session.
    is_check_passed_over: bool,
}

impl Finishing {
    /// Forgets what waits in the sessions that `lasts` does not hold for.
    pub(super) fn keep_of(&mut self, lasts: impl Fn(&SessionHandle) -> bool) {
        self.numbers.retain(|(session, _)| lasts(session));
        self.backup = self.backup.take().filter(|(session, _)| lasts(session));
    }

    /// Forgets a code that was given for the number of a session.
    pub(super) fn end_unchecked_code(&mut self) {
        self.code = self.code.take().filter(|code| !code.is_check_passed_over);
    }

    /// The number of `session`, once the check was passed over.
    fn number_of(&mut self, session: SessionHandle) -> Result<Option<String>, CryptoError> {
        if !self.check.as_ref().is_some_and(Check::is_passed_over) {
            return Ok(None);
        }
        if let Some((_, number)) = self.numbers.iter().find(|(of, _)| *of == session) {
            return Ok(Some(number.clone()));
        }
        let number = self.draw_number()?;
        self.numbers.push((session, number.clone()));
        Ok(Some(number))
    }

    /// A number that nothing shows yet.
    pub(super) fn draw_number(&self) -> Result<String, CryptoError> {
        loop {
            let mut drawn = [0; size_of::<u32>()];
            os_random(&mut drawn)?;
            let number = u32::from_be_bytes(drawn) % NUMBERS;
            let number = format!("{number:0NUMBER_DIGITS$}");
            let is_shown = self
                .check
                .as_ref()
                .is_some_and(|check| check.shows(&number));
            if !is_shown && self.numbers.iter().all(|(_, other)| *other != number) {
                return Ok(number);
            }
        }
    }
}

/// Whether root did not look yet at who `administrator` is: there is no code of theirs, or they came back with it, or the
/// browser that is stored with their passkey was not seen since.
pub(crate) fn is_unchecked(administrator: &AdministratorRow) -> bool {
    administrator.recovery_code.is_none()
        || administrator.recovered_at.is_some()
        || administrator.sign_in_due_at.is_some()
}

/// What the setup of the instance of `administrator` waits for.
pub(crate) fn open_step(administrator: &AdministratorRow) -> Option<OpenStep> {
    let has_code = administrator.recovery_code.is_some();
    if !has_code || administrator.recovered_at.is_some() || administrator.replacing_at.is_some() {
        Some(OpenStep::RecoveryCode)
    } else if administrator.sign_in_due_at.is_some() {
        Some(OpenStep::SignIn)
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

/// Whether `administrator` has a code that is not being replaced already, and nothing at the host waits for them.
fn can_replace(administrator: &AdministratorRow) -> bool {
    !is_unchecked(administrator) && administrator.replacing_at.is_none()
}

/// A new secret as it is told, once, and what waits for its groups.
pub(super) fn told<K: SecretKind>()
-> Result<(ShownSecret, vilicus_crypto::ShownSecret<K>), CryptoError> {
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
pub(super) fn confirmed<K: SecretKind>(
    shown: vilicus_crypto::ShownSecret<K>,
    typed: &RetypedGroups,
) -> Result<ConfirmedSecret<K>, vilicus_crypto::ShownSecret<K>> {
    let groups: Vec<&str> = typed.groups.iter().map(String::as_str).collect();
    match <[&str; RETYPED_GROUPS]>::try_from(groups) {
        Ok(groups) => shown.confirm(groups).map_err(|refused| refused.shown),
        Err(_) => Err(shown),
    }
}

/// Has the adults told, or the instance admin while there are none, and the instance admin too once there are.
fn tell_of_passing_over(
    tables: &CoreTables<'_>,
    at: UtcMillis,
) -> Result<(), vilicus_storage::Error> {
    queue::raise(
        tables,
        &AdultsAlert::AdministratorUnchecked { at }.into(),
        1,
        at,
    )?;
    if !queue::adults(tables)?.is_empty() {
        let too = InstanceAdminAlert::AdministratorUnchecked { at };
        queue::raise(tables, &too.into(), 1, at)?;
    }
    Ok(())
}

impl Access {
    /// Who is logged in with `session`, and what the setup waits for if it is the administrator.
    pub(super) async fn state_in(
        &self,
        session: SessionHandle,
        member: Id,
    ) -> Result<SessionState, ApiError> {
        if let Some(enrolling) = self.enrolling_in(session).await? {
            return Ok(enrolling);
        }
        let proposed = self.proposed_window().await?;
        let (step, account) = {
            let known = self.settled_again().await?;
            let own = known.administrator.as_ref();
            let own = own.filter(|own| own.member == member);
            // The browser forgets the key of a member once it hears that there is none.
            let first = (known.members.is_empty() && !known.is_unsettled).then_some(
                if known.has_other_household {
                    SetupStep::OtherHousehold
                } else {
                    SetupStep::FirstMember
                },
            );
            let step = own.map(|own| (open_step(own), own.recovery_code.is_some(), first));
            (
                step,
                own.is_none()
                    .then(|| self.account_of(&known, member, proposed)),
            )
        };
        let setup = match step {
            None => None,
            Some((Some(OpenStep::RecoveryCode), has_code, _)) => {
                let number = self.state().finishing.number_of(session);
                let number = number.map_err(|_| ApiError::StorageUnavailable)?;
                Some(SetupStep::Server(ServerStep { number, has_code }))
            }
            Some((Some(OpenStep::SignIn), ..)) => Some(SetupStep::SignedIn),
            Some((Some(OpenStep::Destination), ..)) => Some(SetupStep::Destination),
            Some((Some(OpenStep::BackupSecret), ..)) => Some(SetupStep::BackupSecret),
            Some((Some(OpenStep::DestinationAgain), ..)) => Some(SetupStep::DestinationAgain),
            Some((None, _, first)) => first,
        };
        // One thing after the other: what the setup waits for comes first.
        let notices = if setup.is_none() {
            self.notices(member).await?
        } else {
            Vec::new()
        };
        Ok(SessionState {
            member,
            account: account.unwrap_or(Account::Administrator),
            proof_minutes: proof_minutes(),
            setup,
            enrollment: None,
            enrollment_seconds_left: None,
            notices,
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
        let member = read.as_ref().map(|(administrator, _)| administrator.member);
        let (token, check_refused_at, check_refusal_seen_at, is_signed_in) = {
            let mut state = self.state();
            let token = state.redemption.status(read_at.monotonic);
            let check = state.finishing.check.as_ref();
            let seen_at = check.and_then(Check::refusal_seen_at);
            let refused_at = state.finishing.refused_at;
            let sessions = &mut state.sessions;
            let is_signed_in =
                member.is_some_and(|member| sessions.has_one_of(member, read_at.monotonic));
            (token, refused_at, seen_at, is_signed_in)
        };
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
                        registered_at: passkey.registered_at.wall,
                        signed_in_at: passkey.signed_in_at,
                    })
                    .collect(),
                recovered_at: administrator.recovered_at,
                replacing_at: administrator.replacing_at,
                destination_again_at: administrator.destination_again_at,
                check_passed_over_at: administrator.check_passed_over_at,
                check_refused_at,
                check_refusal_seen_at,
                sign_in_due_at: administrator.sign_in_due_at,
                sign_in_passed_over_at: administrator.sign_in_passed_over_at,
                is_signed_in,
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
        state.end_tokens();
        state.finishing = Finishing {
            check: Some(Check::new(now)),
            refused_at: state.finishing.refused_at,
            recovered_at: administrator.recovered_at,
            ..Finishing::default()
        };
        Ok(())
    }

    /// A new admin recovery code, for root, who typed the `number` that the operator sees. Nothing is stored of it yet.
    pub(crate) fn admin_code(&self, number: &str) -> Result<ShownSecret, CannotFinish> {
        let now = self.now();
        let mut state = self.state();
        // Those that ended by themselves say nothing any more.
        state.forget_ended(now);
        let finishing = &mut state.finishing;
        let check = finishing.check.as_ref().ok_or(CannotFinish::NotBegun)?;
        let is_checked = check.shows(number);
        if is_checked && !check.lasts(now) {
            return Err(CannotFinish::NotBegun);
        }
        let is_of_session = finishing.numbers.iter().any(|(_, shown)| shown == number);
        if !is_checked && !is_of_session {
            return Err(CannotFinish::OtherNumber);
        }
        if !is_checked && check.is_closed() {
            return Err(CannotFinish::CheckRefused);
        }
        // The one before gives its place in the key memory back first.
        finishing.code = None;
        let (told, code) = told().map_err(|_| CannotFinish::NoCode)?;
        finishing.code = Some(Shown {
            code,
            is_check_passed_over: !is_checked,
        });
        if is_checked {
            finishing.refused_at = None;
        }
        Ok(told)
    }

    /// Whether the administrator has a session. Root ended every one as they began, and nobody opens one without the key
    /// of a browser that is paired with them and their passkey.
    pub(crate) async fn is_signed_in(&self) -> Result<bool, CannotFinish> {
        let member = {
            let known = self.known().await?;
            let administrator = known.administrator.as_ref();
            administrator.ok_or(CannotFinish::NoAdministrator)?.member
        };
        let now = self.now();
        Ok(self.state().sessions.has_one_of(member, now))
    }

    /// Has the setup wait no more for the sign-in of the administrator, with the entry `owed`: they did, or root goes on
    /// without. False when it did not wait.
    pub(crate) async fn end_sign_in(
        &self,
        is_passed_over: bool,
        owed: OwedEntry,
    ) -> Result<bool, CannotFinish> {
        let at = self.0.clocks.read().wall;
        let passed_over_at = is_passed_over.then_some(at);
        let ended = self.does_step(OpenStep::SignIn, owed, move |tables| {
            tables.end_sign_in_due(passed_over_at)?;
            Ok(true)
        });
        Ok(ended.await?)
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
        let Shown {
            code,
            is_check_passed_over,
        } = shown.ok_or(CannotFinish::NotBegun)?;
        let code = match confirmed(code, typed) {
            Ok(code) => code,
            Err(code) => {
                self.state().finishing.code.get_or_insert(Shown {
                    code,
                    is_check_passed_over,
                });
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
            if is_check_passed_over {
                tables.set_check_passed_over(at)?;
                tell_of_passing_over(tables, at)?;
            } else {
                // The number of a session would have been that of somebody who is signed in.
                tables.set_sign_in_due(at)?;
            }
            // A token that the code before gave is over with it.
            access.state().end_tokens();
            Ok(true)
        });
        if !kept.await? {
            return Err(CannotFinish::NotBegun);
        }
        let finishing = &mut self.state().finishing;
        finishing.check = None;
        finishing.numbers.clear();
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
        self.begin_step_up(by, ReplaceCode, self.lent()).await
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

    /// Has a test sent to `given`, for whoever is in the session `by` was let into. Where they have a destination
    /// already, they confirm the change first, and the test goes as they do.
    pub(crate) async fn test_destination(
        &self,
        by: &Admitted,
        given: PushDestination,
    ) -> Result<DestinationNext, ApiError> {
        self.may_begin_to_change_account(by).await?;
        let (recipient, is_first) = self.place_of(by.member).await?;
        let destinations = self.destinations();
        let new = destination_of(recipient, &given);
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
        let destinations = destinations.clone();
        let prompt = match recipient {
            AlertRecipient::InstanceAdmin => {
                let action = ChangeDestination::<true>(given);
                self.begin_step_up(by, action, destinations).await
            }
            AlertRecipient::Member(_) => {
                let action = ChangeDestination::<false>(given);
                self.begin_step_up(by, action, destinations).await
            }
        };
        prompt.map(DestinationNext::Confirmed)
    }

    /// Whom `member` is alerted as, and whether that is nowhere yet. An administrator whom root did not check has no such
    /// thing.
    async fn place_of(&self, member: Id) -> Result<(AlertRecipient, bool), ApiError> {
        let is_member = {
            let known = self.known().await?;
            known.members.iter().any(|row| row.id == member)
        };
        if !is_member {
            let is_first = self.has_no_destination(member).await?;
            return Ok((AlertRecipient::InstanceAdmin, is_first));
        }
        let own = AlertRecipient::Member(member);
        let read = self
            .core_db()?
            .passkeys(|tables| tables.push_destinations());
        let rows = read.await.map_err(|_| ApiError::StorageUnavailable)?;
        Ok((own, !rows.iter().any(|row| row.recipient == own)))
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

    /// Keeps the destination whose test shows what whoever is in the session `by` was let into `typed`, in place of the
    /// one they had, with its entry and, for the administrator, the step of the setup: all of it, or nothing. The place
    /// they had is told, and so is every adult ([`push::former`]).
    pub(crate) async fn keep_destination(
        &self,
        by: &Admitted,
        typed: &TypedReference,
    ) -> Result<SessionState, ApiError> {
        let member = by.member;
        let (recipient, _) = self.place_of(member).await?;
        let is_admin = recipient == AlertRecipient::InstanceAdmin;
        let action = if is_admin {
            DESTINATION
        } else {
            MEMBER_DESTINATION
        };
        let owed = self.entry_of_step(member, action, &member).await?;
        let (at, entry) = (self.0.clocks.read().wall, owed.clone());
        let (access, session) = (self.clone(), by.handle);
        let along = Box::new(move |tables: &CoreTables<'_>| {
            if access.may_change_account(tables, member, session)?.is_err() {
                let refused = std::io::Error::other("whoever asked may not change it now");
                return Err(vilicus_storage::Error::Io(refused));
            }
            if is_admin {
                tables.set_destination_confirmed(at)?;
            }
            keep_entry(tables, &entry)
        });
        let destinations = self.destinations();
        let kept = destinations.confirm_with(recipient, false, &typed.reference, along);
        if let Err(why) = kept.await {
            // What the transaction refused for is there still.
            self.may_begin_to_change_account(by).await?;
            return Err(told_of(why));
        }
        if is_admin {
            // The step is done, and is read again.
            *self.0.known.lock().await = None;
        }
        self.account_changed(member);
        record_owed(&self.0.trail, self.core_db()?, &owed).await;
        self.state_in(by.handle, member).await
    }

    /// Whether the administrator `member` has no destination yet. To anybody else, and before root checked them, there is
    /// no such thing.
    async fn has_no_destination(&self, member: Id) -> Result<bool, ApiError> {
        let known = self.known().await?;
        let own = known.administrator.as_ref();
        let own = own.filter(|own| own.member == member);
        let own = own.filter(|own| !is_unchecked(own));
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
