//! The first member, enrolled from the host (PRD FR-3, FR-7; D101, D193, D200; Story 9.2).
//!
//! The administrator may have the instance and no session, or no browser that begins the enrollment. Then root names the
//! first member at the host and types the admin recovery code, which is looked at as for a recovery and with the same
//! tries ([`Access::redeem`]). A right one gives an enrollment token, once more 128 random bits that are good once and
//! for a short time ([`Redemption`]).
//!
//! The token stands in the place of the administrator's session and of the step-up in it, and of nothing else: root and
//! the paper together say what the passkey of the administrator would. It is for the one member who was named. It is
//! made while the setup waits for its first member, as in the browser ([`Access::first_member_due`]), and the making of it
//! ends the enrollment that is under way, as a confirmation there does. Each of the two ways ends the other.
//!
//! The browser that brings it makes the passkey of the member and gets the session of the enrollment. From there on
//! nothing differs but what is told: the audit log and the alerts say that it was begun at the host.
//!
//! An adult who is added (Story 9.5) comes the same way, with a token that [`super::adding`] gives for the passphrase of
//! the one who adds them. What a token is good for is told by whom it names: that member and nobody else.

use vilicus_crypto::SecretText;
use vilicus_proto::admin::{AdminTokenState, HostEnrollment};
use vilicus_proto::client::{NamedMember, NewMember, NewPasskey, SetupCode};
use vilicus_proto::gateway::NewHostEnrollment;
use vilicus_proto::one_time_token::OneTimeToken;

use super::adding::{ADD_COMMAND, seconds};
use super::enrolling::checked_name;
use super::finishing::open_step;
use super::recovery::{CannotRecover, Redeemed};
use super::*;

/// The command that gives the token, as the Core's log names it.
pub const ENROLL_FIRST_COMMAND: &str = "vilicus member enroll-first";

/// The page that takes the token, under the name of the instance.
pub const ENROLLMENT_PAGE: &str = "/enroll";

/// On whose word a member is enrolled.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Word {
    /// The administrator confirmed it in this session.
    InSession(SessionHandle),
    /// Root had a token made, and this browser brought it.
    AtHost(SetupSession),
}

impl Word {
    pub(super) const fn is_from_host(self) -> bool {
        matches!(self, Self::AtHost(_))
    }

    /// Uses it up, as the session of the enrollment opens. It has ended already when somebody else took it away.
    pub(super) fn ends(self, state: &mut State, now: Duration) -> Result<(), ApiError> {
        match self {
            Self::InSession(session) => {
                let ended = state.sessions.end(session, now);
                ended.map(drop).ok_or(ApiError::SessionEnded)
            }
            Self::AtHost(session) => {
                if !state.from_host.is_held_by(session, now) {
                    return Err(ApiError::SetupSessionEnded);
                }
                state.from_host.end();
                Ok(())
            }
        }
    }
}

/// Whom root named, under the id they get.
#[derive(Clone)]
struct Named {
    member: Id,
    new: NewMember,
}

/// The enrollment token, and for whom it is.
#[derive(Default)]
pub(super) struct FromHost {
    redemption: Redemption,
    named: Option<Named>,
}

impl FromHost {
    /// Whether the browser of `session` may make the passkey.
    pub(super) fn is_held_by(&mut self, session: SetupSession, now: Duration) -> bool {
        self.redemption.is_held_by(session, now)
    }

    /// Has `token` wait, for the one member `named`, under the id they get. It is over with the time that began at `now`.
    pub(super) fn wait_for(
        &mut self,
        token: OneTimeToken,
        (member, new): (Id, NewMember),
        now: Duration,
        at: UtcMillis,
    ) {
        self.redemption.wait_for(token, now, at);
        self.named = Some(Named { member, new });
    }

    /// Whether a token for `member` waits, or a browser has brought it.
    pub(super) fn is_for(&mut self, member: Id, now: Duration) -> bool {
        let is_named = self
            .named
            .as_ref()
            .is_some_and(|named| named.member == member);
        let status = self.redemption.status(now);
        is_named && status.is_some_and(|token| token.state != AdminTokenState::Over)
    }

    /// Whoever has the token, or brought it, makes no passkey any more.
    pub(super) fn end(&mut self) {
        self.redemption.end();
        self.named = None;
    }
}

/// Why the first member is not to be enrolled now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotDue {
    /// Whether they are cannot be said.
    Unavailable,
    /// The instance has no administrator, or it is not the one who asks.
    NoAdministrator,
    /// The setup waits for something else first.
    OpenStep,
    /// There is a member.
    HasMember,
    /// There is one whom root had enrolled, and nobody said yet that it is the person who was named.
    Unchecked,
    /// The data directory has a household that `core.db` does not know.
    OtherHousehold,
}

impl From<ApiError> for NotDue {
    fn from(_: ApiError) -> Self {
        Self::Unavailable
    }
}

impl From<NotDue> for ApiError {
    /// To whoever is not the administrator of such a setup there is no such thing.
    fn from(why: NotDue) -> Self {
        match why {
            NotDue::Unavailable => Self::StorageUnavailable,
            NotDue::NoAdministrator | NotDue::OpenStep | NotDue::HasMember | NotDue::Unchecked => {
                Self::NotFound
            }
            NotDue::OtherHousehold => Self::OtherHousehold,
        }
    }
}

/// Why root gets no enrollment token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CannotEnroll {
    /// It is not the time for one.
    NotDue(NotDue),
    /// No member can have that name.
    Name,
    /// The code was not looked at, or no token could be made.
    Code(CannotRecover),
}

impl From<NotDue> for CannotEnroll {
    fn from(why: NotDue) -> Self {
        Self::NotDue(why)
    }
}

impl From<CannotRecover> for CannotEnroll {
    fn from(why: CannotRecover) -> Self {
        Self::Code(why)
    }
}

/// The name of a member as the Core would store it, for whoever types one at the host; `None` for one it would refuse.
pub fn member_name(typed: &str) -> Option<String> {
    checked_name(typed).ok()
}

/// The same as [`Access::first_member_due`], as far as `known` says.
fn due_in(known: &Known, by: Option<Id>) -> Result<(), NotDue> {
    if known.is_unsettled {
        return Err(NotDue::Unavailable);
    }
    let own = known.administrator.as_ref();
    let own = own.filter(|own| by.is_none_or(|by| by == own.member));
    let own = own.ok_or(NotDue::NoAdministrator)?;
    if !known.members.is_empty() {
        return Err(match own.unchecked_member {
            Some(_) => NotDue::Unchecked,
            None => NotDue::HasMember,
        });
    }
    match open_step(own) {
        Some(_) => Err(NotDue::OpenStep),
        None => Ok(()),
    }
}

impl Access {
    /// Whether the setup waits for its first member: by the word of the administrator `by`, or of root.
    pub(crate) async fn first_member_due(&self, by: Option<Id>) -> Result<(), NotDue> {
        let known = self.settled_again().await?;
        due_in(&known, by)?;
        drop(known);
        // Looked at now, and not as the Core began: what comes next is written on paper.
        match self.has_other_household().await? {
            true => Err(NotDue::OtherHousehold),
            false => Ok(()),
        }
    }

    /// Has root, who typed `typed` as the admin recovery code, have an enrollment token for `new` if it is that. `owed` is
    /// the entry of a token that is made. The enrollment that is under way ends then, with the session it had.
    pub(crate) async fn enroll_first(
        &self,
        new: NewMember,
        typed: SecretText,
        owed: OwedEntry,
    ) -> Result<Redeemed, CannotEnroll> {
        // Held to the end: a member who is about to be stored is, and none is stored beside the token.
        let _alone = self.0.step.lock().await;
        self.first_member_due(None).await?;
        let named = (
            new_id(self.0.clocks.read().wall).map_err(|_| CannotRecover::NoToken)?,
            NewMember {
                name: checked_name(&new.name).map_err(|_| CannotEnroll::Name)?,
                ..new
            },
        );
        let due = |known: &Known| due_in(known, None).map_err(CannotEnroll::from);
        let redeemed = self.token_for(typed, owed, due, |state, token, now| {
            state.sessions.end_all(|session| session.is_enrolling);
            state.enrolling = Enrolling::default();
            state
                .from_host
                .wait_for(token, named, now.monotonic, now.wall);
            state.forget_ended(now.monotonic);
        });
        redeemed.await
    }

    /// How far the enrollment that root began has come.
    pub(crate) fn host_enrollment(&self) -> HostEnrollment {
        let now = self.now();
        let mut state = self.state();
        state.forget_ended(now);
        if state.enrolling.is_open_from_host() {
            return HostEnrollment::Enrolling;
        }
        match state
            .from_host
            .redemption
            .status(now)
            .map(|token| token.state)
        {
            Some(AdminTokenState::Waiting) => HostEnrollment::Waiting,
            Some(AdminTokenState::InUse) => HostEnrollment::InUse,
            Some(AdminTokenState::Over) | None => HostEnrollment::Nothing,
        }
    }

    /// The first member, while nobody said that it is the person whom root named.
    pub(crate) async fn unchecked_member(&self) -> Result<Option<Id>, NotDue> {
        let known = self.settled_again().await?;
        if known.is_unsettled {
            return Err(NotDue::Unavailable);
        }
        Ok(known
            .administrator
            .as_ref()
            .and_then(|own| own.unchecked_member))
    }

    /// Ends every session of the first member, whom nobody checked yet: root had the Gateway started again, and they sign
    /// in from now on ([`unchecked`]). False when there is no such member.
    pub(crate) async fn sign_first_member_out(&self) -> Result<bool, NotDue> {
        let first = self.unchecked_member().await?;
        let first = first.map(|member| self.sign_out_unchecked(Unchecked::Member(member)));
        Ok(first.is_some())
    }

    /// Whether the first member, whom nobody checked yet, has a session; `None` when there is no such member.
    pub(crate) async fn is_first_member_signed_in(&self) -> Result<Option<bool>, NotDue> {
        let first = self.unchecked_member().await?;
        let now = self.now();
        Ok(first.map(|member| self.state().sessions.has_one_of(member, now)))
    }

    /// Stores, with the entry `owed`, that root saw the person they named signed in as the first member. False when nobody
    /// waited for that any more.
    pub(crate) async fn first_member_is_checked(&self, owed: OwedEntry) -> Result<bool, NotDue> {
        let mut known = self.known().await?;
        let checked = self.core_db()?.passkeys(move |tables| {
            let own = tables.administrator()?;
            let Some(first) = own.and_then(|own| own.unchecked_member) else {
                return Ok(None);
            };
            tables.set_unchecked_member(None)?;
            keep_entry(tables, &owed)?;
            Ok(Some((first, tables.administrator()?)))
        });
        let checked = checked.await.map_err(|_| NotDue::Unavailable)?;
        let Some((first, administrator)) = checked else {
            return Ok(false);
        };
        known.administrator = administrator;
        self.state().signed_out.forget(Unchecked::Member(first));
        Ok(true)
    }

    /// Has the browser that brings `code`, which is spent by it, make the passkey of whoever root named.
    pub(crate) async fn open_host_enrollment(
        &self,
        code: &SetupCode,
    ) -> Result<NewHostEnrollment, ApiError> {
        let how = Authentication::EnrollmentOpened;
        let brought = self.brought(code, |state| &mut state.from_host.redemption);
        let opened = brought.await.and_then(|secret| {
            let named = self.held_enrollment(SetupSession::of(&secret))?;
            self.token_brought(named.member, code)?;
            Ok((secret, named))
        });
        let (secret, named) = opened.map_err(|told| self.failed(how, Failed::new(told)))?;
        let left = self.state().adding.left(named.member, self.now());
        let (whose, command) = match left {
            None => ("the first member", ENROLL_FIRST_COMMAND),
            Some(_) => ("the adult who is added", ADD_COMMAND),
        };
        log::line(format_args!(
            "the enrollment token was used: a browser may make the passkey of {whose} now. If it is not yours, run \
             `{command}` as root, which takes that from it"
        ));
        let opened = NewHostEnrollment {
            secret,
            named: NamedMember {
                member: named.new,
                seconds_left: left.map(seconds),
            },
        };
        let trail = &self.0.trail;
        trail.authenticated(None, how, AuditOutcome::Done).await;
        Ok(opened)
    }

    /// Whom the browser of `session` makes a passkey for.
    fn held_enrollment(&self, session: SetupSession) -> Result<Named, ApiError> {
        self.look_at_addition();
        let now = self.now();
        let from_host = &mut self.state().from_host;
        let is_held = from_host.is_held_by(session, now);
        let named = from_host.named.clone().filter(|_| is_held);
        named.ok_or(ApiError::SetupSessionEnded)
    }

    /// Begins the passkey of whom root named, for the browser that shows `secret`. The one it began before is over.
    pub(crate) async fn begin_host_enrollment(
        &self,
        secret: &SessionSecret,
    ) -> Result<NewPasskey, ApiError> {
        let _alone = self.0.step.lock().await;
        let session = SetupSession::of(secret);
        let Named { member, new } = self.held_enrollment(session)?;
        self.is_named_due(member).await?;
        // The time to make it is counted from here. How often it is asked for is bounded by what the browser holds.
        let confirmed = (Word::AtHost(session), self.now());
        let begun = self.begin_with_passkey(confirmed, (member, new.name, new.language));
        let asked = begun.await?;
        // For a page that was loaded again, or that learns here that somebody else was named.
        let left = self.state().adding.left(member, self.now());
        Ok(NewPasskey {
            seconds_left: left.map(seconds),
            ..asked
        })
    }

    /// Takes the passkey of whom root named and the key of their browser, the one that shows `secret`, and opens the
    /// session of their enrollment. Nothing else is done with the token from then on.
    pub(crate) async fn enroll_from_host(
        &self,
        secret: &SessionSecret,
        made: MadePasskey,
    ) -> Result<NewSession, ApiError> {
        let session = SetupSession::of(secret);
        let named = self.held_enrollment(session)?;
        self.is_named_due(named.member).await?;
        self.open_on(Word::AtHost(session), None, made).await
    }
}
