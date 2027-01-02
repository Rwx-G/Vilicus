//! The requests of a session (AD-21, D184; Story 7.7).
//!
//! A cookie says which session a request is for, and not that it is its browser's: a cookie is copied. So each request
//! is signed by the device of the session. [`Access::admit`] looks, in this order:
//!
//! 1. for the session of the cookie, which lasts;
//! 2. that its device signed the request as it came, for this session and with this counter;
//! 3. that the request the Gateway made of it is the one the Core reads in what was signed;
//! 4. that the session may ask this: one in which somebody is being enrolled does that alone, and no other does it
//!    ([`Of`]);
//! 5. under the lock of the sessions, that the session lasts still, that its counter is above the last one, and that
//!    its member showed who they are not too long ago ([`SESSION_PROOF`]).
//!
//! Only then the counter moves. A request that is refused leaves it where it is, so nobody makes the requests of a
//! member old by sending others.
//!
//! A request that is signed for the id the session had before its member last used a passkey is refused, so that nothing
//! signed ahead outlives a passkey. It may ask for the new id alone ([`Access::session_id`]).
//!
//! What is wrong with a signature or with a counter, and a ticket that nobody was given, is in the audit log, and
//! closes nothing: whoever has the cookie alone would otherwise log its member out.

use vilicus_proto::client::{SessionId, SessionProof, read_signed};
use vilicus_proto::gateway::{ContentTicket, SessionRequest};
use vilicus_proto::signed::SignedRequest;
use vilicus_types::ErrorCode;

use super::*;
use crate::passkeys::ceremony::Proving;
use crate::passkeys::sessions::{Need, NotTaken, Numbered};
use crate::passkeys::tickets::Taken;

/// A request of a session that was let in: who asks, and in which session. [`Access::admit`] alone gives one, and all
/// that a session does takes one, so nothing is done for a cookie by itself.
#[derive(Debug)]
#[must_use = "it is what the request was signed for"]
pub struct Admitted {
    pub(super) handle: SessionHandle,
    pub(super) member: Id,
}

impl Admitted {
    /// That of a session of `member` that no login began.
    #[cfg(test)]
    pub(crate) fn of_for_tests(member: Id) -> Self {
        let secret = SessionSecret::from_bytes([0; _]);
        Self {
            handle: SessionHandle::of(&secret),
            member,
        }
    }

    /// Whose session it is.
    pub const fn member(&self) -> Id {
        self.member
    }
}

/// What a request needs, and whether it is something its member does, unless the page says that it asks by itself
/// ([`vilicus_proto::client::BY_ITSELF`]). The page asks who is logged in and for its stream by itself, and
/// for a challenge as it asks the member. What brings a passkey is a use once the passkey is accepted
/// ([`Sessions::prove`](crate::passkeys::sessions::Sessions::prove)), and not for being sent. A lock takes access away
/// alone, so whoever sits there may ask for it, as for the end of the session. The kill switch does too.
const fn terms(request: &SessionRequest) -> (Need, bool) {
    match request {
        // The page looks at the clock, at the kill switch, at how many alerts there are and at who waits by itself, on every
        // page.
        SessionRequest::State
        | SessionRequest::Changes
        | SessionRequest::Clock
        | SessionRequest::KillSwitch
        | SessionRequest::UnseenAlerts
        | SessionRequest::PendingAdditions => (Need::Proof, false),
        SessionRequest::SessionId
        | SessionRequest::ProofChallenge
        | SessionRequest::Prove(_)
        | SessionRequest::Logout(_)
        | SessionRequest::Lock(_)
        | SessionRequest::TriggerKillSwitch(_)
        | SessionRequest::StepUp(_) => (Need::Nothing, false),
        SessionRequest::BeginBackupSecret
        | SessionRequest::ReplaceRecoveryCode
        | SessionRequest::BeginMemberPasskey
        | SessionRequest::TestDestination(_)
        | SessionRequest::TestDestinationAgain
        | SessionRequest::ConfirmDestination(_)
        | SessionRequest::BeginEnrollment(_)
        | SessionRequest::OpenEnrollment(_)
        | SessionRequest::SetPassphrase(_)
        | SessionRequest::BeginRecoverySecret
        | SessionRequest::ConfirmRecoverySecret(_)
        | SessionRequest::TestMemberDestination(_)
        | SessionRequest::FinishEnrollment(_)
        | SessionRequest::Unlock(_)
        | SessionRequest::Profile
        | SessionRequest::SetLanguage(_)
        | SessionRequest::BeginPasskey
        | SessionRequest::AddPasskey(_)
        | SessionRequest::RemovePasskey(_)
        | SessionRequest::ChangePassphrase(_)
        | SessionRequest::ConfirmNewRecoverySecret(_)
        | SessionRequest::ConfirmBackupSecret(_)
        | SessionRequest::ExternalContent(_)
        | SessionRequest::PrivateDestinations
        | SessionRequest::Members
        | SessionRequest::Devices
        | SessionRequest::RemoveDevice(_)
        | SessionRequest::NameDestination(_)
        | SessionRequest::RemoveDestination(_)
        | SessionRequest::RefuseAddition(_)
        | SessionRequest::TakeOverAddition(_)
        | SessionRequest::AuditSink
        | SessionRequest::SetAuditSink(_)
        | SessionRequest::RemoveAuditSink(_)
        | SessionRequest::AuditLog(_)
        | SessionRequest::AcknowledgeClock(_)
        | SessionRequest::Alerts
        | SessionRequest::MarkAlertsSeen(_)
        | SessionRequest::Resume(_) => (Need::Proof, true),
    }
}

/// The sessions that may ask something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Of {
    /// All of them.
    Any,
    /// Those of somebody who is stored: the administrator or a member.
    Account,
    /// Those in which somebody is being enrolled.
    Enrollment,
}

impl Of {
    const fn asking(request: &SessionRequest) -> Self {
        match request {
            SessionRequest::State | SessionRequest::SessionId | SessionRequest::Logout(_) => {
                Self::Any
            }
            SessionRequest::SetPassphrase(_)
            | SessionRequest::BeginRecoverySecret
            | SessionRequest::ConfirmRecoverySecret(_)
            | SessionRequest::TestMemberDestination(_)
            | SessionRequest::FinishEnrollment(_) => Self::Enrollment,
            SessionRequest::Changes
            | SessionRequest::Clock
            | SessionRequest::AcknowledgeClock(_)
            | SessionRequest::Alerts
            | SessionRequest::UnseenAlerts
            | SessionRequest::MarkAlertsSeen(_)
            | SessionRequest::KillSwitch
            | SessionRequest::TriggerKillSwitch(_)
            | SessionRequest::Resume(_)
            | SessionRequest::ProofChallenge
            | SessionRequest::Prove(_)
            | SessionRequest::StepUp(_)
            | SessionRequest::BeginBackupSecret
            | SessionRequest::ReplaceRecoveryCode
            | SessionRequest::BeginMemberPasskey
            | SessionRequest::ConfirmBackupSecret(_)
            | SessionRequest::TestDestination(_)
            | SessionRequest::TestDestinationAgain
            | SessionRequest::ConfirmDestination(_)
            | SessionRequest::BeginEnrollment(_)
            | SessionRequest::OpenEnrollment(_)
            | SessionRequest::Unlock(_)
            | SessionRequest::Lock(_)
            | SessionRequest::Profile
            | SessionRequest::SetLanguage(_)
            | SessionRequest::BeginPasskey
            | SessionRequest::AddPasskey(_)
            | SessionRequest::RemovePasskey(_)
            | SessionRequest::ChangePassphrase(_)
            | SessionRequest::ConfirmNewRecoverySecret(_)
            | SessionRequest::ExternalContent(_)
            | SessionRequest::PrivateDestinations
            | SessionRequest::Members
            | SessionRequest::Devices
            | SessionRequest::RemoveDevice(_)
            | SessionRequest::NameDestination(_)
            | SessionRequest::RemoveDestination(_)
            | SessionRequest::PendingAdditions
            | SessionRequest::RefuseAddition(_)
            | SessionRequest::TakeOverAddition(_)
            | SessionRequest::AuditSink
            | SessionRequest::SetAuditSink(_)
            | SessionRequest::RemoveAuditSink(_)
            | SessionRequest::AuditLog(_) => Self::Account,
        }
    }

    const fn has(self, is_enrolling: bool) -> bool {
        match self {
            Self::Any => true,
            Self::Account => !is_enrolling,
            Self::Enrollment => is_enrolling,
        }
    }
}

impl Access {
    /// Lets the request `signed` in, which the Gateway read as `request` with the call `call_id` (the module
    /// documentation).
    pub(crate) fn admit(
        &self,
        signed: &SignedRequest,
        request: &SessionRequest,
        call_id: Option<CallId>,
    ) -> Result<Admitted, ApiError> {
        // The session of an addition that is over ends with it, whenever that is noticed.
        self.look_at_addition();
        let handle = SessionHandle::of(&signed.session);
        let now = self.now();
        let session = self.state().sessions.look(handle, now);
        let session = session.ok_or(ApiError::SessionEnded)?;
        let member = session.member;
        let mut ids = session.ids();
        let Some(id) = ids.find(|id| device::has_signed(&session.device.key, id, signed)) else {
            let why = const { ErrorCode::from_static("request.signature") };
            return Err(self.request_refused(member, ApiError::RequestRefused, why));
        };
        let read = read_signed(&signed.method, &signed.path, &signed.body);
        let read = read
            .ok()
            .filter(|read| read.request == *request && read.call_id == call_id);
        let Some(read) = read else {
            let why = const { ErrorCode::from_static("request.mismatch") };
            return Err(self.request_refused(member, ApiError::RequestRefused, why));
        };
        if !Of::asking(request).has(session.is_enrolling) {
            return Err(ApiError::NotFound);
        }
        let (need, is_use) = terms(request);
        let numbered = Numbered {
            id,
            counter: signed.counter,
            is_for_id: matches!(request, SessionRequest::SessionId),
            need,
            is_use: is_use && !read.is_by_itself,
        };
        let now = self.now();
        let taken = self.state().sessions.advance(handle, numbered, now);
        match taken {
            Ok(()) => Ok(Admitted { handle, member }),
            Err(NotTaken::Ended) => Err(ApiError::SessionEnded),
            Err(NotTaken::Unproven) => Err(ApiError::SessionUnproven),
            // A client whose answer was lost sends one too. That is no attack.
            Err(NotTaken::Renewed) => Err(ApiError::SessionRenewed),
            Err(NotTaken::Replayed) => {
                let told = ApiError::RequestReplayed;
                Err(self.request_refused(member, told, told.code()))
            }
        }
    }

    fn request_refused(&self, member: Id, told: ApiError, why: ErrorCode) -> ApiError {
        let failed = Failed {
            member: Some(member),
            told,
            outcome: AuditOutcome::Refused(why),
        };
        self.failed(Authentication::Request, failed)
    }

    /// The member of the session `by` was let into, while it lasts.
    pub(crate) fn lasting(&self, by: &Admitted) -> Result<Id, ApiError> {
        let now = self.now();
        let session = self.state().sessions.look(by.handle, now);
        session
            .map(|session| session.member)
            .ok_or(ApiError::SessionEnded)
    }

    /// Who is logged in.
    pub(crate) async fn session(&self, by: &Admitted) -> Result<SessionState, ApiError> {
        let member = self.lasting(by)?;
        self.state_in(by.handle, member).await
    }

    /// What the device signs in the requests of the session from now on.
    pub(crate) fn session_id(&self, by: &Admitted) -> Result<SessionId, ApiError> {
        let now = self.now();
        let session = self.state().sessions.look(by.handle, now);
        let id = session.ok_or(ApiError::SessionEnded)?.id;
        Ok(SessionId {
            session: ByteString(id.to_vec()),
        })
    }

    /// Begins the proof that the member of the session is still there.
    pub(crate) async fn begin_proof(&self, by: &Admitted) -> Result<LoginChallenge, ApiError> {
        let session = by.handle;
        let make = |key: &LoginChallengeKey, nonce: &LoginNonce, at| {
            Challenge::<Proving>::of(key, session.as_bytes(), nonce, at)
        };
        self.begin_ceremony(make).await
    }

    /// Ends it: the session goes on for another [`SESSION_PROOF`], and no longer than it would have.
    pub(crate) async fn prove(
        &self,
        by: &Admitted,
        proof: &SessionProof,
    ) -> Result<SessionState, ApiError> {
        let (member, how) = (by.member, Authentication::SessionProof);
        match self.try_proof(by, proof).await {
            Ok(()) => {
                let done = AuditOutcome::Done;
                self.0.trail.authenticated(Some(member), how, done).await;
                self.state_in(by.handle, member).await
            }
            Err(failed) => Err(self.failed(
                how,
                Failed {
                    member: Some(member),
                    ..failed
                },
            )),
        }
    }

    async fn try_proof(&self, by: &Admitted, proof: &SessionProof) -> Result<(), Failed> {
        let party = self.relying_party().await.map_err(Failed::new)?;
        let (nonce, at) = self.unspent(&proof.token)?;
        let session = by.handle;
        let challenge =
            self.with_key(|key| Challenge::<Proving>::of(key, session.as_bytes(), &nonce, at));
        let challenge = challenge.map_err(Failed::new)?;
        let verify = move |own: &UserHandle, passkeys: &[Passkey], assertion: Assertion<'_>| {
            party.verify_session_proof(&challenge, own, passkeys, assertion)
        };
        let told = ApiError::LoginRefused;
        let stored = self.of_member(by.member, &proof.assertion, told, verify);
        let stored = stored.await?;
        let now = self.now();
        let mut state = self.state();
        if !state.spend(&nonce, at, now) {
            return Err(Failed::new(ApiError::LoginExpired));
        }
        match state.sessions.prove(session, &stored, now) {
            Ok(true) => Ok(()),
            Ok(false) => Err(Failed::new(ApiError::SessionEnded)),
            Err(_) => Err(Failed::new(ApiError::StorageUnavailable)),
        }
    }

    /// Gives the session a ticket for the frame of the content of the record `id`, which its member may see.
    pub(crate) fn ticket(&self, by: &Admitted, id: Id) -> Result<ContentTicket, ApiError> {
        let now = self.now();
        let ticket = self.state().tickets.give(by.handle, id, now);
        ticket.map_err(|_| ApiError::StorageUnavailable)
    }

    /// Lets the frame of the content of the record `id` in: its browser shows the session `secret`, and `ticket`,
    /// which is used up. The session was let in when the ticket was given, and lasts.
    pub(crate) fn admit_frame(
        &self,
        secret: &SessionSecret,
        id: Id,
        ticket: &ContentTicket,
    ) -> Result<Admitted, ApiError> {
        let (handle, now) = (SessionHandle::of(secret), self.now());
        let (member, taken) = {
            let mut state = self.state();
            let session = state.sessions.look(handle, now);
            let session = session.ok_or(ApiError::SessionEnded)?;
            if session.is_unproven(now) {
                return Err(ApiError::SessionUnproven);
            }
            let taken = state.tickets.take(ticket, handle, id, now);
            (session.member, taken)
        };
        match taken {
            Taken::Good => Ok(Admitted { handle, member }),
            // A browser asks again for a frame that it had, when its member goes back for example. That is no attack.
            Taken::Over => Err(ApiError::RequestRefused),
            Taken::Unknown => {
                let why = const { ErrorCode::from_static("request.ticket") };
                Err(self.request_refused(member, ApiError::RequestRefused, why))
            }
        }
    }

    /// The request of a test in the session `secret`, which no device signed.
    #[cfg(any(test, feature = "testing"))]
    pub fn admitted_for_tests(&self, secret: &SessionSecret) -> Result<Admitted, ApiError> {
        let (handle, now) = (SessionHandle::of(secret), self.now());
        let session = self.state().sessions.look(handle, now);
        let member = session.ok_or(ApiError::SessionEnded)?.member;
        Ok(Admitted { handle, member })
    }

    /// Makes `member` the instance admin, with an admin recovery code that nothing opens, of a Core whose first passkey
    /// was registered as any other.
    #[cfg(any(test, feature = "testing"))]
    pub async fn make_admin_for_tests(&self, member: Id) -> Result<(), ApiError> {
        let at = self.0.clocks.read().wall;
        let admin = AdministratorRow::new(member, at);
        let core_db = self.core_db()?;
        let made = core_db.passkeys(move |tables| {
            tables.insert_administrator(&admin)?;
            tables.set_recovery_code(b"of a test", at)
        });
        made.await
            .map(drop)
            .map_err(|_| ApiError::StorageUnavailable)
    }

    /// Something that `alert` tells of happened.
    #[cfg(any(test, feature = "testing"))]
    pub fn raise_for_tests(&self, alert: impl Into<Alert>) {
        self.0.alerts.raise(alert);
    }

    /// The clock of the server moves by `millis`, while the change `change` that the adult `by` asked for waits.
    #[cfg(any(test, feature = "testing"))]
    pub async fn move_clock_for_tests(
        &self,
        change: Id,
        by: Id,
        millis: i64,
    ) -> Result<(), ApiError> {
        let core_db = self.core_db()?;
        let veto = crate::deadlines::StartDeadline::AdultVeto { change, by };
        let started = core_db.start_deadline(veto).await;
        started.map_err(|_| ApiError::StorageUnavailable)?;
        let moved = core_db.move_wall_for_tests(millis).await;
        moved.map_err(|_| ApiError::StorageUnavailable)
    }

    /// Every member who is signed in has to show again that it is them, for the tests that cannot wait for it.
    #[cfg(any(test, feature = "testing"))]
    pub fn end_proofs_for_tests(&self) {
        let now = self.now();
        let mut state = self.state();
        state.sessions.end_proofs(now);
        state.streams.wake();
    }
}
