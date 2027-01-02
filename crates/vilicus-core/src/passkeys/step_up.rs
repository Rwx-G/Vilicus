//! The requests that wait for a step-up (D71, D124, I33; Story 7.6): one assertion confirms one action, once.
//!
//! The Core makes the request before anybody signs: an id drawn at random, the member, the action and its
//! parameters, in canonical bytes ([`StepUpRequest`]). It keeps those bytes, and the challenge is the SHA-256 of a
//! domain, of the handle of the session and of their hash. Nothing else is asked of whoever checks later that an
//! assertion was for a request: the bytes and the handle give the challenge again ([`Challenge::<Confirming>::of`]).
//!
//! What runs is read from those bytes ([`StepUpAction`]). The value the action was asked with is dropped as the
//! request is made, so there is none that could differ from what was signed.
//!
//! [`Requests::take`] holds the order of the checks, under the one lock its caller has on the table: a request of
//! this session, the hash presented, the single use, the end, the challenge. A request is spent as soon as an
//! attempt comes that far, before its assertion is looked at: a wrong one costs the member another request, and
//! nobody tries a second one against the same challenge.

use std::pin::Pin;
use std::time::Duration;

use vilicus_crypto::{os_random, sha256};
use vilicus_proto::audit::AuditDestination;
use vilicus_proto::client::ApiError;
use vilicus_proto::step_up::{STEP_UP_ID_LEN, StepUpRequest};
use vilicus_proto::{CanonicalBytes, Wire, wire};
use vilicus_types::{ActionName, CallId, Id};

use super::CEREMONY_LIFETIME;
use super::ceremony::{Challenge, StepUp as Confirming, Stored};
use super::sessions::{Session, SessionHandle};
use crate::audit::{Audited, Said};

/// The most requests of one session that wait or are remembered. The oldest goes for another. `[ASSUMPTION]`: a
/// member confirms one at a time.
pub(super) const REQUESTS_OF_ONE_SESSION: usize = 8;

/// Id of a request.
pub(crate) type RequestId = [u8; STEP_UP_ID_LEN];

/// What became of an action a member confirmed, when it is not known to be done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Undone {
    /// It changed nothing.
    NotDone,
    /// Nobody can say now whether it changed anything.
    NotKnown,
    /// It changed nothing, since another passkey is to confirm it ([`StepUpAction::is_confirmed_by`]).
    OtherPasskey,
    /// It changed nothing: whoever was to be refused was admitted to the household meanwhile.
    Admitted,
}

pub use Undone::NotDone;

impl Undone {
    /// What the member is told.
    pub(super) const fn told(self) -> ApiError {
        match self {
            Self::NotDone => ApiError::StepUpFailed,
            Self::NotKnown => ApiError::StepUpInDoubt,
            Self::OtherPasskey => ApiError::PasskeyConfirmsItself,
            Self::Admitted => ApiError::AdditionAdmitted,
        }
    }
}

/// What running an action gives.
pub type Done<'a> = Pin<Box<dyn Future<Output = Result<(), Undone>> + Send + 'a>>;

/// An action that a member confirms with a step-up. Its canonical encoding is what they confirm, so all that
/// decides what it does is in it, and [`run`](Self::run) has nothing else from whoever asked.
pub trait StepUpAction: Wire + Send + 'static {
    /// Its name, as the audit log has it.
    const NAME: ActionName;

    /// What the Core lends it to run: never a choice of the member.
    type Context: Send + 'static;

    /// The private destination or the audit sink it names or takes back, which its audit entry then has.
    fn destination(&self) -> Option<AuditDestination> {
        None
    }

    /// Whether it is told to end the suspension of a delay of the member's own, which its audit entry then has.
    fn own_delay(&self) -> Option<bool> {
        None
    }

    /// Whether the passkey `credential` of the member may confirm it.
    fn is_confirmed_by(&self, _credential: &[u8]) -> bool {
        true
    }

    /// Does it, for `member`.
    fn run(self, member: Id, context: Self::Context) -> Done<'static>;
}

/// Runs the action of the canonical parameters it is given, for a member who confirmed it with a credential.
type Run = Box<dyn FnOnce(&[u8], Id, &[u8]) -> Done<'static> + Send>;

/// What is done with the canonical parameters of an action, once it is confirmed.
struct Runner {
    run: Run,
    /// What its audit entry says of them.
    says: fn(&[u8]) -> Said,
}

/// The runner of an `A`. It never sees the value the request was made of: only its context comes from here.
fn runner<A: StepUpAction>(context: A::Context) -> Runner {
    Runner {
        run: Box::new(
            move |parameters, member, credential| match wire::decode::<A>(parameters) {
                Ok(action) if action.is_confirmed_by(credential) => action.run(member, context),
                Ok(_) => Box::pin(std::future::ready(Err(Undone::OtherPasskey))),
                // What was encoded by the same type and is not read back is no action to guess at.
                Err(_) => Box::pin(std::future::ready(Err(NotDone))),
            },
        ),
        says: |parameters| {
            wire::decode::<A>(parameters).map_or_else(
                |_| Said::default(),
                |action| Said {
                    destination: action.destination(),
                    own_delay: action.own_delay(),
                    accepted_swap: None,
                    named: None,
                    token: None,
                },
            )
        },
    }
}

/// How far a request is.
enum Stage {
    Waits(Runner),
    /// Tried by the call `by`, which ended as `outcome` says, or runs still.
    Spent {
        by: CallId,
        outcome: Option<Result<(), ApiError>>,
    },
}

/// A request the Core made.
struct Pending {
    id: RequestId,
    session: SessionHandle,
    request: CanonicalBytes,
    challenge: Challenge<Confirming>,
    made: Duration,
    stage: Stage,
}

/// What a member is shown and signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Prompt {
    pub(crate) id: RequestId,
    pub(crate) request: Vec<u8>,
    pub(crate) challenge: Challenge<Confirming>,
}

/// A request that was taken: it is spent, and nobody takes it again.
pub(super) struct Taken {
    pub(super) challenge: Challenge<Confirming>,
    request: StepUpRequest,
    runner: Runner,
}

impl Taken {
    /// Does what the stored bytes say, for the member they name, whose passkey `confirmed` is.
    pub(super) fn run(self, confirmed: &Stored<Confirming>) -> Done<'static> {
        let credential = &confirmed.passkey().credential_id;
        (self.runner.run)(&self.request.parameters, self.request.member, credential)
    }

    /// What its audit entry says of it.
    pub(super) fn audited(&self) -> Audited {
        let parameters = &self.request.parameters;
        let says = (self.runner.says)(parameters);
        Audited::of_canonical(self.request.action.clone(), parameters, says)
    }
}

/// Why a request was not taken.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum NotTaken {
    Refused(ApiError),
    /// The very call was made before, and this is what became of it.
    Repeated(Result<(), ApiError>),
}

impl From<ApiError> for NotTaken {
    fn from(error: ApiError) -> Self {
        Self::Refused(error)
    }
}

/// Every request. `now` is always of the monotonic clock of the sessions.
#[derive(Default)]
pub(super) struct Requests(Vec<Pending>);

impl Requests {
    /// Makes the request of `session` for `action`.
    pub(super) fn make<A: StepUpAction>(
        &mut self,
        session: &Session,
        action: A,
        context: A::Context,
        now: Duration,
    ) -> Result<Prompt, ApiError> {
        let mut id = RequestId::default();
        os_random(&mut id).map_err(|_| ApiError::StepUpFailed)?;
        let parameters = CanonicalBytes::encode(&action).map_err(|_| ApiError::StepUpFailed)?;
        drop(action);
        let request = CanonicalBytes::encode(&StepUpRequest {
            id,
            member: session.member,
            action: A::NAME,
            parameters: parameters.as_bytes().to_vec(),
        })
        .map_err(|_| ApiError::StepUpFailed)?;
        self.forget_old(now);
        let of_session = |pending: &&Pending| pending.session == session.handle;
        if self.0.iter().filter(of_session).count() >= REQUESTS_OF_ONE_SESSION
            && let Some(oldest) = self.0.iter().position(|pending| of_session(&pending))
        {
            self.0.remove(oldest);
        }
        let challenge = Challenge::<Confirming>::of(session.handle.as_bytes(), request.as_bytes());
        let prompt = Prompt {
            id,
            request: request.as_bytes().to_vec(),
            challenge,
        };
        self.0.push(Pending {
            id,
            session: session.handle,
            request,
            challenge,
            made: now,
            stage: Stage::Waits(runner::<A>(context)),
        });
        Ok(prompt)
    }

    /// A request is remembered once more as long as it lasted, so that whoever comes late reads why.
    fn forget_old(&mut self, now: Duration) {
        self.0
            .retain(|pending| now.saturating_sub(pending.made) < 2 * CEREMONY_LIFETIME);
    }

    /// Takes the request `id` for the call `by` of `session`, which confirms the bytes of hash `presented` (the
    /// module documentation).
    pub(super) fn take(
        &mut self,
        session: &Session,
        id: &[u8],
        presented: &[u8],
        by: CallId,
        now: Duration,
    ) -> Result<Taken, NotTaken> {
        self.forget_old(now);
        let pending = self
            .0
            .iter_mut()
            .find(|pending| pending.id == id && pending.session == session.handle)
            .ok_or(ApiError::StepUpUnknown)?;
        if presented != sha256(pending.request.as_bytes()) {
            return Err(ApiError::StepUpAltered.into());
        }
        if let Stage::Spent {
            by: before,
            outcome,
        } = &pending.stage
        {
            return Err(if *before == by {
                NotTaken::Repeated(outcome.unwrap_or(Err(ApiError::StepUpInDoubt)))
            } else {
                ApiError::StepUpUsed.into()
            });
        }
        if now.saturating_sub(pending.made) >= CEREMONY_LIFETIME {
            return Err(ApiError::StepUpExpired.into());
        }
        let challenge =
            Challenge::<Confirming>::of(session.handle.as_bytes(), pending.request.as_bytes());
        if challenge != pending.challenge {
            return Err(ApiError::StepUpUnknown.into());
        }
        let request = wire::decode::<StepUpRequest>(pending.request.as_bytes())
            .map_err(|_| ApiError::StepUpFailed)?;
        if request.member != session.member {
            return Err(ApiError::StepUpUnknown.into());
        }
        let spent = Stage::Spent { by, outcome: None };
        match std::mem::replace(&mut pending.stage, spent) {
            Stage::Waits(runner) => Ok(Taken {
                challenge: pending.challenge,
                request,
                runner,
            }),
            Stage::Spent { .. } => Err(ApiError::StepUpUsed.into()),
        }
    }

    /// Keeps how the attempt on the request `id` ended, for the same call made again.
    pub(super) fn ended(&mut self, id: &[u8], ended: Result<(), ApiError>) {
        let pending = self.0.iter_mut().find(|pending| pending.id == id);
        if let Some(Pending {
            stage: Stage::Spent { outcome, .. },
            ..
        }) = pending
        {
            *outcome = Some(ended);
        }
    }

    /// Forgets the requests of the sessions that `lasts` does not hold for.
    pub(super) fn keep_of(&mut self, lasts: impl Fn(&SessionHandle) -> bool) {
        self.0.retain(|pending| lasts(&pending.session));
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.0.len()
    }

    #[cfg(test)]
    pub(super) fn is_spent(&self, id: &[u8]) -> bool {
        let pending = self.0.iter().find(|pending| pending.id == id);
        matches!(pending.expect("made").stage, Stage::Spent { .. })
    }

    /// Plants a request whose challenge is not that of its bytes.
    #[cfg(test)]
    pub(super) fn alter_challenge(&mut self, id: &RequestId) {
        let pending = self.0.iter_mut().find(|pending| pending.id == *id);
        let pending = pending.expect("made");
        let mut bytes = *pending.challenge.as_bytes();
        bytes[0] ^= 1;
        pending.challenge = Challenge::of_bytes(bytes);
    }
}

#[cfg(test)]
mod tests;
