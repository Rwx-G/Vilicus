//! The check of the administrator's passkey while `vilicus bootstrap finish` runs (D196).
//!
//! What an old Gateway left in a browser can show the operator a page of its own, with a number of its own session. So
//! the number that root types comes from a window the old Gateway never served, a private one: the operator uses their
//! passkey there, and nothing else. They cannot sign in there, since a private window has no key of a paired device, and
//! they need not: the answer to the passkey is the number. No session comes of it, no cookie and no device, and the
//! challenge is of a purpose of its own, so that a login is never taken for a check, nor a check for a login.
//!
//! The number says that the operator holds the passkey that is stored. It says nothing of the device that is stored with
//! it: whether the operator signs in with that one is what [`Access::is_signed_in`] answers at the end.
//!
//! Anybody may ask, as for a login, and is told no more than there: a passkey that is not the administrator's is refused
//! in the same words and by the same steps, whether the command runs or not. Only who has the right one learns whether
//! it does.

use vilicus_proto::client::{CheckNumber, PasskeyCheck};

use super::finishing::CannotFinish;
use super::*;
use crate::passkeys::ceremony::Checking;

/// How long root waits for a number since they began. `[ASSUMPTION]`: a few minutes do, and nothing gives a number for
/// a command that was left.
pub(super) const CHECK_LIFETIME: Duration = Duration::from_secs(15 * 60);

/// What root waits for since they began.
pub(super) struct Check {
    begun: Duration,
    /// The number of each passkey that was checked, by its credential id.
    numbers: Vec<(Vec<u8>, String)>,
    is_refused: bool,
    is_passed_over: bool,
}

impl Check {
    pub(super) const fn new(begun: Duration) -> Self {
        Self {
            begun,
            numbers: Vec::new(),
            is_refused: false,
            is_passed_over: false,
        }
    }

    pub(super) fn lasts(&self, now: Duration) -> bool {
        now.saturating_sub(self.begun) < CHECK_LIFETIME
    }

    pub(super) const fn is_passed_over(&self) -> bool {
        self.is_passed_over
    }

    /// Whether `number` is that of a passkey that was checked.
    pub(super) fn shows(&self, number: &str) -> bool {
        self.numbers.iter().any(|(_, shown)| shown == number)
    }
}

impl Finishing {
    /// The number of the passkey `credential_id`, whose challenge was given at `at`; `None` when root does not wait for
    /// one.
    fn number_of_passkey(
        &mut self,
        credential_id: &[u8],
        at: u64,
        now: Duration,
    ) -> Result<Option<String>, CryptoError> {
        // One that was signed before root began may have gone through the Gateway there was.
        let is_awaited = |check: &&Check| check.lasts(now) && at >= millis(check.begun);
        let Some(check) = self.check.as_ref().filter(is_awaited) else {
            return Ok(None);
        };
        let before = check.numbers.iter().find(|(of, _)| of == credential_id);
        if let Some((_, number)) = before {
            return Ok(Some(number.clone()));
        }
        let number = self.draw_number()?;
        if let Some(check) = &mut self.check {
            check.numbers.push((credential_id.to_vec(), number.clone()));
        }
        Ok(Some(number))
    }
}

impl Access {
    /// Begins the check of a passkey.
    pub(crate) async fn begin_check(&self) -> Result<LoginChallenge, ApiError> {
        self.begin_ceremony(Challenge::<Checking>::of).await
    }

    /// The number that root is to type, for whoever has the passkey of the administrator.
    pub(crate) async fn check_passkey(
        &self,
        check: &PasskeyCheck,
    ) -> Result<CheckNumber, ApiError> {
        let how = Authentication::PasskeyCheck;
        match self.try_check(check).await {
            Ok((member, number)) => {
                let done = AuditOutcome::Done;
                self.0.trail.authenticated(Some(member), how, done).await;
                Ok(CheckNumber { number })
            }
            Err(failed) => Err(self.failed(how, failed)),
        }
    }

    async fn try_check(&self, check: &PasskeyCheck) -> Result<(Id, String), Failed> {
        let party = self.relying_party().await.map_err(Failed::new)?;
        let (nonce, at) = self.unspent(&check.token)?;
        let challenge = self.with_key(|key| Challenge::<Checking>::of(key, &nonce, at));
        let challenge = challenge.map_err(Failed::new)?;
        let assertion = check.assertion.clone();
        let (administrator, is_known) = {
            let known = self.known().await.map_err(Failed::new)?;
            let administrator = known.administrator.as_ref().map(|own| own.member);
            let is_known = known.credentials.contains(&assertion.credential_id.0);
            (administrator, is_known)
        };
        let refused = |(member, refusal)| {
            self.note_refused_check();
            self.refused(refusal, member, ApiError::LoginRefused)
        };
        // From memory, as in a login: whoever sends them keeps the writer from nobody.
        let Some(administrator) = administrator.filter(|_| is_known) else {
            return Err(refused((None, Refusal::UnknownCredential)));
        };
        let core_db = self.core_db().map_err(Failed::new)?;
        let (member, _) = core_db
            .passkeys(move |tables| {
                verified(tables, &assertion, |rows, passkeys| {
                    let own = rows.iter().find(|row| row.member == administrator);
                    let own = own.ok_or(Refusal::UnknownCredential)?;
                    party.verify_check(&challenge, &own.user_handle, passkeys, given(&assertion))
                })
            })
            .await?
            .map_err(refused)?;
        let of_member = |told| Failed {
            member: Some(member),
            ..Failed::new(told)
        };
        let now = self.now();
        let mut state = self.state();
        if !state.spend(&nonce, at, now) {
            return Err(of_member(ApiError::LoginExpired));
        }
        let finishing = &mut state.finishing;
        let number = finishing.number_of_passkey(&check.assertion.credential_id.0, at, now);
        let number = number.map_err(|_| of_member(ApiError::StorageUnavailable))?;
        let number = number.ok_or_else(|| of_member(ApiError::CheckNotAwaited))?;
        Ok((member, number))
    }

    /// A passkey was refused, which root is told of if they wait for a number.
    fn note_refused_check(&self) {
        let now = self.0.clocks.read();
        let finishing = &mut self.state().finishing;
        if let Some(check) = &mut finishing.check
            && check.lasts(now.monotonic)
        {
            check.is_refused = true;
            finishing.refused_at = Some(now.wall);
        }
    }

    /// Root says that the passkey of the operator cannot be used in another window: a session shows its number from now
    /// on.
    pub(crate) fn pass_over_check(&self) -> Result<(), CannotFinish> {
        let now = self.now();
        let mut state = self.state();
        let check = state.finishing.check.as_mut();
        let check = check.filter(|check| check.lasts(now));
        let check = check.ok_or(CannotFinish::NotBegun)?;
        if check.is_refused {
            return Err(CannotFinish::CheckRefused);
        }
        check.is_passed_over = true;
        Ok(())
    }
}
