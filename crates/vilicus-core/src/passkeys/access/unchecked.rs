//! Whoever root has yet to see (D200, D204, D206): the first member who was enrolled from the host, each adult who was
//! added there, and a browser that was paired from there.
//!
//! Each is known by their id, and nobody by being the one who waits: two members may wait at once, and a member may on a
//! browser that does too. Both checks come first then. A suspension has an added adult wait anew. Of a browser there is
//! nothing to set back, as it takes the device away.
//!
//! A false page could have sent what is stored of them, and can pass a sign-in on until the check at the host finds it. So
//! nobody signs in as them before that check had their sessions end, in this run of the Core, and then only with a
//! challenge that was made after: a signature that the page kept from before opens nothing. A command that was cut off
//! leaves something that opens nothing, as does a Core that starts again.
//!
//! The enrollment itself leaves its page a session of the member, which needs no sign-in. The check ends it, and where no
//! check comes it is over after [`UNCHECKED_SESSION`].

use super::*;

/// How long the session lasts in which somebody was enrolled whom root has yet to see, whatever is asked in it.
/// `[ASSUMPTION]`: the check is the next thing root does, and ends it.
pub(super) const UNCHECKED_SESSION: Duration = Duration::from_secs(15 * 60);

/// What is refused until root saw who signs in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Unchecked {
    /// A member, on any device.
    Member(Id),
    /// Any sign-in on this device.
    Device(Id),
}

impl Unchecked {
    pub(super) fn all(tables: &CoreTables<'_>) -> vilicus_storage::Result<Vec<Self>> {
        let member = tables.administrator()?.and_then(|own| own.unchecked_member);
        let added = tables.additions()?.into_iter();
        let added = added.filter(adding::is_unchecked).map(|row| row.member);
        let paired = tables.unchecked_devices()?.into_iter();
        let paired = paired.map(|row| Self::Device(row.id));
        let members = member.into_iter().chain(added).map(Self::Member);
        Ok(members.chain(paired).collect())
    }

    /// All that bars a sign-in on `device`.
    pub(super) fn of(
        tables: &CoreTables<'_>,
        device: &Device,
    ) -> vilicus_storage::Result<Vec<Self>> {
        let mut all = Self::all(tables)?;
        all.retain(|one| match one {
            Self::Member(id) => *id == device.member,
            Self::Device(id) => *id == device.id,
        });
        Ok(all)
    }
}

/// When the check had the sessions of each end, on the clock of the challenges. Each is for the check that is open: one
/// that ended well, or a member whose sessions end for another reason, takes it out, so that a later check begins anew.
#[derive(Default)]
pub(super) struct SignedOut(HashMap<Unchecked, u64>);

impl SignedOut {
    pub(super) fn forget(&mut self, one: Unchecked) {
        self.0.remove(&one);
    }

    /// Whether a challenge that was made at `at` is good to sign in as `one`.
    fn lets_in(&self, one: Unchecked, at: u64) -> Result<(), ApiError> {
        match self.0.get(&one) {
            None => Err(ApiError::LoginUnchecked),
            // One of the same moment may be from before.
            Some(signed_out) if at <= *signed_out => Err(ApiError::LoginExpired),
            Some(_) => Ok(()),
        }
    }
}

impl Access {
    /// Ends the sessions of `one` and the logins that are under way, and lets them sign in from now on.
    pub(super) fn sign_out_unchecked(&self, one: Unchecked) {
        // An earlier one of the same check lets nobody in while the sessions end.
        self.state().signed_out.forget(one);
        match one {
            Unchecked::Member(member) => {
                self.end_sessions_of(member);
            }
            Unchecked::Device(device) => self.end_sessions_on(device),
        }
        let now = millis(self.now());
        self.state().signed_out.0.insert(one, now);
    }

    /// Whether root has yet to see who `member` is. Also where nobody can say: they are stored already, and the session
    /// that asks for this may only be too short.
    pub(super) async fn is_unchecked(&self, member: Id) -> bool {
        let Ok(core_db) = self.core_db() else {
            return true;
        };
        let all = core_db.passkeys(Unchecked::all).await;
        all.map_or(true, |all| all.contains(&Unchecked::Member(member)))
    }

    /// Whether the check of every one of `unchecked` came so far that they sign in with a challenge made at `at`.
    pub(super) fn may_sign_in(&self, unchecked: &[Unchecked], at: u64) -> Result<(), ApiError> {
        let state = self.state();
        unchecked
            .iter()
            .try_for_each(|one| state.signed_out.lets_in(*one, at))
    }
}
