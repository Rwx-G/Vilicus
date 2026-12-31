//! A further browser of a member, paired from the host (PRD FR-16; D35, D122, D206; Story 9.7).
//!
//! 1. Root names the member at the host, and the member types their own passphrase there. It opens their key as an unlock
//!    does, with the same delay after a wrong one, and nothing is unlocked: the key is dropped. A code waits then, for
//!    [`PAIRING_CODE_LIFETIME`] and a few tries, in memory alone. One pairing is under way at most.
//! 2. The new browser makes its key and brings it with the code. That alone pairs nothing: whoever serves the page, or is
//!    on the way, has seen the code, and could bring a key of their own.
//! 3. The browser shows the number of its key, and root types it at the host. The Core makes the number of the key it was
//!    sent. The device is stored when the two are the same, with the entries and the alert to every adult in the same
//!    transaction.
//!
//! What that does not keep out is a page that is false from the beginning: it shows the number of the key it brought. The
//! CLI has the Gateway started again before the page is opened, so that one that was taken over until then is not the
//! one that serves it (D190). A device that was paired so opens no session either: that takes a passkey of the member.
//!
//! Whatever is wrong with a code is answered in the same words, whether a pairing is under way or not.

use vilicus_crypto::{DevicePublicKey, SecretText, sha256};
use vilicus_proto::admin::{PairedCounts, PendingPairing};
use vilicus_proto::client::{DeviceToPair, PairedDevice, PairingState, PendingDevice, normalized};
use vilicus_proto::pairing::{PAIRING_CODES, PairingCode, PairingNumber, number_bytes};
use vilicus_types::{PAIRING_CODE_LIFETIME, PAIRING_NUMBER_WAIT};

use super::*;
use crate::unlock::FirstFactor;

/// The command that gives the code.
pub const PAIR_COMMAND: &str = "vilicus device pair";

/// The page that takes it, under the name of the instance.
pub const PAIRING_PAGE: &str = "/pair";

/// Wrong secrets under the handle of a code until it is over (D122, PRD FR-16).
const CODE_TRIES: u32 = 3;

/// Wrong numbers until a pairing is over. `[ASSUMPTION]`.
const NUMBER_TRIES: u32 = 3;

/// The key that came with the code, and the id it gets as a device.
#[derive(Clone, Copy)]
struct Claim {
    key: DevicePublicKey,
    device: Id,
    at: Duration,
}

/// The one pairing that is under way.
struct Pending {
    member: Id,
    code: PairingCode,
    made: Duration,
    wrong_codes: u32,
    wrong_numbers: u32,
    claim: Option<Claim>,
}

impl Pending {
    fn is_over(&self, now: Duration) -> bool {
        match &self.claim {
            None => now.saturating_sub(self.made) >= PAIRING_CODE_LIFETIME,
            Some(claim) => now.saturating_sub(claim.at) >= PAIRING_NUMBER_WAIT,
        }
    }
}

/// Whether both are one code. How long it takes says nothing of a code that would be.
fn is_same(one: &PairingCode, other: &PairingCode) -> bool {
    sha256(one.digits()) == sha256(other.digits())
}

/// The pairing that is under way, if there is one.
#[derive(Default)]
pub(super) struct Pairing(Option<Pending>);

/// What root confirmed.
struct Confirmed {
    member: Id,
    claim: Claim,
}

/// Why no browser is paired.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CannotPair {
    /// `core.db` cannot be read or written, or the host gives no random number.
    Unavailable,
    /// No pairing is under way, or it is over.
    NotBegun,
    /// No browser brought the code yet.
    NoBrowser,
    /// The key that came with the code has another number.
    OtherNumber,
    /// It was the last wrong number that a pairing is good for.
    NumbersUsed,
}

impl From<ApiError> for CannotPair {
    fn from(_: ApiError) -> Self {
        Self::Unavailable
    }
}

impl Pairing {
    /// The one that is under way at `now`.
    fn current(&mut self, now: Duration) -> Option<&mut Pending> {
        if self.0.as_ref().is_some_and(|pending| pending.is_over(now)) {
            self.0 = None;
        }
        self.0.as_mut()
    }

    fn begin(&mut self, member: Id, code: PairingCode, now: Duration) {
        self.0 = Some(Pending {
            member,
            code,
            made: now,
            wrong_codes: 0,
            wrong_numbers: 0,
            claim: None,
        });
    }

    /// Ends the one of `member`.
    pub(super) fn end_of(&mut self, member: Id) {
        self.0.take_if(|pending| pending.member == member);
    }

    /// Whether `code` is the one that waits, for a browser with `key`. A wrong secret under its handle uses a try, until
    /// a browser brought the code.
    fn takes(&mut self, code: &PairingCode, key: &DevicePublicKey, now: Duration) -> bool {
        let Some(pending) = self.current(now) else {
            return false;
        };
        if !is_same(&pending.code, code) {
            if pending.claim.is_none() && pending.code.handle() == code.handle() {
                pending.wrong_codes += 1;
                if pending.wrong_codes >= CODE_TRIES {
                    self.0 = None;
                }
            }
            return false;
        }
        pending.claim.is_none_or(|claim| claim.key == *key)
    }

    /// Keeps `key`, which came with the code, and gives whose pairing it is and the id the key has: `device`, or the one it
    /// was given before.
    fn claim(
        &mut self,
        code: &PairingCode,
        key: DevicePublicKey,
        device: Id,
        now: Duration,
    ) -> Option<(Id, Id)> {
        if !self.takes(code, &key, now) {
            return None;
        }
        let pending = self.0.as_mut()?;
        let claim = pending.claim.get_or_insert(Claim {
            key,
            device,
            at: now,
        });
        Some((pending.member, claim.device))
    }

    /// Whether none is under way.
    #[cfg(test)]
    pub(super) const fn is_none_for_tests(&self) -> bool {
        self.0.is_none()
    }

    fn is_claimed_by(&mut self, device: Id, now: Duration) -> bool {
        let claim = self.current(now).and_then(|pending| pending.claim);
        claim.is_some_and(|claim| claim.device == device)
    }

    /// Ends the pairing with the key that came with the code, if `number` is that of it.
    fn confirm(&mut self, number: PairingNumber, now: Duration) -> Result<Confirmed, CannotPair> {
        let pending = self.current(now).ok_or(CannotPair::NotBegun)?;
        let claim = pending.claim.ok_or(CannotPair::NoBrowser)?;
        let member = pending.member;
        let shown = number_bytes(&pending.code, claim.key.as_bytes());
        if PairingNumber::of(&sha256(&shown)) == number {
            self.0 = None;
            return Ok(Confirmed { member, claim });
        }
        pending.wrong_numbers += 1;
        if pending.wrong_numbers >= NUMBER_TRIES {
            self.0 = None;
            return Err(CannotPair::NumbersUsed);
        }
        Err(CannotPair::OtherNumber)
    }
}

/// Draws a code, of which each is as likely: a number past the last whole round of codes is drawn again.
fn draw_code<E>(mut draw: impl FnMut() -> Result<u64, E>) -> Result<PairingCode, E> {
    const WHOLE_ROUNDS: u64 = u64::MAX - u64::MAX % PAIRING_CODES;
    loop {
        let drawn = draw()?;
        if drawn < WHOLE_ROUNDS
            && let Some(code) = PairingCode::of(drawn % PAIRING_CODES)
        {
            return Ok(code);
        }
    }
}

fn os_number() -> Result<u64, ApiError> {
    let mut bytes = [0; size_of::<u64>()];
    os_random(&mut bytes).map_err(|_| ApiError::StorageUnavailable)?;
    Ok(u64::from_be_bytes(bytes))
}

/// Whether a browser may be paired for `member`, asked before their passphrase is looked at and again in the transaction
/// that stores the device, which is not that of [`Access::register_device`]. Whoever comes to be shut out by a state in
/// `core.db` is refused at both by this alone.
fn may_be_paired(tables: &CoreTables<'_>, member: Id) -> vilicus_storage::Result<bool> {
    Ok(tables.members()?.iter().any(|row| row.id == member))
}

/// How many ways in `member` has, as the file says.
fn ways_in(tables: &CoreTables<'_>, member: Id) -> vilicus_storage::Result<PairedCounts> {
    let count = |of: usize| u32::try_from(of).unwrap_or(u32::MAX);
    let passkeys = tables.passkeys()?;
    let devices = tables.devices()?;
    Ok(PairedCounts {
        passkeys: count(passkeys.iter().filter(|row| row.member == member).count()),
        devices: count(devices.iter().filter(|row| row.member == member).count()),
    })
}

impl Access {
    /// The members whom root calls `name`, each with their id and their name as it is stored.
    pub(crate) async fn members_named(&self, name: &str) -> Result<Vec<(Id, String)>, ApiError> {
        let name = normalized(name.trim());
        let known = self.known().await?;
        let rows = known.members.iter().filter(|row| row.name == name);
        Ok(rows.map(|row| (row.id, row.name.clone())).collect())
    }

    /// Has a pairing code wait for a further browser of `member`, whose `passphrase` was typed at the host. The one before
    /// is over.
    pub(crate) async fn begin_pairing(
        &self,
        member: Id,
        passphrase: SecretText,
    ) -> Result<PendingPairing, ApiError> {
        // Whoever takes the ways in of the member away while the passphrase is looked at leaves no code behind.
        let endings = self.state().endings;
        let may = self
            .core_db()?
            .passkeys(move |tables| may_be_paired(tables, member));
        if !may.await.map_err(|_| ApiError::StorageUnavailable)? {
            return Err(ApiError::NotFound);
        }
        let opened = self.opens_key_of(member, passphrase).await;
        opened.map_err(|failed| {
            let failed = Failed {
                member: Some(member),
                ..failed
            };
            self.failed(Authentication::DeviceAdded, failed)
        })?;
        let code = draw_code(os_number)?;
        let now = self.now();
        let mut state = self.state();
        if state.endings != endings {
            return Err(ApiError::LockedMeanwhile);
        }
        state.pairing.begin(member, code.clone(), now);
        Ok(PendingPairing {
            code,
            seconds_left: PAIRING_CODE_LIFETIME.as_secs(),
        })
    }

    /// Whether `passphrase` is that of `member`: it opens their key, and that the confirmed one of the household, so that
    /// a `wrappers.db` that was put back answers for no passphrase of before. Neither key is kept.
    async fn opens_key_of(&self, member: Id, passphrase: SecretText) -> Result<(), Failed> {
        let factor = FirstFactor::at_host(member);
        let opened = self.open_dek(member, factor, passphrase).await;
        let (wrappers, opened, _in_flight) = opened.map_err(|refused| self.not_opened(refused))?;
        self.receive_household_key(wrappers, opened).await.map(drop)
    }

    /// Takes the key of the browser that brings a pairing code. It is a device of nobody until root typed its number.
    pub(crate) async fn open_pairing(
        &self,
        brought: &DeviceToPair,
    ) -> Result<PendingDevice, ApiError> {
        let how = Authentication::PairingOpened;
        match self.try_to_open_pairing(brought).await {
            Ok((member, device)) => {
                let done = AuditOutcome::Done;
                self.0.trail.authenticated(Some(member), how, done).await;
                Ok(PendingDevice { device })
            }
            Err(failed) => Err(self.failed(how, failed)),
        }
    }

    async fn try_to_open_pairing(&self, brought: &DeviceToPair) -> Result<(Id, Id), Failed> {
        let code = PairingCode::from_text(&brought.code);
        let code = code.ok_or_else(|| Failed::new(ApiError::PairingCodeMistyped))?;
        let (key, proof) = (&brought.device_key.0, &brought.device_proof.0);
        // It says nothing of the code, so it comes first.
        let key = device::new_key(code.digits(), key, proof);
        let key = key.ok_or_else(|| Failed::new(ApiError::DeviceRefused))?;
        let refused = || Failed::new(ApiError::PairingCodeRefused);
        let now = self.now();
        if !self.state().pairing.takes(&code, &key, now) {
            return Err(refused());
        }
        // For the right one alone, so that no answer to another says how the audit log is.
        self.may_be_recorded().await?;
        let read = self.0.clocks.read();
        let device = new_id(read.wall).map_err(Failed::new)?;
        let claimed = {
            let pairing = &mut self.state().pairing;
            pairing.claim(&code, key, device, read.monotonic)
        };
        claimed.ok_or_else(refused)
    }

    /// What became of the browser that was given `device` for its key.
    pub(crate) async fn pairing(&self, device: Id) -> Result<PairingState, ApiError> {
        let now = self.now();
        if self.state().pairing.is_claimed_by(device, now) {
            return Ok(PairingState::Waiting);
        }
        // Held by whoever stores it, from before the pairing ends there.
        let known = self.known().await?;
        let paired = known.devices.iter().find(|known| known.id == device);
        let Some(member) = paired.map(|device| device.member) else {
            return Ok(PairingState::Over);
        };
        drop(known);
        let rows = self.core_db()?.passkeys(|tables| tables.passkeys());
        let rows = rows.await.map_err(|_| ApiError::StorageUnavailable)?;
        let own = rows.iter().find(|row| row.member == member);
        let own = own.ok_or(ApiError::StorageUnavailable)?;
        Ok(PairingState::Paired(PairedDevice {
            user_handle: ByteString(own.user_handle.to_vec()),
        }))
    }

    /// Pairs the browser whose key has the number `number`, which root typed, and gives how many ways in its member has
    /// now. `owed` is the entry of the command. Every adult is told.
    pub(crate) async fn confirm_pairing(
        &self,
        number: PairingNumber,
        owed: OwedEntry,
    ) -> Result<PairedCounts, CannotPair> {
        // Before the pairing ends, for whoever asks what became of it.
        let mut known = self.known().await?;
        let core_db = self.core_db()?;
        let read = self.0.clocks.read();
        let (confirmed, endings) = {
            let mut state = self.state();
            let confirmed = state.pairing.confirm(number, read.monotonic)?;
            (confirmed, state.endings)
        };
        let Confirmed { member, claim } = confirmed;
        let added = Event::Authentication {
            member: Some(member),
            how: Authentication::DeviceAdded,
            outcome: AuditOutcome::Done,
        };
        let added = self.0.trail.made(added);
        let added = added.map_err(|_| CannotPair::Unavailable)?;
        let kept = added.clone();
        let row = DeviceRow {
            id: claim.device,
            member,
            public_key: *claim.key.as_bytes(),
            registered_at: read.wall,
        };
        let access = self.clone();
        let stored = core_db.passkeys(move |tables| {
            // As for a passkey: whoever throws a member out before this leaves no device behind.
            if access.state().endings != endings
                || !may_be_paired(tables, member)?
                || !tables.insert_device(&row)?
            {
                return Ok(None);
            }
            let counts = ways_in(tables, member)?;
            let told = AdultsAlert::DevicePaired {
                member,
                passkeys: counts.passkeys,
                devices: counts.devices,
                at: row.registered_at,
            };
            queue::raise(tables, &told.into(), 1, row.registered_at)?;
            keep_entry(tables, &owed)?;
            keep_entry(tables, &added)?;
            Ok(Some(counts))
        });
        let stored = stored.await.map_err(|_| CannotPair::Unavailable)?;
        let counts = stored.ok_or(CannotPair::NotBegun)?;
        known.devices.push(Device {
            id: claim.device,
            member,
            key: claim.key,
        });
        drop(known);
        record_owed(&self.0.trail, core_db, &kept).await;
        Ok(counts)
    }

    /// Ends the pairing that is under way.
    pub(crate) fn end_pairing(&self) {
        self.state().pairing = Pairing::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AC6: a draw past the last whole round of codes is not folded onto the first ones.
    #[test]
    fn a_code_is_drawn_again_rather_than_made_likelier() {
        let last_whole = u64::MAX - u64::MAX % PAIRING_CODES - 1;
        let mut draws = [u64::MAX, last_whole + 1, last_whole].into_iter();
        let code = draw_code(|| draws.next().ok_or(()));
        assert_eq!(code, Ok(PairingCode::of(PAIRING_CODES - 1).expect("one")));
        assert_eq!(draws.next(), None);
        assert_eq!(draw_code(|| Err::<u64, _>(1)), Err(1));
        // Both parts are drawn, the handle too.
        let some: HashSet<_> = (0..40)
            .map(|_| draw_code(os_number).expect("drawn"))
            .map(|code| (code.handle().to_vec(), *code.digits()))
            .collect();
        let handles: HashSet<_> = some.iter().map(|(handle, _)| handle).collect();
        assert!(some.len() == 40 && handles.len() > 20, "{}", handles.len());
    }
}
