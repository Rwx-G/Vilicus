//! The verification of WebAuthn Level 3 (sections 7.1 and 7.2): whether what a browser hands back is a new
//! passkey of this instance, or the assertion of one it knows, for the challenge the Core gave.
//!
//! It is the Core's own code over the signature verification of aws-lc-rs (D28). `vilicus_proto::webauthn` reads
//! the bytes; every step that decides is here, in the order of the standard, and each has its own [`Refusal`].
//!
//! # What the types hold
//!
//! A challenge is for one [purpose](Challenge), and is made in one way for each: that of a step-up is made of the
//! request it confirms. What is accepted is for the purpose of its challenge as well. A sign-in learns from the
//! passkey who is there; a step-up and the proof of a session say beforehand whose passkey may answer. An assertion that is accepted is worth
//! nothing until its counter is stored: [`Accepted::store`] alone gives the [`Stored`] that opens a session or runs
//! an action.
//!
//! # What its callers hold
//!
//! Nothing here keeps state. That a challenge is spent once and in time, that a credential id is registered once
//! for all members, and that passkeys are read and stored under one lock is theirs to see to.
//!
//! # What is asked beyond the standard
//!
//! - User verification, always: a passkey stands for the member, not for whoever holds the device.
//! - One origin, that of the instance's name on the default port. The content origin has the same host on another
//!   port, so a browser lets its pages use the same passkeys: the comparison is of the whole origin.
//! - No frame: a ceremony run inside a page of another origin is refused.
//! - The user handle, always: every ceremony lets the browser offer the passkeys it holds, without a list of those
//!   allowed, so each assertion says whose it is. An authenticator gives it for a discoverable credential and may
//!   leave it out for another, so a registration asks for a discoverable one, or nothing.
//! - A passkey that could not be copied, and now can, or the other way round, is refused for good: the standard says
//!   it never changes. Its signature is looked at first, so that the refusal says the passkey itself was there, and
//!   its member is told to register it again.
//! - A signature counter that does not go up refuses the assertion, where the standard leaves it to the relying
//!   party.
//!
//! # What is not known
//!
//! No attestation is asked for, so the Core does not know which make of authenticator holds a passkey, nor
//! whether it is in hardware: it could not tell a passkey kept in software by malware on the member's device.
//! Asking would name the device to the instance, need the roots of every maker, and refuse the passkeys that
//! platforms copy between devices, which have none.

use core::fmt;
use core::marker::PhantomData;

use vilicus_crypto::{
    CryptoError, LOGIN_NONCE_LEN, LoginChallengeKey, PasskeyPublicKey, os_random, sha256,
};
use vilicus_proto::webauthn::{
    self, AttestationStatement, AuthenticatorData, ClientData, CredentialKey, KeyParameters,
    Unreadable,
};
use vilicus_types::{ErrorCode, InstanceName, SHA256_LEN};

#[cfg(test)]
mod tests;

/// Bytes of a challenge.
pub const CHALLENGE_LEN: usize = SHA256_LEN;

/// Bytes of a user handle: random, so that it says nothing of the member to who reads it off a device.
pub const USER_HANDLE_LEN: usize = 32;

/// The domain of the challenge of a step-up, which the digest starts with (D124).
const STEP_UP_DOMAIN: &[u8] = b"vilicus/v1/step-up";

/// Of a challenge: a member gets a new passkey.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Registering {}

/// Of a challenge: whoever holds a passkey signs in as its member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignIn {}

/// Of a challenge: a member who is signed in confirms one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepUp {}

/// Of a challenge: the member of a session shows that it is still them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proving {}

/// Of a challenge: whoever is at the host has the passkey of the administrator checked, and nobody signs in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Checking {}

/// What an authenticator is to sign once, for the purpose `P`.
///
/// One that is for another purpose does not compile:
///
/// ```compile_fail,E0308
/// use vilicus_core::passkeys::ceremony::{Assertion, Challenge, RelyingParty, StepUp};
///
/// fn sign_in(party: &RelyingParty, challenge: &Challenge<StepUp>, assertion: Assertion<'_>) {
///     let _ = party.verify_sign_in(challenge, &[], assertion);
/// }
/// ```
///
/// ```compile_fail,E0308
/// use vilicus_core::passkeys::ceremony::{Assertion, Challenge, Checking, RelyingParty};
///
/// fn sign_in(party: &RelyingParty, challenge: &Challenge<Checking>, assertion: Assertion<'_>) {
///     let _ = party.verify_sign_in(challenge, &[], assertion);
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Challenge<P> {
    bytes: [u8; CHALLENGE_LEN],
    purpose: PhantomData<P>,
}

impl<P> Challenge<P> {
    const fn new(bytes: [u8; CHALLENGE_LEN]) -> Self {
        Self {
            bytes,
            purpose: PhantomData,
        }
    }

    /// Its bytes, for the browser.
    pub const fn as_bytes(&self) -> &[u8; CHALLENGE_LEN] {
        &self.bytes
    }

    /// The challenge of these bytes, for the tests, which have ceremonies that are recorded.
    #[cfg(any(test, feature = "testing"))]
    pub const fn of_bytes(bytes: [u8; CHALLENGE_LEN]) -> Self {
        Self::new(bytes)
    }
}

impl Challenge<Registering> {
    /// One drawn at random.
    pub fn draw() -> Result<Self, CryptoError> {
        let mut bytes = [0; CHALLENGE_LEN];
        os_random(&mut bytes)?;
        Ok(Self::new(bytes))
    }
}

impl Challenge<SignIn> {
    /// That of the sign-in `nonce`, given at `at`, a moment of the clock of the caller.
    pub fn of(
        key: &LoginChallengeKey,
        nonce: &[u8; LOGIN_NONCE_LEN],
        at: u64,
    ) -> Result<Self, CryptoError> {
        key.challenge(nonce, at).map(Self::new)
    }
}

impl Challenge<Proving> {
    /// That of the proof `nonce`, given at `at`, in the session of the handle `session`.
    pub fn of(
        key: &LoginChallengeKey,
        session: &[u8; SHA256_LEN],
        nonce: &[u8; LOGIN_NONCE_LEN],
        at: u64,
    ) -> Result<Self, CryptoError> {
        key.session_proof(session, nonce, at).map(Self::new)
    }
}

impl Challenge<Checking> {
    /// That of the check `nonce`, given at `at`.
    pub fn of(
        key: &LoginChallengeKey,
        nonce: &[u8; LOGIN_NONCE_LEN],
        at: u64,
    ) -> Result<Self, CryptoError> {
        key.passkey_check(nonce, at).map(Self::new)
    }
}

impl Challenge<StepUp> {
    /// That of `request`, the canonical bytes of what is confirmed, in the session of the handle `session` (D124).
    pub fn of(session: &[u8; SHA256_LEN], request: &[u8]) -> Self {
        Self::new(sha256(
            &[STEP_UP_DOMAIN, session, &sha256(request)].concat(),
        ))
    }
}

/// What an authenticator gives back to say whose passkey it used.
pub type UserHandle = [u8; USER_HANDLE_LEN];

/// Why a ceremony is refused. The member is told less: this is for the audit log and the tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Something in it cannot be read.
    Unreadable(Unreadable),
    /// The browser ran the other kind of ceremony.
    CeremonyType,
    /// It is for another challenge.
    Challenge,
    /// The page that asked is not one of this instance.
    Origin,
    /// The page that asked was in a frame of a page of another origin.
    Framed,
    /// The authenticator answered for another relying party.
    RelyingParty,
    /// Nobody was there.
    UserPresence,
    /// The authenticator did not verify who was there.
    UserVerification,
    /// It says the passkey is copied and cannot be.
    BackupState,
    /// A registration without a passkey, or an assertion with a new one.
    NewCredential,
    /// The public key is none.
    Key,
    /// The passkey did not sign its own registration, which says it did.
    SelfAttestation,
    /// No passkey of this id may answer.
    UnknownCredential,
    /// The passkey is of another member than the one who is to confirm.
    OtherMember,
    /// The passkey is not of who the authenticator says.
    UserHandle,
    /// The passkey can be copied and could not when it was registered, or the other way round.
    BackupEligibility,
    /// The signature is not of this passkey over these bytes.
    Signature,
    /// The passkey is registered already, or its member was given another user handle meanwhile. The caller of
    /// [`RelyingParty::verify_registration`] finds this, which has every passkey.
    KnownCredential,
    /// The signature counter did not go up: a copy of the passkey may have been used.
    Counter,
    /// The passkey signed, and its member is suspended (D208). Whoever verifies an assertion finds this, in the
    /// transaction that would store its use.
    Suspended,
}

/// What the audit log says of whatever was refused because its member is suspended (D208).
pub(crate) const SUSPENDED: &str = "member.suspended";

impl Refusal {
    /// The name of the refusal, for the audit log.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unreadable(_) => "passkey.unreadable",
            Self::CeremonyType => "passkey.ceremony_type",
            Self::Challenge => "passkey.challenge",
            Self::Origin => "passkey.origin",
            Self::Framed => "passkey.framed",
            Self::RelyingParty => "passkey.relying_party",
            Self::UserPresence => "passkey.user_presence",
            Self::UserVerification => "passkey.user_verification",
            Self::BackupState => "passkey.backup_state",
            Self::NewCredential => "passkey.new_credential",
            Self::Key => "passkey.key",
            Self::SelfAttestation => "passkey.self_attestation",
            Self::UnknownCredential => "passkey.unknown_credential",
            Self::OtherMember => "passkey.other_member",
            Self::UserHandle => "passkey.user_handle",
            Self::BackupEligibility => "passkey.backup_eligibility",
            Self::Signature => "passkey.signature",
            Self::KnownCredential => "passkey.known_credential",
            Self::Counter => "passkey.counter",
            Self::Suspended => SUSPENDED,
        }
    }

    /// The same, as an entry of the audit log has it.
    pub(crate) fn code(self) -> ErrorCode {
        ErrorCode::from_static(self.as_str())
    }
}

impl From<Unreadable> for Refusal {
    fn from(unreadable: Unreadable) -> Self {
        Self::Unreadable(unreadable)
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl std::error::Error for Refusal {}

/// A passkey the Core knows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Passkey {
    /// Its credential id.
    pub credential_id: Vec<u8>,
    /// Whose it is, as the authenticator says it.
    pub user_handle: UserHandle,
    /// Its public key.
    pub key: CredentialKey,
    /// The last signature counter seen, in any ceremony.
    pub sign_count: u32,
    /// Whether it may be copied to other devices, which never changes.
    pub backup_eligible: bool,
    /// Whether it was copied, when last seen.
    pub backed_up: bool,
}

/// What a browser hands back from a registration.
#[derive(Clone, Copy, Debug)]
pub struct Registration<'a> {
    /// `clientDataJSON`.
    pub client_data: &'a [u8],
    /// `attestationObject`.
    pub attestation_object: &'a [u8],
}

/// What a browser hands back from an assertion.
#[derive(Clone, Copy, Debug)]
pub struct Assertion<'a> {
    /// The credential id.
    pub credential_id: &'a [u8],
    /// `clientDataJSON`.
    pub client_data: &'a [u8],
    /// `authenticatorData`.
    pub authenticator_data: &'a [u8],
    /// `signature`.
    pub signature: &'a [u8],
    /// `userHandle`.
    pub user_handle: &'a [u8],
}

/// An assertion for the purpose `P` that is accepted, whose passkey is not stored yet.
///
/// Nothing is done with it but [`store`](Self::store), under the lock the passkeys were read under, or two
/// assertions of one counter would both be accepted.
///
/// ```compile_fail,E0616
/// use vilicus_core::passkeys::ceremony::{Accepted, Passkey, SignIn};
///
/// fn without_storing(accepted: Accepted<SignIn>) -> Passkey {
///     accepted.passkey
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
#[must_use = "it is worth nothing until it is stored"]
pub struct Accepted<P> {
    passkey: Passkey,
    purpose: PhantomData<P>,
}

impl<P> Accepted<P> {
    /// Stores the passkey with `store`, with the counter and the backup state the authenticator just gave.
    pub fn store<E>(self, store: impl FnOnce(&Passkey) -> Result<(), E>) -> Result<Stored<P>, E> {
        store(&self.passkey)?;
        Ok(Stored {
            passkey: self.passkey,
            purpose: PhantomData,
        })
    }
}

/// That a passkey was used for the purpose `P`, and that this was stored: what a session is opened with, or an
/// action run. It is spent by it.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "it is what the ceremony was for"]
pub struct Stored<P> {
    passkey: Passkey,
    purpose: PhantomData<P>,
}

impl<P> Stored<P> {
    /// The passkey, as it is stored.
    pub const fn passkey(&self) -> &Passkey {
        &self.passkey
    }

    /// One of no ceremony, for the tests of what it opens.
    #[cfg(test)]
    pub(super) fn for_tests() -> Self {
        let soft = super::soft_authenticator::SoftPasskey::new("home.example.org", 1);
        Self {
            passkey: Passkey {
                credential_id: soft.credential_id.clone(),
                user_handle: soft.user_handle,
                key: webauthn::read_credential_key(&soft.cose_key()).expect("a key"),
                sign_count: 0,
                backup_eligible: false,
                backed_up: false,
            },
            purpose: PhantomData,
        }
    }
}

/// The relying party an instance is, by its name.
#[derive(Clone, Debug)]
pub struct RelyingParty {
    name: InstanceName,
    origin: String,
    id_hash: [u8; SHA256_LEN],
}

impl RelyingParty {
    /// The relying party of the instance of that name.
    pub fn new(name: InstanceName) -> Self {
        Self {
            origin: name.origin(),
            id_hash: sha256(name.as_str().as_bytes()),
            name,
        }
    }

    /// Its id, which a browser binds a passkey to.
    pub fn id(&self) -> &str {
        self.name.as_str()
    }

    /// Accepts a registration for `challenge` as the passkey of `user_handle` (section 7.1). Whether its id is
    /// that of a passkey already registered, of any member, is for the caller, who has them all.
    pub fn verify_registration(
        &self,
        challenge: &Challenge<Registering>,
        user_handle: UserHandle,
        registration: Registration<'_>,
    ) -> Result<Passkey, Refusal> {
        self.check_client_data(ClientData::CREATE, challenge, registration.client_data)?;
        let object = webauthn::read_attestation_object(registration.attestation_object)?;
        self.check_authenticator_data(&object.data)?;
        let credential = object.data.credential.ok_or(Refusal::NewCredential)?;
        let key = public_key(&credential.key);
        if !key.is_a_key() {
            return Err(Refusal::Key);
        }
        match &object.statement {
            AttestationStatement::None => {}
            AttestationStatement::SelfSigned(signature) => {
                let signed = signed_bytes(&object.signed_data, registration.client_data);
                key.verify(&signed, signature)
                    .map_err(|_| Refusal::SelfAttestation)?;
            }
        }
        Ok(Passkey {
            credential_id: credential.id,
            user_handle,
            key: credential.key,
            sign_count: object.data.sign_count,
            backup_eligible: object.data.backup_eligible,
            backed_up: object.data.backed_up,
        })
    }

    /// Accepts the assertion of a sign-in, made with one of `passkeys`, those of the instance (section 7.2). Nobody
    /// is known before: the passkey says who signs in.
    pub fn verify_sign_in(
        &self,
        challenge: &Challenge<SignIn>,
        passkeys: &[Passkey],
        assertion: Assertion<'_>,
    ) -> Result<Accepted<SignIn>, Refusal> {
        self.verify_assertion(challenge, None, passkeys, assertion)
    }

    /// Accepts the assertion of a step-up, made with the one of `passkeys` that is of `member`, who is signed in
    /// (section 7.2).
    pub fn verify_step_up(
        &self,
        challenge: &Challenge<StepUp>,
        member: &UserHandle,
        passkeys: &[Passkey],
        assertion: Assertion<'_>,
    ) -> Result<Accepted<StepUp>, Refusal> {
        self.verify_assertion(challenge, Some(member), passkeys, assertion)
    }

    /// The same for the proof that `member`, whose session it is, is still there.
    pub fn verify_session_proof(
        &self,
        challenge: &Challenge<Proving>,
        member: &UserHandle,
        passkeys: &[Passkey],
        assertion: Assertion<'_>,
    ) -> Result<Accepted<Proving>, Refusal> {
        self.verify_assertion(challenge, Some(member), passkeys, assertion)
    }

    /// The same for a check, made with any of `passkeys`: the caller looks whose it is.
    pub fn verify_check(
        &self,
        challenge: &Challenge<Checking>,
        passkeys: &[Passkey],
        assertion: Assertion<'_>,
    ) -> Result<Accepted<Checking>, Refusal> {
        self.verify_assertion(challenge, None, passkeys, assertion)
    }

    fn verify_assertion<P>(
        &self,
        challenge: &Challenge<P>,
        member: Option<&UserHandle>,
        passkeys: &[Passkey],
        assertion: Assertion<'_>,
    ) -> Result<Accepted<P>, Refusal> {
        let passkey = passkeys
            .iter()
            .find(|passkey| passkey.credential_id == assertion.credential_id)
            .ok_or(Refusal::UnknownCredential)?;
        if member.is_some_and(|member| *member != passkey.user_handle) {
            return Err(Refusal::OtherMember);
        }
        if assertion.user_handle != passkey.user_handle {
            return Err(Refusal::UserHandle);
        }
        self.check_client_data(ClientData::GET, challenge, assertion.client_data)?;
        let data = webauthn::read_authenticator_data(assertion.authenticator_data)?;
        self.check_authenticator_data(&data)?;
        if data.credential.is_some() {
            return Err(Refusal::NewCredential);
        }
        if assertion.signature.len() > webauthn::MAX_SIGNATURE_LEN {
            return Err(Unreadable::TooLong.into());
        }
        let signed = signed_bytes(assertion.authenticator_data, assertion.client_data);
        public_key(&passkey.key)
            .verify(&signed, assertion.signature)
            .map_err(|_| Refusal::Signature)?;
        let keeps_no_counter = data.sign_count == 0 && passkey.sign_count == 0;
        if !keeps_no_counter && data.sign_count <= passkey.sign_count {
            return Err(Refusal::Counter);
        }
        if data.backup_eligible != passkey.backup_eligible {
            return Err(Refusal::BackupEligibility);
        }
        Ok(Accepted {
            passkey: Passkey {
                sign_count: data.sign_count,
                backed_up: data.backed_up,
                ..passkey.clone()
            },
            purpose: PhantomData,
        })
    }

    /// What the browser says it did (steps 5 to 11 of a registration, 8 to 14 of an assertion).
    fn check_client_data<P>(
        &self,
        ceremony: &str,
        challenge: &Challenge<P>,
        client_data: &[u8],
    ) -> Result<(), Refusal> {
        let data = webauthn::read_client_data(client_data)?;
        if data.ceremony != ceremony {
            return Err(Refusal::CeremonyType);
        }
        if !data.has_challenge(challenge.as_bytes()) {
            return Err(Refusal::Challenge);
        }
        if data.origin != self.origin {
            return Err(Refusal::Origin);
        }
        if data.is_cross_origin || data.top_origin.is_some() {
            return Err(Refusal::Framed);
        }
        Ok(())
    }

    /// What the authenticator says it did, in both ceremonies.
    fn check_authenticator_data(&self, data: &AuthenticatorData) -> Result<(), Refusal> {
        if data.rp_id_hash != self.id_hash {
            return Err(Refusal::RelyingParty);
        }
        if !data.user_present {
            return Err(Refusal::UserPresence);
        }
        if !data.user_verified {
            return Err(Refusal::UserVerification);
        }
        if data.backed_up && !data.backup_eligible {
            return Err(Refusal::BackupState);
        }
        Ok(())
    }
}

/// What an authenticator signs: its data as it wrote it, then the digest of the client data as it came.
fn signed_bytes(authenticator_data: &[u8], client_data: &[u8]) -> Vec<u8> {
    [authenticator_data, &sha256(client_data)].concat()
}

fn public_key(key: &CredentialKey) -> PasskeyPublicKey<'_> {
    match key.parameters() {
        KeyParameters::Es256 { x, y } => PasskeyPublicKey::P256 { x, y },
        KeyParameters::Rs256 { modulus } => PasskeyPublicKey::Rsa {
            modulus,
            exponent: &webauthn::RSA_EXPONENT,
        },
    }
}
