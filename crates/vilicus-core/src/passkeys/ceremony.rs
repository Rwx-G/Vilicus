//! The verification of WebAuthn Level 3 (sections 7.1 and 7.2): whether what a browser hands back is a new
//! passkey of this instance, or the assertion of one it knows, for the challenge the Core gave.
//!
//! It is the Core's own code over the signature verification of aws-lc-rs (D28). `vilicus_proto::webauthn` reads
//! the bytes; every step that decides is here, in the order of the standard, and each has its own [`Refusal`].
//! Nothing here keeps state: that a challenge is spent once, and in time, is its caller's to hold.
//!
//! # What is asked beyond the standard
//!
//! - User verification, always: a passkey stands for the member, not for whoever holds the device.
//! - One origin, that of the instance's name on the default port. The content origin has the same host on another
//!   port, so a browser lets its pages use the same passkeys: the comparison is of the whole origin.
//! - No frame: a ceremony run inside a page of another origin is refused.
//! - The user handle, always: every ceremony lets the browser offer the passkeys it holds, so each assertion says
//!   whose it is.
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

use vilicus_crypto::{PasskeyPublicKey, sha256};
use vilicus_proto::webauthn::{
    self, AttestationStatement, AuthenticatorData, ClientData, CredentialKey, KeyParameters,
    Unreadable,
};
use vilicus_types::{InstanceName, SHA256_LEN};

#[cfg(test)]
mod tests;

/// Bytes of a challenge.
pub const CHALLENGE_LEN: usize = SHA256_LEN;

/// Bytes of a user handle: random, so that it says nothing of the member to who reads it off a device.
pub const USER_HANDLE_LEN: usize = 32;

/// What an authenticator is to sign once.
pub type Challenge = [u8; CHALLENGE_LEN];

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
    /// The passkey is not of who the authenticator says.
    UserHandle,
    /// The passkey can be copied and could not when it was registered, or the other way round.
    BackupEligibility,
    /// The signature is not of this passkey over these bytes.
    Signature,
    /// The signature counter did not go up: a copy of the passkey may have been used.
    Counter,
}

impl Refusal {
    /// The name of the refusal, for the audit log.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unreadable(_) => "unreadable",
            Self::CeremonyType => "ceremony_type",
            Self::Challenge => "challenge",
            Self::Origin => "origin",
            Self::Framed => "framed",
            Self::RelyingParty => "relying_party",
            Self::UserPresence => "user_presence",
            Self::UserVerification => "user_verification",
            Self::BackupState => "backup_state",
            Self::NewCredential => "new_credential",
            Self::Key => "key",
            Self::SelfAttestation => "self_attestation",
            Self::UnknownCredential => "unknown_credential",
            Self::UserHandle => "user_handle",
            Self::BackupEligibility => "backup_eligibility",
            Self::Signature => "signature",
            Self::Counter => "counter",
        }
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

/// An assertion that is accepted: the passkey as it is to be stored from now on.
///
/// It is accepted once. Its caller stores [`Self::passkey`] before it acts on it, under the lock it read the
/// passkeys under, or two assertions of one counter would both be.
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use = "the counter it brings is to be stored"]
pub struct Accepted {
    /// The passkey, with the counter and the backup state the authenticator just gave.
    pub passkey: Passkey,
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
    /// that of a passkey already registered is for the caller, who has them all.
    pub fn verify_registration(
        &self,
        challenge: &Challenge,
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

    /// Accepts an assertion for `challenge` made with one of `passkeys`, those that may answer (section 7.2).
    pub fn verify_assertion(
        &self,
        challenge: &Challenge,
        passkeys: &[Passkey],
        assertion: Assertion<'_>,
    ) -> Result<Accepted, Refusal> {
        let passkey = passkeys
            .iter()
            .find(|passkey| passkey.credential_id == assertion.credential_id)
            .ok_or(Refusal::UnknownCredential)?;
        if assertion.user_handle != passkey.user_handle {
            return Err(Refusal::UserHandle);
        }
        self.check_client_data(ClientData::GET, challenge, assertion.client_data)?;
        let data = webauthn::read_authenticator_data(assertion.authenticator_data)?;
        self.check_authenticator_data(&data)?;
        if data.credential.is_some() {
            return Err(Refusal::NewCredential);
        }
        if data.backup_eligible != passkey.backup_eligible {
            return Err(Refusal::BackupEligibility);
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
        Ok(Accepted {
            passkey: Passkey {
                sign_count: data.sign_count,
                backed_up: data.backed_up,
                ..passkey.clone()
            },
        })
    }

    /// What the browser says it did (steps 5 to 11 of a registration, 9 to 14 of an assertion).
    fn check_client_data(
        &self,
        ceremony: &str,
        challenge: &Challenge,
        client_data: &[u8],
    ) -> Result<(), Refusal> {
        let data = webauthn::read_client_data(client_data)?;
        if data.ceremony != ceremony {
            return Err(Refusal::CeremonyType);
        }
        if !data.has_challenge(challenge) {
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
