//! How an instance gets its first administrator (PRD FR-4; D184, D185, D190; Story 8.4).
//!
//! The browser that has the setup makes a passkey at the name of the instance, and a key pair of its own, and brings
//! both. [`Access::finish_first_registration`](crate::passkeys::access::Access::finish_first_registration) stores them
//! in one transaction with who the administrator is, the end of the bootstrap and the audit entry. Before it there is
//! nothing of them, and after it somebody can sign in.
//!
//! The browser has the id of its device before it brings anything: when the answer is lost it signs in by it, and so
//! learns that all of it was stored.

use vilicus_crypto::os_random;
use vilicus_proto::client::{ApiError, MadePasskey, NewPasskey, PasskeyAlgorithm, SetupEnd};
use vilicus_proto::session::SessionSecret;
use vilicus_proto::webauthn::Algorithm;
use vilicus_proto::wire::ByteString;
use vilicus_types::{Id, PASSKEY_PROMPT_TIMEOUT, UtcMillis};

use super::name::NameSetup;
use crate::passkeys::access::RegistrationPrompt;

/// The command with which root finishes the setup, once the instance has its administrator.
pub const FINISH_COMMAND: &str = "vilicus bootstrap finish";

/// A new id, of the moment `at`.
pub(crate) fn new_id(at: UtcMillis) -> Result<Id, ApiError> {
    let mut random = [0; 10];
    os_random(&mut random).map_err(|_| ApiError::StorageUnavailable)?;
    Id::new_v7(at, random).map_err(|_| ApiError::StorageUnavailable)
}

/// The algorithms that the key of a passkey may have, the preferred one first.
pub(crate) fn passkey_algorithms() -> Vec<PasskeyAlgorithm> {
    let named = |algorithm: &Algorithm| match algorithm {
        Algorithm::Es256 => PasskeyAlgorithm::Es256,
        Algorithm::Rs256 => PasskeyAlgorithm::Rs256,
    };
    Algorithm::ALL.iter().map(named).collect()
}

/// What the browser of an administrator is asked for with `prompt`, which has the id `device` as a device once its
/// passkey is stored.
pub(crate) fn new_passkey(prompt: RegistrationPrompt, device: Id) -> NewPasskey {
    NewPasskey {
        registration: ByteString(prompt.id.to_vec()),
        challenge: ByteString(prompt.challenge.as_bytes().to_vec()),
        rp_id: prompt.rp_id,
        user_handle: ByteString(prompt.user_handle.to_vec()),
        algorithms: passkey_algorithms(),
        device,
        name: None,
        seconds_left: None,
        timeout_seconds: u16::try_from(PASSKEY_PROMPT_TIMEOUT.as_secs()).unwrap_or(u16::MAX),
    }
}

impl NameSetup {
    /// Begins the registration of the first passkey, by the browser that shows `secret`.
    pub(crate) async fn begin_administrator(
        &self,
        secret: &SessionSecret,
    ) -> Result<NewPasskey, ApiError> {
        let member = new_id(self.bootstrap.0.clocks.read().wall)?;
        let begun = self
            .access
            .begin_first_registration(&self.bootstrap, secret, member);
        let (prompt, device) = begun.await?;
        Ok(new_passkey(prompt, device))
    }

    /// Stores what the browser that shows `secret` made, and ends the setup.
    pub(crate) async fn make_administrator(
        &self,
        secret: &SessionSecret,
        made: MadePasskey,
    ) -> Result<SetupEnd, ApiError> {
        let finished = self
            .access
            .finish_first_registration(&self.bootstrap, secret, made);
        finished.await.map(|()| SetupEnd::Ended)
    }
}
