//! What stands for the parameters of an action in its audit entry (spine AD-13, AD-17; D176).
//!
//! A plain hash of a parameter with few likely values, a date or an amount, gives it to whoever tries them. An
//! HMAC-SHA-256 under a key derived from the instance key does not, to whoever has the log without that key:
//! the audit writer, which holds only the audit key, and the reader of a copy of the log. It covers the id of
//! the entry too, so that two entries with equal parameters do not look alike.

use vilicus_types::{Id, SHA256_LEN};

use crate::aws_lc::{self, HMAC_SHA256_LEN};
use crate::derive::Label;
use crate::error::CryptoError;
use crate::hierarchy::Role;
use crate::hierarchy::sealed::{HoldsKey, Token};
use crate::key::SymmetricKey;

/// The domain of the MAC input, which starts with it and its end byte.
pub(crate) const AUDIT_PARAMETERS_DOMAIN: Label = crate::label!("vilicus/v1/audit/parameters");

/// The key of the parameters in audit entries, derived from the instance key
/// ([`InstanceKey::audit_parameters_key`](crate::InstanceKey::audit_parameters_key)). Not `Clone`, `Debug` or
/// `Display`; its slot is wiped when it is dropped.
///
/// The wipe of SIGTERM leaves it: a call that runs then has its entry after the wipe. It only tells whether an
/// entry was made of given parameters. Whoever can read the memory of the Core but no file of it has more with
/// it: from the wipe to the end of the process they can take the key, and try likely values against a copy of
/// the log. No step of the stop wipes it: it goes with its last holder, or with the wipe before an abort, so
/// within the bound of the stop, unless the process hangs (D165).
pub struct AuditParametersKey {
    key: SymmetricKey,
}

impl HoldsKey for AuditParametersKey {
    const ROLE: Option<Role> = Some(Role::AuditParametersKey);

    fn symmetric(&self, _: Token) -> &SymmetricKey {
        &self.key
    }
}

impl AuditParametersKey {
    pub(crate) fn from_key(key: SymmetricKey) -> Self {
        Self { key }
    }

    /// What stands, in the entry `entry`, for the parameters whose canonical encoding has the SHA-256
    /// `parameters`: the HMAC of the domain, the 16 bytes of the id, then the 32 of that hash. Whoever holds
    /// the key checks an entry against known parameters by making it again.
    pub fn hash(
        &self,
        entry: Id,
        parameters: &[u8; SHA256_LEN],
    ) -> Result<[u8; HMAC_SHA256_LEN], CryptoError> {
        let [label, end] = AUDIT_PARAMETERS_DOMAIN.encoded();
        let input: [&[u8]; 4] = [label, end, &entry.to_bytes(), parameters];
        let hash = self
            .key
            .slot()
            .with_key(|key| aws_lc::hmac_sha256(key, &input))?;
        Ok(hash)
    }
}

#[cfg(test)]
mod tests;
