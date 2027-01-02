//! Shared vocabulary of Vilicus: identifiers, time, taint, tier, principal, record revisions,
//! the `source` vocabulary, the closed sets every other crate maps to, the confirmed V0.1 values
//! and the shape of an error that reaches a client.
//!
//! It holds no key and depends on no other workspace crate; every crate of the dependency graph
//! reaches it (`doc/architecture-spine.md`, AD-3 and Consistency Conventions). It does no I/O and
//! reads no clock and no random source: whatever needs one receives the value as a parameter.

/// Declares a closed set as a fieldless enum whose members are named once, by the string given
/// to each variant: `as_str`, `Display`, serialization and deserialization all read that string,
/// and `ALL` lists every variant, so no second list exists to fall out of step. Deserialization
/// accepts exactly one of the names, as a string, and refuses anything else.
macro_rules! closed_set {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $(
                $(#[$variant_meta:meta])*
                $variant:ident => $text:literal,
            )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name {
            $(
                $(#[$variant_meta])*
                $variant,
            )+
        }

        impl $name {
            /// Every member of the closed set, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            const NAMES: &'static [&'static str] = &[$($text),+];

            /// The name of this member, as it is serialized.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }
        }

        impl core::fmt::Display for $name {
            fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                formatter.write_str(self.as_str())
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct NameVisitor;

                impl serde::de::Visitor<'_> for NameVisitor {
                    type Value = $name;

                    fn expecting(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                        write!(formatter, "one of {:?}", $name::NAMES)
                    }

                    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<$name, E> {
                        $name::ALL
                            .iter()
                            .copied()
                            .find(|member| member.as_str() == value)
                            .ok_or_else(|| E::unknown_variant(value, $name::NAMES))
                    }
                }

                deserializer.deserialize_str(NameVisitor)
            }
        }
    };
}

mod action;
mod argon2id;
mod availability;
mod call_id;
mod core_metadata;
mod data_type;
mod digest;
mod effect;
mod error;
mod exception_class;
mod id;
mod instance_name;
mod label;
mod limits;
mod name;
mod network;
mod partition;
mod principal;
mod rev;
mod source;
mod strength;
mod taint;
mod tier;
mod time;

#[cfg(test)]
mod test_support;

pub use action::ActionName;
pub use argon2id::{
    ARGON2ID_CONCURRENCY_LIMIT, ARGON2ID_FLOOR_OPTIONS, ARGON2ID_MAX_LANES,
    ARGON2ID_MAX_MEMORY_KIB, ARGON2ID_MAX_WORK_KIB, ARGON2ID_MEMORY_BUDGET_KIB,
    ARGON2ID_QUEUE_WAIT, ARGON2ID_VERSION, PASSPHRASE_ARGON2ID_LANES,
    PASSPHRASE_ARGON2ID_MEMORY_KIB, PASSPHRASE_ARGON2ID_PASSES, PASSPHRASE_BACKOFF_BASE,
    PASSPHRASE_BACKOFF_MAX, PASSPHRASE_KEK_LEN, PASSPHRASE_MAX_COMBINING_RUN, PASSPHRASE_MAX_LEN,
    PASSPHRASE_SALT_LEN, argon2id_meets_floor, argon2id_within_ceiling,
};
pub use availability::AvailabilityState;
pub use call_id::{CallId, CallIdError};
pub use core_metadata::{
    AlertAudience, AlertDeliveryState, AuditFlaw, CertificateSource, DeadlineKind, Language,
    RuntimePolicyKey, SuspensionCause, TimeZoneName,
};
pub use data_type::DataType;
pub use digest::{SHA256_LEN, sha256_hex};
pub use effect::EffectOutcome;
pub use error::{ClientError, ClientFacingError, ErrorCode, MessageKey, RetryClass};
pub use exception_class::ExceptionClass;
pub use id::{Id, IdError};
pub use instance_name::InstanceName;
pub use label::{
    VOCABULARY_LABEL_MAX_LEN, VOCABULARY_LABEL_SEPARATORS, is_vocabulary_label,
    is_vocabulary_label_letter,
};
pub use limits::{
    ADULT_VETO_CAP, ADULT_VETO_DELAY, CAPABILITY_TOKEN_DEFAULT_BUDGET, CAPABILITY_TOKEN_LIFETIME,
    CLOCK_JUMP_THRESHOLD, CONTENT_TICKET_LIFETIME, DEFAULT_AUDIT_SPOOL_ENTRIES,
    DEFAULT_BACKUP_INTERVAL, DEFAULT_CERTIFICATE_ALERT_LEAD_TIME, DELAY_DISAGREEMENT_THRESHOLD,
    DEVICE_NONCE_LIFETIME, ENROLLMENT_LIFETIME, EVENT_DELIVERY_ATTEMPTS, HANDLER_TIME_BUDGET,
    HOME_JOURNAL_RETENTION, ONE_TIME_TOKEN_LIFETIME, OUTBOX_RETENTION, OperatorSetting,
    PAIRING_CODE_LIFETIME, PAIRING_NUMBER_WAIT, PASSKEY_CEREMONY_SLACK, PASSKEY_PROMPT_TIMEOUT,
    PLUGIN_STATE_MAX_BYTES, PLUGIN_STATE_MAX_ENTRIES, PLUGIN_STATE_NAME_MAX_LEN,
    PLUGIN_STATE_REQUESTS_PER_MINUTE, PLUGIN_STATE_VALUE_MAX_BYTES, RECOVERY_CAP, RECOVERY_WAIT,
    REQUEST_LIFETIME, SESSION_IDLE, SESSION_LIFETIME, SESSION_PROOF, UNDO_JOURNAL_RETENTION,
    UNLOCK_WINDOW_DEFAULT, UNLOCK_WINDOW_MAX,
};
pub use name::NameError;
pub use network::{
    AddressPrefix, InterfaceName, PRIVATE_ADDRESSES, SHARED_ADDRESSES, is_in_prefix,
    is_private_address, is_shared_address,
};
pub use partition::Partition;
pub use principal::Principal;
pub use rev::Rev;
pub use source::{ModuleName, Source};
pub use strength::{PASSPHRASE_MIN_CHARS, PASSPHRASE_MIN_GUESSES_LOG2};
pub use taint::{EffectiveTaint, Projection, RecordLabels, Taint, TextTaint};
pub use tier::Tier;
pub use time::{TimeError, UtcMillis, is_full_date};
