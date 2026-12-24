//! What an entry of the audit log is made of.

use std::fmt;
use std::sync::{Arc, OnceLock};

use vilicus_crypto::{AuditParametersKey, CryptoError, InstanceKey};
use vilicus_proto::audit::{AuditEntry, AuditIdentifiers, AuditOutcome, ParametersHash};
use vilicus_proto::canonical::CanonicalBytes;
use vilicus_proto::profile::Rejection;
use vilicus_proto::{Wire, wire};
use vilicus_types::{
    ActionName, Id, IdError, Principal, SHA256_LEN, Source, Taint, Tier, UtcMillis,
};

use crate::record::{Call, RecordChange, call_member};

/// The SHA-256 of the canonical encoding of an action's parameters (AD-13). Whoever has it can try likely
/// values against it, so it is not shown, and an entry has it only under the key of [`ParameterHashes`].
#[derive(Clone, Copy, PartialEq, Eq)]
struct Digest([u8; SHA256_LEN]);

impl fmt::Debug for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Digest")
    }
}

/// What makes the hash that stands for parameters in an entry (D176), once the Core has read its instance key.
/// Each clone is the same one. The execution has that of the Core, and gives it to each call of module code.
#[derive(Clone)]
pub struct ParameterHashes(Arc<OnceLock<AuditParametersKey>>);

impl fmt::Debug for ParameterHashes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ParameterHashes")
            .finish_non_exhaustive()
    }
}

impl ParameterHashes {
    /// Those of a Core that has not read its instance key, and may never.
    pub(crate) fn unkeyed() -> Self {
        Self(Arc::new(OnceLock::new()))
    }

    /// Makes them under a key of `instance` from now on. The first one stays: a process has one instance key.
    pub(crate) fn key_from(&self, instance: &InstanceKey) -> Result<(), CryptoError> {
        if self.0.get().is_none() {
            let _ = self.0.set(instance.audit_parameters_key()?);
        }
        Ok(())
    }

    /// What stands for `parameters` in the entry `entry`. Without a key, which a Core that cannot read its
    /// instance key has not, the entry says that it has none: a plain hash would tell more than it may. A key
    /// that is there and fails, wiped before an abort, is an error: that Core could read its instance key.
    fn of(&self, entry: Id, parameters: Digest) -> Result<ParametersHash, CryptoError> {
        self.0.get().map_or(Ok(ParametersHash::NONE), |key| {
            key.hash(entry, &parameters.0).map(ParametersHash)
        })
    }
}

/// Why there is no entry of something.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotMade {
    /// It has no id.
    Id(IdError),
    /// The key of the parameters is there and fails.
    Parameters(CryptoError),
}

impl fmt::Display for NotMade {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Id(error) => error.fmt(formatter),
            Self::Parameters(error) => write!(formatter, "the hash of its parameters: {error}"),
        }
    }
}

impl std::error::Error for NotMade {}

/// What an entry says of an action beside who acts and how it ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Audited {
    action: ActionName,
    tier: Tier,
    parameters: Digest,
}

impl Audited {
    /// The action `action` of `tier`, asked with `parameters`: only the SHA-256 of their canonical encoding
    /// is kept (AD-13), and the entry has an HMAC of it (D176). A secret is never among them: with one, whoever
    /// has the log and the key of the Core could try guesses against it.
    ///
    /// ```
    /// use vilicus_core::audit::Audited;
    /// use vilicus_types::{ActionName, Tier};
    ///
    /// const ADD: ActionName = ActionName::from_static("tasks.add");
    /// let asked = |title: &str| Audited::new(ADD, Tier::ReversibleWrite, &title.to_owned());
    /// assert_ne!(asked("Buy bread"), asked("Buy milk"));
    /// ```
    pub fn new(action: ActionName, tier: Tier, parameters: &impl Wire) -> Result<Self, Rejection> {
        let canonical = CanonicalBytes::encode(parameters)?;
        Ok(Self {
            action,
            tier,
            parameters: Digest(vilicus_crypto::sha256(canonical.as_bytes())),
        })
    }

    /// The action.
    pub fn action(&self) -> &ActionName {
        &self.action
    }

    /// Its tier.
    pub fn tier(&self) -> Tier {
        self.tier
    }
}

/// How a member showed who they are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Authentication {
    /// With their passphrase.
    Unlock,
    /// With their recovery secret.
    Recovery,
}

impl Authentication {
    fn action(self) -> ActionName {
        ActionName::from_static(match self {
            Self::Unlock => "member.unlock",
            Self::Recovery => "member.recover",
        })
    }
}

/// Something the Core records, each kind with all its entry needs.
pub(crate) enum Event<'a> {
    /// A call of module code, which ran or was refused: an action, or the reaction to an event.
    Call {
        call: &'a Call,
        audited: &'a Audited,
        /// What it changed; nothing for one that had no effect.
        changes: &'a [RecordChange],
        outcome: AuditOutcome,
    },
    /// A command of root on the host.
    Command {
        audited: &'a Audited,
        outcome: AuditOutcome,
    },
    /// An attempt of `member` to show who they are, which let them in or did not.
    Authentication {
        member: Id,
        how: Authentication,
        outcome: AuditOutcome,
    },
}

impl Event<'_> {
    /// Its entry, for something that happened at `at`, under an id made of `random`. The id is the Core's
    /// own, never one a client gave: a client could give that of another entry, and have its own refused.
    /// `hashes` makes what stands for the parameters.
    pub(crate) fn entry(
        self,
        at: UtcMillis,
        random: [u8; 10],
        hashes: &ParameterHashes,
    ) -> Result<OwedEntry, NotMade> {
        let id = Id::new_v7(at, random).map_err(NotMade::Id)?;
        let entry = match self {
            Self::Call {
                call,
                audited,
                changes,
                outcome,
            } => AuditEntry {
                principal: call.principal,
                member: call_member(&call.authority),
                task: match call.source {
                    Source::AiTask(task) | Source::ScheduledTask(task) => Some(task),
                    _ => None,
                },
                taint: call.session,
                identifiers: changed(changes),
                ..plain(id, at, audited, outcome, hashes)?
            },
            Self::Command { audited, outcome } => plain(id, at, audited, outcome, hashes)?,
            Self::Authentication {
                member,
                how,
                outcome,
            } => AuditEntry {
                id,
                at,
                principal: Principal::Member,
                member: Some(member),
                assistant: None,
                task: None,
                capability_token: None,
                action: how.action(),
                tier: Tier::HumanOnly,
                identifiers: AuditIdentifiers::default(),
                // What was typed is not a parameter.
                parameters: hashes
                    .of(id, Digest(vilicus_crypto::sha256(&[EMPTY_MAP])))
                    .map_err(NotMade::Parameters)?,
                taint: Taint::Trusted,
                outcome,
            },
        };
        Ok(OwedEntry(Box::new(entry)))
    }
}

/// The canonical encoding of no parameter.
const EMPTY_MAP: u8 = 0xa0;

/// An entry of the instance admin.
fn plain(
    id: Id,
    at: UtcMillis,
    audited: &Audited,
    outcome: AuditOutcome,
    hashes: &ParameterHashes,
) -> Result<AuditEntry, NotMade> {
    let parameters = hashes
        .of(id, audited.parameters)
        .map_err(NotMade::Parameters)?;
    Ok(AuditEntry {
        id,
        at,
        principal: Principal::Cli,
        member: None,
        assistant: None,
        task: None,
        capability_token: None,
        action: audited.action.clone(),
        tier: audited.tier,
        identifiers: AuditIdentifiers::default(),
        parameters,
        taint: Taint::Trusted,
        outcome,
    })
}

/// The records of `changes`, each once. The first [`AuditIdentifiers::MAX`] of them: the journal of the
/// file has them all.
fn changed(changes: &[RecordChange]) -> AuditIdentifiers {
    let mut records: Vec<Id> = Vec::new();
    for change in changes {
        if records.len() == AuditIdentifiers::MAX {
            break;
        }
        if !records.contains(&change.id) {
            records.push(change.id);
        }
    }
    AuditIdentifiers::new(records).unwrap_or_default()
}

/// An entry the audit log is not known to have. Whoever holds one appends it, or leaves it in the file that
/// does.
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use = "an entry is recorded once the audit writer acknowledged it"]
pub struct OwedEntry(Box<AuditEntry>);

impl OwedEntry {
    /// The entry.
    pub(crate) fn entry(&self) -> &AuditEntry {
        &self.0
    }

    /// The entry as a file keeps it.
    pub(crate) fn to_stored(&self) -> Result<CanonicalBytes, Rejection> {
        CanonicalBytes::encode(&*self.0)
    }

    /// The entry a file kept; `None` for bytes no Core of this version wrote. An encoding is canonical, so
    /// what is sent is what was stored.
    pub(crate) fn from_stored(stored: &[u8]) -> Option<Self> {
        wire::decode(stored).ok().map(Box::new).map(Self)
    }
}
