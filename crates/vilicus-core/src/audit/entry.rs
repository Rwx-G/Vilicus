//! What an entry of the audit log is made of.

use vilicus_proto::audit::{AuditEntry, AuditIdentifiers, AuditOutcome, ParametersHash};
use vilicus_proto::canonical::CanonicalBytes;
use vilicus_proto::profile::Rejection;
use vilicus_proto::{Wire, wire};
use vilicus_types::{ActionName, Id, IdError, Principal, Source, Taint, Tier, UtcMillis};

use super::outcome;
use crate::alert::{Intruder, SocketName};
use crate::record::{Call, RecordChange, call_member};

/// What an entry says of an action beside who acts and how it ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Audited {
    action: ActionName,
    tier: Tier,
    parameters: ParametersHash,
}

impl Audited {
    /// The action `action` of `tier`, asked with `parameters`: only the SHA-256 of their canonical encoding
    /// is kept (AD-13). A secret is never among them: with one, whoever reads the log could try guesses
    /// against the hash.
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
            parameters: ParametersHash(vilicus_crypto::sha256(canonical.as_bytes())),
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
    /// Somebody who cannot be on a socket of the Core by accident was refused there.
    Intrusion {
        /// The connection, with the socket.
        audited: &'a Audited,
        socket: &'a SocketName,
        intruder: Intruder,
    },
}

impl Event<'_> {
    /// Its entry, for something that happened at `at`, under an id made of `random`. The id is the Core's
    /// own, never one a client gave: a client could give that of another entry, and have its own refused.
    pub(crate) fn entry(self, at: UtcMillis, random: [u8; 10]) -> Result<OwedEntry, IdError> {
        let id = Id::new_v7(at, random)?;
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
                ..plain(id, at, audited, outcome)
            },
            Self::Command { audited, outcome } => plain(id, at, audited, outcome),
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
                parameters: ParametersHash(vilicus_crypto::sha256(&[EMPTY_MAP])),
                taint: Taint::Trusted,
                outcome,
            },
            Self::Intrusion {
                audited,
                socket,
                intruder,
            } => AuditEntry {
                principal: passed_for(socket),
                taint: Taint::External,
                ..plain(id, at, audited, outcome::of_intruder(intruder))
            },
        };
        Ok(OwedEntry(Box::new(entry)))
    }
}

/// Whom the client of `socket` passed for. Who it was is not known, and the outcome says that it was refused.
fn passed_for(socket: &SocketName) -> Principal {
    match socket {
        SocketName::Admin => Principal::Cli,
        SocketName::Peer(unit) if unit.as_str().starts_with("vilicus-ai@") => Principal::AiTask,
        SocketName::Peer(unit) if unit.as_str().starts_with("vilicus-plugin@") => Principal::Plugin,
        // The Gateway, which speaks for the members.
        SocketName::Peer(_) => Principal::Member,
    }
}

/// The canonical encoding of no parameter.
const EMPTY_MAP: u8 = 0xa0;

/// An entry of the instance admin.
fn plain(id: Id, at: UtcMillis, audited: &Audited, outcome: AuditOutcome) -> AuditEntry {
    AuditEntry {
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
        parameters: audited.parameters,
        taint: Taint::Trusted,
        outcome,
    }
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
