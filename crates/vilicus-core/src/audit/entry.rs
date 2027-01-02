//! What an entry of the audit log is made of.

use std::fmt;
use std::sync::{Arc, OnceLock};

use vilicus_crypto::{AuditParametersKey, CryptoError, InstanceKey};
use vilicus_proto::audit::{
    AuditDestination, AuditEntry, AuditIdentifiers, AuditOutcome, ParametersHash,
};
use vilicus_proto::canonical::CanonicalBytes;
use vilicus_proto::client::AuditedFor;
use vilicus_proto::egress::EgressRefusalReason;
use vilicus_proto::profile::Rejection;
use vilicus_proto::swap::AcceptedSwap;
use vilicus_proto::{Wire, wire};
use vilicus_types::{
    ActionName, Id, IdError, Principal, SHA256_LEN, Source, Taint, Tier, UtcMillis,
};

use super::outcome;
use crate::alert::{Intruder, SocketName};
use crate::instances::Instance;
use crate::plugin_state::StateRefused;
use crate::record::{Call, RecordChange, call_member};
use crate::sockets::PeerUnit;
use crate::tokens::{Ask, Caller, Scope, TokenRefused};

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
    says: Said,
    /// Whom a command of root is about.
    about: Option<Id>,
}

/// What the entry of an action that a person confirmed, or root, says of its parameters, beside their hash.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Said {
    /// The private destination or the audit sink it names or takes back.
    pub(crate) destination: Option<AuditDestination>,
    /// For the acknowledgement of a clock jump: whether a delay that was held up is for a change of their own.
    pub(crate) own_delay: Option<bool>,
    /// For the acknowledgement of swap that is not encrypted: what root accepted.
    pub(crate) accepted_swap: Option<AcceptedSwap>,
    /// What a command of the host names by its id, which the operator has to find again in the log.
    pub(crate) named: Option<Id>,
    /// The capability token an AI process or a plugin asked with, by the id the log has for it.
    pub(crate) token: Option<Id>,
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
            says: Said::default(),
            about: None,
        })
    }

    /// The same, whose entry says what root accepted of the swap.
    pub(crate) fn with_accepted_swap(mut self, accepted: AcceptedSwap) -> Self {
        self.says.accepted_swap = Some(accepted);
        self
    }

    /// The action `action` that a person confirmed, whose parameters are the bytes `canonical` they signed for. What
    /// they say beside that is in the entry as it is.
    pub(crate) fn of_canonical(action: ActionName, canonical: &[u8], says: Said) -> Self {
        Self {
            action,
            tier: Tier::HumanOnly,
            parameters: Digest(vilicus_crypto::sha256(canonical)),
            says,
            about: None,
        }
    }

    /// The same of a command of root, which is about `member`: they alone are shown its entry. One that is about
    /// somebody and does not say whom is shown to nobody ([`AuditEntry::concerns`]).
    pub(crate) fn about(self, member: Option<Id>) -> Self {
        Self {
            about: member,
            ..self
        }
    }

    /// The same, whose entry names `id` in clear, beside the hash.
    pub(crate) fn naming(mut self, id: Id) -> Self {
        self.says.named = Some(id);
        self
    }

    /// The same, asked with the token that the log calls `token`.
    pub(crate) fn under_token(mut self, token: Id) -> Self {
        self.says.token = Some(token);
        self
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

/// Whether something is of the emergency set of `doc/architecture.md` section 17: the closed list of what goes
/// on whatever becomes of its entry, so that a household is never locked out of its own instance, nor unable to
/// stop something, by an audit writer that is down.
///
/// Each kind of thing the Core does is given its standing where it is defined, in a `match` that names them
/// all: a new authentication ([`Authentication::standing`]), a new command of the CLI
/// ([`crate::sockets::admin`]), and every other new [`Event`]. So the rest of the set of section 17, whose
/// actions do not exist yet, cannot be built without a word on this. A call of module code is never of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Standing {
    /// Section 17 refuses it, by its tier, while its entry cannot be recorded, or cannot wait.
    Ordinary,
    /// It goes on. Its entry waits in the room of the spool that is kept for the set.
    Emergency,
}

/// The part of the spool an entry may take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Share {
    /// That of what changed nothing: a read, and what was refused or failed.
    NoEffect,
    /// All that the operator set.
    Write,
    /// That and the reserve.
    Emergency,
}

/// Who made the Core record an entry, as far as it knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Origin<'a> {
    /// Somebody who showed who they are, or whom a socket tells.
    Known(Principal, Option<Id>),
    /// Whoever failed at this: the member they named may be anybody else.
    Unproven(&'a ActionName),
}

/// How a member came in or went out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Authentication {
    /// They showed who they are, with their passphrase.
    Unlock,
    /// The same, and it was typed at the terminal of root (D203): they can tell it from what they did in a browser.
    UnlockAtHost,
    /// They chose another end for what they had unlocked, with their passphrase.
    Extended,
    /// The same at the terminal of root.
    ExtendedAtHost,
    /// They locked what they had unlocked.
    Lock,
    /// What they had unlocked was locked by the Core: its time was over, the clocks were in doubt, its files did not
    /// open, the kill switch was triggered, or the Core was started again.
    WindowEnded,
    /// They showed who they are, with their recovery secret.
    Recovery,
    /// They logged in, with a passkey.
    Login,
    /// They logged out.
    Logout,
    /// They tried to confirm an action, and were refused. What is confirmed is an [`Event::Confirmed`].
    StepUp,
    /// A passkey was added to theirs.
    PasskeyAdded,
    /// They gave the bootstrap token, which opens the setup of the instance. Nobody is a member yet.
    Setup,
    /// An admin token was given, which lets a browser make the administrator another passkey. Whoever gives it shows
    /// no member.
    AdminRecovery,
    /// The passkey of the administrator was checked while `vilicus bootstrap finish` ran, and opened no session (D196).
    PasskeyCheck,
    /// A request came in their session, and not as their device signs them.
    Request,
    /// They showed with a passkey that it is still them, or failed to.
    SessionProof,
    /// They became a member of the household.
    Enrolled,
    /// They did, and root had it begun at the host (D200).
    EnrolledFromHost,
    /// An enrollment token was given, which lets a browser make the passkey of the first member, or of an adult who is
    /// added. They are no member yet.
    EnrollmentOpened,
    /// They tried to have another passphrase, and were refused; or they have it, and the Core ended before it could say
    /// what became of what they confirmed. Otherwise it is an [`Event::Confirmed`].
    PassphraseChanged,
    /// A browser brought the pairing code that was made for them at the host. It is paired with nobody yet.
    PairingOpened,
    /// They typed their passphrase at the host, to add another adult (Story 9.5), or whoever is there did.
    AuthorizedAddition,
    /// They typed their passphrase at the host, to refuse an adult who was added (Story 9.6), or whoever is there did.
    AuthorizedRefusal,
    /// They were added, and have the key of the household since an adult unlocked (Story 9.6).
    Admitted,
    /// A device was paired with them.
    DeviceAdded,
    /// A browser was paired with them from the host, or their passphrase for it was refused there (Story 9.7).
    DeviceAddedAtHost,
    /// They typed their passphrase at the host, to come back without their passkeys (Story 9.12), or whoever is there did.
    AuthorizedReenrollment,
    /// A browser brought the token that was made for it.
    ReenrollmentOpened,
    /// They have another passkey in the place of those they lost, or what that browser tried was refused.
    Reenrolled,
    /// A device of theirs was removed.
    DeviceRemoved,
}

impl Authentication {
    /// Every one.
    pub(crate) const ALL: &'static [Self] = &[
        Self::Unlock,
        Self::UnlockAtHost,
        Self::Extended,
        Self::ExtendedAtHost,
        Self::Lock,
        Self::WindowEnded,
        Self::Recovery,
        Self::Login,
        Self::Logout,
        Self::StepUp,
        Self::PasskeyAdded,
        Self::Setup,
        Self::AdminRecovery,
        Self::PasskeyCheck,
        Self::Request,
        Self::SessionProof,
        Self::Enrolled,
        Self::EnrolledFromHost,
        Self::EnrollmentOpened,
        Self::PassphraseChanged,
        Self::PairingOpened,
        Self::AuthorizedAddition,
        Self::AuthorizedRefusal,
        Self::Admitted,
        Self::DeviceAdded,
        Self::DeviceAddedAtHost,
        Self::AuthorizedReenrollment,
        Self::ReenrollmentOpened,
        Self::Reenrolled,
        Self::DeviceRemoved,
    ];

    fn action(self) -> ActionName {
        ActionName::from_static(match self {
            Self::Unlock => "member.unlock",
            Self::UnlockAtHost => "member.unlock_from_host",
            Self::Extended => "member.extend_unlock",
            Self::ExtendedAtHost => "member.extend_unlock_from_host",
            Self::Lock => "member.lock",
            Self::WindowEnded => "member.unlock_ended",
            Self::Recovery => "member.recover",
            Self::Login => "member.login",
            Self::Logout => "member.logout",
            Self::StepUp => "member.step_up",
            Self::PasskeyAdded => "member.add_passkey",
            Self::Setup => "bootstrap.open",
            Self::AdminRecovery => "administrator.open_recovery",
            Self::PasskeyCheck => "administrator.check_passkey",
            Self::Request => "member.use_session",
            Self::SessionProof => "member.prove_session",
            Self::Enrolled => "member.enroll",
            Self::EnrolledFromHost => "member.enroll_from_host",
            Self::EnrollmentOpened => "member.open_enrollment",
            Self::PassphraseChanged => "member.change_passphrase",
            Self::PairingOpened => "member.open_pairing",
            Self::AuthorizedAddition => "member.authorize_addition",
            Self::AuthorizedRefusal => "member.authorize_refusal",
            Self::Admitted => "member.admitted",
            Self::DeviceAdded => "member.add_device",
            Self::DeviceAddedAtHost => "member.add_device_from_host",
            Self::AuthorizedReenrollment => "member.authorize_reenrollment",
            Self::ReenrollmentOpened => "member.open_reenrollment",
            Self::Reenrolled => "member.reenroll",
            Self::DeviceRemoved => "member.remove_device",
        })
    }

    /// Whose doing its member is told that it is. A passphrase typed at the host as theirs may have been typed by anybody
    /// there, and so may what comes of one: a pairing code is given for it. What the Core locked or gave is nobody's doing.
    const fn told_as(self) -> AuditedFor {
        match self {
            Self::UnlockAtHost
            | Self::ExtendedAtHost
            | Self::AuthorizedAddition
            | Self::AuthorizedRefusal
            | Self::PairingOpened
            | Self::AuthorizedReenrollment
            | Self::ReenrollmentOpened
            | Self::Reenrolled
            | Self::DeviceAddedAtHost => AuditedFor::AtHost,
            Self::WindowEnded | Self::Admitted => AuditedFor::Itself,
            Self::Unlock
            | Self::Extended
            | Self::Lock
            | Self::Recovery
            | Self::Login
            | Self::Logout
            | Self::StepUp
            | Self::PasskeyAdded
            | Self::Setup
            | Self::AdminRecovery
            | Self::PasskeyCheck
            | Self::Request
            | Self::SessionProof
            | Self::Enrolled
            | Self::EnrolledFromHost
            | Self::EnrollmentOpened
            | Self::PassphraseChanged
            | Self::DeviceAdded
            | Self::DeviceRemoved => AuditedFor::Own,
        }
    }

    /// The same, of an entry with `action`, if it is of one of these.
    pub(crate) fn of_action_told_as(action: &ActionName) -> Option<AuditedFor> {
        let how = Self::ALL.iter().find(|how| how.action() == *action)?;
        Some(how.told_as())
    }

    /// Section 17 names the cancellation of a recovery, and not a recovery: it is not urgent, since it waits
    /// for days, and it is what an attacker with a stolen secret would try unseen. A login is of the set because
    /// what the set names is reached through one, and a logout because it only takes access away. The same goes for
    /// the proof of a session, without which it does not go on, and for the removal of a device.
    pub(crate) const fn standing(self) -> Standing {
        match self {
            Self::Unlock
            | Self::UnlockAtHost
            | Self::Extended
            | Self::ExtendedAtHost
            | Self::Lock
            | Self::WindowEnded
            | Self::Login
            | Self::Logout
            | Self::SessionProof
            | Self::DeviceRemoved => Standing::Emergency,
            Self::Recovery
            | Self::StepUp
            | Self::PasskeyAdded
            | Self::Enrolled
            | Self::EnrolledFromHost
            | Self::EnrollmentOpened
            | Self::PassphraseChanged
            | Self::AuthorizedAddition
            | Self::AuthorizedRefusal
            | Self::Admitted
            | Self::Setup
            | Self::AdminRecovery
            | Self::PasskeyCheck
            | Self::Request
            | Self::PairingOpened
            | Self::DeviceAdded
            | Self::DeviceAddedAtHost
            | Self::AuthorizedReenrollment
            | Self::ReenrollmentOpened
            | Self::Reenrolled => Standing::Ordinary,
        }
    }
}

/// A request of an instance that was refused before it was a call: for its capability token first.
pub(crate) struct RefusedCall {
    /// The instance that asked.
    pub(crate) by: Arc<Instance>,
    /// The token it showed, if the Core knows it, with whose it is.
    pub(crate) token: Option<Caller>,
    pub(crate) ask: Ask,
    pub(crate) why: TokenRefused,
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
        standing: Standing,
        outcome: AuditOutcome,
    },
    /// A command of root on the host about the member `about`, for which a passphrase was typed as that of the member `by`.
    CommandAbout {
        about: Id,
        by: Id,
        /// Whether it was theirs. If not, they did nothing, and somebody may have guessed: the entry says whose it was to
        /// be, and is not theirs.
        is_theirs: bool,
        audited: &'a Audited,
        standing: Standing,
        outcome: AuditOutcome,
    },
    /// Something `member` did in their session, without a confirmation.
    InSession {
        member: Id,
        audited: &'a Audited,
        standing: Standing,
        outcome: AuditOutcome,
    },
    /// An action `member` confirmed with a step-up, which was then done or not.
    Confirmed {
        member: Id,
        audited: &'a Audited,
        outcome: AuditOutcome,
    },
    /// An attempt to come in or to go out, which did or did not. `member` is `None` when nothing shows whose it
    /// was: a passkey the Core does not know.
    Authentication {
        member: Option<Id>,
        how: Authentication,
        outcome: AuditOutcome,
    },
    /// A step of the setup of the instance: by the browser that has it, when there is no administrator yet, or by the
    /// administrator `member`.
    SetupStep {
        member: Option<Id>,
        audited: &'a Audited,
        outcome: AuditOutcome,
    },
    /// Somebody who cannot be on a socket of the Core by accident was refused there.
    Intrusion {
        /// The connection, with the socket.
        audited: &'a Audited,
        socket: &'a SocketName,
        intruder: Intruder,
    },
    /// A notification to `member`, or to the instance admin, was held back by the cap on them (I11).
    NotificationHeld {
        member: Option<Id>,
        audited: &'a Audited,
    },
    /// The Core had the audit chain checked, as it does by itself.
    ChainChecked {
        audited: &'a Audited,
        outcome: AuditOutcome,
    },
    /// A request of an instance was refused before it was a call, or what it asked of its state failed. What it asked
    /// for is not here: whoever has no token could write in the log with it.
    TokenRefused {
        refused: &'a RefusedCall,
        /// The instance.
        audited: &'a Audited,
    },
    /// The egress proxy did not open a connection that `caller` asked for.
    EgressRefused {
        caller: &'a PeerUnit,
        reason: EgressRefusalReason,
        audited: &'a Audited,
    },
}

impl Event<'_> {
    /// The room its entry may take in the spool. What had no effect is no emergency: whoever types wrong
    /// passphrases does not fill the room of the unlocks.
    pub(crate) fn standing(&self) -> Standing {
        let (standing, outcome) = match self {
            Self::Call { outcome, .. } => (Standing::Ordinary, outcome),
            Self::Command {
                standing, outcome, ..
            }
            | Self::InSession {
                standing, outcome, ..
            }
            | Self::CommandAbout {
                standing, outcome, ..
            } => (*standing, outcome),
            Self::Confirmed { outcome, .. }
            | Self::SetupStep { outcome, .. }
            | Self::ChainChecked { outcome, .. } => (Standing::Ordinary, outcome),
            Self::Authentication { how, outcome, .. } => (how.standing(), outcome),
            // A refusal, which nothing waits for.
            Self::Intrusion { .. }
            | Self::NotificationHeld { .. }
            | Self::TokenRefused { .. }
            | Self::EgressRefused { .. } => {
                return Standing::Ordinary;
            }
        };
        match outcome {
            AuditOutcome::Done => standing,
            _ => Standing::Ordinary,
        }
    }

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
            Self::Command {
                audited, outcome, ..
            } => AuditEntry {
                member: audited.about,
                ..plain(id, at, audited, outcome, hashes)?
            },
            Self::CommandAbout {
                about,
                by,
                is_theirs,
                audited,
                outcome,
                ..
            } => AuditEntry {
                member: is_theirs.then_some(by),
                identifiers: AuditIdentifiers::new(if is_theirs || by == about {
                    vec![about]
                } else {
                    vec![about, by]
                })
                .unwrap_or_default(),
                ..plain(id, at, audited, outcome, hashes)?
            },
            Self::InSession {
                member,
                audited,
                outcome,
                ..
            }
            | Self::Confirmed {
                member,
                audited,
                outcome,
            } => AuditEntry {
                principal: Principal::Member,
                member: Some(member),
                ..plain(id, at, audited, outcome, hashes)?
            },
            Self::SetupStep {
                member,
                audited,
                outcome,
            } => AuditEntry {
                principal: Principal::Member,
                member,
                ..plain(id, at, audited, outcome, hashes)?
            },
            Self::Authentication {
                member,
                how,
                outcome,
            } => AuditEntry {
                id,
                at,
                principal: Principal::Member,
                member,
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
                destination: None,
                own_delay: None,
                accepted_swap: None,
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
                ..plain(id, at, audited, outcome::of_intruder(intruder), hashes)?
            },
            Self::NotificationHeld { member, audited } => AuditEntry {
                principal: Principal::Event,
                member,
                ..plain(id, at, audited, outcome::NOTIFICATION_CAP, hashes)?
            },
            Self::ChainChecked { audited, outcome } => AuditEntry {
                principal: Principal::Event,
                ..plain(id, at, audited, outcome, hashes)?
            },
            Self::TokenRefused { refused, audited } => {
                let RefusedCall { by, token, why, .. } = refused;
                let outcome = match why {
                    // Nobody knows whether it was done.
                    TokenRefused::State(StateRefused::Unavailable) => {
                        outcome::failed(why.audited())
                    }
                    _ => outcome::refused(why.audited()),
                };
                let process = by.process();
                // The scope of a token that is somebody else's says nothing of who asks.
                let own = token
                    .as_ref()
                    .filter(|token| *token.instance() == **by)
                    .map(Caller::scope);
                AuditEntry {
                    principal: match process {
                        Some(_) => Principal::AiTask,
                        None => Principal::Plugin,
                    },
                    member: process
                        .map(|process| process.member)
                        .or(own.map(Scope::member))
                        .or(by.owner()),
                    task: own.map(Scope::task),
                    capability_token: token.as_ref().map(Caller::token),
                    taint: Taint::External,
                    ..plain(id, at, audited, outcome, hashes)?
                }
            }
            Self::EgressRefused {
                caller,
                reason,
                audited,
            } => AuditEntry {
                // The Core and the backup act by themselves.
                principal: instance_of(caller).unwrap_or(Principal::Event),
                taint: Taint::External,
                ..plain(id, at, audited, outcome::of_egress(reason), hashes)?
            },
        };
        Ok(OwedEntry(Box::new(entry)))
    }
}

/// Whom the client of `socket` passed for. Who it was is not known, and the outcome says that it was refused.
fn passed_for(socket: &SocketName) -> Principal {
    match socket {
        SocketName::Admin => Principal::Cli,
        // The Gateway speaks for the members.
        SocketName::Peer(unit) => instance_of(unit).unwrap_or(Principal::Member),
    }
}

/// What `unit` is an instance of: an AI process, a plugin, or neither.
fn instance_of(unit: &PeerUnit) -> Option<Principal> {
    match unit.as_str() {
        unit if unit.starts_with("vilicus-ai@") => Some(Principal::AiTask),
        unit if unit.starts_with("vilicus-plugin@") => Some(Principal::Plugin),
        _ => None,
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
    let named = audited.says.named.into_iter().collect();
    Ok(AuditEntry {
        id,
        at,
        principal: Principal::Cli,
        member: None,
        assistant: None,
        task: None,
        capability_token: audited.says.token,
        action: audited.action.clone(),
        tier: audited.tier,
        identifiers: AuditIdentifiers::new(named).unwrap_or_default(),
        parameters,
        destination: audited.says.destination.clone(),
        own_delay: audited.says.own_delay,
        accepted_swap: audited.says.accepted_swap,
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

    /// The part of the spool it may take, `standing` being that of what it is about.
    pub(crate) fn share(&self, standing: Standing) -> Share {
        match (&self.0.outcome, standing, self.0.tier) {
            (AuditOutcome::Refused(_) | AuditOutcome::Failed(_), ..)
            | (_, Standing::Ordinary, Tier::Read) => Share::NoEffect,
            (_, Standing::Emergency, _) => Share::Emergency,
            (_, Standing::Ordinary, _) => Share::Write,
        }
    }

    /// Who made the Core record it.
    pub(crate) fn origin(&self) -> Origin<'_> {
        let AuditEntry {
            action,
            outcome,
            principal,
            member,
            ..
        } = &*self.0;
        let is_authentication = Authentication::ALL
            .iter()
            .any(|how| how.action() == *action);
        if is_authentication && *outcome != AuditOutcome::Done {
            Origin::Unproven(action)
        } else {
            Origin::Known(*principal, *member)
        }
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
