//! The alerts of the Core (spine AD-32; Story 5.2, AC5): what it tells every adult and the instance
//! admin, in closed types.
//!
//! [`AdultsAlert`] is what threatens the household: what the Core refused because `wrappers.db` was
//! changed behind its back (AD-36, D121), and clocks that disagree (AD-30). [`InstanceAdminAlert`] is
//! what the instance admin has to look at: a module file that cannot serve, a module that faults, an
//! event that moves to the dead letters, a link request refused (FR-23, FR-24, FR-54, D84, AD-9,
//! AD-54). Telling a partition's members about their file as well (AD-23) is the delivery's.
//!
//! No alert carries text a module, a model or a request chose. A parameter is an id the Core made, a
//! number, a member of a closed set, or a name written in the code of a registered module, which
//! [`DeclaredName`] takes from the declaration itself. The one exception is the DNS name of a private destination
//! or of the remote audit sink, which the instance admin confirmed with a passkey. Such a name can read like a sentence, so a text has it between
//! quotation marks, which no name holds, and a page shows it as text of somebody else. The queue stores those ([`Alert`] writes and
//! reads them), and whoever delivers an alert writes its text from them.
//!
//! An alert is raised with [`Alerts::raise`], which neither waits nor fails.

use core::fmt;

use vilicus_module_api::{Consumer, ModuleDeclaration};
use vilicus_storage::{Acknowledger, MigrationTrack, ModuleFile, Partition};
use vilicus_types::{AvailabilityState, Id, InstanceName, ModuleName, SuspensionCause, UtcMillis};

use crate::availability::Fault;
use crate::private_destinations::PrivateRange;
use crate::sockets::PeerUnit;

pub(crate) mod account;
pub mod acknowledge;
mod codec;
mod over;
pub(crate) mod queue;
pub(crate) mod shown;
mod waiting;

pub use account::AccountChange;
pub use codec::Alert;
pub use over::Over;
pub use waiting::Alerts;
pub(crate) use waiting::of_certificate;

/// A topic or a consumer, named as the declaration of a registered module names it. It is made from
/// the declaration, which is checked as it is compiled, so it holds no text from anywhere else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredName(String);

impl DeclaredName {
    /// The topic `consumer` consumes.
    pub fn topic(consumer: &'static Consumer) -> Self {
        Self(consumer.topic.to_owned())
    }

    /// `consumer` of `module`, as `<module>.<consumer>`.
    pub fn consumer(module: &'static ModuleDeclaration, consumer: &'static Consumer) -> Self {
        Self(format!("{}.{}", module.name, consumer.name))
    }
}

impl fmt::Display for DeclaredName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The name of `module`'s file in `partition`.
fn file_name(module: &ModuleName, partition: Partition) -> String {
    ModuleFile::new("", module.clone(), partition).file_name()
}

/// A check of the household key's path to a member (`doc/key-management.md` section 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MemberKeyCheck {
    /// The MAC, the counter or the schema of the whole record set.
    RecordSet,
    /// The wrapped enrollment authentication key, or the check of its token.
    EnrollmentKey,
    /// The member's public keys: the enrollment tag over them, or the private keys they belong to.
    PublicKeys,
    /// The permanent MAC of the member's public keys.
    PermanentMac,
    /// The member's private keys, wrapped under their DEK.
    PrivateKeys,
    /// The wrap of the household key to the member.
    HouseholdKeyWrap,
    /// The member's commitment to the household key.
    Commitment,
    /// The household key version of the wrap or of the commitment: older than the last one the member
    /// confirmed.
    HouseholdKeyVersion,
}

impl fmt::Display for MemberKeyCheck {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::RecordSet => "the record set of wrappers.db",
            Self::EnrollmentKey => "the enrollment authentication key",
            Self::PublicKeys => "the member's public keys",
            Self::PermanentMac => "the permanent MAC of the member's public keys",
            Self::PrivateKeys => "the member's private keys",
            Self::HouseholdKeyWrap => "the household key wrap",
            Self::Commitment => "the member's commitment to the household key",
            Self::HouseholdKeyVersion => "the version of the household key",
        })
    }
}

/// Who a socket of the Core refused that had no way to it by accident (AD-24, AD-55; Story 5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Intruder {
    /// A process outside the unit, on the socket only that unit can reach.
    OtherUnit,
    /// A process of the unit, which said it is another one.
    OtherUnitDeclared,
    /// A process that is not root's, on the administration socket.
    NotRoot,
}

impl fmt::Display for Intruder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::OtherUnit => "a process of another unit",
            Self::OtherUnitDeclared => "a process of its unit, which gave the name of another",
            Self::NotRoot => "a process that is not root's",
        })
    }
}

/// A socket of the Core. The name of a unit is one the Core opened a socket for, never one a client gave.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SocketName {
    /// The administration socket.
    Admin,
    /// The socket of a peer unit.
    Peer(PeerUnit),
}

impl SocketName {
    /// Its place under the runtime directory, as the log names it.
    pub(crate) fn label(&self) -> String {
        match self {
            Self::Admin => "admin".to_owned(),
            Self::Peer(unit) => format!("peer/{unit}"),
        }
    }
}

impl fmt::Display for SocketName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Admin => formatter.write_str("the administration socket"),
            Self::Peer(unit) => write!(formatter, "the socket of {unit}"),
        }
    }
}

/// An alert to every adult of the household.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdultsAlert {
    /// What `wrappers.db` holds for a member, or its record set as a whole, is not what the Core
    /// wrote: someone wrote the data directory, or put an older file back. The household key was
    /// not wrapped to the member, or not accepted at their unlock.
    MemberKeyRefused {
        /// The member whose step was refused.
        member: Id,
        /// The check that failed.
        check: MemberKeyCheck,
    },
    /// `wrappers.db` was refused outside a member's step on the record set: as it was opened, and then
    /// nobody can unlock, or for a DEK wrapper no Core writes, met by a member's unlock or recovery.
    WrappersRefused,
    /// The host's clocks cannot be trusted: every pending security delay is suspended until an adult
    /// acknowledges it (AD-30).
    SecurityDelaysSuspended {
        /// What was found.
        cause: SuspensionCause,
    },
    /// The suspension of the security delays was ended: they count again, none of them shortened.
    SuspensionAcknowledged {
        /// Who ended it.
        by: Acknowledger,
        /// Whether one of the delays holds back something of theirs.
        is_own: bool,
    },
    /// There is no `wrappers.db`, and `core.db` knows that there was one: nobody can unlock until it
    /// is put back.
    WrappersMissing,
    /// The signature counter of a passkey of a member did not go up: a copy of it may have been used. It was
    /// refused, and is until its counter is past the last one seen (Story 7.6). Raised once in a while for each
    /// member.
    PasskeyCounter {
        /// The member.
        member: Id,
    },
    /// Wrong passphrases were typed for a member at the host, several in a row, with `vilicus unlock` (Story 9.4). It is
    /// raised for each one from there on, and told again once an hour at most, like any alert.
    WrongPassphrasesAtHost {
        /// The member.
        member: Id,
    },
    /// `core.db` knew no counter for `wrappers.db`, being new: an older `wrappers.db` put in its place
    /// before now would not have been found (D155).
    WrappersUnchecked,
    /// `wrappers.db` does not hold a write the Core was about to make: the Core ended before it made
    /// it, or the file was put back by that one write (D155).
    WrapperWriteMissing,
    /// `wrappers.db` holds writes `core.db` knows nothing of: `core.db` is an older copy, put back or
    /// restored, and what it says of pending delays is of that day.
    CoreDbBehind,
    /// The certificate of the instance ends soon ([`Alerts::certificate_expiring`]).
    CertificateExpiring {
        /// When it ends.
        not_after: UtcMillis,
    },
    /// A check of the audit chain found it broken (Story 11.1). It is told once, until the chain is whole again or another
    /// log took its place.
    AuditChainBroken,
    /// The instance admin let the Core reach a host of the household's own network (Story 11.7).
    PrivateDestinationNamed {
        /// Its name.
        host: InstanceName,
        /// The port.
        port: u16,
        /// The range its addresses must fall in.
        range: PrivateRange,
        /// The one it had until then, for every destination on that server.
        replaced: Option<PrivateRange>,
        /// When. Each time is a cause of its own: a repeat would be held back while the last word is another one.
        at: UtcMillis,
    },
    /// Somebody is a member of the household now (FR-56). Whose device it was is seen by the numbers: a passkey or a
    /// browser more than they know of is that of somebody else.
    MemberEnrolled {
        /// The member.
        member: Id,
        /// How many passkeys they have.
        passkeys: u32,
        /// How many devices they are paired with.
        devices: u32,
        /// Whether root had it begun at the host, and not the administrator in a browser.
        from_host: bool,
    },
    /// A further browser was paired with a member, from the host (FR-16, FR-56). As for one that is enrolled, the numbers
    /// show whose it was.
    DevicePaired {
        /// The member.
        member: Id,
        /// How many passkeys they have.
        passkeys: u32,
        /// How many devices they are paired with, that one included.
        devices: u32,
        /// When. Each time is a cause of its own.
        at: UtcMillis,
    },
    /// Another adult is enrolled, whom one there is added at the host (Story 9.5). They have no key of the household yet.
    AdultAdded {
        /// The new member.
        member: Id,
        /// Whose passphrase was typed for it.
        by: Id,
        /// How many passkeys the new one has.
        passkeys: u32,
        /// How many devices they are paired with.
        devices: u32,
    },
    /// An adult was being added, and is not: the time was over, who added them was locked, or the Core ended.
    AdditionEnded {
        /// Who was to be added.
        member: Id,
        /// Who added them, and is to do it again.
        by: Id,
    },
    /// An adult who was added has the key of the household since an adult unlocked, nobody having refused them (Story 9.6).
    AdultAdmitted {
        /// The new member.
        member: Id,
        /// Who answered for them.
        by: Id,
    },
    /// An adult answers for the addition of one whom a suspended adult added.
    AdditionTakenOver {
        /// Who was added.
        member: Id,
        /// Who answers for it now.
        by: Id,
    },
    /// An adult refused one who was added. They have nothing of the household, and cannot sign in any more.
    AdultRefused {
        /// Who was refused.
        member: Id,
        /// By whom.
        by: Id,
        /// Whether it was who answered for them.
        is_own: bool,
        /// Whether it was a command at the host: then only the passphrase of `by` was typed, by nobody knows whom.
        from_host: bool,
    },
    /// A member is suspended (D208, FR-107), and is told of it as the others are: whoever has the passphrase of one of
    /// them can have done it.
    MemberSuspended {
        /// The member.
        member: Id,
        /// Whose passphrase it was done with: theirs, or that of another adult.
        by: Id,
        /// How many passkeys they have, which open nothing until it is lifted.
        passkeys: u32,
        /// How many devices they were paired with, none of which is any more.
        devices: u32,
        /// When. Each time is a cause of its own.
        at: UtcMillis,
    },
    /// A member who lost their passkeys was enrolled again, by a command at the host and with their own passphrase (Story
    /// 9.12, FR-108).
    MemberReenrolled {
        /// The member.
        member: Id,
        /// How many passkeys of theirs are good no more.
        revoked_passkeys: u32,
        /// How many devices are none of theirs any more.
        revoked_devices: u32,
        /// How many passkeys they had then, the new one included.
        passkeys: u32,
        /// How many devices they were paired with then, the new one included.
        devices: u32,
        /// When. Each time is a cause of its own.
        at: UtcMillis,
    },
    /// The kill switch was triggered (Story 10.9), which did not hold before.
    KillSwitchTriggered {
        /// Whose session it was. `None` for that of the instance admin, and for root.
        member: Option<Id>,
        /// Whether root did it at the host.
        from_host: bool,
        /// When. Each time is a cause of its own.
        at: UtcMillis,
    },
    /// An adult lifted it, with a passkey.
    KillSwitchLifted {
        /// Who.
        by: Id,
        /// When.
        at: UtcMillis,
    },
    /// The instance admin took one back.
    PrivateDestinationRemoved {
        /// Its name.
        host: InstanceName,
        /// The port.
        port: u16,
        /// Whether the remote audit sink is on that server.
        has_sink: bool,
        /// When, as for one that is named.
        at: UtcMillis,
    },
    /// The instance admin set where the remote audit sink is (Story 11.6).
    AuditSinkSet {
        /// Its name.
        host: InstanceName,
        /// The port.
        port: u16,
        /// When, as for a private destination.
        at: UtcMillis,
    },
    /// The instance admin removed it.
    AuditSinkRemoved {
        /// Its name.
        host: InstanceName,
        /// The port.
        port: u16,
        /// When.
        at: UtcMillis,
    },
    /// It has taken nothing for long.
    AuditSinkUnreached {
        /// Its name.
        host: InstanceName,
        /// The port.
        port: u16,
    },
    /// The administrator has another passkey, made with their recovery code (Story 8.5). None of those they had is good
    /// any more.
    AdministratorRecovered {
        /// When it was stored.
        at: UtcMillis,
    },
    /// Root is about to have Vilicus listen on a public address or on an overlay network (FR-6, Story 11.2). It is told
    /// before anything changes, so that nothing is opened that nobody was told of, whatever ends the change.
    ExposureChanging {
        /// An address of what root asked for is public, or stands for every address of the host.
        is_public: bool,
        /// Root asked for an overlay network.
        has_overlay: bool,
        /// When. Each time is a cause of its own, as for a private destination.
        at: UtcMillis,
    },
    /// A change at the host of where Vilicus listens ended, and this is where the kernel has it listen since.
    ExposureChanged {
        /// It is what root asked for, and nothing else.
        is_as_asked: bool,
        /// An address of it is public, or stands for every address of the host.
        is_public: bool,
        /// It is reached through an overlay network too.
        has_overlay: bool,
        /// When it ended.
        at: UtcMillis,
    },
    /// Such a change ended, and where Vilicus listens since could not be looked at.
    ExposureUnknown {
        /// When.
        at: UtcMillis,
    },
    /// The instance admin asked for another recovery code in the place of the one there is (Story 8.5).
    AdminCodeReplacing {
        /// When they confirmed it.
        at: UtcMillis,
    },
    /// Root made the recovery code of the administrator, and the passkey they have was not checked (D196).
    AdministratorUnchecked {
        /// When the code was stored.
        at: UtcMillis,
    },
    /// Somebody changed their way in, or where they are alerted (FR-56; Story 9.9).
    AccountChanged {
        /// What.
        change: AccountChange,
        /// The member; `None` for the administrator, who is no member by that account.
        member: Option<Id>,
        /// How many passkeys they have now.
        passkeys: u32,
        /// How many devices they are paired with.
        devices: u32,
        /// When. Each time is a cause of its own.
        at: UtcMillis,
    },
}

impl fmt::Display for AdultsAlert {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MemberKeyRefused { member, check } => write!(
                formatter,
                "member {member}: {check} did not verify; the household key was not handed over"
            ),
            Self::WrappersRefused => {
                formatter.write_str("wrappers.db is not what the Core wrote and was refused")
            }
            Self::SecurityDelaysSuspended { cause } => write!(
                formatter,
                "the clocks of the host cannot be trusted ({cause}): the security delays are \
                 suspended until an adult acknowledges it"
            ),
            Self::SuspensionAcknowledged { by, is_own } => {
                match by {
                    Acknowledger::Adult(adult) => write!(formatter, "member {adult}")?,
                    Acknowledger::InstanceAdmin => formatter.write_str("the instance admin")?,
                }
                formatter.write_str(
                    " ended the suspension of the security delays: each goes on for the time it \
                     still lacks",
                )?;
                if *is_own {
                    formatter.write_str(". One of them is for a change of their own")?;
                }
                Ok(())
            }
            Self::WrappersMissing => formatter
                .write_str("wrappers.db is missing: nobody can unlock until it is put back"),
            Self::PasskeyCounter { member } => write!(
                formatter,
                "member {member}: a passkey was refused, since its counter did not go up; it may have been \
                 copied, and is to be removed and registered again"
            ),
            Self::WrongPassphrasesAtHost { member } => write!(
                formatter,
                "member {member}: several wrong passphrases in a row were typed for them at the host, with \
                 `vilicus unlock` or `vilicus member suspend`. If it was not them, somebody who is root there tries to guess it: find out who, and \
                 have the member choose another passphrase if it could be guessed"
            ),
            Self::WrappersUnchecked => formatter.write_str(
                "core.db is new: an older wrappers.db would not have been found until now",
            ),
            Self::WrapperWriteMissing => formatter.write_str(
                "the last write of wrappers.db is missing: the Core ended before it, or the file \
                 was put back",
            ),
            Self::CoreDbBehind => {
                formatter.write_str("core.db is an older copy: its pending delays are of that day")
            }
            Self::CertificateExpiring { not_after } => write!(
                formatter,
                "the certificate of the instance ends at {not_after}: browsers refuse the instance after it"
            ),
            Self::AuditChainBroken => formatter.write_str(
                "the audit log, which says who did what in this instance, was changed or damaged: what it says of the \
                 time before may be false. Your data is not touched by this. The instance admin has the same alert: ask \
                 them what happened, and ask somebody else as well if you do not trust the answer",
            ),
            Self::PrivateDestinationNamed {
                host,
                port,
                range,
                replaced,
                at,
            } => {
                write!(
                    formatter,
                    "the instance admin let the Core reach the server named \"{host}\", port {port}, at the addresses \
                     of {range} on the household's own network, at {at}"
                )?;
                match replaced {
                    Some(before) => write!(formatter, "; until then it was {before}"),
                    None => Ok(()),
                }
            }
            Self::MemberEnrolled {
                member,
                passkeys,
                devices,
                from_host,
            } => write!(
                formatter,
                "member {member} was enrolled{}, with {passkeys} passkey(s) and {devices} paired device(s)",
                if *from_host { " from the host" } else { "" }
            ),
            Self::DevicePaired {
                member,
                passkeys,
                devices,
                at,
            } => write!(
                formatter,
                "a further browser was paired with member {member} from the host, at {at}: they have {passkeys} passkey(s) and \
                 {devices} paired device(s) now. If that is more than they know of, one is of somebody else"
            ),
            Self::AdultAdded {
                member,
                by,
                passkeys,
                devices,
            } => write!(
                formatter,
                "member {member} was added at the host with the passphrase of member {by}, and has {passkeys} \
                 passkey(s) and {devices} paired device(s). They have no data of the household yet, and get it a day from \
                 now at the earliest. Until then any adult may refuse them, on the page of who waits or with \
                 `sudo vilicus member veto`. If member {by} did not add them, refuse them: somebody has that passphrase \
                 and is root on the host. Take the host off the network then, and see its log before it is used again"
            ),
            Self::AdditionEnded { member, by } => write!(
                formatter,
                "member {member}, whom member {by} was adding at the host, was not enrolled: the time was over, member \
                 {by} was locked, or the Core ended. The token is good for nothing now. If they are still to be added, \
                 member {by} does it again at the host"
            ),
            Self::AdultAdmitted { member, by } => write!(
                formatter,
                "member {member}, for whom member {by} answered, is admitted to the household: nobody refused them in time, and \
                 they have its data from their next unlock on"
            ),
            Self::AdditionTakenOver { member, by } => write!(
                formatter,
                "member {by} took over the addition of member {member}, for whom no adult answered since a suspension. They are \
                 admitted to the household after another day, unless an adult refuses them before"
            ),
            Self::AdultRefused {
                member,
                by,
                is_own,
                from_host,
            } => {
                let what = if *is_own {
                    "the addition was taken back"
                } else {
                    "they were refused"
                };
                let how = if *from_host {
                    "by a command at the host with the passphrase of"
                } else {
                    "by"
                };
                write!(
                    formatter,
                    "member {member} is not admitted to the household: {what} {how} member {by}. They cannot sign in any \
                     more and had none of the data of the household. What they stored is lost: their keys are deleted as \
                     soon as an adult unlocks. Whoever is still to be a member is added again at the host"
                )
            }
            Self::MemberReenrolled {
                member,
                revoked_passkeys,
                revoked_devices,
                passkeys,
                devices,
                at,
            } => write!(
                formatter,
                "member {member} was enrolled again at {at}, by a command at the host with their own passphrase. \
                 Passkeys revoked: {revoked_passkeys}; devices revoked: {revoked_devices}. All their sessions ended, \
                 and their data was locked. They have {passkeys} passkeys and {devices} devices, the new ones \
                 included. If they did not do it, suspend them at the host"
            ),
            Self::MemberSuspended {
                member,
                by,
                passkeys,
                devices,
                at,
            } => {
                write!(
                    formatter,
                    "member {member} was suspended at {at}, by a command at the host with "
                )?;
                if by == member {
                    formatter.write_str("their own passphrase")?;
                } else {
                    write!(formatter, "the passphrase of member {by}")?;
                }
                write!(
                    formatter,
                    ": their sessions are over, and the {devices} device(s) they were paired with are paired no more. \
                     They keep {passkeys} passkey(s), which open nothing until another adult lifts it"
                )
            }
            Self::KillSwitchTriggered {
                member,
                from_host,
                at,
            } => {
                formatter.write_str("the kill switch was triggered by ")?;
                match member {
                    Some(member) => write!(formatter, "member {member}")?,
                    None if *from_host => formatter.write_str("root on the host")?,
                    None => formatter.write_str("the instance admin")?,
                }
                write!(
                    formatter,
                    " at {at}: every assistant and every plugin is stopped, and what each of you unlocked is locked. \
                     You can sign in and unlock as before. They stay stopped until an adult resumes in Vilicus, with a \
                     passkey. Ask why it was done before you do"
                )
            }
            Self::KillSwitchLifted { by, at } => write!(
                formatter,
                "member {by} ended what the kill switch stopped, at {at}, with a passkey: assistants and plugins may be \
                 started again. If it was not them, trigger the kill switch again and have their account looked at"
            ),
            Self::PrivateDestinationRemoved {
                host,
                port,
                has_sink,
                at,
            } => {
                write!(
                    formatter,
                    "the instance admin no longer lets the Core reach the server named \"{host}\", port {port}, at \
                     {at}: a push server there gets nothing any more"
                )?;
                if *has_sink {
                    formatter.write_str(
                        ", and neither does the remote audit sink, which is there: no other machine is told where the \
                         audit log ends",
                    )?;
                }
                Ok(())
            }
            Self::AuditSinkSet { host, port, at } => write!(
                formatter,
                "the instance admin has the remote audit sink on the server named \"{host}\", port {port}, sent \
                 where the audit log ends, since {at}; one that was set before gets nothing any more"
            ),
            Self::AuditSinkRemoved { host, port, at } => write!(
                formatter,
                "the instance admin removed the remote audit sink on the server named \"{host}\", port {port}, at \
                 {at}: no other machine is \
                 told where the audit log ends"
            ),
            Self::AuditSinkUnreached { host, port } => write!(
                formatter,
                "the remote audit sink on the server named \"{host}\", port {port}, takes nothing: a change of the audit log since it \
                 last did cannot be seen from it"
            ),
            Self::AdministratorRecovered { at } => write!(
                formatter,
                "the administrator of this instance got another passkey at {at}, with the admin recovery code: every \
                 passkey and device they had is over. It opens nothing of yours. If none of you did it, somebody has the \
                 code and is root on the host: take the host off the network, and see its log before it is used again"
            ),
            Self::AdminCodeReplacing { at } => write!(
                formatter,
                "the instance admin asked at {at} for another admin recovery code, for the one there is may be lost or \
                 read by somebody else. It works until the host has made the next one. If none of you asked, somebody \
                 has the browser and the passkey of the instance admin: bring the instance admin back at the host with \
                 the code there is, which ends what they had"
            ),
            Self::AdministratorUnchecked { at } => unchecked(formatter, *at),
            Self::AccountChanged {
                change,
                member,
                passkeys,
                devices,
                at,
            } => account_changed(formatter, *member, *change, (*passkeys, *devices), *at),
            Self::ExposureChanging {
                is_public,
                has_overlay,
                at,
            } => {
                let what = match (is_public, has_overlay) {
                    (true, true) => "on a public address and on an overlay network",
                    (true, false) => "on a public address",
                    (false, _) => "on an overlay network",
                };
                write!(
                    formatter,
                    "root on the host asked at {at} that Vilicus listen {what}. Where it listens since is told next. If it \
                     is not, or if nobody of you knows of it, ask who has access to the host"
                )
            }
            Self::ExposureChanged {
                is_as_asked,
                is_public,
                has_overlay,
                at,
            } => {
                write!(formatter, "root on the host changed where Vilicus listens. ")?;
                if !is_as_asked {
                    formatter.write_str("It is not as they asked. ")?;
                }
                write!(formatter, "Since {at} it listens ")?;
                formatter.write_str(if *is_public {
                    "on a public address, so that the internet may reach its sign-in page"
                } else {
                    "on private addresses alone, which the internet does not reach"
                })?;
                if *has_overlay {
                    formatter.write_str(", and on an overlay network, for whoever is on it")?;
                }
                formatter.write_str(". If nobody of you knows of it, ask who has access to the host")
            }
            Self::ExposureUnknown { at } => write!(
                formatter,
                "root on the host changed where Vilicus listens, and at {at} it was not known where it listens since: the \
                 internet may reach its sign-in page. `sudo vilicus status` at the host looks again"
            ),
        }
    }
}

/// That the passkey of the administrator was not checked, which the adults and the instance admin are told alike.
fn unchecked(formatter: &mut fmt::Formatter<'_>, at: UtcMillis) -> fmt::Result {
    write!(
        formatter,
        "the admin recovery code was made at {at}, and it was passed over at the host to check that the passkey of the \
         administrator is theirs: it may be somebody else's, who is then the administrator of this instance. Whoever made \
         the code can have it checked: ask as the administrator for another code, and run `sudo vilicus bootstrap finish` \
         with a private window. If nobody of you made it, somebody is root on the host"
    )
}

/// An alert to the instance admin.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InstanceAdminAlert {
    /// A migration of the file failed: the previous file is kept untouched and the module is
    /// not started on it in that partition (AD-23, AD-54 `failed migration`, D84).
    MigrationFailed {
        /// The module.
        module: ModuleName,
        /// The partition.
        partition: Partition,
        /// The track of the migration that failed.
        track: MigrationTrack,
        /// The version that migration would have brought the track to.
        version: u32,
    },
    /// The file's schema is newer than the code: it is refused and the module is not started on
    /// it (D21, AD-54 `newer than code`).
    NewerThanCode {
        /// The module.
        module: ModuleName,
        /// The partition.
        partition: Partition,
        /// The track that is ahead.
        track: MigrationTrack,
        /// The file's version of that track.
        found: u32,
        /// The code's last version of that track.
        latest: u32,
    },
    /// A consumer failed an event of the file on every attempt: the event is in the file's dead
    /// letters, later events proceed, and `vilicus events replay <dead letter>` re-delivers it
    /// (AD-29).
    DeadLetter {
        /// The emitting module.
        module: ModuleName,
        /// The partition.
        partition: Partition,
        /// The dead letter.
        dead_letter: Id,
        /// The event.
        event: Id,
        /// The event's topic.
        topic: DeclaredName,
        /// The consumer, `<module>.<consumer>`.
        consumer: DeclaredName,
    },
    /// A handler, undo handler or consumer of the module panicked or exceeded its time budget on
    /// the file: its call was rolled back, and the module is faulted for the partition and
    /// receives no further call there (AD-9, AD-54 `faulted`).
    ModuleFaulted {
        /// The module.
        module: ModuleName,
        /// The partition.
        partition: Partition,
        /// What the module's code did.
        fault: Fault,
    },
    /// An event of the file stayed pending past the outbox's retention for a consumer whose
    /// file is in a lasting state: it is moved to that consumer's dead letters, so the outbox
    /// does not grow without bound behind a consumer that may never return (D150), and
    /// `vilicus events replay <dead letter>` re-delivers it.
    EventExpired {
        /// The emitting module.
        module: ModuleName,
        /// The partition.
        partition: Partition,
        /// The dead letter.
        dead_letter: Id,
        /// The event.
        event: Id,
        /// The event's topic.
        topic: DeclaredName,
        /// The consumer, `<module>.<consumer>`.
        consumer: DeclaredName,
        /// The state of the consumer's file.
        state: AvailabilityState,
    },
    /// The data directory had less free space than twice the file, so its migration did not
    /// start; the file is kept, and the migration is tried again at the partition's next unlock
    /// (AD-23).
    NoSpaceToMigrate {
        /// The module.
        module: ModuleName,
        /// The partition.
        partition: Partition,
        /// The free space, in bytes.
        available: u64,
        /// Twice the file, in bytes.
        required: u64,
    },
    /// The file could not be migrated, opened or checked for a reason that is not the code's
    /// (the file system, its free space unread, a key or an epoch, a lock), or a file whose
    /// migrations all ran is not what its declaration says: it is not served until the
    /// partition's next unlock (AD-54).
    FileNotServed {
        /// The module.
        module: ModuleName,
        /// The partition.
        partition: Partition,
    },
    /// A pending row of the file's outbox whose id does not decode: no delivery can be recorded
    /// for it, so it is closed `refused` rather than left to block the rows after it (AD-29).
    MalformedOutboxRow {
        /// The emitting module.
        module: ModuleName,
        /// The partition.
        partition: Partition,
        /// The row's position in the outbox.
        seq: i64,
    },
    /// A link request of the file names a record its target module's file in the same partition
    /// does not hold, or a module that is not registered, or its linking record is gone from the
    /// file, or the request does not decode: the link is not registered, since no link crosses
    /// partitions or outlives its record (AD-10).
    LinkRefused {
        /// The requesting module.
        module: ModuleName,
        /// The partition.
        partition: Partition,
        /// The link request.
        link: Id,
        /// The module the link targets, when it is a registered one: the request may name anything.
        target_module: Option<ModuleName>,
    },
    /// An event consumer still ran past its time budget: its module does not serve in the partition before the Core starts
    /// again, and the event it was given waits for that, or is among its dead letters if no attempt was left (AD-9, D151,
    /// D211).
    ConsumerStuck {
        /// The consumer's module.
        module: ModuleName,
        /// The partition.
        partition: Partition,
        /// The consumer, `<module>.<consumer>`.
        consumer: DeclaredName,
    },
    /// The clocks of the host moved against each other while no security delay was pending: nothing is
    /// suspended (AD-30).
    ClocksMoved {
        /// What was found.
        cause: SuspensionCause,
    },
    /// `core.db` could not be opened as the Core started, and is open now: until then no security delay
    /// ended, none was started and no alert was delivered.
    CoreDbOpenedLate,
    /// A socket of the Core refused somebody only a broken sandbox or a compromised process brings there:
    /// the log names the process. Raised once in a while for each socket, however often it happens
    /// (`Limits::alert` of [`crate::sockets`]).
    IntruderRefused {
        /// Where.
        socket: SocketName,
        /// Who.
        intruder: Intruder,
    },
    /// A client made a socket of the Core wait, for longer than any honest use: nobody is served there
    /// until it ends or the Core restarts.
    SocketStuck {
        /// Where.
        socket: SocketName,
    },
    /// The egress proxy failed its health check several times in a row: nobody goes out, or a caller does
    /// not (AD-16).
    EgressProxyAway,
    /// The audit writer does not record: what may go on without it does, with its entries in the spool, and
    /// the rest is refused until it does (AD-17).
    AuditWriterAway,
    /// The audit spool has no room for the entries of reads, or none for any but those of the emergency set:
    /// these actions are refused until the audit writer records again, and the entries of what is refused
    /// meanwhile are not kept.
    AuditSpoolFull,
    /// The audit spool did not have an entry that waited in it, as it was written: it was altered or removed
    /// on the disk, or the disk lost it. It is missing in the audit log. Raised once for each.
    AuditSpoolAltered,
    /// An action of the emergency set was done, and neither the audit writer nor the spool is known to have its
    /// entry. A disk that was too slow may have it all the same. Raised also, once for all of them, for entries of
    /// whatever left none in a file and found no place in the memory of the Core while neither took any.
    AuditEntryLost,
    /// One entry is not recorded, and will not be: the log has another one under its id, or `core.db` or the
    /// spool has it in no form this version knows.
    AuditEntryRefused,
    /// Another audit log takes the entries than before. Nobody but an operator puts one in its place. It is raised
    /// again as a lost end is, until root acknowledges it.
    AuditLogReplaced {
        /// How many entries the one before had at least; `None` when that is not known. Of several that were replaced,
        /// this is the largest.
        entries_before: Option<u64>,
        /// How many were replaced since the last acknowledgement: root that began one new log explains one.
        logs: u32,
    },
    /// The audit log has not the last entry any more that the Core knew in it, as it was then: its end was cut or
    /// an older copy put back while its writer was stopped, or the file is damaged there. It is raised again until
    /// root acknowledges it, with the largest of the losses that nobody acknowledged.
    AuditEndLost {
        /// How many entries it had then.
        entries_before: u64,
        /// How many it has now.
        entries_now: u64,
    },
    /// The audit writer has not said for a while whether the log still has the last entry known of it: a log whose
    /// end was cut is not noticed until it does. It may record entries all the same.
    AuditEndUnchecked,
    /// A check of the audit chain found it broken (Story 11.1): the log was changed by somebody who has not its key, or
    /// damaged. It is told once, until the chain is whole again or another log took its place.
    AuditChainBroken,
    /// No check of the audit chain ended for two weeks, and those that were tried fail (Story 11.1). It is told once,
    /// until one ends.
    AuditChainUnchecked,
    /// The Gateway has no socket of the Core, for want of its directory: nobody is served over the network
    /// (D177, point 11).
    GatewaySocketMissing,
    /// The certificate of the instance ends soon ([`Alerts::certificate_expiring`]).
    CertificateExpiring {
        /// When it ends.
        not_after: UtcMillis,
    },
    /// Somebody is a member of the household now. The members are told of it as well, with more
    /// ([`AdultsAlert::MemberEnrolled`]).
    MemberEnrolled {
        /// The member.
        member: Id,
        /// Whether root had it begun at the host, and not the administrator in a browser.
        from_host: bool,
    },
    /// The keys in `wrappers.db`, or files of a household beside it, are of a household that `core.db` does not know, as after a
    /// restore that put back one of them alone. Nobody signs in as a member, and nobody is enrolled beside it.
    HouseholdUnknown,
    /// More was to be told to somebody than the cap on their notifications allows: the next one tells of what
    /// waits (I11). Each alert is in the queue all the same. Raised once in a while for each recipient.
    NotificationsHeld {
        /// The member; `None` for the instance admin.
        member: Option<Id>,
    },
    /// The same as [`AdultsAlert::AdministratorUnchecked`], once there are adults: what is for them is not for the
    /// instance admin then.
    AdministratorUnchecked {
        /// When the code was stored.
        at: UtcMillis,
    },
    /// The same as [`AdultsAlert::AccountChanged`] for the account of the instance admin, once there are adults: what is
    /// for them is not for the instance admin then.
    AccountChanged {
        /// What.
        change: AccountChange,
        /// How many passkeys they have now.
        passkeys: u32,
        /// How many devices they are paired with.
        devices: u32,
        /// When.
        at: UtcMillis,
    },
    /// The alert queue was full: alerts to the instance admin were dropped, one for each time this
    /// one was raised. An alert about security never is.
    AlertsDropped,
}

impl InstanceAdminAlert {
    /// The alert of a migration of `file` that failed at `version` of `track`.
    pub fn migration_failed(file: &ModuleFile, track: MigrationTrack, version: u32) -> Self {
        Self::MigrationFailed {
            module: file.module().clone(),
            partition: file.partition(),
            track,
            version,
        }
    }

    /// The alert of `file`, whose `track` is at `found`, beyond the code's `latest`.
    pub fn newer_than_code(
        file: &ModuleFile,
        track: MigrationTrack,
        found: u32,
        latest: u32,
    ) -> Self {
        Self::NewerThanCode {
            module: file.module().clone(),
            partition: file.partition(),
            track,
            found,
            latest,
        }
    }
}

impl InstanceAdminAlert {
    /// The alert of `file`, not served for a reason that is not its migration's code.
    pub fn file_not_served(file: &ModuleFile) -> Self {
        Self::FileNotServed {
            module: file.module().clone(),
            partition: file.partition(),
        }
    }

    /// The alert of the event `event` of `file` that `consumer` of `module` kept failing, now the dead
    /// letter `dead_letter`.
    pub fn dead_letter(
        file: &ModuleFile,
        dead_letter: Id,
        event: Id,
        module: &'static ModuleDeclaration,
        consumer: &'static Consumer,
    ) -> Self {
        Self::DeadLetter {
            module: file.module().clone(),
            partition: file.partition(),
            dead_letter,
            event,
            topic: DeclaredName::topic(consumer),
            consumer: DeclaredName::consumer(module, consumer),
        }
    }

    /// The alert of the row at position `seq` of `file`'s outbox, whose id does not decode.
    pub fn malformed_outbox_row(file: &ModuleFile, seq: i64) -> Self {
        Self::MalformedOutboxRow {
            module: file.module().clone(),
            partition: file.partition(),
            seq,
        }
    }

    /// The alert of the link request `link` of `file`, refused, to `target`, the registered module it
    /// names, if it names one.
    pub fn link_refused(
        file: &ModuleFile,
        link: Id,
        target: Option<&'static ModuleDeclaration>,
    ) -> Self {
        Self::LinkRefused {
            module: file.module().clone(),
            partition: file.partition(),
            link,
            target_module: target.map(|target| ModuleName::from_static(target.name)),
        }
    }
}

/// What both audiences are told of a change of the account of `member`, or of the administrator.
fn account_changed(
    formatter: &mut fmt::Formatter<'_>,
    member: Option<Id>,
    change: AccountChange,
    (passkeys, devices): (u32, u32),
    at: UtcMillis,
) -> fmt::Result {
    match member {
        Some(member) => write!(formatter, "member {member}")?,
        None => formatter.write_str("the administrator of the instance")?,
    }
    write!(
        formatter,
        " {change}, at {at}, and has {passkeys} passkey(s) and {devices} paired device(s) now: if it was not them, \
         somebody else is signed in as them"
    )
}

impl fmt::Display for InstanceAdminAlert {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MigrationFailed {
                module,
                partition,
                track,
                version,
            } => write!(
                formatter,
                "{}: {track} migration {version} failed; the previous file is kept and \
                 the module is stopped for this partition",
                file_name(module, *partition)
            ),
            Self::NewerThanCode {
                module,
                partition,
                track,
                found,
                latest,
            } => write!(
                formatter,
                "{}: {track} schema version {found} is newer than this code's {latest}; \
                 the module is not started for this partition",
                file_name(module, *partition)
            ),
            Self::DeadLetter {
                module,
                partition,
                dead_letter,
                event,
                topic,
                consumer,
            } => write!(
                formatter,
                "{}: event {event} of {topic} failed every delivery to {consumer}; it is \
                 dead letter {dead_letter}, and later events proceed",
                file_name(module, *partition)
            ),
            Self::ModuleFaulted {
                module,
                partition,
                fault,
            } => write!(
                formatter,
                "{}: the module's code {fault}; its call was rolled back, and the module \
                 is faulted for this partition and receives no further call there",
                file_name(module, *partition)
            ),
            Self::EventExpired {
                module,
                partition,
                dead_letter,
                event,
                topic,
                consumer,
                state,
            } => write!(
                formatter,
                "{}: event {event} of {topic} outlived the outbox's retention while \
                 {consumer} is {state}; it is dead letter {dead_letter}",
                file_name(module, *partition)
            ),
            Self::NoSpaceToMigrate {
                module,
                partition,
                available,
                required,
            } => write!(
                formatter,
                "{}: {available} bytes free, {required} needed to migrate; the file is \
                 kept and its migration waits for the next unlock",
                file_name(module, *partition)
            ),
            Self::FileNotServed { module, partition } => write!(
                formatter,
                "{}: the file could not be migrated, opened or checked; it is not served \
                 until the next unlock",
                file_name(module, *partition)
            ),
            Self::MalformedOutboxRow {
                module,
                partition,
                seq,
            } => write!(
                formatter,
                "{}: outbox row {seq} has no valid id; it is refused, and the rows after \
                 it proceed",
                file_name(module, *partition)
            ),
            Self::LinkRefused {
                module,
                partition,
                link,
                target_module,
            } => {
                write!(
                    formatter,
                    "{}: link request {link} names no record of ",
                    file_name(module, *partition)
                )?;
                match target_module {
                    Some(target) => write!(formatter, "{target}")?,
                    None => formatter.write_str("a registered module")?,
                }
                formatter.write_str(" in this partition; it is not registered")
            }
            Self::ConsumerStuck {
                partition,
                consumer,
                ..
            } => write!(
                formatter,
                "{partition}: the consumer {consumer} still runs past its time budget; its module \
                 serves again there once the Core was restarted, which runs the consumer again"
            ),
            Self::ClocksMoved { cause } => write!(
                formatter,
                "the clocks of the host moved ({cause}): no security delay was pending, and nothing is \
                 suspended"
            ),
            Self::CoreDbOpenedLate => formatter.write_str(
                "core.db could not be opened as the Core started, and is open now: no delay ran and no \
                 alert was delivered until then",
            ),
            Self::IntruderRefused { socket, intruder } => write!(
                formatter,
                "{socket}: the Core refused {intruder}; its log says which"
            ),
            Self::SocketStuck { socket } => write!(
                formatter,
                "{socket}: a client keeps the Core from serving anybody there; stop its process, and \
                 restart the Core if that does not help"
            ),
            Self::EgressProxyAway => formatter.write_str(
                "the egress proxy does not work: no process of Vilicus reaches the network, or one of them \
                 does not; see the log of vilicus-egress.service",
            ),
            Self::AuditWriterAway => formatter.write_str(
                "the audit writer does not record: until it does, what cannot be undone and what only a \
                 person may do is refused, and the entries of the rest wait in a spool; see the log of \
                 vilicus-audit.service",
            ),
            Self::AuditSpoolFull => formatter.write_str(
                "the audit writer still does not record and the spool of its entries fills up: reads are \
                 refused until it does, and once the spool is full everything but an unlock and a lock is; \
                 see the log of vilicus-audit.service",
            ),
            Self::AuditSpoolAltered => formatter.write_str(
                "an entry that waited for the audit writer was altered or removed on the disk, and is \
                 missing in the audit log; the log of the Core says which",
            ),
            Self::AuditEntryLost => formatter.write_str(
                "what an unlock, another action of the emergency set or a refusal should have left in the audit \
                 log may be missing there: neither the audit writer nor the spool is known to have it; the log \
                 of the Core says which, and how many",
            ),
            Self::AuditEntryRefused => formatter.write_str(
                "an audit entry the Core kept is not recorded, and will not be: the audit log holds another \
                 one under its id, or core.db or the spool holds it in no form this version knows; the \
                 log of the Core says which",
            ),
            Self::AuditLogReplaced {
                entries_before,
                logs,
            } => {
                let is_only_one = *logs <= 1;
                if is_only_one {
                    formatter
                        .write_str("another audit log took the place of the last one, which had ")?;
                } else {
                    write!(
                        formatter,
                        "another audit log took the place of the last one {logs} times, and the largest of those that \
                         were replaced had "
                    )?;
                }
                match entries_before {
                    Some(entries) => write!(formatter, "{entries} entries at least")?,
                    None => formatter.write_str("a number of entries that is not known")?,
                }
                formatter.write_str(if is_only_one {
                    ": that is what to expect once root began a new log with the permit `new-log`; if nobody did, \
                     look for the old one in the backups."
                } else {
                    ". Each new log that root began with the permit `new-log` explains one of these and no more: for \
                     the others, look for the old one in the backups, and in the journal of the Core for the time."
                })?;
                formatter.write_str(
                    " This is told again each day until root runs `vilicus audit acknowledge`",
                )
            }
            Self::AuditEndLost {
                entries_before,
                entries_now,
            } => write!(
                formatter,
                "the audit log had {entries_before} entries, and it has not the last of them any more as it was: \
                 it has {entries_now} now. Its end was cut, an older copy put back, or the file is damaged; \
                 `vilicus audit verify` tells the last from the others. It takes new entries all the same: if \
                 nobody meant it, keep a copy of it, and look for the last whole one in the backups. This is told \
                 again each day until root runs `vilicus audit acknowledge`"
            ),
            Self::AuditEndUnchecked => formatter.write_str(
                "the audit writer does not say whether the audit log still has its last entries: if its end was \
                 cut, that is not noticed until it does; see the logs of the Core and of vilicus-audit.service, \
                 and run `vilicus audit verify`",
            ),
            Self::AuditChainBroken => formatter.write_str(
                "the chain of the audit log is broken: it was changed without its key, or it is damaged. Keep a copy of \
                 it as it is, and find out what changed it; `vilicus status` has the place, and `vilicus audit verify` \
                 checks it again",
            ),
            Self::AuditChainUnchecked => formatter.write_str(
                "the chain of the audit log was not checked for two weeks: each check fails. See the logs of the Core \
                 and of vilicus-audit.service, and run `vilicus audit verify`",
            ),
            Self::GatewaySocketMissing => formatter.write_str(
                "the Gateway has no socket of the Core, and nobody is served over the network; see the logs of \
                 the Core and of vilicus-gateway-directory.service, then restart vilicus.target",
            ),
            Self::MemberEnrolled { member, from_host } => {
                let how = if *from_host {
                    "from the host, with the admin recovery code"
                } else {
                    "by the administrator"
                };
                write!(
                    formatter,
                    "member {member} was enrolled {how}, and is the first of the household. This cannot be undone. "
                )?;
                formatter.write_str(if *from_host {
                    "If you did not run the command for it, somebody is root on this host and has your recovery code: \
                     nothing that this household gets is yours alone. If you did, and the person you named cannot sign \
                     in with the passkey they made, somebody else used their token: the page they were shown was false, \
                     so trust neither the browser they used nor this Gateway. In both cases stop vilicus.target, find \
                     out who it is, and set the instance up again from an empty data directory"
                } else {
                    "If it was not you, somebody has your session and your passkey: nothing that this household gets is \
                     yours alone. Stop vilicus.target, take back your passkey, and set the instance up again from an \
                     empty data directory"
                })
            }
            Self::CertificateExpiring { not_after } => write!(
                formatter,
                "the certificate of the instance ends at {not_after}, and browsers refuse the instance after it: \
                 put a renewed one in its place"
            ),
            Self::HouseholdUnknown => formatter.write_str(
                "the data directory has a household that core.db does not know: core.db is older than wrappers.db, or \
                 the files are of two instances. Nobody can sign in as a member, and nobody can be enrolled. Nothing \
                 was lost: put back all files of one backup together, then restart vilicus.target",
            ),
            Self::NotificationsHeld { member } => {
                match member {
                    Some(member) => write!(formatter, "member {member}")?,
                    None => formatter.write_str("the instance admin")?,
                }
                formatter.write_str(
                    " had too many notifications in an hour: the next one tells of all that waits, and \
                     nothing is lost",
                )
            }
            Self::AdministratorUnchecked { at } => unchecked(formatter, *at),
            Self::AccountChanged {
                change,
                passkeys,
                devices,
                at,
            } => account_changed(formatter, None, *change, (*passkeys, *devices), *at),
            Self::AlertsDropped => formatter
                .write_str("the alert queue was full: an alert to the instance admin was dropped"),
        }
    }
}

#[cfg(test)]
mod tests;
