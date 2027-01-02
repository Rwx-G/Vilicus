//! The alerts as a client shows them to an account (D213; Story 9.16).
//!
//! An alert leaves the Core as a kind and typed fields, from which the client writes sentences in the language of its
//! reader: the English of the `Display` of an alert is for the log. What the log alone needs, such as which check
//! failed, is not sent. A member is named by the name they chose, which is text of somebody else, and never by their id.
//!
//! What is read here lies in `core.db`, which needs no member to be unlocked (R175).

use std::collections::HashMap;

use vilicus_proto::client::{
    AboutAccountChange, AboutAcknowledgement, AboutAddedAdult, AboutAdmittedAdult, AboutClocks,
    AboutConsumer, AboutCutLog, AboutDeadLetter, AboutEnd, AboutEndedAddition, AboutEnrollment,
    AboutExposure, AboutExposureAsked, AboutFile, AboutKillSwitch, AboutMember, AboutMoment,
    AboutNamedServer, AboutNewMember, AboutOwnAccountChange, AboutPairedDevice, AboutRecipient,
    AboutReenrollment, AboutRefusedAdult, AboutRemovedServer, AboutReplacedLog, AboutServer,
    AboutSocket, AboutSpace, AboutSuspension, AboutTakenOverAddition, AlertList, AlertSubject,
    AlertToAdministrator, AlertToAdults, ApiError, SeenAlerts, ShownAccountChange, ShownActor,
    ShownAlert, ShownMember, ShownPartition, UnseenAlerts,
};
use vilicus_storage::{Acknowledger, CoreTables, Partition, Result};
use vilicus_types::{Id, ModuleName, UtcMillis};

use super::queue::{self, ForAccount};
use super::{AccountChange, AdultsAlert, Alert, DeclaredName, InstanceAdminAlert, SocketName};
use crate::passkeys::access::{Access, Admitted};

/// The most alerts an answer has. `[ASSUMPTION]`.
pub(crate) const ALERT_LIST_MAX: usize = 100;

/// The alerts for the account `by` is logged in to.
pub(crate) async fn list(
    access: &Access,
    by: &Admitted,
) -> core::result::Result<AlertList, ApiError> {
    let member = by.member();
    of_core_db(access, move |tables| of_account(tables, member)).await
}

/// How many of them it did not mark as seen.
pub(crate) async fn unseen(
    access: &Access,
    by: &Admitted,
) -> core::result::Result<UnseenAlerts, ApiError> {
    let member = by.member();
    of_core_db(access, move |tables| {
        Ok(count(queue::of_account(tables, member)?.iter()))
    })
    .await
}

/// Marks `seen` as seen for the account `by` is logged in to, and gives what it has then. One that is not for it is
/// passed over, and nothing says that it exists. Nothing of what the alerts are about is acknowledged by this.
pub(crate) async fn mark_seen(
    access: &Access,
    by: &Admitted,
    seen: SeenAlerts,
) -> core::result::Result<AlertList, ApiError> {
    let member = by.member();
    of_core_db(access, move |tables| {
        let seen = seen.alerts.iter().map(|one| (one.id, one.times));
        queue::mark_seen(tables, member, seen)?;
        of_account(tables, member)
    })
    .await
}

async fn of_core_db<T: Send + 'static>(
    access: &Access,
    work: impl FnOnce(&CoreTables<'_>) -> Result<T> + Send + 'static,
) -> core::result::Result<T, ApiError> {
    let core_db = access.core_db_opening();
    let core_db = core_db.get().ok_or(ApiError::StorageUnavailable)?;
    let done = core_db.transaction(move |tables, _| work(tables)).await;
    done.map_err(|_| ApiError::StorageUnavailable)
}

fn count<'a>(alerts: impl Iterator<Item = &'a ForAccount>) -> UnseenAlerts {
    let mut unseen = UnseenAlerts {
        all: 0,
        security: 0,
    };
    for one in alerts.filter(|one| !one.is_seen) {
        unseen.all += 1;
        unseen.security += u64::from(one.queued.alert.is_security());
    }
    unseen
}

/// What the account `member` is answered: [`ALERT_LIST_MAX`] alerts at most, and how many others there are. Whoever
/// marks those as seen has the others next.
pub(crate) fn of_account(tables: &CoreTables<'_>, member: Id) -> Result<AlertList> {
    let mut alerts = queue::of_account(tables, member)?;
    // The sort is stable: within each of the four, the last raised stays first.
    alerts.sort_by_key(|one| (one.is_seen, !one.queued.alert.is_security()));
    let left_out = alerts.split_off(alerts.len().min(ALERT_LIST_MAX));
    alerts.sort_by_key(queue::last_raised_first);
    let names = Names::read(tables, member)?;
    let passkeys = tables.passkeys()?;
    let devices = tables.devices()?;
    Ok(AlertList {
        alerts: alerts.iter().map(|one| names.shown(one)).collect(),
        left_out: count(left_out.iter()),
        left_out_seen: size(left_out.iter().filter(|one| one.is_seen).count()),
        is_waiting: queue::is_waiting(tables, member)?,
        passkeys: size(passkeys.iter().filter(|one| one.member == member).count()),
        devices: size(devices.iter().filter(|one| one.member == member).count()),
    })
}

fn size(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}

const fn shown_change(change: AccountChange) -> ShownAccountChange {
    match change {
        AccountChange::PasskeyAdded => ShownAccountChange::PasskeyAdded,
        AccountChange::PasskeyRemoved => ShownAccountChange::PasskeyRemoved,
        AccountChange::DeviceRemoved => ShownAccountChange::DeviceRemoved,
        AccountChange::Passphrase => ShownAccountChange::Passphrase,
        AccountChange::PassphraseAndKeys => ShownAccountChange::PassphraseAndKeys,
        AccountChange::Destination => ShownAccountChange::Destination,
    }
}

/// The names of the members, for `reader`.
struct Names {
    reader: Id,
    names: HashMap<Id, String>,
}

impl Names {
    fn read(tables: &CoreTables<'_>, reader: Id) -> Result<Self> {
        let members = tables.members()?.into_iter();
        Ok(Self {
            reader,
            names: members.map(|member| (member.id, member.name)).collect(),
        })
    }

    fn shown(&self, one: &ForAccount) -> ShownAlert {
        let queued = &one.queued;
        ShownAlert {
            id: queue::number_of(queued.id),
            subject: self.subject(&queued.alert),
            is_security: queued.alert.is_security(),
            raised_at: queued.raised_at,
            last_raised_at: queued.last_raised_at,
            times: queued.times.into(),
            over_at: queued.over_at,
            is_seen: one.is_seen,
        }
    }

    fn member(&self, member: Id) -> ShownMember {
        ShownMember {
            name: self.names.get(&member).cloned(),
            is_you: member == self.reader,
        }
    }

    fn about(&self, member: Id) -> AboutMember {
        AboutMember {
            member: self.member(member),
        }
    }

    fn partition(&self, partition: Partition) -> ShownPartition {
        match partition {
            Partition::Household => ShownPartition::Household,
            Partition::Home => ShownPartition::Home,
            Partition::Member(member) => ShownPartition::Member(self.member(member)),
        }
    }

    fn file(&self, module: &ModuleName, partition: Partition) -> AboutFile {
        AboutFile {
            module: module.to_string(),
            partition: self.partition(partition),
        }
    }

    fn event(
        &self,
        module: &ModuleName,
        partition: Partition,
        consumer: &DeclaredName,
        dead_letter: Id,
    ) -> AboutDeadLetter {
        AboutDeadLetter {
            module: module.to_string(),
            partition: self.partition(partition),
            consumer: consumer.to_string(),
            dead_letter,
        }
    }

    /// What `alert` is about. A new kind has to be named here, and then by the client in each of its languages.
    fn subject(&self, alert: &Alert) -> AlertSubject {
        match alert {
            Alert::EveryAdult(alert) => AlertSubject::Adults(self.to_adults(alert)),
            Alert::InstanceAdmin(alert) => {
                AlertSubject::Administrator(self.to_administrator(alert))
            }
        }
    }

    fn to_adults(&self, alert: &AdultsAlert) -> AlertToAdults {
        match alert {
            AdultsAlert::MemberKeyRefused { member, check: _ } => {
                AlertToAdults::MemberKeyRefused(self.about(*member))
            }
            AdultsAlert::WrappersRefused => AlertToAdults::WrappersRefused,
            AdultsAlert::SecurityDelaysSuspended { cause } => {
                AlertToAdults::SecurityDelaysSuspended(AboutClocks { cause: *cause })
            }
            AdultsAlert::SuspensionAcknowledged { by, is_own } => {
                AlertToAdults::SuspensionAcknowledged(AboutAcknowledgement {
                    by: match by {
                        Acknowledger::Adult(adult) => ShownActor::Member(self.member(*adult)),
                        Acknowledger::InstanceAdmin => ShownActor::Administrator,
                    },
                    is_own: *is_own,
                })
            }
            AdultsAlert::WrappersMissing => AlertToAdults::WrappersMissing,
            AdultsAlert::PasskeyCounter { member } => {
                AlertToAdults::PasskeyCounter(self.about(*member))
            }
            AdultsAlert::WrappersUnchecked => AlertToAdults::WrappersUnchecked,
            AdultsAlert::WrapperWriteMissing => AlertToAdults::WrapperWriteMissing,
            AdultsAlert::CoreDbBehind => AlertToAdults::CoreDbBehind,
            AdultsAlert::CertificateExpiring { not_after } => {
                AlertToAdults::CertificateExpiring(AboutEnd {
                    ends_at: *not_after,
                })
            }
            AdultsAlert::AuditChainBroken => AlertToAdults::AuditChainBroken,
            AdultsAlert::PrivateDestinationNamed {
                host,
                port,
                range,
                replaced,
                at,
            } => AlertToAdults::PrivateDestinationNamed(AboutNamedServer {
                host: host.to_string(),
                port: *port,
                range: range.to_string(),
                replaced: replaced.as_ref().map(ToString::to_string),
                at: *at,
            }),
            AdultsAlert::MemberEnrolled {
                member,
                passkeys,
                devices,
                from_host,
            } => AlertToAdults::MemberEnrolled(AboutNewMember {
                member: self.member(*member),
                passkeys: (*passkeys).into(),
                devices: (*devices).into(),
                from_host: *from_host,
            }),
            AdultsAlert::PrivateDestinationRemoved {
                host,
                port,
                has_sink,
                at,
            } => AlertToAdults::PrivateDestinationRemoved(AboutRemovedServer {
                host: host.to_string(),
                port: *port,
                has_sink: *has_sink,
                at: *at,
            }),
            AdultsAlert::AuditSinkSet { host, port, at } => {
                AlertToAdults::AuditSinkSet(server(host, *port, Some(*at)))
            }
            AdultsAlert::AuditSinkRemoved { host, port, at } => {
                AlertToAdults::AuditSinkRemoved(server(host, *port, Some(*at)))
            }
            AdultsAlert::AuditSinkUnreached { host, port } => {
                AlertToAdults::AuditSinkUnreached(server(host, *port, None))
            }
            AdultsAlert::AdministratorRecovered { at } => {
                AlertToAdults::AdministratorRecovered(AboutMoment { at: *at })
            }
            AdultsAlert::AdminCodeReplacing { at } => {
                AlertToAdults::AdminCodeReplacing(AboutMoment { at: *at })
            }
            AdultsAlert::AdministratorUnchecked { at } => {
                AlertToAdults::AdministratorUnchecked(AboutMoment { at: *at })
            }
            AdultsAlert::WrongPassphrasesAtHost { member } => {
                AlertToAdults::WrongPassphrasesAtHost(self.about(*member))
            }
            AdultsAlert::AdultAdded {
                member,
                by,
                passkeys,
                devices,
            } => AlertToAdults::AdultAdded(AboutAddedAdult {
                member: self.member(*member),
                in_name_of: self.member(*by),
                passkeys: (*passkeys).into(),
                devices: (*devices).into(),
            }),
            AdultsAlert::AdditionEnded { member, by } => {
                AlertToAdults::AdditionEnded(AboutEndedAddition {
                    member: self.member(*member),
                    in_name_of: self.member(*by),
                })
            }
            AdultsAlert::AdultAdmitted { member, by } => {
                AlertToAdults::AdultAdmitted(AboutAdmittedAdult {
                    member: self.member(*member),
                    answered_by: self.member(*by),
                })
            }
            AdultsAlert::AdditionTakenOver { member, by } => {
                AlertToAdults::AdditionTakenOver(AboutTakenOverAddition {
                    member: self.member(*member),
                    by: ShownActor::Member(self.member(*by)),
                })
            }
            AdultsAlert::AdultRefused {
                member,
                by,
                is_own,
                from_host,
            } => {
                let adult = self.member(*by);
                let (by, in_name_of) = if *from_host {
                    (None, Some(adult))
                } else {
                    (Some(ShownActor::Member(adult)), None)
                };
                AlertToAdults::AdultRefused(AboutRefusedAdult {
                    member: self.member(*member),
                    by,
                    in_name_of,
                    is_own: *is_own,
                })
            }
            AdultsAlert::MemberSuspended {
                member,
                by,
                passkeys,
                devices,
                at,
            } => AlertToAdults::MemberSuspended(AboutSuspension {
                member: self.member(*member),
                in_name_of: self.member(*by),
                kept_passkeys: (*passkeys).into(),
                unpaired_devices: (*devices).into(),
                at: *at,
            }),
            AdultsAlert::MemberReenrolled {
                member,
                revoked_passkeys,
                revoked_devices,
                passkeys,
                devices,
                at,
            } => AlertToAdults::MemberReenrolled(AboutReenrollment {
                member: self.member(*member),
                revoked_passkeys: (*revoked_passkeys).into(),
                revoked_devices: (*revoked_devices).into(),
                passkeys_then: (*passkeys).into(),
                devices_then: (*devices).into(),
                at: *at,
            }),
            AdultsAlert::DevicePaired {
                member,
                passkeys,
                devices,
                at,
            } => AlertToAdults::DevicePaired(AboutPairedDevice {
                member: self.member(*member),
                passkeys_then: (*passkeys).into(),
                devices_then: (*devices).into(),
                at: *at,
            }),
            AdultsAlert::KillSwitchTriggered {
                member,
                from_host,
                at,
            } => AlertToAdults::KillSwitchTriggered(AboutKillSwitch {
                by: match member {
                    Some(member) => ShownActor::Member(self.member(*member)),
                    None if *from_host => ShownActor::Host,
                    None => ShownActor::Administrator,
                },
                at: *at,
            }),
            AdultsAlert::KillSwitchLifted { by, at } => {
                AlertToAdults::KillSwitchLifted(AboutKillSwitch {
                    by: ShownActor::Member(self.member(*by)),
                    at: *at,
                })
            }
            AdultsAlert::ExposureChanging {
                is_public,
                has_overlay,
                at,
            } => AlertToAdults::ExposureChanging(AboutExposureAsked {
                is_public: *is_public,
                has_overlay: *has_overlay,
                at: *at,
            }),
            AdultsAlert::ExposureChanged {
                is_as_asked,
                is_public,
                has_overlay,
                at,
            } => AlertToAdults::ExposureChanged(AboutExposure {
                is_as_asked: *is_as_asked,
                is_public: *is_public,
                has_overlay: *has_overlay,
                at: *at,
            }),
            AdultsAlert::ExposureUnknown { at } => {
                AlertToAdults::ExposureUnknown(AboutMoment { at: *at })
            }
            AdultsAlert::AccountChanged {
                change,
                member,
                passkeys,
                devices,
                at,
            } => AlertToAdults::AccountChanged(AboutAccountChange {
                whose: match member {
                    Some(member) => ShownActor::Member(self.member(*member)),
                    None => ShownActor::Administrator,
                },
                change: shown_change(*change),
                passkeys_then: (*passkeys).into(),
                devices_then: (*devices).into(),
                at: *at,
            }),
        }
    }

    fn to_administrator(&self, alert: &InstanceAdminAlert) -> AlertToAdministrator {
        match alert {
            InstanceAdminAlert::MigrationFailed {
                module, partition, ..
            } => AlertToAdministrator::MigrationFailed(self.file(module, *partition)),
            InstanceAdminAlert::NewerThanCode {
                module, partition, ..
            } => AlertToAdministrator::NewerThanCode(self.file(module, *partition)),
            InstanceAdminAlert::DeadLetter {
                module,
                partition,
                dead_letter,
                consumer,
                ..
            } => AlertToAdministrator::DeadLetter(self.event(
                module,
                *partition,
                consumer,
                *dead_letter,
            )),
            InstanceAdminAlert::ModuleFaulted {
                module, partition, ..
            } => AlertToAdministrator::ModuleFaulted(self.file(module, *partition)),
            InstanceAdminAlert::EventExpired {
                module,
                partition,
                dead_letter,
                consumer,
                ..
            } => AlertToAdministrator::EventExpired(self.event(
                module,
                *partition,
                consumer,
                *dead_letter,
            )),
            InstanceAdminAlert::NoSpaceToMigrate {
                module,
                partition,
                available,
                required,
            } => AlertToAdministrator::NoSpaceToMigrate(AboutSpace {
                module: module.to_string(),
                partition: self.partition(*partition),
                available: *available,
                required: *required,
            }),
            InstanceAdminAlert::FileNotServed { module, partition } => {
                AlertToAdministrator::FileNotServed(self.file(module, *partition))
            }
            InstanceAdminAlert::MalformedOutboxRow {
                module, partition, ..
            } => AlertToAdministrator::MalformedOutboxRow(self.file(module, *partition)),
            InstanceAdminAlert::LinkRefused {
                module, partition, ..
            } => AlertToAdministrator::LinkRefused(self.file(module, *partition)),
            InstanceAdminAlert::ConsumerStuck {
                module,
                partition,
                consumer,
            } => AlertToAdministrator::ConsumerStuck(AboutConsumer {
                module: module.to_string(),
                partition: self.partition(*partition),
                consumer: consumer.to_string(),
            }),
            InstanceAdminAlert::ClocksMoved { cause } => {
                AlertToAdministrator::ClocksMoved(AboutClocks { cause: *cause })
            }
            InstanceAdminAlert::CoreDbOpenedLate => AlertToAdministrator::CoreDbOpenedLate,
            InstanceAdminAlert::IntruderRefused {
                socket,
                intruder: _,
            } => AlertToAdministrator::IntruderRefused(about_socket(socket)),
            InstanceAdminAlert::SocketStuck { socket } => {
                AlertToAdministrator::SocketStuck(about_socket(socket))
            }
            InstanceAdminAlert::EgressProxyAway => AlertToAdministrator::EgressProxyAway,
            InstanceAdminAlert::AuditWriterAway => AlertToAdministrator::AuditWriterAway,
            InstanceAdminAlert::AuditSpoolFull => AlertToAdministrator::AuditSpoolFull,
            InstanceAdminAlert::AuditSpoolAltered => AlertToAdministrator::AuditSpoolAltered,
            InstanceAdminAlert::AuditEntryLost => AlertToAdministrator::AuditEntryLost,
            InstanceAdminAlert::AuditEntryRefused => AlertToAdministrator::AuditEntryRefused,
            InstanceAdminAlert::AuditLogReplaced {
                entries_before,
                logs,
            } => AlertToAdministrator::AuditLogReplaced(AboutReplacedLog {
                entries_before: *entries_before,
                logs: (*logs).into(),
            }),
            InstanceAdminAlert::AuditEndLost {
                entries_before,
                entries_now,
            } => AlertToAdministrator::AuditEndLost(AboutCutLog {
                entries_before: *entries_before,
                entries_now: *entries_now,
            }),
            InstanceAdminAlert::AuditEndUnchecked => AlertToAdministrator::AuditEndUnchecked,
            InstanceAdminAlert::AuditChainBroken => AlertToAdministrator::AuditChainBroken,
            InstanceAdminAlert::AuditChainUnchecked => AlertToAdministrator::AuditChainUnchecked,
            InstanceAdminAlert::GatewaySocketMissing => AlertToAdministrator::GatewaySocketMissing,
            InstanceAdminAlert::CertificateExpiring { not_after } => {
                AlertToAdministrator::CertificateExpiring(AboutEnd {
                    ends_at: *not_after,
                })
            }
            InstanceAdminAlert::MemberEnrolled { member, from_host } => {
                AlertToAdministrator::MemberEnrolled(AboutEnrollment {
                    member: self.member(*member),
                    from_host: *from_host,
                })
            }
            InstanceAdminAlert::HouseholdUnknown => AlertToAdministrator::HouseholdUnknown,
            InstanceAdminAlert::NotificationsHeld { member } => {
                AlertToAdministrator::NotificationsHeld(AboutRecipient {
                    recipient: match member {
                        Some(member) => ShownActor::Member(self.member(*member)),
                        None => ShownActor::Administrator,
                    },
                })
            }
            InstanceAdminAlert::AdministratorUnchecked { at } => {
                AlertToAdministrator::AdministratorUnchecked(AboutMoment { at: *at })
            }
            InstanceAdminAlert::AccountChanged {
                change,
                passkeys,
                devices,
                at,
            } => AlertToAdministrator::AccountChanged(AboutOwnAccountChange {
                change: shown_change(*change),
                passkeys_then: (*passkeys).into(),
                devices_then: (*devices).into(),
                at: *at,
            }),
            InstanceAdminAlert::AlertsDropped => AlertToAdministrator::AlertsDropped,
        }
    }
}

fn server(host: &impl ToString, port: u16, at: Option<UtcMillis>) -> AboutServer {
    AboutServer {
        host: host.to_string(),
        port,
        at,
    }
}

fn about_socket(socket: &SocketName) -> AboutSocket {
    AboutSocket {
        socket: socket.label(),
    }
}

#[cfg(test)]
mod tests;
