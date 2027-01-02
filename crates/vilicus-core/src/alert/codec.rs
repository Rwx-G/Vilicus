//! An alert as the queue stores it: its kind, and its parameters as `name=value` joined by `;`. The
//! grammar of each parameter holds neither sign, so nothing is escaped, and reading accepts only what
//! writing gives.

use core::fmt;

use vilicus_module_api::is_identifier;
use vilicus_storage::{Acknowledger, MigrationTrack};
use vilicus_types::{
    AlertAudience, AvailabilityState, Id, InstanceName, ModuleName, Partition, SuspensionCause,
    UtcMillis,
};

use super::{
    AccountChange, AdultsAlert, DeclaredName, InstanceAdminAlert, Intruder, MemberKeyCheck,
    SocketName,
};
use crate::availability::Fault;
use crate::private_destinations::PrivateRange;
use crate::sockets::PeerUnit;

/// What an alert may carry.
trait Parameter: Sized {
    fn write(&self) -> String;
    fn read(text: &str) -> Option<Self>;
}

/// Parameters whose text is their `Display`, with what reads it.
macro_rules! displayed {
    ($($type:ty: $read:expr;)+) => {
        $(impl Parameter for $type {
            fn write(&self) -> String {
                self.to_string()
            }

            fn read(text: &str) -> Option<Self> {
                let read: fn(&str) -> Option<Self> = $read;
                read(text).filter(|value| value.to_string() == text)
            }
        })+
    };
}

displayed! {
    u16: |text| text.parse().ok();
    u32: |text| text.parse().ok();
    u64: |text| text.parse().ok();
    i64: |text| text.parse().ok();
    Id: |text| Id::parse(text).ok();
    UtcMillis: |text| text.parse().ok();
    InstanceName: InstanceName::new;
    PrivateRange: PrivateRange::parse;
    ModuleName: |text| ModuleName::parse(text).ok();
    AvailabilityState: |text| AvailabilityState::ALL.iter().copied().find(|state| state.as_str() == text);
    SuspensionCause: |text| SuspensionCause::ALL.iter().copied().find(|cause| cause.as_str() == text);
    Partition: |text| match text {
        "household" => Some(Partition::Household),
        "home" => Some(Partition::Home),
        member => Id::parse(member).ok().map(Partition::Member),
    };
    DeclaredName: |text| text.split('.').all(is_identifier).then(|| DeclaredName(text.to_owned()));
}

/// Parameters of a closed set, each member with the name it is stored under.
macro_rules! named {
    ($($type:ident { $($member:ident => $name:literal,)+ })+) => {
        $(impl Parameter for $type {
            fn write(&self) -> String {
                match self {
                    $(Self::$member => $name,)+
                }
                .to_owned()
            }

            fn read(text: &str) -> Option<Self> {
                match text {
                    $($name => Some(Self::$member),)+
                    _ => None,
                }
            }
        })+
    };
}

named! {
    MigrationTrack {
        Core => "core",
        Module => "module",
    }
    Fault {
        Panicked => "panicked",
        TimeBudget => "time_budget",
    }
    Intruder {
        OtherUnit => "other_unit",
        OtherUnitDeclared => "other_unit_declared",
        NotRoot => "not_root",
    }
    AccountChange {
        PasskeyAdded => "passkey_added",
        PasskeyRemoved => "passkey_removed",
        DeviceRemoved => "device_removed",
        Passphrase => "passphrase",
        PassphraseAndKeys => "passphrase_and_keys",
        Destination => "destination",
    }
    MemberKeyCheck {
        RecordSet => "record_set",
        EnrollmentKey => "enrollment_key",
        PublicKeys => "public_keys",
        PermanentMac => "permanent_mac",
        PrivateKeys => "private_keys",
        HouseholdKeyWrap => "household_key_wrap",
        Commitment => "commitment",
        HouseholdKeyVersion => "household_key_version",
    }
}

impl Parameter for Acknowledger {
    fn write(&self) -> String {
        match self {
            Self::Adult(adult) => adult.to_string(),
            Self::InstanceAdmin => "instance_admin".to_owned(),
        }
    }

    fn read(text: &str) -> Option<Self> {
        match text {
            "instance_admin" => Some(Self::InstanceAdmin),
            adult => Id::read(adult).map(Self::Adult),
        }
    }
}

impl Parameter for bool {
    fn write(&self) -> String {
        self.to_string()
    }

    fn read(text: &str) -> Option<Self> {
        text.parse().ok()
    }
}

impl Parameter for SocketName {
    fn write(&self) -> String {
        self.label()
    }

    fn read(text: &str) -> Option<Self> {
        match text.strip_prefix("peer/") {
            Some(unit) => PeerUnit::parse(unit).map(Self::Peer),
            None => (text == "admin").then_some(Self::Admin),
        }
    }
}

impl<T: Parameter> Parameter for Option<T> {
    fn write(&self) -> String {
        self.as_ref().map(Parameter::write).unwrap_or_default()
    }

    fn read(text: &str) -> Option<Self> {
        if text.is_empty() {
            Some(None)
        } else {
            T::read(text).map(Some)
        }
    }
}

/// The parameters of a stored alert, taken in the order they were written.
struct Reader<'a>(core::str::Split<'a, char>);

impl<'a> Reader<'a> {
    fn new(parameters: &'a str) -> Self {
        let mut parts = parameters.split(';');
        if parameters.is_empty() {
            parts.next();
        }
        Self(parts)
    }

    fn take<T: Parameter>(&mut self, name: &str) -> Option<T> {
        T::read(self.0.next()?.strip_prefix(name)?.strip_prefix('=')?)
    }

    fn end(mut self) -> Option<()> {
        self.0.next().is_none().then_some(())
    }
}

/// Parameters of one occurrence, its measures and the rows it is about: two alerts that differ by them
/// alone are the same one, raised twice.
const OF_OCCURRENCE: [&str; 9] = [
    "available",
    "required",
    "dead_letter",
    "event",
    "seq",
    "link",
    "entries_before",
    "entries_now",
    "logs",
];

/// The stored form of the alerts of one audience, read and written from one list of their kinds and
/// parameters: the compiler refuses a kind or a parameter this list leaves out.
macro_rules! stored {
    ($alert:ident { $($variant:ident = $kind:literal { $($field:ident),* },)+ }) => {
        impl $alert {
            #[cfg(test)]
            pub(super) const KINDS: &[&str] = &[$($kind),+];

            fn write(&self) -> (&'static str, Vec<(&'static str, String)>) {
                match self {
                    $(Self::$variant { $($field),* } => {
                        ($kind, vec![$((stringify!($field), $field.write())),*])
                    })+
                }
            }

            fn read(kind: &str, parameters: &str) -> Option<Self> {
                #[allow(unused_mut)] // A kind without parameters takes none.
                let mut reader = Reader::new(parameters);
                let alert = match kind {
                    $($kind => Self::$variant { $($field: reader.take(stringify!($field))?),* },)+
                    _ => return None,
                };
                reader.end().map(|()| alert)
            }
        }
    };
}

stored! {
    AdultsAlert {
        MemberKeyRefused = "member_key_refused" { member, check },
        WrappersRefused = "wrappers_refused" {},
        SecurityDelaysSuspended = "security_delays_suspended" { cause },
        SuspensionAcknowledged = "suspension_acknowledged" { by, is_own },
        WrappersMissing = "wrappers_missing" {},
        PasskeyCounter = "passkey_counter" { member },
        WrongPassphrasesAtHost = "wrong_passphrases_at_host" { member },
        WrappersUnchecked = "wrappers_unchecked" {},
        WrapperWriteMissing = "wrapper_write_missing" {},
        CoreDbBehind = "core_db_behind" {},
        CertificateExpiring = "certificate_expiring" { not_after },
        AuditChainBroken = "audit_chain_broken" {},
        PrivateDestinationNamed = "private_destination_named" { host, port, range, replaced, at },
        MemberEnrolled = "member_enrolled" { member, passkeys, devices, from_host },
        DevicePaired = "device_paired" { member, passkeys, devices, at },
        AdultAdded = "adult_added" { member, by, passkeys, devices },
        AdditionEnded = "addition_ended" { member, by },
        AdultAdmitted = "adult_admitted" { member, by },
        AdditionTakenOver = "addition_taken_over" { member, by },
        AdultRefused = "adult_refused" { member, by, is_own, from_host },
        MemberSuspended = "member_suspended" { member, by, passkeys, devices, at },
        MemberReenrolled = "member_reenrolled" {
            member, revoked_passkeys, revoked_devices, passkeys, devices, at
        },
        KillSwitchTriggered = "kill_switch_triggered" { member, from_host, at },
        KillSwitchLifted = "kill_switch_lifted" { by, at },
        PrivateDestinationRemoved = "private_destination_removed" { host, port, has_sink, at },
        AuditSinkSet = "audit_sink_set" { host, port, at },
        AuditSinkRemoved = "audit_sink_removed" { host, port, at },
        AuditSinkUnreached = "audit_sink_unreached" { host, port },
        AdministratorRecovered = "administrator_recovered" { at },
        AdminCodeReplacing = "admin_code_replacing" { at },
        AdministratorUnchecked = "administrator_unchecked" { at },
        AccountChanged = "account_changed" { change, member, passkeys, devices, at },
        ExposureChanged = "exposure_changed" { is_as_asked, is_public, has_overlay, at },
        ExposureChanging = "exposure_changing" { is_public, has_overlay, at },
        ExposureUnknown = "exposure_unknown" { at },
    }
}

stored! {
    InstanceAdminAlert {
        MigrationFailed = "migration_failed" { module, partition, track, version },
        NewerThanCode = "newer_than_code" { module, partition, track, found, latest },
        DeadLetter = "dead_letter" { module, partition, dead_letter, event, topic, consumer },
        ModuleFaulted = "module_faulted" { module, partition, fault },
        EventExpired = "event_expired" {
            module, partition, dead_letter, event, topic, consumer, state
        },
        NoSpaceToMigrate = "no_space_to_migrate" { module, partition, available, required },
        FileNotServed = "file_not_served" { module, partition },
        MalformedOutboxRow = "malformed_outbox_row" { module, partition, seq },
        LinkRefused = "link_refused" { module, partition, link, target_module },
        ConsumerStuck = "consumer_stuck" { module, partition, consumer },
        ClocksMoved = "clocks_moved" { cause },
        CoreDbOpenedLate = "core_db_opened_late" {},
        IntruderRefused = "intruder_refused" { socket, intruder },
        SocketStuck = "socket_stuck" { socket },
        EgressProxyAway = "egress_proxy_away" {},
        AuditWriterAway = "audit_writer_away" {},
        AuditSpoolFull = "audit_spool_full" {},
        AuditSpoolAltered = "audit_spool_altered" {},
        AuditEntryLost = "audit_entry_lost" {},
        AuditEntryRefused = "audit_entry_refused" {},
        AuditLogReplaced = "audit_log_replaced" { entries_before, logs },
        AuditEndLost = "audit_end_lost" { entries_before, entries_now },
        AuditEndUnchecked = "audit_end_unchecked" {},
        AuditChainBroken = "audit_chain_broken" {},
        AuditChainUnchecked = "audit_chain_unchecked" {},
        MemberEnrolled = "member_enrolled" { member, from_host },
        HouseholdUnknown = "household_unknown" {},
        GatewaySocketMissing = "gateway_socket_missing" {},
        CertificateExpiring = "certificate_expiring" { not_after },
        NotificationsHeld = "notifications_held" { member },
        AdministratorUnchecked = "administrator_unchecked" { at },
        AccountChanged = "account_changed" { change, passkeys, devices, at },
        AlertsDropped = "alerts_dropped" {},
    }
}

/// An alert, with its audience.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Alert {
    /// To every adult.
    EveryAdult(AdultsAlert),
    /// To the instance admin.
    InstanceAdmin(InstanceAdminAlert),
}

impl From<AdultsAlert> for Alert {
    fn from(alert: AdultsAlert) -> Self {
        Self::EveryAdult(alert)
    }
}

impl From<InstanceAdminAlert> for Alert {
    fn from(alert: InstanceAdminAlert) -> Self {
        Self::InstanceAdmin(alert)
    }
}

impl fmt::Display for Alert {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EveryAdult(alert) => write!(formatter, "alert to every adult: {alert}"),
            Self::InstanceAdmin(alert) => write!(formatter, "alert to the instance admin: {alert}"),
        }
    }
}

/// An alert as its row holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct StoredForm {
    pub(super) kind: &'static str,
    pub(super) parameters: String,
    pub(super) cause: String,
}

impl Alert {
    /// Whom it is for.
    pub fn audience(&self) -> AlertAudience {
        match self {
            Self::EveryAdult(_) => AlertAudience::EveryAdult,
            Self::InstanceAdmin(_) => AlertAudience::InstanceAdmin,
        }
    }

    /// Whether it is about `member`. Whoever waits to be admitted to the household is shown these alone, so every kind is
    /// named here.
    pub(crate) fn is_about(&self, member: Id) -> bool {
        let Self::EveryAdult(alert) = self else {
            return false;
        };
        match alert {
            AdultsAlert::MemberKeyRefused { member: about, .. }
            | AdultsAlert::PasskeyCounter { member: about }
            | AdultsAlert::MemberEnrolled { member: about, .. }
            | AdultsAlert::WrongPassphrasesAtHost { member: about }
            | AdultsAlert::AdultAdded { member: about, .. }
            | AdultsAlert::AdditionEnded { member: about, .. }
            | AdultsAlert::AdultAdmitted { member: about, .. }
            | AdultsAlert::AdultRefused { member: about, .. }
            | AdultsAlert::DevicePaired { member: about, .. }
            | AdultsAlert::MemberReenrolled { member: about, .. }
            | AdultsAlert::AccountChanged {
                member: Some(about),
                ..
            }
            | AdultsAlert::KillSwitchTriggered {
                member: Some(about),
                ..
            }
            | AdultsAlert::MemberSuspended { member: about, .. } => *about == member,
            // Whoever waits would learn that an adult was suspended, and could make use of it (D212).
            AdultsAlert::AdditionTakenOver { .. } => false,
            AdultsAlert::WrappersRefused
            | AdultsAlert::SecurityDelaysSuspended { .. }
            | AdultsAlert::SuspensionAcknowledged { .. }
            | AdultsAlert::WrappersMissing
            | AdultsAlert::WrappersUnchecked
            | AdultsAlert::WrapperWriteMissing
            | AdultsAlert::CoreDbBehind
            | AdultsAlert::CertificateExpiring { .. }
            | AdultsAlert::AuditChainBroken
            | AdultsAlert::PrivateDestinationNamed { .. }
            | AdultsAlert::PrivateDestinationRemoved { .. }
            | AdultsAlert::AuditSinkSet { .. }
            | AdultsAlert::AuditSinkRemoved { .. }
            | AdultsAlert::AuditSinkUnreached { .. }
            | AdultsAlert::AdministratorRecovered { .. }
            | AdultsAlert::AdminCodeReplacing { .. }
            | AdultsAlert::AdministratorUnchecked { .. }
            | AdultsAlert::AccountChanged { member: None, .. }
            | AdultsAlert::KillSwitchTriggered { member: None, .. }
            | AdultsAlert::KillSwitchLifted { .. }
            | AdultsAlert::ExposureChanged { .. }
            | AdultsAlert::ExposureChanging { .. }
            | AdultsAlert::ExposureUnknown { .. } => false,
        }
    }

    /// Whether it is about security: the queue never drops such an alert. What is told to every adult
    /// is, and so are the alerts about the sockets of the Core, the audit log, the certificate of the instance,
    /// the account of the administrator, and the loss of other alerts.
    pub fn is_security(&self) -> bool {
        match self {
            Self::EveryAdult(_) => true,
            Self::InstanceAdmin(alert) => matches!(
                alert,
                InstanceAdminAlert::AlertsDropped
                    | InstanceAdminAlert::IntruderRefused { .. }
                    | InstanceAdminAlert::SocketStuck { .. }
                    | InstanceAdminAlert::AuditWriterAway
                    | InstanceAdminAlert::AuditSpoolFull
                    | InstanceAdminAlert::AuditSpoolAltered
                    | InstanceAdminAlert::AuditEntryLost
                    | InstanceAdminAlert::AuditEntryRefused
                    | InstanceAdminAlert::AuditLogReplaced { .. }
                    | InstanceAdminAlert::AuditEndLost { .. }
                    | InstanceAdminAlert::AuditEndUnchecked
                    | InstanceAdminAlert::AuditChainBroken
                    | InstanceAdminAlert::AuditChainUnchecked
                    | InstanceAdminAlert::CertificateExpiring { .. }
                    | InstanceAdminAlert::MemberEnrolled { .. }
                    | InstanceAdminAlert::HouseholdUnknown
                    | InstanceAdminAlert::AdministratorUnchecked { .. }
                    | InstanceAdminAlert::AccountChanged { .. }
            ),
        }
    }

    /// True when `other` is the same alert raised again: they differ by the occurrence alone.
    pub(super) fn is_like(&self, other: &Self) -> bool {
        let (one, other_form) = (self.stored_form(), other.stored_form());
        self.audience() == other.audience()
            && (one.kind, one.cause) == (other_form.kind, other_form.cause)
    }

    pub(super) fn stored_form(&self) -> StoredForm {
        let (kind, parameters) = match self {
            Self::EveryAdult(alert) => alert.write(),
            Self::InstanceAdmin(alert) => alert.write(),
        };
        let joined = |of_cause: bool| {
            let parts: Vec<String> = parameters
                .iter()
                .filter(|(name, _)| !(of_cause && OF_OCCURRENCE.contains(name)))
                .map(|(name, value)| format!("{name}={value}"))
                .collect();
            parts.join(";")
        };
        StoredForm {
            kind,
            parameters: joined(false),
            cause: joined(true),
        }
    }

    /// The alert a row holds; `None` for one no Core of this version wrote.
    pub(super) fn from_stored(
        audience: AlertAudience,
        kind: &str,
        parameters: &str,
    ) -> Option<Self> {
        match audience {
            AlertAudience::EveryAdult => AdultsAlert::read(kind, parameters).map(Self::from),
            AlertAudience::InstanceAdmin => {
                InstanceAdminAlert::read(kind, parameters).map(Self::from)
            }
        }
    }
}
