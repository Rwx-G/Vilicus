//! The alerts as a client shows them (D213; Story 9.16): a kind of a closed set and typed fields, from which the client
//! writes its own sentences. Each kind has the name that the queue of the Core stores it under.

use vilicus_types::{Id, SuspensionCause, UtcMillis};

client_type! {
    /// A member, as an alert names them.
    ShownMember {
        /// The name they chose. Absent for somebody who is no member now.
        name: Option<String>,
        /// Whether it is whoever reads the alert.
        is_you: bool,
    }
}

client_type! {
    /// Who did something, or whom something is for.
    ShownActor [
        /// The instance admin.
        Administrator => "administrator",
        /// Root, with a command at the host.
        Host => "host",
        /// A member.
        Member(ShownMember) => "member",
    ]
}

client_type! {
    /// Whose data a file holds.
    ShownPartition [
        /// That of the household.
        Household => "household",
        /// That of the home.
        Home => "home",
        /// That of a member.
        Member(ShownMember) => "member",
    ]
}

client_type! {
    /// An alert about a member.
    AboutMember {
        /// The member.
        member: ShownMember,
    }
}

client_type! {
    /// An alert about somebody, the instance admin or a member.
    AboutRecipient {
        /// Whom it is about.
        recipient: ShownActor,
    }
}

client_type! {
    /// An alert about a moment.
    AboutMoment {
        /// When it was.
        at: UtcMillis,
    }
}

client_type! {
    /// An alert about something that ends.
    AboutEnd {
        /// When it ends.
        ends_at: UtcMillis,
    }
}

client_type! {
    /// An alert about the clocks.
    AboutClocks {
        /// What was found.
        cause: SuspensionCause,
    }
}

client_type! {
    /// An alert about an acknowledged clock jump.
    AboutAcknowledgement {
        /// Who acknowledged it.
        by: ShownActor,
        /// Whether one of the delays is for a change of their own.
        is_own: bool,
    }
}

client_type! {
    /// An alert about a new member, for the other members.
    AboutNewMember {
        /// The member.
        member: ShownMember,
        /// How many passkeys they had then.
        passkeys: u64,
        /// How many devices they were paired with then.
        devices: u64,
        /// Whether root had it begun at the host, and not the administrator in a browser.
        from_host: bool,
    }
}

client_type! {
    /// The same, for the instance admin.
    AboutEnrollment {
        /// The member.
        member: ShownMember,
        /// Whether root had it begun at the host, and not the administrator in a browser.
        from_host: bool,
    }
}

client_type! {
    /// An alert about an adult who was added at the host and waits to be admitted.
    AboutAddedAdult {
        /// The new member.
        member: ShownMember,
        /// The adult who authorised it there.
        in_name_of: ShownMember,
        /// How many passkeys the new member had then.
        passkeys: u64,
        /// How many devices they were paired with then.
        devices: u64,
    }
}

client_type! {
    /// An alert about an addition that ended before its time.
    AboutEndedAddition {
        /// Who was to be added.
        member: ShownMember,
        /// The adult who authorised it at the host.
        in_name_of: ShownMember,
    }
}

client_type! {
    /// An alert about an adult who was admitted to the household.
    AboutAdmittedAdult {
        /// The new member.
        member: ShownMember,
        /// The adult who answered for them: who added them, or took that over.
        answered_by: ShownMember,
    }
}

client_type! {
    /// An alert about an addition that another adult answers for.
    AboutTakenOverAddition {
        /// Who was added.
        member: ShownMember,
        /// Who took it over, with a passkey.
        by: ShownActor,
    }
}

client_type! {
    /// An alert about an adult who was added and refused: either by somebody, or in the name of an adult.
    AboutRefusedAdult {
        /// Who was refused.
        member: ShownMember,
        /// Who did it, with a passkey.
        by: Option<ShownActor>,
        /// The adult whose passphrase was typed at the host, which does not say who typed it.
        in_name_of: Option<ShownMember>,
        /// Whether that adult was the one who answered for them.
        is_own: bool,
    }
}

client_type! {
    /// An alert about a member who was suspended at the host.
    AboutSuspension {
        /// The member.
        member: ShownMember,
        /// The adult who authorised it there, who can be the member.
        in_name_of: ShownMember,
        /// How many passkeys they keep, which open nothing until the suspension is lifted.
        kept_passkeys: u64,
        /// How many devices they were paired with, none of which is any more.
        unpaired_devices: u64,
        /// When it was done.
        at: UtcMillis,
    }
}

client_type! {
    /// An alert about where root asked that Vilicus listen.
    AboutExposureAsked {
        /// Whether one of the addresses is public, or stands for every address of the host.
        is_public: bool,
        /// Whether there is an overlay network.
        has_overlay: bool,
        /// When it was asked.
        at: UtcMillis,
    }
}

client_type! {
    /// An alert about where Vilicus listens since a change at the host.
    AboutExposure {
        /// Whether it is what was asked for, and nothing else.
        is_as_asked: bool,
        /// Whether one of the addresses is public, or stands for every address of the host.
        is_public: bool,
        /// Whether it is reached through an overlay network too.
        has_overlay: bool,
        /// When the change ended.
        at: UtcMillis,
    }
}

client_type! {
    /// An alert about a server.
    AboutServer {
        /// Its DNS name, as the instance admin typed it.
        host: String,
        /// The port.
        port: u16,
        /// When that was done to it which the alert is about. Absent for something that lasts.
        at: Option<UtcMillis>,
    }
}

client_type! {
    /// An alert about a private destination that was named.
    AboutNamedServer {
        /// Its DNS name, as the instance admin typed it.
        host: String,
        /// The port.
        port: u16,
        /// The private range its addresses must fall in.
        range: String,
        /// The one it had until then.
        replaced: Option<String>,
        /// When it was named.
        at: UtcMillis,
    }
}

client_type! {
    /// An alert about a private destination that was taken back.
    AboutRemovedServer {
        /// Its DNS name, as the instance admin typed it.
        host: String,
        /// The port.
        port: u16,
        /// Whether the remote audit sink is on that server.
        has_sink: bool,
        /// When it was taken back.
        at: UtcMillis,
    }
}

client_type! {
    /// An alert about a file of a module.
    AboutFile {
        /// The module.
        module: String,
        /// Whose data it holds.
        partition: ShownPartition,
    }
}

client_type! {
    /// An alert about a file that had no space for its migration.
    AboutSpace {
        /// The module.
        module: String,
        /// Whose data the file holds.
        partition: ShownPartition,
        /// The bytes that were free.
        available: u64,
        /// The bytes that were needed.
        required: u64,
    }
}

client_type! {
    /// An alert about a consumer of events.
    AboutConsumer {
        /// The module.
        module: String,
        /// Whose data its file holds.
        partition: ShownPartition,
        /// The consumer, `<module>.<consumer>`.
        consumer: String,
    }
}

client_type! {
    /// An alert about an event that did not reach a consumer.
    AboutDeadLetter {
        /// The module that sent it.
        module: String,
        /// Whose data its file holds.
        partition: ShownPartition,
        /// The consumer, `<module>.<consumer>`.
        consumer: String,
        /// The dead letter that the event is now.
        dead_letter: Id,
    }
}

client_type! {
    /// An alert about a socket of the Core.
    AboutSocket {
        /// The socket, as the log names it.
        socket: String,
    }
}

client_type! {
    /// An alert about a further browser of a member, paired from the host.
    AboutPairedDevice {
        /// The member.
        member: ShownMember,
        /// How many passkeys they had then.
        passkeys_then: u64,
        /// How many devices they were paired with then, that one included.
        devices_then: u64,
        /// When.
        at: UtcMillis,
    }
}

client_type! {
    /// An alert about a member who lost their passkeys and was enrolled again by a command at the host.
    AboutReenrollment {
        /// The member.
        member: ShownMember,
        /// How many passkeys they had before that are good no more.
        revoked_passkeys: u64,
        /// How many of their devices are none of theirs any more.
        revoked_devices: u64,
        /// How many passkeys they had then, the new one included.
        passkeys_then: u64,
        /// How many devices they were paired with then, the new one included.
        devices_then: u64,
        /// When.
        at: UtcMillis,
    }
}

client_type! {
    /// What somebody changed of how they come in, or of where they are alerted.
    ShownAccountChange [
        /// They have one passkey more.
        PasskeyAdded => "passkey_added",
        /// They have one less.
        PasskeyRemoved => "passkey_removed",
        /// They are paired with one browser less.
        DeviceRemoved => "device_removed",
        /// Another passphrase opens their data.
        Passphrase => "passphrase",
        /// So does another, and their keys and their recovery secret are others too.
        PassphraseAndKeys => "passphrase_and_keys",
        /// They are alerted somewhere else.
        Destination => "destination",
    ]
}

client_type! {
    /// An alert about a change of an account.
    AboutAccountChange {
        /// Whose account it is, the instance admin or a member.
        whose: ShownActor,
        /// What changed.
        change: ShownAccountChange,
        /// How many passkeys they had then.
        passkeys_then: u64,
        /// How many devices they were paired with then.
        devices_then: u64,
        /// When.
        at: UtcMillis,
    }
}

client_type! {
    /// The same, for whose account it is.
    AboutOwnAccountChange {
        /// What changed.
        change: ShownAccountChange,
        /// How many passkeys they had then.
        passkeys_then: u64,
        /// How many devices they were paired with then.
        devices_then: u64,
        /// When.
        at: UtcMillis,
    }
}

client_type! {
    /// An alert about the kill switch, triggered or lifted.
    AboutKillSwitch {
        /// Who did it.
        by: ShownActor,
        /// When.
        at: UtcMillis,
    }
}

client_type! {
    /// An alert about an audit log in the place of another.
    AboutReplacedLog {
        /// How many entries the one before had at least, when that is known.
        entries_before: Option<u64>,
        /// How many were replaced.
        logs: u64,
    }
}

client_type! {
    /// An alert about an audit log whose end is missing.
    AboutCutLog {
        /// How many entries it had.
        entries_before: u64,
        /// How many it has.
        entries_now: u64,
    }
}

client_type! {
    /// What an alert to every adult is about.
    AlertToAdults [
        /// What is stored of the keys of a member is not what the Core wrote.
        MemberKeyRefused(AboutMember) => "member_key_refused",
        /// The file of the keys is not what the Core wrote.
        WrappersRefused => "wrappers_refused",
        /// The clocks cannot be trusted, and the security delays are suspended.
        SecurityDelaysSuspended(AboutClocks) => "security_delays_suspended",
        /// Somebody ended that suspension.
        SuspensionAcknowledged(AboutAcknowledgement) => "suspension_acknowledged",
        /// The file of the keys is gone.
        WrappersMissing => "wrappers_missing",
        /// The counter of a passkey did not go up.
        PasskeyCounter(AboutMember) => "passkey_counter",
        /// Nothing says whether the file of the keys is an older one.
        WrappersUnchecked => "wrappers_unchecked",
        /// The file of the keys has not the last write.
        WrapperWriteMissing => "wrapper_write_missing",
        /// The file of the Core is an older copy.
        CoreDbBehind => "core_db_behind",
        /// The certificate of the instance ends soon.
        CertificateExpiring(AboutEnd) => "certificate_expiring",
        /// The chain of the audit log is broken.
        AuditChainBroken => "audit_chain_broken",
        /// The Core may reach a server of the household's network.
        PrivateDestinationNamed(AboutNamedServer) => "private_destination_named",
        /// Somebody is a member now.
        MemberEnrolled(AboutNewMember) => "member_enrolled",
        /// The Core may not reach a server any more.
        PrivateDestinationRemoved(AboutRemovedServer) => "private_destination_removed",
        /// The remote audit sink was set.
        AuditSinkSet(AboutServer) => "audit_sink_set",
        /// It was removed.
        AuditSinkRemoved(AboutServer) => "audit_sink_removed",
        /// It takes nothing.
        AuditSinkUnreached(AboutServer) => "audit_sink_unreached",
        /// The instance admin came back with the admin recovery code.
        AdministratorRecovered(AboutMoment) => "administrator_recovered",
        /// Another admin recovery code was asked for.
        AdminCodeReplacing(AboutMoment) => "admin_code_replacing",
        /// The passkey of the instance admin was not checked.
        AdministratorUnchecked(AboutMoment) => "administrator_unchecked",
        /// Somebody failed several times in a row to authorise something for a member at the host.
        WrongPassphrasesAtHost(AboutMember) => "wrong_passphrases_at_host",
        /// Another adult was added at the host.
        AdultAdded(AboutAddedAdult) => "adult_added",
        /// An adult was being added, and is not.
        AdditionEnded(AboutEndedAddition) => "addition_ended",
        /// An adult who was added is admitted to the household.
        AdultAdmitted(AboutAdmittedAdult) => "adult_admitted",
        /// An adult took over the addition of somebody.
        AdditionTakenOver(AboutTakenOverAddition) => "addition_taken_over",
        /// An adult refused somebody who was added.
        AdultRefused(AboutRefusedAdult) => "adult_refused",
        /// A member was suspended.
        MemberSuspended(AboutSuspension) => "member_suspended",
        /// Root is about to change where Vilicus listens.
        ExposureChanging(AboutExposureAsked) => "exposure_changing",
        /// Root changed it.
        ExposureChanged(AboutExposure) => "exposure_changed",
        /// Root changed it, and nobody knows to what.
        ExposureUnknown(AboutMoment) => "exposure_unknown",
        /// A further browser was paired with a member at the host.
        DevicePaired(AboutPairedDevice) => "device_paired",
        /// A member who lost their passkeys was enrolled again at the host.
        MemberReenrolled(AboutReenrollment) => "member_reenrolled",
        /// The kill switch was triggered.
        KillSwitchTriggered(AboutKillSwitch) => "kill_switch_triggered",
        /// An adult lifted it.
        KillSwitchLifted(AboutKillSwitch) => "kill_switch_lifted",
        /// Somebody changed how they come in, or where they are alerted.
        AccountChanged(AboutAccountChange) => "account_changed",
    ]
}

client_type! {
    /// What an alert to the instance admin is about.
    AlertToAdministrator [
        /// A migration of a file failed.
        MigrationFailed(AboutFile) => "migration_failed",
        /// A file is newer than the code.
        NewerThanCode(AboutFile) => "newer_than_code",
        /// An event failed each delivery.
        DeadLetter(AboutDeadLetter) => "dead_letter",
        /// The code of a module failed.
        ModuleFaulted(AboutFile) => "module_faulted",
        /// An event waited too long.
        EventExpired(AboutDeadLetter) => "event_expired",
        /// There was no space for a migration.
        NoSpaceToMigrate(AboutSpace) => "no_space_to_migrate",
        /// A file is not served.
        FileNotServed(AboutFile) => "file_not_served",
        /// A row of an outbox cannot be read.
        MalformedOutboxRow(AboutFile) => "malformed_outbox_row",
        /// A link was refused.
        LinkRefused(AboutFile) => "link_refused",
        /// A consumer does not end.
        ConsumerStuck(AboutConsumer) => "consumer_stuck",
        /// The clocks moved while no delay was pending.
        ClocksMoved(AboutClocks) => "clocks_moved",
        /// The file of the Core was opened late.
        CoreDbOpenedLate => "core_db_opened_late",
        /// A socket refused a process that had no business there.
        IntruderRefused(AboutSocket) => "intruder_refused",
        /// A client keeps a socket busy.
        SocketStuck(AboutSocket) => "socket_stuck",
        /// The egress proxy does not work.
        EgressProxyAway => "egress_proxy_away",
        /// The audit writer does not record.
        AuditWriterAway => "audit_writer_away",
        /// The audit spool is full.
        AuditSpoolFull => "audit_spool_full",
        /// An entry of the audit spool was changed.
        AuditSpoolAltered => "audit_spool_altered",
        /// An entry may be missing in the audit log.
        AuditEntryLost => "audit_entry_lost",
        /// An entry is not recorded.
        AuditEntryRefused => "audit_entry_refused",
        /// Another audit log took the place of the last one.
        AuditLogReplaced(AboutReplacedLog) => "audit_log_replaced",
        /// The audit log lost its end.
        AuditEndLost(AboutCutLog) => "audit_end_lost",
        /// Nothing says whether the audit log has its end.
        AuditEndUnchecked => "audit_end_unchecked",
        /// The chain of the audit log is broken.
        AuditChainBroken => "audit_chain_broken",
        /// The chain of the audit log was not checked for long.
        AuditChainUnchecked => "audit_chain_unchecked",
        /// Somebody is the first member now.
        MemberEnrolled(AboutEnrollment) => "member_enrolled",
        /// The files have a household that this instance does not know.
        HouseholdUnknown => "household_unknown",
        /// The Gateway has no socket of the Core.
        GatewaySocketMissing => "gateway_socket_missing",
        /// The certificate of the instance ends soon.
        CertificateExpiring(AboutEnd) => "certificate_expiring",
        /// There were too many notifications.
        NotificationsHeld(AboutRecipient) => "notifications_held",
        /// The passkey of the instance admin was not checked.
        AdministratorUnchecked(AboutMoment) => "administrator_unchecked",
        /// How the instance admin comes in, or where they are alerted, was changed.
        AccountChanged(AboutOwnAccountChange) => "account_changed",
        /// Alerts were dropped.
        AlertsDropped => "alerts_dropped",
    ]
}

client_type! {
    /// What an alert is about, and for whom it was raised.
    AlertSubject [
        /// It is for every adult. The instance admin has it too while there is none.
        Adults(AlertToAdults) => "adults",
        /// It is for the instance admin.
        Administrator(AlertToAdministrator) => "administrator",
    ]
}

client_type! {
    /// An alert.
    ShownAlert {
        /// What names it, to mark it as seen.
        id: u64,
        /// What it is about.
        subject: AlertSubject,
        /// Whether it is about security.
        is_security: bool,
        /// When it was first raised.
        raised_at: UtcMillis,
        /// When it was last raised.
        last_raised_at: UtcMillis,
        /// How many times it was raised.
        times: u64,
        /// Since when what it is about is over. Absent while it lasts, and where the server cannot know.
        over_at: Option<UtcMillis>,
        /// Whether whoever reads it marked it as seen since it was last raised.
        is_seen: bool,
    }
}

client_type! {
    /// The alerts of an account that somebody did not mark as seen.
    UnseenAlerts {
        /// How many there are.
        all: u64,
        /// How many of them are about security.
        security: u64,
    }
}

client_type! {
    /// The alerts for the account of a session.
    AlertList {
        /// They are in the order they were last raised, the last one first.
        alerts: Vec<ShownAlert>,
        /// How many are left out, for want of room. Those that are not seen come before the others, and those about
        /// security first.
        left_out: UnseenAlerts,
        /// How many are left out that were marked as seen.
        left_out_seen: u64,
        /// Whether the account waits to be admitted to the household, and has the alerts about itself alone.
        is_waiting: bool,
        /// How many passkeys the account has now.
        passkeys: u64,
        /// How many devices it is paired with now.
        devices: u64,
    }
}

client_type! {
    /// An alert that was read.
    SeenAlert {
        /// What names it.
        id: u64,
        /// How many times it had been raised then. One that was raised again since is not seen.
        times: u64,
    }
}

client_type! {
    /// The alerts that somebody marks as seen.
    SeenAlerts {
        /// They.
        alerts: Vec<SeenAlert>,
    }
}
