//! Story 5.2, AC5: the stored form of every alert, what the queue keeps, drops and says of a
//! repeat, and what waits when it cannot be written.

use vilicus_module_api::Topic;
use vilicus_storage::{AlertId, AlertRecipient, CoreStore, CoreTables, create_core, open_core};
use vilicus_types::{AlertAudience, AlertDeliveryState, TimeZoneName, UtcMillis};

use super::queue::{ALERT_QUEUE_MAX, Attempt, AttemptOutcome, DeliveryRefused, QueuedAlert};
use super::*;
use crate::core_db::tests::seal;
use crate::record::tests::{KEY, noon, scratch_dir};
use crate::record::tests_call::{ella, noe};
use crate::sockets::PeerUnit;

const REACT: &Consumer = &Consumer {
    name: "react",
    topic: "notes.note.added",
};

const TASKS: &ModuleDeclaration = &ModuleDeclaration {
    name: "tasks",
    tables: &[],
    fts5_tables: &[],
    migrations: &[],
    matrix_sections: &[],
    tools: &[],
    topics: &[Topic {
        name: "tasks.task.added",
        version: 1,
        consumers: &[],
    }],
    consumers: &[*REACT],
    queries: &[],
};

fn tasks() -> ModuleName {
    ModuleName::from_static("tasks")
}

pub(super) fn faulted(module: &'static str) -> Alert {
    InstanceAdminAlert::ModuleFaulted {
        module: ModuleName::from_static(module),
        partition: Partition::Household,
        fault: Fault::Panicked,
    }
    .into()
}

pub(super) fn refused(member: Id) -> Alert {
    AdultsAlert::MemberKeyRefused {
        member,
        check: MemberKeyCheck::Commitment,
    }
    .into()
}

/// One alert of each kind at least, and every shape its parameters take.
pub(super) fn samples() -> Vec<Alert> {
    let (module, partition) = (tasks(), Partition::Household);
    let (topic, consumer) = (
        DeclaredName::topic(REACT),
        DeclaredName::consumer(TASKS, REACT),
    );
    let mut samples: Vec<Alert> = vec![
        refused(ella()),
        AdultsAlert::WrappersRefused.into(),
        AdultsAlert::SuspensionAcknowledged {
            by: Acknowledger::Adult(ella()),
            is_own: true,
        }
        .into(),
        AdultsAlert::SuspensionAcknowledged {
            by: Acknowledger::InstanceAdmin,
            is_own: false,
        }
        .into(),
        AdultsAlert::WrappersMissing.into(),
        AdultsAlert::PasskeyCounter { member: ella() }.into(),
        AdultsAlert::WrongPassphrasesAtHost { member: ella() }.into(),
        AdultsAlert::WrappersUnchecked.into(),
        AdultsAlert::WrapperWriteMissing.into(),
        AdultsAlert::CoreDbBehind.into(),
        AdultsAlert::CertificateExpiring { not_after: noon() }.into(),
        AdultsAlert::AuditChainBroken.into(),
        AdultsAlert::PrivateDestinationNamed {
            host: InstanceName::new("push.home.arpa").expect("a name"),
            port: 8443,
            range: PrivateRange::parse("fd00:1::/64").expect("a range"),
            replaced: PrivateRange::parse("fd00:2::/64"),
            at: noon(),
        }
        .into(),
        AdultsAlert::AdministratorRecovered { at: noon() }.into(),
        AdultsAlert::ExposureChanged {
            is_as_asked: true,
            is_public: false,
            has_overlay: true,
            at: noon(),
        }
        .into(),
        AdultsAlert::ExposureChanging {
            is_public: true,
            has_overlay: false,
            at: noon(),
        }
        .into(),
        AdultsAlert::ExposureUnknown { at: noon() }.into(),
        AdultsAlert::AdminCodeReplacing { at: noon() }.into(),
        AdultsAlert::AdministratorUnchecked { at: noon() }.into(),
        InstanceAdminAlert::AdministratorUnchecked { at: noon() }.into(),
        AdultsAlert::MemberEnrolled {
            member: ella(),
            passkeys: 1,
            devices: 1,
            from_host: false,
        }
        .into(),
        AdultsAlert::MemberEnrolled {
            member: ella(),
            passkeys: 1,
            devices: 1,
            from_host: true,
        }
        .into(),
        AdultsAlert::MemberReenrolled {
            member: ella(),
            revoked_passkeys: 2,
            revoked_devices: 1,
            passkeys: 1,
            devices: 3,
            at: noon(),
        }
        .into(),
        AdultsAlert::DevicePaired {
            member: ella(),
            passkeys: 1,
            devices: 2,
            at: noon(),
        }
        .into(),
        AdultsAlert::AdultAdded {
            member: noe(),
            by: ella(),
            passkeys: 1,
            devices: 1,
        }
        .into(),
        AdultsAlert::AdditionEnded {
            member: noe(),
            by: ella(),
        }
        .into(),
        AdultsAlert::AdultAdmitted {
            member: noe(),
            by: ella(),
        }
        .into(),
        AdultsAlert::AdditionTakenOver {
            member: noe(),
            by: ella(),
        }
        .into(),
        AdultsAlert::AdultRefused {
            member: noe(),
            by: ella(),
            is_own: false,
            from_host: false,
        }
        .into(),
        AdultsAlert::AdultRefused {
            member: noe(),
            by: ella(),
            is_own: true,
            from_host: true,
        }
        .into(),
        AdultsAlert::MemberSuspended {
            member: ella(),
            by: ella(),
            passkeys: 2,
            devices: 1,
            at: noon(),
        }
        .into(),
        AdultsAlert::MemberSuspended {
            member: ella(),
            by: noe(),
            passkeys: 1,
            devices: 3,
            at: noon(),
        }
        .into(),
        AdultsAlert::KillSwitchTriggered {
            member: Some(ella()),
            from_host: false,
            at: noon(),
        }
        .into(),
        AdultsAlert::KillSwitchTriggered {
            member: None,
            from_host: false,
            at: noon(),
        }
        .into(),
        AdultsAlert::KillSwitchTriggered {
            member: None,
            from_host: true,
            at: noon(),
        }
        .into(),
        AdultsAlert::KillSwitchLifted {
            by: ella(),
            at: noon(),
        }
        .into(),
        AdultsAlert::PrivateDestinationRemoved {
            host: InstanceName::new("push.home.arpa").expect("a name"),
            port: 443,
            has_sink: false,
            at: noon(),
        }
        .into(),
        AdultsAlert::PrivateDestinationRemoved {
            host: InstanceName::new("push.home.arpa").expect("a name"),
            port: 443,
            has_sink: true,
            at: noon(),
        }
        .into(),
        AdultsAlert::AuditSinkSet {
            host: InstanceName::new("sink.example.org").expect("a name"),
            port: 443,
            at: noon(),
        }
        .into(),
        AdultsAlert::AuditSinkRemoved {
            host: InstanceName::new("sink.example.org").expect("a name"),
            port: 8443,
            at: noon(),
        }
        .into(),
        AdultsAlert::AuditSinkUnreached {
            host: InstanceName::new("sink.example.org").expect("a name"),
            port: 443,
        }
        .into(),
        InstanceAdminAlert::NewerThanCode {
            module: module.clone(),
            partition: Partition::Home,
            track: MigrationTrack::Core,
            found: 7,
            latest: 3,
        }
        .into(),
        InstanceAdminAlert::DeadLetter {
            module: module.clone(),
            partition: Partition::Member(ella()),
            dead_letter: ella(),
            event: noe(),
            topic: topic.clone(),
            consumer: consumer.clone(),
        }
        .into(),
        faulted("tasks"),
        InstanceAdminAlert::ModuleFaulted {
            module: module.clone(),
            partition,
            fault: Fault::TimeBudget,
        }
        .into(),
        InstanceAdminAlert::NoSpaceToMigrate {
            module: module.clone(),
            partition,
            available: 0,
            required: u64::MAX,
        }
        .into(),
        InstanceAdminAlert::FileNotServed {
            module: module.clone(),
            partition,
        }
        .into(),
        InstanceAdminAlert::MalformedOutboxRow {
            module: module.clone(),
            partition,
            seq: -4,
        }
        .into(),
        InstanceAdminAlert::ConsumerStuck {
            module: module.clone(),
            partition,
            consumer: consumer.clone(),
        }
        .into(),
        InstanceAdminAlert::CoreDbOpenedLate.into(),
        InstanceAdminAlert::EgressProxyAway.into(),
        InstanceAdminAlert::AuditWriterAway.into(),
        InstanceAdminAlert::AuditSpoolFull.into(),
        InstanceAdminAlert::AuditSpoolAltered.into(),
        InstanceAdminAlert::AuditEntryLost.into(),
        InstanceAdminAlert::AuditEntryRefused.into(),
        replaced(None),
        replaced(Some(9)),
        end_lost(9, 4),
        InstanceAdminAlert::AuditEndUnchecked.into(),
        InstanceAdminAlert::AuditChainBroken.into(),
        InstanceAdminAlert::AuditChainUnchecked.into(),
        InstanceAdminAlert::GatewaySocketMissing.into(),
        InstanceAdminAlert::MemberEnrolled {
            member: ella(),
            from_host: false,
        }
        .into(),
        InstanceAdminAlert::MemberEnrolled {
            member: ella(),
            from_host: true,
        }
        .into(),
        InstanceAdminAlert::HouseholdUnknown.into(),
        InstanceAdminAlert::CertificateExpiring { not_after: noon() }.into(),
        InstanceAdminAlert::NotificationsHeld { member: None }.into(),
        InstanceAdminAlert::NotificationsHeld {
            member: Some(ella()),
        }
        .into(),
        InstanceAdminAlert::AlertsDropped.into(),
    ];
    for change in AccountChange::ALL {
        for member in [None, Some(ella())] {
            samples.push(
                AdultsAlert::AccountChanged {
                    change,
                    member,
                    passkeys: 2,
                    devices: 1,
                    at: noon(),
                }
                .into(),
            );
        }
        samples.push(
            InstanceAdminAlert::AccountChanged {
                change,
                passkeys: 2,
                devices: 1,
                at: noon(),
            }
            .into(),
        );
    }
    let unit = PeerUnit::parse("vilicus-ai@assistant-1-local.service").expect("a unit");
    for socket in [SocketName::Admin, SocketName::Peer(unit)] {
        for intruder in [
            Intruder::OtherUnit,
            Intruder::OtherUnitDeclared,
            Intruder::NotRoot,
        ] {
            let socket = socket.clone();
            samples.push(InstanceAdminAlert::IntruderRefused { socket, intruder }.into());
        }
        samples.push(InstanceAdminAlert::SocketStuck { socket }.into());
    }
    samples.extend([MigrationTrack::Core, MigrationTrack::Module].map(|track| {
        InstanceAdminAlert::MigrationFailed {
            module: module.clone(),
            partition,
            track,
            version: 2,
        }
        .into()
    }));
    samples.extend([None, Some(tasks())].map(|target_module| {
        InstanceAdminAlert::LinkRefused {
            module: module.clone(),
            partition,
            link: ella(),
            target_module,
        }
        .into()
    }));
    samples.extend(SuspensionCause::ALL.iter().flat_map(|&cause| {
        [
            Alert::from(AdultsAlert::SecurityDelaysSuspended { cause }),
            InstanceAdminAlert::ClocksMoved { cause }.into(),
        ]
    }));
    samples.extend(AvailabilityState::ALL.iter().map(|&state| {
        InstanceAdminAlert::EventExpired {
            module: module.clone(),
            partition,
            dead_letter: ella(),
            event: noe(),
            topic: topic.clone(),
            consumer: consumer.clone(),
            state,
        }
        .into()
    }));
    samples
}

#[test]
fn every_alert_is_read_back_as_it_was_written() {
    let samples = samples();
    let kinds: Vec<&str> = samples
        .iter()
        .map(|alert| alert.stored_form().kind)
        .collect();
    for kind in AdultsAlert::KINDS.iter().chain(InstanceAdminAlert::KINDS) {
        assert!(kinds.contains(kind), "no sample of {kind}");
    }
    for alert in samples {
        let form = alert.stored_form();
        assert_eq!(
            Alert::from_stored(alert.audience(), form.kind, &form.parameters),
            Some(alert)
        );
    }
}

/// Reading accepts what writing gives and nothing beside, so a row holds no text of anybody's.
#[test]
fn a_stored_alert_that_was_not_written_so_is_refused() {
    let read = |kind: &str, parameters: &str| {
        Alert::from_stored(AlertAudience::InstanceAdmin, kind, parameters)
    };
    let fine = "module=tasks;partition=household;seq=4";
    assert!(read("malformed_outbox_row", fine).is_some());
    for parameters in [
        "",
        "module=tasks;partition=household",
        "module=tasks;partition=household;seq=4;",
        "module=tasks;partition=household;seq=4;seq=4",
        "module=tasks;partition=household;seq=+4",
        "module=tasks;partition=household;seq=four",
        "partition=household;module=tasks;seq=4",
        "module=Call this number;partition=household;seq=4",
        "module=tasks;partition=everywhere;seq=4",
    ] {
        assert_eq!(
            read("malformed_outbox_row", parameters),
            None,
            "{parameters}"
        );
    }
    assert_eq!(read("no such kind", fine), None);
    assert_eq!(read("wrappers_refused", ""), None, "of the other audience");
    let stuck = |consumer: &str| {
        let parameters = format!("module=tasks;partition=household;consumer={consumer}");
        read("consumer_stuck", &parameters)
    };
    assert!(stuck("tasks.react").is_some());
    for consumer in [
        "",
        "tasks.",
        "tasks react",
        "Tasks.react",
        "https://example.com",
    ] {
        assert_eq!(stuck(consumer), None, "{consumer}");
    }
}

#[test]
fn what_every_adult_is_told_the_sockets_the_audit_log_the_certificate_and_a_loss_are_about_security()
 {
    for alert in samples() {
        let told_to_adults = alert.audience() == AlertAudience::EveryAdult;
        let counts_losses = alert == InstanceAdminAlert::AlertsDropped.into();
        let of_a_socket = matches!(
            alert,
            Alert::InstanceAdmin(
                InstanceAdminAlert::IntruderRefused { .. } | InstanceAdminAlert::SocketStuck { .. }
            )
        );
        let of_the_audit_log = matches!(
            alert,
            Alert::InstanceAdmin(
                InstanceAdminAlert::AuditWriterAway
                    | InstanceAdminAlert::AuditSpoolFull
                    | InstanceAdminAlert::AuditSpoolAltered
                    | InstanceAdminAlert::AuditEntryLost
                    | InstanceAdminAlert::AuditEntryRefused
                    | InstanceAdminAlert::AuditLogReplaced { .. }
                    | InstanceAdminAlert::AdministratorUnchecked { .. }
                    | InstanceAdminAlert::AuditEndLost { .. }
                    | InstanceAdminAlert::AuditEndUnchecked
                    | InstanceAdminAlert::AuditChainBroken
                    | InstanceAdminAlert::AuditChainUnchecked
            )
        );
        let of_the_certificate = matches!(
            alert,
            Alert::InstanceAdmin(InstanceAdminAlert::CertificateExpiring { .. })
        );
        let of_the_household = matches!(
            alert,
            Alert::InstanceAdmin(
                InstanceAdminAlert::MemberEnrolled { .. }
                    | InstanceAdminAlert::HouseholdUnknown
                    | InstanceAdminAlert::AccountChanged { .. }
            )
        );
        let is_security = told_to_adults
            || of_the_household
            || counts_losses
            || of_a_socket
            || of_the_audit_log
            || of_the_certificate;
        assert_eq!(alert.is_security(), is_security);
    }
}

/// Story 8.3, AC4: the instance admin and every adult are told, once for each certificate.
#[test]
fn a_certificate_near_its_end_is_told_to_both_audiences_once() {
    let alerts = Alerts::default();
    let renewed = UtcMillis::from_millis(noon().as_millis() + 1).expect("a time");
    for not_after in [noon(), noon(), renewed] {
        alerts.certificate_expiring(not_after);
    }
    let raised = alerts.raised();
    let of = |not_after| -> [Alert; 2] {
        [
            InstanceAdminAlert::CertificateExpiring { not_after }.into(),
            AdultsAlert::CertificateExpiring { not_after }.into(),
        ]
    };
    assert_eq!(raised, [of(noon()), of(renewed)].concat());
    assert_eq!(alerts.times_raised(), 6);
}

#[test]
fn the_text_of_an_alert_names_its_file() {
    assert_eq!(
        faulted("tasks").to_string(),
        "alert to the instance admin: tasks.household.db: the module's code panicked; its call was \
         rolled back, and the module is faulted for this partition and receives no further call \
         there"
    );
}

pub(super) fn new_store(label: &str) -> (std::path::PathBuf, CoreStore) {
    let directory = scratch_dir(label);
    let zone = TimeZoneName::parse("UTC").expect("a name");
    let store = create_core(&directory, &KEY, seal(), &zone, None, noon()).expect("created");
    (directory, store)
}

pub(super) fn within<T>(
    store: &mut CoreStore,
    work: impl FnOnce(&CoreTables<'_>) -> vilicus_storage::Result<T>,
) -> T {
    store.transaction(work).expect("committed")
}

pub(super) fn raise(store: &mut CoreStore, alert: &Alert) {
    within(store, |tables| queue::raise(tables, alert, 1, noon()));
}

pub(super) fn all(store: &mut CoreStore) -> Vec<QueuedAlert> {
    within(store, queue::all)
}

pub(super) fn deliver(store: &mut CoreStore, id: AlertId, recipient: AlertRecipient) {
    within(store, |tables| {
        queue::address(tables, id, &[recipient], noon())?.expect("addressed");
        queue::begin(tables, id, recipient, noon())?.expect("begun");
        queue::finish(tables, id, recipient, AttemptOutcome::Delivered, noon())
    })
    .expect("delivered");
}

pub(super) const ADMIN: AlertRecipient = AlertRecipient::InstanceAdmin;

/// AC5: once per cause, until somebody began to receive it.
#[test]
fn an_alert_raised_again_is_counted_until_it_is_sent() {
    let (_, mut store) = new_store("alerts-once");
    let short_of = |available| {
        Alert::from(InstanceAdminAlert::NoSpaceToMigrate {
            module: tasks(),
            partition: Partition::Household,
            available,
            required: 10,
        })
    };
    raise(&mut store, &short_of(5));
    let later = UtcMillis::from_millis(noon().as_millis() + 9).expect("a time");
    within(&mut store, |tables| {
        queue::raise(tables, &short_of(4), 1, later)
    });
    raise(&mut store, &faulted("tasks"));
    raise(&mut store, &faulted("notes"));
    let queued = all(&mut store);
    assert_eq!(queued.len(), 3);
    assert_eq!((queued[0].times, &queued[0].alert), (2, &short_of(4)));
    assert_eq!(
        (queued[0].raised_at, queued[0].last_raised_at),
        (noon(), later)
    );

    deliver(&mut store, queued[0].id, ADMIN);
    raise(&mut store, &short_of(3));
    let queued = all(&mut store);
    assert_eq!(queued.len(), 3, "the same place, after a delivery too");
    assert_eq!((queued[0].times, &queued[0].alert), (3, &short_of(3)));
    assert!(queued[0].deliveries.is_empty(), "to be addressed anew");
}

fn end_lost(entries_before: u64, entries_now: u64) -> Alert {
    let lost = InstanceAdminAlert::AuditEndLost {
        entries_before,
        entries_now,
    };
    lost.into()
}

fn replaced(entries_before: Option<u64>) -> Alert {
    InstanceAdminAlert::AuditLogReplaced {
        entries_before,
        logs: 1,
    }
    .into()
}

/// However often an audit log loses its end or is replaced, that is one row, which stays within the bound. Which of
/// the losses it tells is for `core.db` to say.
#[test]
fn losses_of_the_audit_log_take_one_place() {
    for (label, first, last) in [
        ("alerts-audit-losses", end_lost(500, 3), end_lost(4, 3)),
        ("alerts-audit-logs", replaced(Some(5)), replaced(None)),
    ] {
        let (_, mut store) = new_store(label);
        for alert in [&first, &last] {
            raise(&mut store, alert);
        }
        let queued = all(&mut store);
        assert_eq!(queued.len(), 1);
        assert_eq!((&queued[0].alert, queued[0].times), (&last, 2));
    }
}

/// Review M4: an alert raised again is sent again to whoever has it, or is being sent it, and stays to be
/// sent to the others: a failed attempt is no reason for another row.
#[test]
fn a_repeat_goes_to_every_recipient_with_its_count() {
    let (_, mut store) = new_store("alerts-repeat");
    raise(&mut store, &refused(ella()));
    let id = all(&mut store)[0].id;
    let recipients = [1, 2, 3, 4].map(|number| AlertRecipient::Member(member(number)));
    let [has, sending, failed, _] = recipients;
    let step = |store: &mut CoreStore, recipient, outcome| {
        within(store, |tables| {
            queue::finish(tables, id, recipient, outcome, noon())
        })
        .expect("ended");
    };
    within(&mut store, |tables| {
        queue::address(tables, id, &recipients, noon())?.expect("addressed");
        for recipient in [has, sending, failed] {
            queue::begin(tables, id, recipient, noon())?.expect("begun");
        }
        Ok(())
    });
    step(&mut store, has, AttemptOutcome::Delivered);
    step(&mut store, failed, AttemptOutcome::Failed);
    raise(&mut store, &refused(ella()));
    step(&mut store, sending, AttemptOutcome::Delivered);
    let queued = all(&mut store);
    assert_eq!((queued.len(), queued[0].times), (1, 2));
    let states: Vec<_> = queued[0].deliveries.iter().map(|one| one.state).collect();
    assert_eq!(states, [AlertDeliveryState::Pending; 4]);

    within(&mut store, |tables| queue::begin(tables, id, has, noon())).expect("begun");
    step(&mut store, has, AttemptOutcome::Delivered);
    let delivery = all(&mut store)[0].deliveries[0];
    assert_eq!(
        (delivery.state, delivery.told),
        (AlertDeliveryState::Delivered, 2)
    );
}

/// Review M4: a source that fails without end takes one place for each kind of its alerts, in the queue
/// and in memory, and keeps no other alert out; the counts say how often.
#[test]
fn one_faulty_source_leaves_room_for_the_others() {
    let kinds: [fn(u64) -> Alert; 4] = [
        |number| {
            InstanceAdminAlert::LinkRefused {
                module: tasks(),
                partition: Partition::Household,
                link: member(number),
                target_module: None,
            }
            .into()
        },
        |number| {
            InstanceAdminAlert::DeadLetter {
                module: tasks(),
                partition: Partition::Household,
                dead_letter: member(number),
                event: member(number + 1),
                topic: DeclaredName::topic(REACT),
                consumer: DeclaredName::consumer(TASKS, REACT),
            }
            .into()
        },
        |number| {
            InstanceAdminAlert::EventExpired {
                module: tasks(),
                partition: Partition::Household,
                dead_letter: member(number),
                event: member(number + 1),
                topic: DeclaredName::topic(REACT),
                consumer: DeclaredName::consumer(TASKS, REACT),
                state: AvailabilityState::ALL[0],
            }
            .into()
        },
        |number| {
            InstanceAdminAlert::MalformedOutboxRow {
                module: tasks(),
                partition: Partition::Household,
                seq: i64::try_from(number).expect("small"),
            }
            .into()
        },
    ];
    let (_, mut store) = new_store("alerts-one-source");
    let alerts = Alerts::default();
    for number in 0..ALERT_QUEUE_MAX {
        for kind in kinds {
            alerts.raise(kind(number));
        }
    }
    alerts.raise(faulted("notes"));
    assert_eq!(alerts.raised().len(), kinds.len() + 1);
    for _ in 0..2 {
        within(&mut store, |tables| {
            alerts.drain(|waiting, over| queue::take(tables, waiting, over, noon()))
        });
        alerts.raise(kinds[0](7));
    }
    let queued = all(&mut store);
    assert_eq!(queued.len(), kinds.len() + 1);
    let last = ALERT_QUEUE_MAX - 1;
    let max = u32::try_from(ALERT_QUEUE_MAX).expect("small");
    assert_eq!((queued[0].times, &queued[0].alert), (max + 1, &kinds[0](7)));
    assert_eq!(find(&queued, &kinds[1](last)), Some(max));
    assert_eq!(find(&queued, &faulted("notes")), Some(1));
}

#[test]
fn an_alert_is_addressed_once_to_its_audience() {
    let (_, mut store) = new_store("alerts-address");
    raise(&mut store, &faulted("tasks"));
    raise(&mut store, &refused(ella()));
    let queued = all(&mut store);
    let (admin, adults) = (queued[0].id, queued[1].id);
    let (one, other) = (
        AlertRecipient::Member(ella()),
        AlertRecipient::Member(noe()),
    );
    // The instance admin stands in for the adults only while there is none.
    let stands_in = within(&mut store, |tables| {
        tables.insert_passkey(&crate::push::tests::passkey(ella()))?;
        queue::address(tables, adults, &[ADMIN], noon())
    });
    assert_eq!(stands_in, Err(DeliveryRefused::WrongRecipients));
    let mut address = |id, recipients: &[AlertRecipient]| {
        within(&mut store, |tables| {
            queue::address(tables, id, recipients, noon())
        })
    };
    for (id, wrong) in [
        (admin, vec![one]),
        (adults, vec![one, ADMIN]),
        (adults, vec![]),
    ] {
        assert_eq!(address(id, &wrong), Err(DeliveryRefused::WrongRecipients));
    }
    assert_eq!(address(adults, &[one, other]), Ok(()));
    assert_eq!(
        address(adults, &[one]),
        Err(DeliveryRefused::AlreadyAddressed)
    );
    assert_eq!(
        address(AlertId::from_i64(99), &[ADMIN]),
        Err(DeliveryRefused::UnknownAlert)
    );
    let queued = all(&mut store);
    assert!(queued[0].deliveries.is_empty(), "nothing of the refused");
    assert_eq!(queued[1].deliveries.len(), 2);
}

/// AC5: a crash between the two halves of a delivery is told as a possible repeat; a failure and a
/// delivery are not.
#[test]
fn an_interrupted_delivery_is_never_repeated_silently() {
    let (directory, mut store) = new_store("alerts-interrupted");
    raise(&mut store, &faulted("tasks"));
    let id = all(&mut store)[0].id;
    let begin =
        |store: &mut CoreStore| within(store, |tables| queue::begin(tables, id, ADMIN, noon()));
    let finish = |store: &mut CoreStore, outcome| {
        within(store, |tables| {
            queue::finish(tables, id, ADMIN, outcome, noon())
        })
    };
    assert_eq!(begin(&mut store), Err(DeliveryRefused::NotARecipient));
    within(&mut store, |tables| {
        queue::address(tables, id, &[ADMIN], noon())
    })
    .expect("addressed");
    assert_eq!(
        finish(&mut store, AttemptOutcome::Delivered),
        Err(DeliveryRefused::WrongState),
        "not begun"
    );
    assert_eq!(begin(&mut store), Ok(Attempt { may_repeat: false }));
    assert_eq!(begin(&mut store), Err(DeliveryRefused::WrongState));
    finish(&mut store, AttemptOutcome::Failed).expect("ended");
    assert_eq!(begin(&mut store), Ok(Attempt { may_repeat: false }));

    drop(store);
    let mut store = open_core(&directory, &KEY, seal()).expect("opened");
    assert_eq!(
        within(&mut store, |tables| queue::interrupt(tables, noon())),
        1
    );
    assert_eq!(begin(&mut store), Ok(Attempt { may_repeat: true }));
    finish(&mut store, AttemptOutcome::Delivered).expect("ended");
    assert_eq!(begin(&mut store), Err(DeliveryRefused::WrongState));
    assert_eq!(
        within(&mut store, |tables| queue::interrupt(tables, noon())),
        0,
        "what is delivered stays so"
    );
    let delivery = all(&mut store)[0].deliveries[0];
    assert_eq!(
        (delivery.state, delivery.attempts),
        (AlertDeliveryState::Delivered, 3)
    );
}

/// The member number `number` of a full household.
pub(super) fn member(number: u64) -> Id {
    let mut random = [0; 10];
    random[2..].copy_from_slice(&number.to_be_bytes());
    Id::new_v7(noon(), random).expect("an id")
}

/// An alert to the instance admin about its own file.
pub(super) fn not_served(number: u64) -> Alert {
    InstanceAdminAlert::FileNotServed {
        module: tasks(),
        partition: Partition::Member(member(number)),
    }
    .into()
}

pub(super) fn filled(label: &str, alert: impl Fn(u64) -> Alert) -> CoreStore {
    let (_, mut store) = new_store(label);
    within(&mut store, |tables| {
        (0..ALERT_QUEUE_MAX).try_for_each(|number| queue::raise(tables, &alert(number), 1, noon()))
    });
    store
}

pub(super) fn find(queued: &[QueuedAlert], alert: &Alert) -> Option<u32> {
    queued
        .iter()
        .find(|queued| queued.alert == *alert)
        .map(|queued| queued.times)
}

#[test]
fn a_full_queue_makes_room_from_what_was_delivered() {
    let mut store = filled("alerts-delivered", not_served);
    let sixth = all(&mut store)[5].id;
    deliver(&mut store, sixth, ADMIN);
    raise(&mut store, &faulted("tasks"));
    let queued = all(&mut store);
    assert_eq!(queued.len() as u64, ALERT_QUEUE_MAX);
    assert_eq!(find(&queued, &not_served(5)), None);
    assert_eq!(find(&queued, &faulted("tasks")), Some(1));
    assert_eq!(
        find(&queued, &InstanceAdminAlert::AlertsDropped.into()),
        None
    );
}

/// What was sent about security may not have been seen, so the others that were sent go first, however old it is. It goes
/// after them here, since ella has no account.
#[test]
fn a_full_queue_makes_room_from_what_is_not_about_security_first() {
    let mut store = filled("alerts-delivered-security", |number| match number {
        0 => refused(ella()),
        _ => not_served(number),
    });
    let ids: Vec<AlertId> = all(&mut store)[..2].iter().map(|one| one.id).collect();
    deliver(&mut store, ids[0], AlertRecipient::Member(ella()));
    deliver(&mut store, ids[1], ADMIN);
    raise(&mut store, &faulted("tasks"));
    let queued = all(&mut store);
    assert_eq!(find(&queued, &refused(ella())), Some(1));
    assert_eq!(find(&queued, &not_served(1)), None);
    raise(&mut store, &faulted("notes"));
    assert_eq!(find(&all(&mut store), &refused(ella())), None);
}

/// With no room, an alert to the instance admin is dropped and the loss is counted; one about
/// security takes the place of the oldest that is not.
#[test]
fn a_full_queue_drops_no_alert_silently() {
    let dropped = Alert::from(InstanceAdminAlert::AlertsDropped);
    let mut store = filled("alerts-full", not_served);
    raise(&mut store, &faulted("tasks"));
    raise(&mut store, &faulted("notes"));
    let queued = all(&mut store);
    assert_eq!(find(&queued, &faulted("tasks")), None);
    assert_eq!(find(&queued, &not_served(0)), Some(1), "the first stay");
    assert_eq!(find(&queued, &dropped), Some(2));

    raise(&mut store, &not_served(0));
    assert_eq!(find(&all(&mut store), &not_served(0)), Some(2), "counted");

    raise(&mut store, &refused(ella()));
    let queued = all(&mut store);
    assert_eq!(find(&queued, &refused(ella())), Some(1));
    assert_eq!(find(&queued, &not_served(0)), None);
    assert_eq!(find(&queued, &dropped), Some(4), "both its occurrences");

    within(&mut store, |tables| {
        queue::raise(tables, &faulted("tasks"), 5, noon())
    });
    assert_eq!(find(&all(&mut store), &dropped), Some(9), "all of them");
}

/// Alerts about security leave for nothing but their own delivery, whatever their number.
#[test]
fn a_queue_full_of_security_alerts_loses_none() {
    let mut store = filled("alerts-security", |number| refused(member(number)));
    raise(&mut store, &refused(ella()));
    raise(&mut store, &faulted("tasks"));
    let queued = all(&mut store);
    for number in 0..ALERT_QUEUE_MAX {
        assert_eq!(find(&queued, &refused(member(number))), Some(1));
    }
    assert_eq!(find(&queued, &refused(ella())), Some(1), "beyond the bound");
    assert_eq!(find(&queued, &faulted("tasks")), None);
    assert_eq!(
        find(&queued, &InstanceAdminAlert::AlertsDropped.into()),
        Some(1)
    );
}

/// Review of Story 8.1, L-7: an alert whose cause is over stays, and says so until it is raised again.
#[test]
fn an_alert_whose_cause_is_over_says_so() {
    let (_, mut store) = new_store("alerts-over");
    let at = |number| UtcMillis::from_millis(noon().as_millis() + number).expect("a time");
    let to_admin = |not_after| InstanceAdminAlert::CertificateExpiring { not_after }.into();
    let to_adults = |not_after| AdultsAlert::CertificateExpiring { not_after }.into();
    let missing = InstanceAdminAlert::GatewaySocketMissing.into();
    let old: [Alert; 2] = [to_admin(at(1)), to_adults(at(1))];
    let new: Alert = to_admin(at(2));
    for alert in old.iter().chain([&new, &missing]) {
        raise(&mut store, alert);
    }
    let over = |store: &mut CoreStore| -> Vec<Alert> {
        let over = all(store).into_iter().filter(|one| one.over_at.is_some());
        over.map(|one| one.alert).collect()
    };
    let end = |store: &mut CoreStore, what| {
        within(store, |tables| queue::end(tables, what, noon()));
    };
    assert!(over(&mut store).is_empty());
    end(&mut store, Over::Certificates { before: at(2) });
    assert_eq!(over(&mut store), old);
    end(&mut store, Over::GatewaySocketMissing);
    assert_eq!(over(&mut store).last(), Some(&missing));
    raise(&mut store, &missing);
    assert_eq!(over(&mut store), old);
    assert_eq!(all(&mut store).len(), 4);
}

/// Story 11.1, AC7: the end of a broken chain is told to both audiences, and is not that of the checks that fail.
#[test]
fn a_broken_chain_and_one_that_is_not_checked_end_apart() {
    let (_, mut store) = new_store("alerts-chain-over");
    let unchecked: Alert = InstanceAdminAlert::AuditChainUnchecked.into();
    let broken = [
        InstanceAdminAlert::AuditChainBroken.into(),
        AdultsAlert::AuditChainBroken.into(),
    ];
    for alert in broken.iter().chain([&unchecked]) {
        raise(&mut store, alert);
    }
    let mut ended = |what| -> Vec<Alert> {
        within(&mut store, |tables| queue::end(tables, what, noon()));
        let over = all(&mut store).into_iter();
        let over = over.filter(|one| one.over_at.is_some());
        over.map(|one| one.alert).collect()
    };
    assert_eq!(ended(Over::AuditChainBroken), broken);
    assert_eq!(ended(Over::AuditChainUnchecked).last(), Some(&unchecked));
}

/// What is over waits for `core.db` as an alert does.
#[test]
fn what_is_over_waits_until_it_is_stored() {
    let alerts = Alerts::default();
    let (missing, renewed) = (
        Over::GatewaySocketMissing,
        Over::Certificates { before: noon() },
    );
    alerts.end(missing);
    alerts.end(missing);
    assert!(alerts.is_waiting());
    let given = |ended_meanwhile: &[Over], result: Result<(), ()>| {
        let mut given = Vec::new();
        let stored = alerts.drain(|_, over| {
            given = over.to_vec();
            ended_meanwhile.iter().for_each(|one| alerts.end(*one));
            result
        });
        assert_eq!(stored, result);
        given
    };
    assert_eq!(given(&[renewed], Err(())), [missing]);
    // One that ends again while the last end of it is stored may be of an alert raised in between.
    assert_eq!(given(&[missing], Ok(())), [renewed, missing]);
    assert_eq!(given(&[], Ok(())), [missing]);
    assert!(!alerts.is_waiting());
}

/// Review of Story 8.1, L-11: whether an alert is over is what was said last of it, whatever `core.db` had by then.
#[test]
fn what_was_said_last_of_an_alert_holds() {
    let (_, mut store) = new_store("alerts-said-last");
    let alerts = Alerts::default();
    let at = |number| UtcMillis::from_millis(noon().as_millis() + number).expect("a time");
    let missing: Alert = InstanceAdminAlert::GatewaySocketMissing.into();
    let write = |store: &mut CoreStore| -> Vec<(Alert, bool)> {
        within(store, |tables| {
            alerts.drain(|waiting, over| queue::take(tables, waiting, over, noon()))
        });
        let all = all(store).into_iter();
        all.map(|one| (one.alert, one.over_at.is_some())).collect()
    };
    // Neither is stored yet, then both are.
    for _ in 0..2 {
        alerts.end(Over::GatewaySocketMissing);
        alerts.raise(missing.clone());
        assert_eq!(write(&mut store), [(missing.clone(), false)]);
        alerts.raise(missing.clone());
        alerts.end(Over::GatewaySocketMissing);
        assert_eq!(write(&mut store), [(missing.clone(), true)]);
    }
    // The end of the old certificates holds beside a new one raised after it, and one raised again.
    let certificate = |number| -> Alert {
        let not_after = at(number);
        InstanceAdminAlert::CertificateExpiring { not_after }.into()
    };
    alerts.raise(certificate(2));
    alerts.raise(certificate(1));
    alerts.end(Over::Certificates { before: at(3) });
    alerts.raise(certificate(2));
    let expected = [
        (missing, true),
        (certificate(2), false),
        (certificate(1), true),
    ];
    assert_eq!(write(&mut store), expected);
}

/// AC5: what cannot be written waits, in order, and is in the log from the start.
#[test]
fn an_alert_that_cannot_be_written_waits() {
    let alerts = Alerts::default();
    alerts.raise(faulted("tasks"));
    alerts.raise(refused(ella()));
    let failed: Result<(), &str> = alerts.drain(|_, _| Err("the disk is full"));
    failed.expect_err("not stored");
    let expected = [faulted("tasks"), refused(ella())];
    let lines = crate::log::captured::lines();
    for alert in &expected {
        assert!(lines.iter().any(|line| line.contains(&alert.to_string())));
    }
    let stored: Result<Vec<Alert>, ()> = alerts.drain(|waiting, _| {
        alerts.raise(faulted("notes"));
        alerts.raise(refused(ella()));
        Ok(waiting.iter().map(|one| one.alert.clone()).collect())
    });
    assert_eq!(stored.expect("stored"), expected);
    assert_eq!(
        counted(&alerts),
        [(refused(ella()), 1), (faulted("notes"), 1)],
        "raised meanwhile"
    );
}

/// What `alerts` would hand to the queue next.
fn counted(alerts: &Alerts) -> Vec<(Alert, u32)> {
    let mut counted = Vec::new();
    let kept: Result<(), ()> = alerts.drain(|waiting, _| {
        counted = waiting
            .iter()
            .map(|one| (one.alert.clone(), one.times))
            .collect();
        Err(())
    });
    kept.expect_err("they go on waiting");
    counted
}

/// Review M4 and L6: what waits is counted and bounded as the queue is, what the bound refuses is
/// told, no alert about security is refused, and a commit takes a bounded number of them.
#[test]
fn what_waits_is_counted_bounded_and_written_in_batches() {
    let alerts = Alerts::default();
    let max = usize::try_from(ALERT_QUEUE_MAX).expect("in range");
    for number in 0..ALERT_QUEUE_MAX {
        alerts.raise(not_served(number));
    }
    for number in 0..3 {
        alerts.raise(not_served(ALERT_QUEUE_MAX + number));
    }
    alerts.raise(not_served(1));
    assert_eq!(alerts.raised().len(), max);
    assert!(
        crate::log::captured::lines()
            .iter()
            .any(|line| line.contains("in this log only"))
    );
    alerts.raise(refused(ella()));
    alerts.raise(refused(ella()));
    alerts.raise(refused(noe()));
    assert_eq!(alerts.raised()[max..], [refused(ella()), refused(noe())]);

    let mut told: Vec<(Alert, u32)> = Vec::new();
    let mut commits = 0;
    while alerts.is_waiting() {
        let batch = counted(&alerts);
        assert!(batch.len() < max / 5, "{}", batch.len());
        let stored: Result<(), ()> = alerts.drain(|_, _| Ok(()));
        stored.expect("stored");
        told.extend(batch);
        commits += 1;
    }
    assert!(commits > 5);
    let times = |alert: &Alert| -> u32 {
        told.iter()
            .filter(|(one, _)| one == alert)
            .map(|(_, times)| times)
            .sum()
    };
    assert_eq!(times(&not_served(1)), 2);
    assert_eq!(times(&refused(ella())), 2);
    assert_eq!(times(&refused(noe())), 1);
    assert_eq!(times(&InstanceAdminAlert::AlertsDropped.into()), 3);
    assert_eq!(times(&not_served(ALERT_QUEUE_MAX)), 0);
}
