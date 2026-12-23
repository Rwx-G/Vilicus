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

fn faulted(module: &'static str) -> Alert {
    InstanceAdminAlert::ModuleFaulted {
        module: ModuleName::from_static(module),
        partition: Partition::Household,
        fault: Fault::Panicked,
    }
    .into()
}

fn refused(member: Id) -> Alert {
    AdultsAlert::MemberKeyRefused {
        member,
        check: MemberKeyCheck::Commitment,
    }
    .into()
}

/// One alert of each kind at least, and every shape its parameters take.
fn samples() -> Vec<Alert> {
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
        }
        .into(),
        AdultsAlert::SuspensionAcknowledged {
            by: Acknowledger::InstanceAdmin,
        }
        .into(),
        AdultsAlert::WrappersMissing.into(),
        AdultsAlert::WrappersUnchecked.into(),
        AdultsAlert::WrapperWriteMissing.into(),
        AdultsAlert::CoreDbBehind.into(),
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
        InstanceAdminAlert::AlertsDropped.into(),
    ];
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
fn what_every_adult_is_told_is_about_security() {
    for alert in samples() {
        let told_to_adults = alert.audience() == AlertAudience::EveryAdult;
        let counts_losses = alert == InstanceAdminAlert::AlertsDropped.into();
        assert_eq!(alert.is_security(), told_to_adults || counts_losses);
    }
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

fn new_store(label: &str) -> (std::path::PathBuf, CoreStore) {
    let directory = scratch_dir(label);
    let zone = TimeZoneName::parse("UTC").expect("a name");
    let store = create_core(&directory, &KEY, seal(), &zone, None, noon()).expect("created");
    (directory, store)
}

fn within<T>(
    store: &mut CoreStore,
    work: impl FnOnce(&CoreTables<'_>) -> vilicus_storage::Result<T>,
) -> T {
    store.transaction(work).expect("committed")
}

fn raise(store: &mut CoreStore, alert: &Alert) {
    within(store, |tables| queue::raise(tables, alert, noon()));
}

fn all(store: &mut CoreStore) -> Vec<QueuedAlert> {
    within(store, queue::all)
}

fn deliver(store: &mut CoreStore, id: AlertId, recipient: AlertRecipient) {
    within(store, |tables| {
        queue::address(tables, id, &[recipient], noon())?.expect("addressed");
        queue::begin(tables, id, recipient, noon())?.expect("begun");
        queue::finish(tables, id, recipient, AttemptOutcome::Delivered, noon())
    })
    .expect("delivered");
}

const ADMIN: AlertRecipient = AlertRecipient::InstanceAdmin;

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
        queue::raise(tables, &short_of(4), later)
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
    raise(&mut store, &short_of(4));
    let queued = all(&mut store);
    assert_eq!(queued.len(), 4, "a new occurrence, after a delivery");
    assert_eq!(queued[3].times, 1);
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
fn member(number: u64) -> Id {
    let mut random = [0; 10];
    random[2..].copy_from_slice(&number.to_be_bytes());
    Id::new_v7(noon(), random).expect("an id")
}

/// An alert to the instance admin about its own file.
fn not_served(number: u64) -> Alert {
    InstanceAdminAlert::FileNotServed {
        module: tasks(),
        partition: Partition::Member(member(number)),
    }
    .into()
}

fn filled(label: &str, alert: impl Fn(u64) -> Alert) -> CoreStore {
    let (_, mut store) = new_store(label);
    within(&mut store, |tables| {
        (0..ALERT_QUEUE_MAX).try_for_each(|number| queue::raise(tables, &alert(number), noon()))
    });
    store
}

fn find(queued: &[QueuedAlert], alert: &Alert) -> Option<u32> {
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

    raise(&mut store, &not_served(7));
    assert_eq!(find(&all(&mut store), &not_served(7)), Some(2), "counted");

    raise(&mut store, &refused(ella()));
    let queued = all(&mut store);
    assert_eq!(find(&queued, &refused(ella())), Some(1));
    assert_eq!(find(&queued, &not_served(0)), None);
    assert_eq!(find(&queued, &dropped), Some(3));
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

    // Once it is being sent to somebody, its next occurrences are counted on it as well.
    let id = queued
        .iter()
        .find(|queued| queued.alert == refused(ella()))
        .expect("queued")
        .id;
    let one = AlertRecipient::Member(noe());
    within(&mut store, |tables| {
        queue::address(tables, id, &[one], noon())?.expect("addressed");
        queue::begin(tables, id, one, noon())
    })
    .expect("begun");
    let before = queued.len();
    raise(&mut store, &refused(ella()));
    let queued = all(&mut store);
    assert_eq!(queued.len(), before);
    assert_eq!(find(&queued, &refused(ella())), Some(2));
}

/// AC5: what cannot be written waits, in order, and is in the log from the start.
#[test]
fn an_alert_that_cannot_be_written_waits() {
    let alerts = Alerts::default();
    alerts.raise(faulted("tasks"));
    alerts.raise(refused(ella()));
    let failed: Result<(), &str> = alerts.drain(|_| Err("the disk is full"));
    failed.expect_err("not stored");
    let expected = [faulted("tasks"), refused(ella())];
    let lines = crate::log::captured::lines();
    for alert in &expected {
        assert!(lines.iter().any(|line| line.contains(&alert.to_string())));
    }
    let stored: Result<Vec<Alert>, ()> = alerts.drain(|waiting| {
        alerts.raise(faulted("notes"));
        Ok(waiting.to_vec())
    });
    assert_eq!(stored.expect("stored"), expected);
    assert_eq!(alerts.raised(), [faulted("notes")], "raised meanwhile");
}

/// What waits is bounded too, and an alert about security is not what the bound refuses.
#[test]
fn what_waits_is_bounded_but_for_security() {
    let alerts = Alerts::default();
    let max = usize::try_from(ALERT_QUEUE_MAX).expect("in range");
    for _ in 0..max + 3 {
        alerts.raise(faulted("tasks"));
    }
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
}
