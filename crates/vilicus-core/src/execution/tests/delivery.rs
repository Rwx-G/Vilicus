//! Story 10.3, AC7 to AC9: the events of an open partition, whatever becomes of their consumer.
//! `postman` has what waits for how long, and the testbed the consumer that ends the process.

use vilicus_storage::{DeliveryRow, DeliveryState};
use vilicus_types::EVENT_DELIVERY_ATTEMPTS;

use super::super::postman::{Pauses, Postman};
use super::*;
use crate::record::tests::raw_connection;

const PAST_THE_BUDGET: Duration = Duration::from_millis(HANDLER_TIME_BUDGET.as_millis() as u64 + 1);

/// The consumer of `tasks`, as the file that emits the event names it.
const REACT: &str = "tasks.react";

impl Instance {
    /// The alerts raised so far, but those of an opening that had the file of one module alone.
    fn faults(&self) -> Vec<Alert> {
        let is_of_an_opening = |alert: &Alert| {
            matches!(
                alert,
                Alert::InstanceAdmin(InstanceAdminAlert::FileNotServed { .. })
            )
        };
        let mut raised = self.raised();
        raised.retain(|alert| !is_of_an_opening(alert));
        raised
    }

    /// Has a member announce `title`, as the pipeline does it.
    fn announce(&self, writers: &Arc<PartitionWriters>, title: &str) {
        self.call_notes(writers, "announce", title);
    }

    fn call_notes(&self, writers: &Arc<PartitionWriters>, tool: &'static str, title: &str) {
        let job = asked_call(self.execution.handlers(), tool, title);
        let (notes, asked) = (name("notes"), (own_action(), invocation()));
        let acting = self
            .execution
            .act(ActionTimer::start(), writers, &notes, asked, job);
        let done = self
            .runtime
            .block_on(async { timeout_in(LONG, acting).await });
        assert!(matches!(done, Some(Ok(_))), "{done:?}");
    }

    fn titles(&self, writers: &PartitionWriters, module: &'static str) -> Vec<String> {
        self.runtime.block_on(titles(writers, module))
    }

    /// Waits until `tasks` has `expected`, which are the events that its consumer took.
    fn wait_for_tasks(&self, writers: &PartitionWriters, expected: &[&str]) {
        until(|| self.titles(writers, "tasks") == expected);
    }

    /// How many rows of the outbox of `notes` wait.
    fn pending(&self, writers: &PartitionWriters) -> usize {
        let writer = writers.writer(&name("notes")).expect("open");
        let read = writer.run(|file| file.handle.pending_outbox(0, 9).expect("read").len());
        self.runtime.block_on(read).expect("ran").value
    }

    /// How the delivery of each event of the outbox stands, in their order.
    fn deliveries(&self, writers: &PartitionWriters) -> Vec<Option<DeliveryRow>> {
        let writer = writers.writer(&name("notes")).expect("open");
        let read = writer.run(|file| {
            let events = file.handle.outbox_events().expect("read").into_iter();
            let of = |event: vilicus_storage::EventRow| file.handle.delivery(event.id, REACT);
            events.map(|event| of(event).expect("read")).collect()
        });
        self.runtime.block_on(read).expect("ran").value
    }

    /// The state and the attempts of the one event there is.
    fn delivery(&self, writers: &PartitionWriters) -> Option<(DeliveryState, u32)> {
        let deliveries = self.deliveries(writers);
        assert_eq!(deliveries.len(), 1);
        let row = deliveries.into_iter().next().flatten();
        row.map(|row| (row.state, row.attempts))
    }

    fn time_out_the_consumer(&self) {
        self.clock.advance(PAST_THE_BUDGET);
        self.execution.expire_overdue();
    }

    /// The Core starts again on the same files: a module that was faulted is not any more.
    fn restarted(self) -> Self {
        let files = self.files.clone();
        drop(self);
        Self::on_cores(4, files)
    }

    /// Records that `attempts` to deliver the event of `title` began, the last of which the process ended in, in the
    /// partition, which is closed again.
    fn leave_an_interrupted_event(&self, title: &str, attempts: u32) {
        self.leave_an_event(title);
        let writers = self.open_the_emitter();
        let writer = writers.writer(&name("notes")).expect("open");
        let begin = writer.run(move |file| {
            let events = file.handle.outbox_events().expect("read");
            for _ in 0..attempts {
                let begun = file.handle.start_delivery(
                    events[0].id,
                    REACT,
                    noon(),
                    EVENT_DELIVERY_ATTEMPTS,
                );
                assert!(begun.expect("begun").1);
            }
        });
        self.runtime.block_on(begin).expect("ran");
        assert!(self.close(LONG).ended);
    }

    fn dead_letters(&self) -> usize {
        let is_one = |alert: &Alert| {
            matches!(
                alert,
                Alert::InstanceAdmin(InstanceAdminAlert::DeadLetter { .. })
            )
        };
        self.raised().iter().filter(|alert| is_one(alert)).count()
    }
}

/// AC7: nothing but the commit is waited for, and the consumer runs on the writer of its own module: while that is
/// taken, the source file goes on.
#[test]
fn an_event_is_delivered_after_its_commit() {
    let instance = Instance::new("delivered-at-once");
    let (writers, _) = instance.open();
    let (started, open) = gate("before the events");
    let blocking = instance.act(&writers, "block", "before the events");
    let blocking = instance.runtime.spawn(blocking);
    started.recv_timeout(LONG).expect("the handler runs");
    for title in ["first", "second"] {
        instance.announce(&writers, title);
    }
    assert_eq!(instance.titles(&writers, "notes"), ["first", "second"]);
    open.send(()).expect("the handler waits");
    let blocking = instance.runtime.block_on(blocking).expect("joined");
    blocking.expect("done");
    instance.wait_for_tasks(&writers, &["before the events", "first", "second"]);
    let entries = instance.writer.wait_for(5);
    let reactions = entries.iter().filter(|entry| {
        entry.action.as_str() == "tasks.react" && entry.principal == Principal::Event
    });
    assert_eq!(reactions.count(), 2, "{entries:?}");
}

/// AC8: the other files serve, and the other partitions open. Past its budget the module of the consumer is faulted, and
/// that one alone; what the consumer does once it returns is not kept.
#[test]
fn a_consumer_that_never_returns_takes_its_module_alone() {
    let directory = scratch_dir("stuck-consumer");
    // One permit: the consumer holds none.
    let instance = Instance::on_cores(2, new_files(&directory, Partition::Household));
    assert_eq!(instance.execution.pool().size(), permits(1));
    let (writers, gate) = instance.open_with_a_waiting_consumer("never returns");
    instance.announce(&writers, "another");
    let files = new_files(&directory, Partition::Member(ella()));
    let other = instance.execution.open_partition(opening(&files));
    let other = other.expect("begun").finished();
    let other = instance
        .runtime
        .block_on(async { timeout_in(LONG, other).await });
    other.expect("not delayed").expect("opened");

    instance.execution.expire_overdue();
    assert_eq!(instance.faults(), []);
    instance.time_out_the_consumer();
    let registry = instance.execution.handlers().registry();
    let module = registry.module(&name("tasks")).expect("registered");
    let stuck = Alert::from(InstanceAdminAlert::ConsumerStuck {
        module: name("tasks"),
        partition: Partition::Household,
        consumer: DeclaredName::consumer(module, &CONSUMERS[0]),
    });
    let faulted = Alert::from(InstanceAdminAlert::ModuleFaulted {
        module: name("tasks"),
        partition: Partition::Household,
        fault: Fault::TimeBudget,
    });
    until(|| instance.faults().contains(&stuck) && instance.faults().contains(&faulted));
    assert_eq!(instance.faults().len(), 2, "{:?}", instance.faults());
    assert_eq!(instance.state("tasks"), AvailabilityState::Faulted);
    assert_eq!(instance.state("notes"), AvailabilityState::Ready);
    let of_other = instance
        .execution
        .states()
        .state(&name("tasks"), Partition::Member(ella()));
    assert_eq!(of_other, AvailabilityState::Ready);
    instance.announce(&writers, "a third");
    let deliveries = instance.deliveries(&writers);
    let first = deliveries[0].as_ref().expect("tried");
    assert_eq!((first.state, first.attempts), (DeliveryState::Failing, 1));

    gate.send(()).expect("the consumer waits");
    assert!(instance.close(LONG).ended);
    let instance = instance.restarted();
    let (writers, _) = instance.open();
    // Each once: what it did past its budget was rolled back, and the event came to it again.
    instance.wait_for_tasks(&writers, &["never returns", "another", "a third"]);
}

/// AC8: a module that is asked for something by the delivery of another one, and whose thread is held, takes the file of
/// the other with it neither past its fault nor past the end of the partition: that one opens again.
#[test]
fn a_file_waits_for_no_answer_of_a_module_that_hangs() {
    for (label, is_faulted) in [("faulted", true), ("closed", false)] {
        let instance = Instance::new(&format!("link-to-a-hanging-module-{label}"));
        let (writers, _) = instance.open();
        let title = format!("holds its thread until {label}");
        let (started, gate) = gate(&title);
        let blocking = instance.act(&writers, "block", &title);
        let blocking = instance.runtime.spawn(blocking);
        started.recv_timeout(LONG).expect("the handler runs");
        instance.call_notes(&writers, "link", "linked");
        // It is asked whether it has the record of the link.
        until(|| writers.writer(&name("tasks")).expect("open").waiting() > 0);
        if is_faulted {
            instance.time_out_the_consumer();
            until(|| instance.state("tasks") == AvailabilityState::Faulted);
        }
        let report = instance.close(Duration::from_millis(1));
        let hangs = |(module, file): &(ModuleName, ClosedFile)| {
            *module == name("tasks") && matches!(file, ClosedFile::Abandoned)
        };
        assert!(report.files.iter().any(hangs), "{report:?}");
        until(|| {
            let begun = instance
                .execution
                .open_partition(opening(&instance.files[1..]));
            let begun = begun.expect("begun").finished();
            let (_, report) = instance.runtime.block_on(begun).expect("opened");
            let is_served = |(module, file): &(ModuleName, FileOutcome)| {
                *module == name("notes") && matches!(file, FileOutcome::Ready)
            };
            let serves = report.files.iter().any(is_served);
            if !serves {
                instance.close(LONG);
            }
            serves
        });
        gate.send(()).expect("the handler waits");
        let _ = instance.runtime.block_on(blocking).expect("joined");
    }
}

/// A file that cannot be read holds up what is for it, and not the rest of the outbox.
#[test]
fn a_damaged_file_holds_up_nothing_but_what_is_for_it() {
    let instance = Instance::new("damaged-target");
    let (writers, _) = instance.open();
    let damaged = raw_connection(&instance.files[0].file).execute_batch("DROP TABLE tasks");
    damaged.expect("damaged");
    instance.call_notes(&writers, "link", "linked");
    instance.announce(&writers, "comes after it");
    until(|| instance.delivery(&writers) == Some((DeliveryState::Failing, 1)));
    assert_eq!(instance.pending(&writers), 2);
}

/// The instance admin is told of a module that is out of use, also when whoever called it left before it panicked.
#[test]
fn a_fault_raises_its_alert_when_nobody_waits_for_the_call() {
    const TITLE: &str = "panics once its caller left";
    let instance = Instance::new("fault-without-a-caller");
    let (writers, _) = instance.open();
    let (started, gate) = gate(TITLE);
    let acting = instance.act(&writers, "crash", TITLE);
    let acting = instance.runtime.spawn(acting);
    started.recv_timeout(LONG).expect("the handler runs");
    acting.abort();
    assert!(instance.runtime.block_on(acting).is_err());
    gate.send(()).expect("the handler waits");
    let faulted = Alert::from(InstanceAdminAlert::ModuleFaulted {
        module: name("tasks"),
        partition: Partition::Household,
        fault: Fault::Panicked,
    });
    until(|| instance.faults() == std::slice::from_ref(&faulted));
}

/// AC8: the consumer of a member reads a file of the household, which closes and opens again meanwhile.
#[test]
fn a_household_file_opens_again_beside_a_consumer_that_reads_it() {
    let directory = scratch_dir("household-beside-a-reader");
    let instance = Instance::on_cores(2, new_files(&directory, Partition::Household));
    instance.open();
    let own = Instance {
        files: new_files(&directory, Partition::Member(ella())),
        ..instance
    };
    own.leave_an_event("reads the household");
    let (started, gate) = gate("reads the household");
    let household = new_paths_of(&directory);
    let begun = own.execution.open_partition(PartitionOpening {
        household: household.clone(),
        ..opening(&own.files)
    });
    let begun = begun.expect("begun").finished();
    own.runtime.block_on(begun).expect("opened");
    started.recv_timeout(LONG).expect("the consumer runs");

    let closing = own
        .execution
        .close_partition(Partition::Household, LONG)
        .finished();
    assert!(own.runtime.block_on(closing).ended);
    let again = own.execution.open_partition(opening(&household));
    let again = again.expect("begun").finished();
    let (writers, report) = own.runtime.block_on(again).expect("opened");
    for (module, outcome) in &report.files {
        assert!(
            matches!(outcome, FileOutcome::Ready),
            "{module}: {outcome:?}"
        );
    }
    let acting = own.act(&writers, "add", "served again");
    own.runtime.block_on(acting).expect("done");
    assert_eq!(own.titles(&writers, "tasks"), ["served again"]);
    gate.send(()).expect("the consumer still waits");
}

/// The files of the household in `directory`, which are there.
fn new_paths_of(directory: &Path) -> Vec<ScopeFile> {
    ["tasks", "notes"]
        .map(|module| ScopeFile {
            file: ModuleFile::new(directory, name(module), Partition::Household),
            key: Arc::new(KEY),
        })
        .to_vec()
}

/// AC9: the attempt is there before the consumer runs, so one that ends the process counts.
#[test]
fn an_attempt_is_recorded_before_the_consumer_runs() {
    let instance = Instance::new("recorded-before");
    let (writers, gate) = instance.open_with_a_waiting_consumer("recorded before");
    let begun = instance.delivery(&writers);
    assert_eq!(begun, Some((DeliveryState::Started, 1)));
    gate.send(()).expect("the consumer waits");
    let done = Some((DeliveryState::Delivered, 1));
    until(|| instance.delivery(&writers) == done);
}

/// AC9: a consumer that never returns is given the event as often as it may, then no more, and the next event goes on.
#[test]
fn an_event_whose_consumer_never_returns_becomes_a_dead_letter() {
    const TITLE: &str = "never returns at all";
    let mut instance = Instance::new("never-returns-dead-letter");
    instance.leave_an_event(TITLE);
    for attempt in 1..=EVENT_DELIVERY_ATTEMPTS {
        let (started, gate) = gate(TITLE);
        let (writers, _) = instance.open();
        started.recv_timeout(LONG).expect("the consumer runs");
        instance.time_out_the_consumer();
        let is_counted = |state| instance.delivery(&writers) == Some((state, attempt));
        let is_last = attempt == EVENT_DELIVERY_ATTEMPTS;
        until(|| {
            is_counted(if is_last {
                DeliveryState::DeadLetter
            } else {
                DeliveryState::Failing
            })
        });
        until(|| instance.dead_letters() == usize::from(is_last));
        gate.send(()).expect("the consumer waits");
        assert!(instance.close(LONG).ended);
        instance = instance.restarted();
    }
    // With no gate it would return, and is not asked.
    let (writers, _) = instance.open();
    instance.announce(&writers, "the next one");
    instance.wait_for_tasks(&writers, &["the next one"]);
}

/// AC9: a process that ended in an attempt has counted it. The event is delivered while there is one left.
#[test]
fn an_event_the_process_ended_in_is_delivered_while_an_attempt_is_left() {
    let instance = Instance::new("interrupted");
    instance.leave_an_interrupted_event("interrupted", EVENT_DELIVERY_ATTEMPTS - 1);
    let (writers, _) = instance.open();
    instance.wait_for_tasks(&writers, &["interrupted"]);
    let done = Some((DeliveryState::Delivered, EVENT_DELIVERY_ATTEMPTS));
    until(|| instance.delivery(&writers) == done);
    assert_eq!(instance.dead_letters(), 0);
}

/// AC9: with none left it is a dead letter with its alert, the consumer does not run, and the next event goes on.
#[test]
fn an_event_every_attempt_of_which_ended_the_process_is_a_dead_letter() {
    let instance = Instance::new("interrupted-each-time");
    instance.leave_an_interrupted_event("ends the process", EVENT_DELIVERY_ATTEMPTS);
    let (writers, _) = instance.open();
    until(|| instance.dead_letters() == 1);
    assert_eq!(
        instance.delivery(&writers),
        Some((DeliveryState::DeadLetter, EVENT_DELIVERY_ATTEMPTS))
    );
    instance.announce(&writers, "the next one");
    instance.wait_for_tasks(&writers, &["the next one"]);
}

/// The last attempt was committed and the process ended before the source file had it: it is delivered, not given up.
#[test]
fn an_event_that_its_consumer_took_in_the_last_attempt_is_delivered() {
    let instance = Instance::new("interrupted-after-commit");
    instance.leave_an_interrupted_event("took it", EVENT_DELIVERY_ATTEMPTS);
    let writers = instance.open_the_emitter();
    let writer = writers.writer(&name("notes")).expect("open");
    let event = writer.run(|file| file.handle.outbox_events().expect("read").remove(0));
    let event = instance.runtime.block_on(event).expect("ran").value;
    assert!(instance.close(LONG).ended);
    // The file of the consumer alone.
    let begun = instance
        .execution
        .open_partition(opening(&instance.files[..1]));
    let begun = begun.expect("begun").finished();
    let (writers, _) = instance.runtime.block_on(begun).expect("opened");
    let registry = instance.execution.handlers().registry();
    let [consumer, emitter] = ["tasks", "notes"].map(|one| registry.module(&name(one)));
    let (consumer, emitter) = (consumer.expect("one"), emitter.expect("one"));
    let mut code = instance.execution.handlers();
    let writer = writers.writer(&name("tasks")).expect("open");
    let consumed = writer.run(move |file| {
        let mut attempting = crate::bus::Attempting {
            emitter,
            boundary: &file.boundary,
            stamper: &mut UniqueIds,
            alerts: &mut Vec::new(),
        };
        let attempt = attempting.consume(file.handle, consumer, &CONSUMERS[0], &event, &mut code);
        matches!(attempt, crate::bus::Attempt::Done(_))
    });
    assert!(instance.runtime.block_on(consumed).expect("ran").value);
    assert!(instance.close(LONG).ended);
    let (writers, _) = instance.open();
    let done = Some((DeliveryState::Delivered, EVENT_DELIVERY_ATTEMPTS));
    until(|| instance.delivery(&writers) == done);
    assert_eq!(instance.titles(&writers, "tasks"), ["took it"]);
    assert_eq!(instance.dead_letters(), 0);
}

/// AC9: an orderly stop is no failure of the consumer, however often it comes, and whatever the consumer says then.
#[test]
fn a_partition_that_closes_during_a_delivery_counts_no_attempt() {
    const TITLE: &str = "is refused once it closes";
    let instance = Instance::new("closed-meanwhile");
    instance.leave_an_event(TITLE);
    for _ in 0..=EVENT_DELIVERY_ATTEMPTS {
        let (started, gate) = gate(TITLE);
        instance.open();
        started.recv_timeout(LONG).expect("the consumer runs");
        let closing = instance
            .execution
            .close_partition(instance.partition(), LONG);
        gate.send(()).expect("the consumer waits");
        assert!(instance.runtime.block_on(closing.finished()).ended);
        let writers = instance.open_the_emitter();
        assert_eq!(instance.delivery(&writers), None);
        assert!(instance.close(LONG).ended);
    }
    assert_eq!(instance.dead_letters(), 0);
}

/// What a consumer did as its partition closed is kept, and comes once.
#[test]
fn a_consumer_that_ends_as_its_partition_closes_has_its_effect_once() {
    let instance = Instance::new("ended-as-it-closed");
    let (_, gate) = instance.open_with_a_waiting_consumer("ends as it closes");
    let closing = instance
        .execution
        .close_partition(instance.partition(), LONG);
    gate.send(()).expect("the consumer waits");
    assert!(instance.runtime.block_on(closing.finished()).ended);
    let (writers, _) = instance.open();
    let is_done = |delivery: Option<(DeliveryState, u32)>| {
        delivery.is_some_and(|(state, _)| state == DeliveryState::Delivered)
    };
    until(|| is_done(instance.delivery(&writers)));
    assert_eq!(instance.titles(&writers, "tasks"), ["ends as it closes"]);
}

/// AC9: an event waits for a file that is not ready as long as it takes, and no attempt counts.
#[test]
fn an_event_whose_consumer_is_not_ready_counts_no_attempt() {
    let instance = Instance::new("not-ready");
    instance.leave_an_event("waits for its file");
    let writers = instance.open_the_emitter();
    instance.play_a_postman(&writers, |instance| {
        // It went over the outbox more often than there are attempts.
        std::thread::sleep(QUICK.not_ready * (EVENT_DELIVERY_ATTEMPTS + 2));
        assert_eq!(instance.delivery(&writers), None);
    });
    assert!(instance.close(LONG).ended);
    let (writers, _) = instance.open();
    instance.wait_for_tasks(&writers, &["waits for its file"]);
}

const QUICK: Pauses = Pauses {
    first: Duration::from_millis(1),
    not_ready: Duration::from_millis(5),
};

impl Instance {
    /// Delivers what `notes` holds with short pauses, beside the postman of the partition, while `meanwhile` runs.
    fn play_a_postman(&self, writers: &Arc<PartitionWriters>, meanwhile: impl FnOnce(&Self)) {
        let (links, stamper) = (Box::new(NoLinks), Box::new(UniqueIds));
        let postmen = Postman::of_each(
            &self.execution.actions(),
            self.execution.handlers(),
            writers,
            self.execution.alerts(),
            links,
            stamper,
            QUICK,
        );
        let postmen = postmen.into_iter().map(|one| self.runtime.spawn(one.run()));
        let postmen: Vec<_> = postmen.collect();
        meanwhile(self);
        for one in postmen {
            one.abort();
            let _ = self.runtime.block_on(one);
        }
    }
}

/// An event that fails is tried again while its partition stays open, until it is a dead letter; the next one goes on.
#[test]
fn a_failed_event_is_tried_again_while_the_partition_is_open() {
    let instance = Instance::new("tried-again");
    instance.leave_an_event("is refused");
    let (writers, _) = instance.open();
    let once = Some((DeliveryState::Failing, 1));
    until(|| instance.delivery(&writers) == once);
    // The partition's own postman waits for its first pause now.
    instance.play_a_postman(&writers, |instance| {
        until(|| instance.dead_letters() == 1);
        let spent = Some((DeliveryState::DeadLetter, EVENT_DELIVERY_ATTEMPTS));
        assert_eq!(instance.delivery(&writers), spent);
        instance.announce(&writers, "the next one");
        instance.wait_for_tasks(&writers, &["the next one"]);
    });
}

/// The alerts of an event delivered in an open partition are raised like any other.
#[test]
fn a_consumer_that_fails_raises_its_alert() {
    let instance = Instance::new("consumer-alert");
    instance.leave_an_event("breaks its consumer");
    let (_, report) = instance.open();
    assert_eq!(report.alerts, []);
    let faulted = Alert::from(InstanceAdminAlert::ModuleFaulted {
        module: name("tasks"),
        partition: Partition::Household,
        fault: Fault::Panicked,
    });
    until(|| instance.faults() == std::slice::from_ref(&faulted));
}
