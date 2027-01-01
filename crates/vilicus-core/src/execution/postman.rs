//! The delivery of the events and link requests that a module file holds, while its partition serves (AD-10, AD-29,
//! D211).
//!
//! Each open file has one [`Postman`]. It goes over the outbox once the partition serves, and again each time a call
//! that left something there committed, and as an event is due to be tried again. For each consumer of an event it takes
//! three steps, each on the thread of the file it is about, since no thread has the files of two modules to write:
//!
//! 1. the source file records that an attempt begins, so that one that ends the process counts;
//! 2. the consumer runs on the writer of its own module's file, as any action does ([`Actions::act`]), with an audit entry;
//! 3. the source file records how that ended.
//!
//! A crash between two of them leaves an attempt that began. The next one finds in the consumer's file whether the
//! consumer had recorded the event, and runs nothing then. An attempt that ended for no reason of the consumer's is given
//! back: its file was not ready, the audit log took nothing, or the partition closed.
//!
//! An event is delivered here only while its delivery is [due](vilicus_storage::DeliveryState::is_due). A dead letter is
//! not, and its replay ([`crate::sockets::admin`]) takes nothing but dead letters: so the delivery's row, which the thread
//! of the source file alone changes, says whose turn it is, and never both.
//!
//! A consumer that does not return holds the thread of its own module's file. Once the main loop found that it ran past
//! its budget, its module is faulted, the attempt has failed, and the events for others go on. What the consumer does
//! after that is rolled back as it returns. Nothing else that is asked of the file of another module is waited for past
//! its fault either, and a file that cannot be read is one that is not ready: what fails one module holds no other up.
//!
//! The pauses between two attempts are counted on the monotonic clock, which no setting of the time changes (D194), and
//! begin anew with each opening of the partition.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::time::{Instant, sleep_until};
use vilicus_module_api::{Consumer, Event, ModuleDeclaration, Records, WriteError};
use vilicus_storage::{EventRow, PendingRow};
use vilicus_types::{AvailabilityState, Id, ModuleName, UtcMillis};

use super::action::{ActionError, Actions, Refusal};
use super::writer::Lease;
use super::{ActionTimer, FileWriter, OpenFile, PartitionWriters, WriterError};
use crate::alert::{Alerts, DeclaredName, InstanceAdminAlert};
use crate::bus::{
    Attempt, Attempting, ConsumerCode, DeliveryError, DeliveryOutcome, Due, FailureCause, Link,
    LinkOutcome, LinkTable, OUTBOX_PAGE, Reaction, Receiver, Source, asked_by, holds, interrupted,
    receiver_name, unconsumed,
};
use crate::handlers::Handlers;
use crate::log;
use crate::record::{CallResult, Stamper};
use crate::sockets::race::{First, first};

/// How long the postman waits before it tries something again. `[ASSUMPTION]`, each.
#[derive(Clone, Copy, Debug)]
pub(super) struct Pauses {
    /// After the first failed attempt of an event; twice as long after each further one.
    pub(super) first: Duration,
    /// For what waits for no failure of a consumer: a file that is not ready, a link table or an audit log that takes
    /// nothing.
    pub(super) not_ready: Duration,
}

impl Pauses {
    pub(super) const CORE: Self = Self {
        first: Duration::from_secs(60),
        not_ready: Duration::from_secs(30),
    };

    /// How long an event waits after `attempts` failed ones.
    fn after(self, attempts: u32) -> Duration {
        let doublings = attempts.saturating_sub(1).min(16);
        self.first.saturating_mul(1 << doublings)
    }
}

/// The time and the ids of every postman of a partition: held for as long as one of them is made, never while a consumer
/// runs.
struct Shared<T: ?Sized>(Arc<Mutex<Box<T>>>);

impl<T: ?Sized> Clone for Shared<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T: ?Sized> Shared<T> {
    fn new(value: Box<T>) -> Self {
        Self(Arc::new(Mutex::new(value)))
    }

    fn with<R>(&self, work: impl FnOnce(&mut T) -> R) -> R {
        work(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl Stamper for Shared<dyn Stamper + Send> {
    fn now(&mut self) -> UtcMillis {
        self.with(|stamper| stamper.now())
    }

    fn id_random(&mut self) -> [u8; 10] {
        self.with(|stamper| stamper.id_random())
    }
}

impl LinkTable for Shared<dyn LinkTable + Send> {
    fn register(&mut self, link: &Link) -> Result<(), vilicus_storage::Error> {
        self.with(|links| links.register(link))
    }
}

/// How far the run of a consumer is, as its thread says.
#[derive(Clone)]
struct Phase(Arc<AtomicU8>);

impl Default for Phase {
    fn default() -> Self {
        Self(Arc::new(AtomicU8::new(Self::QUEUED)))
    }
}

impl Phase {
    /// It waits for its turn on the thread.
    const QUEUED: u8 = 0;
    const RUNNING: u8 = 1;
    /// It returned, and its call was committed or rolled back.
    const ENDED: u8 = 2;

    fn is(&self, phase: u8) -> bool {
        self.0.load(Ordering::SeqCst) == phase
    }

    fn set(&self, phase: u8) {
        self.0.store(phase, Ordering::SeqCst);
    }
}

/// The consumers' code, which says that it runs.
struct Watched {
    code: Handlers,
    phase: Phase,
}

impl ConsumerCode for Watched {
    fn consume(
        &mut self,
        module: &'static ModuleDeclaration,
        consumer: &'static Consumer,
        event: &Event<'_>,
        records: &mut dyn Records,
    ) -> Result<(), WriteError> {
        self.phase.set(Phase::RUNNING);
        self.code.consume(module, consumer, event, records)
    }
}

/// Why a postman does not go on now.
enum Halt {
    /// The partition closes.
    Closed,
    /// The source file took nothing now, or failed.
    Later,
}

impl From<WriterError> for Halt {
    fn from(error: WriterError) -> Self {
        match error {
            WriterError::Closed => Self::Closed,
            WriterError::Busy | WriterError::Panicked => Self::Later,
        }
    }
}

/// What the postman of a file knows of the round it is on.
#[derive(Default)]
struct Round {
    /// The consumers with an earlier event that is not delivered: their later ones wait.
    held_back: HashSet<String>,
    /// When to look at the outbox again.
    next: Option<Instant>,
}

impl Round {
    fn again_at(&mut self, at: Instant) {
        self.next = Some(self.next.map_or(at, |next| next.min(at)));
    }

    fn hold_back(&mut self, consumer: String, until: Instant) {
        self.held_back.insert(consumer);
        self.again_at(until);
    }
}

/// Delivers what the outbox of one open file holds.
pub(super) struct Postman {
    actions: Actions,
    handlers: Handlers,
    writers: Arc<PartitionWriters>,
    emitter: &'static ModuleDeclaration,
    alerts: Arc<Alerts>,
    links: Shared<dyn LinkTable + Send>,
    stamper: Shared<dyn Stamper + Send>,
    pauses: Pauses,
    /// For a consumer, the event that waits for it to be tried again, and until when.
    waiting: HashMap<String, (Id, Instant)>,
}

impl Postman {
    /// A postman for each file of `writers`.
    pub(super) fn of_each(
        actions: &Actions,
        handlers: Handlers,
        writers: &Arc<PartitionWriters>,
        alerts: &Arc<Alerts>,
        links: Box<dyn LinkTable + Send>,
        stamper: Box<dyn Stamper + Send>,
        pauses: Pauses,
    ) -> Vec<Self> {
        let (links, stamper) = (Shared::new(links), Shared::new(stamper));
        let registry = handlers.registry();
        let emitters = writers
            .each()
            .filter_map(|writer| registry.module(writer.file().module()));
        emitters
            .map(|emitter| Self {
                actions: actions.clone(),
                handlers,
                writers: Arc::clone(writers),
                emitter,
                alerts: Arc::clone(alerts),
                links: links.clone(),
                stamper: stamper.clone(),
                pauses,
                waiting: HashMap::new(),
            })
            .collect()
    }

    /// Delivers until the partition closes.
    pub(super) async fn run(mut self) {
        let writers = Arc::clone(&self.writers);
        let name = ModuleName::from_static(self.emitter.name);
        let Some(source) = writers.writer(&name) else {
            return;
        };
        loop {
            let next = match self.go_round(source).await {
                Ok(next) => next,
                Err(Halt::Closed) => return,
                Err(Halt::Later) => Some(Instant::now() + self.pauses.not_ready),
            };
            let due = async {
                match next {
                    Some(at) => sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            let woken = first(source.mail(), due);
            if let First::A(()) = first(writers.closing(), woken).await {
                return;
            }
        }
    }

    /// Goes over the outbox once, in commit order. Returns when to go again if nobody asks for it before.
    async fn go_round(&mut self, source: &FileWriter) -> Result<Option<Instant>, Halt> {
        let mut round = Round::default();
        let mut after = 0;
        loop {
            let page = source
                .run(move |file| file.handle.pending_outbox(after, OUTBOX_PAGE))
                .await?;
            let page = page.value.map_err(|error| self.failed(&error.into()))?;
            let Some(last) = page.last() else {
                return Ok(round.next);
            };
            after = last.seq;
            for row in page {
                self.deliver(source, row, &mut round).await?;
            }
        }
    }

    fn failed(&self, error: &DeliveryError) -> Halt {
        log::line(format_args!(
            "{}, {}: a delivery waits: {error}",
            self.writers.partition(),
            self.emitter.name
        ));
        Halt::Later
    }

    /// Runs `step` on the thread of the source file, and raises what it raises.
    async fn at_source<T: Send + 'static>(
        &self,
        lease: &Lease,
        step: impl FnOnce(&mut Source<'_>) -> Result<T, DeliveryError> + Send + 'static,
    ) -> Result<T, Halt> {
        let (registry, emitter) = (self.handlers.registry(), self.emitter);
        let mut stamper = self.stamper.clone();
        let done = lease.run(move |file| {
            let mut source = Source {
                registry: &registry,
                emitter,
                handle: file.handle,
                stamper: &mut stamper,
                alerts: Vec::new(),
            };
            let done = step(&mut source);
            (done, source.alerts)
        });
        let (done, alerts) = done.await?.value;
        for alert in alerts {
            self.alerts.raise(alert);
        }
        done.map_err(|error| self.failed(&error))
    }

    async fn deliver(
        &mut self,
        source: &FileWriter,
        row: PendingRow,
        round: &mut Round,
    ) -> Result<(), Halt> {
        let receivers = self.handlers.registry().receivers(self.emitter, &row.name);
        let is_held = |receiver: &Receiver| round.held_back.contains(&receiver_name(*receiver));
        if !receivers.is_empty() && receivers.iter().all(is_held) {
            return Ok(());
        }
        let lease = source.lease().ok_or(Halt::Closed)?;
        match self
            .at_source(&lease, move |source| source.due(&row))
            .await?
        {
            Due::Refused(_) => Ok(()),
            Due::Link(link, target) => {
                let name = ModuleName::from_static(target.name);
                let is_there = match self.ready(&name) {
                    Err(_) => None,
                    Ok(writer) => {
                        let holds =
                            move |file: &OpenFile<'_>| holds(file.handle, target, link.target);
                        self.at_target(writer, &name, holds).await
                    }
                };
                let mut links = self.links.clone();
                let outcome = match is_there {
                    None => LinkOutcome::TargetNotReady,
                    Some(true) => {
                        let step = move |source: &mut Source<'_>| {
                            source.register_link(&link, target, &mut links)
                        };
                        self.at_source(&lease, step).await?
                    }
                    Some(false) => {
                        let step =
                            move |source: &mut Source<'_>| source.refuse_link(link.id, target.name);
                        self.at_source(&lease, step).await?
                    }
                };
                match outcome {
                    LinkOutcome::Registered | LinkOutcome::Refused => {}
                    LinkOutcome::TargetNotReady | LinkOutcome::TableUnavailable => {
                        round.again_at(Instant::now() + self.pauses.not_ready);
                    }
                }
                Ok(())
            }
            Due::Event(id, event, due) => {
                let event = event.map(Arc::from);
                let mut is_done = true;
                for receiver in due {
                    is_done &= self
                        .deliver_event(&lease, id, event.as_ref(), receiver, round)
                        .await?;
                }
                if is_done {
                    self.at_source(&lease, move |source| source.close_event(id))
                        .await?;
                }
                Ok(())
            }
        }
    }

    /// Whether `receiver` is done with the event `id` now. If not, its later events wait.
    async fn deliver_event(
        &mut self,
        lease: &Lease,
        id: Id,
        event: Option<&Arc<EventRow>>,
        receiver: Receiver,
        round: &mut Round,
    ) -> Result<bool, Halt> {
        let name = receiver_name(receiver);
        if round.held_back.contains(&name) {
            return Ok(false);
        }
        if let Some((waiting, until)) = self.waiting.get(&name)
            && *waiting == id
            && *until > Instant::now()
        {
            round.hold_back(name, *until);
            return Ok(false);
        }
        let outcome = self.deliver_to(lease, id, event, receiver).await?;
        let pause = match &outcome {
            DeliveryOutcome::Failed { attempts, .. } => self.pauses.after(*attempts),
            _ if outcome.is_final() => {
                self.waiting.remove(&name);
                return Ok(true);
            }
            _ => self.pauses.not_ready,
        };
        let until = Instant::now() + pause;
        self.waiting.insert(name.clone(), (id, until));
        round.hold_back(name, until);
        Ok(false)
    }

    /// The writer of `module`'s file, if it is ready, or the state it is in.
    fn ready(&self, module: &ModuleName) -> Result<&FileWriter, AvailabilityState> {
        match self.actions.states.state(module, self.writers.partition()) {
            AvailabilityState::Ready => self
                .writers
                .writer(module)
                .ok_or(AvailabilityState::Opening),
            state => Err(state),
        }
    }

    /// One attempt to deliver the event `id` to `receiver`, from its beginning to its end in the source file.
    async fn deliver_to(
        &self,
        lease: &Lease,
        id: Id,
        event: Option<&Arc<EventRow>>,
        receiver: Receiver,
    ) -> Result<DeliveryOutcome, Halt> {
        let (module, _) = receiver;
        let writer = match self.ready(&ModuleName::from_static(module.name)) {
            Ok(writer) => writer,
            Err(state) => {
                let emitted = event.map(|event| event.created_at);
                let step =
                    move |source: &mut Source<'_>| source.not_ready(id, receiver, emitted, state);
                return self.at_source(lease, step).await;
            }
        };
        // What began stays so, and the file of the consumer is asked about it the next time.
        let unsettled = DeliveryOutcome::NotReady {
            state: AvailabilityState::Faulted,
        };
        let is_begun = self
            .at_source(lease, move |source| source.start(id, receiver))
            .await?;
        let attempt = if is_begun {
            let Some(attempt) = self.attempt(writer, id, event, receiver).await else {
                return Ok(unsettled);
            };
            // The end of the partition may be why.
            if matches!(attempt, Attempt::Failed(_)) && self.writers.is_closing() {
                Attempt::NotReady(AvailabilityState::Locked)
            } else {
                attempt
            }
        } else {
            match self.has_consumed(writer, id, receiver).await {
                Some(is_consumed) => interrupted(is_consumed),
                None => return Ok(unsettled),
            }
        };
        self.at_source(lease, move |source| source.settle(id, receiver, attempt))
            .await
    }

    /// Returns once `module` is faulted while `is_waited_for`, which is looked at each time code ran past its budget.
    async fn faulted(&self, module: &ModuleName, is_waited_for: impl Fn() -> bool) {
        let mut overran = self.writers.overran();
        let is_faulted = || {
            let states = &self.actions.states;
            states.fault(module, self.writers.partition()).is_some()
        };
        while !(is_waited_for() && is_faulted()) {
            if overran.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }

    /// What `job` finds in the file of another module, `module`, on its thread. `None` when it cannot be known now: the
    /// file failed, or its thread is held by code that ran past its budget, or the partition closes. The file that the
    /// postman is for does not wait for either.
    async fn at_target<T: Send + 'static, E>(
        &self,
        writer: &FileWriter,
        module: &ModuleName,
        job: impl FnOnce(&OpenFile<'_>) -> Result<T, E> + Send + 'static,
    ) -> Option<T>
    where
        E: Into<DeliveryError> + Send + 'static,
    {
        let given_up = first(self.faulted(module, || true), self.writers.closing());
        let First::A(Ok(found)) = first(writer.run(job), given_up).await else {
            return None;
        };
        let found = found.value.map_err(|error| self.failed(&error.into()));
        found.ok()
    }

    /// Whether the consumer's file says that `receiver` took the event `id`, if it can be asked.
    async fn has_consumed(
        &self,
        writer: &FileWriter,
        id: Id,
        (module, consumer): Receiver,
    ) -> Option<bool> {
        let name = ModuleName::from_static(module.name);
        let is_consumed = move |file: &OpenFile<'_>| file.handle.is_consumed(id, consumer.name);
        self.at_target(writer, &name, is_consumed).await
    }

    /// Has `receiver` take the event, and returns how that ended, or that it is over all the same. `None` when nobody can
    /// tell now.
    async fn attempt(
        &self,
        writer: &FileWriter,
        id: Id,
        event: Option<&Arc<EventRow>>,
        receiver: Receiver,
    ) -> Option<Attempt> {
        let (module, consumer) = receiver;
        let asked = event.map(|event| (event, asked_by(module, consumer, event)));
        let (event, asked) = match asked {
            Some((event, Ok(asked))) => (Arc::clone(event), asked),
            Some((_, Err(FailureCause::Malformed))) | None => {
                let event = event.cloned();
                return Some(self.malformed(writer, id, event, receiver).await);
            }
            Some((_, Err(cause))) => return Some(Attempt::Failed(cause)),
        };
        let phase = Phase::default();
        let mut code = Watched {
            code: self.handlers,
            phase: phase.clone(),
        };
        let mut stamper = self.stamper.clone();
        let (emitter, ended) = (self.emitter, phase.clone());
        let job = move |file: &OpenFile<'_>, call: &_, invocation: &_| {
            let reaction = Reaction {
                emitter,
                receiver,
                event: &event,
            };
            let asked = (call, invocation);
            let done = reaction.run(&file.boundary, file.handle, asked, &mut code, &mut stamper);
            ended.set(Phase::ENDED);
            done
        };
        let name = ModuleName::from_static(module.name);
        let acting = self
            .actions
            .act(ActionTimer::start(), &self.writers, &name, asked, job);
        let is_faulted = self.faulted(&name, || !phase.is(Phase::ENDED));
        // The action goes on when it is not waited for any longer: what it does in time stands, and the consumer's file
        // says so to the next attempt.
        let attempt = match first(acting, first(is_faulted, self.writers.closing())).await {
            First::A(Ok((done, _))) => Attempt::Done(done),
            First::A(Err(ActionError::Unknown)) => {
                match self.has_consumed(writer, id, receiver).await? {
                    true => Attempt::Done(CallResult::AlreadyConsumed),
                    false => Attempt::Failed(FailureCause::Unknown),
                }
            }
            First::A(Err(error)) => self.unacted(error),
            First::B(First::A(())) if phase.is(Phase::RUNNING) => {
                self.alerts.raise(InstanceAdminAlert::ConsumerStuck {
                    module: name,
                    partition: self.writers.partition(),
                    consumer: DeclaredName::consumer(module, consumer),
                });
                Attempt::Failed(FailureCause::TimeBudget)
            }
            First::B(First::A(())) => Attempt::NotReady(AvailabilityState::Faulted),
            First::B(First::B(())) => Attempt::NotReady(AvailabilityState::Locked),
        };
        Some(attempt)
    }

    /// What an attempt became whose action was not answered with what its call gave.
    fn unacted(&self, error: ActionError<()>) -> Attempt {
        match error {
            ActionError::Unaudited {
                outcome: Ok(done), ..
            } => Attempt::Done(done),
            ActionError::Refused(refusal)
            | ActionError::Unaudited {
                outcome: Err(refusal),
                ..
            } => match refusal {
                Refusal::Call(error) => {
                    let (attempt, alert) = unconsumed(error);
                    if let Some(alert) = alert {
                        self.alerts.raise(alert);
                    }
                    attempt
                }
                Refusal::Unavailable(unavailable) => Attempt::NotReady(unavailable.state()),
                Refusal::Stopping
                | Refusal::NotOpen
                | Refusal::Writer(WriterError::Closed | WriterError::Panicked) => {
                    Attempt::NotReady(AvailabilityState::Locked)
                }
                // It was not begun, and may be soon.
                Refusal::Audit(_) | Refusal::Writer(WriterError::Busy) => {
                    Attempt::NotReady(AvailabilityState::Ready)
                }
            },
            ActionError::Unknown => Attempt::Failed(FailureCause::Unknown),
        }
    }

    /// Leaves the entry of an event that does not decode, for `receiver`, which it is not given to.
    async fn malformed(
        &self,
        writer: &FileWriter,
        id: Id,
        event: Option<Arc<EventRow>>,
        (module, consumer): Receiver,
    ) -> Attempt {
        let emitter = self.emitter;
        let mut stamper = self.stamper.clone();
        let refuse = move |file: &OpenFile<'_>| {
            let mut attempting = Attempting {
                emitter,
                boundary: &file.boundary,
                stamper: &mut stamper,
                alerts: &mut Vec::new(),
            };
            let event = event.as_deref();
            Ok::<_, DeliveryError>(attempting.malformed(file.handle, module, consumer, id, event))
        };
        let name = ModuleName::from_static(module.name);
        let Some(refused) = self.at_target(writer, &name, refuse).await else {
            return Attempt::NotReady(AvailabilityState::Locked);
        };
        self.writers.owe_entries();
        refused
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pause doubles, and has an end whatever the count.
    #[test]
    fn each_failed_attempt_doubles_the_pause() {
        let first = Pauses::CORE.first;
        for (attempts, times) in [(0, 1), (1, 1), (2, 2), (3, 4), (4, 8)] {
            assert_eq!(Pauses::CORE.after(attempts), first * times, "{attempts}");
        }
        assert_eq!(Pauses::CORE.after(u32::MAX), first * (1 << 16));
    }
}
