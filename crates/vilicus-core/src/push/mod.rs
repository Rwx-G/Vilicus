//! The out-of-browser notification stage (spine AD-32, D188; Story 8.1): it tells each recipient of the alert queue,
//! on a push server, that something waits for them in Vilicus.
//!
//! # One push for all that waits
//!
//! A push names no alert ([`text`]), so one stands for every alert that waits for its recipient. [`limits`] says when
//! the next may go. What was raised meanwhile is told by it.
//!
//! # Nothing is lost
//!
//! The queue is in `core.db`, and an alert leaves it only once every recipient was told. [`begin`] commits which
//! alerts a push tells of before anything is sent, and [`finish`] what became of it. A Core that ends in between finds
//! them interrupted as it starts again ([`crate::alert::queue`]), and tells of them again: whoever has two pushes for
//! one alert loses nothing. The same goes for a push whose answer did not come: [`limits::UNANSWERED_AT_ONCE`] times
//! after the first waits, then once an hour until an answer comes.
//!
//! Each recipient has their own turn, so a server that is down holds back nobody else. It is tried again after a wait
//! that doubles up to [`Pace::latest`], on the monotonic clock: no change of the time of day moves it.
//!
//! # Destinations
//!
//! A recipient has one destination, and may have a second one, tried at once when the first fails (E13). Since when a
//! destination fails is kept with it ([`DestinationState`]). Without any, the alerts wait in the queue, and are listed
//! in Vilicus all the same. One that another took the place of is told once more ([`former`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::{Instant, sleep};
use vilicus_crypto::os_random;
use vilicus_storage::{
    AlertId, AlertPushRow, AlertRecipient, CoreTables, FormerDestinationRow, Moment,
    PrivateDestinationRow, PushDestinationRow, PushId, PushTimeRow, Result,
};
use vilicus_types::{AlertAudience, AlertDeliveryState, InstanceName, UtcMillis};

use crate::alert::queue::{self, AttemptOutcome, QueuedAlert};
use crate::alert::{Alerts, InstanceAdminAlert};
use crate::audit::Trail;
use crate::core_db::{CoreDb, CoreDbError, Opening};
use crate::deadlines::has_lasted;
use crate::execution::Execution;
use crate::private_destinations;
use crate::sockets::Stop;
use crate::sockets::race::first;
use destinations::Along;

pub mod destinations;
pub(crate) mod former;
pub mod limits;
mod ntfy;
pub mod receipt;
pub mod server;
mod text;

use former::Tries;
use limits::{Past, may_push};
use receipt::{NotConfirmed, Tests};
use text::Reference;

/// How much a push presses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Severity {
    /// Something to look at.
    Ordinary,
    /// Something about security: the queue never drops it.
    Security,
}

impl Severity {
    fn of(is_security: bool) -> Self {
        if is_security {
            Self::Security
        } else {
            Self::Ordinary
        }
    }
}

/// How the server of a destination took a push.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    /// It has it.
    Taken,
    /// It has not, for certain.
    Refused,
    /// It was sent, and no answer came.
    Unknown,
}

/// What brings a push to the server of a destination, within a time of its own.
pub trait Transport: Send + Sync + 'static {
    /// Has the Core reach the servers of `destinations` and what is `named` as private, and nothing else. False when
    /// that is not so within a while.
    fn allow(
        &self,
        destinations: &[PushDestinationRow],
        named: &[PrivateDestinationRow],
    ) -> impl Future<Output = bool> + Send;

    /// Sends `body` to `destination`, as the whole message: no title, priority or link beside it.
    fn send(
        &self,
        destination: &PushDestinationRow,
        body: &str,
    ) -> impl Future<Output = Sent> + Send;
}

/// A push that was begun.
#[derive(Debug)]
pub(crate) struct Push {
    id: PushId,
    recipient: AlertRecipient,
    severity: Severity,
    /// The alerts it tells of.
    alerts: Vec<AlertId>,
    /// Where, the first one first.
    destinations: Vec<PushDestinationRow>,
}

/// What is to be done now.
#[derive(Debug, Default)]
pub(crate) struct Due {
    pushes: Vec<Push>,
    /// Those for whom something waits only because of the limits, while what is pushed to them arrives.
    held: Vec<AlertRecipient>,
}

/// Settles who receives each alert that is new, or whose recipients are all gone. One for the adults is for the instance
/// admin while there are none, and for the first adults as well once they are there. While every adult is suspended none
/// can open it, so it is for the instance admin beside them.
fn address(tables: &CoreTables<'_>, now: UtcMillis) -> Result<()> {
    let adults: Vec<AlertRecipient> = queue::adults(tables)?
        .into_iter()
        .map(AlertRecipient::Member)
        .collect();
    queue::forget_gone(tables, &adults)?;
    let mut household = adults.clone();
    if queue::active_adults(tables)?.is_empty() {
        household.push(AlertRecipient::InstanceAdmin);
    }
    for one in queue::all(tables)? {
        let recipients: &[AlertRecipient] = match one.alert.audience() {
            AlertAudience::InstanceAdmin => &[AlertRecipient::InstanceAdmin],
            AlertAudience::EveryAdult => &household,
        };
        if one.deliveries.is_empty() {
            // The queue refuses none of these.
            let _ = queue::address(tables, one.id, recipients, now)?;
        } else {
            queue::hand_over(tables, &one, &adults, now)?;
        }
    }
    Ok(())
}

/// Whether `recipient` is to be told of `one` now.
fn waits(
    tables: &CoreTables<'_>,
    one: &QueuedAlert,
    recipient: AlertRecipient,
    now: UtcMillis,
) -> Result<bool> {
    let is_to_send = one.deliveries.iter().any(|delivery| {
        delivery.recipient == recipient
            && matches!(
                delivery.state,
                AlertDeliveryState::Pending | AlertDeliveryState::Interrupted
            )
    });
    if !is_to_send {
        return Ok(false);
    }
    let last = tables.alert_push(one.id, recipient)?;
    let is_again = last.is_some_and(|last| {
        limits::is_recent(last.pushed_at, now, limits::AGAIN)
            && !(1..limits::UNANSWERED_AT_ONCE).contains(&last.unanswered)
    });
    Ok(!is_again)
}

/// The pushes to `recipient` that count for the limits. The others are forgotten.
fn past(tables: &CoreTables<'_>, recipient: AlertRecipient, now: UtcMillis) -> Result<Vec<Past>> {
    let (counted, over): (Vec<PushTimeRow>, Vec<PushTimeRow>) = tables
        .pushes(recipient)?
        .into_iter()
        .partition(|one| limits::counts(one.pushed_at, now));
    for one in over {
        tables.forget_push(one.id)?;
    }
    let past = counted.into_iter().map(|one| Past {
        severity: Severity::of(one.is_security),
        at: one.pushed_at,
    });
    Ok(past.collect())
}

/// Begins every push that is due, but those to `busy`. Nothing is sent before this commits.
pub(crate) fn begin(
    tables: &CoreTables<'_>,
    busy: &[AlertRecipient],
    now: UtcMillis,
) -> Result<Due> {
    address(tables, now)?;
    let queued = queue::all(tables)?;
    let mut due = Due::default();
    for (recipient, destinations) in by_recipient(tables.push_destinations()?) {
        if busy.contains(&recipient) {
            continue;
        }
        let mut waiting = Vec::new();
        for one in &queued {
            if waits(tables, one, recipient, now)? {
                waiting.push(one);
            }
        }
        let is_security = |one: &&QueuedAlert| Severity::of(one.alert.is_security());
        let Some(severity) = waiting.iter().map(is_security).max() else {
            continue;
        };
        if !may_push(severity, &past(tables, recipient, now)?, now) {
            // While the pushes fail, that is what is wrong, and it is told of the destination.
            if DestinationState::of(&destinations) == DestinationState::Working {
                due.held.push(recipient);
            }
            continue;
        }
        for one in &waiting {
            // Each waits, as was just read.
            let _ = queue::begin(tables, one.id, recipient, now)?;
        }
        due.pushes.push(Push {
            id: tables.begin_push(recipient, severity == Severity::Security, now)?,
            recipient,
            severity,
            alerts: waiting.iter().map(|one| one.id).collect(),
            destinations,
        });
    }
    Ok(due)
}

/// The destinations of each recipient, the first one first.
fn by_recipient(rows: Vec<PushDestinationRow>) -> Vec<(AlertRecipient, Vec<PushDestinationRow>)> {
    let mut found: Vec<(AlertRecipient, Vec<PushDestinationRow>)> = Vec::new();
    for row in rows {
        match found.iter_mut().find(|(of, _)| *of == row.recipient) {
            Some((_, of_it)) => of_it.push(row),
            None => found.push((row.recipient, vec![row])),
        }
    }
    for (_, of_it) in &mut found {
        of_it.sort_by_key(|row| row.is_second);
    }
    found
}

/// Records what became of `push`, whose first destinations answered `tried`.
pub(crate) fn finish(
    tables: &CoreTables<'_>,
    push: &Push,
    tried: &[Sent],
    now: UtcMillis,
) -> Result<()> {
    let outcome = if tried.contains(&Sent::Taken) {
        AttemptOutcome::Delivered
    } else if tried.contains(&Sent::Unknown) {
        AttemptOutcome::Unknown
    } else {
        AttemptOutcome::Failed
    };
    if outcome == AttemptOutcome::Failed {
        // Nobody got it: it takes no place of one that arrives.
        tables.forget_push(push.id)?;
    }
    for &alert in &push.alerts {
        // An alert may have been dropped meanwhile, for one about security.
        let ended = queue::finish(tables, alert, push.recipient, outcome, now)?;
        let unanswered = match outcome {
            AttemptOutcome::Delivered => 0,
            AttemptOutcome::Unknown => {
                let last = tables.alert_push(alert, push.recipient)?;
                last.map_or(0, |last| last.unanswered).saturating_add(1)
            }
            AttemptOutcome::Failed => continue,
        };
        if ended.is_ok() {
            let last = AlertPushRow {
                pushed_at: now,
                unanswered,
            };
            tables.set_alert_push(alert, push.recipient, last)?;
        }
    }
    let current = tables.push_destinations()?;
    let moment = tables.moment(now)?;
    for (destination, sent) in push.destinations.iter().zip(tried) {
        let failing_since = match sent {
            Sent::Taken => None,
            Sent::Refused | Sent::Unknown => destination.failing_since.or(Some(moment)),
        };
        // One that was set meanwhile is not what was tried.
        if failing_since != destination.failing_since && current.contains(destination) {
            tables.set_push_destination(&PushDestinationRow {
                failing_since,
                ..destination.clone()
            })?;
        }
    }
    Ok(())
}

/// How long an adult may be without a working destination before the waits of a recovery and of a new member run to
/// their most, and every page says it (D105).
pub const WITHOUT_DESTINATION: Duration = Duration::from_secs(24 * 60 * 60);

/// Whether what is told to a recipient arrives, as far as the Core knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestinationState {
    /// The last push to one of their destinations was taken, or none was needed since it was confirmed.
    Working,
    /// Each of them fails, all of them since then.
    Failing {
        /// Since when.
        since: Moment,
    },
    /// They have none.
    Missing,
}

impl DestinationState {
    fn of(destinations: &[PushDestinationRow]) -> Self {
        let since: Option<Vec<Moment>> = destinations.iter().map(|one| one.failing_since).collect();
        // The last one by the uptime, which nobody sets back.
        match since.map(|since| since.into_iter().max_by_key(|since| since.uptime)) {
            None => Self::Working,
            Some(Some(since)) => Self::Failing { since },
            Some(None) => Self::Missing,
        }
    }

    /// Whether an adult in this state, who came in at `joined`, has been without a working destination for
    /// [`WITHOUT_DESTINATION`]. A clock that was put back before that time says nothing of how long it was: then
    /// they have, which lengthens a wait and shortens none.
    pub fn lasts_too_long(self, joined: Moment, now: Moment) -> bool {
        let since = match self {
            Self::Working => return false,
            Self::Failing { since } => since,
            Self::Missing => joined,
        };
        now.wall < since.wall || has_lasted(since, now, WITHOUT_DESTINATION)
    }
}

/// Whether somebody is reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reached {
    /// Who.
    pub recipient: AlertRecipient,
    /// Whether they are.
    pub state: DestinationState,
    /// Whether it is a member who has not been for too long ([`DestinationState::lasts_too_long`]).
    pub is_too_long: bool,
}

/// Whether the instance admin and each member are reached. One who is suspended is left out: they cannot put their
/// destination right, and would hold up every delay of the others.
pub(crate) fn reached(tables: &CoreTables<'_>, now: UtcMillis) -> Result<Vec<Reached>> {
    let found: HashMap<_, _> = by_recipient(tables.push_destinations()?)
        .into_iter()
        .collect();
    let state = |recipient| {
        let of_it = found.get(&recipient).map_or(&[][..], Vec::as_slice);
        DestinationState::of(of_it)
    };
    let mut reached = vec![Reached {
        recipient: AlertRecipient::InstanceAdmin,
        state: state(AlertRecipient::InstanceAdmin),
        is_too_long: false,
    }];
    let passkeys = tables.passkeys()?;
    let now = tables.moment(now)?;
    for member in queue::active_adults(tables)? {
        let of_member = passkeys.iter().filter(|one| one.member == member);
        let joined = of_member
            .map(|one| one.registered_at)
            .min_by_key(|joined| joined.uptime);
        let recipient = AlertRecipient::Member(member);
        let state = state(recipient);
        let is_too_long = joined.is_some_and(|joined| state.lasts_too_long(joined, now));
        reached.push(Reached {
            recipient,
            state,
            is_too_long,
        });
    }
    Ok(reached)
}

/// Why a destination is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DestinationRefused {
    /// The host is no DNS name.
    Host,
    /// There is no such port.
    Port,
    /// The topic is not one of an ntfy-type server.
    Topic,
    /// The token has characters that no token has.
    Token,
    /// Whoever guesses the topic on a public server reads what is pushed there: it needs a token, or a name of at
    /// least 128 random bits.
    Guessable,
}

/// The longest topic an ntfy server takes.
const TOPIC_MAX: usize = 64;

/// Characters of a topic that hold 128 random bits, of the 64 there are: 22 at the least.
const RANDOM_TOPIC_MIN: usize = 22;

/// The longest access token taken. `[ASSUMPTION]`.
const TOKEN_MAX: usize = 256;

/// Checks what a person or a client gave of `destination`, before it is stored or sent to. Its server is on the
/// household's own network when its host and port are `named` as private. That a long topic is random is for whoever
/// makes it.
pub fn check(
    destination: &PushDestinationRow,
    named: &[PrivateDestinationRow],
) -> core::result::Result<(), DestinationRefused> {
    let is_named = |text: &str, most: usize, beside: &[u8]| {
        (1..=most).contains(&text.len())
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || beside.contains(&byte))
    };
    if InstanceName::new(&destination.host).is_none() {
        return Err(DestinationRefused::Host);
    }
    if destination.port == 0 {
        return Err(DestinationRefused::Port);
    }
    if !is_named(&destination.topic, TOPIC_MAX, b"-_") {
        return Err(DestinationRefused::Topic);
    }
    if let Some(token) = &destination.token
        && !is_named(token, TOKEN_MAX, b"-_.~+/=")
    {
        return Err(DestinationRefused::Token);
    }
    let is_public = !private_destinations::has(named, &destination.host, destination.port);
    if is_public && destination.token.is_none() && destination.topic.len() < RANDOM_TOPIC_MIN {
        return Err(DestinationRefused::Guessable);
    }
    Ok(())
}

/// How often the stage looks, and how long it waits after a failure.
#[derive(Clone, Copy, Debug)]
pub struct Pace {
    /// Time between two looks at the queue.
    pub every: Duration,
    /// Wait after a first failure.
    pub again: Duration,
    /// The longest wait after a failure.
    pub latest: Duration,
}

impl Pace {
    /// `[ASSUMPTION]`, each. The longest wait is that within which E13 wants an alert to arrive.
    pub const CORE: Self = Self {
        every: Duration::from_secs(5),
        again: Duration::from_secs(30),
        latest: Duration::from_secs(10 * 60),
    };

    /// The wait after `failures` in a row.
    fn wait(&self, failures: u32) -> Duration {
        let doubled = 1_u32
            .checked_shl(failures.saturating_sub(1))
            .and_then(|times| self.again.checked_mul(times));
        doubled.map_or(self.latest, |wait| wait.min(self.latest))
    }
}

/// How the pushes to a recipient go.
#[derive(Clone, Copy, Debug, Default)]
struct Turn {
    is_pushing: bool,
    failures: u32,
    /// Not before.
    next: Option<Instant>,
    /// When the instance admin was last told that the limits hold something back.
    held_told: Option<Instant>,
}

impl Turn {
    fn is_busy(&self, now: Instant) -> bool {
        self.is_pushing || self.next.is_some_and(|next| now < next)
    }

    /// A push ended at `now`, taken or not. The next one waits after a failure.
    fn ended(&mut self, is_taken: bool, pace: &Pace, now: Instant) {
        self.is_pushing = false;
        self.failures = if is_taken {
            0
        } else {
            self.failures.saturating_add(1)
        };
        self.next = (!is_taken).then(|| now + pace.wait(self.failures));
    }
}

/// The stage, which runs for as long as the Core does.
pub struct Stage<T> {
    transport: T,
    core_db: Arc<Opening>,
    alerts: Arc<Alerts>,
    trail: Trail,
    pace: Pace,
    turns: Mutex<HashMap<AlertRecipient, Turn>>,
    former: Mutex<Tries>,
    tests: Mutex<Tests>,
    /// Held while the destinations are gathered and allowed, so that no older set takes the place of a newer one.
    allowing: tokio::sync::Mutex<()>,
    stop: Stop,
}

impl<T: Transport> Stage<T> {
    /// The stage of `execution`, whose pushes go by `transport`.
    pub fn of(execution: &Execution, transport: T, stop: Stop) -> Self {
        let core_db = execution.core_db_opening();
        let alerts = Arc::clone(execution.alerts());
        let trail = execution.trail().clone();
        Self::new(transport, core_db, alerts, trail, Pace::CORE, stop)
    }

    pub(crate) fn new(
        transport: T,
        core_db: Arc<Opening>,
        alerts: Arc<Alerts>,
        trail: Trail,
        pace: Pace,
        stop: Stop,
    ) -> Self {
        Self {
            transport,
            core_db,
            alerts,
            trail,
            pace,
            turns: Mutex::default(),
            former: Mutex::default(),
            tests: Mutex::default(),
            allowing: tokio::sync::Mutex::default(),
            stop,
        }
    }

    fn turns(&self) -> MutexGuard<'_, HashMap<AlertRecipient, Turn>> {
        self.turns.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn former(&self) -> MutexGuard<'_, Tries> {
        self.former.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn tests(&self) -> MutexGuard<'_, Tests> {
        self.tests.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs until the Core stops. What is being sent then is found interrupted at the next start.
    pub async fn run(self: Arc<Self>) {
        let work = async {
            loop {
                self.look().await;
                sleep(self.pace.every).await;
            }
        };
        first(self.stop.begun(), work).await;
    }

    /// Does `work`, as long as the Core does not stop.
    fn spawn(self: &Arc<Self>, work: impl Future<Output = ()> + Send + 'static) {
        let stop = self.stop.clone();
        tokio::spawn(async move {
            first(stop.begun(), work).await;
        });
    }

    /// Has the Core reach the destinations there are, and those that are tested.
    async fn allow(&self, core_db: &CoreDb) {
        let _allowing = self.allowing.lock().await;
        // The tests first: one that is confirmed meanwhile is stored before it ends, so it is in one of the two.
        let tested = self.tests().destinations(Instant::now());
        let Ok((mut destinations, named)) = core_db.reach().await else {
            return;
        };
        destinations.extend(tested);
        // When it cannot be, the pushes fail, and are tried again as others are.
        self.transport.allow(&destinations, &named).await;
    }

    /// Sends a test to `destination`, which was not confirmed yet. [`Self::confirm`] is for the reference it has.
    pub async fn test(
        &self,
        destination: PushDestinationRow,
    ) -> std::result::Result<(), NotConfirmed> {
        let core_db = self.core_db.get().ok_or(NotConfirmed::NotSent)?;
        let (_, named) = core_db.reach().await.map_err(|_| NotConfirmed::NotSent)?;
        check(&destination, &named).map_err(NotConfirmed::Destination)?;
        let reference = reference().ok_or(NotConfirmed::NotSent)?;
        self.tests()
            .begin(destination.clone(), reference, Instant::now())?;
        self.allow(core_db).await;
        // The server cannot tell it from an alert.
        let body = text::body(Severity::Ordinary, destination.language, reference);
        match self.transport.send(&destination, &body).await {
            // The member sees whether it came.
            Sent::Taken | Sent::Unknown => Ok(()),
            Sent::Refused => {
                // A newer one of the same place goes on.
                self.tests().is_unsent(reference);
                Err(NotConfirmed::NotSent)
            }
        }
    }

    /// Keeps the destination whose test had the reference that `recipient` typed, in place of the one they had there.
    pub async fn confirm(
        &self,
        recipient: AlertRecipient,
        is_second: bool,
        typed: &str,
    ) -> std::result::Result<(), NotConfirmed> {
        let alone: Along = Box::new(|_| Ok(()));
        self.confirm_with(recipient, is_second, typed, alone).await
    }

    /// The same, with `along` in the transaction that stores it.
    pub(crate) async fn confirm_with(
        &self,
        recipient: AlertRecipient,
        is_second: bool,
        typed: &str,
        along: Along,
    ) -> std::result::Result<(), NotConfirmed> {
        let confirmed = self
            .tests()
            .confirm(recipient, is_second, typed, Instant::now())?;
        let core_db = self.core_db.get().ok_or(NotConfirmed::NotStored)?;
        let stored = core_db.confirm_push_destination(confirmed, along).await;
        stored.map_err(|_| NotConfirmed::NotStored)?;
        self.tests().end(recipient, is_second);
        // What waits need not wait for the end of a failure of the one before.
        if let Some(turn) = self.turns().get_mut(&recipient) {
            turn.failures = 0;
            turn.next = None;
        }
        Ok(())
    }

    /// The destination whose test had the reference that `recipient` typed, which ends that test. It is not stored.
    fn confirm_unstored(
        &self,
        recipient: AlertRecipient,
        is_second: bool,
        typed: &str,
    ) -> std::result::Result<PushDestinationRow, NotConfirmed> {
        let mut tests = self.tests();
        let confirmed = tests.confirm(recipient, is_second, typed, Instant::now())?;
        tests.end(recipient, is_second);
        Ok(confirmed)
    }

    /// Begins what is due.
    async fn look(self: &Arc<Self>) {
        let Some(core_db) = self.core_db.get() else {
            return;
        };
        self.allow(core_db).await;
        self.look_at_former(core_db).await;
        let now = Instant::now();
        let busy = self
            .turns()
            .iter()
            .filter(|(_, turn)| turn.is_busy(now))
            .map(|(recipient, _)| *recipient)
            .collect();
        // The writer says why when it cannot, and the next look tries again.
        let Ok(due) = core_db.begin_pushes(busy).await else {
            return;
        };
        for recipient in due.held {
            self.tell_held(recipient).await;
        }
        for push in due.pushes {
            self.turns().entry(push.recipient).or_default().is_pushing = true;
            let stage = Arc::clone(self);
            self.spawn(async move { stage.push(push).await });
        }
    }

    /// Tells the destinations that were replaced, those that were not told yet.
    async fn look_at_former(self: &Arc<Self>, core_db: &CoreDb) {
        let Ok(waiting) = core_db.former_destinations().await else {
            return;
        };
        let due = self.former().begin(waiting, Instant::now());
        for one in due {
            let stage = Arc::clone(self);
            self.spawn(async move { stage.tell_former(one).await });
        }
    }

    async fn tell_former(&self, former: FormerDestinationRow) {
        let sent = match reference() {
            Some(reference) => {
                let body = text::body(Severity::Security, former.language, reference);
                let destination = former::as_destination(&former);
                self.transport.send(&destination, &body).await
            }
            None => Sent::Refused,
        };
        if sent == Sent::Taken
            && let Some(core_db) = self.core_db.get()
            && core_db.former_is_told(former.clone()).await.is_ok()
        {
            // The next look finds it no more.
            return;
        }
        self.former().failed(&former, &self.pace, Instant::now());
    }

    async fn push(&self, push: Push) {
        let recipient = push.recipient;
        let tried = self.send(&push).await;
        let is_taken = tried.contains(&Sent::Taken);
        if let Some(core_db) = self.core_db.get() {
            self.finish(core_db, push, tried).await;
        }
        let mut turns = self.turns();
        let turn = turns.entry(recipient).or_default();
        turn.ended(is_taken, &self.pace, Instant::now());
    }

    /// Tries the destinations of `push` one after the other until one takes it.
    async fn send(&self, push: &Push) -> Vec<Sent> {
        let mut tried = Vec::new();
        for destination in &push.destinations {
            let sent = match reference() {
                Some(reference) => {
                    let body = text::body(push.severity, destination.language, reference);
                    self.transport.send(destination, &body).await
                }
                None => Sent::Refused,
            };
            tried.push(sent);
            if sent == Sent::Taken {
                break;
            }
        }
        tried
    }

    /// Stores what became of `push`, for as long as it takes: until then its alerts would be sent to nobody.
    async fn finish(&self, core_db: &CoreDb, push: Push, tried: Vec<Sent>) {
        let push = Arc::new(push);
        loop {
            match core_db.finish_push(Arc::clone(&push), tried.clone()).await {
                Ok(()) | Err(CoreDbError::Closed) => return,
                Err(_) => sleep(self.pace.every).await,
            }
        }
    }

    /// Tells the instance admin, and the audit log, that the limits hold back what is for `recipient` (I11).
    async fn tell_held(self: &Arc<Self>, recipient: AlertRecipient) {
        {
            let mut turns = self.turns();
            let told = &mut turns.entry(recipient).or_default().held_told;
            if told.is_some_and(|told| told.elapsed() < limits::AGAIN) {
                return;
            }
            *told = Some(Instant::now());
        }
        let member = match recipient {
            AlertRecipient::InstanceAdmin => None,
            AlertRecipient::Member(member) => Some(member),
        };
        self.alerts
            .raise(InstanceAdminAlert::NotificationsHeld { member });
        let trail = self.trail.clone();
        // A writer that is late holds back no push.
        self.spawn(async move { trail.notification_held(member).await });
    }
}

/// The name of a new push.
fn reference() -> Option<Reference> {
    let mut random = [0; 4 * text::REFERENCE_LEN];
    os_random(&mut random).ok()?;
    Reference::of(&random)
}

#[cfg(test)]
pub(crate) mod tests;
