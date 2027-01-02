//! The Core's side of the egress proxy (spine AD-16, AD-55, D168; Story 5.5): it tells the proxy who may
//! reach what, and watches that it works.
//!
//! The Core connects to the proxy, which has no way to the Core. It keeps one connection, on which it first
//! gives the rules as a whole, and again each time they change. The proxy keeps them for as long as that
//! connection lasts, so the Core notices its end and connects again at once. Every [`Bounds::every`] it
//! asks for the proxy's health. A proxy that cannot be reached, refuses the rules, does not answer or says
//! that a caller is not served has failed that check, and after [`FAILURES`] in a row the instance admin is told, once until it works
//! again.
//!
//! With each check, and before the rules change, the Core asks whom the proxy refused, for the audit log (Story 11.7):
//! an entry an hour for each caller and reason, so that a caller which keeps asking fills nothing.
//!
//! The proxy is the process most exposed to the network, so nothing of it is trusted here: its answers are
//! read as those of any other process ([`crate::outgoing`]), and none of them changes what the Core does. A proxy that
//! was taken over can hide a refusal, or tell one of a caller it serves that never was.

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::runtime::Handle;
use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, sleep, sleep_until, timeout};
use vilicus_peer::thread::SocketThread;
use vilicus_proto::egress::{
    Destination, EGRESS_PROTOCOL, EgressCaller, EgressMessage, EgressRefusal, EgressReply,
    EgressRequest, EgressRules, PrivateDestination,
};
use vilicus_proto::health::EgressHealth;
use vilicus_proto::message::Message;
use vilicus_storage::{PrivateDestinationRow, PushDestinationRow};
use vilicus_types::ClientError;

use crate::alert::{Alerts, InstanceAdminAlert};
use crate::audit::Trail;
use crate::log;
use crate::outgoing::Outgoing;
use crate::process::UNIT;
use crate::sockets::race::{First, first};
use crate::sockets::{PeerUnit, Stop};
use crate::{private_destinations, push};

/// The control socket of the proxy, in the directory systemd makes for its unit.
pub(crate) const CONTROL_SOCKET: &str = "/run/vilicus/egress/control.sock";

/// Checks failed in a row before the instance admin is told.
const FAILURES: u32 = 3;

/// The time between two entries of the audit log about the same caller and reason: that of the sockets of the Core.
/// `[ASSUMPTION]`.
const ENTRY_EVERY: Duration = Duration::from_secs(60 * 60);

/// How long the Core waits, and how often it looks.
#[derive(Clone, Copy, Debug)]
struct Bounds {
    /// Time between two checks (`doc/architecture.md` section 17).
    every: Duration,
    /// Time before the next attempt to connect. Only a check that fails is counted.
    again: Duration,
    /// Wait for a connection and for each answer. The proxy asks who the Core is meanwhile. `[ASSUMPTION]`.
    answer: Duration,
}

impl Bounds {
    const CORE: Self = Self {
        every: Duration::from_secs(30),
        again: Duration::from_secs(2),
        answer: Duration::from_secs(10),
    };
}

/// The rules the egress proxy is given, for as long as this lives.
#[derive(Debug)]
pub struct EgressProxy {
    rules: watch::Sender<EgressRules>,
    /// The last the proxy took, `None` while there is none.
    in_force: watch::Receiver<Option<EgressRules>>,
    health: Arc<ProxyHealth>,
    /// What the Core itself may reach.
    reach: Mutex<Reach>,
}

/// What the Core may reach, by who has it do so.
#[derive(Debug, Default)]
struct Reach {
    /// The public servers of the push destinations.
    allow: Vec<Destination>,
    private: Vec<PrivateDestination>,
    /// The remote audit sink.
    sink: Option<Destination>,
}

/// How long the Core waits for rules to be in force before it goes on without. `[ASSUMPTION]`.
const IN_FORCE: Duration = Duration::from_secs(5);

impl EgressProxy {
    /// Watches the proxy that listens at `socket` from `runtime` until `ended` begins. What it refused is not recorded any more once
    /// `stop` did: the entries of the end are on their way then.
    pub(crate) fn watch(
        socket: PathBuf,
        runtime: &Handle,
        alerts: Arc<Alerts>,
        trail: Trail,
        stop: Stop,
        ended: Stop,
    ) -> io::Result<Self> {
        let stops = (stop, ended);
        Self::watch_at(socket, runtime, alerts, trail, stops, Bounds::CORE)
    }

    fn watch_at(
        socket: PathBuf,
        runtime: &Handle,
        alerts: Arc<Alerts>,
        trail: Trail,
        (stop, ended): (Stop, Stop),
        bounds: Bounds,
    ) -> io::Result<Self> {
        let (sender, rules) = watch::channel(initial_rules());
        let (told, in_force) = watch::channel(None);
        let health = Arc::new(ProxyHealth::default());
        let watched = Watched {
            in_force: told,
            socket,
            thread: SocketThread::start()?,
            places: Arc::new(Semaphore::new(1)),
            alerts,
            trail,
            stop,
            bounds,
            health: Arc::clone(&health),
        };
        runtime.spawn(async move {
            // The connection closes with the task, and nobody goes out any more.
            first(ended.begun(), watched.keep(rules)).await;
        });
        Ok(Self {
            rules: sender,
            in_force,
            health,
            reach: Mutex::default(),
        })
    }

    /// How it answers the checks.
    pub(crate) fn health(&self) -> &Arc<ProxyHealth> {
        &self.health
    }

    /// Puts `rules` in the place of the last ones. The proxy checks them, and refuses all of them for one
    /// it cannot take: nobody goes out then, the log says it and the check fails.
    pub fn set_rules(&self, rules: EgressRules) {
        self.rules.send_replace(rules);
    }

    /// Lets the Core itself reach the servers of `destinations` and what is `named` as private, and nothing else but the
    /// remote audit sink. Whether that is in force, after a wait that has an end.
    pub(crate) async fn let_core_reach(
        &self,
        destinations: &[PushDestinationRow],
        named: &[PrivateDestinationRow],
    ) -> bool {
        let (allow, private) = reachable(destinations, named);
        self.change_reach(|reach| {
            reach.allow = allow;
            reach.private = private;
        })
        .await
    }

    /// Lets the Core reach `sink`, the remote audit sink, and none other that was one, beside what else it may. A sink
    /// that is `named` as private is reached as that; without `named`, what was named last stays. Both come at once, or
    /// the first record to a sink at home would find the proxy still closed to it.
    pub(crate) async fn let_core_reach_sink(
        &self,
        sink: Option<Destination>,
        named: Option<&[PrivateDestinationRow]>,
    ) -> bool {
        self.change_reach(|reach| {
            reach.sink = sink;
            if let Some(named) = named {
                reach.private = private_of(named);
            }
        })
        .await
    }

    async fn change_reach(&self, change: impl FnOnce(&mut Reach)) -> bool {
        self.put_in_reach(change);
        let mut in_force = self.in_force.clone();
        // What another has the Core reach meanwhile is waited for too.
        let is_there = in_force.wait_for(|rules| rules.as_ref() == Some(&*self.rules.borrow()));
        matches!(timeout(IN_FORCE, is_there).await, Ok(Ok(_)))
    }

    fn put_in_reach(&self, change: impl FnOnce(&mut Reach)) {
        // Held until the rules have it, so that no older one comes after.
        let mut reach = self.reach.lock().unwrap_or_else(PoisonError::into_inner);
        change(&mut reach);
        let (mut allow, private) = (reach.allow.clone(), reach.private.clone());
        let is_named = |one: &Destination| {
            let is_that =
                |named: &PrivateDestination| named.host == one.host && named.port == one.port;
            private.iter().any(is_that)
        };
        // The push destinations were read before what is private now.
        allow.retain(|one| !is_named(one));
        let sink = reach.sink.clone();
        allow.extend(sink.filter(|sink| !is_named(sink) && !reach.allow.contains(sink)));
        self.rules.send_if_modified(|rules| {
            let core = rules.callers.iter_mut().find(|caller| caller.unit == UNIT);
            let Some(core) = core.filter(|core| core.allow != allow || core.private != private)
            else {
                return false;
            };
            core.allow = allow;
            core.private = private;
            true
        });
    }
}

/// What the Core may reach: the public servers of `destinations`, and what is `named`. The proxy refuses all of the
/// rules for one that it cannot take, so a destination that is not fit is left out, and so is one that is there already.
/// One whose private destination was taken back counts as public, where the proxy opens no private address.
fn reachable(
    destinations: &[PushDestinationRow],
    named: &[PrivateDestinationRow],
) -> (Vec<Destination>, Vec<PrivateDestination>) {
    let mut allow: Vec<Destination> = Vec::new();
    for one in destinations {
        let public = Destination {
            host: one.host.clone(),
            port: one.port,
        };
        let is_private = private_destinations::has(named, &one.host, one.port);
        if !is_private && push::check(one, named).is_ok() && !allow.contains(&public) {
            allow.push(public);
        }
    }
    (allow, private_of(named))
}

fn private_of(named: &[PrivateDestinationRow]) -> Vec<PrivateDestination> {
    let private = named.iter().map(|one| PrivateDestination {
        host: one.host.clone(),
        port: one.port,
        range: one.range.clone(),
    });
    private.collect()
}

/// The rules of a Core that just started: its own socket, from which nothing may be reached yet.
fn initial_rules() -> EgressRules {
    EgressRules {
        callers: vec![EgressCaller {
            unit: UNIT.to_owned(),
            // The proxy does not take the Core's word for who the Core is.
            control_group: None,
            allow: vec![],
            private: vec![],
        }],
        ..EgressRules::default()
    }
}

/// What the task that watches the proxy knows.
struct Watched {
    in_force: watch::Sender<Option<EgressRules>>,
    socket: PathBuf,
    /// Reads and closes the connections.
    thread: Arc<SocketThread>,
    /// One: there is one connection at a time.
    places: Arc<Semaphore>,
    alerts: Arc<Alerts>,
    trail: Trail,
    stop: Stop,
    bounds: Bounds,
    health: Arc<ProxyHealth>,
}

impl Watched {
    /// Returns once nobody can change the rules any more.
    async fn keep(&self, mut rules: watch::Receiver<EgressRules>) {
        let mut checks = Checks::new(self.bounds.every, Arc::clone(&self.health));
        let mut told = Told::default();
        while let Err(error) = self.session(&mut rules, &mut checks, &mut told).await {
            self.in_force.send_replace(None);
            if checks.failed(&error) {
                self.alerts.raise(InstanceAdminAlert::EgressProxyAway);
            }
            sleep(self.bounds.again).await;
        }
    }

    /// One connection, until it fails.
    async fn session(
        &self,
        rules: &mut watch::Receiver<EgressRules>,
        checks: &mut Checks,
        told: &mut Told,
    ) -> io::Result<()> {
        let mut proxy = self.connect().await?;
        let mut given = proxy.configure(rules).await?;
        self.in_force.send_replace(Some(given.clone()));
        loop {
            let news = first(rules.changed(), proxy.0.over());
            match first(sleep_until(checks.next), news).await {
                First::A(()) => {
                    // A proxy that is ill in part keeps its rules: the end of the connection would cut
                    // off the callers it serves.
                    if proxy
                        .ask(EgressRequest::Health, EgressReply::Healthy)
                        .await?
                    {
                        checks.passed();
                    } else if checks.is_ill() {
                        self.alerts.raise(InstanceAdminAlert::EgressProxyAway);
                    }
                    self.record(proxy.refusals().await?, &given, told);
                }
                First::B(First::A(Ok(()))) => {
                    // Of a caller that is gone with the next rules, nothing more is taken.
                    self.record(proxy.refusals().await?, &given, told);
                    given = proxy.configure(rules).await?;
                    self.in_force.send_replace(Some(given.clone()));
                }
                First::B(First::A(Err(_))) => return Ok(()),
                First::B(First::B(why)) => return Err(why),
            }
        }
    }

    /// Has the audit log tell of `refusals`, by a proxy that has the rules `given`.
    fn record(&self, refusals: Vec<EgressRefusal>, given: &EgressRules, told: &mut Told) {
        if self.stop.has_begun() {
            return;
        }
        for refusal in refusals {
            let is_caller = given.callers.iter().any(|one| one.unit == refusal.unit);
            let unit = PeerUnit::parse(&refusal.unit).filter(|_| is_caller);
            let Some(unit) = unit else {
                continue;
            };
            let reason = refusal.reason;
            if !told.is_new(refusal, Instant::now()) {
                continue;
            }
            let (trail, running) = (self.trail.clone(), self.trail.begin());
            // A writer that is late holds back no check of the proxy.
            tokio::spawn(async move {
                trail.egress_refused(&unit, reason).await;
                drop(running);
            });
        }
    }

    async fn connect(&self) -> io::Result<Proxy> {
        let (thread, places, answer) = (&self.thread, &self.places, self.bounds.answer);
        Outgoing::connect(&self.socket, EGRESS_PROTOCOL, thread, places, answer)
            .await
            .map(Proxy)
    }
}

/// The refusals that have an entry in the audit log, and since when.
#[derive(Default)]
struct Told(HashMap<EgressRefusal, Instant>);

impl Told {
    /// Whether `refusal` is to have one now.
    fn is_new(&mut self, refusal: EgressRefusal, now: Instant) -> bool {
        self.0
            .retain(|_, told| now.duration_since(*told) < ENTRY_EVERY);
        let is_new = !self.0.contains_key(&refusal);
        if is_new {
            self.0.insert(refusal, now);
        }
        is_new
    }
}

/// How many checks of the proxy failed since the last one that passed, for whoever asks how the instance is.
#[derive(Debug, Default)]
pub(crate) struct ProxyHealth {
    pub(crate) failed: AtomicU32,
    /// One passed or failed.
    pub(crate) is_checked: AtomicBool,
}

impl ProxyHealth {
    pub(crate) fn now(&self) -> EgressHealth {
        let failed = self.failed.load(Ordering::Relaxed);
        EgressHealth {
            failed: failed.into(),
            is_told: failed >= FAILURES,
            is_checked: self.is_checked.load(Ordering::Relaxed),
        }
    }

    fn checked(&self, failed: u32) {
        self.failed.store(failed, Ordering::Relaxed);
        self.is_checked.store(true, Ordering::Relaxed);
    }
}

/// The checks of the proxy's health: when the next one is due, and how many failed since the last that
/// passed. An attempt between two of them counts for nothing, or a proxy started again would be reported.
struct Checks {
    every: Duration,
    next: Instant,
    failed: u32,
    /// `failed`, for the others.
    health: Arc<ProxyHealth>,
    /// What the log said last.
    is_away: bool,
}

impl Checks {
    fn new(every: Duration, health: Arc<ProxyHealth>) -> Self {
        Self {
            every,
            next: Instant::now(),
            failed: 0,
            health,
            is_away: false,
        }
    }

    fn passed(&mut self) {
        // Not before: one that takes the rules and leaves, again and again, would fill the log.
        if std::mem::take(&mut self.is_away) {
            log::line(format_args!("egress: the proxy is back, and has its rules"));
        }
        self.failed = 0;
        self.health.checked(0);
        self.next = Instant::now() + self.every;
    }

    /// The proxy says that it does not work as it should. Whether the instance admin is to be told.
    fn is_ill(&mut self) -> bool {
        log::line(format_args!(
            "egress: the proxy does not serve every caller; its log says which"
        ));
        self.count()
    }

    /// Whether the instance admin is to be told.
    fn failed(&mut self, error: &io::Error) -> bool {
        if !std::mem::replace(&mut self.is_away, true) {
            log::line(format_args!(
                "egress: the proxy is away, and nobody goes out: {error}"
            ));
        }
        if Instant::now() < self.next {
            return false;
        }
        self.count()
    }

    fn count(&mut self) -> bool {
        self.next = Instant::now() + self.every;
        self.failed = self.failed.saturating_add(1);
        self.health.checked(self.failed);
        self.failed == FAILURES
    }
}

/// A connection to the proxy.
struct Proxy(Outgoing);

impl Proxy {
    /// Gives the last rules, and says which they are.
    async fn configure(
        &mut self,
        rules: &mut watch::Receiver<EgressRules>,
    ) -> io::Result<EgressRules> {
        let rules = rules.borrow_and_update().clone();
        let configure = EgressRequest::Configure(Box::new(rules.clone()));
        if self.ask(configure, EgressReply::Configured).await? {
            Ok(rules)
        } else {
            Err(io::Error::other("it refused; its log says why"))
        }
    }

    /// Sends `request`, which must be answered with `expected`, or refused: then this gives false.
    async fn ask(&mut self, request: EgressRequest, expected: EgressReply) -> io::Result<bool> {
        match self.answer(request).await? {
            Ok(reply) if reply == expected => Ok(true),
            Ok(_) => Err(io::Error::other("it answered another question")),
            Err(_) => Ok(false),
        }
    }

    /// Whom it refused since this was last asked.
    async fn refusals(&mut self) -> io::Result<Vec<EgressRefusal>> {
        match self.answer(EgressRequest::Refusals).await? {
            Ok(EgressReply::Refused(refusals)) => Ok(refusals),
            Ok(_) | Err(_) => Err(io::Error::other("it does not say whom it refused")),
        }
    }

    async fn answer(
        &mut self,
        request: EgressRequest,
    ) -> io::Result<Result<EgressReply, ClientError>> {
        let id = self.0.next_request()?;
        match self.0.exchange(&request.message(id)).await? {
            EgressMessage::Response(response) if response.request_id == id => Ok(response.result),
            Message::Request(_)
            | Message::Response(_)
            | Message::Cancel(_)
            | Message::Token(_)
            | Message::Ping
            | Message::Pong => Err(io::Error::other("it answered nothing that was asked")),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
