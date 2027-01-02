//! The instances of AI processes and plugins, which the Core has systemd start and stop (spine AD-24, D166,
//! D175; Story 10.1).
//!
//! The Core starts no process itself. It asks the units helper, whose answer says little: `queued` is a job of
//! systemd, not an instance that runs, and `failed`, or a connection closed without an answer, says that nobody
//! knows ([`Changed`]). So the Core asks whether the unit runs after either, until it says what was wanted or a
//! bound is over. An instance that ends has its cgroup until its last process is gone, and is none that runs.
//!
//! systemd makes the directory of an instance before the instance, and removes it after. So the Core makes the
//! socket once the instance runs, and the instance tries to connect until the socket is there. What an instance
//! needs to know, a secret of a provider first, it is given over that socket once the Core verified it (AD-25):
//! no file and no credential of systemd has it.
//!
//! No role of this version starts an instance: the release gates do, with the test doubles.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::{Mutex, oneshot};
use tokio::time::{Instant, sleep, timeout};
use vilicus_types::Id;

use crate::household::Household;
use crate::log;
use crate::passkeys::access::Access;
use crate::plugin_state::OwnedPlugin;
use crate::sockets::race::{First, first};
use crate::sockets::{
    Change, Changed, Limits, PeerUnit, Running, SocketError, Sockets, Stop, Tools, UnitCgroups,
    UnitsHelper,
};
use crate::tokens::Tokens;

/// Longest name of an instance, which the units helper refuses beyond: systemd runs each under a user named
/// after it.
pub const MAX_NAME_LEN: usize = 28;

/// Longest name of a provider in that of an instance: what the longest role and a member leave.
pub const MAX_PROVIDER_LEN: usize = 8;

/// The templates of the instances.
const AI: &str = "vilicus-ai@";
const PLUGIN: &str = "vilicus-plugin@";

/// The cgroup that holds those of all instances, `Slice=` of the templates.
const SLICE: &str = "vilicus.slice/vilicus-instances.slice";

/// Characters that stand for a member.
const MEMBER_LEN: usize = 8;

/// Characters that stand for a task.
const TASK_LEN: usize = 16;

/// What an AI process does (`doc/ai-safety.md` section 8): one process for each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AiRole {
    /// Reads what nobody trusts.
    Reader,
    /// Has the tools.
    Planner,
    /// Writes text.
    Drafter,
    /// Searches the web for one task. Several run at once, so it is the one role whose process is named after it.
    Researcher {
        /// The task.
        task: Id,
    },
}

/// The name of a provider, a short one of lowercase letters and digits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provider(String);

impl Provider {
    /// `None` for a name that is empty, longer than [`MAX_PROVIDER_LEN`] or of other characters.
    pub fn parse(name: &str) -> Option<Self> {
        let is_provider =
            (1..=MAX_PROVIDER_LEN).contains(&name.len()) && name.bytes().all(is_plain);
        is_provider.then(|| Self(name.to_owned()))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Which AI process an instance is, and so whoever is at the other end of its connections (AD-24). The name of
/// its unit has a part of this only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AiProcess {
    /// What it does.
    pub role: AiRole,
    /// For whom.
    pub member: Id,
    /// With whose model.
    pub provider: Provider,
}

impl AiProcess {
    /// Its name in that of its unit.
    fn name(&self) -> String {
        let role = match self.role {
            AiRole::Reader => "reader",
            AiRole::Planner => "planner",
            AiRole::Drafter => "drafter",
            AiRole::Researcher { task } => return format!("researcher-{}", short(task, TASK_LEN)),
        };
        let member = short(self.member, MEMBER_LEN);
        format!("{role}-{member}-{}", self.provider.as_str())
    }
}

/// An AI process or a plugin, one instance of its unit template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instance {
    unit: PeerUnit,
    kind: Kind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Kind {
    Ai(AiProcess),
    /// By the id that what it writes has as its source, with whose it is.
    Plugin(OwnedPlugin),
}

impl Instance {
    /// The one of `process`: `vilicus-ai@researcher-<task>.service` for a researcher, and
    /// `vilicus-ai@<role>-<member>-<provider>.service` for any other. `None` for a name the units helper refuses,
    /// which none of these is.
    ///
    /// The whole id of a member or a task does not fit: the member is its last 40 bits, all of them random, and the
    /// task its last 80, of which 74 are. Two members of a household have the same ones with a probability of one in
    /// 10^12, and the name then belongs to the one that was started first.
    pub fn ai(process: AiProcess) -> Option<Self> {
        Self::named(AI, &process.name(), Kind::Ai(process))
    }

    /// The plugin `name` of the household, `vilicus-plugin@<name>.service`, whose id is `id`; `None` for a name the units
    /// helper refuses.
    pub fn plugin(name: &str, id: Id) -> Option<Self> {
        Self::named(PLUGIN, name, Kind::Plugin(OwnedPlugin { id, owner: None }))
    }

    /// The plugin `name` of `member`, as [`plugin`](Self::plugin) has one of the household. It runs while they are
    /// unlocked, and acts for nobody else (D95, D111).
    pub fn plugin_of(name: &str, id: Id, member: Id) -> Option<Self> {
        let owner = Some(member);
        Self::named(PLUGIN, name, Kind::Plugin(OwnedPlugin { id, owner }))
    }

    fn named(template: &str, name: &str, kind: Kind) -> Option<Self> {
        let unit = format!("{template}{name}.service");
        name_in(template, &unit)?;
        let unit = PeerUnit::parse(&unit)?;
        Some(Self { unit, kind })
    }

    /// Its unit.
    pub fn unit(&self) -> &PeerUnit {
        &self.unit
    }

    /// The AI process it is; `None` for a plugin.
    pub fn process(&self) -> Option<&AiProcess> {
        match &self.kind {
            Kind::Ai(process) => Some(process),
            Kind::Plugin(_) => None,
        }
    }

    /// The id of the plugin it is; `None` for an AI process.
    pub fn plugin_id(&self) -> Option<Id> {
        self.owned_plugin().map(|plugin| plugin.id)
    }

    /// The plugin it is, with whose it is; `None` for an AI process.
    pub(crate) fn owned_plugin(&self) -> Option<OwnedPlugin> {
        match self.kind {
            Kind::Ai(_) => None,
            Kind::Plugin(plugin) => Some(plugin),
        }
    }

    /// The member whose plugin it is; `None` for an AI process and for a plugin of the household.
    pub fn owner(&self) -> Option<Id> {
        self.owned_plugin()?.owner
    }
}

impl fmt::Display for Instance {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.unit.fmt(formatter)
    }
}

/// The name of the instance in that of its unit; `None` for a unit that is none of `template` the units helper
/// takes.
fn name_in<'a>(template: &str, unit: &'a str) -> Option<&'a str> {
    let name = unit.strip_prefix(template)?.strip_suffix(".service")?;
    let is_name = name.len() <= MAX_NAME_LEN
        && name.bytes().next().is_some_and(is_plain)
        && name.bytes().all(|byte| is_plain(byte) || byte == b'-');
    is_name.then_some(name)
}

fn is_plain(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

/// The last bits of `id`, five to each of `len` characters. The last 62 of an id are random, and 12 of the 18
/// before them (RFC 9562).
fn short(id: Id, len: usize) -> String {
    const DIGITS: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let bits = u128::from_be_bytes(id.to_bytes());
    (0..len)
        .rev()
        .map(|digit| char::from(DIGITS[(bits >> (5 * digit) & 31) as usize]))
        .collect()
}

/// How long the Core waits for systemd.
#[derive(Clone, Copy, Debug)]
struct Bounds {
    /// For one answer of the units helper.
    answer: Duration,
    /// For an instance to run.
    start: Duration,
    /// For one to end, above `TimeoutStopSec=` of the templates.
    stop: Duration,
    /// Time between two questions whether it runs.
    again: Duration,
    /// Time between two looks for instances that run and are not served.
    strangers: Duration,
}

impl Bounds {
    /// `[ASSUMPTION]`, but for the first.
    const CORE: Self = Self {
        answer: Limits::CORE.cgroup,
        start: Duration::from_secs(10),
        stop: Duration::from_secs(15),
        again: Duration::from_millis(500),
        strangers: Duration::from_secs(30),
    };
}

/// Why an instance was not started.
#[derive(Debug)]
#[non_exhaustive]
pub enum NotStarted {
    /// The kill switch holds, or was triggered meanwhile, or nobody knows yet whether it holds. It does not run.
    KillSwitch,
    /// It is a plugin of a member who is locked, or was locked meanwhile. It does not run.
    OwnerLocked,
    /// The units helper refused it: nothing was done.
    Refused,
    /// Its name is that of another instance, which runs: nothing was done. Neither is ever given the other's process.
    NameTaken,
    /// Nobody could say whether something runs under its name: nothing was done.
    Unknown,
    /// What ran under its name before may run still. It has no socket.
    MayRun,
    /// It did not run in time. systemd was asked to stop it, in case it does later.
    DoesNotRun,
    /// It ran, and its socket could not be made. systemd was asked to stop it.
    Socket(SocketError),
}

impl fmt::Display for NotStarted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KillSwitch => formatter.write_str("the kill switch holds, or nobody knows yet"),
            Self::OwnerLocked => formatter.write_str("the member whose plugin it is is locked"),
            Self::Refused => formatter.write_str("the units helper refused to start it"),
            Self::NameTaken => formatter.write_str("another instance has its name"),
            Self::Unknown => formatter.write_str("nobody says whether its name is free"),
            Self::MayRun => formatter.write_str("what had its name is not known to have ended"),
            Self::DoesNotRun => formatter.write_str("it did not run in time"),
            // systemd makes the directory before the instance.
            Self::Socket(SocketError::NoDirectory(path)) => write!(
                formatter,
                "its socket: the Core does not see {}. Unless the instance ended at once, the file system of \
                 these directories was mounted after the Core started: systemctl restart vilicus.target",
                path.display()
            ),
            Self::Socket(error) => write!(formatter, "its socket: {error}"),
        }
    }
}

impl std::error::Error for NotStarted {}

/// Why an instance is not known to have ended. It has no socket any more, unless its name is another's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotStopped {
    /// The units helper refused it: systemd did nothing.
    Refused,
    /// Its name is that of another instance, which runs: nothing was done.
    NameTaken,
    /// It runs, or nobody could say that it ended in time.
    MayRun,
}

impl fmt::Display for NotStopped {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Refused => "the units helper refused to stop it",
            Self::NameTaken => "another instance has its name",
            Self::MayRun => "it is not known to have ended",
        })
    }
}

impl std::error::Error for NotStopped {}

/// Why a plugin is not known to be removed. What was not done is done by another removal.
#[derive(Debug)]
#[non_exhaustive]
pub enum NotRemoved {
    /// It is not known to have ended. Its state is removed, unless its name is another's.
    Stop(NotStopped),
    /// Its state could not be removed.
    State(std::io::Error),
}

impl fmt::Display for NotRemoved {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stop(error) => error.fmt(formatter),
            Self::State(error) => write!(formatter, "its state: {error}"),
        }
    }
}

impl std::error::Error for NotRemoved {}

/// Starts and stops the instances, one change at a time, each with its socket.
///
/// The kill switch (Story 10.9) stops all of them, and none starts until it is lifted. No plugin says yet whether it
/// reaches the network, so each is taken for one that does.
///
/// A plugin of a member is started while they are unlocked alone, and is stopped as they are locked (D111), also when
/// they were unlocked again since: it ends with the opening of their partition that it began in.
///
/// What is over for either reason is cut off at once, whatever change is under way, and its process is stopped when that
/// change is done.
///
/// What it serves is what it started, as the instance it was started as. Anything else that runs under the name of
/// an instance is stopped, as soon as it is seen: what an earlier Core left, what somebody else started, and what did
/// not end when it was told to. An instance that lost its Core would run on with nobody to talk to.
pub struct Instances<T> {
    changes: Arc<Changes<T>>,
}

struct Changes<T> {
    sockets: Arc<Sockets>,
    helper: Arc<UnitsHelper>,
    tools: Arc<T>,
    tokens: Tokens,
    household: Household,
    /// The instances that are served. Locked for as long as a change lasts.
    served: Mutex<HashMap<PeerUnit, Served>>,
    /// Those that have a socket or are about to, each with what it ends with: what the kill switch and a lock cut off
    /// without waiting for a change.
    ends: StdMutex<HashMap<PeerUnit, EndsWith>>,
    bounds: Bounds,
}

/// Whose plugin runs, and in which opening of their partition.
#[derive(Clone, Copy, PartialEq, Eq)]
struct OfMember {
    member: Id,
    opening: u64,
}

/// What an instance ends with.
#[derive(Clone)]
struct EndsWith {
    /// The kill switch, as it is triggered next.
    run: Stop,
    /// For a plugin of a member, their lock.
    of_member: Option<OfMember>,
}

/// An instance that is served.
struct Served {
    instance: Instance,
    ends: EndsWith,
    /// Of this start of it, and no other.
    start: Arc<()>,
    /// How many asked for it, and heard that they have it or may still.
    askers: usize,
}

impl<T: Tools> Instances<T> {
    /// With the sockets of the Core, the units helper of the host, the tools of the instances, and the logins of the Core,
    /// which have the tokens they call them with and say who is unlocked.
    pub fn new(
        sockets: Arc<Sockets>,
        helper: Arc<UnitsHelper>,
        tools: Arc<T>,
        access: &Access,
    ) -> Self {
        let (tokens, household) = (access.tokens().clone(), access.household().clone());
        Self::within(sockets, helper, tools, tokens, household, Bounds::CORE)
    }

    fn within(
        sockets: Arc<Sockets>,
        helper: Arc<UnitsHelper>,
        tools: Arc<T>,
        tokens: Tokens,
        household: Household,
        bounds: Bounds,
    ) -> Self {
        let runtime = sockets.runtime().clone();
        let changes = Arc::new(Changes {
            sockets,
            helper,
            tools,
            tokens,
            household,
            served: Mutex::default(),
            ends: StdMutex::default(),
            bounds,
        });
        runtime.spawn(stop_strangers(Arc::downgrade(&changes)));
        runtime.spawn(stop_what_is_over(Arc::downgrade(&changes)));
        Self { changes }
    }

    /// Has systemd start `instance`, and makes its socket. When this returns it ran and can connect; it may
    /// have ended since. One that is served already is left as it is.
    ///
    /// A caller that goes away before, as the request of a client that leaves does, undoes the start: nobody would
    /// know of the instance to stop it. One that somebody else asked for stays.
    pub async fn start(&self, instance: &Instance) -> Result<(), NotStarted> {
        let (tell, told) = oneshot::channel();
        let (hear, heard) = oneshot::channel();
        let (changes, instance) = (Arc::clone(&self.changes), instance.clone());
        tokio::spawn(async move {
            let started = changes.start(&instance).await;
            let start = started.as_ref().ok().cloned();
            // The caller that went away is known by the next line.
            let _ = tell.send(started.map(drop));
            if let Some(start) = start
                && heard.await.is_err()
            {
                changes.undo(&instance, &start).await;
            }
        });
        // The task ends otherwise only with the runtime, or by a panic, which aborts (D131).
        let started = told.await.unwrap_or(Err(NotStarted::DoesNotRun));
        let _ = hear.send(());
        started
    }

    /// Cuts `instance` off, its open connections included, then has systemd stop it. So it reaches nothing of the
    /// Core from then on, also when nobody can say that it ended. It goes on when its caller goes away.
    pub async fn stop(&self, instance: &Instance) -> Result<(), NotStopped> {
        let (changes, instance) = (Arc::clone(&self.changes), instance.clone());
        let stopping = tokio::spawn(async move { changes.stop(&instance).await });
        stopping.await.unwrap_or(Err(NotStopped::MayRun))
    }

    /// [Stops](Self::stop) the plugin that `instance` is, and removes its state, whether or not its owner is unlocked. It
    /// stores nothing any more. It goes on when its caller goes away. Whoever calls it records it, with the member.
    pub async fn remove(&self, instance: &Instance) -> Result<(), NotRemoved> {
        let (changes, instance) = (Arc::clone(&self.changes), instance.clone());
        let removing = tokio::spawn(async move { changes.remove(&instance).await });
        let gone = || Err(NotRemoved::Stop(NotStopped::MayRun));
        removing.await.unwrap_or_else(|_| gone())
    }
}

impl<T: Tools> Changes<T> {
    /// Gives what [`undo`](Self::undo) takes.
    async fn start(&self, instance: &Instance) -> Result<Arc<()>, NotStarted> {
        let mut served = self.served.lock().await;
        let started = self.start_in(&mut served, instance).await;
        if let Err(error) = &started {
            log::line(format_args!("{instance}: not started: {error}"));
        }
        started
    }

    async fn start_in(
        &self,
        served: &mut HashMap<PeerUnit, Served>,
        instance: &Instance,
    ) -> Result<Arc<()>, NotStarted> {
        let unit = &instance.unit;
        let run = self.tokens.run().ok_or(NotStarted::KillSwitch)?;
        let of_member = match instance.owner() {
            Some(member) => {
                let opening = self.household.opening_of(member);
                let opening = opening.ok_or(NotStarted::OwnerLocked)?;
                Some(OfMember { member, opening })
            }
            None => None,
        };
        let ends = EndsWith { run, of_member };
        let running = self.running(unit).await.ok_or(NotStarted::Unknown)?;
        if running != Running::No {
            match served.get_mut(unit) {
                Some(other) if other.instance != *instance => return Err(NotStarted::NameTaken),
                Some(same)
                    if running == Running::Yes
                        && same.ends.of_member == ends.of_member
                        && !same.ends.run.has_begun()
                        && self.sockets.is_listening(unit) =>
                {
                    same.askers += 1;
                    return Ok(Arc::clone(&same.start));
                }
                _ => {}
            }
        }
        // Of one that ended by itself, the socket. Of anything else that has the name, all.
        served.remove(unit);
        self.sockets.cut_off(unit).await;
        if running != Running::No {
            self.end(unit).await.map_err(|_| NotStarted::MayRun)?;
        }
        if self.ask(Change::Start, unit).await == Changed::Refused {
            return Err(NotStarted::Refused);
        }
        let becomes = self.becomes(unit, Running::Yes, self.bounds.start);
        let started = match first(ends.run.begun(), becomes).await {
            First::A(()) => Err(NotStarted::KillSwitch),
            First::B(true) => self.listen_for(instance, &ends).await,
            First::B(false) => Err(NotStarted::DoesNotRun),
        };
        if let Err(error) = started {
            self.ends().remove(unit);
            self.ask(Change::Stop, unit).await;
            return Err(error);
        }
        log::line(format_args!("{unit}: started"));
        let start = Arc::default();
        let one = Served {
            instance: instance.clone(),
            ends,
            start: Arc::clone(&start),
            askers: 1,
        };
        served.insert(unit.clone(), one);
        Ok(start)
    }

    /// Stops the instance that `start` began, unless it was stopped since or somebody else asked for it.
    async fn undo(&self, instance: &Instance, start: &Arc<()>) {
        let mut served = self.served.lock().await;
        let unit = &instance.unit;
        let Some(one) = served.get_mut(unit) else {
            return;
        };
        if !Arc::ptr_eq(&one.start, start) {
            return;
        }
        one.askers -= 1;
        if one.askers == 0 {
            log::line(format_args!("{unit}: whoever started it went away"));
            served.remove(unit);
            self.ends().remove(unit);
            self.sockets.cut_off(unit).await;
            // Said by the log.
            let _ = self.end(unit).await;
        }
    }

    async fn stop(&self, instance: &Instance) -> Result<(), NotStopped> {
        let mut served = self.served.lock().await;
        let unit = &instance.unit;
        let is_other = |other: &Served| other.instance != *instance;
        if served.get(unit).is_some_and(is_other) {
            return Err(NotStopped::NameTaken);
        }
        served.remove(unit);
        self.ends().remove(unit);
        self.sockets.cut_off(unit).await;
        self.end(unit).await
    }

    async fn remove(&self, instance: &Instance) -> Result<(), NotRemoved> {
        let stopped = self.stop(instance).await;
        if stopped == Err(NotStopped::NameTaken) {
            return Err(NotRemoved::Stop(NotStopped::NameTaken));
        }
        if let Some(plugin) = instance.owned_plugin() {
            let removed = self.tools.remove_state(plugin).await;
            removed.map_err(NotRemoved::State)?;
        }
        stopped.map_err(NotRemoved::Stop)
    }

    /// Has systemd stop `unit`, which was cut off.
    async fn end(&self, unit: &PeerUnit) -> Result<(), NotStopped> {
        let ended = if self.ask(Change::Stop, unit).await == Changed::Refused {
            Err(NotStopped::Refused)
        } else if self.becomes(unit, Running::No, self.bounds.stop).await {
            Ok(())
        } else {
            Err(NotStopped::MayRun)
        };
        match &ended {
            Ok(()) => log::line(format_args!("{unit}: stopped")),
            Err(error) => log::line(format_args!("{unit}: not stopped: {error}")),
        }
        ended
    }

    fn ends(&self) -> MutexGuard<'_, HashMap<PeerUnit, EndsWith>> {
        self.ends.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Why an instance that ends with `ends` is over: the kill switch was triggered since, or the partition of its owner
    /// closed, whether or not either is undone.
    fn over(&self, ends: &EndsWith) -> Option<NotStarted> {
        if ends.run.has_begun() {
            return Some(NotStarted::KillSwitch);
        }
        let one = ends.of_member?;
        let is_open = self.household.opening_of(one.member) == Some(one.opening);
        (!is_open).then_some(NotStarted::OwnerLocked)
    }

    /// Gives `instance` its socket, unless it is over since it was asked for.
    async fn listen_for(&self, instance: &Instance, ends: &EndsWith) -> Result<(), NotStarted> {
        // Known before there is a socket, and looked at after: what ends it finds it, or it finds what ended it.
        self.ends().insert(instance.unit.clone(), ends.clone());
        self.listen(instance).map_err(NotStarted::Socket)?;
        if let Some(why) = self.over(ends) {
            self.sockets.cut_off(&instance.unit).await;
            return Err(why);
        }
        Ok(())
    }

    /// Cuts off the instances that are over, whatever change is under way, and has systemd stop them when that change is
    /// done. It waits for none of it, so that the next lock and the kill switch are heard.
    fn stop_what_is_over(self: &Arc<Self>) {
        let mut over = Vec::new();
        for (unit, ends) in self.ends().extract_if(|_, ends| self.over(ends).is_some()) {
            let why = match ends.run.has_begun() {
                true => "the kill switch was triggered",
                false => "its owner was locked",
            };
            log::line(format_args!("{unit}: {why}"));
            // Here, and not in the task: a start that comes next makes another socket, once it has `ends`.
            over.push((unit.clone(), self.sockets.cut_off(&unit)));
        }
        if over.is_empty() {
            return;
        }
        let changes = Arc::clone(self);
        tokio::spawn(async move {
            let mut served = changes.served.lock().await;
            for (unit, cut) in over {
                cut.await;
                // It may have been stopped since, or be another start of it.
                let is_over = |one: &Served| changes.over(&one.ends).is_some();
                if served.get(&unit).is_some_and(is_over) {
                    served.remove(&unit);
                    // Nobody waits here for the end of one, which would keep the next from being stopped: what runs still
                    // is stopped again as one that is not served.
                    if changes.ask(Change::Stop, &unit).await == Changed::Refused {
                        log::line(format_args!("{unit}: not stopped: {}", NotStopped::Refused));
                    }
                }
            }
        });
    }

    /// Has systemd stop the instances that run and are not served. It does not wait for their end, which would
    /// hold up every other change: the next look finds what still runs, and tries again.
    async fn stop_strangers(&self) {
        for unit in self.sockets.units_in(SLICE) {
            let is_instance = |template| name_in(template, unit.as_str()).is_some();
            if !is_instance(AI) && !is_instance(PLUGIN) {
                continue;
            }
            // Taken for each, so that a change somebody waits for has its turn.
            let mut served = self.served.lock().await;
            // One that somebody restarted has another directory, and no socket in it.
            if served.contains_key(&unit) && self.sockets.is_listening(&unit) {
                continue;
            }
            // It may have ended since it was listed.
            if self.running(&unit).await == Some(Running::No) {
                continue;
            }
            log::line(format_args!(
                "{unit}: runs, and this Core does not serve it"
            ));
            served.remove(&unit);
            self.sockets.cut_off(&unit).await;
            if self.ask(Change::Stop, &unit).await == Changed::Refused {
                log::line(format_args!("{unit}: not stopped: {}", NotStopped::Refused));
            }
        }
    }

    fn listen(&self, instance: &Instance) -> Result<(), SocketError> {
        let cgroups = Arc::clone(&self.helper) as Arc<dyn UnitCgroups>;
        let (tools, tokens) = (Arc::clone(&self.tools), self.tokens.clone());
        self.sockets
            .listen_instance(instance.clone(), cgroups, tools, tokens)
    }

    async fn ask(&self, change: Change, unit: &PeerUnit) -> Changed {
        timeout(self.bounds.answer, self.helper.change(change, unit))
            .await
            .unwrap_or(Changed::Unknown)
    }

    /// Whether `unit` runs; `None` when nobody says.
    async fn running(&self, unit: &PeerUnit) -> Option<Running> {
        let running = timeout(self.bounds.answer, self.helper.running(unit));
        running.await.ok()?.ok()
    }

    /// Whether systemd says within `bound` that `unit` is as `wanted`.
    async fn becomes(&self, unit: &PeerUnit, wanted: Running, bound: Duration) -> bool {
        let deadline = Instant::now() + bound;
        while self.running(unit).await != Some(wanted) {
            if Instant::now() >= deadline {
                return false;
            }
            sleep(self.bounds.again).await;
        }
        true
    }
}

/// Stops what runs and is not served, at once and again and again, for as long as somebody has the instances.
async fn stop_strangers<T: Tools>(changes: Weak<Changes<T>>) {
    while let Some(changes) = changes.upgrade() {
        changes.stop_strangers().await;
        let pause = changes.bounds.strangers;
        drop(changes);
        sleep(pause).await;
    }
}

/// Stops the instances as the kill switch is triggered, and the plugins of a member as they are locked, for as long as
/// somebody has them.
async fn stop_what_is_over<T: Tools>(changes: Weak<Changes<T>>) {
    let Some(upgraded) = changes.upgrade() else {
        return;
    };
    let (mut stops, mut locks) = (upgraded.tokens.stops(), upgraded.household.locks());
    drop(upgraded);
    while let Some(changes) = changes.upgrade() {
        changes.stop_what_is_over();
        let pause = changes.bounds.strangers;
        drop(changes);
        // Nobody says that the instances are gone: it looks.
        let heard = timeout(pause, first(stops.changed(), locks.changed())).await;
        if let Ok(First::A(Err(_)) | First::B(Err(_))) = heard {
            return;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
