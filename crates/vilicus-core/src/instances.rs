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

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::time::{Instant, sleep, timeout};
use vilicus_types::Id;

use crate::log;
use crate::sockets::{
    Change, Changed, Limits, PeerGreeting, PeerUnit, Running, SocketError, Sockets, Tools,
    UnitCgroups, UnitsHelper,
};

/// Longest name of an instance, which the units helper refuses beyond: systemd runs each under a user named
/// after it.
pub const MAX_NAME_LEN: usize = 28;

/// Longest name of a provider in that of an instance: what the longest role and a member leave.
pub const MAX_PROVIDER_LEN: usize = 8;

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
    Plugin,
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
        Self::named("vilicus-ai@", &process.name(), Kind::Ai(process))
    }

    /// The plugin `name`, `vilicus-plugin@<name>.service`; `None` for a name the units helper refuses.
    pub fn plugin(name: &str) -> Option<Self> {
        Self::named("vilicus-plugin@", name, Kind::Plugin)
    }

    fn named(template: &str, name: &str, kind: Kind) -> Option<Self> {
        let is_name = name.len() <= MAX_NAME_LEN
            && name.bytes().next().is_some_and(is_plain)
            && name.bytes().all(|byte| is_plain(byte) || byte == b'-');
        let unit = PeerUnit::parse(&format!("{template}{name}.service"))?;
        is_name.then_some(Self { unit, kind })
    }

    /// Its unit.
    pub fn unit(&self) -> &PeerUnit {
        &self.unit
    }
}

impl fmt::Display for Instance {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.unit.fmt(formatter)
    }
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
}

impl Bounds {
    /// `[ASSUMPTION]`, but for the first.
    const CORE: Self = Self {
        answer: Limits::CORE.cgroup,
        start: Duration::from_secs(10),
        stop: Duration::from_secs(15),
        again: Duration::from_millis(500),
    };
}

/// Why an instance was not started.
#[derive(Debug)]
#[non_exhaustive]
pub enum NotStarted {
    /// The units helper refused it: nothing was done.
    Refused,
    /// It did not run in time. systemd was asked to stop it, in case it does later.
    DoesNotRun,
    /// It ran, and its socket could not be made. systemd was asked to stop it.
    Socket(SocketError),
}

impl fmt::Display for NotStarted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused => formatter.write_str("the units helper refused to start it"),
            Self::DoesNotRun => formatter.write_str("it did not run in time"),
            Self::Socket(error) => write!(formatter, "its socket: {error}"),
        }
    }
}

impl std::error::Error for NotStarted {}

/// Why an instance is not known to have ended. It has no socket any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotStopped {
    /// The units helper refused it: systemd did nothing.
    Refused,
    /// It runs, or nobody could say that it ended in time.
    MayRun,
}

impl fmt::Display for NotStopped {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Refused => "the units helper refused to stop it",
            Self::MayRun => "it is not known to have ended",
        })
    }
}

impl std::error::Error for NotStopped {}

/// Starts and stops the instances, one change at a time, each with its socket.
pub struct Instances<T> {
    sockets: Arc<Sockets>,
    helper: Arc<UnitsHelper>,
    tools: Arc<T>,
    changing: Mutex<()>,
    bounds: Bounds,
}

impl<T: Tools> Instances<T> {
    /// With the sockets of the Core, the units helper of the host, and the tools of the AI processes.
    pub fn new(sockets: Arc<Sockets>, helper: Arc<UnitsHelper>, tools: Arc<T>) -> Self {
        Self::within(sockets, helper, tools, Bounds::CORE)
    }

    fn within(
        sockets: Arc<Sockets>,
        helper: Arc<UnitsHelper>,
        tools: Arc<T>,
        bounds: Bounds,
    ) -> Self {
        Self {
            sockets,
            helper,
            tools,
            changing: Mutex::new(()),
            bounds,
        }
    }

    /// Has systemd start `instance`, and makes its socket. When this returns it ran and can connect; it may
    /// have ended since. One that runs already, under an earlier Core for one, is taken as it is.
    pub async fn start(&self, instance: &Instance) -> Result<(), NotStarted> {
        let _changing = self.changing.lock().await;
        let unit = &instance.unit;
        if self.sockets.is_listening(unit) && self.running(unit).await == Some(Running::Yes) {
            return Ok(());
        }
        // That of an instance which ended by itself, in a directory that is gone.
        self.sockets.cut_off(unit).await;
        if self.ask(Change::Start, unit).await == Changed::Refused {
            return Err(NotStarted::Refused);
        }
        let started = if self.becomes(unit, Running::Yes, self.bounds.start).await {
            self.listen(instance).map_err(NotStarted::Socket)
        } else {
            Err(NotStarted::DoesNotRun)
        };
        match &started {
            Ok(()) => log::line(format_args!("{unit}: started")),
            Err(error) => {
                log::line(format_args!("{unit}: not started: {error}"));
                self.ask(Change::Stop, unit).await;
            }
        }
        started
    }

    /// Cuts `instance` off, its open connections included, then has systemd stop it. So it reaches nothing of the
    /// Core from then on, also when nobody can say that it ended.
    pub async fn stop(&self, instance: &Instance) -> Result<(), NotStopped> {
        let _changing = self.changing.lock().await;
        let unit = &instance.unit;
        self.sockets.cut_off(unit).await;
        let stopped = if self.ask(Change::Stop, unit).await == Changed::Refused {
            Err(NotStopped::Refused)
        } else if self.becomes(unit, Running::No, self.bounds.stop).await {
            Ok(())
        } else {
            Err(NotStopped::MayRun)
        };
        match &stopped {
            Ok(()) => log::line(format_args!("{unit}: stopped")),
            Err(error) => log::line(format_args!("{unit}: not stopped: {error}")),
        }
        stopped
    }

    fn listen(&self, instance: &Instance) -> Result<(), SocketError> {
        let unit = instance.unit.clone();
        let cgroups = Arc::clone(&self.helper) as Arc<dyn UnitCgroups>;
        match &instance.kind {
            Kind::Ai(process) => {
                self.sockets
                    .listen_ai(unit, process.clone(), cgroups, Arc::clone(&self.tools))
            }
            Kind::Plugin => self
                .sockets
                .listen_peer(unit, cgroups, Arc::new(PeerGreeting)),
        }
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

#[cfg(test)]
mod tests;
