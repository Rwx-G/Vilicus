//! The Core's Unix sockets (spine AD-12, AD-24, AD-55, D125; Story 5.3): the administration socket and
//! one socket for each peer unit, who may talk on each, and how much of the Core one client can hold.
//!
//! A connection goes through these steps, and any of them ends it:
//!
//! 1. **Accepted**, when its socket has a place for it: at most [`Limits::connections`] at once, the
//!    others wait in the kernel's queue. Each socket has its own places and its own task, so no peer
//!    keeps another, or the administrator, from being served. It has its own thread too, the only one
//!    that reads or closes its clients: what they pass with their bytes can make that wait ([`vilicus_peer::thread`]).
//! 2. **Verified**, before anything is read from it: a peer by its unit ([`vilicus_peer::identity`]), the
//!    administrator as uid 0. A client refused here is sent nothing.
//! 3. **Greeted**: its first frame is a `Hello` with the socket's protocol, a version the Core speaks
//!    and, on a peer socket, the unit already verified.
//! 4. **Served**: frames within the bounds of the socket's kind, requests answered by the socket's
//!    [`Service`].
//!
//! An AI process speaks MCP instead, on its own socket alone (I24). Its requests are complete in
//! themselves, so nothing greets first. The [`Tools`] answer it, and a plugin, once the capability token of a request
//! was admitted (`mcp`, `plugin`, [`tokens`](crate::tokens)).
//!
//! A peer connection also ends when the process verified exits, whoever still holds the socket. No
//! process is watched on the administration socket, so a silent client there is closed in time. What was
//! granted over a connection ends with it ([`Connection::bind`]).
//!
//! Every refusal is counted and logged, by a closed name and the numbers the kernel gives of the
//! client, never with anything the client sent. An intruder is alerted to the instance admin and recorded in
//! the audit log as well, rarely enough that nobody can flood either (`refusal`).
//!
//! The host's CLI is the client of the administration socket, and checks who listens there before it says
//! a word ([`AdminClient`]).
//!
//! Once the Core stops ([`Stop`]), the listening sockets close, a connection not greeted yet is closed,
//! and a request is answered `core.stopping`, retryable. The requests in progress go on for as long as
//! the runtime does: the end of the Core waits for the actions they began and not for them
//! ([`process`](crate::process)).

use std::collections::HashMap;
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::net::UnixListener;
use tokio::runtime::Handle;
use tokio::sync::Semaphore;
use tokio::time::sleep;

pub(crate) mod admin;
mod client;
mod connection;
mod directory;
mod frames;
mod mcp;
pub(crate) mod peer;
mod plugin;
pub(crate) mod race;
mod refusal;
mod stuck;
#[cfg(test)]
pub(crate) mod tests;

pub use client::{AdminClient, AskError, Server, explain};
#[cfg(test)]
pub(crate) use connection::not_served_errors;
pub use connection::{Connection, Peer, Service};
pub use directory::{PEERS_DIRECTORY, Peers, RUNTIME_DIRECTORY, SocketError};
pub(crate) use mcp::Sealed;
pub use mcp::Tools;
pub use peer::PeerGreeting;
pub use race::Stop;
pub use refusal::Refusal;
pub use vilicus_peer::{
    Change, Changed, ControlGroup, PeerUnit, Running, UnitCgroups, UnitsHelper,
};

use vilicus_peer::identity::{self, CGROUP_ROOT, Evidence, ExpectedUnit, Waits};
use vilicus_peer::thread::{ClientStream, ClosedThere, SocketThread};

use crate::alert::{Alerts, SocketName};
use crate::audit::Trail;
use crate::execution::Progress;
use crate::instances::Instance;
use crate::log;
use crate::tokens::{Process, Tokens};

use connection::{Greeted, Protocol};
use directory::Directory;
use mcp::Mcp;
use plugin::PluginCalls;
use race::{First, first};
use refusal::{Refusals, Refused};
use stuck::StuckWatch;

/// The socket of the units helper that answers the Core, in a directory systemd makes for its unit.
pub(crate) const HELPER_SOCKET: &str = "/run/vilicus/units/units.sock";

/// The user the administration socket accepts, and the one of the units helper.
const ROOT: u32 = 0;

/// The units helper the package installs.
pub fn units_helper() -> UnitsHelper {
    UnitsHelper::at(HELPER_SOCKET.into(), ROOT, |line| {
        log::line(format_args!("{line}"));
    })
}

/// Pause after the kernel refused to accept, when the Core has no descriptor left for example: the
/// client waits in the queue meanwhile.
const ACCEPT_AGAIN: Duration = Duration::from_millis(200);

/// How long the connections of a unit that is cut off have to end. A task is dropped where it waits, and nothing of
/// the Core holds a thread of the runtime for as long.
const CUT_OFF: Duration = Duration::from_secs(2);

/// What one client can take of the Core. `[ASSUMPTION]`: no document fixes these values. The first two
/// also bound its memory: each request in progress holds a frame and may wait with another. They are
/// meant for control sockets; the first data socket, whose frames are larger, needs its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Connections open at once on one socket.
    pub connections: usize,
    /// Requests in progress at once on one connection.
    pub requests: usize,
    /// Wait for systemd's word on a unit's cgroup.
    pub cgroup: Duration,
    /// Time after a question about a cgroup that got none, during which it is not asked again.
    pub cgroup_again: Duration,
    /// Wait for a whole `Hello`, from the moment the client is verified.
    pub hello: Duration,
    /// Wait for the next frame of a client whose process is not watched: that of the administration
    /// socket. A client that has nothing to ask keeps its connection with `Ping`.
    pub idle: Duration,
    /// Wait for the rest of a frame, once it started.
    pub frame: Duration,
    /// Wait for the peer to read an answer.
    pub reply: Duration,
    /// Wait for the service to answer a request. It is above the budget of a call of module code and
    /// the wait for its writer.
    pub answer: Duration,
    /// Time between two lines of one socket about one refusal: a client that comes back at once and
    /// again must not push everything else out of the journal.
    pub line: Duration,
    /// Time between two alerts to the instance admin about one kind of intruder on one socket, and two audit
    /// entries, or between two alerts about one socket that is stuck.
    pub alert: Duration,
    /// How long the thread of a socket may do one thing before the log says that it is stuck.
    pub stuck: Duration,
    /// How long before the instance admin is told.
    pub stuck_alert: Duration,
}

impl Limits {
    /// The Core's.
    pub const CORE: Self = Self {
        connections: 4,
        requests: 11,
        cgroup: Duration::from_secs(5),
        cgroup_again: Duration::from_secs(1),
        hello: Duration::from_secs(5),
        idle: Duration::from_secs(60),
        frame: Duration::from_secs(10),
        reply: Duration::from_secs(10),
        answer: Duration::from_secs(30),
        line: Duration::from_secs(10),
        alert: Duration::from_secs(60 * 60),
        stuck: Duration::from_secs(5),
        stuck_alert: Duration::from_secs(60),
    };

    /// Those of the check of a unit.
    fn waits(&self) -> Waits {
        Waits {
            answer: self.cgroup,
            again: self.cgroup_again,
        }
    }
}

const _: () =
    assert!(Limits::CORE.answer.as_secs() > 2 * vilicus_types::HANDLER_TIME_BUDGET.as_secs());

// A client that waits for the answer to its last request is not idle yet.
const _: () = assert!(Limits::CORE.idle.as_secs() > Limits::CORE.answer.as_secs());

/// Who a socket lets in.
enum Entry {
    /// Processes of one unit.
    Unit(ExpectedUnit),
    /// Processes of one user.
    User(u32),
}

/// One listening socket: what the task that accepts and the tasks of its connections share.
struct Listening<P> {
    name: SocketName,
    entry: Entry,
    alerts: Arc<Alerts>,
    protocol: P,
    refusals: Refusals,
    stop: Stop,
    /// This socket alone closes, and its connections end.
    closed: Stop,
    /// Its connections.
    open: Progress,
    limits: Limits,
}

impl<P> Listening<P> {
    /// Whether nobody is accepted any more.
    fn is_over(&self) -> bool {
        self.stop.has_begun() || self.closed.has_begun()
    }
}

/// What cuts off the unit of a socket.
struct Served {
    closed: Stop,
    open: Progress,
}

impl Served {
    fn new() -> Self {
        Self {
            closed: Stop::default(),
            open: Progress::new(),
        }
    }
}

/// The Core's sockets, in its runtime directory, which no other Core has while this lives.
pub struct Sockets {
    runtime: Handle,
    directory: Directory,
    cgroup_root: PathBuf,
    /// The units with a socket.
    peers: Mutex<HashMap<PeerUnit, Served>>,
    alerts: Arc<Alerts>,
    trail: Trail,
    stop: Stop,
    limits: Limits,
}

impl Sockets {
    /// Checks and prepares `directory`, for sockets served on `runtime` until `stop` begins; those of the
    /// peers go to their directories in `peers`. What people must hear of is raised in `alerts`, and what the
    /// audit log is to have goes to `trail`.
    pub fn open(
        runtime: Handle,
        directory: &Path,
        peers: Peers<'_>,
        stop: Stop,
        limits: Limits,
        alerts: Arc<Alerts>,
        trail: Trail,
    ) -> Result<Self, SocketError> {
        Ok(Self {
            runtime,
            directory: Directory::open(directory, peers)?,
            cgroup_root: CGROUP_ROOT.into(),
            peers: Mutex::default(),
            alerts,
            trail,
            stop,
            limits,
        })
    }

    /// These sockets, with the cgroups of a test.
    #[cfg(test)]
    pub(crate) fn with_cgroup_root(self, cgroup_root: PathBuf) -> Self {
        Self {
            cgroup_root,
            ..self
        }
    }

    /// The runtime they are served on.
    pub(crate) fn runtime(&self) -> &Handle {
        &self.runtime
    }

    /// The units that have a cgroup in that of `slice`, a path below the root of the cgroups. None when nothing of
    /// `slice` runs. Reads the memory of the kernel, never a disk.
    pub(crate) fn units_in(&self, slice: &str) -> Vec<PeerUnit> {
        let Ok(entries) = std::fs::read_dir(self.cgroup_root.join(slice)) else {
            return Vec::new();
        };
        let names = entries.filter_map(|entry| entry.ok()?.file_name().into_string().ok());
        names.filter_map(|name| PeerUnit::parse(&name)).collect()
    }

    /// Makes the administration socket and serves it to root with `service`.
    pub fn listen_admin<S: Service>(&self, service: Arc<S>) -> Result<(), SocketError> {
        self.serve(
            self.directory.admin()?,
            SocketName::Admin,
            Entry::User(ROOT),
            Greeted(service),
            &Served::new(),
        )
    }

    /// Makes the socket of `unit` and serves it with `service` to the processes of that unit, whose
    /// cgroup `cgroups` tells. A unit has one socket at a time, in the directory systemd made for it, so
    /// this comes after systemd started the unit.
    pub fn listen_peer<S: Service>(
        &self,
        unit: PeerUnit,
        cgroups: Arc<dyn UnitCgroups>,
        service: Arc<S>,
    ) -> Result<(), SocketError> {
        self.listen_unit(unit, cgroups, Greeted(service))
    }

    /// Makes the socket of `instance`, as [`listen_peer`](Self::listen_peer) does, and serves `tools` there to requests
    /// with a token of `tokens`: over MCP for an AI process, and over CBOR for a plugin.
    pub fn listen_instance<T: Tools>(
        &self,
        instance: Instance,
        cgroups: Arc<dyn UnitCgroups>,
        tools: Arc<T>,
        tokens: Tokens,
    ) -> Result<(), SocketError> {
        let instance = Arc::new(instance);
        let unit = instance.unit().clone();
        if instance.process().is_some() {
            let mcp = Mcp {
                instance,
                tools,
                tokens,
                process: Process::default(),
            };
            return self.listen_unit(unit, cgroups, mcp);
        }
        let calls = PluginCalls {
            instance,
            tools,
            tokens,
            process: Process::default(),
            is_personal: AtomicBool::new(false),
        };
        self.listen_peer(unit, cgroups, Arc::new(calls))
    }

    /// Whether `unit` has a socket, where it looks for it: systemd makes another directory for a unit that it
    /// starts again.
    pub(crate) fn is_listening(&self, unit: &PeerUnit) -> bool {
        let peers = self.peers.lock().unwrap_or_else(PoisonError::into_inner);
        peers.contains_key(unit) && self.directory.has_socket(unit)
    }

    /// Closes the socket of `unit`, if it has one, and tells its connections to end: at once, before what it gives is
    /// waited for. Once that is done no request of them is answered any more, and what was granted over them is undone. An
    /// action that began goes on to its audit entry.
    #[must_use = "its connections have not ended yet"]
    pub(crate) fn cut_off(&self, unit: &PeerUnit) -> impl Future<Output = ()> + Send + use<> {
        let served = {
            let mut peers = self.peers.lock().unwrap_or_else(PoisonError::into_inner);
            peers.remove(unit)
        };
        if let Some(served) = &served {
            served.closed.begin();
        }
        let unit = unit.clone();
        async move {
            let Some(Served { open, .. }) = served else {
                return;
            };
            if !open.none(tokio::time::Instant::now() + CUT_OFF).await {
                log::line(format_args!(
                    "peer/{unit}: closed, and a connection has not ended yet"
                ));
            }
        }
    }

    fn listen_unit<P: Protocol>(
        &self,
        unit: PeerUnit,
        cgroups: Arc<dyn UnitCgroups>,
        protocol: P,
    ) -> Result<(), SocketError> {
        let mut peers = self.peers.lock().unwrap_or_else(PoisonError::into_inner);
        if peers.contains_key(&unit) {
            return Err(SocketError::AlreadyListening(unit));
        }
        let listener = self.directory.peer(&unit)?;
        let expected = ExpectedUnit::new(unit.clone(), cgroups, self.cgroup_root.clone());
        let served = Served::new();
        self.serve(
            listener,
            SocketName::Peer(unit.clone()),
            Entry::Unit(expected),
            protocol,
            &served,
        )?;
        peers.insert(unit, served);
        Ok(())
    }

    fn serve<P: Protocol>(
        &self,
        listener: StdUnixListener,
        name: SocketName,
        entry: Entry,
        protocol: P,
        served: &Served,
    ) -> Result<(), SocketError> {
        let failed = |error| SocketError::Io {
            path: name.label().into(),
            error,
        };
        let _entered = self.runtime.enter();
        let listener = UnixListener::from_std(listener).map_err(failed)?;
        let thread = SocketThread::start().map_err(failed)?;
        let listening = Arc::new(Listening {
            entry,
            protocol,
            refusals: Refusals::new(
                name.clone(),
                &self.limits,
                Arc::clone(&self.alerts),
                self.trail.clone(),
            ),
            name,
            alerts: Arc::clone(&self.alerts),
            stop: self.stop.clone(),
            closed: served.closed.clone(),
            open: served.open.clone(),
            limits: self.limits,
        });
        self.runtime.spawn(accept(listener, thread, listening));
        Ok(())
    }
}

/// Accepts the clients of one socket, each into a task of its own, until the Core stops or the socket is
/// closed. The socket then closes, and so do the connections in its queue.
async fn accept<P: Protocol>(
    listener: UnixListener,
    thread: Arc<SocketThread>,
    listening: Arc<Listening<P>>,
) {
    // Closing it closes the clients in its queue.
    let listener = ClosedThere::new(listener, Arc::clone(&thread));
    let places = Arc::new(Semaphore::new(listening.limits.connections));
    let accepting = async {
        loop {
            let Ok(place) = Arc::clone(&places).acquire_owned().await else {
                return;
            };
            let accepted = listener.get().accept().await;
            // Counted before the look below: whoever closes the socket waits for every connection that passed it.
            let open = listening.open.begin();
            match accepted {
                Ok((stream, _)) if !listening.is_over() => {
                    let stream = ClientStream::new(stream, place, Arc::clone(&thread));
                    let listening = Arc::clone(&listening);
                    tokio::spawn(async move {
                        let _open = open;
                        client(stream, listening).await;
                    });
                }
                Ok((stream, _)) => {
                    drop(ClientStream::new(stream, place, Arc::clone(&thread)));
                    return;
                }
                Err(error) => {
                    let refused = Refused::by_kernel(Refusal::Io, &error);
                    listening.refusals.record(refused, None);
                    sleep(ACCEPT_AGAIN).await;
                }
            }
        }
    };
    let telling = async {
        let Listening {
            name,
            limits,
            alerts,
            ..
        } = &*listening;
        let mut stuck = StuckWatch::new(name.clone(), *limits, Arc::clone(alerts));
        loop {
            sleep(listening.limits.line.min(listening.limits.stuck)).await;
            listening.refusals.tell_due();
            stuck.look(thread.behind_since(), Instant::now());
        }
    };
    let over = first(listening.stop.begun(), listening.closed.begun());
    let ended = first(over, accepting);
    let (First::A(_) | First::B(())) = first(ended, telling).await;
    drop(listener);
    listening.refusals.tell_rest();
}

/// Verifies the client of `stream`, before anything is read from it, then serves it.
async fn client<P: Protocol>(stream: ClientStream, listening: Arc<Listening<P>>) {
    // The first thing done with it: the longer the wait, the likelier the process is gone.
    let evidence = match &listening.entry {
        Entry::Unit(_) => Evidence::of(stream.get()).map(Some),
        Entry::User(_) => Ok(None),
    };
    let found = identity::client(stream.get()).ok();
    let ended = async {
        let evidence = evidence.map_err(Refused::from)?;
        let peer = match (&listening.entry, &evidence) {
            (Entry::Unit(expected), Some(evidence)) => {
                let waits = listening.limits.waits();
                // Who is not known yet when the Core stops is closed, as those in the queue are.
                match first(listening.stop.begun(), expected.verify(evidence, &waits)).await {
                    First::A(()) => return Ok(()),
                    First::B(verified) => verified?,
                }
                Peer::Unit(expected.unit().clone())
            }
            (Entry::User(user), _) => {
                let client = identity::client(stream.get()).map_err(Refusal::from)?;
                if client.uid != *user {
                    return Err(Refusal::NotRoot.into());
                }
                Peer::Root
            }
            (Entry::Unit(_), None) => return Err(Refusal::NoPidfd.into()),
        };
        connection::serve(
            stream,
            &listening.protocol,
            Arc::new(Connection::new(peer)),
            evidence.as_ref().map(|evidence| &evidence.end),
            listening.stop.clone(),
            listening.limits,
        )
        .await
        .map_err(Refused::from)
    };
    // Dropped where it is when the unit is cut off.
    if let First::B(Err(refused)) = first(listening.closed.begun(), ended).await {
        listening.refusals.record(refused, found);
    }
}
