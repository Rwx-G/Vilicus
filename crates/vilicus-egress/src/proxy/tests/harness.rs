//! The whole proxy in this process: its control socket, its callers' sockets, the check of units. In the
//! place of the network it has a resolver with scripted answers, and a dialer that writes down the address
//! it was asked for and connects to a server of the test. In the place of systemd it has cgroup files that
//! say which units this process is of. Every client is this process.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::runtime::{Builder, Runtime};
use vilicus_peer::identity::ControlGroup;
use vilicus_peer::thread::SocketThread;
use vilicus_peer::{PeerUnit, UnitCgroups};
use vilicus_proto::egress::{
    Destination, EGRESS_PROTOCOL, EgressCaller, EgressMessage, EgressReply, EgressRequest,
    EgressRules, PrivateDestination, TunnelBudget,
};
use vilicus_proto::message::{FIRST_VERSION, Hello, HelloReply, Message};
use vilicus_proto::{SocketKind, frame};
use vilicus_types::{ClientError, Id, UtcMillis};

use crate::callers::{Callers, Directory};
use crate::control::Control;
use crate::dial::{Dial, Dialled};
use crate::dns::{Lookup, LookupError, Resolve};
use crate::household::{Household, KernelTables};
use crate::proxy::{Limits, Proxy};
use crate::rules::CORE_UNIT;

pub(super) const PLUGIN: &str = "vilicus-plugin@a.service";
pub(super) const AI: &str = "vilicus-ai@reader.service";
pub(super) const OTHER_PLUGIN: &str = "vilicus-plugin@b.service";
/// A caller this process is not.
pub(super) const STRANGER: &str = "vilicus-plugin@stranger.service";
pub(super) const BACKUP: &str = "vilicus-backup.service";

/// The host's own IPv6 address.
pub(super) const HOST_V6: &str = "2001:db8:113:99::2";

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("no test panicked with it")
}

/// Answers each name in turn from its script; the last answer repeats.
#[derive(Default)]
pub(super) struct Scripted {
    answers: Mutex<HashMap<String, VecDeque<Vec<IpAddr>>>>,
    asked: Mutex<Vec<String>>,
    silent: Mutex<HashSet<String>>,
    halved: Mutex<HashSet<String>>,
}

impl Scripted {
    pub(super) fn script(&self, host: &str, answers: &[&[&str]]) {
        let parsed = |answer: &&[&str]| {
            let addresses = answer.iter().map(|text| text.parse().expect("an address"));
            addresses.collect()
        };
        let answers = answers.iter().map(parsed).collect();
        lock(&self.answers).insert(host.to_owned(), answers);
    }

    pub(super) fn silence(&self, host: &str) {
        lock(&self.silent).insert(host.to_owned());
    }

    /// From here on, one family of `host` gets no answer.
    pub(super) fn halve(&self, host: &str) {
        lock(&self.halved).insert(host.to_owned());
    }

    pub(super) fn asked(&self) -> Vec<String> {
        lock(&self.asked).clone()
    }
}

impl Resolve for Scripted {
    fn resolve<'a>(&'a self, host: &'a str) -> Lookup<'a> {
        lock(&self.asked).push(host.to_owned());
        let is_silent = lock(&self.silent).contains(host);
        let answer = lock(&self.answers).get_mut(host).and_then(|left| {
            if left.len() > 1 {
                left.pop_front()
            } else {
                left.front().cloned()
            }
        });
        Box::pin(async move {
            if is_silent {
                std::future::pending::<()>().await;
            }
            answer.ok_or(LookupError::Failed)
        })
    }

    fn resolve_whole<'a>(&'a self, host: &'a str) -> Lookup<'a> {
        if lock(&self.halved).contains(host) {
            return Box::pin(async { Err(LookupError::Failed) });
        }
        self.resolve(host)
    }
}

/// Reaches the server of the test for any address but the black holes.
struct Recording {
    server: Mutex<SocketAddr>,
    dialled: Mutex<Vec<SocketAddr>>,
    black_holes: Mutex<Vec<SocketAddr>>,
}

impl Dial for Recording {
    fn dial(&self, address: SocketAddr) -> Dialled {
        lock(&self.dialled).push(address);
        let is_black_hole = lock(&self.black_holes).contains(&address);
        let server = *lock(&self.server);
        Box::pin(async move {
            if is_black_hole {
                std::future::pending::<()>().await;
            }
            TcpStream::connect(server).await
        })
    }
}

/// What systemd says of the Core's cgroup.
struct Systemd;

fn cgroup_of(unit: &str) -> String {
    format!("/system.slice/{unit}")
}

impl UnitCgroups for Systemd {
    fn control_group<'a>(&'a self, unit: &'a PeerUnit) -> ControlGroup<'a> {
        assert_eq!(unit.as_str(), CORE_UNIT, "the helper answers on no other");
        Box::pin(async { Ok(cgroup_of(CORE_UNIT)) })
    }
}

pub(super) fn quick() -> Limits {
    Limits {
        header: Duration::from_secs(1),
        ..Limits::EGRESS
    }
}

pub(super) struct Harness {
    pub(super) resolver: Arc<Scripted>,
    pub(super) directory: PathBuf,
    dialer: Arc<Recording>,
    received: Arc<Mutex<Vec<u8>>>,
    _runtime: Runtime,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

/// Where the kernel's tables of a host with this public IPv4 and IPv6 address are.
fn tables(directory: &Path, ipv4: &str, ipv6: &str) -> KernelTables {
    let tables = KernelTables {
        ipv4: directory.join("fib_trie"),
        ipv6: directory.join("if_inet6"),
    };
    let ipv4 = format!("  |-- 127.0.0.1\n     /32 host LOCAL\n  |-- {ipv4}\n     /32 host LOCAL\n");
    let ipv6 = u128::from(ipv6.parse::<Ipv6Addr>().expect("an address"));
    let ipv6 = format!("{ipv6:032x} 02 40 00 80 eth0\n");
    fs::write(&tables.ipv4, ipv4).expect("written");
    fs::write(&tables.ipv6, ipv6).expect("written");
    tables
}

impl Harness {
    pub(super) fn new() -> Self {
        Self::with(quick())
    }

    pub(super) fn with(limits: Limits) -> Self {
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let number = COUNT.fetch_add(1, Ordering::Relaxed);
        let name = format!("vilicus-egress-{}-{number}", std::process::id());
        let directory = std::env::temp_dir().join(name);
        fs::create_dir(&directory).expect("made");
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).expect("a mode");
        let run = directory.join("run");
        fs::create_dir(&run).expect("made");
        let cgroups = directory.join("cgroup");
        for unit in [CORE_UNIT, PLUGIN, OTHER_PLUGIN, AI, STRANGER, BACKUP] {
            let cgroup = cgroups.join(&cgroup_of(unit)[1..]);
            fs::create_dir_all(&cgroup).expect("made");
            let pid = if unit == STRANGER {
                1
            } else {
                std::process::id()
            };
            fs::write(cgroup.join("cgroup.procs"), format!("{pid}\n")).expect("written");
        }

        let received = Arc::default();
        let dialer = Arc::new(Recording {
            server: Mutex::new(echo_server(Arc::clone(&received))),
            dialled: Mutex::default(),
            black_holes: Mutex::default(),
        });
        let resolver = Arc::new(Scripted::default());
        let runtime = Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime");
        let entered = runtime.enter();
        let household = Household::new(
            tables(&directory, "203.0.113.2", HOST_V6),
            resolver.clone(),
            limits.lookup,
        );
        let proxy = Proxy::new(resolver.clone(), dialer.clone(), household, limits);
        let sockets = Directory::open(&run).expect("a directory");
        let listener = sockets.control().expect("a socket");
        let helper = Arc::new(Systemd);
        let callers = Callers::new(Arc::new(proxy), sockets, helper.clone(), cgroups.clone());
        let control = Control::new(callers, helper, cgroups, limits.waits()).expect("a control");
        let thread = SocketThread::start().expect("a thread");
        runtime.spawn(Arc::new(control).serve(listener, thread));
        drop(entered);
        Self {
            resolver,
            directory,
            dialer,
            received,
            _runtime: runtime,
        }
    }

    /// A proxy with the rules of [`rules`], and the connection that gave them.
    pub(super) fn ruled() -> (Self, Core) {
        Self::ruled_with(quick(), &rules())
    }

    pub(super) fn ruled_with(limits: Limits, rules: &EgressRules) -> (Self, Core) {
        let harness = Self::with(limits);
        let mut core = harness.core();
        core.configure(rules).expect("rules in force");
        (harness, core)
    }

    pub(super) fn control(&self) -> UnixStream {
        let stream = UnixStream::connect(self.directory.join("run/control.sock"));
        let stream = stream.expect("connected");
        stream.set_read_timeout(Some(PATIENCE)).expect("set");
        stream
    }

    /// The Core, once it said who it is.
    pub(super) fn core(&self) -> Core {
        let mut stream = self.control();
        let reply = say_hello(&mut stream, CORE_UNIT);
        assert!(matches!(reply, Some(HelloReply::Accepted(_))), "{reply:?}");
        Core(stream)
    }

    pub(super) fn socket(&self, unit: &str) -> PathBuf {
        let name = unit.strip_suffix(".service").expect("a service");
        self.directory.join(format!("run/data/{name}.sock"))
    }

    pub(super) fn client(&self, unit: &str) -> Client {
        let stream = UnixStream::connect(self.socket(unit)).expect("connected");
        stream.set_read_timeout(Some(PATIENCE)).expect("set");
        Client(stream)
    }

    /// Asks for a tunnel to `target`.
    pub(super) fn connect(&self, unit: &str, target: &str) -> (Client, u16, String) {
        let mut client = self.client(unit);
        let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        let (status, head) = client.send(request.as_bytes());
        (client, status, head)
    }

    /// A tunnel to `target`, past its ClientHello, which the server echoed.
    pub(super) fn tunnel(&self, unit: &str, target: &str) -> Client {
        let (mut client, status, head) = self.connect(unit, target);
        assert_eq!(status, 200, "{head}");
        let host = target.split(':').next().expect("a host").to_lowercase();
        client.echo(&hello(&host));
        client
    }

    /// Puts process `pid` in the unit [`STRANGER`].
    pub(super) fn is_of_stranger(&self, pid: u32) {
        let cgroup = self
            .directory
            .join("cgroup")
            .join(&cgroup_of(STRANGER)[1..]);
        fs::write(cgroup.join("cgroup.procs"), format!("{pid}\n")).expect("written");
    }

    /// The host has these addresses from here on, and not its last ones.
    pub(super) fn host_moves(&self, ipv4: &str, ipv6: &str) {
        tables(&self.directory, ipv4, ipv6);
    }

    /// Whatever address is dialled from here on, `server` is there.
    pub(super) fn is_served_by(&self, server: SocketAddr) {
        *lock(&self.dialer.server) = server;
    }

    pub(super) fn black_hole(&self, address: &str) {
        let address = address.parse().expect("an address");
        lock(&self.dialer.black_holes).push(address);
    }

    pub(super) fn dialled(&self) -> Vec<String> {
        let dialled = lock(&self.dialer.dialled);
        dialled.iter().map(ToString::to_string).collect()
    }

    /// Every byte the server of the test was sent.
    pub(super) fn received(&self) -> Vec<u8> {
        lock(&self.received).clone()
    }
}

pub(super) const PATIENCE: Duration = Duration::from_secs(5);

fn echo_server(received: Arc<Mutex<Vec<u8>>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bound");
    let address = listener.local_addr().expect("an address");
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let received = Arc::clone(&received);
            std::thread::spawn(move || {
                let mut buffer = [0; 4096];
                while let Ok(count @ 1..) = stream.read(&mut buffer) {
                    lock(&received).extend(&buffer[..count]);
                    if stream.write_all(&buffer[..count]).is_err() {
                        return;
                    }
                }
                // What a server says after its client is done.
                let _ = stream.write_all(b"bye");
            });
        }
    });
    address
}

/// The Core's end of the control socket.
pub(super) struct Core(pub(super) UnixStream);

impl Core {
    pub(super) fn ask(
        &mut self,
        request: EgressRequest,
    ) -> Option<Result<EgressReply, ClientError>> {
        static COUNT: AtomicU64 = AtomicU64::new(0);
        let count = COUNT.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        let mut random = [0; 10];
        random[2..].copy_from_slice(&count);
        let id = Id::new_v7(UtcMillis::UNIX_EPOCH, random).expect("an id");
        send(&mut self.0, &request.message(id));
        match receive::<EgressMessage>(&mut self.0)? {
            Message::Response(response) => {
                assert_eq!(response.request_id, id);
                Some(response.result)
            }
            other => panic!("{other:?}"),
        }
    }

    pub(super) fn configure(&mut self, rules: &EgressRules) -> Result<(), ClientError> {
        let answer = self.ask(EgressRequest::Configure(Box::new(rules.clone())));
        let reply = answer.expect("an answer")?;
        assert_eq!(reply, EgressReply::Configured);
        Ok(())
    }
}

pub(super) fn send(stream: &mut UnixStream, message: &impl vilicus_proto::Wire) {
    frame::write_message(stream, SocketKind::Control, message).expect("sent");
}

/// The next message; `None` when the proxy ended the connection.
pub(super) fn receive<T: vilicus_proto::Wire>(stream: &mut UnixStream) -> Option<T> {
    frame::read_message(stream, SocketKind::Control).ok()
}

pub(super) fn say_hello(stream: &mut UnixStream, unit: &str) -> Option<HelloReply> {
    let hello = Hello {
        protocol: EGRESS_PROTOCOL.to_owned(),
        versions: vec![FIRST_VERSION],
        unit: unit.to_owned(),
        build: "test".to_owned(),
    };
    // One refused before its hello may be gone already.
    frame::write_message(stream, SocketKind::Control, &hello).ok()?;
    receive(stream)
}

/// A caller's end of its socket.
pub(super) struct Client(pub(super) UnixStream);

impl Client {
    /// Sends `bytes` and gives the status and the header of the answer.
    pub(super) fn send(&mut self, bytes: &[u8]) -> (u16, String) {
        // One that is refused before it said all may not take the rest.
        let _ = self.0.write_all(bytes);
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            let count = self.0.read(&mut byte).expect("an answer in time");
            assert_eq!(
                count,
                1,
                "closed after {:?}",
                String::from_utf8_lossy(&head)
            );
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).expect("text");
        let status = head.split(' ').nth(1).expect("a status");
        (status.parse().expect("a number"), head)
    }

    /// Sends `payload` and has it back.
    pub(super) fn echo(&mut self, payload: &[u8]) {
        self.0.write_all(payload).expect("sent");
        let mut back = vec![0; payload.len()];
        self.0.read_exact(&mut back).expect("echoed");
        assert_eq!(back, payload);
    }

    /// What comes until the proxy closes, and how long that took.
    pub(super) fn rest(&mut self) -> (Vec<u8>, Duration) {
        let start = Instant::now();
        let mut rest = Vec::new();
        match self.0.read_to_end(&mut rest) {
            // Something of this side was left unread.
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
            read => {
                read.expect("closed in time");
            }
        }
        (rest, start.elapsed())
    }
}

/// The ClientHello of a client that wants `host`.
pub(super) fn hello(host: &str) -> Vec<u8> {
    crate::sni::test_support::client_hello(Some(host), false)
}

/// A record of application data, as whatever follows the handshake of a tunnel to a public host is.
pub(super) fn data(bytes: &[u8]) -> Vec<u8> {
    crate::handshake::test_support::record(23, bytes)
}

pub(super) fn caller(unit: &str, allow: &[&str]) -> EgressCaller {
    EgressCaller {
        unit: unit.to_owned(),
        control_group: (unit != CORE_UNIT).then(|| cgroup_of(unit)),
        allow: allow
            .iter()
            .map(|host| Destination {
                host: (*host).to_owned(),
                port: 443,
            })
            .collect(),
        private: vec![],
    }
}

pub(super) fn push(range: &str) -> Vec<PrivateDestination> {
    vec![PrivateDestination {
        host: "push.lan".to_owned(),
        port: 8443,
        range: range.to_owned(),
    }]
}

/// Two plugins, one this process is not, an AI process, the Core and the backup caller, on a test network.
pub(super) fn rules() -> EgressRules {
    let mut callers = vec![
        caller(PLUGIN, &["allowed.test", "internal.test"]),
        caller(OTHER_PLUGIN, &["other.test", "allowed.test"]),
        caller(STRANGER, &["allowed.test"]),
        caller(AI, &["allowed.test"]),
        caller(CORE_UNIT, &["allowed.test"]),
        caller(BACKUP, &[]),
    ];
    for caller in &mut callers[4..] {
        caller.private = push("10.77.0.10/32");
    }
    EgressRules {
        callers,
        documentation_ranges_public: true,
        ..EgressRules::default()
    }
}

pub(super) fn budget(tunnels: u64, reserve: u64) -> TunnelBudget {
    TunnelBudget {
        tunnels,
        window_seconds: 60,
        reserve,
    }
}
