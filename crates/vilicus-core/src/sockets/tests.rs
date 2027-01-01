//! Story 5.3: who the sockets let in, in which order the check goes, what one client can hold, and how
//! a connection ends. The cgroups here are files of the test, so that it says who is in a unit; the
//! same refusals under a real systemd are release gates.

use std::fs::{self, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::UnixStream as Socket;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Instant;

use tokio::runtime::{Builder, Runtime};
use vilicus_proto::audit::{AuditEntry, AuditOutcome};
use vilicus_proto::message::{
    FIRST_VERSION, Hello, HelloRefusal, HelloReply, Message, PEER_PROTOCOL, ProtocolVersion,
    Request, RequestBody, Response,
};
use vilicus_proto::plugin::PluginMessage;
use vilicus_proto::wire::{DecodeError, Wire};
use vilicus_proto::{Cbor, SocketKind, frame};
use vilicus_types::{ClientError, Id, Principal, RetryClass, Taint, UtcMillis};

use super::directory::mode_of;
use super::*;
use crate::alert::{InstanceAdminAlert, Intruder, SocketName};
use crate::audit::tests::{Writer, hash_of, instance_key, recording};
use crate::clock::Clocks;
use crate::clock::testing::SetClocks;
use crate::tokens::Tokens;

/// Far above what any step of these tests takes, so that a hang fails instead of lasting.
pub(crate) const LONG: Duration = Duration::from_secs(20);

/// Long enough to show that something does not come.
const NOTHING_COMES: Duration = Duration::from_millis(300);

/// The units helper at `socket`, run by `owner`, with the log of the Core.
fn helper_at(socket: PathBuf, owner: u32) -> UnitsHelper {
    UnitsHelper::at(socket, owner, |line| {
        crate::log::line(format_args!("{line}"))
    })
}

pub(crate) const GROUP: &str =
    "/system.slice/system-vilicus\\x2dplugin.slice/vilicus-plugin@tasks.service";

/// The bounds of these tests: far past [`LONG`], so that a connection a test sees close was closed for
/// its own reason, and short where a test waits for one.
pub(crate) const LIMITS: Limits = Limits {
    connections: 3,
    requests: 2,
    cgroup: Duration::from_secs(60),
    cgroup_again: Duration::ZERO,
    hello: Duration::from_secs(60),
    idle: Duration::from_secs(60),
    frame: Duration::from_secs(60),
    reply: Duration::from_secs(60),
    answer: Duration::from_secs(60),
    line: Duration::from_secs(60),
    alert: Duration::from_secs(60),
    stuck: Duration::from_secs(60),
    stuck_alert: Duration::from_secs(60),
};

/// A request of the test service.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Ask(pub(crate) String);

impl Wire for Ask {
    fn to_cbor(&self) -> Cbor {
        self.0.to_cbor()
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        String::from_cbor(value).map(Self)
    }
}

impl RequestBody for Ask {
    fn writes(&self) -> bool {
        false
    }
}

/// Answers what it is asked: `wait` never, `long` with more than a frame holds, anything else with
/// itself.
struct Echo {
    asked: AtomicUsize,
    /// Told when a connection that asked `bind` ended.
    ended: mpsc::Sender<()>,
}

impl Service for Echo {
    type Request = Ask;
    type Reply = String;
    const PROTOCOL: &'static str = PEER_PROTOCOL;
    const VERSIONS: &'static [ProtocolVersion] = &[FIRST_VERSION];
    const KIND: SocketKind = SocketKind::Control;

    async fn handle(
        &self,
        connection: &Arc<Connection>,
        request: Request<Ask>,
    ) -> Result<String, ClientError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        match request.body.0.as_str() {
            "wait" => std::future::pending().await,
            "long" => Ok("a".repeat(SocketKind::Control.max_message_len() as usize)),
            "large" => Ok("a".repeat(SocketKind::Control.max_message_len() as usize / 2)),
            "bind" => {
                let ended = self.ended.clone();
                connection.bind(move || {
                    let _ = ended.send(());
                });
                Ok("bound".to_owned())
            }
            "undo slowly" => {
                let ended = self.ended.clone();
                connection.bind(move || {
                    let _ = ended.send(());
                    std::thread::sleep(NOTHING_COMES * 5);
                });
                Ok("bound".to_owned())
            }
            _ => Ok(request.body.0),
        }
    }
}

/// systemd, as the test plays it.
pub(crate) struct Said {
    group: Box<dyn Fn() -> io::Result<String> + Send + Sync>,
    asked: AtomicUsize,
}

impl Said {
    pub(crate) fn new(group: impl Fn() -> io::Result<String> + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self {
            group: Box::new(group),
            asked: AtomicUsize::new(0),
        })
    }
}

impl UnitCgroups for Said {
    fn control_group<'a>(&'a self, _: &'a PeerUnit) -> ControlGroup<'a> {
        Box::pin(async {
            self.asked.fetch_add(1, Ordering::SeqCst);
            tokio::task::block_in_place(|| (self.group)())
        })
    }
}

/// A systemd that never answers.
struct Silent;

impl UnitCgroups for Silent {
    fn control_group<'a>(&'a self, _: &'a PeerUnit) -> ControlGroup<'a> {
        Box::pin(std::future::pending())
    }
}

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A new directory of this test process, private to it.
pub(crate) fn scratch() -> PathBuf {
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("sockets-{}-{number}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir(&path).expect("made");
    fs::set_permissions(&path, Permissions::from_mode(0o755)).expect("private");
    path
}

/// The administration service of a Core without `core.db`, whose entries are recorded.
pub(crate) fn admin_service() -> admin::AdminService {
    static RUNTIME: std::sync::LazyLock<Runtime> = std::sync::LazyLock::new(runtime);
    let trail = crate::audit::tests::recording(RUNTIME.handle());
    let bootstrap = crate::bootstrap::tests::nowhere(&trail);
    let names = crate::bootstrap::name::tests::over(bootstrap, &trail);
    admin::AdminService::new(Arc::default(), trail, names)
}

pub(crate) fn runtime() -> Runtime {
    runtime_of(4)
}

fn runtime_of(workers: usize) -> Runtime {
    Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .expect("runtime")
}

/// The Core's sockets with one unit, whose processes are those of `procs`.
pub(crate) struct Core {
    pub(crate) runtime: Runtime,
    pub(crate) directory: PathBuf,
    /// Where systemd makes the directories of the units.
    pub(crate) peers: PathBuf,
    pub(crate) cgroups: PathBuf,
    /// Its unit, whose name no other test has, so that a line of the log is this test's.
    pub(crate) unit: String,
    pub(crate) sockets: Arc<Sockets>,
    alerts: Arc<Alerts>,
    pub(crate) writer: Writer,
    /// Its capability tokens.
    pub(crate) tokens: Tokens,
    pub(crate) stop: Stop,
    service: Arc<Echo>,
    ended: mpsc::Receiver<()>,
}

impl Core {
    /// A household where nobody is unlocked.
    pub(crate) fn household(&self) -> crate::household::Household {
        let trail = crate::audit::tests::trail_to(
            self.runtime.handle(),
            &self.writer,
            Arc::default(),
            crate::audit::tests::PATIENT,
        );
        let clocks = Arc::new(SetClocks::at(crate::record::tests::noon()));
        crate::household::Household::new(clocks, Arc::default(), trail.0)
    }

    pub(crate) fn new(limits: Limits) -> Self {
        Self::on(runtime(), limits)
    }

    fn on(runtime: Runtime, limits: Limits) -> Self {
        let (directory, peers, cgroups) = (scratch(), scratch(), scratch());
        let stop = Stop::default();
        let alerts: Arc<Alerts> = Arc::default();
        let writer = Writer::new();
        let trail = crate::audit::tests::trail_to(
            runtime.handle(),
            &writer,
            Arc::default(),
            crate::audit::tests::PATIENT,
        );
        let hashes = trail.0.parameter_hashes();
        hashes.key_from(&instance_key()).expect("keyed");
        let on: Arc<dyn Clocks> = Arc::new(SetClocks::at(crate::record::tests::noon()));
        let tokens = Tokens::new(on, trail.0.clone());
        tokens.suspended_are([]);
        let sockets = Sockets::open(
            runtime.handle().clone(),
            &directory,
            peers_in(&peers),
            stop.clone(),
            limits,
            Arc::clone(&alerts),
            trail.0,
        )
        .expect("open");
        let sockets = Arc::new(sockets.with_cgroup_root(cgroups.clone()));
        let (sender, ended) = mpsc::channel();
        let service = Arc::new(Echo {
            asked: AtomicUsize::new(0),
            ended: sender,
        });
        Self {
            runtime,
            directory,
            peers,
            cgroups,
            unit: format!(
                "vilicus-plugin@t{}.service",
                NEXT.fetch_add(1, Ordering::Relaxed)
            ),
            sockets,
            alerts,
            writer,
            tokens,
            stop,
            service,
            ended,
        }
    }

    /// A Core whose unit has this process in it.
    pub(crate) fn with_this_process(limits: Limits) -> Self {
        let core = Self::new(limits);
        core.list(GROUP, &[std::process::id()]);
        core.listen(&core.unit, Said::new(|| Ok(GROUP.to_owned())));
        core
    }

    /// Writes the processes of `group`.
    pub(crate) fn list(&self, group: &str, pids: &[u32]) {
        list(&self.cgroups, group, pids);
    }

    fn listen(&self, unit: &str, cgroups: Arc<dyn UnitCgroups>) {
        make_peer(&self.peers, unit);
        let unit = PeerUnit::parse(unit).expect("a unit");
        self.sockets
            .listen_peer(unit, cgroups, Arc::clone(&self.service))
            .expect("listening");
    }

    pub(crate) fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.runtime.block_on(future)
    }

    pub(crate) fn path(&self, unit: &str) -> PathBuf {
        self.peers.join(unit).join("core.sock")
    }

    /// A client in this process, which is one of `unit`, whose socket `service` answers.
    pub(crate) fn client_of<S: Service>(&self, unit: PeerUnit, service: Arc<S>) -> Client {
        self.list(GROUP, &[std::process::id()]);
        make_peer(&self.peers, unit.as_str());
        let path = self.path(unit.as_str());
        let cgroups = Said::new(|| Ok(GROUP.to_owned()));
        self.sockets
            .listen_peer(unit, cgroups, service)
            .expect("listening");
        Client::connect(&path)
    }

    fn connect(&self) -> Client {
        Client::connect(&self.path(&self.unit))
    }

    /// A client whose `Hello` was accepted.
    fn greeted(&self) -> Client {
        let mut client = self.connect();
        client.greet(&self.unit);
        client
    }

    fn asked(&self) -> usize {
        self.service.asked.load(Ordering::SeqCst)
    }

    /// Waits for the line of `refusal` on the socket of `unit`.
    pub(crate) fn refused(&self, unit: &str, refusal: Refusal) {
        let start = format!("vilicus core: peer/{unit}: refused {refusal}");
        until(|| {
            crate::log::captured::lines()
                .iter()
                .any(|line| line.starts_with(&start))
        });
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        for directory in [&self.directory, &self.peers, &self.cgroups] {
            let _ = fs::remove_dir_all(directory);
        }
    }
}

/// The directories of the peers in `path`, which this user makes in the place of root.
pub(crate) fn peers_in(path: &Path) -> Peers<'_> {
    let owner = own_user();
    Peers { path, owner }
}

/// The directory of `unit` in `peers`, as systemd makes it.
pub(crate) fn make_peer(peers: &Path, unit: &str) {
    let directory = peers.join(unit);
    fs::create_dir_all(&directory).expect("made");
    fs::set_permissions(&directory, Permissions::from_mode(0o775)).expect("set");
}

pub(crate) fn list(root: &Path, group: &str, pids: &[u32]) {
    let group = root.join(group.trim_start_matches('/'));
    fs::create_dir_all(&group).expect("made");
    let pids: String = pids.iter().map(|pid| format!("{pid}\n")).collect();
    fs::write(group.join("cgroup.procs"), pids).expect("written");
}

pub(crate) fn until(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + LONG;
    while !condition() {
        assert!(Instant::now() < deadline, "it never came true");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A client on a blocking socket.
pub(crate) struct Client(pub(crate) Socket);

impl Client {
    pub(crate) fn connect(path: &Path) -> Self {
        let socket = Socket::connect(path).expect("connected");
        socket.set_read_timeout(Some(LONG)).expect("bounded");
        socket.set_write_timeout(Some(LONG)).expect("bounded");
        Self(socket)
    }

    pub(crate) fn send(&mut self, message: &impl Wire) {
        frame::write_message(&mut self.0, SocketKind::Control, message).expect("sent");
    }

    pub(crate) fn receive<T: Wire>(&mut self) -> T {
        frame::read_message(&mut self.0, SocketKind::Control).expect("received")
    }

    pub(crate) fn hello(&mut self, unit: &str, protocol: &str) -> HelloReply {
        self.send(&hello(unit, protocol));
        self.receive()
    }

    pub(crate) fn greet(&mut self, unit: &str) {
        let reply = self.hello(unit, PEER_PROTOCOL);
        assert_eq!(reply, HelloReply::Accepted(FIRST_VERSION));
    }

    pub(crate) fn ask(&mut self, id: u8, body: &str) {
        self.send(&request(id, body));
    }

    pub(crate) fn answer(&mut self) -> Response<String> {
        match self.receive::<Message<Ask, String>>() {
            Message::Response(response) => response,
            other => panic!("{other:?}"),
        }
    }

    /// Whether the Core closed the connection, and sent nothing before.
    pub(crate) fn is_closed(&mut self) -> bool {
        match self.0.read(&mut [0; 1]) {
            Ok(0) => true,
            Err(error) => error.kind() == io::ErrorKind::ConnectionReset,
            Ok(_) => false,
        }
    }

    /// Whether nothing comes for a while, the end of the connection included.
    fn is_kept_waiting(&mut self) -> bool {
        self.0.set_read_timeout(Some(NOTHING_COMES)).expect("set");
        let read = self.0.read(&mut [0; 1]);
        self.0.set_read_timeout(Some(LONG)).expect("set");
        read.is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock)
    }
}

fn hello(unit: &str, protocol: &str) -> Hello {
    Hello {
        protocol: protocol.to_owned(),
        versions: vec![FIRST_VERSION],
        unit: unit.to_owned(),
        build: "0.0.0".to_owned(),
    }
}

fn id(number: u8) -> Id {
    let now = UtcMillis::from_millis(1_700_000_000_000).expect("in range");
    Id::new_v7(now, [number; 10]).expect("after the epoch")
}

fn request(number: u8, body: &str) -> Message<Ask, String> {
    Message::Request(Request {
        request_id: id(number),
        call_id: None,
        body: Ask(body.to_owned()),
    })
}

fn code(response: Response<String>) -> (String, RetryClass) {
    let error = response.result.expect_err("refused");
    (error.code.as_str().to_owned(), error.retry_class)
}

// Who is let in (AC2, AC4)

#[test]
fn a_process_of_the_unit_is_served() {
    let core = Core::with_this_process(LIMITS);
    let mut client = core.greeted();
    client.ask(1, "hello");
    let answer = client.answer();
    assert_eq!(answer.request_id, id(1));
    assert_eq!(answer.result.expect("served"), "hello");
    client.send(&Message::<Ask, String>::Ping);
    assert_eq!(client.receive::<Message<Ask, String>>(), Message::Pong);
}

/// This process runs as the user of the Core, and its cgroup has the name of the unit as its last
/// part: neither lets it in.
#[test]
fn a_process_of_another_cgroup_is_refused_whatever_its_user_and_its_name() {
    const OTHER: &str = "vilicus-plugin@other-unit.service";
    let core = Core::new(LIMITS);
    core.list(GROUP, &[1]);
    core.list(
        &format!("/user.slice/user@1000.service/{OTHER}"),
        &[std::process::id()],
    );
    core.listen(OTHER, Said::new(|| Ok(GROUP.to_owned())));
    let mut client = Client::connect(&core.path(OTHER));
    let _ = frame::write_message(
        &mut client.0,
        SocketKind::Control,
        &hello(OTHER, PEER_PROTOCOL),
    );
    assert!(client.is_closed());
    core.refused(OTHER, Refusal::OtherUnit);
    assert_eq!(core.asked(), 0);
}

#[test]
fn a_cgroup_systemd_does_not_say_lets_nobody_in() {
    type Answer = fn() -> io::Result<String>;
    let answers: [(&str, Answer, Refusal); 4] = [
        (
            "vilicus-plugin@inactive.service",
            || Ok(String::new()),
            Refusal::UnitNotActive,
        ),
        (
            "vilicus-plugin@root.service",
            || Ok("/".to_owned()),
            Refusal::CgroupUnknown,
        ),
        (
            "vilicus-plugin@failed.service",
            || Err(io::ErrorKind::Other.into()),
            Refusal::CgroupUnknown,
        ),
        (
            "vilicus-plugin@gone.service",
            || Ok("/system.slice/gone.service".to_owned()),
            Refusal::CgroupUnreadable,
        ),
    ];
    let core = Core::new(LIMITS);
    fs::write(
        core.cgroups.join("cgroup.procs"),
        format!("{}\n", std::process::id()),
    )
    .expect("written");
    for (unit, answer, refusal) in answers {
        core.listen(unit, Said::new(answer));
        assert!(Client::connect(&core.path(unit)).is_closed(), "{unit}");
        core.refused(unit, refusal);
    }
}

/// A source that never answers refuses in time, and holds nothing of another socket meanwhile.
#[test]
fn a_silent_systemd_is_waited_for_within_a_bound() {
    const SILENT: &str = "vilicus-plugin@silent.service";
    let core = Core::with_this_process(Limits {
        cgroup: Duration::from_millis(200),
        ..LIMITS
    });
    core.listen(SILENT, Arc::new(Silent));
    let mut client = Client::connect(&core.path(SILENT));
    core.greeted();
    assert!(client.is_closed());
    core.refused(SILENT, Refusal::CgroupUnknown);
}

/// The bound is of one client's wait, also behind others that ask the same.
#[test]
fn clients_that_wait_for_systemd_together_are_refused_together() {
    const BOUND: Duration = Duration::from_secs(1);
    let core = Core::new(Limits {
        cgroup: BOUND,
        ..LIMITS
    });
    core.listen(&core.unit, Arc::new(Silent));
    let begun = Instant::now();
    let mut clients: Vec<Client> = (0..LIMITS.connections).map(|_| core.connect()).collect();
    assert!(clients.iter_mut().all(Client::is_closed));
    assert!(begun.elapsed() < BOUND * 2, "{:?}", begun.elapsed());
}

/// A burst, then nobody: the clients that no line named are told when the time of a line is over.
#[test]
fn refusals_are_told_though_nobody_comes_any_more() {
    let core = Core::new(Limits {
        line: Duration::from_millis(400),
        ..LIMITS
    });
    core.list(GROUP, &[]);
    core.listen(&core.unit, Said::new(|| Ok(GROUP.to_owned())));
    assert!((0..5).all(|_| core.connect().is_closed()));
    let told = || {
        let socket = format!("peer/{}", core.unit);
        let of_unit = |line: &&String| line.contains(&socket);
        let lines = crate::log::captured::lines();
        // One for each line, and those it stands for.
        lines.iter().filter(of_unit).fold(0, |told, line| {
            let others = line.split_once(", uid ").and_then(|(_, end)| {
                end.split_once(", ")?
                    .1
                    .split(' ')
                    .next()?
                    .parse::<u32>()
                    .ok()
            });
            told + 1 + others.unwrap_or(0)
        })
    };
    until(|| told() == 5);
}

/// systemd removes the cgroup a unit left, so a unit that moved has no list at the pinned path. Its
/// processes are refused, and are no intruders.
#[test]
fn a_unit_that_moved_is_refused_without_an_alert() {
    let core = Core::with_this_process(LIMITS);
    core.greeted();
    let left = core.cgroups.join(GROUP.trim_start_matches('/'));
    fs::remove_dir_all(left).expect("removed");
    core.list("/elsewhere", &[std::process::id()]);
    assert!(core.connect().is_closed());
    core.refused(&core.unit, Refusal::CgroupUnreadable);
    assert!(core.alerts.raised().is_empty());
}

/// The path is asked for until a unit that is active has one, then never again: a unit that moved,
/// or a systemd that says something else later, changes nothing.
#[test]
fn the_cgroup_of_a_unit_is_pinned_once_it_is_known() {
    let core = Core::new(LIMITS);
    core.list(GROUP, &[std::process::id()]);
    core.list("/elsewhere", &[1]);
    let asked = AtomicUsize::new(0);
    let said = Said::new(move || {
        let answers = ["", GROUP, "/elsewhere"];
        Ok(answers[asked.fetch_add(1, Ordering::SeqCst).min(2)].to_owned())
    });
    core.listen(&core.unit, Arc::clone(&said) as Arc<dyn UnitCgroups>);
    assert!(core.connect().is_closed(), "not active yet");
    core.greeted();
    core.greeted();
    assert_eq!(said.asked.load(Ordering::SeqCst), 2);
}

/// While systemd says no cgroup, a burst of clients makes one question. It is asked about again after a while. Then the
/// unit is served, and a restart changes nothing.
#[test]
fn a_unit_without_an_answer_is_asked_about_again_and_not_at_once() {
    const AGAIN: Duration = Duration::from_millis(700);
    let core = Core::new(Limits {
        cgroup_again: AGAIN,
        ..LIMITS
    });
    core.list(GROUP, &[std::process::id()]);
    let is_known = Arc::new(AtomicBool::new(false));
    let known = Arc::clone(&is_known);
    let said = Said::new(move || match known.load(Ordering::SeqCst) {
        true => Ok(GROUP.to_owned()),
        false => Err(io::ErrorKind::Other.into()),
    });
    core.listen(&core.unit, Arc::clone(&said) as Arc<dyn UnitCgroups>);
    let begun = Instant::now();
    assert!((0..5).all(|_| core.connect().is_closed()));
    if begun.elapsed() < AGAIN {
        assert_eq!(said.asked.load(Ordering::SeqCst), 1);
    }
    core.refused(&core.unit, Refusal::CgroupUnknown);
    is_known.store(true, Ordering::SeqCst);
    std::thread::sleep(AGAIN);
    core.greeted();
    is_known.store(false, Ordering::SeqCst);
    let asked = said.asked.load(Ordering::SeqCst);
    core.greeted();
    assert_eq!(said.asked.load(Ordering::SeqCst), asked, "pinned");
}

/// A unit that is started again while the Core asks about the process before: that one is refused, and the new one,
/// which comes at once, is not refused by the answer about the other. It waits for a question of its own, and there
/// are no more of them for it.
#[test]
fn a_unit_that_is_started_again_is_not_refused_for_the_one_before() {
    const AGAIN: Duration = Duration::from_millis(700);
    let core = Core::new(Limits {
        cgroup_again: AGAIN,
        ..LIMITS
    });
    core.list(GROUP, &[std::process::id()]);
    let asked_at = Arc::new(Mutex::new(Vec::new()));
    let (is_active, asked) = (Arc::new(AtomicBool::new(false)), Arc::clone(&asked_at));
    let active = Arc::clone(&is_active);
    let said = Said::new(move || {
        asked.lock().expect("the questions").push(Instant::now());
        let is_active = active.load(Ordering::SeqCst);
        Ok(if is_active { GROUP } else { "" }.to_owned())
    });
    core.listen(&core.unit, said);
    assert!(core.connect().is_closed());
    core.refused(&core.unit, Refusal::UnitNotActive);
    // It is still not active for the next one, which waits too.
    assert!(core.connect().is_closed());
    is_active.store(true, Ordering::SeqCst);
    core.greeted();
    let asked_at = asked_at.lock().expect("the questions");
    assert_eq!(asked_at.len(), 3);
    assert!(asked_at.is_sorted_by(|one, next| *next - *one >= AGAIN));
}

/// A unit that was not active when a first client came, which was refused. Whoever comes next waits, and `active` says
/// what its cgroup is, or nothing.
fn after_an_inactive_unit(
    limits: Limits,
    active: impl Fn(&Path) -> String + Send + Sync + 'static,
) -> (Core, Arc<Said>) {
    let core = Core::new(limits);
    let (root, is_first) = (core.cgroups.clone(), AtomicBool::new(true));
    let said = Said::new(move || {
        let is_first = is_first.swap(false, Ordering::SeqCst);
        Ok(if is_first {
            String::new()
        } else {
            active(&root)
        })
    });
    core.listen(&core.unit, Arc::clone(&said) as Arc<dyn UnitCgroups>);
    assert!(core.connect().is_closed());
    core.refused(&core.unit, Refusal::UnitNotActive);
    (core, said)
}

/// Who waited is checked against the new answer: a process that is not of the unit is refused, and told as one.
#[test]
fn who_waited_for_the_next_answer_is_checked_against_it() {
    let limits = Limits {
        cgroup_again: Duration::from_millis(300),
        ..LIMITS
    };
    let (core, said) = after_an_inactive_unit(limits, |root| {
        list(root, GROUP, &[1]);
        GROUP.to_owned()
    });
    let mut client = core.connect();
    let _ = frame::write_message(
        &mut client.0,
        SocketKind::Control,
        &hello(&core.unit, PEER_PROTOCOL),
    );
    assert!(client.is_closed());
    core.refused(&core.unit, Refusal::OtherUnit);
    assert_eq!((said.asked.load(Ordering::SeqCst), core.asked()), (2, 0));
}

/// A process that ended while it waited is refused, though its pid is in the new list, as when a process of the unit
/// took the number.
#[test]
fn who_ended_while_it_waited_is_refused() {
    let limits = Limits {
        cgroup_again: Duration::from_millis(300),
        ..LIMITS
    };
    let (told, ended) = mpsc::channel::<u32>();
    let ended = Mutex::new(ended);
    let (core, said) = after_an_inactive_unit(limits, move |root| {
        let pid = ended.lock().expect("one at a time").recv_timeout(LONG);
        list(root, GROUP, &[pid.expect("ended")]);
        GROUP.to_owned()
    });
    let mut child = peer(&core.path(&core.unit), "exit")
        .spawn()
        .expect("started");
    assert!(child.wait().expect("ended").success());
    told.send(child.id()).expect("asked");
    core.refused(&core.unit, Refusal::PeerExited);
    assert_eq!((said.asked.load(Ordering::SeqCst), core.asked()), (2, 0));
}

/// Clients that take every place of the socket of a unit that is not active, and wait there: another unit is served
/// meanwhile, and a Core that stops closes them at once.
#[test]
fn who_waits_for_an_answer_holds_up_neither_another_unit_nor_the_stop() {
    const OTHER: &str = "vilicus-plugin@other-unit.service";
    let limits = Limits {
        cgroup_again: LONG * 10,
        cgroup: LONG * 10,
        ..LIMITS
    };
    let (core, said) = after_an_inactive_unit(limits, |_| String::new());
    core.list(GROUP, &[std::process::id()]);
    core.listen(OTHER, Said::new(|| Ok(GROUP.to_owned())));
    let mut waiting: Vec<Client> = (0..LIMITS.connections).map(|_| core.connect()).collect();
    assert!(waiting.iter_mut().all(Client::is_kept_waiting));
    let mut other = Client::connect(&core.path(OTHER));
    other.greet(OTHER);
    assert!(waiting.iter_mut().all(Client::is_kept_waiting));
    core.stop.begin();
    assert!(waiting.iter_mut().all(Client::is_closed));
    assert_eq!(said.asked.load(Ordering::SeqCst), 1);
}

/// A unit that is really not active: who waited is refused by the answer to one question, however many they are, so
/// the wait of each has an end.
#[test]
fn who_waits_is_refused_by_the_next_answer() {
    const AGAIN: Duration = Duration::from_secs(3);
    let limits = Limits {
        cgroup_again: AGAIN,
        ..LIMITS
    };
    let begun = Instant::now();
    let (core, said) = after_an_inactive_unit(limits, |_| String::new());
    let mut waiting: Vec<Client> = (0..LIMITS.connections).map(|_| core.connect()).collect();
    let is_waiting = waiting.iter_mut().all(Client::is_kept_waiting);
    let all_came = begun.elapsed() < AGAIN;
    assert!(is_waiting || !all_came);
    assert!(waiting.iter_mut().all(Client::is_closed));
    // One that comes after that question began has the next one.
    if all_came {
        assert_eq!(said.asked.load(Ordering::SeqCst), 2);
    }
}

// The units helper (D166)

/// The helper of a test: at each connection it reads one line, keeps it, and gives the connection to
/// `answer`.
pub(crate) struct Helper {
    socket: PathBuf,
    pub(crate) asked: mpsc::Receiver<String>,
}

impl Helper {
    fn new(answer: impl Fn(&mut Socket) + Send + 'static) -> Self {
        Self::answering(move |_, connection| answer(connection))
    }

    /// The one that gives `answer` the line too.
    pub(crate) fn answering(answer: impl Fn(&str, &mut Socket) + Send + 'static) -> Self {
        let socket = scratch().join("units.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bound");
        let (sender, asked) = mpsc::channel();
        std::thread::spawn(move || {
            for connection in listener.incoming() {
                let mut connection = connection.expect("accepted");
                let mut line = String::new();
                let mut reader = io::BufReader::new(connection.try_clone().expect("cloned"));
                io::BufRead::read_line(&mut reader, &mut line).expect("UTF-8");
                // Without a word: a client that did not like whom it reached.
                if line.is_empty() {
                    continue;
                }
                if sender.send(line.clone()).is_err() {
                    return;
                }
                answer(line.trim_end(), &mut connection);
            }
        });
        Self { socket, asked }
    }

    fn saying(answer: &str) -> Self {
        let answer = answer.to_owned();
        Self::new(move |connection| {
            let _ = connection.write_all(answer.as_bytes());
        })
    }

    pub(crate) fn client(&self) -> Arc<UnitsHelper> {
        Arc::new(helper_at(self.socket.clone(), own_user()))
    }

    fn was_asked(&self) -> bool {
        self.asked.recv_timeout(NOTHING_COMES).is_ok()
    }
}

#[test]
fn the_helper_is_asked_one_line_and_its_answer_lets_the_unit_in() {
    let core = Core::new(LIMITS);
    core.list(GROUP, &[std::process::id()]);
    let helper = Helper::saying(&format!("active {GROUP}\n"));
    core.listen(&core.unit, helper.client());
    core.greeted();
    core.greeted();
    let line = helper.asked.recv_timeout(LONG).expect("asked");
    assert_eq!(line, format!("cgroup {}\n", core.unit));
    assert!(!helper.was_asked(), "asked once");
}

/// Nobody is let in on an answer that is none, though this process is in every group of the test.
#[test]
fn a_helper_that_fails_lets_nobody_in() {
    let long = format!("active /{}\n", "a".repeat(5000));
    let endless = |connection: &mut Socket| while connection.write_all(b"/aaaaaaa").is_ok() {};
    for (helper, refusal) in [
        (Helper::saying("inactive\n"), Refusal::UnitNotActive),
        (Helper::saying("refused\n"), Refusal::CgroupUnknown),
        (Helper::saying("failed\n"), Refusal::CgroupUnknown),
        (Helper::saying(""), Refusal::CgroupUnknown),
        (
            Helper::saying(&format!("active {GROUP}")),
            Refusal::CgroupUnknown,
        ),
        (Helper::saying("active /../..\n"), Refusal::CgroupUnknown),
        (Helper::saying("active /\n"), Refusal::CgroupUnknown),
        (Helper::saying(&long), Refusal::CgroupUnknown),
        (Helper::new(endless), Refusal::CgroupUnknown),
    ] {
        let core = Core::new(LIMITS);
        core.list(GROUP, &[std::process::id()]);
        core.listen(&core.unit, helper.client());
        assert!(core.connect().is_closed());
        core.refused(&core.unit, refusal);
        assert!(helper.was_asked());
    }
}

/// A helper that says nothing, or never says enough, costs its unit the bound and no other unit
/// anything, on the one worker of this Core.
#[test]
fn a_slow_helper_delays_its_own_unit_alone() {
    let core = Core::on(
        runtime_of(1),
        Limits {
            cgroup: Duration::from_secs(1),
            ..LIMITS
        },
    );
    core.list(GROUP, &[std::process::id()]);
    core.listen(&core.unit, Said::new(|| Ok(GROUP.to_owned())));
    let silent = Helper::new(|_| std::thread::sleep(LINGER));
    let dripping = Helper::new(|connection| {
        while connection.write_all(b"a").is_ok() {
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    for (name, helper) in [("@silent", &silent), ("@drip", &dripping)] {
        let unit = core.unit.replace("@t", name);
        core.listen(&unit, helper.client());
        let mut client = Client::connect(&core.path(&unit));
        assert!(client.is_kept_waiting());
        core.greeted();
        assert!(client.is_kept_waiting(), "it still waits");
        assert!(client.is_closed());
        core.refused(&unit, Refusal::CgroupUnknown);
    }
}

/// The host has no helper, or systemd listens no more, when the Core asks; later it does.
#[test]
fn a_helper_that_comes_back_is_asked_again() {
    let core = Core::new(LIMITS);
    core.list(GROUP, &[std::process::id()]);
    let helper = Helper::saying(&format!("active {GROUP}\n"));
    let (away, stale) = (helper.socket.with_extension("away"), helper.socket.clone());
    fs::rename(&helper.socket, &away).expect("moved");
    core.listen(&core.unit, helper.client());
    assert!(core.connect().is_closed(), "no socket");
    drop(std::os::unix::net::UnixListener::bind(&stale).expect("bound"));
    assert!(core.connect().is_closed(), "nobody listens");
    core.refused(&core.unit, Refusal::CgroupUnknown);
    assert!(!helper.was_asked());
    let said = |what: &str| {
        let line = format!("the units helper is {what}: {}", stale.display());
        let lines = crate::log::captured::lines();
        lines.iter().filter(|said| said.contains(&line)).count()
    };
    assert_eq!((said("away"), said("back")), (1, 0));
    fs::rename(&away, &stale).expect("moved back");
    core.greeted();
    assert_eq!((said("away"), said("back")), (1, 1));
}

/// What another user could have put there is not asked: each of these would let this process in.
#[test]
fn a_helper_that_is_not_roots_is_not_asked() {
    let refuses = |helper: &Helper, client: UnitsHelper| {
        let core = Core::new(LIMITS);
        core.list(GROUP, &[std::process::id()]);
        core.listen(&core.unit, Arc::new(client));
        assert!(core.connect().is_closed());
        core.refused(&core.unit, Refusal::CgroupUnknown);
        assert!(!helper.was_asked());
    };
    let answer = format!("active {GROUP}\n");
    let helper = Helper::saying(&answer);
    let own = own_user();
    let directory = helper.socket.parent().expect("a parent").to_owned();
    // The directory of another user.
    refuses(&helper, helper_at(helper.socket.clone(), own + 1));
    // One others may write in.
    for mode in [0o775, 0o757, 0o1777] {
        fs::set_permissions(&directory, Permissions::from_mode(mode)).expect("set");
        refuses(&helper, helper_at(helper.socket.clone(), own));
    }
    fs::set_permissions(&directory, Permissions::from_mode(0o755)).expect("set");
    // A link in the place of the socket, then of the directory.
    let link = directory.join("link.sock");
    symlink(&helper.socket, &link).expect("linked");
    refuses(&helper, helper_at(link, own));
    let linked = scratch().join("units");
    symlink(&directory, &linked).expect("linked");
    refuses(&helper, helper_at(linked.join("units.sock"), own));
    // A listener of another user in a directory that is right: only root can set it up.
    if own == 0 {
        std::os::unix::fs::chown(&directory, Some(1), None).expect("given");
        refuses(&helper, helper_at(helper.socket.clone(), 1));
        // And a listener of root in the directory of another user.
        refuses(&helper, helper_at(helper.socket.clone(), 0));
        std::os::unix::fs::chown(&directory, Some(0), None).expect("taken back");
    }
    let core = Core::new(LIMITS);
    core.list(GROUP, &[std::process::id()]);
    core.listen(&core.unit, helper.client());
    core.greeted();
}

/// The list is read at each connection: a process that left the unit is not in it.
#[test]
fn the_processes_of_a_unit_are_read_at_each_connection() {
    let core = Core::with_this_process(LIMITS);
    core.greeted();
    core.list(GROUP, &[1]);
    assert!(core.connect().is_closed());
}

/// A list the kernel would never give, or one longer than the bound, is no list. 0 is how the kernel
/// writes a process of another pid namespace.
#[test]
fn a_list_of_processes_that_is_none_lets_nobody_in() {
    let core = Core::with_this_process(LIMITS);
    let file = core.cgroups.join(&GROUP[1..]).join("cgroup.procs");
    let own = format!("{}\n", std::process::id());
    for text in [
        format!("{own}all\n"),
        own.repeat(64 * 1024),
        "0\n".to_owned(),
    ] {
        fs::write(&file, text).expect("written");
        assert!(core.connect().is_closed());
    }
}

// Processes of their own. The test binary is the peer: it runs one ignored test, told by its
// environment what to do.

const PEER_SOCKET_VAR: &str = "VILICUS_TEST_PEER_SOCKET";
const PEER_ACT_VAR: &str = "VILICUS_TEST_PEER_ACT";

#[test]
#[ignore = "the peer process of other tests"]
fn peer_process() {
    let Ok(path) = std::env::var(PEER_SOCKET_VAR) else {
        return;
    };
    let path = Path::new(&path);
    if std::env::var(PEER_ACT_VAR).as_deref() == Ok("hold the directory") {
        let runtime = runtime();
        let sockets = Sockets::open(
            runtime.handle().clone(),
            path,
            peers_in(path),
            Stop::default(),
            LIMITS,
            Arc::default(),
            recording(runtime.handle()),
        );
        let _held = sockets.expect("open");
        println!("held");
        std::thread::sleep(LINGER);
    }
    let mut client = Client::connect(path);
    let unit = path.parent().and_then(Path::file_name).expect("a unit");
    let unit = unit.to_str().expect("UTF-8").to_owned();
    let act = std::env::var(PEER_ACT_VAR);
    if act.as_deref() == Ok("exit when told") {
        let _ = io::stdin().read(&mut [0; 1]);
    }
    if act.as_deref() == Ok("leave a child") {
        client.greet(&unit);
        client.ask(1, "bind");
        assert_eq!(client.answer().result.expect("served"), "bound");
        // It holds the connection and ends, closing its output, when the Core closes it.
        let child = Command::new("cat")
            .stdin(OwnedFd::from(client.0.try_clone().expect("cloned")))
            .spawn();
        std::process::exit(i32::from(child.is_err()));
    }
    if act.as_deref() == Ok("leave a child with its token") {
        client.greet(&unit);
        let PluginMessage::Token(token) = client.receive() else {
            std::process::exit(1);
        };
        println!("token {}", token.to_text());
        let child = Command::new("cat").stdin(OwnedFd::from(client.0)).spawn();
        std::process::exit(i32::from(child.is_err()));
    }
    std::process::exit(0);
}

pub(crate) fn peer(path: &Path, act: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().expect("this binary"));
    command
        .args(["--exact", "sockets::tests::peer_process", "--ignored"])
        .arg("--nocapture")
        .env(PEER_SOCKET_VAR, path)
        .env(PEER_ACT_VAR, act)
        .stdin(Stdio::null())
        .stdout(Stdio::piped());
    command
}

/// The attack the order of the check is for: a process connects and exits, and while the Core looks,
/// its pid is in the list of the expected unit, as when a process of that unit took the number.
#[test]
fn a_pid_reused_by_the_expected_unit_is_refused_as_exited() {
    const REUSED: &str = "vilicus-plugin@reused.service";
    let core = Core::new(LIMITS);
    let (told, exited) = mpsc::channel::<u32>();
    let exited = std::sync::Mutex::new(exited);
    let root = core.cgroups.clone();
    core.listen(
        REUSED,
        Said::new(move || {
            let pid = exited.lock().expect("one at a time").recv_timeout(LONG);
            list(&root, GROUP, &[pid.expect("exited")]);
            Ok(GROUP.to_owned())
        }),
    );
    let mut child = peer(&core.path(REUSED), "exit").spawn().expect("started");
    assert!(child.wait().expect("ended").success());
    told.send(child.id()).expect("asked");
    core.refused(REUSED, Refusal::PeerExited);
}

/// A process of the unit that crashes right after it connected is off the unit's list by the time the Core
/// reads it. It is no intruder, and nobody is alerted; a process that runs and is not in the list is one.
#[test]
fn a_process_of_the_unit_that_crashed_is_not_alerted_as_an_intruder() {
    let core = Core::new(LIMITS);
    let (told, exited) = mpsc::channel::<()>();
    let exited = std::sync::Mutex::new(exited);
    core.list(GROUP, &[1]);
    core.listen(
        &core.unit,
        Said::new(move || {
            let _ = exited.lock().expect("one at a time").recv_timeout(LONG);
            Ok(GROUP.to_owned())
        }),
    );
    let mut child = peer(&core.path(&core.unit), "exit")
        .spawn()
        .expect("started");
    assert!(child.wait().expect("ended").success());
    told.send(()).expect("asked");
    core.refused(&core.unit, Refusal::PeerExited);
    assert!(core.alerts.raised().is_empty());
    assert!(core.connect().is_closed());
    until(|| !core.alerts.raised().is_empty());
    let expected = InstanceAdminAlert::IntruderRefused {
        socket: SocketName::Peer(PeerUnit::parse(&core.unit).expect("a unit")),
        intruder: Intruder::OtherUnit,
    };
    assert_eq!(core.alerts.raised(), [expected.into()]);
}

/// The order of the last two steps: the list, then the exit. The list here is a pipe, so that the test
/// knows the Core reads it: the process still runs when that begins, and is gone, with its number in
/// the list, when it ends. Asked before the list, the pidfd would say that it runs.
#[test]
fn a_process_that_exits_while_the_list_is_read_is_refused() {
    let core = Core::new(LIMITS);
    core.list(GROUP, &[]);
    let procs = core.cgroups.join(&GROUP[1..]).join("cgroup.procs");
    fs::remove_file(&procs).expect("removed");
    let made = Command::new("mkfifo").arg(&procs).status().expect("run");
    assert!(made.success());
    core.listen(&core.unit, Said::new(|| Ok(GROUP.to_owned())));
    let mut child = peer(&core.path(&core.unit), "exit when told")
        .stdin(Stdio::piped())
        .spawn()
        .expect("started");
    // Returns once the Core opened the list to read it.
    let mut list = fs::File::options().write(true).open(&procs).expect("read");
    drop(child.stdin.take());
    assert!(child.wait().expect("ended").success());
    writeln!(list, "{}", child.id()).expect("written");
    drop(list);
    core.refused(&core.unit, Refusal::PeerExited);
}

/// A process gone and reaped before the Core accepts: the kernel gives no pidfd of it, or one that says
/// it exited. Its pid is in the list, so nothing else would refuse it.
#[test]
fn a_process_reaped_before_accept_is_refused() {
    let core = Core::with_this_process(Limits {
        connections: 1,
        ..LIMITS
    });
    let first = core.greeted();
    let mut child = peer(&core.path(&core.unit), "exit")
        .spawn()
        .expect("started");
    assert!(child.wait().expect("ended").success());
    core.list(GROUP, &[std::process::id(), child.id()]);
    let refused = || {
        crate::log::captured::lines().iter().any(|line| {
            let of_unit = line.contains(&format!("peer/{}: refused", core.unit));
            let gone = line.contains("no-pidfd") || line.contains("peer-exited");
            of_unit && gone
        })
    };
    assert!(!refused());
    drop(first);
    until(refused);
}

/// AC6: the process verified exits, and a child it left still holds the connection. The Core closes it
/// and undoes what was bound to it.
#[test]
fn the_connection_ends_with_the_process_verified_whoever_holds_it() {
    let core = Core::new(LIMITS);
    let (told, started) = mpsc::channel::<u32>();
    let started = std::sync::Mutex::new(started);
    let root = core.cgroups.clone();
    core.listen(
        &core.unit,
        Said::new(move || {
            let pid = started.lock().expect("one at a time").recv_timeout(LONG);
            list(&root, GROUP, &[pid.expect("started")]);
            Ok(GROUP.to_owned())
        }),
    );
    let mut child = peer(&core.path(&core.unit), "leave a child")
        .spawn()
        .expect("started");
    told.send(child.id()).expect("asked");
    let mut output = child.stdout.take().expect("piped");
    assert!(child.wait().expect("ended").success());
    core.ended.recv_timeout(LONG).expect("revoked");
    let closed = format!(
        "peer/{}: closed process-exited, pid {},",
        core.unit,
        child.id()
    );
    until(|| {
        let lines = crate::log::captured::lines();
        lines.iter().any(|line| line.contains(&closed))
    });
    // The pipe ends when `cat` does, which is when the connection it holds is closed.
    let (sender, ended) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = output.read_to_end(&mut Vec::new());
        let _ = sender.send(());
    });
    ended.recv_timeout(LONG).expect("the child saw the end");
}

/// A process that passes a TCP connection over the socket, with one byte: `SO_LINGER` has whoever closes
/// it last wait for data its other end never takes. It keeps no copy, says so, and stays.
const PASS_LINGERING: &str = r#"
import array, socket, struct, sys
path, seconds = sys.argv[1], int(sys.argv[2])
listener = socket.create_server(("127.0.0.1", 0))
sender = socket.create_connection(listener.getsockname())
taken = listener.accept()[0]
sender.setblocking(False)
try:
    while True:
        sender.send(b"a" * 65536)
except BlockingIOError:
    pass
sender.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, seconds))
print("ready", flush=True)
sys.stdin.readline()
core = socket.socket(socket.AF_UNIX)
core.connect(path)
passed = array.array("i", [sender.fileno()])
core.sendmsg([b"a"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, passed)])
sender.close()
print("passed", flush=True)
sys.stdin.read()
"#;

/// A process that connects and passes what makes its reader or its closer wait, killed when dropped.
struct Lingering {
    process: std::process::Child,
    said: io::Lines<io::BufReader<std::process::ChildStdout>>,
}

impl Lingering {
    /// Starts it. It does not connect yet.
    fn start(path: &Path) -> Self {
        let mut process = Command::new("python3")
            .args(["-c", PASS_LINGERING])
            .arg(path)
            .arg(LINGER.as_secs().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("started");
        let output = process.stdout.take().expect("piped");
        let mut started = Self {
            process,
            said: io::BufRead::lines(io::BufReader::new(output)),
        };
        started.says("ready");
        started
    }

    fn pass(&mut self) {
        let input = self.process.stdin.as_mut().expect("piped");
        writeln!(input).expect("told");
        self.says("passed");
    }

    fn says(&mut self, expected: &str) {
        let said = self.said.next().expect("a line").expect("UTF-8");
        assert_eq!(said, expected);
    }
}

impl Drop for Lingering {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

const ALONE_VAR: &str = "VILICUS_TEST_ALONE";

/// Whether this process runs the test `name` alone. If not, has one that does run it, and succeed. For
/// tests with a descriptor whose last close waits: the child another test starts has a copy of every
/// descriptor until its `exec`, and would wait there with the connections of all tests in its hands.
fn is_alone(name: &str) -> bool {
    if std::env::var_os(ALONE_VAR).is_some() {
        return true;
    }
    let done = Command::new(std::env::current_exe().expect("this binary"))
        .args(["--exact", &format!("sockets::tests::{name}"), "--nocapture"])
        .env(ALONE_VAR, "1")
        .output()
        .expect("run");
    let said = String::from_utf8_lossy(&done.stdout);
    assert!(
        done.status.success() && said.contains("1 passed"),
        "{said}{}",
        String::from_utf8_lossy(&done.stderr)
    );
    false
}

/// Says `group` once the client let go of what it passed: were the Core the first to close it, the close
/// that waits would be the client's.
fn said_after(let_go: &Arc<AtomicBool>, group: &'static str) -> Arc<Said> {
    let let_go = Arc::clone(let_go);
    Said::new(move || {
        until(|| let_go.load(Ordering::SeqCst));
        Ok(group.to_owned())
    })
}

/// Far above the patience of a test: what was passed holds its thread to the end of the test.
const LINGER: Duration = Duration::from_secs(600);

/// What a client passes makes the thread that reads or closes its connection wait, for as long as the
/// client chose. On the one worker of this Core, that would stop every socket and every timer.
#[test]
fn a_client_that_passes_what_blocks_delays_its_own_socket_alone() {
    if !is_alone("a_client_that_passes_what_blocks_delays_its_own_socket_alone") {
        return;
    }
    let limits = Limits {
        stuck: Duration::from_millis(500),
        stuck_alert: Duration::from_secs(1),
        ..LIMITS
    };
    let core = Core::on(runtime_of(1), limits);
    core.list(GROUP, &[std::process::id()]);
    core.list("/passes", &[]);
    core.listen(&core.unit, Said::new(|| Ok(GROUP.to_owned())));
    let closed = core.unit.replace("@t", "@closed");
    let let_go = Arc::new(AtomicBool::new(false));
    core.listen(&closed, said_after(&let_go, "/passes"));
    let read = core.unit.replace("@t", "@read");
    let let_go_too = Arc::new(AtomicBool::new(false));
    core.listen(&read, said_after(&let_go_too, "/read"));
    // Both are started before anything is passed, for the reason `is_alone` gives.
    let mut refused = Lingering::start(&core.path(&closed));
    let mut verified = Lingering::start(&core.path(&read));
    core.list("/read", &[verified.process.id()]);
    // A client that is refused has its connection closed, with what waits in it.
    refused.pass();
    let_go.store(true, Ordering::SeqCst);
    core.refused(&closed, Refusal::OtherUnit);
    core.greeted();
    // One that is verified has its bytes read.
    verified.pass();
    let_go_too.store(true, Ordering::SeqCst);
    core.greeted();
    // Both threads wait: neither socket serves a client that would be refused or greeted at once.
    for unit in [&closed, &read] {
        let mut next = Client::connect(&core.path(unit));
        assert!(next.is_kept_waiting(), "{unit}");
    }
    core.greeted();
    // Both are told, in the log and to the instance admin, and the socket that serves is not.
    let stuck = |unit: &str| {
        let socket = SocketName::Peer(PeerUnit::parse(unit).expect("a unit"));
        InstanceAdminAlert::SocketStuck { socket }.into()
    };
    until(|| {
        let raised = core.alerts.raised();
        raised.contains(&stuck(&closed)) && raised.contains(&stuck(&read))
    });
    assert!(!core.alerts.raised().contains(&stuck(&core.unit)));
    let told = |unit: &str| format!("peer/{unit}: nobody is served");
    let lines = crate::log::captured::lines();
    let is_told = |unit| lines.iter().any(|line| line.contains(&told(unit)));
    assert!(is_told(&closed) && is_told(&read) && !is_told(&core.unit));
}

/// A connection keeps its place until it is closed: behind a client that makes the thread wait, the Core
/// takes as many as there are places and no more. Each client here is asked about, then refused.
#[test]
fn a_connection_that_cannot_be_closed_keeps_its_place() {
    if !is_alone("a_connection_that_cannot_be_closed_keeps_its_place") {
        return;
    }
    let core = Core::new(Limits {
        stuck: Duration::from_millis(500),
        stuck_alert: Duration::from_secs(1),
        ..LIMITS
    });
    let let_go = Arc::new(AtomicBool::new(false));
    let said = said_after(&let_go, "");
    core.listen(&core.unit, Arc::clone(&said) as Arc<dyn UnitCgroups>);
    let mut refused = Lingering::start(&core.path(&core.unit));
    refused.pass();
    let_go.store(true, Ordering::SeqCst);
    // Before that, the next ones could be closed first, and give their places up.
    until(|| !core.alerts.raised().is_empty());
    assert_eq!(said.asked.load(Ordering::SeqCst), 1);
    let _next: Vec<Client> = (0..LIMITS.connections * 3)
        .map(|_| core.connect())
        .collect();
    until(|| said.asked.load(Ordering::SeqCst) == LIMITS.connections);
    std::thread::sleep(NOTHING_COMES);
    assert_eq!(said.asked.load(Ordering::SeqCst), LIMITS.connections);
}

// The administration socket (AC3)

pub(crate) fn own_user() -> u32 {
    let own = fs::metadata("/proc/self").expect("own process");
    std::os::unix::fs::MetadataExt::uid(&own)
}

fn admin_core(user: u32) -> (Core, PathBuf) {
    admin_core_with(user, LIMITS)
}

fn admin_core_with(user: u32, limits: Limits) -> (Core, PathBuf) {
    let core = Core::new(limits);
    let listener = core.sockets.directory.admin().expect("made");
    core.sockets
        .serve(
            listener,
            SocketName::Admin,
            Entry::User(user),
            Greeted(Arc::new(admin_service())),
            &Served::new(),
        )
        .expect("served");
    let path = core.directory.join("admin/admin.sock");
    (core, path)
}

/// The user of this process stands for root, then root is asked for of a process that is not.
#[test]
fn the_administration_socket_is_for_one_user() {
    let own = own_user();
    let (_core, path) = admin_core(own);
    let mut client = Client::connect(&path);
    let reply = client.hello("any text", vilicus_proto::message::ADMIN_PROTOCOL);
    assert_eq!(reply, HelloReply::Accepted(FIRST_VERSION));
    client.send(&Message::<Ask, String>::Ping);
    assert_eq!(client.receive::<Message<Ask, String>>(), Message::Pong);
    client.ask(1, "no command exists");
    assert!(client.is_closed());

    let (_core, path) = admin_core(own + 1);
    assert!(Client::connect(&path).is_closed());
    let expected = "admin: refused not-root";
    until(|| {
        let lines = crate::log::captured::lines();
        lines.iter().any(|line| line.contains(expected))
    });
}

/// No process is watched there, so a client that says nothing more gives its place back; one that sends
/// `Ping` keeps it.
#[test]
fn a_silent_client_does_not_keep_a_place_on_the_administration_socket() {
    let (core, path) = admin_core_with(
        own_user(),
        Limits {
            idle: Duration::from_millis(1500),
            ..LIMITS
        },
    );
    let greet = || {
        let mut client = Client::connect(&path);
        client.hello("cli", vilicus_proto::message::ADMIN_PROTOCOL);
        client
    };
    let mut held: Vec<Client> = (0..LIMITS.connections).map(|_| greet()).collect();
    let mut asking = held.pop().expect("one");
    for _ in 0..4 {
        std::thread::sleep(Duration::from_millis(500));
        asking.send(&Message::<Ask, String>::Ping);
        assert_eq!(asking.receive::<Message<Ask, String>>(), Message::Pong);
    }
    assert!(held.iter_mut().all(Client::is_closed));
    greet();
    drop(core);
}

// The handshake and the frames (AC5)

#[test]
fn a_hello_that_does_not_fit_the_socket_is_refused() {
    let core = Core::with_this_process(LIMITS);
    let mut client = core.connect();
    let reply = client.hello(&core.unit, "vilicus.admin");
    assert_eq!(reply, HelloReply::Refused(HelloRefusal::UnknownProtocol));
    assert!(client.is_closed());

    let mut client = core.connect();
    client.send(&Hello {
        versions: vec![FIRST_VERSION + 1],
        ..hello(&core.unit, PEER_PROTOCOL)
    });
    let reply: HelloReply = client.receive();
    assert_eq!(reply, HelloReply::Refused(HelloRefusal::NoCommonVersion));
    assert!(client.is_closed());

    let mut client = core.connect();
    client.ask(1, "before the hello");
    let reply: HelloReply = client.receive();
    assert_eq!(reply, HelloReply::Refused(HelloRefusal::NotHello));
    assert!(client.is_closed());

    let mut client = core.connect();
    client.send(&hello("vilicus-gateway.service", PEER_PROTOCOL));
    assert!(client.is_closed());
    core.refused(&core.unit, Refusal::OtherUnitDeclared);
    assert_eq!(core.asked(), 0);
}

/// The length alone is refused: nothing of the message was sent, or waited for.
#[test]
fn a_frame_above_the_maximum_is_refused_by_its_length() {
    let core = Core::with_this_process(LIMITS);
    let too_long = SocketKind::Control.max_message_len() + 1;
    let mut greeted = core.greeted();
    for client in [&mut core.connect(), &mut greeted] {
        client.0.write_all(&too_long.to_be_bytes()).expect("sent");
        assert!(client.is_closed());
    }
    core.refused(&core.unit, Refusal::FrameTooLarge);
}

#[test]
fn a_message_that_is_not_the_socket_s_ends_the_connection() {
    let core = Core::with_this_process(LIMITS);
    let response = Message::<Ask, String>::Response(Response {
        request_id: id(1),
        result: Ok("an answer to nothing".to_owned()),
    });
    let mut client = core.greeted();
    client.send(&response);
    assert!(client.is_closed());
    let mut client = core.greeted();
    client.send(&Message::<Ask, String>::Pong);
    assert!(client.is_closed());
    let mut client = core.greeted();
    frame::write_frame(&mut client.0, SocketKind::Control, b"\xff\xff").expect("sent");
    assert!(client.is_closed());
    core.refused(&core.unit, Refusal::UnexpectedMessage);
    core.refused(&core.unit, Refusal::InvalidMessage);
}

/// A request of MCP that is served on the socket of an AI process, and on no other (I24).
pub(crate) const MCP: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#;

/// On the socket of a plugin and on the administration socket, whether it comes first, in a frame or bare, or
/// after a `Hello`. Neither service is asked anything.
#[test]
fn a_request_of_mcp_is_refused_on_every_socket_that_serves_somebody() {
    let core = Core::with_this_process(LIMITS);
    let (admin, admin_path) = admin_core(own_user());
    let framed = |client: &mut Client| {
        frame::write_frame(&mut client.0, SocketKind::Control, MCP).expect("sent");
    };
    let admin_greeted = || {
        let mut client = Client::connect(&admin_path);
        let reply = client.hello("cli", vilicus_proto::message::ADMIN_PROTOCOL);
        assert_eq!(reply, HelloReply::Accepted(FIRST_VERSION));
        client
    };
    for (connect, greeted) in [
        (&(|| core.connect()) as &dyn Fn() -> Client, core.greeted()),
        (&(|| Client::connect(&admin_path)), admin_greeted()),
    ] {
        let mut first = connect();
        framed(&mut first);
        let reply: HelloReply = first.receive();
        assert_eq!(reply, HelloReply::Refused(HelloRefusal::NotHello));
        assert!(first.is_closed());

        let mut bare = connect();
        bare.0.write_all(MCP).expect("sent");
        assert!(bare.is_closed());

        let mut later = greeted;
        framed(&mut later);
        assert!(later.is_closed());
    }
    assert_eq!(core.asked(), 0);
    drop(admin);
}

/// The refusal of an intruder is in the audit log, once for each kind and socket while it lasts, and that of
/// anybody else is not.
#[test]
fn the_refusal_of_an_intruder_is_audited_and_cannot_fill_the_log() {
    let core = Core::with_this_process(LIMITS);
    let mut other = core.connect();
    other.send(&hello("vilicus-gateway.service", PEER_PROTOCOL));
    assert!(other.is_closed());
    // Each refusal is recorded by a task of its own: two at once come in either order.
    core.writer.wait_for(1);
    let mut wrong = core.connect();
    wrong.hello(&core.unit, "vilicus.admin");
    assert!(wrong.is_closed());
    core.list(GROUP, &[]);
    for _ in 0..3 {
        assert!(core.connect().is_closed());
    }
    let refused = |entry: &AuditEntry| match &entry.outcome {
        AuditOutcome::Refused(code) => code.as_str().to_owned(),
        other => panic!("{other:?}"),
    };
    let entries = core.writer.wait_for(2);
    let codes: Vec<_> = entries.iter().map(refused).collect();
    assert_eq!(codes, ["socket.other_unit_declared", "socket.other_unit"]);
    for entry in &entries {
        assert_eq!(entry.action.as_str(), "socket.connect");
        assert_eq!(entry.principal, Principal::Plugin);
        assert_eq!(entry.member, None);
        assert_eq!(entry.taint, Taint::External);
        let socket = format!("peer/{}", core.unit);
        assert_eq!(entry.parameters, hash_of(entry.id, &socket));
    }
    std::thread::sleep(NOTHING_COMES);
    assert_eq!(core.writer.entries().len(), 2);

    let (admin, path) = admin_core(own_user() + 1);
    assert!(Client::connect(&path).is_closed());
    let entries = admin.writer.wait_for(1);
    assert_eq!(refused(&entries[0]), "socket.not_root");
    assert_eq!(entries[0].principal, Principal::Cli);
    let socket = "admin".to_owned();
    assert_eq!(entries[0].parameters, hash_of(entries[0].id, &socket));
}

/// Whoever stops a compromised unit wants it to reach nothing from that moment, not from the end of its processes.
#[test]
fn a_unit_that_is_cut_off_loses_its_connections_and_what_they_were_granted() {
    let core = Core::with_this_process(LIMITS);
    let other = core.unit.replace("@t", "@kept");
    core.listen(&other, Said::new(|| Ok(GROUP.to_owned())));
    let mut kept = Client::connect(&core.path(&other));
    kept.greet(&other);
    let mut granted = core.greeted();
    granted.ask(1, "bind");
    assert!(granted.answer().result.is_ok());
    // One request runs, and one client was not greeted yet.
    granted.ask(2, "wait");
    until(|| core.asked() == 2);
    let mut silent = core.connect();
    let unit = PeerUnit::parse(&core.unit).expect("a unit");
    core.block_on(core.sockets.cut_off(&unit));
    // Before it returned, not some time after.
    core.ended.try_recv().expect("the grant was undone");
    assert!(granted.is_closed());
    assert!(silent.is_closed());
    assert!(
        Socket::connect(core.path(&core.unit)).map_or(true, |socket| Client(socket).is_closed())
    );
    kept.ask(3, "still served");
    assert!(kept.answer().result.is_ok());
    // It did nothing wrong.
    let refused = format!("peer/{}: ", core.unit);
    let lines = crate::log::captured::lines();
    assert!(!lines.iter().any(|line| line.contains(&refused)));
}

/// A unit that ended may be started again, with another directory: its socket is closed alone, and made anew.
#[test]
fn the_socket_of_one_unit_closes_alone_and_is_made_again() {
    let core = Core::with_this_process(LIMITS);
    let other = core.unit.replace("@t", "@other");
    core.listen(&other, Said::new(|| Ok(GROUP.to_owned())));
    let unit = PeerUnit::parse(&core.unit).expect("a unit");
    assert!(core.sockets.is_listening(&unit));
    core.block_on(core.sockets.cut_off(&unit));
    assert!(!core.sockets.is_listening(&unit));
    until(|| Socket::connect(core.path(&core.unit)).is_err());
    Client::connect(&core.path(&other)).greet(&other);
    core.listen(&core.unit, Said::new(|| Ok(GROUP.to_owned())));
    core.greeted();
    // systemd made another directory: the socket is where nobody looks.
    fs::remove_dir_all(core.peers.join(&core.unit)).expect("removed");
    make_peer(&core.peers, &core.unit);
    assert!(!core.sockets.is_listening(&unit));
}

// What one client can hold

/// A client that says nothing, and one that stops inside its `Hello` or inside a later frame, are
/// closed in time; a greeted client that is only silent is kept.
#[test]
fn slow_clients_are_closed_in_time() {
    const SLOW: &str = "vilicus-plugin@slow.service";
    let core = Core::new(Limits {
        hello: Duration::from_millis(1500),
        frame: Duration::from_millis(200),
        ..LIMITS
    });
    core.list(GROUP, &[std::process::id()]);
    core.listen(SLOW, Said::new(|| Ok(GROUP.to_owned())));
    assert!(Client::connect(&core.path(SLOW)).is_closed());
    core.refused(SLOW, Refusal::HelloTimeout);
    let mut client = Client::connect(&core.path(SLOW));
    client.greet(SLOW);
    std::thread::sleep(Duration::from_millis(1700));
    client.ask(1, "still served");
    assert!(client.answer().result.is_ok());
    client.0.write_all(&[0, 0]).expect("sent");
    assert!(client.is_closed());
    core.refused(SLOW, Refusal::FrameTimeout);
}

/// A client that asks and never reads is closed, rather than having the Core hold its answers.
#[test]
fn a_client_that_does_not_read_is_closed_in_time() {
    const DEAF: &str = "vilicus-plugin@deaf.service";
    let core = Core::new(Limits {
        reply: Duration::from_millis(200),
        ..LIMITS
    });
    core.list(GROUP, &[std::process::id()]);
    core.listen(DEAF, Said::new(|| Ok(GROUP.to_owned())));
    let mut client = Client::connect(&core.path(DEAF));
    client.greet(DEAF);
    client.ask(1, "large");
    core.refused(DEAF, Refusal::ReplyTimeout);
}

/// One unit fills its places, silent or greeted: its next client waits, and gets the first place that
/// is free. Another unit and the administrator are served meanwhile.
#[test]
fn a_unit_that_fills_its_places_delays_itself_alone() {
    const BUSY: &str = "vilicus-plugin@busy.service";
    let core = Core::with_this_process(LIMITS);
    core.listen(BUSY, Said::new(|| Ok(GROUP.to_owned())));
    let mut held: Vec<Client> = (0..LIMITS.connections)
        .map(|_| {
            let mut client = Client::connect(&core.path(BUSY));
            client.greet(BUSY);
            client
        })
        .collect();
    let mut waiting = Client::connect(&core.path(BUSY));
    waiting.send(&hello(BUSY, PEER_PROTOCOL));
    assert!(waiting.is_kept_waiting());
    core.greeted();
    held.pop();
    let reply: HelloReply = waiting.receive();
    assert_eq!(reply, HelloReply::Accepted(FIRST_VERSION));
}

/// Over its bound of requests a connection is told so, with an answer it may retry; a request that ends,
/// or is cancelled, frees its place and its id.
#[test]
fn a_connection_has_a_bounded_number_of_requests_in_progress() {
    let core = Core::with_this_process(LIMITS);
    let mut client = core.greeted();
    client.ask(1, "wait");
    client.ask(2, "wait");
    client.ask(3, "over the bound");
    let answer = client.answer();
    assert_eq!(answer.request_id, id(3));
    assert_eq!(code(answer), ("core.busy".into(), RetryClass::Retryable));
    client.send(&Message::<Ask, String>::Cancel(id(1)));
    // The place is free once the task ended, a moment after the cancellation.
    let served = (0..100).any(|_| {
        client.ask(1, "in its place");
        std::thread::sleep(Duration::from_millis(5));
        client.answer().result.is_ok()
    });
    assert!(served);
    client.ask(2, "an id in use");
    assert!(client.is_closed());
    core.refused(&core.unit, Refusal::RequestIdInUse);
}

#[test]
fn a_request_without_an_answer_has_one_in_time() {
    let core = Core::with_this_process(Limits {
        answer: Duration::from_millis(200),
        ..LIMITS
    });
    let mut client = core.greeted();
    client.ask(1, "wait");
    assert_eq!(
        code(client.answer()),
        ("core.no_answer".into(), RetryClass::UnknownOutcome)
    );
    client.ask(2, "long");
    assert_eq!(
        code(client.answer()),
        ("core.unsendable".into(), RetryClass::UnknownOutcome)
    );
}

// The end (AC6, AC9)

#[test]
fn what_is_bound_to_a_connection_is_undone_once_and_at_once_after_its_end() {
    let core = Core::with_this_process(LIMITS);
    let mut client = core.greeted();
    client.ask(1, "bind");
    assert!(client.answer().result.is_ok());
    assert!(core.ended.recv_timeout(NOTHING_COMES).is_err());
    drop(client);
    core.ended.recv_timeout(LONG).expect("undone");
    assert!(core.ended.recv_timeout(NOTHING_COMES).is_err());

    let connection = Arc::new(Connection::new(Peer::Root));
    drop(connection::EndsWith(Arc::clone(&connection)));
    let (sender, undone) = mpsc::channel();
    connection.bind(move || sender.send(()).expect("the test waits"));
    undone.try_recv().expect("at once");
}

/// A client must not see the end of its connection while what it was granted still holds: when the Core
/// ends it for a fault, and when the runtime stops under it.
#[test]
fn what_is_bound_is_undone_before_the_client_can_see_the_end() {
    let mut core = Core::with_this_process(LIMITS);
    let bound = || {
        let mut client = core.greeted();
        client.ask(1, "undo slowly");
        assert!(client.answer().result.is_ok());
        client
    };
    let (mut at_fault, mut cut) = (bound(), bound());
    at_fault.send(&Message::<Ask, String>::Pong);
    core.ended.recv_timeout(LONG).expect("undone");
    assert!(at_fault.is_kept_waiting());
    assert!(at_fault.is_closed());

    std::mem::replace(&mut core.runtime, runtime()).shutdown_background();
    core.ended.recv_timeout(LONG).expect("undone");
    assert!(cut.is_kept_waiting());
    assert!(cut.is_closed());
}

/// Once the Core stops: the socket takes nobody, those in its queue and those not greeted are closed,
/// and a request is refused as one to retry, without reaching its service.
#[test]
fn a_core_that_stops_accepts_nobody_and_serves_no_request() {
    let core = Core::with_this_process(Limits {
        connections: 2,
        ..LIMITS
    });
    core.listen(
        "vilicus-plugin@idle.service",
        Said::new(|| Ok(GROUP.to_owned())),
    );
    let mut greeted = core.greeted();
    let mut silent = core.connect();
    let mut queued = core.connect();
    assert!(silent.is_kept_waiting());
    core.stop.begin();
    greeted.ask(1, "after the signal");
    assert_eq!(
        code(greeted.answer()),
        ("core.stopping".into(), RetryClass::Retryable)
    );
    assert!(silent.is_closed());
    assert!(queued.is_closed());
    until(|| Socket::connect(core.path(&core.unit)).is_err());
    assert_eq!(core.asked(), 0);
    // The socket nobody connected to is closed too: the kernel lists none of this directory.
    drop(greeted);
    let directory = core.peers.to_str().expect("UTF-8").to_owned();
    until(|| {
        let sockets = fs::read_to_string("/proc/net/unix").expect("read");
        !sockets.contains(&format!("{directory}/"))
    });
}

// The directory (AC1, AC3, AC7)

fn mode(path: &Path) -> u32 {
    mode_of(&fs::symlink_metadata(path).expect("there"))
}

#[test]
fn the_sockets_are_where_the_inventory_says_with_their_modes() {
    let core = Core::with_this_process(LIMITS);
    core.sockets
        .listen_admin(Arc::new(admin_service()))
        .expect("listening");
    for (path, expected) in [
        ("admin", 0o700),
        ("admin/admin.sock", 0o600),
        ("new", 0o700),
    ] {
        assert_eq!(mode(&core.directory.join(path)), expected, "{path}");
    }
    assert_eq!(mode(&core.path(&core.unit)), 0o666);
    let names = |path: &Path| -> Vec<String> {
        let entries = fs::read_dir(path).expect("read");
        let mut names: Vec<_> = entries
            .map(|entry| {
                entry
                    .expect("read")
                    .file_name()
                    .into_string()
                    .expect("UTF-8")
            })
            .collect();
        names.sort();
        names
    };
    assert_eq!(names(&core.directory), ["admin", "new"]);
    assert_eq!(names(&core.directory.join("new")), [""; 0]);
    assert_eq!(names(&core.peers.join(&core.unit)), ["core.sock"]);
    let unit = PeerUnit::parse(&core.unit).expect("a unit");
    let again = core.sockets.listen_peer(
        unit,
        Said::new(|| Ok(GROUP.to_owned())),
        Arc::clone(&core.service),
    );
    assert!(matches!(again, Err(SocketError::AlreadyListening(_))));
}

/// The next Core takes the place of the sockets the last one left, in the same directories, which a peer
/// has bind-mounted; and that of a link, whose target it leaves alone.
#[test]
fn a_new_core_replaces_what_is_at_the_path_of_a_socket() {
    let (runtime, directory, peers) = (runtime(), scratch(), scratch());
    let open = || {
        let stop = Stop::default();
        Sockets::open(
            runtime.handle().clone(),
            &directory,
            peers_in(&peers),
            stop,
            LIMITS,
            Arc::default(),
            recording(runtime.handle()),
        )
        .expect("open")
    };
    let unit = PeerUnit::parse("vilicus-gateway.service").expect("a unit");
    make_peer(&peers, unit.as_str());
    let peer_directory = peers.join(unit.as_str());
    let socket = peer_directory.join("core.sock");
    drop(open().directory.peer(&unit).expect("made"));
    let before = fs::metadata(&peer_directory).expect("there").ino();
    // Nobody listens any more, once no child another test starts has a copy of the listener.
    until(|| Socket::connect(&socket).is_err());
    let listener = open().directory.peer(&unit).expect("replaced");
    assert_eq!(fs::metadata(&peer_directory).expect("there").ino(), before);
    Socket::connect(&socket).expect("a socket");
    drop(listener);

    let target = directory.join("target");
    fs::write(&target, "kept").expect("written");
    let target_mode = mode(&target);
    fs::remove_file(&socket).expect("removed");
    symlink(&target, &socket).expect("linked");
    let _listener = open().directory.peer(&unit).expect("replaced");
    assert_eq!(fs::read_to_string(&target).expect("read"), "kept");
    assert_eq!(mode(&target), target_mode);
    Socket::connect(&socket).expect("a socket");

    // Also in the place where the socket is made.
    symlink(&target, peer_directory.join("new.sock")).expect("linked");
    let _listener = open().directory.peer(&unit).expect("replaced");
    assert_eq!(fs::read_to_string(&target).expect("read"), "kept");
    assert_eq!(mode(&target), target_mode);
}

/// The Core makes no directory for a peer, and no socket in one that somebody else than root could have made
/// or can replace: it would be mounted into a unit.
#[test]
fn the_directory_of_a_peer_is_taken_from_root_alone() {
    let core = Core::new(LIMITS);
    let unit = PeerUnit::parse(&core.unit).expect("a unit");
    let listen = || {
        let cgroups = Said::new(|| Ok(GROUP.to_owned()));
        core.sockets
            .listen_peer(unit.clone(), cgroups, Arc::clone(&core.service))
            .expect_err("refused")
    };
    let directory = core.peers.join(&core.unit);
    assert!(matches!(listen(), SocketError::NoDirectory(path) if path == directory));
    assert!(!directory.exists());

    let elsewhere = scratch();
    symlink(&elsewhere, &directory).expect("linked");
    assert!(matches!(listen(), SocketError::UnsafeDirectory(path) if path == directory));
    assert_eq!(fs::read_dir(&elsewhere).expect("read").count(), 0);
    fs::remove_file(&directory).expect("removed");

    make_peer(&core.peers, &core.unit);
    fs::set_permissions(&directory, Permissions::from_mode(0o777)).expect("set");
    assert!(matches!(listen(), SocketError::UnsafeDirectory(path) if path == directory));
    fs::set_permissions(&directory, Permissions::from_mode(0o775)).expect("set");
    // Its group could put a link in the place of it.
    fs::set_permissions(&core.peers, Permissions::from_mode(0o770)).expect("set");
    assert!(matches!(listen(), SocketError::UnsafeDirectory(path) if path == core.peers));
    fs::set_permissions(&core.peers, Permissions::from_mode(0o710)).expect("set");

    let another = scratch();
    let sockets = Sockets::open(
        core.runtime.handle().clone(),
        &another,
        Peers {
            path: &core.peers,
            owner: own_user() + 1,
        },
        Stop::default(),
        LIMITS,
        Arc::default(),
        recording(core.runtime.handle()),
    )
    .expect("open");
    assert!(matches!(
        sockets.directory.peer(&unit),
        Err(SocketError::UnsafeDirectory(_))
    ));
    core.listen(&core.unit, Said::new(|| Ok(GROUP.to_owned())));
}

/// A second Core is refused before it touches a socket of the first, which goes on. Once the first is
/// gone, killed here, nothing of it is in the way of the next.
#[test]
fn a_directory_belongs_to_one_core_at_a_time() {
    let core = Core::with_this_process(LIMITS);
    let open = |directory: &Path| {
        let runtime = core.runtime.handle().clone();
        let trail = recording(&runtime);
        let (stop, alerts) = (Stop::default(), Arc::default());
        let peers = peers_in(&core.peers);
        Sockets::open(runtime, directory, peers, stop, LIMITS, alerts, trail).map(|_| ())
    };
    assert!(matches!(
        open(&core.directory),
        Err(SocketError::InUse(path)) if path == core.directory
    ));
    core.greeted();

    let directory = scratch();
    let mut other = peer(&directory, "hold the directory")
        .spawn()
        .expect("started");
    let output = io::BufReader::new(other.stdout.as_mut().expect("piped"));
    let held = io::BufRead::lines(output).any(|line| line.expect("UTF-8").ends_with("held"));
    assert!(held);
    assert!(matches!(open(&directory), Err(SocketError::InUse(_))));
    other.kill().expect("killed");
    other.wait().expect("ended");
    open(&directory).expect("free again");
}

#[test]
fn a_directory_others_could_change_is_refused() {
    let runtime = runtime();
    let open = |path: &Path| {
        Sockets::open(
            runtime.handle().clone(),
            path,
            peers_in(path),
            Stop::default(),
            LIMITS,
            Arc::default(),
            recording(runtime.handle()),
        )
        .map(|_| ())
        .expect_err("refused")
    };
    let directory = scratch();
    let absent = directory.join("absent");
    assert!(matches!(open(&absent), SocketError::NoDirectory(_)));
    for others in [0o775, 0o757, 0o1777] {
        fs::set_permissions(&directory, Permissions::from_mode(others)).expect("set");
        assert!(matches!(open(&directory), SocketError::UnsafeDirectory(_)));
    }
    fs::set_permissions(&directory, Permissions::from_mode(0o755)).expect("set");
    let link = scratch().join("link");
    symlink(&directory, &link).expect("linked");
    assert!(matches!(open(&link), SocketError::UnsafeDirectory(_)));
    let elsewhere = scratch();
    symlink(&elsewhere, directory.join("admin")).expect("linked");
    assert!(matches!(open(&directory), SocketError::UnsafeDirectory(_)));
}
