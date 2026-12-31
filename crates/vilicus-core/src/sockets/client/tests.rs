//! Story 5.6: whom the CLI speaks to (AC7), that the time of its operator costs nothing (AC8), and how a
//! secret goes from its memory to the Core's (AC2, AC3).

use std::io::{BufRead, BufReader};
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixListener;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::mpsc;
use std::time::Instant;

use vilicus_proto::audit::AuditError;
use vilicus_proto::message::ProtocolVersion;
use vilicus_proto::wire::DecodeError;
use vilicus_proto::{Cbor, SocketKind};
use vilicus_types::ClientFacingError;

use super::*;
use crate::alert::SocketName;
use crate::sockets::admin::{ALL_REFUSED, AdminService};
use crate::sockets::connection::{Greeted, NotServed};
use crate::sockets::tests::{Ask, Client, Core, LIMITS, list, own_user, scratch};
use crate::sockets::{Connection, ControlGroup, Entry, Service};

/// The cgroup of the Core's unit, in these tests.
const GROUP: &str = "/system.slice/vilicus-core.service";

/// Far above what a step takes, and what the tests that see a wait end shorten.
const PLACE: Duration = Duration::from_secs(20);

const TYPED: &str = "correct horse battery \u{e9}";

/// A request with a passphrase, as Story 9.4 will make one: no command of this version has any.
#[derive(Clone, Debug, PartialEq)]
struct Unlock {
    member: String,
}

impl Wire for Unlock {
    fn to_cbor(&self) -> Cbor {
        self.member.to_cbor()
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        String::from_cbor(value).map(|member| Self { member })
    }
}

impl RequestBody for Unlock {
    fn writes(&self) -> bool {
        true
    }

    fn carries_secret(&self) -> bool {
        true
    }
}

/// The double of what verifies a passphrase: it says whether it is the right one, and for whom.
#[derive(Default)]
struct Verifier {
    seen: Mutex<Vec<usize>>,
}

impl Service for Verifier {
    type Request = Unlock;
    type Reply = String;
    const PROTOCOL: &'static str = ADMIN_PROTOCOL;
    const VERSIONS: &'static [ProtocolVersion] = &[FIRST_VERSION];
    const KIND: SocketKind = SocketKind::Control;

    async fn handle(&self, _: &Arc<Connection>, _: Request<Unlock>) -> Result<String, ClientError> {
        Ok("without its secret".to_owned())
    }

    async fn handle_with_secret(
        &self,
        _: &Arc<Connection>,
        request: Request<Unlock>,
        secret: SecretText,
    ) -> Result<String, ClientError> {
        let text = secret.as_ref();
        self.seen.lock().expect("held").push(text.len());
        let verdict = if text == TYPED { "opened" } else { "refused" };
        Ok(format!("{verdict} for {}", request.body.member))
    }
}

/// A service whose requests carry a secret that it has no use for.
struct Unaware;

impl Service for Unaware {
    type Request = Unlock;
    type Reply = String;
    const PROTOCOL: &'static str = ADMIN_PROTOCOL;
    const VERSIONS: &'static [ProtocolVersion] = &[FIRST_VERSION];
    const KIND: SocketKind = SocketKind::Control;

    async fn handle(&self, _: &Arc<Connection>, _: Request<Unlock>) -> Result<String, ClientError> {
        Ok("without its secret".to_owned())
    }
}

fn unlock() -> Unlock {
    Unlock {
        member: "ella".to_owned(),
    }
}

fn secret(text: &str) -> SecretText {
    let mut incoming = SecretText::incoming(text.len()).expect("a buffer");
    incoming.space().copy_from_slice(text.as_bytes());
    incoming.advance(text.len());
    incoming.finish().expect("text")
}

/// A Core whose administration socket `service` serves to the user of this process, listed as the Core's
/// unit.
fn core<S: Service>(service: S, limits: Limits) -> (Core, PathBuf) {
    let core = Core::new(limits);
    core.list(GROUP, &[std::process::id()]);
    let listener = core.sockets.directory.admin().expect("made");
    let entry = Entry::User(own_user());
    core.sockets
        .serve(
            listener,
            SocketName::Admin,
            entry,
            Greeted(Arc::new(service)),
            &crate::sockets::Served::new(),
        )
        .expect("served");
    let path = core.directory.join(directory::ADMIN_SOCKET_PATH);
    (core, path)
}

/// systemd, as the test plays it.
struct Said(Box<dyn Fn() -> io::Result<String> + Send + Sync>);

impl Said {
    fn new(group: impl Fn() -> io::Result<String> + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self(Box::new(group)))
    }
}

impl UnitCgroups for Said {
    fn control_group<'a>(&'a self, unit: &'a PeerUnit) -> ControlGroup<'a> {
        assert_eq!(unit.as_str(), UNIT);
        Box::pin(async { (self.0)() })
    }
}

fn in_the_unit() -> Arc<Said> {
    Said::new(|| Ok(GROUP.to_owned()))
}

/// The client of `core`.
fn client(core: &Core, path: &Path, place: Duration) -> AdminClient {
    AdminClient::at(
        Server::Core,
        path.to_owned(),
        in_the_unit(),
        core.cgroups.clone(),
        place,
    )
}

fn admin() -> AdminService {
    crate::sockets::tests::admin_service()
}

fn clock_state(client: &AdminClient) -> Result<vilicus_proto::admin::AdminReply, AskError> {
    client.ask(vilicus_proto::admin::AdminRequest::ClockState)
}

/// Asks the Core that has no `core.db`; it answered when it says so.
fn is_served(client: &AdminClient) -> bool {
    matches!(
        clock_state(client),
        Err(AskError::Refused(error)) if error.code.as_str() == "admin.core_db_not_open"
    )
}

// Who listens (AC7)

#[test]
fn the_core_of_the_unit_is_asked() {
    let (core, path) = core(admin(), LIMITS);
    assert!(is_served(&client(&core, &path, PLACE)));
}

/// Story 11.1: the answer to `vilicus status` reaches the CLI, of a Core that has no `core.db` too.
#[test]
fn how_the_instance_is_reaches_the_cli() {
    let (core, path) = core(admin(), LIMITS);
    let asked = vilicus_proto::admin::AdminRequest::Health {
        is_at_terminal: false,
    };
    let answer = client(&core, &path, PLACE).ask(asked);
    let Ok(vilicus_proto::admin::AdminReply::Health(health)) = answer else {
        panic!("{answer:?}");
    };
    assert_eq!(health.core_db, vilicus_proto::health::CoreDbState::NotOpen);
}

/// A listener of this process, whose thread says how many bytes its first client sent.
fn impostor(path: &Path) -> mpsc::Receiver<usize> {
    let listener = UnixListener::bind(path).expect("bound");
    let (sender, sent) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("a client");
        let mut read = Vec::new();
        let _ = io::Read::read_to_end(&mut stream, &mut read);
        let _ = sender.send(read.len());
    });
    sent
}

/// A process of the Core's user that is not of its unit, in the place of the socket.
#[test]
fn a_socket_of_another_process_is_refused_before_a_byte_is_sent() {
    let (directory, cgroups) = (scratch(), scratch());
    let path = directory.join("admin.sock");
    let sent = impostor(&path);
    list(&cgroups, GROUP, &[1]);
    let client = AdminClient::at(Server::Core, path, in_the_unit(), cgroups, PLACE);
    let refused = client.ask_with_secret::<_, String>(unlock(), &secret(TYPED));
    assert!(
        matches!(refused, Err(AskError::OtherListener(Refusal::OtherUnit))),
        "{refused:?}"
    );
    assert_eq!(sent.recv_timeout(PLACE).expect("it accepted"), 0);
}

/// Without a word of systemd nobody is known to be the Core.
#[test]
fn nobody_is_trusted_while_systemd_does_not_say_the_cgroup() {
    for (said, refusal) in [
        (Ok(String::new()), Refusal::UnitNotActive),
        (Err(io::ErrorKind::TimedOut), Refusal::CgroupUnknown),
    ] {
        let (directory, cgroups) = (scratch(), scratch());
        let path = directory.join("admin.sock");
        let sent = impostor(&path);
        list(&cgroups, GROUP, &[std::process::id()]);
        let said = Said::new(move || said.clone().map_err(io::Error::from));
        let refused = clock_state(&AdminClient::at(Server::Core, path, said, cgroups, PLACE));
        assert!(matches!(refused, Err(AskError::OtherListener(found)) if found == refusal));
        assert_eq!(sent.recv_timeout(PLACE).expect("it accepted"), 0);
    }
}

/// Even when the Core itself listens at the other end of the link.
#[test]
fn a_link_on_the_way_to_the_socket_is_not_followed() {
    let (core, path) = core(admin(), LIMITS);
    let elsewhere = scratch();
    symlink(&path, elsewhere.join("admin.sock")).expect("linked");
    symlink(path.parent().expect("one"), elsewhere.join("admin")).expect("linked");
    for link in ["admin.sock", "admin/admin.sock"] {
        let refused = clock_state(&client(&core, &elsewhere.join(link), PLACE));
        let is_link = match &refused {
            Err(AskError::NotASocket) => true,
            // The kernel says of a link in the middle that it is no directory.
            Err(AskError::Path(error)) => error.kind() == io::ErrorKind::NotADirectory,
            _ => false,
        };
        assert!(is_link, "{link}: {refused:?}");
    }
    assert!(is_served(&client(&core, &path, PLACE)));
}

#[test]
fn what_is_no_socket_is_refused() {
    let (directory, cgroups) = (scratch(), scratch());
    let path = directory.join("admin.sock");
    let ask = || {
        clock_state(&AdminClient::at(
            Server::Core,
            path.clone(),
            in_the_unit(),
            cgroups.clone(),
            PLACE,
        ))
    };
    assert!(matches!(ask(), Err(AskError::Path(error)) if error.kind() == io::ErrorKind::NotFound));
    std::fs::write(&path, "planted").expect("written");
    assert!(matches!(ask(), Err(AskError::NotASocket)));
    std::fs::remove_file(&path).expect("removed");
    drop(UnixListener::bind(&path).expect("bound"));
    assert!(matches!(ask(), Err(AskError::NobodyListens(_))));
}

/// Listens, then leaves the socket to a child, which says how many bytes the first client sent.
const LISTEN_AND_LEAVE: &str = r#"
import os, socket, sys
listener = socket.socket(socket.AF_UNIX)
listener.bind(sys.argv[1])
listener.listen()
if os.fork() == 0:
    client = listener.accept()[0]
    count = 0
    while data := client.recv(4096):
        count += len(data)
    print(count, flush=True)
    os._exit(0)
print("listening", flush=True)
sys.stdin.read()
"#;

/// The process that listened is one of the unit, by its number, and exits before the CLI is done with it:
/// whoever has the socket now is somebody else.
#[test]
fn a_listener_that_exits_during_the_check_is_refused_before_a_byte_is_sent() {
    let (directory, cgroups) = (scratch(), scratch());
    let path = directory.join("admin.sock");
    let mut listener: Child = Command::new("python3")
        .args(["-c", LISTEN_AND_LEAVE])
        .arg(&path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("python3");
    let mut said = BufReader::new(listener.stdout.take().expect("piped")).lines();
    assert_eq!(said.next().expect("a line").expect("text"), "listening");
    list(&cgroups, GROUP, &[listener.id()]);
    let listener = Mutex::new(listener);
    // systemd is asked between the first look at the process and the last.
    let cgroup = Said::new(move || {
        let mut listener = listener.lock().expect("held");
        listener.kill()?;
        listener.wait()?;
        Ok(GROUP.to_owned())
    });
    let refused = clock_state(&AdminClient::at(Server::Core, path, cgroup, cgroups, PLACE));
    assert!(
        matches!(refused, Err(AskError::OtherListener(Refusal::PeerExited))),
        "{refused:?}"
    );
    assert_eq!(said.next().expect("a line").expect("text"), "0");
}

// The time of the operator, and the places of the socket (AC8)

/// Between two questions the client holds no connection, so the Core has nobody to find silent.
#[test]
fn an_operator_slower_than_the_core_waits_for_a_client_goes_on() {
    let limits = Limits {
        idle: Duration::from_millis(200),
        ..LIMITS
    };
    let (core, path) = core(admin(), limits);
    let client = client(&core, &path, PLACE);
    assert!(is_served(&client));
    std::thread::sleep(limits.idle * 5);
    assert!(is_served(&client));
}

#[test]
fn a_socket_without_a_place_is_said_within_a_bound() {
    let (core, path) = core(admin(), LIMITS);
    let mut held: Vec<Client> = (0..LIMITS.connections)
        .map(|_| {
            let mut client = Client::connect(&path);
            client.hello("cli", ADMIN_PROTOCOL);
            client
        })
        .collect();
    let bound = Duration::from_secs(1);
    let began = Instant::now();
    let refused = clock_state(&client(&core, &path, bound));
    assert!(matches!(refused, Err(AskError::NoPlace)), "{refused:?}");
    assert!((bound..PLACE).contains(&began.elapsed()));

    // One that comes free in time is taken.
    let waiting = client(&core, &path, PLACE);
    let freed = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        held.pop();
        held
    });
    assert!(is_served(&waiting));
    drop(freed.join().expect("ended"));
}

/// Review L3: a Core that stops does so, and no wait has passed.
#[test]
fn a_connection_closed_during_the_greeting_is_said() {
    let (directory, cgroups) = (scratch(), scratch());
    let path = directory.join("admin.sock");
    let listener = UnixListener::bind(&path).expect("bound");
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("a client");
        let _ = io::Read::read(&mut stream, &mut [0; 1]);
    });
    list(&cgroups, GROUP, &[std::process::id()]);
    let refused = clock_state(&AdminClient::at(
        Server::Core,
        path,
        in_the_unit(),
        cgroups,
        PLACE,
    ));
    assert!(matches!(refused, Err(AskError::Closed)), "{refused:?}");
    let said = AskError::Closed.told_of(Server::Core).to_string();
    assert!(said.contains("it may be stopping"), "{said}");
}

/// A queue the kernel takes nobody into any more is waited for in the same bound.
#[test]
fn a_full_queue_is_said_within_a_bound() {
    let (directory, cgroups) = (scratch(), scratch());
    let path = directory.join("admin.sock");
    let _listener = UnixListener::bind(&path).expect("bound");
    let (filled, full) = mpsc::channel();
    std::thread::spawn({
        let path = path.clone();
        move || {
            let mut queue = Vec::new();
            // The last one blocks until the test ends.
            while let Ok(client) = std::os::unix::net::UnixStream::connect(&path) {
                queue.push(client);
                let _ = filled.send(());
            }
        }
    });
    while full.recv_timeout(Duration::from_millis(500)).is_ok() {}
    let bound = Duration::from_secs(1);
    let refused = clock_state(&AdminClient::at(
        Server::Core,
        path,
        in_the_unit(),
        cgroups,
        bound,
    ));
    assert!(matches!(refused, Err(AskError::NoPlace)), "{refused:?}");
}

// A secret (AC2, AC3)

#[test]
fn a_secret_reaches_the_core_which_says_what_it_is_worth() {
    let (core, path) = core(Verifier::default(), LIMITS);
    let client = client(&core, &path, PLACE);
    let longest = "x".repeat(SecretText::MAX_LEN);
    for (typed, answer) in [
        (TYPED, "opened for ella"),
        ("correct horse", "refused for ella"),
        ("", "refused for ella"),
        (&longest, "refused for ella"),
    ] {
        let said: String = client
            .ask_with_secret(unlock(), &secret(typed))
            .expect("answered");
        assert_eq!(said, answer);
    }
}

/// Neither is a passphrase asked for left out, nor one sent that nobody asked for.
#[test]
fn a_request_goes_with_its_secret_or_not_at_all() {
    let (core, path) = core(Verifier::default(), LIMITS);
    let client = client(&core, &path, PLACE);
    let refused = client.ask::<_, String>(unlock());
    assert!(matches!(refused, Err(AskError::Secret)));
    let refused = client.ask_with_secret::<_, String>(Ask("text".to_owned()), &secret(TYPED));
    assert!(matches!(refused, Err(AskError::Secret)));
}

/// A connection on which every frame is written by the test.
fn greeted(path: &Path) -> Client {
    let mut client = Client::connect(path);
    client.hello("cli", ADMIN_PROTOCOL);
    client
}

fn send_unlock(client: &mut Client) {
    let (_, bytes) = request::<Unlock, String>(unlock()).expect("a request");
    frame::write_frame(&mut client.0, KIND, &bytes).expect("sent");
}

/// The secret is taken off the stream whatever becomes of its request, so that it is never read as a
/// message.
#[test]
fn a_secret_nobody_wants_is_dropped_and_the_connection_goes_on() {
    let (_core, path) = core(Unaware, LIMITS);
    let mut client = greeted(&path);
    send_unlock(&mut client);
    let secret = [SecretHead::new(6).as_bytes(), b"secret"].concat();
    // One byte at a time, as a slow socket may.
    for byte in secret {
        io::Write::write_all(&mut client.0, &[byte]).expect("sent");
    }
    let error = client.answer().result.expect_err("refused");
    assert_eq!(error.code.as_str(), "core.unsupported");
    client.send(&Message::<Ask, String>::Ping);
    assert_eq!(client.receive::<Message<Ask, String>>(), Message::Pong);
}

#[test]
fn what_is_no_secret_ends_the_connection() {
    let too_long = u16::try_from(SecretText::MAX_LEN + 1).expect("two bytes");
    let ping = wire::encode(&Message::<Ask, String>::Ping).expect("a message");
    let mut message = Vec::new();
    frame::write_frame(&mut message, KIND, &ping).expect("a frame");
    let soon = Duration::from_millis(200);
    for (sent, frame) in [
        (SecretHead::new(too_long).as_bytes().to_vec(), LIMITS.frame),
        (
            [SecretHead::new(2).as_bytes(), b"\xff\xfe"].concat(),
            LIMITS.frame,
        ),
        (message, LIMITS.frame),
        // The rest never comes.
        ([SecretHead::new(6).as_bytes(), b"sec"].concat(), soon),
    ] {
        let service = Arc::new(Verifier::default());
        let core = Core::new(Limits { frame, ..LIMITS });
        let listener = core.sockets.directory.admin().expect("made");
        let entry = Entry::User(own_user());
        core.sockets
            .serve(
                listener,
                SocketName::Admin,
                entry,
                Greeted(Arc::clone(&service)),
                &crate::sockets::Served::new(),
            )
            .expect("served");
        let mut client = greeted(&core.directory.join(directory::ADMIN_SOCKET_PATH));
        send_unlock(&mut client);
        io::Write::write_all(&mut client.0, &sent).expect("sent");
        assert!(client.is_closed(), "{sent:?}");
        assert!(service.seen.lock().expect("held").is_empty());
    }
}

// What the operator is told

/// The CLI has words of its own for every error of the Core, and shows nothing the Core sent.
#[test]
fn every_error_has_words_of_the_cli() {
    let unknown = explain(&ErrorCode::from_static("other.reason"));
    let not_served = NotServed::ALL.map(|refused| refused.to_client_error());
    let refused = ALL_REFUSED.map(|refused| refused.to_client_error());
    for error in not_served.into_iter().chain(refused) {
        assert_ne!(explain(&error.code), unknown, "{}", error.code);
        let refused = AskError::Refused(error.clone());
        let said = refused.told_of(Server::Core).to_string();
        assert!(!said.contains(error.code.as_str()), "{said}");
        let is_unknown = error.retry_class == RetryClass::UnknownOutcome;
        assert_eq!(said.contains("is not known"), is_unknown, "{said}");
    }
    // Review L4: a Core that runs since before an upgrade closes on a command it does not know.
    let no_answer = AskError::NoAnswer.told_of(Server::Core).to_string();
    assert!(no_answer.contains("If Vilicus was upgraded, restart the Core first."));
    assert!(no_answer.contains(UNKNOWN_OUTCOME));
    let doubted = explain(&ErrorCode::from_static("admin.doubted_again"));
    assert!(doubted.contains("or the Core was restarted"), "{doubted}");
    let denied = AskError::Path(io::ErrorKind::PermissionDenied.into());
    assert!(
        denied
            .told_of(Server::Core)
            .to_string()
            .contains("Only root")
    );
}

/// Story 6.4: the errors a check of the chain is answered with have words too, and none names the Core.
#[test]
fn what_is_said_of_the_audit_writer_is_about_it() {
    let unknown = explain(&ErrorCode::from_static("other.reason"));
    let answered = [AuditError::NoKey, AuditError::NoLog, AuditError::NotChecked];
    let refused = answered.map(|error| AskError::Refused(error.to_client_error()));
    let gone = || io::Error::from(io::ErrorKind::NotFound);
    let others = [
        AskError::Path(gone()),
        AskError::NotASocket,
        AskError::NobodyListens(gone()),
        AskError::OtherListener(Refusal::OtherUnit),
        AskError::NoPlace,
        AskError::Closed,
        AskError::OtherVersion,
        AskError::NoAnswer,
    ];
    for error in refused.iter().chain(&others) {
        let said = error.told_of(Server::AuditWriter).to_string();
        assert!(!said.contains("Core") && said != unknown, "{said}");
        assert!(said.contains("audit"), "{said}");
    }
}

/// The audit writer's socket, unit and protocol are its own: the Core's socket is not taken for it.
#[test]
fn the_audit_writer_is_asked_in_its_own_protocol() {
    let of = |server| AdminClient::installed(server, in_the_unit());
    let (core_client, writer) = (of(Server::Core), of(Server::AuditWriter));
    assert_ne!(core_client.socket, writer.socket);
    assert_eq!(writer.unit.as_str(), "vilicus-audit.service");

    let (core, path) = core(admin(), LIMITS);
    let mut client = client(&core, &path, PLACE);
    client.server = Server::AuditWriter;
    let step = vilicus_proto::audit::AuditCheckStep::default();
    let asked = vilicus_proto::audit::AuditAdminRequest::Check(step);
    let answer = client.ask::<_, vilicus_proto::audit::AuditAdminReply>(asked);
    assert!(matches!(answer, Err(AskError::OtherVersion)), "{answer:?}");
}
