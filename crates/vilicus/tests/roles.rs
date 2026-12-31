//! Story 5.1 on the executable itself: one role per process and the refusal of any other command
//! line (AC1), the readiness, the keep-alives and the orderly end of the Core (AC3), and no secret
//! taken from the environment or the command line (AC4).

use std::ffi::OsStr;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStderr, Command, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

const SECRET: &str = "vs1-7f3a9c40-SECRET-shaped-52d1";
const LONG: Duration = Duration::from_secs(30);

fn vilicus() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vilicus"));
    command.stdin(Stdio::null());
    command
}

fn output(arguments: &[&OsStr]) -> Output {
    vilicus().args(arguments).output().expect("started")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("UTF-8")
}

/// AC1: usage in English on standard error, a non-zero status, and nothing on standard output.
#[test]
fn an_unknown_command_line_prints_the_usage_and_fails() {
    let refused: [&[&OsStr]; 9] = [
        &[],
        &[OsStr::new("kernel")],
        &[OsStr::new("core"), OsStr::new("gateway")],
        &[OsStr::new("--key"), OsStr::new(SECRET)],
        &[
            OsStr::new("core"),
            OsStr::new("--household-key=vs1-7f3a9c40-SECRET-shaped-52d1"),
        ],
        &[OsStr::from_bytes(b"\xff\xfe")],
        &[OsStr::new("clock")],
        &[OsStr::new("clock"), OsStr::from_bytes(b"\xff\xfe")],
        &[
            OsStr::new("clock"),
            OsStr::new("acknowledge"),
            OsStr::new(SECRET),
        ],
    ];
    for arguments in refused {
        let output = output(arguments);
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        let message = text(&output.stderr);
        assert!(message.starts_with("Usage: vilicus <role>"), "{message}");
        assert!(!message.contains(SECRET), "an argument was repeated");
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn help_and_version_succeed() {
    let help = output(&[OsStr::new("--help")]);
    assert!(help.status.success());
    assert!(text(&help.stdout).starts_with("Usage: vilicus <role>"));
    let version = output(&[OsStr::new("--version")]);
    assert!(version.status.success());
    assert_eq!(
        text(&version.stdout),
        format!("vilicus {}\n", env!("CARGO_PKG_VERSION"))
    );
}

/// Story 5.6: a command of the host's CLI ends by itself where no Core runs, or where its caller may not
/// reach one, and says so on standard error.
#[test]
fn a_command_without_a_core_says_so_and_fails() {
    let done = output(&[OsStr::new("clock"), OsStr::new("acknowledge")]);
    assert_eq!(done.status.code(), Some(1));
    let message = text(&done.stderr);
    assert!(
        message.starts_with("vilicus clock acknowledge: ") && message.contains("socket"),
        "{message}"
    );
    assert!(done.stdout.is_empty());
}

/// A running role, killed when the test ends.
struct Role {
    child: Child,
    messages: BufReader<ChildStderr>,
}

impl Role {
    fn start(command: &mut Command) -> Self {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("started");
        let messages = BufReader::new(child.stderr.take().expect("piped"));
        Self { child, messages }
    }

    /// The first message, once the role wrote it.
    fn first_message(&mut self) -> String {
        let mut line = String::new();
        self.messages.read_line(&mut line).expect("UTF-8");
        line
    }

    fn is_running(&mut self) -> bool {
        self.child.try_wait().expect("status").is_none()
    }

    fn terminate(&self) {
        let sent = Command::new("sh")
            .args(["-c", &format!("kill -TERM {}", self.child.id())])
            .status()
            .expect("sh");
        assert!(sent.success());
    }

    /// The status of the process and the messages not read yet; it ends within [`LONG`].
    fn ended(mut self) -> (ExitStatus, String) {
        let deadline = Instant::now() + LONG;
        let status = loop {
            if let Some(status) = self.child.try_wait().expect("status") {
                break status;
            }
            assert!(Instant::now() < deadline, "the process ends");
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut messages = String::new();
        self.messages.read_to_string(&mut messages).expect("UTF-8");
        (status, messages)
    }
}

impl Drop for Role {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Story 7.1, AC8: without the sockets of systemd the Gateway serves nobody and says so.
#[test]
fn the_gateway_does_not_run_without_its_sockets() {
    let mut role = Role::start(vilicus().arg("gateway"));
    let message = role.first_message();
    assert!(
        message.starts_with("vilicus gateway: not started: systemd passed no socket"),
        "{message}"
    );
    let (status, more) = role.ended();
    assert_eq!(status.code(), Some(1));
    assert!(more.is_empty(), "{more}");
}

/// The Gateway with `socket`, passed as systemd passes a socket whose unit names it `name`: descriptor 3, and
/// variables with the id of the process itself.
fn gateway_with(socket: TcpListener, name: &str) -> Command {
    let mut command = Command::new("sh");
    command
        .args([
            "-c",
            "exec 3<&0 0</dev/null; LISTEN_PID=$$ LISTEN_FDS=1 LISTEN_FDNAMES=$1 exec \"$0\" gateway",
            env!("CARGO_BIN_EXE_vilicus"),
            name,
        ])
        .stdin(OwnedFd::from(socket));
    command
}

/// Story 7.1, AC2 and AC5: the process takes the socket it is given, says that it is ready and answers there.
#[test]
fn the_gateway_serves_the_socket_it_is_given() {
    let systemd = Systemd::new("gateway");
    let socket = TcpListener::bind("127.0.0.1:0").expect("bound");
    let address = socket.local_addr().expect("its address");
    let mut gateway =
        Role::start(gateway_with(socket, "proxy").env("NOTIFY_SOCKET", &systemd.path));
    assert_eq!(systemd.told(), "READY=1\n");
    // It may have told first that the Core is away.
    let messages = [gateway.first_message(), gateway.first_message()].concat();
    let ready =
        format!("vilicus gateway: ready, with no instance certificate, on proxy {address}\n");
    assert!(messages.contains(&ready), "{messages}");
    assert!(messages.contains("the Core is away"), "{messages}");
    let mut client = TcpStream::connect(address).expect("connected");
    client.set_read_timeout(Some(LONG)).expect("a timeout");
    let request = "GET /api/v1/instance HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
    client.write_all(request.as_bytes()).expect("written");
    let mut answer = String::new();
    client.read_to_string(&mut answer).expect("read");
    // No Core runs here.
    assert!(answer.starts_with("HTTP/1.1 503 "), "{answer}");
    assert!(answer.contains("gateway.core_unavailable"), "{answer}");
    gateway.terminate();
    let (status, _) = gateway.ended();
    assert_eq!(status.signal(), Some(15));
}

#[test]
fn the_gateway_does_not_run_with_a_socket_of_another_name() {
    let socket = TcpListener::bind("127.0.0.1:0").expect("bound");
    let mut gateway = Role::start(&mut gateway_with(socket, "vilicus-gateway.socket"));
    let message = gateway.first_message();
    assert!(
        message.contains("not started: a socket unit has"),
        "{message}"
    );
    assert_eq!(gateway.ended().0.code(), Some(1));
}

/// Outside its unit the audit writer has neither a key nor a directory to listen in: it says both, and records
/// nothing.
#[test]
fn the_audit_writer_does_not_run_without_its_directory() {
    let mut running = Role::start(vilicus().arg("audit"));
    let message = running.first_message();
    assert!(message.starts_with("vilicus audit: "), "{message}");
    assert!(message.contains("vilicus.audit-key"), "{message}");
    let (status, more) = running.ended();
    assert!(
        more.contains("vilicus audit: not started: the sockets"),
        "{more}"
    );
    assert_eq!(status.code(), Some(1));
}

/// Outside its unit the egress proxy has no directory to listen in: it says so and lets nobody out.
#[test]
fn the_egress_proxy_does_not_run_without_its_directory() {
    let mut running = Role::start(vilicus().arg("egress"));
    let message = running.first_message();
    assert!(message.starts_with("vilicus egress: "), "{message}");
    assert!(message.contains("/run/vilicus/egress"), "{message}");
    let (status, _) = running.ended();
    assert_eq!(status.code(), Some(1));
}

/// What the test plays systemd with.
struct Systemd {
    socket: UnixDatagram,
    path: PathBuf,
}

impl Systemd {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("vilicus-{label}-{}", std::process::id()));
        let socket = UnixDatagram::bind(&path).expect("bound");
        socket.set_read_timeout(Some(LONG)).expect("timeout");
        Self { socket, path }
    }

    fn told(&self) -> String {
        let mut buffer = [0; 256];
        loop {
            match self.socket.recv(&mut buffer) {
                Ok(length) => return text(&buffer[..length]),
                // Whoever stops and continues this process ends a wait that has a bound.
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => panic!("told within the bound: {error}"),
            }
        }
    }
}

impl Drop for Systemd {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// AC3 and AC4: the Core reports readiness, then keep-alives; a secret-shaped variable changes
/// nothing and is not repeated; SIGTERM ends it in order, with status 0.
#[test]
fn the_core_reports_ready_keeps_alive_and_ends_in_order() {
    let systemd = Systemd::new("notify");
    let mut core = Role::start(
        vilicus()
            .arg("core")
            .env("NOTIFY_SOCKET", &systemd.path)
            .env("WATCHDOG_USEC", "2000000")
            .env("VILICUS_HOUSEHOLD_KEY", SECRET)
            .env("VILICUS_PASSPHRASE", SECRET),
    );
    assert_eq!(systemd.told(), "READY=1\n");
    for _ in 0..3 {
        assert_eq!(systemd.told(), "WATCHDOG=1\n");
    }
    assert!(core.is_running());
    core.terminate();
    loop {
        match systemd.told().as_str() {
            "WATCHDOG=1\n" => {}
            told => {
                assert_eq!(told, "STOPPING=1\n");
                break;
            }
        }
    }
    let (status, messages) = core.ended();
    assert_eq!(status.code(), Some(0), "{messages}");
    assert!(messages.contains("this version is not finished"));
    assert!(messages.contains("vilicus core: stopped"), "{messages}");
    assert!(!messages.contains(SECRET), "{messages}");
}

/// Story 5.6, AC3: the CLI reaches the Core's code through one module, which has the prompt, the client
/// and the messages, and nothing that derives a key, opens a file or decides. The command that makes an
/// instance reaches one more, with the one that seals its keys again (D197), what seals for both and what says why they
/// failed (D170), and no other. Of the Gateway it has the names and the texts of its socket units, which root writes
/// (Story 11.2).
#[test]
fn the_cli_takes_nothing_of_the_core_but_what_asks_it() {
    let cli = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/cli");
    let mut sources = 0;
    let read = |directory: &Path| {
        let entries = std::fs::read_dir(directory).expect("read");
        entries.map(|entry| entry.expect("an entry"))
    };
    let mut entries: Vec<_> = read(&cli).collect();
    while let Some(entry) = entries.pop() {
        if entry.path().is_dir() {
            entries.extend(read(&entry.path()));
            continue;
        }
        let source = std::fs::read_to_string(entry.path()).expect("read");
        let file = entry.file_name();
        let makes_an_instance = ["instance.rs", "host_secret.rs", "sealer.rs", "host.rs"]
            .contains(&file.to_str().expect("a name"));
        let knows_the_sockets = ["listen.rs", "open_sockets.rs", "status.rs", "host.rs"]
            .contains(&file.to_str().expect("a name"));
        for (place, _) in source.match_indices("vilicus_") {
            let name = &source[place..];
            assert!(
                name.starts_with("vilicus_core::host_cli::")
                    // The file of the package.
                    || name.starts_with("vilicus_<version>")
                    || (makes_an_instance && name.starts_with("vilicus_core::instance::"))
                    || (knows_the_sockets
                        && name.starts_with("vilicus_gateway::socket_units::")),
                "{}",
                name.lines().next().unwrap_or_default()
            );
        }
        sources += 1;
    }
    assert!(sources > 3, "{sources} sources");
}

/// The Core has its key pool locked, and is not dumpable, by the time it is ready.
#[test]
fn a_ready_core_has_locked_its_key_memory() {
    let systemd = Systemd::new("locked");
    let core = Role::start(vilicus().arg("core").env("NOTIFY_SOCKET", &systemd.path));
    assert_eq!(systemd.told(), "READY=1\n");
    let process = PathBuf::from(format!("/proc/{}", core.child.id()));
    let status = std::fs::read_to_string(process.join("status")).expect("status");
    let locked = status
        .lines()
        .find_map(|line| line.strip_prefix("VmLck:"))
        .and_then(|value| value.split_whitespace().next())
        .and_then(|value| value.parse::<u64>().ok());
    assert!(locked > Some(0), "{status}");
    let limits = std::fs::read_to_string(process.join("limits")).expect("limits");
    let core_size = limits
        .lines()
        .find(|line| line.starts_with("Max core file size"))
        .expect("the limit");
    assert_eq!(
        core_size
            .split_whitespace()
            .skip(4)
            .take(2)
            .collect::<Vec<_>>(),
        ["0", "0"]
    );
    core.terminate();
    assert_eq!(core.ended().0.code(), Some(0));
}

/// The sources of the shipped crates by their paths, without what only the tests have.
fn shipped_sources() -> Vec<(PathBuf, String)> {
    fn sources(directory: PathBuf, found: &mut Vec<(PathBuf, String)>) {
        for entry in std::fs::read_dir(directory).expect("read") {
            let path = entry.expect("an entry").path();
            let name = path.file_stem().and_then(OsStr::to_str).expect("a name");
            if name == "tests" || name.starts_with("tests_") {
                continue;
            }
            if path.is_dir() {
                sources(path, found);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                let source = std::fs::read_to_string(&path).expect("read");
                // The unit tests written at the end of a file are not shipped.
                let shipped = source.split("\nmod tests {").next().unwrap_or(&source);
                found.push((path, shipped.to_owned()));
            }
        }
    }
    let mut found = Vec::new();
    let crates = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    for member in std::fs::read_dir(crates).expect("crates") {
        sources(member.expect("one").path().join("src"), &mut found);
    }
    assert!(found.len() > 50, "{} sources", found.len());
    found
}

/// Story 7.4, AC4: the operator reads English, whatever the language of the session. What the CLI prints is written
/// in the shipped crates, whose words are English; the C library translates its own only after `setlocale`, which
/// nothing calls; and a program of systemd is given no locale (`cli/program.rs`). A message may be too short for the
/// words below, or in a third language: a letter that English has not gives most of those away.
#[test]
fn the_cli_prints_english_alone() {
    /// Words that a sentence of French can hardly do without. English and the code may have one, and not two in a
    /// line.
    const FRENCH: [&str; 20] = [
        "le", "la", "les", "un", "une", "du", "des", "de", "est", "sont", "ne", "pas", "vous",
        "votre", "dans", "pour", "avec", "cette", "ce", "il",
    ];
    // What a push says is for a member, in their language: no command prints it.
    let is_of_a_push = |path: &std::path::Path| path.ends_with("vilicus-core/src/push/text.rs");
    let sources = shipped_sources();
    assert!(sources.iter().any(|(path, _)| is_of_a_push(path)));
    for (path, shipped) in sources.iter().filter(|(path, _)| !is_of_a_push(path)) {
        let path = path.display();
        assert!(!shipped.contains("setlocale"), "{path}");
        for (index, line) in shipped.lines().enumerate() {
            let line = line.to_lowercase();
            let words: Vec<_> = line
                .split(|letter: char| !letter.is_alphanumeric())
                .collect();
            let french = FRENCH.iter().filter(|word| words.contains(word)).count();
            assert!(french < 2, "{path}:{}: {line}", index + 1);
            // A letter alone between two apostrophes is no text: the strength of a passphrase knows some.
            let is_foreign = |part: &str| {
                let is_letter = |each: char| each.is_alphabetic() && !each.is_ascii();
                part.chars().count() > 1 && part.contains(is_letter)
            };
            let is_comment = line.trim_start().starts_with("//");
            assert!(
                is_comment || !line.split('\'').any(is_foreign),
                "{path}:{}: {line}",
                index + 1
            );
        }
    }
    for arguments in [
        &["--help"][..],
        &["--version"],
        &["aide"],
        &["clock", "acknowledge"],
        &["core-ended", "243"],
    ] {
        let [plain, french] = [None, Some("fr_FR.UTF-8")].map(|locale| {
            let mut command = vilicus();
            command.args(arguments);
            for name in ["LANG", "LANGUAGE", "LC_ALL", "LC_MESSAGES"] {
                match locale {
                    Some(locale) => command.env(name, locale),
                    None => command.env_remove(name),
                };
            }
            let done = command.output().expect("started");
            text(&done.stdout) + &text(&done.stderr)
        });
        assert!(plain.is_ascii() && !plain.is_empty(), "{plain}");
        assert_eq!(french, plain, "{arguments:?}");
    }
}

/// AC4: no source of a shipped crate reads an environment variable, so that no secret comes from
/// one; `sd-notify` alone reads systemd's three. No shipped crate starts another process, which
/// would inherit them, but the units helper (D166) and the host's CLI, which each run systemd's own
/// program and clear its environment, and the panic hook of D131 is set in one place.
#[test]
fn the_shipped_sources_read_no_variable_start_no_process_and_set_no_hook() {
    let mut hooks = Vec::new();
    let mut starters = Vec::new();
    for (path, shipped) in &shipped_sources() {
        for word in ["env::var", "env::vars", "take_hook"] {
            assert!(!shipped.contains(word), "{word} in {}", path.display());
        }
        if shipped.contains("Command::new(") || shipped.contains("process::Command") {
            starters.push(path.file_name().expect("a name").to_owned());
            assert_eq!(shipped.matches("Command::new(").count(), 1);
            assert!(shipped.contains(".env_clear()"));
        }
        if shipped.contains("set_hook(") {
            hooks.push(path.file_name().expect("a name").to_owned());
        }
    }
    assert_eq!(hooks, ["memory.rs"]);
    starters.sort();
    assert_eq!(starters, ["program.rs", "systemctl.rs"]);
}
