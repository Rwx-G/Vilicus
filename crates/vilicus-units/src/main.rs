//! The units helper: a process of root that answers one question of the Core about a systemd unit, or
//! starts or stops an instance of an AI process or a plugin for it, and ends (AD-24, D125, D166; Stories
//! 5.3 and 5.4). On two other sockets it answers one question of the egress proxy and of the audit writer
//! (D168, D171), and before the Core starts it checks that systemd's address filter works ([`filter`]; D168, Story 5.5).
//!
//! The Core holds the keys, so it speaks no D-Bus and starts no process (D131). It connects to a socket
//! of systemd's instead (`Accept=yes`), and systemd starts this executable for that connection alone.
//!
//! The caller may be compromised, and this runs as root. So the whole input is one line of a closed
//! grammar ([`request`]); it reaches no shell and only one program, by its absolute path, with fixed
//! arguments and an empty environment ([`systemctl`]); every wait has an end; no file is written; and
//! the log says what was asked by its kind, never in the caller's words. A compromised Core gains nothing from
//! an answer: the cgroup of a unit is in `/sys/fs/cgroup`, which every process of the host can read. It can
//! start and stop those instances. A start has systemd act on no other unit but the one that makes the directory of
//! the instance, in which the Core writes and which it cannot replace (D175).
//!
//! The unit files give the whole command line, one of [`USAGE`]. It is no role
//! of `vilicus`: that one links SQLCipher, the cryptographic library and an async runtime, none of which
//! belongs in a process of root.

mod caller;
mod filter;
mod request;
mod systemctl;

use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use filter::Witnessed;
use request::Question;

const USAGE: &str = "started by its systemd units only: vilicus-units answer <instance> \
                     | answer-egress <instance> | answer-audit <instance> | filter-witness \
                     | filter-probe";

/// What reads the question of a line, or finds none.
type Parse = fn(&[u8]) -> Option<Question>;

/// One of the sockets systemd makes, and what is answered there.
struct Listening {
    /// Its owner is the only user served.
    socket: &'static str,
    parse: Parse,
    /// What the log says of any other user.
    refused: &'static str,
}

const FOR_CORE: Listening = Listening {
    socket: "/run/vilicus/units/units.sock",
    parse: request::parse,
    refused: "a caller that is not the Core",
};

const FOR_EGRESS: Listening = Listening {
    socket: "/run/vilicus/units/egress.sock",
    parse: request::parse_about_core,
    refused: "a caller that is not the egress proxy",
};

const FOR_AUDIT: Listening = Listening {
    socket: "/run/vilicus/units/audit.sock",
    parse: request::parse_about_core,
    refused: "a caller that is not the audit writer",
};

const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// Together they end before the Core stops waiting, 5 seconds after it asked.
struct Bounds {
    request: Duration,
    systemd: Duration,
    answer: Duration,
}

const BOUNDS: Bounds = Bounds {
    request: Duration::from_secs(1),
    systemd: Duration::from_secs(2),
    answer: Duration::from_secs(1),
};

/// What the caller is told, one line.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Answer {
    /// The cgroup of the unit, which is up.
    Active(String),
    /// The cgroup of the unit, which starts or ends.
    Changing(String),
    /// The unit has no cgroup: it does not run, or does not exist.
    Inactive,
    /// systemd took the start or the stop, and does it. Whether the unit then runs is another question.
    Queued,
    /// The question is none this process answers there, or the caller is not the one it serves.
    Refused,
    /// `systemctl` did not answer as it should in time. Of a start or a stop this says that the outcome is not
    /// known, not that systemd did nothing: the cgroup of the unit tells.
    Failed,
}

impl Answer {
    fn line(&self) -> String {
        match self {
            Self::Active(path) => format!("active {path}\n"),
            Self::Changing(path) => format!("changing {path}\n"),
            Self::Inactive => "inactive\n".to_owned(),
            Self::Queued => "queued\n".to_owned(),
            Self::Refused => "refused\n".to_owned(),
            Self::Failed => "failed\n".to_owned(),
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Self::Active(_) => "active",
            Self::Changing(_) => "changing",
            Self::Inactive => "inactive",
            Self::Queued => "queued",
            Self::Refused => "refused",
            Self::Failed => "failed",
        }
    }
}

fn main() -> ExitCode {
    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let arguments: Vec<_> = arguments.iter().map(|argument| argument.to_str()).collect();
    match arguments[..] {
        [Some("--version")] => {
            let version = concat!("vilicus-units ", env!("CARGO_PKG_VERSION"), "\n");
            match io::stdout().write_all(version.as_bytes()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            }
        }
        [Some("filter-witness")] => checked(filter::witness(Path::new(filter::SOCKET))),
        [Some("filter-probe")] => {
            let probed = filter::probe(
                Path::new(filter::SOCKET),
                filter::on_loopback,
                |mouth, datagram, to| mouth.send_to(datagram, to),
            );
            checked(probed.map(|()| Witnessed::Enforced))
        }
        [
            Some(command @ ("answer" | "answer-egress" | "answer-audit")),
            Some(instance),
        ] => {
            let listening = match command {
                "answer" => FOR_CORE,
                "answer-egress" => FOR_EGRESS,
                _ => FOR_AUDIT,
            };
            answer(instance, &listening);
            // Also after a refusal: a unit that failed would stay in systemd's memory for the caller to
            // pile up.
            ExitCode::SUCCESS
        }
        _ => {
            log(USAGE);
            ExitCode::from(2)
        }
    }
}

/// Says what a part of the check of the address filter found. The Core does not start after a failure of the
/// probe.
fn checked(found: Result<Witnessed, filter::Unproven>) -> ExitCode {
    match found {
        Ok(Witnessed::Enforced) => {
            log("the address filter of systemd works");
            ExitCode::SUCCESS
        }
        Ok(Witnessed::ProbeLeft) => {
            log("the check of the address filter ended without a verdict: the probe left");
            ExitCode::SUCCESS
        }
        Err(filter::Unproven(why)) => {
            log(&format!(
                "IPAddressDeny= is not known to work on this host, so the Core does not start yet: {why}"
            ));
            ExitCode::FAILURE
        }
    }
}

/// Answers the connection systemd gave as standard input, whose caller `instance` names.
fn answer(instance: &str, listening: &Listening) {
    let connection = io::stdin().as_fd().try_clone_to_owned();
    let Ok(connection) = connection.map(UnixStream::from) else {
        log("no connection was given");
        return;
    };
    let is_served = caller::is_owner(instance, Path::new(listening.socket));
    let (what, answer) = if is_served {
        serve(&connection, listening.parse, Path::new(SYSTEMCTL), &BOUNDS)
    } else {
        (listening.refused.to_owned(), Answer::Refused)
    };
    log(&format!("{what}: {}", answer.name()));
    let _ = connection.set_write_timeout(Some(BOUNDS.answer));
    // A caller that left loses its answer.
    let _ = (&connection).write_all(answer.line().as_bytes());
}

/// Reads the one question of `connection`, as `parse` does, and has `systemctl` answer it. Returns what was
/// asked, in words of this program.
fn serve(
    connection: &UnixStream,
    parse: Parse,
    systemctl: &Path,
    bounds: &Bounds,
) -> (String, Answer) {
    let line = read_line(connection, bounds.request);
    match line.as_deref().and_then(parse) {
        Some(Question::ControlGroup(unit)) => {
            let answer = match systemctl::state(systemctl, &unit, bounds.systemd) {
                Some(state) if state.control_group.is_empty() => Answer::Inactive,
                Some(state) if state.is_active => Answer::Active(state.control_group),
                Some(state) => Answer::Changing(state.control_group),
                None => Answer::Failed,
            };
            (format!("cgroup {}", unit.kind()), answer)
        }
        Some(Question::Change(change, instance)) => {
            let is_queued = systemctl::queue(systemctl, change, &instance, bounds.systemd);
            let answer = if is_queued {
                Answer::Queued
            } else {
                Answer::Failed
            };
            (format!("{} {}", change.verb(), instance.template()), answer)
        }
        None => ("no question it answers".to_owned(), Answer::Refused),
    }
}

/// The one line `connection` sends within `bound`, without its end; `None` for anything longer, for
/// more than a line, and for less than one.
fn read_line(mut connection: &UnixStream, bound: Duration) -> Option<Vec<u8>> {
    let deadline = Instant::now() + bound;
    let mut buffer = [0; request::MAX_LEN + 1];
    let mut length = 0;
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        connection
            .set_read_timeout(Some(left.max(Duration::from_millis(1))))
            .ok()?;
        let count = match connection.read(buffer.get_mut(length..)?) {
            // A read with a time limit ends so once the process was stopped and goes on (signal(7)).
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            read => read.ok()?,
        };
        if count == 0 {
            return None;
        }
        length += count;
        if let Some(end) = buffer[..length].iter().position(|byte| *byte == b'\n') {
            return (end + 1 == length).then(|| buffer[..end].to_vec());
        }
    }
}

/// One line for the journal. Standard error may be closed: the line is lost then, nothing else.
fn log(message: &str) {
    let _ = io::stderr().write_all(format!("vilicus-units: {message}\n").as_bytes());
}

#[cfg(test)]
mod tests;
