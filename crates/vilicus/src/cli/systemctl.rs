//! Where the CLI learns the cgroup of the Core's unit: systemd, through its own program (AD-24).
//!
//! The Core asks the units helper instead (D166), which serves the Core's user alone. The CLI is root
//! already, and must not depend on what the Core's user may have changed.

use std::io::{self, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use vilicus_core::host_cli::{ControlGroup, PeerUnit, UnitCgroups};

use super::program::{Program, Words};

const PROGRAM: &str = "/usr/bin/systemctl";

/// How long it may take. The client of the Core waits for longer.
const BOUND: Duration = Duration::from_secs(4);

/// Longest answer: one of the kernel's longest path is shorter, and so are the addresses of a socket unit, of which the
/// Gateway serves 256. It fits a pipe, so the program never waits for a reader.
const MAX_ANSWER_LEN: u64 = 32 * 1024;

/// The systemd of this host.
pub(crate) struct Systemctl;

impl UnitCgroups for Systemctl {
    /// It blocks, in a runtime that has nothing else to do.
    fn control_group<'a>(&'a self, unit: &'a PeerUnit) -> ControlGroup<'a> {
        Box::pin(async { control_group(Path::new(PROGRAM), unit.as_str(), BOUND) })
    }
}

/// What `program` says the cgroup of `unit` is: a path, or nothing while it has none.
fn control_group(program: &Path, unit: &str, bound: Duration) -> io::Result<String> {
    let mut said = String::new();
    let status = Program {
        path: program,
        bound,
        words: Words::Dropped,
        variables: &[],
    }
    .run(
        &["show", "--property=ControlGroup", "--value", "--", unit],
        &mut |_| Ok(()),
        &mut |output| {
            output
                .take(MAX_ANSWER_LEN)
                .read_to_string(&mut said)
                .map(drop)
        },
    )?;
    match said.strip_suffix('\n') {
        Some(path) if status.success() && !path.contains(char::is_control) => Ok(path.to_owned()),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// What a unit does, as systemd says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UnitState {
    Runs,
    /// It is not ready yet, or waits to be started again.
    Starts,
    Stops,
    Failed,
    Stopped,
    /// The host has no such unit.
    Missing,
}

/// What each of `units`, services without their kind, does.
pub(super) fn states<const N: usize>(units: &[&str; N]) -> io::Result<[UnitState; N]> {
    states_of(Path::new(PROGRAM), units, BOUND)
}

fn states_of<const N: usize>(
    program: &Path,
    units: &[&str; N],
    bound: Duration,
) -> io::Result<[UnitState; N]> {
    let names = units.map(|unit| format!("{unit}.service"));
    let names = names.each_ref().map(String::as_str);
    let said = show(program, "Id,LoadState,ActiveState", &names, bound)?;
    let mut states = [UnitState::Missing; N];
    for (state, name) in states.iter_mut().zip(&names) {
        *state = state_in(&said, name).ok_or(io::ErrorKind::InvalidData)?;
    }
    Ok(states)
}

/// What systemd says of `properties` of `units`: for each unit its properties, and an empty line between two.
fn show(program: &Path, properties: &str, units: &[&str], bound: Duration) -> io::Result<String> {
    let mut said = String::new();
    let program = Program {
        path: program,
        bound,
        words: Words::Dropped,
        variables: &[],
    };
    let properties = format!("--property={properties}");
    let mut arguments = vec!["show", &properties, "--"];
    arguments.extend(units);
    let status = program.run(&arguments, &mut |_| Ok(()), &mut |output| {
        let mut output = output.take(MAX_ANSWER_LEN);
        output.read_to_string(&mut said).map(drop)
    })?;
    if status.success() {
        Ok(said)
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

/// A socket unit, as systemd says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SocketState {
    /// What it does.
    pub(crate) state: UnitState,
    /// The addresses in its unit as systemd read it last. What it listens on can still be those of before.
    pub(crate) addresses: Vec<SocketAddr>,
    /// Its unit names an interface to be bound to.
    pub(crate) is_bound: bool,
    /// Its files changed since systemd read them.
    pub(crate) is_unread: bool,
    /// The files that say how it is: the unit itself, and its drop-ins.
    pub(crate) files: Vec<PathBuf>,
}

impl SocketState {
    /// One that the host does not have.
    pub(crate) const MISSING: Self = Self {
        state: UnitState::Missing,
        addresses: Vec::new(),
        is_bound: false,
        is_unread: false,
        files: Vec::new(),
    };
}

/// What each of `units`, sockets with their kind, does.
pub(super) fn sockets<const N: usize>(units: &[&str; N]) -> io::Result<[SocketState; N]> {
    sockets_of(Path::new(PROGRAM), units, BOUND)
}

/// The same, once systemd read the files that there are now.
pub(super) fn sockets_read_again<const N: usize>(
    units: &[&str; N],
) -> io::Result<[SocketState; N]> {
    read_again_by(Path::new(PROGRAM), units, RESTART_BOUND)
}

fn read_again_by<const N: usize>(
    program: &Path,
    units: &[&str; N],
    bound: Duration,
) -> io::Result<[SocketState; N]> {
    order(program, &["daemon-reload"], bound)?;
    sockets_of(program, units, bound)
}

fn sockets_of<const N: usize>(
    program: &Path,
    units: &[&str; N],
    bound: Duration,
) -> io::Result<[SocketState; N]> {
    let mut states = units.map(|_| SocketState::MISSING);
    for (state, unit) in states.iter_mut().zip(units) {
        // One at a time: the addresses of all of them can be more than a pipe holds.
        *state = socket_of(program, unit, bound)?;
    }
    Ok(states)
}

fn socket_of(program: &Path, unit: &str, bound: Duration) -> io::Result<SocketState> {
    const PROPERTIES: &str =
        "Id,LoadState,ActiveState,Listen,BindToDevice,NeedDaemonReload,FragmentPath,DropInPaths";
    let said = show(program, PROPERTIES, &[unit], bound)?;
    let state = state_in(&said, unit).ok_or(io::ErrorKind::InvalidData)?;
    // `Listen=127.0.0.1:443 (Stream)`, a line for each.
    let listens = said.lines().filter_map(|line| line.strip_prefix("Listen="));
    let addresses = listens.map(|one| one.split(' ').next().unwrap_or_default().parse());
    let addresses = addresses.collect::<Result<Vec<SocketAddr>, _>>();
    let mut addresses = addresses.map_err(|_| io::ErrorKind::InvalidData)?;
    // In the one form that the kernel's table is read in.
    for address in &mut addresses {
        address.set_ip(address.ip().to_canonical());
    }
    let value = |key: &str| {
        let value = said.lines().find_map(|line| line.strip_prefix(key));
        value.unwrap_or_default()
    };
    // Its paths have a space between them. One with a space in it is cut, is then not found, and refuses what asks for it.
    let files = value("FragmentPath=")
        .split(' ')
        .chain(value("DropInPaths=").split(' '));
    Ok(SocketState {
        state,
        addresses,
        is_bound: !value("BindToDevice=").is_empty(),
        is_unread: value("NeedDaemonReload=") == "yes",
        files: files
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .collect(),
    })
}

/// The process of the Gateway, if it has one.
pub(super) fn gateway_process() -> io::Result<Option<u32>> {
    process_of(Path::new(PROGRAM), "vilicus-gateway.service", BOUND)
}

fn process_of(program: &Path, unit: &str, bound: Duration) -> io::Result<Option<u32>> {
    let said = show(program, "MainPID", &[unit], bound)?;
    let number = said.trim_end().strip_prefix("MainPID=");
    let number: Option<u32> = number.and_then(|number| number.parse().ok());
    let number = number.ok_or(io::ErrorKind::InvalidData)?;
    Ok((number != 0).then_some(number))
}

/// The state of the unit `name` in what systemd said: for each unit its properties, and an empty line between two.
fn state_in(said: &str, name: &str) -> Option<UnitState> {
    let id = format!("Id={name}");
    let of_unit = said
        .split("\n\n")
        .find(|unit| unit.lines().any(|line| line == id))?;
    let value = |key: &str| of_unit.lines().find_map(|line| line.strip_prefix(key));
    if value("LoadState=")? == "not-found" {
        return Some(UnitState::Missing);
    }
    Some(match value("ActiveState=")? {
        "active" | "reloading" | "refreshing" => UnitState::Runs,
        "activating" => UnitState::Starts,
        "deactivating" => UnitState::Stops,
        "failed" => UnitState::Failed,
        "inactive" | "maintenance" => UnitState::Stopped,
        _ => return None,
    })
}

/// How long the Gateway may take to end and to be there again. Its unit bounds both.
const RESTART_BOUND: Duration = Duration::from_secs(180);

/// Has systemd start the Gateway again, and waits until it says that it is ready.
pub(super) fn restart_gateway() -> io::Result<()> {
    // Not `reload-or-restart`: what was taken over ends with its process.
    let arguments = ["restart", "--", "vilicus-gateway.service"];
    order(Path::new(PROGRAM), &arguments, RESTART_BOUND)
}

/// Has systemd run `unit` once, a service without its kind that ends by itself. Whether it ended well is not told: what it left
/// says more.
pub(super) fn run_once(unit: &str) -> io::Result<()> {
    let program = Program {
        path: Path::new(PROGRAM),
        bound: BOUND,
        words: Words::Dropped,
        variables: &[],
    };
    let unit = format!("{unit}.service");
    let run = program.run(&["start", "--", &unit], &mut |_| Ok(()), &mut |_| Ok(()));
    run.map(drop)
}

/// Has systemd start what of Vilicus does not run, and waits for the Core, whose start is none of the target's.
pub(super) fn start_vilicus() -> io::Result<()> {
    let arguments = ["start", "--", "vilicus.target", "vilicus-core.service"];
    order(Path::new(PROGRAM), &arguments, RESTART_BOUND)
}

/// Has systemd read its units again, stop `stopped`, start `again` anew in one job, and waits until all of `needed` run
/// and none of `stopped` does. One of `again` that is not needed may fail.
pub(super) fn serve_anew(stopped: &[&str], again: &[&str], needed: &[&str]) -> io::Result<()> {
    serve_anew_by(Path::new(PROGRAM), stopped, again, needed, RESTART_BOUND)
}

fn serve_anew_by(
    program: &Path,
    stopped: &[&str],
    again: &[&str],
    needed: &[&str],
    bound: Duration,
) -> io::Result<()> {
    order(program, &["daemon-reload"], bound)?;
    if !stopped.is_empty() {
        // It fails for a unit that did not run, whose file is gone by now.
        in_time(order(program, &[&["stop", "--"], stopped].concat(), bound))?;
    }
    in_time(order(program, &[&["restart", "--"], again].concat(), bound))?;
    let units = [needed, stopped].concat();
    let said = show(program, "Id,LoadState,ActiveState", &units, bound)?;
    let runs = |unit: &&str| said_active(&said, unit);
    let is_so = needed.iter().all(runs) && !stopped.iter().any(runs);
    is_so.then_some(()).ok_or(io::ErrorKind::Other.into())
}

/// Whatever became of an order but that it took too long.
fn in_time(ordered: io::Result<()>) -> io::Result<()> {
    match ordered {
        Err(error) if error.kind() == io::ErrorKind::TimedOut => Err(error),
        _ => Ok(()),
    }
}

/// Whether systemd said that `unit` runs, its file there or not.
fn said_active(said: &str, unit: &str) -> bool {
    let id = format!("Id={unit}");
    let mut units = said.split("\n\n").map(|unit| unit.lines());
    units.any(|mut lines| {
        let is_it = lines.clone().any(|line| line == id);
        is_it && lines.any(|line| line == "ActiveState=active")
    })
}

/// Has systemd do what `arguments` say, and waits until it did.
fn order(program: &Path, arguments: &[&str], bound: Duration) -> io::Result<()> {
    let program = Program {
        path: program,
        bound,
        words: Words::Shown,
        variables: &[],
    };
    let status = program.run(arguments, &mut |_| Ok(()), &mut |_| Ok(()))?;
    status
        .success()
        .then_some(())
        .ok_or(io::ErrorKind::Other.into())
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::super::program::tests::with_script;
    use super::*;

    fn said(label: &str, script: &str, bound: Duration) -> io::Result<String> {
        with_script(label, script, |program| {
            control_group(program, "vilicus-core.service", bound)
        })
    }

    #[test]
    fn the_answer_of_systemd_is_taken_as_it_is() {
        let long = Duration::from_secs(30);
        let path = r"/system.slice/vilicus-core.service";
        let script = format!("echo '{path}'");
        assert_eq!(said("path", &script, long).expect("said"), path);
        assert_eq!(said("none", "echo", long).expect("said"), "");
        let expected = "show --property=ControlGroup --value -- vilicus-core.service";
        assert_eq!(
            said("arguments", "echo \"$*\"", long).expect("said"),
            expected
        );
        assert_eq!(
            said("nothing-inherited", "env | grep -c HOME", long).ok(),
            None
        );
    }

    /// Story 11.1, AC1: each unit has its own state, in whatever order systemd tells them, and an answer that leaves one
    /// out is none.
    #[test]
    fn the_state_of_each_unit_is_told() {
        let long = Duration::from_secs(30);
        let units = ["a", "b", "c"];
        let of = |label, script: &str| {
            with_script(label, script, |program| states_of(program, &units, long))
        };
        let unit = |name: &str, load: &str, active: &str| {
            format!("printf 'LoadState={load}\\nActiveState={active}\\nId={name}.service\\n\\n'\n")
        };
        for (word, state) in [
            ("active", UnitState::Runs),
            ("reloading", UnitState::Runs),
            ("activating", UnitState::Starts),
            ("deactivating", UnitState::Stops),
            ("failed", UnitState::Failed),
            ("inactive", UnitState::Stopped),
        ] {
            let script = unit("c", "loaded", word)
                + &unit("a", "not-found", "inactive")
                + &unit("b", "loaded", "active");
            let states = of(word, &script).expect("told");
            assert_eq!(states, [UnitState::Missing, UnitState::Runs, state]);
        }
        let two = unit("a", "loaded", "active") + &unit("b", "loaded", "active");
        for (label, script) in [
            ("one-is-missing", two.clone()),
            (
                "no-such-state",
                two.clone() + &unit("c", "loaded", "asleep"),
            ),
            ("it-failed", two + &unit("c", "loaded", "active") + "exit 1"),
        ] {
            assert!(of(label, &script).is_err(), "{label}");
        }
        let late = with_script("states-late", "exec sleep 60", |program| {
            states_of(program, &units, Duration::from_millis(200))
        });
        assert_eq!(late.expect_err("late").kind(), io::ErrorKind::TimedOut);
    }

    /// Story 8.4, AC11.
    #[test]
    fn an_order_that_systemd_does_not_carry_out_is_an_error() {
        let long = Duration::from_secs(30);
        let arguments = ["restart", "--", "vilicus-gateway.service"];
        let run = |label, script: &str| {
            with_script(label, script, |program| order(program, &arguments, long))
        };
        run(
            "restart",
            "test \"$*\" = 'restart -- vilicus-gateway.service'",
        )
        .expect("restarted");
        assert!(run("not-restarted", "exit 1").is_err());
    }

    /// Story 11.2: a socket cannot start while the service it is for runs, so that all go to systemd at once; what has to
    /// run is looked at afterwards, whatever the order gave.
    #[test]
    fn the_gateway_and_its_sockets_start_in_one_job() {
        let long = Duration::from_secs(30);
        let log = std::env::temp_dir().join(format!("vilicus-orders-{}", std::process::id()));
        let run = |label, stopped: &[&str], restart: &str, states: [&str; 3]| {
            // The script may be run again before it could start once.
            std::fs::write(&log, "").expect("written");
            let [a, b, o] = states;
            let script = format!(
                "echo \"$*\" >>{log}\ncase $1 in\n  restart) {restart} ;;\n  show)\n    \
                 printf 'Id=a.socket\\nLoadState=loaded\\nActiveState={a}\\n\\n'\n    \
                 printf 'Id=g.service\\nLoadState=loaded\\nActiveState={b}\\n\\n'\n    \
                 printf 'Id=o.socket\\nLoadState=not-found\\nActiveState={o}\\n' ;;\n  stop) exit 5 ;;\nesac",
                log = log.display()
            );
            let done = with_script(label, &script, |program| {
                let again = ["a.socket", "b.socket", "g.service"];
                serve_anew_by(program, stopped, &again, &["a.socket", "g.service"], long)
            });
            let orders = std::fs::read_to_string(&log).expect("read");
            (done, orders)
        };
        let (done, orders) = run(
            "anew",
            &["o.socket"],
            "true",
            ["active", "active", "inactive"],
        );
        done.expect("it serves");
        let orders: Vec<&str> = orders.lines().collect();
        assert_eq!(
            orders,
            [
                "daemon-reload",
                "stop -- o.socket",
                "restart -- a.socket b.socket g.service",
                "show --property=Id,LoadState,ActiveState -- a.socket g.service o.socket",
            ]
        );
        // What is not needed failed.
        let (done, orders) = run(
            "anew-content",
            &[],
            "exit 1",
            ["active", "active", "inactive"],
        );
        done.expect("it serves");
        assert!(!orders.contains("stop"));
        for (label, states) in [
            ("anew-socket", ["failed", "active", "inactive"]),
            ("anew-gateway", ["active", "activating", "inactive"]),
            // It would go on listening where root wants it no more.
            ("anew-overlay", ["active", "active", "active"]),
        ] {
            let (done, _) = run(label, &["o.socket"], "true", states);
            assert!(done.is_err(), "{label}");
        }
        std::fs::remove_file(log).expect("removed");
    }

    /// Story 11.2: a file that was written and that systemd did not read yet is seen, before anything puts it in force.
    #[test]
    fn the_files_are_read_again_before_they_are_told() {
        let long = Duration::from_secs(30);
        let of = |label, reload: &str| {
            let script = format!(
                "case $1 in daemon-reload) {reload} ;; show) \
                 printf 'Id=a.socket\\nLoadState=loaded\\nActiveState=active\\n'; \
                 printf 'Listen=[::ffff:10.0.0.10]:443 (Stream)\\n'; \
                 printf 'DropInPaths=%s\\n' \"$(cat \"$0.read\" 2>/dev/null)\" ;; *) exit 1 ;; esac"
            );
            with_script(label, &script, |program| {
                let told = read_again_by(program, &["a.socket"], long);
                let _ = std::fs::remove_file(format!("{}.read", program.display()));
                told
            })
        };
        let [socket] = of("read-again", "echo /etc/a.conf > \"$0.read\"").expect("told");
        assert_eq!(socket.files, [PathBuf::from("/etc/a.conf")]);
        assert_eq!(socket.addresses, ["10.0.0.10:443".parse().expect("one")]);
        of("not-read-again", "exit 1").expect_err("nobody knows what there is");
    }

    #[test]
    fn the_process_of_a_unit_is_told_if_it_has_one() {
        let long = Duration::from_secs(30);
        let of = |label, said: &str| {
            let script = format!("printf '{said}\\n'");
            with_script(label, &script, |program| {
                process_of(program, "a.service", long)
            })
        };
        assert_eq!(of("process", "MainPID=42").expect("told"), Some(42));
        assert_eq!(of("no-process", "MainPID=0").expect("told"), None);
        assert!(of("no-number", "MainPID=").is_err());
    }

    /// Story 11.2: each address of a socket unit is told, and an answer that has something else is none.
    #[test]
    fn the_addresses_of_a_socket_are_told() {
        let long = Duration::from_secs(30);
        let of = |label, listens: &str| {
            let script =
                format!("printf 'Id=a.socket\\nLoadState=loaded\\nActiveState=active\\n{listens}'");
            with_script(label, &script, |program| {
                socket_of(program, "a.socket", long)
            })
        };
        let two = "Listen=10.0.0.10:443 (Stream)\\nListen=[fd00::10]:443 (Stream)\\n";
        let told = of("listens", two).expect("told");
        let addresses = ["10.0.0.10:443", "[fd00::10]:443"].map(|one| one.parse().expect("one"));
        assert_eq!(told.state, UnitState::Runs);
        assert_eq!(told.addresses, addresses);
        assert_eq!(of("no-listen", "").expect("told").addresses, []);
        assert!(of("a-path", "Listen=/run/a.sock (Stream)\\n").is_err());
        assert!(!told.is_bound && !told.is_unread && told.files.is_empty());
        let told = of(
            "files",
            "BindToDevice=tailscale0\\nNeedDaemonReload=yes\\nFragmentPath=/usr/a.socket\\n\
             DropInPaths=/etc/a.socket.d/a.conf /etc/a.socket.d/b.conf\\n",
        );
        let told = told.expect("told");
        assert!(told.is_bound && told.is_unread);
        let files = [
            "/usr/a.socket",
            "/etc/a.socket.d/a.conf",
            "/etc/a.socket.d/b.conf",
        ];
        assert_eq!(told.files, files.map(PathBuf::from));
        let most = two.repeat(128);
        assert_eq!(of("most", &most).expect("told").addresses.len(), 256);
    }

    #[test]
    fn anything_else_is_an_error() {
        let long = Duration::from_secs(30);
        for (label, script) in [
            ("failed", "echo /a; exit 1"),
            ("no-line", "printf /a"),
            ("control", "printf '/a\\033[2J\\n'"),
            ("two-lines", "echo /a; echo /b"),
            ("too-long", "printf '%040000d\\n' 0"),
        ] {
            assert!(said(label, script, long).is_err(), "{label}");
        }
        let began = Instant::now();
        let late = said("late", "exec sleep 60", Duration::from_millis(200));
        assert_eq!(late.expect_err("late").kind(), io::ErrorKind::TimedOut);
        assert!(began.elapsed() < long);
    }
}
