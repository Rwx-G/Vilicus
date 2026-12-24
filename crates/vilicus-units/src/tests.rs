use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use super::*;

/// Longer than any test waits for what must not come.
const LONG: Duration = Duration::from_secs(20);

const PATIENT: Bounds = Bounds {
    request: LONG,
    systemd: LONG,
    answer: LONG,
};

const UNIT: &str = "vilicus-plugin@tasks.service";

/// A program in the place of `systemctl`, removed when dropped.
struct Program(PathBuf);

impl Program {
    fn new(script: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("vilicus-units-{}-{number}", std::process::id());
        let path = std::env::temp_dir().join(name);
        // Written by another process: a child another test starts would have the file open for writing
        // until its `exec`, and the kernel refuses to run such a file.
        let written = std::process::Command::new("sh")
            .args(["-c", "printf '%s\\n' '#!/bin/sh' \"$1\" > \"$0\""])
            .arg(&path)
            .arg(script)
            .status()
            .expect("sh");
        assert!(written.success());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("set");
        Self(path)
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// What a caller that sent `request` is answered, with `script` for `systemctl`.
fn answered(request: &[u8], script: &str, bounds: &Bounds) -> Answer {
    let program = Program::new(script);
    let (caller, connection) = UnixStream::pair().expect("a pair");
    (&caller).write_all(request).expect("sent");
    serve(&connection, FOR_CORE.parse, &program.0, bounds).1
}

fn asked(script: &str) -> Answer {
    answered(format!("cgroup {UNIT}\n").as_bytes(), script, &PATIENT)
}

/// What `systemctl` writes of a unit.
fn of_unit(state: &str, group: &str) -> String {
    format!("echo ActiveState={state}; echo {group}")
}

#[test]
fn a_question_is_answered_with_what_systemd_says() {
    let group = "ControlGroup=/system.slice/x.service";
    for state in ["active", "reloading", "refreshing"] {
        let active = asked(&of_unit(state, group));
        assert_eq!(active.line(), "active /system.slice/x.service\n");
    }
    let other_order = format!("echo {group}; echo ActiveState=active");
    assert_eq!(asked(&other_order), asked(&of_unit("active", group)));
    // A unit has its cgroup before it runs, and until its last process is gone.
    for state in ["activating", "deactivating", "failed", "maintenance"] {
        let changing = asked(&of_unit(state, group));
        assert_eq!(changing.line(), "changing /system.slice/x.service\n");
    }
    for state in ["inactive", "failed", "deactivating", "active"] {
        let answer = asked(&of_unit(state, "ControlGroup="));
        assert_eq!(answer.line(), "inactive\n");
    }
}

/// The program gets the arguments of this source and the unit, no variable, and no open door.
#[test]
fn the_program_is_run_with_fixed_arguments_and_an_empty_environment() {
    let seen = |script: &str| match asked(&format!("echo ActiveState=active; {script}")) {
        Answer::Active(seen) => seen,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        seen(r#"echo "ControlGroup=/$#$(printf ' %s' "$@")""#),
        format!("/5 show --property=ActiveState --property=ControlGroup -- {UNIT}")
    );
    for (verb, mode) in [("start", "fail"), ("stop", "replace")] {
        let request = format!("{verb} {UNIT}\n");
        let expected =
            format!("{verb} --job-mode={mode} --no-block --no-ask-password --quiet -- {UNIT}");
        let script = format!("test \"$*\" = '{expected}'");
        let answer = answered(request.as_bytes(), &script, &PATIENT);
        assert_eq!(answer, Answer::Queued, "{verb}");
    }
    // A shell sets three of its own.
    let own = "PWD=|SHLVL=|_=";
    let variables =
        format!("echo \"ControlGroup=/$(/usr/bin/env | /usr/bin/grep -vcE '^({own})')\"");
    assert_eq!(seen(&variables), "/0");
    assert_eq!(seen("echo \"ControlGroup=/$(pwd)\""), "//");
    assert_eq!(seen("read -r line; echo \"ControlGroup=/$?\""), "/1");
}

/// Queued is what `systemctl` said, never what the helper hoped. A failure leaves the outcome unknown: one
/// killed at the bound may have had systemd take the job.
#[test]
fn a_change_not_known_to_be_taken_is_a_failure() {
    let bounds = Bounds {
        systemd: Duration::from_millis(300),
        ..PATIENT
    };
    for verb in ["start", "stop"] {
        let request = format!("{verb} {UNIT}\n");
        for script in [
            "exit 5",
            "echo queued; exit 1",
            "kill -9 $$",
            "exec sleep 60",
        ] {
            let answer = answered(request.as_bytes(), script, &bounds);
            assert_eq!(answer, Answer::Failed, "{verb}: {script}");
        }
        assert_eq!(
            answered(request.as_bytes(), "true", &PATIENT).line(),
            "queued\n"
        );
    }
}

#[test]
fn an_answer_of_systemd_that_is_not_one_state_and_one_path_is_a_failure() {
    let long = "a".repeat(systemctl::MAX_PATH_LEN);
    for script in [
        "true",
        "exit 1",
        "echo ActiveState=active; echo ControlGroup=/x; exit 1",
        "echo ActiveState=active; printf ControlGroup=/x",
        "echo ActiveState=active",
        "echo ControlGroup=/x",
        "echo ActiveState=active; echo ActiveState=active",
        "echo ActiveState=active; echo ControlGroup=x",
        "echo ActiveState=active; echo ControlGroup=/x; echo ControlGroup=/y",
        "echo ActiveState=; echo ControlGroup=/x",
        "echo ActiveState=Active; echo ControlGroup=/x",
        "echo ActiveState=active; printf 'ControlGroup=/x\\ty\\n'",
        "echo ActiveState=active; printf 'ControlGroup=/\\377\\n'",
        &format!("echo ActiveState=active; echo ControlGroup=/{long}"),
        "kill -9 $$",
    ] {
        assert_eq!(asked(script), Answer::Failed, "{script:.60}");
    }
    // One without an end is cut, long before the time is up.
    let begun = Instant::now();
    assert_eq!(asked("exec /usr/bin/yes /x"), Answer::Failed);
    assert!(begun.elapsed() < LONG / 2);
    let (caller, connection) = UnixStream::pair().expect("a pair");
    writeln!(&caller, "cgroup {UNIT}").expect("sent");
    let absent = serve(
        &connection,
        FOR_CORE.parse,
        Path::new("/nowhere/systemctl"),
        &PATIENT,
    );
    assert_eq!(absent.1, Answer::Failed);
}

/// Whether it says nothing or has said it all and stays, a program that does not end is killed.
#[test]
fn a_program_that_does_not_end_is_killed_in_time() {
    let bounds = Bounds {
        systemd: Duration::from_millis(300),
        ..PATIENT
    };
    let request = format!("cgroup {UNIT}\n");
    let said = of_unit("active", "ControlGroup=/x");
    let stays = format!("{said}; exec >&-; exec sleep 60");
    for script in ["exec sleep 60", &stays] {
        let begun = Instant::now();
        let answer = answered(request.as_bytes(), script, &bounds);
        assert_eq!(answer, Answer::Failed);
        assert!(begun.elapsed() < LONG, "{script}");
    }
}

/// None of these reaches the program, which would say so.
#[test]
fn a_request_that_is_not_one_whole_line_is_refused() {
    let bounds = Bounds {
        request: Duration::from_millis(300),
        ..PATIENT
    };
    let long = vec![b'a'; 100_000];
    let two = format!("cgroup {UNIT}\ncgroup {UNIT}\n");
    let unfinished = format!("cgroup {UNIT}");
    let more = format!("cgroup {UNIT}\n ");
    for request in [
        &b""[..],
        b"\n",
        b"\n\n",
        b"\0\n",
        b"cgroup ssh.service\n",
        b"start vilicus-gateway.service\n",
        b"stop vilicus-core.service\n",
        b"restart vilicus-plugin@tasks.service\n",
        &long,
        two.as_bytes(),
        unfinished.as_bytes(),
        more.as_bytes(),
    ] {
        let answer = answered(request, "echo /reached", &bounds);
        assert_eq!(answer, Answer::Refused, "{} bytes", request.len());
    }
}

/// The time is that of the whole request, not of each byte.
#[test]
fn a_caller_that_sends_byte_by_byte_is_refused_in_time() {
    let (mut caller, connection) = UnixStream::pair().expect("a pair");
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let read = read_line(&connection, Duration::from_millis(400));
        sender.send(read).expect("the test waits");
    });
    let begun = Instant::now();
    while begun.elapsed() < LONG {
        let _ = caller.write_all(b"a");
        if let Ok(read) = receiver.recv_timeout(Duration::from_millis(150)) {
            assert_eq!(read, None);
            assert!(begun.elapsed() < Duration::from_secs(10));
            return;
        }
    }
    panic!("it still reads");
}

#[test]
fn a_caller_that_left_is_refused() {
    let (caller, connection) = UnixStream::pair().expect("a pair");
    drop(caller);
    assert_eq!(read_line(&connection, LONG), None);
}

const READER_VAR: &str = "VILICUS_UNITS_READS_ITS_INPUT";

/// The helper of the test below: it reads the line of the connection given as its input.
#[test]
fn reader_process() {
    if std::env::var_os(READER_VAR).is_none() {
        return;
    }
    let connection = io::stdin().as_fd().try_clone_to_owned().expect("an input");
    println!("reading");
    let line = read_line(&UnixStream::from(connection), LONG);
    println!("line: {line:?}");
}

/// A host that suspends a process and has it go on, a debugger or `systemctl freeze` for one, has a read with
/// a time limit end with `EINTR`: the question is still to come.
#[test]
fn a_helper_that_was_stopped_and_goes_on_still_reads_its_question() {
    use std::io::BufRead;
    let (caller, connection) = UnixStream::pair().expect("a pair");
    let mut reader = std::process::Command::new(std::env::current_exe().expect("this test"))
        .args(["--exact", "tests::reader_process", "--nocapture"])
        .env(READER_VAR, "1")
        .stdin(std::os::fd::OwnedFd::from(connection))
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("started");
    let output = io::BufReader::new(reader.stdout.take().expect("piped"));
    let mut lines = output.lines().map(|line| line.expect("UTF-8"));
    assert!(lines.any(|line| line.ends_with("reading")));
    let signals = "for signal in STOP CONT STOP CONT; do sleep 0.2; kill -s $signal $0; done";
    let sent = std::process::Command::new("sh")
        .args(["-c", signals, &reader.id().to_string()])
        .status();
    assert!(sent.expect("sh").success());
    (&caller).write_all(b"cgroup a\n").expect("sent");
    let read = lines.find(|line| line.starts_with("line: "));
    let expected = format!("line: {:?}", Some(b"cgroup a".to_vec()));
    assert_eq!(read, Some(expected));
    assert!(reader.wait().expect("ended").success());
}

/// The log names the verb and the kind of the unit, never the instance the caller chose.
#[test]
fn what_is_logged_is_not_the_callers_text() {
    let program = Program::new("echo /x");
    for verb in ["cgroup", "start", "stop"] {
        let (caller, connection) = UnixStream::pair().expect("a pair");
        writeln!(&caller, "{verb} vilicus-plugin@chosen-text.service").expect("sent");
        let (what, _) = serve(&connection, FOR_CORE.parse, &program.0, &PATIENT);
        assert_eq!(what, format!("{verb} vilicus-plugin@"));
    }
}
