//! Story 5.6 on a command that takes a secret, which no command of this version does: a double of one,
//! run by the framework of the executable itself on a pseudo-terminal, with `ci/vm/gates/pty_driver.py` for
//! the operator. The secret comes from the prompt and from nowhere else (AC2).
//!
//! This program runs itself there. It has no test harness: a signal waits in the thread that asks, so the
//! process must have no other.

#[path = "../src/cli/mod.rs"]
#[allow(dead_code, unused_imports)]
mod cli;

use std::fs::File;
use std::process::{Command, ExitCode, Output, Stdio};

use cli::HostCommand;
use cli::host::{Failure, Host};
use vilicus_core::host_cli::AdminRequest;

const SECRET: &str = "correct horse battery";

const DRIVER: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../ci/vm/gates/pty_driver.py"
);

/// Set in the process that is the CLI.
const IS_CLI: &str = "VILICUS_TEST_CLI";

/// What the commands of Epic 9 will be. `unlock` compares the secret itself, so that the tests see what
/// was read; a real one has the Core do it, as `send` tries.
const DOUBLES: &[HostCommand] = &[
    HostCommand {
        noun: "double",
        verb: "unlock",
        summary: "ask for a secret",
        run: unlock,
    },
    HostCommand {
        noun: "double",
        verb: "send",
        summary: "send a secret with a request that carries none",
        run: send,
    },
    HostCommand {
        noun: "double",
        verb: "confirm",
        summary: "ask for a confirmation",
        run: confirm,
    },
];

fn unlock(host: &mut dyn Host) -> Result<(), Failure> {
    let secret = host.secret("Passphrase: ")?;
    let is_right = secret.as_ref() == SECRET;
    host.say(if is_right { "opened\n" } else { "wrong\n" })
}

fn send(host: &mut dyn Host) -> Result<(), Failure> {
    let secret = host.secret("Passphrase: ")?;
    host.ask_with_secret(AdminRequest::ClockState, &secret)
        .map(drop)
}

fn confirm(host: &mut dyn Host) -> Result<(), Failure> {
    host.confirm("Do it?")?;
    host.say("done\n")
}

const TESTS: &[(&str, fn())] = &[
    (
        "a_secret_goes_with_its_own_request_only",
        a_secret_goes_with_its_own_request_only,
    ),
    (
        "a_secret_is_typed_at_the_prompt",
        a_secret_is_typed_at_the_prompt,
    ),
    (
        "a_secret_given_as_an_argument_is_refused",
        a_secret_given_as_an_argument_is_refused,
    ),
    (
        "a_secret_given_in_the_environment_is_refused",
        a_secret_given_in_the_environment_is_refused,
    ),
    (
        "a_secret_given_as_a_file_is_refused",
        a_secret_given_as_a_file_is_refused,
    ),
    (
        "a_command_cut_short_gives_the_echo_back",
        a_command_cut_short_gives_the_echo_back,
    ),
    ("only_one_answer_confirms", only_one_answer_confirms),
    (
        "the_language_of_the_operator_changes_nothing",
        the_language_of_the_operator_changes_nothing,
    ),
];

fn main() -> ExitCode {
    if std::env::var_os(IS_CLI).is_some() {
        return match cli::parse(std::env::args_os().skip(1), DOUBLES) {
            Some(cli::Command::Host(command)) => cli::run(command),
            _ => {
                eprint!("{}", cli::usage(DOUBLES));
                ExitCode::from(cli::USAGE_ERROR)
            }
        };
    }
    let filter = std::env::args().skip(1).find(|word| !word.starts_with('-'));
    for (name, test) in TESTS {
        if filter.as_ref().is_none_or(|filter| name.contains(filter)) {
            test();
            println!("test {name} ... ok");
        }
    }
    ExitCode::SUCCESS
}

/// Runs `command`, with `changes` made to it, while the operator plays `steps`; what the terminal showed,
/// then how the command ended.
fn on_a_terminal(
    command: &[&str],
    steps: &[(&str, &str)],
    changes: impl FnOnce(&mut Command),
) -> (String, String) {
    let mut driver = Command::new("python3");
    driver
        .arg(DRIVER)
        .args(steps.iter().flat_map(|(step, argument)| [*step, *argument]))
        .arg("--")
        .args(command)
        .env(IS_CLI, "1");
    changes(&mut driver);
    let done = driver.output().expect("python3");
    let shown = text(&done.stdout);
    assert!(done.status.success(), "{shown}{}", text(&done.stderr));
    let (shown, end) = shown.rsplit_once("\n-- ").expect("an end");
    (shown.to_owned(), end.trim_end().to_owned())
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("UTF-8")
}

fn this_program() -> String {
    let path = std::env::current_exe().expect("this program");
    path.into_os_string().into_string().expect("UTF-8")
}

/// The command with nothing at its input but what is given, and no terminal.
fn without_a_terminal(arguments: &[&str], input: Stdio) -> Output {
    Command::new(this_program())
        .args(arguments)
        .env(IS_CLI, "1")
        .stdin(input)
        .output()
        .expect("run")
}

const DONE: &str = "exited 0, echo on";
const FAILED: &str = "exited 1, echo on";

fn a_secret_is_typed_at_the_prompt() {
    let steps = [
        ("expect", "Passphrase: "),
        ("echo", "off"),
        ("send", "correct horse battery\\n"),
        ("expect", "opened"),
    ];
    let (shown, end) = on_a_terminal(&[&this_program(), "double", "unlock"], &steps, |_| {});
    assert_eq!(end, DONE);
    assert!(!shown.contains("horse"), "{shown}");
}

/// It stays in the CLI, and no word of it is said.
fn a_secret_goes_with_its_own_request_only() {
    let steps = [
        ("expect", "Passphrase: "),
        ("send", "correct horse battery\\n"),
        ("expect", "was not asked with what it needs"),
    ];
    let (shown, end) = on_a_terminal(&[&this_program(), "double", "send"], &steps, |_| {});
    assert_eq!(end, FAILED);
    assert!(!shown.contains("horse"), "{shown}");
}

fn a_secret_given_as_an_argument_is_refused() {
    for arguments in [
        &["double", "unlock", SECRET][..],
        &["double", "unlock", "--passphrase", SECRET],
        &["double", "unlock", "--passphrase=correct horse battery"],
        &["double", SECRET],
        &[SECRET],
    ] {
        let done = without_a_terminal(arguments, Stdio::null());
        assert_eq!(done.status.code(), Some(2), "{arguments:?}");
        let said = text(&done.stderr);
        assert!(said.starts_with("Usage: vilicus"), "{said}");
        assert!(!said.contains("horse"), "an argument was repeated");
        assert!(done.stdout.is_empty());
    }
}

/// The variable changes nothing: the prompt comes, and what is typed counts.
fn a_secret_given_in_the_environment_is_refused() {
    let steps = [
        ("expect", "Passphrase: "),
        ("send", "typed\\n"),
        ("expect", "wrong"),
    ];
    let (shown, end) = on_a_terminal(&[&this_program(), "double", "unlock"], &steps, |driver| {
        for name in ["VILICUS_PASSPHRASE", "PASSPHRASE", "VILICUS_SECRET"] {
            driver.env(name, SECRET);
        }
    });
    assert_eq!(end, DONE);
    assert!(!shown.contains("horse"), "{shown}");
}

/// Named on the command line, or put in the place of the terminal, which is at hand or not.
fn a_secret_given_as_a_file_is_refused() {
    let path = std::env::temp_dir().join(format!("vilicus-cli-secret-{}", std::process::id()));
    std::fs::write(&path, format!("{SECRET}\n")).expect("written");
    let name = path.to_str().expect("UTF-8");
    for arguments in [
        &["double", "unlock", name][..],
        &["double", "unlock", &format!("@{name}")],
        &["double", "unlock", "--passphrase-file", name],
    ] {
        let done = without_a_terminal(arguments, Stdio::null());
        assert_eq!(done.status.code(), Some(2), "{arguments:?}");
    }
    for input in [File::open(&path).expect("open").into(), Stdio::null()] {
        let done = without_a_terminal(&["double", "unlock"], input);
        assert_eq!(done.status.code(), Some(1));
        let said = text(&done.stderr);
        assert!(said.contains("there is no terminal to ask on"), "{said}");
        assert!(done.stdout.is_empty());
    }
    let program = this_program();
    let line = |how: &str| format!("{how} \"$0\" double unlock").replace("FILE", name);
    for script in [
        line("cat FILE |"),
        format!("\"$0\" double unlock < {name}"),
        format!("\"$0\" double unlock <<END\n{SECRET}\nEND"),
    ] {
        let steps = [("expect", "there is no terminal to ask on")];
        let command = ["sh", "-c", &script, &program];
        let (shown, end) = on_a_terminal(&command, &steps, |_| {});
        assert_eq!(end, FAILED, "{script}");
        assert!(!shown.contains("opened"), "{shown}");
    }
    std::fs::remove_file(&path).expect("removed");
}

/// `tests/prompt.rs` of vilicus-crypto has every signal; here the framework is around the prompt.
fn a_command_cut_short_gives_the_echo_back() {
    let steps = [
        ("expect", "Passphrase: "),
        ("echo", "off"),
        ("send", "correct ho\\x03"),
    ];
    let (_, end) = on_a_terminal(&[&this_program(), "double", "unlock"], &steps, |_| {});
    assert_eq!(end, "killed SIGINT, echo on");
}

fn only_one_answer_confirms() {
    for (answer, says, ends) in [
        ("yes\\n", "done", DONE),
        ("no\\n", "not confirmed. Nothing was changed.", FAILED),
        ("y\\n", "not confirmed", FAILED),
        ("\\n", "not confirmed", FAILED),
        ("\\x04", "the input ended", FAILED),
    ] {
        let steps = [
            ("expect", "Do it? Type yes to go on: "),
            ("send", answer),
            ("expect", says),
        ];
        let command = [&this_program(), "double", "confirm"];
        assert_eq!(on_a_terminal(&command, &steps, |_| {}).1, ends, "{answer}");
    }
}

/// AC5: English, whatever the settings of the person who runs it.
fn the_language_of_the_operator_changes_nothing() {
    let steps = [
        ("expect", "Do it? Type yes to go on: "),
        ("send", "oui\\n"),
        ("expect", "not confirmed. Nothing was changed."),
    ];
    let shown = ["C", "fr_FR.UTF-8"].map(|language| {
        let command = [&this_program(), "double", "confirm"];
        on_a_terminal(&command, &steps, |driver| {
            driver.env("LANG", language).env("LC_ALL", language);
            driver.env("LANGUAGE", language);
        })
    });
    assert_eq!(shown[0], shown[1]);
}
