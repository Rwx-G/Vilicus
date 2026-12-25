//! The command line of `vilicus`: the role a process runs, or a command of the host's CLI.
//!
//! No argument carries a secret or a setting (spine AD-22): every user of the host can read a
//! process's arguments. So whatever is not listed here is refused, and never repeated, since it may
//! be a secret typed there by mistake.
//!
//! A command is `vilicus <noun> <verb>` and nothing more (spine, Consistency Conventions, CLI). It is an
//! entry of a [`HostCommand`] table and a function over a [`Host`], which asks the operator, the Core and the
//! audit writer for it. What a command needs to know it asks for at a prompt, a secret with the echo off.

mod audit;
mod audit_loss;
mod clock;
pub(crate) mod host;
mod instance;
mod program;
mod sealer;
mod systemctl;

use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::process::ExitCode;

use host::{Failure, Host, Session};

/// What `vilicus` was asked to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Command<'a> {
    Core,
    Gateway,
    /// What a unit runs before the sockets of the Gateway start.
    GatewayAddresses,
    Audit,
    Egress,
    /// What a unit that takes a key runs once its process ended.
    Ended(KeyHolder, End),
    Help,
    Version,
    Host(&'a HostCommand),
}

/// A process whose unit gives it a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyHolder {
    Core,
    Audit,
}

/// How a process ended, as systemd tells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum End {
    /// It did not start: its key does not open on this host.
    NoCredentials,
    /// Any other way, of which the journal has the words already.
    Otherwise,
}

/// The status systemd gives a process whose credentials it could not set up (systemd.exec(5)).
const EXIT_CREDENTIALS: &str = "243";

/// A command of the host's CLI.
#[derive(Debug)]
pub(crate) struct HostCommand {
    pub(crate) noun: &'static str,
    pub(crate) verb: &'static str,
    /// What it does, for the usage.
    pub(crate) summary: &'static str,
    pub(crate) run: fn(&mut dyn Host) -> Result<(), Failure>,
}

impl PartialEq for HostCommand {
    fn eq(&self, other: &Self) -> bool {
        (self.noun, self.verb) == (other.noun, other.verb)
    }
}

impl Eq for HostCommand {}

/// The commands of this version.
pub(crate) const COMMANDS: &[HostCommand] = &[
    clock::ACKNOWLEDGE,
    instance::CREATE,
    audit::VERIFY,
    audit::COMPARE,
    audit_loss::ACKNOWLEDGE,
];

/// What a unit says when systemd could not open its key: the process did not run, and cannot say it.
pub(crate) fn no_credentials(holder: KeyHolder) -> String {
    let (role, key) = match holder {
        KeyHolder::Core => ("core", "instance key"),
        KeyHolder::Audit => ("audit", "audit key"),
    };
    format!(
        "\
vilicus {role}: not started: the {key} of this host does not open. The lines before this one say why.
  A TPM opens it only while Secure Boot is as it was when the key was made: undo what changed if you can, and
  enable the TPM. An update of the lists of Secure Boot (db, dbx) may be impossible to undo. Without a TPM,
  /var/lib/systemd/credential.secret opens it. systemd tries again by itself. See \"When a key does not open\"
  in /usr/share/doc/vilicus/README.md, and delete nothing before.
"
    )
}

/// The status of a command line that is not one of the usage's, as shells use it.
pub(crate) const USAGE_ERROR: u8 = 2;

const USAGE: &str = "\
Usage: vilicus <role>
       vilicus <noun> <verb>

Runs one process of the instance. The systemd units start them; each role is a process of its own.

Roles:
  core      the Core: keys, module files and the action pipeline
  gateway   the Gateway: TLS and the relay of the clients to the Core
  audit     the audit writer: the audit log, its key, and nothing else
  egress    the egress proxy

Or, as root, has the Core or the audit writer that runs do something, or makes the instance they need. A
command asks for what it needs, a secret included.

Commands:
";

const USAGE_END: &str = "
Options:
  --help      print this text
  --version   print the version

No secret and no setting is taken from the command line or from the environment.
";

/// The usage, with `commands`.
pub(crate) fn usage(commands: &[HostCommand]) -> String {
    let lines = commands.iter().map(|command| {
        let HostCommand {
            noun,
            verb,
            summary,
            ..
        } = command;
        format!("  {noun} {verb}\n      {summary}\n")
    });
    USAGE.to_owned() + &lines.collect::<String>() + USAGE_END
}

/// The command `arguments` ask for, the executable's name left out, one of `commands` if it is no role;
/// `None` for any other command line, one with an argument too many included.
pub(crate) fn parse(
    arguments: impl IntoIterator<Item = OsString>,
    commands: &[HostCommand],
) -> Option<Command<'_>> {
    let mut arguments = arguments.into_iter().peekable();
    let first = arguments.next()?;
    let command = match first.to_str()? {
        "core" => Command::Core,
        "gateway" => Command::Gateway,
        // It is also the noun of commands, which have a verb.
        "audit" if arguments.peek().is_none() => Command::Audit,
        "egress" => Command::Egress,
        // For the unit files alone, so the usage does not name them.
        "gateway-addresses" => Command::GatewayAddresses,
        "core-ended" => Command::Ended(KeyHolder::Core, end(&arguments.next()?)),
        "audit-ended" => Command::Ended(KeyHolder::Audit, end(&arguments.next()?)),
        "--help" => Command::Help,
        "--version" => Command::Version,
        noun => {
            let verb = arguments.next()?;
            let command = commands
                .iter()
                .find(|command| command.noun == noun && verb.to_str() == Some(command.verb));
            Command::Host(command?)
        }
    };
    arguments.next().is_none().then_some(command)
}

fn end(status: &OsStr) -> End {
    if status == EXIT_CREDENTIALS {
        End::NoCredentials
    } else {
        End::Otherwise
    }
}

/// Runs `command` in this process, which must have one thread. It is protected as the Core is before it
/// asks for anything: it may hold a passphrase for a moment.
pub(crate) fn run(command: &HostCommand) -> ExitCode {
    let done = vilicus_core::host_cli::harden_process()
        .map_err(Failure::from)
        .and_then(|()| (command.run)(&mut Session::installed()));
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            let HostCommand { noun, verb, .. } = command;
            // Nobody left to tell when standard error is closed; the status says it.
            let _ = writeln!(std::io::stderr(), "vilicus {noun} {verb}: {failure}");
            ExitCode::from(failure.status())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(arguments: &[&str]) -> Option<Command<'static>> {
        parse(arguments.iter().map(OsString::from), COMMANDS)
    }

    #[test]
    fn each_role_is_read_from_its_one_argument() {
        for (argument, command) in [
            ("core", Command::Core),
            ("gateway", Command::Gateway),
            ("audit", Command::Audit),
            ("egress", Command::Egress),
            ("--help", Command::Help),
            ("--version", Command::Version),
        ] {
            assert_eq!(parsed(&[argument]), Some(command));
            assert_eq!(parsed(&[argument, "more"]), None, "{argument} more");
            assert!(USAGE.contains(argument) || USAGE_END.contains(argument));
        }
    }

    #[test]
    fn the_end_of_a_process_is_read_from_the_status_systemd_gives() {
        for (word, holder) in [
            ("core-ended", KeyHolder::Core),
            ("audit-ended", KeyHolder::Audit),
        ] {
            let ended = |status| parsed(&[word, status]);
            assert_eq!(
                ended("243"),
                Some(Command::Ended(holder, End::NoCredentials))
            );
            for status in ["0", "1", "ABRT", "", "2430"] {
                assert_eq!(ended(status), Some(Command::Ended(holder, End::Otherwise)));
            }
            assert_eq!(parsed(&[word]), None);
            assert_eq!(parsed(&[word, "243", "more"]), None);
        }
    }

    /// It is for a unit, and an operator who runs it would only see a refusal.
    #[test]
    fn the_word_of_the_addresses_is_not_in_the_usage() {
        assert_eq!(
            parsed(&["gateway-addresses"]),
            Some(Command::GatewayAddresses)
        );
        assert_eq!(parsed(&["gateway-addresses", "more"]), None);
        assert!(!usage(COMMANDS).contains("gateway-addresses"));
    }

    /// Each unit names its own key, and the section the texts send the operator to is there.
    #[test]
    fn a_key_that_does_not_open_is_named_with_where_to_read_on() {
        let (core, audit) = (
            no_credentials(KeyHolder::Core),
            no_credentials(KeyHolder::Audit),
        );
        assert!(core.starts_with("vilicus core: not started: the instance key"));
        assert!(audit.starts_with("vilicus audit: not started: the audit key"));
        let readme = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/README.md");
        let readme = std::fs::read_to_string(readme).expect("the README of the package");
        let section = "When a key does not open";
        assert!(readme.lines().any(|line| line == format!("## {section}")));
        for text in [&core, &audit, instance::CLOSED] {
            assert!(text.contains(&format!("\"{section}\"")), "{text}");
        }
    }

    #[test]
    fn each_command_is_read_from_its_noun_and_its_verb_alone() {
        for command in COMMANDS {
            let (noun, verb) = (command.noun, command.verb);
            assert_eq!(parsed(&[noun, verb]), Some(Command::Host(command)));
            for refused in [
                &[verb][..],
                &[verb, noun],
                &[noun, verb, "more"],
                &[noun, "", verb],
                &[noun, &format!("--{verb}")],
            ] {
                assert_eq!(parsed(refused), None, "{refused:?}");
            }
            let line = format!("\n  {noun} {verb}\n      {}\n", command.summary);
            assert!(usage(COMMANDS).contains(&line));
        }
    }

    /// No two commands have one name, and a noun alone is no command: `audit` is the role.
    #[test]
    fn every_command_can_be_reached() {
        for (index, command) in COMMANDS.iter().enumerate() {
            assert_eq!(COMMANDS.iter().position(|one| one == command), Some(index));
            let role = (command.noun == "audit").then_some(Command::Audit);
            assert_eq!(parsed(&[command.noun]), role);
        }
    }

    #[test]
    fn any_other_command_line_is_refused() {
        for arguments in [
            &[][..],
            &[""],
            &["Core"],
            &["cor"],
            &["--key=0123"],
            &["--household-key", "0123"],
            &["-h"],
        ] {
            assert_eq!(parsed(arguments), None, "{arguments:?}");
        }
    }
}
