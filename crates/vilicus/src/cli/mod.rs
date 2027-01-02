//! The command line of `vilicus`: the role a process runs, or a command of the host's CLI.
//!
//! No argument carries a secret (spine AD-22): every user of the host can read a process's arguments. So whatever
//! is not listed here is refused, and never repeated, since it may be a secret typed there by mistake.
//!
//! A command is `vilicus <noun> <verb>` and nothing more (spine, Consistency Conventions, CLI), or `vilicus status` and
//! `vilicus killswitch` of the whole instance (PRD FR-4, FR-30). It is an
//! entry of a [`HostCommand`] table and a function over a [`Host`], which asks the operator, the Core and the
//! audit writer for it. What a command needs to know it asks for at a prompt, a secret with the echo off. Three kinds
//! take something after their name, which is no secret: `vilicus instance listen` (PRD FR-6) the addresses where the
//! Gateway listens, which a script often sets, `vilicus unlock` (PRD FR-57) the name of a member ([`words_of`]), and a
//! command that works on one thing its id, which the Core showed ([`OnOneCommand`]).

mod admin_recover;
mod audit;
mod audit_loss;
mod audit_sink;
mod bootstrap;
mod clock;
mod date;
mod device_pair;
mod enroll_first;
mod events;
mod finish;
pub(crate) mod host;
pub(crate) mod host_secret;
mod instance;
mod killswitch;
mod listen;
mod member_add;
mod member_reenroll;
mod member_suspend;
mod member_veto;
mod open_sockets;
mod program;
mod sealer;
mod status;
pub(crate) mod swap;
mod systemctl;
mod unlock;

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::Write;
use std::process::ExitCode;

use host::{Failure, Host, Session};
use host_secret::RESTORE_COMMAND;
use vilicus_core::host_cli::Id;

/// What `vilicus` was asked to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Command<'a> {
    Core,
    Gateway,
    /// What a unit runs before the sockets of the Gateway start.
    GatewayAddresses,
    Audit,
    Egress,
    /// What a unit runs before those that take a key: the check of the secret of the host.
    HostSecretCheck,
    /// What a unit runs before that check and for `vilicus status`: the look at the swap of the host.
    SwapLook,
    /// What a unit runs before the Core: the check of the swap of the host.
    SwapCheck,
    /// What a unit that takes a key runs once its process ended.
    Ended(KeyHolder, End),
    Help,
    Version,
    Host(&'a HostCommand),
    /// The same, with the id that came with it.
    HostOnOne(&'static OnOneCommand, Id),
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
    /// None for a command of the whole instance.
    pub(crate) verb: Option<&'static str>,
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

/// As it is typed after `vilicus`.
impl fmt::Display for HostCommand {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.noun)?;
        self.verb
            .map_or(Ok(()), |verb| write!(formatter, " {verb}"))
    }
}

/// A command of the host's CLI that does something with one thing, which the operator names by its id. An id is no secret
/// and no setting: the Core showed it.
#[derive(Debug)]
pub(crate) struct OnOneCommand {
    pub(crate) noun: &'static str,
    pub(crate) verb: &'static str,
    /// What the id is of, for the usage.
    pub(crate) of: &'static str,
    /// What it does, for the usage.
    pub(crate) summary: &'static str,
    pub(crate) run: fn(&mut dyn Host, Id) -> Result<(), Failure>,
}

impl PartialEq for OnOneCommand {
    fn eq(&self, other: &Self) -> bool {
        (self.noun, self.verb) == (other.noun, other.verb)
    }
}

impl Eq for OnOneCommand {}

/// As it is typed after `vilicus`, without the id.
impl fmt::Display for OnOneCommand {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {}", self.noun, self.verb)
    }
}

/// Those of this version.
const ON_ONE: &[OnOneCommand] = &[events::REPLAY];

/// The commands of this version.
pub(crate) const COMMANDS: &[HostCommand] = &[
    status::STATUS,
    killswitch::KILLSWITCH,
    bootstrap::TOKEN,
    bootstrap::RESTART,
    finish::FINISH,
    admin_recover::RECOVER,
    unlock::UNLOCK,
    enroll_first::ENROLL_FIRST,
    device_pair::PAIR,
    member_add::ADD,
    member_reenroll::REENROLL,
    member_veto::VETO,
    member_suspend::SUSPEND,
    clock::ACKNOWLEDGE,
    instance::CREATE,
    listen::LISTEN,
    host_secret::RESTORE,
    swap::ACKNOWLEDGE,
    audit::VERIFY,
    audit::COMPARE,
    audit_sink::COMPARE,
    audit_loss::ACKNOWLEDGE,
];

/// What may follow `command` on its line, for the usage; `None` for each command that takes nothing.
fn words_of(command: &HostCommand) -> Option<&'static str> {
    let taken = [
        (listen::LISTEN, listen::WORDS),
        (unlock::UNLOCK, unlock::WORDS),
        (device_pair::PAIR, device_pair::WORDS),
        (member_reenroll::REENROLL, device_pair::WORDS),
    ];
    let of = taken.into_iter().find(|(one, _)| one == command);
    of.map(|(_, words)| words)
}

/// Whether `command` is about a member who is named on its line or when asked.
fn is_of_a_member(command: &HostCommand) -> bool {
    [device_pair::PAIR, member_reenroll::REENROLL].contains(command)
}

/// Whether `words` may follow `command` on its line.
fn takes(command: &HostCommand, words: &[OsString]) -> bool {
    match command {
        command if *command == listen::LISTEN => listen::Asked::read(words).is_some(),
        command if *command == unlock::UNLOCK => unlock::member(words).is_some(),
        command if is_of_a_member(command) => device_pair::takes(words),
        _ => words.is_empty(),
    }
}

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
  `sudo vilicus status` says what is wrong, and whether `sudo {RESTORE_COMMAND}` helps. systemd tries again by
  itself. See \"When a key does not open\" in /usr/share/doc/vilicus/README.md, and delete nothing before.
"
    )
}

/// The status of a command line that is not one of the usage's, as shells use it.
pub(crate) const USAGE_ERROR: u8 = 2;

const USAGE: &str = "\
Usage: vilicus <role>
       vilicus <noun> [<verb>] [<member>|<id>]

Runs one process of the instance. The systemd units start them; each role is a process of its own.

Roles:
  core      the Core: keys, module files and the action pipeline
  gateway   the Gateway: TLS and the relay of the clients to the Core
  audit     the audit writer: the audit log, its key, and nothing else
  egress    the egress proxy

Or, as root, has the Core or the audit writer that runs do something, or makes the instance they need. A
command asks for what it needs, a secret included, but for what stands after its name here.

Commands:
";

const USAGE_END: &str = "
Options:
  --help      print this text
  --version   print the version

A command ends with one of these:
  0  it did what it was asked; for `status`, there is nothing to see to
  1  it did not, for any reason but those below
  2  the command line was not understood
  3  the chain of the audit log is broken, or the log is not as it was noted or as the remote audit sink was sent
  4  only root may do this
  5  `status`: there is something to see to, or something gave no answer; `audit compare-sink`: something
     needs an explanation
Of several, `status` gives 3 before 5.

No secret is taken from the command line, and nothing from the environment.
";

const IF_SECRET: &str = "
Nothing was done: there is something after the name of the command that does not belong there. If it was a secret, such as
a recovery code, others can read it now: the history of your shell has it, and the journal too if you used sudo. Take it
that it is known, and have it replaced. For an admin recovery code, run the command again and type the code where it asks,
or replace it in the browser if you can sign in. Either way it is over once `sudo vilicus bootstrap finish` made the next.
A passphrase is changed by its member, in their browser; `vilicus unlock` asks for it once it has found the member.
A name with a blank in it stands in quotes.
";

/// The usage, with `commands`.
pub(crate) fn usage(commands: &[HostCommand]) -> String {
    let lines = commands.iter().map(|command| {
        let words = words_of(command).map(|words| format!(" {words}"));
        format!(
            "  {command}{}\n      {}\n",
            words.unwrap_or_default(),
            command.summary
        )
    });
    let on_one = ON_ONE.iter().map(|command| {
        let OnOneCommand { of, summary, .. } = command;
        format!("  {command} <{of}>\n      {summary}\n")
    });
    USAGE.to_owned() + &lines.chain(on_one).collect::<String>() + USAGE_END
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
        "host-secret-check" => Command::HostSecretCheck,
        "swap-look" => Command::SwapLook,
        "swap-check" => Command::SwapCheck,
        "core-ended" => Command::Ended(KeyHolder::Core, end(&arguments.next()?)),
        "audit-ended" => Command::Ended(KeyHolder::Audit, end(&arguments.next()?)),
        "--help" => Command::Help,
        "--version" => Command::Version,
        noun => {
            let after: Vec<OsString> = arguments.by_ref().collect();
            let is_it = |command: &&HostCommand| {
                let has_verb = |verb| after.first().is_some_and(|word| word == verb);
                command.noun == noun && command.verb.is_none_or(has_verb)
            };
            let Some(command) = commands.iter().find(is_it) else {
                let [verb, id] = after.as_slice() else {
                    return None;
                };
                let is_it =
                    |command: &&OnOneCommand| command.noun == noun && *verb == *command.verb;
                let command = ON_ONE.iter().find(is_it)?;
                let id = Id::parse(id.to_str()?).ok()?;
                return Some(Command::HostOnOne(command, id));
            };
            let words = &after[usize::from(command.verb.is_some())..];
            return takes(command, words).then_some(Command::Host(command));
        }
    };
    arguments.next().is_none().then_some(command)
}

/// What is told of `arguments` that ask for nothing: the usage, and what to do if one of them was a secret. It repeats
/// none of them.
pub(crate) fn refused(arguments: &[OsString], commands: &[HostCommand]) -> String {
    // How many words of `command` are there, the noun first.
    let words_read = |name: [Option<&str>; 2]| {
        let name = name.into_iter().flatten().map(OsStr::new);
        let read = arguments.iter().zip(name);
        read.take_while(|(typed, word)| typed == word).count()
    };
    let names = commands.iter().map(|one| [Some(one.noun), one.verb]);
    let on_one = ON_ONE.iter().map(|one| [Some(one.noun), Some(one.verb)]);
    let read = names.chain(on_one).map(words_read).max().unwrap_or(0);
    // `--help` after the name of a command is a question, and no secret.
    let has_more = read > 0 && read < arguments.len() && arguments[read..] != ["--help"];
    let more = if has_more { IF_SECRET } else { "" };
    usage(commands) + more
}

fn end(status: &OsStr) -> End {
    if status == EXIT_CREDENTIALS {
        End::NoCredentials
    } else {
        End::Otherwise
    }
}

/// What stands after the name of `command` in `arguments`, which were read as it.
pub(crate) fn words_after(command: &HostCommand, arguments: Vec<OsString>) -> Vec<OsString> {
    let name = 1 + usize::from(command.verb.is_some());
    arguments.into_iter().skip(name).collect()
}

/// Runs `command`, with `words` after its name, in this process, which must have one thread. It is protected as the Core
/// is before it asks for anything: it may hold a passphrase for a moment.
pub(crate) fn run(command: &HostCommand, words: Vec<OsString>) -> ExitCode {
    run_as(command, words, command.run)
}

/// The same, on what `id` names.
pub(crate) fn run_on_one(command: &OnOneCommand, id: Id) -> ExitCode {
    run_as(command, Vec::new(), |host| (command.run)(host, id))
}

fn run_as(
    command: &dyn fmt::Display,
    words: Vec<OsString>,
    run: impl FnOnce(&mut dyn Host) -> Result<(), Failure>,
) -> ExitCode {
    let done = vilicus_core::host_cli::harden_process()
        .map_err(Failure::from)
        .and_then(|()| run(&mut Session::installed(words)));
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            // Nobody left to tell when standard error is closed; the status says it.
            let _ = writeln!(std::io::stderr(), "vilicus {command}: {failure}");
            ExitCode::from(failure.status())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vilicus_core::host_cli::FINISH_COMMAND;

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

    /// They are for units, and an operator has no use for them.
    #[test]
    fn the_words_of_units_are_not_in_the_usage() {
        for (word, command) in [
            ("gateway-addresses", Command::GatewayAddresses),
            ("host-secret-check", Command::HostSecretCheck),
            ("swap-look", Command::SwapLook),
            ("swap-check", Command::SwapCheck),
        ] {
            assert_eq!(parsed(&[word]), Some(command));
            assert_eq!(parsed(&[word, "more"]), None);
            assert!(!usage(COMMANDS).contains(word));
        }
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

    /// AC4 of Story 10.13 (D102): no command installs a plugin, and systemd starts none but those of the directory that
    /// the package alone writes.
    #[test]
    fn no_command_is_of_plugins_and_theirs_is_the_directory_of_the_package() {
        for command in COMMANDS {
            let words = command.to_string();
            assert!(
                !words.contains("plugin") && !words.contains("install"),
                "{words}"
            );
        }
        for word in ["plugin", "plugins", "install"] {
            assert_eq!(parsed(&[word]), None, "{word}");
            assert_eq!(parsed(&[word, "install"]), None, "{word} install");
        }
        let unit = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packaging/systemd/vilicus-plugin@.service"
        );
        let unit = std::fs::read_to_string(unit).expect("the unit of a plugin");
        let is_run = |line: &&str| line.starts_with("Exec") && !line.starts_with("ExecPaths=");
        let started: Vec<&str> = unit.lines().filter(is_run).collect();
        assert_eq!(started, ["ExecStart=/usr/lib/vilicus/plugins/%i"]);
    }

    #[test]
    fn each_command_is_read_from_its_noun_and_its_verb_alone() {
        for command in COMMANDS {
            let words = words_of(command).map_or(String::new(), |words| format!(" {words}"));
            let line = format!("\n  {command}{words}\n      {}\n", command.summary);
            assert!(usage(COMMANDS).contains(&line));
            let noun = command.noun;
            // Whom `vilicus unlock` is for stands in the place of a verb.
            if command.verb.is_none() && words_of(command).is_some() {
                continue;
            }
            let Some(verb) = command.verb else {
                assert_eq!(parsed(&[noun]), Some(Command::Host(command)));
                for more in ["", "more", noun, "--help"] {
                    assert_eq!(parsed(&[noun, more]), None, "{more}");
                }
                continue;
            };
            if words_of(command).is_some() {
                let alone = is_of_a_member(command).then_some(Command::Host(command));
                assert_eq!(parsed(&[noun, verb]), alone);
                let with = [noun, verb, "10.0.0.10"];
                assert_eq!(parsed(&with), Some(Command::Host(command)));
                let words = words_after(command, with.map(OsString::from).into());
                assert_eq!(words, ["10.0.0.10"]);
                continue;
            }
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
        }
    }

    /// Whom a command is for is one word after its name, which is not looked at here.
    #[test]
    fn a_member_is_named_by_one_word() {
        let command = &unlock::UNLOCK;
        let read = Some(Command::Host(command));
        for name in ["Ella", "Ella Martin", "No\u{e9}", "status", "-h"] {
            let line = ["unlock", name];
            assert_eq!(parsed(&line), read, "{name}");
            let words = words_after(command, line.map(OsString::from).into());
            assert_eq!(unlock::member(&words), Some(name));
        }
        for refused in [
            &["unlock"][..],
            &["unlock", ""],
            &["unlock", "  "],
            &["unlock", "Ella", ""],
            &["unlock", "Ella", "12"],
            &["Ella", "unlock"],
            &["unlock", "--help"],
            &["unlock", "--passphrase=quartz"],
        ] {
            assert_eq!(parsed(refused), None, "{refused:?}");
        }
        use std::os::unix::ffi::OsStringExt as _;
        let no_text = OsString::from_vec(vec![b'E', 0xff]);
        assert_eq!(parse(["unlock".into(), no_text], COMMANDS), None);
    }

    /// A code that is typed after the command is in the journal of the host by then, which is what the operator is told. It
    /// is not repeated.
    #[test]
    fn a_secret_after_a_command_is_refused_and_said_to_be_known() {
        const CODE: &str = "ACODE-11111-22222-33333-44444-55555-66666";
        let told = |line: &str| {
            let arguments: Vec<OsString> = line.split(' ').map(OsString::from).collect();
            assert_eq!(parse(arguments.iter().cloned(), COMMANDS), None, "{line}");
            refused(&arguments, COMMANDS)
        };
        for line in [
            format!("admin recover {CODE}"),
            format!("admin {CODE}"),
            format!("status {CODE}"),
            format!("unlock Ella {CODE}"),
            format!("unlock --passphrase={CODE}"),
            format!("admin recover {}", CODE.replace('-', " ")),
            format!("instance listen {CODE}"),
            format!("instance listen 10.0.0.10 {CODE}"),
        ] {
            let told = told(&line);
            assert!(told.starts_with("Usage:") && !told.contains("22222"));
            for words in [
                "history of your shell",
                "sudo",
                "have it replaced",
                FINISH_COMMAND,
                "A passphrase is changed by its member",
            ] {
                assert!(told.contains(words), "no {words} in {told}");
            }
        }
        for line in [
            "admin",
            "nothing",
            "core more",
            "unlock --help",
            "status --help",
        ] {
            assert_eq!(told(line), usage(COMMANDS), "{line}");
        }
    }

    /// Story 11.5: the id is read, and anything else in its place is refused and not repeated.
    #[test]
    fn a_command_on_one_thing_takes_its_id_alone() {
        const ID: &str = "0198c5a0-0000-7000-8000-000000000001";
        let id = Id::parse(ID).expect("an id");
        for command in ON_ONE {
            let (noun, verb) = (command.noun, command.verb);
            assert!(
                COMMANDS
                    .iter()
                    .all(|one| one.to_string() != command.to_string())
            );
            assert_eq!(
                parsed(&[noun, verb, ID]),
                Some(Command::HostOnOne(command, id))
            );
            let line = format!(
                "\n  {command} <{}>\n      {}\n",
                command.of, command.summary
            );
            assert!(usage(COMMANDS).contains(&line));
            for refused in [
                &[noun][..],
                &[noun, verb],
                &[noun, ID],
                &[noun, verb, ""],
                &[noun, verb, &ID[1..]],
                &[noun, verb, &format!(" {ID}")],
                &[noun, verb, ID, ID],
                &[noun, verb, ID, "--force"],
            ] {
                assert_eq!(parsed(refused), None, "{refused:?}");
            }
            let typed = [noun, verb, "ACODE-11111"].map(OsString::from);
            let told = refused(&typed, COMMANDS);
            assert!(told.contains("have it replaced") && !told.contains("11111"));
        }
    }

    /// No two commands have one name, and the noun of one with a verb is none alone: `audit` is the role.
    #[test]
    fn every_command_can_be_reached() {
        for (index, command) in COMMANDS.iter().enumerate() {
            assert_eq!(COMMANDS.iter().position(|one| one == command), Some(index));
            let alone = match command {
                command if words_of(command).is_some() => None,
                HostCommand { verb: None, .. } => Some(Command::Host(command)),
                HostCommand { noun: "audit", .. } => Some(Command::Audit),
                _ => None,
            };
            assert_eq!(parsed(&[command.noun]), alone);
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
