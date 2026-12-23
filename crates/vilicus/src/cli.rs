//! The command line of `vilicus`: the role a process runs, nothing else.
//!
//! No argument carries a secret or a setting (spine AD-22): every user of the host can read a
//! process's arguments. So whatever is not listed here is refused, and never repeated, since it may
//! be a secret typed there by mistake.

use std::ffi::OsString;

/// What `vilicus` was asked to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Command {
    Core,
    Gateway,
    Audit,
    Egress,
    Help,
    Version,
}

/// The status of a command line that is not one of [`USAGE`]'s, as shells use it.
pub(crate) const USAGE_ERROR: u8 = 2;

pub(crate) const USAGE: &str = "\
Usage: vilicus <role>

Runs one process of the instance. The systemd units start them; each role is a process of its own.

Roles:
  core      the Core: keys, module files and the action pipeline
  gateway   the Gateway: TLS and the web client (not built in this version)
  audit     the audit writer (not built in this version)
  egress    the egress proxy (not built in this version)

Options:
  --help      print this text
  --version   print the version

No secret and no setting is taken from the command line or from the environment.
";

/// The command `arguments` ask for, the executable's name left out; `None` for any other command
/// line, one with an argument too many included.
pub(crate) fn parse(arguments: impl IntoIterator<Item = OsString>) -> Option<Command> {
    let mut arguments = arguments.into_iter();
    let command = match arguments.next()?.to_str()? {
        "core" => Command::Core,
        "gateway" => Command::Gateway,
        "audit" => Command::Audit,
        "egress" => Command::Egress,
        "--help" => Command::Help,
        "--version" => Command::Version,
        _ => return None,
    };
    arguments.next().is_none().then_some(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(arguments: &[&str]) -> Option<Command> {
        parse(arguments.iter().map(OsString::from))
    }

    #[test]
    fn each_command_is_read_from_its_one_argument() {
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
            assert!(USAGE.contains(&format!("\n  {argument} ")), "{argument}");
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
