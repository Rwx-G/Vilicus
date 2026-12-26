//! What a command of the CLI works with: the operator at the terminal, and the Core and the audit writer that
//! run.

use std::fmt;
use std::io::{self, Write};
use std::sync::Arc;

use vilicus_core::host_cli::{
    AdminClient, AdminReply, AdminRequest, AskError, AuditAdminReply, AuditAdminRequest, AuditFlaw,
    KeyMemoryError, PromptError, SecretText, Server, Terminal,
};

use vilicus_core::instance::InstanceError;

use super::systemctl::Systemctl;

/// What the operator types to go on.
const CONFIRMED: &str = "yes";

/// Why a command did not do what it was asked.
#[derive(Debug)]
pub(crate) enum Failure {
    /// The operator was not asked, or did not answer.
    Prompt(PromptError),
    /// The operator did not confirm.
    Declined,
    /// The one that was to be asked was not, or refused.
    Asked(Server, AskError),
    /// It answered another question.
    OtherAnswer(Server),
    /// The chain of the audit log does not hold.
    Broken {
        /// The earliest entry that does not hold.
        sequence: u64,
        /// Why.
        flaw: AuditFlaw,
        /// Why the Core does not have the result.
        unkept: Option<Box<Failure>>,
    },
    /// The chain of the audit log holds, up to entry `head`, and has not the entry `noted` as it was noted.
    NotAsNoted {
        /// The number that was noted.
        noted: u64,
        /// The last entry.
        head: u64,
        /// Why the Core does not have the result.
        unkept: Option<Box<Failure>>,
    },
    /// The chain of the audit log holds, and has not a place that the remote audit sink was sent.
    NotAsSent {
        /// What the comparison found.
        found: String,
        /// Why the Core does not have the result.
        unkept: Option<Box<Failure>>,
    },
    /// The chain of the audit log holds, with every place that the file of the remote audit sink names, and the file shows
    /// something that needs an explanation.
    Unexplained {
        /// What the comparison found.
        found: String,
        /// Why the Core does not have the result.
        unkept: Option<Box<Failure>>,
    },
    /// The check of the audit log ended, or could not be made, for the first reason, and the Core does not
    /// have that either, for the second one.
    NotKept(Option<Box<Failure>>, Box<Failure>),
    /// There is nothing to do.
    Nothing(&'static str),
    /// No instance was made.
    Instance(InstanceError),
    /// No instance was made, for this reason and with this to do.
    NoInstance(String),
    /// The result could not be written.
    Output(io::Error),
    /// Nor could it here, after the change that is named was made.
    OutputAfter(&'static str, io::Error),
    /// The process could not be protected.
    Process(KeyMemoryError),
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prompt(PromptError::NoTerminal) => formatter.write_str(
                "it asks its operator, and there is no terminal to ask on. Run it from a terminal, with \
                 nothing piped into it.",
            ),
            Self::Prompt(error) => write!(formatter, "{error}."),
            Self::Declined => formatter.write_str("not confirmed. Nothing was changed."),
            Self::Asked(server, error) => write!(formatter, "{}", error.told_of(*server)),
            Self::OtherAnswer(server) => {
                write!(formatter, "{server} gave the answer to another question.")
            }
            Self::Broken {
                sequence,
                flaw,
                unkept,
            } => {
                broken(*sequence, *flaw, formatter)?;
                and_unkept(unkept.as_deref(), formatter)
            }
            Self::NotAsNoted {
                noted,
                head,
                unkept,
            } => {
                not_as_noted(*noted, *head, formatter)?;
                and_unkept(unkept.as_deref(), formatter)
            }
            Self::NotAsSent { found, unkept } | Self::Unexplained { found, unkept } => {
                formatter.write_str(found)?;
                and_unkept(unkept.as_deref(), formatter)
            }
            Self::NotKept(Some(why), unkept) => write!(formatter, "{why}\n{NOT_KEPT} {unkept}"),
            Self::NotKept(None, unkept) => write!(formatter, "the chain is as shown. {NOT_KEPT} {unkept}"),
            Self::Nothing(why) => formatter.write_str(why),
            Self::Instance(error) => write!(formatter, "{error}. Nothing that was there was changed."),
            Self::NoInstance(why) => formatter.write_str(why),
            Self::Output(error) => write!(formatter, "the result could not be written: {error}."),
            Self::OutputAfter(done, error) => {
                write!(formatter, "{done}, but the result could not be written: {error}.")
            }
            Self::Process(error) => write!(formatter, "this process could not be protected: {error}."),
        }
    }
}

const NOT_KEPT: &str = "What became of this result at the Core:";

fn and_unkept(unkept: Option<&Failure>, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    match unkept {
        Some(why) => write!(formatter, "\n{NOT_KEPT} {why}"),
        None => Ok(()),
    }
}

fn not_as_noted(noted: u64, head: u64, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
        formatter,
        "THE AUDIT LOG IS NOT AS IT WAS NOTED. Its chain is whole up to entry {head}, and "
    )?;
    if noted > head {
        write!(formatter, "it ends before entry {noted}")?;
    } else {
        write!(formatter, "entry {noted} has another hash")?;
    }
    formatter.write_str(
        ". Look first whether the note was typed as it was taken, and run the command again if it was not. If \
         it was, the end of the log was cut, or an older copy or another log was put in its place. Then copy \
         /var/lib/vilicus/audit away before anything else, and find out what changed it: see \"The audit log\" in \
         /usr/share/doc/vilicus/README.md.",
    )
}

fn broken(sequence: u64, flaw: AuditFlaw, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    let what = match flaw {
        AuditFlaw::Missing => "it is not there",
        AuditFlaw::Unreadable => {
            "the file cannot be read there, or not under the audit key of this host"
        }
        AuditFlaw::Hash => "it, or its hash, is not what the audit writer wrote",
        AuditFlaw::Content => "it is no entry this version knows, or not the one its place names",
        AuditFlaw::Cut => "the log ends before it, and the audit writer had it go on",
        AuditFlaw::Gone => "audit.db is not there, and it was",
        AuditFlaw::Rewritten => "it, or one before it, is another one than the audit writer had",
    };
    let around = match flaw {
        AuditFlaw::Gone => "",
        _ => " The entries before it hold, and those after it were not looked at.",
    };
    write!(
        formatter,
        "THE CHAIN OF THE AUDIT LOG IS BROKEN at entry {sequence}: {what}.{around} Copy \
         /var/lib/vilicus/audit away before anything else, and find out what changed it: see \"The audit log\" \
         in /usr/share/doc/vilicus/README.md."
    )
}

/// [`Failure::status`] of a caller to whom a socket is closed.
pub(crate) const NOT_ROOT: u8 = 4;

impl Failure {
    /// The status the command ends with.
    pub(crate) fn status(&self) -> u8 {
        match self {
            Self::Broken { .. } | Self::NotAsNoted { .. } | Self::NotAsSent { .. } => 3,
            Self::Unexplained { .. } => 5,
            Self::Asked(_, AskError::Path(error))
                if error.kind() == io::ErrorKind::PermissionDenied =>
            {
                NOT_ROOT
            }
            // The directory of a server that does not run is gone, so that only the other one may refuse.
            Self::NotKept(why, unkept)
                if unkept.status() == NOT_ROOT
                    || why.as_ref().is_some_and(|why| why.status() == NOT_ROOT) =>
            {
                NOT_ROOT
            }
            _ => 1,
        }
    }
}

impl From<PromptError> for Failure {
    fn from(error: PromptError) -> Self {
        Self::Prompt(error)
    }
}

impl From<InstanceError> for Failure {
    fn from(error: InstanceError) -> Self {
        Self::Instance(error)
    }
}

impl From<KeyMemoryError> for Failure {
    fn from(error: KeyMemoryError) -> Self {
        Self::Process(error)
    }
}

/// The operator, the Core and the audit writer, as a command sees them.
pub(crate) trait Host {
    /// Shows `text` to the operator, on standard output.
    fn say(&mut self, text: &str) -> Result<(), Failure>;

    /// Asks the operator to confirm at the terminal, where `question` is shown with all it depends on; [`Failure::Declined`] for any answer but one.
    fn confirm(&mut self, question: &str) -> Result<(), Failure>;

    /// Asks the operator `question` at the terminal, and gives the line, the blanks around it left out.
    fn answer(&mut self, question: &str) -> Result<String, Failure>;

    /// Asks the operator for a secret at the terminal, with the echo off. There is no other way to give
    /// one to a command.
    #[allow(
        dead_code,
        reason = "the first command with a secret comes in Epic 9; tests/host_cli.rs has a double of one"
    )]
    fn secret(&mut self, prompt: &str) -> Result<SecretText, Failure>;

    /// Has the Core that runs answer `request`.
    fn ask(&mut self, request: AdminRequest) -> Result<AdminReply, Failure>;

    /// Has the audit writer that runs answer `request`.
    fn ask_audit_writer(&mut self, request: AuditAdminRequest) -> Result<AuditAdminReply, Failure>;

    /// Has the Core that runs answer `request`, which carries `secret`: the Core says what it is worth.
    #[allow(dead_code, reason = "as `secret`")]
    fn ask_with_secret(
        &mut self,
        request: AdminRequest,
        secret: &SecretText,
    ) -> Result<AdminReply, Failure>;
}

/// The terminal, the Core and the audit writer of this host.
pub(crate) struct Session {
    core: AdminClient,
    audit_writer: AdminClient,
}

impl Session {
    pub(crate) fn installed() -> Self {
        Self {
            core: AdminClient::installed(Server::Core, Arc::new(Systemctl)),
            audit_writer: AdminClient::installed(Server::AuditWriter, Arc::new(Systemctl)),
        }
    }
}

impl Host for Session {
    fn say(&mut self, text: &str) -> Result<(), Failure> {
        let mut output = io::stdout();
        output
            .write_all(text.as_bytes())
            .and_then(|()| output.flush())
            .map_err(Failure::Output)
    }

    fn confirm(&mut self, question: &str) -> Result<(), Failure> {
        if self.answer(&format!("{question} Type {CONFIRMED} to go on: "))? == CONFIRMED {
            Ok(())
        } else {
            Err(Failure::Declined)
        }
    }

    fn answer(&mut self, question: &str) -> Result<String, Failure> {
        Ok(Terminal::open()?.answer(question)?.trim().to_owned())
    }

    fn secret(&mut self, prompt: &str) -> Result<SecretText, Failure> {
        Ok(Terminal::open()?.secret(prompt)?)
    }

    fn ask(&mut self, request: AdminRequest) -> Result<AdminReply, Failure> {
        let answer = self.core.ask(request);
        answer.map_err(|error| Failure::Asked(Server::Core, error))
    }

    fn ask_audit_writer(&mut self, request: AuditAdminRequest) -> Result<AuditAdminReply, Failure> {
        let answer = self.audit_writer.ask(request);
        answer.map_err(|error| Failure::Asked(Server::AuditWriter, error))
    }

    fn ask_with_secret(
        &mut self,
        request: AdminRequest,
        secret: &SecretText,
    ) -> Result<AdminReply, Failure> {
        let answer = self.core.ask_with_secret(request, secret);
        answer.map_err(|error| Failure::Asked(Server::Core, error))
    }
}
