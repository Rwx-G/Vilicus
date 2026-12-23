//! What a command of the CLI works with: the operator at the terminal, and the Core that runs.

use std::fmt;
use std::io::{self, Write};
use std::sync::Arc;

use vilicus_core::host_cli::{
    AdminClient, AdminReply, AdminRequest, AskError, KeyMemoryError, PromptError, SecretText,
    Terminal,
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
    /// The Core was not asked, or refused.
    Core(AskError),
    /// The Core answered another question.
    OtherAnswer,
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
            Self::Core(error) => write!(formatter, "{error}"),
            Self::OtherAnswer => formatter.write_str("the Core gave the answer to another question."),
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

impl From<PromptError> for Failure {
    fn from(error: PromptError) -> Self {
        Self::Prompt(error)
    }
}

impl From<AskError> for Failure {
    fn from(error: AskError) -> Self {
        Self::Core(error)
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

/// The operator and the Core, as a command sees them.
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

    /// Has the Core that runs answer `request`, which carries `secret`: the Core says what it is worth.
    #[allow(dead_code, reason = "as `secret`")]
    fn ask_with_secret(
        &mut self,
        request: AdminRequest,
        secret: &SecretText,
    ) -> Result<AdminReply, Failure>;
}

/// The terminal and the Core of this host.
pub(crate) struct Session {
    core: AdminClient,
}

impl Session {
    pub(crate) fn installed() -> Self {
        Self {
            core: AdminClient::installed(Arc::new(Systemctl)),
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
        Ok(self.core.ask(request)?)
    }

    fn ask_with_secret(
        &mut self,
        request: AdminRequest,
        secret: &SecretText,
    ) -> Result<AdminReply, Failure> {
        Ok(self.core.ask_with_secret(request, secret)?)
    }
}
