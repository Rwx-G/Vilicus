//! `vilicus killswitch` (PRD FR-3, FR-30; D31, D101, D218; Story 10.9): whoever is root stops every assistant.
//!
//! It asks nothing. A question would stand between somebody in a hurry and what has to stop, and what it takes away comes
//! back: an adult resumes in Vilicus.

use vilicus_core::host_cli::{AdminReply, AdminRequest, AskError, RetryClass, Server};

use super::HostCommand;
use super::finish::is_refused;
use super::host::{Failure, Host};

pub(crate) const KILLSWITCH: HostCommand = HostCommand {
    noun: "killswitch",
    verb: None,
    summary: "stop every assistant and plugin at once, and lock what every member unlocked; an adult resumes in Vilicus",
    run: trigger,
};

/// The refusals of the Core for what was done all the same: its entry is late, or the audit log refused it.
const DONE: [&str; 2] = ["admin.done_unrecorded", "admin.done_conflict"];

const STOPPED: &str = "\
Everything is stopped: no assistant and no plugin may do anything any more, and what every member unlocked is locked.
Members can sign in and unlock as before. Every adult is told.
The way back: an adult signs in to Vilicus in a browser, and resumes there with their passkey. Root cannot.
";

fn trigger(host: &mut dyn Host) -> Result<(), Failure> {
    let late = match host.ask(AdminRequest::KillSwitch) {
        Ok(AdminReply::KillSwitchTriggered) => String::new(),
        Ok(_) => return Err(Failure::OtherAnswer(Server::Core)),
        // It is done, and only its entry is not there.
        Err(failure) if DONE.iter().any(|done| is_refused(&failure, done)) => {
            format!("{failure}\n")
        }
        Err(failure) if is_in_doubt(&failure) => {
            return Err(Failure::StopInDoubt(Box::new(failure)));
        }
        Err(failure) => return Err(failure),
    };
    host.say(&format!("{STOPPED}{late}"))
        .map_err(|failure| match failure {
            Failure::Output(error) => Failure::OutputAfter("everything is stopped", error),
            other => other,
        })
}

/// Whether the request may have reached the Core, and nobody knows what came of it.
fn is_in_doubt(failure: &Failure) -> bool {
    match failure {
        Failure::Asked(_, AskError::NoAnswer) => true,
        Failure::Asked(_, AskError::Refused(refused)) => {
            refused.retry_class == RetryClass::UnknownOutcome
        }
        _ => false,
    }
}

#[cfg(test)]
#[path = "killswitch_tests.rs"]
mod tests;
