//! `vilicus events replay` (PRD FR-24, D205): an event that a module kept failing is given to it once more, after an upgrade
//! that mended the module for instance. `vilicus status` shows the ids. Nothing of the event is shown here or there.

use vilicus_core::host_cli::{AdminReply, AdminRequest, Id, Server};

use super::OnOneCommand;
use super::host::{Failure, Host};

/// As it is typed, before the id.
pub(super) const REPLAY_COMMAND: &str = "vilicus events replay";

pub(crate) const REPLAY: OnOneCommand = OnOneCommand {
    noun: "events",
    verb: "replay",
    of: "dead-letter id",
    summary: "give a module once more an event that it failed on; `status` shows the ids",
    run: replay,
};

fn replay(host: &mut dyn Host, dead_letter: Id) -> Result<(), Failure> {
    let AdminReply::EventReplayed = host.ask(AdminRequest::EventReplay { dead_letter })? else {
        return Err(Failure::OtherAnswer(Server::Core));
    };
    host.say("The module has the event now, and its dead letter is closed.\n")
        .map_err(|failure| match failure {
            Failure::Output(error) => Failure::OutputAfter("the event was delivered", error),
            other => other,
        })
}

#[cfg(test)]
mod tests {
    use super::super::finish::tests::{Scripted, refused};
    use super::*;

    fn dead_letter() -> Id {
        Id::parse("0198c5a0-0000-7000-8000-000000000001").expect("an id")
    }

    /// The Core is asked once, for that id, and one line says that it is done.
    #[test]
    fn the_core_is_asked_and_its_answer_told() {
        let mut host = Scripted::new(&[], [Ok(AdminReply::EventReplayed)]);
        replay(&mut host, dead_letter()).expect("replayed");
        let request = AdminRequest::EventReplay {
            dead_letter: dead_letter(),
        };
        assert_eq!(host.asked(), [&request]);
        assert_eq!(host.said().lines().count(), 1);
        assert_eq!(host.questions(), "");
    }

    /// AC3: a refusal is told with its reason, and nothing says that it was done.
    #[test]
    fn a_refusal_is_told() {
        let mut host = Scripted::new(&[], [refused("admin.already_replayed")]);
        let failure = replay(&mut host, dead_letter()).expect_err("refused");
        assert!(failure.to_string().contains("was replayed already"));
        assert_eq!(host.said(), "");
    }

    #[test]
    fn an_event_that_was_delivered_is_not_told_as_a_failure() {
        let mut host = Scripted::new(&[], [Ok(AdminReply::EventReplayed)]);
        host.is_full = true;
        let failure = replay(&mut host, dead_letter()).expect_err("no output");
        assert!(failure.to_string().contains("the event was delivered"));
        let mut host = Scripted::new(&[], [Ok(AdminReply::AuditSinkAcknowledged)]);
        let failure = replay(&mut host, dead_letter()).expect_err("another answer");
        assert!(matches!(failure, Failure::OtherAnswer(Server::Core)));
    }

    #[test]
    fn it_is_typed_as_the_status_says() {
        assert_eq!(format!("vilicus {REPLAY}"), REPLAY_COMMAND);
    }
}
