//! `vilicus audit acknowledge` (D178, D192): root knows that the audit log lost entries, or that it is not what the
//! remote audit sink was sent. Until then the alert of a loss comes back, whoever had it, and the Core holds the
//! difference with the sink against the log.

use vilicus_core::host_cli::{AdminReply, AdminRequest, AuditLoss, Server, SinkDifference};

use super::HostCommand;
use super::host::{Failure, Host};

pub(crate) const ACKNOWLEDGE: HostCommand = HostCommand {
    noun: "audit",
    verb: Some("acknowledge"),
    summary: "say that you know why the audit log lost entries, or is not what the sink was sent",
    run: acknowledge,
};

fn acknowledge(host: &mut dyn Host) -> Result<(), Failure> {
    let AdminReply::AuditLossState {
        losses,
        not_as_sent,
    } = host.ask(AdminRequest::AuditLossState)?
    else {
        return Err(Failure::OtherAnswer(Server::Core));
    };
    if losses.is_empty() && not_as_sent.is_none() {
        return Err(Failure::Nothing(
            "the Core knows of nothing about the audit log that waits to be acknowledged. Nothing was changed.",
        ));
    }
    if !losses.is_empty() {
        acknowledge_losses(host, &losses)?;
    }
    // Each has a question of its own: knowing the reason of one says nothing of the other.
    not_as_sent.map_or(Ok(()), |difference| {
        acknowledge_difference(host, difference)
    })
}

fn acknowledge_difference(host: &mut dyn Host, difference: SinkDifference) -> Result<(), Failure> {
    let SinkDifference {
        log,
        sequence,
        found_at,
    } = difference;
    host.confirm(&format!(
        "\
The audit log is not what the remote audit sink was sent: `vilicus audit compare-sink` found that.
  Found:              {found_at}
  From entry:         {sequence}
  Of the log:         {log}
If you had a new log begun, or put an older copy of the data back, that explains it. If nobody did, somebody changed the
log: keep a copy of it, and of the file of the sink, before anything else.
Acknowledge this difference?"
    ))?;
    let request = AdminRequest::AuditSinkAcknowledge { difference };
    let AdminReply::AuditSinkAcknowledged = host.ask(request)? else {
        return Err(Failure::OtherAnswer(Server::Core));
    };
    said(
        host,
        "Acknowledged. A comparison that finds a difference has it wait again.\n",
        "the difference was acknowledged",
    )
}

fn said(host: &mut dyn Host, text: &str, done: &'static str) -> Result<(), Failure> {
    host.say(text).map_err(|failure| match failure {
        Failure::Output(error) => Failure::OutputAfter(done, error),
        other => other,
    })
}

fn acknowledge_losses(host: &mut dyn Host, losses: &[AuditLoss]) -> Result<(), Failure> {
    let question = match losses.len() {
        1 => "Acknowledge this loss?",
        _ => "Acknowledge all of this?",
    };
    host.confirm(&(shown(losses) + question))?;
    // What was shown alone: one more loss meanwhile waits in its place.
    let marks = losses.iter().map(|loss| loss.mark).collect();
    let request = AdminRequest::AuditLossAcknowledge { marks };
    let AdminReply::AuditLossAcknowledged { is_lost_again } = host.ask(request)? else {
        return Err(Failure::OtherAnswer(Server::Core));
    };
    let text = if is_lost_again {
        "Acknowledged. The audit log lost entries again since this was shown: run the command again to see.\n"
    } else {
        "Acknowledged. The alert does not come back, unless the audit log loses entries again.\n"
    };
    said(host, text, "the loss was acknowledged")
}

/// What the operator decides on.
fn shown(losses: &[AuditLoss]) -> String {
    let is_alone = losses.len() == 1;
    let each: Vec<_> = losses.iter().map(|loss| of_kind(loss, is_alone)).collect();
    format!(
        "\
{}The journal of the Core has each loss: `journalctl -u vilicus-core`.
This brings no entry back, and changes nothing in the log but for its own entry. Keep a copy of the log first if
nobody meant this: the alert that reminds of it ends here.
",
        each.concat()
    )
}

/// The losses of one kind, which are the only ones or not.
fn of_kind(loss: &AuditLoss, is_alone: bool) -> String {
    let AuditLoss {
        is_replaced,
        entries_before,
        entries_now,
        times,
        first_seen_at,
        last_seen_at,
        ..
    } = loss;
    let had = match entries_before {
        Some(entries) => entries.to_string(),
        None => "not known".to_owned(),
    };
    let what = if *is_replaced {
        format!(
            "\
Another audit log took the place of the last one, and has none of its entries.
  Entries the last one had:   {had}
"
        )
    } else {
        let grown = if entries_before.is_some_and(|before| before <= *entries_now) {
            "  Of those it had, it is not known how many are gone: others took their place.\n"
        } else {
            ""
        };
        format!(
            "\
The audit log has not the last entry any more that the Core knew in it, as it was.
  Entries it had:             {had}
  Entries it had after that:  {entries_now}
{grown}"
        )
    };
    let seen = if *times == 1 {
        format!("  Seen by the Core:           {first_seen_at}\n")
    } else {
        format!(
            "  Seen by the Core:           {times} losses, of which this is the largest
  The first one:              {first_seen_at}
  The last one:               {last_seen_at}
"
        )
    };
    let why = match (*is_replaced, *times, is_alone) {
        (false, ..) => {
            "\
Its end was cut, an older copy put back, or the file is damaged. `vilicus audit verify` tells a damaged file.
"
        }
        (true, 1, true) => {
            "\
If root began a new log here with the permit `new-log`, this is what to expect, and nothing is wrong. If nobody did,
look for the old log in the backups.
"
        }
        (true, 1, false) => {
            "\
If root began a new log here with the permit `new-log`, that explains the new log, and not the lost end. If nobody
did, look for the old log in the backups.
"
        }
        (true, ..) => {
            "\
Each new log that root began here with the permit `new-log` explains one of these losses and no more. For the others,
look for the old log in the backups.
"
        }
    };
    format!("{what}{seen}{why}")
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use vilicus_core::host_cli::{AuditAdminReply, AuditAdminRequest, SecretText, UtcMillis};

    use super::super::status::Observed;
    use super::*;

    /// An operator who gives one answer, and a Core that gives those of the test in order. What each was told is kept.
    struct Scripted {
        confirms: bool,
        answers: Vec<AdminReply>,
        asked: Vec<AdminRequest>,
        said: String,
        /// Standard output takes nothing.
        is_full: bool,
    }

    impl Scripted {
        fn new(confirms: bool, answers: impl IntoIterator<Item = AdminReply>) -> Self {
            let mut answers: Vec<_> = answers.into_iter().collect();
            answers.reverse();
            Self {
                confirms,
                answers,
                asked: Vec::new(),
                said: String::new(),
                is_full: false,
            }
        }
    }

    impl Host for Scripted {
        fn say(&mut self, text: &str) -> Result<(), Failure> {
            if self.is_full {
                return Err(Failure::Output(ErrorKind::StorageFull.into()));
            }
            self.said.push_str(text);
            Ok(())
        }

        fn confirm(&mut self, question: &str) -> Result<(), Failure> {
            self.said.push_str(question);
            self.said.push('\n');
            self.confirms.then_some(()).ok_or(Failure::Declined)
        }

        fn answer(&mut self, _: &str) -> Result<String, Failure> {
            panic!("this command confirms and asks nothing else")
        }

        fn hold_finish(&mut self) -> Result<(), Failure> {
            panic!("this command finishes nothing")
        }

        fn restart_gateway(&mut self) -> Result<(), Failure> {
            panic!("this command starts nothing again")
        }

        fn local_time(&mut self, _: UtcMillis) -> String {
            panic!("this command tells no local time")
        }

        fn observe(&mut self) -> Result<Observed, Failure> {
            panic!("this command does not look at the whole instance")
        }

        fn secret(&mut self, _: &str) -> Result<SecretText, Failure> {
            panic!("this command has no use for a secret")
        }

        fn ask(&mut self, request: AdminRequest) -> Result<AdminReply, Failure> {
            self.asked.push(request);
            Ok(self.answers.pop().expect("a question of the script"))
        }

        fn ask_audit_writer(&mut self, _: AuditAdminRequest) -> Result<AuditAdminReply, Failure> {
            panic!("this command does without the audit writer")
        }

        fn ask_with_secret(
            &mut self,
            _: AdminRequest,
            _: &SecretText,
        ) -> Result<AdminReply, Failure> {
            panic!("this command has no secret to send")
        }
    }

    const DONE: AdminReply = AdminReply::AuditLossAcknowledged {
        is_lost_again: false,
    };

    fn at(millis: i64) -> UtcMillis {
        UtcMillis::from_millis(millis).expect("in range")
    }

    fn lost_end(times: u64) -> AuditLoss {
        AuditLoss {
            mark: 77,
            is_replaced: false,
            entries_before: Some(4_321),
            entries_now: 1_234,
            times,
            first_seen_at: at(1_000),
            last_seen_at: at(2_000),
        }
    }

    fn replaced_log(times: u64) -> AuditLoss {
        AuditLoss {
            mark: 88,
            is_replaced: true,
            entries_before: Some(98_765),
            entries_now: 0,
            ..lost_end(times)
        }
    }

    fn state(times: u64) -> AdminReply {
        AdminReply::AuditLossState {
            losses: vec![lost_end(times)],
            not_as_sent: None,
        }
    }

    /// Both counts and the times come before the question, and the loss shown is the one acknowledged.
    #[test]
    fn the_operator_sees_the_loss_that_is_acknowledged() {
        for times in [1, 3] {
            let mut host = Scripted::new(true, [state(times), DONE]);
            acknowledge(&mut host).expect("done");
            let acknowledged = AdminRequest::AuditLossAcknowledge { marks: vec![77] };
            assert_eq!(host.asked, [AdminRequest::AuditLossState, acknowledged]);
            let (before, after) = host
                .said
                .split_once("Acknowledge this loss?")
                .expect("it asked");
            for shown in ["4321\n", "1234\n", &at(1_000).to_string()] {
                assert!(before.contains(shown), "{before}");
            }
            let is_repeated = times > 1;
            for shown in ["3 losses", &at(2_000).to_string()] {
                assert_eq!(before.contains(shown), is_repeated, "{before}");
            }
            assert!(after.contains("Acknowledged."), "{after}");
            assert!(host.said.chars().all(|c| c == '\n' || !c.is_control()));
        }
    }

    /// A new log that root began is the expected case, and the text says so; of a log that grew nothing is counted.
    #[test]
    fn each_kind_of_loss_has_its_own_words() {
        let words = |is_replaced, entries_before| {
            shown(&[AuditLoss {
                is_replaced,
                entries_before,
                entries_now: 50,
                ..lost_end(1)
            }])
        };
        let replaced = words(true, Some(4_321));
        for part in [
            "Another audit log",
            "4321\n",
            "`new-log`, this is what to expect",
        ] {
            assert!(replaced.contains(part), "{replaced}");
        }
        assert!(!replaced.contains("Entries it had"), "{replaced}");
        assert!(words(true, None).contains("not known\n"));
        for (before, is_grown) in [(51, false), (50, true), (40, true)] {
            let text = words(false, Some(before));
            assert_eq!(
                text.contains("it is not known how many"),
                is_grown,
                "{text}"
            );
            assert!(!text.contains("new-log"), "{text}");
        }
    }

    /// The review of D178, R3-1: a cut end is shown beside a log that root replaced, with one question for both, and
    /// "nothing is wrong" is said of one replaced log alone.
    #[test]
    fn a_cut_end_is_not_hidden_behind_a_new_log() {
        const EXPECTED: &str = "nothing is wrong";
        assert!(shown(&[replaced_log(1)]).contains(EXPECTED));
        for losses in [
            vec![lost_end(1)],
            vec![replaced_log(2)],
            vec![lost_end(1), replaced_log(1)],
            vec![lost_end(1), replaced_log(2)],
        ] {
            let text = shown(&losses);
            assert!(!text.contains(EXPECTED), "{text}");
        }
        let both = AdminReply::AuditLossState {
            losses: vec![lost_end(1), replaced_log(1)],
            not_as_sent: None,
        };
        let mut host = Scripted::new(true, [both, DONE]);
        acknowledge(&mut host).expect("done");
        let marks = vec![77, 88];
        let acknowledged = AdminRequest::AuditLossAcknowledge { marks };
        assert_eq!(host.asked, [AdminRequest::AuditLossState, acknowledged]);
        for part in ["4321\n", "1234\n", "98765\n", "and not the lost end"] {
            assert!(host.said.contains(part), "{}", host.said);
        }
    }

    /// Story 11.6: the operator sees what the comparison found, and acknowledges that alone, beside a loss or without one.
    #[test]
    fn a_difference_with_the_sink_is_acknowledged_by_itself() {
        let difference = SinkDifference {
            log: vilicus_core::host_cli::Id::new_v7(at(1), [7; 10]).expect("an id"),
            sequence: 4_242,
            found_at: at(3_000),
        };
        let known = |losses| AdminReply::AuditLossState {
            losses,
            not_as_sent: Some(difference),
        };
        let done = AdminRequest::AuditSinkAcknowledge { difference };
        let mut host = Scripted::new(true, [known(Vec::new()), AdminReply::AuditSinkAcknowledged]);
        acknowledge(&mut host).expect("done");
        assert_eq!(host.asked, [AdminRequest::AuditLossState, done.clone()]);
        for part in [
            "4242\n",
            &at(3_000).to_string(),
            &difference.log.to_string(),
        ] {
            assert!(host.said.contains(part), "{part}: {}", host.said);
        }

        let answers = [
            known(vec![lost_end(1)]),
            DONE,
            AdminReply::AuditSinkAcknowledged,
        ];
        let mut host = Scripted::new(true, answers);
        acknowledge(&mut host).expect("done");
        let of_loss = AdminRequest::AuditLossAcknowledge { marks: vec![77] };
        assert_eq!(host.asked, [AdminRequest::AuditLossState, of_loss, done]);

        let mut host = Scripted::new(false, [known(Vec::new())]);
        assert!(matches!(acknowledge(&mut host), Err(Failure::Declined)));
        assert_eq!(host.asked, [AdminRequest::AuditLossState]);
    }

    #[test]
    fn a_loss_since_the_question_is_said() {
        let again = AdminReply::AuditLossAcknowledged {
            is_lost_again: true,
        };
        let mut host = Scripted::new(true, [state(1), again]);
        acknowledge(&mut host).expect("done");
        assert!(host.said.contains("lost entries again"), "{}", host.said);
    }

    #[test]
    fn nothing_is_acknowledged_without_the_operator() {
        let mut host = Scripted::new(false, [state(1)]);
        assert!(matches!(acknowledge(&mut host), Err(Failure::Declined)));
        assert_eq!(host.asked, [AdminRequest::AuditLossState]);
    }

    #[test]
    fn without_a_loss_the_operator_is_not_asked() {
        let nothing = AdminReply::AuditLossState {
            losses: Vec::new(),
            not_as_sent: None,
        };
        let mut host = Scripted::new(true, [nothing]);
        assert!(matches!(acknowledge(&mut host), Err(Failure::Nothing(_))));
        assert_eq!(host.asked, [AdminRequest::AuditLossState]);
        assert!(host.said.is_empty());
    }

    #[test]
    fn a_result_that_cannot_be_written_does_not_hide_the_acknowledgement() {
        let mut host = Scripted::new(true, [state(1), DONE]);
        host.is_full = true;
        let said = acknowledge(&mut host).expect_err("it is full").to_string();
        assert!(
            said.starts_with("the loss was acknowledged, but the result"),
            "{said}"
        );
    }

    #[test]
    fn an_answer_to_another_question_is_not_taken() {
        for answers in [vec![AdminReply::AuditCheckKept], vec![state(1), state(1)]] {
            let mut host = Scripted::new(true, answers);
            let failure = acknowledge(&mut host).expect_err("another answer");
            assert!(matches!(failure, Failure::OtherAnswer(Server::Core)));
        }
    }
}
