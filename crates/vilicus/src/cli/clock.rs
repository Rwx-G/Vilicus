//! `vilicus clock acknowledge` (AD-30, D165): the way out of a suspension of the security delays when no
//! adult can sign in.

use vilicus_core::host_cli::{
    AdminReply, AdminRequest, ClockState, DeadlineKind, PendingDelay, Server, Suspension,
    SuspensionCause,
};

use super::HostCommand;
use super::host::{Failure, Host};

pub(crate) const ACKNOWLEDGE: HostCommand = HostCommand {
    noun: "clock",
    verb: Some("acknowledge"),
    summary: "end the suspension of the security delays, once the clock of this host is right",
    run: acknowledge,
};

fn acknowledge(host: &mut dyn Host) -> Result<(), Failure> {
    let AdminReply::ClockState(state) = host.ask(AdminRequest::ClockState)? else {
        return Err(Failure::OtherAnswer(Server::Core));
    };
    let Some(suspension) = state.suspension else {
        return Err(Failure::Nothing(
            "the security delays are not suspended. There is nothing to acknowledge, and nothing was \
             changed.",
        ));
    };
    // On the terminal with the question, wherever standard output goes: nobody confirms what they do not
    // see.
    host.confirm(&(shown(&state, &suspension) + "Acknowledge this suspension?"))?;
    // What was shown alone: another suspension, or a clock that moved again meanwhile, is refused.
    let request = AdminRequest::ClockAcknowledge {
        suspension: suspension.id,
        last_doubt: suspension.last_doubt,
    };
    let AdminReply::ClockAcknowledged { delays } = host.ask(request)? else {
        return Err(Failure::OtherAnswer(Server::Core));
    };
    host.say(&match delays {
        Some(delays) => format!(
            "Acknowledged. Pending security delays, with their new ends at the earliest:\n{}",
            listed(&delays)
        ),
        None => "Acknowledged. The new ends of the security delays could not be read.\n".to_owned(),
    })
    .map_err(|failure| match failure {
        Failure::Output(error) => Failure::OutputAfter("the suspension was acknowledged", error),
        other => other,
    })
}

/// What the operator decides on.
fn shown(state: &ClockState, suspension: &Suspension) -> String {
    let cause = match suspension.cause {
        SuspensionCause::ClockJump => {
            "the clock of this host jumped while the Core ran, or this host slept"
        }
        SuspensionCause::ClockBehind => {
            "at its start, the Core found the clock of this host behind the last time it had seen"
        }
        SuspensionCause::DelayDisagreement => {
            "the clock of this host and the time the Core has run differ widely on a delay"
        }
    };
    format!(
        "\
The security delays are suspended: none of them ends until this is acknowledged.
  Cause: {cause}
  Since, on the clock in doubt: {}
{}  The clock of this host now shows: {}
Pending security delays, with the ends they had:
{}
Check that this clock is right before you go on. Each delay then ends once the Core has run for its whole
duration since it began, no earlier. Every adult is told that the instance admin acknowledged this.
",
        suspension.since,
        moved(suspension),
        state.now,
        listed(&state.delays)
    )
}

/// How the clock moved. How far is said only of what the Core measured.
fn moved(suspension: &Suspension) -> String {
    let Some(before) = suspension.before else {
        return String::new();
    };
    let after = suspension.after;
    if !suspension.is_measured {
        return format!(
            "  Before, it last showed: {before}\n  Then it showed: {after}\n  How far it moved is not known: \
             the Core did not run all of that time.\n"
        );
    }
    let millis = after.as_millis() - before.as_millis();
    if millis.unsigned_abs() < 1000 {
        return format!("  It moved, and was put back. It then showed: {after}\n");
    }
    let direction = if millis < 0 { "back" } else { "forward" };
    let seconds = millis.unsigned_abs() / 1000;
    let [days, hours, minutes] = [seconds / 86_400, seconds / 3_600 % 24, seconds / 60 % 60];
    format!(
        "  It went from: {before}\n  to: {after}\n  That is {direction} by {days} d {hours} h {minutes} min {} s.\n",
        seconds % 60
    )
}

/// One line for each of `delays`.
fn listed(delays: &[PendingDelay]) -> String {
    if delays.is_empty() {
        return "  none\n".to_owned();
    }
    let line = |delay: &PendingDelay| {
        let what = match delay.kind {
            DeadlineKind::AdultVeto => "the time any adult has to veto a change of rights",
            DeadlineKind::AdultVetoCap => {
                "the longest that time goes on for an adult who cannot be reached"
            }
            DeadlineKind::RecoveryWait => "the wait of a recovery",
            DeadlineKind::RecoveryCap => "the longest wait of a recovery",
            DeadlineKind::RequestExpiry => "the life of a request",
            DeadlineKind::UnlockWindow => "an unlock window",
        };
        format!("  {}  {what}\n", delay.ends_at)
    };
    delays.iter().map(line).collect()
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use vilicus_core::host_cli::{AuditAdminReply, AuditAdminRequest, SecretText, UtcMillis};

    use super::super::status::Observed;
    use super::*;

    /// An operator who gives one answer, and a Core that gives those of the test in order. What each was
    /// told is kept.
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

    fn at(millis: i64) -> UtcMillis {
        UtcMillis::from_millis(millis).expect("in range")
    }

    fn delays(first_end: i64) -> Vec<PendingDelay> {
        let kinds = [
            DeadlineKind::AdultVeto,
            DeadlineKind::RecoveryWait,
            DeadlineKind::RecoveryCap,
        ];
        (first_end..)
            .zip(kinds)
            .map(|(end, kind)| PendingDelay {
                kind,
                ends_at: at(end),
            })
            .collect()
    }

    fn suspension(cause: SuspensionCause) -> Suspension {
        Suspension {
            id: 41,
            cause,
            since: at(1_000),
            before: None,
            after: at(1_000),
            is_measured: false,
            last_doubt: 77,
        }
    }

    /// Story 11.9: how far it moved is said of what was measured alone.
    #[test]
    fn the_operator_sees_how_the_clock_moved() {
        let of = |before, after, is_measured| Suspension {
            before,
            after: at(after),
            is_measured,
            ..suspension(SuspensionCause::ClockJump)
        };
        let (early, late) = (1_000, 1_000 + 93_784_000);
        let forward = moved(&of(Some(at(early)), late, true));
        assert!(
            forward.contains("forward by 1 d 2 h 3 min 4 s"),
            "{forward}"
        );
        let back = moved(&of(Some(at(late)), early, true));
        assert!(back.contains("back by 1 d 2 h 3 min 4 s"), "{back}");
        let off = moved(&of(Some(at(late)), early, false));
        for shown in [&forward, &back, &off] {
            assert!(shown.contains(&at(early).to_string()), "{shown}");
            assert!(shown.contains(&at(late).to_string()), "{shown}");
        }
        assert!(
            off.contains("is not known") && !off.contains(" by "),
            "{off}"
        );
        assert_eq!(moved(&of(None, late, false)), "");
        let restored = moved(&of(Some(at(late)), late, true));
        assert!(restored.contains("was put back"), "{restored}");
    }

    fn state(cause: SuspensionCause) -> AdminReply {
        AdminReply::ClockState(ClockState {
            now: at(2_000),
            suspension: Some(suspension(cause)),
            delays: delays(5_000),
        })
    }

    /// Everything is shown before the question, the suspension shown is the one acknowledged, and the new
    /// ends come last.
    #[test]
    fn the_operator_sees_what_is_acknowledged_and_then_the_new_ends() {
        let mut causes = Vec::new();
        for cause in SuspensionCause::ALL {
            let done = AdminReply::ClockAcknowledged {
                delays: Some(delays(9_000)),
            };
            let mut host = Scripted::new(true, [state(*cause), done]);
            acknowledge(&mut host).expect("done");
            let acknowledged = AdminRequest::ClockAcknowledge {
                suspension: 41,
                last_doubt: 77,
            };
            assert_eq!(host.asked, [AdminRequest::ClockState, acknowledged]);
            let (before, after) = host
                .said
                .split_once("Acknowledge this suspension?")
                .expect("it asked");
            for time in [1_000, 2_000, 5_000, 5_001, 5_002] {
                assert!(before.contains(&at(time).to_string()), "{before}");
            }
            for time in [9_000, 9_001, 9_002] {
                assert!(after.contains(&at(time).to_string()), "{after}");
            }
            assert!(before.contains(&format!("on the clock in doubt: {}", at(1_000))));
            assert!(host.said.chars().all(|c| c == '\n' || !c.is_control()));
            let line = before.lines().find(|line| line.starts_with("  Cause: "));
            causes.push(line.expect("the cause").to_owned());
        }
        // The clock that Vilicus counts by stands still while the host sleeps.
        assert!(causes.iter().any(|cause| cause.contains("this host slept")));
        causes.dedup();
        assert_eq!(causes.len(), SuspensionCause::ALL.len());
    }

    #[test]
    fn nothing_is_acknowledged_without_the_operator() {
        let mut host = Scripted::new(false, [state(SuspensionCause::ClockJump)]);
        assert!(matches!(acknowledge(&mut host), Err(Failure::Declined)));
        assert_eq!(host.asked, [AdminRequest::ClockState]);
    }

    #[test]
    fn without_a_suspension_the_operator_is_not_asked() {
        let quiet = AdminReply::ClockState(ClockState {
            now: at(0),
            suspension: None,
            delays: delays(5_000),
        });
        let mut host = Scripted::new(true, [quiet]);
        assert!(matches!(acknowledge(&mut host), Err(Failure::Nothing(_))));
        assert_eq!(host.asked, [AdminRequest::ClockState]);
        assert!(host.said.is_empty());
    }

    /// The suspension ended all the same, and the operator must not take it for a failure.
    #[test]
    fn an_end_that_could_not_be_read_is_said() {
        let done = AdminReply::ClockAcknowledged { delays: None };
        let mut host = Scripted::new(true, [state(SuspensionCause::ClockJump), done]);
        acknowledge(&mut host).expect("done");
        assert!(host.said.contains("Acknowledged. The new ends"));
    }

    /// Every adult is told of the change: the operator and a script must not take it for one that failed.
    #[test]
    fn a_result_that_cannot_be_written_does_not_hide_the_change() {
        let done = AdminReply::ClockAcknowledged { delays: None };
        let mut host = Scripted::new(true, [state(SuspensionCause::ClockJump), done]);
        host.is_full = true;
        let said = acknowledge(&mut host).expect_err("it is full").to_string();
        assert!(
            said.starts_with(
                "the suspension was acknowledged, but the result could not be written: "
            ),
            "{said}"
        );
    }

    #[test]
    fn an_answer_to_another_question_is_not_taken() {
        let done = || AdminReply::ClockAcknowledged { delays: None };
        let mut host = Scripted::new(true, [done()]);
        assert!(matches!(
            acknowledge(&mut host),
            Err(Failure::OtherAnswer(_))
        ));
        let jump = SuspensionCause::ClockJump;
        let mut host = Scripted::new(true, [state(jump), state(jump)]);
        assert!(matches!(
            acknowledge(&mut host),
            Err(Failure::OtherAnswer(_))
        ));
    }
}
