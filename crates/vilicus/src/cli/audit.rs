//! `vilicus audit verify` and `vilicus audit compare` (PRD FR-31, D174): has the audit writer check the whole
//! chain of the audit log, which it alone has the key for, and the Core keep the result.
//!
//! The CLI reads no log and holds no key. It asks for one step after the other, so that none is long, and
//! shows nothing of what an entry says.

use vilicus_core::host_cli::{
    AUDIT_HASH_LEN, AUDIT_SEQUENCE_MAX, AdminReply, AdminRequest, AskError, AuditAdminReply,
    AuditAdminRequest, AuditCheckStep, AuditFinding, AuditHash, AuditPosition, Id, Server,
};

use super::HostCommand;
use super::host::{Failure, Host, NOT_ROOT};

pub(crate) const VERIFY: HostCommand = HostCommand {
    noun: "audit",
    verb: Some("verify"),
    summary: "check the hash chain of the whole audit log",
    run: verify,
};

pub(crate) const COMPARE: HostCommand = HostCommand {
    noun: "audit",
    verb: Some("compare"),
    summary: "the same, and that the log still has an entry count and a head hash noted before",
    run: compare,
};

fn verify(host: &mut dyn Host) -> Result<(), Failure> {
    let found = found(host, None);
    conclude(host, None, found)
}

fn compare(host: &mut dyn Host) -> Result<(), Failure> {
    if let Err(unasked) = is_there(host) {
        return conclude(host, None, Err(unasked));
    }
    let sequence = host.answer("The entry count that was noted: ")?;
    let hash = host.answer("The head hash that was noted with it: ")?;
    let sequence = sequence.parse().ok();
    let sequence = sequence.filter(|sequence| *sequence <= AUDIT_SEQUENCE_MAX);
    let (Some(sequence), Some(hash)) = (sequence, hash_of(&hash)) else {
        return Err(Failure::Nothing(
            "that is no entry count and head hash, as `vilicus audit verify` shows them. Nothing was checked.",
        ));
    };
    let noted = Some(AuditPosition { sequence, hash });
    let found = found(host, noted);
    conclude(host, noted, found)
}

/// Whether the audit writer can be asked: nobody types a note for one that will not be. What it answers now is of no
/// use: a log that does not open is checked too.
pub(super) fn is_there(host: &mut dyn Host) -> Result<(), Failure> {
    match host.ask_audit_writer(AuditAdminRequest::Status) {
        Ok(_) | Err(Failure::Asked(_, AskError::Refused(_))) => Ok(()),
        Err(unasked) => Err(unasked),
    }
}

/// Shows what was found and tells the Core.
pub(super) fn conclude(
    host: &mut dyn Host,
    noted: Option<AuditPosition>,
    found: Result<AuditFinding, Failure>,
) -> Result<(), Failure> {
    // Whoever may not ask the audit writer may not tell the Core either.
    if let Err(refused) = &found
        && refused.status() == NOT_ROOT
    {
        return found.map(drop);
    }
    let shown = match &found {
        Ok(AuditFinding::Whole { log, head }) => host.say(&whole(log, head, noted.as_ref())),
        _ => Ok(()),
    };
    let kept = keep(host, found.as_ref().ok().copied());
    match (found, kept) {
        (Ok(AuditFinding::Broken { sequence, flaw }), kept) => Err(Failure::Broken {
            sequence,
            flaw,
            unkept: kept.err().map(Box::new),
        }),
        (Ok(AuditFinding::NotAsNoted { head, .. }), kept) => match noted {
            Some(noted) => Err(Failure::NotAsNoted {
                noted: noted.sequence,
                head: head.sequence,
                unkept: kept.err().map(Box::new),
            }),
            None => Err(Failure::OtherAnswer(Server::AuditWriter)),
        },
        (Ok(AuditFinding::Whole { .. }), Ok(())) => shown,
        (Ok(AuditFinding::Whole { .. }), Err(unkept)) => Err(Failure::NotKept(
            shown.err().map(Box::new),
            Box::new(unkept),
        )),
        (Err(why), Ok(())) => Err(why),
        (Err(why), Err(unkept)) => Err(Failure::NotKept(Some(Box::new(why)), Box::new(unkept))),
    }
}

/// Has the Core keep what was found.
pub(super) fn keep(host: &mut dyn Host, finding: Option<AuditFinding>) -> Result<(), Failure> {
    kept(host, AdminRequest::AuditChecked { finding })
}

/// Has the Core keep `result`, a request that tells one.
pub(super) fn kept(host: &mut dyn Host, result: AdminRequest) -> Result<(), Failure> {
    match host.ask(result)? {
        AdminReply::AuditCheckKept => Ok(()),
        _ => Err(Failure::OtherAnswer(Server::Core)),
    }
}

/// Has the audit writer check the chain, one step after the other.
pub(super) fn found(
    host: &mut dyn Host,
    noted: Option<AuditPosition>,
) -> Result<AuditFinding, Failure> {
    let mut after: Option<AuditPosition> = None;
    loop {
        let step = AuditCheckStep { after, noted };
        match host.ask_audit_writer(AuditAdminRequest::Check(step))? {
            AuditAdminReply::Found(finding) => return Ok(finding),
            // Each step goes further, so that this ends.
            AuditAdminReply::CheckedTo(place)
                if after.is_none_or(|after| place.sequence > after.sequence) =>
            {
                // The result says as much, and is what must be shown.
                let _ = host.say(&format!("The entries up to {} hold.\n", place.sequence));
                after = Some(place);
            }
            _ => return Err(Failure::OtherAnswer(Server::AuditWriter)),
        }
    }
}

fn whole(log: &Id, head: &AuditPosition, noted: Option<&AuditPosition>) -> String {
    let compared = match noted {
        Some(noted) => format!("It still has entry {} as it was noted.\n", noted.sequence),
        None => String::new(),
    };
    format!(
        "\
The chain of the audit log is whole.
  Log:         {log}
  Entry count: {}
  Head hash:   {}
{compared}Entries added meanwhile are not in this count, nor is the one of this command.
This does not show that the end of the log was cut, or an older copy put back, while the audit writer was
stopped. Note the count and the hash away from this host: `vilicus audit compare` asks for them, and checks
that the log still has that entry.
",
        head.sequence,
        hex(&head.hash)
    )
}

fn hex(hash: &AuditHash) -> String {
    hash.0.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The hash that [`hex`] wrote as `text`.
fn hash_of(text: &str) -> Option<AuditHash> {
    let digits: Option<Vec<u8>> = text
        .chars()
        .map(|digit| {
            digit
                .to_digit(16)
                .and_then(|digit| u8::try_from(digit).ok())
        })
        .collect();
    let digits = digits.filter(|digits| digits.len() == 2 * AUDIT_HASH_LEN)?;
    let bytes: Vec<u8> = digits.chunks(2).map(|two| two[0] << 4 | two[1]).collect();
    bytes.try_into().ok().map(AuditHash)
}

#[cfg(test)]
mod tests {
    use std::io;

    use vilicus_core::host_cli::{AuditFlaw, SecretText, UtcMillis};

    use super::super::status::Observed;
    use super::*;

    /// An operator, an audit writer and a Core that answer as the test says, in order.
    #[derive(Default)]
    struct Scripted {
        typed: Vec<String>,
        writer: Vec<Result<AuditAdminReply, Failure>>,
        core: Option<Failure>,
        /// Why the audit writer does not say which log it has.
        status: Option<Failure>,
        /// The Core answers another question.
        is_confused: bool,
        steps: Vec<AuditCheckStep>,
        told: Vec<Option<AuditFinding>>,
        said: String,
        /// Standard output takes nothing.
        is_full: bool,
    }

    impl Scripted {
        fn new(writer: impl IntoIterator<Item = Result<AuditAdminReply, Failure>>) -> Self {
            let mut writer: Vec<_> = writer.into_iter().collect();
            writer.reverse();
            Self {
                writer,
                ..Self::default()
            }
        }

        fn finding(finding: AuditFinding) -> Self {
            Self::new([Ok(AuditAdminReply::Found(finding))])
        }
    }

    impl Host for Scripted {
        fn say(&mut self, text: &str) -> Result<(), Failure> {
            if self.is_full {
                return Err(Failure::Output(io::ErrorKind::StorageFull.into()));
            }
            self.said.push_str(text);
            Ok(())
        }

        fn confirm(&mut self, _: &str) -> Result<(), Failure> {
            panic!("these commands ask for no confirmation")
        }

        fn answer(&mut self, _: &str) -> Result<String, Failure> {
            Ok(self.typed.pop().expect("a line of the script"))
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
            panic!("these commands have no use for a secret")
        }

        fn ask(&mut self, request: AdminRequest) -> Result<AdminReply, Failure> {
            let AdminRequest::AuditChecked { finding } = request else {
                panic!("{request:?}")
            };
            self.told.push(finding);
            match self.core.take() {
                Some(failure) => Err(failure),
                None if self.is_confused => Ok(AdminReply::ClockAcknowledged { delays: None }),
                None => Ok(AdminReply::AuditCheckKept),
            }
        }

        fn ask_audit_writer(
            &mut self,
            request: AuditAdminRequest,
        ) -> Result<AuditAdminReply, Failure> {
            let AuditAdminRequest::Check(step) = request else {
                assert!(!self.typed.is_empty(), "asked before the note");
                return match self.status.take() {
                    Some(failure) => Err(failure),
                    // What it says is not looked at.
                    None => Ok(AuditAdminReply::CheckedTo(place(0))),
                };
            };
            self.steps.push(step);
            self.writer.pop().expect("a step of the script")
        }

        fn ask_with_secret(
            &mut self,
            _: AdminRequest,
            _: &SecretText,
        ) -> Result<AdminReply, Failure> {
            panic!("these commands have no secret to send")
        }
    }

    fn log() -> Id {
        Id::new_v7(UtcMillis::UNIX_EPOCH, [5; 10]).expect("an id")
    }

    fn place(sequence: u64) -> AuditPosition {
        let hash = AuditHash([0xa7; AUDIT_HASH_LEN]);
        AuditPosition { sequence, hash }
    }

    fn is_whole(sequence: u64) -> AuditFinding {
        AuditFinding::Whole {
            log: log(),
            head: place(sequence),
        }
    }

    fn not_running(server: Server) -> Failure {
        Failure::Asked(
            server,
            AskError::NobodyListens(io::ErrorKind::ConnectionRefused.into()),
        )
    }

    /// AC1: the count and the head hash, and what the result does not show.
    #[test]
    fn a_whole_chain_is_shown_with_its_count_and_its_head() {
        let mut host = Scripted::finding(is_whole(41));
        verify(&mut host).expect("whole");
        let hash = "a7".repeat(AUDIT_HASH_LEN);
        for shown in [&log().to_string(), "Entry count: 41\n", &hash] {
            assert!(host.said.contains(shown), "{}", host.said);
        }
        assert!(
            host.said
                .contains("does not show that the end of the log was cut, or an older copy")
        );
        assert!(!host.said.contains("as it was noted"));
        assert_eq!(host.told, [Some(is_whole(41))]);
        assert_eq!(host.steps, [AuditCheckStep::default()]);
    }

    /// AC2, AC3: the entry, why, and a status of its own, whether the Core has it or not.
    #[test]
    fn a_broken_chain_ends_with_its_own_status() {
        let mut reasons = Vec::new();
        for flaw in AuditFlaw::ALL {
            for core in [None, Some(not_running(Server::Core))] {
                let is_kept = core.is_none();
                let finding = AuditFinding::Broken {
                    sequence: 17,
                    flaw: *flaw,
                };
                let mut host = Scripted::finding(finding);
                host.core = core;
                let failure = verify(&mut host).expect_err("broken");
                assert_eq!(failure.status(), 3);
                let said = failure.to_string();
                assert!(said.contains("BROKEN at entry 17: "), "{said}");
                assert_eq!(
                    said.contains("What became of this result"),
                    !is_kept,
                    "{said}"
                );
                assert!(host.said.is_empty(), "{}", host.said);
                assert_eq!(host.told, [Some(finding)]);
                reasons.push(said);
            }
        }
        reasons.sort();
        reasons.dedup();
        assert_eq!(reasons.len(), 2 * AuditFlaw::ALL.len());
    }

    /// The chain holds and is not the one of the note: that may be a slip of whoever typed it, which is said
    /// first. The Core is told, and has it apart from a break.
    #[test]
    fn a_note_that_does_not_match_is_said_as_one() {
        for (noted, what) in [
            (120, "it ends before entry 120."),
            (40, "entry 40 has another hash."),
            (41, "entry 41 has another hash."),
        ] {
            for core in [None, Some(not_running(Server::Core))] {
                let is_kept = core.is_none();
                let finding = AuditFinding::NotAsNoted {
                    log: log(),
                    head: place(41),
                };
                let mut host = Scripted::finding(finding);
                host.core = core;
                host.typed = vec!["a7".repeat(AUDIT_HASH_LEN), noted.to_string()];
                let failure = compare(&mut host).expect_err("another log");
                assert_eq!(failure.status(), 3);
                let said = failure.to_string();
                for part in [what, "whole up to entry 41", "whether the note was typed"] {
                    assert!(said.contains(part), "{said}");
                }
                assert!(!said.contains("BROKEN"), "{said}");
                assert_eq!(said.contains("What became of this result"), !is_kept);
                assert_eq!(host.told, [Some(finding)]);
            }
        }
    }

    /// The Core is told of a check that could not be made, and it is no broken chain.
    #[test]
    fn a_check_that_could_not_run_is_no_broken_chain() {
        for core in [None, Some(not_running(Server::Core))] {
            let is_kept = core.is_none();
            let mut host = Scripted::new([
                Ok(AuditAdminReply::CheckedTo(place(9))),
                Err(not_running(Server::AuditWriter)),
            ]);
            host.core = core;
            let failure = verify(&mut host).expect_err("not checked");
            assert_eq!(failure.status(), 1);
            let said = failure.to_string();
            assert!(said.contains("the audit writer does not run"), "{said}");
            assert_eq!(
                said.contains("What became of this result"),
                !is_kept,
                "{said}"
            );
            assert!(!host.said.contains("whole"));
            assert_eq!(host.told, [None]);
        }
    }

    fn denied(server: Server) -> Failure {
        Failure::Asked(
            server,
            AskError::Path(io::ErrorKind::PermissionDenied.into()),
        )
    }

    /// Whoever is not root: a status of its own whoever refuses, and nobody else is asked.
    #[test]
    fn a_refused_caller_has_its_own_status() {
        for server in [Server::Core, Server::AuditWriter] {
            assert_eq!(denied(server).status(), 4);
        }
        let mut host = Scripted::new([Err(denied(Server::AuditWriter))]);
        let failure = verify(&mut host).expect_err("refused");
        assert_eq!(failure.status(), 4);
        assert!(failure.to_string().contains("Only root"));
        assert!(host.told.is_empty() && host.said.is_empty());

        // The writer does not run, and its directory is gone with it: the Core refuses.
        let mut host = Scripted::new([Err(not_running(Server::AuditWriter))]);
        host.core = Some(denied(Server::Core));
        let failure = verify(&mut host).expect_err("refused");
        assert_eq!(failure.status(), 4);
        assert!(failure.to_string().contains("Only root"));
    }

    /// No note is asked for that will not be compared.
    #[test]
    fn a_comparison_that_cannot_be_made_asks_for_no_note() {
        for (why, status) in [
            (denied(Server::AuditWriter), 4),
            (not_running(Server::AuditWriter), 1),
        ] {
            let mut host = Scripted::new([]);
            host.typed = vec!["never asked for".to_owned()];
            host.status = Some(why);
            let failure = compare(&mut host).expect_err("not made");
            assert_eq!(failure.status(), status);
            assert_eq!(host.typed.len(), 1);
        }
    }

    /// The result is shown, and the status says that the Core may not have it.
    #[test]
    fn a_result_the_core_does_not_have_is_said() {
        let mut absent = Scripted::finding(is_whole(3));
        absent.core = Some(not_running(Server::Core));
        let mut confused = Scripted::finding(is_whole(3));
        confused.is_confused = true;
        for mut host in [absent, confused] {
            let failure = verify(&mut host).expect_err("not kept");
            assert_eq!(failure.status(), 1);
            let said = failure.to_string();
            assert!(
                said.starts_with("the chain is as shown. What became of this result"),
                "{said}"
            );
            assert!(host.said.contains("is whole"));
        }
    }

    #[test]
    fn a_result_that_cannot_be_written_is_kept_and_no_success() {
        let mut host = Scripted::finding(is_whole(3));
        host.is_full = true;
        let failure = verify(&mut host).expect_err("not shown");
        assert!(matches!(failure, Failure::Output(_)));
        assert_eq!((failure.status(), host.told), (1, vec![Some(is_whole(3))]));

        // Neither is it kept: both are said.
        let mut host = Scripted::finding(is_whole(3));
        host.is_full = true;
        host.core = Some(not_running(Server::Core));
        let failure = verify(&mut host).expect_err("neither");
        assert_eq!(failure.status(), 1);
        let said = failure.to_string();
        for part in [
            "the result could not be written",
            "What became of this result at the Core",
        ] {
            assert!(said.contains(part), "{said}");
        }
    }

    /// A long log: each step goes on where the last one ended, with the same note, and the operator sees it.
    #[test]
    fn a_long_log_is_checked_step_by_step() {
        let mut host = Scripted::new([
            Ok(AuditAdminReply::CheckedTo(place(100))),
            Ok(AuditAdminReply::CheckedTo(place(200))),
            Ok(AuditAdminReply::Found(is_whole(250))),
        ]);
        host.typed = vec!["A7".repeat(AUDIT_HASH_LEN), "120".to_owned()];
        compare(&mut host).expect("whole");
        let noted = Some(place(120));
        let step = |after| AuditCheckStep { after, noted };
        let steps = [None, Some(place(100)), Some(place(200))].map(step);
        assert_eq!(host.steps, steps);
        assert!(
            host.said
                .starts_with("The entries up to 100 hold.\nThe entries up to 200 hold.\n")
        );
        assert!(
            host.said
                .contains("It still has entry 120 as it was noted.")
        );
    }

    #[test]
    fn a_step_that_goes_no_further_ends_the_check() {
        for second in [100, 99] {
            let mut host = Scripted::new([
                Ok(AuditAdminReply::CheckedTo(place(100))),
                Ok(AuditAdminReply::CheckedTo(place(second))),
            ]);
            let failure = verify(&mut host).expect_err("no answer");
            assert!(matches!(failure, Failure::OtherAnswer(Server::AuditWriter)));
        }
    }

    #[test]
    fn a_note_that_is_none_is_not_compared() {
        let hash = "a7".repeat(AUDIT_HASH_LEN);
        for (count, hash) in [
            ("", hash.as_str()),
            ("-1", &hash),
            ("12 entries", &hash),
            // One more than a log can have.
            ("9223372036854775808", &hash),
            ("12", ""),
            ("12", &hash[1..]),
            ("12", &hash.replace('7', "g")),
            ("12", &format!("{hash}00")),
        ] {
            let mut host = Scripted::new([]);
            host.typed = vec![hash.to_owned(), count.to_owned()];
            let failure = compare(&mut host).expect_err("no note");
            assert!(matches!(failure, Failure::Nothing(_)), "{count} {hash}");
            assert!(host.steps.is_empty() && host.told.is_empty());
        }
    }
}
