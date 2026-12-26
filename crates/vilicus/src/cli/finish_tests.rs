//! Story 8.4, AC5, AC10, AC11: what the operator is asked and told, in which order, and what a cut leaves.

use std::io::ErrorKind;

use vilicus_core::host_cli::{
    AuditAdminReply, AuditAdminRequest, ClientError, ErrorCode, MessageKey, PasskeyStatus,
    PromptError, RetryClass, SecretText,
};

use super::*;

const CODE: &str = "A0000-11111-22222-33333-44444-55555";

/// What happens on the host, in order.
#[derive(Debug, PartialEq)]
enum Seen {
    Asked(AdminRequest),
    Held,
    Restarted,
    /// On the terminal.
    Question(String),
    /// On standard output.
    Said(String),
}

struct Scripted {
    replies: Vec<Result<AdminReply, Failure>>,
    /// What is typed; `None` for the end of the input.
    typed: Vec<Option<&'static str>>,
    seen: Vec<Seen>,
    is_held: bool,
    is_full: bool,
}

impl Scripted {
    fn new<const N: usize>(
        typed: &[Option<&'static str>],
        replies: [Result<AdminReply, Failure>; N],
    ) -> Self {
        Self {
            replies: replies.into_iter().rev().collect(),
            typed: typed.iter().rev().copied().collect(),
            seen: Vec::new(),
            is_held: false,
            is_full: false,
        }
    }

    fn asked(&self) -> Vec<&AdminRequest> {
        let mut asked = Vec::new();
        for seen in &self.seen {
            if let Seen::Asked(request) = seen {
                asked.push(request);
            }
        }
        asked
    }

    fn has_restarted(&self) -> bool {
        self.seen.contains(&Seen::Restarted)
    }

    fn questions(&self) -> String {
        let question = |seen: &Seen| match seen {
            Seen::Question(text) => Some(text.clone()),
            _ => None,
        };
        self.seen.iter().filter_map(question).collect()
    }

    fn said(&self) -> String {
        let said = |seen: &Seen| match seen {
            Seen::Said(text) => Some(text.clone()),
            _ => None,
        };
        self.seen.iter().filter_map(said).collect()
    }
}

impl Host for Scripted {
    fn say(&mut self, text: &str) -> Result<(), Failure> {
        if self.is_full {
            return Err(Failure::Output(ErrorKind::StorageFull.into()));
        }
        self.seen.push(Seen::Said(text.to_owned()));
        Ok(())
    }

    fn confirm(&mut self, question: &str) -> Result<(), Failure> {
        (self.answer(question)? == "yes")
            .then_some(())
            .ok_or(Failure::Declined)
    }

    fn answer(&mut self, question: &str) -> Result<String, Failure> {
        self.seen.push(Seen::Question(question.to_owned()));
        let typed = self.typed.pop().expect("a line of the script");
        typed
            .map(str::to_owned)
            .ok_or(Failure::Prompt(PromptError::Closed))
    }

    fn secret(&mut self, _: &str) -> Result<SecretText, Failure> {
        panic!("this command shows a secret, and asks for none")
    }

    fn ask(&mut self, request: AdminRequest) -> Result<AdminReply, Failure> {
        self.seen.push(Seen::Asked(request));
        self.replies.pop().expect("a question of the script")
    }

    fn ask_audit_writer(&mut self, _: AuditAdminRequest) -> Result<AuditAdminReply, Failure> {
        panic!("this command does without the audit writer")
    }

    fn ask_with_secret(&mut self, _: AdminRequest, _: &SecretText) -> Result<AdminReply, Failure> {
        panic!("this command has no secret to send")
    }

    fn hold_finish(&mut self) -> Result<(), Failure> {
        if self.is_held {
            return Err(Failure::Nothing("another one runs."));
        }
        self.seen.push(Seen::Held);
        Ok(())
    }

    fn restart_gateway(&mut self) -> Result<(), Failure> {
        self.seen.push(Seen::Restarted);
        Ok(())
    }

    fn local_time(&mut self, at: UtcMillis) -> String {
        format!("<{}>", at.as_millis())
    }
}

fn at(millis: i64) -> UtcMillis {
    UtcMillis::from_millis(millis).expect("in range")
}

fn administrator(open: Option<OpenStep>) -> AdministratorStatus {
    AdministratorStatus {
        made_at: at(1_000),
        now: at(1_000 + 3 * 60 * 60 * 1000),
        name: InstanceName::new("home.example.org"),
        open,
        passkeys: vec![PasskeyStatus {
            registered_at: at(1_000),
            signed_in_at: None,
        }],
    }
}

fn is_open() -> Result<AdminReply, Failure> {
    status_of(administrator(Some(OpenStep::RecoveryCode)))
}

fn status_of(administrator: AdministratorStatus) -> Result<AdminReply, Failure> {
    Ok(AdminReply::Status(SetupStatus::Done(administrator)))
}

fn code() -> Result<AdminReply, Failure> {
    Ok(AdminReply::AdminCode(ShownSecret {
        secret: CODE.to_owned(),
        groups: vec![2, 4, 5],
    }))
}

fn refused(code: &'static str) -> Result<AdminReply, Failure> {
    let refused = ClientError {
        code: ErrorCode::from_static(code),
        message_key: MessageKey::from_static("error.test"),
        retry_class: RetryClass::NotRetryable,
    };
    Err(Failure::Asked(Server::Core, AskError::Refused(refused)))
}

fn number(number: &str) -> AdminRequest {
    AdminRequest::FinishNumber {
        number: number.to_owned(),
    }
}

fn typed_back(groups: [&str; 3]) -> AdminRequest {
    AdminRequest::FinishCopied {
        groups: RetypedGroups {
            groups: groups.map(str::to_owned).to_vec(),
        },
    }
}

/// AC5 and AC11: the Gateway is started again before anything of the Core, the number comes before the code, and the
/// code is on the terminal alone.
#[test]
fn the_operator_signs_in_again_and_then_has_the_code() {
    let mut host = Scripted::new(
        &[
            Some("yes"),
            Some("004 217"),
            Some(""),
            Some("11111"),
            Some("33333"),
            Some("44444"),
        ],
        [
            is_open(),
            Ok(AdminReply::FinishBegun),
            code(),
            Ok(AdminReply::AdminCodeKept),
        ],
    );
    finish(&mut host).expect("finished");
    assert_eq!(
        host.asked(),
        [
            &AdminRequest::Status,
            &AdminRequest::FinishBegin,
            &number("004217"),
            &typed_back(["11111", "33333", "44444"]),
        ]
    );
    let place = |what: &dyn Fn(&Seen) -> bool| host.seen.iter().position(what).expect("seen");
    let held = place(&|seen| *seen == Seen::Held);
    let restarted = place(&|seen| *seen == Seen::Restarted);
    let begun = place(&|seen| *seen == Seen::Asked(AdminRequest::FinishBegin));
    let shown = place(&|seen| matches!(seen, Seen::Question(text) if text.contains(CODE)));
    assert!(held < restarted && restarted < begun && begun < shown);
    assert!(!host.said().contains(CODE));
    assert!(host.said().contains("clear"), "{}", host.said());
    let questions = host.questions();
    assert!(
        questions.contains("https://home.example.org/"),
        "{questions}"
    );
    assert!(
        questions.contains("registered <1000>, never used"),
        "{questions}"
    );
}

/// A number that no browser shows, and none at all: no code, and what to do.
#[test]
fn an_operator_who_cannot_sign_in_is_told_what_that_means() {
    let theirs = || {
        let mut administrator = administrator(Some(OpenStep::RecoveryCode));
        administrator.passkeys[0].signed_in_at = Some(at(9_000));
        status_of(administrator)
    };
    let other = || refused("admin.other_number");
    let mut without = Scripted::new(
        &[Some("yes"), Some("")],
        [is_open(), Ok(AdminReply::FinishBegun), theirs()],
    );
    let wrong = [Some("yes"), Some("1"), Some("2"), Some("3")];
    let begun = Ok(AdminReply::FinishBegun);
    let mut with_others = Scripted::new(
        &wrong,
        [is_open(), begun, other(), other(), other(), theirs()],
    );
    for host in [&mut without, &mut with_others] {
        let Err(failure) = finish(host) else {
            panic!("finished")
        };
        let told = failure.to_string();
        for words in [
            "NO CODE WAS MADE",
            "last used to sign in <9000>",
            "sudo apt purge vilicus",
            "HTTPS alone",
        ] {
            assert!(told.contains(words), "no {words} in {told}");
        }
        assert!(!host.questions().contains(CODE));
    }
}

/// A number that was mistyped, and a group: each is asked again.
#[test]
fn what_was_mistyped_is_asked_again() {
    let typed = [
        "yes", "1", "004217", "", "11111", "33333", "4444", "11111", "33333", "44444",
    ];
    let mut host = Scripted::new(
        &typed.map(Some),
        [
            is_open(),
            Ok(AdminReply::FinishBegun),
            refused("admin.other_number"),
            code(),
            refused("admin.code_not_copied"),
            Ok(AdminReply::AdminCodeKept),
        ],
    );
    finish(&mut host).expect("finished");
    assert!(host.questions().contains("correct your paper"));
}

/// Ctrl-C, or the end of the terminal, at each question: nothing is sent after it.
#[test]
fn a_command_that_is_cut_short_sends_nothing_more() {
    let typed = ["yes", "004217", "", "11111", "33333", "44444"].map(Some);
    // The requests that were made before each answer.
    for (cut, requests) in [1, 2, 3, 3, 3, 3].into_iter().enumerate() {
        let mut lines = typed.to_vec();
        lines[cut] = None;
        let mut host = Scripted::new(&lines, [is_open(), Ok(AdminReply::FinishBegun), code()]);
        let ended = finish(&mut host);
        assert!(
            matches!(ended, Err(Failure::Prompt(PromptError::Closed))),
            "{cut}"
        );
        assert_eq!(host.asked().len(), requests, "{cut}");
        assert_eq!(host.has_restarted(), cut > 0, "{cut}");
    }
}

/// Who does not confirm, a second command, and an instance with nothing to finish: the Gateway goes on.
#[test]
fn nothing_is_started_again_without_need() {
    let mut declined = Scripted::new(&[Some("no")], [is_open()]);
    assert!(matches!(finish(&mut declined), Err(Failure::Declined)));
    let mut second = Scripted::new(&[], [is_open()]);
    second.is_held = true;
    assert!(matches!(finish(&mut second), Err(Failure::Nothing(_))));
    let mut hosts = vec![declined, second];
    for open in [
        Some(OpenStep::Destination),
        Some(OpenStep::BackupSecret),
        None,
    ] {
        hosts.push(Scripted::new(&[], [status_of(administrator(open))]));
        let host = hosts.last_mut().expect("one");
        assert!(matches!(finish(host), Err(Failure::Nothing(_))));
    }
    assert!(hosts.iter().all(|host| !host.has_restarted()));
}

/// The code is good, and the last words could not be written: the operator is not left to think that it is not.
#[test]
fn a_code_that_is_good_is_said_to_be() {
    let mut host = Scripted::new(
        &["yes", "004217", "", "11111", "33333", "44444"].map(Some),
        [
            is_open(),
            Ok(AdminReply::FinishBegun),
            code(),
            Ok(AdminReply::AdminCodeKept),
        ],
    );
    host.is_full = true;
    let told = finish(&mut host).expect_err("it is full").to_string();
    assert!(
        told.starts_with("the admin recovery code is good from now on, but"),
        "{told}"
    );
}

/// Whoever has a paper knows whether it is good, whatever the last answer was.
#[test]
fn the_last_answer_says_whether_the_paper_is_good() {
    let run = |last: Result<AdminReply, Failure>| {
        let mut host = Scripted::new(
            &["yes", "004217", "", "11111", "33333", "44444"].map(Some),
            [is_open(), Ok(AdminReply::FinishBegun), code(), last],
        );
        let ended = finish(&mut host);
        let failed = ended.err().map(|failure| failure.to_string());
        (failed.expect("it is said"), host.said())
    };
    for late in ["admin.done_unrecorded", "admin.done_conflict"] {
        let (failed, said) = run(refused(late));
        assert!(
            said.starts_with("The admin recovery code is good"),
            "{said}"
        );
        assert!(said.contains("clear"), "{said}");
        assert!(!failed.contains("PAPER"), "{failed}");
    }
    for void in [
        "admin.core_db_failed",
        "admin.not_recorded",
        "admin.finish_not_begun",
    ] {
        let (failed, said) = run(refused(void));
        let words = "THE CODE ON YOUR PAPER OPENS NOTHING";
        assert!(failed.starts_with(words), "{void}: {failed}");
        assert_eq!(said, "", "{void}");
    }
    let away = Err(Failure::Asked(
        Server::Core,
        AskError::Path(ErrorKind::NotFound.into()),
    ));
    for unknown in [away, Ok(AdminReply::FinishBegun), refused("core.no_answer")] {
        let (failed, said) = run(unknown);
        assert!(failed.starts_with("IT IS NOT KNOWN"), "{failed}");
        assert_eq!(said, "");
    }
}

/// AC10: an instance that lost its administrator is not called set up, and root is told what that means.
#[test]
fn an_instance_without_its_administrator_says_what_to_do() {
    let mut host = Scripted::new(&[], [Ok(AdminReply::Status(SetupStatus::Closed))]);
    let told = finish(&mut host).expect_err("there is none").to_string();
    for words in ["NO ADMINISTRATOR", "core.db", "sudo apt purge vilicus"] {
        assert!(told.contains(words), "no {words} in {told}");
    }
    assert!(!host.has_restarted());
}

/// AC10 and AC11: `vilicus status` never calls an instance set up that is not, says for how long, and with what to go on.
#[test]
fn the_status_names_the_open_step() {
    for (open, next) in [
        (OpenStep::RecoveryCode, "sudo vilicus bootstrap finish"),
        (OpenStep::Destination, "https://home.example.org/"),
        (OpenStep::BackupSecret, "https://home.example.org/"),
    ] {
        let mut host = Scripted::new(&[], []);
        let said = status(&mut host, &administrator(Some(open)));
        assert!(
            said.starts_with("THE SETUP OF THIS INSTANCE IS NOT FINISHED"),
            "{said}"
        );
        for words in ["for 3 hours", "Passkeys of the administrator: 1", next] {
            assert!(said.contains(words), "no {words} in {said}");
        }
        let has_purge = said.contains("sudo apt purge vilicus");
        assert_eq!(has_purge, open == OpenStep::RecoveryCode, "{said}");
        // Who has the code learns here what it does for a lost passkey.
        let has_lost = said.contains("If you lost that passkey");
        assert_eq!(has_lost, open != OpenStep::RecoveryCode, "{said}");
    }
    let mut host = Scripted::new(&[], []);
    let said = status(&mut host, &administrator(None));
    assert!(said.starts_with("This instance is set up.\n"), "{said}");
    assert!(said.contains("registered <1000>"), "{said}");
    assert!(said.contains("If you lost that passkey"), "{said}");
    assert_eq!(FINISH_COMMAND, format!("vilicus {FINISH}"));
}

#[test]
fn a_time_is_told_in_its_largest_unit() {
    let minute = 60_000;
    for (millis, told) in [
        (-minute, "less than a minute"),
        (minute - 1, "less than a minute"),
        (minute, "1 minute"),
        (59 * minute, "59 minutes"),
        (60 * minute, "1 hour"),
        (47 * 60 * minute, "1 day"),
        (72 * 60 * minute, "3 days"),
    ] {
        assert_eq!(time_since(at(minute), at(minute + millis)), told);
    }
}
