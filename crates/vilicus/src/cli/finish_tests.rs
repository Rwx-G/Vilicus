//! Story 8.4, AC5, AC10, AC11: what the operator is asked and told, in which order, and what a cut leaves.

use std::io::ErrorKind;

use vilicus_core::host_cli::{
    AdminTokenStatus, AuditAdminReply, AuditAdminRequest, ClientError, ErrorCode, MessageKey,
    PasskeyStatus, PromptError, RetryClass, SecretText,
};

use super::*;

const CODE: &str = "A0000-11111-22222-33333-44444-55555";

/// What happens on the host, in order.
#[derive(Debug, PartialEq)]
pub(in crate::cli) enum Seen {
    Asked(AdminRequest),
    /// What went with the request before it, and nowhere else.
    Secret(String),
    Held,
    /// It was tried, and failed.
    NotRestarted,
    Restarted,
    /// On the terminal.
    Question(String),
    /// On standard output.
    Said(String),
}

pub(in crate::cli) struct Scripted {
    pub(in crate::cli) replies: Vec<Result<AdminReply, Failure>>,
    /// What is typed; `None` for the end of the input.
    pub(in crate::cli) typed: Vec<Option<&'static str>>,
    pub(in crate::cli) seen: Vec<Seen>,
    pub(in crate::cli) is_held: bool,
    pub(in crate::cli) is_full: bool,
    /// The Gateway does not start.
    pub(in crate::cli) is_gateway_gone: bool,
    /// After the name of the command.
    pub(in crate::cli) words: Vec<std::ffi::OsString>,
    /// How often it starts yet.
    pub(in crate::cli) starts_left: usize,
}

impl Scripted {
    pub(in crate::cli) fn new<const N: usize>(
        typed: &[Option<&'static str>],
        replies: [Result<AdminReply, Failure>; N],
    ) -> Self {
        Self {
            replies: replies.into_iter().rev().collect(),
            typed: typed.iter().rev().copied().collect(),
            seen: Vec::new(),
            is_held: false,
            is_full: false,
            is_gateway_gone: false,
            words: Vec::new(),
            starts_left: usize::MAX,
        }
    }

    pub(in crate::cli) fn asked(&self) -> Vec<&AdminRequest> {
        let mut asked = Vec::new();
        for seen in &self.seen {
            if let Seen::Asked(request) = seen {
                asked.push(request);
            }
        }
        asked
    }

    pub(in crate::cli) fn has_restarted(&self) -> bool {
        self.seen.contains(&Seen::Restarted)
    }

    pub(in crate::cli) fn questions(&self) -> String {
        let question = |seen: &Seen| match seen {
            Seen::Question(text) => Some(text.clone()),
            _ => None,
        };
        self.seen.iter().filter_map(question).collect()
    }

    pub(in crate::cli) fn said(&self) -> String {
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

    fn secret(&mut self, prompt: &str) -> Result<SecretText, Failure> {
        let typed = self.answer(prompt)?;
        let mut incoming = SecretText::incoming(typed.len()).expect("a buffer");
        incoming.space().copy_from_slice(typed.as_bytes());
        incoming.advance(typed.len());
        Ok(incoming.finish().expect("text"))
    }

    fn ask(&mut self, request: AdminRequest) -> Result<AdminReply, Failure> {
        self.seen.push(Seen::Asked(request));
        self.replies.pop().expect("a question of the script")
    }

    fn ask_audit_writer(&mut self, _: AuditAdminRequest) -> Result<AuditAdminReply, Failure> {
        panic!("this command does without the audit writer")
    }

    fn ask_with_secret(
        &mut self,
        request: AdminRequest,
        secret: &SecretText,
    ) -> Result<AdminReply, Failure> {
        let answer = self.ask(request);
        self.seen.push(Seen::Secret(secret.as_ref().to_owned()));
        answer
    }

    fn hold_finish(&mut self) -> Result<(), Failure> {
        if self.is_held {
            return Err(Failure::Nothing("another one runs."));
        }
        self.seen.push(Seen::Held);
        Ok(())
    }

    fn restart_gateway(&mut self) -> Result<(), Failure> {
        self.starts_left = self.starts_left.saturating_sub(1);
        if self.is_gateway_gone || self.starts_left == 0 {
            self.seen.push(Seen::NotRestarted);
            return Err(Failure::Gateway);
        }
        self.seen.push(Seen::Restarted);
        Ok(())
    }

    fn words(&self) -> &[std::ffi::OsString] {
        &self.words
    }

    fn local_time(&mut self, at: UtcMillis) -> String {
        format!("<{}>", at.as_millis())
    }

    fn observe(&mut self) -> Result<crate::cli::status::Observed, Failure> {
        panic!("this command does not look at the whole instance")
    }
}

pub(in crate::cli) fn at(millis: i64) -> UtcMillis {
    UtcMillis::from_millis(millis).expect("in range")
}

pub(in crate::cli) fn administrator(open: Option<OpenStep>) -> AdministratorStatus {
    AdministratorStatus {
        made_at: at(1_000),
        now: at(1_000 + 3 * 60 * 60 * 1000),
        name: InstanceName::new("home.example.org"),
        open,
        passkeys: vec![PasskeyStatus {
            registered_at: at(1_000),
            signed_in_at: None,
        }],
        recovered_at: None,
        replacing_at: None,
        destination_again_at: None,
        check_passed_over_at: None,
        check_refused_at: None,
        check_refusal_seen_at: None,
        sign_in_due_at: None,
        sign_in_passed_over_at: None,
        is_signed_in: false,
        token: None,
    }
}

fn is_open() -> Result<AdminReply, Failure> {
    status_of(administrator(Some(OpenStep::RecoveryCode)))
}

pub(in crate::cli) fn status_of(administrator: AdministratorStatus) -> Result<AdminReply, Failure> {
    Ok(AdminReply::Status(SetupStatus::Done(administrator)))
}

fn code() -> Result<AdminReply, Failure> {
    Ok(AdminReply::AdminCode(ShownSecret {
        secret: CODE.to_owned(),
        groups: vec![2, 4, 5],
    }))
}

pub(in crate::cli) fn refused(code: &'static str) -> Result<AdminReply, Failure> {
    let refused = ClientError {
        code: ErrorCode::from_static(code),
        message_key: MessageKey::from_static("error.test"),
        retry_class: RetryClass::NotRetryable,
    };
    Err(Failure::Asked(Server::Core, AskError::Refused(refused)))
}

fn begun() -> Result<AdminReply, Failure> {
    Ok(AdminReply::FinishBegun)
}

fn kept() -> Result<AdminReply, Failure> {
    Ok(AdminReply::AdminCodeKept)
}

fn signs_in(is_signed_in: bool) -> Result<AdminReply, Failure> {
    Ok(AdminReply::SignedIn(is_signed_in))
}

/// What is typed when nothing goes wrong.
const ALL_WELL: [&str; 7] = ["yes", "004217", "", "11111", "33333", "44444", ""];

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
fn the_operator_checks_their_passkey_and_then_has_the_code() {
    let mut typed = ALL_WELL.map(Some);
    typed[1] = Some("004 217");
    let mut host = Scripted::new(&typed, [is_open(), begun(), code(), kept(), signs_in(true)]);
    finish(&mut host).expect("finished");
    assert_eq!(
        host.asked(),
        [
            &AdminRequest::Status,
            &AdminRequest::FinishBegin,
            &number("004217"),
            &typed_back(["11111", "33333", "44444"]),
            &AdminRequest::FinishSignedIn,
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
        questions.contains(
            "private window, not a guest window, and go to https://home.example.org/check\n"
        ),
        "{questions}"
    );
    assert!(
        questions.contains("registered <1000>, never used"),
        "{questions}"
    );
}

/// A number that no page shows, and the way around the check that is not taken: no code, and what to do.
#[test]
fn an_operator_who_has_no_number_is_told_what_that_means() {
    let theirs = || {
        let mut administrator = administrator(Some(OpenStep::RecoveryCode));
        administrator.passkeys[0].signed_in_at = Some(at(9_000));
        status_of(administrator)
    };
    let other = || refused("admin.other_number");
    let mut without = Scripted::new(
        &["yes", "", "no", "", "", "no", "yes", "", "no", "go on"].map(Some),
        [
            is_open(),
            begun(),
            is_open(),
            is_open(),
            is_open(),
            theirs(),
        ],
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
        "yes", "1", "004217", "", "11111", "33333", "4444", "11111", "33333", "44444", "",
    ];
    let mut host = Scripted::new(
        &typed.map(Some),
        [
            is_open(),
            Ok(AdminReply::FinishBegun),
            refused("admin.other_number"),
            code(),
            refused("admin.code_not_copied"),
            kept(),
            signs_in(true),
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
        &ALL_WELL.map(Some),
        [is_open(), begun(), code(), kept(), signs_in(true)],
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
            &ALL_WELL.map(Some),
            [is_open(), begun(), code(), last, signs_in(true)],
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

/// Story 8.5: the operator is asked for a new tab and a reload wherever they use the browser that the old Gateway served.
#[test]
fn whoever_signs_in_is_asked_to_reload_the_page() {
    let mut host = Scripted::new(
        &ALL_WELL.map(Some),
        [is_open(), begun(), code(), kept(), signs_in(true)],
    );
    finish(&mut host).expect("finished");
    let asked = host.questions();
    let (before, last) = asked
        .split_once("One thing is left")
        .expect("the last step");
    for words in ["close every tab", "in a new tab", "reload it"] {
        assert!(
            last.contains(words) && !before.contains(words),
            "{words}: {asked}"
        );
    }
}

/// What the way around the check asks for, typed as somebody types it.
const GO_ON: &str = " Nobody checked  that this passkey is MINE ";

/// D196: a passkey that no private window offers. The clean ways come first, what is given up is typed, and only then the
/// number of a signed-in browser is asked for, which says that somebody signed in too.
#[test]
fn the_check_is_passed_over_by_who_says_what_they_give_up() {
    let mut host = Scripted::new(
        &[
            "yes", "", "no", GO_ON, "004217", "", "11111", "33333", "44444",
        ]
        .map(Some),
        [
            is_open(),
            begun(),
            is_open(),
            Ok(AdminReply::CheckPassedOver),
            is_open(),
            code(),
            is_open(),
            kept(),
        ],
    );
    finish(&mut host).expect("finished");
    let asked = [
        &AdminRequest::Status,
        &AdminRequest::FinishBegin,
        &AdminRequest::Status,
        &AdminRequest::FinishPassOver,
        &AdminRequest::Status,
        &number("004217"),
        &AdminRequest::Status,
        &typed_back(["11111", "33333", "44444"]),
    ];
    assert_eq!(host.asked(), asked);
    let questions = host.questions();
    let place = |words: &str| {
        let place = questions.find(words);
        place.unwrap_or_else(|| panic!("no {words} in {questions}"))
    };
    let order = [
        "private window",
        "Enter alone if your passkey cannot be used there",
        "refuse YOUR passkey, in whatever words",
        "IS ALSO WHAT YOU SEE WHEN SOMEBODY HAD THE GATEWAY",
        "password manager",
        "never opened this instance",
        "Set up a new instance",
        "sudo apt purge vilicus",
        "The last way is not to check it",
        "may show you their number",
        "NO PAGE OF VILICUS EVER TELLS YOU",
        "To stop here and do one of the above, type: stop",
        "type: nobody checked that this passkey is mine",
        "close every tab",
    ];
    assert!(order.map(place).is_sorted(), "{questions}");
    // There is nobody to bring back in a setup.
    assert!(
        !questions.contains("Bring the administrator back"),
        "{questions}"
    );
}

/// Whoever types something else is asked for the number again, and may have found another window meanwhile.
#[test]
fn who_does_not_pass_the_check_over_goes_back_to_the_number() {
    let mut host = Scripted::new(
        &[
            "yes", "", "what", "No", "", "004217", "", "11111", "33333", "44444", "",
        ]
        .map(Some),
        [
            is_open(),
            begun(),
            is_open(),
            code(),
            kept(),
            signs_in(true),
        ],
    );
    finish(&mut host).expect("finished");
    assert!(!host.asked().contains(&&AdminRequest::FinishPassOver));
}

/// An instance whose code is to be made, of which the check page refused a passkey at `seen`, and whose operator said at
/// `told` that it was theirs.
fn after_refusals(seen: Option<i64>, told: Option<i64>) -> Result<AdminReply, Failure> {
    status_of(AdministratorStatus {
        check_refusal_seen_at: seen.map(at),
        check_refused_at: told.map(at),
        ..administrator(Some(OpenStep::RecoveryCode))
    })
}

fn closed() -> Result<AdminReply, Failure> {
    Ok(AdminReply::CheckClosed)
}

/// D196: whether the page refused the operator is for them to say, and yes ends the run instead of leading around the
/// check. What came over the network is a hint beside the question, and never an answer.
#[test]
fn an_operator_whose_passkey_was_refused_is_not_led_around_the_check() {
    let mut without_hint = Scripted::new(
        &["yes", "", "yes"].map(Some),
        [
            is_open(),
            begun(),
            is_open(),
            closed(),
            after_refusals(None, Some(7_000)),
        ],
    );
    let mut with_hint = Scripted::new(
        &["yes", "", "perhaps", " YES "].map(Some),
        [
            after_refusals(None, Some(6_000)),
            begun(),
            after_refusals(Some(6_500), Some(6_000)),
            closed(),
            after_refusals(Some(6_500), Some(7_000)),
        ],
    );
    for host in [&mut without_hint, &mut with_hint] {
        let told = finish(host).expect_err("closed").to_string();
        for words in [
            "THE PAGE REFUSED YOUR PASSKEY",
            "somebody else's",
            "This run alone is closed",
            "NO CODE WAS MADE",
        ] {
            assert!(told.contains(words), "no {words} in {told}");
        }
        assert!(!host.questions().contains("without the check"));
    }
    let asked = without_hint.questions();
    assert!(!asked.contains("IN AN EARLIER RUN"), "{asked}");
    assert!(!asked.contains("The page refused a passkey"), "{asked}");
    let asked = with_hint.questions();
    for words in [
        "IN AN EARLIER RUN of this command, <6000>",
        "refused a passkey <6500>",
        "anybody else who reaches this instance",
    ] {
        assert!(asked.contains(words), "no {words} in {asked}");
    }
}

/// D196: a refusal that comes once the sentence was typed is asked about before the number of the session is taken. One
/// that was asked about is not asked about again.
#[test]
fn a_passkey_that_is_refused_after_the_sentence_stops_the_code() {
    let begins = || {
        [
            is_open(),
            begun(),
            after_refusals(Some(6_000), None),
            Ok(AdminReply::CheckPassedOver),
            after_refusals(Some(7_000), None),
        ]
    };
    let mut theirs = Scripted::new(
        &["yes", "", "no", GO_ON, "004217", "yes"].map(Some),
        begins(),
    );
    // The last answer is the first of them.
    let ends = [after_refusals(Some(7_000), Some(7_500)), closed()];
    theirs.replies.splice(..0, ends);
    let told = finish(&mut theirs).expect_err("closed").to_string();
    assert!(told.contains("THE PAGE REFUSED YOUR PASSKEY"), "{told}");
    assert!(!theirs.asked().contains(&&number("004217")));

    let mut of_another = Scripted::new(
        &[
            "yes", "", "no", GO_ON, "1", "no", "004217", "", "11111", "33333", "44444",
        ]
        .map(Some),
        begins(),
    );
    let ends = [
        kept(),
        after_refusals(Some(7_000), None),
        code(),
        after_refusals(Some(7_000), None),
        refused("admin.other_number"),
    ];
    of_another.replies.splice(..0, ends);
    finish(&mut of_another).expect("finished");

    // The same while they write the code down, which is not kept then.
    let mut late = Scripted::new(
        &[
            "yes", "", "no", GO_ON, "004217", "no", "", "11111", "33333", "44444", "yes",
        ]
        .map(Some),
        begins(),
    );
    let ends = [
        after_refusals(Some(8_000), Some(8_500)),
        closed(),
        after_refusals(Some(8_000), None),
        code(),
    ];
    late.replies.splice(..0, ends);
    let told = finish(&mut late).expect_err("closed").to_string();
    assert!(told.contains("it is good for nothing"), "{told}");
}

/// D196: whoever chose a clean way has an answer for it, which ends the command with what it takes. A household is never
/// told to begin anew.
#[test]
fn who_chooses_a_clean_way_is_let_go() {
    let replacing = || {
        status_of(AdministratorStatus {
            replacing_at: Some(at(5_000)),
            ..administrator(Some(OpenStep::RecoveryCode))
        })
    };
    for (stands, takes, never) in [
        (
            &is_open as &dyn Fn() -> Result<AdminReply, Failure>,
            "sudo apt purge vilicus",
            "sudo vilicus admin recover",
        ),
        (&replacing, "sudo vilicus admin recover", "sudo apt purge"),
    ] {
        let mut host = Scripted::new(
            &["yes", "", "no", " Stop"].map(Some),
            [stands(), begun(), stands(), stands()],
        );
        let told = finish(&mut host).expect_err("stopped").to_string();
        for text in [&told, &host.questions()] {
            assert!(text.contains(takes), "no {takes} in {text}");
            assert!(!text.contains(never), "{never} in {text}");
        }
    }
}

/// D196: the setup waits for the sign-in at the end. The command run again does that alone, and root can go on without.
#[test]
fn a_sign_in_that_is_awaited_is_the_one_thing_left() {
    let awaited = || {
        status_of(AdministratorStatus {
            sign_in_due_at: Some(at(5_000)),
            destination_again_at: Some(at(4_000)),
            ..administrator(Some(OpenStep::SignIn))
        })
    };
    let mut comes = Scripted::new(&[Some("")], [awaited(), signs_in(true)]);
    finish(&mut comes).expect("signed in");
    assert!(!comes.has_restarted());
    assert!(
        comes.said().contains("One step is left"),
        "{}",
        comes.said()
    );

    let mut without = Scripted::new(
        &["no", "Nobody checked that this browser is mine"].map(Some),
        [awaited(), awaited(), Ok(AdminReply::SignInPassedOver)],
    );
    finish(&mut without).expect("gone on");
    assert_eq!(
        without.asked().last(),
        Some(&&AdminRequest::FinishWithoutSignIn)
    );
    // Somebody is signed in, and it is not the operator: the way on would give them the role.
    let another = || {
        status_of(AdministratorStatus {
            is_signed_in: true,
            ..administrator(Some(OpenStep::SignIn))
        })
    };
    let mut theirs = Scripted::new(&[Some("no")], [awaited(), another()]);
    let told = finish(&mut theirs).expect_err("another").to_string();
    for words in [
        "SOMEBODY IS SIGNED IN AS THE ADMINISTRATOR",
        "sudo vilicus admin recover",
    ] {
        assert!(told.contains(words), "no {words} in {told}");
    }
    let mut stays = Scripted::new(&["no", ""].map(Some), [awaited(), awaited()]);
    assert!(matches!(finish(&mut stays), Err(Failure::NotYours(_))));

    let Ok(AdminReply::Status(SetupStatus::Done(awaited))) = awaited() else {
        panic!("a status")
    };
    let said = status(&mut Scripted::new(&[], []), &awaited);
    for words in [
        "THE ADMINISTRATOR DID NOT SIGN IN YET",
        "<5000>",
        "sudo vilicus bootstrap finish",
        "sudo vilicus admin recover",
    ] {
        assert!(said.contains(words), "no {words} in {said}");
    }
}

/// D196: the number says nothing of the browser that is stored with the passkey. Nobody who signed in is no failure of
/// the code, and names the way back.
#[test]
fn an_operator_who_cannot_sign_in_at_the_end_is_led_to_the_recovery() {
    let mut tired = ALL_WELL.map(Some).to_vec();
    tired.extend([Some(""), Some(""), Some("")]);
    let mut unable = ALL_WELL.map(Some).to_vec();
    unable[6] = Some("No");
    unable.push(Some("nobody checked"));
    let mut hosts = [
        Scripted::new(
            &tired,
            [
                is_open(),
                begun(),
                code(),
                kept(),
                signs_in(false),
                signs_in(false),
                signs_in(false),
                is_open(),
            ],
        ),
        Scripted::new(&unable, [is_open(), begun(), code(), kept(), is_open()]),
    ];
    for host in &mut hosts {
        let told = finish(host).expect_err("nobody signed in").to_string();
        for words in [
            "THE CODE IS GOOD",
            "sudo vilicus admin recover",
            "theirs in its place",
            "Nothing goes on before",
        ] {
            assert!(told.contains(words), "no {words} in {told}");
        }
        let said = host.said();
        assert!(
            said.contains("clear") && !said.contains("goes on in the browser"),
            "{said}"
        );
    }
    // Who comes too early is asked again.
    let mut typed = ALL_WELL.map(Some).to_vec();
    typed.push(Some(""));
    let answers = [
        is_open(),
        begun(),
        code(),
        kept(),
        signs_in(false),
        signs_in(true),
    ];
    finish(&mut Scripted::new(&typed, answers)).expect("finished");
}

/// D196: `vilicus status` says that nobody checked the passkey, whatever else is open.
#[test]
fn the_status_says_that_the_check_was_passed_over() {
    for open in [
        None,
        Some(OpenStep::Destination),
        Some(OpenStep::DestinationAgain),
    ] {
        let unchecked = AdministratorStatus {
            check_passed_over_at: Some(at(5_000)),
            ..administrator(open)
        };
        let said = status(&mut Scripted::new(&[], []), &unchecked);
        for words in ["NOBODY CHECKED", "<5000>", "sudo vilicus bootstrap finish"] {
            assert!(said.contains(words), "no {words} in {said}");
        }
        let without = AdministratorStatus {
            sign_in_passed_over_at: Some(at(6_000)),
            ..administrator(open)
        };
        let said = status(&mut Scripted::new(&[], []), &without);
        for words in ["NOBODY CHECKED THAT THE BROWSER", "<6000>"] {
            assert!(said.contains(words), "no {words} in {said}");
        }
        let said = status(&mut Scripted::new(&[], []), &administrator(open));
        assert!(!said.contains("NOBODY CHECKED"), "{said}");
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

/// Story 8.5: who came back is not told that their instance is new, or that it is not set up, and what to do if the
/// passkey is not theirs.
#[test]
fn an_administrator_who_came_back_is_told_of_that() {
    let came_back = || AdministratorStatus {
        recovered_at: Some(at(5_000)),
        destination_again_at: Some(at(5_000)),
        ..administrator(Some(OpenStep::RecoveryCode))
    };
    let said = status(&mut Scripted::new(&[], []), &came_back());
    assert!(said.starts_with("THE ADMINISTRATOR CAME BACK"), "{said}");
    for words in [
        "stored <5000>",
        "sudo vilicus bootstrap finish",
        "sudo vilicus admin recover",
    ] {
        assert!(said.contains(words), "no {words} in {said}");
    }
    let mut without = Scripted::new(
        &["yes", "1", "", "no", "", "", "no", ""].map(Some),
        [
            status_of(came_back()),
            begun(),
            refused("admin.other_number"),
            status_of(came_back()),
            status_of(came_back()),
            status_of(came_back()),
        ],
    );
    let told = finish(&mut without).expect_err("no number").to_string();
    assert!(told.contains("sudo vilicus admin recover"), "{told}");
    // There is a household now.
    assert!(!said.contains("purge") && !told.contains("purge"));

    // Bringing them back again is one of the clean ways.
    let asked = without.questions();
    assert!(
        asked.contains("Bring the administrator back with the recovery code you have")
            && !asked.contains("new instance"),
        "{asked}"
    );

    let typed = ALL_WELL.map(Some);
    let answers = [
        status_of(came_back()),
        begun(),
        code(),
        kept(),
        signs_in(true),
    ];
    let mut host = Scripted::new(&typed, answers);
    finish(&mut host).expect("finished");
    assert!(host.said().contains("destroy its paper"), "{}", host.said());
    // A recovery leaves the alerts where they went, which may be what was lost.
    let left = "One step is left";
    assert!(host.said().contains(left), "{}", host.said());
    let without_alerts = AdministratorStatus {
        destination_again_at: None,
        ..came_back()
    };
    let answers = [
        status_of(without_alerts),
        begun(),
        code(),
        kept(),
        signs_in(true),
    ];
    let mut host = Scripted::new(&typed, answers);
    finish(&mut host).expect("finished");
    assert!(!host.said().contains(left), "{}", host.said());
}

/// D196: an administrator who came back is asked where they are alerted, and `vilicus status` says it until they did it.
#[test]
fn the_status_says_that_the_alerts_are_not_confirmed_again() {
    let again = AdministratorStatus {
        destination_again_at: Some(at(5_000)),
        ..administrator(Some(OpenStep::DestinationAgain))
    };
    let said = status(&mut Scripted::new(&[], []), &again);
    assert!(
        said.starts_with("THE ADMINISTRATOR CAME BACK <5000>"),
        "{said}"
    );
    for words in [
        "DID NOT CONFIRM YET WHERE THEY ARE ALERTED",
        "https://home.example.org/",
        "sudo vilicus admin recover",
    ] {
        assert!(said.contains(words), "no {words} in {said}");
    }
    assert!(!said.contains("purge"), "{said}");
}

/// Story 8.5, AC6: a code that is to be replaced works still, which is said wherever it is not replaced yet.
#[test]
fn a_code_that_is_replaced_works_until_the_next_one_is_made() {
    let replacing = || AdministratorStatus {
        replacing_at: Some(at(5_000)),
        ..administrator(Some(OpenStep::RecoveryCode))
    };
    let said = status(&mut Scripted::new(&[], []), &replacing());
    assert!(
        said.starts_with("THE ADMIN RECOVERY CODE IS TO BE REPLACED"),
        "{said}"
    );
    for words in [
        "asked for it <5000>",
        "finish this now",
        "sudo vilicus bootstrap finish",
    ] {
        assert!(said.contains(words), "no {words} in {said}");
    }
    let mut without = Scripted::new(
        &["yes", "1", "2", "3"].map(Some),
        [
            status_of(replacing()),
            begun(),
            refused("admin.other_number"),
            refused("admin.other_number"),
            refused("admin.other_number"),
            status_of(replacing()),
        ],
    );
    let told = finish(&mut without).expect_err("no number").to_string();
    assert!(told.contains("the one before still works"), "{told}");
    assert!(!said.contains("purge") && !told.contains("purge"));

    let answers = [
        status_of(replacing()),
        begun(),
        code(),
        kept(),
        signs_in(true),
    ];
    let mut host = Scripted::new(&ALL_WELL.map(Some), answers);
    finish(&mut host).expect("finished");
    assert!(host.said().contains("destroy its paper"), "{}", host.said());
}

/// Story 8.5: a token that nobody used is shown, whatever else is open.
#[test]
fn a_token_that_made_no_passkey_is_shown() {
    for open in [None, Some(OpenStep::Destination)] {
        for (state, words) in [
            (AdminTokenState::Waiting, "waits for a browser"),
            (AdminTokenState::InUse, "may store a passkey still"),
            (AdminTokenState::Over, "It is over"),
        ] {
            let token = AdminTokenStatus {
                made_at: at(7_000),
                state,
            };
            let with_a_token = AdministratorStatus {
                token: Some(token),
                ..administrator(open)
            };
            let said = status(&mut Scripted::new(&[], []), &with_a_token);
            for words in [words, "on this host, <7000>"] {
                assert!(said.contains(words), "no {words} in {said}");
            }
        }
        let said = status(&mut Scripted::new(&[], []), &administrator(open));
        assert!(!said.contains("typed the admin recovery code"), "{said}");
    }
}
