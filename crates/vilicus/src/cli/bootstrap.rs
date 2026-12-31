//! `vilicus bootstrap token` and `vilicus bootstrap restart`, and what `vilicus status` says of the setup (PRD FR-4; D32,
//! D185, D186): what root needs to open the setup page of an instance that is not set up, and to begin again when its name was wrong. The setup code is on the terminal of root alone, never in an argument.

use vilicus_core::host_cli::{
    AdminReply, AdminRequest, PendingSetup, RESTART_COMMAND, Server, SetupStatus, TOKEN_COMMAND,
    TokenStatus,
};

use super::HostCommand;
use super::finish;
use super::host::{Failure, Host};

pub(crate) const TOKEN: HostCommand = HostCommand {
    noun: "bootstrap",
    verb: Some("token"),
    summary: "make another setup code; the one before, and a setup that was opened with it, end",
    run: token,
};

pub(crate) const RESTART: HostCommand = HostCommand {
    noun: "bootstrap",
    verb: Some("restart"),
    summary: "forget the name of an instance that has no administrator, and set it up from the beginning",
    run: restart,
};

/// Where the setup stands, for `vilicus status`.
pub(super) fn setup(host: &mut dyn Host, status: &SetupStatus) -> String {
    match status {
        SetupStatus::Done(administrator) => finish::status(host, administrator),
        SetupStatus::Closed => format!("{}\n", finish::without_administrator()),
        SetupStatus::Pending(setup) => {
            format!("This instance is not set up yet.\n\n{}", steps(setup))
        }
    }
}

fn token(host: &mut dyn Host) -> Result<(), Failure> {
    let AdminReply::BootstrapToken(setup) = host.ask(AdminRequest::BootstrapToken)? else {
        return Err(Failure::OtherAnswer(Server::Core));
    };
    let said = format!(
        "This is a new setup code. No other one works any more, and a setup that was open has to begin with this \
         one.\n\n{}",
        steps(&setup)
    );
    host.say(&said).map_err(|failure| match failure {
        Failure::Output(error) => Failure::OutputAfter("a new setup code was made", error),
        other => other,
    })
}

fn restart(host: &mut dyn Host) -> Result<(), Failure> {
    let AdminReply::BootstrapRestarted = host.ask(AdminRequest::BootstrapRestart)? else {
        return Err(Failure::OtherAnswer(Server::Core));
    };
    host.say(
        "This instance has no name any more, and nobody has its setup. Start its units again:\n  \
         sudo systemctl restart vilicus.target\nThen `sudo vilicus status` has the address of the setup page and a \
         new setup code.\n",
    )
    .map_err(|failure| match failure {
        Failure::Output(error) => Failure::OutputAfter("the name was forgotten", error),
        other => other,
    })
}

/// The browsers do not agree on a form: Chrome shows small letters without colons and a second value, of the public
/// key; Firefox shows what is printed here, cut short until it is clicked. A machine in between leaves such advice out
/// of its page, so it is here.
const HOW_TO_COMPARE: &str = "Compare all of it. Colons and capitals do not matter. If the browser shows two, take the \
     one of the certificate, not of the public key. If it is cut short, click it.";

/// What to do to set the instance up, from where its token stands.
fn steps(setup: &PendingSetup) -> String {
    let at_name = setup.name.as_ref().map_or(String::new(), |name| {
        format!(
            "It has its name, and its setup goes on there:\n\n  {}/\n\nIf no browser opens that page any more, see to \
             its certificate and to where the name leads. Or begin again, with another name:\n  \
             sudo {RESTART_COMMAND}\n\n",
            name.origin()
        )
    });
    let code = match &setup.token {
        TokenStatus::Waiting {
            token,
            seconds_left,
        } => format!(
            "The setup page asks for this setup code, which works once, {}:\n\n  {}\n",
            time_left(*seconds_left),
            token.to_text()
        ),
        TokenStatus::Unshown { seconds_left } => format!(
            "A setup code waits, {}. It is shown only at a terminal, and only while the audit log takes entries. \
             To have one in a script:\n  sudo {TOKEN_COMMAND}\nmakes a new code, and ends the one that waits.\n",
            time_left(*seconds_left)
        ),
        TokenStatus::InUse { since } => {
            return format!(
                "{at_name}A browser has the setup open, since {since}. If it is not yours, or you closed it:\n  \
                 sudo {TOKEN_COMMAND}\nends that setup and gives you a new setup code.\n"
            );
        }
        TokenStatus::None => {
            // Under its name the instance has none by itself.
            let why = match setup.name {
                Some(_) => "",
                None => ": the last one was used, or its time is over",
            };
            return format!(
                "{at_name}No setup code works now{why}. For a new one:\n  \
                 sudo {TOKEN_COMMAND}\n"
            );
        }
    };
    if setup.name.is_some() {
        return format!("{at_name}{code}");
    }
    let Some(page) = &setup.page else {
        return format!(
            "The setup page is not there yet. If it is not in a minute, `systemctl status vilicus-gateway` says \
             why. Then run `sudo vilicus status` again for its address.\n\n{code}"
        );
    };
    let places: String = page
        .places
        .iter()
        .map(|place| format!("  {}\n", place.to_url()))
        .collect();
    format!(
        "On a device at home, open the setup page at one of these addresses:\n\n{places}\n\
         The browser warns you, because this host made the certificate of the page itself. Have the browser show \
         that certificate, and go on only if its SHA-256 fingerprint is this one:\n\n  {}\n\n{HOW_TO_COMPARE}\n\n{code}",
        page.fingerprint
    )
}

fn time_left(seconds: u64) -> String {
    match seconds / 60 {
        0 => "for less than a minute".to_owned(),
        1 => "for 1 more minute".to_owned(),
        minutes => format!("for {minutes} more minutes"),
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use vilicus_core::host_cli::{
        AskError, AuditAdminReply, AuditAdminRequest, Fingerprint, InstanceName, ListenerAddress,
        OneTimeToken, SecretText, SetupPage, UtcMillis,
    };

    use super::super::status::Observed;
    use super::*;

    /// A Core that gives one answer, and an operator who reads.
    struct Scripted {
        answer: Option<AdminReply>,
        asked: Option<AdminRequest>,
        said: String,
        /// Standard output takes nothing.
        is_full: bool,
    }

    fn scripted(answer: AdminReply) -> Scripted {
        Scripted {
            answer: Some(answer),
            asked: None,
            said: String::new(),
            is_full: false,
        }
    }

    /// One that nobody asks anything.
    fn unasked() -> Scripted {
        Scripted {
            answer: None,
            asked: None,
            said: String::new(),
            is_full: false,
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

        fn confirm(&mut self, _: &str) -> Result<(), Failure> {
            panic!("these commands ask nothing")
        }

        fn answer(&mut self, _: &str) -> Result<String, Failure> {
            panic!("these commands ask nothing")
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
            panic!("these commands ask nothing")
        }

        fn ask(&mut self, request: AdminRequest) -> Result<AdminReply, Failure> {
            self.asked = Some(request);
            self.answer
                .take()
                .ok_or_else(|| Failure::Asked(Server::Core, AskError::NoAnswer))
        }

        fn ask_audit_writer(&mut self, _: AuditAdminRequest) -> Result<AuditAdminReply, Failure> {
            panic!("these commands do without the audit writer")
        }

        fn ask_with_secret(
            &mut self,
            _: AdminRequest,
            _: &SecretText,
        ) -> Result<AdminReply, Failure> {
            panic!("these commands have no secret to send")
        }
    }

    fn setup_token() -> OneTimeToken {
        OneTimeToken::from_bytes([0x5a; 16])
    }

    fn waiting(seconds_left: u64) -> TokenStatus {
        TokenStatus::Waiting {
            token: setup_token(),
            seconds_left,
        }
    }

    fn page() -> SetupPage {
        SetupPage {
            places: vec![ListenerAddress {
                address: [10, 0, 0, 10].into(),
                port: 8444,
            }],
            fingerprint: Fingerprint([0xa7; 32]),
        }
    }

    fn pending(token: TokenStatus, page: Option<SetupPage>) -> PendingSetup {
        PendingSetup {
            token,
            page,
            name: None,
        }
    }

    fn said_of(setup: PendingSetup) -> String {
        let said = super::setup(&mut unasked(), &SetupStatus::Pending(setup));
        assert!(said.ends_with('\n') && said.starts_with("This instance is not set up"));
        said
    }

    /// AC1: the page, the fingerprint and the code, in the order they are needed: who types the code first gives it to
    /// a page they did not check.
    #[test]
    fn the_operator_has_the_page_its_fingerprint_and_then_the_code() {
        let said = said_of(pending(waiting(840), Some(page())));
        let place = |text: &str| {
            said.find(text)
                .unwrap_or_else(|| panic!("no {text} in {said}"))
        };
        let url = place("https://10.0.0.10:8444/");
        let fingerprint = place(&Fingerprint([0xa7; 32]).to_string());
        let code = place(&setup_token().to_text());
        let how = place(HOW_TO_COMPARE);
        assert!(
            url < fingerprint && fingerprint < how && how < code,
            "{said}"
        );
        assert!(said.contains("for 14 more minutes"), "{said}");
    }

    #[test]
    fn the_operator_is_told_what_to_do_in_each_state() {
        let without_page = said_of(pending(waiting(60), None));
        assert!(without_page.contains("vilicus-gateway"), "{without_page}");
        assert!(without_page.contains(&setup_token().to_text()));
        assert!(
            without_page.contains("for 1 more minute,")
                || without_page.contains("for 1 more minute:")
        );
        assert!(said_of(pending(waiting(59), None)).contains("less than a minute"));

        let since = UtcMillis::from_millis(1_000).expect("in range");
        for (token, words) in [
            (TokenStatus::InUse { since }, since.to_string()),
            (TokenStatus::None, "No setup code works now".to_owned()),
        ] {
            let said = said_of(pending(token, Some(page())));
            assert!(said.contains(&words), "{said}");
            assert!(said.contains(&format!("sudo {TOKEN_COMMAND}")), "{said}");
        }
        assert_eq!(TOKEN_COMMAND, format!("vilicus {TOKEN}"));

        let said = super::setup(&mut unasked(), &SetupStatus::Closed);
        // AC10 of Story 8.4: it says what that means, and what to do.
        for words in ["NO ADMINISTRATOR", "core.db", "sudo apt purge vilicus"] {
            assert!(said.contains(words), "no {words} in {said}");
        }
        // Story 11.1: a code that is not shown is not asked for, and how to have one is said.
        let unshown = said_of(pending(
            TokenStatus::Unshown { seconds_left: 840 },
            Some(page()),
        ));
        assert!(
            unshown.contains("A setup code waits, for 14 more minutes"),
            "{unshown}"
        );
        assert!(
            unshown.contains(&format!("sudo {TOKEN_COMMAND}")),
            "{unshown}"
        );
    }

    /// AC11 of Story 8.3: once the instance has its name, that is where root is sent, and nowhere else.
    #[test]
    fn a_named_instance_is_set_up_under_its_name() {
        let named = |token| PendingSetup {
            name: InstanceName::new("home.example.org"),
            ..pending(token, None)
        };
        let said = said_of(named(waiting(840)));
        assert!(said.contains("  https://home.example.org/\n"), "{said}");
        assert!(said.contains(&setup_token().to_text()), "{said}");
        assert!(!said.contains("not there yet"), "{said}");
        assert!(said.contains(&format!("sudo {RESTART_COMMAND}")), "{said}");
        // Nor without a code is the name left out.
        assert!(said_of(named(TokenStatus::None)).contains("  https://home.example.org/\n"));
        assert_eq!(RESTART_COMMAND, format!("vilicus {RESTART}"));
    }

    #[test]
    fn root_is_told_how_to_begin_again() {
        let mut host = scripted(AdminReply::BootstrapRestarted);
        restart(&mut host).expect("said");
        assert_eq!(host.asked, Some(AdminRequest::BootstrapRestart));
        let units = "sudo systemctl restart vilicus.target";
        assert!(host.said.contains(units), "{}", host.said);
        let mut host = scripted(AdminReply::BootstrapRestarted);
        host.is_full = true;
        let said = restart(&mut host).expect_err("it is full").to_string();
        assert!(said.starts_with("the name was forgotten, but"), "{said}");
    }

    /// AC2: root is shown the new code, and that the others are over, even if it cannot be written.
    #[test]
    fn a_new_code_is_shown_and_its_making_not_hidden() {
        let made = || AdminReply::BootstrapToken(pending(waiting(900), Some(page())));
        let mut host = scripted(made());
        token(&mut host).expect("said");
        assert_eq!(host.asked, Some(AdminRequest::BootstrapToken));
        assert!(host.said.contains(&setup_token().to_text()));
        assert!(host.said.contains("No other one works any more"));

        let mut host = scripted(made());
        host.is_full = true;
        let said = token(&mut host).expect_err("it is full").to_string();
        assert!(said.starts_with("a new setup code was made, but"), "{said}");
    }

    #[test]
    fn an_answer_to_another_question_is_not_taken() {
        let done = || AdminReply::Status(SetupStatus::Closed);
        for refused in [token(&mut scripted(done())), restart(&mut scripted(done()))] {
            assert!(matches!(refused, Err(Failure::OtherAnswer(Server::Core))));
        }
    }
}
