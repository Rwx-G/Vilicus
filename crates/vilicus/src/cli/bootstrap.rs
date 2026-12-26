//! `vilicus status`, `vilicus bootstrap token` and `vilicus bootstrap restart` (PRD FR-4; D32, D185, D186): what root
//! needs to open the setup page of an instance that is not set up, and to begin again when its name was wrong. The setup code is on the terminal of root alone, never in an argument.

use vilicus_core::host_cli::{
    AdminReply, AdminRequest, PendingSetup, RESTART_COMMAND, Server, SetupStatus, TOKEN_COMMAND,
    TokenStatus,
};

use super::HostCommand;
use super::finish;
use super::host::{Failure, Host, NOT_ROOT};
use super::host_secret;

pub(crate) const STATUS: HostCommand = HostCommand {
    noun: "status",
    verb: None,
    summary: "whether this instance is set up, and how to open its setup page if it is not",
    run: status,
};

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

fn status(host: &mut dyn Host) -> Result<(), Failure> {
    let answer = match host.ask(AdminRequest::Status) {
        // Whoever may not ask the Core may not read the keys either.
        Err(failure) if failure.status() == NOT_ROOT => return Err(failure),
        answer => answer,
    };
    let of_the_secret = host_secret::text(&host.host_secret());
    let answer = match answer {
        Ok(answer) => answer,
        // A Core without its key does not run, and this is why.
        Err(failure) => {
            host.say(&of_the_secret)?;
            return Err(failure);
        }
    };
    let AdminReply::Status(status) = answer else {
        return Err(Failure::OtherAnswer(Server::Core));
    };
    let mut said = match status {
        SetupStatus::Done(administrator) => finish::status(host, &administrator),
        SetupStatus::Closed => format!("{}\n", finish::without_administrator()),
        SetupStatus::Pending(setup) => {
            format!("This instance is not set up yet.\n\n{}", steps(&setup))
        }
    };
    if !of_the_secret.is_empty() {
        said.push('\n');
        said.push_str(&of_the_secret);
    }
    host.say(&said)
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

    use super::super::host_secret::{Copied, Judged, Told};

    use super::*;

    /// A Core that gives one answer, and an operator who reads.
    struct Scripted {
        answer: Option<AdminReply>,
        asked: Option<AdminRequest>,
        said: String,
        /// Standard output takes nothing.
        is_full: bool,
        secret: Told,
    }

    fn scripted(answer: AdminReply) -> Scripted {
        Scripted {
            answer: Some(answer),
            asked: None,
            said: String::new(),
            is_full: false,
            secret: Told {
                judged: Judged::Unused,
                closed: Vec::new(),
                copy: Copied::None,
                is_kept: false,
                has_way: false,
                untried: None,
            },
        }
    }

    impl Host for Scripted {
        fn host_secret(&mut self) -> Told {
            self.secret.clone()
        }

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

    /// Story 12.7, AC6: a Core without its key does not run, and the status says why all the same.
    #[test]
    fn the_status_tells_of_the_secret_of_the_host_without_the_core() {
        let mut host = scripted(AdminReply::Status(SetupStatus::Closed));
        host.secret.judged = Judged::Gone;
        status(&mut host).expect("told");
        let with_a_core = std::mem::take(&mut host.said);
        // The Core answers nobody any more.
        assert!(status(&mut host).is_err());
        for said in [with_a_core, host.said] {
            assert!(said.contains("credential.secret is gone"), "{said}");
        }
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
        let mut host = scripted(AdminReply::Status(SetupStatus::Pending(setup)));
        status(&mut host).expect("said");
        assert_eq!(host.asked, Some(AdminRequest::Status));
        assert!(host.said.ends_with('\n') && host.said.starts_with("This instance is not set up"));
        host.said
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

        let mut host = scripted(AdminReply::Status(SetupStatus::Closed));
        status(&mut host).expect("said");
        // AC10 of Story 8.4: it says what that means, and what to do.
        for words in ["NO ADMINISTRATOR", "core.db", "sudo apt purge vilicus"] {
            assert!(host.said.contains(words), "no {words} in {}", host.said);
        }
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
        let made = AdminReply::BootstrapToken(pending(TokenStatus::None, None));
        for refused in [
            status(&mut scripted(made)),
            token(&mut scripted(done())),
            restart(&mut scripted(done())),
        ] {
            assert!(matches!(refused, Err(Failure::OtherAnswer(Server::Core))));
        }
    }
}
