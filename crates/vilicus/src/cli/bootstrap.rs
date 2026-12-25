//! `vilicus status` and `vilicus bootstrap token` (PRD FR-4; D32, D185): what root needs to open the setup page of an
//! instance that is not set up. The setup code is on the terminal of root alone, never in an argument.

use vilicus_core::host_cli::{
    AdminReply, AdminRequest, PendingSetup, Server, SetupStatus, TOKEN_COMMAND, TokenStatus,
};

use super::HostCommand;
use super::host::{Failure, Host};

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

fn status(host: &mut dyn Host) -> Result<(), Failure> {
    let AdminReply::Status(status) = host.ask(AdminRequest::Status)? else {
        return Err(Failure::OtherAnswer(Server::Core));
    };
    host.say(&match status {
        SetupStatus::Done => "This instance is set up.\n".to_owned(),
        SetupStatus::Pending(setup) => {
            format!("This instance is not set up yet.\n\n{}", steps(&setup))
        }
    })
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

/// The browsers do not agree on a form: Chrome shows small letters without colons and a second value, of the public
/// key; Firefox shows what is printed here, cut short until it is clicked. A machine in between leaves such advice out
/// of its page, so it is here.
const HOW_TO_COMPARE: &str = "Compare all of it. Colons and capitals do not matter. If the browser shows two, take the \
     one of the certificate, not of the public key. If it is cut short, click it.";

/// What to do to set the instance up, from where its token stands.
fn steps(setup: &PendingSetup) -> String {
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
                "A browser has the setup open, since {since}. If it is not yours, or you closed it:\n  \
                 sudo {TOKEN_COMMAND}\nends that setup and gives you a new setup code.\n"
            );
        }
        TokenStatus::None => {
            return format!(
                "No setup code works now: the last one was used, or its time is over. For a new one:\n  \
                 sudo {TOKEN_COMMAND}\n"
            );
        }
    };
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
        AuditAdminReply, AuditAdminRequest, Fingerprint, ListenerAddress, OneTimeToken, SecretText,
        SetupPage, UtcMillis,
    };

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

        fn secret(&mut self, _: &str) -> Result<SecretText, Failure> {
            panic!("these commands ask nothing")
        }

        fn ask(&mut self, request: AdminRequest) -> Result<AdminReply, Failure> {
            self.asked = Some(request);
            Ok(self.answer.take().expect("one question"))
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
        PendingSetup { token, page }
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

        let mut host = scripted(AdminReply::Status(SetupStatus::Done));
        status(&mut host).expect("said");
        assert_eq!(host.said, "This instance is set up.\n");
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
        let done = || AdminReply::Status(SetupStatus::Done);
        let made = AdminReply::BootstrapToken(pending(TokenStatus::None, None));
        for refused in [status(&mut scripted(made)), token(&mut scripted(done()))] {
            assert!(matches!(refused, Err(Failure::OtherAnswer(Server::Core))));
        }
    }
}
