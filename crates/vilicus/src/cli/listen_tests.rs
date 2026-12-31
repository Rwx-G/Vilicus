//! Story 11.2: what root types, what this host can do of it, and what becomes of the setting when it does not hold.

use std::cell::RefCell;

use vilicus_core::host_cli::{
    AskError, AuditAdminReply, AuditAdminRequest, ClientError, ErrorCode, MessageKey, RetryClass,
    SecretText, UtcMillis,
};

use super::super::status::Observed;
use super::*;

fn ip(address: &str) -> IpAddr {
    address.parse().expect("an address")
}

fn read(line: &str) -> Option<Asked> {
    let words = line.split(' ').filter(|word| !word.is_empty());
    let words: Vec<OsString> = words.map(OsString::from).collect();
    Asked::read(&words)
}

/// What became of one step after the other, whoever did it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    Asked(AdminRequest),
    Changed(Exposure),
}

/// The host of an operator who typed `words`, with a Core that answers as the test says.
struct Scripted {
    words: Vec<OsString>,
    own: Vec<IpAddr>,
    others: Vec<PathBuf>,
    changed: Changed,
    is_held: bool,
    /// What the Core answers to [`AdminRequest::Listen`], and then to what follows.
    answers: Vec<Result<AdminReply, AskError>>,
    steps: Vec<Step>,
    said: String,
    is_full: bool,
}

const HOLDS: Changed = Changed::Holds {
    is_content_closed: false,
};

impl Scripted {
    fn new(line: &str) -> Self {
        Self {
            words: line.split(' ').map(OsString::from).collect(),
            own: ["127.0.0.1", "192.168.1.10", "100.64.0.7", "198.51.100.7"]
                .map(ip)
                .into(),
            others: Vec::new(),
            changed: HOLDS,
            is_held: false,
            answers: vec![Ok(AdminReply::MayListen)],
            steps: Vec::new(),
            said: String::new(),
            is_full: false,
        }
    }

    /// Runs the command, and gives what it ends with.
    fn run(&mut self) -> Result<(), String> {
        listen(self).map_err(|failure| {
            assert_eq!(failure.status(), 1);
            failure.to_string()
        })
    }

    fn asked(&self) -> Vec<AdminRequest> {
        let asked = |step: &Step| match step {
            Step::Asked(request) => Some(request.clone()),
            Step::Changed(_) => None,
        };
        self.steps.iter().filter_map(asked).collect()
    }

    fn has_changed(&self) -> bool {
        self.steps
            .iter()
            .any(|step| matches!(step, Step::Changed(_)))
    }
}

impl Sockets for Scripted {
    fn hold(&mut self) -> Result<(), Failure> {
        self.is_held = true;
        Ok(())
    }

    fn own_addresses(&mut self) -> io::Result<Vec<IpAddr>> {
        Ok(self.own.clone())
    }

    fn has_interface(&mut self, name: &InterfaceName) -> bool {
        name.as_str() == "tailscale0"
    }

    fn of_others(&mut self) -> io::Result<Vec<PathBuf>> {
        Ok(self.others.clone())
    }

    fn change(&mut self, exposure: &Exposure) -> Changed {
        assert!(self.is_held, "another process may change them too");
        self.steps.push(Step::Changed(exposure.clone()));
        self.changed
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
        panic!("a script may run this command")
    }

    fn answer(&mut self, _: &str) -> Result<String, Failure> {
        panic!("a script may run this command")
    }

    fn secret(&mut self, _: &str) -> Result<SecretText, Failure> {
        panic!("this command has no use for a secret")
    }

    fn ask(&mut self, request: AdminRequest) -> Result<AdminReply, Failure> {
        self.steps.push(Step::Asked(request.clone()));
        let answer = match request {
            AdminRequest::NotListening(_) if self.answers.is_empty() => {
                Ok(AdminReply::NotListeningKept)
            }
            _ => self.answers.remove(0),
        };
        answer.map_err(|error| Failure::Asked(Server::Core, error))
    }

    fn ask_audit_writer(&mut self, _: AuditAdminRequest) -> Result<AuditAdminReply, Failure> {
        panic!("this command does without the audit writer")
    }

    fn ask_with_secret(&mut self, _: AdminRequest, _: &SecretText) -> Result<AdminReply, Failure> {
        panic!("this command has no secret to send")
    }

    fn hold_finish(&mut self) -> Result<(), Failure> {
        panic!("this command finishes nothing")
    }

    fn restart_gateway(&mut self) -> Result<(), Failure> {
        panic!("it is started again with its sockets")
    }

    fn words(&self) -> &[OsString] {
        &self.words
    }

    fn sockets(&mut self) -> Result<&mut dyn Sockets, Failure> {
        Ok(self)
    }

    fn local_time(&mut self, _: UtcMillis) -> String {
        panic!("this command tells no local time")
    }

    fn observe(&mut self) -> Result<Observed, Failure> {
        panic!("this command does not look at the whole instance")
    }
}

/// A word that is not of the form is a command line that is not understood, and is repeated nowhere.
#[test]
fn the_words_after_the_command_are_read() {
    let asked = read("192.168.1.10 fd00::10 tailscale0 --acknowledge-public-exposure");
    let asked = asked.expect("read");
    assert_eq!(asked.addresses, ["192.168.1.10", "fd00::10"].map(ip));
    let name = InterfaceName::new("tailscale0").expect("a name");
    assert_eq!(asked.interfaces, [(name.clone(), None)]);
    assert!(asked.is_acknowledged);
    // One address once, however it is written.
    let once = read("192.168.1.10 ::ffff:192.168.1.10 192.168.1.10").expect("read");
    assert_eq!(once.addresses, [ip("192.168.1.10")]);
    assert!(!once.is_acknowledged && once.interfaces.is_empty());
    for line in ["tailscale0", "--private-addresses tailscale0"] {
        let asked = read(line).expect("read");
        assert_eq!((asked.addresses.len(), asked.interfaces.len()), (0, 1));
    }
    let default = read("--private-addresses").expect("read");
    assert_eq!((default.addresses.len(), default.interfaces.len()), (0, 0));
    let with_address = read("100.64.0.7%tailscale0").expect("read");
    assert_eq!(with_address.interfaces, [(name, Some(ip("100.64.0.7")))]);
    for line in [
        "",
        "--acknowledge-public-exposure",
        "--private-addresses 192.168.1.10",
        "--public",
        "-h",
        "192.168.1.10:443",
        "192.168.1.0/24",
        "a-name-of-16-chr",
        "tailscale0%100.64.0.7",
        "a/b",
    ] {
        assert_eq!(read(line), None, "{line}");
    }
}

/// AC1, AC4 and AC5: the Core is asked before anything is written, for what is then written.
#[test]
fn the_core_is_asked_before_anything_changes() {
    for (line, addresses, has_overlay) in [
        (
            "192.168.1.10 127.0.0.1",
            &["192.168.1.10", "127.0.0.1"][..],
            false,
        ),
        ("192.168.1.10 tailscale0", &["192.168.1.10"], true),
        ("tailscale0", &[], true),
        ("100.64.0.7%tailscale0", &[], true),
        ("--private-addresses", &[], false),
    ] {
        let mut host = Scripted::new(line);
        assert_eq!(host.run(), Ok(()), "{line}");
        let interface = InterfaceName::new("tailscale0").expect("a name");
        let overlay = OverlayAddress::new(interface, ip("100.64.0.7"));
        let exposure = Exposure {
            addresses: addresses.iter().copied().map(ip).collect(),
            overlay: overlay.filter(|_| has_overlay),
        };
        let asked = Step::Asked(AdminRequest::Listen {
            exposure: exposure.clone(),
            is_acknowledged: false,
        });
        assert_eq!(host.steps, [asked, Step::Changed(exposure)], "{line}");
        for address in addresses {
            assert!(host.said.contains(address), "{}", host.said);
        }
        assert_eq!(
            host.said.contains("Overlay network: 100.64.0.7"),
            has_overlay
        );
        assert!(!host.said.contains("INTERNET"), "{}", host.said);
        assert!(!host.said.contains("does not have"), "{}", host.said);
    }
}

fn refused_by_the_core(code: &'static str) -> AskError {
    AskError::Refused(ClientError {
        code: ErrorCode::from_static(code),
        message_key: MessageKey::from_static("error.any"),
        retry_class: RetryClass::NotRetryable,
    })
}

/// AC2: the refusal is the Core's, and nothing is written after one, nor after no answer.
#[test]
fn nothing_changes_unless_the_core_says_that_it_may() {
    for (error, words) in [
        (
            refused_by_the_core("admin.public_address"),
            "--acknowledge-public-exposure",
        ),
        (AskError::NoAnswer, "is not known"),
        (refused_by_the_core("admin.done_unrecorded"), "It was done"),
    ] {
        let mut host = Scripted::new("198.51.100.7");
        host.answers = vec![Err(error)];
        let said = host.run().expect_err("refused");
        assert!(said.contains(words), "{said}");
        assert!(!host.has_changed() && host.asked().len() == 1);
    }
    let mut host = Scripted::new("198.51.100.7");
    host.answers = vec![Ok(AdminReply::NotListeningKept)];
    host.run().expect_err("the answer to another question");
    assert!(!host.has_changed());
    // With the word, the Core is told of it.
    let mut host = Scripted::new("198.51.100.7 --acknowledge-public-exposure");
    assert_eq!(host.run(), Ok(()));
    assert!(matches!(
        host.asked()[..],
        [AdminRequest::Listen {
            is_acknowledged: true,
            ..
        }]
    ));
    assert!(host.has_changed() && host.said.contains("THE INTERNET MAY REACH"));
}

/// AC4 and AC5: what this host cannot do is refused with its reason, and recorded.
#[test]
fn what_the_host_cannot_do_is_recorded_as_refused() {
    let many = (0..=MAX_SETUP_ADDRESSES).map(|i| format!("10.0.{}.{}", i / 256, i % 256));
    let many = many.collect::<Vec<_>>().join(" ");
    for (line, why) in [
        ("tailscale0 wg0", "one overlay network at most"),
        ("wg0", "no interface of that name"),
        ("100.64.0.8%tailscale0", "before the %"),
        ("192.168.1.10%tailscale0", "before the %"),
        ("fe80::1", "link-local"),
        ("224.0.0.1", "no address of one host"),
        ("ff02::1", "no address of one host"),
        ("255.255.255.255", "no address of one host"),
        ("0.0.0.0 192.168.1.10", "every address"),
        (":: tailscale0", "every address"),
        (&many, "more than the"),
    ] {
        // An acknowledgement changes nothing of it.
        for line in [
            line.to_owned(),
            format!("{line} --acknowledge-public-exposure"),
        ] {
            let mut host = Scripted::new(&line);
            let said = host.run().expect_err("refused");
            assert!(
                said.contains(why) && said.contains("Nothing was changed"),
                "{said}"
            );
            assert_eq!(
                host.asked(),
                [AdminRequest::NotListening(NotListening::Refused)]
            );
            assert!(!host.has_changed());
        }
    }
    let mut host = Scripted::new("192.168.1.10");
    host.others = vec!["/etc/systemd/system/vilicus-gateway.socket.d/addresses.conf".into()];
    let said = host.run().expect_err("refused");
    assert!(
        said.contains("reverse proxy") && said.contains("socket.d/addresses.conf"),
        "{said}"
    );
    assert_eq!(
        host.asked(),
        [AdminRequest::NotListening(NotListening::Refused)]
    );
    // A refusal that cannot be recorded is one all the same, and says so.
    let mut host = Scripted::new("wg0");
    host.answers = vec![Err(refused_by_the_core("admin.core_db_failed"))];
    let said = host.run().expect_err("refused");
    assert!(
        said.contains("no interface") && said.contains("core.db could not"),
        "{said}"
    );
}

/// AC5: the address is that of the shared space alone, and the operator chooses among several.
#[test]
fn the_address_of_an_overlay_is_found_or_asked_for() {
    let mut host = Scripted::new("tailscale0");
    host.own = vec![ip("192.168.1.10"), ip("fd00::10")];
    let said = host.run().expect_err("refused");
    assert!(said.contains("no address in 100.64.0.0/10"), "{said}");
    let several = ["100.64.0.7", "100.64.9.1"].map(ip);
    let mut host = Scripted::new("tailscale0");
    host.own = several.into();
    let said = host.run().expect_err("refused");
    for one in several {
        assert!(said.contains(&format!(" {one}%tailscale0")), "{said}");
        let mut host = Scripted::new(&format!("{one}%tailscale0"));
        host.own = several.into();
        assert_eq!(host.run(), Ok(()));
        let [AdminRequest::Listen { exposure, .. }] = &host.asked()[..] else {
            panic!("{:?}", host.steps)
        };
        let overlay = exposure.overlay.as_ref().expect("one");
        assert_eq!(overlay.address(), one);
    }
}

/// AC4: a change that did not hold is recorded, and the operator knows what does.
#[test]
fn a_change_that_does_not_hold_is_told_to_the_core() {
    for (changed, how, words) in [
        (
            Changed::PutBack { serves: true },
            NotListening::PutBack,
            "It listens where it did before",
        ),
        (
            Changed::PutBack { serves: false },
            NotListening::PutBack,
            "does not run with it either",
        ),
        (Changed::InDoubt, NotListening::InDoubt, "IS NOT KNOWN"),
    ] {
        let mut host = Scripted::new("192.168.1.10");
        host.changed = changed;
        let said = host.run().expect_err("it does not hold");
        assert!(said.contains(words), "{said}");
        assert_eq!(host.asked().last(), Some(&AdminRequest::NotListening(how)));
        assert!(matches!(host.steps[1], Step::Changed(_)));
        assert!(host.said.is_empty(), "{}", host.said);
    }
}

#[test]
fn what_the_operator_may_not_expect_is_said() {
    let mut host = Scripted::new("192.168.1.11 127.0.0.2");
    host.changed = Changed::Holds {
        is_content_closed: true,
    };
    assert_eq!(host.run(), Ok(()));
    assert!(
        host.said.contains("does not have 192.168.1.11 now"),
        "{}",
        host.said
    );
    assert!(host.said.contains(CONTENT_SOCKET), "{}", host.said);
    let mut host = Scripted::new("100.64.0.7 --acknowledge-public-exposure");
    assert_eq!(host.run(), Ok(()));
    assert!(host.said.contains("name its interface"), "{}", host.said);
    // The change holds, and the operator must not take it for one that failed.
    let mut host = Scripted::new("192.168.1.10");
    host.is_full = true;
    let said = host.run().expect_err("it is full");
    assert!(
        said.starts_with("Vilicus listens as you said, but"),
        "{said}"
    );
}

fn at(addresses: &[&str]) -> Exposure {
    Exposure {
        addresses: addresses.iter().copied().map(ip).collect(),
        overlay: None,
    }
}

/// AC1: the files are there before the Gateway starts again, and those from before are back when it does not serve.
#[test]
fn a_setting_that_does_not_serve_is_put_back() {
    let units = std::env::temp_dir().join(format!("vilicus-listen-{}", std::process::id()));
    std::fs::create_dir(&units).expect("made");
    let of = |exposure: &Exposure| Setting::of(exposure);
    let there = || Setting::read(&units).expect("read");
    let (first, second) = (at(&["192.168.1.10"]), at(&["192.168.1.11"]));
    let done = change(&units, &first, &mut |now, before| {
        assert_eq!((now, before), (&of(&first), &of(&at(&[]))));
        assert_eq!(there(), of(&first));
        Ok(())
    });
    assert_eq!(done, HOLDS);
    for serves in [true, false] {
        let seen = RefCell::new(Vec::new());
        let done = change(&units, &second, &mut |now, before| {
            assert_eq!(there(), *now);
            seen.borrow_mut().push((now.clone(), before.clone()));
            // The first is the new one, which never serves.
            match (seen.borrow().len(), serves) {
                (2, true) => Ok(()),
                _ => Err(io::ErrorKind::Other.into()),
            }
        });
        assert_eq!(done, Changed::PutBack { serves });
        let turns = [(of(&second), of(&first)), (of(&first), of(&second))];
        assert_eq!(seen.into_inner(), turns);
        assert_eq!(there(), of(&first));
    }
    // What cannot be put back is said to be so.
    let done = change(&units, &second, &mut |_, _| {
        let socket = units.join("vilicus-gateway.socket.d");
        std::fs::remove_dir_all(&socket).expect("removed");
        std::fs::write(&socket, "").expect("written");
        Err(io::ErrorKind::Other.into())
    });
    assert_eq!(done, Changed::InDoubt);
    std::fs::remove_dir_all(units).expect("removed");
}
