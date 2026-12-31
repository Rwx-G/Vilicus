//! Story 11.2: what root types, what this host can do of it, and what becomes of the setting when it does not hold.

use std::cell::RefCell;

use vilicus_core::host_cli::{
    AuditAdminReply, AuditAdminRequest, ClientError, ErrorCode, Listening, MessageKey, RetryClass,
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

fn open(to_all: &[&str], on_overlay: &[&str]) -> Open {
    let of = |addresses: &[&str]| {
        let addresses = addresses.iter().map(|one| one.parse().expect("an address"));
        addresses.collect()
    };
    Open {
        to_all: of(to_all),
        on_overlay: of(on_overlay),
        not_known: Vec::new(),
    }
}

/// What is open when `exposure` holds.
fn as_asked(exposure: &Exposure) -> Open {
    let [client, content, setup] = PORTS;
    let own = ["127.0.0.1", "192.168.1.10"].map(ip);
    let addresses = match &exposure.addresses[..] {
        [] => &own[..],
        named => named,
    };
    let at = |addresses: &[IpAddr], port| {
        let addresses = addresses
            .iter()
            .map(move |address| SocketAddr::new(*address, port));
        addresses.collect::<Vec<_>>()
    };
    let overlay: Vec<IpAddr> = exposure
        .overlay
        .iter()
        .map(OverlayAddress::address)
        .collect();
    Open {
        to_all: [
            at(addresses, client),
            at(addresses, content),
            at(&own[..1], setup),
        ]
        .concat(),
        on_overlay: [at(&overlay, client), at(&overlay, content)].concat(),
        not_known: Vec::new(),
    }
}

/// What became of one step after the other, whoever did it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    Asked(AdminRequest),
    Said(String),
    Begun,
    Changed(Exposure),
    Ended,
}

/// The host of an operator who typed `words`, with a Core that answers as the test says.
struct Scripted {
    words: Vec<OsString>,
    own: Vec<IpAddr>,
    others: Vec<PathBuf>,
    changed: Changed,
    /// What the kernel has open; `None` when it cannot be looked at.
    before: Option<Open>,
    /// The same after the change; as root asked, unless the test says.
    after: Option<Option<Open>>,
    was_cut_short: bool,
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
            before: Some(open(&["127.0.0.1:443", "192.168.1.10:443"], &[])),
            after: None,
            was_cut_short: false,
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
            _ => None,
        };
        self.steps.iter().filter_map(asked).collect()
    }

    /// How the Core was told that it ended.
    fn end(&self) -> (ListenEnd, Option<Listening>) {
        match self.asked().pop() {
            Some(AdminRequest::ListenEnded { end, listening }) => (end, listening),
            other => panic!("{other:?}"),
        }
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

    fn open(&mut self) -> io::Result<Open> {
        let open = match self.has_changed() {
            true => self.after.clone().expect("the test says it"),
            false => self.before.clone(),
        };
        open.ok_or(io::ErrorKind::PermissionDenied.into())
    }

    fn begun(&mut self) -> io::Result<bool> {
        self.steps.push(Step::Begun);
        Ok(self.was_cut_short)
    }

    fn ended(&mut self) {
        self.steps.push(Step::Ended);
    }

    fn change(&mut self, exposure: &Exposure) -> Changed {
        assert!(self.is_held, "another process may change them too");
        self.steps.push(Step::Changed(exposure.clone()));
        self.after.get_or_insert_with(|| Some(as_asked(exposure)));
        self.changed
    }
}

impl Host for Scripted {
    fn say(&mut self, text: &str) -> Result<(), Failure> {
        if self.is_full {
            return Err(Failure::Output(io::ErrorKind::StorageFull.into()));
        }
        self.said.push_str(text);
        self.steps.push(Step::Said(text.to_owned()));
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
            AdminRequest::ListenEnded { .. } if self.answers.is_empty() => {
                Ok(AdminReply::ListenEndKept)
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
    for (line, is_private) in [
        ("tailscale0", false),
        ("--private-addresses tailscale0", true),
    ] {
        let asked = read(line).expect("read");
        assert_eq!((asked.addresses.len(), asked.interfaces.len()), (0, 1));
        assert_eq!(asked.is_private, is_private);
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

/// AC1, AC4 and AC5: the Core is asked before anything is written, for what is then written, and told what is open then.
#[test]
fn the_core_is_asked_before_anything_changes() {
    for (line, addresses, has_overlay) in [
        (
            "192.168.1.10 127.0.0.1",
            &["192.168.1.10", "127.0.0.1"][..],
            false,
        ),
        (
            "192.168.1.10 127.0.0.1 tailscale0",
            &["192.168.1.10", "127.0.0.1"],
            true,
        ),
        ("--private-addresses tailscale0", &[], true),
        ("--private-addresses 100.64.0.7%tailscale0", &[], true),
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
        let steps = [
            Step::Begun,
            Step::Asked(AdminRequest::Listen {
                exposure: exposure.clone(),
                is_acknowledged: false,
            }),
            Step::Changed(exposure),
            Step::Asked(AdminRequest::ListenEnded {
                end: ListenEnd::Held,
                listening: Some(Listening {
                    is_public: false,
                    has_overlay,
                }),
            }),
            Step::Ended,
            Step::Said(host.said.clone()),
        ];
        assert_eq!(host.steps, steps, "{line}");
        for address in addresses {
            assert!(host.said.contains(address), "{}", host.said);
        }
        assert_eq!(host.said.contains("overlay network, for who"), has_overlay);
        let is_default = addresses.is_empty() && !has_overlay;
        assert_eq!(host.said.contains(WAY_BACK), !is_default, "{}", host.said);
        for words in ["INTERNET", "does not have", "NO OTHER DEVICE", "setup page"] {
            assert!(!host.said.contains(words), "{}", host.said);
        }
    }
}

fn refused_by_the_core(code: &'static str) -> AskError {
    AskError::Refused(ClientError {
        code: ErrorCode::from_static(code),
        message_key: MessageKey::from_static("error.any"),
        retry_class: RetryClass::NotRetryable,
    })
}

/// AC2: the refusal is the Core's, and nothing is written after one.
#[test]
fn nothing_changes_unless_the_core_says_that_it_may() {
    let mut host = Scripted::new("198.51.100.7");
    host.answers = vec![Err(refused_by_the_core("admin.public_address"))];
    let said = host.run().expect_err("refused");
    assert!(said.contains("--acknowledge-public-exposure"), "{said}");
    assert!(!host.has_changed() && host.asked().len() == 1);
    assert_eq!(host.steps.last(), Some(&Step::Ended));
    // The adults still wait for a word on an earlier change, which this one does not take away.
    let mut host = Scripted::new("198.51.100.7");
    host.was_cut_short = true;
    host.answers = vec![Err(refused_by_the_core("admin.public_address"))];
    host.run().expect_err("refused");
    assert!(!host.has_changed() && host.said.contains("cut short"));
    assert!(matches!(host.end(), (ListenEnd::PutBack, Some(_))));
    // With the word, the Core is told of it.
    let mut host = Scripted::new("198.51.100.7 --acknowledge-public-exposure");
    assert_eq!(host.run(), Ok(()));
    let first = host.asked().swap_remove(0);
    assert!(matches!(
        first,
        AdminRequest::Listen {
            is_acknowledged: true,
            ..
        }
    ));
    assert!(host.has_changed() && host.said.contains("THE INTERNET MAY REACH"));
    assert!(
        host.said.contains("is on the loopback of this host alone"),
        "{}",
        host.said
    );
}

/// AC4: when nobody knows what the Core made of it, nothing is written, and the adults are told where Vilicus listens, by
/// whoever answers first: this command, or the next one that `vilicus status` asks for.
#[test]
fn a_core_that_gives_no_clear_answer_changes_nothing() {
    let unclear = || {
        [
            Err(AskError::NoAnswer),
            Err(refused_by_the_core("admin.done_unrecorded")),
            Err(refused_by_the_core("admin.done_conflict")),
            Ok(AdminReply::ListenEndKept),
        ]
    };
    for answer in unclear() {
        let mut host = Scripted::new("198.51.100.7 --acknowledge-public-exposure");
        host.answers = vec![answer];
        host.run().expect_err("not clear");
        assert!(!host.has_changed());
        let listening = Some(Listening {
            is_public: false,
            has_overlay: false,
        });
        assert_eq!(host.end(), (ListenEnd::PutBack, listening));
        assert_eq!(host.steps.last(), Some(&Step::Ended));
    }
    for answer in unclear() {
        let mut host = Scripted::new("198.51.100.7 --acknowledge-public-exposure");
        host.answers = vec![answer, Err(AskError::NoAnswer)];
        host.run().expect_err("not clear");
        assert!(!host.has_changed() && !host.steps.contains(&Step::Ended));
    }
}

/// AC4: whatever was written, root and the adults are told what is open, and the file that may be why.
#[test]
fn it_holds_when_nothing_else_is_open() {
    let public = |address: &str| open(&["127.0.0.1:443", "192.168.1.10:443", address], &[]);
    let mut unknown = open(&["127.0.0.1:443", "192.168.1.10:443"], &[]);
    unknown.not_known = vec!["100.64.0.7:443".parse().expect("one")];
    for (after, words, is_public) in [
        (
            Some(public("198.51.100.7:443")),
            "there too: 198.51.100.7:443",
            Some(true),
        ),
        (
            Some(public("192.168.1.11:443")),
            "there too: 192.168.1.11:443",
            Some(false),
        ),
        (
            Some(public("192.168.1.10:9000")),
            "there too: 192.168.1.10:9000",
            Some(false),
        ),
        (
            Some(open(&["192.168.1.10:443"], &[])),
            "does not listen on: 127.0.0.1",
            Some(false),
        ),
        (
            Some(open(
                &["127.0.0.1:443", "192.168.1.10:443"],
                &["100.64.0.7:443"],
            )),
            "there too: 100.64.0.7:443",
            Some(false),
        ),
        (
            Some(unknown),
            "not known who reaches it there: 100.64.0.7:443",
            None,
        ),
        (None, "IS NOT KNOWN", None),
    ] {
        let mut host = Scripted::new("127.0.0.1 192.168.1.10");
        host.after = Some(after);
        let said = host.run().expect_err("it does not hold");
        assert!(
            said.contains(words) && said.contains("DOES NOT LISTEN AS YOU SAID"),
            "{said}"
        );
        assert_eq!(said.contains("INTERNET"), is_public == Some(true), "{said}");
        let (end, listening) = host.end();
        assert_eq!(end, ListenEnd::InDoubt);
        assert_eq!(listening.map(|listening| listening.is_public), is_public);
        assert!(host.said.is_empty(), "{}", host.said);
    }
}

/// What the change ends is told before the Core is asked, and that it is not known when it is so.
#[test]
fn what_a_change_ends_is_told_first() {
    let before = || {
        open(
            &["127.0.0.1:443", "198.51.100.7:443", "198.51.100.7:8443"],
            &["100.64.0.7:443"],
        )
    };
    for (line, ended, kept) in [
        (
            "127.0.0.1",
            &["198.51.100.7", "100.64.0.7"][..],
            &["127.0.0.1"][..],
        ),
        (
            "--private-addresses",
            &["198.51.100.7", "100.64.0.7"],
            &["127.0.0.1"],
        ),
        (
            "--private-addresses tailscale0",
            &["198.51.100.7"],
            &["127.0.0.1", "100.64.0.7"],
        ),
        ("127.0.0.1 198.51.100.7 tailscale0", &[], &[]),
        ("0.0.0.0", &["100.64.0.7"], &["198.51.100.7"]),
    ] {
        let mut host = Scripted::new(&format!("{line} --acknowledge-public-exposure"));
        host.before = Some(before());
        host.run().expect("it holds");
        let first = match &host.steps[0] {
            Step::Said(said) => said.as_str(),
            _ => "",
        };
        for address in ended {
            assert!(first.contains(address), "{line}: {first}");
        }
        for address in kept {
            assert!(!first.contains(address), "{line}: {first}");
        }
        assert_eq!(first.is_empty(), ended.is_empty(), "{line}: {first}");
    }
    let mut host = Scripted::new("127.0.0.1");
    host.before = None;
    host.run().expect("it holds");
    assert!(
        matches!(&host.steps[0], Step::Said(said) if said.contains("not known what this ends"))
    );
}

const REFUSED: AdminRequest = AdminRequest::ListenEnded {
    end: ListenEnd::Refused,
    listening: None,
};

/// AC4 and AC5: what this host cannot do is refused with its reason, and recorded.
#[test]
fn what_the_host_cannot_do_is_recorded_as_refused() {
    let many = (0..=MAX_SETUP_ADDRESSES).map(|i| format!("10.0.{}.{}", i / 256, i % 256));
    let many = many.collect::<Vec<_>>().join(" ");
    for (line, why) in [
        ("tailscale0", "--private-addresses <interface>"),
        ("127.0.0.1 tailscale0 wg0", "one overlay network at most"),
        ("127.0.0.1 wg0", "no interface of that name"),
        ("127.0.0.1 100.64.0.8%tailscale0", "before the %"),
        ("127.0.0.1 192.168.1.10%tailscale0", "before the %"),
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
            assert_eq!(host.asked(), [REFUSED]);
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
    assert_eq!(host.asked(), [REFUSED]);
    // A refusal that cannot be recorded is one all the same, and says so.
    let mut host = Scripted::new("127.0.0.1 wg0");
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
    let mut host = Scripted::new("--private-addresses tailscale0");
    host.own = vec![ip("192.168.1.10"), ip("fd00::10")];
    let said = host.run().expect_err("refused");
    assert!(said.contains("no address in 100.64.0.0/10"), "{said}");
    let several = ["100.64.0.7", "100.64.9.1"].map(ip);
    let mut host = Scripted::new("--private-addresses tailscale0");
    host.own = several.into();
    let said = host.run().expect_err("refused");
    for one in several {
        assert!(said.contains(&format!(" {one}%tailscale0")), "{said}");
        let mut host = Scripted::new(&format!("--private-addresses {one}%tailscale0"));
        host.own = several.into();
        assert_eq!(host.run(), Ok(()));
        let [AdminRequest::Listen { exposure, .. }, _] = &host.asked()[..] else {
            panic!("{:?}", host.steps)
        };
        let overlay = exposure.overlay.as_ref().expect("one");
        assert_eq!(overlay.address(), one);
    }
}

/// AC4: a change that did not hold is recorded, and the operator and the adults know what does.
#[test]
fn a_change_that_does_not_hold_is_told_to_the_core() {
    for (changed, end, words) in [
        (
            Changed::PutBack { serves: true },
            ListenEnd::PutBack,
            "in its place again.",
        ),
        (
            Changed::PutBack { serves: false },
            ListenEnd::PutBack,
            "does not with the setting from before",
        ),
        (
            Changed::InDoubt,
            ListenEnd::InDoubt,
            "could not be put back",
        ),
    ] {
        for is_public in [Some(true), Some(false), None] {
            let mut host = Scripted::new("127.0.0.1");
            host.changed = changed;
            let address = match is_public {
                Some(true) => "198.51.100.7:443",
                _ => "192.168.1.10:443",
            };
            host.after = Some(is_public.map(|_| open(&[address], &[])));
            let said = host.run().expect_err("it does not hold");
            assert!(said.contains(words), "{said}");
            assert_eq!(said.contains("IS NOT KNOWN"), is_public.is_none(), "{said}");
            assert_eq!(said.contains("INTERNET"), is_public == Some(true), "{said}");
            let (told, listening) = host.end();
            assert_eq!((told, listening.map(|one| one.is_public)), (end, is_public));
            assert_eq!(host.steps.last(), Some(&Step::Ended));
        }
    }
    // The adults were not told, and `vilicus status` is to say so.
    let mut host = Scripted::new("127.0.0.1");
    host.answers.push(Err(AskError::NoAnswer));
    let said = host.run().expect_err("not recorded");
    assert!(said.contains("the adults were not told"), "{said}");
    assert!(!host.steps.contains(&Step::Ended));
}

#[test]
fn what_the_operator_may_not_expect_is_said() {
    let mut host = Scripted::new("192.168.1.11 127.0.0.2");
    host.changed = Changed::Holds {
        is_content_closed: true,
    };
    assert_eq!(host.run(), Ok(()));
    for words in [
        "does not have 192.168.1.11 now",
        "NO OTHER DEVICE",
        CONTENT_SOCKET,
    ] {
        assert!(host.said.contains(words), "{}", host.said);
    }
    let mut host = Scripted::new("100.64.0.7 --acknowledge-public-exposure");
    assert_eq!(host.run(), Ok(()));
    assert!(host.said.contains("name its interface"), "{}", host.said);
    // The change holds, and the operator must not take it for one that failed.
    let mut host = Scripted::new("192.168.1.10 127.0.0.1");
    host.is_full = true;
    let said = host.run().expect_err("it is full");
    assert!(
        said.starts_with("Vilicus listens as you said, but"),
        "{said}"
    );
    assert_eq!(host.end().0, ListenEnd::Held);
}

/// What `vilicus status` goes by, whatever became of the command.
#[test]
fn a_change_that_was_cut_short_is_seen_once_no_command_is_at_it() {
    let lock = std::env::temp_dir().join(format!("vilicus-listen-lock-{}", std::process::id()));
    let is_cut_short = || is_cut_short_in(&lock).expect("read");
    assert!(!is_cut_short());
    let hold = || HostSockets {
        lock: Some(only_one(&lock, LOCKED).expect("held")),
    };
    let mut sockets = hold();
    assert!(!is_cut_short());
    assert!(!sockets.begun().expect("written"));
    assert!(!is_cut_short(), "the command is at it");
    drop(sockets);
    assert!(is_cut_short());
    let mut sockets = hold();
    assert!(sockets.begun().expect("written"));
    sockets.ended();
    drop(sockets);
    assert!(!is_cut_short());
    std::fs::remove_file(lock).expect("removed");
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
    // Where nothing can be written, nothing was, and all is as before.
    let file = units.join("vilicus-gateway.socket.d/addresses.conf.new");
    std::fs::create_dir(&file).expect("made");
    let done = change(&units, &second, &mut |now, _| {
        assert_eq!(*now, of(&first));
        Ok(())
    });
    assert_eq!(done, Changed::PutBack { serves: true });
    std::fs::remove_dir(&file).expect("removed");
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
