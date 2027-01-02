//! Story 11.1: what root reads of an instance that is well, of one that is not, and of one of which nobody answers.

use std::io::ErrorKind;

use vilicus_core::host_cli::{
    ActionName, AuditAdminReply, AuditAdminRequest, AuditFlaw, ClientError, DeadLetterHealth,
    DeadLetters, EgressHealth, ErrorCode, Id, MessageKey, ModuleName, OneTimeToken, PendingSetup,
    ReadyCertificate, RetryClass, SecretText, SuspendedDelays, TokenStatus, UtcMillis,
};

use super::super::COMMANDS;
use super::super::finish::tests::{administrator, at};
use super::super::host_secret::{Copied, Judged, Told, Untried};
use super::*;

/// A host that is as the test says, and what it was told.
struct Scripted {
    observed: Option<Result<Observed, Failure>>,
    said: String,
    is_full: bool,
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
        panic!("this command asks nothing")
    }

    fn answer(&mut self, _: &str) -> Result<String, Failure> {
        panic!("this command asks nothing")
    }

    fn secret(&mut self, _: &str) -> Result<SecretText, Failure> {
        panic!("this command asks nothing")
    }

    fn ask(&mut self, _: AdminRequest) -> Result<AdminReply, Failure> {
        panic!("it asks everybody at once")
    }

    fn ask_audit_writer(&mut self, _: AuditAdminRequest) -> Result<AuditAdminReply, Failure> {
        panic!("it asks everybody at once")
    }

    fn ask_with_secret(&mut self, _: AdminRequest, _: &SecretText) -> Result<AdminReply, Failure> {
        panic!("this command has no secret to send")
    }

    fn hold_finish(&mut self) -> Result<(), Failure> {
        panic!("this command finishes nothing")
    }

    fn restart_gateway(&mut self) -> Result<(), Failure> {
        panic!("this command starts nothing again")
    }

    fn local_time(&mut self, at: UtcMillis) -> String {
        format!("<{}>", at.as_millis())
    }

    fn observe(&mut self) -> Result<Observed, Failure> {
        self.observed.take().expect("once")
    }
}

/// What the command shows, and the status it ends with.
fn shown(observed: Observed) -> (String, u8) {
    let mut host = Scripted {
        observed: Some(Ok(observed)),
        said: String::new(),
        is_full: false,
    };
    let status = status(&mut host).map_or_else(|failure| failure.status(), |()| 0);
    let readable = |one: char| one == '\n' || !one.is_control();
    assert!(
        host.said.ends_with('\n') && host.said.chars().all(readable),
        "{}",
        host.said
    );
    (host.said, status)
}

const WELL: [UnitState; 4] = [UnitState::Runs; 4];

/// The sockets of an instance that is set up, listening at these addresses, without an overlay network.
fn listening_at(addresses: &[&str]) -> Listening {
    let mut sockets = SOCKETS.map(|_| SocketState::MISSING);
    for (socket, port) in sockets.iter_mut().zip([443, 8443]) {
        socket.state = UnitState::Runs;
        let address = |one: &&str| SocketAddr::new(one.parse().expect("an address"), port);
        socket.addresses = addresses.iter().map(address).collect();
    }
    sockets[2].state = UnitState::Stopped;
    let open = sockets.iter().flat_map(|socket| socket.addresses.clone());
    Listening {
        open: Some(Open::told_apart(open.collect(), &sockets)),
        sockets: Some(sockets),
        own: Some(
            ["127.0.0.1", "10.0.0.10"]
                .map(|one| one.parse().expect("one"))
                .into(),
        ),
        is_cut_short: false,
    }
}

/// An instance that is well but for where it listens.
fn with_listening(listening: Listening) -> (String, u8) {
    shown(Observed {
        listening,
        ..observed(well())
    })
}

/// Story 11.2: where Vilicus listens is told, with whether it is public, which root knows and is nothing to see to.
#[test]
fn the_addresses_of_the_sockets_are_told() {
    let (said, status) = with_listening(listening_at(&["127.0.0.1", "10.0.0.10", "fd00::10"]));
    assert_eq!(status, 0, "{said}");
    for one in [
        "127.0.0.1:443, 10.0.0.10:443, [fd00::10]:443",
        "10.0.0.10:8443",
    ] {
        assert!(said.contains(one), "{said}");
    }
    assert!(said.contains("The setup             not open"), "{said}");
    assert!(
        !said.contains("Overlay") && !said.contains("internet"),
        "{said}"
    );
    assert!(!said.contains("is not shown"), "{said}");
    // One of the shared space that no overlay socket has is public too, as the command says.
    for public in ["198.51.100.7", "0.0.0.0", "::", "100.64.0.7"] {
        let (said, status) = with_listening(listening_at(&["10.0.0.10", public]));
        assert_eq!(status, 0, "{said}");
        assert!(said.contains("the internet may reach Vilicus"), "{said}");
    }
    let many: Vec<String> = (10..30).map(|i| format!("10.0.0.{i}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let (said, _) = with_listening(listening_at(&many));
    assert!(said.contains("10.0.0.17:443 and 12 more"), "{said}");
    let (said, status) = with_listening(listening_at(&["127.0.0.1"]));
    assert_eq!(status, 0, "{said}");
    assert!(said.contains("Only this host reaches these"), "{said}");
    let (said, status) = with_listening(listening_at(&["127.0.0.1", "10.0.0.11"]));
    assert_eq!(status, 5);
    assert!(said.contains("--private-addresses"), "{said}");
}

/// Story 11.2: the status goes by what the kernel has open. What was written and does not hold yet, in either direction, and
/// a change that nobody ended, are to be seen to, and what cannot be looked at is not known.
#[test]
fn what_is_written_is_never_taken_for_what_is_open() {
    let differs = "What is written of where Vilicus listens is not what it does";
    for (written, open, is_public) in [
        ("10.0.0.10", "198.51.100.7", true),
        ("198.51.100.7", "10.0.0.10", false),
    ] {
        let mut listening = listening_at(&[written]);
        listening.open = listening_at(&[open]).open;
        let (said, status) = with_listening(listening);
        assert_eq!(status, 5);
        assert!(
            said.contains(differs) && said.contains(&format!("{open}:443")),
            "{said}"
        );
        assert_eq!(said.contains("the internet may reach"), is_public, "{said}");
        assert!(!said.contains(&format!("{written}:443")), "{said}");
    }
    let mut listening = listening_at(&["10.0.0.10"]);
    listening.sockets.as_mut().expect("there")[0].is_unread = true;
    let (said, status) = with_listening(listening);
    assert!(status == 5 && said.contains(differs), "{said}");
    // The setup that the Gateway let go of is nothing to see to; the page of the client is.
    for (place, status_of_it) in [(0, 5), (2, 0)] {
        let mut listening = listening_at(&["10.0.0.10"]);
        let socket = &mut listening.sockets.as_mut().expect("there")[place];
        socket.state = UnitState::Runs;
        socket.addresses = vec!["10.0.0.10:8444".parse().expect("an address")];
        let (said, status) = with_listening(listening);
        assert_eq!(status, status_of_it, "{said}");
    }
    let mut listening = listening_at(&["10.0.0.10"]);
    listening.is_cut_short = true;
    let (said, status) = with_listening(listening);
    assert!(status == 5 && said.contains("cut short"), "{said}");
    for has_sockets in [false, true] {
        let mut listening = listening_at(&["10.0.0.10"]);
        listening.open = None;
        listening.sockets = listening.sockets.filter(|_| has_sockets);
        let (said, status) = with_listening(listening);
        assert!(
            status == 5 && said.contains("IT IS NOT KNOWN WHETHER"),
            "{said}"
        );
        assert!(!said.contains("10.0.0.10"), "{said}");
    }
}

/// Story 11.2, AC5: an overlay network that was named and is not listened on is something to see to; the Gateway that
/// does not run is told already.
#[test]
fn an_overlay_network_that_is_not_served_is_to_be_seen_to() {
    let place = SOCKETS.iter().position(|unit| *unit == OVERLAY_SOCKET);
    let of = |state| {
        let mut listening = listening_at(&["10.0.0.10"]);
        let sockets = listening.sockets.as_mut().expect("there");
        let address: SocketAddr = "100.64.0.7:443".parse().expect("an address");
        let overlay = &mut sockets[place.expect("one")];
        overlay.state = state;
        overlay.is_bound = true;
        overlay.addresses = vec![address];
        let mut open = listening.open.take().expect("there").to_all;
        open.push(address);
        listening.open = Some(Open::told_apart(open, sockets));
        listening
    };
    let (said, status) = with_listening(of(UnitState::Runs));
    assert_eq!(status, 0, "{said}");
    assert!(
        said.contains("Overlay network       100.64.0.7:443"),
        "{said}"
    );
    assert!(!said.contains("internet"), "{said}");
    for state in [UnitState::Failed, UnitState::Stopped, UnitState::Starts] {
        let (said, status) = with_listening(of(state));
        assert_eq!(status, 5);
        assert!(said.contains("restart vilicus-gateway` has"), "{said}");
        // The Gateway has a socket that nobody can tell the interface of.
        assert!(
            said.contains("Not known for whom    100.64.0.7:443"),
            "{said}"
        );
    }
    let mut observed = observed(well());
    observed.listening = of(UnitState::Stopped);
    observed.units = Some([
        UnitState::Runs,
        UnitState::Stopped,
        UnitState::Runs,
        UnitState::Runs,
    ]);
    let (said, _) = shown(observed);
    assert!(
        !said.contains("on the overlay network that was named"),
        "{said}"
    );
    assert!(said.contains("at another port is not shown"), "{said}");
}

/// A certificate that browsers take.
fn good(is_near: bool) -> CertificateHealth {
    CertificateHealth {
        finding: CertificateFinding::Ready(ReadyCertificate {
            valid_until: at(8),
            has_own_authority: false,
        }),
        ends: Some(at(8)),
        is_near,
    }
}

/// An instance that is set up, and of which everything is well.
fn well() -> InstanceHealth {
    InstanceHealth {
        now: at(1_000),
        entry: EntryState::InLog,
        core_db: CoreDbState::Answers,
        is_starting: false,
        is_stopped: false,
        wrappers: Some(WrappersState::Opens),
        log_end: LogEnd::Compared,
        gateway: GatewayHealth::Alive {
            certificate: Some(good(false)),
        },
        setup: Some(SetupStatus::Done(administrator(None))),
        first_member: None,
        kept: Some(KeptHealth {
            kill_switch_since: None,
            suspension: None,
            is_log_cut: false,
            is_log_replaced: false,
            check: Some(ChainCheck {
                at: at(500),
                result: ChainResult::Whole { entries: 41 },
                is_cut_since: false,
                is_replaced_since: false,
            }),
            is_first_check_late: false,
            counter_findings: Vec::new(),
            not_as_sent: None,
            audit_sink: None,
            unreached: Vec::new(),
            members: Vec::new(),
            additions: Vec::new(),
        }),
        egress: Some(EgressHealth {
            failed: 0,
            is_told: false,
            is_checked: true,
        }),
        files: Vec::new(),
        dead_letters: Some(DeadLetters {
            oldest: Vec::new(),
            count: 0,
            unasked: 0,
            unused: 0,
        }),
    }
}

/// The secret of a host without a TPM. No other one that it has opens the keys.
fn secret(judged: Judged, copy: Copied) -> Told {
    Told {
        judged,
        closed: Vec::new(),
        copy,
        is_kept: true,
        has_way: copy == Copied::OpensThem,
        untried: None,
    }
}

fn observed(health: InstanceHealth) -> Observed {
    Observed {
        units: Some(WELL),
        listening: listening_at(&["127.0.0.1"]),
        core: Ok(AdminReply::Health(Box::new(health))),
        audit_writer: Ok(Some(42)),
        host_secret: Some(secret(Judged::Fits, Copied::OpensThem)),
        swap: Some(swap::tests::told(false, false, false)),
    }
}

/// An instance that is well but for what `change` does.
fn but(change: impl FnOnce(&mut InstanceHealth)) -> (String, u8) {
    let mut health = well();
    change(&mut health);
    shown(observed(health))
}

fn kept_but(change: impl FnOnce(&mut KeptHealth)) -> (String, u8) {
    but(|health| change(health.kept.as_mut().expect("there")))
}

/// One that is well but for what the Gateway has for its name.
fn with_certificate(certificate: Option<CertificateHealth>) -> (String, u8) {
    but(|on| on.gateway = GatewayHealth::Alive { certificate })
}

fn with_finding(finding: CertificateFinding) -> (String, u8) {
    with_certificate(Some(CertificateHealth {
        finding,
        ends: Some(at(8)),
        is_near: true,
    }))
}

/// AC1, AC7: nothing to see to is said first, and ends with 0.
#[test]
fn an_instance_that_is_well_needs_nobody() {
    let (said, status) = shown(observed(well()));
    assert_eq!(status, 0, "{said}");
    assert!(said.starts_with("There is nothing to see to.\n"), "{said}");
    assert_eq!(
        said.matches(" runs\n").count(),
        Service::ALL.len(),
        "{said}"
    );
    for line in [
        "It is open, and has 42 entries.",
        "It takes entries",
        "Last check of its chain: <500>. It was whole, with 41 entries.",
        "It is good for the name of the instance, until <8>.",
        "Nobody is known not to get them.",
        "No migration waits or failed.",
        "None waits in the files that are in use. Those that are locked are not looked at.",
        "This instance is set up.",
    ] {
        assert!(said.contains(line), "no '{line}' in {said}");
    }
    assert!(!said.contains("Members"), "there are none: {said}");
}

/// Story 11.5: each event that waits for a replay is told with the id that the command takes, and nothing is told as well
/// that was not looked at.
#[test]
fn an_event_that_a_module_did_not_take_is_told_with_its_id() {
    let id = |last: u8| {
        Id::parse(&format!("0198c5a0-0000-7000-8000-0000000000{last:02x}")).expect("an id")
    };
    let letter = |last| DeadLetterHealth {
        id: Some(id(last)),
        module: ModuleName::parse("notes").expect("a name"),
        partition: PartitionKind::Member,
        consumer: ActionName::parse("tasks.react").expect("a name"),
        failed_at: Some(at(7)),
    };
    let with = |oldest, count, unasked, unused| {
        but(|on| {
            on.dead_letters = Some(DeadLetters {
                oldest,
                count,
                unasked,
                unused,
            });
        })
    };
    let (said, status) = with(vec![letter(1), letter(2)], 5, 0, 0);
    assert_eq!(status, 5, "{said}");
    let (first, rest) = said.split_once("\n\n").expect("sections");
    assert!(first.starts_with("TO SEE TO\n"), "{said}");
    assert!(first.contains("failed on 5 events"), "{said}");
    assert!(first.contains(&format!("sudo {REPLAY_COMMAND} <id>")));
    for last in [1, 2] {
        let line = format!(
            "  {}: from notes to tasks.react, of a member, failed last at <7>\n",
            id(last)
        );
        assert!(rest.contains(&line), "{said}");
    }
    assert!(rest.contains("And 3 more."), "{said}");

    let (said, status) = with(Vec::new(), 0, 2, 0);
    assert_eq!(status, 5, "{said}");
    assert!(said.contains("Of 2 files it is not known"), "{said}");
    assert!(!said.contains("None waits"), "{said}");

    // What is wrong with those is told with the module files.
    let (said, status) = with(Vec::new(), 0, 0, 3);
    assert_eq!(status, 0, "{said}");
    assert!(said.contains("None waits in the files that are in use"));
    assert!(said.contains("Files that are not in use, of which it is not known: 3."));

    let unshown = |last| DeadLetterHealth {
        id: None,
        failed_at: None,
        ..letter(last)
    };
    let of_household = DeadLetterHealth {
        partition: PartitionKind::Household,
        ..unshown(3)
    };
    let (said, status) = with(vec![unshown(1), of_household, unshown(2)], 3, 0, 0);
    assert_eq!(status, 5, "{said}");
    for line in [
        "  2 from notes to tasks.react, of a member\n",
        "  1 from notes to tasks.react, of the household\n",
        "shown at a terminal",
    ] {
        assert!(said.contains(line), "{said}");
    }
    assert!(!said.contains("failed last at"), "{said}");

    let (said, status) = but(|on| on.dead_letters = None);
    assert_eq!(status, 5, "{said}");
    assert!(!said.contains("None waits"), "{said}");
    let (_, status) = but(|on| {
        on.dead_letters = None;
        on.is_starting = true;
    });
    assert_eq!(status, 0, "it may still come by itself");
}

/// Each thing root has to see to comes first, with a command or a page that helps, and ends with 5.
#[test]
fn what_needs_somebody_comes_first_with_what_helps() {
    let file = |state| FileHealth {
        module: ModuleName::parse("tasks").expect("a name"),
        partition: PartitionKind::Household,
        state,
    };
    let unreached = || Unreached {
        is_instance_admin: true,
        name: None,
        since: Some(at(7)),
    };
    let open = |step| SetupStatus::Done(administrator(Some(step)));
    let cases = [
        (
            but(|on| {
                on.core_db = CoreDbState::NotOpen;
                on.wrappers = None;
            }),
            "journalctl -u vilicus-core",
        ),
        (
            but(|on| {
                on.core_db = CoreDbState::Late;
                on.setup = None;
            }),
            "core.db did not answer in time",
        ),
        (
            but(|on| {
                on.core_db = CoreDbState::Unreadable;
                on.kept = None;
            }),
            "core.db could not be read",
        ),
        (
            but(|on| on.wrappers = Some(WrappersState::Missing)),
            "NOBODY CAN UNLOCK: wrappers.db is missing",
        ),
        (
            but(|on| on.wrappers = Some(WrappersState::Refused)),
            "NOBODY CAN UNLOCK: wrappers.db is not a file that the Core wrote",
        ),
        (
            but(|on| on.wrappers = Some(WrappersState::Older)),
            "NOBODY CAN UNLOCK: wrappers.db is older than the one core.db knows",
        ),
        (
            but(|on| on.wrappers = Some(WrappersState::Unreadable)),
            "wrappers.db could not be read",
        ),
        (
            but(|on| on.wrappers = None),
            "it is not known whether anybody can unlock",
        ),
        (
            but(|on| on.log_end = LogEnd::Unchecked),
            "nobody would see that the log lost its end",
        ),
        (
            but(|on| on.gateway = GatewayHealth::Silent),
            "sudo systemctl restart vilicus-gateway",
        ),
        (
            with_certificate(None),
            "The Gateway does not know the name of the instance",
        ),
        (
            but(|on| on.entry = EntryState::Waits),
            "systemctl status vilicus-audit",
        ),
        (
            but(|on| on.entry = EntryState::Unrecorded),
            "Neither the audit log nor the disk",
        ),
        (but(|on| on.egress = None), "did not check the egress proxy"),
        (
            but(|on| on.egress.as_mut().expect("there").is_checked = false),
            "did not check the egress proxy",
        ),
        (
            but(|on| {
                on.egress = Some(EgressHealth {
                    failed: 3,
                    is_told: true,
                    is_checked: true,
                });
            }),
            "systemctl status vilicus-egress",
        ),
        (
            kept_but(|on| {
                on.suspension = Some(SuspendedDelays {
                    cause: SuspensionCause::ClockJump,
                    since: at(9),
                });
            }),
            "sudo vilicus clock acknowledge",
        ),
        (
            kept_but(|on| on.is_log_cut = true),
            "sudo vilicus audit acknowledge",
        ),
        (
            kept_but(|on| on.is_log_replaced = true),
            "sudo vilicus audit acknowledge",
        ),
        (
            kept_but(|on| {
                on.is_first_check_late = true;
                on.check = None;
            }),
            "sudo vilicus audit verify",
        ),
        (
            but(|on| on.gateway = GatewayHealth::NoSocket),
            "sudo systemctl restart vilicus.target",
        ),
        (with_certificate(Some(good(true))), "ends <8>"),
        (
            kept_but(|on| on.unreached.push(unreached())),
            "see \"Alerts\" below",
        ),
        (
            but(|on| on.files.push(file(AvailabilityState::FailedMigration))),
            "tasks of the household: its migration failed",
        ),
        (
            but(|on| on.files.push(file(AvailabilityState::Faulted))),
            "not used until the Core starts again. `journalctl -u vilicus-core` says more. `sudo systemctl restart \
             vilicus.target` has it used again",
        ),
        (
            but(|on| on.files.push(file(AvailabilityState::NewerThanCode))),
            "a newer version of Vilicus",
        ),
        (
            but(|on| on.setup = Some(open(OpenStep::RecoveryCode))),
            "sudo vilicus bootstrap finish",
        ),
        (
            but(|on| on.setup = Some(open(OpenStep::SignIn))),
            "did not sign in yet since their recovery code",
        ),
        (
            but(|on| on.setup = Some(open(OpenStep::Destination))),
            "in the browser",
        ),
        (
            but(|on| on.setup = Some(open(OpenStep::BackupSecret))),
            "in the browser",
        ),
        (
            but(|on| on.setup = Some(open(OpenStep::DestinationAgain))),
            "did not confirm yet where they are alerted",
        ),
        (
            but(|on| {
                on.setup = Some(SetupStatus::Done(AdministratorStatus {
                    check_passed_over_at: Some(at(5)),
                    ..administrator(None)
                }));
            }),
            "Nobody checked that the passkey of the administrator is theirs",
        ),
        (
            but(|on| {
                on.setup = Some(SetupStatus::Done(AdministratorStatus {
                    sign_in_passed_over_at: Some(at(5)),
                    ..administrator(None)
                }));
            }),
            "Nobody checked that the browser of the administrator is theirs",
        ),
        (
            kept_but(|on| on.audit_sink = Some(sink(Some(at(6)), true))),
            "The remote audit sink takes no records since <6>",
        ),
        (
            but(|on| on.first_member = Some(FirstMember::Due)),
            "the administrator enrolls the first one in the browser",
        ),
        (
            but(|on| on.first_member = Some(FirstMember::TokenWaits)),
            "an enrollment token waits for the browser of the person",
        ),
        (
            but(|on| on.first_member = Some(FirstMember::TokenInUse)),
            "again now, which takes it back",
        ),
        (
            but(|on| on.first_member = Some(FirstMember::Enrolling)),
            "again now, which ends it",
        ),
        (
            but(|on| on.first_member = Some(FirstMember::Unchecked)),
            "which goes straight to that check",
        ),
        (
            but(|on| on.first_member = Some(FirstMember::NotKnown)),
            "could not be said now",
        ),
        (
            but(|on| on.first_member = Some(FirstMember::Unsettled)),
            "`sudo systemctl restart vilicus.target` settles it",
        ),
        (
            but(|on| on.first_member = Some(FirstMember::OtherHousehold)),
            "put back all files of one backup together",
        ),
        (
            but(|on| on.setup = Some(SetupStatus::Closed)),
            "no administrator",
        ),
    ];
    for ((said, status), helps) in cases {
        assert_eq!(status, 5, "{helps}: {said}");
        let (first, _) = said.split_once("\nProcesses\n").expect("the first section");
        assert!(first.starts_with("TO SEE TO\n  1. "), "{said}");
        assert!(first.contains(helps), "no '{helps}' in {first}");
        assert!(!first.contains("\n  2. "), "one alone: {first}");
    }
    // Whatever keeps a browser from taking the certificate, after the setup as well.
    let refused = [
        (CertificateFinding::Missing, "there is no certificate"),
        (CertificateFinding::Incomplete, "without its key"),
        (CertificateFinding::Unreadable, "cannot be read"),
        (CertificateFinding::OtherKey, "that of another certificate"),
        (CertificateFinding::OtherName, "for other names"),
        (CertificateFinding::Expired, "the certificate ended <8>"),
        (CertificateFinding::NotYetValid, "good later"),
        (CertificateFinding::ChainIncomplete, "the authority"),
        (CertificateFinding::Refused, "journalctl -u vilicus-gateway"),
    ];
    for (finding, why) in refused {
        let (said, status) = with_finding(finding);
        assert_eq!(status, 5, "{said}");
        assert!(
            said.starts_with("TO SEE TO\n  1. BROWSERS REFUSE THE INSTANCE: "),
            "{said}"
        );
        let (first, sections) = said.split_once("\nProcesses\n").expect("the first section");
        assert!(first.contains(why) && sections.contains(why), "{said}");
    }
    for finding in CounterFinding::ALL {
        let finding = *finding;
        let (said, status) =
            kept_but(|on| on.counter_findings = vec![CounterFound { finding, at: at(9) }]);
        assert_eq!(status, 5, "{said}");
        assert!(said.contains("as an unlock found <9>"), "{said}");
    }
    // Each command it sends root to is one.
    for command in [
        "clock acknowledge",
        "audit acknowledge",
        "audit verify",
        "bootstrap finish",
        "killswitch",
    ] {
        assert!(
            COMMANDS.iter().any(|one| one.to_string() == command),
            "{command}"
        );
    }
    let (said, _) = kept_but(|on| on.unreached.push(unreached()));
    assert!(
        said.contains("They do not reach the instance admin, since <7>."),
        "{said}"
    );
}

/// D218: that the kill switch holds is told with how it is resumed, and whether a restart ends it, as far as that is known.
#[test]
fn a_kill_switch_that_holds_is_told_with_the_way_back() {
    let once_more = "`sudo vilicus killswitch` once more before any restart";
    let first_of = |(said, status): (String, u8)| {
        assert_eq!(status, 5, "{said}");
        let (first, _) = said.split_once("\nProcesses\n").expect("the first section");
        let first = first.to_owned();
        for always in [
            "no assistant and no plugin may do anything",
            "An adult has them act again",
            "with their passkey",
            "Root cannot",
        ] {
            assert!(first.contains(always), "no '{always}' in {first}");
        }
        first
    };
    // Also when the memory of the Core does not know it yet, just after a start.
    for is_stopped in [true, false] {
        let first = first_of(but(|on| {
            on.is_stopped = is_stopped;
            on.kept.as_mut().expect("there").kill_switch_since = Some(at(9));
        }));
        assert!(first.contains("The kill switch holds since <9>"), "{first}");
        assert!(!first.contains(once_more), "it is stored: {first}");
        assert!(!first.contains("\n  2. "), "one alone: {first}");
    }
    let first = first_of(but(|on| on.is_stopped = true));
    assert!(first.contains("HOLDS, AND IS NOT STORED"), "{first}");
    assert!(first.contains(once_more), "{first}");
    let first = first_of(but(|on| {
        on.is_stopped = true;
        on.core_db = CoreDbState::Late;
        on.kept = None;
    }));
    assert!(
        first.contains("whether it is stored, is not known"),
        "{first}"
    );
    assert!(first.contains(once_more), "{first}");
}

/// AC3: a migration that runs is shown, and is nothing to see to.
#[test]
fn what_goes_on_by_itself_needs_nobody() {
    for (state, words) in [
        (
            AvailabilityState::Migrating,
            "tasks of a member: its migration runs.",
        ),
        (AvailabilityState::Opening, "it is being opened"),
        (AvailabilityState::ReKeying, "another key"),
        (AvailabilityState::Deactivated, "the module is off"),
    ] {
        let (said, status) = but(|on| {
            on.files.push(FileHealth {
                module: ModuleName::parse("tasks").expect("a name"),
                partition: PartitionKind::Member,
                state,
            });
        });
        assert!(status == 0 && said.contains(words), "{said}");
    }
    // Nobody uses an instance whose first setup is under way.
    let token = TokenStatus::Unshown { seconds_left: 600 };
    let (said, status) = but(|on| {
        on.setup = Some(SetupStatus::Pending(PendingSetup {
            token,
            page: None,
            name: None,
        }));
        on.wrappers = Some(WrappersState::NoneYet);
        on.gateway = GatewayHealth::Alive { certificate: None };
    });
    assert!(status == 0 && said.contains("A setup code waits"), "{said}");
    assert!(!said.contains("\nCertificate\n"), "{said}");
    // What nobody here can look at is said to be so.
    let (said, status) = with_finding(CertificateFinding::BehindProxy);
    assert!(
        status == 0 && said.contains("Vilicus does not see it"),
        "{said}"
    );
    // What a Core that started just now did not hear or check yet comes by itself.
    for (unheard, what) in [
        (GatewayHealth::Silent, "did not hear from the Gateway yet"),
        (
            GatewayHealth::Alive {
                certificate: Some(good(false)),
            },
            "did not check the egress proxy yet",
        ),
    ] {
        let (said, status) = but(|on| {
            on.is_starting = true;
            on.gateway = unheard.clone();
            on.egress.as_mut().expect("there").is_checked = false;
        });
        assert!(status == 0 && said.contains(what), "{said}");
    }
    let (said, status) = but(|on| on.log_end = LogEnd::NotYet);
    assert!(
        status == 0 && said.contains("is not compared yet"),
        "{said}"
    );
    let (said, status) = but(|on| on.egress.as_mut().expect("there").failed = 2);
    assert!(
        status == 0 && said.contains("The egress proxy failed the last checks of the Core: 2."),
        "{said}"
    );
}

/// D195: that nobody can unlock comes before what else there is, and after a log that is not what it was.
#[test]
fn what_stops_everybody_comes_first() {
    let ill = |is_broken: bool| {
        but(|on| {
            on.wrappers = Some(WrappersState::Missing);
            on.core_db = CoreDbState::Unreadable;
            on.entry = EntryState::Waits;
            on.gateway = GatewayHealth::Silent;
            if is_broken {
                let check = on.kept.as_mut().expect("there").check.as_mut();
                check.expect("one").result = ChainResult::Broken {
                    sequence: 7,
                    flaw: AuditFlaw::Hash,
                };
            }
        })
    };
    let (said, status) = ill(false);
    assert_eq!(status, 5);
    assert!(
        said.starts_with("TO SEE TO\n  1. NOBODY CAN UNLOCK"),
        "{said}"
    );
    let (said, status) = ill(true);
    assert_eq!(status, 3);
    assert!(said.contains("\n  2. NOBODY CAN UNLOCK"), "{said}");
}

/// The chain that was found broken is the first thing told, and its status wins over any other.
#[test]
fn a_broken_chain_is_the_worst() {
    let broken = |is_replaced_since| ChainCheck {
        at: at(500),
        result: ChainResult::Broken {
            sequence: 7,
            flaw: AuditFlaw::Hash,
        },
        is_cut_since: false,
        is_replaced_since,
    };
    let ill = |is_replaced_since| {
        let mut health = well();
        let kept = health.kept.as_mut().expect("there");
        kept.check = Some(broken(is_replaced_since));
        kept.is_log_replaced = is_replaced_since;
        health.egress = None;
        observed(health)
    };
    let (said, status) = shown(ill(false));
    assert_eq!(status, 3);
    let first = "TO SEE TO\n  1. THE CHAIN OF THE AUDIT LOG IS BROKEN at entry 7";
    assert!(
        said.starts_with(first) && said.contains("\n  2. "),
        "{said}"
    );
    // Of a log whose place another one took it says nothing now.
    let (said, status) = shown(ill(true));
    assert_eq!(status, 5);
    assert!(!said.contains("THE CHAIN"), "{said}");
    assert!(said.contains("That check was of another log"), "{said}");

    let full = |observed| {
        let mut host = Scripted {
            observed: Some(Ok(observed)),
            said: String::new(),
            is_full: true,
        };
        super::status(&mut host).expect_err("it is full").status()
    };
    assert_eq!(full(ill(false)), 3);
    assert_eq!(full(ill(true)), 1);
    assert_eq!(full(observed(well())), 1);
}

fn sink(failing_since: Option<UtcMillis>, is_told: bool) -> SinkHealth {
    SinkHealth {
        set_at: at(3),
        taken_at: Some(at(5)),
        failing_since,
        is_told,
    }
}

/// Story 11.6: whether the sink takes the records, and since when it does not. A short absence is nothing to see to.
#[test]
fn the_remote_audit_sink_is_told_of() {
    let since_set = SinkHealth {
        taken_at: None,
        ..sink(None, false)
    };
    for (sink, words) in [
        (None, "There is no remote audit sink."),
        (
            Some(sink(None, false)),
            "The remote audit sink takes the records. It took the last one <5>.",
        ),
        (Some(since_set), "It took none since it was set, <3>."),
        (
            Some(sink(Some(at(6)), false)),
            "The remote audit sink takes no records since <6>, and is tried again. It took the last one <5>.",
        ),
    ] {
        let (said, status) = kept_but(|on| on.audit_sink = sink);
        assert_eq!(status, 0, "{said}");
        assert!(said.contains(words), "no '{words}' in {said}");
    }
}

/// Story 11.6: a log that is not what the sink was sent is not well, though its chain is whole.
#[test]
fn a_log_that_is_not_as_it_was_sent_ends_as_a_broken_one() {
    let ill = |on: &mut KeptHealth| {
        on.not_as_sent = Some(SinkDifference {
            log: Id::new_v7(at(1), [1; 10]).expect("an id"),
            sequence: 4,
            found_at: at(6),
        });
        on.is_log_cut = true;
    };
    let words = "THE AUDIT LOG IS NOT WHAT THE REMOTE AUDIT SINK WAS SENT: entry 4";
    let (said, status) = kept_but(ill);
    assert_eq!(status, 3, "{said}");
    assert!(
        said.starts_with(&format!("TO SEE TO\n  1. {words}")),
        "{said}"
    );
    assert!(said.contains("It was whole, with 41 entries."), "{said}");
    let (said, status) = kept_but(|on| {
        ill(on);
        on.check.as_mut().expect("one").result = ChainResult::Broken {
            sequence: 7,
            flaw: AuditFlaw::Hash,
        };
    });
    assert_eq!(status, 3, "{said}");
    let second = format!("  2. {words}");
    assert!(
        said.starts_with("TO SEE TO\n  1. THE CHAIN") && said.contains(&second),
        "{said}"
    );
}

/// AC7: how old the last check is, and what became of the log since.
#[test]
fn the_last_check_is_told_with_what_came_after_it() {
    let (said, status) = kept_but(|on| on.check.as_mut().expect("one").is_cut_since = true);
    assert_eq!(status, 0, "{said}");
    assert!(
        said.contains("That check was before the log lost its last entries."),
        "{said}"
    );
    // An instance that is new has not had its first one.
    let (said, status) = kept_but(|on| on.check = None);
    assert_eq!(status, 0, "{said}");
    assert!(said.contains("Its chain was not checked yet."), "{said}");
    // One that is too old says nothing of now, nor does one of a time to come.
    let bound = i64::try_from(UNCHECKED.as_millis()).expect("few");
    for (checked, now, expected) in [
        (0, bound, 0),
        (0, bound + 1, 5),
        (bound, 0, 0),
        (bound + 1, 0, 5),
    ] {
        let (said, status) = but(|on| {
            on.now = at(now);
            let check = on.kept.as_mut().expect("there").check.as_mut();
            check.expect("one").at = at(checked);
        });
        assert_eq!(status, expected, "{checked}, {now}: {said}");
        assert_eq!(said.contains("was not checked lately"), expected == 5);
    }
}

/// AC1: each process that does not run is told, once, and a host whose Core gives no answer never ends with 0.
#[test]
fn what_does_not_run_is_told() {
    for (place, service) in Service::ALL.into_iter().enumerate() {
        for state in [
            UnitState::Starts,
            UnitState::Stops,
            UnitState::Failed,
            UnitState::Stopped,
            UnitState::Missing,
        ] {
            let mut units = WELL;
            units[place] = state;
            let mut seen = observed(well());
            seen.units = Some(units);
            if service == Service::Core {
                seen.core = Err(AskError::NoAnswer);
            }
            if service == Service::AuditWriter {
                seen.audit_writer = Err(AskError::NoAnswer);
            }
            if service == Service::Gateway {
                let Ok(AdminReply::Health(health)) = &mut seen.core else {
                    panic!("well");
                };
                health.gateway = GatewayHealth::Silent;
            }
            let (said, status) = shown(seen);
            assert_eq!(status, 5, "{said}");
            let (first, _) = said.split_once("\nProcesses\n").expect("the first section");
            let is_named = first.contains(&format!("systemctl status {}", service.unit()));
            assert!(
                is_named && !first.contains("\n  2. "),
                "{service:?}, {state:?}: {said}"
            );
        }
    }
}

/// What gives no answer is named, with what is not known then.
#[test]
fn nobody_is_well_for_want_of_an_answer() {
    let refused = AskError::Refused(ClientError {
        code: ErrorCode::parse("audit.no_log").expect("a code"),
        message_key: MessageKey::parse("error.audit.no_log").expect("a key"),
        retry_class: RetryClass::NotRetryable,
    });
    let nobody = || Observed {
        units: None,
        listening: Listening {
            sockets: None,
            open: None,
            own: None,
            is_cut_short: false,
        },
        core: Err(AskError::NoPlace),
        audit_writer: Err(AskError::NoAnswer),
        host_secret: Some(secret(Judged::Unused, Copied::None)),
        swap: Some(swap::tests::told(false, false, false)),
    };
    let (said, status) = shown(nobody());
    assert_eq!(status, 5);
    for words in [
        "systemd did not say",
        "The Core does not answer as it should",
        "The audit writer does not answer as it should",
        "Not known, since the Core gave no answer",
    ] {
        assert!(said.contains(words), "no '{words}' in {said}");
    }
    // A Core that systemd has as running, and hangs.
    let mut hung = observed(well());
    hung.core = Err(AskError::NoAnswer);
    let (said, status) = shown(hung);
    assert_eq!(status, 5);
    assert!(said.contains("It is open, and has 42 entries."), "{said}");
    let mut lost = observed(well());
    lost.audit_writer = Err(refused);
    let (said, status) = shown(lost);
    assert_eq!(status, 5);
    assert!(said.contains("audit.db is missing"), "{said}");
    let mut other = observed(well());
    other.core = Ok(AdminReply::BootstrapRestarted);
    assert_eq!(shown(other).1, 5);
    let mut other = observed(well());
    other.audit_writer = Ok(None);
    let (said, status) = shown(other);
    assert_eq!(status, 5);
    assert!(
        said.contains("The audit writer gave the answer to another question."),
        "{said}"
    );
}

/// Story 12.7 under the rule of D195: what is wrong with the secret of the host, and what was not looked at of it, is to
/// be seen to, with the Core and without it. Of an instance that is well nothing is said.
#[test]
fn the_secret_of_the_host_is_told_as_it_is() {
    let of = |told: Option<Told>, core: Option<AskError>| {
        let mut observed = observed(well());
        observed.host_secret = told;
        if let Some(error) = core {
            observed.core = Err(error);
        }
        shown(observed)
    };
    for judged in [Judged::Unused, Judged::Fits] {
        let (said, status) = of(Some(secret(judged, Copied::OpensThem)), None);
        assert_eq!(status, 0, "{said}");
        assert!(!said.contains("ecret of the host"), "{said}");
    }
    let closed = Told {
        closed: vec!["/a/store/vilicus.audit-key".into()],
        ..secret(Judged::Fits, Copied::OpensThem)
    };
    let not_told = Told {
        untried: Some(Untried::NotTold),
        ..secret(Judged::Fits, Copied::OpensThem)
    };
    let unknown = Judged::Unknown("a reason".to_owned());
    let cases = [
        (
            Some(secret(Judged::Gone, Copied::OpensThem)),
            "is gone",
            true,
        ),
        (
            Some(secret(Judged::OtherMachine, Copied::None)),
            "The machine id of this host is not the one",
            true,
        ),
        (Some(closed), "vilicus.audit-key does not open", true),
        (Some(secret(unknown, Copied::None)), "a reason", false),
        (
            Some(secret(Judged::Fits, Copied::None)),
            "There is no copy of the secret",
            false,
        ),
        (
            Some(secret(Judged::Fits, Copied::OpensThemNot)),
            "opens the keys no more",
            false,
        ),
        (
            Some(secret(Judged::Fits, Copied::Unknown)),
            "It could not be looked at whether the copy",
            false,
        ),
        (Some(not_told), "did not tell its version", false),
        (None, "was not looked at in time", false),
    ];
    for (told, words, is_first) in cases {
        let (said, status) = of(told.clone(), None);
        assert_eq!(status, 5, "{said}");
        let (first, _) = said.split_once("\nProcesses\n").expect("the first section");
        assert!(first.contains(words), "no '{words}' in {first}");
        assert!(!first.contains("\n  2. "), "one alone: {first}");
        // Without the Core this is why, when a key does not open.
        let (said, status) = of(told, Some(AskError::NoAnswer));
        assert_eq!(status, 5, "{said}");
        let place = said.find(words).expect("told");
        let core = said.find("The Core does not answer").expect("told");
        assert_eq!(place < core, is_first, "{said}");
    }
    // What was not looked at is not told as something that is not there.
    let (said, _) = of(Some(secret(Judged::Gone, Copied::Unknown)), None);
    assert!(
        said.contains("looks again") && !said.contains("There is no copy"),
        "{said}"
    );
    let (said, _) = of(Some(secret(Judged::OtherMachine, Copied::Unknown)), None);
    assert!(!said.contains("no secret of this host opens"), "{said}");
    // A version that nobody tried is nothing that root can see to.
    let untried = Told {
        untried: Some(Untried::Version(999)),
        ..secret(Judged::Fits, Copied::OpensThem)
    };
    let (said, status) = of(Some(untried), None);
    assert_eq!(status, 0, "{said}");
    assert!(
        said.contains("\nSecret of the host\n  Nobody tried with systemd 999"),
        "{said}"
    );
}

/// AC2: each member with their name at a terminal, their number elsewhere, and no name that a terminal obeys.
#[test]
fn the_members_are_named_at_a_terminal_alone() {
    let members = |names: [Option<&str>; 2]| {
        let [first, second] = names.map(|name| name.map(str::to_owned));
        vec![
            MemberHealth {
                name: first,
                is_unlocked: true,
                is_suspended: false,
                has_unchecked_browser: false,
            },
            MemberHealth {
                name: second,
                is_unlocked: false,
                is_suspended: true,
                has_unchecked_browser: false,
            },
        ]
    };
    let (said, status) =
        kept_but(|on| on.members = members([Some("Ella"), Some("No\u{1b}[2J\u{e0041}e")]));
    assert_eq!(status, 0, "{said}");
    assert!(said.contains("\n  Ella: unlocked\n"), "{said}");
    assert!(
        said.contains("\n  No\u{fffd}[2J\u{fffd}e: locked, suspended\n"),
        "{said}"
    );
    let (said, _) = kept_but(|on| on.members = members([None, None]));
    let counts = "2 in all: 1 unlocked, 1 locked; 1 suspended. Their names are left out";
    assert!(said.contains(counts), "{said}");
    // AC4: so is who the alerts do not reach.
    let unreached = |name: Option<&str>| {
        kept_but(|on| {
            on.unreached.push(Unreached {
                is_instance_admin: false,
                name: name.map(str::to_owned),
                since: None,
            });
        })
    };
    assert!(
        unreached(Some("Ella"))
            .0
            .contains("They do not reach Ella.")
    );
    assert!(unreached(None).0.contains("Members they do not reach: 1."));
}

/// The code is on the terminal of root when the Core gave it, as the setup needs it.
#[test]
fn the_setup_code_is_shown_when_the_core_gave_it() {
    let token = OneTimeToken::from_bytes([0x5a; 16]);
    let code = token.to_text();
    let (said, status) = but(|on| {
        on.setup = Some(SetupStatus::Pending(PendingSetup {
            token: TokenStatus::Waiting {
                token,
                seconds_left: 600,
            },
            page: None,
            name: None,
        }));
    });
    assert_eq!(status, 0);
    assert!(said.contains(&code.to_string()), "{said}");
}

#[test]
fn nobody_but_root_is_told() {
    let mut host = Scripted {
        observed: Some(Err(Failure::NotRoot)),
        said: String::new(),
        is_full: false,
    };
    let refused = status(&mut host).expect_err("not root");
    assert_eq!(refused.status(), 4);
    assert!(host.said.is_empty());
}

/// The statuses are in the usage and in the README of the package.
#[test]
fn every_status_is_in_the_usage_and_in_the_readme() {
    let readme = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/README.md");
    let readme = std::fs::read_to_string(readme).expect("the README of the package");
    let usage = super::super::usage(COMMANDS);
    for status in 0..=5 {
        assert!(usage.contains(&format!("\n  {status}  ")), "{status}");
        assert!(readme.contains(&format!("\n| {status} | ")), "{status}");
    }
}

/// Story 9.6: whoever was added is listed for as long as they wait, or their keys are left. Root has something to do when
/// nobody checked them, and only then.
#[test]
fn who_was_added_is_told_until_it_is_settled() {
    for stage in AdditionStage::ALL {
        for (is_checked, ends_at) in [(true, Some(at(9_000))), (false, None)] {
            let (report, status) = kept_but(|kept| {
                kept.additions = vec![AdditionHealth {
                    name: is_checked.then(|| "Noe".to_owned()),
                    stage: *stage,
                    ends_at,
                    is_checked,
                }];
            });
            let who = if is_checked {
                "  Noe: "
            } else {
                "  One member: "
            };
            assert!(report.contains(who), "{report}");
            let is_to_check = !is_checked && *stage != AdditionStage::KeysLeft;
            let asks = report.contains("Nobody checked who the adult is");
            assert_eq!(asks, is_to_check, "{stage:?}: {report}");
            assert_eq!(status != 0, is_to_check, "{stage:?}");
        }
    }
    assert!(!shown(observed(well())).0.contains("Waiting to be admitted"));
}

/// Story 9.7: a browser that was paired and not checked is told before all else, with whose it is where names are shown.
#[test]
fn a_browser_that_nobody_checked_is_told() {
    let waits = |name: Option<&str>, has_unchecked_browser| {
        kept_but(|on| {
            on.members = vec![MemberHealth {
                name: name.map(str::to_owned),
                is_unlocked: true,
                is_suspended: false,
                has_unchecked_browser,
            }];
        })
    };
    let (said, status) = waits(Some("Ella"), true);
    assert_eq!(status, 5, "{said}");
    assert!(
        said.contains("NOBODY CHECKED THE BROWSER THAT WAS PAIRED LAST, for Ella:"),
        "{said}"
    );
    assert!(said.contains("`sudo vilicus device pair`"), "{said}");
    let (said, _) = waits(None, true);
    assert!(said.contains("LAST, for a member:"), "{said}");
    let (said, status) = waits(Some("Ella"), false);
    assert_eq!(status, 0, "{said}");
}

/// Story 11.4, AC4: swap that is not encrypted is told with what can reach it. It is to be seen to until root acknowledged
/// it and the audit log has that, and stays in the report after.
#[test]
fn unencrypted_swap_is_told_with_its_acknowledgement() {
    let of = |told| {
        shown(Observed {
            swap: told,
            ..observed(well())
        })
    };
    let (said, status) = of(Some(swap::tests::told(false, false, false)));
    assert!(
        status == 0 && said.contains("None that is not encrypted"),
        "{said}"
    );
    let (said, status) = of(Some(swap::tests::told(true, false, false)));
    assert_eq!(status, 5);
    assert!(
        said.contains("vilicus host acknowledge-swap") && said.contains("/dev/sda5"),
        "{said}"
    );
    assert!(!said.contains("Root acknowledged"), "{said}");
    let (said, status) = of(Some(swap::tests::told(true, true, false)));
    assert!(
        status == 5 && said.contains("is not in the audit log"),
        "{said}"
    );
    let (said, status) = of(Some(swap::tests::told(true, true, true)));
    assert_eq!(status, 0, "{said}");
    for words in [
        "Not encrypted: /dev/sda5",
        "Root acknowledged",
        "hibernates",
    ] {
        assert!(said.contains(words), "{said}");
    }
    let (said, status) = of(Some(swap::tests::told_without_a_risk()));
    assert!(
        status == 0 && said.contains("Not encrypted: /dev/sda5"),
        "{said}"
    );
    assert!(said.contains("this host cannot hibernate"), "{said}");
    assert!(!said.contains("Root acknowledged"), "{said}");
    let (said, status) = of(Some(swap::tests::told(false, true, true)));
    assert_eq!(status, 0, "{said}");
    assert!(said.contains("None that is not encrypted"), "{said}");
    assert!(said.contains("Root acknowledged"), "it stands: {said}");
    assert!(
        said.contains("sudo rm /var/lib/vilicus-host/swap-acknowledged"),
        "{said}"
    );
    let (said, status) = of(Some(swap::tests::told_without_an_answer()));
    assert!(status == 5 && said.contains("could not be read"), "{said}");
    let (said, status) = of(None);
    assert!(
        status == 5 && said.contains("was not looked at in time"),
        "{said}"
    );
}
