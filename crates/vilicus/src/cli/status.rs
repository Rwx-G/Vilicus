//! `vilicus status` (PRD FR-3; Story 11.1, D195): how the instance is, with what root has to see to first, each with
//! the command that helps, and a status that a monitor can use.
//!
//! It is of most use when something does not work. So it asks systemd, the Core and the audit writer beside each other,
//! waits for none of them longer than its bound, and says which gave no answer and what is not known then. It changes
//! nothing and unlocks nothing.
//!
//! What was not looked at, or not lately, is never told as well: it is to be seen to as a fault is, or said in its section
//! when it comes by itself.
//!
//! The setup code and the names of the members are for a terminal alone: what a script reads ends in a file or in a
//! mail. The Core leaves them out by itself ([`AdminRequest::Health`]).

use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};

use vilicus_core::host_cli::{
    AdditionHealth, AdditionStage, AdminReply, AdminRequest, AdministratorStatus, AskError,
    AvailabilityState, CertificateFinding, CertificateHealth, ChainCheck, ChainResult, CoreDbState,
    CounterFinding, CounterFound, EntryState, FINISH_COMMAND, FileHealth, FirstMember,
    GatewayHealth, InstanceHealth, KeptHealth, LogEnd, MemberHealth, OpenStep, PartitionKind,
    RECOVER_COMMAND, Server, SetupStatus, SinkDifference, SinkHealth, SuspensionCause, UNCHECKED,
    Unreached, UtcMillis, WrappersState, shown_at_terminal,
};
use vilicus_gateway::socket_units::{OVERLAY_SOCKET, PORTS, SETUP_SOCKET, SOCKETS, own_addresses};

use super::events::REPLAY_COMMAND;
use super::host::{Failure, Host};
use super::open_sockets::{self, Open};
use super::systemctl::{self, SocketState, UnitState};
use super::{HostCommand, bootstrap, host_secret, listen, swap};

pub(crate) const STATUS: HostCommand = HostCommand {
    noun: "status",
    verb: None,
    summary: "how the instance is: what to see to, its processes, its audit log, its alerts and its setup",
    run: status,
};

/// The processes of an instance, in the order they are told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Service {
    Core,
    Gateway,
    AuditWriter,
    Egress,
}

impl Service {
    pub(super) const ALL: [Self; 4] = [Self::Core, Self::Gateway, Self::AuditWriter, Self::Egress];

    /// The name of its unit, without its kind.
    pub(super) const fn unit(self) -> &'static str {
        match self {
            Self::Core => "vilicus-core",
            Self::Gateway => "vilicus-gateway",
            Self::AuditWriter => "vilicus-audit",
            Self::Egress => "vilicus-egress",
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Core => "the Core",
            Self::Gateway => "the Gateway",
            Self::AuditWriter => "the audit writer",
            Self::Egress => "the egress proxy",
        }
    }
}

/// What the three that were asked say, or why they do not.
#[derive(Debug)]
pub(crate) struct Observed {
    /// The state of the unit of each of [`Service::ALL`]; `None` when systemd did not say.
    pub(super) units: Option<[UnitState; 4]>,
    /// Where Vilicus listens.
    pub(super) listening: Listening,
    /// The answer of the Core to [`AdminRequest::Health`].
    pub(super) core: Result<AdminReply, AskError>,
    /// How many entries the audit writer says its log has; `None` when it gave the answer to another question.
    pub(super) audit_writer: Result<Option<u64>, AskError>,
    /// The secret of the host, on which a host without a TPM depends; `None` when it was not looked at in time.
    pub(super) host_secret: Option<host_secret::Told>,
    /// The swap of the host; `None` when it was not looked at in time.
    pub(super) swap: Option<swap::Told>,
}

/// Where Vilicus listens, as far as it could be looked at.
#[derive(Debug)]
pub(crate) struct Listening {
    /// The state of each of [`SOCKETS`]; `None` when systemd did not say.
    pub(super) sockets: Option<[SocketState; SOCKETS.len()]>,
    /// What the kernel has open; `None` when that is not known.
    pub(super) open: Option<Open>,
    /// The addresses of this host, if it told them.
    pub(super) own: Option<Vec<IpAddr>>,
    /// A change was begun, and nobody was told how it ended.
    pub(super) is_cut_short: bool,
}

impl Listening {
    pub(super) fn look() -> Self {
        let sockets = systemctl::sockets(&SOCKETS).ok();
        Self {
            open: sockets
                .as_ref()
                .and_then(|sockets| open_sockets::look(sockets).ok()),
            sockets,
            own: own_addresses().ok(),
            // What cannot be read is not known to be whole.
            is_cut_short: listen::is_cut_short().unwrap_or(true),
        }
    }
}

impl Observed {
    /// The state of the unit of `service`, if systemd said it.
    fn unit(&self, service: Service) -> Option<UnitState> {
        let place = Service::ALL.iter().position(|one| *one == service)?;
        self.units.map(|units| units[place])
    }

    /// Systemd says that `service` does not run, so that nobody need be told that it gives no answer.
    fn is_down(&self, service: Service) -> bool {
        self.unit(service)
            .is_some_and(|state| state != UnitState::Runs)
    }
}

/// The report, as it is made.
#[derive(Default)]
struct Report {
    /// What root has to see to, in the order it is told.
    to_see_to: Vec<String>,
    is_chain_broken: bool,
    is_not_as_sent: bool,
    sections: String,
}

impl Report {
    fn needs(&mut self, what: impl Into<String>) {
        self.to_see_to.push(what.into());
    }

    /// The same, before what was told until now.
    fn needs_first(&mut self, what: impl Into<String>) {
        self.to_see_to.insert(0, what.into());
    }

    fn section(&mut self, title: &str, lines: &str) {
        let _ = write!(self.sections, "\n{title}\n{lines}");
    }

    fn told(&self) -> String {
        if self.to_see_to.is_empty() {
            return format!("There is nothing to see to.\n{}", self.sections);
        }
        let mut told = "TO SEE TO\n".to_owned();
        for (place, what) in self.to_see_to.iter().enumerate() {
            let _ = writeln!(told, "{:>3}. {what}", place + 1);
        }
        told + &self.sections
    }
}

fn status(host: &mut dyn Host) -> Result<(), Failure> {
    let observed = host.observe()?;
    let mut report = Report::default();
    let mut processes = services(&observed, &mut report);
    if let Ok(AdminReply::Health(health)) = &observed.core {
        processes += starting(health, &observed);
        processes += &egress(health, &observed, &mut report);
    }
    report.section("Processes", &processes);
    listening(&observed, &mut report);
    match &observed.core {
        Ok(AdminReply::Health(health)) => core(host, health, &observed, &mut report),
        Ok(_) => report.needs("The Core gave the answer to another question."),
        Err(error) => without_the_core(error, &observed, &mut report),
    }
    match &observed.swap {
        Some(swap) => {
            report.section("Swap", &swap.lines());
            // The Core may be down for it.
            if let Some(what) = swap.to_see_to() {
                report.needs_first(what);
            }
        }
        None => {
            report.needs("The swap of this host was not looked at in time. Run the command again.")
        }
    }
    // Last, so that it stands first: a Core without its key does not run, and this is why.
    secret_of_the_host(observed.host_secret.as_ref(), &mut report);
    let said = host.say(&report.told());
    let count = report.to_see_to.len();
    // The worst is told, whatever became of the report.
    if report.is_chain_broken {
        return Err(Failure::ChainNotWhole);
    }
    if report.is_not_as_sent {
        return Err(Failure::LogNotAsSent);
    }
    said?;
    match count {
        0 => Ok(()),
        count => Err(Failure::ToSeeTo(count)),
    }
}

/// What comes by itself within seconds after a start of the Core is no finding, and not told as well either.
fn starting(health: &InstanceHealth, observed: &Observed) -> &'static str {
    let is_unheard = health.gateway == GatewayHealth::Silent && !observed.is_down(Service::Gateway);
    if health.is_starting && is_unheard {
        "  The Core started just now, and did not hear from the Gateway yet whether it serves.\n"
    } else {
        ""
    }
}

/// What the keys of the instance are sealed under, on a host without a TPM (D197). Of one that has one nothing is said.
fn secret_of_the_host(told: Option<&host_secret::Told>, report: &mut Report) {
    let Some(told) = told else {
        report.needs(
            "The secret of the host was not looked at in time, so it is not known whether the keys are safe. If \
             `vilicus host-secret restore` runs at another terminal, end it; else run the command again.",
        );
        return;
    };
    let wrong = host_secret::wrong(told);
    if host_secret::is_at_risk(told) {
        report.needs_first(wrong);
    } else if !wrong.is_empty() {
        report.needs(wrong);
    }
    match told.untried {
        None => {}
        Some(untried @ host_secret::Untried::NotTold) => {
            report.needs(host_secret::not_tried(untried));
        }
        // Root can do nothing about it, and nothing depends on it now: a 5 for good would hide the others.
        Some(untried @ host_secret::Untried::Version(_)) => {
            let lines = format!("  {}\n", host_secret::not_tried(untried));
            report.section("Secret of the host", &lines);
        }
    }
}

/// The four processes: what systemd says, and what each does with a question.
fn services(observed: &Observed, report: &mut Report) -> String {
    let mut lines = String::new();
    if observed.units.is_none() {
        report.needs(
            "systemd did not say which processes of the instance run. `systemctl status 'vilicus*'` asks it again.",
        );
    }
    for service in Service::ALL {
        let state = observed.unit(service);
        let words = match state {
            Some(UnitState::Runs) => "runs",
            Some(UnitState::Starts) => {
                "is not ready: it starts, or is started again after it ended"
            }
            Some(UnitState::Stops) => "stops",
            Some(UnitState::Failed) => "does not run: it failed",
            Some(UnitState::Stopped) => "does not run",
            Some(UnitState::Missing) => "is not installed",
            None => "not known",
        };
        let _ = writeln!(lines, "  {:<17} {words}", service.name());
        match state {
            None | Some(UnitState::Runs) => {}
            Some(UnitState::Stopped) => report.needs(format!(
                "{} does not run. `sudo systemctl start vilicus.target` starts it, and `systemctl status {}` says more.",
                capital(service.name()),
                service.unit()
            )),
            Some(_) => report.needs(format!(
                "{} {words}. `systemctl status {unit}` and `journalctl -u {unit}` say why.",
                capital(service.name()),
                unit = service.unit()
            )),
        }
    }
    if let Err(error) = &observed.audit_writer
        && !observed.is_down(Service::AuditWriter)
    {
        report.needs(format!(
            "The audit writer does not answer as it should: {}",
            error.told_of(Server::AuditWriter)
        ));
        lines.push_str("  The audit writer gave no answer.\n");
    }
    if matches!(observed.audit_writer, Ok(None)) {
        report.needs("The audit writer gave the answer to another question.");
    }
    lines
}

/// What each of [`SOCKETS`] is for.
const FOR: [&str; SOCKETS.len()] = [
    "browsers and apps",
    "external content",
    "the setup",
    "overlay network",
    "its external content",
];

/// How many addresses of one socket are told: a host with a container engine may have hundreds.
const ADDRESSES_TOLD: usize = 8;

fn addresses_told(addresses: &[SocketAddr]) -> String {
    let told = addresses.iter().take(ADDRESSES_TOLD);
    let told: Vec<String> = told.map(SocketAddr::to_string).collect();
    let told = told.join(", ");
    match addresses.len().saturating_sub(ADDRESSES_TOLD) {
        0 => told,
        more => format!("{told} and {more} more"),
    }
}

/// Where Vilicus listens (Story 11.2), by what the kernel has open and by nothing else: the units say what somebody wants.
fn listening(observed: &Observed, report: &mut Report) {
    let Listening {
        sockets,
        open,
        own,
        is_cut_short,
    } = &observed.listening;
    if *is_cut_short {
        report.needs(
            "A change of where Vilicus listens was cut short, or its end was not recorded: no adult was told where it \
             listens since. Run `sudo vilicus instance listen` again with what you want.",
        );
    }
    let (Some(sockets), Some(open)) = (sockets, open) else {
        report.needs(
            "Where Vilicus listens could not be looked at. IT IS NOT KNOWN WHETHER THE INTERNET REACHES IT. `sudo ss -ltnp` \
             shows what is open.",
        );
        return;
    };
    if !observed.is_down(Service::Gateway) {
        not_as_written(sockets, open, report);
    }
    let mut lines = String::new();
    let mut others = open.to_all.clone();
    for (place, (socket, what_for)) in sockets.iter().zip(FOR).enumerate() {
        let ports: Vec<u16> = socket.addresses.iter().map(SocketAddr::port).collect();
        let is_its = |address: &&SocketAddr| {
            ports.contains(&address.port()) || PORTS.get(place) == Some(&address.port())
        };
        let its = match place < PORTS.len() {
            true => &open.to_all,
            false => &open.on_overlay,
        };
        let its: Vec<SocketAddr> = its.iter().filter(is_its).copied().collect();
        others.retain(|address| !its.contains(address));
        if its.is_empty() && socket.state == UnitState::Missing {
            // No overlay network is named, or an earlier version made this host.
            continue;
        }
        let told = if its.is_empty() {
            "not open".to_owned()
        } else {
            addresses_told(&its)
        };
        let _ = writeln!(lines, "  {:<21} {told}", capital(what_for));
    }
    for (what, addresses) in [
        ("Elsewhere", &others),
        ("Not known for whom", &open.not_known),
    ] {
        if !addresses.is_empty() {
            let _ = writeln!(lines, "  {what:<21} {}", addresses_told(addresses));
        }
    }
    if observed.is_down(Service::Gateway) {
        // systemd has its sockets then, among those of every other service.
        lines.push_str(
            "  The Gateway does not run: a socket that another unit has for it at another port is not shown.\n",
        );
    }
    let public = open.public();
    if !public.is_empty() {
        lines.push_str(
            "  Not all of these addresses are private: the internet may reach Vilicus there, unless a firewall keeps it out.\n",
        );
    }
    if let Some(own) = own
        && !open.is_reached_from_outside(own)
    {
        if open
            .to_all
            .iter()
            .any(|address| !address.ip().is_loopback())
        {
            report.needs(
                "This host has none of the addresses that Vilicus listens on, but its loopback: no other device reaches it. \
                 `sudo vilicus instance listen --private-addresses` has it listen on every private address again.",
            );
        } else if !open.to_all.is_empty() {
            lines.push_str("  Only this host reaches these: a reverse proxy or a tunnel on it.\n");
        }
    }
    report.section("Listening", &lines);
}

/// What is written of the sockets and is not what is open.
fn not_as_written(sockets: &[SocketState; SOCKETS.len()], open: &Open, report: &mut Report) {
    let overlay = SOCKETS
        .iter()
        .zip(sockets)
        .find(|(unit, _)| **unit == OVERLAY_SOCKET);
    if let Some((unit, socket)) = overlay
        && ![UnitState::Runs, UnitState::Missing].contains(&socket.state)
    {
        report.needs(format!(
            "Vilicus does not listen on the overlay network that was named: {unit} does not run. Its interface may be gone, \
             or was made again since. Once it is there, `sudo systemctl restart vilicus-gateway` has Vilicus listen on it; if \
             its address is another one, name the interface again with `sudo vilicus instance listen`."
        ));
    }
    let is_open: HashSet<&SocketAddr> = open.to_all.iter().chain(&open.on_overlay).collect();
    // Once there is an administrator, the Gateway lets go of the setup, and systemd has its socket until the next start:
    // nobody answers there.
    let is_let_go = |unit: &str, socket: &SocketState| {
        unit == SETUP_SOCKET && !socket.addresses.iter().any(|one| is_open.contains(one))
    };
    let run = SOCKETS
        .iter()
        .zip(sockets)
        .filter(|(unit, socket)| socket.state == UnitState::Runs && !is_let_go(unit, socket));
    let written: HashSet<&SocketAddr> = run.flat_map(|(_, socket)| &socket.addresses).collect();
    if written != is_open || sockets.iter().any(|socket| socket.is_unread) {
        report.needs(
            "What is written of where Vilicus listens is not what it does: a change was cut short, or somebody changed a \
             file. It listens where \"Listening\" says below, until the next start. Run `sudo vilicus instance listen` again \
             with what you want.",
        );
    }
}

/// What is said when the Core gives no answer: of the audit log all the same what its writer knows.
fn without_the_core(error: &AskError, observed: &Observed, report: &mut Report) {
    if !observed.is_down(Service::Core) {
        report.needs(format!(
            "The Core does not answer as it should: {}",
            error.told_of(Server::Core)
        ));
    }
    report.section("Audit log", &log_of_its_writer(observed));
    report.section(
        "Not known, since the Core gave no answer",
        "  Whether the kill switch holds, whether the Gateway serves and with which certificate, the setup, the members, \
         the alerts, wrappers.db, the module files, the events that a module did not take, and what the last check of the audit log found.\n  \
         `sudo vilicus audit verify` checks that log without the Core.\n",
    );
}

/// What the audit writer says of its log.
fn log_of_its_writer(observed: &Observed) -> String {
    match &observed.audit_writer {
        Ok(Some(entries)) => format!("  It is open, and has {entries} entries.\n"),
        Ok(None) | Err(_) => "  Its writer does not say how it is.\n".to_owned(),
    }
}

fn core(host: &mut dyn Host, health: &InstanceHealth, observed: &Observed, report: &mut Report) {
    match health.core_db {
        CoreDbState::Answers => {}
        CoreDbState::NotOpen => report.needs_first(
            "core.db is not open: nobody can sign in, and no alert is kept. `journalctl -u vilicus-core` says why.",
        ),
        CoreDbState::Late => report.needs(
            "core.db did not answer in time, so that part of this is missing. Run the command again; if it stays so, \
             `journalctl -u vilicus-core` says why.",
        ),
        CoreDbState::Unreadable => report.needs_first(
            "core.db could not be read, so that part of this is missing: the file or its disk is damaged, or somebody \
             changed it. `journalctl -u vilicus-core` says what failed. Copy /var/lib/vilicus away before anything else.",
        ),
    }
    kill_switch(host, health, report);
    wrappers(health, report);
    gateway(host, health, observed, report);
    if let Some(kept) = &health.kept {
        kept_problems(host, kept, report);
    }
    audit_log(host, health, observed, report);
    if let Some(kept) = &health.kept {
        alerts(host, kept, report);
    }
    files(&health.files, report);
    dead_letters(host, health, report);
    if let Some(kept) = &health.kept {
        members(&kept.members, health.entry, report);
        additions(host, &kept.additions, report);
        unchecked_browser(&kept.members, report);
    }
    if let Some(first_member) = health.first_member {
        no_member(first_member, report);
    }
    if let Some(setup) = &health.setup {
        setup_problem(setup, report);
        let text = bootstrap::setup(host, setup);
        report.section("Setup", &text);
    }
}

/// Whether the kill switch holds (D218). Root cannot lift it, so they are told who can. Who triggered it is not told: the
/// adults have it in their alert.
fn kill_switch(host: &mut dyn Host, health: &InstanceHealth, report: &mut Report) {
    const WHAT: &str =
        "no assistant and no plugin may do anything, while members sign in and unlock as before";
    const RESUME: &str = "An adult has them act again: they sign in to Vilicus in a browser, and resume there with their \
         passkey. Root cannot.";
    let since = health.kept.as_ref().map(|kept| kept.kill_switch_since);
    match since {
        Some(Some(since)) => report.needs(format!(
            "The kill switch holds since {}: {WHAT}. {RESUME}",
            host.local_time(since)
        )),
        Some(None) if health.is_stopped => report.needs(format!(
            "THE KILL SWITCH HOLDS, AND IS NOT STORED: {WHAT}, and it ends with the Core, so a restart lets them act again. \
             If it was triggered just now, run this command again. Else see what keeps the Core from its data directory, a \
             full disk for instance, and run `sudo vilicus killswitch` once more before any restart. {RESUME}"
        )),
        None if health.is_stopped => report.needs(format!(
            "THE KILL SWITCH HOLDS: {WHAT}. Since when, and whether it is stored, is not known, as core.db does not say it: \
             it may end with the Core. Once core.db answers, run `sudo vilicus killswitch` once more before any restart. \
             {RESUME}"
        )),
        // Where core.db does not answer, that was said.
        Some(None) | None => {}
    }
}

/// Whether anybody can unlock, as far as a look at `wrappers.db` without a key says it.
fn wrappers(health: &InstanceHealth, report: &mut Report) {
    match health.wrappers {
        Some(WrappersState::Opens | WrappersState::NoneYet) => {}
        Some(WrappersState::Missing) => report.needs_first(
            "NOBODY CAN UNLOCK: wrappers.db is missing, and with it every way to the data of the members. Copy \
             /var/lib/vilicus away, stop vilicus.target, and put back the files of one backup together: wrappers.db alone \
             is refused when it is older than core.db. Without a backup the data of the members is lost.",
        ),
        Some(WrappersState::Refused) => report.needs_first(
            "NOBODY CAN UNLOCK: wrappers.db is not a file that the Core wrote. `journalctl -u vilicus-core` says what is \
             wrong. Copy /var/lib/vilicus away, stop vilicus.target, and put back the files of one backup together: \
             wrappers.db alone is refused when it is older than core.db.",
        ),
        Some(WrappersState::Older) => report.needs_first(
            "NOBODY CAN UNLOCK: wrappers.db is older than the one core.db knows. An earlier copy of it was put back, by \
             you or by somebody else. Copy /var/lib/vilicus away, stop vilicus.target, and put back the later \
             wrappers.db if you have it, or else the files of one backup together.",
        ),
        Some(WrappersState::Unreadable) => report.needs_first(
            "wrappers.db could not be read, and nobody can unlock while that lasts: see whether its disk works, and \
             `journalctl -u vilicus-core`.",
        ),
        // That core.db does not answer was said, and that says whether there should be one.
        None if health.core_db != CoreDbState::Answers => {}
        None => report.needs(
            "wrappers.db was not looked at in time, so it is not known whether anybody can unlock. Run the command \
             again; if it stays so, see whether its disk works.",
        ),
    }
}

/// Whether the Gateway serves, and what a browser finds there.
fn gateway(host: &mut dyn Host, health: &InstanceHealth, observed: &Observed, report: &mut Report) {
    let is_down = observed.is_down(Service::Gateway);
    let certificate = match &health.gateway {
        GatewayHealth::NoSocket => {
            report.needs(
                "The Gateway has no way to the Core, and serves nobody. `journalctl -u vilicus-gateway-directory` says \
                 why; then `sudo systemctl restart vilicus.target`.",
            );
            None
        }
        // That it does not run was said.
        GatewayHealth::Silent if is_down => None,
        GatewayHealth::Silent if health.is_starting => None,
        GatewayHealth::Silent => {
            report.needs(
                "THE GATEWAY DOES NOT SAY THAT IT SERVES: it hangs, or clients have all its places, and no browser gets an \
                 answer. If it started just now, run the command again. `journalctl -u vilicus-gateway` may \
                 say more, and `sudo systemctl restart vilicus-gateway` starts it again.",
            );
            None
        }
        GatewayHealth::Alive { certificate } => certificate.as_ref(),
    };
    // Until then the section of the setup says it.
    if matches!(health.setup, Some(SetupStatus::Pending(_))) {
        return;
    }
    let text = match certificate {
        Some(certificate) => self::certificate(host, certificate, report),
        None => {
            // A Gateway that serves knows the name of the instance, unless core.db does not say it.
            if matches!(health.gateway, GatewayHealth::Alive { .. }) && health.setup.is_some() {
                report.needs(
                    "The Gateway does not know the name of the instance yet, so it is not known whether browsers take its \
                     certificate. Run the command again; if it stays so, `journalctl -u vilicus-gateway` says why.",
                );
            }
            "  Not known.\n".to_owned()
        }
    };
    report.section("Certificate", &text);
}

fn certificate(host: &mut dyn Host, found: &CertificateHealth, report: &mut Report) -> String {
    const HELP: &str = "see \"Where Vilicus listens\" in /usr/share/doc/vilicus/README.md";
    let ends = found.ends.map(|ends| host.local_time(ends));
    let why = match &found.finding {
        CertificateFinding::BehindProxy => {
            return "  Your reverse proxy has it. Vilicus does not see it, nor when it ends.\n"
                .to_owned();
        }
        CertificateFinding::Ready(ready) => {
            let ends = ends.unwrap_or_else(|| host.local_time(ready.valid_until));
            if found.is_near {
                report.needs(format!(
                    "The certificate of the instance ends {ends}, and browsers refuse the instance after it. Put a \
                     renewed one in its place: {HELP}."
                ));
            }
            return format!("  It is good for the name of the instance, until {ends}.\n");
        }
        CertificateFinding::Missing => "there is no certificate".to_owned(),
        CertificateFinding::Incomplete => {
            "there is a certificate without its key, or a key without its certificate".to_owned()
        }
        CertificateFinding::Unreadable => {
            "what is there cannot be read as a certificate and a key".to_owned()
        }
        CertificateFinding::OtherKey => "the key is that of another certificate".to_owned(),
        CertificateFinding::OtherName => {
            "the certificate is for other names than that of the instance".to_owned()
        }
        CertificateFinding::Expired => match ends {
            Some(ends) => format!("the certificate ended {ends}"),
            None => "the certificate is over".to_owned(),
        },
        CertificateFinding::NotYetValid => {
            "the certificate is good later, or the clock of this host is wrong".to_owned()
        }
        CertificateFinding::ChainIncomplete => {
            "the certificate comes without that of the authority that gave it".to_owned()
        }
        CertificateFinding::Refused => {
            "the certificate is refused, and `journalctl -u vilicus-gateway` says why".to_owned()
        }
    };
    report.needs(format!(
        "BROWSERS REFUSE THE INSTANCE: {why}. Put a good one in its place: {HELP}."
    ));
    format!("  No browser takes it: {why}.\n")
}

/// Whether the egress proxy answers the Core, for the section of the processes.
fn egress(health: &InstanceHealth, observed: &Observed, report: &mut Report) -> String {
    // That it does not run was said.
    if observed.is_down(Service::Egress) {
        return String::new();
    }
    match health.egress.filter(|egress| egress.is_checked) {
        None if health.is_starting => {
            "  The Core started just now, and did not check the egress proxy yet.\n".to_owned()
        }
        None => {
            report.needs(
                "The Core did not check the egress proxy yet, so it is not known whether anything leaves this host. \
                 `journalctl -u vilicus-core` says why.",
            );
            "  The Core did not check the egress proxy yet.\n".to_owned()
        }
        Some(egress) if egress.is_told => {
            report.needs(format!(
                "The egress proxy failed the last {} checks of the Core: no alert and nothing else leaves this host. \
                 `systemctl status vilicus-egress` says more.",
                egress.failed
            ));
            String::new()
        }
        Some(egress) if egress.failed > 0 => format!(
            "  The egress proxy failed the last checks of the Core: {}. It is checked again, and to be seen to if that \
             goes on.\n",
            egress.failed
        ),
        Some(_) => String::new(),
    }
}

/// What `core.db` has that waits for root.
fn kept_problems(host: &mut dyn Host, kept: &KeptHealth, report: &mut Report) {
    if let Some(suspension) = &kept.suspension {
        let cause = match suspension.cause {
            SuspensionCause::ClockJump => "the clock of this host jumped",
            SuspensionCause::ClockBehind => "the clock of this host was behind at a start",
            SuspensionCause::DelayDisagreement => {
                "the clock of this host is not as the time that went by"
            }
        };
        report.needs(format!(
            "The security delays are suspended since {}: {cause}. Set the clock right, then \
             `sudo vilicus clock acknowledge`.",
            host.local_time(suspension.since)
        ));
    }
    for CounterFound { finding, at } in &kept.counter_findings {
        let at = host.local_time(*at);
        let what = match finding {
            CounterFinding::CoreDbBehind => format!(
                "core.db was an older copy, as an unlock found {at}: its security delays, passkeys, alerts and settings \
                 are of the day of that copy. If you put a backup back, have the administrator look at each of them in the \
                 browser; if you did not, somebody else did."
            ),
            CounterFinding::Unchecked => format!(
                "core.db was new, as an unlock found {at}, so an older wrappers.db would not have been noticed. If you did \
                 not replace core.db, find out who did."
            ),
            CounterFinding::WriteMissing => format!(
                "The last change of wrappers.db was not in it, as an unlock found {at}: the Core ended before it, or an \
                 older file was put back. Whoever changed a passphrase or a recovery code just before does it again."
            ),
        };
        report.needs(format!(
            "{what} This is told for a while, since nothing ends it."
        ));
    }
}

fn audit_log(
    host: &mut dyn Host,
    health: &InstanceHealth,
    observed: &Observed,
    report: &mut Report,
) {
    let mut lines = log_of_its_writer(observed);
    lines.push_str(match health.entry {
        EntryState::InLog => "  It takes entries: it has the one of this command.\n",
        EntryState::Waits => {
            report.needs(
                "The audit log takes no entries now. They wait on the disk, and go there by themselves once it does. \
                 `systemctl status vilicus-audit` and `journalctl -u vilicus-audit` say why.",
            );
            "  It takes no entries: the one of this command waits on the disk.\n"
        }
        EntryState::Unrecorded => {
            report.needs(
                "Neither the audit log nor the disk takes an entry now, so the Core does nothing else that is asked of \
                 it. This command has no entry, and leaves out the setup code and the names. See whether the disk is \
                 full, and `journalctl -u vilicus-audit -u vilicus-core`.",
            );
            "  It takes no entries, and this command has none.\n"
        }
    });
    match health.log_end {
        LogEnd::Compared => {}
        LogEnd::NotYet => lines.push_str(
            "  Whether it still has the last entry that the Core knows of is not compared yet.\n",
        ),
        LogEnd::Unchecked => {
            report.needs(
                "The Core cannot compare the end of the audit log with the last entry it knows of, so nobody would see \
                 that the log lost its end. `journalctl -u vilicus-core -u vilicus-audit` says why.",
            );
            lines.push_str(
                "  Whether it still has the last entry that the Core knows of is not known.\n",
            );
        }
    }
    if let Some(kept) = &health.kept {
        if kept.is_log_cut {
            report.needs(
                "The audit log lost its last entries. `sudo vilicus audit acknowledge` shows what is known of it.",
            );
        }
        if kept.is_log_replaced {
            report.needs(
                "Another audit log took the place of the one before. `sudo vilicus audit acknowledge` shows what is \
                 known of it.",
            );
        }
        if kept.is_first_check_late {
            report.needs(
                "The chain of the audit log was never checked, although the Core had the time to. \
                 `sudo vilicus audit verify` checks it and says what fails.",
            );
        } else if kept
            .check
            .is_some_and(|check| is_long_ago(check.at, health.now))
        {
            report.needs(
                "The chain of the audit log was not checked lately. If this host was not off, the checks fail, and \
                 `journalctl -u vilicus-core` says why. `sudo vilicus audit verify` checks it now.",
            );
        }
        lines += &not_as_sent(host, kept.not_as_sent.as_ref(), report);
        // After it, since the broken chain comes before everything else.
        lines += &chain(host, kept.check.as_ref(), report);
        lines += &audit_sink(host, kept.audit_sink.as_ref(), report);
    }
    report.section("Audit log", &lines);
}

/// That the log is not what the remote audit sink was sent, which no check of the chain sees or takes back.
fn not_as_sent(
    host: &mut dyn Host,
    difference: Option<&SinkDifference>,
    report: &mut Report,
) -> String {
    let Some(difference) = difference else {
        return String::new();
    };
    let sequence = difference.sequence;
    let at = host.local_time(difference.found_at);
    report.is_not_as_sent = true;
    report.to_see_to.insert(
        0,
        format!(
            "THE AUDIT LOG IS NOT WHAT THE REMOTE AUDIT SINK WAS SENT: entry {sequence} is another one or is gone, as \
             the comparison of {at} found. Copy /var/lib/vilicus/audit away before anything else. See \"The remote audit \
             sink\" in /usr/share/doc/vilicus/README.md; `sudo vilicus audit acknowledge` ends this once you know why."
        ),
    );
    format!(
        "  It is NOT what the remote audit sink was sent: entry {sequence} is another one or is gone, found {at}.\n"
    )
}

/// Whether the remote audit sink takes its records. Where it is, is not told: its path is what keeps others from it.
fn audit_sink(host: &mut dyn Host, sink: Option<&SinkHealth>, report: &mut Report) -> String {
    let Some(sink) = sink else {
        return "  There is no remote audit sink.\n".to_owned();
    };
    let taken = match sink.taken_at {
        Some(at) => format!("It took the last one {}", host.local_time(at)),
        None => format!(
            "It took none since it was set, {}",
            host.local_time(sink.set_at)
        ),
    };
    let Some(since) = sink.failing_since else {
        return format!("  The remote audit sink takes the records. {taken}.\n");
    };
    let since = host.local_time(since);
    if sink.is_told {
        report.needs(format!(
            "The remote audit sink takes no records since {since}. `journalctl -u vilicus-core -u vilicus-egress` says \
             why, and the administrator can set another one in the browser."
        ));
    }
    format!(
        "  The remote audit sink takes no records since {since}, and is tried again. {taken}.\n"
    )
}

/// Whether a check at `at` is too old at `now` to say how the chain is. So is one that is as far ahead: a clock was wrong.
fn is_long_ago(at: UtcMillis, now: UtcMillis) -> bool {
    u128::from(now.as_millis().abs_diff(at.as_millis())) > UNCHECKED.as_millis()
}

/// What the last check of the chain found.
fn chain(host: &mut dyn Host, check: Option<&ChainCheck>, report: &mut Report) -> String {
    let Some(check) = check else {
        return "  Its chain was not checked yet. The Core has it checked by itself.\n".to_owned();
    };
    let at = host.local_time(check.at);
    let mut lines = match check.result {
        ChainResult::Whole { entries } => {
            format!("  Last check of its chain: {at}. It was whole, with {entries} entries.\n")
        }
        ChainResult::Broken { sequence, .. } => {
            // The check of a log that is not there any more says nothing of the one that is.
            if !check.is_replaced_since {
                report.is_chain_broken = true;
                report.to_see_to.insert(
                    0,
                    format!(
                        "THE CHAIN OF THE AUDIT LOG IS BROKEN at entry {sequence}, as the check of {at} found. Copy \
                         /var/lib/vilicus/audit away before anything else. `sudo vilicus audit verify` checks it \
                         again, and says what it is."
                    ),
                );
            }
            format!("  Last check of its chain: {at}. It was BROKEN at entry {sequence}.\n")
        }
    };
    if check.is_replaced_since {
        lines.push_str("  That check was of another log: this one took its place since.\n");
    } else if check.is_cut_since {
        lines.push_str("  That check was before the log lost its last entries.\n");
    }
    lines
}

/// Who the alerts do not reach outside the browser. No word of an alert is told.
fn alerts(host: &mut dyn Host, kept: &KeptHealth, report: &mut Report) {
    let mut lines = String::new();
    let mut unnamed = 0_usize;
    for one in &kept.unreached {
        let who = match one {
            Unreached {
                is_instance_admin: true,
                ..
            } => "the instance admin".to_owned(),
            Unreached {
                name: Some(name), ..
            } => shown_at_terminal(name),
            Unreached { name: None, .. } => {
                unnamed += 1;
                continue;
            }
        };
        let since = one.since.map_or(String::new(), |since| {
            format!(", since {}", host.local_time(since))
        });
        let _ = writeln!(lines, "  They do not reach {who}{since}.");
    }
    if unnamed > 0 {
        let _ = writeln!(lines, "  Members they do not reach: {unnamed}.");
    }
    if lines.is_empty() {
        lines.push_str("  Nobody is known not to get them.\n");
    } else {
        report.needs(
            "The alerts do not reach everybody outside the browser: see \"Alerts\" below. Each of them sees to it once \
             signed in: another push server, or another test. `journalctl -u vilicus-egress` says what was refused.",
        );
    }
    report.section("Alerts", &lines);
}

fn files(files: &[FileHealth], report: &mut Report) {
    let mut lines = String::new();
    for file in files {
        let file_of = format!("{} of {}", file.module, whose(file.partition));
        let (state, is_to_see_to) = match file.state {
            AvailabilityState::FailedMigration => (
                "its migration failed; the file from before is kept, and is not used",
                true,
            ),
            AvailabilityState::Faulted => (
                "the module failed, and is not used until the Core starts again",
                true,
            ),
            AvailabilityState::NewerThanCode => (
                "a newer version of Vilicus wrote it, and this one does not open it",
                true,
            ),
            AvailabilityState::Migrating => ("its migration runs", false),
            AvailabilityState::Opening => ("it is being opened", false),
            AvailabilityState::ReKeying => ("it is getting another key", false),
            AvailabilityState::Deactivated => ("the module is off", false),
            // The Core leaves these out.
            AvailabilityState::Ready => ("it is in use", false),
            AvailabilityState::Locked => ("it is locked", false),
        };
        let _ = writeln!(lines, "  {file_of}: {state}.");
        if is_to_see_to {
            let help = if file.state == AvailabilityState::Faulted {
                " `sudo systemctl restart vilicus.target` has it used again, and locks every member."
            } else {
                ""
            };
            report.needs(format!(
                "{file_of}: {state}. `journalctl -u vilicus-core` says more.{help}"
            ));
        }
    }
    if lines.is_empty() {
        lines
            .push_str("  No migration waits or failed. Files that are locked are not looked at.\n");
    }
    report.section("Module files", &lines);
}

/// The events that wait for a replay. An id is told anywhere: it says nothing of what is in the event.
fn dead_letters(host: &mut dyn Host, health: &InstanceHealth, report: &mut Report) {
    const TITLE: &str = "Events that a module did not take";
    let Some(letters) = &health.dead_letters else {
        report.section(TITLE, "  The Core cannot say yet whether there are any.\n");
        if !health.is_starting {
            report.needs(
                "Whether an event waits to be delivered again is not known. Run the command again; if it stays so, \
                 `journalctl -u vilicus-core` says why.",
            );
        }
        return;
    };
    let mut lines = String::new();
    let mut unshown: Vec<(String, u64)> = Vec::new();
    for letter in &letters.oldest {
        let of = format!(
            "from {} to {}, of {}",
            letter.module,
            letter.consumer,
            whose(letter.partition)
        );
        if let (Some(id), Some(failed_at)) = (letter.id, letter.failed_at) {
            let failed_at = host.local_time(failed_at);
            let _ = writeln!(lines, "  {id}: {of}, failed last at {failed_at}");
        } else if let Some((_, count)) = unshown.iter_mut().find(|(like, _)| *like == of) {
            *count += 1;
        } else {
            unshown.push((of, 1));
        }
    }
    for (of, count) in &unshown {
        let _ = writeln!(lines, "  {count} {of}");
    }
    let told = u64::try_from(letters.oldest.len()).unwrap_or(u64::MAX);
    let more = letters.count.saturating_sub(told);
    if more > 0 {
        let _ = writeln!(lines, "  And {more} more.");
    }
    if !unshown.is_empty() {
        lines.push_str(
            "  Their ids and times are shown at a terminal, while the audit log takes entries.\n",
        );
    }
    if letters.count == 0 && letters.unasked == 0 {
        lines.push_str(
            "  None waits in the files that are in use. Those that are locked are not looked at.\n",
        );
    }
    if letters.unused > 0 {
        // What is wrong with them is told there.
        let _ = writeln!(
            lines,
            "  Files that are not in use, of which it is not known: {}. See \"Module files\".",
            letters.unused
        );
    }
    if letters.count > 0 {
        report.needs(format!(
            "A module failed on {} each time, so it lacks what they say: see \"{TITLE}\" below. Once the module is \
             mended, by an upgrade for instance, `sudo {REPLAY_COMMAND} <id>` has it take one again.",
            if letters.count == 1 {
                "an event".to_owned()
            } else {
                format!("{} events", letters.count)
            }
        ));
    }
    if letters.unasked > 0 {
        let _ = writeln!(
            lines,
            "  Of {} files it is not known: they gave no answer in time.",
            letters.unasked
        );
        report.needs(
            "Not every module file said whether an event waits to be delivered again. Run the command again; if it stays \
             so, `journalctl -u vilicus-core` says more.",
        );
    }
    report.section(TITLE, &lines);
}

fn whose(partition: PartitionKind) -> &'static str {
    match partition {
        PartitionKind::Household => "the household",
        PartitionKind::Home => "the home",
        PartitionKind::Member => "a member",
    }
}

fn members(members: &[MemberHealth], entry: EntryState, report: &mut Report) {
    // That there is none is told by itself.
    if members.is_empty() {
        return;
    }
    let mut lines = String::new();
    for member in members {
        let Some(name) = &member.name else { continue };
        let lock = if member.is_unlocked {
            "unlocked"
        } else {
            "locked"
        };
        let suspended = if member.is_suspended {
            ", suspended"
        } else {
            ""
        };
        let _ = writeln!(lines, "  {}: {lock}{suspended}", shown_at_terminal(name));
    }
    if lines.is_empty() {
        let count = |is: fn(&MemberHealth) -> bool| members.iter().filter(|one| is(one)).count();
        let why = match entry {
            EntryState::Unrecorded => "not recorded",
            EntryState::InLog | EntryState::Waits => "not at a terminal",
        };
        let _ = writeln!(
            lines,
            "  {} in all: {} unlocked, {} locked; {} suspended. Their names are left out, since this command is {why}.",
            members.len(),
            count(|one| one.is_unlocked),
            count(|one| !one.is_unlocked),
            count(|one| one.is_suspended),
        );
    }
    report.section("Members", &lines);
}

/// The adults who were added and are not admitted.
fn additions(host: &mut dyn Host, additions: &[AdditionHealth], report: &mut Report) {
    let mut lines = String::new();
    for one in additions {
        let who = one
            .name
            .as_deref()
            .map_or_else(|| "One member".to_owned(), shown_at_terminal);
        let until = one
            .ends_at
            .map_or_else(String::new, |at| host.local_time(at));
        let stands = match one.stage {
            AdditionStage::Delay => format!("any adult may refuse them until {until} at least"),
            AdditionStage::Unreached => format!(
                "the delay goes on, until {until} at most, since the alerts do not reach one of the adults"
            ),
            AdditionStage::AdultSuspended => format!(
                "the delay goes on, until {until} at most, since an adult is suspended, who cannot refuse them"
            ),
            AdditionStage::Suspended => "not admitted while they are suspended. Whoever is not to come back is refused on the \
                                          page of the additions or with `vilicus member veto`"
                .to_owned(),
            AdditionStage::Orphaned => "not admitted: no adult answers for them since a suspension. An adult takes the \
                                         addition over on the page of the additions, or refuses them"
                .to_owned(),
            AdditionStage::Unchecked => "the delay is over, and nobody checked who they are".to_owned(),
            AdditionStage::Due => "admitted at the next unlock of an adult".to_owned(),
            AdditionStage::KeysLeft => {
                "refused. Their keys are there still, and go at the next unlock of an adult".to_owned()
            }
        };
        let _ = writeln!(lines, "  {who}: {stands}.");
    }
    if lines.is_empty() {
        return;
    }
    if additions
        .iter()
        .any(|one| !one.is_checked && one.stage != AdditionStage::KeysLeft)
    {
        report.needs(
            "Nobody checked who the adult is who was added: a false page could have used their token for somebody else. \
             They get nothing of the household before. Run `sudo vilicus member add` with that person beside you, which \
             goes straight to the check. If it is somebody else, `sudo vilicus member veto` refuses them.",
        );
    }
    report.section("Waiting to be admitted to the household", &lines);
}

/// Whose browser was paired and not checked.
fn unchecked_browser(members: &[MemberHealth], report: &mut Report) {
    if let Some(member) = members.iter().find(|one| one.has_unchecked_browser) {
        let of = member.name.as_deref().map(shown_at_terminal);
        let of = of.unwrap_or_else(|| "a member".to_owned());
        report.needs_first(format!(
            "NOBODY CHECKED THE BROWSER THAT WAS PAIRED LAST, for {of}: a false page could have paired another one. Nobody \
             signs in on it, and no other browser is paired, until that is done. Run `sudo vilicus device pair` with \
             them beside you, which goes straight to that check.",
        ));
    }
}

/// What is awaited of the first member.
fn no_member(why: FirstMember, report: &mut Report) {
    match why {
        FirstMember::Due => report.needs(
            "There is no member yet: the administrator enrolls the first one in the browser. An enrollment that was left \
             before its end left nothing behind, and begins anew. Where they cannot sign in, `sudo vilicus member enroll-first` lets \
             the member begin.",
        ),
        FirstMember::TokenWaits => report.needs(
            "There is no member yet: an enrollment token waits for the browser of the person it was made for with `vilicus \
             member enroll-first`. The one who ran that has it.",
        ),
        FirstMember::TokenInUse => report.needs(
            "There is no member yet: a browser brought the enrollment token, and makes the passkey of the first one. If that \
             browser is not theirs, run `sudo vilicus member enroll-first` again now, which takes it back.",
        ),
        FirstMember::Enrolling => report.needs(
            "There is no member yet: a passkey was made with the enrollment token, and the page goes on. If it is not the \
             page of the person the token was for, run `sudo vilicus member enroll-first` again now, which ends it.",
        ),
        FirstMember::Unchecked => {
            report.needs_first(
                "NOBODY CHECKED WHO THE FIRST MEMBER IS: they were enrolled from the host, and a false page could have \
                 used their token for somebody else. Run `sudo vilicus member enroll-first` with the person beside you, \
                 which goes straight to that check, and put nothing into this instance before.",
            );
            return;
        }
        FirstMember::NotKnown => {
            report.needs(
                "Whether the first member still has to be enrolled, or to be checked, could not be said now. Run `sudo \
                 vilicus status` again. If it stays so, `journalctl -u vilicus-core` says why.",
            );
            return;
        }
        FirstMember::Unsettled => report.needs_first(
            "THE FIRST MEMBER MAY NOT BE ENROLLED: the Core was cut short as it stored them, and wrappers.db cannot be \
             read to say whether it has their keys. Once it can, `sudo systemctl restart vilicus.target` settles it: they \
             are a member, or the enrollment begins anew. The recovery secret they wrote down is to be kept until then.",
        ),
        FirstMember::OtherHousehold => report.needs_first(
            "THE FILES HAVE A HOUSEHOLD THAT core.db DOES NOT KNOW: core.db is older than wrappers.db, or the files are of \
             two instances. Nobody can sign in as a member, and nobody can be enrolled. Nothing was lost. Stop \
             vilicus.target, put back all files of one backup together, and start it again.",
        ),
    }
    report.section("Members", "  core.db has none.\n");
}

/// What root has to see to of the setup. That it was not begun is nothing of the kind: nobody uses the instance yet.
fn setup_problem(setup: &SetupStatus, report: &mut Report) {
    match setup {
        SetupStatus::Pending(_) => {}
        SetupStatus::Closed => report.needs(
            "This instance has no administrator, although its setup ended: core.db was lost, or an older one is there. \
             See \"Setup\" below.",
        ),
        SetupStatus::Done(administrator) => {
            if let Some(what) = unfinished(administrator) {
                report.needs(format!("{what} See \"Setup\" below."));
            }
            if administrator.check_passed_over_at.is_some() {
                report.needs(
                    "Nobody checked that the passkey of the administrator is theirs. See \"Setup\" below.",
                );
            }
            if administrator.sign_in_passed_over_at.is_some() {
                report.needs(
                    "Nobody checked that the browser of the administrator is theirs. See \"Setup\" below.",
                );
            }
        }
    }
}

fn unfinished(administrator: &AdministratorStatus) -> Option<String> {
    let text = match administrator.open? {
        OpenStep::RecoveryCode if administrator.recovered_at.is_some() => format!(
            "The administrator came back with their recovery code, and is not checked yet: `sudo {FINISH_COMMAND}`, or \
             `sudo {RECOVER_COMMAND}` if it was not them."
        ),
        OpenStep::RecoveryCode if administrator.replacing_at.is_some() => {
            format!("The admin recovery code is to be replaced: `sudo {FINISH_COMMAND}`.")
        }
        OpenStep::RecoveryCode => {
            format!("The administrator has no recovery code yet: `sudo {FINISH_COMMAND}`.")
        }
        OpenStep::SignIn => format!(
            "The administrator did not sign in yet since their recovery code was made, and nothing goes on before: \
             `sudo {FINISH_COMMAND}`."
        ),
        OpenStep::DestinationAgain => {
            "The administrator came back, and did not confirm yet where they are alerted: they do it in the browser."
                .to_owned()
        }
        OpenStep::Destination | OpenStep::BackupSecret => {
            "The setup is not finished: the administrator goes on with it in the browser."
                .to_owned()
        }
    };
    Some(text)
}

fn capital(text: &str) -> String {
    let mut letters = text.chars();
    letters.next().map_or(String::new(), |first| {
        first.to_uppercase().chain(letters).collect()
    })
}

/// The question for the Core.
pub(super) const fn question(is_at_terminal: bool) -> AdminRequest {
    AdminRequest::Health { is_at_terminal }
}

#[cfg(test)]
#[path = "status_tests.rs"]
mod tests;
