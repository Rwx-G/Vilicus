//! `vilicus status` (PRD FR-3; Story 11.1, D195): how the instance is, with what root has to see to first, each with
//! the command that helps, and a status that a monitor can use.
//!
//! It is of most use when something does not work. So it asks systemd, the Core and the audit writer beside each other,
//! waits for none of them longer than its bound, and says which gave no answer and what is not known then. It changes
//! nothing and unlocks nothing.
//!
//! The setup code and the names of the members are for a terminal alone: what a script reads ends in a file or in a
//! mail. The Core leaves them out by itself ([`AdminRequest::Health`]).

use std::fmt::Write as _;

use vilicus_core::host_cli::{
    AdminReply, AdminRequest, AdministratorStatus, AskError, AvailabilityState, ChainCheck,
    ChainResult, EntryState, FINISH_COMMAND, FileHealth, InstanceHealth, KeptHealth, MemberHealth,
    OpenStep, PartitionKind, RECOVER_COMMAND, Server, SetupStatus, SinkDifference, SinkHealth,
    SuspensionCause, Unreached,
};

use super::host::{Failure, Host};
use super::systemctl::UnitState;
use super::{HostCommand, bootstrap};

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
    /// The answer of the Core to [`AdminRequest::Health`].
    pub(super) core: Result<AdminReply, AskError>,
    /// How many entries the audit writer says its log has; `None` when it gave the answer to another question.
    pub(super) audit_writer: Result<Option<u64>, AskError>,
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
    services(&observed, &mut report);
    match &observed.core {
        Ok(AdminReply::Health(health)) => core(host, health, &observed, &mut report),
        Ok(_) => report.needs("The Core gave the answer to another question."),
        Err(error) => without_the_core(error, &observed, &mut report),
    }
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

/// The four processes: what systemd says, and what each does with a question.
fn services(observed: &Observed, report: &mut Report) {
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
    report.section("Processes", &lines);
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
        "  The setup, the members, the alerts, the module files, and what the last check of the audit log found.\n  \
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
    if !health.is_core_db_open {
        report.needs(
            "core.db is not open: nobody can sign in, and no alert is kept. `journalctl -u vilicus-core` says why.",
        );
    } else if health.setup.is_none() || health.kept.is_none() {
        report.needs(
            "core.db did not answer in time, so that part of this is missing. Run the command again; if it stays so, \
             `journalctl -u vilicus-core` says why.",
        );
    }
    egress(health, observed, report);
    if let Some(kept) = &health.kept {
        kept_problems(host, kept, report);
    }
    audit_log(host, health, observed, report);
    if let Some(kept) = &health.kept {
        alerts(host, kept, report);
    }
    files(&health.files, report);
    if let Some(kept) = &health.kept {
        members(&kept.members, health.entry, report);
    }
    if let Some(setup) = &health.setup {
        setup_problem(setup, report);
        let text = bootstrap::setup(host, setup);
        report.section("Setup", &text);
    }
}

fn egress(health: &InstanceHealth, observed: &Observed, report: &mut Report) {
    // That it does not run was said.
    if observed.is_down(Service::Egress) {
        return;
    }
    match health.egress {
        None => report.needs(
            "The Core does not check the egress proxy, so nothing leaves this host. If the Core did not start just \
             now, `journalctl -u vilicus-core` says why.",
        ),
        Some(egress) if egress.is_told => report.needs(format!(
            "The egress proxy failed the last {} checks of the Core: no alert and nothing else leaves this host. \
             `systemctl status vilicus-egress` says more.",
            egress.failed
        )),
        Some(_) => {}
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
    if kept.is_gateway_shut {
        report.needs(
            "The Gateway has no way to the Core, and serves nobody. `journalctl -u vilicus-gateway-directory` says \
             why; then `sudo systemctl restart vilicus.target`.",
        );
    }
    if let Some(ends) = kept.certificate_ends {
        report.needs(format!(
            "The certificate of the instance ends {}, and browsers refuse the instance after it. Put a renewed one in \
             its place: see \"Where Vilicus listens\" in /usr/share/doc/vilicus/README.md.",
            host.local_time(ends)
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
        if kept.is_check_late {
            report.needs(
                "The chain of the audit log was not checked for two weeks: each check fails. \
                 `sudo vilicus audit verify` checks it and says what fails.",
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
            } => shown_name(name),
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
        let of = match file.partition {
            PartitionKind::Household => "the household",
            PartitionKind::Home => "the home",
            PartitionKind::Member => "a member",
        };
        let file_of = format!("{} of {of}", file.module);
        let (state, is_to_see_to) = match file.state {
            AvailabilityState::FailedMigration => (
                "its migration failed; the file from before is kept, and is not used",
                true,
            ),
            AvailabilityState::Faulted => (
                "the module failed, and is not used until the next unlock",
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
            report.needs(format!(
                "{file_of}: {state}. `journalctl -u vilicus-core` says more."
            ));
        }
    }
    if lines.is_empty() {
        lines
            .push_str("  No migration waits or failed. Files that are locked are not looked at.\n");
    }
    report.section("Module files", &lines);
}

fn members(members: &[MemberHealth], entry: EntryState, report: &mut Report) {
    // Until the instance has members there is nothing to tell.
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
        let _ = writeln!(lines, "  {}: {lock}{suspended}", shown_name(name));
    }
    if lines.is_empty() {
        let count = |is: fn(&MemberHealth) -> bool| members.iter().filter(|one| is(one)).count();
        let why = match entry {
            EntryState::Unrecorded => "not recorded",
            EntryState::InLog | EntryState::Waits => "not at a terminal",
        };
        let _ = writeln!(
            lines,
            "  {} members: {} unlocked, {} locked; {} suspended. Their names are left out, since this command is {why}.",
            members.len(),
            count(|one| one.is_unlocked),
            count(|one| !one.is_unlocked),
            count(|one| one.is_suspended),
        );
    }
    report.section("Members", &lines);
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

/// A name a person chose, with nothing in it that a terminal obeys, and nothing unseen that turns the text around it.
fn shown_name(name: &str) -> String {
    let is_unseen = |one: char| matches!(one, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
    let is_safe = |one: char| !one.is_control() && !is_unseen(one);
    name.chars()
        .map(|one| if is_safe(one) { one } else { '\u{fffd}' })
        .collect()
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
