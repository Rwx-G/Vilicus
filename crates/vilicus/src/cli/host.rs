//! What a command of the CLI works with: the operator at the terminal, and the Core and the audit writer that
//! run.

use std::ffi::OsString;
use std::fmt;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, IsTerminal as _, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use vilicus_core::host_cli::{
    AdminClient, AdminReply, AdminRequest, AskError, AuditAdminReply, AuditAdminRequest, AuditFlaw,
    FINISH_COMMAND, KeyMemoryError, PromptError, SecretText, Server, Terminal, UtcMillis,
};

use vilicus_core::instance::{InstanceError, RestoreError};

use super::listen::{HostSockets, Sockets};
use super::status::{self, Observed, Service};
use super::swap::{self, HostSwap, Swap};
use super::systemctl::{self, Systemctl};
use super::{date, host_secret};

/// What the operator types to go on.
const CONFIRMED: &str = "yes";

/// Why a command did not do what it was asked.
#[derive(Debug)]
pub(crate) enum Failure {
    /// The operator was not asked, or did not answer.
    Prompt(PromptError),
    /// The operator did not confirm.
    Declined,
    /// The one that was to be asked was not, or refused.
    Asked(Server, AskError),
    /// It answered another question.
    OtherAnswer(Server),
    /// The chain of the audit log does not hold.
    Broken {
        /// The earliest entry that does not hold.
        sequence: u64,
        /// Why.
        flaw: AuditFlaw,
        /// Why the Core does not have the result.
        unkept: Option<Box<Failure>>,
    },
    /// The chain of the audit log holds, up to entry `head`, and has not the entry `noted` as it was noted.
    NotAsNoted {
        /// The number that was noted.
        noted: u64,
        /// The last entry.
        head: u64,
        /// Why the Core does not have the result.
        unkept: Option<Box<Failure>>,
    },
    /// The chain of the audit log holds, and has not a place that the remote audit sink was sent.
    NotAsSent {
        /// What the comparison found.
        found: String,
        /// Why the Core does not have the result.
        unkept: Option<Box<Failure>>,
    },
    /// The chain of the audit log holds, with every place that the file of the remote audit sink names, and the file shows
    /// something that needs an explanation.
    Unexplained {
        /// What the comparison found.
        found: String,
        /// Why the Core does not have the result.
        unkept: Option<Box<Failure>>,
    },
    /// The check of the audit log ended, or could not be made, for the first reason, and the Core does not
    /// have that either, for the second one.
    NotKept(Option<Box<Failure>>, Box<Failure>),
    /// Nobody said that everything is stopped, as root had asked for.
    StopInDoubt(Box<Failure>),
    /// There is nothing to do.
    Nothing(&'static str),
    /// No instance was made.
    Instance(InstanceError),
    /// No key was sealed again.
    Restore(RestoreError),
    /// No instance was made, for this reason and with this to do.
    NoInstance(String),
    /// The administrator of this instance is not known to be its operator; what to do is said.
    NotYours(String),
    /// The administrator has no other passkey; why, and what to do, is said.
    NotRecovered(String),
    /// Nobody is known to be a member; why, and what to do, is said.
    NotEnrolled(String),
    /// No browser was paired; why, and what to do, is said.
    NotPaired(String),
    /// The setup of this instance ended, and it has no administrator; what to do is said.
    NoAdministrator(String),
    /// The admin recovery code that the operator wrote down was not stored.
    CodeIsVoid(Box<Failure>),
    /// Whether it was is not known.
    CodeInDoubt(Box<Failure>),
    /// The Gateway could not be started again.
    Gateway,
    /// It is not known whether another process does the same.
    Lock(io::Error),
    /// The result could not be written.
    Output(io::Error),
    /// Nor could it here, after the change that is named was made.
    OutputAfter(&'static str, io::Error),
    /// The process could not be protected.
    Process(KeyMemoryError),
    /// Only root is told how the instance is.
    NotRoot,
    /// Only root says where Vilicus listens.
    NotRootToListen,
    /// Vilicus does not listen as root said; why, and what holds now, is said.
    NotListening(String),
    /// Only root acknowledges the swap of the host.
    NotRootToAcknowledge,
    /// The swap of the host is not acknowledged, or not all came of it; what, is said.
    NotAcknowledged(String),
    /// The report has this many things to see to.
    ToSeeTo(usize),
    /// The chain of the audit log was found broken by its last check, as the report says.
    ChainNotWhole,
    /// The audit log is not what the remote audit sink was sent, and nobody explained or acknowledged it.
    LogNotAsSent,
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prompt(PromptError::NoTerminal) => formatter.write_str(
                "it asks its operator, and there is no terminal to ask on. Run it from a terminal, with \
                 nothing piped into it.",
            ),
            Self::Prompt(error) => write!(formatter, "{error}."),
            Self::Declined => formatter.write_str("not confirmed. Nothing was changed."),
            Self::Asked(server, error) => write!(formatter, "{}", error.told_of(*server)),
            Self::OtherAnswer(server) => {
                write!(formatter, "{server} gave the answer to another question.")
            }
            Self::Broken {
                sequence,
                flaw,
                unkept,
            } => {
                broken(*sequence, *flaw, formatter)?;
                and_unkept(unkept.as_deref(), formatter)
            }
            Self::NotAsNoted {
                noted,
                head,
                unkept,
            } => {
                not_as_noted(*noted, *head, formatter)?;
                and_unkept(unkept.as_deref(), formatter)
            }
            Self::NotAsSent { found, unkept } | Self::Unexplained { found, unkept } => {
                formatter.write_str(found)?;
                and_unkept(unkept.as_deref(), formatter)
            }
            Self::NotKept(Some(why), unkept) => write!(formatter, "{why}\n{NOT_KEPT} {unkept}"),
            Self::NotKept(None, unkept) => write!(formatter, "the chain is as shown. {NOT_KEPT} {unkept}"),
            Self::StopInDoubt(why) => write!(
                formatter,
                "THE CORE DID NOT SAY THAT EVERYTHING IS STOPPED. It is, if the Core had the request: that comes first, and \
                 what takes long is to store it. Run the command again, which does no harm. If no answer comes again, \
                 `sudo systemctl stop vilicus.target` stops all of Vilicus, the members included.\n\nThe reason: {why}"
            ),
            Self::Nothing(why) => formatter.write_str(why),
            Self::Instance(error) => write!(formatter, "{error}. Nothing that was there was changed."),
            Self::Restore(error) => write!(
                formatter,
                "{error}. The keys that are in place are as they were, or open already: run the command again once the \
                 reason is gone."
            ),
            Self::NoInstance(why)
            | Self::NotYours(why)
            | Self::NotRecovered(why)
            | Self::NoAdministrator(why)
            | Self::NotEnrolled(why)
            | Self::NotPaired(why)
            | Self::NotListening(why)
            | Self::NotAcknowledged(why) => formatter.write_str(why),
            Self::CodeIsVoid(why) => write!(
                formatter,
                "THE CODE ON YOUR PAPER OPENS NOTHING: it was not stored. Destroy that paper, and clear this terminal. \
                 Then run the command again, for another code. A code from before is as good as it was.\n\nThe reason: {why}"
            ),
            Self::CodeInDoubt(why) => write!(
                formatter,
                "IT IS NOT KNOWN WHETHER THE CODE ON YOUR PAPER IS GOOD. Keep the paper, and run `sudo vilicus status`. \
                 If it still sends you to `sudo {FINISH_COMMAND}`, that code opens nothing, and one from before is as good as \
                 it was: destroy the paper, and run that command again. If it does not, the code is good. Clear this terminal in both cases.\n\n\
                 The reason: {why}"
            ),
            Self::Lock(error) => write!(
                formatter,
                "the lock of this command in /run could not be taken: {error}. Nothing was changed. Only root may do this."
            ),
            Self::Gateway => formatter.write_str(
                "the Gateway could not be started again. Nothing was made. `systemctl status vilicus-gateway` says why. \
                 Then run the command again.",
            ),
            Self::Output(error) => write!(formatter, "the result could not be written: {error}."),
            Self::OutputAfter(done, error) => {
                write!(formatter, "{done}, but the result could not be written: {error}.")
            }
            Self::Process(error) => write!(formatter, "this process could not be protected: {error}."),
            Self::NotRoot => formatter.write_str("only root may ask how the instance is. Nothing was asked."),
            Self::NotRootToListen => {
                formatter.write_str("only root may say where Vilicus listens. Nothing was changed.")
            }
            Self::NotRootToAcknowledge => formatter
                .write_str("only root may acknowledge the swap of this host. Nothing was changed."),
            Self::ToSeeTo(count) => {
                let things = if *count == 1 { "thing" } else { "things" };
                write!(formatter, "{count} {things} to see to: the report begins with them.")
            }
            Self::LogNotAsSent => formatter.write_str(
                "THE AUDIT LOG IS NOT WHAT THE REMOTE AUDIT SINK WAS SENT, as a comparison found: the report begins with it.",
            ),
            Self::ChainNotWhole => formatter.write_str(
                "THE CHAIN OF THE AUDIT LOG IS BROKEN, as its last check found: the report begins with it.",
            ),
        }
    }
}

const NOT_KEPT: &str = "What became of this result at the Core:";

fn and_unkept(unkept: Option<&Failure>, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    match unkept {
        Some(why) => write!(formatter, "\n{NOT_KEPT} {why}"),
        None => Ok(()),
    }
}

fn not_as_noted(noted: u64, head: u64, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
        formatter,
        "THE AUDIT LOG IS NOT AS IT WAS NOTED. Its chain is whole up to entry {head}, and "
    )?;
    if noted > head {
        write!(formatter, "it ends before entry {noted}")?;
    } else {
        write!(formatter, "entry {noted} has another hash")?;
    }
    formatter.write_str(
        ". Look first whether the note was typed as it was taken, and run the command again if it was not. If \
         it was, the end of the log was cut, or an older copy or another log was put in its place. Then copy \
         /var/lib/vilicus/audit away before anything else, and find out what changed it: see \"The audit log\" in \
         /usr/share/doc/vilicus/README.md.",
    )
}

fn broken(sequence: u64, flaw: AuditFlaw, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    let what = match flaw {
        AuditFlaw::Missing => "it is not there",
        AuditFlaw::Unreadable => {
            "the file cannot be read there, or not under the audit key of this host"
        }
        AuditFlaw::Hash => "it, or its hash, is not what the audit writer wrote",
        AuditFlaw::Content => "it is no entry this version knows, or not the one its place names",
        AuditFlaw::Cut => "the log ends before it, and the audit writer had it go on",
        AuditFlaw::Gone => "audit.db is not there, and it was",
        AuditFlaw::Rewritten => "it, or one before it, is another one than the audit writer had",
    };
    let around = match flaw {
        AuditFlaw::Gone => "",
        _ => " The entries before it hold, and those after it were not looked at.",
    };
    write!(
        formatter,
        "THE CHAIN OF THE AUDIT LOG IS BROKEN at entry {sequence}: {what}.{around} Copy \
         /var/lib/vilicus/audit away before anything else, and find out what changed it: see \"The audit log\" \
         in /usr/share/doc/vilicus/README.md."
    )
}

/// [`Failure::status`] of a caller to whom a socket is closed.
pub(crate) const NOT_ROOT: u8 = 4;

/// [`Failure::status`] when the instance needs somebody, or did not say that it needs nobody.
pub(crate) const TO_SEE_TO: u8 = 5;

impl Failure {
    /// The status the command ends with.
    pub(crate) fn status(&self) -> u8 {
        match self {
            Self::Broken { .. }
            | Self::NotAsNoted { .. }
            | Self::NotAsSent { .. }
            | Self::ChainNotWhole
            | Self::LogNotAsSent => 3,
            Self::NotRoot | Self::NotRootToListen | Self::NotRootToAcknowledge => NOT_ROOT,
            Self::Unexplained { .. } | Self::ToSeeTo(_) => TO_SEE_TO,
            Self::Asked(_, AskError::Path(error))
                if error.kind() == io::ErrorKind::PermissionDenied =>
            {
                NOT_ROOT
            }
            // The directory of a server that does not run is gone, so that only the other one may refuse.
            Self::NotKept(why, unkept)
                if unkept.status() == NOT_ROOT
                    || why.as_ref().is_some_and(|why| why.status() == NOT_ROOT) =>
            {
                NOT_ROOT
            }
            _ => 1,
        }
    }
}

impl From<PromptError> for Failure {
    fn from(error: PromptError) -> Self {
        Self::Prompt(error)
    }
}

impl From<InstanceError> for Failure {
    fn from(error: InstanceError) -> Self {
        Self::Instance(error)
    }
}

impl From<RestoreError> for Failure {
    fn from(error: RestoreError) -> Self {
        Self::Restore(error)
    }
}

impl From<KeyMemoryError> for Failure {
    fn from(error: KeyMemoryError) -> Self {
        Self::Process(error)
    }
}

/// The operator, the Core and the audit writer, as a command sees them.
pub(crate) trait Host {
    /// Shows `text` to the operator, on standard output.
    fn say(&mut self, text: &str) -> Result<(), Failure>;

    /// Asks the operator to confirm at the terminal, where `question` is shown with all it depends on; [`Failure::Declined`] for any answer but one.
    fn confirm(&mut self, question: &str) -> Result<(), Failure>;

    /// Asks the operator `question` at the terminal, and gives the line, the blanks around it left out.
    fn answer(&mut self, question: &str) -> Result<String, Failure>;

    /// Asks the operator for a secret at the terminal, with the echo off. There is no other way to give
    /// one to a command.
    fn secret(&mut self, prompt: &str) -> Result<SecretText, Failure>;

    /// Has the Core that runs answer `request`.
    fn ask(&mut self, request: AdminRequest) -> Result<AdminReply, Failure>;

    /// Has the audit writer that runs answer `request`.
    fn ask_audit_writer(&mut self, request: AuditAdminRequest) -> Result<AuditAdminReply, Failure>;

    /// Has the Core that runs answer `request`, which carries `secret`: the Core says what it is worth.
    fn ask_with_secret(
        &mut self,
        request: AdminRequest,
        secret: &SecretText,
    ) -> Result<AdminReply, Failure>;

    /// Has no other process finish the setup, bring the administrator back, enroll a member or pair a browser beside this
    /// one, until this one ends however it does.
    fn hold_finish(&mut self) -> Result<(), Failure>;

    /// Starts the Gateway again, which is another process then.
    fn restart_gateway(&mut self) -> Result<(), Failure>;

    /// What stands on the command line after the name of the command, for a command that takes something there.
    fn words(&self) -> &[OsString] {
        &[]
    }

    /// The socket units of this host, for the one command that writes them. No other host has them.
    fn sockets(&mut self) -> Result<&mut dyn Sockets, Failure> {
        Err(Failure::Nothing("this command changes no socket."))
    }

    /// The swap of this host, for the one command that acknowledges it.
    fn swap(&mut self) -> Result<&mut dyn Swap, Failure> {
        Err(Failure::Nothing("this command acknowledges no swap."))
    }

    /// `at` as the clock of the host shows it, with its zone.
    fn local_time(&mut self, at: UtcMillis) -> String;

    /// Asks systemd, the Core and the audit writer how the instance is, and looks at the secret of the host, beside each
    /// other and each for a bounded time.
    /// [`Failure::NotRoot`] for anybody else, who would be told only that nobody answers.
    fn observe(&mut self) -> Result<Observed, Failure>;
}

/// How long `vilicus status` waits for a place at the Core and at the audit writer, and then for an answer. The Core
/// takes less for its own waits. `[ASSUMPTION]`.
const STATUS_PLACE: Duration = Duration::from_secs(4);
const STATUS_ANSWER: Duration = Duration::from_secs(6);

/// What `work` gives, if it does within `bound` from now. It is asked for by calling the answer, and goes on without
/// anybody when that is over: a program that hangs, or a file that another command has locked, keeps nobody.
fn within<T: Send + 'static>(
    bound: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> impl FnOnce() -> Option<T> {
    let until = Instant::now() + bound;
    let (gives, given) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        // Nobody may wait any more.
        let _ = gives.send(work());
    });
    move || {
        given
            .recv_timeout(until.saturating_duration_since(Instant::now()))
            .ok()
    }
}

/// Whether this process acts as root. The owner of `/proc/self` does not say it: that is root for any process that is
/// protected as this one is.
pub(super) fn is_root() -> bool {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    has_uid_of_root(&status)
}

/// The second of the four on its line is the effective one (proc_pid_status(5)).
fn has_uid_of_root(status: &str) -> bool {
    let uids = status.lines().find_map(|line| line.strip_prefix("Uid:"));
    uids.and_then(|uids| uids.split_whitespace().nth(1)) == Some("0")
}

/// Where nobody but root makes a file, and none outlives the run of the host.
const FINISH_LOCK: &str = "/run/vilicus-finish.lock";

/// What is said when somebody has [`FINISH_LOCK`].
const FINISHING: &str = "the setup is being finished, the administrator brought back, a member enrolled, or a browser paired, \
                         at another terminal. Go on there, or end the command there with Ctrl-C and run this one again.";

/// The lock `path`, held; `busy` when another process has it.
pub(super) fn only_one(path: &Path, busy: &'static str) -> Result<File, Failure> {
    let opened = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map_err(Failure::Lock)?;
    match opened.try_lock() {
        Ok(()) => Ok(opened),
        Err(TryLockError::WouldBlock) => Err(Failure::Nothing(busy)),
        Err(TryLockError::Error(error)) => Err(Failure::Lock(error)),
    }
}

/// The terminal, the Core and the audit writer of this host.
pub(crate) struct Session {
    core: AdminClient,
    audit_writer: AdminClient,
    /// The lock of [`Host::hold_finish`], which the kernel lets go with the process.
    finish: Option<File>,
    words: Vec<OsString>,
    sockets: HostSockets,
    swap: HostSwap,
}

impl Session {
    /// That of a command with `words` after its name.
    pub(crate) fn installed(words: Vec<OsString>) -> Self {
        Self {
            core: AdminClient::installed(Server::Core, Arc::new(Systemctl)),
            audit_writer: AdminClient::installed(Server::AuditWriter, Arc::new(Systemctl)),
            finish: None,
            words,
            sockets: HostSockets::default(),
            swap: HostSwap,
        }
    }
}

impl Host for Session {
    fn say(&mut self, text: &str) -> Result<(), Failure> {
        let mut output = io::stdout();
        output
            .write_all(text.as_bytes())
            .and_then(|()| output.flush())
            .map_err(Failure::Output)
    }

    fn confirm(&mut self, question: &str) -> Result<(), Failure> {
        if self.answer(&format!("{question} Type {CONFIRMED} to go on: "))? == CONFIRMED {
            Ok(())
        } else {
            Err(Failure::Declined)
        }
    }

    fn answer(&mut self, question: &str) -> Result<String, Failure> {
        Ok(Terminal::open()?.answer(question)?.trim().to_owned())
    }

    fn secret(&mut self, prompt: &str) -> Result<SecretText, Failure> {
        Ok(Terminal::open()?.secret(prompt)?)
    }

    fn ask(&mut self, request: AdminRequest) -> Result<AdminReply, Failure> {
        let answer = self.core.ask(request);
        answer.map_err(|error| Failure::Asked(Server::Core, error))
    }

    fn ask_audit_writer(&mut self, request: AuditAdminRequest) -> Result<AuditAdminReply, Failure> {
        let answer = self.audit_writer.ask(request);
        answer.map_err(|error| Failure::Asked(Server::AuditWriter, error))
    }

    fn ask_with_secret(
        &mut self,
        request: AdminRequest,
        secret: &SecretText,
    ) -> Result<AdminReply, Failure> {
        let answer = self.core.ask_with_secret(request, secret);
        answer.map_err(|error| Failure::Asked(Server::Core, error))
    }

    fn hold_finish(&mut self) -> Result<(), Failure> {
        self.finish = Some(only_one(Path::new(FINISH_LOCK), FINISHING)?);
        Ok(())
    }

    fn restart_gateway(&mut self) -> Result<(), Failure> {
        systemctl::restart_gateway().map_err(|_| Failure::Gateway)
    }

    fn words(&self) -> &[OsString] {
        &self.words
    }

    fn sockets(&mut self) -> Result<&mut dyn Sockets, Failure> {
        Ok(&mut self.sockets)
    }

    fn swap(&mut self) -> Result<&mut dyn Swap, Failure> {
        if !is_root() {
            return Err(Failure::NotRootToAcknowledge);
        }
        Ok(&mut self.swap)
    }

    fn local_time(&mut self, at: UtcMillis) -> String {
        date::local_time(at)
    }

    fn observe(&mut self) -> Result<Observed, Failure> {
        if !is_root() {
            return Err(Failure::NotRoot);
        }
        let core = self.core.clone().within(STATUS_PLACE, STATUS_ANSWER);
        let audit_writer = self.audit_writer.clone();
        let audit_writer = audit_writer.within(STATUS_PLACE, STATUS_ANSWER);
        let host_secret = within(STATUS_PLACE + STATUS_ANSWER, host_secret::told);
        let swap = within(STATUS_PLACE + STATUS_ANSWER, swap::told);
        let question = status::question(io::stdout().is_terminal());
        Ok(std::thread::scope(|scope| {
            let units = scope.spawn(|| systemctl::states(&Service::ALL.map(Service::unit)));
            let listening = scope.spawn(status::Listening::look);
            let log = scope.spawn(|| audit_writer.ask(AuditAdminRequest::Status));
            let core = core.ask(question);
            let ended = "a panic aborts the process";
            Observed {
                units: units.join().expect(ended).ok(),
                listening: listening.join().expect(ended),
                core,
                audit_writer: log.join().expect(ended).map(|reply| match reply {
                    AuditAdminReply::Status { head, .. } => Some(head.sequence),
                    _ => None,
                }),
                host_secret: host_secret(),
                swap: swap(),
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_is_who_acts_as_root() {
        let of = |uids: &str| {
            has_uid_of_root(&format!("Name:\tvilicus\nUid:\t{uids}\nGid:\t0\t0\t0\t0\n"))
        };
        assert!(of("0\t0\t0\t0") && of("1000\t0\t0\t0"));
        assert!(!of("0\t1000\t0\t0") && !of("1000\t1000\t1000\t1000"));
        assert!(!has_uid_of_root("") && !has_uid_of_root("Gid:\t0\t0\t0\t0\n"));
    }

    /// `vilicus status` ends, whatever hangs.
    #[test]
    fn what_hangs_is_waited_for_no_longer_than_its_bound() {
        assert_eq!(within(Duration::from_secs(60), || 4)(), Some(4));
        let (ends, waits) = mpsc::channel::<()>();
        let hangs = within(Duration::from_millis(50), move || waits.recv().is_ok());
        assert_eq!(hangs(), None);
        drop(ends);
    }

    /// Story 8.4, AC10: two at once, and one after another that was killed.
    #[test]
    fn one_command_at_a_time_finishes_the_setup() {
        let name = format!("vilicus-finish-{}.lock", std::process::id());
        let path = std::env::temp_dir().join(name);
        let only_one = |path: &Path| only_one(path, FINISHING);
        let first = only_one(&path).expect("held");
        assert!(matches!(only_one(&path), Err(Failure::Nothing(_))));
        drop(first);
        // A program that another test starts has the lock too, until it runs.
        while only_one(&path).is_err() {
            std::thread::yield_now();
        }
        std::fs::remove_file(path).expect("removed");
    }
}
