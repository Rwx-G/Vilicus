//! The client of the administration sockets: what the host's CLI asks the Core through (PRD FR-3, spine
//! AD-24, AD-55), and the audit writer (Story 6.4).
//!
//! The CLI is root, and the directory of the socket is the server's user's. Whoever took that user over can
//! put another socket there, or a link, and would be given a member's passphrase. So nothing is sent, not
//! even a `Hello`, before three steps, in this order:
//!
//! 1. the path is followed one name at a time and no link is; what it leads to is held open, so that the
//!    socket checked is the one connected to;
//! 2. the kernel gives the pidfd of the process that listens there;
//! 3. that process is one of the server's unit, and it still runs: the check the Core makes of its peers
//!    ([`ExpectedUnit`]), with the cgroup systemd tells the CLI itself.
//!
//! One connection serves one question. The CLI makes it once it has everything to send, so the time a
//! person takes to answer counts against no bound of the Core ([`Limits::idle`]), and holds none of the few
//! places of the socket. Every wait here ends: a client the Core never takes sees no answer to its
//! `Hello`, and is told so.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::net::UnixStream;
use tokio::runtime::Builder;
use tokio::time::{sleep, timeout};
use vilicus_crypto::{CryptoError, SecretText, os_random};
use vilicus_peer::identity::CGROUP_ROOT;
use vilicus_peer::thread::is_passing;
use vilicus_peer::{Evidence, ExpectedUnit, PeerUnit, UnitCgroups, Unverified};
use vilicus_proto::audit::{AUDIT_ADMIN_PROTOCOL, AUDIT_CHECK_TIME};
use vilicus_proto::frame::{self, IncomingFrame};
use vilicus_proto::message::{
    ADMIN_PROTOCOL, FIRST_VERSION, Hello, HelloReply, Message, Request, RequestBody,
};
use vilicus_proto::secret::SecretHead;
use vilicus_proto::{SocketKind, Wire, wire};
use vilicus_types::{ClientError, ErrorCode, Id, RetryClass, UtcMillis};

use super::directory::RUNTIME_DIRECTORY;
use super::refusal::Refusal;
use super::{Limits, directory};
use crate::process::UNIT;

const KIND: SocketKind = SocketKind::Control;

/// Where the audit writer answers root (`vilicus-audit`).
const AUDIT_ADMIN_SOCKET: &str = "/run/vilicus/audit/admin/admin.sock";

/// Pause before a full queue of the socket is tried again.
const CONNECT_AGAIN: Duration = Duration::from_millis(100);

/// How long the client waits. `[ASSUMPTION]`: no document fixes these values.
#[derive(Clone, Copy, Debug)]
struct Waits {
    /// For a place on the socket: from the first attempt to the answer to its `Hello`.
    place: Duration,
    /// For the answer to a request.
    answer: Duration,
}

const WAITS: Waits = Waits {
    place: Duration::from_secs(15),
    answer: Duration::from_secs(45),
};

// The Core answers that it has no answer before the client stops waiting for one.
const _: () =
    assert!(WAITS.answer.as_secs() > Limits::CORE.frame.as_secs() + Limits::CORE.answer.as_secs());
const _: () = assert!(WAITS.place.as_secs() > Limits::CORE.cgroup.as_secs());
// So does a step of the check of the audit log, on a slow host too.
const _: () = assert!(WAITS.answer.as_secs() >= 10 * AUDIT_CHECK_TIME.as_secs());

/// A process of the instance that root asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Server {
    /// The Core.
    Core,
    /// The audit writer.
    AuditWriter,
}

impl Server {
    fn socket(self) -> PathBuf {
        match self {
            Self::Core => Path::new(RUNTIME_DIRECTORY).join(directory::ADMIN_SOCKET_PATH),
            Self::AuditWriter => AUDIT_ADMIN_SOCKET.into(),
        }
    }

    const fn unit(self) -> &'static str {
        match self {
            Self::Core => UNIT,
            Self::AuditWriter => "vilicus-audit.service",
        }
    }

    const fn protocol(self) -> &'static str {
        match self {
            Self::Core => ADMIN_PROTOCOL,
            Self::AuditWriter => AUDIT_ADMIN_PROTOCOL,
        }
    }
}

impl fmt::Display for Server {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Core => "the Core",
            Self::AuditWriter => "the audit writer",
        })
    }
}

/// Why there is no answer to what was asked.
#[derive(Debug)]
#[non_exhaustive]
pub enum AskError {
    /// The path of the socket cannot be followed to its end.
    Path(io::Error),
    /// The path leads through a link, or not to a socket.
    NotASocket,
    /// Nobody listens on the socket.
    NobodyListens(io::Error),
    /// Who listens is not known to be who was to be asked. Nothing was sent.
    OtherListener(Refusal),
    /// The connection was not taken in time. Nothing was asked.
    NoPlace,
    /// The connection was closed before the `Hello` was answered. Nothing was asked.
    Closed,
    /// It does not speak the protocol of this CLI. Nothing was asked.
    OtherVersion,
    /// The answer is an error.
    Refused(ClientError),
    /// The connection ended, or the time for the answer did, once the request was on its way: whether it
    /// had an effect is not known.
    NoAnswer,
    /// The host refused what the client itself needs. Nothing was asked.
    Host(io::Error),
    /// A secret goes with this request and there is none, or the other way round. Nothing was asked.
    Secret,
}

/// [`AskError`] with whom was asked, for the operator.
struct Told<'a> {
    server: Server,
    error: &'a AskError,
}

impl AskError {
    /// What the operator is told when `server` was asked.
    pub fn told_of(&self, server: Server) -> impl fmt::Display + '_ {
        Told {
            server,
            error: self,
        }
    }
}

impl fmt::Display for Told<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let server = self.server;
        let unit = server.unit();
        let service = unit.strip_suffix(".service").unwrap_or(unit);
        match self.error {
            AskError::Path(error) if error.kind() == io::ErrorKind::PermissionDenied => formatter
                .write_str(
                    "the administration socket cannot be opened: permission denied. Only root may \
                     use it.",
                ),
            AskError::Path(error) if error.kind() == io::ErrorKind::NotFound => write!(
                formatter,
                "there is no administration socket: {server} does not run. See \
                 `systemctl status {service}`."
            ),
            AskError::Path(error) => {
                write!(
                    formatter,
                    "the administration socket cannot be opened: {error}"
                )
            }
            AskError::NotASocket => write!(
                formatter,
                "the path of the administration socket leads through a link, or not to a socket. \
                 Nothing was sent. Somebody changed the directory of {server}."
            ),
            AskError::NobodyListens(error) => write!(
                formatter,
                "nobody listens on the administration socket ({error}): {server} does not run. See \
                 `systemctl status {service}`."
            ),
            AskError::OtherListener(refusal) => write!(
                formatter,
                "whoever listens on the administration socket is not known to be {server} \
                 ({refusal}). Nothing was sent. If {server} was just restarted, try again; otherwise \
                 look at `journalctl -u {service}` before you do."
            ),
            AskError::NoPlace => write!(
                formatter,
                "{server} did not take the connection in time: every place of its administration socket \
                 may be taken. Nothing was asked. Try again later."
            ),
            AskError::Closed => write!(
                formatter,
                "{server} closed the connection before it answered: it may be stopping. Nothing was \
                 asked."
            ),
            AskError::OtherVersion => write!(
                formatter,
                "{server} that runs speaks another version of the protocol. Nothing was asked. Restart \
                 it after an upgrade: `systemctl restart vilicus.target`."
            ),
            AskError::Refused(error) => {
                formatter.write_str(explain(&error.code))?;
                if error.retry_class == RetryClass::UnknownOutcome {
                    formatter.write_str(UNKNOWN_OUTCOME)?;
                }
                Ok(())
            }
            AskError::NoAnswer => {
                write!(
                    formatter,
                    "the connection to {server} ended without an answer."
                )?;
                match server {
                    Server::Core => formatter.write_str(UNKNOWN_OUTCOME)?,
                    // It is asked nothing that changes anything.
                    Server::AuditWriter => {}
                }
                write!(
                    formatter,
                    " If Vilicus was upgraded, restart {server} first."
                )
            }
            AskError::Host(error) => write!(formatter, "the host refused: {error}"),
            AskError::Secret => {
                formatter.write_str("this command was not asked with what it needs")
            }
        }
    }
}

const UNKNOWN_OUTCOME: &str =
    " Whether the command had an effect is not known: run it again to see.";

/// What an error of the Core or of the audit writer means, in the words of the CLI: nothing they send is
/// shown.
pub fn explain(code: &ErrorCode) -> &'static str {
    match code.as_str() {
        "core.stopping" => "the Core is stopping. Try again once it runs.",
        "core.busy" | "admin.busy" => "the Core has too much to do. Try again.",
        "core.no_answer" => "the Core did not finish in time.",
        "core.unsendable" => "the Core has an answer that it cannot send.",
        "core.unsupported" => "the Core does not know this command.",
        "admin.core_db_not_open" => {
            "core.db is not open, and the Core cannot do this without it. Its journal says why: \
             `journalctl -u vilicus-core`."
        }
        "admin.public_address" => {
            "one of these addresses is not private, so that the internet may reach Vilicus there. Nothing was changed. If you \
             mean it, run the command again with --acknowledge-public-exposure. If it is the address of this host on an overlay \
             network, such as Tailscale, name its interface in the place of the address."
        }
        "admin.not_recorded" => {
            "The audit writer records nothing now, and the Core does nothing without a record. Nothing \
             changed. See the log of vilicus-audit.service, then try again."
        }
        "admin.done_unrecorded" => {
            "It was done. The audit log does not have it yet: the Core sends its entry again until it has. \
             See the log of vilicus-audit.service."
        }
        "admin.done_conflict" => {
            "It was done. The audit log refused its entry, since it holds another one under the same id, and \
             will not have it. Somebody may have written to the log: `journalctl -u vilicus-core` names the \
             entry."
        }
        "admin.core_db_failed" => {
            "core.db could not be read or written. The journal of the Core says why: \
             `journalctl -u vilicus-core`."
        }
        "admin.not_suspended" => {
            "that suspension does not last any more: it was acknowledged meanwhile, or another one \
             began. Nothing was changed. Run the command again to see."
        }
        "admin.doubted_again" => {
            "the clock of this host moved, or the Core was restarted, after it was shown. Nothing was \
             changed. Run the command again, and check the clock it then shows."
        }
        "admin.nothing_lost" => "that loss was acknowledged meanwhile. Nothing was changed.",
        "admin.lost_again" => {
            "the audit log lost entries again after its loss was shown. Nothing was changed. Run the command \
             again to see."
        }
        "admin.setup_done" => {
            "this instance has its administrator: it takes no setup code any more, for good. Nothing was changed. \
             `sudo vilicus status` says whether its setup is finished."
        }
        "admin.no_token" => {
            "the host gave no random number for a setup code. Nothing was changed. Try again."
        }
        "admin.no_administrator" => {
            "this instance has no administrator yet. `sudo vilicus status` says how to go on."
        }
        "admin.has_code" => {
            "the admin recovery code was made meanwhile. Nothing was changed. `sudo vilicus status` says what is left."
        }
        "admin.never_had_code" => {
            "this instance made no admin recovery code yet, so none is good. If the passkey of the administrator is \
             there, `sudo vilicus bootstrap finish` makes the code. If it is lost, this instance cannot be saved, and has \
             nobody's data yet: set up another one, as the README of the package says."
        }
        "admin.code_mistyped" => {
            "that is not how an admin recovery code is written: a character is missing, wrong or too many. It counts as \
             no try. Read the paper again, and run the command again."
        }
        "admin.dead_letter_unknown" => {
            "no module file has a dead letter with that id. Nothing was changed. `sudo vilicus status` shows \
             those that wait."
        }
        "admin.dead_letter_locked" => {
            "nothing that is unlocked now has that dead letter, or can take its event. It may be in what a \
             member who is locked has: have each member unlock Vilicus, and run the command again. Nothing \
             was changed, and the event stays."
        }
        "admin.dead_letter_not_looked_at" => {
            "not every module file could be looked at, and no other one has that dead letter. Nothing was \
             changed. `sudo vilicus status` says which files are not in use."
        }
        "admin.already_replayed" => "that dead letter was replayed already. Nothing was changed.",
        "admin.no_consumer" => {
            "no module of this version takes that event any more. Nothing was changed, and the event stays."
        }
        "admin.consumer_not_ready" => {
            "the module that takes that event is not in use now. Nothing was changed, and the event stays. \
             `sudo vilicus status` says why. A module that failed is used again once `sudo systemctl restart \
             vilicus.target` ran, which locks every member."
        }
        "admin.event_malformed" => {
            "that event cannot be read, so no module can be given it. Nothing was changed. The file it is in \
             is damaged, or somebody changed it."
        }
        "admin.replay_failed" => {
            "the module failed on that event again. What it did was undone, and the event stays. `journalctl \
             -u vilicus-core` may say more, and `sudo vilicus status` whether the module is out of use since. \
             An upgrade of Vilicus may be what it needs."
        }
        "admin.replay_not_noted" => {
            "the event was delivered, but its dead letter could not be marked. Run the command again: it \
             marks it, and delivers nothing twice."
        }
        "admin.replay_unknown" => {
            "the module did not end in time, or the disk failed. Nothing is ever delivered twice."
        }
        "admin.no_secret" => "the command came without the secret it needs. Nothing was changed.",
        "admin.no_such_member" => {
            "no member has that name. `sudo vilicus status` shows the names, at a terminal. If you typed a passphrase in the \
             place of the name, others can read it now: the history of your shell has it, and the journal too if you used \
             sudo. Its member has to change it, in their browser."
        }
        "admin.several_members" => {
            "more than one member has that name, and this command does not guess which. Nothing was changed."
        }
        "admin.wrong_passphrase" => {
            "this does not unlock the member of that name. Nothing was changed. Only the passphrase that this member \
             unlocks with in the browser does. If what was typed is right there, nothing is wrong with it: `sudo vilicus \
             status` shows the names, at a terminal, and two of them may look the same. The next try at this host waits: a second at first, twice as long each time, five minutes at most. \
             Their browsers do not wait for it."
        }
        "admin.passphrase_too_soon" => {
            "this came too soon after a wrong passphrase, and was not looked at: it may be right. Wait, five minutes at most, and \
             run the command again."
        }
        "admin.unlock_in_flight" => {
            "the passphrase of the same member is looked at already at this host. Run the command again in a moment."
        }
        "admin.unlock_busy" => {
            "other members unlock now, and this did not get its turn. The passphrase was not looked at. Run the command again."
        }
        "admin.locked_meanwhile" => {
            "the member was locked while the passphrase was looked at, and that counts: nothing is unlocked. Run the command \
             again if they still want it."
        }
        "admin.window_refused" => "nobody can be unlocked for that long. Nothing was unlocked.",
        "admin.keys_refused" => {
            "the stored keys are not as the Core wrote them, so no passphrase helps. Nothing was changed. Every adult is told. \
             `sudo vilicus status` and `journalctl -u vilicus-core` say more. Delete nothing."
        }
        "admin.no_pairing" => {
            "no pairing is under way: its time is over, or the member was signed out everywhere, or the Core was started again \
             meanwhile. No browser was paired. Run the command again."
        }
        "admin.no_browser_yet" => "no browser brought the code yet.",
        "admin.other_pairing_number" => {
            "that is not the number of the browser that brought the code."
        }
        "admin.pairing_numbers_used" => {
            "that was not the number of the browser that brought the code either, and it was the last try. No browser was paired."
        }
        "admin.device_unchecked" => {
            "a browser was paired, and nobody checked yet that it is the one of its member. There is no other code before. Run \
             `sudo vilicus device pair` again, with that member beside you: it begins with the check."
        }
        "admin.nothing_to_check" => {
            "no browser waits to be checked any more. Its member may have removed it from the list of their browsers. Run the \
             command again to pair one."
        }
        "admin.finish_not_begun" => {
            "more than 15 minutes went by, or the Core was started again meanwhile, or the command was, or the \
             administrator came back with the recovery code. No code was made, and one that was shown is good for nothing. `sudo vilicus status` shows the \
             passkeys there are: if they are yours, run the command again."
        }
        "admin.other_number" => "no page of this instance shows that number.",
        "admin.check_refused" => {
            "the check page refused your passkey, so the check is not passed over now."
        }
        "admin.somebody_signed_in" => {
            "somebody is signed in as the administrator now, so the sign-in is not passed over. Run the command again: \
             press Enter if it was you. If it was not, bring the administrator back with the code on your paper."
        }
        "admin.has_member" => {
            "this instance has a member, and only its first one is enrolled from the host. Nothing was changed. Whoever \
             lost their passkey is still a member: that is no reason for another first one."
        }
        "admin.first_unchecked" => {
            "this instance has a member who was enrolled from the host, and nobody checked who they are. There is no other token. \
             Run `sudo vilicus member enroll-first` at a terminal, with the person beside you, to check it. Nothing was changed."
        }
        "admin.setup_open" => {
            "the setup of this instance waits for something else first: `sudo vilicus status` says for what. Nothing was \
             changed."
        }
        "admin.other_household" => {
            "the data directory has the keys or the files of a household that core.db does not know, as after a restore \
             that put back one of them alone. Nobody is enrolled beside it. Nothing was changed: put back the core.db, \
             the wrappers.db and the files of one backup together, with the Core stopped."
        }
        "admin.name_refused" => {
            "no member can have that name: it is empty or too long, has a character that nobody could type back, or looks like \
             a code. \
             Nothing was changed."
        }
        "admin.no_first_member" => {
            "nobody waits for the check of the first member. Nothing was changed."
        }
        "admin.no_member" => {
            "the household has no member yet who could add an adult. `sudo vilicus status` says how the first one is \
             enrolled."
        }
        "admin.added_unchecked" => {
            "nobody checked yet who an adult is who was added. Nobody else is added before that. Run `sudo vilicus member \
             add` at a terminal, with that person beside you, to check it. Nothing was changed."
        }
        "admin.addition_under_way" => {
            "an adult is being added already. Nobody else is added before that is over. Nothing was changed."
        }
        "admin.no_addition" => {
            "no adult is being added now, and none waits to be checked or admitted. Nothing was changed."
        }
        "admin.not_a_member" => {
            "whoever was to add or refuse the new adult is no adult of this household. Nothing was changed."
        }
        "admin.not_admitted" => {
            "whoever was to do this was added themselves, and has no data of the household yet. Another adult \
             has to do it. Nothing was changed."
        }
        "admin.name_taken" => {
            "another member has that name, one who is suspended perhaps, and the household could not tell the two apart. Add \
             them under another name. Nothing was changed."
        }
        "admin.adult_locked" => {
            "whoever adds the new adult was locked meanwhile, so nobody was added. Run the command again."
        }
        "admin.administrators_own_way" => {
            "the administrator comes back with the admin recovery code: `sudo vilicus admin recover`. Nothing was changed."
        }
        "admin.member_suspended" => {
            "the member is suspended, or the one whose passphrase was asked for is, or every adult. Nothing was changed. `sudo vilicus status` \
             says who is suspended, and another adult has to lift it."
        }
        "admin.last_adult" => {
            "no adult would be left who could lift it, which was not so a moment ago. Nothing was changed. Run the command \
             again: it says what that means."
        }
        "admin.kill_switch_not_kept" => {
            "everything is stopped, and that could not be stored: it holds until the Core stops or the host restarts, and no \
             longer. Run the command again, which tries to store it again. `sudo vilicus status` says what is wrong. To keep \
             everything stopped whatever happens, run `sudo systemctl stop vilicus.target`, which stops all of Vilicus."
        }
        "admin.code_not_copied" => "that is not what the code has there.",
        "admin.no_code" => {
            "the host could not make the code now. A code that was shown is good for nothing. Run the command again."
        }
        "audit.no_key" => {
            "the audit writer has no audit key, so there is no log that it could check. Its journal says why: \
             `journalctl -u vilicus-audit`."
        }
        "audit.no_log" => {
            "there is no audit log: audit.db is missing. Its journal says more: `journalctl -u vilicus-audit`. \
             If there was a log, it is lost: `vilicus audit compare` with a note of it says so."
        }
        "audit.not_checked" => {
            "the audit writer could not read the log now, which says nothing of its chain. Its journal says \
             why: `journalctl -u vilicus-audit`. Try again."
        }
        _ => "it was refused, for a reason this version of the CLI does not know.",
    }
}

/// The administration socket of a process of the instance that runs on this host.
#[derive(Clone)]
pub struct AdminClient {
    server: Server,
    socket: PathBuf,
    unit: PeerUnit,
    cgroups: Arc<dyn UnitCgroups>,
    cgroup_root: PathBuf,
    waits: Waits,
}

impl AdminClient {
    /// That of the installed `server`; `cgroups` asks systemd.
    ///
    /// # Panics
    ///
    /// Never: the name of its unit is one.
    pub fn installed(server: Server, cgroups: Arc<dyn UnitCgroups>) -> Self {
        Self {
            server,
            socket: server.socket(),
            unit: PeerUnit::parse(server.unit()).expect("the name of a unit"),
            cgroups,
            cgroup_root: CGROUP_ROOT.into(),
            waits: WAITS,
        }
    }

    /// The same, which waits for `place` at most until it is greeted, and then for `answer`.
    #[must_use]
    pub fn within(self, place: Duration, answer: Duration) -> Self {
        let waits = Waits { place, answer };
        Self { waits, ..self }
    }

    /// One of a test, whose cgroups are directories of the test.
    #[cfg(test)]
    pub(super) fn at(
        server: Server,
        socket: PathBuf,
        cgroups: Arc<dyn UnitCgroups>,
        cgroup_root: PathBuf,
        place: Duration,
    ) -> Self {
        Self {
            socket,
            cgroup_root,
            waits: Waits { place, ..WAITS },
            ..Self::installed(server, cgroups)
        }
    }

    /// Asks for `request`, which carries no secret, and waits for its answer. It blocks the
    /// thread, which must run no other runtime.
    pub fn ask<B: RequestBody, R: Wire>(&self, request: B) -> Result<R, AskError> {
        self.run(request, None)
    }

    /// Asks for `request`, which carries `secret`: only the process that was verified gets it, from the
    /// memory it is held in.
    pub fn ask_with_secret<B: RequestBody, R: Wire>(
        &self,
        request: B,
        secret: &SecretText,
    ) -> Result<R, AskError> {
        self.run(request, Some(secret))
    }

    fn run<B: RequestBody, R: Wire>(
        &self,
        body: B,
        secret: Option<&SecretText>,
    ) -> Result<R, AskError> {
        if body.carries_secret() != secret.is_some() {
            return Err(AskError::Secret);
        }
        let (request_id, request) = request::<B, R>(body)?;
        let runtime = Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .map_err(AskError::Host)?;
        runtime.block_on(async {
            let stream = timeout(self.waits.place, self.greeted())
                .await
                .map_err(|_| AskError::NoPlace)??;
            let answered = async {
                write_frame(&stream, &request).await?;
                if let Some(secret) = secret {
                    write_secret(&stream, secret).await?;
                }
                loop {
                    // Nothing else is expected on this connection, and nothing else is believed.
                    if let Message::Response(response) = read::<Message<B, R>>(&stream).await?
                        && response.request_id == request_id
                    {
                        return Ok::<_, io::Error>(response.result);
                    }
                }
            };
            timeout(self.waits.answer, answered)
                .await
                .map_err(|_| AskError::NoAnswer)?
                .map_err(|_| AskError::NoAnswer)?
                .map_err(AskError::Refused)
        })
    }

    /// A connection to the server, verified, then greeted.
    async fn greeted(&self) -> Result<UnixStream, AskError> {
        let stream = self.connect().await?;
        self.verify(&stream).await?;
        let hello = Hello {
            protocol: self.server.protocol().to_owned(),
            versions: vec![FIRST_VERSION],
            unit: "cli".to_owned(),
            build: env!("CARGO_PKG_VERSION").to_owned(),
        };
        let hello =
            wire::encode(&hello).map_err(|error| AskError::Host(io::Error::other(error)))?;
        write_frame(&stream, &hello)
            .await
            .map_err(|_| AskError::Closed)?;
        match read::<HelloReply>(&stream)
            .await
            .map_err(|_| AskError::Closed)?
        {
            HelloReply::Accepted(FIRST_VERSION) => Ok(stream),
            HelloReply::Accepted(_) | HelloReply::Refused(_) => Err(AskError::OtherVersion),
        }
    }

    async fn connect(&self) -> Result<UnixStream, AskError> {
        let socket = open(&self.socket)?;
        loop {
            // The kernel leads this to what is open, whatever has the path by now.
            match UnixStream::connect(by_descriptor(&socket)).await {
                Ok(stream) => return Ok(stream),
                // The queue of the socket is full.
                Err(error) if is_passing(&error) => sleep(CONNECT_AGAIN).await,
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    return Err(AskError::NobodyListens(error));
                }
                Err(error) => return Err(AskError::Path(error)),
            }
        }
    }

    /// Whether the server listens at the other end of `stream`. The kernel names the process that began to
    /// listen.
    async fn verify(&self, stream: &UnixStream) -> Result<(), AskError> {
        let other_listener = |found: Unverified| AskError::OtherListener(found.why.into());
        let evidence = Evidence::of(stream).map_err(other_listener)?;
        ExpectedUnit::new(
            self.unit.clone(),
            Arc::clone(&self.cgroups),
            self.cgroup_root.clone(),
        )
        .verify(&evidence, &Limits::CORE.waits())
        .await
        .map_err(other_listener)
    }
}

/// The path that leads to what `file` has open.
fn by_descriptor(file: &File) -> PathBuf {
    format!("/proc/self/fd/{}", file.as_raw_fd()).into()
}

/// Holds the socket at `path` open, an absolute path none of whose names may be a link.
fn open(path: &Path) -> Result<File, AskError> {
    let held = |path: &Path| {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
            .open(path)
            .map_err(AskError::Path)
    };
    let mut reached = held(Path::new("/"))?;
    for name in path.components() {
        match name {
            Component::RootDir => continue,
            Component::Normal(name) => reached = held(&by_descriptor(&reached).join(name))?,
            _ => return Err(AskError::NotASocket),
        }
        // A link is held as itself.
        if reached.metadata().map_err(AskError::Path)?.is_symlink() {
            return Err(AskError::NotASocket);
        }
    }
    let kind = reached.metadata().map_err(AskError::Path)?.file_type();
    if kind.is_socket() {
        Ok(reached)
    } else {
        Err(AskError::NotASocket)
    }
}

/// The bytes of the request for `body`, and its id.
fn request<B: RequestBody, R: Wire>(body: B) -> Result<(Id, Vec<u8>), AskError> {
    let failed = |why: &str| AskError::Host(io::Error::other(why.to_owned()));
    let id = || {
        let mut random = [0; 10];
        os_random(&mut random).map_err(|error: CryptoError| failed(&error.to_string()))?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|now| i64::try_from(now.as_millis()).ok())
            .and_then(|now| UtcMillis::from_millis(now).ok());
        now.and_then(|now| Id::new_v7(now, random).ok())
            .ok_or_else(|| failed("its clock shows no year between 1970 and 9999"))
    };
    let request_id = id()?;
    let request = if body.writes() {
        Request::write(request_id, id()?.into(), body)
    } else {
        Request::read(request_id, body)
    };
    let request = request.ok_or_else(|| failed("the request is not one"))?;
    let bytes = wire::encode(&Message::<B, R>::Request(request))
        .map_err(|error| AskError::Host(io::Error::other(error)))?;
    Ok((request_id, bytes))
}

/// Writes all of `bytes`.
async fn write(stream: &UnixStream, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        stream.writable().await?;
        match stream.try_write(bytes) {
            Ok(count) => bytes = &bytes[count..],
            Err(error) if is_passing(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

async fn write_frame(stream: &UnixStream, message: &[u8]) -> io::Result<()> {
    let mut framed = Vec::with_capacity(frame::LENGTH_PREFIX_LEN + message.len());
    frame::write_frame(&mut framed, KIND, message).map_err(io::Error::other)?;
    write(stream, &framed).await
}

/// Writes the frame of `secret`, from the memory it is in to the socket.
async fn write_secret(stream: &UnixStream, secret: &SecretText) -> io::Result<()> {
    let secret = secret.as_ref().as_bytes();
    let len = u16::try_from(secret.len()).map_err(io::Error::other)?;
    write(stream, SecretHead::new(len).as_bytes()).await?;
    write(stream, secret).await
}

async fn read<T: Wire>(stream: &UnixStream) -> io::Result<T> {
    let mut frame = IncomingFrame::new(KIND);
    while !frame.is_complete() {
        stream.readable().await?;
        match stream.try_read(frame.space()) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => frame.advance(count).map_err(io::Error::other)?,
            Err(error) if is_passing(&error) => {}
            Err(error) => return Err(error),
        }
    }
    wire::decode_with_max_items(&frame.into_message(), KIND.max_items()).map_err(io::Error::other)
}

#[cfg(test)]
mod tests;
