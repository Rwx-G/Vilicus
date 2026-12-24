//! The client of the administration socket: what the host's CLI asks the Core through (PRD FR-3, spine
//! AD-24, AD-55).
//!
//! The CLI is root, and the directory of the socket is the Core's user's. Whoever took that user over can
//! put another socket there, or a link, and would be given a member's passphrase. So nothing is sent, not
//! even a `Hello`, before three steps, in this order:
//!
//! 1. the path is followed one name at a time and no link is; what it leads to is held open, so that the
//!    socket checked is the one connected to;
//! 2. the kernel gives the pidfd of the process that listens there;
//! 3. that process is one of the Core's unit, and it still runs: the check the Core makes of its peers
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
    /// Who listens is not known to be the Core. Nothing was sent.
    NotTheCore(Refusal),
    /// The Core did not take the connection in time. Nothing was asked.
    NoPlace,
    /// The Core closed the connection before it answered the `Hello`. Nothing was asked.
    Closed,
    /// The Core does not speak the protocol of this CLI. Nothing was asked.
    OtherVersion,
    /// The Core answered with an error.
    Refused(ClientError),
    /// The connection ended, or the time for the answer did, once the request was on its way: whether it
    /// had an effect is not known.
    NoAnswer,
    /// The host refused what the client itself needs. Nothing was asked.
    Host(io::Error),
    /// A secret goes with this request and there is none, or the other way round. Nothing was asked.
    Secret,
}

impl fmt::Display for AskError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Path(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                formatter.write_str(
                    "the administration socket cannot be opened: permission denied. Only root may \
                     use it.",
                )
            }
            Self::Path(error) if error.kind() == io::ErrorKind::NotFound => formatter.write_str(
                "there is no administration socket: the Core does not run. See \
                 `systemctl status vilicus-core`.",
            ),
            Self::Path(error) => {
                write!(formatter, "the administration socket cannot be opened: {error}")
            }
            Self::NotASocket => formatter.write_str(
                "the path of the administration socket leads through a link, or not to a socket. \
                 Nothing was sent. Somebody changed the Core's directory.",
            ),
            Self::NobodyListens(error) => write!(
                formatter,
                "nobody listens on the administration socket ({error}): the Core does not run. See \
                 `systemctl status vilicus-core`."
            ),
            Self::NotTheCore(refusal) => write!(
                formatter,
                "whoever listens on the administration socket is not known to be the Core \
                 ({refusal}). Nothing was sent. If the Core was just restarted, try again; otherwise \
                 look at its journal before you do."
            ),
            Self::NoPlace => write!(
                formatter,
                "the Core did not take the connection within {} seconds: every place of its \
                 administration socket may be taken. Nothing was asked. Try again later.",
                WAITS.place.as_secs()
            ),
            Self::Closed => formatter.write_str(
                "the Core closed the connection before it answered: it may be stopping. Nothing was \
                 asked.",
            ),
            Self::OtherVersion => formatter.write_str(
                "the Core that runs speaks another version of the protocol. Nothing was asked. Restart \
                 it after an upgrade: `systemctl restart vilicus.target`.",
            ),
            Self::Refused(error) => {
                formatter.write_str(explain(&error.code))?;
                if error.retry_class == RetryClass::UnknownOutcome {
                    formatter.write_str(UNKNOWN_OUTCOME)?;
                }
                Ok(())
            }
            Self::NoAnswer => write!(
                formatter,
                "the connection to the Core ended without an answer.{UNKNOWN_OUTCOME} If the \
                 Core was upgraded, restart it first."
            ),
            Self::Host(error) => write!(formatter, "the host refused: {error}"),
            Self::Secret => formatter.write_str("this command was not asked with what it needs"),
        }
    }
}

impl std::error::Error for AskError {}

const UNKNOWN_OUTCOME: &str =
    " Whether the command had an effect is not known: run it again to see.";

/// What an error of the Core means, in the words of the CLI: nothing the Core sends is shown.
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
        _ => "the Core refused, for a reason this version of the CLI does not know.",
    }
}

/// The administration socket of the Core that runs on this host.
pub struct AdminClient {
    socket: PathBuf,
    unit: PeerUnit,
    cgroups: Arc<dyn UnitCgroups>,
    cgroup_root: PathBuf,
    waits: Waits,
}

impl AdminClient {
    /// That of the installed Core; `cgroups` asks systemd.
    ///
    /// # Panics
    ///
    /// Never: the name of the Core's unit is one.
    pub fn installed(cgroups: Arc<dyn UnitCgroups>) -> Self {
        Self {
            socket: Path::new(RUNTIME_DIRECTORY).join(directory::ADMIN_SOCKET_PATH),
            unit: PeerUnit::parse(UNIT).expect("the name of a unit"),
            cgroups,
            cgroup_root: CGROUP_ROOT.into(),
            waits: WAITS,
        }
    }

    /// One of a test, whose cgroups are directories of the test.
    #[cfg(test)]
    pub(super) fn at(
        socket: PathBuf,
        cgroups: Arc<dyn UnitCgroups>,
        cgroup_root: PathBuf,
        place: Duration,
    ) -> Self {
        Self {
            socket,
            cgroup_root,
            waits: Waits { place, ..WAITS },
            ..Self::installed(cgroups)
        }
    }

    /// Asks the Core for `request`, which carries no secret, and waits for its answer. It blocks the
    /// thread, which must run no other runtime.
    pub fn ask<B: RequestBody, R: Wire>(&self, request: B) -> Result<R, AskError> {
        self.run(request, None)
    }

    /// Asks the Core for `request`, which carries `secret`: only the Core that was verified gets it, from
    /// the memory it is held in.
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

    /// A connection to the Core, verified, then greeted.
    async fn greeted(&self) -> Result<UnixStream, AskError> {
        let stream = self.connect().await?;
        self.verify(&stream).await?;
        let hello = Hello {
            protocol: ADMIN_PROTOCOL.to_owned(),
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

    /// Whether the Core listens at the other end of `stream`. The kernel names the process that began to
    /// listen.
    async fn verify(&self, stream: &UnixStream) -> Result<(), AskError> {
        let not_the_core = |found: Unverified| AskError::NotTheCore(found.why.into());
        let evidence = Evidence::of(stream).map_err(not_the_core)?;
        ExpectedUnit::new(
            self.unit.clone(),
            Arc::clone(&self.cgroups),
            self.cgroup_root.clone(),
        )
        .verify(&evidence, &Limits::CORE.waits())
        .await
        .map_err(not_the_core)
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
        Request::write(request_id, id()?, body)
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
