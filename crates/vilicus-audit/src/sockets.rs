//! The writer's two sockets (spine AD-55): `append.sock` for the Core, `admin/admin.sock` for root.
//!
//! A client is known before a byte of it is read: on the first socket as a process of the Core's unit
//! (D125), served until that process ends; on the second by its user, which is root. Nothing it sends
//! changes an entry.
//!
//! # The end
//!
//! Once the writer is told to stop it takes no new client, and serves those of the append socket until they
//! leave, for [`LAST_ENTRIES`] at most: a Core that ends after it still has its last entries recorded.

use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};
use vilicus_peer::thread::{ClientStream, ClosedThere, SocketThread, is_passing};
use vilicus_peer::{Evidence, ExpectedUnit, PeerUnit, UnitCgroups, Unverified, Waits};
use vilicus_proto::audit::{
    AUDIT_ADMIN_PROTOCOL, AUDIT_PROTOCOL, AuditAdminRequest, AuditError, AuditRequest,
};
use vilicus_proto::frame::{self, IncomingFrame};
use vilicus_proto::message::{
    FIRST_VERSION, HelloReply, Message, Request, RequestBody, Response, first_frame, negotiate,
};
use vilicus_proto::{SocketKind, Wire, wire};
use vilicus_types::ClientFacingError;

use crate::log;
use crate::race::{First, Stop, first};
use crate::store::Store;

const KIND: SocketKind = SocketKind::Control;

/// The unit whose processes give entries.
const CORE_UNIT: &str = "vilicus-core.service";

/// Clients of one socket at once: the three connections of the Core, for its entries, for the weekly check and for what
/// members read, the next of each while the last ends, and whoever is refused.
const CONNECTIONS: u32 = 8;

/// Wait for the `Hello` of a client, for the rest of a frame, and for an answer to be taken.
/// `[ASSUMPTION]`.
const PATIENCE: Duration = Duration::from_secs(5);

/// How long the clients of the append socket are still served once the writer is to stop: longer than
/// `TimeoutStopSec=` of the Core's unit, and shorter than that of the writer's own.
pub(crate) const LAST_ENTRIES: Duration = Duration::from_secs(40);

/// Pause after the kernel refused to accept.
const ACCEPT_AGAIN: Duration = Duration::from_millis(200);

/// Who may open the append socket, which is the group of the writer: the unit of the Core has it. The
/// kernel lets a client connect with the right to write.
const APPEND_MODE: u32 = 0o660;
const ADMIN_MODE: u32 = 0o600;
const ADMIN_DIRECTORY_MODE: u32 = 0o700;

/// Both sockets, listening.
pub(crate) struct Sockets {
    append: UnixListener,
    admin: UnixListener,
}

impl Sockets {
    /// Makes them in `directory`, the writer's runtime directory.
    pub(crate) fn listen(directory: &Path) -> io::Result<Self> {
        let admin = directory.join("admin");
        match DirBuilder::new().mode(ADMIN_DIRECTORY_MODE).create(&admin) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
            _ => {}
        }
        Ok(Self {
            append: listen(directory, "append.sock", APPEND_MODE)?,
            admin: listen(&admin, "admin.sock", ADMIN_MODE)?,
        })
    }
}

/// Listens at `name` in `directory`, which has the name once its mode is `mode`.
fn listen(directory: &Path, name: &str, mode: u32) -> io::Result<UnixListener> {
    let new = directory.join("new");
    match fs::remove_file(&new) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let listener = StdUnixListener::bind(&new)?;
    fs::set_permissions(&new, Permissions::from_mode(mode))?;
    fs::rename(&new, directory.join(name))?;
    listener.set_nonblocking(true)?;
    UnixListener::from_std(listener)
}

#[derive(Clone, Copy, Debug)]
enum Socket {
    Append,
    Admin,
}

/// Who is served, and with what.
pub(crate) struct Writer {
    core: ExpectedUnit,
    waits: Waits,
    /// The user the administration socket serves: root.
    admin: u32,
    store: Arc<Mutex<Store>>,
    /// What root asks is answered one after the other, and so is each step of a check or of a reading that the Core asks
    /// for, so that they leave a thread for the entries.
    root_turn: Semaphore,
    /// One step of the Core at a time waits for that turn, however many connections it has: root waits for one
    /// step of it at most.
    core_check: Semaphore,
    stop: Stop,
}

impl Writer {
    /// One for the Core, whose cgroup under `cgroup_root` `helper` tells, and for the user `admin`.
    pub(crate) fn new(
        store: Arc<Mutex<Store>>,
        helper: Arc<dyn UnitCgroups>,
        cgroup_root: PathBuf,
        waits: Waits,
        admin: u32,
        stop: Stop,
    ) -> Option<Self> {
        Some(Self {
            core: ExpectedUnit::new(PeerUnit::parse(CORE_UNIT)?, helper, cgroup_root),
            waits,
            admin,
            store,
            root_turn: Semaphore::new(1),
            core_check: Semaphore::new(1),
            stop,
        })
    }

    /// Serves `sockets` until the writer is told to stop, then the clients of the append socket until they
    /// left or `last_entries` passed.
    pub(crate) async fn serve(
        self: Arc<Self>,
        sockets: Sockets,
        last_entries: Duration,
    ) -> io::Result<()> {
        let (append_thread, admin_thread) = (SocketThread::start()?, SocketThread::start()?);
        let places = || Arc::new(Semaphore::new(CONNECTIONS as usize));
        let (append_places, admin_places) = (places(), places());
        let append = self.accept(
            Socket::Append,
            ClosedThere::new(sockets.append, append_thread.clone()),
            &append_thread,
            &append_places,
        );
        let admin = self.accept(
            Socket::Admin,
            ClosedThere::new(sockets.admin, admin_thread.clone()),
            &admin_thread,
            &admin_places,
        );
        // Neither ends by itself, and both listeners are closed once the word is said.
        first(self.stop.begun(), first(append, admin)).await;
        let everybody_left = append_places.acquire_many(CONNECTIONS);
        if timeout(last_entries, everybody_left).await.is_err() {
            log::line(format_args!(
                "stopping: the Core kept its connection for {} seconds, and is served no more",
                last_entries.as_secs()
            ));
        }
        Ok(())
    }

    async fn accept(
        self: &Arc<Self>,
        socket: Socket,
        listener: ClosedThere<UnixListener>,
        thread: &Arc<SocketThread>,
        places: &Arc<Semaphore>,
    ) {
        while let Ok(place) = Arc::clone(places).acquire_owned().await {
            match listener.get().accept().await {
                Ok((stream, _)) => {
                    let client = ClientStream::new(stream, place, Arc::clone(thread));
                    let writer = Arc::clone(self);
                    tokio::spawn(async move {
                        match socket {
                            Socket::Append => writer.append_client(client).await,
                            Socket::Admin => writer.admin_client(client).await,
                        }
                    });
                }
                Err(error) => {
                    log::line(format_args!(
                        "{socket:?}: a client was not accepted: {error}"
                    ));
                    sleep(ACCEPT_AGAIN).await;
                }
            }
        }
    }

    async fn append_client(&self, client: ClientStream) {
        let evidence = Evidence::of(client.get());
        let who = vilicus_peer::identity::client(client.get()).ok();
        let verified = async {
            let evidence = evidence?;
            self.core.verify(&evidence, &self.waits).await?;
            Ok::<_, Unverified>(evidence)
        };
        let evidence = match verified.await {
            Ok(evidence) => evidence,
            Err(unverified) => {
                let why = format_args!("append: refused, not the Core: {who:?} {unverified:?}");
                return log::line(why);
            }
        };
        let conversation = Conversation(client);
        let served = self.converse(
            &conversation,
            AUDIT_PROTOCOL,
            Some(CORE_UNIT),
            |body: &AuditRequest| match body {
                AuditRequest::CheckChain(_) | AuditRequest::Read(_) => {
                    vec![&self.core_check, &self.root_turn]
                }
                AuditRequest::Append(_) | AuditRequest::Check | AuditRequest::Compare(_) => vec![],
            },
            Store::serve_core,
        );
        let why = match first(evidence.end.come(), served).await {
            First::A(()) => "its process ended".to_owned(),
            First::B(Ok(())) => "it left".to_owned(),
            First::B(Err(error)) => error.to_string(),
        };
        log::line(format_args!("the Core's connection ended: {why}"));
    }

    async fn admin_client(&self, client: ClientStream) {
        let who = vilicus_peer::identity::client(client.get());
        if who.is_ok_and(|who| who.uid == self.admin) {
            let conversation = Conversation(client);
            let served = self.converse(
                &conversation,
                AUDIT_ADMIN_PROTOCOL,
                None,
                |_: &AuditAdminRequest| vec![&self.root_turn],
                Store::administer,
            );
            if let Err(error) = served.await {
                log::line(format_args!("admin: a connection ended: {error}"));
            }
        } else {
            log::line(format_args!("admin: refused, not root: {who:?}"));
        }
    }

    /// Serves one client of `protocol`, which calls itself `unit` where one is given, until it leaves. A
    /// request waits for its `turns`, one after the other.
    async fn converse<'a, B, R>(
        &'a self,
        conversation: &Conversation,
        protocol: &str,
        unit: Option<&str>,
        turns: impl Fn(&B) -> Vec<&'a Semaphore>,
        answer: fn(&Mutex<Store>, Request<B>) -> Result<R, AuditError>,
    ) -> io::Result<()>
    where
        B: RequestBody + Send + 'static,
        R: Wire + Send + 'static,
    {
        let Some(hello) = timeout(PATIENCE, conversation.frame()).await?? else {
            return Ok(());
        };
        let reply = match first_frame(&hello, KIND) {
            Ok(hello) if unit.is_some_and(|unit| hello.unit != unit) => {
                return Err(io::Error::other("it calls itself another unit"));
            }
            Ok(hello) => negotiate(&hello, protocol, &[FIRST_VERSION]),
            Err(refusal) => HelloReply::Refused(refusal),
        };
        conversation.write(&reply).await?;
        if let HelloReply::Refused(refusal) = reply {
            return Err(io::Error::other(refusal.as_str()));
        }
        while let Some(message) = conversation.frame().await? {
            let message: Message<B, R> = wire::decode_with_max_items(&message, KIND.max_items())
                .map_err(io::Error::other)?;
            let reply = match message {
                Message::Ping => Message::Pong,
                // Each request is answered before the next is read: nothing is left to give up.
                Message::Cancel(_) => continue,
                Message::Pong | Message::Response(_) | Message::Token(_) => {
                    return Err(io::Error::other("a message only the writer sends"));
                }
                Message::Request(request) => {
                    let request_id = request.request_id;
                    let store = Arc::clone(&self.store);
                    let mut taken = Vec::new();
                    for turn in turns(&request.body) {
                        taken.push(turn.acquire().await.map_err(io::Error::other)?);
                    }
                    // It waits for the disk. Whoever asked may leave meanwhile: it ends all the same.
                    let answered = tokio::task::spawn_blocking(move || answer(&store, request));
                    let result = answered.await.map_err(io::Error::other)?;
                    drop(taken);
                    Message::Response(Response {
                        request_id,
                        result: result.map_err(|error| error.to_client_error()),
                    })
                }
            };
            conversation.write::<Message<B, R>>(&reply).await?;
        }
        Ok(())
    }
}

struct Conversation(ClientStream);

impl Conversation {
    /// The next frame, whose beginning is waited for without end; `None` when the client left.
    async fn frame(&self) -> io::Result<Option<Vec<u8>>> {
        let Some(mut frame) = self.read(IncomingFrame::new(KIND)).await? else {
            return Ok(None);
        };
        let rest = async {
            while !frame.is_complete() {
                let read = self.read(frame).await?;
                frame = read.ok_or(io::ErrorKind::UnexpectedEof)?;
            }
            Ok(Some(frame.into_message()))
        };
        timeout(PATIENCE, rest).await?
    }

    async fn read(&self, frame: IncomingFrame) -> io::Result<Option<IncomingFrame>> {
        let (mut frame, count) = self.0.read(frame, IncomingFrame::space).await?;
        if count == 0 {
            return Ok(None);
        }
        frame.advance(count).map_err(io::Error::other)?;
        Ok(Some(frame))
    }

    async fn write<T: Wire>(&self, message: &T) -> io::Result<()> {
        let mut framed = Vec::new();
        frame::write_message(&mut framed, KIND, message).map_err(io::Error::other)?;
        timeout(PATIENCE, write_all(self.0.get(), &framed)).await?
    }
}

async fn write_all(stream: &UnixStream, mut bytes: &[u8]) -> io::Result<()> {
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

#[cfg(test)]
mod tests;
