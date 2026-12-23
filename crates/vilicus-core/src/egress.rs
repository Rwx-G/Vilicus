//! The Core's side of the egress proxy (spine AD-16, AD-55, D168; Story 5.5): it tells the proxy who may
//! reach what, and watches that it works.
//!
//! The Core connects to the proxy, which has no way to the Core. It keeps one connection, on which it first
//! gives the rules as a whole, and again each time they change. The proxy keeps them for as long as that
//! connection lasts, so the Core notices its end and connects again at once. Every [`Bounds::every`] it
//! asks for the proxy's health. A proxy that cannot be reached, refuses the rules, does not answer or says
//! that a caller is not served has failed that check, and after [`FAILURES`] in a row the instance admin is told, once until it works
//! again.
//!
//! The proxy is the process most exposed to the network, so nothing of it is trusted here: its answers are
//! read within the bounds of the socket's kind and by a thread of their own ([`vilicus_peer::thread`]), and
//! none of them changes what the Core does. Who it is comes from the directory of its socket, which systemd
//! makes for its user: nobody else can write there, and the process that listens is of that user.

use std::fs::{self, Metadata};
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UnixStream;
use tokio::runtime::Handle;
use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, sleep, sleep_until, timeout};
use vilicus_peer::thread::{ClientStream, SocketThread, is_passing};
use vilicus_proto::egress::{
    EGRESS_PROTOCOL, EgressCaller, EgressMessage, EgressReply, EgressRequest, EgressRules,
};
use vilicus_proto::frame::{self, IncomingFrame};
use vilicus_proto::message::{FIRST_VERSION, Hello, HelloReply, Message};
use vilicus_proto::{SocketKind, Wire, wire};
use vilicus_types::{Id, UtcMillis};

use crate::alert::{Alerts, InstanceAdminAlert};
use crate::log;
use crate::process::UNIT;
use crate::sockets::Stop;
use crate::sockets::race::{First, first};

/// The control socket of the proxy, in the directory systemd makes for its unit.
const CONTROL_SOCKET: &str = "/run/vilicus/egress/control.sock";

const KIND: SocketKind = SocketKind::Control;

const WRITABLE_BY_OTHERS: u32 = 0o022;

/// Checks failed in a row before the instance admin is told.
const FAILURES: u32 = 3;

/// How long the Core waits, and how often it looks.
#[derive(Clone, Copy, Debug)]
struct Bounds {
    /// Time between two checks (`doc/architecture.md` section 17).
    every: Duration,
    /// Time before the next attempt to connect. Only a check that fails is counted.
    again: Duration,
    /// Wait for a connection and for each answer. The proxy asks who the Core is meanwhile. `[ASSUMPTION]`.
    answer: Duration,
}

impl Bounds {
    const CORE: Self = Self {
        every: Duration::from_secs(30),
        again: Duration::from_secs(2),
        answer: Duration::from_secs(10),
    };
}

/// The rules the egress proxy is given, for as long as this lives.
#[derive(Debug)]
pub struct EgressProxy(watch::Sender<EgressRules>);

impl EgressProxy {
    /// Watches the proxy of the host from `runtime` until `stop` begins.
    pub(crate) fn watch(runtime: &Handle, alerts: Arc<Alerts>, stop: Stop) -> io::Result<Self> {
        Self::watch_at(CONTROL_SOCKET.into(), runtime, alerts, stop, Bounds::CORE)
    }

    fn watch_at(
        socket: PathBuf,
        runtime: &Handle,
        alerts: Arc<Alerts>,
        stop: Stop,
        bounds: Bounds,
    ) -> io::Result<Self> {
        let (sender, rules) = watch::channel(initial_rules());
        let watched = Watched {
            socket,
            thread: SocketThread::start()?,
            alerts,
            bounds,
        };
        runtime.spawn(async move {
            // The connection closes with the task, and nobody goes out any more.
            first(stop.begun(), watched.keep(rules)).await;
        });
        Ok(Self(sender))
    }

    /// Puts `rules` in the place of the last ones. The proxy checks them, and refuses all of them for one
    /// it cannot take: nobody goes out then, the log says it and the check fails.
    pub fn set_rules(&self, rules: EgressRules) {
        self.0.send_replace(rules);
    }
}

/// The rules of a Core that just started: its own socket, from which nothing may be reached yet.
fn initial_rules() -> EgressRules {
    EgressRules {
        callers: vec![EgressCaller {
            unit: UNIT.to_owned(),
            // The proxy does not take the Core's word for who the Core is.
            control_group: None,
            allow: vec![],
            private: vec![],
        }],
        ..EgressRules::default()
    }
}

/// What the task that watches the proxy knows.
struct Watched {
    socket: PathBuf,
    /// Reads and closes the connections.
    thread: Arc<SocketThread>,
    alerts: Arc<Alerts>,
    bounds: Bounds,
}

impl Watched {
    /// Returns once nobody can change the rules any more.
    async fn keep(&self, mut rules: watch::Receiver<EgressRules>) {
        let mut checks = Checks::new(self.bounds.every);
        while let Err(error) = self.session(&mut rules, &mut checks).await {
            if checks.failed(&error) {
                self.alerts.raise(InstanceAdminAlert::EgressProxyAway);
            }
            sleep(self.bounds.again).await;
        }
    }

    /// One connection, until it fails.
    async fn session(
        &self,
        rules: &mut watch::Receiver<EgressRules>,
        checks: &mut Checks,
    ) -> io::Result<()> {
        let mut proxy = self.connect().await?;
        proxy.configure(rules).await?;
        loop {
            let news = first(rules.changed(), proxy.over());
            match first(sleep_until(checks.next), news).await {
                First::A(()) => {
                    // A proxy that is ill in part keeps its rules: the end of the connection would cut
                    // off the callers it serves.
                    if proxy
                        .ask(EgressRequest::Health, EgressReply::Healthy)
                        .await?
                    {
                        checks.passed();
                    } else if checks.is_ill() {
                        self.alerts.raise(InstanceAdminAlert::EgressProxyAway);
                    }
                }
                First::B(First::A(Ok(()))) => proxy.configure(rules).await?,
                First::B(First::A(Err(_))) => return Ok(()),
                First::B(First::B(why)) => return Err(why),
            }
        }
    }

    async fn connect(&self) -> io::Result<Proxy> {
        let owner = owner_of(&self.socket)?;
        let answer = self.bounds.answer;
        let stream = timeout(answer, UnixStream::connect(&self.socket)).await??;
        if stream.peer_cred()?.uid() != owner {
            return Err(io::Error::other("another user listens there"));
        }
        let place = Arc::new(Semaphore::new(1))
            .try_acquire_owned()
            .map_err(io::Error::other)?;
        let proxy = Proxy {
            stream: ClientStream::new(stream, place, Arc::clone(&self.thread)),
            answer,
            asked: 0,
        };
        proxy.greet().await?;
        Ok(proxy)
    }
}

/// The user who alone can have made `socket`, by its directory. Reads the memory of `/run`, never a disk.
fn owner_of(socket: &Path) -> io::Result<u32> {
    let directory = fs::symlink_metadata(socket.parent().unwrap_or(Path::new("/")))?;
    let is_private = |found: &Metadata| found.is_dir() && found.mode() & WRITABLE_BY_OTHERS == 0;
    if !is_private(&directory) || !fs::symlink_metadata(socket)?.file_type().is_socket() {
        return Err(io::Error::other("no socket that its owner alone can make"));
    }
    Ok(directory.uid())
}

/// The checks of the proxy's health: when the next one is due, and how many failed since the last that
/// passed. An attempt between two of them counts for nothing, or a proxy started again would be reported.
struct Checks {
    every: Duration,
    next: Instant,
    failed: u32,
    /// What the log said last.
    is_away: bool,
}

impl Checks {
    fn new(every: Duration) -> Self {
        Self {
            every,
            next: Instant::now(),
            failed: 0,
            is_away: false,
        }
    }

    fn passed(&mut self) {
        // Not before: one that takes the rules and leaves, again and again, would fill the log.
        if std::mem::take(&mut self.is_away) {
            log::line(format_args!("egress: the proxy is back, and has its rules"));
        }
        self.failed = 0;
        self.next = Instant::now() + self.every;
    }

    /// The proxy says that it does not work as it should. Whether the instance admin is to be told.
    fn is_ill(&mut self) -> bool {
        log::line(format_args!(
            "egress: the proxy does not serve every caller; its log says which"
        ));
        self.count()
    }

    /// Whether the instance admin is to be told.
    fn failed(&mut self, error: &io::Error) -> bool {
        if !std::mem::replace(&mut self.is_away, true) {
            log::line(format_args!(
                "egress: the proxy is away, and nobody goes out: {error}"
            ));
        }
        if Instant::now() < self.next {
            return false;
        }
        self.count()
    }

    fn count(&mut self) -> bool {
        self.next = Instant::now() + self.every;
        self.failed = self.failed.saturating_add(1);
        self.failed == FAILURES
    }
}

/// A connection to the proxy.
struct Proxy {
    stream: ClientStream,
    /// Wait for each answer.
    answer: Duration,
    /// How many requests were sent.
    asked: u64,
}

impl Proxy {
    async fn greet(&self) -> io::Result<()> {
        let hello = Hello {
            protocol: EGRESS_PROTOCOL.to_owned(),
            versions: vec![FIRST_VERSION],
            unit: UNIT.to_owned(),
            build: env!("CARGO_PKG_VERSION").to_owned(),
        };
        match self.exchange(&hello).await? {
            HelloReply::Accepted(FIRST_VERSION) => Ok(()),
            _ => Err(io::Error::other("it does not speak this version")),
        }
    }

    /// Gives the last rules.
    async fn configure(&mut self, rules: &mut watch::Receiver<EgressRules>) -> io::Result<()> {
        let rules = Box::new(rules.borrow_and_update().clone());
        let configure = EgressRequest::Configure(rules);
        if self.ask(configure, EgressReply::Configured).await? {
            Ok(())
        } else {
            Err(io::Error::other("it refused; its log says why"))
        }
    }

    /// Sends `request`, which must be answered with `expected`, or refused: then this gives false.
    async fn ask(&mut self, request: EgressRequest, expected: EgressReply) -> io::Result<bool> {
        self.asked += 1;
        // Of this connection only, where nothing else asks: a count tells the answers apart.
        let mut count = [0; 10];
        count[2..].copy_from_slice(&self.asked.to_be_bytes());
        let id = Id::new_v7(UtcMillis::UNIX_EPOCH, count).map_err(io::Error::other)?;
        match self.exchange(&request.message(id)).await? {
            EgressMessage::Response(response) if response.request_id == id => {
                match response.result {
                    Ok(reply) if reply == expected => Ok(true),
                    Ok(_) => Err(io::Error::other("it answered another question")),
                    Err(_) => Ok(false),
                }
            }
            Message::Request(_)
            | Message::Response(_)
            | Message::Cancel(_)
            | Message::Ping
            | Message::Pong => Err(io::Error::other("it answered nothing that was asked")),
        }
    }

    async fn exchange<T: Wire>(&self, message: &impl Wire) -> io::Result<T> {
        let mut framed = Vec::new();
        frame::write_message(&mut framed, KIND, message).map_err(io::Error::other)?;
        let exchange = async {
            self.write(&framed).await?;
            self.read().await
        };
        let answer = timeout(self.answer, exchange).await??;
        wire::decode_with_max_items(&answer, KIND.max_items()).map_err(io::Error::other)
    }

    async fn write(&self, mut left: &[u8]) -> io::Result<()> {
        while !left.is_empty() {
            self.stream.get().writable().await?;
            match self.stream.get().try_write(left) {
                Ok(count) => left = &left[count..],
                Err(error) if is_passing(&error) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    async fn read(&self) -> io::Result<Vec<u8>> {
        let mut frame = IncomingFrame::new(KIND);
        while !frame.is_complete() {
            let (read, count) = self.stream.read(frame, IncomingFrame::space).await?;
            frame = read;
            if count == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            frame.advance(count).map_err(io::Error::other)?;
        }
        Ok(frame.into_message())
    }

    /// Returns why the connection is over, as nothing is asked on it: the proxy has nothing to say then.
    async fn over(&self) -> io::Error {
        match self.stream.read([0; 1], |byte| byte).await {
            Ok((_, 0)) => io::Error::other("it left"),
            Ok(_) => io::Error::other("it spoke unasked"),
            Err(error) => error,
        }
    }
}

#[cfg(test)]
mod tests;
