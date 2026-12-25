//! The way of a push to its server: a tunnel of the egress proxy, and TLS in it, to which the server shows a
//! certificate for its name (D188).
//!
//! The Core holds the keys of the household, and here it reads what a server on the Internet answers. So little is read,
//! and all of it is bounded: [`BYTES_MAX`] for a whole connection, the certificates of the server included,
//! [`ntfy::ANSWER_MAX`](super::ntfy) of its answer, of which one status is looked at, and [`Bounds`] for the time. rustls
//! reads the TLS, 1.3 alone. A connection serves one push, and nothing of it is kept for the next one.
//!
//! No server is trusted by its address: one on the network of the household needs a certificate too. Whom to trust is
//! what the host says ([`AUTHORITIES`]), where its operator can add an authority of their own.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::Resumption;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::version::TLS13;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use tokio::net::UnixStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use vilicus_peer::thread::{ClientStream, SocketThread, is_passing};
use vilicus_storage::{AlertRecipient, PrivateDestinationRow, PushDestinationRow};

use super::{Sent, Transport, ntfy};
use crate::egress::EgressProxy;
use crate::log;
use crate::outgoing::owner_of;

/// The socket of the proxy for the Core ([`UNIT`](crate::process::UNIT)).
const SOCKET: &str = "/run/vilicus/egress/data/vilicus-core.sock";

/// The authorities that the host trusts, which Debian keeps in one file (package `ca-certificates`).
const AUTHORITIES: &str = "/etc/ssl/certs/ca-certificates.crt";

/// More than the file of any host. `[ASSUMPTION]`.
const AUTHORITIES_MAX: u64 = 4 * 1024 * 1024;

/// [`Bounds::bytes`] of the Core: the certificates of a server are less than a quarter. `[ASSUMPTION]`.
const BYTES_MAX: usize = 64 * 1024;

/// Connections at once: more than a household has destinations. `[ASSUMPTION]`.
const CONNECTIONS: usize = 32;

/// How long a server has, and how much it may say.
#[derive(Clone, Copy, Debug)]
struct Bounds {
    /// Until it can be written to, the tunnel and the handshake included.
    open: Duration,
    /// For its answer.
    answer: Duration,
    /// The most bytes taken in the connection.
    bytes: usize,
}

impl Bounds {
    /// `[ASSUMPTION]`. The proxy gives a name and a connection less than the first.
    const CORE: Self = Self {
        open: Duration::from_secs(20),
        answer: Duration::from_secs(10),
        bytes: BYTES_MAX,
    };
}

/// The servers of the destinations, through the proxy.
pub struct PushServers {
    proxy: Arc<EgressProxy>,
    socket: PathBuf,
    authorities: PathBuf,
    bounds: Bounds,
    /// Reads and closes the connections to the proxy.
    thread: Arc<SocketThread>,
    places: Arc<Semaphore>,
}

impl PushServers {
    /// Those that `proxy` lets the Core reach.
    pub(crate) fn through(proxy: Arc<EgressProxy>) -> io::Result<Self> {
        Self::at(proxy, SOCKET.into(), AUTHORITIES.into(), Bounds::CORE)
    }

    fn at(
        proxy: Arc<EgressProxy>,
        socket: PathBuf,
        authorities: PathBuf,
        bounds: Bounds,
    ) -> io::Result<Self> {
        Ok(Self {
            proxy,
            socket,
            authorities,
            bounds,
            thread: SocketThread::start()?,
            places: Arc::new(Semaphore::new(CONNECTIONS)),
        })
    }

    /// Sends `body` to `destination`, whose certificate is for `name`.
    async fn publish(
        &self,
        name: ServerName<'static>,
        destination: &PushDestinationRow,
        body: &str,
    ) -> Sent {
        let opened = timeout(self.bounds.open, self.open(name, destination)).await;
        let mut connection = match opened.unwrap_or_else(|late| Err(late.into())) {
            Ok(connection) => connection,
            Err(error) => {
                // Once for as long as it fails.
                if destination.failing_since.is_none() {
                    tell(destination, &error);
                }
                return Sent::Refused;
            }
        };
        let request = ntfy::publish_request(destination, body);
        let answered = timeout(self.bounds.answer, connection.ask(request.as_bytes())).await;
        match answered {
            Ok(Ok(sent)) => sent,
            // The request may have arrived.
            Ok(Err(_)) | Err(_) => Sent::Unknown,
        }
    }

    /// Opens a connection to the server of `destination`, to which nothing of the push was sent yet.
    async fn open(
        &self,
        name: ServerName<'static>,
        destination: &PushDestinationRow,
    ) -> io::Result<Connection> {
        let file = self.authorities.clone();
        let config = tokio::task::spawn_blocking(move || trusting(&file));
        let config = config.await.map_err(io::Error::other)??;
        let tls = ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;

        let place = Arc::clone(&self.places).acquire_owned().await;
        let place = place.map_err(io::Error::other)?;
        let owner = owner_of(&self.socket)?;
        let stream = UnixStream::connect(&self.socket).await?;
        if stream.peer_cred()?.uid() != owner {
            return Err(io::Error::other("another user listens there"));
        }
        let mut connection = Connection {
            stream: ClientStream::new(stream, place, Arc::clone(&self.thread)),
            tls,
            left: self.bounds.bytes,
        };
        connection.tunnel(destination).await?;
        connection.shake_hands().await?;
        Ok(connection)
    }
}

/// Says in the log that a destination fails, and neither where it is nor whose: the log is read by others.
fn tell(destination: &PushDestinationRow, error: &io::Error) {
    let whose = match destination.recipient {
        AlertRecipient::InstanceAdmin => "the instance admin",
        AlertRecipient::Member(_) => "a member",
    };
    log::line(format_args!(
        "push: the server of a destination of {whose} cannot be reached, and is tried again: {error}"
    ));
}

impl Transport for PushServers {
    async fn allow(
        &self,
        destinations: &[PushDestinationRow],
        named: &[PrivateDestinationRow],
    ) -> bool {
        self.proxy.let_core_reach(destinations, named).await
    }

    async fn send(&self, destination: &PushDestinationRow, body: &str) -> Sent {
        match ServerName::try_from(destination.host.clone()) {
            Ok(name) => self.publish(name, destination, body).await,
            Err(_) => Sent::Refused,
        }
    }
}

/// TLS 1.3 with whoever has a certificate of an authority in `file`. It is read each time, since the host may change
/// it, and there are few pushes.
fn trusting(file: &Path) -> io::Result<ClientConfig> {
    let mut read = Vec::new();
    File::open(file)?
        .take(AUTHORITIES_MAX)
        .read_to_end(&mut read)?;
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(CertificateDer::pem_slice_iter(&read).flatten());
    if roots.is_empty() {
        return Err(io::Error::other("the host trusts no authority"));
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    Ok(config)
}

/// A connection to a server, in a tunnel of the proxy.
struct Connection {
    stream: ClientStream,
    tls: ClientConnection,
    /// How many bytes may still come.
    left: usize,
}

impl Connection {
    async fn tunnel(&mut self, destination: &PushDestinationRow) -> io::Result<()> {
        let request = ntfy::tunnel_request(destination);
        self.write(request.as_bytes()).await?;
        let mut answer = Vec::new();
        loop {
            answer.extend(self.read().await?);
            match ntfy::tunnel(&answer) {
                Some((true, length)) => return self.take_in(&answer[length..]),
                Some((false, _)) => return Err(io::Error::other("the proxy lets nobody there")),
                None if answer.len() >= ntfy::ANSWER_MAX => {
                    return Err(io::Error::other("the proxy answered something else"));
                }
                None => {}
            }
        }
    }

    async fn shake_hands(&mut self) -> io::Result<()> {
        self.flush().await?;
        while self.tls.is_handshaking() {
            let read = self.read().await?;
            let taken = self.take_in(&read);
            // An alert says why to the server.
            self.flush().await?;
            taken?;
        }
        Ok(())
    }

    /// Sends `request`, and reads what its answer says.
    async fn ask(&mut self, request: &[u8]) -> io::Result<Sent> {
        self.tls.writer().write_all(request)?;
        self.flush().await?;
        let mut answer = Vec::new();
        loop {
            let most = (ntfy::ANSWER_MAX - answer.len()) as u64;
            match self.tls.reader().take(most).read_to_end(&mut answer) {
                Err(error) if !is_passing(&error) => return Err(error),
                _ => {}
            }
            match ntfy::sent(&answer) {
                Some(sent) => return Ok(sent),
                None if answer.len() >= ntfy::ANSWER_MAX => return Ok(Sent::Unknown),
                None => {}
            }
            let read = self.read().await?;
            self.take_in(&read)?;
        }
    }

    /// Reads what is there, once something is. The end of the stream is an error: something is always waited for.
    async fn read(&mut self) -> io::Result<Vec<u8>> {
        let space: fn(&mut Vec<u8>) -> &mut [u8] = Vec::as_mut_slice;
        let (mut read, count) = self.stream.read(vec![0; 4096], space).await?;
        if count == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let left = self.left.checked_sub(count);
        self.left = left.ok_or_else(|| io::Error::other("the server says too much"))?;
        read.truncate(count);
        Ok(read)
    }

    /// Gives rustls the bytes that came.
    fn take_in(&mut self, mut read: &[u8]) -> io::Result<()> {
        while !read.is_empty() {
            self.tls.read_tls(&mut read)?;
            self.tls.process_new_packets().map_err(io::Error::other)?;
        }
        Ok(())
    }

    /// Sends what rustls has to say.
    async fn flush(&mut self) -> io::Result<()> {
        while self.tls.wants_write() {
            let mut records = Vec::new();
            self.tls.write_tls(&mut records)?;
            self.write(&records).await?;
        }
        Ok(())
    }

    async fn write(&self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            self.stream.get().writable().await?;
            match self.stream.get().try_write(bytes) {
                Ok(count) => bytes = &bytes[count..],
                Err(error) if is_passing(&error) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
