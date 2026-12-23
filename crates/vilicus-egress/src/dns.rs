//! The proxy's own DNS client (D168): the A and AAAA records of an absolute name, asked of the host's
//! configured servers and of nobody else.
//!
//! `getaddrinfo` would also read the hosts file and the other name service modules, and keep a thread for
//! as long as it waits (D133, E14). Here a lookup is a future: dropping it closes its sockets.
//!
//! Each question goes out over UDP on a socket of its own, connected to the server asked, so the kernel
//! gives it a port nobody can tell beforehand and hands it nothing another address sent. Its id is random.
//! What comes back counts only with that id and that question ([`message`]). A forger who is not on the
//! path has to guess both numbers while the answer is under way, and one on the path can answer as he
//! likes: no answer is authentic. That is why every address is checked, whoever gave it (`address`), and
//! why TLS, never the address, tells a caller whom it reached.
//!
//! An answer too long for a datagram is asked for again over TCP.

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::race::{First, both, first};
use crate::stream::{read_some, write_all};

mod message;

use message::{Answer, Family, Query};

#[cfg(any(test, feature = "testing"))]
pub use fuzzed::read_answer;

const PORT: u16 = 53;

/// How long one server has to answer one question. `[ASSUMPTION]`, as the next two.
const ATTEMPT: Duration = Duration::from_millis(1500);

/// How often each server is asked: a datagram may be lost.
const ROUNDS: usize = 2;

/// How long the addresses of the second family are waited for, once those of the first are there.
const SECOND_FAMILY: Duration = Duration::from_millis(500);

/// Datagrams that answer something else before the question is asked again on another port with another
/// id: a forger who sends many has few guesses at each.
const MAX_STRANGERS: usize = 16;

/// Longest answer over UDP, without the extension that allows more (RFC 1035 section 4.2.1).
const MAX_DATAGRAM: usize = 512;

/// Longest answer over TCP that is read.
const MAX_STREAMED: usize = 16 * 1024;

/// Most servers, as the C library's.
const MAX_SERVERS: usize = 3;

/// The most that is read of the file that names the servers.
const MAX_FILE: u64 = 64 * 1024;

/// Why a name gave no address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LookupError {
    /// The host names no DNS server the proxy can reach.
    NoServer,
    /// The name does not exist, or has no address.
    NoAddress,
    /// No server gave an answer that can be used, in time.
    Failed,
}

impl fmt::Display for LookupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NoServer => "the host names no DNS server beyond itself",
            Self::NoAddress => "the name has no address",
            Self::Failed => "no DNS server gave a usable answer",
        })
    }
}

/// What [`Resolve::resolve`] gives, once awaited.
pub(crate) type Lookup<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, LookupError>> + Send + 'a>>;

/// Where the proxy learns the addresses of a name: one lookup for each tunnel.
pub(crate) trait Resolve: Send + Sync + 'static {
    /// Every address of `host`, a host name in lowercase; at least one.
    fn resolve<'a>(&'a self, host: &'a str) -> Lookup<'a>;

    /// The same, but an error unless both families were answered for: for whom an address that is missing
    /// matters. That a family has none is an answer.
    fn resolve_whole<'a>(&'a self, host: &'a str) -> Lookup<'a>;
}

/// The client.
#[derive(Debug)]
pub(crate) struct DnsClient {
    servers: Servers,
}

#[derive(Debug)]
enum Servers {
    /// Those of these files, the first that names one.
    Of(Vec<PathBuf>),
    #[cfg(test)]
    At(Vec<SocketAddr>),
}

impl DnsClient {
    /// The one that asks the servers of the host. They are read at each lookup, so a change of network
    /// needs no restart. systemd-resolved puts itself, at a loopback address, in the first file, and the
    /// servers it asks in the second: the proxy asks those, since its unit has no loopback.
    pub(crate) fn of_host() -> Self {
        Self {
            servers: Servers::Of(vec![
                "/etc/resolv.conf".into(),
                "/run/systemd/resolve/resolv.conf".into(),
            ]),
        }
    }

    fn servers(&self) -> Vec<SocketAddr> {
        match &self.servers {
            Servers::Of(files) => files
                .iter()
                .filter_map(|file| {
                    let mut text = String::new();
                    let file = File::open(file).ok()?;
                    file.take(MAX_FILE).read_to_string(&mut text).ok()?;
                    Some(name_servers(&text))
                })
                .find(|servers| !servers.is_empty())
                .unwrap_or_default(),
            #[cfg(test)]
            Servers::At(servers) => servers.clone(),
        }
    }

    async fn lookup(&self, host: &str) -> Result<Vec<IpAddr>, LookupError> {
        let servers = self.servers();
        if servers.is_empty() {
            return Err(LookupError::NoServer);
        }
        let mut four = std::pin::pin!(ask(&servers, host, Family::V4));
        let mut six = std::pin::pin!(ask(&servers, host, Family::V6));
        // Whichever comes first, the other has a little longer, and all its time when the first has none.
        let (found, other) = match first(six.as_mut(), four.as_mut()).await {
            First::A(found) => with_rest(found, four).await,
            First::B(found) => with_rest(found, six).await,
        };
        let mut addresses = Vec::new();
        for one in [&found, &other].into_iter().flatten() {
            addresses.extend(one.iter().copied());
        }
        match (addresses.is_empty(), found, other) {
            (false, ..) => Ok(addresses),
            // One that failed may have had an address.
            (true, Ok(_), Ok(_)) => Err(LookupError::NoAddress),
            _ => Err(LookupError::Failed),
        }
    }

    async fn lookup_whole(&self, host: &str) -> Result<Vec<IpAddr>, LookupError> {
        let servers = self.servers();
        if servers.is_empty() {
            return Err(LookupError::NoServer);
        }
        let four = ask(&servers, host, Family::V4);
        let (four, six) = both(four, ask(&servers, host, Family::V6)).await?;
        let addresses = [four, six].concat();
        if addresses.is_empty() {
            return Err(LookupError::NoAddress);
        }
        Ok(addresses)
    }
}

impl Resolve for DnsClient {
    fn resolve<'a>(&'a self, host: &'a str) -> Lookup<'a> {
        Box::pin(self.lookup(host))
    }

    fn resolve_whole<'a>(&'a self, host: &'a str) -> Lookup<'a> {
        Box::pin(self.lookup_whole(host))
    }
}

type Found = Result<Vec<IpAddr>, LookupError>;

/// `found` with what `other` gives.
async fn with_rest(found: Found, other: impl Future<Output = Found>) -> (Found, Found) {
    let has_any = found.as_ref().is_ok_and(|addresses| !addresses.is_empty());
    let other = if has_any {
        let waited = timeout(SECOND_FAMILY, other).await;
        waited.unwrap_or(Err(LookupError::Failed))
    } else {
        other.await
    };
    (found, other)
}

/// The servers a file of the form of `/etc/resolv.conf` names, but those at a loopback address. Its
/// search list and its options are not looked at: every name is absolute.
fn name_servers(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_ascii_whitespace();
            (words.next()? == "nameserver").then(|| words.next())?
        })
        .filter_map(|address| address.parse::<IpAddr>().ok())
        .filter(|address| !address.is_loopback() && !address.is_unspecified())
        .take(MAX_SERVERS)
        .map(|address| SocketAddr::new(address, PORT))
        .collect()
}

/// The addresses of one family: each server in its turn, until one answers.
async fn ask(servers: &[SocketAddr], host: &str, family: Family) -> Found {
    for _ in 0..ROUNDS {
        for server in servers {
            let answer = timeout(ATTEMPT, ask_one(*server, host, family)).await;
            match answer {
                Ok(Ok(Answer::Addresses(addresses))) => return Ok(addresses),
                Ok(Ok(Answer::NoSuchName)) => return Ok(Vec::new()),
                // Whatever is wrong with this answer, another server may do better.
                _ => {}
            }
        }
    }
    Err(LookupError::Failed)
}

async fn ask_one(server: SocketAddr, host: &str, family: Family) -> io::Result<Answer> {
    let query = Query::new(random_id()?, host, family).ok_or(io::ErrorKind::InvalidInput)?;
    match over_udp(server, &query).await? {
        Answer::Truncated => over_tcp(server, &query).await,
        answer => Ok(answer),
    }
}

async fn over_udp(server: SocketAddr, query: &Query) -> io::Result<Answer> {
    let any: IpAddr = if server.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    let socket = UdpSocket::bind((any, 0)).await?;
    socket.connect(server).await?;
    socket.send(query.bytes()).await?;
    // A byte more than allowed, to see that there is one.
    let mut buffer = [0; MAX_DATAGRAM + 1];
    for _ in 0..MAX_STRANGERS {
        let length = socket.recv(&mut buffer).await?;
        match query.read(&buffer[..length]) {
            Answer::NotOurs => {}
            _ if length > MAX_DATAGRAM => return Ok(Answer::Malformed),
            answer => return Ok(answer),
        }
    }
    Ok(Answer::Malformed)
}

/// The same question over TCP (RFC 7766): each message has its length before it.
async fn over_tcp(server: SocketAddr, query: &Query) -> io::Result<Answer> {
    let stream = TcpStream::connect(server).await?;
    let length = u16::try_from(query.bytes().len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    write_all(&stream, &[&length.to_be_bytes(), query.bytes()].concat()).await?;
    let mut length = [0; 2];
    read_exact(&stream, &mut length).await?;
    let length = usize::from(u16::from_be_bytes(length));
    if length > MAX_STREAMED {
        return Ok(Answer::Malformed);
    }
    let mut message = vec![0; length];
    read_exact(&stream, &mut message).await?;
    Ok(match query.read(&message) {
        // Truncated again, or of something else, on a connection of this question alone.
        Answer::Truncated | Answer::NotOurs => Answer::Malformed,
        answer => answer,
    })
}

async fn read_exact(stream: &TcpStream, mut left: &mut [u8]) -> io::Result<()> {
    while !left.is_empty() {
        match read_some(stream, left).await? {
            0 => return Err(io::ErrorKind::UnexpectedEof.into()),
            count => left = &mut left[count..],
        }
    }
    Ok(())
}

/// From the kernel's generator, which waits for nothing once the host has started.
fn random_id() -> io::Result<u16> {
    let mut id = [0; 2];
    File::open("/dev/urandom")?.read_exact(&mut id)?;
    Ok(u16::from_be_bytes(id))
}

/// What the fuzz target of the answers runs.
#[cfg(any(test, feature = "testing"))]
mod fuzzed {
    use super::message::{Answer, Family, Query};

    /// Reads `data` as an answer to a query of either family for a fixed name, as it is and behind the
    /// query's own header and question, which a fuzzer would hardly find. Panics when addresses come out
    /// of a message too short to hold them.
    pub fn read_answer(data: &[u8]) {
        for (family, width) in [(Family::V4, 4), (Family::V6, 16)] {
            let Some(query) = Query::new(0x1234, "www.example.org", family) else {
                return;
            };
            let mut behind = query.bytes().to_vec();
            behind[2] = 0x81;
            if let Some((count, records)) = data.split_first() {
                behind[7] = *count;
                behind.extend(records);
            }
            for message in [data, &behind] {
                if let Answer::Addresses(found) = query.read(message) {
                    assert!(found.len() * width <= message.len(), "{found:?}");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
