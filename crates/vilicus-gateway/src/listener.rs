//! The listeners of the Gateway, and whom each one takes (PRD FR-4, FR-6, FR-65; D137, D138).
//!
//! systemd passes each with the name its unit gives it, which says what it is for. What the unit and the
//! kernel refuse already, the Gateway refuses again here: it does not serve a listener whose address is not
//! what its name promises, nor a peer it should not see.

use std::fmt;
use std::io;
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsFd, OwnedFd};

use vilicus_types::{is_private_address, is_shared_address};

/// What a listener is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Browsers and apps, with the instance certificate.
    Https,
    /// The setup of an instance that has no certificate, with a temporary one.
    Setup,
    /// As `Https`, on the interface of an overlay network.
    Overlay,
    /// A reverse proxy of this host, which ends TLS itself: plain HTTP.
    Proxy,
    /// As `Https`, for external content alone, which has an origin of its own (D139).
    Content,
    /// As `Overlay`, for external content alone.
    OverlayContent,
    /// As `Proxy`, for external content alone.
    ProxyContent,
}

impl Kind {
    pub(crate) const ALL: [Self; 7] = [
        Self::Https,
        Self::Setup,
        Self::Overlay,
        Self::Proxy,
        Self::Content,
        Self::OverlayContent,
        Self::ProxyContent,
    ];

    /// The `FileDescriptorName=` of its unit.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Setup => "setup",
            Self::Overlay => "overlay",
            Self::Proxy => "proxy",
            Self::Content => "content",
            Self::OverlayContent => "overlay-content",
            Self::ProxyContent => "proxy-content",
        }
    }

    /// Whether external content is served there, and nothing else: elsewhere there is none of it.
    pub(crate) const fn is_of_content(self) -> bool {
        matches!(
            self,
            Self::Content | Self::OverlayContent | Self::ProxyContent
        )
    }

    /// The kind that serves external content to who comes by this one; the setup of an instance has none.
    pub(crate) const fn of_content(self) -> Option<Self> {
        match self {
            Self::Https => Some(Self::Content),
            Self::Overlay => Some(Self::OverlayContent),
            Self::Proxy => Some(Self::ProxyContent),
            Self::Setup | Self::Content | Self::OverlayContent | Self::ProxyContent => None,
        }
    }

    /// Whether what connects is a reverse proxy of this host, which speaks for many.
    pub(crate) const fn is_of_proxy(self) -> bool {
        matches!(self, Self::Proxy | Self::ProxyContent)
    }

    /// Whether a listener of this kind may have `address`. An `Https` one may be public, and of the shared address space
    /// then: root acknowledges it (Story 11.2). An overlay network has private addresses too, IPv6 ones for example.
    fn may_listen_on(self, address: IpAddr) -> bool {
        match self {
            Self::Https | Self::Content => true,
            Self::Setup => is_private_address(address),
            Self::Overlay | Self::OverlayContent => {
                is_private_address(address) || is_shared_address(address)
            }
            Self::Proxy | Self::ProxyContent => address.to_canonical().is_loopback(),
        }
    }

    /// Whether a browser gets here over HTTPS with the certificate of the instance, its own or that of the proxy.
    /// The temporary one of the setup is none to hold a browser to.
    pub(crate) const fn has_instance_certificate(self) -> bool {
        match self {
            Self::Https
            | Self::Overlay
            | Self::Proxy
            | Self::Content
            | Self::OverlayContent
            | Self::ProxyContent => true,
            Self::Setup => false,
        }
    }

    /// Whether a listener of this kind serves `peer`. Until the bootstrap completed, only private addresses
    /// are served, whatever the operator exposed.
    pub(crate) fn takes(self, peer: IpAddr, bootstrap_complete: bool) -> bool {
        match self {
            Self::Https | Self::Content => {
                is_private_address(peer) || (bootstrap_complete && !is_shared_address(peer))
            }
            Self::Setup => is_private_address(peer),
            Self::Overlay | Self::OverlayContent => {
                is_private_address(peer) || is_shared_address(peer)
            }
            Self::Proxy | Self::ProxyContent => peer.to_canonical().is_loopback(),
        }
    }
}

/// Why the Gateway does not serve what systemd passed.
#[derive(Debug)]
pub(crate) enum Refused {
    /// Nothing was passed: it was started without its sockets.
    None,
    /// A socket has a name of no kind.
    Name(String),
    /// A descriptor is no TCP socket.
    NotTcp(Kind, io::Error),
    /// A listener has an address that its kind never has.
    Address(Kind, SocketAddr),
}

impl fmt::Display for Refused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => formatter.write_str(
                "systemd passed no socket. The Gateway opens none itself: start vilicus.target, or \
                 vilicus-gateway.socket",
            ),
            Self::Name(name) => write!(
                formatter,
                "a socket unit has FileDescriptorName={name:?}, which is none of the Gateway's"
            ),
            Self::NotTcp(kind, error) => {
                write!(
                    formatter,
                    "the {} socket is no TCP socket: {error}",
                    kind.name()
                )
            }
            Self::Address(kind, address) => write!(
                formatter,
                "the {} socket listens on {address}, where such a socket never does",
                kind.name()
            ),
        }
    }
}

/// A listener systemd passed, and where it is.
#[derive(Debug)]
pub(crate) struct Listener {
    pub(crate) kind: Kind,
    pub(crate) address: SocketAddr,
    pub(crate) socket: TcpListener,
}

/// Takes `passed`, the sockets of systemd with their names. One that is refused refuses them all: a Gateway
/// that served the rest would hide it.
pub(crate) fn take(passed: Vec<(String, OwnedFd)>) -> Result<Vec<Listener>, Refused> {
    if passed.is_empty() {
        return Err(Refused::None);
    }
    passed
        .into_iter()
        .map(|(name, descriptor)| {
            let kind = Kind::ALL.into_iter().find(|kind| kind.name() == name);
            let kind = kind.ok_or(Refused::Name(name))?;
            let socket = TcpListener::from(descriptor);
            let address = socket
                .local_addr()
                .map_err(|error| Refused::NotTcp(kind, error))?;
            if !kind.may_listen_on(address.ip()) {
                return Err(Refused::Address(kind, address));
            }
            Ok(Listener {
                kind,
                address,
                socket,
            })
        })
        .collect()
}

/// Ends the listener behind `socket` for whoever else holds it, systemd first: its port then refuses
/// connections, which closing it here would not do. One that ended before is as good.
pub(crate) fn end(socket: &impl AsFd) -> io::Result<()> {
    // The call is the same for a socket that listens, and the standard library has it on this type alone.
    match TcpStream::from(socket.as_fd().try_clone_to_owned()?).shutdown(Shutdown::Both) {
        Err(error) if error.kind() == io::ErrorKind::NotConnected => Ok(()),
        ended => ended,
    }
}

#[cfg(test)]
mod tests;
