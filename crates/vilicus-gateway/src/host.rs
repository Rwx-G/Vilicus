//! For which host a request may be, and from which page (Story 7.6, AC10; D177, D183).
//!
//! A page of another site can have its name lead to the private address of the instance (DNS rebinding), and is then
//! of the same origin as what it reads there. The browser still says that name in `Host`, so the Gateway answers for
//! the name of the instance alone. Before the instance has one, and on the setup listener until it ends, it answers
//! for an address: no name that is made to lead here is one.
//!
//! What a page of another site can have a browser send without reading the answer is refused too: a browser says
//! where a request comes from in `Origin` and `Sec-Fetch-Site`, which no page can set.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use hyper::header::{HOST, HeaderMap, HeaderName, ORIGIN};
use hyper::http::uri::Authority;
use hyper::{Method, Uri};
use vilicus_proto::client::{ApiError, CONTENT_PORT};
use vilicus_proto::gateway::Naming;
use vilicus_types::{InstanceName, is_private_address, is_shared_address};

use crate::listener::Kind;

/// The port a browser leaves out of an `https` origin.
pub(crate) const HTTPS_PORT: u16 = 443;

/// Where a connection came in.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Entrance {
    pub(crate) kind: Kind,
    /// The address of this host that the client reached.
    pub(crate) address: IpAddr,
    /// That of the client, or of the reverse proxy it comes through.
    pub(crate) peer: IpAddr,
    /// Whether external content is served to who comes this way.
    pub(crate) has_frame: bool,
    /// Whether the instance is set up this way: on the setup listener, and under its name from when it has it until it
    /// has its first administrator.
    pub(crate) has_setup: bool,
    /// Whether it is set up through a reverse proxy that does not say who comes.
    pub(crate) is_proxy_silent: bool,
}

/// Where a reverse proxy adds the address of its client (the README of the package).
const FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");

/// What the reverse proxy says of who comes through it, by the last address of the header, which is the one the proxy
/// added itself. A proxy that passes on the header of its client in the place of its own can be lied to, and so can the
/// Gateway: this keeps a mistake from opening the setup to the internet, lets nobody in, and proves nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Comes {
    /// The proxy says nothing that can be read.
    Unsaid,
    /// From the network of the household, or an overlay network.
    Near,
    /// From the internet.
    FromOutside,
}

pub(crate) fn comes(headers: &HeaderMap) -> Comes {
    let last = headers.get_all(FORWARDED_FOR).iter().next_back();
    let last = last.and_then(|value| value.to_str().ok()?.rsplit(',').next());
    let Some(address) = last.and_then(|last| address_in(last.trim())) else {
        return Comes::Unsaid;
    };
    if is_private_address(address) || is_shared_address(address) {
        Comes::Near
    } else {
        Comes::FromOutside
    }
}

/// The address in `text`, which some proxies write with its port, or in brackets.
fn address_in(text: &str) -> Option<IpAddr> {
    let with_port = || text.parse().map(|address: SocketAddr| address.ip()).ok();
    let alone = in_brackets(text).unwrap_or(text).parse().ok();
    alone.or_else(with_port)
}

/// The host a request is for, if it says so once and in the form of one (RFC 9112, 3.2). A target may name it again,
/// and no other.
pub(crate) fn one_host(uri: &Uri, headers: &HeaderMap) -> Option<Authority> {
    let mut hosts = headers.get_all(HOST).iter();
    let (Some(host), None) = (hosts.next(), hosts.next()) else {
        return None;
    };
    let host: Authority = host.to_str().ok()?.parse().ok()?;
    let is_the_target = uri.authority().is_none_or(|target| *target == host);
    (is_host(&host) && is_the_target).then_some(host)
}

/// A name or an address, alone or with a port: a browser sends nothing else, and the grammar of an authority has
/// room for more.
fn is_host(authority: &Authority) -> bool {
    let host = authority.host();
    let is_known = match in_brackets(host) {
        Some(address) => address.parse::<Ipv6Addr>().is_ok(),
        None => {
            let is_of_name = |byte: u8| byte.is_ascii_alphanumeric() || b"-._".contains(&byte);
            !host.is_empty() && host.bytes().all(is_of_name)
        }
    };
    let is_port =
        |port: &str| port.bytes().all(|byte| byte.is_ascii_digit()) && port.parse::<u16>().is_ok();
    is_known && port(authority).is_none_or(is_port)
}

fn in_brackets(host: &str) -> Option<&str> {
    host.strip_prefix('[')?.strip_suffix(']')
}

/// What follows the host. With a user in front of it, that is something else than a port.
fn port(authority: &Authority) -> Option<&str> {
    let rest = &authority.as_str()[authority.host().len()..];
    (!rest.is_empty()).then(|| rest.strip_prefix(':').unwrap_or("none"))
}

/// Whether a request that came in at `entrance` may be for `host`, of an instance with this `naming`. While that is
/// not known, as before the instance is made, the address the client reached is still no name that was made to lead
/// here, and of any other host nobody can tell.
pub(crate) fn admit(naming: &Naming, entrance: Entrance, host: &Authority) -> Result<(), ApiError> {
    let is_admitted = match naming {
        Naming::Unread if is_address_of(entrance, host) => true,
        Naming::Unread => return Err(ApiError::CoreUnavailable),
        Naming::Unnamed => is_address_of(entrance, host),
        // The one who sets the name does it on the setup listener, and is there until the certificate is.
        Naming::Named(_) if entrance.kind == Kind::Setup && is_address_of(entrance, host) => true,
        Naming::Named(name) => {
            let own = if entrance.kind.is_of_content() {
                CONTENT_PORT
            } else {
                HTTPS_PORT
            };
            host.host().eq_ignore_ascii_case(name.as_str())
                && host.port_u16().unwrap_or(HTTPS_PORT) == own
        }
    };
    is_admitted.then_some(()).ok_or(ApiError::OtherHost)
}

/// Whether `host` is `name` as a browser says it of a page on the port of HTTPS.
pub(crate) fn is_named(name: &InstanceName, host: &Authority) -> bool {
    host.host().eq_ignore_ascii_case(name.as_str())
        && host.port_u16().unwrap_or(HTTPS_PORT) == HTTPS_PORT
}

/// Whether `host` is the address the client reached. Behind a proxy only the proxy knows that one, and it is an
/// address of the household.
fn is_address_of(entrance: Entrance, host: &Authority) -> bool {
    let host = host.host();
    let address: Option<IpAddr> = in_brackets(host).unwrap_or(host).parse().ok();
    address.is_some_and(|address| match entrance.kind {
        Kind::Proxy | Kind::ProxyContent => is_private_address(address),
        Kind::Https | Kind::Setup | Kind::Overlay | Kind::Content | Kind::OverlayContent => {
            address.to_canonical() == entrance.address.to_canonical()
        }
    })
}

/// Whether a request to the API for `host` was made by a page of this instance. One that a person makes, with the
/// address bar, reads only.
pub(crate) fn is_own_page(method: &Method, headers: &HeaderMap, host: &Authority) -> bool {
    let reads = method == Method::GET;
    let site = HeaderName::from_static("sec-fetch-site");
    let is_of_site = |site: &[u8]| site == b"same-origin" || (reads && site == b"none");
    let own = format!("https://{host}");
    let mut sites = headers.get_all(site).iter();
    let mut origins = headers.get_all(ORIGIN).iter().peekable();
    // Every browser says the origin of what is not a GET.
    (reads || origins.peek().is_some())
        && sites.all(|site| is_of_site(site.as_bytes()))
        && origins.all(|origin| origin.as_bytes() == own.as_bytes())
}

#[cfg(test)]
mod tests;
