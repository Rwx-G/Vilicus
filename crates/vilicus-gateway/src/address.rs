//! Which addresses are private (PRD FR-4, FR-6; D137), and those this host has.
//!
//! This is the one list of them: the socket units listen on the addresses of the host that are in it
//! ([`socket_units`](crate::socket_units)), and until the bootstrap completed the Gateway serves the peers
//! that are ([`listener`](crate::listener)). The address rules of the socket units say the same to the kernel,
//! and a test holds them to it.

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

/// An address and how many of its bits count.
pub(crate) type Prefix = (IpAddr, u8);

const fn v4(a: u8, b: u8, len: u8) -> Prefix {
    (IpAddr::V4(Ipv4Addr::new(a, b, 0, 0)), len)
}

const fn v6(first: u16, last: u16, len: u8) -> Prefix {
    (
        IpAddr::V6(Ipv6Addr::new(first, 0, 0, 0, 0, 0, 0, last)),
        len,
    )
}

/// The private addresses: loopback, RFC 1918, unique local and link-local ones.
pub(crate) const PRIVATE: &[Prefix] = &[
    v4(127, 0, 8),
    v4(10, 0, 8),
    v4(172, 16, 12),
    v4(192, 168, 16),
    v4(169, 254, 16),
    v6(0, 1, 128),
    v6(0xfc00, 0, 7),
    v6(0xfe80, 0, 10),
];

/// The shared address space (RFC 6598). An overlay network such as Tailscale numbers its hosts in it, and so
/// does a provider that shares one public address among its customers: it is private on the socket of the one
/// overlay interface the operator named, and nowhere else (D137).
pub(crate) const SHARED: Prefix = v4(100, 64, 10);

/// `address`, an IPv4 one that came through an IPv6 socket as itself.
pub(crate) fn canonical(address: IpAddr) -> IpAddr {
    address.to_canonical()
}

/// Whether `address` falls in `prefix`.
fn is_in(address: IpAddr, (network, len): Prefix) -> bool {
    match (canonical(address), network) {
        (IpAddr::V4(address), IpAddr::V4(network)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            u32::from(address) & mask == u32::from(network)
        }
        (IpAddr::V6(address), IpAddr::V6(network)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            u128::from(address) & mask == u128::from(network)
        }
        _ => false,
    }
}

pub(crate) fn is_private(address: IpAddr) -> bool {
    PRIVATE.iter().any(|prefix| is_in(address, *prefix))
}

pub(crate) fn is_shared(address: IpAddr) -> bool {
    is_in(address, SHARED)
}

/// Whether a listener of this host may have `address` with nothing said by the operator. A link-local IPv6
/// address is private and is left out: a browser cannot open one, which needs the name of an interface.
fn is_served_by_default(address: IpAddr) -> bool {
    is_private(address) && !is_in(address, v6(0xfe80, 0, 10))
}

/// The kernel's tables of the addresses of the host.
pub(crate) struct KernelTables {
    pub(crate) ipv4: PathBuf,
    pub(crate) ipv6: PathBuf,
}

/// `IFA_F_TEMPORARY`: an address the host gave itself for a day, to hide behind.
const TEMPORARY: u32 = 0x01;

impl KernelTables {
    /// Those of the network this process has.
    pub(crate) fn of_host() -> Self {
        Self {
            ipv4: "/proc/self/net/fib_trie".into(),
            ipv6: "/proc/self/net/if_inet6".into(),
        }
    }

    /// The private addresses of the host that stay, in order, loopback among them.
    pub(crate) fn private_addresses(&self) -> io::Result<Vec<IpAddr>> {
        let mut found = own_ipv4(&fs::read_to_string(&self.ipv4)?);
        match fs::read_to_string(&self.ipv6) {
            Ok(table) => found.extend(own_ipv6(&table)?),
            // A kernel without IPv6 has no such file, and no such address.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        found.retain(|address| is_served_by_default(*address));
        found.sort_unstable();
        found.dedup();
        if found.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the tables of the kernel have no private address, not even a loopback one",
            ));
        }
        Ok(found)
    }
}

/// The addresses of the interfaces in the kernel's routing table: each is a leaf (`|-- 192.0.2.10`) with a
/// line `/32 host LOCAL` under it.
fn own_ipv4(table: &str) -> Vec<IpAddr> {
    let mut leaf: Option<Ipv4Addr> = None;
    let mut own = Vec::new();
    for line in table.lines().map(str::trim_start) {
        if let Some(address) = line.strip_prefix("|-- ") {
            leaf = address.trim_end().parse().ok();
        } else if line.starts_with("/32 host LOCAL") {
            own.extend(leaf.map(IpAddr::from));
        }
    }
    own
}

/// The addresses of the interfaces: each line has one in hexadecimal, the index of its interface, the length
/// of its prefix, its scope, its flags and the name of the interface.
fn own_ipv6(table: &str) -> io::Result<Vec<IpAddr>> {
    let read = |line: &str| {
        let mut columns = line.split_ascii_whitespace();
        let digits = columns.next().filter(|digits| digits.len() == 32)?;
        let address = u128::from_str_radix(digits, 16).ok()?;
        let flags = u32::from_str_radix(columns.nth(3)?, 16).ok()?;
        Some((IpAddr::from(Ipv6Addr::from(address)), flags))
    };
    let mut own = Vec::new();
    for line in table.lines() {
        let (address, flags) = read(line).ok_or(io::ErrorKind::InvalidData)?;
        if flags & TEMPORARY == 0 {
            own.push(address);
        }
    }
    Ok(own)
}

#[cfg(test)]
pub(crate) mod tests;
