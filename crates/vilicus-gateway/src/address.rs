//! The private addresses of this host (PRD FR-6), which the socket units of the Gateway listen on
//! ([`socket_units`](crate::socket_units)). Which addresses are private, [`vilicus_types`] says.

use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use vilicus_types::is_private_address;

/// Whether a listener of this host may have `address` with nothing said by the operator. A link-local IPv6
/// address is private and is left out: a browser cannot open one, which needs the name of an interface.
fn is_served_by_default(address: IpAddr) -> bool {
    is_private_address(address)
        && !matches!(address, IpAddr::V6(address) if address.is_unicast_link_local())
}

/// The kernel's tables of the addresses of the host.
pub(crate) struct KernelTables {
    pub(crate) ipv4: PathBuf,
    pub(crate) ipv6: PathBuf,
    pub(crate) routes: PathBuf,
}

/// `IFA_F_TEMPORARY`: an address the host gave itself for a day, to hide behind.
const TEMPORARY: u32 = 0x01;

impl KernelTables {
    /// Those of the network this process has.
    pub(crate) fn of_host() -> Self {
        Self {
            ipv4: "/proc/self/net/fib_trie".into(),
            ipv6: "/proc/self/net/if_inet6".into(),
            routes: "/proc/self/net/route".into(),
        }
    }

    /// Every address of the host that stays.
    pub(crate) fn addresses(&self) -> io::Result<Vec<IpAddr>> {
        let ipv4 = own_ipv4(&fs::read_to_string(&self.ipv4)?);
        let mut found: Vec<IpAddr> = ipv4.into_iter().map(IpAddr::from).collect();
        let ipv6 = self.own_ipv6()?.into_iter();
        found.extend(ipv6.map(|(address, _)| address));
        found.sort_unstable();
        found.dedup();
        Ok(found)
    }

    /// Those of IPv6, with the interface of each.
    fn own_ipv6(&self) -> io::Result<Vec<(IpAddr, String)>> {
        match fs::read_to_string(&self.ipv6) {
            Ok(table) => own_ipv6(&table),
            // A kernel without IPv6 has no such file, and no such address.
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(error),
        }
    }

    /// The private addresses of the host that stay, those that matter most first: loopback, then those of the
    /// interfaces its default route leaves by, where the household is, then the others, such as those of the
    /// bridges of a container engine.
    pub(crate) fn private_addresses(&self) -> io::Result<Vec<IpAddr>> {
        let routes = Routes::read(&fs::read_to_string(&self.routes)?)?;
        let ipv4 = own_ipv4(&fs::read_to_string(&self.ipv4)?);
        let mut found: Vec<(bool, IpAddr)> = ipv4
            .into_iter()
            .map(|address| (routes.is_of_the_household(address), address.into()))
            .collect();
        let ipv6 = self.own_ipv6()?.into_iter();
        found.extend(
            ipv6.map(|(address, interface)| (routes.default.contains(&interface), address)),
        );
        found.retain(|(_, address)| is_served_by_default(*address));
        found.sort_unstable_by_key(|(of_the_household, address)| {
            (!address.is_loopback(), !of_the_household, *address)
        });
        let mut found: Vec<IpAddr> = found.into_iter().map(|(_, address)| address).collect();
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

/// The IPv4 routes of the host: a line for each, with the name of its interface, its destination and, further
/// on, its mask, both in hexadecimal and in the order of this machine's memory.
struct Routes {
    /// The interfaces a default route leaves by.
    default: Vec<String>,
    /// The networks reached through them.
    networks: Vec<(u32, u32)>,
}

impl Routes {
    fn read(table: &str) -> io::Result<Self> {
        let number = |text: Option<&str>| {
            let value = u32::from_str_radix(text?, 16).ok()?;
            Some(u32::from(Ipv4Addr::from(value.to_ne_bytes())))
        };
        let route = |line: &str| {
            let mut columns = line.split_ascii_whitespace();
            let interface = columns.next()?.to_owned();
            Some((interface, number(columns.next())?, number(columns.nth(5))?))
        };
        let routes = table.lines().skip(1).map(route);
        let routes: Vec<_> = routes
            .collect::<Option<_>>()
            .ok_or(io::ErrorKind::InvalidData)?;
        let default: Vec<String> = routes
            .iter()
            .filter(|(_, _, mask)| *mask == 0)
            .map(|(interface, _, _)| interface.clone())
            .collect();
        let networks = routes
            .into_iter()
            .filter(|(interface, _, mask)| *mask != 0 && default.contains(interface))
            .map(|(_, network, mask)| (network, mask))
            .collect();
        Ok(Self { default, networks })
    }

    fn is_of_the_household(&self, address: Ipv4Addr) -> bool {
        self.networks
            .iter()
            .any(|(network, mask)| u32::from(address) & mask == *network)
    }
}

/// The addresses of the interfaces in the kernel's routing table: each is a leaf (`|-- 192.0.2.10`) with a
/// line `/32 host LOCAL` under it.
fn own_ipv4(table: &str) -> Vec<Ipv4Addr> {
    let mut leaf: Option<Ipv4Addr> = None;
    let mut own = Vec::new();
    for line in table.lines().map(str::trim_start) {
        if let Some(address) = line.strip_prefix("|-- ") {
            leaf = address.trim_end().parse().ok();
        } else if line.starts_with("/32 host LOCAL") {
            own.extend(leaf);
        }
    }
    own
}

/// The addresses of the interfaces, with the name of each: each line has one in hexadecimal, the index of its interface, the length
/// of its prefix, its scope, its flags and the name of the interface.
fn own_ipv6(table: &str) -> io::Result<Vec<(IpAddr, String)>> {
    let read = |line: &str| {
        let mut columns = line.split_ascii_whitespace();
        let digits = columns.next().filter(|digits| digits.len() == 32)?;
        let address = u128::from_str_radix(digits, 16).ok()?;
        let flags = u32::from_str_radix(columns.nth(3)?, 16).ok()?;
        let interface = columns.next()?.to_owned();
        Some((IpAddr::from(Ipv6Addr::from(address)), flags, interface))
    };
    let mut own = Vec::new();
    for line in table.lines() {
        let (address, flags, interface) = read(line).ok_or(io::ErrorKind::InvalidData)?;
        if flags & TEMPORARY == 0 {
            own.push((address, interface));
        }
    }
    Ok(own)
}

#[cfg(test)]
pub(crate) mod tests;
