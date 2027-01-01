//! Where the Gateway listens, by what the kernel has open for it (Story 11.2).
//!
//! What was written and what systemd read are what somebody wants, and can be otherwise: a file of the operator adds an
//! address, and a unit that was read again without a restart shows an address that nothing listens on yet, while the
//! socket of before goes on. So whether Vilicus is private is said from here alone, by `vilicus status`, by
//! `vilicus instance listen` and by the alert that follows it; what cannot be looked at is not known.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use vilicus_core::host_cli::{Exposure, Listening, is_shared_address};
use vilicus_gateway::socket_units::{PORTS, SOCKETS, Setting};

use super::systemctl::{self, SocketState, UnitState};

/// How many of [`SOCKETS`] are no socket of an overlay network. Those that are come after them.
const OF_THE_HOST: usize = PORTS.len();

/// What the kernel has open for the Gateway.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Open {
    /// For whoever reaches the address, through any interface.
    pub(crate) to_all: Vec<SocketAddr>,
    /// Bound to the interface of an overlay network.
    pub(crate) on_overlay: Vec<SocketAddr>,
    /// It is in the unit of an overlay network, which does not run. The interface it was bound to may be gone, and the
    /// socket with it; or it was opened before for whoever reaches it.
    pub(crate) not_known: Vec<SocketAddr>,
}

impl Open {
    /// `open`, told apart by the socket units.
    pub(crate) fn told_apart(
        open: Vec<SocketAddr>,
        sockets: &[SocketState; SOCKETS.len()],
    ) -> Self {
        let mut told = Self::default();
        for address in open {
            // No two sockets have one address, whatever they are bound to.
            let of_overlay = sockets[OF_THE_HOST..]
                .iter()
                .find(|socket| socket.addresses.contains(&address));
            match of_overlay {
                Some(socket) if socket.state == UnitState::Runs && socket.is_bound => {
                    told.on_overlay.push(address);
                }
                Some(socket) if socket.is_bound && is_shared_address(address.ip()) => {
                    told.not_known.push(address);
                }
                _ => told.to_all.push(address),
            }
        }
        told
    }

    /// The addresses at which it is public, as the Core judges those that root names ([`Exposure::public`]).
    pub(crate) fn public(&self) -> Vec<IpAddr> {
        let exposure = Exposure {
            addresses: self.to_all.iter().map(SocketAddr::ip).collect(),
            overlay: None,
        };
        let mut public: Vec<IpAddr> = exposure.public().collect();
        public.sort_unstable();
        public.dedup();
        public
    }

    /// What the adults are told of it; `None` when that is not known.
    pub(crate) fn listening(&self) -> Option<Listening> {
        self.not_known.is_empty().then(|| Listening {
            is_public: !self.public().is_empty(),
            has_overlay: !self.on_overlay.is_empty(),
        })
    }

    /// Whether another device can reach one of these addresses, on a host that has `own`.
    pub(crate) fn is_reached_from_outside(&self, own: &[IpAddr]) -> bool {
        let is_reached = |address: &SocketAddr| {
            let address = address.ip();
            address.is_unspecified() || (!address.is_loopback() && own.contains(&address))
        };
        !self.on_overlay.is_empty() || self.to_all.iter().any(is_reached)
    }
}

/// What the kernel has open for the Gateway now, told apart by `sockets`.
pub(crate) fn look(sockets: &[SocketState; SOCKETS.len()]) -> io::Result<Open> {
    look_in(Path::new("/proc"), systemctl::gateway_process()?, sockets)
}

fn look_in(
    proc: &Path,
    gateway: Option<u32>,
    sockets: &[SocketState; SOCKETS.len()],
) -> io::Result<Open> {
    let mut table = listening_in(&fs::read_to_string(proc.join("self/net/tcp"))?)?;
    match fs::read_to_string(proc.join("self/net/tcp6")) {
        Ok(of_ipv6) => table.extend(listening_in(&of_ipv6)?),
        // A kernel without IPv6 has no such file.
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    // Without the Gateway, systemd listens in its place. It has the sockets of others too, which the ports tell apart.
    let held = held_by(proc, gateway.unwrap_or(1))?;
    let of_units = sockets.iter().flat_map(|socket| &socket.addresses);
    let ports: Vec<u16> = of_units.map(SocketAddr::port).chain(PORTS).collect();
    let is_its = |address: &SocketAddr| gateway.is_some() || ports.contains(&address.port());
    let open = table
        .into_iter()
        .filter(|(_, socket)| held.contains(socket));
    let mut open: Vec<SocketAddr> = open.map(|(address, _)| address).filter(is_its).collect();
    open.sort_unstable();
    open.dedup();
    if open.is_empty() && sockets.iter().any(|socket| socket.state == UnitState::Runs) {
        return Err(io::Error::other("no socket was found that a unit has open"));
    }
    Ok(Open::told_apart(open, sockets))
}

/// The numbers of the sockets that the process `number` has open.
fn held_by(proc: &Path, number: u32) -> io::Result<HashSet<u64>> {
    let mut held = HashSet::new();
    for file in fs::read_dir(proc.join(number.to_string()).join("fd"))? {
        let target = match fs::read_link(file?.path()) {
            Ok(target) => target,
            // It was closed meanwhile.
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let socket: Option<u64> = target.to_str().and_then(|target| {
            let number = target.strip_prefix("socket:[")?.strip_suffix(']')?;
            number.parse().ok()
        });
        held.extend(socket);
    }
    Ok(held)
}

/// `TCP_LISTEN`, as the table has it.
const LISTENS: &str = "0A";

/// Each socket of the kernel's `table` that listens: its address, and its number.
fn listening_in(table: &str) -> io::Result<Vec<(SocketAddr, u64)>> {
    let of_line = |line: &str| {
        let mut fields = line.split_ascii_whitespace();
        let address = fields.nth(1)?;
        if fields.nth(1)? != LISTENS {
            return Some(None);
        }
        Some(Some((address_in(address)?, fields.nth(5)?.parse().ok()?)))
    };
    let lines = table.lines().skip(1).map(of_line);
    let sockets: Option<Vec<_>> = lines.collect();
    let sockets = sockets.ok_or(io::ErrorKind::InvalidData)?;
    Ok(sockets.into_iter().flatten().collect())
}

/// An address of the table: each four bytes of it as the number they are in the memory of this machine, and the port.
fn address_in(text: &str) -> Option<SocketAddr> {
    let (address, port) = text.split_once(':')?;
    let word = |place: usize| {
        let word = u32::from_str_radix(address.get(place * 8..place * 8 + 8)?, 16).ok()?;
        Some(word.to_ne_bytes())
    };
    let address = match address.len() {
        8 => IpAddr::from(Ipv4Addr::from(word(0)?)),
        32 => {
            let words = [word(0)?, word(1)?, word(2)?, word(3)?];
            let bytes: [u8; 16] = words.concat().try_into().ok()?;
            IpAddr::from(Ipv6Addr::from(bytes)).to_canonical()
        }
        _ => return None,
    };
    Some(SocketAddr::new(
        address,
        u16::from_str_radix(port, 16).ok()?,
    ))
}

/// The files that say where `sockets` listen or whom they let in, and that are neither of the package nor written by
/// Vilicus: `vilicus instance listen` does not know what they open. Those in the place of its own files it looks for
/// itself.
pub(crate) fn files_of_others(sockets: &[SocketState]) -> io::Result<Vec<PathBuf>> {
    let mut others = Vec::new();
    for file in sockets.iter().flat_map(|socket| &socket.files) {
        // The package has no drop-in: one there is of another package.
        let is_of_package = file.parent() == Some(Path::new("/usr/lib/systemd/system"));
        let is_known = is_of_package || Setting::has_place_for(file);
        if !is_known && !others.contains(file) && says_where(&fs::read_to_string(file)?) {
            others.push(file.clone());
        }
    }
    Ok(others)
}

/// Whether the unit `text` has a line of those by which a socket listens or lets somebody in.
fn says_where(text: &str) -> bool {
    let mut keys = text.lines().filter_map(|line| line.split_once('='));
    keys.any(|(key, _)| {
        let key = key.trim();
        key.starts_with("Listen")
            || ["IPAddressAllow", "IPAddressDeny", "BindToDevice"].contains(&key)
    })
}

#[cfg(test)]
#[path = "open_sockets_tests.rs"]
mod tests;
