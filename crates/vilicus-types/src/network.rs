//! Which addresses are private to the household (PRD FR-4, FR-6; D137).
//!
//! This is the one list of them: the Gateway listens on those of the host and serves peers by it, and the Core
//! makes the temporary certificate for no other. The address rules of the Gateway's socket units say the same
//! to the kernel, and a test of the Gateway holds them to it.

use core::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// An address and how many of its bits count.
pub type AddressPrefix = (IpAddr, u8);

const fn v4(a: u8, b: u8, len: u8) -> AddressPrefix {
    (IpAddr::V4(Ipv4Addr::new(a, b, 0, 0)), len)
}

const fn v6(first: u16, last: u16, len: u8) -> AddressPrefix {
    (
        IpAddr::V6(Ipv6Addr::new(first, 0, 0, 0, 0, 0, 0, last)),
        len,
    )
}

/// The private addresses: loopback, RFC 1918, unique local and link-local ones.
pub const PRIVATE_ADDRESSES: &[AddressPrefix] = &[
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
pub const SHARED_ADDRESSES: AddressPrefix = v4(100, 64, 10);

/// Whether `address` falls in `prefix`. An IPv4 address that came through an IPv6 socket counts as itself.
pub fn is_in_prefix(address: IpAddr, (network, len): AddressPrefix) -> bool {
    match (address.to_canonical(), network) {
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

/// Whether `address` is one of [`PRIVATE_ADDRESSES`].
pub fn is_private_address(address: IpAddr) -> bool {
    PRIVATE_ADDRESSES
        .iter()
        .any(|prefix| is_in_prefix(address, *prefix))
}

/// Whether `address` is one of [`SHARED_ADDRESSES`].
pub fn is_shared_address(address: IpAddr) -> bool {
    is_in_prefix(address, SHARED_ADDRESSES)
}

/// Longest name of an interface (`IFNAMSIZ`, less the byte that ends it).
const MAX_INTERFACE_LEN: usize = 15;

/// The name of a network interface of a host, as Linux writes it.
///
/// It is narrower than what the kernel takes, which lets a name have a `%` or a quote that systemd reads in its own
/// way.
///
/// ```
/// use vilicus_types::InterfaceName;
///
/// assert_eq!(InterfaceName::new("tailscale0").unwrap().as_str(), "tailscale0");
/// assert!(InterfaceName::new("eth0\nListenStream=80").is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceName(String);

impl InterfaceName {
    /// The name `text` is, if it is one. A number, `all` and `default` are none: the kernel may have such an interface, and
    /// systemd passes over them in a unit, whose socket is then bound to no interface.
    pub fn new(text: &str) -> Option<Self> {
        let is_named = |byte: u8| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte);
        let is_name = !text.is_empty()
            && text.len() <= MAX_INTERFACE_LEN
            && text.bytes().all(is_named)
            && ![".", "..", "all", "default"].contains(&text)
            && !text.bytes().all(|byte| byte.is_ascii_digit());
        is_name.then(|| Self(text.to_owned()))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for InterfaceName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests;
