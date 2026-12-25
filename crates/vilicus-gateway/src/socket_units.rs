//! What the socket units of the Gateway listen on (PRD FR-6, D137; spine AD-22).
//!
//! The package ships them on loopback alone, since it cannot know the addresses of the host. A unit of root
//! runs `vilicus gateway-addresses` before they start, which gives each a drop-in with every private address
//! the host has: the kernel then refuses a connection to any other one, whatever the Gateway does.
//!
//! The drop-in is under `/run`, so that it is made anew at each boot. An operator who wants something else
//! puts a file of the same name under `/etc/systemd/system`, which systemd takes in its place
//! (systemd.unit(5)): that is where the exposure of the instance is written (Story 11.2).

use std::fmt::Write as _;
use std::fs::{self, Permissions};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::ExitCode;

use vilicus_proto::client::CONTENT_PORT;
use vilicus_proto::gateway::MAX_SETUP_ADDRESSES;
use vilicus_types::{is_private_address, is_shared_address};

use crate::address::KernelTables;
use crate::listener::Kind;
use crate::log;

/// Where systemd reads units that last until the next boot.
const RUNTIME_UNITS: &str = "/run/systemd/system";

/// The name of the drop-in, which one under `/etc` takes the place of.
const DROP_IN: &str = "addresses.conf";

/// A socket unit that listens on the private addresses of the host.
struct PrivateSocket {
    unit: &'static str,
    port: u16,
}

/// Those of the package. `[ASSUMPTION]` for the port of the setup listener, which no document fixes.
const PRIVATE_SOCKETS: [PrivateSocket; 3] = [
    PrivateSocket {
        unit: "vilicus-gateway.socket",
        port: 443,
    },
    PrivateSocket {
        unit: "vilicus-gateway-content.socket",
        port: CONTENT_PORT,
    },
    PrivateSocket {
        unit: "vilicus-gateway-setup.socket",
        port: 8444,
    },
];

/// Runs `vilicus gateway-addresses`, for its unit alone.
pub fn run() -> ExitCode {
    match write_private_addresses(Path::new(RUNTIME_UNITS), &KernelTables::of_host()) {
        Ok(addresses) => {
            log::line(format_args!(
                "its sockets are to listen on {}",
                listed(&addresses)
            ));
            ExitCode::SUCCESS
        }
        Err(error) => {
            log::line(format_args!(
                "its sockets keep the addresses they had: {RUNTIME_UNITS}: {error}"
            ));
            ExitCode::FAILURE
        }
    }
}

fn listed(addresses: &[IpAddr]) -> String {
    let addresses: Vec<String> = addresses.iter().map(IpAddr::to_string).collect();
    addresses.join(", ")
}

/// Writes in `units` the drop-ins that have the sockets of the Gateway listen on the private addresses this
/// host has now, by its `tables`, and gives those addresses. systemd reads them at its next reload. Of more
/// than [`MAX_SETUP_ADDRESSES`], those that matter least are left out, and told.
fn write_private_addresses(units: &Path, tables: &KernelTables) -> io::Result<Vec<IpAddr>> {
    let mut addresses = tables.private_addresses()?;
    let left_out = addresses.split_off(addresses.len().min(MAX_SETUP_ADDRESSES));
    if !left_out.is_empty() {
        log::line(format_args!(
            "this host has more private addresses than the Gateway serves, {MAX_SETUP_ADDRESSES}. It is not \
             reached at the other {}: {}",
            left_out.len(),
            listed(&left_out)
        ));
    }
    write(units, &addresses)?;
    Ok(addresses)
}

fn write(units: &Path, addresses: &[IpAddr]) -> io::Result<()> {
    for socket in &PRIVATE_SOCKETS {
        let directory = units.join(format!("{}.d", socket.unit));
        // Not `units` itself: where it is missing, systemd does not run.
        match fs::create_dir(&directory) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
            _ => {}
        }
        // Whatever the mask of this process: systemd is not alone in reading units.
        fs::set_permissions(&directory, Permissions::from_mode(0o755))?;
        // systemd takes no file of another ending.
        let new = directory.join(format!("{DROP_IN}.new"));
        fs::write(&new, drop_in(socket.port, addresses))?;
        fs::set_permissions(&new, Permissions::from_mode(0o644))?;
        fs::rename(&new, directory.join(DROP_IN))?;
    }
    Ok(())
}

/// A drop-in that has a socket unit listen on `port` of `addresses`, and nowhere else.
fn drop_in(port: u16, addresses: &[IpAddr]) -> String {
    let mut text = String::from(
        "# The private addresses this host had as vilicus.target started. Made again at each start: to say others,\n\
         # put a file of this name in the same directory under /etc/systemd/system.\n\
         [Socket]\n\
         ListenStream=\n",
    );
    for address in addresses {
        // Writing to a string cannot fail.
        let _ = writeln!(text, "ListenStream={}", SocketAddr::new(*address, port));
    }
    // An address that is not ready yet, or that left meanwhile, does not keep the others from being served.
    text.push_str("FreeBind=yes\n");
    text
}

/// Why no socket unit is made for an overlay network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayError {
    /// The text is not the name of an interface.
    Interface,
    /// The address is neither in the shared address space nor a private one.
    Address,
}

/// Longest name of an interface (`IFNAMSIZ`, less the byte that ends it).
const MAX_INTERFACE_LEN: usize = 15;

/// A socket unit: its name, and what it holds.
pub type NamedUnit = (&'static str, String);

/// The socket units that serve the client and external content on `address`, the one this host has on `interface`, an overlay network such as
/// Tailscale's (D137). It is bound to that interface, so the kernel hands it nothing that came through another
/// one: the shared address space is that of some providers as well. They go to `/etc/systemd/system`, and the
/// operator names the interface (Story 11.2).
pub fn overlay_units(interface: &str, address: IpAddr) -> Result<[NamedUnit; 2], OverlayError> {
    // Narrower than the kernel, which lets a name have a `%` or a quote that systemd reads in its own way.
    let is_named = |byte: u8| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte);
    let is_name = !interface.is_empty()
        && interface.len() <= MAX_INTERFACE_LEN
        && interface.bytes().all(is_named)
        && ![".", ".."].contains(&interface);
    if !is_name {
        return Err(OverlayError::Interface);
    }
    if !is_shared_address(address) && !is_private_address(address) {
        return Err(OverlayError::Address);
    }
    Ok([
        (
            "vilicus-gateway-overlay.socket",
            overlay_unit(Kind::Overlay, "", interface, SocketAddr::new(address, 443)),
        ),
        (
            "vilicus-gateway-overlay-content.socket",
            overlay_unit(
                Kind::OverlayContent,
                " for external content",
                interface,
                SocketAddr::new(address, CONTENT_PORT),
            ),
        ),
    ])
}

fn overlay_unit(kind: Kind, what_for: &str, interface: &str, listen: SocketAddr) -> String {
    let name = kind.name();
    format!(
        "\
# The address of this host in an overlay network, for the clients that come through its interface alone.
[Unit]
Description=Vilicus Gateway socket on an overlay network{what_for}
DefaultDependencies=no
Requires=sysinit.target
After=sysinit.target vilicus.target
Conflicts=shutdown.target
Before=shutdown.target
PartOf=vilicus.target
StartLimitIntervalSec=0

[Socket]
Service=vilicus-gateway.service
FileDescriptorName={name}
ListenStream={listen}
BindToDevice={interface}
FreeBind=yes
IPAddressDeny=any
IPAddressAllow=100.64.0.0/10 fc00::/7 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16

[Install]
WantedBy=vilicus.target
"
    )
}

#[cfg(test)]
mod tests;
