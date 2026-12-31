//! What the socket units of the Gateway listen on (PRD FR-6, D137; spine AD-22).
//!
//! The package ships them on loopback alone, since it cannot know the addresses of the host. A unit of root
//! runs `vilicus gateway-addresses` before they start, which gives each a drop-in with every private address
//! the host has: the kernel then refuses a connection to any other one, whatever the Gateway does.
//!
//! The drop-in is under `/run`, so that it is made anew at each boot. An operator who wants something else
//! has a file of the same name under `/etc/systemd/system`, which systemd takes in its place (systemd.unit(5)): that is
//! where `vilicus instance listen` writes the exposure of the instance ([`Setting`], Story 11.2).

use std::fmt::Write as _;
use std::fs::{self, File, Permissions};
use std::io::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use vilicus_proto::client::CONTENT_PORT;
use vilicus_proto::exposure::{Exposure, OverlayAddress};
use vilicus_proto::gateway::MAX_SETUP_ADDRESSES;
use vilicus_types::is_private_address;

use crate::address::KernelTables;
use crate::host::HTTPS_PORT;
use crate::listener::Kind;
use crate::log;

/// Where systemd reads units that last until the next boot.
const RUNTIME_UNITS: &str = "/run/systemd/system";

/// The name of the drop-in, which one under `/etc` takes the place of.
const DROP_IN: &str = "addresses.conf";

/// The socket of the setup of a new instance.
pub const SETUP_SOCKET: &str = "vilicus-gateway-setup.socket";

/// A socket unit that listens on the private addresses of the host.
struct PrivateSocket {
    unit: &'static str,
    port: u16,
}

/// Those of the package. `[ASSUMPTION]` for the port of the setup listener, which no document fixes.
const PRIVATE_SOCKETS: [PrivateSocket; 3] = [
    PrivateSocket {
        unit: "vilicus-gateway.socket",
        port: HTTPS_PORT,
    },
    PrivateSocket {
        unit: CONTENT_SOCKET,
        port: CONTENT_PORT,
    },
    PrivateSocket {
        unit: SETUP_SOCKET,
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
        make_directory(&directory)?;
        write_unit(
            &directory.join(DROP_IN),
            &drop_in(GENERATED, socket.port, addresses),
        )?;
    }
    Ok(())
}

/// Makes `directory`, for files that systemd reads, and none above it: where that is missing, systemd does not run.
fn make_directory(directory: &Path) -> io::Result<()> {
    match fs::create_dir(directory) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
        _ => {}
    }
    // Whatever the mask of this process: systemd is not alone in reading units.
    fs::set_permissions(directory, Permissions::from_mode(0o755))
}

/// Has `file` hold `text`, or what it held before, whenever the host stops.
fn write_unit(file: &Path, text: &str) -> io::Result<()> {
    // systemd takes no file of another ending.
    let mut new = file.as_os_str().to_owned();
    new.push(".new");
    let mut written = File::create(&new)?;
    written.write_all(text.as_bytes())?;
    written.set_permissions(Permissions::from_mode(0o644))?;
    written.sync_all()?;
    fs::rename(&new, file)?;
    let directory = file.parent().ok_or(io::ErrorKind::InvalidInput)?;
    keep_names(directory)
}

/// Has the names of the files in `directory` outlive a power cut, as `fsync` of a file does not (fsync(2)).
fn keep_names(directory: &Path) -> io::Result<()> {
    File::open(directory)?.sync_all()
}

/// What the generated drop-ins begin with.
const GENERATED: &str = "\
# The private addresses this host had as vilicus.target started. Made again at each start: to say others, use
# `vilicus instance listen`, which puts a file of this name in the same directory under /etc/systemd/system.";

/// A drop-in, with the comment `about`, that has a socket unit listen on `port` of `addresses`, and nowhere else.
fn drop_in(about: &str, port: u16, addresses: &[IpAddr]) -> String {
    let mut text = format!("{about}\n[Socket]\nListenStream=\n");
    for address in addresses {
        // Writing to a string cannot fail.
        let _ = writeln!(text, "ListenStream={}", SocketAddr::new(*address, port));
    }
    // An address that is not ready yet, or that left meanwhile, does not keep the others from being served.
    text.push_str("FreeBind=yes\n");
    text
}

/// Where root keeps units, which take the place of those of the package and of `/run`.
pub const ROOT_UNITS: &str = "/etc/systemd/system";

/// The first line of each file of [`Setting`]: one without it is somebody else's, and stays as it is. The purge of the
/// package goes by it too.
const MARK: &str = "# Written by `vilicus instance listen`, which replaces it. Do not change it.";

/// The socket of the client on an overlay network, without which nobody is served there.
pub const OVERLAY_SOCKET: &str = "vilicus-gateway-overlay.socket";

/// The socket units of an overlay network.
const OVERLAY_SOCKETS: [&str; 2] = [OVERLAY_SOCKET, "vilicus-gateway-overlay-content.socket"];

/// What has the Gateway start with them.
const OVERLAY_WANTED: &str = "vilicus-gateway.service.d/overlay.conf";

/// The unit without whose socket there is no Gateway, and its own.
const NEEDED: [&str; 2] = ["vilicus-gateway.socket", "vilicus-gateway.service"];

/// Where the Gateway listens as root said it (Story 11.2): the files that say so, each with its text, or `None` where
/// there is none. Without any of them the Gateway listens as it does before root said anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setting(Vec<(String, Option<String>)>);

/// A file with a place in a [`Setting`] that `vilicus instance listen` did not write.
#[derive(Debug)]
pub enum Unread {
    /// These are somebody else's.
    Others(Vec<PathBuf>),
    /// It cannot be read.
    Io(io::Error),
}

impl From<io::Error> for Unread {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl Setting {
    /// The one that has the Gateway listen as `exposure` says.
    pub fn of(exposure: &Exposure) -> Self {
        let addresses = &exposure.addresses;
        let is_public = exposure.public().next().is_some();
        let is_everywhere = addresses.iter().any(IpAddr::is_unspecified);
        // The setup is for the household alone, and has a certificate for private addresses alone (FR-4).
        let mut of_setup: Vec<IpAddr> = addresses.clone();
        of_setup.retain(|address| is_private_address(*address));
        if of_setup.is_empty() {
            of_setup.push(Ipv4Addr::LOCALHOST.into());
        }
        let of_sockets = PRIVATE_SOCKETS.iter().map(|socket| {
            let is_of_setup = socket.unit == SETUP_SOCKET;
            // Every address of the host has the private ones in it, which are those of the generated file.
            let is_as_generated = addresses.is_empty() || (is_of_setup && is_everywhere);
            let text = (!is_as_generated).then(|| {
                let (addresses, is_public) = match is_of_setup {
                    true => (&of_setup, false),
                    false => (addresses, is_public),
                };
                let listens = drop_in(MARK, socket.port, addresses);
                listens + if is_public { TO_ANYBODY } else { "" }
            });
            (format!("{}.d/{DROP_IN}", socket.unit), text)
        });
        let overlay = exposure.overlay.as_ref();
        let kinds = [
            (Kind::Overlay, "", HTTPS_PORT),
            (Kind::OverlayContent, " for external content", CONTENT_PORT),
        ];
        let of_overlay = OVERLAY_SOCKETS
            .iter()
            .zip(kinds)
            .map(|(unit, (kind, what_for, port))| {
                let text = overlay.map(|overlay| overlay_unit(kind, what_for, port, overlay));
                ((*unit).to_owned(), text)
            });
        let wanted = overlay.map(|_| {
            let sockets = OVERLAY_SOCKETS.join(" ");
            format!("{MARK}\n[Unit]\nWants={sockets}\nAfter={sockets}\n")
        });
        let files = of_sockets.chain(of_overlay);
        Self(files.chain([(OVERLAY_WANTED.to_owned(), wanted)]).collect())
    }

    /// The one that `units` has. A file that is not one of ours refuses it, whatever it says: it may be the way of a
    /// reverse proxy.
    pub fn read(units: &Path) -> Result<Self, Unread> {
        let mut files = Vec::new();
        let mut others = Vec::new();
        for path in Self::paths() {
            let file = units.join(&path);
            let text = match fs::symlink_metadata(&file) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
                // A link is one to nothing, for a unit that is masked, or to a file of somebody.
                Ok(found) if !found.is_file() => {
                    others.push(file);
                    continue;
                }
                Ok(_) => Some(String::from_utf8_lossy(&fs::read(&file)?).into_owned()),
            };
            if text
                .as_ref()
                .is_some_and(|text| text.lines().next() != Some(MARK))
            {
                others.push(file);
                continue;
            }
            files.push((path, text));
        }
        if others.is_empty() {
            Ok(Self(files))
        } else {
            Err(Unread::Others(others))
        }
    }

    /// Whether `file` is one that Vilicus writes for a socket: of any setting, or generated.
    pub fn has_place_for(file: &Path) -> bool {
        let is_generated = |socket: &PrivateSocket| {
            file == Path::new(RUNTIME_UNITS).join(format!("{}.d/{DROP_IN}", socket.unit))
        };
        Self::paths().any(|path| file == Path::new(ROOT_UNITS).join(path))
            || PRIVATE_SOCKETS.iter().any(is_generated)
    }

    /// The files of any setting, below the directory of the units.
    fn paths() -> impl Iterator<Item = String> {
        let nothing = Exposure {
            addresses: Vec::new(),
            overlay: None,
        };
        Self::of(&nothing).0.into_iter().map(|(path, _)| path)
    }

    /// Has `units` hold this one and nothing of another. systemd reads it at its next reload. After an error a part of
    /// the files may be there.
    pub fn put(&self, units: &Path) -> io::Result<()> {
        for (path, text) in &self.0 {
            let file = units.join(path);
            let directory = file.parent().filter(|directory| *directory != units);
            match text {
                Some(text) => {
                    if let Some(directory) = directory {
                        make_directory(directory)?;
                        keep_names(units)?;
                    }
                    // One that has it already stays: a setting is put back where nothing can be written too, as long as
                    // nothing of it went.
                    if !matches!(fs::read(&file), Ok(there) if there == text.as_bytes()) {
                        write_unit(&file, text)?;
                    }
                }
                None => match fs::remove_file(&file) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                    Ok(()) => {
                        // It stays while it has a file of somebody.
                        let is_gone = directory.is_some_and(|one| fs::remove_dir(one).is_ok());
                        keep_names(directory.filter(|_| !is_gone).unwrap_or(units))?;
                    }
                },
            }
        }
        Ok(())
    }

    /// The units that have to run for it to hold.
    pub fn needed(&self) -> Vec<&'static str> {
        let overlay = self.overlay_sockets().iter().copied();
        // The Gateway goes on without a port for external content, on an overlay network too.
        NEEDED.into_iter().chain(overlay.take(1)).collect()
    }

    /// All the units that are to be started again for it, in one order to systemd: a socket does not start while the
    /// Gateway runs.
    pub fn started_again(&self) -> Vec<&'static str> {
        let sockets = PRIVATE_SOCKETS.iter().map(|socket| socket.unit);
        let overlay = self.overlay_sockets().iter().copied();
        sockets
            .chain(overlay)
            .chain(["vilicus-gateway.service"])
            .collect()
    }

    /// Its sockets on an overlay network, if it has any.
    pub fn overlay_sockets(&self) -> &'static [&'static str] {
        let is_there = |(path, text): &(String, Option<String>)| {
            text.is_some() && OVERLAY_SOCKETS.contains(&path.as_str())
        };
        if self.0.iter().any(is_there) {
            &OVERLAY_SOCKETS
        } else {
            &[]
        }
    }
}

/// The ports of the sockets of the package: the client, external content and the setup.
pub const PORTS: [u16; 3] = [
    PRIVATE_SOCKETS[0].port,
    PRIVATE_SOCKETS[1].port,
    PRIVATE_SOCKETS[2].port,
];

/// Every socket unit of the Gateway: that of the client, of external content and of the setup, and the first two again on
/// an overlay network.
pub const SOCKETS: [&str; 5] = [
    PRIVATE_SOCKETS[0].unit,
    PRIVATE_SOCKETS[1].unit,
    PRIVATE_SOCKETS[2].unit,
    OVERLAY_SOCKETS[0],
    OVERLAY_SOCKETS[1],
];

/// The socket for external content, without which the client is served all the same.
pub const CONTENT_SOCKET: &str = "vilicus-gateway-content.socket";

/// The rules of the package let private addresses in alone. The Gateway still refuses the others until the instance has
/// its administrator (FR-4).
const TO_ANYBODY: &str = "\
# Root acknowledged that an address of these is public.
IPAddressDeny=
IPAddressAllow=
";

/// The addresses that this host has now, the temporary ones of IPv6 left out.
pub fn own_addresses() -> io::Result<Vec<IpAddr>> {
    KernelTables::of_host().addresses()
}

/// The socket unit of `kind` on `overlay`, an overlay network such as Tailscale's (D137). It is bound to that interface,
/// so the kernel hands it nothing that came through another one: the shared address space is that of some providers as
/// well. systemd stops it when the interface goes; the Gateway waits no longer than this for one that is not there.
fn overlay_unit(kind: Kind, what_for: &str, port: u16, overlay: &OverlayAddress) -> String {
    let (name, interface) = (kind.name(), overlay.interface());
    let listen = SocketAddr::new(overlay.address(), port);
    format!(
        "\
{MARK}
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
JobTimeoutSec=30

[Socket]
Service=vilicus-gateway.service
FileDescriptorName={name}
ListenStream={listen}
BindToDevice={interface}
FreeBind=yes
IPAddressDeny=any
IPAddressAllow=100.64.0.0/10 fc00::/7 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16
"
    )
}

#[cfg(test)]
mod tests;
