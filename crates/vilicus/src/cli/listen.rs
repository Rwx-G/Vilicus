//! `vilicus instance listen` (PRD FR-6, D101, D137; Story 11.2): where the Gateway listens. No route of the web changes
//! it, so that a Gateway that was taken over cannot.
//!
//! The setting is a few files of root that systemd reads ([`Setting`]). In this order:
//!
//! 1. what was asked is made out, and whether the host can do it: nothing is written over that somebody else wrote;
//! 2. the Core decides whether it may, records it and tells every adult;
//! 3. the files are written, and the Gateway and its sockets are started again. The Core runs on, and the members stay
//!    unlocked;
//! 4. if the Gateway does not serve then, the files from before are put back, and the Core records that and tells it.
//!
//! So a command that is killed on its way leaves a change that was told and did not hold, and never one that nobody was
//! told of.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::File;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use vilicus_core::host_cli::{
    AdminReply, AdminRequest, Exposure, InterfaceName, MAX_SETUP_ADDRESSES, NotListening,
    OverlayAddress, Server, is_shared_address,
};
use vilicus_gateway::socket_units::{CONTENT_SOCKET, ROOT_UNITS, Setting, Unread, own_addresses};

use super::HostCommand;
use super::host::{Failure, Host, is_root, only_one};
use super::systemctl::{self, UnitState};

pub(crate) const LISTEN: HostCommand = HostCommand {
    noun: "instance",
    verb: Some("listen"),
    summary: "have Vilicus listen on these addresses alone, or on every private one of this host; and on one overlay \
              network,\n      such as Tailscale, by the name of its interface. Every adult is told",
    run: listen,
};

/// What stands after its name.
pub(crate) const WORDS: &str =
    "(<address>... | --private-addresses) [<interface>] [--acknowledge-public-exposure]";

const PRIVATE: &str = "--private-addresses";
const ACKNOWLEDGED: &str = "--acknowledge-public-exposure";

/// What the operator typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Asked {
    /// Each once, in the order they were typed; none for every private address of the host.
    addresses: Vec<IpAddr>,
    /// An interface, with its address when that was typed too: `<address>%<interface>`.
    interfaces: Vec<(InterfaceName, Option<IpAddr>)>,
    is_acknowledged: bool,
}

impl Asked {
    /// What `words` ask for; `None` when they are not of the form of [`WORDS`]. An interface alone leaves the addresses to
    /// be every private one of the host.
    pub(crate) fn read(words: &[OsString]) -> Option<Self> {
        let mut asked = Self {
            addresses: Vec::new(),
            interfaces: Vec::new(),
            is_acknowledged: false,
        };
        let mut is_private = false;
        for word in words {
            let word = word.to_str()?;
            match word {
                PRIVATE => is_private = true,
                ACKNOWLEDGED => asked.is_acknowledged = true,
                _ if word.starts_with('-') => return None,
                _ => {
                    if let Ok(address) = word.parse::<IpAddr>() {
                        let address = address.to_canonical();
                        if !asked.addresses.contains(&address) {
                            asked.addresses.push(address);
                        }
                        continue;
                    }
                    let (address, name) = match word.split_once('%') {
                        Some((address, name)) => (Some(address.parse().ok()?), name),
                        None => (None, word),
                    };
                    asked.interfaces.push((InterfaceName::new(name)?, address));
                }
            }
        }
        let says_where = is_private || !asked.addresses.is_empty() || !asked.interfaces.is_empty();
        let is_one_way = !is_private || asked.addresses.is_empty();
        (says_where && is_one_way).then_some(asked)
    }
}

/// The socket units of this host, as this command sees them.
pub(crate) trait Sockets {
    /// Has no other process change them beside this one, until this one ends however it does. Root alone may.
    fn hold(&mut self) -> Result<(), Failure>;

    /// The addresses that the host has now.
    fn own_addresses(&mut self) -> io::Result<Vec<IpAddr>>;

    /// Whether the host has this interface now.
    fn has_interface(&mut self, name: &InterfaceName) -> bool;

    /// The files in the place of the setting that this command did not write.
    fn of_others(&mut self) -> io::Result<Vec<PathBuf>>;

    /// Has the Gateway listen as `exposure` says, or as before when that does not hold.
    fn change(&mut self, exposure: &Exposure) -> Changed;
}

/// What became of a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Changed {
    /// It holds.
    Holds {
        /// The port for external content is not open.
        is_content_closed: bool,
    },
    /// The setting from before is in its place again.
    PutBack {
        /// The Gateway serves with it.
        serves: bool,
    },
    /// So it is in part, or not at all.
    InDoubt,
}

fn listen(host: &mut dyn Host) -> Result<(), Failure> {
    // Read once already, when the command was found.
    let asked =
        Asked::read(host.words()).ok_or(Failure::Nothing("nothing was said to listen on."))?;
    let sockets = host.sockets()?;
    sockets.hold()?;
    let exposure = match exposure(sockets, &asked) {
        Ok(exposure) => exposure,
        Err(why) => return Err(not_listening(host, NotListening::Refused, &why)),
    };
    let missing = missing(sockets, &exposure);
    let request = AdminRequest::Listen {
        exposure: exposure.clone(),
        is_acknowledged: asked.is_acknowledged,
    };
    if host.ask(request)? != AdminReply::MayListen {
        return Err(Failure::OtherAnswer(Server::Core));
    }
    match host.sockets()?.change(&exposure) {
        Changed::Holds { is_content_closed } => {
            let told = told(&exposure, &missing, is_content_closed);
            host.say(&told).map_err(|failure| match failure {
                Failure::Output(error) => {
                    Failure::OutputAfter("Vilicus listens as you said", error)
                }
                other => other,
            })
        }
        Changed::PutBack { serves } => {
            let now = if serves {
                "It listens where it did before."
            } else {
                "The setting is the one from before again, but the Gateway does not run with it either: `systemctl status \
                 vilicus-gateway` says why."
            };
            let why = format!(
                "Vilicus could not serve there: the lines of systemd above and `journalctl -u vilicus-gateway` say why. \
                 Another program may have a port at one of these addresses. {now} Every adult is told that the change did \
                 not hold."
            );
            Err(not_listening(host, NotListening::PutBack, &why))
        }
        Changed::InDoubt => {
            let why = format!(
                "Vilicus could not serve there, and the setting from before could not be put back. WHERE IT LISTENS NOW IS \
                 NOT KNOWN: `sudo vilicus status` shows it. See what is wrong with {ROOT_UNITS}, such as a full disk, and \
                 run the command again."
            );
            Err(not_listening(host, NotListening::InDoubt, &why))
        }
    }
}

/// Has the Core record that the Gateway does not listen as was asked, and gives `why` for the operator.
fn not_listening(host: &mut dyn Host, how: NotListening, why: &str) -> Failure {
    let unkept = match host.ask(AdminRequest::NotListening(how)) {
        Ok(AdminReply::NotListeningKept) => String::new(),
        Ok(_) => format!("\n{UNKEPT} {}", Failure::OtherAnswer(Server::Core)),
        Err(failure) => format!("\n{UNKEPT} {failure}"),
    };
    Failure::NotListening(format!("{why}{unkept}"))
}

const UNKEPT: &str = "The Core did not record that:";

/// What the Gateway is to listen on, or why this host cannot have it so. Whether it may is the Core's to say.
fn exposure(sockets: &mut dyn Sockets, asked: &Asked) -> Result<Exposure, String> {
    let nothing = "Nothing was changed.";
    let addresses = &asked.addresses;
    if addresses.len() > MAX_SETUP_ADDRESSES {
        return Err(format!(
            "that is more than the {MAX_SETUP_ADDRESSES} addresses that Vilicus listens on. {nothing}"
        ));
    }
    let is_of_nobody = |address: &IpAddr| {
        address.is_multicast() || matches!(address, IpAddr::V4(address) if address.is_broadcast())
    };
    if let Some(address) = addresses.iter().find(|address| is_of_nobody(address)) {
        return Err(format!("{address} is no address of one host. {nothing}"));
    }
    let is_link_local =
        |address: &IpAddr| matches!(address, IpAddr::V6(one) if one.is_unicast_link_local());
    if let Some(address) = addresses.iter().find(|address| is_link_local(address)) {
        return Err(format!(
            "{address} is a link-local address of IPv6, which means nothing without an interface: no browser reaches the \
             instance there. Name another address of this host. {nothing}"
        ));
    }
    if let Some(all) = addresses.iter().find(|address| address.is_unspecified())
        && (addresses.len() > 1 || !asked.interfaces.is_empty())
    {
        return Err(format!(
            "{all} stands for every address of this host, so that no other one and no interface goes with it. {nothing}"
        ));
    }
    let overlay = match &asked.interfaces[..] {
        [] => None,
        [(name, address)] => Some(overlay(sockets, name, *address)?),
        _ => {
            return Err(format!(
                "Vilicus listens on one overlay network at most, and each word that is no address is read as the name of \
                 an interface. {nothing}"
            ));
        }
    };
    let exposure = Exposure {
        addresses: addresses.clone(),
        overlay,
    };
    let others = sockets.of_others();
    let others =
        others.map_err(|error| format!("{ROOT_UNITS} could not be read: {error}. {nothing}"))?;
    if !others.is_empty() {
        let others = others.iter().map(|file| format!("\n  {}", file.display()));
        return Err(format!(
            "somebody else wrote where Vilicus listens, for a reverse proxy it may be:{}\nThis command does not write over \
             it. Move that away first if Vilicus is to listen as you say here. {nothing}",
            others.collect::<String>()
        ));
    }
    Ok(exposure)
}

/// The address of this host on the overlay network whose interface is `name`: the one that was typed with it, or the only
/// one of the shared address space that the host has. The kernel's tables do not say which interface has an IPv4 address;
/// the socket is bound to the interface, so that the wrong one serves nobody.
fn overlay(
    sockets: &mut dyn Sockets,
    name: &InterfaceName,
    address: Option<IpAddr>,
) -> Result<OverlayAddress, String> {
    let nothing = "Nothing was changed.";
    if !sockets.has_interface(name) {
        return Err(format!(
            "one of the words is no address, and this host has no interface of that name: `ip address` shows them. Is the \
             overlay network up? {nothing}"
        ));
    }
    let own = sockets.own_addresses();
    let own = own.map_err(|error| {
        format!("the addresses of this host could not be read: {error}. {nothing}")
    })?;
    let shared = own
        .into_iter()
        .filter(|address| is_shared_address(*address));
    let shared: Vec<IpAddr> = shared
        .filter(|own| address.is_none_or(|one| one == *own))
        .collect();
    match (&shared[..], address) {
        ([one], _) => {
            Ok(OverlayAddress::new(name.clone(), *one).expect("of the shared address space"))
        }
        ([], Some(_)) => Err(format!(
            "what stands before the % is no address in 100.64.0.0/10 that this host has. {nothing}"
        )),
        ([], None) => Err(format!(
            "this host has no address in 100.64.0.0/10, which overlay networks such as Tailscale give. One with another \
             private address needs no word of yours: name that address. {nothing}"
        )),
        (several, _) => {
            let several = several.iter().map(|one| format!(" {one}%{name}"));
            Err(format!(
                "this host has several addresses in 100.64.0.0/10. `ip address show {name}` says which one {name} has: \
                 name it with one of{}. {nothing}",
                several.collect::<String>()
            ))
        }
    }
}

/// The addresses of `exposure` that the host has not now.
fn missing(sockets: &mut dyn Sockets, exposure: &Exposure) -> Vec<IpAddr> {
    let Ok(own) = sockets.own_addresses() else {
        return Vec::new();
    };
    let named = exposure.addresses.iter().copied();
    let is_missing = |address: &IpAddr| {
        // The whole of 127.0.0.0/8 is the host's.
        !address.is_unspecified() && !address.is_loopback() && !own.contains(address)
    };
    named.filter(is_missing).collect()
}

fn listed(addresses: impl IntoIterator<Item = IpAddr>) -> String {
    let addresses: Vec<String> = addresses.into_iter().map(|one| one.to_string()).collect();
    addresses.join(", ")
}

/// What the operator is told of a change that holds.
fn told(exposure: &Exposure, missing: &[IpAddr], is_content_closed: bool) -> String {
    let mut told =
        "Vilicus listens where you said, and every adult is told. The members stay unlocked.\n"
            .to_owned();
    let addresses = match &exposure.addresses[..] {
        [] => "every private address that this host has each time Vilicus starts".to_owned(),
        [all] if all.is_unspecified() => "every address of this host".to_owned(),
        named => listed(named.iter().copied()),
    };
    // Writing to a string cannot fail.
    let _ = writeln!(told, "  Addresses: {addresses}");
    if let Some(overlay) = &exposure.overlay {
        let _ = writeln!(
            told,
            "  Overlay network: {}, for who comes through {} alone",
            overlay.address(),
            overlay.interface()
        );
    }
    let public: Vec<IpAddr> = exposure.public().collect();
    if !public.is_empty() {
        told.push_str(
            "  THE INTERNET MAY REACH VILICUS NOW: a firewall and a router may still keep it out. Until the instance has its \
             administrator, a client with a public address is refused.\n",
        );
    }
    if public.iter().any(|address| is_shared_address(*address)) {
        told.push_str(
            "  A client whose own address is in 100.64.0.0/10 is served on an overlay network alone: name its interface for \
             that.\n",
        );
    }
    if !missing.is_empty() {
        let _ = writeln!(
            told,
            "  This host does not have {} now: Vilicus is reached there once it does.",
            listed(missing.iter().copied())
        );
    }
    if is_content_closed {
        let _ = writeln!(
            told,
            "  The port for external content is not open: `systemctl status {CONTENT_SOCKET}` says why. The rest is served."
        );
    }
    told
}

/// Where nobody but root makes a file, and none outlives the run of the host.
const LOCK: &str = "/run/vilicus-listen.lock";

const LOCKED: &str = "where Vilicus listens is being changed at another terminal. Run the command again once that ended.";

/// Those of systemd on this host.
#[derive(Default)]
pub(crate) struct HostSockets {
    /// What the kernel lets go with the process.
    lock: Option<File>,
}

impl Sockets for HostSockets {
    fn hold(&mut self) -> Result<(), Failure> {
        if !is_root() {
            return Err(Failure::NotRootToListen);
        }
        self.lock = Some(only_one(Path::new(LOCK), LOCKED)?);
        Ok(())
    }

    fn own_addresses(&mut self) -> io::Result<Vec<IpAddr>> {
        own_addresses()
    }

    fn has_interface(&mut self, name: &InterfaceName) -> bool {
        Path::new("/sys/class/net").join(name.as_str()).exists()
    }

    fn of_others(&mut self) -> io::Result<Vec<PathBuf>> {
        match Setting::read(Path::new(ROOT_UNITS)) {
            Ok(_) => Ok(Vec::new()),
            Err(Unread::Others(others)) => Ok(others),
            Err(Unread::Io(error)) => Err(error),
        }
    }

    fn change(&mut self, exposure: &Exposure) -> Changed {
        let changed = change(Path::new(ROOT_UNITS), exposure, &mut |now, before| {
            let gone = before.overlay_sockets().iter().copied();
            let gone: Vec<_> = gone
                .filter(|unit| !now.overlay_sockets().contains(unit))
                .collect();
            systemctl::serve_anew(&gone, &now.started_again(), &now.needed())
        });
        match changed {
            Changed::Holds { .. } => {
                let content = systemctl::sockets(&[CONTENT_SOCKET]);
                let is_open =
                    |[content]: [systemctl::SocketState; 1]| content.state == UnitState::Runs;
                Changed::Holds {
                    is_content_closed: !content.is_ok_and(is_open),
                }
            }
            other => other,
        }
    }
}

/// Has `units` hold the setting of `exposure`, and `serve` start the Gateway again with it, which is told the setting now
/// and the one before; or puts the one before back.
fn change(
    units: &Path,
    exposure: &Exposure,
    serve: &mut dyn FnMut(&Setting, &Setting) -> io::Result<()>,
) -> Changed {
    let now = Setting::of(exposure);
    // It was read as whole just now. If it cannot be any more, nothing is written.
    let Ok(before) = Setting::read(units) else {
        return Changed::PutBack { serves: true };
    };
    if now.put(units).and_then(|()| serve(&now, &before)).is_ok() {
        return Changed::Holds {
            is_content_closed: false,
        };
    }
    match before.put(units) {
        Ok(()) => Changed::PutBack {
            serves: serve(&before, &now).is_ok(),
        },
        Err(_) => Changed::InDoubt,
    }
}

#[cfg(test)]
#[path = "listen_tests.rs"]
mod tests;
