//! `vilicus instance listen` (PRD FR-6, D101, D137; Story 11.2): where the Gateway listens. No route of the web changes
//! it, so that a Gateway that was taken over cannot.
//!
//! The setting is a few files of root that systemd reads ([`Setting`]). In this order:
//!
//! 1. what was asked is made out, and whether the host can do it: nothing is done beside files of somebody else that say
//!    where Vilicus listens. Root is told what the change ends;
//! 2. the Core decides whether it may and records it. If it opens a public address or an overlay network, every adult is
//!    told that it is about to;
//! 3. the files are written, and the Gateway and its sockets are started again. The Core runs on, and the members stay
//!    unlocked. If the Gateway does not serve then, the files from before are put back;
//! 4. what the kernel has open for the Gateway is looked at ([`Open`]), whatever became of the change: the Core records it
//!    and tells every adult that, and root reads the same.
//!
//! A command that is killed on its way so leaves nothing open that the adults were not told of, and tells nobody that
//! Vilicus is private while it is not. It leaves the adults without the last word, and maybe files that are not in force:
//! a mark in the lock of the command says so to `vilicus status`, until the next change ends.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Write as _};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use vilicus_core::host_cli::{
    AdminReply, AdminRequest, AskError, Exposure, InterfaceName, ListenEnd, MAX_SETUP_ADDRESSES,
    OverlayAddress, Server, is_private_address, is_shared_address,
};
use vilicus_gateway::socket_units::{
    CONTENT_SOCKET, PORTS, ROOT_UNITS, SOCKETS, Setting, Unread, own_addresses,
};

use super::HostCommand;
use super::host::{Failure, Host, is_root, only_one};
use super::open_sockets::{self, Open};
use super::systemctl::{self, UnitState};

pub(crate) const LISTEN: HostCommand = HostCommand {
    noun: "instance",
    verb: Some("listen"),
    summary: "have Vilicus listen on these addresses alone, or on every private one of this host; and on one overlay \
              network,\n      such as Tailscale, by the name of its interface. Every adult is told",
    run: listen,
};

/// What stands after its name.
///
/// An interface alone is refused with both forms: it does not say whether the addresses are to stay as they are.
pub(crate) const WORDS: &str =
    "(<address>... | --private-addresses) [<interface>] [--acknowledge-public-exposure]";

/// The way back, which root may look for in a hurry.
const WAY_BACK: &str = "sudo vilicus instance listen --private-addresses";

const PRIVATE: &str = "--private-addresses";
const ACKNOWLEDGED: &str = "--acknowledge-public-exposure";

/// What the operator typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Asked {
    /// Each once, in the order they were typed.
    addresses: Vec<IpAddr>,
    /// Every private address of the host.
    is_private: bool,
    /// An interface, with its address when that was typed too: `<address>%<interface>`.
    interfaces: Vec<(InterfaceName, Option<IpAddr>)>,
    is_acknowledged: bool,
}

impl Asked {
    /// What `words` ask for; `None` when they are not of the form of [`WORDS`], or an interface alone, which
    /// [`exposure`] refuses with words of its own.
    pub(crate) fn read(words: &[OsString]) -> Option<Self> {
        let mut asked = Self {
            addresses: Vec::new(),
            is_private: false,
            interfaces: Vec::new(),
            is_acknowledged: false,
        };
        for word in words {
            let word = word.to_str()?;
            match word {
                PRIVATE => asked.is_private = true,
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
        let is_private = asked.is_private;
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

    /// The files that say where Vilicus listens or whom it lets in, and that neither the package nor this command wrote.
    fn of_others(&mut self) -> io::Result<Vec<PathBuf>>;

    /// What the kernel has open for the Gateway now.
    fn open(&mut self) -> io::Result<Open>;

    /// Has `vilicus status` know that a change is on its way, until [`Self::ended`], whatever becomes of this process.
    /// Whether an earlier one was cut short is told.
    fn begun(&mut self) -> io::Result<bool>;

    /// The change ended, and the Core knows how.
    fn ended(&mut self);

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
        Err(why) => {
            let refused = AdminRequest::ListenEnded {
                end: ListenEnd::Refused,
                listening: None,
            };
            let unkept = kept(host, refused).err().unwrap_or_default();
            return Err(Failure::NotListening(why + &unkept));
        }
    };
    let ends = ends(sockets.open().ok().as_ref(), &exposure);
    if !ends.is_empty() {
        host.say(&ends)?;
    }
    let begun = host.sockets()?.begun();
    let was_cut_short = begun.map_err(|error| {
        Failure::NotListening(format!("{LOCK} could not be written: {error}. {NOTHING}"))
    })?;
    if was_cut_short {
        host.say(
            "An earlier change was cut short: the adults are told now where Vilicus listens.\n",
        )?;
    }
    let request = AdminRequest::Listen {
        exposure: exposure.clone(),
        is_acknowledged: asked.is_acknowledged,
    };
    match host.ask(request) {
        Ok(AdminReply::MayListen) => {}
        Ok(_) => return Err(cut_off(host, Failure::OtherAnswer(Server::Core))),
        Err(Failure::Asked(Server::Core, AskError::Refused(refused)))
            if !DONE.contains(&refused.code.as_str()) =>
        {
            let refused = Failure::Asked(Server::Core, AskError::Refused(refused));
            if was_cut_short {
                return Err(cut_off(host, refused));
            }
            host.sockets()?.ended();
            return Err(refused);
        }
        Err(failure) => return Err(cut_off(host, failure)),
    }
    let changed = host.sockets()?.change(&exposure);
    finished(host, &exposure, changed)
}

/// The refusals with which the Core did it all the same, and could not keep its entry.
const DONE: [&str; 2] = ["admin.done_unrecorded", "admin.done_conflict"];

const NOTHING: &str = "Nothing was changed.";

/// Ends a change that never began, when the adults may wait for a word on it or on an earlier one: they are told where
/// Vilicus listens.
fn cut_off(host: &mut dyn Host, failure: Failure) -> Failure {
    let looked = host.sockets().map(Sockets::open);
    let listening = looked
        .ok()
        .and_then(Result::ok)
        .and_then(|open| open.listening());
    let end = AdminRequest::ListenEnded {
        end: ListenEnd::PutBack,
        listening,
    };
    if kept(host, end).is_ok()
        && let Ok(sockets) = host.sockets()
    {
        sockets.ended();
    }
    failure
}

/// Tells the Core and root where Vilicus listens now, after what became of the files.
fn finished(host: &mut dyn Host, exposure: &Exposure, changed: Changed) -> Result<(), Failure> {
    let sockets = host.sockets()?;
    let looked = sockets.open();
    let own = sockets.own_addresses().ok();
    let others = sockets.of_others().unwrap_or_default();
    let listening = looked.as_ref().ok().and_then(Open::listening);
    let differs = looked
        .as_ref()
        .ok()
        .and_then(|open| difference(exposure, open));
    let end = match changed {
        Changed::Holds { .. } if listening.is_some() && differs.is_none() => ListenEnd::Held,
        Changed::Holds { .. } | Changed::InDoubt => ListenEnd::InDoubt,
        Changed::PutBack { .. } => ListenEnd::PutBack,
    };
    let unkept = kept(host, AdminRequest::ListenEnded { end, listening });
    if unkept.is_ok() {
        host.sockets()?.ended();
    }
    let unkept = unkept.err().unwrap_or_default();
    let now = match &looked {
        Ok(open) => now(open, own.as_deref()),
        Err(error) => format!(
            "WHERE VILICUS LISTENS NOW IS NOT KNOWN: it could not be looked at: {error}. `sudo ss -ltnp` shows it.\n"
        ),
    };
    let why = match changed {
        Changed::Holds { is_content_closed } if end == ListenEnd::Held => {
            let told = told(exposure, &now, own.as_deref(), is_content_closed);
            host.say(&told).map_err(|failure| match failure {
                Failure::Output(error) => {
                    Failure::OutputAfter("Vilicus listens as you said", error)
                }
                other => other,
            })?;
            return if unkept.is_empty() {
                Ok(())
            } else {
                Err(Failure::NotListening(format!(
                    "Vilicus listens as you said, and the adults were not told.{unkept}"
                )))
            };
        }
        Changed::Holds { .. } => {
            let differs = differs.unwrap_or_default();
            let others = match listed_files(&others) {
                others if others.is_empty() => String::new(),
                others => format!("\nThese files say where too, and may be why:{others}"),
            };
            format!(
                "VILICUS DOES NOT LISTEN AS YOU SAID, although what you said was written.{differs}{others}"
            )
        }
        Changed::PutBack { serves: true } => "Vilicus could not serve there: the lines of systemd above and `journalctl -u \
             vilicus-gateway` say why. Another program may have a port at one of these addresses. The setting from before is \
             in its place again."
            .to_owned(),
        Changed::PutBack { serves: false } => "Vilicus could not serve there, and does not with the setting from before \
             either, which is in its place again: `systemctl status vilicus-gateway` says why."
            .to_owned(),
        Changed::InDoubt => format!(
            "Vilicus could not serve there, and the setting from before could not be put back. See what is wrong with \
             {ROOT_UNITS}, such as a full disk, and run the command again."
        ),
    };
    Err(Failure::NotListening(format!("{why}\n{now}{unkept}")))
}

/// Has the Core record `end`, and tell the adults of it; or gives what root is told when it did not.
fn kept(host: &mut dyn Host, end: AdminRequest) -> Result<(), String> {
    let why = match host.ask(end) {
        Ok(AdminReply::ListenEndKept) => return Ok(()),
        Ok(_) => Failure::OtherAnswer(Server::Core),
        Err(failure) => failure,
    };
    Err(format!("\nThe Core did not record that: {why}"))
}

/// What of `open` ends with `exposure`, for root before it does: whoever comes that way does not any more.
fn ends(open: Option<&Open>, exposure: &Exposure) -> String {
    let Some(open) = open else {
        return "Where Vilicus listens until now could not be looked at, so that it is not known what this ends.\n"
            .to_owned();
    };
    let [port, ..] = PORTS;
    let of_client = |addresses: &[SocketAddr]| {
        let of_client = addresses.iter().filter(|address| address.port() == port);
        of_client.map(SocketAddr::ip).collect::<Vec<_>>()
    };
    let named = &exposure.addresses;
    let mut gone = of_client(&open.to_all);
    gone.retain(|address| match named[..] {
        [] => !is_private_address(*address),
        _ => !named.contains(address) && !named.iter().any(IpAddr::is_unspecified),
    });
    let mut ends = String::new();
    if !gone.is_empty() {
        // Writing to a string cannot fail.
        let _ = writeln!(ends, "This ends that Vilicus listens on: {}", listed(&gone));
    }
    let overlay = exposure.overlay.as_ref().map(OverlayAddress::address);
    let mut gone = of_client(&open.on_overlay);
    gone.retain(|address| Some(*address) != overlay);
    if !gone.is_empty() {
        let _ = writeln!(
            ends,
            "This ends that Vilicus is reached through the overlay network, at {}. To keep it, name its interface too.",
            listed(&gone)
        );
    }
    ends
}

/// How `open` is not what `exposure` says, if it is not.
fn difference(exposure: &Exposure, open: &Open) -> Option<String> {
    let [client, _, setup] = PORTS;
    let named = &exposure.addresses;
    let is_asked = |address: &SocketAddr| {
        let ip = address.ip();
        // The setup is on the private ones of them, or on the loopback, and is over some day.
        let is_of_setup = address.port() == setup && is_private_address(ip);
        PORTS.contains(&address.port())
            && match named[..] {
                [] => is_private_address(ip),
                _ => named.contains(&ip) || is_of_setup,
            }
    };
    let overlay = exposure.overlay.as_ref().map(OverlayAddress::address);
    let to_all = open.to_all.iter().filter(|address| !is_asked(address));
    let on_overlay = open
        .on_overlay
        .iter()
        .filter(|address| Some(address.ip()) != overlay);
    let too_many: Vec<SocketAddr> = to_all
        .chain(on_overlay)
        .chain(&open.not_known)
        .copied()
        .collect();
    let has = |addresses: &[SocketAddr], ip| addresses.contains(&SocketAddr::new(ip, client));
    let mut missing: Vec<IpAddr> = named.clone();
    missing.retain(|address| !has(&open.to_all, *address));
    missing.extend(overlay.filter(|address| !has(&open.on_overlay, *address)));
    if too_many.is_empty() && missing.is_empty() {
        return None;
    }
    let mut difference = String::new();
    if !too_many.is_empty() {
        let _ = write!(
            difference,
            "\n  It listens there too: {}",
            listed(&too_many)
        );
    }
    if !missing.is_empty() {
        let _ = write!(
            difference,
            "\n  It does not listen on: {}",
            listed(&missing)
        );
    }
    Some(difference)
}

/// Where Vilicus listens, as the kernel has it.
fn now(open: &Open, own: Option<&[IpAddr]>) -> String {
    let mut now = String::new();
    if !open.to_all.is_empty() {
        let _ = writeln!(now, "It listens now on: {}", listed(&open.to_all));
    }
    if !open.on_overlay.is_empty() {
        let _ = writeln!(
            now,
            "It listens now on an overlay network, for who comes through its interface alone: {}",
            listed(&open.on_overlay)
        );
    }
    if !open.not_known.is_empty() {
        let _ = writeln!(
            now,
            "It is not known who reaches it there: {}",
            listed(&open.not_known)
        );
    }
    if now.is_empty() {
        now.push_str("It listens nowhere now.\n");
    }
    let public = open.public();
    if !public.is_empty() {
        now.push_str(
            "THE INTERNET MAY REACH VILICUS NOW: a firewall and a router may still keep it out. Until the instance has its \
             administrator, a client with a public address is refused.\n",
        );
    }
    if public.iter().any(|address| is_shared_address(*address)) {
        now.push_str(
            "A client whose own address is in 100.64.0.0/10 is served on an overlay network alone: name its interface for \
             that.\n",
        );
    }
    if own.is_some_and(|own| !open.is_reached_from_outside(own)) {
        now.push_str(
            "NO OTHER DEVICE REACHES VILICUS NOW: this host has none of these addresses, or they are its loopback, which a \
             reverse proxy or a tunnel on this host uses.\n",
        );
    }
    now
}

/// What the Gateway is to listen on, or why this host cannot have it so. Whether it may is the Core's to say.
fn exposure(sockets: &mut dyn Sockets, asked: &Asked) -> Result<Exposure, String> {
    let nothing = NOTHING;
    let addresses = &asked.addresses;
    if addresses.is_empty() && !asked.is_private {
        return Err(format!(
            "an interface alone does not say on which other addresses Vilicus is to listen. Name them before it, or have \
             every private address of this host: `vilicus instance listen {PRIVATE} <interface>`. A word that is no address \
             is read as an interface. {nothing}"
        ));
    }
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
    let others = others.map_err(|error| {
        format!("what says where Vilicus listens could not be read: {error}. {nothing}")
    })?;
    if !others.is_empty() {
        return Err(format!(
            "somebody else wrote where Vilicus listens or whom it lets in, for a reverse proxy it may be:{}\nThis command \
             does not write over it, and could not say what is open beside it. Move that away first if Vilicus is to listen \
             as you say here. {nothing}",
            listed_files(&others)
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
    let nothing = NOTHING;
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

/// The most of a list that is told: a host with a container engine may have hundreds.
const TOLD: usize = 16;

fn listed<T: ToString>(of: &[T]) -> String {
    let told: Vec<String> = of.iter().take(TOLD).map(T::to_string).collect();
    let told = told.join(", ");
    match of.len().saturating_sub(TOLD) {
        0 => told,
        more => format!("{told} and {more} more"),
    }
}

fn listed_files(files: &[PathBuf]) -> String {
    let files = files.iter().map(|file| format!("\n  {}", file.display()));
    files.collect()
}

/// What the operator is told of a change that holds, with where Vilicus listens `now`.
fn told(exposure: &Exposure, now: &str, own: Option<&[IpAddr]>, is_content_closed: bool) -> String {
    let mut told = format!(
        "Vilicus listens where you said. The adults there are, are told. The members stay unlocked.\n{now}"
    );
    let named = &exposure.addresses;
    // Whatever this host has not now: the whole of 127.0.0.0/8 is its own.
    let is_missing = |address: &IpAddr| {
        let is_own = own.is_none_or(|own| own.contains(address));
        !address.is_unspecified() && !address.is_loopback() && !is_own
    };
    let missing: Vec<IpAddr> = named.iter().copied().filter(is_missing).collect();
    // Writing to a string cannot fail.
    if !missing.is_empty() {
        let _ = writeln!(
            told,
            "This host does not have {} now: Vilicus is reached there once it does.",
            listed(&missing)
        );
    }
    if exposure.overlay.is_some() {
        told.push_str(
            "Open Vilicus once from a device of the overlay network: whether the interface you named is the one that has \
             this address, this command cannot tell.\n",
        );
    }
    let has_private = named
        .iter()
        .any(|one| is_private_address(*one) || one.is_unspecified());
    if !named.is_empty() && !has_private {
        told.push_str(
            "The setup page of a new instance, on port 8444, is on the loopback of this host alone.\n",
        );
    }
    if is_content_closed {
        let _ = writeln!(
            told,
            "The port for external content is not open: `systemctl status {CONTENT_SOCKET}` says why. The rest is served."
        );
    }
    if !named.is_empty() || exposure.overlay.is_some() {
        let _ = writeln!(
            told,
            "The way back to every private address of this host alone: {WAY_BACK}"
        );
    }
    told
}

/// Where nobody but root makes a file, and none outlives the run of the host.
const LOCK: &str = "/run/vilicus-listen.lock";

/// What the lock has in it from before the Core is asked until it knows how the change ended.
const BEGUN: &str = "begun\n";

/// Whether a change was begun and its end is not known to the Core, while no command is at it.
pub(super) fn is_cut_short() -> io::Result<bool> {
    is_cut_short_in(Path::new(LOCK))
}

fn is_cut_short_in(lock: &Path) -> io::Result<bool> {
    let lock = match File::open(lock) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        lock => lock?,
    };
    // Before the lock is tried: the command that has it may be about to end.
    if lock.metadata()?.len() == 0 {
        return Ok(false);
    }
    match lock.try_lock_shared() {
        Ok(()) => Ok(lock.metadata()?.len() > 0),
        Err(fs::TryLockError::WouldBlock) => Ok(false),
        Err(fs::TryLockError::Error(error)) => Err(error),
    }
}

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

    /// systemd reads its units first: it names the files that it read last, and [`systemctl::serve_anew`] would put in force
    /// one that was written since. Reading opens nothing.
    fn of_others(&mut self) -> io::Result<Vec<PathBuf>> {
        let mut others = match Setting::read(Path::new(ROOT_UNITS)) {
            Ok(_) => Vec::new(),
            Err(Unread::Others(others)) => others,
            Err(Unread::Io(error)) => return Err(error),
        };
        let sockets = systemctl::sockets_read_again(&SOCKETS)?;
        others.extend(open_sockets::files_of_others(&sockets)?);
        Ok(others)
    }

    fn open(&mut self) -> io::Result<Open> {
        open_sockets::look(&systemctl::sockets(&SOCKETS)?)
    }

    fn begun(&mut self) -> io::Result<bool> {
        let lock = self.lock.as_mut().ok_or(io::ErrorKind::NotFound)?;
        let was_cut_short = lock.metadata()?.len() > 0;
        if !was_cut_short {
            lock.write_all(BEGUN.as_bytes())?;
        }
        Ok(was_cut_short)
    }

    fn ended(&mut self) {
        // One that stays has root run the command again for nothing, and no more.
        let _ = self.lock.as_mut().map(|lock| lock.set_len(0));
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
