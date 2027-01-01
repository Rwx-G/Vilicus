//! Swap that is not encrypted (Story 11.4, D202): `vilicus host acknowledge-swap`, the check before each start of the Core,
//! and what `vilicus status` tells of it.
//!
//! What it is about was measured on Debian 13. `MemorySwapMax=0` keeps the memory of every unit of Vilicus out of swap,
//! that of its files in a tmpfs too, as long as the kernel has its memory controller; without that, systemd shows the line
//! all the same, and it does nothing. Hibernation writes all of the memory of the host to the swap, locked or not, and it
//! stays there after the host is back. So the Core is held back for these two alone, and not for each swap.
//!
//! There is one view of it, that of `vilicus-swap-look.service`: it leaves what it finds, and refuses nothing. Before the Core
//! `vilicus-swap.service` judges that; the command and the status have systemd run the look, and take what it left. A shell of root sees more than the unit does, so its own look could say that all is well where the Core does
//! not start.
//!
//! It goes by what the kernel says, and never by a configuration. What it cannot make out counts as not encrypted.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use vilicus_core::host_cli::{AcceptedSwap, AdminReply, AdminRequest, SWAP_ACCEPTED_FILE, Server};

use super::HostCommand;
use super::host::{Failure, Host};
use super::systemctl;

pub(crate) const ACKNOWLEDGE: HostCommand = HostCommand {
    noun: "host",
    verb: Some("acknowledge-swap"),
    summary: "have Vilicus start on this host although its memory can reach swap that is not encrypted",
    run: acknowledge,
};

const COMMAND: &str = "sudo vilicus host acknowledge-swap";

/// Said of a host with such a swap and no risk.
const KEPT_OUT: &str = "The memory of Vilicus does not reach it: the kernel keeps it out, and this host cannot hibernate.";
const ACKNOWLEDGED: &str = "Root acknowledged that Vilicus starts with it.";

const SECTION: &str = "See \"Swap\" in /usr/share/doc/vilicus/README.md.";

/// How the memory of Vilicus can reach a swap that is not encrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Risk {
    /// All of the memory of the host, when it hibernates.
    Hibernation,
    /// The memory of the processes of Vilicus, at any time: this kernel does not hold it back.
    Unbounded,
}

impl Risk {
    const ALL: [Self; 2] = [Self::Hibernation, Self::Unbounded];

    /// Its name in the file of the acknowledgement.
    const fn name(self) -> &'static str {
        match self {
            Self::Hibernation => "hibernation",
            Self::Unbounded => "no limit",
        }
    }

    const fn told(self) -> &'static str {
        match self {
            Self::Hibernation => {
                "When this host hibernates, all of its memory is written there: the keys, and what the members have open. It \
                 stays there after the host is back. The kernel parameter nohibernate rules that out."
            }
            Self::Unbounded => {
                "This kernel does not hold the memory of Vilicus back from swap: what the members have open can be \
                 written there at any time."
            }
        }
    }
}

/// An active swap area that is not known to be encrypted.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Clear {
    /// As the kernel's list has it. The name of a device there can be of another one after a restart.
    area: String,
    /// What it is told by after a restart ([`Kernel::name`]).
    name: String,
    /// Why it is not known, when it is that.
    unknown: Option<String>,
}

impl Clear {
    /// Whether root who acknowledged `self` saw `other` too, or worse: one that was not known may have turned out to be
    /// not encrypted, which they were not told.
    fn covers(&self, other: &Self) -> bool {
        self.name == other.name && (self.unknown.is_none() || other.unknown.is_some())
    }

    /// Its line in a file.
    fn line(&self) -> String {
        let area = format!("{} {}", escaped(&self.area), escaped(&self.name));
        match &self.unknown {
            None => format!("clear {area}"),
            Some(why) => format!("unknown {area} {}", escaped(why)),
        }
    }

    fn from_line(line: &str) -> Option<Self> {
        let words: Vec<_> = line.split(' ').collect();
        let (area, name, unknown) = match words[..] {
            ["clear", area, name] => (area, name, None),
            ["unknown", area, name, why] => (area, name, Some(unescaped(why))),
            _ => return None,
        };
        Some(Self {
            area: unescaped(area),
            name: unescaped(name),
            unknown,
        })
    }

    /// What an acknowledgement of it is for beyond this very area, when nothing tells it from another.
    fn beyond(&self) -> Option<String> {
        let area = shown(&self.area);
        if self.name == ANY_DEVICE {
            Some(format!(
                "The acknowledgement of {area} is for every swap device of this host that has no lasting name, as this one."
            ))
        } else if self.name.starts_with(FILE) {
            Some(format!(
                "The acknowledgement of {area} is for this path, whichever disk is behind it: that has no lasting name here."
            ))
        } else {
            None
        }
    }
}

/// The name of a device that has none of its own that stays.
const ANY_DEVICE: &str = "device";
/// What the name of a file begins with, when what it is on has no such name.
const FILE: &str = "file ";

fn beyond_of(clear: &[Clear]) -> String {
    let lines = clear.iter().filter_map(Clear::beyond);
    lines.map(|line| format!("  - {line}\n")).collect()
}

/// The swap of this host, as the kernel has it now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Facts {
    clear: Vec<Clear>,
    /// The kernel can write its memory to a swap area and end.
    can_hibernate: bool,
    /// The kernel holds the units of Vilicus back from swap.
    is_bounded: bool,
}

impl Facts {
    /// How the memory of Vilicus can reach its swap: the one rule for whether the Core starts.
    fn risks(&self) -> Vec<Risk> {
        let is_there = |risk: &Risk| match risk {
            Risk::Hibernation => self.can_hibernate,
            Risk::Unbounded => !self.is_bounded,
        };
        let risks = Risk::ALL.into_iter().filter(is_there);
        risks.filter(|_| !self.clear.is_empty()).collect()
    }

    /// Whether the Core starts: root saw each of its risks and areas, or it has no risk.
    fn may_start(&self, acknowledged: Option<&Acknowledged>) -> bool {
        let risks = self.risks();
        risks.is_empty() || acknowledged.is_some_and(|known| known.covers(&risks, &self.clear))
    }

    fn areas(&self) -> String {
        areas(&self.clear)
    }
}

/// Swap areas, and why one is not known.
fn areas(clear: &[Clear]) -> String {
    let areas = clear.iter().map(|clear| match &clear.unknown {
        None => shown(&clear.area),
        Some(why) => format!(
            "{} (it is not known whether it is encrypted: {})",
            shown(&clear.area),
            shown(why)
        ),
    });
    areas.collect::<Vec<_>>().join(", ")
}

/// `text` of a file of the host, whose name may hold anything.
fn shown(text: &str) -> String {
    text.chars()
        .map(|one| if one.is_control() { '?' } else { one })
        .collect()
}

fn told_of(risks: &[Risk]) -> String {
    let lines = risks.iter().map(|risk| format!("  - {}\n", risk.told()));
    lines.collect()
}

// What the kernel says

/// Where a swap area ends up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ends {
    Encrypted,
    /// It never leaves the memory.
    InMemory,
    OnDisk,
}

/// More devices below each other than any host has.
const DEEPEST: usize = 16;

/// The files by which the kernel tells of its swap.
struct Kernel {
    /// `/`, but for a test.
    root: PathBuf,
    /// The device number of the file system that a file is on.
    device_of: fn(&Path) -> io::Result<u64>,
}

impl Kernel {
    fn installed() -> Self {
        Self {
            root: "/".into(),
            device_of: |file| {
                let found = fs::symlink_metadata(file)?;
                found
                    .is_file()
                    .then(|| found.dev())
                    .ok_or_else(|| io::Error::other("it is no file"))
            },
        }
    }

    fn read(&self, file: &str) -> io::Result<String> {
        Ok(fs::read_to_string(self.root.join(file))?
            .trim_end()
            .to_owned())
    }

    /// What this process finds, which is in a unit with the limit that every other one of Vilicus has.
    fn facts(&self) -> Facts {
        let limit = self.own_cgroup();
        let limit = limit.and_then(|own| self.read(&format!("sys/fs/cgroup{own}/memory.swap.max")));
        Facts {
            clear: self.clear(),
            // One that cannot sleep at all has no such file.
            can_hibernate: match self.read("sys/power/state") {
                Ok(states) => states.split_whitespace().any(|state| state == "disk"),
                Err(error) => error.kind() != io::ErrorKind::NotFound,
            },
            is_bounded: limit.is_ok_and(|limit| limit == "0"),
        }
    }

    /// The cgroup of this process, which is that of its unit.
    fn own_cgroup(&self) -> io::Result<String> {
        let cgroups = self.read("proc/self/cgroup")?;
        let own = cgroups.lines().find_map(|line| line.strip_prefix("0::"));
        own.map(str::to_owned)
            .ok_or_else(|| io::ErrorKind::InvalidData.into())
    }

    fn clear(&self) -> Vec<Clear> {
        let swaps = match self.read("proc/swaps") {
            Ok(swaps) => swaps,
            // A kernel without swap.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Vec::new(),
            Err(error) => {
                return vec![Clear {
                    area: "the swap of this host".to_owned(),
                    name: ANY_DEVICE.to_owned(),
                    unknown: Some(error.to_string()),
                }];
            }
        };
        let areas = swaps.lines().skip(1).filter(|line| !line.is_empty());
        let clear = areas.filter_map(|line| {
            let area = unescaped(line.split_ascii_whitespace().next().unwrap_or_default());
            let unknown = match self.end_of(&area, 0) {
                Ok(Ends::Encrypted | Ends::InMemory) => return None,
                Ok(Ends::OnDisk) => None,
                Err(why) => Some(why),
            };
            let name = self.name(&area);
            Some(Clear {
                area,
                name,
                unknown,
            })
        });
        clear.collect()
    }

    /// What the area `path` is told by after a restart: a device by what is on it or by its disk, and a file by its path and
    /// what that is on.
    fn name(&self, path: &str) -> String {
        if let Some(device) = self.named(path) {
            let name = device.ok().and_then(|device| self.device_name(&device, 0));
            return name.unwrap_or_else(|| ANY_DEVICE.to_owned());
        }
        match self.file_system_name(path) {
            Some(on) => format!("on {} {path}", escaped(&on)),
            None => format!("{FILE}{path}"),
        }
    }

    /// The block device that `path` names; `None` for a file.
    fn named(&self, path: &str) -> Option<Result<String, String>> {
        if let Some(name) = path.strip_prefix("/dev/mapper/") {
            return Some(self.mapped(name));
        }
        let name = path.strip_prefix("/dev/")?;
        Some(Ok(name.replace('/', "!")))
    }

    fn file_system_name(&self, path: &str) -> Option<String> {
        let number = (self.device_of)(&self.root.join(path.strip_prefix('/')?)).ok()?;
        if numbers(number).0 == 0 {
            return self
                .btrfs(path)
                .ok()
                .map(|(uuid, _)| format!("btrfs {uuid}"));
        }
        self.device_name(&self.numbered(number).ok()?, 0)
    }

    /// What stays of the device `name`, whatever the kernel calls it the next time.
    fn device_name(&self, name: &str, depth: usize) -> Option<String> {
        if depth > DEEPEST {
            return None;
        }
        let device = fs::canonicalize(self.root.join("sys/class/block").join(name)).ok()?;
        let read = |file: &str| {
            let text = fs::read_to_string(device.join(file)).ok()?;
            Some(text.trim().to_owned()).filter(|text| !text.is_empty())
        };
        if let Some(number) = read("partition") {
            let disk = self.device_name(&name_of(device.parent()?).ok()?, depth + 1)?;
            return Some(format!("{disk} partition {number}"));
        }
        if let Some(behind) = read("loop/backing_file").or_else(|| read("backing_dev")) {
            let name = self.name(&behind);
            return (name != ANY_DEVICE).then_some(name);
        }
        let kinds = [
            ("mapped", "dm/uuid"),
            ("mapped-name", "dm/name"),
            ("array", "md/uuid"),
            ("disk", "wwid"),
            ("disk", "device/wwid"),
            ("disk-serial", "serial"),
            ("disk-serial", "device/serial"),
        ];
        kinds
            .into_iter()
            .find_map(|(kind, file)| read(file).map(|name| format!("{kind} {name}")))
    }

    /// The block device with this number.
    fn numbered(&self, number: u64) -> Result<String, String> {
        let (major, minor) = numbers(number);
        let device = self.root.join(format!("sys/dev/block/{major}:{minor}"));
        let device = fs::canonicalize(device).map_err(|error| error.to_string())?;
        name_of(&device)
    }

    /// Where the file or device `path` ends up, which is `depth` below a swap area.
    fn end_of(&self, path: &str, depth: usize) -> Result<Ends, String> {
        if let Some(device) = self.named(path) {
            return self.device(&device?, depth);
        }
        let of_it = |error: io::Error| format!("{path}: {error}");
        let below = path
            .strip_prefix('/')
            .ok_or_else(|| format!("{path} is no path"))?;
        let number = (self.device_of)(&self.root.join(below)).map_err(of_it)?;
        if numbers(number).0 == 0 {
            // It is on one of the devices of its file system, and nothing says on which.
            let (_, devices) = self.btrfs(path)?;
            return self.all(&devices, depth);
        }
        self.device(&self.numbered(number)?, depth)
    }

    /// The device that the device mapper calls `name`.
    fn mapped(&self, name: &str) -> Result<String, String> {
        let devices = fs::read_dir(self.root.join("sys/class/block"));
        let devices = devices.map_err(|error| error.to_string())?.flatten();
        let mut names = devices.filter_map(|device| device.file_name().into_string().ok());
        let is_it = |device: &String| {
            let named = self.read(&format!("sys/class/block/{device}/dm/name"));
            named.is_ok_and(|named| named == name)
        };
        names
            .find(is_it)
            .ok_or_else(|| format!("there is no device {name}"))
    }

    /// Where the block device `name` ends up: one that others are below ends up where all of them do.
    fn device(&self, name: &str, depth: usize) -> Result<Ends, String> {
        if depth > DEEPEST {
            return Err("too many devices are below each other".to_owned());
        }
        let of_it = |error: io::Error| format!("{name}: {error}");
        let device = fs::canonicalize(self.root.join("sys/class/block").join(name));
        let device = device.map_err(of_it)?;
        let read = |file: &str| match fs::read_to_string(device.join(file)) {
            Ok(text) => Ok(Some(text.trim_end().to_owned())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(of_it(error)),
        };
        if read("partition")?.is_some() {
            let whole = device
                .parent()
                .ok_or_else(|| format!("{name} is of no disk"))?;
            return self.device(&name_of(whole)?, depth + 1);
        }
        if name.starts_with("zram") {
            // Memory that is compressed there, and what does not fit or lies idle on the device behind it, if it has one.
            return match read("backing_dev")?.as_deref() {
                None | Some("none") => Ok(Ends::InMemory),
                Some(behind) => self.end_of(behind, depth + 1),
            };
        }
        let mapped = read("dm/uuid")?;
        if mapped.as_deref().is_some_and(is_encryption) {
            return Ok(Ends::Encrypted);
        }
        if let Some(file) = read("loop/backing_file")? {
            return self.end_of(&file, depth + 1);
        }
        let mut below = Vec::new();
        match fs::read_dir(device.join("slaves")) {
            Ok(entries) => {
                for entry in entries {
                    below.push(name_of(&entry.map_err(of_it)?.path())?);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(of_it(error)),
        }
        if below.is_empty() {
            return match mapped {
                // It is made of others, and does not say which.
                Some(_) => Err(format!("{name} does not say what is below it")),
                None => Ok(Ends::OnDisk),
            };
        }
        self.all(&below, depth)
    }

    fn all(&self, below: &[String], depth: usize) -> Result<Ends, String> {
        let mut ends = Ends::Encrypted;
        for name in below {
            if self.device(name, depth + 1)? == Ends::OnDisk {
                ends = Ends::OnDisk;
            }
        }
        Ok(ends)
    }

    /// The identity and the devices of the btrfs that the file `path` is on. Its number is of no device.
    fn btrfs(&self, path: &str) -> Result<(String, Vec<String>), String> {
        let mounts = self
            .read("proc/self/mountinfo")
            .map_err(|error| error.to_string())?;
        let mounts = mounts.lines().filter_map(|line| {
            // `36 35 0:31 /root /mnt rw shared:1 - btrfs /dev/sda5 rw`
            let (mount, system) = line.split_once(" - ")?;
            let at = unescaped(mount.split(' ').nth(4)?);
            let mut system = system.split(' ');
            let (kind, source) = (system.next()?, unescaped(system.next()?));
            Path::new(path)
                .starts_with(&at)
                .then_some((at, kind, source))
        });
        // The last of the longest covers those before it.
        let mount = mounts.max_by_key(|(at, ..)| at.len());
        let (_, kind, source) = mount.ok_or_else(|| format!("{path} is on no mount"))?;
        if kind != "btrfs" {
            return Err(format!("{path} is on {kind}"));
        }
        let source = match source.strip_prefix("/dev/mapper/") {
            Some(name) => self.mapped(name)?,
            None => source.trim_start_matches("/dev/").to_owned(),
        };
        let systems = fs::read_dir(self.root.join("sys/fs/btrfs"));
        for system in systems.map_err(|error| error.to_string())?.flatten() {
            let Ok(devices) = fs::read_dir(system.path().join("devices")) else {
                continue;
            };
            let devices = devices.map(|device| device.map(|device| name_of(&device.path())));
            let devices: Result<Vec<_>, _> = devices
                .collect::<io::Result<_>>()
                .map_err(|error| error.to_string())
                .and_then(|names: Vec<_>| names.into_iter().collect());
            let devices = devices?;
            if devices.contains(&source) {
                return Ok((name_of(&system.path())?, devices));
            }
        }
        Err(format!("{path} is on a btrfs whose devices are not known"))
    }
}

/// Whether a device whose identity is `uuid` encrypts what is written to it: cryptsetup gives each of its kinds a name, and
/// those that only check what they read are none of these. A key that is no key, `cipher_null`, does not show.
fn is_encryption(uuid: &str) -> bool {
    let kinds = [
        "LUKS1", "LUKS2", "PLAIN", "LOOPAES", "TCRYPT", "BITLK", "FVAULT2",
    ];
    let kind = uuid
        .strip_prefix("CRYPT-")
        .and_then(|rest| rest.split('-').next());
    kind.is_some_and(|kind| kinds.contains(&kind))
}

/// The last name of `path`.
fn name_of(path: &Path) -> Result<String, String> {
    let name = path.file_name().and_then(|name| name.to_str());
    name.map(str::to_owned)
        .ok_or_else(|| format!("{} has no name", path.display()))
}

/// The two numbers of a device (makedev(3)).
const fn numbers(device: u64) -> (u64, u64) {
    let major = ((device >> 8) & 0xfff) | ((device >> 32) & !0xfff);
    let minor = (device & 0xff) | ((device >> 12) & !0xff);
    (major, minor)
}

/// `text` of a table of the kernel, which has a blank in a name as `\040`.
fn unescaped(text: &str) -> String {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let [first, after @ ..] = rest {
        let number = after.get(..3).filter(|_| *first == b'\\');
        let number = number.and_then(|digits| std::str::from_utf8(digits).ok());
        let byte = number.and_then(|digits| u8::from_str_radix(digits, 8).ok());
        bytes.push(byte.unwrap_or(*first));
        rest = if byte.is_some() { &after[3..] } else { after };
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// `text` as such a table has it, so that a blank or a new line in it ends nothing.
fn escaped(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for one in text.chars() {
        if one == ' ' || one == '\\' || one.is_ascii_control() {
            // Writing to a string cannot fail.
            let _ = write!(escaped, "\\{:03o}", u32::from(one));
        } else {
            escaped.push(one);
        }
    }
    escaped
}

/// Writes `lines` to `file`, for root alone, so that a power cut leaves either these or what was there.
fn write_lines(file: &Path, lines: &[String]) -> io::Result<()> {
    let directory = file.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let new = file.with_extension("new");
    match fs::remove_file(&new) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(&new)?;
    for line in lines {
        writeln!(written, "{line}")?;
    }
    written.sync_all()?;
    fs::rename(&new, file)?;
    fs::File::open(directory)?.sync_all()
}

// What root acknowledged

/// In the directory of root that the package makes, which no process of Vilicus but the check sees.
const KEPT: &str = "/var/lib/vilicus-host/swap-acknowledged";

const FIRST_LINE: &str = "Written by vilicus host acknowledge-swap, 1";
const RECORDED: &str = "recorded";

/// What root acknowledged on this host: what they were shown, and nothing beyond it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Acknowledged {
    risks: Vec<Risk>,
    clear: Vec<Clear>,
    /// The Core has an entry of it.
    is_recorded: bool,
}

impl Acknowledged {
    /// What `file` has; `None` for one that is not there, and for one that this version did not write.
    fn read(file: &Path) -> Option<Self> {
        let text = fs::read_to_string(file).ok()?;
        let mut lines = text.lines();
        if lines.next() != Some(FIRST_LINE) {
            return None;
        }
        let mut read = Self {
            risks: Vec::new(),
            clear: Vec::new(),
            is_recorded: false,
        };
        for line in lines {
            if let Some(risk) = Risk::ALL.into_iter().find(|risk| risk.name() == line) {
                read.risks.push(risk);
            } else if line == RECORDED {
                read.is_recorded = true;
            } else {
                read.clear.push(Clear::from_line(line)?);
            }
        }
        Some(read)
    }

    fn covers(&self, risks: &[Risk], clear: &[Clear]) -> bool {
        let is_seen = |area: &Clear| self.clear.iter().any(|seen| seen.covers(area));
        risks.iter().all(|risk| self.risks.contains(risk)) && clear.iter().all(is_seen)
    }

    /// What the audit log has of it.
    fn accepted(&self) -> AcceptedSwap {
        let is_device = |clear: &&Clear| clear.area.starts_with("/dev/");
        let (all, devices) = (
            self.clear.len(),
            self.clear.iter().filter(is_device).count(),
        );
        AcceptedSwap {
            hibernation: self.risks.contains(&Risk::Hibernation),
            unbounded: self.risks.contains(&Risk::Unbounded),
            devices: devices as u64,
            files: (all - devices) as u64,
        }
    }

    fn keep(&self, file: &Path) -> io::Result<()> {
        let mut lines = vec![FIRST_LINE.to_owned()];
        lines.extend(self.risks.iter().map(|risk| risk.name().to_owned()));
        lines.extend(self.clear.iter().map(Clear::line));
        lines.extend(self.is_recorded.then(|| RECORDED.to_owned()));
        write_lines(file, &lines)
    }
}

// The look, and the check before each start of the Core

/// The unit of the look, without its kind.
const UNIT: &str = "vilicus-swap-look";

/// What it found, in the directory of its unit.
const ANSWER: &str = "/run/vilicus/swap/found";

const ANSWER_LINE: &str = "Written by vilicus swap-look, 1";
const CAN_HIBERNATE: &str = "can-hibernate";
const IS_BOUNDED: &str = "bounded";

/// Has `file` there while `is_accepted`, and not otherwise.
fn tell(file: &Path, is_accepted: bool) -> io::Result<()> {
    if is_accepted {
        return write_lines(file, &[]);
    }
    match fs::remove_file(file) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// Leaves what this host is like, and ends well whatever that is: `vilicus status` has it run as often as it is asked.
pub(crate) fn leave() -> ExitCode {
    match Kernel::installed().facts().leave(Path::new(ANSWER)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Nobody left to tell when standard error is closed.
            let _ = writeln!(
                io::stderr(),
                "vilicus swap: {ANSWER} could not be written: {error}"
            );
            ExitCode::FAILURE
        }
    }
}

/// The Core starts once this ended well. The look ended just before it, or this does not run.
pub(crate) fn check() -> ExitCode {
    let Some(facts) = Facts::left(Path::new(ANSWER)) else {
        let _ = writeln!(
            io::stderr(),
            "vilicus swap: Vilicus does not start: {ANSWER} could not be read"
        );
        return ExitCode::FAILURE;
    };
    let (said, may_start) = found(&facts, Acknowledged::read(Path::new(KEPT)).as_ref());
    if !said.is_empty() {
        let _ = writeln!(io::stderr(), "vilicus swap: {said}");
    }
    // The Core sees neither the list of the kernel nor what root acknowledged, and its setup page tells of it.
    let is_accepted = may_start && !facts.risks().is_empty();
    if let Err(error) = tell(Path::new(SWAP_ACCEPTED_FILE), is_accepted) {
        let _ = writeln!(
            io::stderr(),
            "vilicus swap: the setup page may not tell of it: {SWAP_ACCEPTED_FILE}: {error}"
        );
    }
    if may_start {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

impl Facts {
    fn leave(&self, file: &Path) -> io::Result<()> {
        let mut lines = vec![ANSWER_LINE.to_owned()];
        lines.extend(self.can_hibernate.then(|| CAN_HIBERNATE.to_owned()));
        lines.extend(self.is_bounded.then(|| IS_BOUNDED.to_owned()));
        lines.extend(self.clear.iter().map(Clear::line));
        write_lines(file, &lines)
    }

    /// What was left in `file`; `None` when it is not there, or not whole.
    fn left(file: &Path) -> Option<Self> {
        let text = fs::read_to_string(file).ok()?;
        let mut lines = text.lines();
        if lines.next() != Some(ANSWER_LINE) {
            return None;
        }
        let mut facts = Self {
            clear: Vec::new(),
            can_hibernate: false,
            is_bounded: false,
        };
        for line in lines {
            match line {
                CAN_HIBERNATE => facts.can_hibernate = true,
                IS_BOUNDED => facts.is_bounded = true,
                area => facts.clear.push(Clear::from_line(area)?),
            }
        }
        Some(facts)
    }
}

/// Has systemd run the look, and takes what it left; `None` when it does not run or left nothing.
fn look() -> Option<Facts> {
    look_by(Path::new(ANSWER), || systemctl::run_once(UNIT))
}

/// The same, with the file and the run of the look.
fn look_by(file: &Path, mut run: impl FnMut() -> io::Result<()>) -> Option<Facts> {
    // Each run puts a new file there.
    let version = || {
        let found = fs::metadata(file).ok()?;
        Some((found.ino(), found.mtime(), found.mtime_nsec()))
    };
    // A run that was about to end as this one was asked for may have left its file before.
    (0..3).find_map(|_| {
        let before = version();
        run().ok()?;
        // What an earlier run left is no answer: this one may not have begun, as while the unit is masked.
        if version() == before {
            None
        } else {
            Facts::left(file)
        }
    })
}

const NO_ANSWER: &str = "what the look at the swap found could not be read. `systemctl status vilicus-swap-look` and \
                         `journalctl -u vilicus-swap-look` say more.";

/// What the journal says of the check, and whether the start goes on.
fn found(facts: &Facts, acknowledged: Option<&Acknowledged>) -> (String, bool) {
    if facts.clear.is_empty() {
        return (String::new(), true);
    }
    if facts.may_start(acknowledged) {
        let said = format!(
            "this host has swap that is not encrypted: {}. {}",
            facts.areas(),
            if facts.risks().is_empty() {
                KEPT_OUT
            } else {
                ACKNOWLEDGED
            }
        );
        return (said, true);
    }
    let said = format!(
        "Vilicus does not start while {}",
        refused(facts, acknowledged)
    );
    (said, false)
}

fn refused(facts: &Facts, acknowledged: Option<&Acknowledged>) -> String {
    let before = if acknowledged.is_some() {
        "What root acknowledged before was less than this.\n"
    } else {
        ""
    };
    format!(
        "this host has swap that is not encrypted: {}.\n{}{before}Encrypt it, or turn it off for good, and start Vilicus \
         again: sudo systemctl start vilicus.target. Or have Vilicus start with it: {COMMAND}. {SECTION}",
        facts.areas(),
        told_of(&facts.risks())
    )
}

// The command

/// This host, as the command looks at it and changes it.
pub(crate) trait Swap {
    /// The swap of this host now, as the check before the Core has it; `None` when that could not be read.
    fn facts(&mut self) -> Option<Facts>;

    /// What root acknowledged before.
    fn acknowledged(&mut self) -> Option<Acknowledged>;

    fn keep(&mut self, acknowledged: &Acknowledged) -> io::Result<()>;

    /// Has systemd start what of Vilicus does not run, and waits for the Core.
    fn start(&mut self) -> io::Result<()>;
}

/// The host that this process runs on.
#[derive(Default)]
pub(crate) struct HostSwap;

impl Swap for HostSwap {
    fn facts(&mut self) -> Option<Facts> {
        look()
    }

    fn acknowledged(&mut self) -> Option<Acknowledged> {
        Acknowledged::read(Path::new(KEPT))
    }

    fn keep(&mut self, acknowledged: &Acknowledged) -> io::Result<()> {
        acknowledged.keep(Path::new(KEPT))
    }

    fn start(&mut self) -> io::Result<()> {
        systemctl::start_vilicus()
    }
}

fn acknowledge(host: &mut dyn Host) -> Result<(), Failure> {
    let swap = host.swap()?;
    let facts = swap.facts();
    let facts = facts
        .ok_or_else(|| Failure::NotAcknowledged(format!("{NO_ANSWER} Nothing was changed.")))?;
    let before = swap.acknowledged();
    let risks = facts.risks();
    let mut acknowledged = match before {
        // This is known. The Core may not run, or have no entry of it yet, though the risk is gone.
        Some(before)
            if facts.may_start(Some(&before)) && !(risks.is_empty() && before.is_recorded) =>
        {
            Acknowledged {
                is_recorded: false,
                ..before
            }
        }
        _ if risks.is_empty() => {
            return Err(Failure::Nothing(
                "the memory of Vilicus reaches no swap of this host that is not encrypted. There is nothing to acknowledge, \
                 and nothing was changed.",
            ));
        }
        _ => {
            host.confirm(&question(&facts, &risks))?;
            Acknowledged {
                risks,
                clear: facts.clear,
                is_recorded: false,
            }
        }
    };
    let kept = host.swap()?.keep(&acknowledged);
    kept.map_err(|error| {
        Failure::NotAcknowledged(format!(
            "{KEPT} could not be written: {error}. Nothing was changed."
        ))
    })?;
    let but = |what: String| {
        Failure::NotAcknowledged(format!(
            "the swap of this host is acknowledged, and does not hold Vilicus back any more. {what}"
        ))
    };
    host.swap()?.start().map_err(|error| {
        but(format!(
            "But Vilicus does not run, and the audit log does not have this yet: {error}. `sudo vilicus status` says more. \
             Then run this command again."
        ))
    })?;
    let unrecorded = match host.ask(AdminRequest::SwapAcknowledged {
        accepted: acknowledged.accepted(),
    }) {
        Ok(AdminReply::SwapAcknowledgementKept) => {
            acknowledged.is_recorded = true;
            let kept = host.swap()?.keep(&acknowledged);
            kept.err()
                .map(|error| format!("{KEPT} could not be written again: {error}"))
        }
        Ok(_) => Some(Failure::OtherAnswer(Server::Core).to_string()),
        Err(failure) => Some(failure.to_string()),
    };
    if let Some(why) = unrecorded {
        return Err(but(format!(
            "But it is not known to be in the audit log: {why} Run this command again once the instance is there and runs."
        )));
    }
    let said = host.say(
        "Acknowledged, and in the audit log. Vilicus runs, and starts with this swap from now on. `sudo vilicus status` shows \
         it.\n",
    );
    said.map_err(|failure| match failure {
        Failure::Output(error) => Failure::OutputAfter("the swap was acknowledged", error),
        other => other,
    })
}

fn question(facts: &Facts, risks: &[Risk]) -> String {
    format!(
        "This host has swap that is not encrypted: {}.\n{}Whoever gets the disk, or a copy of it, can read that. To encrypt \
         the swap or to turn it off takes the risk away, but for what was written there before. {SECTION}\nHave Vilicus start on this host all the same?",
        facts.areas(),
        told_of(risks) + &beyond_of(&facts.clear)
    )
}

// What the status tells

/// The swap of this host, and what root acknowledged of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Told {
    /// `None` when it could not be read.
    facts: Option<Facts>,
    acknowledged: Option<Acknowledged>,
}

pub(super) fn told() -> Told {
    Told {
        facts: look(),
        acknowledged: Acknowledged::read(Path::new(KEPT)),
    }
}

impl Told {
    /// What root has to see to, if anything.
    pub(super) fn to_see_to(&self) -> Option<String> {
        let known = self.acknowledged.as_ref();
        let Some(facts) = &self.facts else {
            return Some(format!(
                "It is not known how the swap of this host is: {NO_ANSWER}"
            ));
        };
        if !facts.may_start(known) {
            return Some(format!(
                "Vilicus does not start again while {}",
                refused(facts, known)
            ));
        }
        known.is_some_and(|known| !known.is_recorded).then(|| {
            format!("The acknowledgement of the swap of this host is not in the audit log. Run `{COMMAND}` again.")
        })
    }

    /// The lines of its section.
    pub(super) fn lines(&self) -> String {
        let mut lines = match &self.facts {
            None => "  It is not known.\n".to_owned(),
            Some(facts) if facts.clear.is_empty() => "  None that is not encrypted.\n".to_owned(),
            Some(facts) => {
                let risks = facts.risks();
                let kept_out = if risks.is_empty() {
                    format!("  {KEPT_OUT}\n")
                } else {
                    String::new()
                };
                format!(
                    "  Not encrypted: {}\n{kept_out}{}",
                    facts.areas(),
                    told_of(&risks)
                )
            }
        };
        // It stands until root takes it back, whatever the swap is now.
        if let Some(known) = &self.acknowledged {
            let risks: Vec<_> = known.risks.iter().map(|risk| risk.name()).collect();
            // Writing to a string cannot fail.
            let _ = writeln!(
                lines,
                "  Root acknowledged that Vilicus starts with: {} ({}). To take that back: sudo rm {KEPT}",
                areas(&known.clear),
                risks.join(", ")
            );
            lines.push_str(&beyond_of(&known.clear));
        }
        lines
    }
}

#[cfg(test)]
#[path = "swap_tests.rs"]
pub(super) mod tests;
