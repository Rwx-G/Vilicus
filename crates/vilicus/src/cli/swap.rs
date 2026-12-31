//! Swap that is not encrypted (Story 11.4, D202): `vilicus host acknowledge-swap`, the check before each start of the Core,
//! and what `vilicus status` tells of it.
//!
//! What it is about was measured on Debian 13. `MemorySwapMax=0` keeps the memory of every unit of Vilicus out of swap,
//! that of its files in a tmpfs too, as long as the kernel has its memory controller; without that, systemd shows the line
//! all the same, and it does nothing. Hibernation writes all of the memory of the host to the swap, locked or not, and it
//! stays there after the host is back. And a command of root at a terminal is in no unit.
//!
//! So it goes by what the kernel says, and never by a configuration. What it cannot make out counts as not encrypted.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use vilicus_core::host_cli::{AdminReply, AdminRequest, Server};

use super::HostCommand;
use super::host::{Failure, Host};
use super::systemctl;

pub(crate) const ACKNOWLEDGE: HostCommand = HostCommand {
    noun: "host",
    verb: Some("acknowledge-swap"),
    summary: "have Vilicus start on this host although its swap is not encrypted, once you know what that means",
    run: acknowledge,
};

const COMMAND: &str = "sudo vilicus host acknowledge-swap";

const SECTION: &str = "See \"Swap\" in /usr/share/doc/vilicus/README.md.";

/// What can reach a swap that is not encrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Risk {
    /// All of the memory of the host, when it hibernates.
    Hibernation,
    /// The memory of the processes of Vilicus, at any time: this kernel does not hold it back.
    Unbounded,
    /// What a command of root holds at a terminal.
    Commands,
}

impl Risk {
    const ALL: [Self; 3] = [Self::Hibernation, Self::Unbounded, Self::Commands];

    /// Whether the Core does not start with it until root acknowledged it. This is the one place that says so.
    const fn holds_back(self) -> bool {
        match self {
            Self::Hibernation | Self::Unbounded | Self::Commands => true,
        }
    }

    /// Its name in the file of the acknowledgement.
    const fn name(self) -> &'static str {
        match self {
            Self::Hibernation => "hibernation",
            Self::Unbounded => "unbounded",
            Self::Commands => "commands",
        }
    }

    const fn told(self) -> &'static str {
        match self {
            Self::Hibernation => {
                "When this host hibernates, all of its memory is written there: the keys, and what the members have open. It \
                 stays there after the host is back. The kernel parameter nohibernate rules that out."
            }
            Self::Unbounded => {
                "This kernel does not hold the memory of Vilicus back from swap, since its memory controller is off: what the \
                 members have open can be written there at any time."
            }
            Self::Commands => {
                "What a command of Vilicus at a terminal has in memory, such as what you type there, can be written there."
            }
        }
    }
}

/// An active swap area that is not known to be encrypted.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Clear {
    area: String,
    /// Why it is not known, when it is that.
    unknown: Option<String>,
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
    /// What can reach its swap.
    fn risks(&self) -> Vec<Risk> {
        let is_there = |risk: &Risk| match risk {
            Risk::Hibernation => self.can_hibernate,
            Risk::Unbounded => !self.is_bounded,
            Risk::Commands => true,
        };
        let risks = Risk::ALL.into_iter().filter(is_there);
        risks.filter(|_| !self.clear.is_empty()).collect()
    }

    /// Those for which the Core does not start, with what root acknowledged.
    fn holding_back(&self, acknowledged: Option<&Acknowledged>) -> Vec<Risk> {
        let is_known = |risk: &Risk| acknowledged.is_some_and(|known| known.risks.contains(risk));
        let mut risks = self.risks();
        risks.retain(|risk| risk.holds_back() && !is_known(risk));
        risks
    }

    /// Its areas, and why one is not known.
    fn areas(&self) -> String {
        let areas = self.clear.iter().map(|clear| match &clear.unknown {
            None => shown(&clear.area),
            Some(why) => format!(
                "{} (it is not known whether it is encrypted: {})",
                shown(&clear.area),
                shown(why)
            ),
        });
        areas.collect::<Vec<_>>().join(", ")
    }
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

    /// `cgroup` is the one whose limit is looked at, below that of the host; any unit's when there is none.
    fn facts(&self, cgroup: Option<&str>) -> Facts {
        let limit = |cgroup: &str| self.read(&format!("sys/fs/cgroup{cgroup}/memory.swap.max"));
        Facts {
            clear: self.clear(),
            // One that cannot sleep at all has no such file.
            can_hibernate: match self.read("sys/power/state") {
                Ok(states) => states.split_whitespace().any(|state| state == "disk"),
                Err(error) => error.kind() != io::ErrorKind::NotFound,
            },
            is_bounded: match cgroup {
                Some(cgroup) => limit(cgroup).is_ok_and(|limit| limit == "0"),
                None => limit("/system.slice").is_ok(),
            },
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
            Some(Clear { area, unknown })
        });
        clear.collect()
    }

    /// Where the file or device `path` ends up, which is `depth` below a swap area.
    fn end_of(&self, path: &str, depth: usize) -> Result<Ends, String> {
        if let Some(name) = path.strip_prefix("/dev/mapper/") {
            return self.device(&self.mapped(name)?, depth);
        }
        if let Some(name) = path.strip_prefix("/dev/") {
            return self.device(&name.replace('/', "!"), depth);
        }
        let of_it = |error: io::Error| format!("{path}: {error}");
        let below = path
            .strip_prefix('/')
            .ok_or_else(|| format!("{path} is no path"))?;
        let number = (self.device_of)(&self.root.join(below)).map_err(of_it)?;
        let (major, minor) = numbers(number);
        if major == 0 {
            return self.on_btrfs(path, depth);
        }
        let device = self.root.join(format!("sys/dev/block/{major}:{minor}"));
        let device = fs::canonicalize(device).map_err(of_it)?;
        self.device(&name_of(&device)?, depth)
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

    /// A file on btrfs, whose number is of no device: it is on one of those of its file system, and nothing says on which.
    fn on_btrfs(&self, path: &str, depth: usize) -> Result<Ends, String> {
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
                return self.all(&devices, depth);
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

// What root acknowledged

/// In the directory of root that the package makes, which no process of Vilicus but the check sees.
const KEPT: &str = "/var/lib/vilicus-host/swap-acknowledged";

const FIRST_LINE: &str = "Written by vilicus host acknowledge-swap, 1";
const RECORDED: &str = "recorded";

/// What root acknowledged on this host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Acknowledged {
    risks: Vec<Risk>,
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
            is_recorded: false,
        };
        for line in lines {
            match Risk::ALL.into_iter().find(|risk| risk.name() == line) {
                Some(risk) => read.risks.push(risk),
                None if line == RECORDED => read.is_recorded = true,
                None => return None,
            }
        }
        Some(read)
    }

    /// Writes it to `file` so that a power cut leaves either this or what was there.
    fn keep(&self, file: &Path) -> io::Result<()> {
        let mut text = format!("{FIRST_LINE}\n");
        let recorded = self.is_recorded.then_some(RECORDED);
        for word in self.risks.iter().map(|risk| risk.name()).chain(recorded) {
            text.push_str(word);
            text.push('\n');
        }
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
        written.write_all(text.as_bytes())?;
        written.sync_all()?;
        fs::rename(&new, file)?;
        fs::File::open(directory)?.sync_all()
    }
}

// The check before each start of the Core

/// The Core starts once this ended well.
pub(crate) fn check() -> ExitCode {
    let kernel = Kernel::installed();
    // Its own unit has the limit that every other one has.
    let cgroup = kernel.own_cgroup().unwrap_or_default();
    let facts = kernel.facts(Some(&cgroup));
    let (said, may_start) = found(&facts, Acknowledged::read(Path::new(KEPT)).as_ref());
    if !said.is_empty() {
        // Nobody left to tell when standard error is closed.
        let _ = writeln!(io::stderr(), "vilicus swap: {said}");
    }
    if may_start {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// What the journal says of the check, and whether the start goes on.
fn found(facts: &Facts, acknowledged: Option<&Acknowledged>) -> (String, bool) {
    if facts.clear.is_empty() {
        return (String::new(), true);
    }
    let holding = facts.holding_back(acknowledged);
    if holding.is_empty() {
        let said = format!(
            "this host has swap that is not encrypted: {}.",
            facts.areas()
        );
        return (said, true);
    }
    let said = format!("Vilicus is not started: {}", refused(facts, &holding));
    (said, false)
}

fn refused(facts: &Facts, holding: &[Risk]) -> String {
    format!(
        "this host has swap that is not encrypted: {}.\n{}Encrypt it, or turn it off for good, and start Vilicus again: sudo \
         systemctl start vilicus.target. Or have Vilicus start with it: {COMMAND}. {SECTION}",
        facts.areas(),
        told_of(holding)
    )
}

// The command

/// This host, as the command looks at it and changes it.
pub(crate) trait Swap {
    /// The swap of this host now.
    fn facts(&mut self) -> Facts;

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
    fn facts(&mut self) -> Facts {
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

/// The facts for a process that is in no unit of Vilicus: by the limit of the Core while it runs, and by whether this
/// kernel has such limits while it does not.
fn look() -> Facts {
    let core = systemctl::cgroup_of_the_core().ok();
    let core = core.filter(|cgroup| !cgroup.is_empty());
    Kernel::installed().facts(core.as_deref())
}

fn acknowledge(host: &mut dyn Host) -> Result<(), Failure> {
    let swap = host.swap()?;
    let facts = swap.facts();
    let before = swap.acknowledged();
    let risks = facts.risks();
    if risks.is_empty() {
        return Err(Failure::Nothing(
            "this host has no swap, or only what is encrypted or stays in its memory. There is nothing to acknowledge, and \
             nothing was changed.",
        ));
    }
    let is_known = facts.holding_back(before.as_ref()).is_empty();
    if !is_known {
        host.confirm(&question(&facts, &risks))?;
    }
    // What was acknowledged before stays so, though it is no risk at the moment.
    let of_before = before.map_or(Vec::new(), |before| before.risks);
    let mut acknowledged = Acknowledged {
        risks: Risk::ALL
            .into_iter()
            .filter(|risk| risks.contains(risk) || of_before.contains(risk))
            .collect(),
        is_recorded: false,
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
    let unrecorded = match host.ask(AdminRequest::SwapAcknowledged) {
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
         the swap or to turn it off takes the risk away. {SECTION}\nHave Vilicus start on this host all the same?",
        facts.areas(),
        told_of(risks)
    )
}

// What the status tells

/// The swap of this host, and what root acknowledged of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Told {
    pub(super) facts: Facts,
    pub(super) acknowledged: Option<Acknowledged>,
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
        let holding = self.facts.holding_back(self.acknowledged.as_ref());
        if !holding.is_empty() {
            return Some(format!(
                "Vilicus does not start again while {}",
                refused(&self.facts, &holding)
            ));
        }
        let is_unrecorded = self
            .acknowledged
            .as_ref()
            .is_some_and(|known| !known.is_recorded);
        let is_there = !self.facts.clear.is_empty();
        (is_there && is_unrecorded).then(|| {
            format!("The acknowledgement of the swap of this host is not in the audit log. Run `{COMMAND}` again.")
        })
    }

    /// The lines of its section.
    pub(super) fn lines(&self) -> String {
        if self.facts.clear.is_empty() {
            return "  None that is not encrypted.\n".to_owned();
        }
        let mut lines = format!("  Not encrypted: {}\n", self.facts.areas());
        let is_acknowledged = self
            .facts
            .holding_back(self.acknowledged.as_ref())
            .is_empty();
        if is_acknowledged && self.acknowledged.is_some() {
            lines.push_str("  Root acknowledged that Vilicus starts with it.\n");
        }
        // Writing to a string cannot fail.
        let _ = write!(lines, "{}", told_of(&self.facts.risks()));
        lines
    }
}

#[cfg(test)]
#[path = "swap_tests.rs"]
pub(super) mod tests;
