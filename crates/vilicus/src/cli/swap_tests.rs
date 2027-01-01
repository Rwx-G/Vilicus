//! Story 11.4: where each swap area ends up, by a tree of files as the kernel has them, and what follows for the Core.

use std::collections::VecDeque;
use std::os::unix::fs::symlink;

use vilicus_core::host_cli::{AskError, AuditAdminReply, AuditAdminRequest, SecretText, UtcMillis};

use super::super::status::Observed;
use super::*;

/// The device number 8:5, and that of a btrfs.
const ON_SDA5: u64 = 0x805;

/// A host whose kernel tells what the test wrote.
struct Tree(Kernel);

impl Tree {
    fn new(label: &str, swaps: &[&str]) -> Self {
        let root =
            std::env::temp_dir().join(format!("vilicus-swap-{label}-{}", std::process::id()));
        fs::create_dir_all(root.join("sys/class/block")).expect("made");
        let tree = Self(Kernel {
            root,
            device_of: |file| {
                let name = file
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or_default();
                match name {
                    "gone.img" => Err(io::ErrorKind::NotFound.into()),
                    name if name.starts_with("btrfs") => Ok(0x2a),
                    _ => Ok(ON_SDA5),
                }
            },
        });
        let lines = swaps
            .iter()
            .map(|area| format!("{area}  partition\t2097148\t\t0\t\t-2\n"));
        let lines: String = lines.collect();
        tree.has(
            "proc/swaps",
            &format!("Filename\tType\tSize\tUsed\tPriority\n{lines}"),
        );
        tree.has("sys/power/state", "freeze mem disk");
        tree.has("sys/fs/cgroup/system.slice/memory.swap.max", "max");
        tree
    }

    fn has(&self, file: &str, text: &str) {
        let file = self.0.root.join(file);
        fs::create_dir_all(file.parent().expect("one")).expect("made");
        fs::write(file, format!("{text}\n")).expect("written");
    }

    /// The device `path` below `sys/devices`, on those of `slaves`, with these files.
    fn device(&self, path: &str, slaves: &[&str], files: &[(&str, &str)]) {
        let device = self.0.root.join("sys/devices").join(path);
        fs::create_dir_all(device.join("slaves")).expect("made");
        for slave in slaves {
            fs::write(device.join("slaves").join(slave), "").expect("made");
        }
        for (file, text) in files {
            self.has(&format!("sys/devices/{path}/{file}"), text);
        }
        let name = Path::new(path).file_name().expect("a name");
        symlink(&device, self.0.root.join("sys/class/block").join(name)).expect("made");
    }

    /// A disk with a partition, which has the number 8:5.
    fn disk(&self) {
        self.device("sda", &[], &[]);
        self.device("sda/sda5", &[], &[("partition", "5")]);
        fs::create_dir_all(self.0.root.join("sys/dev/block")).expect("made");
        let number = self.0.root.join("sys/dev/block/8:5");
        symlink(self.0.root.join("sys/devices/sda/sda5"), number).expect("made");
    }

    /// The areas that are not known to be encrypted, each with whether that is known.
    fn clear(&self) -> Vec<(String, bool)> {
        let clear = self.0.clear().into_iter();
        clear
            .map(|clear| (clear.area, clear.unknown.is_none()))
            .collect()
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0.root).expect("removed");
    }
}

fn clear(areas: &[&str]) -> Vec<(String, bool)> {
    areas
        .iter()
        .map(|area| ((*area).to_owned(), true))
        .collect()
}

fn unknown(area: &str) -> Vec<(String, bool)> {
    vec![(area.to_owned(), false)]
}

/// AC1 and AC5: a partition and a file, each on a disk of its own.
#[test]
fn every_area_on_a_disk_is_found() {
    let tree = Tree::new("disk", &["/dev/sda5", "/var/swap\\040one.img"]);
    tree.disk();
    assert_eq!(tree.clear(), clear(&["/dev/sda5", "/var/swap one.img"]));
}

/// AC2 and AC5: a file, a volume and a partition above one that is encrypted, whatever they are named by.
#[test]
fn what_is_above_encryption_is_encrypted() {
    let areas = [
        "/dev/dm-0",
        "/dev/mapper/vg-swap",
        "/dev/loop0",
        "/dev/md0p1",
    ];
    let tree = Tree::new("encrypted", &areas);
    tree.disk();
    tree.device(
        "dm-0",
        &["sda5"],
        &[("dm/uuid", "CRYPT-LUKS2-0a1b-root"), ("dm/name", "root")],
    );
    tree.device(
        "dm-1",
        &["dm-0"],
        &[("dm/uuid", "LVM-abc"), ("dm/name", "vg-swap")],
    );
    tree.device("loop0", &[], &[("loop/backing_file", "/dev/dm-1")]);
    tree.device("md0", &["dm-0", "dm-1"], &[]);
    tree.device("md0/md0p1", &[], &[("partition", "1")]);
    assert_eq!(tree.clear(), []);
}

/// One disk in the clear is enough, and a device that only checks what it reads encrypts nothing.
#[test]
fn what_is_partly_or_not_encrypted_is_clear() {
    let areas = ["/dev/dm-1", "/dev/dm-2", "/dev/dm-3", "/dev/loop0"];
    let tree = Tree::new("partly", &areas);
    tree.disk();
    tree.device("dm-0", &["sda5"], &[("dm/uuid", "CRYPT-PLAIN-swap")]);
    tree.device("dm-1", &["dm-0", "sda5"], &[("dm/uuid", "LVM-abc")]);
    tree.device("dm-2", &["sda5"], &[("dm/uuid", "CRYPT-INTEGRITY-x")]);
    tree.device("dm-3", &["sda5"], &[("dm/uuid", "CRYPT-VERITY-x")]);
    tree.device("loop0", &[], &[("loop/backing_file", "/var/file.img")]);
    assert_eq!(tree.clear(), clear(&areas));
}

/// Memory that is compressed is no disk, and what it writes back goes to one.
#[test]
fn compressed_memory_is_as_what_is_behind_it() {
    let areas = ["/dev/zram0", "/dev/zram1", "/dev/zram2"];
    let tree = Tree::new("zram", &areas);
    tree.disk();
    tree.device("dm-0", &["sda5"], &[("dm/uuid", "CRYPT-PLAIN-swap")]);
    tree.device("zram0", &[], &[("backing_dev", "none")]);
    tree.device("zram1", &[], &[("backing_dev", "/dev/sda5")]);
    tree.device("zram2", &[], &[("backing_dev", "/dev/dm-0")]);
    assert_eq!(tree.clear(), clear(&["/dev/zram1"]));
}

/// The number of a file on btrfs is of no device: all of its file system have to be encrypted.
#[test]
fn a_file_on_btrfs_is_as_all_of_its_devices() {
    let tree = Tree::new("btrfs", &["/swap/btrfs.img"]);
    tree.disk();
    let mounts = |source: &str| {
        format!(
            "1 0 8:5 / / rw - ext4 /dev/sda5 rw\n2 1 0:42 /@swap /swap rw shared:1 - btrfs {source} rw"
        )
    };
    tree.has("proc/self/mountinfo", &mounts("/dev/mapper/root0"));
    assert_eq!(tree.clear(), unknown("/swap/btrfs.img"));
    tree.has("sys/fs/btrfs/features/one", "1");
    // As many that encrypt as make it unlikely that the one that does not is listed first.
    for number in 0..16 {
        let device = format!("dm-{number}");
        tree.device(
            &device,
            &["sda5"],
            &[
                ("dm/uuid", "CRYPT-LUKS2-x"),
                ("dm/name", &format!("root{number}")),
            ],
        );
        tree.has(&format!("sys/fs/btrfs/0a1b/devices/{device}"), "");
    }
    assert_eq!(tree.clear(), []);
    tree.has("sys/fs/btrfs/0a1b/devices/sda5", "");
    assert_eq!(tree.clear(), clear(&["/swap/btrfs.img"]));
    assert_eq!(tree.0.clear()[0].name, r"on btrfs\0400a1b /swap/btrfs.img");
    tree.has("proc/self/mountinfo", "1 0 0:42 / / rw - zfs /dev/sda5 rw");
    assert_eq!(tree.clear(), unknown("/swap/btrfs.img"));
}

/// What cannot be made out is told as that, and counts as not encrypted.
#[test]
fn what_is_not_known_counts_as_clear() {
    for area in [
        "/dev/sdz1",
        "/dev/mapper/none",
        "/var/gone.img",
        "relative",
        "/dev/dm-7",
        "/dev/dm-8",
    ] {
        let tree = Tree::new("unknown", &[area]);
        tree.device("dm-7", &[], &[("dm/uuid", "")]);
        // One that is below itself.
        tree.device("dm-8", &["dm-8"], &[]);
        assert_eq!(tree.clear(), unknown(area));
    }
    let tree = Tree::new("no-swaps", &[]);
    assert_eq!(tree.clear(), []);
    let swaps = tree.0.root.join("proc/swaps");
    fs::remove_file(&swaps).expect("removed");
    assert_eq!(tree.clear(), [], "a kernel without swap");
    fs::create_dir(&swaps).expect("made");
    assert_eq!(tree.clear(), unknown("the swap of this host"));
}

/// The kernel says whether it can hibernate and whether it holds a unit back, and systemd is not asked.
#[test]
fn the_kernel_says_what_can_reach_the_swap() {
    let tree = Tree::new("kernel", &["/dev/sda5"]);
    tree.disk();
    let risks = || tree.0.facts().risks();
    let limit = "sys/fs/cgroup/system.slice/a.service/memory.swap.max";
    tree.has("proc/self/cgroup", "0::/system.slice/a.service");
    tree.has(limit, "0");
    assert_eq!(risks(), [Risk::Hibernation]);
    tree.has("sys/power/state", "freeze mem");
    assert_eq!(risks(), []);
    fs::remove_file(tree.0.root.join("sys/power/state")).expect("removed");
    assert_eq!(risks(), []);
    // It cannot be read: as if the host could.
    fs::create_dir(tree.0.root.join("sys/power/state")).expect("made");
    assert_eq!(risks(), [Risk::Hibernation]);
    fs::remove_dir(tree.0.root.join("sys/power/state")).expect("removed");
    tree.has(limit, "max");
    assert_eq!(risks(), [Risk::Unbounded]);
    // Without the memory controller nobody has the file.
    fs::remove_file(tree.0.root.join(limit)).expect("removed");
    assert_eq!(risks(), [Risk::Unbounded]);
    tree.has(limit, "0");
    fs::remove_file(tree.0.root.join("proc/self/cgroup")).expect("removed");
    assert_eq!(risks(), [Risk::Unbounded]);
}

fn facts(can_hibernate: bool, is_bounded: bool) -> Facts {
    Facts {
        clear: vec![Clear {
            area: "/dev/sda5".to_owned(),
            name: "disk a partition 5".to_owned(),
            unknown: None,
        }],
        can_hibernate,
        is_bounded,
    }
}

fn encrypted() -> Facts {
    Facts {
        clear: Vec::new(),
        ..facts(true, false)
    }
}

fn acknowledged_of(facts: &Facts, is_recorded: bool) -> Acknowledged {
    Acknowledged {
        risks: facts.risks(),
        clear: facts.clear.clone(),
        is_recorded,
    }
}

pub(in crate::cli) fn told(is_clear: bool, is_acknowledged: bool, is_recorded: bool) -> Told {
    let host = facts(true, true);
    Told {
        acknowledged: is_acknowledged.then(|| acknowledged_of(&host, is_recorded)),
        facts: Some(if is_clear { host } else { encrypted() }),
    }
}

/// Swap that is not encrypted, which the memory of Vilicus does not reach.
pub(in crate::cli) fn told_without_a_risk() -> Told {
    Told {
        facts: Some(facts(false, true)),
        acknowledged: None,
    }
}

/// The check did not run.
pub(in crate::cli) fn told_without_an_answer() -> Told {
    Told {
        facts: None,
        acknowledged: None,
    }
}

/// AC1, AC2 and AC3: which start goes on, and what the journal has of one that does not.
#[test]
fn the_core_waits_for_the_acknowledgement() {
    assert_eq!(found(&encrypted(), None), (String::new(), true));
    // The memory of Vilicus does not reach this one.
    let (said, may_start) = found(&facts(false, true), None);
    assert!(
        may_start && said.contains("/dev/sda5") && said.contains(KEPT_OUT),
        "{said}"
    );
    let host = facts(true, true);
    let (said, may_start) = found(&host, None);
    assert!(!may_start);
    for words in [
        "Vilicus does not start",
        "/dev/sda5",
        "hibernates",
        COMMAND,
        "\"Swap\"",
    ] {
        assert!(said.contains(words), "{said}");
    }
    let of_host = acknowledged_of(&host, false);
    let (said, may_start) = found(&host, Some(&of_host));
    assert!(may_start && said.contains(ACKNOWLEDGED), "{said}");
    // A risk that came since is another one.
    let (said, may_start) = found(&facts(true, false), Some(&of_host));
    assert!(
        !may_start && said.contains("does not hold the memory"),
        "{said}"
    );
    assert!(said.contains("was less than this"), "{said}");
}

/// After a restart the kernel may call a device otherwise, or another one so. An acknowledgement goes by what stays.
#[test]
fn an_area_is_told_by_what_stays() {
    let names = |tree: &Tree| {
        tree.0
            .clear()
            .into_iter()
            .map(|clear| clear.name)
            .collect::<Vec<_>>()
    };
    let areas = [
        "/dev/dm-1",
        "/dev/mapper/plain",
        "/dev/sda5",
        "/dev/nvme0n1",
        "/dev/vda",
        "/dev/loop0",
        "/var/swap one",
    ];
    let areas = areas.map(|area| area.replace(' ', "\\040"));
    let tree = Tree::new("names", &areas.each_ref().map(String::as_str));
    tree.disk();
    tree.device(
        "dm-1",
        &["sda5"],
        &[("dm/uuid", "LVM-abc"), ("dm/name", "vg-swap")],
    );
    tree.device("dm-2", &["sda5"], &[("dm/uuid", ""), ("dm/name", "plain")]);
    tree.device(
        "nvme0n1",
        &[],
        &[("wwid", "eui.1"), ("device/serial", "S1")],
    );
    tree.device("vda", &[], &[]);
    tree.device("loop0", &[], &[("loop/backing_file", "/var/file.img")]);
    let mut expected = [
        "mapped LVM-abc",
        "mapped-name plain",
        ANY_DEVICE,
        "disk eui.1",
        ANY_DEVICE,
        "file /var/file.img",
        "file /var/swap one",
    ];
    assert_eq!(names(&tree), expected);
    let beyond = beyond_of(&tree.0.clear());
    for area in ["/dev/sda5", "/dev/vda", "/dev/loop0", "/var/swap one"] {
        assert!(
            beyond.contains(&format!("acknowledgement of {area} is for")),
            "{beyond}"
        );
    }
    assert_eq!(beyond.lines().count(), 4, "{beyond}");
    // Its disk has a name, and so has what is on it.
    tree.has("sys/devices/sda/device/serial", " A 1 ");
    expected[2] = "disk-serial A 1 partition 5";
    expected[5] = r"on disk-serial\040A\0401\040partition\0405 /var/file.img";
    expected[6] = r"on disk-serial\040A\0401\040partition\0405 /var/swap one";
    assert_eq!(names(&tree), expected);
    assert_eq!(beyond_of(&tree.0.clear()).lines().count(), 1);
}

/// F3: what was acknowledged is what root saw, and holds for nothing that is worse.
#[test]
fn an_acknowledgement_is_of_what_was_shown() {
    let of = |areas: &[(&str, Option<&str>)]| Facts {
        clear: areas
            .iter()
            .map(|(area, why)| Clear {
                area: "/dev/sdx".to_owned(),
                name: (*area).to_owned(),
                unknown: why.map(str::to_owned),
            })
            .collect(),
        ..facts(true, true)
    };
    let (known, unknown) = (("/dev/sda5", None), ("/home/x", Some("closed")));
    let seen = acknowledged_of(&of(&[known, unknown]), true);
    for fewer in [
        &[known][..],
        &[unknown],
        &[("/dev/sda5", Some("gone"))],
        &[],
    ] {
        assert!(of(fewer).may_start(Some(&seen)), "{fewer:?}");
    }
    let other_reason = ("/home/x", Some("another"));
    assert!(of(&[known, other_reason]).may_start(Some(&seen)));
    for worse in [&[known, ("/dev/sdb1", None)][..], &[("/home/x", None)]] {
        assert!(!of(worse).may_start(Some(&seen)), "{worse:?}");
    }
    assert!(!of(&[known]).may_start(None));
    let no_risk = Acknowledged {
        risks: Vec::new(),
        ..seen.clone()
    };
    assert!(!of(&[known]).may_start(Some(&no_risk)));
    // The audit log has no path, which can name a person.
    let mut seen = seen;
    seen.clear[1].area = "/home/x".to_owned();
    let accepted = AcceptedSwap {
        hibernation: true,
        unbounded: false,
        devices: 1,
        files: 1,
    };
    assert_eq!(seen.accepted(), accepted);
}

/// The command and the status take what the check left when they had it run, and nothing from before.
#[test]
fn the_answer_of_the_check_is_of_now() {
    let directory = std::env::temp_dir().join(format!("vilicus-swap-found-{}", std::process::id()));
    fs::create_dir(&directory).expect("made");
    let file = directory.join("found");
    for (can_hibernate, is_bounded) in [(true, false), (false, true)] {
        let mut found = facts(can_hibernate, is_bounded);
        found.clear.push(Clear {
            area: "/home/a b\\c\nclear /dev/x".to_owned(),
            name: "file /home/a b\\c\nclear /dev/x".to_owned(),
            unknown: Some("not \u{e9} known: \t(13)".to_owned()),
        });
        assert_eq!(look_by(&file, || found.leave(&file)), Some(found));
    }
    assert!(Facts::left(&file).is_some());
    assert_eq!(look_by(&file, || Ok(())), None, "the unit is masked");
    // Another command took the answer of the first run away.
    let mut runs = 0;
    let second = look_by(&file, || {
        runs += 1;
        if runs == 1 {
            Ok(())
        } else {
            encrypted().leave(&file)
        }
    });
    assert_eq!(second, Some(encrypted()));
    for text in [
        "",
        "clear /dev/sda5 device\n",
        &format!("{ANSWER_LINE}\nanything\n"),
    ] {
        let write = || {
            fs::remove_file(&file)?;
            fs::write(&file, text)
        };
        assert_eq!(look_by(&file, write), None, "{text}");
    }
    fs::remove_dir_all(directory).expect("removed");
}

#[test]
fn the_acknowledgement_is_read_as_it_was_kept() {
    let directory = std::env::temp_dir().join(format!("vilicus-swap-kept-{}", std::process::id()));
    fs::create_dir(&directory).expect("made");
    let file = directory.join("swap-acknowledged");
    assert_eq!(Acknowledged::read(&file), None);
    for is_recorded in [false, true] {
        for risks in [&Risk::ALL[..], &[Risk::Unbounded], &[]] {
            let mut kept = acknowledged_of(&facts(true, true), is_recorded);
            kept.risks = risks.to_vec();
            kept.clear.push(Clear {
                area: "/var/a b".to_owned(),
                name: "on disk\\040a /var/a b".to_owned(),
                unknown: Some("a reason".to_owned()),
            });
            // A command that was cut off left this.
            fs::write(file.with_extension("new"), "half").expect("written");
            kept.keep(&file).expect("kept");
            assert_eq!(Acknowledged::read(&file), Some(kept));
        }
    }
    let mode = fs::metadata(&file).expect("there").mode();
    assert_eq!(mode & 0o777, 0o400);
    fs::remove_file(&file).expect("removed");
    for text in ["", "hibernation\n", &format!("{FIRST_LINE}\nanything\n")] {
        fs::write(&file, text).expect("written");
        assert_eq!(Acknowledged::read(&file), None, "{text}");
        fs::remove_file(&file).expect("removed");
    }
    fs::remove_dir_all(directory).expect("removed");
}

#[derive(Debug, PartialEq, Eq)]
enum Step {
    Confirmed(String),
    Kept(Acknowledged),
    Started,
    Asked(AdminRequest),
}

struct Scripted {
    facts: Option<Facts>,
    before: Option<Acknowledged>,
    confirms: bool,
    cannot_keep: bool,
    cannot_start: bool,
    answers: VecDeque<Result<AdminReply, AskError>>,
    steps: Vec<Step>,
    said: String,
}

impl Scripted {
    fn new(facts: Facts) -> Self {
        Self {
            facts: Some(facts),
            before: None,
            confirms: true,
            cannot_keep: false,
            cannot_start: false,
            answers: [Ok(AdminReply::SwapAcknowledgementKept)].into(),
            steps: Vec::new(),
            said: String::new(),
        }
    }

    fn run(&mut self) -> Result<(), String> {
        acknowledge(self).map_err(|failure| failure.to_string())
    }
}

impl Swap for Scripted {
    fn facts(&mut self) -> Option<Facts> {
        self.facts.clone()
    }

    fn acknowledged(&mut self) -> Option<Acknowledged> {
        self.before.clone()
    }

    fn keep(&mut self, acknowledged: &Acknowledged) -> io::Result<()> {
        if self.cannot_keep {
            return Err(io::ErrorKind::StorageFull.into());
        }
        self.steps.push(Step::Kept(acknowledged.clone()));
        Ok(())
    }

    fn start(&mut self) -> io::Result<()> {
        self.steps.push(Step::Started);
        if self.cannot_start {
            return Err(io::ErrorKind::Other.into());
        }
        Ok(())
    }
}

impl Host for Scripted {
    fn say(&mut self, text: &str) -> Result<(), Failure> {
        self.said.push_str(text);
        Ok(())
    }

    fn confirm(&mut self, question: &str) -> Result<(), Failure> {
        self.steps.push(Step::Confirmed(question.to_owned()));
        self.confirms.then_some(()).ok_or(Failure::Declined)
    }

    fn answer(&mut self, _: &str) -> Result<String, Failure> {
        panic!("this command confirms and asks nothing else")
    }

    fn secret(&mut self, _: &str) -> Result<SecretText, Failure> {
        panic!("this command has no use for a secret")
    }

    fn ask(&mut self, request: AdminRequest) -> Result<AdminReply, Failure> {
        self.steps.push(Step::Asked(request));
        let answer = self.answers.pop_front().expect("a question of the script");
        answer.map_err(|error| Failure::Asked(Server::Core, error))
    }

    fn ask_audit_writer(&mut self, _: AuditAdminRequest) -> Result<AuditAdminReply, Failure> {
        panic!("this command does without the audit writer")
    }

    fn ask_with_secret(&mut self, _: AdminRequest, _: &SecretText) -> Result<AdminReply, Failure> {
        panic!("this command has no secret to send")
    }

    fn hold_finish(&mut self) -> Result<(), Failure> {
        panic!("this command finishes nothing")
    }

    fn restart_gateway(&mut self) -> Result<(), Failure> {
        panic!("this command starts nothing again")
    }

    fn swap(&mut self) -> Result<&mut dyn Swap, Failure> {
        Ok(self)
    }

    fn local_time(&mut self, _: UtcMillis) -> String {
        panic!("this command tells no local time")
    }

    fn observe(&mut self) -> Result<Observed, Failure> {
        panic!("this command does not look at the whole instance")
    }
}

/// AC3: root sees what they acknowledge, it is kept before the Core starts, and the Core has it in the audit log.
#[test]
fn what_was_shown_is_acknowledged_and_recorded() {
    let mut host = Scripted::new(facts(true, true));
    host.run().expect("done");
    let kept = |is_recorded| Step::Kept(acknowledged_of(&facts(true, true), is_recorded));
    let Step::Confirmed(question) = host.steps.remove(0) else {
        panic!("it did not ask");
    };
    for words in ["/dev/sda5", "hibernates", "\"Swap\""] {
        assert!(question.contains(words), "{question}");
    }
    let steps = [
        kept(false),
        Step::Started,
        Step::Asked(AdminRequest::SwapAcknowledged {
            accepted: acknowledged_of(&facts(true, true), false).accepted(),
        }),
        kept(true),
    ];
    assert_eq!(host.steps, steps);
    assert!(host.said.contains("in the audit log"), "{}", host.said);
}

#[test]
fn nothing_is_acknowledged_without_root_or_without_a_risk() {
    let mut host = Scripted::new(facts(true, true));
    host.confirms = false;
    host.run().expect_err("declined");
    assert_eq!(host.steps.len(), 1);
    for facts in [encrypted(), facts(false, true)] {
        let mut host = Scripted::new(facts);
        let said = host.run().expect_err("nothing to do");
        assert!(
            said.contains("nothing to acknowledge") && host.steps.is_empty(),
            "{said}"
        );
    }
    // Without the word of the check nobody says that all is well.
    let mut host = Scripted::new(facts(true, true));
    host.facts = None;
    let said = host.run().expect_err("not known");
    assert!(
        said.contains("could not be read") && host.steps.is_empty(),
        "{said}"
    );
    let mut host = Scripted::new(facts(true, true));
    host.cannot_keep = true;
    let said = host.run().expect_err("the disk is full");
    assert!(
        said.contains("Nothing was changed") && host.steps.len() == 1,
        "{said}"
    );
}

/// One that is not in the audit log yet is said to be so, and the next run brings it there without a question.
#[test]
fn the_command_run_again_records_it() {
    let no_answer = || [Err(AskError::NoAnswer)].into();
    let other = || [Ok(AdminReply::ListenEndKept)].into();
    for (cannot_start, answers) in [
        (true, VecDeque::new()),
        (false, no_answer()),
        (false, other()),
    ] {
        let mut host = Scripted::new(facts(true, true));
        host.cannot_start = cannot_start;
        host.answers = answers;
        let said = host.run().expect_err("not recorded");
        assert!(
            said.contains("is acknowledged") && said.contains("audit log"),
            "{said}"
        );
        let kept: Vec<_> = host
            .steps
            .into_iter()
            .filter_map(|step| match step {
                Step::Kept(kept) => Some(kept),
                _ => None,
            })
            .collect();
        assert_eq!(kept.len(), 1);
        assert!(!kept[0].is_recorded);
        let mut again = Scripted::new(facts(true, true));
        again.before = kept.into_iter().next();
        again.run().expect("done");
        assert!(matches!(again.steps[0], Step::Kept(_)), "it asked again");
        assert!(matches!(again.steps.last(), Some(Step::Kept(kept)) if kept.is_recorded));
    }
    // The risk is gone, and the audit log still has to have it.
    let before = acknowledged_of(&facts(true, true), false);
    let mut host = Scripted::new(encrypted());
    host.before = Some(before);
    host.run().expect("done");
    assert!(matches!(host.steps.last(), Some(Step::Kept(kept)) if kept.is_recorded));
    // What is worse than before is asked about, and is all that is acknowledged then.
    let mut host = Scripted::new(facts(false, false));
    host.before = Some(acknowledged_of(&facts(true, true), true));
    host.run().expect("done");
    assert!(matches!(host.steps[0], Step::Confirmed(_)));
    let kept = Step::Kept(acknowledged_of(&facts(false, false), true));
    assert_eq!(host.steps.last(), Some(&kept));
}

/// AC4: what the Core tells of in its setup page goes with the acknowledgement.
#[test]
fn the_core_is_told_what_is_in_force() {
    let directory = std::env::temp_dir().join(format!("vilicus-swap-told-{}", std::process::id()));
    fs::create_dir_all(&directory).expect("made");
    let file = directory.join("now");
    for is_accepted in [false, true, true, false, false] {
        tell(&file, is_accepted).expect("told");
        assert_eq!(file.exists(), is_accepted);
    }
    fs::remove_dir_all(directory).expect("removed");
}
