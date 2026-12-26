//! Story 5.7, AC10: what `vilicus instance create` makes, what it refuses, and what a run that did not end
//! leaves to the next one.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

use vilicus_storage::WrapperCounterRow;

use super::*;
use crate::core_db::tests::utc;
use crate::core_db::{CorePaths, store_of};
use crate::keys::tests::key_memory;
use crate::record::tests::scratch_dir;

thread_local! {
    /// What this thread made durable, in order.
    static DURABLE: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn note_durable(file: &File) {
    use std::os::fd::AsRawFd as _;
    let path = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).expect("its path");
    DURABLE.with_borrow_mut(|durable| durable.push(path));
}

/// A sealer that turns the bits of a key, writes the name before it, and fails when it is told to.
#[derive(Default)]
struct Turning {
    /// The credential it seals into something that opens as another key.
    spoils: Option<&'static str>,
    /// The credential it does not open.
    refuses: Option<&'static str>,
    sealed: RefCell<Vec<String>>,
}

fn turned(name: &str, key: &[u8]) -> Vec<u8> {
    [
        name.as_bytes(),
        &key.iter().map(|byte| !byte).collect::<Vec<_>>(),
    ]
    .concat()
}

impl Sealer for Turning {
    fn seal(
        &self,
        name: &str,
        write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<Vec<u8>> {
        let mut key = Vec::new();
        write(&mut key)?;
        self.sealed.borrow_mut().push(name.to_owned());
        if self.spoils == Some(name) {
            key.pop();
        }
        Ok(turned(name, &key))
    }

    fn open(
        &self,
        name: &str,
        sealed: &Path,
        read: &mut dyn FnMut(&mut dyn Read) -> io::Result<()>,
    ) -> io::Result<()> {
        let sealed = fs::read(sealed)?;
        let key = sealed
            .strip_prefix(name.as_bytes())
            .filter(|_| self.refuses != Some(name));
        let key: Vec<u8> = key
            .ok_or(io::ErrorKind::PermissionDenied)?
            .iter()
            .map(|byte| !byte)
            .collect();
        read(&mut &key[..])
    }
}

/// A host of the test's own.
pub(super) struct Host {
    root: PathBuf,
    pub(super) places: Places,
}

impl Host {
    pub(super) fn new(label: &str) -> Self {
        key_memory();
        let root = scratch_dir(label);
        let stores = |name: &str| {
            ["etc", "run"]
                .map(|parent| root.join(parent).join(name))
                .to_vec()
        };
        let places = Places {
            sealed: stores("credstore.encrypted"),
            clear: stores("credstore"),
            data: root.join("data"),
            scratch: root.join("scratch"),
            host_secret: root.join("systemd/credential.secret"),
            secret_copy: root.join("host/credential.secret"),
            secret_scratch: root.join("secret-scratch"),
        };
        for directory in places
            .sealed
            .iter()
            .chain(&places.clear)
            .chain([&places.data])
        {
            fs::create_dir_all(directory).expect("made");
        }
        let audit = places.data.join(AUDIT_DIRECTORY);
        fs::create_dir(&audit).expect("made");
        // The users of the Core and of the audit writer are not root, whom the tests may run as.
        if fs::metadata(&places.data).expect("metadata").uid() == 0 {
            std::os::unix::fs::chown(&places.data, Some(4711), Some(4712)).expect("given");
            std::os::unix::fs::chown(&audit, Some(4713), Some(4714)).expect("given");
        }
        Self { root, places }
    }

    fn begin(&self) -> Creation {
        Creation::begin(self.places.clone()).expect("begun")
    }

    fn create(&self, sealer: &Turning) -> Result<(), InstanceError> {
        self.begin().create(&utc(), sealer)
    }

    /// As the command does it: it asks for no time zone when it ends an earlier run.
    fn finish(&self, sealer: &Turning) -> Result<(), InstanceError> {
        self.begin().finish(sealer)
    }

    /// Leaves what a run leaves that ended before its keys were in place.
    fn leave_unfinished(&self) {
        let creation = self.begin();
        let staged = creation.stage_instance(&utc(), &Turning::default());
        staged.expect("staged");
        put_in_place(&creation.staged_core_db()).expect("in place");
        creation.remove_scratch();
    }

    pub(super) fn sealed(&self, name: &str) -> PathBuf {
        self.places.sealed[0].join(name)
    }

    fn data(&self, name: &str) -> PathBuf {
        self.places.data.join(name)
    }

    /// Every file and what it holds.
    pub(super) fn files(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        fn walk(directory: &Path, found: &mut BTreeMap<PathBuf, Vec<u8>>) {
            for entry in fs::read_dir(directory).expect("read") {
                let path = entry.expect("an entry").path();
                if path.is_dir() {
                    walk(&path, found);
                } else {
                    let content = fs::read(&path).unwrap_or_else(|_| b"no file".to_vec());
                    found.insert(path, content);
                }
            }
        }
        let mut found = BTreeMap::new();
        walk(&self.root, &mut found);
        found
    }

    /// Opens `core.db` as the Core does, under the key in place, and gives its copy of the counter.
    fn counter(&self) -> WrapperCounterRow {
        let sealed = fs::read(self.sealed(INSTANCE_KEY)).expect("the instance key");
        let key: Vec<u8> = sealed[INSTANCE_KEY.len()..]
            .iter()
            .map(|byte| !byte)
            .collect();
        let instance_key = self.root.join("opened");
        fs::write(&instance_key, key).expect("written");
        let paths = CorePaths {
            instance_key: instance_key.clone(),
            data: self.places.data.clone(),
        };
        let counter = store_of(&paths)
            .transaction(|tables| tables.wrapper_counter())
            .expect("read");
        fs::remove_file(instance_key).expect("removed");
        counter
    }
}

fn names(files: &BTreeMap<PathBuf, Vec<u8>>) -> Vec<String> {
    let name = |path: &PathBuf| {
        path.file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned()
    };
    files.keys().map(name).collect()
}

/// In the order of their paths.
const WHOLE: [&str; 4] = [NEW_LOG_PERMIT, "core.db", AUDIT_KEY, INSTANCE_KEY];

#[test]
fn a_new_instance_has_its_keys_and_its_core_db() {
    let host = Host::new("instance-new");
    assert_eq!(*host.begin().found(), Found::Nothing);
    host.create(&Turning::default()).expect("made");
    assert_eq!(names(&host.files()), WHOLE);
    let data = fs::metadata(&host.places.data).expect("metadata");
    let core_db = fs::metadata(host.data("core.db")).expect("metadata");
    assert_eq!(
        (core_db.uid(), core_db.gid(), core_db.mode() & 0o7777),
        (data.uid(), data.gid(), 0o600)
    );
    for name in [INSTANCE_KEY, AUDIT_KEY] {
        assert_eq!(
            fs::metadata(host.sealed(name)).expect("metadata").mode() & 0o7777,
            0o600
        );
    }
    let sealed = |name| fs::read(host.sealed(name)).expect("read");
    assert_ne!(
        sealed(INSTANCE_KEY)[INSTANCE_KEY.len()..],
        sealed(AUDIT_KEY)[AUDIT_KEY.len()..]
    );
    assert_eq!(host.counter().confirmed, Some(0));
    assert!(!host.places.scratch.exists());
}

/// Whatever the state of what is there, nothing changes, and it is named.
#[test]
fn nothing_that_is_there_is_replaced() {
    type Plant = fn(&Host) -> Vec<PathBuf>;
    fn put(path: PathBuf) -> PathBuf {
        fs::write(&path, b"").expect("written");
        path
    }
    let cases: [(&str, Plant); 15] = [
        ("audit-log", |host| vec![put(host.data("audit/audit.db"))]),
        ("log-of-the-audit-log", |host| {
            vec![put(host.data("audit/audit.db-wal"))]
        }),
        ("index-of-the-audit-log", |host| {
            vec![put(host.data("audit/audit.db-shm"))]
        }),
        ("key", |host| vec![put(host.sealed(INSTANCE_KEY))]),
        ("key-in-clear", |host| {
            vec![put(host.places.clear[0].join(INSTANCE_KEY))]
        }),
        ("key-of-run", |host| {
            vec![put(host.places.sealed[1].join(INSTANCE_KEY))]
        }),
        ("core-db", |host| vec![put(host.data("core.db"))]),
        ("log", |host| vec![put(host.data("core.db-wal"))]),
        ("link", |host| {
            let link = host.data("core.db");
            std::os::unix::fs::symlink("/nowhere/at/all", &link).expect("linked");
            vec![link]
        }),
        ("both", |host| {
            vec![put(host.sealed(INSTANCE_KEY)), put(host.data("core.db"))]
        }),
        // The log of a core.db that is lost may hold what it had not taken yet.
        ("lost-with-a-log", |host| {
            let key = put(host.sealed(INSTANCE_KEY));
            vec![
                key,
                put(host.data("core.db-wal")),
                put(host.data("wrappers.db")),
            ]
        }),
        // A household whose instance key is lost gets it back from a backup.
        ("wrappers", |host| vec![put(host.data("wrappers.db"))]),
        // An instance was set up here, and its files were removed (D185).
        ("set-up-before", |host| vec![put(host.data(ENDED_FILE))]),
        ("named-before", |host| {
            vec![put(host.data(SETUP_ENDED_FILE))]
        }),
        ("two-keys", |host| {
            let sealed = put(host.sealed(INSTANCE_KEY));
            let clear = put(host.places.clear[0].join(INSTANCE_KEY));
            vec![sealed, clear, put(host.data("wrappers.db"))]
        }),
    ];
    for (label, plant) in cases {
        let host = Host::new(&format!("instance-{label}"));
        let planted = plant(&host);
        let before = host.files();
        assert_eq!(
            *host.begin().found(),
            Found::Files(planted.clone()),
            "{label}"
        );
        let sealer = Turning::default();
        match host.create(&sealer) {
            Err(InstanceError::Found(files)) => assert_eq!(files, planted, "{label}"),
            other => panic!("{label}: {other:?}"),
        }
        assert_eq!(host.files(), before, "{label}");
        assert!(sealer.sealed.borrow().is_empty());
    }
}

#[test]
fn a_lost_core_db_is_made_again_under_the_key_that_is_there() {
    let host = Host::new("instance-lost");
    host.create(&Turning::default()).expect("made");
    fs::remove_file(host.data("core.db")).expect("lost");
    fs::write(host.data("wrappers.db"), b"a household").expect("written");
    let mut before = host.files();
    assert_eq!(
        *host.begin().found(),
        Found::LostCoreDb(host.sealed(INSTANCE_KEY))
    );

    // A key that does not open leaves all as it was.
    let refuses = Turning {
        refuses: Some(INSTANCE_KEY),
        ..Turning::default()
    };
    assert!(matches!(
        host.create(&refuses),
        Err(InstanceError::NotOpened(INSTANCE_KEY, _))
    ));
    assert_eq!(host.files(), before);

    // What a crash staged is no obstacle.
    fs::write(host.data("core.db.new"), b"half").expect("written");
    let sealer = Turning::default();
    host.create(&sealer).expect("made");
    assert!(sealer.sealed.borrow().is_empty(), "no key was made");
    // The counter is not known: every adult is told once an unlock verified it.
    assert_eq!(host.counter().confirmed, None);
    let mut after = host.files();
    assert!(after.remove(&host.data("core.db")).is_some());
    before.remove(&host.data("core.db"));
    assert_eq!(after, before);
}

/// The key of a restored host may be in clear.
#[test]
fn a_lost_core_db_is_made_under_a_key_in_clear() {
    let host = Host::new("instance-lost-clear");
    fs::write(host.places.clear[0].join(INSTANCE_KEY), [0x42; 32]).expect("written");
    fs::write(host.data("wrappers.db"), b"a household").expect("written");
    host.create(&Turning::default()).expect("made");
    fs::write(host.sealed(INSTANCE_KEY), turned(INSTANCE_KEY, &[0x42; 32])).expect("written");
    assert_eq!(host.counter().confirmed, None);
}

/// Story 6.1 (D171): the permit is the audit writer's, and there is none beside a log.
#[test]
fn a_new_instance_lets_the_audit_writer_begin_a_log_once() {
    let host = Host::new("instance-permit");
    host.create(&Turning::default()).expect("made");
    let of = |path: &Path| fs::metadata(path).expect("metadata");
    let audit = host.data(AUDIT_DIRECTORY);
    let (permit, directory) = (of(&audit.join(NEW_LOG_PERMIT)), of(&audit));
    assert_eq!(
        (permit.uid(), permit.gid(), permit.len()),
        (directory.uid(), directory.gid(), 0)
    );

    // Beside its audit key: a log, or what is left of one that was lost.
    for name in AUDIT_FILES {
        let host = Host::new("instance-with-a-log");
        fs::write(host.sealed(AUDIT_KEY), turned(AUDIT_KEY, &[0x42; 32])).expect("written");
        let log = host.data(AUDIT_DIRECTORY).join(name);
        fs::write(&log, b"a log").expect("written");
        let left = Creation::begin(host.places.clone())
            .and_then(|creation| creation.left_of_the_audit_log())
            .expect("looked");
        let is_whole = name == AUDIT_FILES[0];
        assert_eq!(left, if is_whole { vec![] } else { vec![log.clone()] });
        host.create(&Turning::default()).expect("made");
        assert_eq!(fs::read(&log).expect("read"), b"a log");
        assert!(!host.data(AUDIT_DIRECTORY).join(NEW_LOG_PERMIT).exists());
    }

    // A household that lost its core.db may have lost its log as well: nobody says so for it.
    let host = Host::new("instance-lost-permit");
    fs::write(host.sealed(INSTANCE_KEY), turned(INSTANCE_KEY, &[0x42; 32])).expect("written");
    fs::write(host.data("wrappers.db"), b"a household").expect("written");
    host.create(&Turning::default()).expect("made");
    assert!(!host.data("audit").join(NEW_LOG_PERMIT).exists());
}

/// The user of the Core has the directory above, and may put a link there.
#[test]
fn no_permit_is_written_through_a_link() {
    let host = Host::new("instance-permit-link");
    let elsewhere = host.root.join("elsewhere");
    fs::rename(host.data(AUDIT_DIRECTORY), &elsewhere).expect("moved");
    std::os::unix::fs::symlink(&elsewhere, host.data(AUDIT_DIRECTORY)).expect("linked");
    assert!(matches!(
        host.create(&Turning::default()),
        Err(InstanceError::File(_, _))
    ));
    assert_eq!(fs::read_dir(&elsewhere).expect("read").count(), 0);
    assert!(!host.sealed(INSTANCE_KEY).exists());
}

/// The audit key of a log is kept, sealed or in clear.
#[test]
fn an_audit_key_that_is_there_is_kept() {
    let key = [0x42; 32];
    for (label, is_sealed) in [("sealed", true), ("clear", false)] {
        let host = Host::new(&format!("instance-audit-{label}"));
        let (path, content) = if is_sealed {
            (host.sealed(AUDIT_KEY), turned(AUDIT_KEY, &key))
        } else {
            (host.places.clear[0].join(AUDIT_KEY), key.to_vec())
        };
        fs::write(&path, &content).expect("written");
        let sealer = Turning::default();
        host.create(&sealer).expect("made");
        assert_eq!(*sealer.sealed.borrow(), [INSTANCE_KEY]);
        assert_eq!(fs::read(&path).expect("read"), content);
        assert_eq!(
            host.begin().credentials(AUDIT_KEY).expect("looked"),
            [path],
            "{label}"
        );
    }
}

/// The audit writer would never start with it, so nothing is made: not a new instance, not the `core.db` of a
/// household, not the end of an earlier run.
#[test]
fn an_audit_key_that_does_not_open_is_refused_before_anything_is_made() {
    type Before = fn(&Host);
    let cases: [(&str, Before); 3] = [
        ("new", |_| {}),
        ("lost", |host| {
            fs::write(host.sealed(INSTANCE_KEY), turned(INSTANCE_KEY, &[0x42; 32]))
                .expect("written");
            fs::write(host.data("wrappers.db"), b"a household").expect("written");
        }),
        ("unfinished", |host| {
            host.leave_unfinished();
            fs::remove_file(staged(&host.sealed(AUDIT_KEY))).expect("removed");
        }),
    ];
    for (label, before) in cases {
        for in_clear in [false, true] {
            let host = Host::new(&format!("instance-audit-closed-{label}-{in_clear}"));
            before(&host);
            let store = if in_clear {
                &host.places.clear[0]
            } else {
                &host.places.sealed[0]
            };
            fs::write(store.join(AUDIT_KEY), b"of another host").expect("written");
            let before = host.files();
            let sealer = Turning::default();
            assert!(
                matches!(
                    host.create(&sealer),
                    Err(InstanceError::NotOpened(AUDIT_KEY, _))
                ),
                "{label}"
            );
            assert_eq!(host.files(), before, "{label}");
            assert!(sealer.sealed.borrow().is_empty());
        }
    }
    // Nor does a staged one take its place.
    let host = Host::new("instance-audit-closed-staged");
    host.leave_unfinished();
    fs::write(staged(&host.sealed(AUDIT_KEY)), b"half").expect("written");
    let before = host.files();
    assert!(matches!(
        host.finish(&Turning::default()),
        Err(InstanceError::NotOpened(AUDIT_KEY, _))
    ));
    assert_eq!(host.files(), before);
}

/// A key that would not open on this host is found out before anything is in place.
#[test]
fn a_key_that_does_not_open_leaves_nothing() {
    for name in [INSTANCE_KEY, AUDIT_KEY] {
        let host = Host::new(&format!("instance-spoiled-{name}"));
        for sealer in [
            Turning {
                spoils: Some(name),
                ..Turning::default()
            },
            Turning {
                refuses: Some(name),
                ..Turning::default()
            },
        ] {
            match host.create(&sealer) {
                Err(InstanceError::NotOpened(of, _)) => assert_eq!(of, name),
                other => panic!("{name}: {other:?}"),
            }
            assert!(
                host.files().is_empty(),
                "{name}: {:?}",
                names(&host.files())
            );
        }
        host.create(&Turning::default()).expect("made");
    }
}

/// Stops a creation at each of its steps: what is left always lets the next run make a whole instance, and
/// no instance key is in place before all the rest is.
#[test]
fn a_run_that_did_not_end_is_ended_or_begun_again_by_the_next() {
    // Staged, then put in place one after the other.
    for in_place in 0..=2 {
        let host = Host::new(&format!("instance-crash-{in_place}"));
        let creation = host.begin();
        creation
            .stage_instance(&utc(), &Turning::default())
            .expect("staged");
        let steps = [host.data("core.db"), host.sealed(AUDIT_KEY)];
        for path in &steps[..in_place] {
            put_in_place(&staged(path)).expect("in place");
        }
        drop(creation);
        let made = fs::read(staged(&host.data("core.db")))
            .or_else(|_| fs::read(host.data("core.db")))
            .expect("read");

        let sealer = Turning::default();
        let expected = if in_place == 0 {
            Found::Nothing
        } else {
            Found::Unfinished
        };
        assert_eq!(*host.begin().found(), expected, "{in_place}");
        if in_place == 0 {
            host.create(&sealer).expect("made");
        } else {
            host.finish(&sealer).expect("ended");
        }
        assert_eq!(names(&host.files()), WHOLE, "{in_place}");
        assert!(!host.places.scratch.exists());
        assert_eq!(host.counter().confirmed, Some(0));
        let is_kept = fs::read(host.data("core.db")).expect("read") == made;
        assert_eq!(is_kept, in_place > 0);
        assert_eq!(
            sealer.sealed.borrow().len(),
            if in_place == 0 { 2 } else { 0 }
        );
        assert!(matches!(host.begin().found(), Found::Files(_)));
    }
    // And while it stages, whole or not.
    for left in [AUDIT_KEY, INSTANCE_KEY, "core.db"] {
        let host = Host::new(&format!("instance-half-{left}"));
        let path = if left == "core.db" {
            host.data(left)
        } else {
            host.sealed(left)
        };
        fs::write(staged(&path), b"half").expect("written");
        host.create(&Turning::default()).expect("made");
        assert_eq!(names(&host.files()), WHOLE, "{left}");
    }
}

/// Each name that is taken stops `publish` where it stands: the names are given in this order, the instance
/// key last, since a host with its instance key and its `core.db` counts as whole.
#[test]
fn the_instance_key_is_in_place_after_all_the_rest() {
    for taken in 0..3 {
        let host = Host::new(&format!("instance-order-{taken}"));
        let creation = host.begin();
        creation
            .stage_instance(&utc(), &Turning::default())
            .expect("staged");
        let order = [
            host.data("core.db"),
            host.sealed(AUDIT_KEY),
            host.sealed(INSTANCE_KEY),
        ];
        fs::create_dir(&order[taken]).expect("taken");
        match creation.publish() {
            Err(InstanceError::Found(files)) => assert_eq!(files, [order[taken].clone()]),
            other => panic!("{other:?}"),
        }
        for (index, path) in order.iter().enumerate() {
            assert_eq!(path.is_file(), index < taken, "{}", path.display());
            assert_eq!(staged(path).is_file(), index >= taken, "{}", path.display());
        }
    }
}

/// A crash of the host loses nothing that a later step relies on: each file is on the disk before its name is,
/// and each name before the next.
#[test]
fn each_step_is_durable_before_the_next() {
    let host = Host::new("instance-durable");
    let store = host.places.sealed[0].clone();
    fs::remove_dir(&store).expect("removed");
    DURABLE.take();
    host.create(&Turning::default()).expect("made");
    let data = host.places.data.clone();
    assert_eq!(
        DURABLE.take(),
        [
            // The directory of the keys, which the host did not have.
            store.parent().expect("its parent").to_owned(),
            staged(&host.sealed(AUDIT_KEY)),
            staged(&host.sealed(INSTANCE_KEY)),
            staged(&host.data("core.db")),
            data.clone(),
            store.clone(),
            data.clone(),
            data.join(AUDIT_DIRECTORY).join(NEW_LOG_PERMIT),
            data.join(AUDIT_DIRECTORY),
            store.clone(),
            store,
        ]
    );
    // And what is noted there is done: the kernel has no fsync for this directory, and says so.
    let refused = make_durable(&File::open("/proc/self").expect("open"));
    assert_eq!(
        refused.expect_err("no fsync").kind(),
        io::ErrorKind::InvalidInput
    );
}

/// The files made there belong to nobody else, whatever the mode SQLite gives them.
#[test]
fn the_scratch_directory_is_for_root_alone() {
    let host = Host::new("instance-scratch");
    let creation = host.begin();
    let mode = || {
        let scratch = creation.scratch().expect("made");
        fs::metadata(scratch).expect("metadata").mode() & 0o7777
    };
    assert_eq!(mode(), 0o700);
    // One that was there is made again.
    fs::set_permissions(
        &host.places.scratch,
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .expect("opened");
    assert_eq!(mode(), 0o700);
}

/// The Core's user owns the directory of `core.db`, and may put anything there while a run is unfinished.
#[test]
fn only_a_file_is_taken_for_the_core_db_of_an_earlier_run() {
    type Plant = fn(&Path);
    let cases: [(&str, Plant); 4] = [
        ("link", |path| {
            let kept = path.with_extension("kept");
            fs::rename(path, &kept).expect("moved");
            std::os::unix::fs::symlink(kept, path).expect("linked");
        }),
        ("pipe", |path| {
            fs::remove_file(path).expect("removed");
            let made = std::process::Command::new("mkfifo").arg(path).status();
            assert!(made.expect("mkfifo").success());
        }),
        ("directory", |path| {
            fs::remove_file(path).expect("removed");
            fs::create_dir(path).expect("made");
        }),
        ("long", |path| {
            let file = OpenOptions::new().write(true).open(path).expect("open");
            file.set_len(MAX_NEW_CORE_DB_LEN + 1).expect("made longer");
        }),
    ];
    for (label, plant) in cases {
        let host = Host::new(&format!("instance-core-db-{label}"));
        host.leave_unfinished();
        plant(&host.data("core.db"));
        match host.finish(&Turning::default()) {
            Err(InstanceError::File(path, _)) => assert_eq!(path, host.data("core.db"), "{label}"),
            other => panic!("{label}: {other:?}"),
        }
        assert!(!host.sealed(INSTANCE_KEY).exists(), "{label}");
        assert!(!host.places.scratch.exists(), "{label}");
    }
}

/// A `core.db` somebody put there after a run that did not end is not given that run's key.
#[test]
fn a_core_db_of_another_key_is_not_taken_for_the_unfinished_one() {
    let (host, other) = (Host::new("instance-foreign"), Host::new("instance-other"));
    other.create(&Turning::default()).expect("made");
    host.begin()
        .stage_instance(&utc(), &Turning::default())
        .expect("staged");
    fs::rename(other.data("core.db"), host.data("core.db")).expect("moved");
    fs::remove_file(host.data("core.db.new")).expect("removed");
    fs::remove_dir_all(&host.places.scratch).expect("removed");
    let before = host.files();
    assert_eq!(*host.begin().found(), Found::Unfinished);
    assert!(matches!(
        host.create(&Turning::default()),
        Err(InstanceError::OtherKey(_))
    ));
    assert_eq!(host.files(), before);
}

/// What takes the name meanwhile stays.
#[test]
fn nothing_takes_the_place_of_a_file_that_came_meanwhile() {
    let host = Host::new("instance-meanwhile");
    let creation = host.begin();
    fs::write(host.data("core.db"), b"came").expect("written");
    let refused = creation.create(&utc(), &Turning::default());
    assert!(matches!(refused, Err(InstanceError::Found(files)) if files == [host.data("core.db")]));
    assert_eq!(fs::read(host.data("core.db")).expect("read"), b"came");
    assert!(!host.sealed(INSTANCE_KEY).exists());
}

/// A link of the Core's user at a staged name leads root nowhere.
#[test]
fn a_planted_link_is_not_followed() {
    let host = Host::new("instance-planted");
    let target = host.root.join("target");
    fs::write(&target, b"of root").expect("written");
    std::os::unix::fs::symlink(&target, host.data("core.db.new")).expect("linked");
    host.create(&Turning::default()).expect("made");
    assert_eq!(fs::read(&target).expect("read"), b"of root");
    assert!(
        !fs::symlink_metadata(host.data("core.db"))
            .expect("made")
            .is_symlink()
    );
}

/// One planted once the command has looked, which is when it could still be.
#[test]
fn a_file_is_new_or_not_written() {
    let host = Host::new("instance-new-file");
    let target = host.root.join("target");
    fs::write(&target, b"of root").expect("written");
    let link = host.data("core.db.new");
    std::os::unix::fs::symlink(&target, &link).expect("linked");
    for path in [&link, &target] {
        let refused = write_new(path, b"another", None);
        assert!(matches!(refused, Err(InstanceError::File(_, error))
            if error.kind() == io::ErrorKind::AlreadyExists));
    }
    assert_eq!(fs::read(&target).expect("read"), b"of root");
}

#[test]
fn neither_a_core_nor_a_second_command_runs_meanwhile() {
    let host = Host::new("instance-locked");
    let first = host.begin();
    assert!(matches!(
        Creation::begin(host.places.clone()),
        Err(InstanceError::Running)
    ));
    drop(first);
    host.begin();
}

#[test]
fn a_directory_that_is_not_the_core_s_is_refused() {
    let mut places = Host::new("instance-directory").places;
    places.data = "/".into();
    let refused = |places: &Places| match Creation::begin(places.clone()) {
        Err(InstanceError::NoDataDirectory(path)) => assert_eq!(path, places.data),
        other => panic!("{other:?}"),
    };
    refused(&places);
    places.data = "/nowhere/at/all".into();
    refused(&places);
}

/// The key is handed over once, whatever the sealer does.
#[test]
fn a_key_is_not_written_twice() {
    struct Twice(Cell<bool>);
    impl Sealer for Twice {
        fn seal(
            &self,
            _: &str,
            write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
        ) -> io::Result<Vec<u8>> {
            write(&mut io::sink())?;
            self.0.set(write(&mut io::sink()).is_err());
            Err(io::ErrorKind::Other.into())
        }
        fn open(
            &self,
            _: &str,
            _: &Path,
            _: &mut dyn FnMut(&mut dyn Read) -> io::Result<()>,
        ) -> io::Result<()> {
            unreachable!("nothing was sealed")
        }
    }
    let host = Host::new("instance-twice");
    let sealer = Twice(Cell::new(false));
    let refused = host.begin().create(&utc(), &sealer);
    assert!(matches!(
        refused,
        Err(InstanceError::NotSealed(AUDIT_KEY, _))
    ));
    assert!(sealer.0.get() && host.files().is_empty());
}

/// The names the shipped units take their credentials by, and the paths the Core reads its own at.
#[test]
fn the_units_take_the_credentials_made_here() {
    let unit = |name: &str| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/systemd")
            .join(name);
        fs::read_to_string(path).expect("the unit")
    };
    let imports = |text: &str| -> Vec<String> {
        text.lines()
            .filter_map(|line| line.strip_prefix("ImportCredential="))
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(imports(&unit("vilicus-core.service")), [INSTANCE_KEY]);
    assert_eq!(imports(&unit("vilicus-audit.service")), [AUDIT_KEY]);
    assert!(CorePaths::installed().instance_key.ends_with(INSTANCE_KEY));
    assert_eq!(CorePaths::installed().data, Places::installed().data);
}
