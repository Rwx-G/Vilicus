//! Story 12.7 with a systemd of the tests' own, which deletes a secret of another machine as the real one does. What
//! the real one does is tried in `ci/vm/gates/host_secret.sh`.

use std::cell::{Cell, RefCell};

use super::super::tests::Host;
use super::*;

/// systemd on a host with one machine id at a time.
struct Systemd {
    machine: Cell<u8>,
    /// 0 when it does not tell it.
    version: u32,
    host_secret: PathBuf,
    /// What the next secret it draws is filled with.
    next: Cell<u8>,
    /// Every file that was read as the secret of the host, in order.
    read: RefCell<Vec<PathBuf>>,
    /// The number of seals after which it fails.
    seals: Cell<usize>,
    /// It gives another key when it opens what was sealed again.
    spoils: bool,
}

impl Systemd {
    fn of(host: &Host) -> Self {
        fs::create_dir_all(host.places.host_secret.parent().expect("a parent")).expect("made");
        Self {
            machine: Cell::new(1),
            version: TRIED_SYSTEMD[0],
            host_secret: host.places.host_secret.clone(),
            next: Cell::new(0x51),
            read: RefCell::default(),
            seals: Cell::new(usize::MAX),
            spoils: false,
        }
    }

    /// Draws a secret for the machine id of today.
    fn draw(&self) -> u8 {
        let filled = self.next.replace(self.next.get() + 1);
        let mut content = vec![self.machine.get(); HEAD_LEN];
        content.resize(usize::try_from(SECRET_LEN).expect("a length"), filled);
        write_secret(&self.host_secret, &content);
        filled
    }

    /// What the secret at `path` is filled with. One of another machine id is deleted, and one that others than its
    /// owner may read, or anybody write, is not taken.
    fn secret(&self, path: &Path) -> io::Result<u8> {
        self.read.borrow_mut().push(path.to_owned());
        if mode_of(path)? != SECRET_MODE {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let content = fs::read(path)?;
        if content[..HEAD_LEN] != [self.machine.get(); HEAD_LEN] {
            fs::remove_file(path)?;
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(content[HEAD_LEN])
    }
}

impl Sealer for Systemd {
    fn seal(
        &self,
        name: &str,
        write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<Vec<u8>> {
        let left = self.seals.get();
        self.seals
            .set(left.checked_sub(1).ok_or(io::ErrorKind::StorageFull)?);
        let filled = match self.secret(&self.host_secret) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => self.draw(),
            secret => secret?,
        };
        let mut key = Vec::new();
        write(&mut key)?;
        Ok([SEALED_UNDER_IT, &[filled], name.as_bytes(), b" ", &key].concat())
    }

    fn open(
        &self,
        name: &str,
        sealed: &Path,
        read: &mut dyn FnMut(&mut dyn Read) -> io::Result<()>,
    ) -> io::Result<()> {
        self.open_with(&self.host_secret, name, sealed, read)
    }
}

impl HostSealer for Systemd {
    fn head(&self) -> io::Result<[u8; HEAD_LEN]> {
        // Zero for a host without a machine id.
        match self.machine.get() {
            0 => Err(io::ErrorKind::NotFound.into()),
            machine => Ok([machine; HEAD_LEN]),
        }
    }

    fn version(&self) -> io::Result<u32> {
        match self.version {
            0 => Err(io::ErrorKind::TimedOut.into()),
            version => Ok(version),
        }
    }

    fn open_with(
        &self,
        secret: &Path,
        name: &str,
        sealed: &Path,
        read: &mut dyn FnMut(&mut dyn Read) -> io::Result<()>,
    ) -> io::Result<()> {
        let filled = self.secret(secret)?;
        let content = fs::read(sealed)?;
        let start = [SEALED_UNDER_IT, &[filled], name.as_bytes(), b" "].concat();
        let key = content.strip_prefix(&start[..]);
        let mut key = key.ok_or(io::ErrorKind::PermissionDenied)?.to_vec();
        if self.spoils && secret == self.host_secret {
            key[0] ^= 1;
        }
        read(&mut &key[..])
    }
}

fn mode_of(path: &Path) -> io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    Ok(fs::metadata(path)?.mode() & 0o7777)
}

/// A secret with `content` in the place of the one at `path`.
fn write_secret(path: &Path, content: &[u8]) {
    let _ = fs::remove_file(path);
    let mut options = OpenOptions::new();
    let mut file = options
        .write(true)
        .create_new(true)
        .mode(SECRET_MODE)
        .open(path)
        .expect("made");
    file.write_all(content).expect("written");
}

const KEYS: [&str; 2] = [INSTANCE_KEY, AUDIT_KEY];

/// A host whose two keys are sealed under the secret of its first machine id.
fn host(label: &str) -> (Host, Systemd) {
    let host = Host::new(label);
    let systemd = Systemd::of(&host);
    for (index, name) in KEYS.into_iter().enumerate() {
        seal(&host, &systemd, name, 0x41 + index as u8);
    }
    systemd.read.take();
    (host, systemd)
}

fn seal(host: &Host, systemd: &Systemd, name: &str, key: u8) {
    let sealed = systemd.seal(name, &mut |pipe| pipe.write_all(&[key; 32]));
    fs::write(host.sealed(name), sealed.expect("sealed")).expect("written");
}

/// Which of the two keys the secret of the host opens, as the keys they were.
fn opened(host: &Host, systemd: &Systemd) -> [bool; 2] {
    let mut index = 0;
    KEYS.map(|name| {
        index += 1;
        let mut key = Vec::new();
        let mut keep = |opened: &mut dyn Read| opened.read_to_end(&mut key).map(drop);
        let is_open = systemd.open(name, &host.sealed(name), &mut keep).is_ok();
        is_open && key == [0x40 + index; 32]
    })
}

fn copied(host: &Host) -> Option<Vec<u8>> {
    fs::read(&host.places.secret_copy).ok()
}

fn secret(host: &Host) -> Option<Vec<u8>> {
    fs::read(&host.places.host_secret).ok()
}

/// The secrets of before that are kept.
fn before(host: &Host) -> Vec<Vec<u8>> {
    let aside = aside(&host.places).expect("read").into_iter();
    aside
        .map(|path| {
            assert_eq!(mode_of(&path).expect("metadata"), SECRET_MODE);
            fs::read(path).expect("read")
        })
        .collect()
}

fn restore(host: &Host, systemd: &Systemd) -> Result<Restored, RestoreError> {
    Restoration::begin(host.places.clone(), systemd)?.run()
}

/// AC2: the first start makes the copy, for its owner alone, and a later one opens no key.
#[test]
fn the_first_start_makes_the_copy_and_later_ones_open_nothing() {
    let (host, systemd) = host("secret-first");
    assert_eq!(check(&host.places, &systemd), OnHost::Copied);
    assert_eq!(copied(&host), secret(&host));
    let mode = |path: &Path| mode_of(path).expect("metadata");
    let copy = &host.places.secret_copy;
    // systemd's own mode of the file, whatever the constant says.
    assert_eq!((mode(copy), SECRET_MODE), (0o400, 0o400));
    assert_eq!(mode(copy.parent().expect("a parent")), 0o700);

    systemd.read.take();
    let before = host.files();
    for _ in 0..3 {
        assert_eq!(check(&host.places, &systemd), OnHost::AsItWas);
    }
    assert!(systemd.read.borrow().is_empty(), "a key was opened");
    assert_eq!(host.files(), before);
}

/// AC2: a difference anywhere in the file is seen, the last byte included.
#[test]
fn a_copy_that_differs_in_one_byte_is_made_again() {
    let (host, systemd) = host("secret-byte");
    check(&host.places, &systemd);
    let whole = secret(&host).expect("a secret");
    for at in [0, HEAD_LEN, 255, 256, whole.len() - 1] {
        let mut other = whole.clone();
        other[at] ^= 1;
        write_secret(&host.places.secret_copy, &other);
        assert_eq!(check(&host.places, &systemd), OnHost::Copied, "{at}");
        assert_eq!(copied(&host).as_ref(), Some(&whole), "{at}");
    }
}

/// AC2: the copy that opens the keys stays when the host has another secret, and also if one key alone is of that one.
#[test]
fn a_secret_that_does_not_open_both_keys_is_not_copied() {
    let (host, systemd) = host("secret-other");
    check(&host.places, &systemd);
    let copy = copied(&host);
    systemd.draw();
    assert!(matches!(check(&host.places, &systemd), OnHost::Not(_)));
    seal(&host, &systemd, INSTANCE_KEY, 0x41);
    assert!(matches!(check(&host.places, &systemd), OnHost::Not(_)));
    assert_eq!(copied(&host), copy);
}

/// AC3: under another machine id nothing has systemd read the secret, and the first id makes all well again.
#[test]
fn a_secret_of_another_machine_id_is_never_read() {
    let (host, systemd) = host("secret-machine");
    let held = OnHost::Held { unkept: None };
    systemd.machine.set(2);
    let of_the_host = secret(&host).expect("a secret");
    let mut files = host.files();
    for _ in 0..3 {
        assert_eq!(check(&host.places, &systemd), held);
    }
    // It is kept once, since another service may have it deleted. That is not the copy yet: nothing opened a key.
    assert_eq!(before(&host), [of_the_host]);
    assert_eq!(copied(&host), None);
    files.extend(
        host.files()
            .into_iter()
            .filter(|(path, _)| path.parent() == host.places.secret_copy.parent()),
    );
    assert_eq!(judge(&host.places, &systemd), Judged::OtherMachine);
    let told = tell(&host.places, &systemd);
    assert_eq!((told.closed.len(), told.copy), (0, Copied::None));
    assert!(told.has_way);
    assert!(
        !systemd.read.borrow().contains(&host.places.host_secret),
        "it was read"
    );
    assert_eq!(host.files(), files);

    systemd.machine.set(1);
    assert_eq!(check(&host.places, &systemd), OnHost::Copied);
    assert_eq!(opened(&host, &systemd), [true; 2]);
    systemd.machine.set(2);
    assert_eq!(check(&host.places, &systemd), held);
}

/// AC3: a sealed key of the certificate alone is enough, since the Gateway has it read as well.
#[test]
fn any_credential_of_vilicus_under_the_secret_counts() {
    let host = Host::new("secret-tls");
    let systemd = Systemd::of(&host);
    assert_eq!(check(&host.places, &systemd), OnHost::AsItWas);
    seal(&host, &systemd, "vilicus.tls-key", 1);
    assert_eq!(check(&host.places, &systemd), OnHost::AsItWas);
    assert_eq!(copied(&host), None);
    systemd.machine.set(2);
    assert_eq!(check(&host.places, &systemd), OnHost::Held { unkept: None });
    // One of another service, one in clear, and one that a TPM opens.
    fs::rename(host.sealed("vilicus.tls-key"), host.sealed("other.key")).expect("moved");
    for kind in SEALED_TO_A_TPM {
        fs::write(host.sealed(INSTANCE_KEY), [kind, b"AAAA"].concat()).expect("written");
        assert_eq!(judge(&host.places, &systemd), Judged::Unused);
        assert_eq!(check(&host.places, &systemd), OnHost::AsItWas);
        assert_eq!(untried_version(&host.places, &systemd), None);
    }
}

/// R200: a systemd that seals in a way nobody knows here is said, and does not pass for a host with a TPM.
#[test]
fn a_credential_of_a_kind_that_is_not_known_is_said() {
    let (host, systemd) = host("secret-kind");
    for name in KEYS {
        fs::write(host.sealed(name), b"AAAAAAAAAAAAAAAAAAAAAAAA").expect("written");
    }
    let files = host.files();
    let OnHost::Not(said) = check(&host.places, &systemd) else {
        panic!("it is silent");
    };
    assert!(said.contains(AUDIT_KEY), "{said}");
    assert!(systemd.read.borrow().is_empty());
    assert_eq!(host.files(), files);
}

/// R200: on a systemd nobody tried the start goes on, and may cost the secret. It is kept before, once, and what is kept
/// brings the keys back.
#[test]
fn an_untried_systemd_does_not_take_the_only_secret() {
    let (host, mut systemd) = host("secret-untried");
    assert_eq!(untried_version(&host.places, &systemd), None);
    systemd.version = 999;
    let untried = Some(Untried::Version(999));
    assert_eq!(untried_version(&host.places, &systemd), untried);
    assert_eq!(tell(&host.places, &systemd).untried, untried);
    let of_the_host = secret(&host).expect("a secret");
    systemd.machine.set(2);
    for _ in 0..2 {
        let OnHost::Not(said) = check(&host.places, &systemd) else {
            panic!("it held the start back");
        };
        assert!(said.contains("credential.secret.before-1"), "{said}");
        assert_eq!(before(&host), std::slice::from_ref(&of_the_host));
    }
    assert_eq!(opened(&host, &systemd), [false; 2]);
    assert_eq!(secret(&host), None, "the start did not go on");
    restore(&host, &systemd).expect("restored");
    assert_eq!(opened(&host, &systemd), [true; 2]);
}

/// AC3: whatever is wrong with the check itself holds no start back.
#[test]
fn a_fault_of_the_check_holds_no_start_back() {
    type Spoil = fn(&Host, &mut Systemd);
    let cases: [(&str, Spoil); 7] = [
        ("size", |host, _| {
            let mut content = secret(host).expect("a secret");
            content.push(0);
            write_secret(&host.places.host_secret, &content);
        }),
        ("gone", |host, _| {
            fs::remove_file(&host.places.host_secret).expect("removed")
        }),
        ("link", |host, _| {
            let moved = host.places.host_secret.with_extension("moved");
            fs::rename(&host.places.host_secret, &moved).expect("moved");
            std::os::unix::fs::symlink(moved, &host.places.host_secret).expect("linked");
        }),
        ("no-machine-id", |_, systemd| systemd.machine.set(0)),
        // On a version nobody tried a head that does not fit proves nothing.
        ("version", |_, systemd| {
            systemd.machine.set(2);
            systemd.version = 999;
        }),
        ("no-directory", |host, _| {
            fs::write(
                host.places.secret_copy.parent().expect("a parent"),
                b"a file",
            )
            .expect("written");
        }),
        ("copy-is-a-directory", |host, _| {
            fs::create_dir_all(&host.places.secret_copy).expect("made");
        }),
    ];
    for (label, spoil) in cases {
        let (host, mut systemd) = host(&format!("secret-fault-{label}"));
        spoil(&host, &mut systemd);
        let found = check(&host.places, &systemd);
        assert!(matches!(found, OnHost::Not(_)), "{label}: {found:?}");
        assert!(
            !super::super::staged(&host.places.secret_copy).exists(),
            "{label}"
        );
    }
}

/// AC4: each way the keys were closed ends with keys that open, as the keys they were, and a copy of the new secret.
#[test]
fn the_keys_are_sealed_again_from_the_copy() {
    type Lose = fn(&Host, &Systemd);
    let cases: [(&str, bool, bool, Lose); 4] = [
        ("same-machine", false, false, |host, _| {
            fs::remove_file(&host.places.host_secret).expect("removed");
        }),
        ("other-machine", true, false, |host, systemd| {
            fs::remove_file(&host.places.host_secret).expect("removed");
            systemd.machine.set(2);
        }),
        ("other-secret", true, false, |_, systemd| {
            systemd.machine.set(2);
            systemd.draw();
        }),
        // Held back in time: systemd deletes the one of before as it seals.
        ("held", true, true, |_, systemd| systemd.machine.set(2)),
    ];
    for (label, is_other_machine, ends, lose) in cases {
        let (host, systemd) = host(&format!("secret-restore-{label}"));
        check(&host.places, &systemd);
        let of_before = copied(&host).expect("a copy");
        lose(&host, &systemd);
        let had = (label == "other-secret").then(|| secret(&host));
        systemd.read.take();
        let files = host.files();
        let restoration = Restoration::begin(host.places.clone(), &systemd).expect("begun");
        assert!(restoration.is_needed(), "{label}");
        let meant = &restoration.meant;
        assert_eq!(meant.is_other_machine, is_other_machine, "{label}");
        assert_eq!(meant.ends.is_some(), ends, "{label}");
        // Before the answer nothing changed but what is in memory.
        let mut now = host.files();
        now.retain(|path, _| !path.starts_with(&host.places.secret_scratch));
        assert_eq!(now, files, "{label}");

        let done = restoration.run().expect("restored");
        let expected = Restored::Sealed {
            without_copy: None,
            aside: aside(&host.places).expect("read"),
        };
        assert_eq!(done, expected, "{label}");
        // What opened other things until now is still there, once.
        assert_eq!(before(&host), [of_before], "{label}");
        assert_eq!(opened(&host, &systemd), [true; 2], "{label}");
        assert_eq!(copied(&host), secret(&host), "{label}");
        if let Some(had) = had {
            assert_eq!(
                secret(&host),
                had,
                "what another service sealed opens no more"
            );
        }
        assert!(!host.places.secret_scratch.exists(), "{label}");
        assert!(
            !systemd.read.borrow().contains(&host.places.secret_copy),
            "systemd was given the only copy"
        );
        assert_eq!(check(&host.places, &systemd), OnHost::AsItWas, "{label}");
        assert_eq!(
            restore(&host, &systemd).expect("done"),
            Restored::NothingToDo
        );
        let names: Vec<_> = host.files().into_keys().collect();
        assert!(
            !names
                .iter()
                .any(|path| path.to_string_lossy().ends_with(RESEALED)),
            "{names:?}"
        );
    }
}

/// AC4: a run that ends anywhere leaves keys that the next run brings back.
#[test]
fn a_run_that_was_cut_off_is_ended_by_the_next() {
    // It seals nothing, or one key alone: nothing is in place yet.
    for seals in 0..KEYS.len() {
        let (host, systemd) = host(&format!("secret-cut-seal-{seals}"));
        check(&host.places, &systemd);
        fs::remove_file(&host.places.host_secret).expect("removed");
        let keys = KEYS.map(|name| fs::read(host.sealed(name)).expect("read"));
        systemd.seals.set(seals);
        assert!(restore(&host, &systemd).is_err());
        assert_eq!(
            KEYS.map(|name| fs::read(host.sealed(name)).expect("read")),
            keys
        );
        systemd.seals.set(usize::MAX);
        restore(&host, &systemd).expect("restored");
        assert_eq!(opened(&host, &systemd), [true; 2]);
    }
    // One key took its place, or both, and the copy did not; a file is left of the run.
    for in_place in 1..=KEYS.len() {
        let (host, systemd) = host(&format!("secret-cut-place-{in_place}"));
        check(&host.places, &systemd);
        let copy = copied(&host);
        fs::remove_file(&host.places.host_secret).expect("removed");
        for (index, name) in KEYS.into_iter().enumerate().take(in_place) {
            seal(&host, &systemd, name, 0x41 + index as u8);
        }
        fs::write(host.sealed(&format!("{AUDIT_KEY}{RESEALED}")), b"half").expect("written");
        assert_eq!(copied(&host), copy);
        let whole = in_place == KEYS.len();
        let expected = if whole {
            OnHost::Copied
        } else {
            check(&host.places, &systemd)
        };
        assert_eq!(matches!(expected, OnHost::Not(_)), !whole);
        restore(&host, &systemd).expect("restored");
        check(&host.places, &systemd);
        assert_eq!(opened(&host, &systemd), [true; 2], "{in_place}");
        assert_eq!(copied(&host), secret(&host), "{in_place}");
    }
}

/// The secret that is still in its place opens the keys too: on a host that had no copy yet as its machine id changed.
#[test]
fn a_secret_of_another_machine_is_as_good_as_its_copy() {
    let (host, systemd) = host("secret-no-copy");
    let of_before = secret(&host).expect("a secret");
    systemd.machine.set(2);
    let restoration = Restoration::begin(host.places.clone(), &systemd).expect("begun");
    assert!(restoration.meant.is_other_machine);
    assert_eq!(
        restoration.meant.with,
        std::slice::from_ref(&host.places.host_secret)
    );
    restoration.run().expect("restored");
    assert_eq!(opened(&host, &systemd), [true; 2]);
    assert_eq!(copied(&host), secret(&host));
    assert_eq!(before(&host), [of_before]);
}

/// Each key takes the secret that opens it: a run under another machine id was cut off between the two, and the first
/// machine id was put back.
#[test]
fn keys_under_two_secrets_are_both_sealed_again() {
    let (host, systemd) = host("secret-two");
    check(&host.places, &systemd);
    systemd.machine.set(2);
    systemd.draw();
    seal(&host, &systemd, INSTANCE_KEY, 0x41);
    systemd.machine.set(1);
    let (first, second) = (copied(&host).expect("a copy"), secret(&host).expect("one"));
    assert!(tell(&host.places, &systemd).has_way);
    // One key alone is no way back.
    let copy = &host.places.secret_copy;
    fs::remove_file(copy).expect("removed");
    assert!(!tell(&host.places, &systemd).has_way);
    let files = host.files();
    let Err(RestoreError::NotOfCopy(lost)) = restore(&host, &systemd) else {
        panic!("it went on without the other key");
    };
    assert_eq!(lost, [host.sealed(AUDIT_KEY)]);
    assert_eq!(host.files(), files);
    write_secret(copy, &first);
    restore(&host, &systemd).expect("restored");
    assert_eq!(opened(&host, &systemd), [true; 2]);
    assert_eq!(copied(&host), secret(&host));
    let mut kept = before(&host);
    kept.sort();
    assert_eq!(kept, [first, second]);
}

/// One key under the secret of another machine is enough for the warning, whichever of the two it is.
#[test]
fn one_key_of_another_machine_warns_of_a_clone() {
    for name in KEYS {
        let (host, systemd) = host(&format!("secret-warns-{name}"));
        check(&host.places, &systemd);
        systemd.machine.set(2);
        systemd.draw();
        seal(&host, &systemd, name, 0x41);
        systemd.machine.set(1);
        let restoration = Restoration::begin(host.places.clone(), &systemd).expect("begun");
        assert_eq!(restoration.meant.with.len(), 2, "{name}");
        assert!(restoration.meant.is_other_machine, "{name}");
    }
}

/// The copy is replaced last, and the secret of the host is kept before systemd deletes it: whatever a run that fails did
/// to that one, the next still finds what opens the keys.
#[test]
fn a_run_that_fails_leaves_every_secret() {
    for (label, seals) in [("none", 0), ("one", 1)] {
        for has_copy in [true, false] {
            let (host, systemd) = host(&format!("secret-last-{label}-{has_copy}"));
            let first = secret(&host);
            if has_copy {
                check(&host.places, &systemd);
            }
            systemd.machine.set(2);
            if has_copy {
                systemd.draw();
            }
            let copy = copied(&host);
            systemd.seals.set(seals);
            assert!(restore(&host, &systemd).is_err());
            assert_eq!(copied(&host), copy, "{label}");
            let kept = kept(&host.places).expect("read").into_iter();
            assert!(
                kept.map(|path| fs::read(path).ok())
                    .any(|kept| kept == first)
            );
            systemd.seals.set(usize::MAX);
            restore(&host, &systemd).expect("restored");
            assert_eq!(opened(&host, &systemd), [true; 2], "{label}");
        }
    }
}

/// The check replaces the copy as the way back does: after a run that was cut off before its own, or could not make it.
#[test]
fn the_check_keeps_the_copy_that_it_replaces() {
    let (host, systemd) = host("secret-check-replaces");
    check(&host.places, &systemd);
    let first = copied(&host).expect("a copy");
    systemd.draw();
    for (index, name) in KEYS.into_iter().enumerate() {
        seal(&host, &systemd, name, 0x41 + index as u8);
    }
    // Cut off: both keys are in place, and the copy is of before.
    assert_eq!(check(&host.places, &systemd), OnHost::Copied);
    assert_eq!(copied(&host), secret(&host));
    assert_eq!(before(&host), std::slice::from_ref(&first));

    // The new copy cannot be written: a directory has the name it gets first.
    let second = copied(&host).expect("a copy");
    let staged = super::super::staged(&host.places.secret_copy);
    systemd.draw();
    fs::create_dir(&staged).expect("made");
    let Restored::Sealed { without_copy, .. } = restore(&host, &systemd).expect("sealed") else {
        panic!("nothing was sealed");
    };
    assert!(without_copy.is_some());
    // It stays as long as it cannot be set aside.
    assert!(matches!(check(&host.places, &systemd), OnHost::Not(_)));
    assert_eq!(copied(&host).as_ref(), Some(&second));
    fs::remove_dir(&staged).expect("removed");
    // Also where the new copy alone could be written: a link among those of before cannot be compared.
    let link = host
        .places
        .secret_copy
        .with_file_name("credential.secret.before-9");
    std::os::unix::fs::symlink("/nowhere", &link).expect("linked");
    assert!(matches!(check(&host.places, &systemd), OnHost::Not(_)));
    assert_eq!(copied(&host).as_ref(), Some(&second));
    fs::remove_file(&link).expect("removed");
    assert_eq!(check(&host.places, &systemd), OnHost::Copied);
    assert_eq!(copied(&host), secret(&host));
    assert_eq!(before(&host), [first, second]);
}

/// A secret that holds the start back and could not be kept is said, also beside an old copy of another one.
#[test]
fn a_held_secret_that_could_not_be_kept_is_said() {
    let (host, systemd) = host("secret-unkept");
    check(&host.places, &systemd);
    systemd.draw();
    systemd.machine.set(2);
    let staged = super::super::staged(&host.places.secret_copy);
    fs::create_dir(&staged).expect("made");
    let OnHost::Held { unkept: Some(_) } = check(&host.places, &systemd) else {
        panic!("it is silent");
    };
    let told = tell(&host.places, &systemd);
    assert!(!told.is_kept && !is_kept(&host.places));
    fs::remove_dir(&staged).expect("removed");
    assert_eq!(check(&host.places, &systemd), OnHost::Held { unkept: None });
    assert!(tell(&host.places, &systemd).is_kept);
}

/// No secret of before takes the place of another one, and a copy that cannot be set aside is not replaced.
#[test]
fn what_is_set_aside_is_never_overwritten() {
    let (host, systemd) = host("secret-aside");
    check(&host.places, &systemd);
    let mut all = Vec::new();
    for _ in 0..3 {
        all.push(copied(&host).expect("a copy"));
        systemd.draw();
        restore(&host, &systemd).expect("restored");
        assert_eq!(before(&host), all);
    }
    // A name that is taken by something else is passed over.
    let copy = host.places.secret_copy.clone();
    let taken = copy.with_file_name("credential.secret.before-4");
    std::os::unix::fs::symlink("/nowhere", &taken).expect("linked");
    systemd.draw();
    let done = restore(&host, &systemd);
    assert!(done.is_err(), "a link is no secret: {done:?}");
    fs::remove_file(&taken).expect("removed");
    write_secret(&taken, b"something else");
    let restored = restore(&host, &systemd).expect("restored");
    assert_eq!(fs::read(&taken).expect("read"), b"something else");
    let Restored::Sealed { aside, .. } = restored else {
        panic!("nothing was sealed");
    };
    assert_eq!(aside.len(), 5);
}

/// A key that opens as another one once it was sealed never takes the place of the one before.
#[test]
fn a_key_that_changed_as_it_was_sealed_is_not_put_in_place() {
    let (host, mut systemd) = host("secret-spoiled");
    check(&host.places, &systemd);
    fs::remove_file(&host.places.host_secret).expect("removed");
    let keys = KEYS.map(|name| fs::read(host.sealed(name)).expect("read"));
    systemd.spoils = true;
    assert!(matches!(
        restore(&host, &systemd),
        Err(RestoreError::OtherKey(_))
    ));
    assert_eq!(
        KEYS.map(|name| fs::read(host.sealed(name)).expect("read")),
        keys
    );
}

/// AC5, T201: without a copy that opens both keys nothing changes.
#[test]
fn nothing_changes_without_a_copy_that_opens_the_keys() {
    type Spoil = fn(&Host);
    let cases: [(&str, Spoil); 3] = [
        ("none", |host| {
            fs::remove_file(&host.places.secret_copy).expect("removed")
        }),
        ("short", |host| {
            write_secret(&host.places.secret_copy, &[1; 40]);
        }),
        ("planted", |host| {
            let mut other = copied(host).expect("a copy");
            other[HEAD_LEN..].fill(0x13);
            write_secret(&host.places.secret_copy, &other);
        }),
    ];
    for (label, spoil) in cases {
        let (host, systemd) = host(&format!("secret-nothing-{label}"));
        check(&host.places, &systemd);
        fs::remove_file(&host.places.host_secret).expect("removed");
        spoil(&host);
        let before = host.files();
        match restore(&host, &systemd) {
            Err(RestoreError::NoCopy(files)) => assert!(files.len() == 2 && label != "planted"),
            Err(RestoreError::NotOfCopy(files)) => assert!(files.len() == 2 && label == "planted"),
            other => panic!("{label}: {other:?}"),
        }
        assert_eq!(host.files(), before, "{label}");
        let expected = if label == "planted" {
            Copied::OpensThemNot
        } else {
            Copied::None
        };
        let told = tell(&host.places, &systemd);
        assert_eq!(
            (told.judged, told.copy),
            (Judged::Gone, expected),
            "{label}"
        );
    }
    let host = Host::new("secret-nothing-sealed");
    let systemd = Systemd::of(&host);
    assert!(matches!(
        restore(&host, &systemd),
        Err(RestoreError::NothingSealed)
    ));
}

/// Story 11.1: what could not be looked at is told as that, and neither as well nor as something that is not there.
#[test]
fn what_could_not_be_looked_at_is_told_as_that() {
    let (host, mut systemd) = host("secret-not-looked");
    check(&host.places, &systemd);
    let well = tell(&host.places, &systemd);
    assert_eq!(
        (well.judged.clone(), well.copy, well.untried),
        (Judged::Fits, Copied::OpensThem, None)
    );
    systemd.version = 0;
    let untried = tell(&host.places, &systemd).untried;
    assert_eq!(untried, Some(Untried::NotTold));
    systemd.version = TRIED_SYSTEMD[0];
    // Nothing can be put in memory.
    fs::write(&host.places.secret_scratch, b"a file").expect("written");
    let told = tell(&host.places, &systemd);
    assert_eq!((told.judged, told.copy), (Judged::Fits, Copied::Unknown));
    fs::remove_file(&host.places.secret_scratch).expect("removed");
    systemd.machine.set(0);
    let told = tell(&host.places, &systemd);
    assert!(matches!(told.judged, Judged::Unknown(_)));
    assert_eq!(told.copy, Copied::Unknown);
}

/// A copy is for the two keys: without one of them there is none, and none is missing.
#[test]
fn a_host_whose_keys_are_not_under_the_secret_lacks_no_copy() {
    let host = Host::new("secret-no-key");
    let systemd = Systemd::of(&host);
    systemd.draw();
    seal(&host, &systemd, "vilicus.tls-key", 1);
    assert_eq!(check(&host.places, &systemd), OnHost::AsItWas);
    let told = tell(&host.places, &systemd);
    assert_eq!((told.judged, told.copy), (Judged::Fits, Copied::OpensThem));
}

/// What is not sealed again is named, and stays.
#[test]
fn a_credential_that_is_not_a_key_of_the_instance_is_named() {
    let (host, systemd) = host("secret-left");
    seal(&host, &systemd, "vilicus.tls-key", 7);
    check(&host.places, &systemd);
    fs::remove_file(&host.places.host_secret).expect("removed");
    let restoration = Restoration::begin(host.places.clone(), &systemd).expect("begun");
    assert_eq!(restoration.meant.left, [host.sealed("vilicus.tls-key")]);
}

/// The text a credential begins with is that of the id systemd gives it.
#[test]
fn the_text_of_a_sealed_credential_is_that_of_its_id() {
    // CRED_AES256_GCM_BY_HOST of systemd's creds-util.h, its first 15 bytes: 20 letters of Base64.
    const ID: u128 = 0x5a1c_6a86_df9d_4096_b1d5_a65e_0862_f19a;
    // CRED_AES256_GCM_BY_TPM2_HMAC, the same _WITH_PK, and both BY_HOST_AND_.
    const OF_A_TPM: [u128; 4] = [
        0x0c7c_c07b_1176_4591_9c4b_0bea_08bc_20fe,
        0xfaf7_eb93_41e3_412c_a1a4_36f9_5a29_362f,
        0x93a8_9409_4874_4490_90ca_f2fc_93ca_b553,
        0xaf49_50a8_4913_4eb1_a738_4630_4ff3_0c05,
    ];
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let text = |id: u128| -> Vec<u8> {
        let letter =
            |place: u32| usize::try_from(((id >> 8) >> (6 * place)) & 63_u128).expect("six bits");
        (0..20).rev().map(|place| LETTERS[letter(place)]).collect()
    };
    assert_eq!(text(ID), SEALED_UNDER_IT);
    assert_eq!(OF_A_TPM.map(text), SEALED_TO_A_TPM);
}
