//! Story 12.7 with a systemd of the tests' own, which deletes a secret of another machine as the real one does. What
//! the real one does is tried in `ci/vm/gates/host_secret.sh`.

use std::cell::{Cell, RefCell};

use super::super::tests::Host;
use super::*;

/// systemd on a host with one machine id at a time.
struct Systemd {
    machine: Cell<u8>,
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
        Ok(self.version)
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
    assert_eq!(mode(copy), SECRET_MODE);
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
    let held = |has_copy| OnHost::Held { has_copy };
    systemd.machine.set(2);
    let before = host.files();
    for _ in 0..3 {
        assert_eq!(check(&host.places, &systemd), held(false));
    }
    assert_eq!(judge(&host.places, &systemd), Judged::OtherMachine);
    let told = tell(&host.places, &systemd);
    assert_eq!((told.closed.len(), told.copy), (0, Copied::None));
    assert!(systemd.read.borrow().is_empty(), "it was read");
    assert_eq!(host.files(), before);

    systemd.machine.set(1);
    assert_eq!(check(&host.places, &systemd), OnHost::Copied);
    assert_eq!(opened(&host, &systemd), [true; 2]);
    systemd.machine.set(2);
    assert_eq!(check(&host.places, &systemd), held(true));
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
    assert_eq!(
        check(&host.places, &systemd),
        OnHost::Held { has_copy: false }
    );
    // One of another service, one in clear, and one that a TPM opens.
    fs::rename(host.sealed("vilicus.tls-key"), host.sealed("other.key")).expect("moved");
    fs::write(host.sealed(INSTANCE_KEY), b"k6iUCUh0RJCQyvL8k8q1UyAAAAA").expect("written");
    assert_eq!(judge(&host.places, &systemd), Judged::Unused);
    assert_eq!(check(&host.places, &systemd), OnHost::AsItWas);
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
    for (label, is_other_machine, ends_a_secret, lose) in cases {
        let (host, systemd) = host(&format!("secret-restore-{label}"));
        check(&host.places, &systemd);
        lose(&host, &systemd);
        let had = (label == "other-secret").then(|| secret(&host));
        systemd.read.take();
        let before = host.files();
        let restoration = Restoration::begin(host.places.clone(), &systemd).expect("begun");
        assert!(restoration.is_needed(), "{label}");
        assert_eq!(restoration.is_other_machine, is_other_machine, "{label}");
        assert_eq!(restoration.ends_a_secret, ends_a_secret, "{label}");
        // Before the answer nothing changed but what is in memory.
        let mut now = host.files();
        now.retain(|path, _| !path.starts_with(&host.places.secret_scratch));
        assert_eq!(now, before, "{label}");

        let done = restoration.run().expect("restored");
        assert_eq!(done, Restored::Sealed { without_copy: None }, "{label}");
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

/// What is not sealed again is named, and stays.
#[test]
fn a_credential_that_is_not_a_key_of_the_instance_is_named() {
    let (host, systemd) = host("secret-left");
    seal(&host, &systemd, "vilicus.tls-key", 7);
    check(&host.places, &systemd);
    fs::remove_file(&host.places.host_secret).expect("removed");
    let restoration = Restoration::begin(host.places.clone(), &systemd).expect("begun");
    assert_eq!(restoration.left, [host.sealed("vilicus.tls-key")]);
}

/// The text a credential begins with is that of the id systemd gives it.
#[test]
fn the_text_of_a_sealed_credential_is_that_of_its_id() {
    // CRED_AES256_GCM_BY_HOST of systemd's creds-util.h, its first 15 bytes: 20 letters of Base64.
    const ID: u128 = 0x5a1c_6a86_df9d_4096_b1d5_a65e_0862_f19a;
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bits = ID >> 8;
    let text: Vec<u8> = (0..20)
        .rev()
        .map(|place| LETTERS[usize::try_from((bits >> (6 * place)) & 63).expect("six bits")])
        .collect();
    assert_eq!(text, SEALED_UNDER_IT);
}
