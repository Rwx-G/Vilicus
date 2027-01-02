//! What seals the keys of an instance for this host: systemd-creds (spine AD-22, D96, D170).

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use vilicus_core::instance::{HEAD_LEN, HostSealer, Sealer};

use super::program::{Program, Words};

const SEALER: &str = "/usr/bin/systemd-creds";
const ANALYZER: &str = "/usr/bin/systemd-analyze";
const ID128: &str = "/usr/bin/systemd-id128";

/// The id by which systemd makes the head of the secret of the host out of the machine id. `ci/vm/gates/host_secret.sh`
/// tries it, and the variable below, on the systemd of the guest.
const HEAD_ID: &str = "--app-specific=d3acecba0dad4cdfb8c9381528936c58";

/// The variable that names another file for the secret of the host.
const SECRET_VARIABLE: &str = "SYSTEMD_CREDENTIAL_SECRET";

/// How long one of them may take: a TPM can take seconds. `[ASSUMPTION]`.
const BOUND: Duration = Duration::from_secs(60);

/// Longest sealed credential taken; one of a key is far shorter. It fits a pipe.
const MAX_SEALED_LEN: u64 = 32 * 1024;

/// What a sealed key needs to open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Protection {
    /// The TPM of this host, while Secure Boot is in the state it is in now (PCR 7).
    Tpm,
    /// The key systemd keeps on the disk of this host, a file of root.
    HostFile,
}

impl Protection {
    fn arguments(self) -> &'static [&'static str] {
        match self {
            Self::Tpm => &["--with-key=tpm2", "--tpm2-device=auto", "--tpm2-pcrs=7"],
            Self::HostFile => &["--with-key=host"],
        }
    }
}

/// What this host has to seal with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Tpm {
    /// None that this system sees. One that is switched off in the firmware looks the same.
    Absent,
    /// One that the firmware, the kernel and systemd use.
    Usable,
    /// One that some of them does not, or nobody could say.
    Unusable,
}

/// The programs that seal, open and tell.
#[derive(Clone, Debug)]
pub(super) struct SystemdCreds {
    sealer: PathBuf,
    analyzer: PathBuf,
    id128: PathBuf,
    pub(super) protection: Protection,
}

impl SystemdCreds {
    pub(super) fn installed(protection: Protection) -> Self {
        Self {
            sealer: SEALER.into(),
            analyzer: ANALYZER.into(),
            id128: ID128.into(),
            protection,
        }
    }

    fn program<'a>(path: &'a Path, words: Words) -> Program<'a> {
        Program {
            path,
            bound: BOUND,
            words,
            variables: &[],
        }
    }

    /// What systemd says of the TPM of this host.
    pub(super) fn tpm(&self) -> Tpm {
        self.told_of_the_tpm().unwrap_or(Tpm::Unusable)
    }

    fn told_of_the_tpm(&self) -> io::Result<Tpm> {
        let mut said = String::new();
        // Its status is a failure for anything but a whole one.
        Self::program(&self.analyzer, Words::Dropped).run(
            &["has-tpm2"],
            &mut |_| Ok(()),
            &mut |output| {
                output
                    .take(MAX_SEALED_LEN)
                    .read_to_string(&mut said)
                    .map(drop)
            },
        )?;
        let has = |line: &str| said.lines().any(|said| said == line);
        Ok(if has("yes") {
            Tpm::Usable
        } else if has("-firmware") && has("-driver") {
            Tpm::Absent
        } else {
            Tpm::Unusable
        })
    }

    /// Whether what is sealed with this protection opens again, tried on a text that is no secret.
    pub(super) fn works(&self) -> bool {
        const NAME: &str = "vilicus.trial";
        const TEXT: &[u8] = b"no secret";
        let program = Self::program(&self.sealer, Words::Shown);
        let mut sealed = Vec::new();
        let name = format!("--name={NAME}");
        let sealing = [
            &["encrypt", &name],
            self.protection.arguments(),
            &["-", "-"],
        ]
        .concat();
        let was_sealed = program.run(
            &sealing,
            &mut |input| input.write_all(TEXT),
            &mut |output| {
                output
                    .take(MAX_SEALED_LEN)
                    .read_to_end(&mut sealed)
                    .map(drop)
            },
        );
        if !was_sealed.is_ok_and(|status| status.success()) {
            return false;
        }
        let mut opened = Vec::new();
        let was_opened = program.run(
            &["decrypt", &name, "-", "-"],
            &mut |input| input.write_all(&sealed),
            &mut |output| {
                output
                    .take(MAX_SEALED_LEN)
                    .read_to_end(&mut opened)
                    .map(drop)
            },
        );
        was_opened.is_ok_and(|status| status.success()) && opened == TEXT
    }

    /// Whether the sealed credential `name` of the file `sealed` opens on this host. The operator sees why
    /// not.
    pub(super) fn opens(&self, name: &str, sealed: &Path) -> bool {
        self.open(name, sealed, &mut |_| Ok(())).is_ok()
    }

    /// The first line `program` writes for `arguments`, a short one.
    fn line_of(program: &Path, arguments: &[&str]) -> io::Result<String> {
        let mut said = String::new();
        let program = Self::program(program, Words::Shown);
        let status = program.run(arguments, &mut |_| Ok(()), &mut |output| {
            output
                .take(MAX_SEALED_LEN)
                .read_to_string(&mut said)
                .map(drop)
        })?;
        succeeded(status)?;
        Ok(said.lines().next().unwrap_or_default().to_owned())
    }

    fn opened_by(
        program: &Program<'_>,
        name: &str,
        sealed: &Path,
        read: &mut dyn FnMut(&mut dyn Read) -> io::Result<()>,
    ) -> io::Result<()> {
        let name = format!("--name={name}");
        let sealed = sealed.to_str().ok_or(io::ErrorKind::InvalidInput)?;
        let mut has_failed = None;
        let status = program.run(
            &["decrypt", &name, sealed, "-"],
            &mut |_| Ok(()),
            &mut |output| {
                has_failed = read(output).err();
                Ok(())
            },
        )?;
        succeeded(status)?;
        has_failed.map_or(Ok(()), Err)
    }
}

/// The hash systemd-id128 wrote, in hexadecimal digits.
fn head_from(line: &str) -> Option<[u8; HEAD_LEN]> {
    let number = u128::from_str_radix(line, 16).ok()?;
    (line.len() == 2 * HEAD_LEN).then(|| number.to_be_bytes())
}

/// The version in the first line of a program of systemd: `systemd 257 (257.13-1~deb13u1)`.
fn version_from(line: &str) -> Option<u32> {
    let version = line.strip_prefix("systemd ")?.split(' ').next()?;
    // A release candidate is `258~rc1`.
    let digits = version
        .split(|other: char| !other.is_ascii_digit())
        .next()?;
    digits.parse().ok()
}

impl HostSealer for SystemdCreds {
    fn head(&self) -> io::Result<[u8; HEAD_LEN]> {
        let line = Self::line_of(&self.id128, &["machine-id", HEAD_ID])?;
        head_from(&line).ok_or(io::ErrorKind::InvalidData.into())
    }

    fn version(&self) -> io::Result<u32> {
        let line = Self::line_of(&self.sealer, &["--version"])?;
        version_from(&line).ok_or(io::ErrorKind::InvalidData.into())
    }

    fn open_with(
        &self,
        secret: &Path,
        name: &str,
        sealed: &Path,
        read: &mut dyn FnMut(&mut dyn Read) -> io::Result<()>,
    ) -> io::Result<()> {
        let program = Program {
            variables: &[(SECRET_VARIABLE, secret)],
            ..Self::program(&self.sealer, Words::Dropped)
        };
        Self::opened_by(&program, name, sealed, read)
    }
}

fn succeeded(status: std::process::ExitStatus) -> io::Result<()> {
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(status.to_string()))
    }
}

impl Sealer for SystemdCreds {
    fn seal(
        &self,
        name: &str,
        write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<Vec<u8>> {
        let mut sealed = Vec::new();
        let name = format!("--name={name}");
        let arguments = [
            &["encrypt", &name],
            self.protection.arguments(),
            &["-", "-"],
        ]
        .concat();
        let status =
            Self::program(&self.sealer, Words::Shown).run(&arguments, write, &mut |output| {
                output
                    .take(MAX_SEALED_LEN)
                    .read_to_end(&mut sealed)
                    .map(drop)
            })?;
        succeeded(status)?;
        Ok(sealed)
    }

    fn open(
        &self,
        name: &str,
        sealed: &Path,
        read: &mut dyn FnMut(&mut dyn Read) -> io::Result<()>,
    ) -> io::Result<()> {
        Self::opened_by(
            &Self::program(&self.sealer, Words::Shown),
            name,
            sealed,
            read,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::program::tests::with_script;
    use super::*;

    fn with(sealer: &Path, protection: Protection) -> SystemdCreds {
        SystemdCreds {
            sealer: sealer.into(),
            analyzer: sealer.into(),
            id128: sealer.into(),
            protection,
        }
    }

    fn tpm(label: &str, script: &str) -> Tpm {
        with_script(label, script, |program| {
            with(program, Protection::Tpm).told_of_the_tpm()
        })
        .expect("told")
    }

    /// The answers of systemd 257 on a host with a TPM, without, and in between.
    #[test]
    fn a_tpm_is_usable_absent_or_in_between() {
        let answer = |first: &str, marks: &str| {
            let parts = ["firmware", "driver", "system", "subsystem", "libraries"];
            let lines: String = parts
                .iter()
                .zip(marks.chars())
                .map(|(part, mark)| format!("{mark}{part}\\n"))
                .collect();
            let status = u8::from(first != "yes");
            format!("printf '{first}\\n{lines}'; exit {status}")
        };
        assert_eq!(tpm("tpm-yes", &answer("yes", "+++++")), Tpm::Usable);
        assert_eq!(tpm("tpm-none", &answer("partial", "--+++")), Tpm::Absent);
        assert_eq!(
            tpm("tpm-none-minimal", &answer("partial", "--+--")),
            Tpm::Absent
        );
        assert_eq!(
            tpm("tpm-no-libraries", &answer("partial", "++++-")),
            Tpm::Unusable
        );
        assert_eq!(
            tpm("tpm-no-firmware", &answer("partial", "-++++")),
            Tpm::Unusable
        );
        assert_eq!(
            tpm("tpm-no-driver", &answer("partial", "+-+++")),
            Tpm::Unusable
        );
        assert_eq!(tpm("tpm-silent", "exit 1"), Tpm::Unusable);
        let absent = Path::new("/nowhere/at/all");
        assert_eq!(with(absent, Protection::Tpm).tpm(), Tpm::Unusable);
    }

    /// The key goes through the pipe alone: no argument and no variable holds it.
    #[test]
    fn a_key_is_sealed_through_a_pipe_with_what_protects_it() {
        let seen = "/tmp/vilicus-credentials-seen";
        let script = format!("{{ echo \"$*\"; env; }} >{seen}.$$; cat; mv {seen}.$$ {seen}");
        for (protection, expected) in [
            (
                Protection::Tpm,
                "--with-key=tpm2 --tpm2-device=auto --tpm2-pcrs=7 - -",
            ),
            (Protection::HostFile, "--with-key=host - -"),
        ] {
            let sealed = with_script("seal", &script, |program| {
                with(program, protection).seal("vilicus.x", &mut |pipe| pipe.write_all(b"the key"))
            });
            assert_eq!(sealed.expect("sealed"), b"the key");
            let told = std::fs::read_to_string(seen).expect("told");
            assert_eq!(
                told.lines().next(),
                Some(format!("encrypt --name=vilicus.x {expected}").as_str())
            );
            assert!(
                !told.contains("the key") && !told.contains("HOME"),
                "{told}"
            );
        }
        std::fs::remove_file(seen).expect("removed");
    }

    /// Story 12.7: a line of another form is no hash and no version, and the start goes on without one.
    #[test]
    fn a_hash_and_a_version_are_read_from_their_own_form_alone() {
        let head = head_from("00ff6a86df9d4096b1d5a65e0862f19a").expect("a hash");
        assert_eq!((head[0], head[1], head[15]), (0, 0xff, 0x9a));
        for other in [
            "",
            "ff",
            "0x000000000000000000000000000000ff",
            "00ff6a86-df9d-4096-b1d5-a65e0862f19a",
        ] {
            assert_eq!(head_from(other), None, "{other}");
        }
        assert_eq!(version_from("systemd 257 (257.13-1~deb13u1)"), Some(257));
        assert_eq!(version_from("systemd 259~rc1 (259~rc1-1)"), Some(259));
        for other in ["", "257", "systemd", "systemd v257", "elogind 257"] {
            assert_eq!(version_from(other), None, "{other}");
        }
    }

    /// The other secret goes by its name, in a variable of that program alone.
    #[test]
    fn another_secret_is_named_to_systemd_and_to_nothing_else() {
        let script = "printf %s \"$SYSTEMD_CREDENTIAL_SECRET\"";
        let opened_with = |secret: Option<&Path>| {
            with_script("secret", script, |program| {
                let creds = with(program, Protection::HostFile);
                let mut read = String::new();
                let mut keep = |output: &mut dyn Read| output.read_to_string(&mut read).map(drop);
                let sealed = Path::new("/a/key");
                match secret {
                    Some(secret) => creds.open_with(secret, "vilicus.x", sealed, &mut keep),
                    None => creds.open("vilicus.x", sealed, &mut keep),
                }?;
                Ok(read)
            })
            .expect("ran")
        };
        assert_eq!(
            opened_with(Some(Path::new("/run/a/secret"))),
            "/run/a/secret"
        );
        assert_eq!(opened_with(None), "");
    }

    #[test]
    fn what_fails_seals_and_opens_nothing() {
        let creds = |label: &str, script: &str| {
            with_script(label, script, |program| {
                let creds = with(program, Protection::Tpm);
                let sealed = creds.seal("vilicus.x", &mut |pipe| pipe.write_all(b"the key"));
                if let Err(error) = &sealed
                    && error.kind() == io::ErrorKind::ExecutableFileBusy
                {
                    return Err(io::ErrorKind::ExecutableFileBusy.into());
                }
                let mut read = Vec::new();
                let opened = creds.open("vilicus.x", Path::new("/a/file"), &mut |output| {
                    output.read_to_end(&mut read).map(drop)
                });
                Ok((sealed.is_ok(), opened.is_ok(), creds.works()))
            })
            .expect("ran")
        };
        assert_eq!(creds("fails", "cat; exit 1"), (false, false, false));
        assert_eq!(
            creds("other-text", "cat >/dev/null; echo another"),
            (true, true, false)
        );
        assert_eq!(creds("works", "cat"), (true, true, true));
    }
}
