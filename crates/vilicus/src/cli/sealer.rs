//! What seals the keys of an instance for this host: systemd-creds (spine AD-22, D96, D170).

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use vilicus_core::instance::Sealer;

use super::program::{Program, Words};

const SEALER: &str = "/usr/bin/systemd-creds";
const ANALYZER: &str = "/usr/bin/systemd-analyze";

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
    pub(super) protection: Protection,
}

impl SystemdCreds {
    pub(super) fn installed(protection: Protection) -> Self {
        Self {
            sealer: SEALER.into(),
            analyzer: ANALYZER.into(),
            protection,
        }
    }

    fn program<'a>(path: &'a Path, words: Words) -> Program<'a> {
        Program {
            path,
            bound: BOUND,
            words,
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
        let name = format!("--name={name}");
        let sealed = sealed.to_str().ok_or(io::ErrorKind::InvalidInput)?;
        let mut has_failed = None;
        let status = Self::program(&self.sealer, Words::Shown).run(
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

#[cfg(test)]
mod tests {
    use super::super::program::tests::with_script;
    use super::*;

    fn with(sealer: &Path, protection: Protection) -> SystemdCreds {
        SystemdCreds {
            sealer: sealer.into(),
            analyzer: sealer.into(),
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
