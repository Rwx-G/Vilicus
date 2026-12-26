//! How the CLI runs a program of the host: with arguments no caller of the CLI chose, an empty environment
//! and a bound on its time. It is the one place that does (`tests/roles.rs`).

use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Time between two looks at whether it ended.
const LOOK_AGAIN: Duration = Duration::from_millis(5);

/// What becomes of what a program writes on its standard error.
#[derive(Clone, Copy, Debug)]
pub(super) enum Words {
    /// Nobody sees it.
    Dropped,
    /// The operator does, its errors alone: the program is systemd's, and knows why it failed.
    Shown,
}

/// A program of the host.
#[derive(Clone, Copy, Debug)]
pub(super) struct Program<'a> {
    pub(super) path: &'a Path,
    /// How long it may take.
    pub(super) bound: Duration,
    pub(super) words: Words,
    /// The variables it gets beside the one every program does, none of which holds a secret.
    pub(super) variables: &'a [(&'a str, &'a Path)],
}

impl Program<'_> {
    /// Runs it. `write` gives it its input and `read`, once it ended, takes its output, each of which must
    /// fit a pipe: nobody reads while the other writes.
    pub(super) fn run(
        &self,
        arguments: &[&str],
        write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
        read: &mut dyn FnMut(&mut dyn Read) -> io::Result<()>,
    ) -> io::Result<ExitStatus> {
        let deadline = Instant::now() + self.bound;
        let mut child = Command::new(self.path)
            .args(arguments)
            .env_clear()
            // systemd's own: nothing below an error.
            .env("SYSTEMD_LOG_LEVEL", "err")
            .envs(self.variables.iter().copied())
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(match self.words {
                Words::Dropped => Stdio::null(),
                Words::Shown => Stdio::inherit(),
            })
            .spawn()?;
        let written = child
            .stdin
            .take()
            .map_or(Ok(()), |mut input| write(&mut input));
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                child.kill()?;
                child.wait()?;
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(LOOK_AGAIN);
        };
        // A program that failed did not read its input either: its status says more.
        if status.success() {
            written?;
            if let Some(mut output) = child.stdout.take() {
                read(&mut output)?;
            }
        } else if let Some(mut output) = child.stdout.take() {
            // What it wrote all the same is the caller's to judge by the status.
            let _ = read(&mut output);
        }
        Ok(status)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// Calls `run` with a program that runs `script`, in the place of one of systemd's.
    pub(in crate::cli) fn with_script<T>(
        label: &str,
        script: &str,
        run: impl Fn(&Path) -> io::Result<T>,
    ) -> io::Result<T> {
        let name = format!("vilicus-program-{label}-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{script}\n")).expect("written");
        let mode = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(&path, mode).expect("set");
        // The kernel refuses to run a file another test's child still has open for writing.
        let done = loop {
            match run(&path) {
                Err(error) if error.kind() == io::ErrorKind::ExecutableFileBusy => {}
                done => break done,
            }
        };
        std::fs::remove_file(path).expect("removed");
        done
    }

    /// Story 7.4, AC4: its errors reach the operator, and are in English since it gets no locale, nor anything
    /// else of the session.
    #[test]
    fn a_program_gets_no_variable_of_the_session() {
        /// What a shell makes for itself, whatever it is given.
        const OF_THE_SHELL: [&str; 4] = ["PWD", "OLDPWD", "SHLVL", "_"];
        let said = with_script("variables", "env", |path| {
            let mut said = String::new();
            let program = Program {
                path,
                bound: Duration::from_secs(30),
                words: Words::Shown,
                variables: &[("NAMED", Path::new("/a/file"))],
            };
            program.run(&[], &mut |_| Ok(()), &mut |output| {
                output.read_to_string(&mut said).map(drop)
            })?;
            Ok(said)
        })
        .expect("run");
        let names = said.lines().filter_map(|line| line.split('=').next());
        let given: Vec<_> = names.filter(|name| !OF_THE_SHELL.contains(name)).collect();
        assert_eq!(given.len(), 2, "{said}");
        for name in ["SYSTEMD_LOG_LEVEL", "NAMED"] {
            assert!(given.contains(&name), "{said}");
        }
    }
}
