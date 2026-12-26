//! `vilicus host-secret restore`, the check before each start, and what `vilicus status` tells of the secret of the
//! host (D197; Story 12.7). All of it is for a host without a TPM.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

pub(super) use vilicus_core::instance::{Copied, Judged, RESTORE_COMMAND, Told};
use vilicus_core::instance::{
    HostSealer, OnHost, Places, Restoration, Restored, start_command_key_memory,
};

use super::HostCommand;
use super::host::{Failure, Host};
use super::sealer::{Protection, SystemdCreds};

pub(crate) const RESTORE: HostCommand = HostCommand {
    noun: "host-secret",
    verb: Some("restore"),
    summary: "on a host without a TPM whose machine id or secret changed, seal the two keys again, from the copy, while \
              Vilicus is stopped",
    run: restore,
};

const SECTION: &str = "See \"The machine id\" in /usr/share/doc/vilicus/README.md.";

/// The check before the units that take a key. Only a secret that systemd would delete holds them back: whatever else
/// goes wrong is said, and the start goes on.
pub(crate) fn check() -> ExitCode {
    let log = |text: &str| {
        // Nobody left to tell when standard error is closed.
        let _ = writeln!(std::io::stderr(), "vilicus host-secret: {text}");
    };
    if let Err(error) = vilicus_core::host_cli::harden_process() {
        log(&format!("this process could not be protected: {error}"));
    }
    let creds = SystemdCreds::installed(Protection::HostFile);
    match vilicus_core::instance::check(&Places::installed(), &creds) {
        OnHost::AsItWas => ExitCode::SUCCESS,
        OnHost::Copied => {
            log(&format!(
                "a copy of the secret of the host was made, {}: whoever has it and the sealed keys has the keys. {SECTION}",
                Places::installed().secret_copy.display()
            ));
            ExitCode::SUCCESS
        }
        OnHost::Not(why) => {
            log(&format!("{why}. This holds no start back. {SECTION}"));
            ExitCode::SUCCESS
        }
        OnHost::Held { has_copy } => {
            log(&format!("Vilicus is not started. {}", held(has_copy)));
            ExitCode::FAILURE
        }
    }
}

/// Why nothing may have systemd read the secret of the host, and what to do.
pub(super) fn held(has_copy: bool) -> String {
    let places = Places::installed();
    let way = if has_copy {
        format!(
            "If this host is to keep the machine id it has now: sudo systemctl stop vilicus.target; sudo {RESTORE_COMMAND}"
        )
    } else {
        format!(
            "There is no copy of that file on this host: keep one, with the machine id of before, away from it, and do \
             nothing else first. There is no {}",
            places.secret_copy.display()
        )
    };
    format!(
        "The machine id of this host is not the one its keys were sealed under. systemd would delete {} as it reads it, \
         and with it what opens the keys. Nothing is lost yet. If the machine id changed by mistake, put the one of \
         before back in /etc/machine-id, and start the host again. {way}. {SECTION}",
        places.host_secret.display()
    )
}

pub(super) fn told() -> Told {
    let creds = SystemdCreds::installed(Protection::HostFile);
    vilicus_core::instance::tell(&Places::installed(), &creds)
}

/// What `vilicus status` says of it: nothing while both keys and the copy are as they should be.
pub(super) fn text(told: &Told) -> String {
    let secret = Places::installed().host_secret;
    let secret = secret.display();
    let has_way = told.copy == Copied::OpensThem;
    let wrong = match &told.judged {
        Judged::Unused => return String::new(),
        Judged::OtherMachine => {
            let held = held(has_way);
            return match told.copy {
                Copied::OpensThemNot => format!("{held} {}\n", help(told.copy)),
                Copied::OpensThem | Copied::None => format!("{held}\n"),
            };
        }
        Judged::Gone => {
            format!("{secret} is gone, and the keys of this host were sealed under it.")
        }
        // The keys may open all the same.
        Judged::Unknown(why) => format!(
            "It is not known whether the secret of the host belongs to it: {why}. That holds no start back. If a key does not \
             open:"
        ),
        Judged::Fits if !told.closed.is_empty() => {
            format!(
                "{} does not open: it is not of {secret}.",
                listed(&told.closed)
            )
        }
        Judged::Fits => {
            return match told.copy {
                Copied::OpensThem => String::new(),
                Copied::None => format!(
                    "There is no copy of the secret of the host. The next start of Vilicus makes one. {SECTION}\n"
                ),
                Copied::OpensThemNot => format!(
                    "The copy of the secret of the host opens the keys no more. The next start of Vilicus makes another. \
                     {SECTION}\n"
                ),
            };
        }
    };
    format!("{wrong} {}\n", help(told.copy))
}

/// What the copy is good for where a key does not open.
fn help(copy: Copied) -> String {
    match copy {
        Copied::OpensThem => format!(
            "The copy of the secret of the host opens the keys: sudo systemctl stop vilicus.target; sudo {RESTORE_COMMAND}"
        ),
        Copied::None => format!(
            "There is no copy of the secret of the host that could help. Keep every file. {SECTION}"
        ),
        Copied::OpensThemNot => format!(
            "The copy of the secret of the host does not open all of them either. Keep every file, the copy too. {SECTION}"
        ),
    }
}

fn listed(files: &[PathBuf]) -> String {
    let names = files.iter().map(|file| file.display().to_string());
    names.collect::<Vec<_>>().join(", ")
}

fn restore(host: &mut dyn Host) -> Result<(), Failure> {
    restore_with(
        host,
        Places::installed(),
        &SystemdCreds::installed(Protection::HostFile),
        &|| start_command_key_memory().map_err(Failure::from),
    )
}

fn restore_with(
    host: &mut dyn Host,
    places: Places,
    sealer: &dyn HostSealer,
    start_key_memory: &dyn Fn() -> Result<(), Failure>,
) -> Result<(), Failure> {
    let restoration = Restoration::begin(places, sealer)?;
    if !restoration.is_needed() {
        return host.say(
            "Both keys open with the secret this host has. Nothing was changed: systemctl start vilicus.target\n",
        );
    }
    host.confirm(&question(
        restoration.is_other_machine,
        restoration.ends_a_secret,
    ))?;
    start_key_memory()?;
    let left = restoration.left.clone();
    let said = outcome(restoration.run()?, &left);
    host.say(&said).map_err(|failure| match failure {
        Failure::Output(error) => Failure::OutputAfter("the keys were sealed again", error),
        other => other,
    })
}

/// What was done, and what in `left` the operator has to seal again.
fn outcome(restored: Restored, left: &[PathBuf]) -> String {
    let mut said = match restored {
        Restored::NothingToDo => String::new(),
        Restored::Sealed { without_copy } => {
            let copy = match without_copy {
                None => "The copy is now of that secret.".to_owned(),
                Some(why) => {
                    format!("No copy was made of that secret: {why}. The next start makes it.")
                }
            };
            format!(
                "The keys are sealed under the secret this host has now. {copy} Take a new copy of both files away from this \
                 host too.\n{SECTION}\nThe Core opens the instance at its next start: systemctl start vilicus.target\n"
            )
        }
    };
    if !left.is_empty() {
        said.push_str(&format!(
            "This is still sealed under the secret of before, and does not open: {}. Seal it again from where you have it.\n",
            listed(left)
        ));
    }
    said
}

/// What it does and what that means on this host, before anything is done.
fn question(is_other_machine: bool, ends_a_secret: bool) -> String {
    let mut asked = String::from(
        "The copy of the secret of the host opens the keys that do not open here. They are sealed again, under the secret \
         this host has now, or a new one. The instance stays as it is.\n",
    );
    if is_other_machine {
        asked.push_str(TWICE);
    }
    if ends_a_secret {
        asked.push_str(
            "systemd deletes the secret of before as it seals: what another service of this host sealed under it does not \
             open any more. To keep that, answer no, and put the machine id of before back.\n",
        );
    }
    asked.push_str("Seal the keys again?");
    asked
}

/// What a clone that starts means (T202). No program can tell whether the other host still runs.
const TWICE: &str = "
THIS HOST HAS ANOTHER MACHINE ID THAN THE ONE THE COPY WAS MADE ON. If it is a clone, and the host it was made from still
runs, or will run again, this household then runs twice:
  - both send to the same push destination, and both write to the same remote audit sink, whose file then shows two logs
  - the passkeys and the recovery codes of the members work at both, and what is changed at one is not at the other
  - whoever has one of the two hosts has the keys of the household
Go on only if the other one is gone for good, or never starts Vilicus again.

";

#[cfg(test)]
mod tests {
    use super::*;

    fn told(judged: Judged, is_closed: bool, copy: Copied) -> String {
        let closed = is_closed.then(|| PathBuf::from("/a/store/vilicus.audit-key"));
        text(&Told {
            judged,
            closed: closed.into_iter().collect(),
            copy,
        })
    }

    /// AC6 and AC7: which of them it is, and the command when the copy helps and only then.
    #[test]
    fn the_status_names_what_is_wrong_and_the_command_that_helps() {
        const NEXT: &str = "The next start of Vilicus makes";
        const KEEP: &str = "Keep every file";
        let unknown = || Judged::Unknown("a reason".to_owned());
        let cases: [(Judged, bool, Copied, &[&str]); 15] = [
            (Judged::Unused, false, Copied::None, &[]),
            (Judged::Fits, false, Copied::OpensThem, &[]),
            (Judged::Fits, false, Copied::None, &[NEXT]),
            (Judged::Fits, false, Copied::OpensThemNot, &[NEXT]),
            (
                Judged::Fits,
                true,
                Copied::OpensThem,
                &["vilicus.audit-key does not open", RESTORE_COMMAND],
            ),
            (
                Judged::Fits,
                true,
                Copied::None,
                &["vilicus.audit-key does not open", KEEP],
            ),
            (
                Judged::Fits,
                true,
                Copied::OpensThemNot,
                &["vilicus.audit-key does not open", KEEP],
            ),
            (
                Judged::Gone,
                false,
                Copied::OpensThem,
                &["is gone", RESTORE_COMMAND],
            ),
            (Judged::Gone, false, Copied::None, &["is gone", KEEP]),
            (
                Judged::Gone,
                false,
                Copied::OpensThemNot,
                &["is gone", KEEP],
            ),
            (
                Judged::OtherMachine,
                false,
                Copied::OpensThem,
                &["The machine id", RESTORE_COMMAND],
            ),
            (
                Judged::OtherMachine,
                false,
                Copied::None,
                &["The machine id", "There is no copy"],
            ),
            (
                Judged::OtherMachine,
                false,
                Copied::OpensThemNot,
                &["The machine id", KEEP],
            ),
            (
                unknown(),
                false,
                Copied::None,
                &["a reason", "If a key does not open", KEEP],
            ),
            (
                unknown(),
                false,
                Copied::OpensThem,
                &["a reason", "If a key does not open", RESTORE_COMMAND],
            ),
        ];
        for (judged, is_closed, copy, words) in cases {
            let said = told(judged.clone(), is_closed, copy);
            assert_eq!(said.is_empty(), words.is_empty(), "{said}");
            for word in words {
                assert!(
                    said.contains(word),
                    "{judged:?} {copy:?}, no {word}: {said}"
                );
            }
            for word in [NEXT, KEEP, RESTORE_COMMAND] {
                assert_eq!(
                    said.contains(word),
                    words.contains(&word),
                    "{judged:?} {copy:?}, {word}: {said}"
                );
            }
        }
    }

    /// The texts lead to a section that is there, and the guide names the versions this was tried with.
    #[test]
    fn the_question_says_what_it_means_on_this_host_and_no_more() {
        for is_other_machine in [false, true] {
            for ends_a_secret in [false, true] {
                let asked = question(is_other_machine, ends_a_secret);
                assert_eq!(asked.contains(TWICE), is_other_machine, "{asked}");
                assert_eq!(
                    asked.contains("another service of this host sealed under it does not open"),
                    ends_a_secret,
                    "{asked}"
                );
                assert!(asked.ends_with("Seal the keys again?"), "{asked}");
            }
        }
    }

    #[test]
    fn what_stays_closed_and_a_copy_that_failed_are_said_once_the_keys_are_sealed() {
        let sealed = |without_copy| Restored::Sealed { without_copy };
        let whole = outcome(sealed(None), &[]);
        assert!(whole.contains("The copy is now of that secret."), "{whole}");
        assert!(!whole.contains("Seal it again"), "{whole}");
        let left = [PathBuf::from("/a/store/vilicus.tls-key")];
        let said = outcome(sealed(None), &left);
        assert!(
            said.contains("does not open: /a/store/vilicus.tls-key. Seal it again"),
            "{said}"
        );
        let failed = outcome(sealed(Some("no space".to_owned())), &[]);
        assert!(
            failed.contains("No copy was made of that secret: no space."),
            "{failed}"
        );
        assert!(!failed.contains("The copy is now"), "{failed}");
    }

    #[test]
    fn the_guide_has_the_section_and_the_versions() {
        let readme = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/README.md");
        let readme = std::fs::read_to_string(readme).expect("the README of the package");
        let section = readme.split("\n### The machine id\n").nth(1);
        let section = section
            .and_then(|after| after.split("\n#").next())
            .expect("the section");
        assert!(SECTION.contains("\"The machine id\""));
        assert!(section.contains(RESTORE_COMMAND));
        let versions = vilicus_core::instance::TRIED_SYSTEMD
            .iter()
            .map(u32::to_string);
        let versions = versions.collect::<Vec<_>>().join(", ");
        assert!(
            section.contains(&format!("tried with systemd {versions}")),
            "{versions}"
        );
    }

    /// The word a refusal of the start gives the operator is the command itself.
    #[test]
    fn a_start_that_is_held_back_says_what_to_do() {
        assert_eq!(RESTORE.to_string(), RESTORE_COMMAND.replace("vilicus ", ""));
        for has_copy in [true, false] {
            let said = held(has_copy);
            assert!(said.contains("Nothing is lost yet") && said.contains("/etc/machine-id"));
            assert_eq!(said.contains(RESTORE_COMMAND), has_copy, "{said}");
        }
    }
}
