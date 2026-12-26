//! `vilicus host-secret restore`, the check before each start, and what `vilicus status` tells of the secret of the
//! host (D197; Story 12.7). All of it is for a host without a TPM.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

pub(super) use vilicus_core::instance::{Copied, Judged, RESTORE_COMMAND, Told, Untried};
use vilicus_core::instance::{
    HostSealer, Meant, OnHost, Places, Restoration, Restored, start_command_key_memory,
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
    let (places, creds) = (
        Places::installed(),
        SystemdCreds::installed(Protection::HostFile),
    );
    let untried = vilicus_core::instance::untried_version(&places, &creds);
    let (said, may_start) = found(&vilicus_core::instance::check(&places, &creds), untried);
    said.iter().for_each(|line| log(line));
    if may_start {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// What the journal says of the check, and whether the start goes on.
fn found(on_host: &OnHost, untried: Option<Untried>) -> (Vec<String>, bool) {
    let mut said: Vec<String> = untried.map(not_tried).into_iter().collect();
    let may_start = match on_host {
        OnHost::AsItWas => true,
        OnHost::Copied => {
            said.push(format!(
                "a copy of the secret of the host was made, {}: whoever has it and the sealed keys has the keys. {SECTION}",
                Places::installed().secret_copy.display()
            ));
            true
        }
        OnHost::Not(why) => {
            said.push(format!("{why}. This holds no start back. {SECTION}"));
            true
        }
        OnHost::Held { unkept } => {
            said.push(format!(
                "Vilicus is not started. {}",
                held(unkept.as_deref(), true)
            ));
            false
        }
    };
    (said, may_start)
}

pub(super) fn not_tried(untried: Untried) -> String {
    let Untried::Version(version) = untried else {
        return format!(
            "systemd did not tell its version, so it is not known whether what Vilicus knows of the secret of the host \
             holds for it. {SECTION}"
        );
    };
    format!(
        "Nobody tried with systemd {version} what Vilicus knows of the secret of the host. While the machine id stays as it \
         is, nothing depends on it. {SECTION}"
    )
}

/// Why nothing may have systemd read the secret of the host, and what to do. `has_way` unless it is known that no secret
/// of this host opens the keys, and `unkept` for the reason why that file has no second copy.
pub(super) fn held(unkept: Option<&str>, has_way: bool) -> String {
    let secret = Places::installed().host_secret;
    let secret = secret.display();
    let first = unkept.map_or_else(String::new, |why| {
        format!("That file has no second copy: {why}. First copy {secret} to another machine. ")
    });
    let way = if has_way {
        format!(
            "If this host is to keep the machine id it has now: sudo systemctl stop vilicus.target; sudo {RESTORE_COMMAND}"
        )
    } else {
        "Under the machine id it has now, no secret of this host opens the keys. Keep every file"
            .to_owned()
    };
    format!(
        "The machine id of this host is not the one its keys were sealed under. systemd would delete {secret} as it reads \
         it, and with it what opens the keys. Nothing is lost yet. {first}If the machine id changed by mistake, put the \
         former one back in /etc/machine-id, and start the host again: the directory in /var/log/journal has it as its \
         name. {way}. {SECTION}"
    )
}

/// The reason for [`held`] where nothing tried to keep the secret.
pub(super) fn not_kept(is_kept: bool) -> Option<&'static str> {
    (!is_kept).then_some("the next start of Vilicus tries to keep one")
}

pub(super) fn told() -> Told {
    let creds = SystemdCreds::installed(Protection::HostFile);
    vilicus_core::instance::tell(&Places::installed(), &creds)
}

/// Whether the keys do not open, or are about to be lost.
pub(super) fn is_at_risk(told: &Told) -> bool {
    matches!(told.judged, Judged::Gone | Judged::OtherMachine) || !told.closed.is_empty()
}

/// What is wrong with it, or was not looked at, for `vilicus status`: nothing while both keys and the copy are as they
/// should be.
pub(super) fn wrong(told: &Told) -> String {
    let secret = Places::installed().host_secret;
    let secret = secret.display();
    let wrong = match &told.judged {
        Judged::Unused => return String::new(),
        Judged::OtherMachine => {
            return held(
                not_kept(told.is_kept),
                told.has_way || told.copy == Copied::Unknown,
            );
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
                    "There is no copy of the secret of the host. The next start of Vilicus makes one. {SECTION}"
                ),
                Copied::Unknown => format!(
                    "It could not be looked at whether the copy of the secret of the host opens the keys. {SECTION}"
                ),
                Copied::OpensThemNot => format!(
                    "The copy of the secret of the host opens the keys no more. The next start of Vilicus makes another. \
                     {SECTION}"
                ),
            };
        }
    };
    format!("{wrong} {}", help(told))
}

/// What helps where a key does not open.
fn help(told: &Told) -> String {
    if told.has_way {
        return format!(
            "This host still has what opens the keys: sudo systemctl stop vilicus.target; sudo {RESTORE_COMMAND}"
        );
    }
    match told.copy {
        Copied::None => format!(
            "There is no copy of the secret of the host that could help. Keep every file. {SECTION}"
        ),
        Copied::Unknown => format!(
            "It could not be looked at whether this host still has what opens them: sudo systemctl stop vilicus.target; \
             sudo {RESTORE_COMMAND} looks again, and asks before it changes anything. Keep every file. {SECTION}"
        ),
        Copied::OpensThem | Copied::OpensThemNot => format!(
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
    let meant = restoration.meant.clone();
    confirmed(host, &meant, || {
        start_key_memory()?;
        Ok(restoration.run()?)
    })
}

/// Seals the keys again once the operator said yes, and says what was done.
fn confirmed(
    host: &mut dyn Host,
    meant: &Meant,
    seal: impl FnOnce() -> Result<Restored, Failure>,
) -> Result<(), Failure> {
    host.confirm(&question(meant))?;
    let said = outcome(seal()?, &meant.left);
    host.say(&said).map_err(|failure| match failure {
        Failure::Output(error) => Failure::OutputAfter("the keys were sealed again", error),
        other => other,
    })
}

/// What was done, and what in `left` the operator has to seal again.
fn outcome(restored: Restored, left: &[PathBuf]) -> String {
    let mut said = match restored {
        Restored::NothingToDo => String::new(),
        Restored::Sealed {
            without_copy,
            aside,
        } => {
            let copy = match without_copy {
                None => "The copy is now of that secret.".to_owned(),
                Some(why) => {
                    format!("No copy was made of that secret: {why}. The next start makes it.")
                }
            };
            let aside = if aside.is_empty() {
                String::new()
            } else {
                format!(
                    "What the keys were sealed under before is kept as {}. Something else may still be sealed under it: the \
                     guide says when to delete it.\n",
                    listed(&aside)
                )
            };
            format!(
                "The keys are sealed under the secret this host has now. {copy} Take a new copy of both files away from this \
                 host too.\n{aside}{SECTION}\nThe Core opens the instance at its next start: systemctl start vilicus.target\n"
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
fn question(meant: &Meant) -> String {
    let mut asked = format!(
        "The keys that do not open here can be opened with {}. They are sealed again, under the secret this host has now, or \
         a new one. The instance stays as it is.\n",
        listed(&meant.with)
    );
    if meant.is_other_machine {
        asked.push_str(TWICE);
    }
    match &meant.ends {
        Some(ended) => asked.push_str(&format!(
            "systemd deletes {} as it seals, unless it is of this machine id: what another service of this host sealed under \
             it then opens no more. To keep that as it is, answer no, and put the former machine id back.\n",
            ended.display()
        )),
        None => asked.push_str(
            "What another service of this host sealed under the secret of before opens no more, and this does not change it.\n",
        ),
    }
    if !meant.left.is_empty() {
        asked.push_str(&format!(
            "This of Vilicus opens no more either, and is not sealed again: {}. Have it at hand from elsewhere.\n",
            listed(&meant.left)
        ));
    }
    asked.push_str("The secrets of before are kept beside the copy.\nSeal the keys again?");
    asked
}

/// What a clone that starts means (T202). No program can tell whether the other host still runs.
const TWICE: &str = "
THIS HOST HAS ANOTHER MACHINE ID THAN THE ONE ITS KEYS WERE SEALED ON. If it is a clone, and the host it was made from still
runs, or will run again, this household then runs twice:
  - both send to the same push destination, and both write to the same remote audit sink, whose file then shows two logs
  - the passkeys and the recovery codes of the members work at both, and what is changed at one is not at the other
  - whoever has one of the two hosts has the keys of the household
Go on only if the other one is gone for good, or never starts Vilicus again.

";

#[cfg(test)]
mod tests {
    use super::super::finish::tests::Scripted;
    use super::*;

    fn told(judged: Judged, is_closed: bool, copy: Copied, has_way: bool) -> String {
        let closed = is_closed.then(|| PathBuf::from("/a/store/vilicus.audit-key"));
        wrong(&Told {
            judged,
            closed: closed.into_iter().collect(),
            copy,
            // An old copy is none of this secret.
            is_kept: false,
            has_way,
            untried: None,
        })
    }

    /// AC6 and AC7: which of them it is, and the command when the copy helps and only then.
    #[test]
    fn the_status_names_what_is_wrong_and_the_command_that_helps() {
        const NEXT: &str = "The next start of Vilicus makes";
        const KEEP: &str = "Keep every file";
        const FIRST: &str = "That file has no second copy";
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
                &["The machine id", FIRST, RESTORE_COMMAND],
            ),
            (
                Judged::OtherMachine,
                false,
                Copied::None,
                &["The machine id", FIRST, KEEP],
            ),
            (
                Judged::OtherMachine,
                false,
                Copied::OpensThemNot,
                &["The machine id", FIRST, KEEP],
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
        // What helps is whether any secret opens the keys, and not only the copy.
        let cases = cases
            .into_iter()
            .flat_map(|(judged, is_closed, copy, words)| {
                let says = words
                    .iter()
                    .any(|word| [KEEP, RESTORE_COMMAND].contains(word));
                let swapped: Vec<_> = words
                    .iter()
                    .map(|word| {
                        if *word == KEEP {
                            RESTORE_COMMAND
                        } else {
                            *word
                        }
                    })
                    .collect();
                let is_open = copy == Copied::OpensThem;
                let other =
                    (says && !is_open).then(|| (judged.clone(), is_closed, copy, true, swapped));
                [
                    Some((judged, is_closed, copy, is_open, words.to_vec())),
                    other,
                ]
            });
        for (judged, is_closed, copy, has_way, words) in cases.flatten() {
            let said = told(judged.clone(), is_closed, copy, has_way);
            assert_eq!(said.is_empty(), words.is_empty(), "{said}");
            for word in &words {
                assert!(
                    said.contains(word),
                    "{judged:?} {copy:?}, no {word}: {said}"
                );
            }
            for word in [NEXT, KEEP, FIRST, RESTORE_COMMAND] {
                assert_eq!(
                    said.contains(word),
                    words.contains(&word),
                    "{judged:?} {copy:?}, {word}: {said}"
                );
            }
        }
    }

    /// A version nobody tried is told while all is well too, and holds nothing back.
    #[test]
    fn an_untried_systemd_is_told_before_it_matters() {
        assert_eq!(found(&OnHost::AsItWas, None), (Vec::new(), true));
        for (untried, word) in [
            (Untried::Version(999), "systemd 999"),
            (Untried::NotTold, "did not tell its version"),
        ] {
            let (said, may_start) = found(&OnHost::AsItWas, Some(untried));
            assert!(
                may_start && said.len() == 1 && said[0].contains(word),
                "{said:?}"
            );
        }
    }

    /// AC3: of all that the check finds, a secret of another machine alone holds the start back.
    #[test]
    fn only_a_secret_of_another_machine_holds_a_start_back() {
        for (on_host, word) in [
            (OnHost::Copied, "a copy of the secret of the host was made"),
            (
                OnHost::Not("a reason".to_owned()),
                "a reason. This holds no start back",
            ),
        ] {
            let (said, may_start) = found(&on_host, None);
            assert!(may_start && said[0].contains(word), "{said:?}");
        }
        let (said, may_start) = found(&OnHost::Held { unkept: None }, None);
        assert!(!may_start && said[0].contains("Vilicus is not started"));
        assert!(!said[0].contains("no second copy"), "{said:?}");
        let unkept = Some("the disk is full".to_owned());
        let (said, may_start) = found(&OnHost::Held { unkept }, None);
        assert!(!may_start && said[0].contains("no second copy: the disk is full. First copy"));
    }

    #[test]
    fn the_question_says_what_it_means_on_this_host_and_no_more() {
        for is_other_machine in [false, true] {
            for ends in [None, Some(PathBuf::from("/a/secret"))] {
                for left in [Vec::new(), vec![PathBuf::from("/a/store/vilicus.tls-key")]] {
                    let asked = question(&Meant {
                        with: vec!["/a/copy".into(), "/a/copy.before-1".into()],
                        is_other_machine,
                        ends: ends.clone(),
                        left: left.clone(),
                    });
                    assert!(asked.contains("with /a/copy, /a/copy.before-1."), "{asked}");
                    assert_eq!(asked.contains(TWICE), is_other_machine, "{asked}");
                    assert_eq!(
                        asked.contains("systemd deletes /a/secret as it seals"),
                        ends.is_some(),
                        "{asked}"
                    );
                    assert_eq!(
                        asked.contains("and this does not change it"),
                        ends.is_none(),
                        "{asked}"
                    );
                    assert_eq!(
                        asked.contains("is not sealed again: /a/store/vilicus.tls-key"),
                        !left.is_empty(),
                        "{asked}"
                    );
                    assert!(asked.ends_with("Seal the keys again?"), "{asked}");
                }
            }
        }
    }

    /// AC4: no key is sealed before the answer, and none after another one than yes.
    #[test]
    fn nothing_is_sealed_without_a_yes() {
        let meant = Meant {
            with: vec!["/a/copy".into()],
            is_other_machine: true,
            ends: None,
            left: Vec::new(),
        };
        for (typed, is_sealed) in [("yes", true), ("y", false), ("", false)] {
            let mut host = Scripted::new(&[Some(typed)], []);
            let mut was_sealed = false;
            let done = confirmed(&mut host, &meant, || {
                was_sealed = true;
                Ok(Restored::Sealed {
                    without_copy: None,
                    aside: Vec::new(),
                })
            });
            assert_eq!(
                (was_sealed, done.is_ok()),
                (is_sealed, is_sealed),
                "{typed}"
            );
            assert!(host.questions().contains(TWICE));
            assert_eq!(host.said().contains("The keys are sealed"), is_sealed);
        }
    }

    #[test]
    fn what_stays_closed_and_a_copy_that_failed_are_said_once_the_keys_are_sealed() {
        let sealed = |without_copy| Restored::Sealed {
            without_copy,
            aside: vec!["/a/copy.before-1".into()],
        };
        let whole = outcome(sealed(None), &[]);
        assert!(whole.contains("The copy is now of that secret."), "{whole}");
        assert!(!whole.contains("Seal it again"), "{whole}");
        assert!(whole.contains("is kept as /a/copy.before-1."), "{whole}");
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

    /// The texts lead to a section that is there, and the guide names the versions this was tried with.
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
            let said = held(not_kept(has_copy), true);
            assert!(said.contains("Nothing is lost yet") && said.contains("/etc/machine-id"));
            assert!(said.contains(RESTORE_COMMAND), "{said}");
            assert_eq!(!said.contains("First copy"), has_copy, "{said}");
        }
    }
}
