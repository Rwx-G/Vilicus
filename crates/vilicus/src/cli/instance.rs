//! `vilicus instance create` (PRD FR-1, D170; Story 5.7): makes the keys of a new instance and its `core.db`,
//! without the Core, which must not run.

use std::path::Path;

use vilicus_core::instance::{
    CREATE_COMMAND, Creation, Found, INSTANCE_KEY, Places, TimeZoneName, start_command_key_memory,
};

use super::HostCommand;
use super::host::{Failure, Host};
use super::sealer::{Protection, SystemdCreds, Tpm};

pub(crate) const CREATE: HostCommand = HostCommand {
    noun: "instance",
    verb: "create",
    summary: "make the keys and core.db of a new instance, while Vilicus is stopped; it replaces nothing",
    run: create,
};

/// The time zones of the host.
const ZONES: &str = "/usr/share/zoneinfo";

/// How often a time zone that does not exist is asked for again.
const ATTEMPTS: usize = 3;

fn create(host: &mut dyn Host) -> Result<(), Failure> {
    let creation = Creation::begin(Places::installed())?;
    let creds = SystemdCreds::installed(Protection::HostFile);
    let (time_zone, protection) = match creation.found() {
        Found::Files(files) => {
            let sealed = files.iter().find(|file| is_sealed_instance_key(file));
            let is_closed = sealed.is_some_and(|key| !creds.opens(INSTANCE_KEY, key));
            let names = files.iter().map(|file| file.display().to_string());
            return Err(Failure::NoInstance(refusal(
                &names.collect::<Vec<_>>(),
                is_closed,
            )));
        }
        Found::Unfinished => {
            start_command_key_memory()?;
            creation.finish(&creds)?;
            return host.say(ENDED);
        }
        Found::LostCoreDb(key) => {
            host.confirm(&lost(key))?;
            (time_zone(host, Path::new(ZONES))?, Protection::HostFile)
        }
        Found::Nothing => {
            let protection = protection(host, creds.tpm(), &mut || {
                SystemdCreds::installed(Protection::Tpm).works()
            })?;
            (time_zone(host, Path::new(ZONES))?, protection)
        }
    };
    start_command_key_memory()?;
    creation.create(&time_zone, &SystemdCreds::installed(protection))?;
    host.say(MADE)
}

fn is_sealed_instance_key(file: &Path) -> bool {
    file.ends_with(Path::new("credstore.encrypted").join(INSTANCE_KEY))
}

const MADE: &str = "\
The instance is made. The Core opens it at its next start: systemctl start vilicus.target
";

const ENDED: &str = "\
An earlier run was interrupted before it ended. What it made is whole, and is now in place, with the time
zone given then. The Core opens it at its next start: systemctl start vilicus.target
";

/// Why nothing is made beside `files`, and what to do.
fn refusal(files: &[String], is_closed: bool) -> String {
    let has = |end: &str| files.iter().any(|file| file.ends_with(end));
    let (key, core_db) = (has(INSTANCE_KEY), has("core.db") || has("core.db-wal"));
    let advice = if is_closed {
        "The instance key does not open on this host, for the reason above. A TPM opens it only while the host \
         boots as it did when the key was sealed: undo a change of the firmware or of Secure Boot."
    } else if key && core_db {
        "This host has its instance: start it with systemctl start vilicus.target."
    } else if key {
        "There is an instance key, but no household to make a core.db for. If this host never had one, move \
         the key away and run this again."
    } else {
        "The instance key is missing. Put it back from a backup: a new key would open nothing of what is there."
    };
    format!(
        "this host has {}. Nothing was changed. {advice}",
        files.join(", ")
    )
}

fn lost(key: &Path) -> String {
    format!(
        "\
This host has an instance key, {}, and the wrappers.db of a household, but no core.db.
A new core.db knows no pending delay, no veto, no suspension and no alert of before, and every adult is told
once a member has unlocked. If you have a backup of core.db, stop here and put that back instead.
Make a new core.db, for a household that lost its own?",
        key.display()
    )
}

/// What is to protect the keys of this host: its TPM, or a file where there is none. A TPM that cannot be
/// used is not passed over in silence: the operator says so.
fn protection(
    host: &mut dyn Host,
    tpm: Tpm,
    tpm_works: &mut dyn FnMut() -> bool,
) -> Result<Protection, Failure> {
    match tpm {
        Tpm::Absent => {
            host.say(
                "This host has no TPM. Its keys are protected by the permissions of files alone: whoever \
                 reads its disk has them.\n",
            )?;
            return Ok(Protection::HostFile);
        }
        Tpm::Usable if tpm_works() => {
            host.say("The keys are sealed to the TPM of this host, and open while Secure Boot stays as it is.\n")?;
            return Ok(Protection::Tpm);
        }
        Tpm::Usable | Tpm::Unusable => {}
    }
    host.confirm(
        "\
This host has a TPM that cannot be used: `systemd-analyze has-tpm2` tells what is missing. Without it the keys
are protected by the permissions of files alone: whoever reads the disk of this host has them. To use the
TPM, answer no, enable it in the firmware, and run this again.
Go on without the TPM?",
    )?;
    Ok(Protection::HostFile)
}

/// Asks for the time zone of the household, one of `zones`.
fn time_zone(host: &mut dyn Host, zones: &Path) -> Result<TimeZoneName, Failure> {
    for _ in 0..ATTEMPTS {
        let answer = host.answer("The time zone of the household, such as Europe/Paris: ")?;
        if let Ok(name) = TimeZoneName::parse(&answer)
            && zones.join(name.as_str()).is_file()
        {
            return Ok(name);
        }
        host.say("That is no time zone of this host. `timedatectl list-timezones` lists them.\n")?;
    }
    Err(Failure::NoInstance(format!(
        "no time zone was given. Nothing was changed. Run `{CREATE_COMMAND}` again."
    )))
}

#[cfg(test)]
mod tests {
    use vilicus_core::host_cli::{AdminReply, AdminRequest, SecretText};

    use super::*;

    /// An operator who gives these answers, in order.
    #[derive(Default)]
    struct Operator {
        answers: Vec<&'static str>,
        shown: String,
    }

    impl Operator {
        fn new(answers: &[&'static str]) -> Self {
            Self {
                answers: answers.iter().rev().copied().collect(),
                shown: String::new(),
            }
        }
    }

    impl Host for Operator {
        fn say(&mut self, text: &str) -> Result<(), Failure> {
            self.shown.push_str(text);
            Ok(())
        }

        fn confirm(&mut self, question: &str) -> Result<(), Failure> {
            (self.answer(question)? == "yes")
                .then_some(())
                .ok_or(Failure::Declined)
        }

        fn answer(&mut self, question: &str) -> Result<String, Failure> {
            self.shown.push_str(question);
            Ok(self
                .answers
                .pop()
                .expect("an answer of the script")
                .to_owned())
        }

        fn secret(&mut self, _: &str) -> Result<SecretText, Failure> {
            panic!("this command has no use for a secret")
        }

        fn ask(&mut self, _: AdminRequest) -> Result<AdminReply, Failure> {
            panic!("this command does without the Core")
        }

        fn ask_with_secret(
            &mut self,
            _: AdminRequest,
            _: &SecretText,
        ) -> Result<AdminReply, Failure> {
            panic!("this command does without the Core")
        }
    }

    #[test]
    fn a_tpm_protects_the_keys_and_a_file_does_where_there_is_none() {
        let mut operator = Operator::default();
        let chosen = protection(&mut operator, Tpm::Usable, &mut || true).expect("chosen");
        assert_eq!(chosen, Protection::Tpm);
        let mut operator = Operator::default();
        let chosen = protection(&mut operator, Tpm::Absent, &mut || panic!("there is none"));
        assert_eq!(chosen.expect("chosen"), Protection::HostFile);
        assert!(operator.shown.contains("whoever reads its disk has them"));
    }

    /// A key less protected than the host allows is the operator's choice, never a silent one.
    #[test]
    fn a_tpm_that_cannot_be_used_is_passed_over_on_a_yes_alone() {
        for (tpm, works) in [(Tpm::Unusable, true), (Tpm::Usable, false)] {
            let mut operator = Operator::new(&["yes"]);
            let chosen = protection(&mut operator, tpm, &mut || works).expect("chosen");
            assert_eq!(chosen, Protection::HostFile);
            assert!(operator.shown.contains("has a TPM that cannot be used"));
            let refused = protection(&mut Operator::new(&["no"]), tpm, &mut || works);
            assert!(matches!(refused, Err(Failure::Declined)));
        }
    }

    #[test]
    fn a_time_zone_is_one_the_host_knows() {
        let zones = std::env::temp_dir().join(format!("vilicus-zones-{}", std::process::id()));
        std::fs::create_dir_all(zones.join("Europe")).expect("made");
        std::fs::write(zones.join("Europe/Paris"), b"TZif").expect("written");
        let asked = |answers: &[&'static str]| {
            let mut operator = Operator::new(answers);
            (time_zone(&mut operator, &zones), operator.shown)
        };
        let (zone, shown) = asked(&["Europe/Paris"]);
        assert_eq!(zone.expect("a zone").as_str(), "Europe/Paris");
        assert!(!shown.contains("no time zone"));
        // A directory, a name that does not exist, and a path: each is asked again.
        let (zone, _) = asked(&["Europe", "Europe/Pariss", "Europe/Paris"]);
        assert_eq!(zone.expect("a zone").as_str(), "Europe/Paris");
        let (zone, shown) = asked(&["", "../Europe/Paris", "paris"]);
        assert!(matches!(zone, Err(Failure::NoInstance(_))));
        assert_eq!(shown.matches("That is no time zone").count(), ATTEMPTS);
        std::fs::remove_dir_all(zones).expect("removed");
    }

    /// What is found is named, and each case says what to do.
    #[test]
    fn what_is_found_is_named_with_what_to_do() {
        let sealed = "/etc/credstore.encrypted/vilicus.instance-key";
        let (core_db, wrappers) = ("/var/lib/vilicus/core.db", "/var/lib/vilicus/wrappers.db");
        let cases: [(&[&str], bool, &str); 6] = [
            (&[sealed, core_db], false, "has its instance"),
            (&[sealed, core_db], true, "does not open on this host"),
            (&[sealed], false, "move the key away"),
            (&[core_db], false, "from a backup"),
            (&[wrappers], false, "from a backup"),
            (
                &["/var/lib/vilicus/core.db-wal", wrappers],
                false,
                "from a backup",
            ),
        ];
        for (files, is_closed, advice) in cases {
            let files: Vec<String> = files.iter().map(|&file| file.to_owned()).collect();
            let said = refusal(&files, is_closed);
            assert!(
                said.contains(advice) && said.contains("Nothing was changed."),
                "{said}"
            );
            assert!(files.iter().all(|file| said.contains(file)), "{said}");
        }
    }

    #[test]
    fn only_a_sealed_instance_key_is_tried() {
        assert!(is_sealed_instance_key(Path::new(
            "/run/credstore.encrypted/vilicus.instance-key"
        )));
        assert!(!is_sealed_instance_key(Path::new(
            "/etc/credstore/vilicus.instance-key"
        )));
        assert!(!is_sealed_instance_key(Path::new(
            "/var/lib/vilicus/core.db"
        )));
    }

    #[test]
    fn a_household_that_lost_its_core_db_is_told_what_it_loses() {
        let question = lost(Path::new("/etc/credstore.encrypted/vilicus.instance-key"));
        for word in [
            "/etc/credstore.encrypted/vilicus.instance-key",
            "backup",
            "every adult is told",
        ] {
            assert!(question.contains(word), "{question}");
        }
    }
}
