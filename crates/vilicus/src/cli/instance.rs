//! `vilicus instance create` (PRD FR-1, D170; Story 5.7): makes the keys of a new instance and its `core.db`,
//! without the Core, which must not run.

use std::path::{Path, PathBuf};

use vilicus_core::instance::{
    AUDIT_KEY, CREATE_COMMAND, Creation, Found, INSTANCE_KEY, Judged, OnHost, Places, TimeZoneName,
    check, is_kept, judge, start_command_key_memory,
};

use super::HostCommand;
use super::host::{Failure, Host};
use super::host_secret;
use super::sealer::{Protection, SystemdCreds, Tpm};

pub(crate) const CREATE: HostCommand = HostCommand {
    noun: "instance",
    verb: Some("create"),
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
    // systemd would delete the secret of the host as it opens the keys below.
    if judge(&Places::installed(), &creds) == Judged::OtherMachine {
        return Err(Failure::NoInstance(host_secret::held(
            host_secret::not_kept(is_kept(&Places::installed())),
            true,
        )));
    }
    // Tried before anything is asked: nothing is made beside a key that does not open.
    let keys = KeysInPlace::of(&creation, &|name, key| creds.opens(name, key))?;
    let refused = |files: &[PathBuf]| Failure::NoInstance(refusal(files, &keys));
    let left = creation.left_of_the_audit_log()?;
    let (time_zone, protection) = match creation.found() {
        Found::Files(files) => return Err(refused(files)),
        Found::LostCoreDb(key) if !keys.closed.is_empty() => {
            return Err(refused(std::slice::from_ref(key)));
        }
        _ if !keys.closed.is_empty() => return Err(refused(&[])),
        Found::Unfinished => {
            start_command_key_memory()?;
            creation.finish(&creds)?;
            copy_secret(host, &creds)?;
            return host.say(&with_lost_log(ENDED, &left));
        }
        Found::LostCoreDb(key) => {
            host.confirm(&lost(key, &keys))?;
            let time_zone = time_zone(host, Path::new(ZONES))?;
            start_command_key_memory()?;
            creation.create(&time_zone, &creds)?;
            return host.say(&with_lost_log(MADE_CORE_DB, &left));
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
    copy_secret(host, &creds)?;
    host.say(&with_lost_log(MADE, &left))
}

/// Makes the copy of the secret of the host that the first start would make, if the keys are sealed under it.
fn copy_secret(host: &mut dyn Host, creds: &SystemdCreds) -> Result<(), Failure> {
    match check(&Places::installed(), creds) {
        OnHost::Not(why) => host.say(&format!("{why}. The first start tries again.\n")),
        _ => Ok(()),
    }
}

/// `made`, and that no audit log begins when `left` is what is left of one.
fn with_lost_log(made: &str, left: &[PathBuf]) -> String {
    if left.is_empty() {
        return made.to_owned();
    }
    format!(
        "{made}\
         Nothing is recorded in an audit log yet: audit.db is missing, and this host has {} of it. Put audit.db \
         back, or move that away and let another log begin: see \"The audit log\" in \
         /usr/share/doc/vilicus/README.md.\n",
        listed(left)
    )
}

/// The keys this host has in place.
#[derive(Default)]
struct KeysInPlace {
    /// Those that do not open.
    closed: Vec<PathBuf>,
    has_audit_key: bool,
}

impl KeysInPlace {
    fn of(creation: &Creation, opens: &dyn Fn(&str, &Path) -> bool) -> Result<Self, Failure> {
        let mut closed = Vec::new();
        for name in [INSTANCE_KEY, AUDIT_KEY] {
            let sealed = creation.credentials(name)?.into_iter();
            closed.extend(sealed.filter(|key| is_sealed(key) && !opens(name, key)));
        }
        Ok(Self {
            closed,
            has_audit_key: !creation.credentials(AUDIT_KEY)?.is_empty(),
        })
    }
}

/// Whether systemd opens this credential, which it otherwise takes as it is.
fn is_sealed(credential: &Path) -> bool {
    credential
        .parent()
        .is_some_and(|store| store.ends_with("credstore.encrypted"))
}

const MADE: &str = "\
The instance is made. The Core opens it at its next start: systemctl start vilicus.target
";

const MADE_CORE_DB: &str = "\
core.db is made. The Core opens it at its next start: systemctl start vilicus.target
";

const ENDED: &str = "\
An earlier run was interrupted before it ended. What it made is whole, and is now in place, with the time
zone given then. The Core opens it at its next start: systemctl start vilicus.target
";

/// Why nothing is made beside `files`, those of an instance, and `keys`, and what to do.
fn refusal(files: &[PathBuf], keys: &KeysInPlace) -> String {
    let named = |name: &str| files.iter().filter(|file| file.ends_with(name)).count();
    let instance_keys = named(INSTANCE_KEY);
    let (core_db, wrappers) = (named("core.db") > 0, named("wrappers.db") > 0);
    let mut there = files.to_vec();
    there.extend(
        keys.closed
            .iter()
            .filter(|key| !files.contains(key))
            .cloned(),
    );
    let mut advice = Vec::new();
    if !keys.closed.is_empty() {
        advice.push(format!(
            "systemd does not open {} on this host, for the reason above. {CLOSED}",
            listed(&keys.closed)
        ));
        if files.is_empty() {
            advice.push(
                "If this host is to have a new instance, move that key away, and delete nothing: an audit log \
                 written under it opens with no other."
                    .to_owned(),
            );
        }
    } else if instance_keys > 1 {
        advice.push(
            "systemd gives the Core one of these instance keys. Find out which one is the household's, move the \
             others away, and delete none."
                .to_owned(),
        );
    } else if files.iter().all(|file| file.starts_with(AUDIT_DIRECTORY)) {
        advice.push(
            "It is the audit log of an instance whose keys are gone. If this host is to have a new instance, move \
             that log away, and delete nothing."
                .to_owned(),
        );
    } else if instance_keys == 0 {
        advice.push(
            "The instance key is missing. Put it back from a backup if you have one: a new key does not open the \
             core.db of before. What the members wrote still opens with their own secrets, but this version has no \
             command that brings the household back without its instance key: keep every file."
                .to_owned(),
        );
    } else if core_db {
        advice.push(
            "This host has its instance: start it with systemctl start vilicus.target.".to_owned(),
        );
    } else if files.len() == 1 {
        advice.push(
            "There is an instance key, but no household to make a core.db for. If this host never had one, move \
             the key away, delete nothing, and run this again."
                .to_owned(),
        );
    } else {
        // A log without its database.
        let missing = if wrappers { "core.db" } else { "wrappers.db" };
        advice.push(format!(
            "There was a household here, and its {missing} is missing. Put it back from a backup, and keep every \
             file: the log of a database may hold what it had not taken yet."
        ));
    }
    if !keys.has_audit_key {
        advice.push(NO_AUDIT_KEY.to_owned());
    }
    format!(
        "this host has {}. Nothing was changed. {}",
        listed(&there),
        advice.join(" ")
    )
}

fn listed(files: &[PathBuf]) -> String {
    let names = files.iter().map(|file| file.display().to_string());
    names.collect::<Vec<_>>().join(", ")
}

pub(super) const CLOSED: &str = "\
A TPM opens a key only while Secure Boot is as it was when the key was made: undo what changed if you can. An \
update of the lists of Secure Boot (db, dbx) may be impossible to undo. See \"When a key does not open\" in \
/usr/share/doc/vilicus/README.md.";

/// Where the audit writer has its log.
const AUDIT_DIRECTORY: &str = "/var/lib/vilicus/audit";

const NO_AUDIT_KEY: &str = "\
The audit key of this host, vilicus.audit-key, is missing: put it back from a backup if you have one. This \
version has no command that makes that key alone, and there is no audit log without it.";

fn lost(key: &Path, keys: &KeysInPlace) -> String {
    let audit = if keys.has_audit_key {
        String::new()
    } else {
        format!("{NO_AUDIT_KEY}\n")
    };
    format!(
        "\
This host has an instance key, {}, and the wrappers.db of a household, but no core.db.
{audit}A new core.db knows no pending delay, no veto, no suspension and no alert of before, and every adult is told
once a member has unlocked. If you have a backup of core.db, stop here and put that back instead.
Make a new core.db, for a household that lost its own?",
        key.display()
    )
}

/// What is to protect the keys of this host: its TPM, or a file where none can be used, which the operator
/// says: no command seals a key again later.
fn protection(
    host: &mut dyn Host,
    tpm: Tpm,
    tpm_works: &mut dyn FnMut() -> bool,
) -> Result<Protection, Failure> {
    let why = match tpm {
        Tpm::Usable if tpm_works() => {
            host.say("The keys are sealed to the TPM of this host, and open while Secure Boot stays as it is.\n")?;
            return Ok(Protection::Tpm);
        }
        Tpm::Usable | Tpm::Unusable => {
            "This host has a TPM that cannot be used: `systemd-analyze has-tpm2` tells what is missing."
        }
        Tpm::Absent => {
            "This system sees no TPM. The machine may still have one, switched off in its firmware."
        }
    };
    host.confirm(&format!(
        "\
{why}
Without a TPM the keys are protected by the permissions of files alone: whoever reads the disk of this host has
them. No later command seals them to a TPM. To use one, answer no, enable it in the firmware, and run this again.
Go on without the TPM?"
    ))?;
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
    use vilicus_core::host_cli::{
        AdminReply, AdminRequest, AuditAdminReply, AuditAdminRequest, SecretText,
    };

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

        fn hold_finish(&mut self) -> Result<(), Failure> {
            panic!("this command finishes nothing")
        }

        fn restart_gateway(&mut self) -> Result<(), Failure> {
            panic!("this command starts nothing again")
        }

        fn local_time(&mut self, _: vilicus_core::host_cli::UtcMillis) -> String {
            panic!("this command tells no local time")
        }

        fn observe(&mut self) -> Result<crate::cli::status::Observed, Failure> {
            panic!("this command does not look at the whole instance")
        }

        fn secret(&mut self, _: &str) -> Result<SecretText, Failure> {
            panic!("this command has no use for a secret")
        }

        fn ask(&mut self, _: AdminRequest) -> Result<AdminReply, Failure> {
            panic!("this command does without the Core")
        }

        fn ask_audit_writer(&mut self, _: AuditAdminRequest) -> Result<AuditAdminReply, Failure> {
            panic!("this command does without the audit writer")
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
    fn a_tpm_that_works_protects_the_keys() {
        let mut operator = Operator::default();
        let chosen = protection(&mut operator, Tpm::Usable, &mut || true).expect("chosen");
        assert_eq!(chosen, Protection::Tpm);
        assert!(operator.shown.contains("sealed to the TPM"));
    }

    /// A key less protected than the machine may allow is the operator's choice, never a silent one: a TPM that
    /// is switched off looks as one that is not there.
    #[test]
    fn a_file_protects_the_keys_on_a_yes_alone() {
        for (tpm, works, why) in [
            (Tpm::Unusable, true, "has a TPM that cannot be used"),
            (Tpm::Usable, false, "has a TPM that cannot be used"),
            (Tpm::Absent, true, "sees no TPM"),
        ] {
            let mut operator = Operator::new(&["yes"]);
            let chosen = protection(&mut operator, tpm, &mut || works).expect("chosen");
            assert_eq!(chosen, Protection::HostFile);
            for said in [why, "in the firmware", "whoever reads the disk"] {
                assert!(operator.shown.contains(said), "{}", operator.shown);
            }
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

    const KEY: &str = "/etc/credstore.encrypted/vilicus.instance-key";
    const AUDIT: &str = "/etc/credstore.encrypted/vilicus.audit-key";

    fn paths(files: &[&str]) -> Vec<PathBuf> {
        files.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn what_is_left_of_a_lost_audit_log_is_said() {
        const LEFT: &str = "/var/lib/vilicus/audit/audit.db-wal";
        assert_eq!(with_lost_log(MADE, &[]), MADE);
        let said = with_lost_log(MADE, &paths(&[LEFT]));
        assert!(said.starts_with(MADE) && said.contains(LEFT), "{said}");
        assert!(said.contains("audit.db is missing"), "{said}");
    }

    /// What is found is named, and each case says what to do.
    #[test]
    fn what_is_found_is_named_with_what_to_do() {
        const CLEAR: &str = "/etc/credstore/vilicus.instance-key";
        const CORE_DB: &str = "/var/lib/vilicus/core.db";
        const CORE_LOG: &str = "/var/lib/vilicus/core.db-wal";
        const WRAPPERS: &str = "/var/lib/vilicus/wrappers.db";
        const WRAPPERS_LOG: &str = "/var/lib/vilicus/wrappers.db-wal";
        const HAS: &str = "has its instance";
        const NONE: &str = "move the key away";
        const NO_KEY: &str = "What the members wrote still opens with their own secrets";
        const SEVERAL: &str = "one of these instance keys";
        const CLOSED: &str = "systemd does not open";
        const NEW: &str = "an audit log written under it";
        const NO_CORE_DB: &str = "its core.db is missing";
        const NO_WRAPPERS: &str = "its wrappers.db is missing";
        const OLD_LOG: &str = "the audit log of an instance whose keys are gone";
        const AUDIT_LOG: &str = "/var/lib/vilicus/audit/audit.db";
        let cases: [(&[&str], &[&str], &[&str]); 15] = [
            (&[AUDIT_LOG], &[], &[OLD_LOG]),
            (&[KEY, CORE_DB], &[], &[HAS]),
            (&[KEY, CORE_DB, CORE_LOG, WRAPPERS], &[], &[HAS]),
            (&[KEY, CORE_DB], &[KEY], &[CLOSED]),
            (&[KEY, CORE_DB], &[KEY, AUDIT], &[CLOSED]),
            (&[KEY, CORE_DB], &[AUDIT], &[CLOSED]),
            // A new instance would be made beside it.
            (&[], &[AUDIT], &[CLOSED, NEW]),
            (&[KEY], &[], &[NONE]),
            (&[CORE_DB], &[], &[NO_KEY]),
            (&[WRAPPERS], &[], &[NO_KEY]),
            (&[CORE_LOG, WRAPPERS], &[], &[NO_KEY]),
            (&[KEY, CLEAR, WRAPPERS], &[], &[SEVERAL]),
            (&[KEY, CLEAR], &[], &[SEVERAL]),
            (&[KEY, WRAPPERS_LOG], &[], &[NO_WRAPPERS]),
            (&[KEY, CORE_LOG, WRAPPERS], &[], &[NO_CORE_DB]),
        ];
        for (files, closed, advice) in cases {
            let keys = KeysInPlace {
                closed: paths(closed),
                has_audit_key: true,
            };
            let said = refusal(&paths(files), &keys);
            assert!(said.contains("Nothing was changed."), "{said}");
            for file in files.iter().chain(closed) {
                assert!(said.contains(file), "{said}");
            }
            // The advice of one case, and of no other.
            for one in [
                HAS,
                NONE,
                NO_KEY,
                SEVERAL,
                CLOSED,
                NEW,
                NO_CORE_DB,
                NO_WRAPPERS,
                OLD_LOG,
            ] {
                assert_eq!(said.contains(one), advice.contains(&one), "{one}: {said}");
            }
        }
    }

    /// Whatever else is there, a host without an audit key is told.
    #[test]
    fn a_missing_audit_key_is_said() {
        let without = KeysInPlace::default();
        let with = KeysInPlace {
            has_audit_key: true,
            ..KeysInPlace::default()
        };
        let files = paths(&[KEY, "/var/lib/vilicus/core.db"]);
        for (keys, is_said) in [(&without, true), (&with, false)] {
            assert_eq!(refusal(&files, keys).contains(NO_AUDIT_KEY), is_said);
            assert_eq!(lost(Path::new(KEY), keys).contains(NO_AUDIT_KEY), is_said);
        }
    }

    #[test]
    fn only_a_sealed_key_is_opened_by_systemd() {
        for (path, sealed) in [
            (KEY, true),
            ("/run/credstore.encrypted/vilicus.audit-key", true),
            ("/etc/credstore/vilicus.instance-key", false),
        ] {
            assert_eq!(is_sealed(Path::new(path)), sealed);
        }
    }

    #[test]
    fn a_household_that_lost_its_core_db_is_told_what_it_loses() {
        let question = lost(Path::new(KEY), &KeysInPlace::default());
        for word in [KEY, "backup", "every adult is told"] {
            assert!(question.contains(word), "{question}");
        }
    }
}
