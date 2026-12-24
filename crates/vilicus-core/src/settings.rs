//! The operator's settings (spine AD-22, D113; Story 5.1, AC4): the three values
//! `/etc/vilicus/vilicus.toml` may set, their defaults, and the refusal of anything else.
//!
//! Without the file the defaults apply. A file that is there and cannot be trusted, read or accepted
//! as a whole keeps the Core from starting: it never runs on settings the operator did not choose.
//!
//! No setting is a secret, and no error repeats what the file holds: a secret pasted there by
//! mistake stays out of the log. An error names a setting the Core knows, or a line. The Core takes
//! no setting from the environment or the command line.

use std::fmt;
use std::io;
use std::ops::RangeInclusive;
use std::path::Path;
use std::time::Duration;

use toml::de::{DeTable, DeValue};
use vilicus_types::{
    DEFAULT_AUDIT_SPOOL_ENTRIES, DEFAULT_BACKUP_INTERVAL, DEFAULT_CERTIFICATE_ALERT_LEAD_TIME,
    OperatorSetting,
};

mod file;

/// Where the operator's settings are.
pub const SETTINGS_FILE: &str = "/etc/vilicus/vilicus.toml";

/// Who owns the file and its directory.
const ROOT: u32 = 0;

const HOUR: u32 = 60 * 60;
const DAY: u32 = 24 * HOUR;

/// Hours between two unattended backups: a week at most. `[ASSUMPTION]`, confirmed or replaced with
/// the schedule of Story 12.2.
const BACKUP_HOURS: RangeInclusive<u32> = 1..=7 * 24;

/// Days of warning before the instance certificate expires. `[ASSUMPTION]`.
const LEAD_TIME_DAYS: RangeInclusive<u32> = 1..=90;

/// Entries of the audit spool. `[ASSUMPTION]`, bounded below so that the setting cannot switch the
/// spool off (FR-31), and above because the file has all its space as it is made (D173).
const SPOOL_ENTRIES: RangeInclusive<u32> = 1_000..=100_000;

/// The operator's settings, each within its bounds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    backup_interval: Duration,
    certificate_alert_lead_time: Duration,
    audit_spool_entries: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            backup_interval: DEFAULT_BACKUP_INTERVAL,
            certificate_alert_lead_time: DEFAULT_CERTIFICATE_ALERT_LEAD_TIME,
            audit_spool_entries: DEFAULT_AUDIT_SPOOL_ENTRIES,
        }
    }
}

impl Settings {
    /// The settings of the host, and whether its file gave them: without a file, the defaults.
    pub(crate) fn of_host() -> Result<(Self, bool), SettingsError> {
        Ok(match file::read(Path::new(SETTINGS_FILE), ROOT)? {
            Some(text) => (Self::from_toml(&text)?, true),
            None => (Self::default(), false),
        })
    }

    /// The settings of `text`, a TOML document; one left out has its default. The first entry that
    /// is not a setting, or whose value is not a whole number within the setting's bounds, refuses
    /// the whole document.
    ///
    /// ```
    /// use std::time::Duration;
    /// use vilicus_core::settings::Settings;
    ///
    /// let settings = Settings::from_toml("backup_schedule = 12 # hours")?;
    /// assert_eq!(settings.backup_interval(), Duration::from_secs(12 * 60 * 60));
    /// # Ok::<(), vilicus_core::settings::SettingsError>(())
    /// ```
    pub fn from_toml(text: &str) -> Result<Self, SettingsError> {
        let line_of = |start| line_at(text.as_bytes(), start);
        // The parser's own message may quote the document.
        let table = DeTable::parse(text).map_err(|error| SettingsError::Syntax {
            line: error.span().map(|span| line_of(span.start)),
        })?;
        // The table is in the order of its keys; the first error reported is the first in the file.
        let mut entries: Vec<_> = table.get_ref().iter().collect();
        entries.sort_by_key(|(key, _)| key.span().start);
        let mut settings = Self::default();
        for (key, value) in entries {
            let setting = OperatorSetting::ALL
                .iter()
                .copied()
                .find(|setting| setting.as_str() == key.get_ref())
                .ok_or(SettingsError::UnknownKey {
                    line: line_of(key.span().start),
                })?;
            let value = value.get_ref();
            match setting {
                OperatorSetting::BackupSchedule => {
                    settings.backup_interval = units(setting, value, BACKUP_HOURS, HOUR)?;
                }
                OperatorSetting::CertificateAlertLeadTime => {
                    settings.certificate_alert_lead_time =
                        units(setting, value, LEAD_TIME_DAYS, DAY)?;
                }
                OperatorSetting::AuditSpoolSize => {
                    settings.audit_spool_entries = bounded(setting, value, SPOOL_ENTRIES)?;
                }
            }
        }
        Ok(settings)
    }

    /// The time between two unattended backups (`backup_schedule`, in hours).
    pub fn backup_interval(&self) -> Duration {
        self.backup_interval
    }

    /// How long before the instance certificate expires the alert is sent
    /// (`certificate_alert_lead_time`, in days).
    pub fn certificate_alert_lead_time(&self) -> Duration {
        self.certificate_alert_lead_time
    }

    /// How many entries the audit spool holds while the audit writer is down (`audit_spool_size`).
    pub fn audit_spool_entries(&self) -> u32 {
        self.audit_spool_entries
    }
}

/// The settings as the file would give them, on one line.
impl fmt::Display for Settings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, setting) in OperatorSetting::ALL.iter().enumerate() {
            let value = match setting {
                OperatorSetting::BackupSchedule => self.backup_interval.as_secs() / u64::from(HOUR),
                OperatorSetting::CertificateAlertLeadTime => {
                    self.certificate_alert_lead_time.as_secs() / u64::from(DAY)
                }
                OperatorSetting::AuditSpoolSize => u64::from(self.audit_spool_entries),
            };
            let gap = if index == 0 { "" } else { ", " };
            write!(formatter, "{gap}{} = {value}", setting.as_str())?;
        }
        Ok(())
    }
}

/// The line of `text`, from 1, that holds the byte at `offset`.
fn line_at(text: &[u8], offset: usize) -> usize {
    1 + text
        .iter()
        .take(offset)
        .filter(|byte| **byte == b'\n')
        .count()
}

fn bounded(
    setting: OperatorSetting,
    value: &DeValue<'_>,
    bounds: RangeInclusive<u32>,
) -> Result<u32, SettingsError> {
    let DeValue::Integer(number) = value else {
        return Err(SettingsError::NotAWholeNumber(setting));
    };
    // A number too long for the type, or below zero, is outside every bound.
    u32::from_str_radix(number.as_str(), number.radix())
        .ok()
        .filter(|number| bounds.contains(number))
        .ok_or(SettingsError::OutOfBounds {
            setting,
            least: *bounds.start(),
            most: *bounds.end(),
        })
}

fn units(
    setting: OperatorSetting,
    value: &DeValue<'_>,
    bounds: RangeInclusive<u32>,
    unit: u32,
) -> Result<Duration, SettingsError> {
    let number = bounded(setting, value, bounds)?;
    Ok(Duration::from_secs(u64::from(number) * u64::from(unit)))
}

/// Why the settings were refused. Nothing the file holds is repeated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SettingsError {
    /// The file's directory cannot be trusted.
    Directory(Distrust),
    /// The file cannot be trusted.
    File(Distrust),
    /// The file is too long to be read.
    TooLong {
        /// The most bytes accepted.
        most: u64,
    },
    /// The file is not a TOML document: a key given twice is one reason.
    Syntax {
        /// The line, from 1, when the parser gives one.
        line: Option<usize>,
    },
    /// A key is not one of the operator's settings.
    UnknownKey {
        /// The line of the key, from 1.
        line: usize,
    },
    /// A setting's value is not a whole number.
    NotAWholeNumber(OperatorSetting),
    /// A setting's value is outside its bounds.
    OutOfBounds {
        /// The setting.
        setting: OperatorSetting,
        /// The least value accepted.
        least: u32,
        /// The greatest value accepted.
        most: u32,
    },
}

/// Why the settings file or its directory cannot be trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Distrust {
    /// It is there, or may be, and could not be read.
    Unreadable(io::ErrorKind),
    /// It is a link, or not the kind of file it should be.
    Kind,
    /// It does not belong to root.
    Owner,
    /// Its group or any user may write it.
    Writable,
}

impl fmt::Display for Distrust {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(kind) => write!(formatter, "cannot be read: {kind}"),
            Self::Kind => formatter.write_str("is a link or of the wrong kind"),
            Self::Owner => formatter.write_str("does not belong to root"),
            Self::Writable => formatter.write_str("can be written by its group or by any user"),
        }
    }
}

impl fmt::Display for SettingsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Directory(distrust) => write!(formatter, "its directory {distrust}"),
            Self::File(distrust) => write!(formatter, "it {distrust}"),
            Self::TooLong { most } => write!(formatter, "it is longer than {most} bytes"),
            Self::Syntax { line } => {
                formatter.write_str("it is not valid TOML, or gives a key twice")?;
                line.map_or(Ok(()), |line| write!(formatter, ", at line {line}"))
            }
            Self::UnknownKey { line } => {
                write!(
                    formatter,
                    "the key at line {line} is not one of the settings"
                )?;
                for (index, setting) in OperatorSetting::ALL.iter().enumerate() {
                    let gap = if index == 0 { ": " } else { ", " };
                    write!(formatter, "{gap}{}", setting.as_str())?;
                }
                Ok(())
            }
            Self::NotAWholeNumber(setting) => {
                write!(formatter, "{} is not a whole number", setting.as_str())
            }
            Self::OutOfBounds {
                setting,
                least,
                most,
            } => write!(
                formatter,
                "{} is not between {least} and {most}",
                setting.as_str()
            ),
        }
    }
}

impl std::error::Error for SettingsError {}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "vs1-7f3a-SECRET-shaped-c09e";

    fn refused(text: &str) -> SettingsError {
        let error = Settings::from_toml(text).expect_err("refused");
        assert!(!format!("{error} {error:?}").contains(SECRET), "{error}");
        error
    }

    #[test]
    fn an_empty_document_gives_the_defaults() {
        for text in ["", "\n", "# only a comment\n"] {
            let settings = Settings::from_toml(text).expect("valid");
            assert_eq!(settings, Settings::default());
            assert_eq!(settings.backup_interval(), DEFAULT_BACKUP_INTERVAL);
            assert_eq!(
                settings.certificate_alert_lead_time(),
                DEFAULT_CERTIFICATE_ALERT_LEAD_TIME
            );
            assert_eq!(settings.audit_spool_entries(), DEFAULT_AUDIT_SPOOL_ENTRIES);
        }
    }

    #[test]
    fn the_three_settings_are_read_in_their_units() {
        let settings = Settings::from_toml(
            "audit_spool_size = 20_000\nbackup_schedule = 0x10\ncertificate_alert_lead_time = 30\n",
        )
        .expect("valid");
        assert_eq!(settings.backup_interval(), Duration::from_secs(16 * 3600));
        assert_eq!(
            settings.certificate_alert_lead_time(),
            Duration::from_secs(30 * 24 * 3600)
        );
        assert_eq!(settings.audit_spool_entries(), 20_000);
    }

    /// The file the package installs says what applies without it, and the bounds of each setting (Story
    /// 5.7).
    #[test]
    fn the_file_of_the_package_shows_every_setting_with_its_default() {
        let file = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packaging/etc/vilicus.toml"
        );
        let shipped = std::fs::read_to_string(file).expect("read");
        assert_eq!(Settings::from_toml(&shipped), Ok(Settings::default()));
        let shown: Vec<&str> = shipped
            .lines()
            .filter_map(|line| line.strip_prefix('#'))
            .filter(|line| !line.starts_with(' ') && !line.is_empty())
            .collect();
        assert_eq!(
            Settings::from_toml(&shown.join("\n")),
            Ok(Settings::default())
        );
        let bounds = [
            (OperatorSetting::BackupSchedule, BACKUP_HOURS),
            (OperatorSetting::CertificateAlertLeadTime, LEAD_TIME_DAYS),
            (OperatorSetting::AuditSpoolSize, SPOOL_ENTRIES),
        ];
        assert_eq!(shown.len(), OperatorSetting::ALL.len());
        for (setting, bounds) in bounds {
            let line = shipped
                .lines()
                .position(|line| {
                    line.starts_with(&format!("#{setting} = ", setting = setting.as_str()))
                })
                .expect("the setting");
            let said = shipped.lines().nth(line - 1).expect("what it is");
            let expected = format!(", {} to {}.", bounds.start(), bounds.end());
            assert!(said.ends_with(&expected), "{said}");
        }
    }

    /// What the log shows is what the file would say, the defaults included.
    #[test]
    fn the_settings_shown_are_the_settings_read() {
        for text in ["", "backup_schedule = 7\naudit_spool_size = 1234"] {
            let settings = Settings::from_toml(text).expect("valid");
            let shown = settings.to_string().replace(", ", "\n");
            assert_eq!(Settings::from_toml(&shown), Ok(settings), "{shown}");
        }
    }

    /// Every key accepted is one of D113's three; every other is refused by its line.
    #[test]
    fn any_other_key_is_refused_by_its_line_without_being_repeated() {
        for entry in [
            format!("{SECRET} = 6"),
            format!("\"{SECRET}\" = \"{SECRET}\""),
            format!("[{SECRET}]\nbackup_schedule = 6"),
            "capability_token_lifetime = 6".to_owned(),
            "BACKUP_SCHEDULE = 6".to_owned(),
            "\"\" = 6".to_owned(),
        ] {
            let text = format!("# hours\nbackup_schedule = 6\n{entry}\n");
            assert_eq!(refused(&text), SettingsError::UnknownKey { line: 3 });
        }
    }

    /// The table of the parser is sorted by key; the file is read from its top.
    #[test]
    fn the_first_error_of_the_file_is_the_one_reported() {
        assert_eq!(
            refused("zzz = 1\naaa = 1\n"),
            SettingsError::UnknownKey { line: 1 }
        );
    }

    #[test]
    fn a_key_given_twice_is_refused_by_its_line() {
        for setting in OperatorSetting::ALL.iter().copied() {
            let entry = format!("{} = 1000\n", setting.as_str());
            assert_eq!(
                refused(&format!("{entry}\n{entry}")),
                SettingsError::Syntax { line: Some(3) }
            );
        }
        let entry = format!("{SECRET} = 1\n");
        assert_eq!(
            refused(&format!("{entry}{entry}")),
            SettingsError::Syntax { line: Some(2) }
        );
    }

    #[test]
    fn what_is_not_toml_is_refused_by_its_line_without_being_quoted() {
        for wrong in [
            SECRET.to_owned(),
            format!("backup_schedule = {SECRET}"),
            format!("backup_schedule = \"{SECRET}"),
            format!("backup_schedule 6 {SECRET}"),
            "[".repeat(8 * 1024),
        ] {
            let text = format!("\n{wrong}\n");
            assert_eq!(refused(&text), SettingsError::Syntax { line: Some(2) });
        }
    }

    #[test]
    fn a_value_of_another_type_is_refused() {
        for setting in OperatorSetting::ALL.iter().copied() {
            for value in [
                format!("\"{SECRET}\""),
                "\"6\"".to_owned(),
                "6.0".to_owned(),
                "true".to_owned(),
                "[6]".to_owned(),
                format!("{{ {SECRET} = 6 }}"),
                "2026-12-23".to_owned(),
            ] {
                assert_eq!(
                    refused(&format!("{} = {value}", setting.as_str())),
                    SettingsError::NotAWholeNumber(setting),
                    "{value}"
                );
            }
        }
    }

    #[test]
    fn a_value_outside_its_bounds_is_refused_and_the_bounds_are_accepted() {
        for (setting, bounds) in [
            (OperatorSetting::BackupSchedule, BACKUP_HOURS),
            (OperatorSetting::CertificateAlertLeadTime, LEAD_TIME_DAYS),
            (OperatorSetting::AuditSpoolSize, SPOOL_ENTRIES),
        ] {
            let (least, most) = (*bounds.start(), *bounds.end());
            let entry = |number: &str| format!("{} = {number}", setting.as_str());
            for number in [least, most] {
                assert!(Settings::from_toml(&entry(&number.to_string())).is_ok());
            }
            for number in [
                (least - 1).to_string(),
                (most + 1).to_string(),
                "-1".to_owned(),
                i64::MIN.to_string(),
                (1_u64 << 32 | u64::from(least)).to_string(),
                "9".repeat(40),
            ] {
                assert_eq!(
                    refused(&entry(&number)),
                    SettingsError::OutOfBounds {
                        setting,
                        least,
                        most
                    },
                    "{number}"
                );
            }
        }
    }

    /// The message sends the operator to the setting and its bounds, and does not repeat the value.
    #[test]
    fn a_refused_value_is_named_and_not_repeated() {
        let error = refused("audit_spool_size = 7777777").to_string();
        assert_eq!(
            error,
            format!(
                "audit_spool_size is not between {} and {}",
                SPOOL_ENTRIES.start(),
                SPOOL_ENTRIES.end()
            )
        );
    }
}
