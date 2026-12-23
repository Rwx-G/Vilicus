//! The operator's settings (spine AD-22, D113; Story 5.1, AC4): the three values
//! `/etc/vilicus/vilicus.toml` may set, their defaults, and the refusal of anything else.
//!
//! Reading the file is not built: no TOML reader is an approved dependency yet. What a reader
//! hands over is typed here ([`SettingValue`]), so the reader decides nothing: it gives the keys and
//! the values in the file's order to [`Settings::from_entries`]. Until then the Core runs on
//! [`Settings::default`], and says so when the file exists.
//!
//! No setting is a secret, and no error repeats a key or a value of the file: a secret pasted there
//! by mistake stays out of the log. The Core takes no setting from the environment or the command
//! line.

use std::fmt;
use std::ops::RangeInclusive;
use std::path::Path;
use std::time::Duration;

use vilicus_types::{
    DEFAULT_AUDIT_SPOOL_ENTRIES, DEFAULT_BACKUP_INTERVAL, DEFAULT_CERTIFICATE_ALERT_LEAD_TIME,
    OperatorSetting,
};

/// Where the operator's settings are.
pub const SETTINGS_FILE: &str = "/etc/vilicus/vilicus.toml";

const HOUR: u32 = 60 * 60;
const DAY: u32 = 24 * HOUR;

/// Hours between two unattended backups: a week at most. `[ASSUMPTION]`, confirmed or replaced with
/// the schedule of Story 12.2.
const BACKUP_HOURS: RangeInclusive<u32> = 1..=7 * 24;

/// Days of warning before the instance certificate expires. `[ASSUMPTION]`.
const LEAD_TIME_DAYS: RangeInclusive<u32> = 1..=90;

/// Entries of the audit spool. `[ASSUMPTION]`, bounded below so that the setting cannot switch the
/// spool off (FR-31).
const SPOOL_ENTRIES: RangeInclusive<u32> = 1_000..=1_000_000;

/// The value of one entry of the file, as its reader found it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingValue {
    /// A whole number.
    Integer(i64),
    /// Any other value: a text, a table, a list.
    Other,
}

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
    /// The settings of `entries`, the top-level keys and values of the file in its order; a setting
    /// left out has its default. Any other key, a key given twice, and a value of another type or
    /// outside its bounds refuse the whole file.
    ///
    /// ```
    /// use std::time::Duration;
    /// use vilicus_core::settings::{SettingValue, Settings};
    ///
    /// let settings = Settings::from_entries([("backup_schedule", SettingValue::Integer(12))])?;
    /// assert_eq!(settings.backup_interval(), Duration::from_secs(12 * 60 * 60));
    /// # Ok::<(), vilicus_core::settings::SettingsError>(())
    /// ```
    pub fn from_entries<'a>(
        entries: impl IntoIterator<Item = (&'a str, SettingValue)>,
    ) -> Result<Self, SettingsError> {
        let mut settings = Self::default();
        let mut given = Vec::new();
        for (index, (key, value)) in entries.into_iter().enumerate() {
            let setting = OperatorSetting::ALL
                .iter()
                .copied()
                .find(|setting| setting.as_str() == key)
                .ok_or(SettingsError::UnknownKey { entry: index + 1 })?;
            if given.contains(&setting) {
                return Err(SettingsError::GivenTwice(setting));
            }
            given.push(setting);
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

fn bounded(
    setting: OperatorSetting,
    value: SettingValue,
    bounds: RangeInclusive<u32>,
) -> Result<u32, SettingsError> {
    let SettingValue::Integer(number) = value else {
        return Err(SettingsError::NotAWholeNumber(setting));
    };
    u32::try_from(number)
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
    value: SettingValue,
    bounds: RangeInclusive<u32>,
    unit: u32,
) -> Result<Duration, SettingsError> {
    let number = bounded(setting, value, bounds)?;
    Ok(Duration::from_secs(u64::from(number) * u64::from(unit)))
}

/// Why the settings were refused. Only keys the Core knows are named, and no value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SettingsError {
    /// An entry is not one of the operator's settings.
    UnknownKey {
        /// Which entry of the file, from 1.
        entry: usize,
    },
    /// A setting is given twice.
    GivenTwice(OperatorSetting),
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

impl fmt::Display for SettingsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownKey { entry } => {
                write!(formatter, "entry {entry} is not one of the settings")?;
                for (index, setting) in OperatorSetting::ALL.iter().enumerate() {
                    let gap = if index == 0 { ": " } else { ", " };
                    write!(formatter, "{gap}{}", setting.as_str())?;
                }
                Ok(())
            }
            Self::GivenTwice(setting) => write!(formatter, "{} is given twice", setting.as_str()),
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

/// What the operator is told when `file` exists, since the Core does not read it yet.
pub(crate) fn unread_file_warning(file: &Path) -> Option<String> {
    // A file that cannot be looked at is there all the same.
    if matches!(file.try_exists(), Ok(false)) {
        return None;
    }
    Some(format!(
        "{} is not read by this version: the defaults apply",
        file.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "vs1-7f3a-SECRET-shaped-c09e";

    fn refused(entries: &[(&str, SettingValue)]) -> SettingsError {
        Settings::from_entries(entries.iter().copied()).expect_err("refused")
    }

    #[test]
    fn a_setting_left_out_has_its_default() {
        let settings = Settings::from_entries([]).expect("an empty file");
        assert_eq!(settings, Settings::default());
        assert_eq!(settings.backup_interval(), DEFAULT_BACKUP_INTERVAL);
        assert_eq!(
            settings.certificate_alert_lead_time(),
            DEFAULT_CERTIFICATE_ALERT_LEAD_TIME
        );
        assert_eq!(settings.audit_spool_entries(), DEFAULT_AUDIT_SPOOL_ENTRIES);
    }

    #[test]
    fn the_three_settings_are_read_in_their_units() {
        let settings = Settings::from_entries([
            ("audit_spool_size", SettingValue::Integer(20_000)),
            ("backup_schedule", SettingValue::Integer(6)),
            ("certificate_alert_lead_time", SettingValue::Integer(30)),
        ])
        .expect("valid");
        assert_eq!(settings.backup_interval(), Duration::from_secs(6 * 3600));
        assert_eq!(
            settings.certificate_alert_lead_time(),
            Duration::from_secs(30 * 24 * 3600)
        );
        assert_eq!(settings.audit_spool_entries(), 20_000);
    }

    /// Every key accepted is one of D113's three; every other is refused, and not repeated.
    #[test]
    fn any_other_key_is_refused_without_being_repeated() {
        for key in [SECRET, "capability_token_lifetime", "BACKUP_SCHEDULE", ""] {
            let error = refused(&[
                ("backup_schedule", SettingValue::Integer(6)),
                (key, SettingValue::Integer(6)),
            ]);
            assert_eq!(error, SettingsError::UnknownKey { entry: 2 });
            assert!(!format!("{error} {error:?}").contains(SECRET));
        }
    }

    #[test]
    fn a_setting_given_twice_is_refused() {
        let twice = ("audit_spool_size", SettingValue::Integer(20_000));
        assert_eq!(
            refused(&[twice, twice]),
            SettingsError::GivenTwice(OperatorSetting::AuditSpoolSize)
        );
    }

    #[test]
    fn a_value_of_another_type_is_refused() {
        for setting in OperatorSetting::ALL.iter().copied() {
            assert_eq!(
                refused(&[(setting.as_str(), SettingValue::Other)]),
                SettingsError::NotAWholeNumber(setting)
            );
        }
    }

    #[test]
    fn a_value_outside_its_bounds_is_refused_and_the_bounds_are_accepted() {
        for (key, bounds) in [
            ("backup_schedule", BACKUP_HOURS),
            ("certificate_alert_lead_time", LEAD_TIME_DAYS),
            ("audit_spool_size", SPOOL_ENTRIES),
        ] {
            let (least, most) = (i64::from(*bounds.start()), i64::from(*bounds.end()));
            for number in [least, most] {
                assert!(Settings::from_entries([(key, SettingValue::Integer(number))]).is_ok());
            }
            for number in [least - 1, most + 1, -1, i64::MIN, i64::MAX, 1 << 32] {
                assert!(
                    matches!(
                        refused(&[(key, SettingValue::Integer(number))]),
                        SettingsError::OutOfBounds { .. }
                    ),
                    "{key} = {number}"
                );
            }
        }
    }

    #[test]
    fn the_operator_is_told_that_an_existing_file_is_not_read() {
        let directory = std::env::temp_dir();
        assert!(unread_file_warning(&directory).is_some());
        let absent = directory.join(format!("vilicus-no-settings-{}", std::process::id()));
        assert_eq!(unread_file_warning(&absent), None);
    }
}
