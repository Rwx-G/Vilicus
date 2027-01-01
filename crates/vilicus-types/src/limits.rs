//! Confirmed V0.1 values (D113, PRD section 12) and the operator-tunable settings.
//!
//! Every security delay and cap is a compiled-in constant. The only values an operator may set
//! are the members of [`OperatorSetting`], read from `/etc/vilicus/vilicus.toml` (spine AD-22);
//! the `DEFAULT_*` constants are their values when the file leaves them out.

use std::time::Duration;

const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

/// Lifetime of a capability token (PRD FR-27, D113).
pub const CAPABILITY_TOKEN_LIFETIME: Duration = Duration::from_secs(10 * MINUTE);

/// Budget of a capability token, in tool calls, when its task sets no other (PRD FR-27, D113).
pub const CAPABILITY_TOKEN_DEFAULT_BUDGET: u32 = 50;

/// Longest unlock window a member may choose; an extension ends no later than now plus this
/// (PRD FR-12, D113).
pub const UNLOCK_WINDOW_MAX: Duration = Duration::from_secs(24 * HOUR);

/// Unlock window proposed at unlock (PRD FR-12, D113).
pub const UNLOCK_WINDOW_DEFAULT: Duration = Duration::from_secs(12 * HOUR);

/// How long any adult may veto a change of rights before it takes effect (PRD FR-8).
pub const ADULT_VETO_DELAY: Duration = Duration::from_secs(24 * HOUR);

/// The longest that delay goes on for an adult who cannot be reached (PRD FR-56, D212).
pub const ADULT_VETO_CAP: Duration = Duration::from_secs(7 * DAY);

/// The wait of a recovery whose member redeemed the token of its alert (PRD FR-14,
/// `[ASSUMPTION]`).
pub const RECOVERY_WAIT: Duration = Duration::from_secs(48 * HOUR);

/// The wait of a recovery whose token nobody redeemed (PRD FR-14, `[ASSUMPTION]`).
pub const RECOVERY_CAP: Duration = Duration::from_secs(7 * DAY);

/// How long a pending request lives (PRD FR-28, `[ASSUMPTION]`).
pub const REQUEST_LIFETIME: Duration = Duration::from_secs(24 * HOUR);

/// How far the wall clock may move against the monotonic clock, in either direction, before the Core
/// takes it for a jump (spine AD-30, `[ASSUMPTION]`). The movements since the Core started, or since
/// the last acknowledgement, add up, so small steps do not hide a large one.
pub const CLOCK_JUMP_THRESHOLD: Duration = Duration::from_secs(MINUTE);

/// How far the wall clock and the accumulated uptime may disagree on a security delay before it is
/// suspended (spine AD-30, `[ASSUMPTION]`): the time the host may be off during one, a restart or a
/// short power cut, without asking a human.
pub const DELAY_DISAGREEMENT_THRESHOLD: Duration = Duration::from_secs(HOUR);

const _: () = assert!(CLOCK_JUMP_THRESHOLD.as_secs() < DELAY_DISAGREEMENT_THRESHOLD.as_secs());

/// How long undo journal entries are kept, and undo offered, in personal and household
/// partitions; the audit log is not affected (PRD FR-29, D113).
pub const UNDO_JOURNAL_RETENTION: Duration = Duration::from_secs(30 * DAY);

/// How long journal entries are kept in the home partition, whose rules and adapters write far
/// more often than members do (spine AD-26, `[ASSUMPTION]`).
pub const HOME_JOURNAL_RETENTION: Duration = Duration::from_secs(24 * HOUR);

/// How long the outbox keeps a row once it is created: a delivered event, a registered or
/// refused link, a `done` effect intent. Rows are marked, never deleted on delivery, so a restore
/// can re-deliver every row newer than the oldest file copy of the backup (spine AD-26,
/// `[ASSUMPTION]`).
pub const OUTBOX_RETENTION: Duration = Duration::from_secs(30 * DAY);

/// How many failed deliveries of one event to one consumer move the event to that consumer's
/// dead letters (spine AD-29). A consumer that is not ready is not a failure (AD-54).
pub const EVENT_DELIVERY_ATTEMPTS: u32 = 5;

/// How long one call of a module's code (a tool handler, an undo handler or an event consumer)
/// may run on its file's writer thread before the module is marked faulted for that partition and
/// receives no further call there (spine AD-9, AD-54, `[ASSUMPTION]`). Far above the 100 ms p99 of
/// one action through the whole pipeline (D116, D136) and above any wait a writer can meet on its
/// own file (a backup pause, D136), so only a handler that loops or blocks reaches it.
pub const HANDLER_TIME_BUDGET: Duration = Duration::from_secs(5);

/// The longest name of a value in the state store of a plugin, in bytes (Story 10.13, `[ASSUMPTION]`).
pub const PLUGIN_STATE_NAME_MAX_LEN: usize = 64;

/// The longest value in the state store of a plugin (Story 10.13, `[ASSUMPTION]`): a cursor, a token of a remote
/// service or a page of settings, not the content it reads there, which goes into records.
pub const PLUGIN_STATE_VALUE_MAX_BYTES: usize = 64 * 1024;

/// How many values the state store of a plugin holds (Story 10.13, `[ASSUMPTION]`).
pub const PLUGIN_STATE_MAX_ENTRIES: usize = 256;

/// How many bytes the names and the values of the state store of a plugin have together (Story 10.13,
/// `[ASSUMPTION]`).
pub const PLUGIN_STATE_MAX_BYTES: usize = 1024 * 1024;

/// How many requests for its state a plugin may make in a minute (Story 10.13, `[ASSUMPTION]`). No capability token
/// counts them, and each one opens a file.
pub const PLUGIN_STATE_REQUESTS_PER_MINUTE: u32 = 120;

const _: () = assert!(UNLOCK_WINDOW_DEFAULT.as_secs() <= UNLOCK_WINDOW_MAX.as_secs());
const _: () = assert!(SESSION_IDLE.as_secs() < SESSION_LIFETIME.as_secs());
const _: () = assert!(SESSION_PROOF.as_secs() <= SESSION_LIFETIME.as_secs());

closed_set! {
    /// A value the operator may set in `vilicus.toml`, by its key there; nothing else is
    /// operator-tunable (D113, spine AD-22). The configuration loader accepts exactly these keys
    /// and refuses any other, so a security delay or cap cannot become a setting by being
    /// written into the file.
    pub enum OperatorSetting {
        /// How often the unattended backup runs (PRD FR-53); default
        /// [`DEFAULT_BACKUP_INTERVAL`].
        BackupSchedule => "backup_schedule",
        /// How long before the instance certificate expires the alert is sent (PRD FR-65);
        /// default [`DEFAULT_CERTIFICATE_ALERT_LEAD_TIME`].
        CertificateAlertLeadTime => "certificate_alert_lead_time",
        /// How many audit entries the spool holds while the audit writer is down (PRD FR-31);
        /// default [`DEFAULT_AUDIT_SPOOL_ENTRIES`].
        AuditSpoolSize => "audit_spool_size",
    }
}

/// How long a session of the web client lasts without a request of its member (D90).
pub const SESSION_IDLE: Duration = Duration::from_secs(15 * MINUTE);

/// The longest that the session of an enrollment lasts (Story 9.1). `[ASSUMPTION]`: it is done in a few minutes, by
/// somebody who has paper and a phone at hand, and finds an application for it at worst.
pub const ENROLLMENT_LIFETIME: Duration = Duration::from_secs(HOUR);

/// How long a session of the web client lasts at most (D90).
pub const SESSION_LIFETIME: Duration = Duration::from_secs(12 * HOUR);

/// How long a token that is good once and shown at the host can be used (D32, PRD FR-4).
pub const ONE_TIME_TOKEN_LIFETIME: Duration = Duration::from_secs(15 * MINUTE);

/// How long a pairing code waits for its browser (D122, PRD FR-16).
pub const PAIRING_CODE_LIFETIME: Duration = Duration::from_secs(2 * MINUTE);

/// How long the number of that browser is waited for at the host, once it brought the code (Story 9.7). `[ASSUMPTION]`: it
/// is read from one screen and typed at another, which may be in the next room.
pub const PAIRING_NUMBER_WAIT: Duration = Duration::from_secs(5 * MINUTE);

/// How long the member of a session may go on before they show again, with a passkey, that it is them (D184, the
/// owner's decision): nothing but this constant says how often they are asked. It is also how long requests that a page
/// was made to sign ahead stay good.
pub const SESSION_PROOF: Duration = Duration::from_secs(4 * HOUR);

/// How long a device has to sign the nonce that binds a session to it (Story 7.7, AC8).
pub const DEVICE_NONCE_LIFETIME: Duration = Duration::from_secs(MINUTE);

/// How long the frame of external content may be asked for with the ticket a client was given (D184,
/// `[ASSUMPTION]`): the client asks for it at once.
pub const CONTENT_TICKET_LIFETIME: Duration = Duration::from_secs(MINUTE);

/// How long a browser lets a member answer its passkey prompt: the lower end of what WebAuthn Level 3 (section
/// 15.1) recommends where the member is verified (D124, `[ASSUMPTION]`).
pub const PASSKEY_PROMPT_TIMEOUT: Duration = Duration::from_secs(5 * MINUTE);

/// What the Core gives a ceremony beyond [`PASSKEY_PROMPT_TIMEOUT`], for the way to the browser and back (D124,
/// `[ASSUMPTION]`).
pub const PASSKEY_CEREMONY_SLACK: Duration = Duration::from_secs(10);

/// Default of [`OperatorSetting::BackupSchedule`]: daily (PRD section 12, assumption of FR-53).
pub const DEFAULT_BACKUP_INTERVAL: Duration = Duration::from_secs(DAY);

/// Default of [`OperatorSetting::CertificateAlertLeadTime`] (PRD section 12, assumption of FR-65).
pub const DEFAULT_CERTIFICATE_ALERT_LEAD_TIME: Duration = Duration::from_secs(14 * DAY);

/// Default of [`OperatorSetting::AuditSpoolSize`], in entries (PRD section 12, assumption of
/// FR-31).
pub const DEFAULT_AUDIT_SPOOL_ENTRIES: u32 = 10_000;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmed_values_of_d113() {
        assert_eq!(CAPABILITY_TOKEN_LIFETIME, Duration::from_secs(10 * 60));
        assert_eq!(CAPABILITY_TOKEN_DEFAULT_BUDGET, 50);
        assert_eq!(UNLOCK_WINDOW_MAX, Duration::from_secs(24 * 60 * 60));
        assert_eq!(UNLOCK_WINDOW_DEFAULT, Duration::from_secs(12 * 60 * 60));
        assert_eq!(
            UNDO_JOURNAL_RETENTION,
            Duration::from_secs(30 * 24 * 60 * 60)
        );
        assert_eq!(HOME_JOURNAL_RETENTION, Duration::from_secs(24 * 60 * 60));
    }

    /// PRD FR-8, FR-14 and FR-28.
    #[test]
    fn the_durable_delays_of_the_prd() {
        assert_eq!(ADULT_VETO_DELAY, Duration::from_secs(24 * 60 * 60));
        assert_eq!(ADULT_VETO_CAP, Duration::from_secs(7 * 24 * 60 * 60));
        assert_eq!(RECOVERY_WAIT, Duration::from_secs(48 * 60 * 60));
        assert_eq!(RECOVERY_CAP, Duration::from_secs(7 * 24 * 60 * 60));
        assert_eq!(REQUEST_LIFETIME, Duration::from_secs(24 * 60 * 60));
    }

    #[test]
    fn outbox_values_of_ad_26_and_ad_29() {
        assert_eq!(OUTBOX_RETENTION, Duration::from_secs(30 * 24 * 60 * 60));
        assert_eq!(EVENT_DELIVERY_ATTEMPTS, 5);
    }

    #[test]
    fn the_handler_time_budget_of_ad_9() {
        assert_eq!(HANDLER_TIME_BUDGET, Duration::from_secs(5));
    }

    #[test]
    fn operator_settings_are_the_three_of_d113() {
        let keys: Vec<&str> = OperatorSetting::ALL
            .iter()
            .map(|setting| setting.as_str())
            .collect();
        assert_eq!(
            keys,
            [
                "backup_schedule",
                "certificate_alert_lead_time",
                "audit_spool_size"
            ]
        );
    }

    #[test]
    fn operator_setting_defaults_of_prd_section_12() {
        assert_eq!(DEFAULT_BACKUP_INTERVAL, Duration::from_secs(24 * 60 * 60));
        assert_eq!(
            DEFAULT_CERTIFICATE_ALERT_LEAD_TIME,
            Duration::from_secs(14 * 24 * 60 * 60)
        );
        assert_eq!(DEFAULT_AUDIT_SPOOL_ENTRIES, 10_000);
    }
}
