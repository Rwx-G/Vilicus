//! The closed sets of the Core's own metadata, `core.db`: the durable deadlines (spine AD-30), the
//! alert queue (AD-32) and the runtime policy (AD-22, D113).

use core::fmt;

use crate::name::NameError;

closed_set! {
    /// What a durable deadline is for: every delay longer than a web session (spine AD-30).
    pub enum DeadlineKind {
        /// The delay during which any adult may veto a change of rights (PRD FR-8).
        AdultVeto => "adult_veto",
        /// The longest that such a delay goes on for an adult who cannot be reached (D212).
        AdultVetoCap => "adult_veto_cap",
        /// The wait of a recovery whose member redeemed the token of its alert (PRD FR-14).
        RecoveryWait => "recovery_wait",
        /// The wait of a recovery whose token nobody redeemed (PRD FR-14).
        RecoveryCap => "recovery_cap",
        /// The life of a pending request (PRD FR-28).
        RequestExpiry => "request_expiry",
        /// A member's unlock window (PRD FR-12).
        UnlockWindow => "unlock_window",
    }
}

impl DeadlineKind {
    /// True for a security delay, which gives somebody the time to object: it lets an action through
    /// once it is over, so doubt keeps it running. False for an expiry, which takes something away once
    /// it is over, so doubt ends it.
    pub const fn is_security_delay(self) -> bool {
        match self {
            Self::AdultVeto | Self::AdultVetoCap | Self::RecoveryWait | Self::RecoveryCap => true,
            Self::RequestExpiry | Self::UnlockWindow => false,
        }
    }
}

closed_set! {
    /// Why the security delays were suspended (spine AD-30, `doc/architecture.md` section 17).
    pub enum SuspensionCause {
        /// The wall clock moved against the monotonic clock while the Core ran.
        ClockJump => "clock_jump",
        /// At its start the Core read a wall clock behind the last one it had seen.
        ClockBehind => "clock_behind",
        /// The wall clock and the accumulated uptime disagree widely on a security delay.
        DelayDisagreement => "delay_disagreement",
    }
}

closed_set! {
    /// Why the chain of the audit log does not hold at an entry (`doc/architecture.md` section 14; D174).
    pub enum AuditFlaw {
        /// The entry is not there, and a later one is.
        Missing => "missing",
        /// The file cannot be read there: it is damaged, or is no log of this version under the audit key.
        Unreadable => "unreadable",
        /// The hash is not the one of the entry after the entry before it.
        Hash => "hash",
        /// The hash holds, and what it covers is no entry this version knows, or not the one its row names.
        Content => "content",
        /// The log ends before the entry, though its writer had it go on.
        Cut => "cut",
        /// There is no log, though its writer had one, or an operator noted a place of it.
        Gone => "gone",
        /// The entry holds, with another hash than its writer gave it: it, or one before it, was written again.
        Rewritten => "rewritten",
    }
}

impl AuditFlaw {
    /// Whether what is there holds by itself, or is nothing, and is only not the log that was there before.
    pub const fn is_against_an_earlier_place(self) -> bool {
        match self {
            Self::Cut | Self::Gone | Self::Rewritten => true,
            Self::Missing | Self::Unreadable | Self::Hash | Self::Content => false,
        }
    }
}

closed_set! {
    /// Whom an alert of the Core is for (spine AD-32).
    pub enum AlertAudience {
        /// The instance admin.
        InstanceAdmin => "instance_admin",
        /// Every adult of the household.
        EveryAdult => "every_adult",
    }
}

closed_set! {
    /// Where the delivery of one alert to one recipient stands (spine AD-32).
    pub enum AlertDeliveryState {
        /// To be sent: never tried, or tried and known to have failed.
        Pending => "pending",
        /// Being sent.
        Sending => "sending",
        /// The Core ended while it was being sent: the recipient may have it or not.
        Interrupted => "interrupted",
        /// Sent.
        Delivered => "delivered",
    }
}

closed_set! {
    /// A language of the texts of Vilicus (PRD FR-110), under its BCP 47 tag.
    pub enum Language {
        /// French.
        French => "fr",
        /// English.
        English => "en",
    }
}

closed_set! {
    /// A value of the Core's runtime policy, kept in `core.db` (spine AD-22, D113).
    pub enum RuntimePolicyKey {
        /// The unlock window proposed at unlock, in seconds (PRD FR-12).
        ProposedUnlockWindow => "proposed_unlock_window",
    }
}

closed_set! {
    /// Where the certificate of the name of an instance comes from (PRD FR-65; D51; Story 8.3).
    pub enum CertificateSource {
        /// Its file and that of its key, which root puts on the host and the Gateway is given.
        Files => "files",
        /// A reverse proxy of the operator, which has them itself.
        Proxy => "proxy",
    }
}

/// The name of a time zone of the IANA database, such as `Europe/Paris`.
///
/// Its form is checked, not its existence: this workspace holds no time zone data. Each segment
/// starts with an uppercase letter, which refuses the files beside the zones (`localtime`,
/// `posixrules`) and the `right/` tree, whose days are not those of [`UtcMillis`](crate::UtcMillis).
///
/// ```
/// use vilicus_types::TimeZoneName;
///
/// assert_eq!(TimeZoneName::parse("Europe/Paris").unwrap().as_str(), "Europe/Paris");
/// assert!(TimeZoneName::parse("../etc/passwd").is_err());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TimeZoneName(String);

impl TimeZoneName {
    /// Longest name accepted, in characters.
    pub const MAX_LEN: usize = 64;

    /// Reads a name; one outside the form is refused, never normalized.
    pub fn parse(text: &str) -> Result<Self, NameError> {
        let is_segment = |segment: &str| {
            segment.starts_with(|first: char| first.is_ascii_uppercase())
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'+' | b'-'))
        };
        if text.len() <= Self::MAX_LEN && text.split('/').all(is_segment) {
            Ok(Self(text.to_owned()))
        } else {
            Err(NameError::new("time zone name"))
        }
    }

    /// The name as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TimeZoneName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Spine AD-30 names the veto and the recovery wait as the security delays.
    #[test]
    fn the_security_delays_are_those_of_ad_30() {
        let delays: Vec<&str> = DeadlineKind::ALL
            .iter()
            .filter(|kind| kind.is_security_delay())
            .map(|kind| kind.as_str())
            .collect();
        assert_eq!(
            delays,
            [
                "adult_veto",
                "adult_veto_cap",
                "recovery_wait",
                "recovery_cap"
            ]
        );
    }

    #[test]
    fn time_zone_names_follow_the_form_of_the_iana_database() {
        for accepted in [
            "Europe/Paris",
            "UTC",
            "Etc/GMT+12",
            "America/Argentina/ComodRivadavia",
            "America/Port-au-Prince",
            "Africa/Dar_es_Salaam",
            "EST5EDT",
        ] {
            assert!(TimeZoneName::parse(accepted).is_ok(), "{accepted}");
        }
        let longest = "A".repeat(TimeZoneName::MAX_LEN);
        assert!(TimeZoneName::parse(&longest).is_ok());
        let too_long = "A".repeat(TimeZoneName::MAX_LEN + 1);
        for refused in [
            "",
            "/",
            "Europe/",
            "/Europe",
            "Europe//Paris",
            "europe/paris",
            "../Europe/Paris",
            "Europe/..",
            "right/Europe/Paris",
            "localtime",
            "Europe/Paris ",
            "Europe/Par\u{ed}s",
            &too_long,
        ] {
            assert!(TimeZoneName::parse(refused).is_err(), "{refused:?}");
        }
    }
}
