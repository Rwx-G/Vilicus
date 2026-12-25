//! The name of an instance (PRD FR-4, FR-65; D76, D138): the DNS name members' browsers reach it under, and what
//! its passkeys are bound to.

use core::fmt;

/// Longest DNS name, in text without its final dot (RFC 1035, section 2.3.4).
const MAX_LEN: usize = 253;

/// Longest label of a DNS name (the same section).
const MAX_LABEL_LEN: usize = 63;

/// The name of an instance: a DNS name of two labels at least, in the form a browser gives it in an origin.
///
/// It is not an address and not a name of the host itself (`localhost`), on which browsers run ceremonies that
/// would bind a passkey to no instance (D138). Its last label starts with a letter, since a browser reads a host
/// that ends in a number as an IPv4 address.
///
/// ```
/// use vilicus_types::InstanceName;
///
/// assert_eq!(InstanceName::new("home.example.org").unwrap().origin(), "https://home.example.org");
/// assert!(InstanceName::new("192.0.2.10").is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceName(String);

impl InstanceName {
    /// The name `text` is, or `None` when an instance cannot have it. Nothing is corrected: a capital letter, a
    /// final dot or a port is refused, and a name in another script is given in its `xn--` form.
    pub fn new(text: &str) -> Option<Self> {
        let is_label = |label: &str| {
            (1..=MAX_LABEL_LEN).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        };
        let (_, last) = text.rsplit_once('.')?;
        let is_name = text.len() <= MAX_LEN
            && text.split('.').all(is_label)
            && last.starts_with(|first: char| first.is_ascii_lowercase())
            && last != "localhost";
        is_name.then(|| Self(text.to_owned()))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The origin of its pages, which has the default port.
    pub fn origin(&self) -> String {
        format!("https://{}", self.0)
    }
}

impl fmt::Display for InstanceName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_a_dns_name_as_a_browser_writes_it() {
        let label = "a".repeat(MAX_LABEL_LEN);
        let longest = [label.as_str(); 4].join(".")[..MAX_LEN].to_owned();
        for name in [
            "home.example.org",
            "a.b",
            "vilicus.home.arpa",
            "xn--caf-dma.example.org",
            "1.2.example",
            &longest,
        ] {
            let read = InstanceName::new(name).expect(name);
            assert_eq!(read.as_str(), name);
            assert_eq!(read.to_string(), name);
            assert_eq!(read.origin(), format!("https://{name}"));
        }
    }

    #[test]
    fn what_a_passkey_cannot_be_bound_to_is_no_name() {
        let long_label = format!("{}.org", "a".repeat(MAX_LABEL_LEN + 1));
        let long = format!("{}.org", vec!["a"; MAX_LEN / 2].join("."));
        assert!(long.len() > MAX_LEN);
        for refused in [
            "",
            ".",
            "home",
            "localhost",
            "vilicus.localhost",
            "192.0.2.10",
            "127.0.0.1",
            "127.1",
            "home.0x7f",
            "[::1]",
            "::1",
            "home.example.org.",
            ".example.org",
            "home..example.org",
            "Home.example.org",
            "home.example.org:443",
            "https://home.example.org",
            "home.example.org/",
            "caf\u{e9}.example.org",
            "home_1.example.org",
            "-home.example.org",
            "home-.example.org",
            "home.example.org ",
            "user@example.org",
            &long_label,
            &long,
        ] {
            assert_eq!(InstanceName::new(refused), None, "{refused:?}");
        }
    }
}
