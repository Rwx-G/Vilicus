//! What the Gateway tells the operator: one line of text on standard error per message, which journald keeps
//! under its unit. It holds nothing a client sent but the address it came from.

use std::fmt;
use std::io::Write;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Writes `message` as one line. A standard error nobody reads any more loses the message and nothing else.
pub(crate) fn line(message: fmt::Arguments<'_>) {
    let text = format!("vilicus gateway: {message}\n");
    #[cfg(test)]
    captured::record(&text);
    let _ = std::io::stderr().write_all(text.as_bytes());
}

/// Time between two lines about the peers one listener refused: anybody may come as often as they like.
/// `[ASSUMPTION]`.
const AGAIN: Duration = Duration::from_secs(10);

/// The peers a listener refused, told seldom enough that they push nothing out of the journal.
#[derive(Default)]
pub(crate) struct RefusedPeers {
    /// When the last line was written, and how many were refused since.
    told: Mutex<(Option<Instant>, u64)>,
}

impl RefusedPeers {
    /// Counts `peer`, refused by the `listener` for `why`, and tells it if no line was written lately.
    pub(crate) fn record(&self, listener: &str, peer: IpAddr, why: &str) {
        self.record_at(listener, peer, why, Instant::now());
    }

    fn record_at(&self, listener: &str, peer: IpAddr, why: &str, now: Instant) {
        let mut told = self.told.lock().unwrap_or_else(PoisonError::into_inner);
        let (last, untold) = &mut *told;
        if last.is_some_and(|last| now.duration_since(last) < AGAIN) {
            *untold += 1;
            return;
        }
        let more = std::mem::take(untold);
        *last = Some(now);
        line(format_args!(
            "{listener}: refused a connection from {peer}: {why}; {more} more since the last line"
        ));
    }
}

/// Every line written so far by the tests of this process, whatever their thread.
#[cfg(test)]
pub(crate) mod captured {
    use std::sync::{Mutex, PoisonError};

    static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

    pub(super) fn record(text: &str) {
        LINES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(text.to_owned());
    }

    /// Those that hold `part`.
    pub(crate) fn with(part: &str) -> Vec<String> {
        let lines = LINES.lock().unwrap_or_else(PoisonError::into_inner);
        lines
            .iter()
            .filter(|line| line.contains(part))
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_peers_are_told_seldom_and_counted() {
        let refused = RefusedPeers::default();
        let start = Instant::now();
        let peer = IpAddr::from([192, 0, 2, 77]);
        for seconds in [0, 1, 9] {
            let now = start + Duration::from_secs(seconds);
            refused.record_at("https", peer, "a test", now);
        }
        assert_eq!(captured::with("192.0.2.77").len(), 1);
        refused.record_at("https", peer, "a test", start + AGAIN);
        let lines = captured::with("192.0.2.77");
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("a test; 0 more"), "{lines:?}");
        assert!(lines[1].contains("a test; 2 more"), "{lines:?}");
    }
}
