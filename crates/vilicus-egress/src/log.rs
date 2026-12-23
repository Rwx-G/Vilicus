//! What the proxy tells the operator: one line of text on standard error per message, which journald
//! keeps under its unit. A name a caller gives reaches it only when the caller may reach that host.

use std::fmt;
use std::io::Write;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Writes `message` as one line. A standard error nobody reads any more loses the message and nothing
/// else.
pub(crate) fn line(message: fmt::Arguments<'_>) {
    let text = format!("vilicus egress: {message}\n");
    #[cfg(test)]
    captured::record(&text);
    let _ = std::io::stderr().write_all(text.as_bytes());
}

/// How many lines one caller may cause in [`WINDOW`]. `[ASSUMPTION]`.
const LINES: u32 = 100;
const WINDOW: Duration = Duration::from_secs(10);

/// The lines about one caller, few enough that it cannot push those about the others out of the journal.
#[derive(Debug, Default)]
pub(crate) struct CallerLog(Mutex<Option<Window>>);

#[derive(Debug)]
struct Window {
    began: Instant,
    written: u32,
    left_out: u32,
}

impl CallerLog {
    /// Writes `message` about `caller`, unless it had its lines for now.
    pub(crate) fn line(&self, caller: &str, message: fmt::Arguments<'_>) {
        self.line_at(caller, message, Instant::now());
    }

    fn line_at(&self, caller: &str, message: fmt::Arguments<'_>, now: Instant) {
        let mut window = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(old) = window.as_ref()
            && now.duration_since(old.began) >= WINDOW
        {
            if old.left_out > 0 {
                line(format_args!("{caller}: {} lines left out", old.left_out));
            }
            *window = None;
        }
        let window = window.get_or_insert(Window {
            began: now,
            written: 0,
            left_out: 0,
        });
        if window.written < LINES {
            window.written += 1;
            line(format_args!("{caller}: {message}"));
        } else {
            window.left_out += 1;
        }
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
    fn a_caller_has_so_many_lines_and_is_told_how_many_it_lost() {
        let (log, start) = (CallerLog::default(), Instant::now());
        for number in 0..LINES + 5 {
            log.line_at("flood.service", format_args!("line {number}"), start);
        }
        assert_eq!(captured::with("flood.service").len(), LINES as usize);
        log.line_at("flood.service", format_args!("later"), start + WINDOW);
        let lines = captured::with("flood.service");
        let last: Vec<_> = lines[LINES as usize..].iter().map(String::as_str).collect();
        assert_eq!(
            last,
            [
                "vilicus egress: flood.service: 5 lines left out\n",
                "vilicus egress: flood.service: later\n"
            ]
        );
    }
}
