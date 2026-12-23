//! What the proxy tells the operator: one line of text on standard error per message, which journald
//! keeps under its unit. A name a caller gives reaches it only when the caller may reach that host.

use std::fmt;
use std::io::Write;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::time::sleep;

/// Writes `message` as one line. A standard error nobody reads any more loses the message and nothing
/// else.
pub(crate) fn line(message: fmt::Arguments<'_>) {
    let text = format!("vilicus egress: {message}\n");
    #[cfg(test)]
    captured::record(&text);
    let _ = std::io::stderr().write_all(text.as_bytes());
}

/// How many lines one caller may cause in [`WINDOW`], but for those of its tunnels. `[ASSUMPTION]`.
pub(crate) const LINES: u32 = 100;
pub(crate) const WINDOW: Duration = Duration::from_secs(10);

/// The lines about the clients of one socket. Those anybody can cause are few enough that they push no
/// others out of the journal, and what is left out is told.
#[derive(Debug)]
pub(crate) struct SocketLog {
    name: String,
    window: Mutex<Option<Window>>,
}

#[derive(Debug)]
struct Window {
    began: Instant,
    written: u32,
    left_out: u32,
}

impl SocketLog {
    pub(crate) fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            window: Mutex::default(),
        }
    }

    /// Writes `message` in any case: something else bounds how many there are, such as the budget of a
    /// host.
    pub(crate) fn line(&self, message: fmt::Arguments<'_>) {
        line(format_args!("{}: {message}", self.name));
    }

    /// Writes `message`, unless the socket had its lines for now.
    pub(crate) fn capped(&self, message: fmt::Arguments<'_>) {
        self.capped_at(message, Instant::now());
    }

    fn capped_at(&self, message: fmt::Arguments<'_>, now: Instant) {
        self.tell_left_out(now);
        let mut window = self.window();
        let window = window.get_or_insert(Window {
            began: now,
            written: 0,
            left_out: 0,
        });
        if window.written < LINES {
            window.written += 1;
            self.line(message);
        } else {
            window.left_out += 1;
        }
    }

    /// Tells what was left out, for as long as it is awaited, soon after it was.
    pub(crate) async fn keep_telling(&self) {
        loop {
            sleep(WINDOW).await;
            self.tell_left_out(Instant::now());
        }
    }

    /// Ends the window that is over at `now`, and tells how many lines it left out.
    fn tell_left_out(&self, now: Instant) {
        let is_over = |window: &mut Window| now.duration_since(window.began) >= WINDOW;
        if let Some(over) = self.window().take_if(is_over) {
            self.left_out(&over);
        }
    }

    fn left_out(&self, window: &Window) {
        if window.left_out > 0 {
            self.line(format_args!("{} lines left out", window.left_out));
        }
    }

    fn window(&self) -> MutexGuard<'_, Option<Window>> {
        self.window.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for SocketLog {
    fn drop(&mut self) {
        if let Some(last) = self.window().take() {
            self.left_out(&last);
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
    fn a_socket_has_so_many_lines_and_tells_how_many_it_left_out() {
        let (log, start) = (SocketLog::new("flood.service"), Instant::now());
        let flood = |start| {
            for number in 0..LINES + 5 {
                log.capped_at(format_args!("line {number}"), start);
            }
        };
        let seen = std::cell::Cell::new(0);
        let new_lines = || {
            let lines = captured::with("flood.service");
            lines[seen.replace(lines.len())..].to_vec()
        };
        flood(start);
        assert_eq!(new_lines().len(), LINES as usize);
        log.line(format_args!("a tunnel"));
        assert_eq!(new_lines(), ["vilicus egress: flood.service: a tunnel\n"]);
        // It takes no later line to tell.
        log.tell_left_out(start + WINDOW / 2);
        assert!(new_lines().is_empty());
        let left_out = "vilicus egress: flood.service: 5 lines left out\n";
        log.tell_left_out(start + WINDOW);
        assert_eq!(new_lines(), [left_out]);
        log.tell_left_out(start + 2 * WINDOW);
        assert!(new_lines().is_empty(), "once");
        flood(start + 2 * WINDOW);
        new_lines();
        drop(log);
        let lines = captured::with("flood.service");
        assert_eq!(
            lines.last().map(String::as_str),
            Some(left_out),
            "at its end"
        );
    }
}
