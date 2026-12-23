//! What is said of a socket whose thread waits (`thread`): a client can make it wait as long as it
//! chose, and nobody is served on that socket meanwhile.

use std::sync::Arc;
use std::time::Instant;

use super::Limits;
use crate::alert::{Alerts, InstanceAdminAlert, SocketName};
use crate::log;

/// Tells when the thread of a socket is stuck, and when it goes on: in the log after
/// [`Limits::stuck`], one line in [`Limits::line`] at most, and to the instance admin after
/// [`Limits::stuck_alert`], once in [`Limits::alert`].
pub(super) struct StuckWatch {
    socket: SocketName,
    limits: Limits,
    alerts: Arc<Alerts>,
    /// When the wait that was told began.
    told: Option<Instant>,
    last_line: Option<Instant>,
    last_alert: Option<Instant>,
}

impl StuckWatch {
    pub(super) fn new(socket: SocketName, limits: Limits, alerts: Arc<Alerts>) -> Self {
        Self {
            socket,
            limits,
            alerts,
            told: None,
            last_line: None,
            last_alert: None,
        }
    }

    /// Looks at the thread at `now`, which has not kept up since `begun`, if it has anything to do.
    pub(super) fn look(&mut self, begun: Option<Instant>, now: Instant) {
        let label = self.socket.label();
        if self.told.is_some() && self.told != begun {
            self.told = None;
            log::line(format_args!("{label}: clients are served again"));
        }
        let Some(begun) = begun else {
            return;
        };
        let lasted = now.duration_since(begun);
        let is_past = |last: Option<Instant>, every| last.is_none_or(|last| now - last >= every);
        if lasted >= self.limits.stuck
            && self.told.is_none()
            && is_past(self.last_line, self.limits.line)
        {
            self.told = Some(begun);
            self.last_line = Some(now);
            log::line(format_args!(
                "{label}: nobody is served: closing what a client passed has lasted {} s. Stop the \
                 process that connected; if that does not end it, restart the Core, which locks every \
                 partition",
                lasted.as_secs()
            ));
        }
        if lasted >= self.limits.stuck_alert && is_past(self.last_alert, self.limits.alert) {
            self.last_alert = Some(now);
            let socket = self.socket.clone();
            self.alerts
                .raise(InstanceAdminAlert::SocketStuck { socket });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::sockets::PeerUnit;

    #[test]
    fn a_stuck_thread_is_told_once_and_alerted_when_it_lasts() {
        let unit = PeerUnit::parse("vilicus-plugin@stuck-watch.service").expect("a unit");
        let socket = SocketName::Peer(unit);
        let alerts: Arc<Alerts> = Arc::default();
        let mut watch = StuckWatch::new(socket.clone(), Limits::CORE, Arc::clone(&alerts));
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let lines = || {
            let of_socket = |line: &String| line.contains("vilicus-plugin@stuck-watch");
            let lines = log::captured::lines().into_iter().filter(of_socket);
            lines.collect::<Vec<_>>()
        };
        // Short jobs, however many, are nothing to tell.
        for second in 0..100 {
            watch.look(Some(at(second)), at(second + 4));
        }
        watch.look(None, at(104));
        assert!(lines().is_empty());
        for second in 100..159 {
            watch.look(Some(at(100)), at(second));
        }
        assert_eq!(lines().len(), 1);
        assert!(lines()[0].contains("nobody is served"));
        assert!(alerts.raised().is_empty(), "not for a minute yet");
        for second in 160..3_000 {
            watch.look(Some(at(100)), at(second));
        }
        let stuck = InstanceAdminAlert::SocketStuck { socket };
        assert_eq!(alerts.raised(), [stuck.into()]);
        assert_eq!(alerts.times_raised(), 1);
        watch.look(None, at(3_000));
        assert_eq!(lines().len(), 3, "the alert has a line too");
        assert!(lines()[2].ends_with("clients are served again\n"));
        // A client that does it again and again decides neither how many lines there are nor how often
        // people are told.
        for wait in 0..5 {
            let begun = 3_001 + wait * 61;
            watch.look(Some(at(begun)), at(begun + 60));
            watch.look(None, at(begun + 60));
        }
        assert_eq!(alerts.times_raised(), 1);
        watch.look(Some(at(3_700)), at(3_760));
        assert_eq!(alerts.times_raised(), 2, "an hour after the first");
    }

    /// Waits that follow each other fast: one line in ten seconds.
    #[test]
    fn many_waits_give_few_lines() {
        let unit = PeerUnit::parse("vilicus-plugin@stuck-lines.service").expect("a unit");
        let mut watch = StuckWatch::new(SocketName::Peer(unit), Limits::CORE, Arc::default());
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        for wait in 0..10 {
            watch.look(Some(at(wait * 6)), at(wait * 6 + 5));
        }
        let lines = log::captured::lines();
        let is_told = |line: &&String| line.contains("stuck-lines") && line.contains("nobody");
        assert_eq!(lines.iter().filter(is_told).count(), 5);
    }
}
