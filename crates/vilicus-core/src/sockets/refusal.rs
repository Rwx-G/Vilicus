//! Why the Core refuses a connection or closes one, and what it tells the operator of it.

use std::fmt;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use vilicus_proto::message::HelloRefusal;

use crate::log;

/// Time between two lines of one socket about one refusal: a client that comes back at once and again
/// must not push everything else out of the journal.
const LINE_EVERY: Duration = Duration::from_secs(10);

/// Declares the closed set with the name of each member.
macro_rules! refusals {
    ($($(#[$doc:meta])+ $name:ident => $text:literal,)+) => {
        /// Why the Core refused a connection, or closed one it had accepted: a closed set, so that no
        /// text of a client reaches the log.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Refusal {
            $($(#[$doc])+ $name,)+
        }

        impl Refusal {
            /// Every refusal, in declaration order.
            pub const ALL: &'static [Self] = &[$(Self::$name,)+];

            /// Its stable name in the log.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$name => $text,)+
                }
            }
        }
    };
}

refusals! {
    /// The kernel gave no pidfd of the peer, whatever its error.
    NoPidfd => "no-pidfd",
    /// The kernel gave no pid or user of the peer, or a pid that names no process here.
    NoCredentials => "no-credentials",
    /// systemd did not say the unit's cgroup in time, or said something that is none.
    CgroupUnknown => "cgroup-unknown",
    /// systemd says the unit is not active.
    UnitNotActive => "unit-not-active",
    /// The unit's list of processes could not be read.
    CgroupUnreadable => "cgroup-unreadable",
    /// The peer is no process of the unit the socket belongs to.
    OtherUnit => "other-unit",
    /// The process that connected exited before it was verified: its pid may name another by now.
    PeerExited => "peer-exited",
    /// The client of the administration socket is not root.
    NotRoot => "not-root",
    /// No whole `Hello` came in time.
    HelloTimeout => "hello-timeout",
    /// The first frame is not a `Hello`.
    NotHello => "not-hello",
    /// The `Hello` names another protocol.
    UnknownProtocol => "unknown-protocol",
    /// The `Hello` offers no version the Core speaks.
    NoCommonVersion => "no-common-version",
    /// The `Hello` names another unit than the one the kernel and systemd show.
    OtherUnitDeclared => "other-unit-declared",
    /// A frame declares more than the socket's maximum.
    FrameTooLarge => "frame-too-large",
    /// A frame started and did not end in time.
    FrameTimeout => "frame-timeout",
    /// The peer does not read what it is sent.
    ReplyTimeout => "reply-timeout",
    /// A message is not one of the socket's closed types.
    InvalidMessage => "invalid-message",
    /// A message only the Core sends, or an answer to nothing.
    UnexpectedMessage => "unexpected-message",
    /// A request carries the id of another still in progress on the connection.
    RequestIdInUse => "request-id-in-use",
    /// The client of a socket without a watched process stayed silent for too long.
    Idle => "idle",
    /// The connection failed.
    Io => "io",
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl From<HelloRefusal> for Refusal {
    fn from(refusal: HelloRefusal) -> Self {
        match refusal {
            HelloRefusal::NotHello => Self::NotHello,
            HelloRefusal::UnknownProtocol => Self::UnknownProtocol,
            HelloRefusal::NoCommonVersion => Self::NoCommonVersion,
        }
    }
}

/// The process of a client as the kernel names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Client {
    pub(super) pid: i32,
    pub(super) uid: u32,
}

/// What was refused on one socket and when that was last said.
#[derive(Clone, Copy, Debug, Default)]
struct Told {
    count: u64,
    untold: u64,
    last: Option<Instant>,
}

/// The refusals of one socket: each is counted, and told in a line at once or, within
/// [`LINE_EVERY`] of the last line about the same refusal, with the next one or as the socket closes.
pub(super) struct Refusals {
    /// The socket's path under the runtime directory.
    socket: String,
    told: Mutex<Vec<Told>>,
}

impl Refusals {
    pub(super) fn new(socket: String) -> Self {
        Self {
            socket,
            told: Mutex::new(vec![Told::default(); Refusal::ALL.len()]),
        }
    }

    pub(super) fn record(&self, refusal: Refusal, client: Option<Client>) {
        self.record_at(refusal, client, Instant::now());
    }

    fn record_at(&self, refusal: Refusal, client: Option<Client>, now: Instant) {
        let untold = {
            let mut told = self.told.lock().unwrap_or_else(PoisonError::into_inner);
            let told = &mut told[refusal as usize];
            told.count += 1;
            if told
                .last
                .is_some_and(|last| now.duration_since(last) < LINE_EVERY)
            {
                told.untold += 1;
                return;
            }
            told.last = Some(now);
            std::mem::take(&mut told.untold)
        };
        let socket = &self.socket;
        match client {
            Some(Client { pid, uid }) => log::line(format_args!(
                "{socket}: refused {refusal}, pid {pid}, uid {uid}{}",
                Others(untold)
            )),
            None => log::line(format_args!(
                "{socket}: refused {refusal}{}",
                Others(untold)
            )),
        }
    }

    /// Tells what no line told yet.
    pub(super) fn tell_rest(&self) {
        let mut told = self.told.lock().unwrap_or_else(PoisonError::into_inner);
        for (refusal, told) in Refusal::ALL.iter().zip(told.iter_mut()) {
            let untold = std::mem::take(&mut told.untold);
            if untold > 0 {
                let socket = &self.socket;
                log::line(format_args!(
                    "{socket}: refused {refusal}{}",
                    Others(untold)
                ));
            }
        }
    }

    #[cfg(test)]
    pub(super) fn count(&self, refusal: Refusal) -> u64 {
        self.told.lock().expect("told")[refusal as usize].count
    }
}

/// How many refusals a line stands for beside its own.
struct Others(u64);

impl fmt::Display for Others {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            0 => Ok(()),
            others => write!(formatter, ", {others} more since the last line"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines_of(socket: &str) -> Vec<String> {
        let of_socket = |line: &String| line.contains(socket);
        log::captured::lines()
            .into_iter()
            .filter(of_socket)
            .collect()
    }

    #[test]
    fn a_flood_of_refusals_is_counted_and_told_in_few_lines() {
        let refusals = Refusals::new("peer/flood.service".to_owned());
        let start = Instant::now();
        let client = Some(Client { pid: 7, uid: 8 });
        for _ in 0..1000 {
            refusals.record_at(Refusal::OtherUnit, client, start);
        }
        refusals.record_at(Refusal::PeerExited, None, start);
        refusals.record_at(Refusal::OtherUnit, client, start + LINE_EVERY);
        refusals.record_at(Refusal::OtherUnit, client, start + LINE_EVERY);
        refusals.tell_rest();
        refusals.tell_rest();
        assert_eq!(refusals.count(Refusal::OtherUnit), 1002);
        assert_eq!(
            lines_of("peer/flood.service"),
            [
                "vilicus core: peer/flood.service: refused other-unit, pid 7, uid 8\n",
                "vilicus core: peer/flood.service: refused peer-exited\n",
                "vilicus core: peer/flood.service: refused other-unit, pid 7, uid 8, 999 more since the last line\n",
                "vilicus core: peer/flood.service: refused other-unit, 1 more since the last line\n",
            ]
        );
    }

    #[test]
    fn every_refusal_has_its_own_name_and_place() {
        for (index, refusal) in Refusal::ALL.iter().enumerate() {
            assert_eq!(*refusal as usize, index);
            let same = |other: &&Refusal| other.as_str() == refusal.as_str();
            assert_eq!(Refusal::ALL.iter().filter(same).count(), 1, "{refusal}");
        }
    }
}
