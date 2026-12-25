//! Why the Core refuses a connection or closes one, and what it tells the operator of it.

use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use vilicus_peer::identity::is_shortage;
use vilicus_peer::{Client, NotVerified, Unverified};
use vilicus_proto::message::HelloRefusal;

use super::Limits;
use crate::alert::{Alerts, InstanceAdminAlert, Intruder, SocketName};
use crate::audit::Trail;
use crate::log;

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
    /// The process verified exited, whoever still holds the connection.
    ProcessExited => "process-exited",
    /// The connection failed.
    Io => "io",
    /// The host, or the Core's limits, gave no descriptor or memory: no fault of the client.
    HostShortage => "host-shortage",
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl Refusal {
    /// Who was refused, where people must hear of it: somebody who cannot be there by accident, since a
    /// peer's socket is mounted into its unit alone and the administration socket is in a directory of
    /// the Core's user. Every other refusal has harmless causes too (a unit that starts or crashes, a
    /// helper that is away, a peer of another version, a host short of memory) and stays in the log.
    fn intruder(self) -> Option<Intruder> {
        match self {
            Self::OtherUnit => Some(Intruder::OtherUnit),
            Self::OtherUnitDeclared => Some(Intruder::OtherUnitDeclared),
            Self::NotRoot => Some(Intruder::NotRoot),
            _ => None,
        }
    }
}

/// A refusal, with the kernel's error number where one is its cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Refused {
    pub(super) refusal: Refusal,
    pub(super) errno: Option<i32>,
}

impl Refused {
    /// The refusal for `error` of the kernel: `refusal`, unless the host is short of what any client
    /// needs.
    pub(super) fn by_kernel(refusal: Refusal, error: &io::Error) -> Self {
        Self {
            refusal: if is_shortage(error) {
                Refusal::HostShortage
            } else {
                refusal
            },
            errno: error.raw_os_error(),
        }
    }
}

impl From<NotVerified> for Refusal {
    fn from(why: NotVerified) -> Self {
        match why {
            NotVerified::NoPidfd => Self::NoPidfd,
            NotVerified::NoCredentials => Self::NoCredentials,
            NotVerified::CgroupUnknown => Self::CgroupUnknown,
            NotVerified::UnitNotActive => Self::UnitNotActive,
            NotVerified::CgroupUnreadable => Self::CgroupUnreadable,
            NotVerified::OtherUnit => Self::OtherUnit,
            NotVerified::PeerExited => Self::PeerExited,
            NotVerified::HostShortage => Self::HostShortage,
        }
    }
}

impl From<Unverified> for Refused {
    fn from(unverified: Unverified) -> Self {
        Self {
            refusal: unverified.why.into(),
            errno: unverified.errno,
        }
    }
}

impl From<Refusal> for Refused {
    fn from(refusal: Refusal) -> Self {
        Self {
            refusal,
            errno: None,
        }
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.refusal {
            Refusal::HostShortage => "no client served",
            Refusal::ProcessExited => "closed",
            _ => "refused",
        };
        write!(formatter, "{what} {}", self.refusal)?;
        match self.errno {
            Some(errno) => write!(formatter, " (errno {errno})"),
            None => Ok(()),
        }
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

/// What was refused on one socket and when that was last said.
#[derive(Clone, Copy, Debug, Default)]
struct Told {
    count: u64,
    /// How many no line told yet, and the last of them.
    untold: u64,
    latest: Option<(Refused, Option<Client>)>,
    last: Option<Instant>,
    /// When people were last told of it.
    alerted: Option<Instant>,
    /// When the refusal came that the audit log last took an entry of.
    recorded: Option<Instant>,
    /// When the last entry was sent, whatever became of it.
    sent: Option<Instant>,
    /// Whether it is not known yet what became of it.
    is_sending: bool,
}

/// The refusals of one socket: each is counted, and told in a line at once or, within
/// [`Limits::line`](super::Limits::line) of the last line about the same refusal, in one line for them
/// all once that time is over ([`tell_due`](Self::tell_due)) or as the socket closes. An intruder is
/// alerted and recorded in the audit log as well, once in [`Limits::alert`](super::Limits::alert) for each
/// kind on this socket: the Core alone decides how many sockets there are, so nobody who can connect decides how
/// often a person is told, or how fast `core.db` and the log, which nothing shortens, grow. An entry the log did not
/// take counts for nothing: the next refusal is sent, one at a time and no more often than the lines, since each that
/// fails is a line too. One that waits in memory is on its way still.
pub(super) struct Refusals {
    socket: SocketName,
    label: String,
    every: Duration,
    alert_every: Duration,
    told: Arc<Mutex<Vec<Told>>>,
    alerts: Arc<Alerts>,
    trail: Trail,
}

impl Refusals {
    pub(super) fn new(
        socket: SocketName,
        limits: &Limits,
        alerts: Arc<Alerts>,
        trail: Trail,
    ) -> Self {
        Self {
            label: socket.label(),
            socket,
            every: limits.line,
            alert_every: limits.alert,
            told: Arc::new(Mutex::new(vec![Told::default(); Refusal::ALL.len()])),
            alerts,
            trail,
        }
    }

    pub(super) fn record(&self, refused: Refused, client: Option<Client>) {
        self.record_at(refused, client, Instant::now());
    }

    fn record_at(&self, refused: Refused, client: Option<Client>, now: Instant) {
        let place = refused.refusal as usize;
        let Some((intruder, is_alert_due, is_entry_due)) = ({
            let mut told = self.told.lock().unwrap_or_else(PoisonError::into_inner);
            let told = &mut told[place];
            told.count += 1;
            told.untold += 1;
            told.latest = Some((refused, client));
            self.tell(told, now);
            refused.refusal.intruder().map(|intruder| {
                let is_past = |last: Option<Instant>, pause| {
                    last.is_none_or(|last| now.duration_since(last) >= pause)
                };
                let is_alert_due = is_past(told.alerted, self.alert_every);
                if is_alert_due {
                    told.alerted = Some(now);
                }
                let is_entry_due = !told.is_sending
                    && is_past(told.recorded, self.alert_every)
                    && is_past(told.sent, self.every);
                if is_entry_due {
                    told.sent = Some(now);
                    told.is_sending = true;
                }
                (intruder, is_alert_due, is_entry_due)
            })
        }) else {
            return;
        };
        let socket = self.socket.clone();
        if is_entry_due {
            let told = Arc::clone(&self.told);
            self.trail
                .intruder_refused(&socket, intruder, move |is_recorded| {
                    let mut told = told.lock().unwrap_or_else(PoisonError::into_inner);
                    let told = &mut told[place];
                    told.is_sending = false;
                    if is_recorded {
                        told.recorded = Some(now);
                    }
                });
        }
        if is_alert_due {
            self.alerts
                .raise(InstanceAdminAlert::IntruderRefused { socket, intruder });
        }
    }

    /// Tells what waited long enough.
    pub(super) fn tell_due(&self) {
        self.tell_due_at(Instant::now());
    }

    fn tell_due_at(&self, now: Instant) {
        let mut told = self.told.lock().unwrap_or_else(PoisonError::into_inner);
        told.iter_mut().for_each(|told| self.tell(told, now));
    }

    /// Tells what no line told yet.
    pub(super) fn tell_rest(&self) {
        let mut told = self.told.lock().unwrap_or_else(PoisonError::into_inner);
        for told in told.iter_mut() {
            told.last = None;
            self.tell(told, Instant::now());
        }
    }

    /// One line for what `told` still has to tell, unless its last one is too recent.
    fn tell(&self, told: &mut Told, now: Instant) {
        let is_early = |last| now.duration_since(last) < self.every;
        if told.last.is_some_and(is_early) {
            return;
        }
        let Some((refused, client)) = told.latest.take() else {
            return;
        };
        told.last = Some(now);
        let others = Others(std::mem::take(&mut told.untold) - 1);
        let socket = &self.label;
        match client {
            Some(Client { pid, uid }) => log::line(format_args!(
                "{socket}: {refused}, pid {pid}, uid {uid}{others}"
            )),
            None => log::line(format_args!("{socket}: {refused}{others}")),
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
    use crate::alert::Alert;
    use crate::audit::tests::{HELD_OF_ONE, Mode, PATIENT, Writer, trail_to};
    use crate::sockets::PeerUnit;

    use vilicus_proto::audit::AuditError;

    const LINE_EVERY: Duration = Duration::from_secs(10);

    fn peer(unit: &str) -> SocketName {
        SocketName::Peer(PeerUnit::parse(unit).expect("a unit"))
    }

    fn lines_of(socket: &str) -> Vec<String> {
        let of_socket = |line: &String| line.contains(socket);
        log::captured::lines()
            .into_iter()
            .filter(of_socket)
            .collect()
    }

    #[test]
    fn a_flood_of_refusals_is_counted_and_told_in_few_lines() {
        let runtime = crate::sockets::tests::runtime();
        let trail = crate::audit::tests::recording(runtime.handle());
        let name = peer("flood.service");
        let refusals = Refusals::new(name, &Limits::CORE, Arc::default(), trail);
        let start = Instant::now();
        let client = |pid| Some(Client { pid, uid: 8 });
        for pid in 1..=1000 {
            refusals.record_at(Refusal::OtherUnit.into(), client(pid), start);
        }
        refusals.record_at(Refusal::PeerExited.into(), None, start);
        // Nobody comes any more: what was counted is told all the same, once.
        refusals.tell_due_at(start + LINE_EVERY / 2);
        refusals.tell_due_at(start + LINE_EVERY);
        refusals.tell_due_at(start + LINE_EVERY * 3);
        refusals.record_at(Refusal::OtherUnit.into(), client(7), start + LINE_EVERY * 4);
        refusals.record_at(Refusal::OtherUnit.into(), client(9), start + LINE_EVERY * 4);
        refusals.tell_rest();
        refusals.tell_rest();
        assert_eq!(refusals.count(Refusal::OtherUnit), 1002);
        assert_eq!(
            lines_of("peer/flood.service"),
            [
                "vilicus core: peer/flood.service: refused other-unit, pid 1, uid 8\n",
                "vilicus core: peer/flood.service: refused peer-exited\n",
                "vilicus core: peer/flood.service: refused other-unit, pid 1000, uid 8, 998 more since the last line\n",
                "vilicus core: peer/flood.service: refused other-unit, pid 7, uid 8\n",
                "vilicus core: peer/flood.service: refused other-unit, pid 9, uid 8\n",
            ]
        );
    }

    /// However many come, people are told once an hour of each kind on each socket, and of no refusal that
    /// has a harmless cause.
    #[test]
    fn intruders_are_alerted_by_socket_and_cannot_flood_the_queue() {
        const HOUR: Duration = Duration::from_secs(3600);
        let runtime = crate::sockets::tests::runtime();
        let trail = crate::audit::tests::recording(runtime.handle());
        let alerts: Arc<Alerts> = Arc::default();
        let names = [peer("intruded-a.service"), peer("intruded-b.service")];
        let sockets = names
            .clone()
            .map(|name| Refusals::new(name, &Limits::CORE, Arc::clone(&alerts), trail.clone()));
        let told = |socket: &SocketName, intruder| -> Alert {
            let socket = socket.clone();
            InstanceAdminAlert::IntruderRefused { socket, intruder }.into()
        };
        let start = Instant::now();
        let later = |second| start + Duration::from_secs(second);
        for second in 0..3600 {
            sockets[0].record_at(Refusal::OtherUnit.into(), None, later(second));
        }
        let of_a = told(&names[0], Intruder::OtherUnit);
        assert_eq!(alerts.raised(), std::slice::from_ref(&of_a));
        // The one on the first socket does not hide the one on the second.
        for second in 0..3600 {
            sockets[1].record_at(Refusal::OtherUnit.into(), None, later(second));
        }
        let of_b = told(&names[1], Intruder::OtherUnit);
        assert_eq!(alerts.raised(), [of_a.clone(), of_b.clone()]);
        assert_eq!(alerts.times_raised(), 2);
        for refusal in Refusal::ALL {
            sockets[0].record_at((*refusal).into(), None, start + HOUR);
        }
        assert_eq!(
            alerts.raised(),
            [
                of_a,
                of_b,
                told(&names[0], Intruder::NotRoot),
                told(&names[0], Intruder::OtherUnitDeclared),
            ]
        );
        assert_eq!(alerts.times_raised(), 5);
    }

    /// While the audit writer is away, at a boot for one, entries wait in memory, as many as have a place there. The
    /// hour of silence must not begin with one that was lost, nor may whoever keeps connecting have one sent for each.
    #[test]
    fn an_entry_the_log_did_not_take_silences_nothing() {
        let runtime = crate::sockets::tests::runtime();
        let writer = Writer::new();
        writer.set(Mode::Refuses(AuditError::NoLog));
        let alerts: Arc<Alerts> = Arc::default();
        let trail = trail_to(runtime.handle(), &writer, Arc::default(), PATIENT).0;
        let name = peer("unrecorded.service");
        let (tell, told) = std::sync::mpsc::channel();
        let held = HELD_OF_ONE;
        for _ in 0..=held {
            let tell = tell.clone();
            // The others have no outcome before the writer is back.
            let ended = move |is_kept| tell.send(is_kept).expect("heard");
            trail.intruder_refused(&name, Intruder::OtherUnit, ended);
        }
        assert_eq!(told.recv(), Ok(false));
        let refusals = Refusals::new(name, &Limits::CORE, Arc::clone(&alerts), trail);
        let place = Refusal::OtherUnit as usize;
        let is_sending = || refusals.told.lock().expect("told")[place].is_sending;
        let settled = || {
            let deadline = Instant::now() + Duration::from_secs(20);
            while is_sending() {
                assert!(Instant::now() < deadline, "the entry has no outcome");
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        let start = Instant::now();
        let refuse = |second| {
            let now = start + Duration::from_secs(second);
            refusals.record_at(Refusal::OtherUnit.into(), None, now);
        };
        refuse(0);
        settled();
        assert_eq!(writer.entries().len(), 0);
        // The writer is back.
        writer.set(Mode::Records);
        writer.wait_for(held);
        let lost = writer.sent();
        for _ in 0..100 {
            refuse(5);
            assert!(!is_sending(), "no more often than the lines");
        }
        // Holding it, so that the ones after come while it is on its way.
        writer.set(Mode::Holds);
        refuse(10);
        refuse(25);
        writer.wait_sent(lost + 1);
        refuse(40);
        writer.set(Mode::Records);
        settled();
        assert_eq!(writer.entries().len(), held + 1);
        // The hour is that of the refusal which has its entry.
        for second in 41..3610 {
            refuse(second);
            assert!(!is_sending());
        }
        refuse(3610);
        settled();
        assert_eq!(writer.entries().len(), held + 2);
        assert_eq!(writer.sent(), lost + 2);
        assert_eq!(alerts.times_raised(), 2, "an alert depends on no entry");
    }

    /// A Core without a descriptor left refuses everybody: the line must not read as an intruder.
    #[test]
    fn a_shortage_of_the_host_is_not_told_as_a_fault_of_the_client() {
        let refused = |errno| {
            let error = io::Error::from_raw_os_error(errno);
            Refused::by_kernel(Refusal::NoPidfd, &error).to_string()
        };
        for errno in [libc::EMFILE, libc::ENFILE, libc::ENOMEM] {
            let expected = format!("no client served host-shortage (errno {errno})");
            assert_eq!(refused(errno), expected);
        }
        assert_eq!(refused(libc::EINVAL), "refused no-pidfd (errno 22)");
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
