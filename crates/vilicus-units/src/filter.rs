//! Whether systemd keeps a unit from the network on this host (AD-16, D125, D168).
//!
//! `IPAddressDeny=any` does nothing on a kernel or in a container that cannot attach the filter, and
//! systemd starts the unit all the same. So the Core starts only after two units showed that it works:
//!
//! - the witness, which no filter covers, listens on a port of the loopback. It hears a datagram of its own
//!   first, or its silence would prove nothing;
//! - the probe, which has `IPAddressDeny=any` and nothing else against it, sends one there. The kernel must
//!   refuse it with `EPERM`, and the witness must not hear it. The start of the Core requires that it ends well.
//!
//! Over TCP a filtered connection times out, as it does for other reasons; a datagram is refused at once.
//!
//! Only the probe holds the Core back. So a witness whose probe leaves without a verdict, as it does when the
//! target is stopped during the check, ends well itself: its unit would stay failed otherwise.
//!
//! The two meet on a Unix socket in a directory of root. Each datagram carries a number of its own, so that
//! nothing another process sends to the port counts.

use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

/// Where the two meet, in `RuntimeDirectory=vilicus/filter` of the witness.
pub(crate) const SOCKET: &str = "/run/vilicus/filter/check.sock";

/// How long each waits for the other.
const MEET: Duration = Duration::from_secs(10);

/// How long a datagram of the loopback may take.
const ARRIVAL: Duration = Duration::from_millis(500);

/// How often the witness tries to hear itself: a host that starts may be slow, or drop one.
const TRIES: u32 = 5;

/// Time between two looks for the other.
const LOOK_AGAIN: Duration = Duration::from_millis(20);

/// Longest line between the two.
const MAX_LINE: u64 = 256;

const REFUSED: &str = "refused";
const ENFORCED: &str = "enforced";

/// Why the filter is not known to work, for the operator.
#[derive(Debug)]
pub(crate) struct Unproven(pub(crate) String);

impl From<io::Error> for Unproven {
    fn from(error: io::Error) -> Self {
        Self(error.to_string())
    }
}

/// How the part of the witness ended, when it found nothing wrong.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Witnessed {
    /// The filter works, and the probe was told.
    Enforced,
    /// The probe left before it was told: nothing is known of the filter.
    ProbeLeft,
}

/// The part of the witness, which the probe at `socket` hears too.
pub(crate) fn witness(socket: &Path) -> Result<Witnessed, Unproven> {
    // One left there keeps the name, and nobody listens on it.
    match std::fs::remove_file(socket) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    let ear = on_loopback()?;
    let port = ear.local_addr()?;
    hears_itself(&ear, port)?;

    let listener = UnixListener::bind(socket)?;
    let probe = accept(&listener)?;
    let number = number()?;
    let mut lines = BufReader::new((&probe).take(MAX_LINE));
    let asked = (&probe).write_all(format!("{port} {number}\n").as_bytes());
    let Some(said) = unless_left(asked.and_then(|()| line(&mut lines)))? else {
        return Ok(Witnessed::ProbeLeft);
    };
    let verdict = if hears(&ear, &number, ARRIVAL)? {
        Err(Unproven("the datagram of a filtered unit arrived".into()))
    } else if said != REFUSED {
        Err(Unproven(format!("a filtered unit sent a datagram: {said}")))
    } else {
        // It could still have heard it.
        hears_itself(&ear, port)
    };
    let answer = verdict
        .as_ref()
        .map_or_else(|why| why.0.as_str(), |()| ENFORCED);
    let told = unless_left((&probe).write_all(format!("{answer}\n").as_bytes()))?;
    verdict.map(|()| match told {
        Some(()) => Witnessed::Enforced,
        None => Witnessed::ProbeLeft,
    })
}

/// What came of an exchange with the other part, or `None` if that one left.
fn unless_left<T>(exchanged: io::Result<T>) -> io::Result<Option<T>> {
    match exchanged {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
            ) =>
        {
            Ok(None)
        }
        exchanged => exchanged.map(Some),
    }
}

/// The part of the probe, which sends its datagram with `send` from the socket `open` gives. Only what refuses
/// the datagram is the filter: a socket that is refused proves nothing, whatever the error.
pub(crate) fn probe(
    socket: &Path,
    open: impl FnOnce() -> io::Result<UdpSocket>,
    send: impl FnOnce(&UdpSocket, &[u8], SocketAddr) -> io::Result<usize>,
) -> Result<(), Unproven> {
    let witness = connect(socket)?;
    let mut lines = BufReader::new((&witness).take(MAX_LINE));
    let told = line(&mut lines)?;
    let (port, number) = told
        .split_once(' ')
        .and_then(|(port, number)| Some((port.parse().ok()?, number)))
        .ok_or_else(|| Unproven("the witness gave no port".into()))?;
    let mouth = open()?;
    let said = match send(&mouth, number.as_bytes(), port) {
        // EPERM.
        Err(error) if error.raw_os_error() == Some(1) => REFUSED.to_owned(),
        Err(error) => format!("another error: {error}"),
        Ok(_) => "no error".to_owned(),
    };
    (&witness).write_all(format!("{said}\n").as_bytes())?;
    match line(&mut lines)? {
        verdict if verdict == ENFORCED => Ok(()),
        verdict => Err(Unproven(verdict)),
    }
}

/// A socket of the loopback.
pub(crate) fn on_loopback() -> io::Result<UdpSocket> {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
}

fn hears_itself(ear: &UdpSocket, port: SocketAddr) -> Result<(), Unproven> {
    for _ in 0..TRIES {
        let number = number()?;
        on_loopback()?.send_to(number.as_bytes(), port)?;
        if hears(ear, &number, ARRIVAL)? {
            return Ok(());
        }
    }
    Err(Unproven(
        "the witness does not hear its own datagram".into(),
    ))
}

/// Whether the datagram with `number` comes within `bound`.
fn hears(ear: &UdpSocket, number: &str, bound: Duration) -> io::Result<bool> {
    let deadline = Instant::now() + bound;
    let mut datagram = [0; 64];
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        ear.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
        match ear.recv(&mut datagram) {
            Ok(length) if &datagram[..length] == number.as_bytes() => return Ok(true),
            Ok(_) => {}
            Err(error) if is_late(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

fn is_late(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

fn accept(listener: &UnixListener) -> Result<UnixStream, Unproven> {
    listener.set_nonblocking(true)?;
    let stream = meet(|| match listener.accept() {
        Ok((stream, _)) => Ok(Some(stream)),
        Err(error) if is_late(&error) => Ok(None),
        Err(error) => Err(error),
    })?;
    stream.set_nonblocking(false)?;
    Ok(stream)
}

fn connect(socket: &Path) -> Result<UnixStream, Unproven> {
    // The witness may not listen yet, on that path or at all.
    meet(|| Ok(UnixStream::connect(socket).ok()))
}

/// What `look` finds, within [`MEET`].
fn meet(look: impl Fn() -> io::Result<Option<UnixStream>>) -> Result<UnixStream, Unproven> {
    let deadline = Instant::now() + MEET;
    while Instant::now() < deadline {
        if let Some(stream) = look()? {
            stream.set_read_timeout(Some(MEET))?;
            stream.set_write_timeout(Some(MEET))?;
            return Ok(stream);
        }
        std::thread::sleep(LOOK_AGAIN);
    }
    Err(Unproven("the other part of the check did not come".into()))
}

fn line(lines: &mut impl BufRead) -> io::Result<String> {
    let mut line = String::new();
    lines.read_line(&mut line)?;
    match line.strip_suffix('\n') {
        Some(line) => Ok(line.to_owned()),
        None => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the other part of the check left",
        )),
    }
}

fn number() -> io::Result<String> {
    let mut bytes = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().fold(String::new(), |mut text, byte| {
        // Writing to a string does not fail.
        let _ = write!(text, "{byte:02x}");
        text
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What both parts say with `send` for the way out of the probe.
    fn checked(
        name: &str,
        send: impl FnOnce(&[u8], SocketAddr) -> io::Result<usize>,
    ) -> [Result<(), String>; 2] {
        let name = format!("vilicus-filter-{name}-{}", std::process::id());
        let socket = std::env::temp_dir().join(name);
        let of_witness = socket.clone();
        let witness = std::thread::spawn(move || witness(&of_witness));
        let probed = probe(&socket, on_loopback, |_, datagram, to| send(datagram, to));
        let witnessed = witness.join().expect("ended");
        std::fs::remove_file(&socket).expect("removed");
        let witnessed = witnessed.map(|ended| assert_eq!(ended, Witnessed::Enforced));
        [witnessed, probed].map(|ended| ended.map_err(|why| why.0))
    }

    fn refused() -> io::Result<usize> {
        Err(io::Error::from_raw_os_error(1))
    }

    #[test]
    fn a_refused_datagram_that_does_not_arrive_proves_the_filter() {
        assert_eq!(checked("refused", |_, _| refused()), [Ok(()), Ok(())]);
    }

    /// This process has no filter: its datagram arrives, whatever it says of it.
    #[test]
    fn a_datagram_that_arrives_proves_there_is_none() {
        for (name, is_admitted) in [("sent", true), ("denied", false)] {
            let ended = checked(name, |datagram, to| {
                let sent = on_loopback().expect("bound").send_to(datagram, to);
                if is_admitted { sent } else { refused() }
            });
            for part in ended {
                assert!(part.expect_err("no filter").contains("arrived"));
            }
        }
    }

    /// Lost on the way, or stopped by something else: nothing is known of the filter.
    #[test]
    fn only_the_error_of_the_filter_counts() {
        for (name, result) in [
            ("lost", Ok(32)),
            ("unreachable", Err(io::Error::from_raw_os_error(101))),
            ("denied-access", Err(io::Error::from_raw_os_error(13))),
        ] {
            for part in checked(name, |_, _| result) {
                assert!(part.expect_err("unknown").contains("sent a datagram"));
            }
        }
    }

    #[test]
    fn what_others_send_to_the_port_is_not_heard() {
        let ended = checked("noise", |_, to| {
            let other = on_loopback().expect("bound");
            other.send_to(b"noise", to).expect("sent");
            refused()
        });
        assert_eq!(ended, [Ok(()), Ok(())]);
    }

    /// The same error, for another reason than the filter.
    #[test]
    fn a_probe_that_gets_no_socket_proves_nothing() {
        let name = format!("vilicus-filter-mute-{}", std::process::id());
        let socket = std::env::temp_dir().join(name);
        let of_witness = socket.clone();
        let witness = std::thread::spawn(move || witness(&of_witness));
        let open = || Err(io::Error::from_raw_os_error(1));
        assert!(probe(&socket, open, |_, _, _| refused()).is_err());
        let witnessed = witness.join().expect("ended").expect("nothing wrong");
        assert_eq!(witnessed, Witnessed::ProbeLeft);
        std::fs::remove_file(&socket).expect("removed");
    }

    /// The target was stopped during the check, which ends the probe first: with what it was sent unread, its
    /// end is a reset, otherwise the end of the stream.
    #[test]
    fn a_witness_whose_probe_was_stopped_ends_well() {
        for (name, is_read_whole) in [("reset", false), ("closed", true)] {
            let name = format!("vilicus-filter-{name}-{}", std::process::id());
            let socket = std::env::temp_dir().join(name);
            let of_witness = socket.clone();
            let witness = std::thread::spawn(move || witness(&of_witness));
            let mut probe = connect(&socket).expect("met");
            if is_read_whole {
                line(&mut BufReader::new(&probe)).expect("told a port");
            } else {
                probe.read_exact(&mut [0]).expect("told a port");
            }
            drop(probe);
            let witnessed = witness.join().expect("ended").expect("nothing wrong");
            assert_eq!(witnessed, Witnessed::ProbeLeft);
            std::fs::remove_file(&socket).expect("removed");
        }
    }

    /// Its unit does not require the witness: one that could not start must not count as an answer.
    #[test]
    fn a_probe_without_a_witness_proves_nothing() {
        let name = format!("vilicus-filter-alone-{}", std::process::id());
        let socket = std::env::temp_dir().join(name);
        assert!(probe(&socket, on_loopback, |_, _, _| refused()).is_err());
        // One an earlier witness left there.
        drop(UnixListener::bind(&socket).expect("bound"));
        assert!(probe(&socket, on_loopback, |_, _, _| refused()).is_err());
        std::fs::remove_file(&socket).expect("removed");
    }

    /// The witness left before its verdict.
    #[test]
    fn a_probe_without_a_verdict_proves_nothing() {
        let name = format!("vilicus-filter-left-{}", std::process::id());
        let socket = std::env::temp_dir().join(name);
        let listener = UnixListener::bind(&socket).expect("bound");
        let leaving = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accepted");
            stream.write_all(b"127.0.0.1:9 1\n").expect("sent");
        });
        assert!(probe(&socket, on_loopback, |_, _, _| refused()).is_err());
        leaving.join().expect("ended");
        std::fs::remove_file(&socket).expect("removed");
    }
}
