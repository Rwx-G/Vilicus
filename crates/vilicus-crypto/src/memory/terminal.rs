//! The terminal of the person who runs a command of the host's CLI (PRD FR-3, Story 5.6): a secret is
//! read from it and from nowhere else.
//!
//! The terminal is the controlling one of the process (`/dev/tty`), and standard input must be a terminal
//! too, so that neither a file nor a pipe can stand in for the person. The echo is turned off before the
//! prompt for a secret is shown, and the settings found come back on every way out:
//!
//! - a return, an error or a panic drops the guard that holds them;
//! - every signal that would end or stop the process waits, blocked, while a line is asked for. When one
//!   comes, what was typed is wiped, the settings come back, and only then is the signal let through. If
//!   the process still runs afterwards, as after a stop at the shell and `fg`, the prompt starts again;
//! - `SIGKILL` and `SIGSTOP` cannot wait. The shell then sets the terminal back, or `stty echo` does. As
//!   the process is continued after `SIGSTOP`, the prompt starts again, since the shell may have turned
//!   the echo on.
//!
//! The kernel's line editing is kept, so Backspace works and a line comes in one piece. What was typed
//! before a prompt is dropped, and what follows the line is too, or the shell would run it. The kernel
//! wipes its own copy of a line typed without echo as it is read.
//!
//! A signal waits in the calling thread alone, so a process with another thread is refused.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, Instant};

use super::{errno, threads};
use crate::error::CryptoError;
use crate::secret_text::{IncomingSecret, SecretText};

/// The signals that end or stop nothing by default, which need not wait. SIGCONT is not one: it says that
/// the process had stopped, and that the terminal may have other settings by now.
const HARMLESS: [libc::c_int; 3] = [libc::SIGCHLD, libc::SIGURG, libc::SIGWINCH];

/// How long nothing more must come before what was typed is taken for dropped: the terminal keeps more than
/// one buffer, and hands the next one on once the first is empty.
const QUIET: Duration = Duration::from_millis(50);

/// How long what comes is dropped at most.
const DROP_BOUND: Duration = Duration::from_secs(2);

/// Why nothing was read from the terminal. None says anything of what was typed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PromptError {
    /// The process has no controlling terminal, or its standard input is not one.
    NoTerminal,
    /// The process runs in the background: the terminal is another's.
    Background,
    /// The process has another thread, to which a signal could come at once.
    ThreadsRunning {
        /// The process's thread count.
        threads: usize,
    },
    /// The terminal ended, or its user ended the input, before the line did.
    Closed,
    /// The line is longer than what is asked for ever is.
    TooLong,
    /// The line is not UTF-8.
    NotText,
    /// The secret has no buffer it could be held in.
    Memory(CryptoError),
    /// The system refused, with this `errno`: the echo could not be turned off, for example.
    System(i32),
}

impl fmt::Display for PromptError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoTerminal => formatter.write_str("there is no terminal to ask on"),
            Self::Background => formatter.write_str("the command runs in the background"),
            Self::ThreadsRunning { threads } => write!(
                formatter,
                "a question can only be asked while the process has one thread, not {threads}"
            ),
            Self::Closed => formatter.write_str("the input ended before the line did"),
            Self::TooLong => formatter.write_str("the line is too long"),
            Self::NotText => formatter.write_str("the line is not UTF-8 text"),
            Self::Memory(error) => write!(formatter, "no memory to hold a secret in: {error}"),
            Self::System(errno) => write!(
                formatter,
                "the terminal: {}",
                io::Error::from_raw_os_error(*errno)
            ),
        }
    }
}

impl std::error::Error for PromptError {}

impl From<io::Error> for PromptError {
    fn from(error: io::Error) -> Self {
        Self::System(error.raw_os_error().unwrap_or(0))
    }
}

fn failed() -> PromptError {
    PromptError::System(errno())
}

/// The terminal of the person who runs the command.
pub struct Terminal(File);

impl Terminal {
    /// The controlling terminal of this process.
    pub fn open() -> Result<Self, PromptError> {
        if !io::stdin().is_terminal() {
            return Err(PromptError::NoTerminal);
        }
        // Without it, a reader that took the line first would leave this one waiting with every signal
        // blocked.
        let tty = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open("/dev/tty")
            .map_err(|_| PromptError::NoTerminal)?;
        Ok(Self(tty))
    }

    /// Shows `prompt` and reads a line with the echo off.
    pub fn secret(&mut self, prompt: &str) -> Result<SecretText, PromptError> {
        self.ask(prompt, Echo::Off)
    }

    /// Shows `prompt` and reads a line that is no secret.
    pub fn answer(&mut self, prompt: &str) -> Result<String, PromptError> {
        self.ask(prompt, Echo::On)
            .map(|line| line.as_ref().to_owned())
    }

    fn ask(&mut self, prompt: &str, echo: Echo) -> Result<SecretText, PromptError> {
        let threads =
            threads().map_err(|error| PromptError::Memory(CryptoError::KeyMemory(error)))?;
        if threads != 1 {
            return Err(PromptError::ThreadsRunning { threads });
        }
        loop {
            // Declared first, so let go last: what waits comes once the terminal is as it was.
            let signals = BlockedSignals::block()?;
            self.check_foreground()?;
            let _held = HeldSettings::with(&self.0, echo)?;
            if self.show(prompt, &signals)?
                && let Some(line) = self.line(&signals)?
            {
                return Ok(line);
            }
        }
    }

    /// Shows all of `prompt`; false when one of `signals` came first.
    fn show(&mut self, prompt: &str, signals: &BlockedSignals) -> Result<bool, PromptError> {
        let mut left = prompt.as_bytes();
        while !left.is_empty() {
            match self.0.write(left) {
                Ok(count) => left = &left[count..],
                Err(error) if is_passing(&error) => {
                    if signals.come_before(&self.0, libc::POLLOUT)? {
                        return Ok(false);
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(true)
    }

    /// Reads a line, without its end; `None` when one of `signals` came first, and what was typed is
    /// wiped.
    fn line(&mut self, signals: &BlockedSignals) -> Result<Option<SecretText>, PromptError> {
        let memory = |error| PromptError::Memory(CryptoError::KeyMemory(error));
        let mut line = IncomingSecret::with_room(SecretText::MAX_LEN + 1).map_err(memory)?;
        while !line.take_line_end() {
            if line.space().is_empty() {
                return Err(PromptError::TooLong);
            }
            if signals.come_before(&self.0, libc::POLLIN)? {
                return Ok(None);
            }
            match self.0.read(line.space()) {
                Ok(0) => return Err(PromptError::Closed),
                Ok(count) => line.advance(count),
                Err(error) if is_passing(&error) => {}
                // What a terminal says once its other end is gone.
                Err(error) if error.raw_os_error() == Some(libc::EIO) => {
                    return Err(PromptError::Closed);
                }
                Err(error) => return Err(error.into()),
            }
        }
        line.finish().map(Some).ok_or(PromptError::NotText)
    }

    /// Refuses a process of the background, which would turn off the echo of what runs in front.
    fn check_foreground(&self) -> Result<(), PromptError> {
        #[allow(unsafe_code)] // two calls std does not wrap.
        // SAFETY: integers alone, and the descriptor is this file's, so open.
        let (front, own) = unsafe { (libc::tcgetpgrp(self.0.as_raw_fd()), libc::getpgrp()) };
        match front {
            -1 => Err(failed()),
            front if front == own => Ok(()),
            _ => Err(PromptError::Background),
        }
    }
}

fn is_passing(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

/// Waits, for `limit` at most if there is one, until something comes on one of `entries`, or it ended; which
/// of them.
fn wait<const N: usize>(
    entries: [(BorrowedFd<'_>, i16); N],
    limit: Option<Duration>,
) -> io::Result<[bool; N]> {
    let mut entries = entries.map(|(descriptor, events)| libc::pollfd {
        fd: descriptor.as_raw_fd(),
        events,
        revents: 0,
    });
    let limit = limit.map_or(-1, |limit| {
        libc::c_int::try_from(limit.as_millis()).unwrap_or(libc::c_int::MAX)
    });
    loop {
        #[allow(unsafe_code)] // poll, which std does not wrap.
        // SAFETY: `entries` holds that many valid, writable entries, whose descriptors are borrowed, so
        // open, for the whole call.
        let ready =
            unsafe { libc::poll(entries.as_mut_ptr(), entries.len() as libc::nfds_t, limit) };
        if ready >= 0 {
            return Ok(entries.map(|entry| entry.revents != 0));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Drops what was typed on `tty` and not read.
fn drop_input(tty: &File) -> Result<(), PromptError> {
    let flush = || {
        #[allow(unsafe_code)] // tcflush, which std does not wrap.
        // SAFETY: integers alone, and the descriptor is this file's, so open.
        let dropped = unsafe { libc::tcflush(tty.as_raw_fd(), libc::TCIFLUSH) };
        if dropped == 0 { Ok(()) } else { Err(failed()) }
    };
    let began = Instant::now();
    flush()?;
    while began.elapsed() < DROP_BOUND
        && wait([(tty.as_fd(), libc::POLLIN)], Some(QUIET))? == [true]
    {
        flush()?;
    }
    // The wait says nothing of a line that has no end yet.
    flush()
}

/// The settings of the terminal `tty`.
fn settings(tty: &File) -> Result<libc::termios, PromptError> {
    #[allow(unsafe_code)] // a termios for tcgetattr to fill.
    // SAFETY: a termios is integers alone, for which all zeroes are a value.
    let mut found: libc::termios = unsafe { std::mem::zeroed() };
    #[allow(unsafe_code)] // tcgetattr, which std does not wrap.
    // SAFETY: `found` is a writable termios, and the descriptor is this file's, so open.
    let read = unsafe { libc::tcgetattr(tty.as_raw_fd(), &raw mut found) };
    if read == 0 { Ok(found) } else { Err(failed()) }
}

/// Gives `tty` the settings `wanted`, at once: waiting until what was written is out would have no end on a
/// terminal whose output is held.
fn set(tty: &File, wanted: &libc::termios) -> Result<(), PromptError> {
    #[allow(unsafe_code)] // tcsetattr, which std does not wrap.
    // SAFETY: `wanted` is an initialised termios that is only read, and the descriptor is this file's, so
    // open.
    let set = unsafe { libc::tcsetattr(tty.as_raw_fd(), libc::TCSANOW, wanted) };
    if set == 0 { Ok(()) } else { Err(failed()) }
}

/// Whether `one` and `other` are the same settings.
fn are_same(one: &libc::termios, other: &libc::termios) -> bool {
    let flags = |of: &libc::termios| (of.c_iflag, of.c_oflag, of.c_cflag, of.c_lflag);
    flags(one) == flags(other) && one.c_cc == other.c_cc
}

/// Whether what is typed is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Echo {
    On,
    /// The end of the line alone is.
    Off,
}

/// The settings of a terminal while a line is asked for. What was typed before is dropped; so is what was
/// not read once this is dropped, which gives the settings found back. A terminal that has other settings by
/// then is left alone: a shell took it while the process was stopped, and may edit a line of its own.
struct HeldSettings {
    /// The same open terminal, so that what holds it can still be read and written.
    tty: File,
    found: libc::termios,
    held: libc::termios,
}

impl HeldSettings {
    fn with(tty: &File, echo: Echo) -> Result<Self, PromptError> {
        let found = settings(tty)?;
        let mut wanted = found;
        match echo {
            Echo::On => wanted.c_lflag |= libc::ECHO,
            Echo::Off => {
                wanted.c_lflag &= !libc::ECHO;
                wanted.c_lflag |= libc::ECHONL;
            }
        }
        // Lines and the keys that send signals are kept, or put back if a program left the terminal
        // without them.
        wanted.c_lflag |= libc::ICANON | libc::ISIG;
        wanted.c_iflag |= libc::ICRNL;
        let mut this = Self {
            tty: tty.try_clone()?,
            found,
            held: wanted,
        };
        set(tty, &wanted)?;
        // The call succeeds as soon as one of the changes was made.
        this.held = settings(tty)?;
        let checked = libc::ECHO | libc::ICANON;
        if this.held.c_lflag & checked != wanted.c_lflag & checked {
            return Err(PromptError::System(libc::ENOTTY));
        }
        drop_input(tty)?;
        Ok(this)
    }
}

impl Drop for HeldSettings {
    fn drop(&mut self) {
        // A terminal that is gone has nothing to drop and no settings to give back.
        if !settings(&self.tty).is_ok_and(|now| are_same(&now, &self.held)) {
            return;
        }
        // Before the echo is back, which would show what comes meanwhile.
        let _ = drop_input(&self.tty);
        let _ = set(&self.tty, &self.found);
    }
}

/// The signals of this thread that would end or stop the process, waiting until this is dropped, which
/// lets them through.
struct BlockedSignals {
    before: libc::sigset_t,
    /// Readable once one waits, but for those blocked before. Nothing is read of it: the signal goes on
    /// waiting.
    came: OwnedFd,
}

impl BlockedSignals {
    fn block() -> Result<Self, PromptError> {
        #[allow(unsafe_code)] // two sigset_t for the calls below to fill.
        // SAFETY: a sigset_t is integers alone, for which all zeroes are a value.
        let (mut all, mut before): (libc::sigset_t, libc::sigset_t) =
            unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
        #[allow(unsafe_code)] // sigfillset and sigdelset, which std does not wrap.
        // SAFETY: `all` is a valid sigset_t, which the calls only write into.
        let built = unsafe {
            libc::sigfillset(&raw mut all) == 0
                && HARMLESS
                    .iter()
                    .all(|signal| libc::sigdelset(&raw mut all, *signal) == 0)
        };
        if !built {
            return Err(failed());
        }
        #[allow(unsafe_code)] // pthread_sigmask, which std does not wrap (D131).
        // SAFETY: `before` is a writable sigset_t, and without a new mask the call only reads the present
        // one.
        let read =
            unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &raw mut before) };
        if read != 0 {
            return Err(PromptError::System(read));
        }
        // One that whoever started the process had blocked is never let through, so none is waited for.
        for signal in 1..=libc::SIGRTMAX() {
            #[allow(unsafe_code)] // sigismember and sigdelset, which std does not wrap.
            // SAFETY: both sets are initialised, and `signal` is the number of one.
            unsafe {
                if libc::sigismember(&raw const before, signal) == 1 {
                    libc::sigdelset(&raw mut all, signal);
                }
            }
        }
        #[allow(unsafe_code)] // signalfd, which std does not wrap (D131).
        // SAFETY: `all` is initialised; -1 asks for a new descriptor.
        let came = unsafe { libc::signalfd(-1, &raw const all, libc::SFD_CLOEXEC) };
        if came < 0 {
            return Err(failed());
        }
        #[allow(unsafe_code)] // the descriptor just made.
        // SAFETY: the kernel just made it for this call, so it is open and nothing else owns it.
        let came = unsafe { OwnedFd::from_raw_fd(came) };
        #[allow(unsafe_code)] // pthread_sigmask, which std does not wrap (D131).
        // SAFETY: `all` is initialised, and the present mask is known already.
        let blocked =
            unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &raw const all, std::ptr::null_mut()) };
        if blocked != 0 {
            return Err(PromptError::System(blocked));
        }
        Ok(Self { before, came })
    }

    /// Waits until one of them comes or `events` do on `tty`; true for a signal, whatever else came.
    fn come_before(&self, tty: &File, events: i16) -> io::Result<bool> {
        let [_, signal] = wait(
            [(tty.as_fd(), events), (self.came.as_fd(), libc::POLLIN)],
            None,
        )?;
        Ok(signal)
    }
}

impl Drop for BlockedSignals {
    fn drop(&mut self) {
        #[allow(unsafe_code)] // pthread_sigmask, which std does not wrap (D131).
        // SAFETY: `before` is the mask the kernel gave as this one was set.
        let _ = unsafe {
            libc::pthread_sigmask(
                libc::SIG_SETMASK,
                &raw const self.before,
                std::ptr::null_mut(),
            )
        };
    }
}
