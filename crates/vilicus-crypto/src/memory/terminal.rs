//! The terminal of the person who runs a command of the host's CLI (PRD FR-3, Story 5.6): a secret is
//! read from it and from nowhere else.
//!
//! The terminal is the controlling one of the process (`/dev/tty`), and standard input must be a terminal
//! too, so that neither a file nor a pipe can stand in for the person. The echo is turned off before the
//! prompt is shown, and the settings found come back on every way out:
//!
//! - a return, an error or a panic drops the guard that holds them;
//! - every signal that would end or stop the process waits, blocked, while the echo is off. When one
//!   comes, what was typed is wiped, the settings come back, and only then is the signal let through. If
//!   the process still runs afterwards, as after a stop at the shell and `fg`, the prompt starts again;
//! - `SIGKILL` and `SIGSTOP` cannot wait. The shell then sets the terminal back, or `stty echo` does.
//!
//! The kernel's line editing is kept, so Backspace works and the secret comes in one line. What was typed
//! before a prompt is dropped, and so is what follows the line. The kernel wipes its own copy of a line
//! typed without echo as it is read.
//!
//! A signal waits in the calling thread alone: the process must have no other.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;

use super::errno;
use crate::error::CryptoError;
use crate::secret_text::{IncomingSecret, SecretText};

/// The signals that end or stop nothing by default, which need not wait.
const HARMLESS: [libc::c_int; 4] = [libc::SIGCHLD, libc::SIGCONT, libc::SIGURG, libc::SIGWINCH];

/// Why nothing was read from the terminal. None says anything of what was typed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PromptError {
    /// The process has no controlling terminal, or its standard input is not one.
    NoTerminal,
    /// The process runs in the background: the terminal is another's.
    Background,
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
        loop {
            // Declared first, so let go last: what waits comes once the terminal is as it was.
            let signals = BlockedSignals::block()?;
            self.check_foreground()?;
            let echo = EchoOff::on(&self.0)?;
            self.show(prompt)?;
            let typed = self.line(Some(&signals))?;
            drop(echo);
            if let Some(typed) = typed {
                return Ok(typed);
            }
        }
    }

    /// Shows `prompt` and reads a line that is no secret. A signal ends or stops the process as ever.
    pub fn answer(&mut self, prompt: &str) -> Result<String, PromptError> {
        self.check_foreground()?;
        #[allow(unsafe_code)] // tcflush, which std does not wrap.
        // SAFETY: integers alone, and the descriptor is this file's, so open.
        let dropped = unsafe { libc::tcflush(self.0.as_raw_fd(), libc::TCIFLUSH) };
        if dropped != 0 {
            return Err(failed());
        }
        self.show(prompt)?;
        let line = self.line(None)?;
        Ok(line
            .map(|line| line.as_ref().to_owned())
            .unwrap_or_default())
    }

    fn show(&mut self, prompt: &str) -> Result<(), PromptError> {
        let mut left = prompt.as_bytes();
        while !left.is_empty() {
            match self.0.write(left) {
                Ok(count) => left = &left[count..],
                Err(error) if is_passing(&error) => {
                    wait([Some(self.0.as_fd()), None], libc::POLLOUT)?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    /// Reads a line, without its end; `None` when one of `signals` came first, and what was typed is
    /// wiped.
    fn line(
        &mut self,
        signals: Option<&BlockedSignals>,
    ) -> Result<Option<SecretText>, PromptError> {
        let memory = |error| PromptError::Memory(CryptoError::KeyMemory(error));
        let mut line = IncomingSecret::with_room(SecretText::MAX_LEN + 1).map_err(memory)?;
        while !line.take_line_end() {
            if line.space().is_empty() {
                return Err(PromptError::TooLong);
            }
            let came = wait(
                [
                    Some(self.0.as_fd()),
                    signals.map(|signals| signals.came.as_fd()),
                ],
                libc::POLLIN,
            )?;
            if came[1] {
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

/// Waits until `events` come on one of `descriptors`, or it ended; which of them.
fn wait(descriptors: [Option<BorrowedFd<'_>>; 2], events: i16) -> io::Result<[bool; 2]> {
    // The kernel leaves a negative descriptor out.
    let mut entries = descriptors.map(|descriptor| libc::pollfd {
        fd: descriptor.map_or(-1, |descriptor| descriptor.as_raw_fd()),
        events,
        revents: 0,
    });
    loop {
        #[allow(unsafe_code)] // poll, which std does not wrap.
        // SAFETY: `entries` holds that many valid, writable entries, whose descriptors are borrowed, so
        // open, for the whole call.
        let ready = unsafe { libc::poll(entries.as_mut_ptr(), entries.len() as libc::nfds_t, -1) };
        if ready > 0 {
            return Ok(entries.map(|entry| entry.revents != 0));
        }
        let error = io::Error::last_os_error();
        if ready < 0 && error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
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

/// Gives `tty` the settings `wanted`, once what was written is out, and drops what was typed and not read.
fn set(tty: &File, wanted: &libc::termios) -> Result<(), PromptError> {
    #[allow(unsafe_code)] // tcsetattr, which std does not wrap.
    // SAFETY: `wanted` is an initialised termios that is only read, and the descriptor is this file's, so
    // open.
    let set = unsafe { libc::tcsetattr(tty.as_raw_fd(), libc::TCSAFLUSH, wanted) };
    if set == 0 { Ok(()) } else { Err(failed()) }
}

/// The echo of a terminal, off until this is dropped, which gives the settings found back.
struct EchoOff {
    /// The same open terminal, so that what holds it can still be read and written.
    tty: File,
    found: libc::termios,
}

impl EchoOff {
    fn on(tty: &File) -> Result<Self, PromptError> {
        let echo = Self {
            tty: tty.try_clone()?,
            found: settings(tty)?,
        };
        let mut wanted = echo.found;
        // The end of the line alone is shown. Lines and the keys that send signals are kept, or put back
        // if a program left the terminal without them.
        wanted.c_lflag &= !libc::ECHO;
        wanted.c_lflag |= libc::ECHONL | libc::ICANON | libc::ISIG;
        wanted.c_iflag |= libc::ICRNL;
        set(tty, &wanted)?;
        // The call succeeds as soon as one of the changes was made.
        if settings(tty)?.c_lflag & (libc::ECHO | libc::ICANON) != libc::ICANON {
            return Err(PromptError::System(libc::ENOTTY));
        }
        Ok(echo)
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        // A terminal that is gone has no settings to give back.
        let _ = set(&self.tty, &self.found);
    }
}

/// The signals of this thread that would end or stop the process, waiting until this is dropped, which
/// lets them through.
struct BlockedSignals {
    before: libc::sigset_t,
    /// Readable once one waits. Nothing is read of it: the signal goes on waiting.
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
        // SAFETY: `all` is initialised, and `before` a writable sigset_t.
        let blocked =
            unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &raw const all, &raw mut before) };
        if blocked != 0 {
            return Err(PromptError::System(blocked));
        }
        Ok(Self { before, came })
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
