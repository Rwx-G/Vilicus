//! What the kernel says of the process at the other end of a Unix socket, through a pidfd (D125).
//!
//! `SO_PEERPIDFD` gives a descriptor of the process that called `connect`, never of a later one that
//! took its number. It becomes readable when that process exits. Every `unsafe` block of the crate is
//! in this module, behind safe functions, and calls what D140 names for the Core: `SO_PEERPIDFD` and
//! the polling of a pidfd.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use tokio::net::unix::pipe;

/// Bytes of the descriptor `SO_PEERPIDFD` gives.
const DESCRIPTOR_LEN: libc::socklen_t = size_of::<libc::c_int>() as libc::socklen_t;

/// Time between two looks at a process, once the runtime said it exited and the kernel did not.
const LOOK_AGAIN: Duration = Duration::from_millis(100);

/// The pidfd of the process that connected `socket`, a connected Unix stream socket. Every error is
/// the kernel's; Linux 6.12 gives `EINVAL` for a process already reaped.
#[allow(unsafe_code)] // Two calls; no approved dependency reads SO_PEERPIDFD safely (D125, D140).
pub(crate) fn of_peer(socket: &impl AsFd) -> io::Result<OwnedFd> {
    let mut descriptor: libc::c_int = -1;
    let mut len = DESCRIPTOR_LEN;
    // SAFETY: the socket is borrowed, so open, for the whole call. `descriptor` is a writable int and
    // `len` holds its size, so the kernel writes nothing past it; neither pointer outlives the call.
    let status = unsafe {
        libc::getsockopt(
            socket.as_fd().as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&raw mut descriptor).cast(),
            &raw mut len,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    if len != DESCRIPTOR_LEN || descriptor < 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: the kernel just made this descriptor for this call, so it is open and nothing else owns
    // it.
    Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
}

/// Whether the process of `pidfd` exited: asked without waiting, and without any right over it.
#[allow(unsafe_code)] // One call; the runtime's readiness comes late, and this check is ordered.
pub(crate) fn has_exited(pidfd: BorrowedFd<'_>) -> io::Result<bool> {
    let mut entry = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `entry` is one valid, writable pollfd and the count is one; its descriptor is borrowed,
    // so open, for the whole call, which does not wait.
    let ready = unsafe { libc::poll(&raw mut entry, 1, 0) };
    if ready < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ready > 0)
}

/// Whether the kernel has `SO_PEERPIDFD` (Linux 6.5), asked of a socket pair of this process. The
/// call itself is the test: the Core's sandbox hides the version number (`ProcSubset=pid`).
pub(crate) fn check_kernel() -> io::Result<()> {
    let (one, _other) = UnixStream::pair()?;
    if has_exited(of_peer(&one)?.as_fd())? {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

/// The end of one process, awaited on the runtime.
///
/// Tokio's own type for this, `AsyncFd`, has only constructors that are unsafe or deprecated as
/// unsound. The receiver of a pipe takes any owned descriptor safely, and is used here for its
/// readiness alone: nothing is ever read through it.
#[derive(Debug)]
pub(crate) struct ProcessEnd(pipe::Receiver);

impl ProcessEnd {
    /// Watches the process of `pidfd`. Called on the runtime.
    pub(crate) fn watch(pidfd: OwnedFd) -> io::Result<Self> {
        pipe::Receiver::from_owned_fd_unchecked(pidfd).map(Self)
    }

    /// Whether the process exited, asked of the kernel now.
    pub(crate) fn has_come(&self) -> io::Result<bool> {
        has_exited(self.0.as_fd())
    }

    /// Returns once the process exited, or once nothing can tell any more whether it did.
    pub(crate) async fn come(&self) {
        while self.0.readable().await.is_ok() {
            if self.has_come().unwrap_or(true) {
                return;
            }
            // The runtime may announce what did not happen, and goes on announcing it.
            tokio::time::sleep(LOOK_AGAIN).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_kernel_gives_the_pidfd_of_a_peer() {
        check_kernel().expect("Linux 6.5 or later");
    }

    #[test]
    fn a_descriptor_that_is_no_unix_socket_has_no_peer() {
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        assert!(of_peer(&reader).is_err());
    }

    /// The pidfd here is of this process, through a socket pair; the tests of the sockets have a peer
    /// that exits.
    #[test]
    fn a_running_process_has_not_ended() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let (one, _other) = UnixStream::pair().expect("a pair");
            let alive = ProcessEnd::watch(of_peer(&one).expect("a pidfd")).expect("watched");
            assert!(!alive.has_come().expect("asked"));
            let waited = tokio::time::timeout(Duration::from_millis(50), alive.come()).await;
            assert!(waited.is_err(), "this process runs");
        });
    }
}
