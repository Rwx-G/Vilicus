//! The sockets systemd passes to the Gateway, which makes none itself (spine AD-16, D164).
//!
//! The `unsafe` block of the crate is here, behind a safe function: it takes the descriptors as owned
//! (D140).

use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};

/// Whether the descriptors were taken: the variables that name them stay set.
static TAKEN: AtomicBool = AtomicBool::new(false);

/// Takes the sockets systemd passed to this process, each with the `FileDescriptorName=` of its unit. The
/// second call gets none, and so does a process systemd passed none.
#[allow(unsafe_code)] // One call for each descriptor; sd-notify gives their numbers.
pub(crate) fn take() -> io::Result<Vec<(String, OwnedFd)>> {
    if TAKEN.swap(true, Ordering::SeqCst) {
        return Ok(Vec::new());
    }
    let passed = sd_notify::listen_fds_with_names()?;
    Ok(passed
        .map(|(descriptor, name)| {
            // SAFETY: systemd opened this descriptor for this process, whose id the variables name, before it
            // began, and sd-notify just set a flag on it, so it is open. Nothing else in this process owns
            // it: no code but this reads the variables, and `TAKEN` lets it do so once.
            (name, unsafe { OwnedFd::from_raw_fd(descriptor) })
        })
        .collect())
}
