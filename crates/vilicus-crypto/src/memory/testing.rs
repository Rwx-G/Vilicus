//! What the key memory regression harness (`examples/key_memory`, Story 4.2 AC10) needs of the
//! crate and of the system, compiled with the `testing` feature only. The harness plants known
//! keys in the pool, reads the canary of the guarded calls, and makes the process events whose
//! memory it then inspects: a fork, a signal, a memory fault.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;

use vilicus_types::Id;

use super::{PANIC_OBSERVER, POOL, Slot, canary};
/// Argon2id below the floor through the derivation the Core runs, for the vectors, the
/// cross-tests of `oracles/argon2id` and the harness's passphrase path (Story 4.4).
pub use crate::argon2id::derive_below_the_floor as argon2id_below_the_floor;
/// A thread that awaits an admission of the limiter, and its timer, for the tests that queue
/// derivations without an async runtime (Story 4.4).
pub use crate::argon2id::test_runtime::{Sleep, block_on, sleep};
/// The derivations of the recovery secret below the floor, for the harness's recovery path (Story
/// 4.5).
pub use crate::argon2id::{derive_new_recovery_below_the_floor, derive_recovery_below_the_floor};
/// The derivation of the crate, which only the harness calls outside it: it plants and recomputes
/// derived keys (story 4.3 review, M1).
pub use crate::derive::derive_key;
use crate::error::CryptoError;
use crate::hierarchy::sealed::token;
use crate::hierarchy::{HouseholdKey, Key, MemberDek};
use crate::key::{KEY_LEN, SymmetricKey};
use crate::written_secret::NewRecoverySecret;

/// A key read from `file` at `offset` straight into a slot, so that no other copy of it exists in
/// the process: the harness plants the keys whose copies it then looks for.
pub fn key_from_file(file: &File, offset: u64) -> io::Result<SymmetricKey> {
    let mut slot = Slot::new().map_err(io::Error::other)?;
    slot.with_key_mut(|bytes| file.read_exact_at(bytes, offset))
        .map_err(io::Error::other)??;
    Ok(SymmetricKey::from_slot(slot))
}

/// A member DEK of `member` and `version` read from `file` at `offset` straight into a slot, as
/// [`key_from_file`] reads a key.
pub fn member_dek_from_file(
    file: &File,
    offset: u64,
    member: Id,
    version: u32,
) -> io::Result<MemberDek> {
    Ok(MemberDek::from_key(
        key_from_file(file, offset)?,
        member,
        version,
    ))
}

/// A household key of `version` read from `file` at `offset` straight into a slot, as
/// [`key_from_file`] reads a key. The household key's own creation is story 4.6's; this stands in
/// for it in the harness and in the Core's tests only.
pub fn household_key_from_file(file: &File, offset: u64, version: u32) -> io::Result<HouseholdKey> {
    Ok(HouseholdKey::from_key(
        key_from_file(file, offset)?,
        version,
    ))
}

/// A random household key of `version`, for the Core's tests of what derives from it; its own
/// creation and HPKE wrap are story 4.6's.
pub fn household_key(version: u32) -> Result<HouseholdKey, CryptoError> {
    Ok(HouseholdKey::from_key(SymmetricKey::generate()?, version))
}

/// Lends the bytes of `key`, a key of any role, to `operation` under the guard of a key
/// operation, as the crate's own operations are; refused once the pool is wiped.
pub fn with_key<K: Key, R>(
    key: &K,
    operation: impl FnOnce(&[u8; KEY_LEN]) -> R,
) -> Result<R, CryptoError> {
    Ok(key.symmetric(token()).slot().with_key(operation)?)
}

/// The new recovery secret whose printed form is `text`: the harness plants the secret whose copies
/// it then looks for.
pub fn new_recovery_secret(text: &str) -> Result<NewRecoverySecret, CryptoError> {
    NewRecoverySecret::planted(text)
}

/// The address and length of the pool's locked pages, once it is locked.
pub fn key_pool() -> Option<(usize, usize)> {
    POOL.get().map(|pool| (pool.base.as_ptr().addr(), pool.len))
}

/// The deepest stack use of the guarded calls of this thread since the last call, if any ran.
pub fn take_deepest_stack_use() -> Option<usize> {
    canary::take_deepest()
}

/// Has the panic hook run `observe` between its wipe and its abort, so that the harness can read
/// the wiped pool before the process ends. Only the first observer set is kept.
pub fn set_panic_observer(observe: fn()) {
    let _ = PANIC_OBSERVER.set(observe);
}

/// `PR_GET_DUMPABLE` of this process.
#[allow(unsafe_code)] // prctl, in tail position, where Rust takes no attribute on an expression.
pub fn dumpable() -> i32 {
    // SAFETY: prctl with integer arguments only.
    unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0 as libc::c_ulong, 0, 0, 0) }
}

/// Sends `signal` to the process `pid`.
pub fn signal(pid: u32, signal: i32) -> io::Result<()> {
    let pid = i32::try_from(pid).map_err(io::Error::other)?;
    #[allow(unsafe_code)] // kill(2), which std wraps for SIGKILL only.
    // SAFETY: kill(2) with integer arguments only.
    let sent = unsafe { libc::kill(pid, signal) };
    if sent != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// What a forked child read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForkView {
    /// The key's slot read as zeroes in the child.
    pub slot_zero: bool,
    /// `control`, in unadvised heap memory, kept its bytes in the child.
    pub control_kept: bool,
}

/// Forks; the child reads `key`'s slot and `control` and ends at once, and its exit status says
/// what it read.
pub fn fork_and_read(key: &SymmetricKey, control: &[u8]) -> io::Result<ForkView> {
    let slot = key.slot().start().cast_const();
    let expected = control.to_vec();
    #[allow(unsafe_code)] // fork, which std does not wrap.
    // SAFETY: the child only reads memory and calls `_exit`, both async-signal-safe, as a forked
    // child of a threaded parent must.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        #[allow(unsafe_code)] // the slot as the child sees it.
        // SAFETY: the slot stays mapped in the child, where MADV_WIPEONFORK makes it zeroes.
        let slot_bytes = unsafe { std::slice::from_raw_parts(slot, KEY_LEN) };
        let slot_zero = slot_bytes.iter().all(|byte| *byte == 0);
        let control_kept = control == expected.as_slice() && control.iter().any(|byte| *byte != 0);
        let code = i32::from(slot_zero) | (i32::from(control_kept) << 1);
        #[allow(unsafe_code)] // _exit, which std does not wrap.
        // SAFETY: `_exit` skips the atexit handlers a forked child of a threaded parent must not
        // run.
        unsafe {
            libc::_exit(code)
        };
    }
    let mut status = 0;
    #[allow(unsafe_code)] // waitpid, which std does not wrap.
    // SAFETY: `pid` is this process's child and `status` a valid out-pointer.
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    if waited != pid {
        return Err(io::Error::last_os_error());
    }
    let code = libc::WEXITSTATUS(status);
    Ok(ForkView {
        slot_zero: code & 1 == 1,
        control_kept: code & 2 == 2,
    })
}

/// Writes to a `PROT_NONE` page: a real memory fault, which a SIGSEGV sent with kill(2) is not,
/// since the Rust runtime's stack overflow handler returns from that one.
pub fn fault() -> io::Result<()> {
    #[allow(unsafe_code)] // mmap of a page with no access.
    // SAFETY: a new private anonymous mapping with no access and no address hint, compared with
    // MAP_FAILED before use.
    let page = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if page == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    #[allow(unsafe_code)] // a faulting write, on purpose.
    // SAFETY: faults on purpose: the page has no access, and the default action of SIGSEGV
    // ends the process.
    unsafe {
        page.cast::<u8>().write_volatile(1)
    };
    Err(io::Error::other(
        "the write to a PROT_NONE page did not fault",
    ))
}

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

/// The system allocator, counting the allocations of each thread: the global allocator of a test
/// binary that shows a function makes no heap copy of a secret (Story 4.4, AC4).
pub struct CountingAllocator;

/// What `operation` returns, and how many allocations and reallocations it made on this thread,
/// in a binary whose global allocator is [`CountingAllocator`].
pub fn allocations_during<R>(operation: impl FnOnce() -> R) -> (R, usize) {
    let before = ALLOCATIONS.get();
    let returned = operation();
    (returned, ALLOCATIONS.get() - before)
}

// SAFETY: every method passes its arguments unchanged to `System`, whose contract is the trait's;
// the counter is a thread-local without a destructor or a lazy initialiser, so it never allocates.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.set(ALLOCATIONS.get() + 1);
        // SAFETY: the caller keeps the contract of `alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn realloc(&self, block: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        ALLOCATIONS.set(ALLOCATIONS.get() + 1);
        // SAFETY: the caller keeps the contract of `realloc`.
        unsafe { System.realloc(block, layout, size) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // SAFETY: the caller keeps the contract of `dealloc`.
        unsafe { System.dealloc(block, layout) }
    }
}
