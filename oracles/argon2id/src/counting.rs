//! A global allocator that counts the allocations a thread makes while it asks it to, so that the
//! oracle can measure whether the Core's NFC form of a passphrase reaches the heap (Story 4.4
//! review, L1). It allocates through the system allocator and changes nothing else.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static COUNT: Cell<u64> = const { Cell::new(0) };
}

/// The process's allocator: the system's, counted on a thread inside [`allocations_during`].
pub struct Counting;

// SAFETY: every call goes to the system allocator with the arguments it was given; the count is
// thread-local, made of const-initialised cells, which allocate nothing.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = COUNTING.try_with(|counting| {
            if counting.get() {
                let _ = COUNT.try_with(|count| count.set(count.get() + 1));
            }
        });
        // SAFETY: the caller's layout, passed on unchanged.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: a pointer this allocator, the system's, gave out, with its layout.
        unsafe { System.dealloc(pointer, layout) }
    }
}

/// How many allocations this thread made while `operation` ran.
pub fn allocations_during(operation: impl FnOnce()) -> u64 {
    COUNT.set(0);
    COUNTING.set(true);
    operation();
    COUNTING.set(false);
    COUNT.get()
}
