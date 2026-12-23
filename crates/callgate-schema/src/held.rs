//! What the schema worker holds (F2 of the architect's review of #372): a
//! global allocator that counts the heap the worker holds and ends it, with
//! [`EXIT_MEMORY`], before it would hold more than its limit
//! ([`set_limit`]). It is the memory bound on every platform: macOS
//! enforces no `RLIMIT_AS`, and on Linux `RLIMIT_AS` stays as a backstop
//! above it (`worker::LIMITS`). The host reads the exit status, never the
//! worker's words, to name the limit.
//!
//! Each allocation is charged what the system allocator is likely to use
//! for it ([`charge`]), not only the bytes asked for, so many small
//! allocations cannot hold several times the limit. The same count bounds
//! the compiled schemas a worker keeps (`Schemas`, point 14 of #347).
//!
//! Where [`Counted`] is not the global allocator, [`held`] stays 0 and
//! nothing is bounded: only the worker's binary, and this crate's unit
//! tests, install it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

/// The exit status of a worker that would hold more than its limit.
pub const EXIT_MEMORY: u8 = callgate_proto::schema::SCHEMA_EXIT_MEMORY;

/// The bytes charged for what is allocated now.
static HELD: AtomicUsize = AtomicUsize::new(0);

/// The most it may hold; none until [`set_limit`].
static LIMIT: AtomicUsize = AtomicUsize::new(usize::MAX);

/// The counting allocator, over the system's.
#[derive(Debug, Clone, Copy, Default)]
pub struct Counted;

/// From now on, an allocation that would take what is held past `bytes`
/// ends the process with [`EXIT_MEMORY`].
pub fn set_limit(bytes: usize) {
    LIMIT.store(bytes, Ordering::Relaxed);
}

/// The bytes charged for what is allocated now; 0 where [`Counted`] is not
/// the global allocator.
pub fn held() -> usize {
    HELD.load(Ordering::Relaxed)
}

/// What an allocation of `size` bytes is charged: with 16 bytes for the
/// allocator's own header, rounded up to 16, and never under 32, as glibc's
/// and macOS's allocators use at least that much for it.
pub const fn charge(size: usize) -> usize {
    let rounded = size.saturating_add(16).saturating_add(15) & !15;
    if rounded < 32 { 32 } else { rounded }
}

/// Charges `bytes` more, or ends the process if that would pass the limit.
fn take(bytes: usize) {
    let before = HELD.fetch_add(bytes, Ordering::Relaxed);
    if before.saturating_add(bytes) > LIMIT.load(Ordering::Relaxed) {
        over();
    }
}

/// Gives `bytes` back.
fn give(bytes: usize) {
    HELD.fetch_sub(bytes, Ordering::Relaxed);
}

/// Ends the process at once with [`EXIT_MEMORY`]: no unwinding, no exit
/// handlers and no allocation, from inside the allocator.
#[cfg(unix)]
#[allow(unsafe_code)]
fn over() -> ! {
    const SAID: &[u8] = b"callgate-schema-worker: it would hold more than its memory limit\n";
    // SAFETY: `write` reads `SAID.len()` bytes from a static slice, and
    // `_exit` ends the process without returning; neither allocates nor
    // touches Rust state. A failed write changes nothing.
    unsafe {
        libc::write(2, SAID.as_ptr().cast(), SAID.len());
        libc::_exit(i32::from(EXIT_MEMORY))
    }
}

#[cfg(not(unix))]
fn over() -> ! {
    std::process::abort()
}

// SAFETY: every method passes its arguments to the system allocator
// unchanged and returns what it returned, so the `GlobalAlloc` contract is
// `System`'s; the count around each call only adds and subtracts.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        take(charge(layout.size()));
        // SAFETY: the caller's contract for `alloc`, passed on.
        let pointer = unsafe { System.alloc(layout) };
        if pointer.is_null() {
            give(charge(layout.size()));
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        take(charge(layout.size()));
        // SAFETY: the caller's contract for `alloc_zeroed`, passed on.
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if pointer.is_null() {
            give(charge(layout.size()));
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract for `dealloc`, passed on.
        unsafe { System.dealloc(pointer, layout) };
        give(charge(layout.size()));
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let (old, new) = (charge(layout.size()), charge(new_size));
        if new > old {
            take(new - old);
        }
        // SAFETY: the caller's contract for `realloc`, passed on.
        let moved = unsafe { System.realloc(pointer, layout, new_size) };
        if moved.is_null() {
            // Failed: the old block stands, and so does its charge.
            if new > old {
                give(new - old);
            }
        } else if new < old {
            give(old - new);
        }
        moved
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gat_002_an_allocation_is_charged_what_the_allocator_uses_for_it() {
        assert_eq!(charge(0), 32);
        assert_eq!(charge(1), 32);
        assert_eq!(charge(16), 32);
        assert_eq!(charge(17), 48);
        assert_eq!(charge(1024), 1040);
        assert_eq!(charge(usize::MAX), usize::MAX & !15);
    }

    /// This crate's tests run with [`Counted`] as the global allocator
    /// (`lib.rs`): what is allocated is held until it is dropped.
    #[test]
    fn gat_002_what_is_allocated_is_held_until_it_is_dropped() {
        let before = held();
        let block = vec![1u8; 8 << 20];
        assert!(held() >= before + (8 << 20), "{} after {before}", held());
        drop(block);
        assert!(held() < before + (1 << 20), "{} after {before}", held());
    }
}
