//! What the fuzz targets share (TRU-003, #232). A counting global allocator,
//! so a target can check that a parser allocates no more than its documented
//! bound for one input (ruling 3 on #232), within `-rss_limit_mb=2048`.
//!
//! A target that checks allocation installs it and measures one call:
//!
//! ```ignore
//! #[global_allocator]
//! static ALLOCATOR: callgate_fuzz::Counting = callgate_fuzz::Counting;
//!
//! let (value, peak) = callgate_fuzz::peak_during(|| parse(data));
//! assert!(peak <= bound);
//! ```
//!
//! The fuzzer runs one input at a time on one thread, so the counts are that
//! input's.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Bytes allocated and not yet freed.
static LIVE: AtomicUsize = AtomicUsize::new(0);
/// The most bytes [`LIVE`] reached since the last [`peak_during`] began.
static PEAK: AtomicUsize = AtomicUsize::new(0);

/// The system allocator, counting what is live and its peak.
pub struct Counting;

fn grew(bytes: usize) {
    let live = LIVE.fetch_add(bytes, Ordering::Relaxed) + bytes;
    PEAK.fetch_max(live, Ordering::Relaxed);
}

fn shrank(bytes: usize) {
    // An allocation from before a measurement may be freed during it.
    let mut live = LIVE.load(Ordering::Relaxed);
    loop {
        let next = live.saturating_sub(bytes);
        match LIVE.compare_exchange_weak(live, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => live = actual,
        }
    }
}

// SAFETY: every call goes to `System` unchanged; the counts are bookkeeping.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract for `alloc`, passed on.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            grew(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract for `alloc_zeroed`, passed on.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            grew(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract for `dealloc`, passed on.
        unsafe { System.dealloc(ptr, layout) };
        shrank(layout.size());
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller's contract for `realloc`, passed on.
        let moved = unsafe { System.realloc(ptr, layout, new_size) };
        if !moved.is_null() {
            if new_size >= layout.size() {
                grew(new_size - layout.size());
            } else {
                shrank(layout.size() - new_size);
            }
        }
        moved
    }
}

/// Runs `f`; its value, and the most bytes it held allocated at once beyond
/// what was live when it began. Meaningful only in a target that installs
/// [`Counting`] as its global allocator.
pub fn peak_during<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let value = f();
    let peak = PEAK.load(Ordering::Relaxed).saturating_sub(base);
    (value, peak)
}

/// `future`'s output, which must be ready at once: the in-process schema
/// checks (`callgate_schema::InProcess`, #347) answer without waiting.
pub fn now<F: std::future::Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
    {
        std::task::Poll::Ready(output) => output,
        std::task::Poll::Pending => panic!("an in-process check was not ready at once"),
    }
}

/// Whether an object of `data`, one JSON value, holds a key serde_json keeps
/// for itself: one that starts with `$serde_json::private::` (#588). A serde visitor cannot tell: it is given every real
/// number as a map with that key. So this reads the text: a string with a
/// colon after it is a key.
pub fn holds_private_key(data: &[u8]) -> bool {
    let mut at = 0;
    while let Some(quote) = data[at..].iter().position(|b| *b == b'"') {
        let start = at + quote;
        let mut end = start + 1;
        while data[end] != b'"' {
            end += if data[end] == b'\\' { 2 } else { 1 };
        }
        at = end + 1;
        let next = data[at..].iter().find(|b| !b.is_ascii_whitespace());
        if next == Some(&b':')
            && serde_json::from_slice::<String>(&data[start..at])
                .is_ok_and(|key| key.starts_with("$serde_json::private::"))
        {
            return true;
        }
    }
    false
}
