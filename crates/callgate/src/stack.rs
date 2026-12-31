//! The stack of a request's worker thread (#783).
//!
//! A run resumed inside a request (the identical script joining its run, a
//! replay, a plan's retry) is polled to its end on that request's worker
//! thread, and so is a server's start under a call. In a debug build a poll
//! frame holds each future it makes, a copy for each move, for every poll
//! of every state; and a future holds the futures it awaits. Down a chain of
//! a dozen async functions this came near 2 MiB (#783). The large futures
//! on that chain are boxed with [`boxed`], so a frame holds a pointer to the
//! future it awaits, never the future.

use std::future::Future;
use std::pin::Pin;

/// The future `make` returns, on the heap. It is made here, in a frame of
/// its own that is gone before the future is first polled: a caller that
/// wrote `Box::pin(f())` would hold `f()`'s future in its own frame, which
/// every poll of the caller takes, in a debug build.
#[inline(never)]
pub(crate) fn boxed<F: Future>(make: impl FnOnce() -> F) -> Pin<Box<F>> {
    Box::pin(make())
}
