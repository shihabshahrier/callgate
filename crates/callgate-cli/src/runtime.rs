//! The tokio runtime of a command, whose drop is a bounded stop (#682).
//!
//! Dropping a `tokio::runtime::Runtime` waits for its worker and blocking
//! threads with no limit, so a command that had printed its answer could
//! stay for good behind one thread that did not end. Every command makes its
//! runtime here, and no other place in this crate makes one (a test reads
//! the source for that): however a command ends, it does not wait there.
//!
//! So a command awaits what must finish (its servers' stop, a write to the
//! journal) before its runtime is dropped, with a bound of its own.

use std::io;
use std::ops::Deref;

/// A runtime that stops in the background when it is dropped.
#[derive(Debug)]
pub(crate) struct Runtime(Option<tokio::runtime::Runtime>);

impl Runtime {
    /// Stops it now: its tasks are dropped, and its threads are not waited
    /// for. Its drop does the same.
    pub(crate) fn shutdown_background(self) {
        drop(self);
    }
}

impl Deref for Runtime {
    type Target = tokio::runtime::Runtime;

    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("a runtime until it is dropped")
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

/// A runtime with a worker thread for each core.
pub(crate) fn multi_thread() -> io::Result<Runtime> {
    build(tokio::runtime::Builder::new_multi_thread().enable_all())
}

/// A runtime with `threads` worker threads.
pub(crate) fn multi_thread_of(threads: usize) -> io::Result<Runtime> {
    build(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(threads)
            .enable_all(),
    )
}

/// A runtime on the thread that blocks on it.
pub(crate) fn current_thread() -> io::Result<Runtime> {
    build(tokio::runtime::Builder::new_current_thread().enable_all())
}

/// A runtime on the thread that blocks on it, with no timer and no I/O
/// driver: for work that awaits neither, such as the gate's `check`, which
/// must not. Awaiting one there panics.
pub(crate) fn current_thread_without_drivers() -> io::Result<Runtime> {
    build(&mut tokio::runtime::Builder::new_current_thread())
}

/// The least stack of each thread a command's runtime starts, its workers
/// and its blocking threads (#783): set here, not left to std's default,
/// which `RUST_MIN_STACK` can lower. A run resumed inside a request is
/// polled whole on that request's worker thread, and a call of it can start
/// its server from there: `serve`'s deepest path. The rule is that the
/// deepest known path uses at most half of this in a debug build; the rows
/// of `tests/it/worker_stack.rs` run it at half. An overflow aborts the
/// process. The stack is address space each thread reserves when it
/// starts: only the pages it touches take memory.
const WORKER_STACK: usize = 2 * 1024 * 1024;

/// The stack of each of the runtime's threads: `RUST_MIN_STACK` when it
/// is larger than [`WORKER_STACK`], so it raises the stack as it does
/// std's, and never lowers it; read as std reads it, a number of bytes.
fn worker_stack(rust_min_stack: Option<&std::ffi::OsStr>) -> usize {
    rust_min_stack
        .and_then(|value| value.to_str()?.parse::<usize>().ok())
        .map_or(WORKER_STACK, |raised| raised.max(WORKER_STACK))
}

fn build(builder: &mut tokio::runtime::Builder) -> io::Result<Runtime> {
    // The test hook `CALLGATE_TEST_WORKER_STACK` (test-hooks builds): each
    // of the runtime's threads on a stack of that size, whatever
    // `RUST_MIN_STACK` says.
    let stack = callgate::lifetime::test_worker_stack()
        .unwrap_or_else(|| worker_stack(std::env::var_os("RUST_MIN_STACK").as_deref()));
    builder.thread_stack_size(stack);
    let runtime = builder.build()?;
    // The test hook `CALLGATE_TEST_HOLD_RUNTIME` (test-hooks builds).
    callgate::lifetime::test_hold_runtime(runtime.handle());
    Ok(Runtime(Some(runtime)))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::time::Duration;

    use super::{WORKER_STACK, worker_stack};

    #[test]
    fn app_006_783_rust_min_stack_raises_the_worker_stack_and_never_lowers_it() {
        let raised = 64 * 1024 * 1024;
        assert_eq!(worker_stack(None), WORKER_STACK);
        assert_eq!(worker_stack(Some(OsStr::new(&raised.to_string()))), raised);
        assert_eq!(worker_stack(Some(OsStr::new("65536"))), WORKER_STACK);
        // What std does not read as a number of bytes, it ignores.
        for unread in ["", "2M", "-1", " 4194304", "99999999999999999999999"] {
            assert_eq!(
                worker_stack(Some(OsStr::new(unread))),
                WORKER_STACK,
                "{unread:?}"
            );
        }
    }

    /// `policy test` and `policy explain` decide on this runtime: a gate's
    /// `check` that came to await a timer or a socket would fail there.
    #[test]
    fn dx_001_682_the_runtime_without_drivers_runs_no_timer_and_no_socket() {
        let timer = || async { tokio::time::sleep(Duration::from_millis(1)).await };
        let socket = || async {
            let _ = tokio::net::TcpListener::bind("127.0.0.1:0").await;
        };
        let plain = super::current_thread_without_drivers().expect("a runtime");
        assert_eq!(plain.block_on(async { 7 }), 7);
        assert!(catch_unwind(AssertUnwindSafe(|| plain.block_on(timer()))).is_err());
        assert!(catch_unwind(AssertUnwindSafe(|| plain.block_on(socket()))).is_err());
        // The same two run where there are drivers.
        let driven = super::current_thread().expect("a runtime");
        driven.block_on(timer());
        driven.block_on(socket());
    }
}
