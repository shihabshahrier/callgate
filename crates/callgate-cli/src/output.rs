//! Every write to stdout and stderr goes through here (`out!`, `outln!`,
//! `err!`, `errln!`; DX-001, #155). A stream whose reader has gone away (a
//! `| head` that read what it wanted) ends the command quietly with
//! [`CLOSED_OUTPUT_STATUS`], as a shell reports a process that SIGPIPE
//! ended: no panic, no message. `println!` would panic there, and exit 101.
//!
//! Each write is flushed, so a failed one is seen at once, not lost in a
//! buffer at exit. Before it exits, a failed write stops every server
//! still running, as a signal does (#138; the architect's ruling on #155):
//! commands write their results after their servers stopped, so there is
//! usually none.

use std::fmt;
use std::io::{self, Write};

/// The exit status of a command whose stdout or stderr closed: 128 and
/// SIGPIPE's number.
pub(crate) const CLOSED_OUTPUT_STATUS: i32 = 141;

/// Writes `args` to stdout.
pub(crate) fn stdout(args: fmt::Arguments<'_>) {
    let mut out = io::stdout().lock();
    if let Err(error) = out.write_fmt(args).and_then(|()| out.flush()) {
        failed("stdout", &error);
    }
}

/// Writes `args` to stderr.
pub(crate) fn stderr(args: fmt::Arguments<'_>) {
    let mut out = io::stderr().lock();
    if let Err(error) = out.write_fmt(args).and_then(|()| out.flush()) {
        failed("stderr", &error);
    }
}

/// A write to `stream` failed: a closed stream ends the command quietly;
/// another error (a full disk, say) is said on stderr, if it can be, and
/// fails the command.
fn failed(stream: &str, error: &io::Error) -> ! {
    // #853 (test-hooks builds only): the record has each failed write that
    // enters the exit; in a write race the first entrant waits for another.
    callgate::test_failed_write(stream);
    stop_servers();
    // No destructor runs after `exit`: the children `serve` keeps
    // registered (its workers, schema workers and type checkers) are killed
    // first, as on the panic exit (#385; point 2 of the architect's read of
    // #610).
    callgate::kill_children();
    if error.kind() == io::ErrorKind::BrokenPipe {
        std::process::exit(CLOSED_OUTPUT_STATUS);
    }
    if stream == "stdout" {
        let _ = writeln!(io::stderr(), "callgate: cannot write to stdout: {error}");
    }
    std::process::exit(1);
}

/// Ends every server's process group still registered, and waits for it
/// (`callgate::stop_all_servers`). On a thread of its own with a runtime
/// of its own, since the write that failed may be on a runtime's thread.
fn stop_servers() {
    // #853 (test-hooks builds only): the record has where the stop begins.
    callgate::test_exit_record("stop servers");
    let stopping = std::thread::spawn(|| {
        if let Ok(runtime) = crate::runtime::current_thread() {
            runtime.block_on(callgate::stop_all_servers());
        }
    });
    let _ = stopping.join();
}

/// The test hook of #853 ([`callgate::test_write_race`]): one thread per
/// stream in `streams` writes a line to it, all at the same moment, and
/// records that its write returned. Nothing when `streams` is empty.
pub(crate) fn race(streams: Vec<String>) {
    if streams.is_empty() {
        return;
    }
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(streams.len()));
    for (n, stream) in streams.into_iter().enumerate() {
        let barrier = barrier.clone();
        let _ = std::thread::Builder::new()
            .name(format!("write-race-{n}"))
            .spawn(move || {
                barrier.wait();
                if stream == "stdout" {
                    stdout(format_args!("callgate: write race {n}\n"));
                } else {
                    stderr(format_args!("callgate: write race {n}\n"));
                }
                callgate::test_exit_record(&format!("write returned {stream} {n}"));
            });
    }
}

/// The exit of a failed write, entered once (#853, rule 2 of the
/// architect's rule): whether this caller is the one that exits. Stubs for
/// the rows; the fix uses it in [`failed`].
#[allow(dead_code)]
pub(crate) struct ExitOnce(std::sync::atomic::AtomicBool);

#[allow(dead_code)]
impl ExitOnce {
    /// Not entered yet.
    pub(crate) const fn new() -> Self {
        Self(std::sync::atomic::AtomicBool::new(false))
    }

    /// True for the first caller only, from any thread; false for every
    /// later one, which does not wait for the exit.
    pub(crate) fn enter(&self) -> bool {
        todo!("#853: the exit is entered once")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dx_001_853_the_exit_is_entered_once() {
        // Row e of #853: of callers at the same moment, from threads of
        // their own, one enters the exit; every later call does not.
        for _ in 0..200 {
            let once = std::sync::Arc::new(ExitOnce::new());
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
            let callers: Vec<_> = (0..8)
                .map(|_| {
                    let once = once.clone();
                    let barrier = barrier.clone();
                    std::thread::spawn(move || {
                        barrier.wait();
                        once.enter()
                    })
                })
                .collect();
            let entered = callers
                .into_iter()
                .map(|caller| caller.join().expect("a caller"))
                .filter(|entered| *entered)
                .count();
            assert_eq!(
                entered, 1,
                "callers at the same moment that entered the exit"
            );
            assert!(!once.enter(), "a later call entered the exit");
        }
    }
}
