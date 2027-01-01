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
//!
//! What holds for that exit (#853):
//! - **No lock on a stream is held by it.** The failed write lets go of its
//!   stream first: a server's stop writes log lines, and waits for the lock.
//! - **It is decided once,** by the first write that fails ([`ENDING`]). From
//!   then on `out!` and `err!` write nothing to either stream. The log still
//!   writes to stderr when stderr is not the stream that failed
//!   ([`log_may_write`]): it is the account of how the servers ended. A log
//!   line that cannot be written is dropped. No write starts a second exit,
//!   none waits for the exit, and the exit waits for none.
//! - **It has a bound:** the process ends within 6 s of the failed write,
//!   whatever the stop does. In order: the servers' stop, at most 5 s
//!   ([`STOP_WITHIN`]); the wait for the spawns under way, at most 250 ms, and
//!   the kill of what is still registered, at most 500 ms on macOS and at once
//!   elsewhere (`callgate::kill_children`); the line that says the error, at
//!   most 250 ms ([`SAY_WITHIN`]). Then `exit`.

use std::fmt;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

/// The exit status of a command whose stdout or stderr closed: 128 and
/// SIGPIPE's number.
pub(crate) const CLOSED_OUTPUT_STATUS: i32 = 141;

/// How long the servers' stop may take once a write has failed (#853). An
/// ordinary stop fits: a grace of 2 s after SIGTERM, and at most another 2 s
/// after SIGKILL.
const STOP_WITHIN: Duration = Duration::from_secs(5);

/// How long the line that says why stdout could not be written may take: a
/// thread may hold stderr, blocked in a write to a reader that reads no more.
const SAY_WITHIN: Duration = Duration::from_millis(250);

/// Whether a write has failed, and the process is ending for it: set once.
static ENDING: ExitOnce = ExitOnce::new();

/// The exit of a failed write, entered once (#853, rule 2 of the architect's
/// rule): whether this caller is the one that exits.
pub(crate) struct ExitOnce(AtomicBool);

impl ExitOnce {
    /// Not entered yet.
    pub(crate) const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    /// True for the first caller only, from any thread; false for every
    /// later one, which does not wait for the exit.
    pub(crate) fn enter(&self) -> bool {
        !self.0.swap(true, Ordering::SeqCst)
    }

    /// Whether it has been entered.
    fn entered(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// Whether the process is ending because a write to stdout or stderr failed:
/// `out!` and `err!` write nothing more to either.
fn ending() -> bool {
    ENDING.entered()
}

/// Whether a write to stderr has failed: set before the exit is entered.
static STDERR_FAILED: AtomicBool = AtomicBool::new(false);

/// Whether the log may write to stderr: until a write to it has failed, also
/// while the process is ending for a failed write to stdout.
pub(crate) fn log_may_write() -> bool {
    !STDERR_FAILED.load(Ordering::SeqCst)
}

/// A write to `stream` failed: whether this caller is the one that exits.
fn enter_exit(stream: &str) -> bool {
    if stream == "stderr" {
        STDERR_FAILED.store(true, Ordering::SeqCst);
    }
    ENDING.enter()
}

/// Waits for the process to end, if it is ending for a failed write: for
/// `main`, whose return would end it at once with another status, and with
/// its servers running.
pub(crate) fn wait_if_ending() {
    while ending() {
        std::thread::park();
    }
}

/// Writes `args` to stdout.
pub(crate) fn stdout(args: fmt::Arguments<'_>) {
    write("stdout", || io::stdout().lock(), args);
}

/// Writes `args` to stderr.
pub(crate) fn stderr(args: fmt::Arguments<'_>) {
    write("stderr", || io::stderr().lock(), args);
}

/// Writes `args` to `stream`, which `lock` takes, unless the process is
/// ending: read under the lock, which the write that failed may have held
/// until now. The lock is let go before a failure is handled.
fn write<W: Write>(stream: &str, lock: impl FnOnce() -> W, args: fmt::Arguments<'_>) {
    let written = {
        let mut out = lock();
        if ending() {
            return;
        }
        out.write_fmt(args).and_then(|()| out.flush())
    };
    if let Err(error) = written {
        failed(stream, error);
    }
}

/// A write to `stream` failed: a closed stream ends the command quietly;
/// another error (a full disk, say) is said on stderr, if it can be, and
/// fails the command. Returns only when another write failed first, whose
/// exit is under way.
fn failed(stream: &str, error: io::Error) {
    if !enter_exit(stream) {
        return;
    }
    // #853 (test-hooks builds only): the record has the failed write that
    // exits; in a write race it waits here for another.
    callgate::test_failed_write(stream);
    // #853 (test-hooks builds only): the record has where the stop begins.
    callgate::test_exit_record("stop servers");
    // Every server's process group still registered, and waited for. On a
    // thread with a runtime of its own, since the write that failed may be
    // on a runtime's thread.
    within(STOP_WITHIN, || {
        if let Ok(runtime) = crate::runtime::current_thread() {
            runtime.block_on(callgate::stop_all_servers());
        }
    });
    // No destructor runs after `exit`: the children `serve` keeps
    // registered (its workers, schema workers and type checkers) are killed
    // first, as on the panic exit (#385; point 2 of the architect's read of
    // #610), and so is a server the stop did not end.
    callgate::kill_children();
    if error.kind() == io::ErrorKind::BrokenPipe {
        std::process::exit(CLOSED_OUTPUT_STATUS);
    }
    if stream == "stdout" {
        within(SAY_WITHIN, move || {
            let _ = writeln!(io::stderr(), "callgate: cannot write to stdout: {error}");
        });
    }
    std::process::exit(1);
}

/// Runs `step` on a thread of its own and waits for it, at most `limit`. A
/// step that cannot have a thread is not run.
fn within(limit: Duration, step: impl FnOnce() + Send + 'static) {
    let (done, ended) = mpsc::channel::<()>();
    let started = std::thread::Builder::new().spawn(move || {
        // Dropped when the step ends, however it ends.
        let _done = done;
        step();
    });
    if started.is_ok() {
        let _ = ended.recv_timeout(limit);
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dx_001_853_the_log_writes_until_stderr_itself_has_failed() {
        // Rule 2 of #853 as narrowed (8288807103): a failed stdout ends
        // `out!` and `err!` and not the log; a failed stderr ends the log
        // too, also when its write is not the one that exits. nextest gives
        // each test a process of its own, so the exit entered here is
        // entered for no other.
        assert!(!ending() && log_may_write());
        assert!(enter_exit("stdout"), "the first failed write exits");
        let mut said = Vec::new();
        write("stderr", || &mut said, format_args!("a later line"));
        assert!(said.is_empty(), "`err!` went on after stdout failed");
        assert!(log_may_write(), "the log was held back by stdout");
        assert!(!enter_exit("stderr"), "a second exit");
        assert!(!log_may_write(), "the log went on after stderr failed");
    }

    #[test]
    fn dx_001_853_a_step_of_the_exit_is_waited_for_within_its_limit_only() {
        // Rule 3 of #853: a stop that never ends holds the exit to its
        // limit, and one that ends is waited for no longer than it takes.
        let (_never, held) = mpsc::channel::<()>();
        let limit = Duration::from_millis(100);
        let began = std::time::Instant::now();
        within(limit, move || {
            let _ = held.recv_timeout(Duration::from_secs(20));
        });
        let took = began.elapsed();
        assert!(took >= limit, "the step was given up after {took:?}");
        assert!(took < Duration::from_secs(10), "no limit held: {took:?}");
        let began = std::time::Instant::now();
        let (ran, seen) = mpsc::channel();
        within(Duration::from_secs(20), move || {
            let _ = ran.send(());
        });
        assert!(seen.try_recv().is_ok(), "the step was not waited for");
        let took = began.elapsed();
        assert!(took < Duration::from_secs(10), "waited past the step's end");
    }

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

    #[test]
    fn dx_001_853_a_write_that_waited_for_its_stream_writes_nothing_once_the_exit_began() {
        // Rule 2 of #853: the exit may begin while a write waits for its
        // stream, so whether it has is read once the stream is taken.
        // nextest gives each test a process of its own.
        let mut said = Vec::new();
        write(
            "stderr",
            || {
                assert!(enter_exit("stdout"), "the exit had begun before");
                &mut said
            },
            format_args!("a line that waited"),
        );
        assert!(said.is_empty(), "a write went on after the exit began");
    }
}
