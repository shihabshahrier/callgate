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
    let stopping = std::thread::spawn(|| {
        if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            runtime.block_on(callgate::stop_all_servers());
        }
    });
    let _ = stopping.join();
}
