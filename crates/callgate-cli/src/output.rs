//! Every write to stdout and stderr goes through here (`out!`, `outln!`,
//! `err!`, `errln!`; DX-001, #155). A stream whose reader has gone away (a
//! `| head` that read what it wanted) ends the command quietly with
//! [`CLOSED_OUTPUT_STATUS`], as a shell reports a process that SIGPIPE
//! ended: no panic, no message. `println!` would panic there, and exit 101.
//!
//! Each write is flushed, so a failed one is seen at once, not lost in a
//! buffer at exit. Commands write their results after their work is done
//! and their servers are stopped, so exiting at a failed write leaves
//! nothing running.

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
    if error.kind() == io::ErrorKind::BrokenPipe {
        std::process::exit(CLOSED_OUTPUT_STATUS);
    }
    if stream == "stdout" {
        let _ = writeln!(io::stderr(), "callgate: cannot write to stdout: {error}");
    }
    std::process::exit(1);
}
