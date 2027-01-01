//! The panic hook (#43): a panic's message is a log line, so it is printed
//! redacted of every secret value the command has loaded, in any of its
//! encodings (CRD-003), and then escaped by the CLI's rule for untrusted
//! text (`escape::line`), on one line: a break in it is written `\n`, before
//! it reaches stderr; a message may hold text a client file put there. The
//! thread's name, the location and the backtrace print as they are.
//! A message that cannot be redacted (a set of secrets stays locked, as when
//! the panic came while it was) is withheld, never printed as it is. Under
//! `--json` logs, the panic is one JSON log line like the others, written
//! here, not through the subscriber, which a panic must not re-enter.

use std::backtrace::{Backtrace, BacktraceStatus};
use std::io::Write as _;
use std::panic::PanicHookInfo;
use std::sync::OnceLock;
use std::thread::ThreadId;

use serde_json::{Map, Value};

/// The thread that installed the hook: `main` (#385).
static MAIN: OnceLock<ThreadId> = OnceLock::new();

/// Installs the hook, for every command. Called on `main`, whose thread it
/// records: a panic there ends the process once its line is written
/// (#385). So no `catch_unwind` may be added on `main`: nothing there may
/// expect to go on after a panic.
pub(crate) fn install() {
    let _ = MAIN.set(std::thread::current().id());
    std::panic::set_hook(Box::new(hook));
}

fn hook(info: &PanicHookInfo<'_>) {
    said(info);
    // A panic on the main thread ends the process here, its line written
    // (#385). Unwinding it would drop tokio's runtime, which waits for its
    // threads: the blocking thread that reads a client's stdin (and, with
    // tokio before 1.55, the workers of a runtime that panicked while it
    // built, "OS can't spawn worker thread"; since 1.55 that is an error of
    // the build, #835). `serve` would hang, its client waiting on a stream
    // that never closes. The exit status is a panic's, 101. A panic on any
    // other thread unwinds as before: tokio catches a task's. `main` is
    // known by the id `install` recorded, not by a thread's name.
    if MAIN.get() == Some(&std::thread::current().id()) {
        // No destructor runs after `exit`: the servers' groups are killed
        // here, their children with them (#385, criterion 4).
        callgate::kill_children();
        let _ = std::io::stderr().flush();
        std::process::exit(101);
    }
}

/// The panic's line, redacted, as the hook writes it.
fn said(info: &PanicHookInfo<'_>) {
    let payload = info.payload();
    let message = payload
        .downcast_ref::<&str>()
        .map(|text| (*text).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned());
    let message = match message {
        Some(message) => callgate::redact_panic_message(&message).unwrap_or_else(|| {
            "(callgate withheld the message: it could not be redacted)".to_owned()
        }),
        None => "Box<dyn Any>".to_owned(),
    };
    let thread = std::thread::current();
    let name = thread.name().unwrap_or("<unnamed>");
    let place = info.location().map(|location| {
        format!(
            "{}:{}:{}",
            location.file(),
            location.line(),
            location.column()
        )
    });
    let backtrace = Backtrace::capture();
    let captured = backtrace.status() == BacktraceStatus::Captured;
    if crate::logs::json_lines() {
        let mut record = Map::new();
        record.insert("level".into(), "error".into());
        record.insert("target".into(), "callgate".into());
        record.insert("message".into(), Value::String(message));
        record.insert("location".into(), place.map_or(Value::Null, Value::String));
        record.insert("thread".into(), name.into());
        if captured {
            record.insert("backtrace".into(), Value::String(backtrace.to_string()));
        }
        let _ = std::io::stderr()
            .lock()
            .write_all(crate::logs::json_line(record).as_bytes());
        return;
    }
    let location = place.map_or_else(String::new, |place| format!(" at {place}"));
    let tail = match backtrace.status() {
        BacktraceStatus::Captured => format!("stack backtrace:\n{backtrace}"),
        _ => "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n"
            .to_owned(),
    };
    // As the default hook writes it; a failed write has nowhere to go.
    let _ = write!(
        std::io::stderr().lock(),
        "{}",
        text_line(name, &location, &message, &tail)
    );
}

/// The text form of a panic's line: the thread's name, where it panicked,
/// the message, already redacted, and the backtrace's note or the
/// backtrace, as the default hook writes them. The message is escaped on
/// one line (`escape::line`): redacted first, then escaped, the order
/// `logs.rs` keeps (DX-001).
fn text_line(name: &str, location: &str, message: &str, tail: &str) -> String {
    let message = crate::escape::line(message);
    format!("\nthread '{name}' panicked{location}:\n{message}\n{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAIL: &str =
        "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n";

    /// DX-001: a panic's message is escaped where the hook prints it, after
    /// its redaction, on one line (the architect's 6563215007): ESC, a C1
    /// CSI, U+202E, U+2028, `\r` and `\n` in it come out escaped, the
    /// line's breaks are the hook's own and no more, and a message already
    /// redacted comes out unchanged.
    #[test]
    fn dx_001_a_panics_message_is_escaped_where_it_is_printed() {
        let message = "server a\u{1b}[31mRED\u{9b}2J\u{202e}z\u{2028}x\ry\nforged line";
        let line = text_line("main", " at src/init.rs:1:1", message, TAIL);
        assert_eq!(
            line.matches('\n').count(),
            4,
            "the hook's own breaks: {line:?}"
        );
        assert!(
            callgate_proto::text::raw_chars(&line).all(|(c, raw)| raw || c == '\n'),
            "{line:?}"
        );
        let redacted = "token [REDACTED:github-token] refused";
        assert!(
            text_line("main", "", redacted, TAIL).contains(&format!(":\n{redacted}\n")),
            "a redacted message changed"
        );
    }
}
