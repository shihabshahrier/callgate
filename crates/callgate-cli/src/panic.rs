//! The panic hook (#43): a panic's message is a log line, so it is printed
//! redacted of every secret value the command has loaded, in any of its
//! encodings (CRD-003), before it reaches stderr. The location prints as is.
//! A message that cannot be redacted (a set of secrets stays locked, as when
//! the panic came while it was) is withheld, never printed as it is. Under
//! `--json` logs, the panic is one JSON log line like the others, written
//! here, not through the subscriber, which a panic must not re-enter.

use std::backtrace::{Backtrace, BacktraceStatus};
use std::io::Write as _;
use std::panic::PanicHookInfo;

use serde_json::{Map, Value};

/// Installs the hook, for every command.
pub(crate) fn install() {
    std::panic::set_hook(Box::new(hook));
}

fn hook(info: &PanicHookInfo<'_>) {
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
        "\nthread '{name}' panicked{location}:\n{message}\n{tail}"
    );
}
