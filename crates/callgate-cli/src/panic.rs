//! The panic hook (#43): a panic's message is a log line, so it is printed
//! redacted of every secret value the command has loaded, in any of its
//! encodings (CRD-003), before it reaches stderr. The location prints as is.
//! A message that cannot be redacted (a set of secrets stays locked, as when
//! the panic came while it was) is withheld, never printed as it is.

use std::backtrace::{Backtrace, BacktraceStatus};
use std::io::Write as _;
use std::panic::PanicHookInfo;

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
    let location = info.location().map_or_else(String::new, |location| {
        format!(
            " at {}:{}:{}",
            location.file(),
            location.line(),
            location.column()
        )
    });
    let backtrace = Backtrace::capture();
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
