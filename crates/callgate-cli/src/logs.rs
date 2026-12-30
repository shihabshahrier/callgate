//! `callgate serve`'s logs (#103; DX-001, CRD-003): one `tracing` subscriber,
//! writing to stderr only, so stdout stays the protocol's.
//!
//! - The level is `--log-level` (default `info`; `--quiet` means `error`),
//!   and `CALLGATE_LOG`, in `EnvFilter` syntax, overrides it.
//! - Other crates log at most `warn`, whatever the level: their `info`,
//!   `debug` and `trace` lines can carry message bodies (rmcp logs requests,
//!   results and notifications), and no level may log argument values,
//!   results or tool descriptions (data.md, "Telemetry").
//! - `--json` writes one JSON object per line, with `ts`, `level`, `target`
//!   and `message` at the top and the event's fields beside them; it is
//!   never colored. Otherwise lines are text, colored per `--color`.
//!   On a JSON line every value is redacted by the rule of all the JSON
//!   callgate shows (`Redactor::redact_json`): a number that holds a secret
//!   is the string of the secret's marker, so the line is still JSON. A list
//!   or an object that a field prints stays one when only a number's value
//!   shows the secret; with the secret in one of its numbers as written, it
//!   is kept as one string with the marker in it (#774).
//! - A secret that only the whole line holds, and no one value of it, is
//!   redacted all the same, last, with its marker where it stood. A `--json`
//!   line may then not parse: the secret comes before the line's shape
//!   (#774).
//! - Every message and field is redacted, with every secret value `serve`
//!   has loaded, before it is escaped or serialized, so an escape cannot
//!   hide a secret from the redactor (#187); and every line is redacted
//!   again before it is written. A line that cannot be written (stderr
//!   closed) is dropped, and `serve` keeps serving.
//! - Control characters in messages and fields (a server's stderr line, a
//!   name a model sent) are escaped, in text and JSON alike, so a line
//!   cannot rewrite the terminal or forge another line's start (C0, DEL and
//!   C1; a tab stays).

use std::fmt;
use std::io::{self, Write as _};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use callgate::serve::Redaction;
use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::{Event, Subscriber};
use tracing_subscriber::Layer as _;
use tracing_subscriber::field::MakeExt as _;
use tracing_subscriber::filter::{EnvFilter, Targets};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields, MakeWriter};
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt as _;

/// The variable whose `EnvFilter` directives override `--log-level`.
pub const LOG_ENV: &str = "CALLGATE_LOG";

/// The levels `--log-level` takes, least verbose first.
pub const LEVELS: [&str; 5] = ["error", "warn", "info", "debug", "trace"];

/// How `serve` logs.
#[derive(Debug, Clone)]
pub struct Settings {
    /// `--log-level`, or `error` for `--quiet`, or `info`.
    pub level: String,
    /// `--json`.
    pub json: bool,
    /// Color, per `--color` (never with `--json`).
    pub color: bool,
}

/// Whether the logs are JSON lines (`--json`), so the panic hook writes a
/// panic as one too (#43).
static JSON_LINES: AtomicBool = AtomicBool::new(false);

/// Whether the logs installed are JSON lines.
pub(crate) fn json_lines() -> bool {
    JSON_LINES.load(Ordering::Relaxed)
}

/// `record`, with `ts` first, as one `--json` log line (its `\n` included),
/// escaped as every log line is.
pub(crate) fn json_line(mut record: Map<String, Value>) -> String {
    let mut line = Map::new();
    line.insert("ts".into(), Value::String(timestamp(SystemTime::now())));
    line.append(&mut record);
    format!(
        "{}\n",
        crate::escape::json(&Value::Object(line).to_string())
    )
}

/// Installs the subscriber. Returns a warning to print when `CALLGATE_LOG`
/// holds directives that do not parse (the level is used instead).
pub fn install(settings: &Settings, redaction: Redaction) -> Option<String> {
    let mut warning = None;
    let filter = match std::env::var(LOG_ENV) {
        Ok(directives) if !directives.trim().is_empty() => match EnvFilter::try_new(&directives) {
            Ok(filter) => filter,
            Err(error) => {
                warning = Some(format!(
                    "{LOG_ENV} is not a valid filter ({error}); logging at `{}`",
                    settings.level
                ));
                EnvFilter::new(&settings.level)
            }
        },
        _ => EnvFilter::new(&settings.level),
    };
    // callgate's own crates log at any level; the others at most `warn`.
    let ceiling = Targets::new()
        .with_target("callgate", LevelFilter::TRACE)
        .with_default(LevelFilter::WARN);
    let fields_redaction = redaction.clone();
    let writer = Redacting { redaction };
    JSON_LINES.store(settings.json, Ordering::Relaxed);
    let layer = if settings.json {
        tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .with_ansi(false)
            .event_format(Json {
                redaction: fields_redaction,
            })
            .with_filter(filter)
            .with_filter(ceiling)
            .boxed()
    } else {
        // Each field's text, redacted, then escaped; the message without
        // its name.
        let fields = tracing_subscriber::fmt::format::debug_fn(move |writer, field, value| {
            let text = escape_controls(&fields_redaction.redact(&format!("{value:?}")));
            if field.name() == "message" {
                write!(writer, "{text}")
            } else {
                write!(writer, "{field}={text}")
            }
        })
        .delimited(" ");
        tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .with_ansi(settings.color)
            .fmt_fields(fields)
            .with_filter(filter)
            .with_filter(ceiling)
            .boxed()
    };
    // Only `serve` installs one, once; a second install would fail quietly.
    let _ = tracing_subscriber::registry().with(layer).try_init();
    warning
}

/// Makes a [`Line`] per event.
#[derive(Clone)]
struct Redacting {
    redaction: Redaction,
}

impl<'a> MakeWriter<'a> for Redacting {
    type Writer = Line;

    fn make_writer(&'a self) -> Line {
        Line {
            text: Vec::new(),
            redaction: self.redaction.clone(),
        }
    }
}

/// One event's text: kept until the event is formatted, then redacted and
/// written to stderr in one write.
struct Line {
    text: Vec<u8>,
    redaction: Redaction,
}

impl io::Write for Line {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.text.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        if self.text.is_empty() {
            return;
        }
        let text = String::from_utf8_lossy(&self.text);
        let redacted = self.redaction.redact(&text);
        // A line that cannot be written is dropped, not retried.
        let _ = io::stderr().lock().write_all(redacted.as_bytes());
    }
}

/// `--json` lines: `{"ts", "level", "target", "message", <fields>…}`, each
/// value redacted before it is serialized.
struct Json {
    redaction: Redaction,
}

/// Keys a record sets itself; an event field with one of these names goes
/// under `fields`.
const RESERVED: [&str; 5] = ["ts", "level", "target", "message", "fields"];

impl<S, N> FormatEvent<S, N> for Json
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let mut fields = Fields::new(&self.redaction);
        event.record(&mut fields);
        let metadata = event.metadata();
        let mut record = Map::new();
        record.insert("ts".into(), Value::String(timestamp(SystemTime::now())));
        record.insert(
            "level".into(),
            Value::String(metadata.level().as_str().to_ascii_lowercase()),
        );
        record.insert("target".into(), Value::String(metadata.target().to_owned()));
        record.insert(
            "message".into(),
            Value::String(fields.message.unwrap_or_default()),
        );
        let mut nested = Map::new();
        for (key, value) in fields.fields {
            if RESERVED.contains(&key.as_str()) {
                nested.insert(key, value);
            } else {
                record.insert(key, value);
            }
        }
        if !nested.is_empty() {
            record.insert("fields".into(), Value::Object(nested));
        }
        // serde_json escapes C0 controls itself, but not DEL, C1 or the
        // invisible characters.
        writeln!(
            writer,
            "{}",
            crate::escape::json(&Value::Object(record).to_string())
        )
    }
}

/// Whether `c` is a control character a log line escapes: C0 but tab, DEL,
/// and C1.
fn escaped(c: char) -> bool {
    c.is_control() && c != '\t'
}

/// `text` with every control character but tab written as an escape
/// (`\r`, `\n`, `\u{1b}`).
fn escape_controls(text: &str) -> String {
    if !text.chars().any(escaped) {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if escaped(c) => out.push_str(&format!("\\u{{{:x}}}", u32::from(c))),
            c => out.push(c),
        }
    }
    out
}

/// An event's message and fields, as JSON, each text redacted as it is
/// recorded.
struct Fields<'r> {
    redaction: &'r Redaction,
    message: Option<String>,
    fields: Vec<(String, Value)>,
}

impl<'r> Fields<'r> {
    fn new(redaction: &'r Redaction) -> Self {
        Self {
            redaction,
            message: None,
            fields: Vec::new(),
        }
    }

    /// Keeps `value`, whatever its kind, redacted by the rule of all the
    /// JSON callgate shows: a number that holds a secret, on its own or in
    /// an array or object, and a string that is wholly such a number, is the
    /// string of the secret's marker (#774). An array or object is one here
    /// only if `record_debug` could still read it as JSON: with the secret
    /// in one of its numbers as written, it comes as one string that holds
    /// the marker.
    fn put(&mut self, field: &Field, value: &Value) {
        let value = self.redaction.redact_json(value);
        if field.name() == "message" {
            self.message = Some(match value {
                Value::String(text) => text,
                other => other.to_string(),
            });
        } else {
            self.fields.push((field.name().to_owned(), value));
        }
    }
}

impl Visit for Fields<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.put(field, &Value::from(value));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.put(field, &Value::from(value));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.put(field, &Value::from(value));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.put(field, &Value::Bool(value));
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        let number = serde_json::Number::from_f64(value).map_or(Value::Null, Value::Number);
        self.put(field, &number);
    }

    /// A value given with `?` or `%`. One that prints as a JSON array or
    /// object (a list of rule ids) is kept as JSON, unless it holds
    /// a key serde_json keeps for itself: that can log another value than it
    /// prints (#588). The text is redacted before it is read as JSON: a
    /// secret that is JSON itself would not be found once read.
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let text = self.redaction.redact(&format!("{value:?}"));
        let json = ((text.starts_with('[') || text.starts_with('{'))
            && callgate_proto::private_key::private_key(text.as_bytes()).is_none())
        .then(|| serde_json::from_str::<Value>(&text).ok())
        .flatten();
        self.put(field, &json.unwrap_or(Value::String(text)));
    }
}

/// `at` as RFC 3339 in UTC, to the millisecond.
fn timestamp(at: SystemTime) -> String {
    let since = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = since.as_secs();
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rest = secs % 86_400;
    let (year, month, day) = civil(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60,
        since.subsec_millis()
    )
}

/// The calendar date `days` after 1970-01-01 (Howard Hinnant's
/// `civil_from_days`).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let month = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn dx_001_control_characters_are_escaped() {
        assert_eq!(escape_controls("a\tb"), "a\tb");
        assert_eq!(escape_controls("a\r\nb"), "a\\r\\nb");
        assert_eq!(
            escape_controls("\u{1b}[2J\u{7f}\u{9b}"),
            "\\u{1b}[2J\\u{7f}\\u{9b}"
        );
        let json = crate::escape::json("{\"m\":\"x\u{7f}\u{85}\"}");
        assert_eq!(json, "{\"m\":\"x\\u007f\\u0085\"}");
        let parsed: Value = serde_json::from_str(&json).expect("still JSON");
        assert_eq!(parsed["m"], "x\u{7f}\u{85}");
    }

    #[test]
    fn dx_001_timestamps_are_rfc_3339_utc() {
        assert_eq!(timestamp(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        let at = UNIX_EPOCH + Duration::from_millis(1_793_606_400_123);
        assert_eq!(timestamp(at), "2026-11-02T08:00:00.123Z");
        let leap = UNIX_EPOCH + Duration::from_secs(951_782_400);
        assert_eq!(timestamp(leap), "2000-02-29T00:00:00.000Z");
    }

    /// #588: a value that prints as JSON is logged as JSON, but one with
    /// serde_json's own key for a number stays the text it printed as:
    /// read, it would be logged as another value.
    #[test]
    fn dx_001_a_logged_value_with_the_number_key_stays_text() {
        use std::collections::BTreeMap;
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::Layer;

        #[derive(Clone, Default)]
        struct Seen(Arc<Mutex<Vec<(String, Value)>>>);
        impl<S: Subscriber> Layer<S> for Seen {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                let redaction = Redaction::default();
                let mut fields = Fields::new(&redaction);
                event.record(&mut fields);
                self.0.lock().expect("seen").extend(fields.fields);
            }
        }

        const KEY: &str = "$serde_json::private::Number";
        let seen = Seen::default();
        let subscriber = tracing_subscriber::registry().with(seen.clone());
        let number = BTreeMap::from([(KEY, "12")]);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(number = ?number, nested = ?[&number], rules = ?["a", KEY]);
        });
        let printed = format!("{number:?}");
        assert_eq!(
            *seen.0.lock().expect("seen"),
            [
                ("number".to_owned(), Value::String(printed.clone())),
                ("nested".to_owned(), Value::String(format!("[{printed}]"))),
                ("rules".to_owned(), serde_json::json!(["a", KEY])),
            ]
        );
    }
}
