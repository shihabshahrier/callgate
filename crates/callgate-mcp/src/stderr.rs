//! A stdio server's stderr (#103; CRD-003, DX-001). It is not inherited:
//! callgate reads it as it comes, so a chatty server never blocks on a full
//! pipe, and logs each line at `debug` with the server's name:
//! - redacted first ([`LineRedactor`]), then cut at [`MAX_LINE_BYTES`], so a
//!   cut never leaves the start of a secret the redactor would no longer
//!   recognise;
//! - at most [`LINES_PER_SECOND`] lines a second per server; the rest are
//!   counted, and the count is logged once a second.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::MissedTickBehavior;

/// Longest line logged, in bytes (of the redacted line).
pub const MAX_LINE_BYTES: usize = 4096;

/// Most lines a server's stderr logs in a second.
pub const LINES_PER_SECOND: u32 = 100;

/// How much of one line is kept before it is redacted and cut: enough that
/// any secret ending before the cut is whole.
const MAX_READ_BYTES: usize = 64 * 1024;

/// Redacts a line before it is logged, so a secret a server prints never
/// reaches callgate's logs (CRD-003).
pub trait LineRedactor: Send + Sync {
    /// `line` with every secret replaced.
    fn redact_line(&self, line: &str) -> String;

    /// How many bytes at the end of `text` are the start of a secret cut
    /// short, on a character boundary: what is dropped where a redacted
    /// message is cut, so the cut leaves no partial secret (#133). None by
    /// default.
    fn partial_suffix(&self, text: &str) -> usize {
        let _ = text;
        0
    }
}

/// Reads `stderr` to its end, logging it as the module says.
pub(crate) async fn drain(
    server: String,
    mut stderr: impl AsyncRead + Unpin,
    redactor: Option<Arc<dyn LineRedactor>>,
) {
    let mut lines = Lines {
        server,
        redactor,
        line: Vec::new(),
        overlong: false,
        this_second: 0,
        dropped: 0,
    };
    let mut chunk = vec![0u8; 8192];
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            read = stderr.read(&mut chunk) => match read {
                Ok(0) | Err(_) => break,
                Ok(read) => lines.push(&chunk[..read]),
            },
            _ = tick.tick() => lines.second(),
        }
    }
    if !lines.line.is_empty() {
        lines.emit();
    }
    lines.second();
}

/// The state of one server's stderr.
struct Lines {
    server: String,
    redactor: Option<Arc<dyn LineRedactor>>,
    /// The line so far, at most [`MAX_READ_BYTES`].
    line: Vec<u8>,
    /// The line went past [`MAX_READ_BYTES`]; the rest of it is skipped.
    overlong: bool,
    this_second: u32,
    dropped: u64,
}

impl Lines {
    fn push(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            match bytes.iter().position(|b| *b == b'\n') {
                Some(end) => {
                    self.keep(&bytes[..end]);
                    self.emit();
                    bytes = &bytes[end + 1..];
                }
                None => {
                    self.keep(bytes);
                    bytes = &[];
                }
            }
        }
    }

    fn keep(&mut self, bytes: &[u8]) {
        let room = MAX_READ_BYTES.saturating_sub(self.line.len());
        if bytes.len() > room {
            self.overlong = true;
        }
        self.line.extend_from_slice(&bytes[..bytes.len().min(room)]);
    }

    /// Logs the line, unless this second's lines are used up.
    fn emit(&mut self) {
        let line = std::mem::take(&mut self.line);
        self.overlong = false;
        if !tracing::enabled!(tracing::Level::DEBUG) {
            return;
        }
        if self.this_second >= LINES_PER_SECOND {
            self.dropped += 1;
            return;
        }
        self.this_second += 1;
        let text = String::from_utf8_lossy(&line);
        let text = text.strip_suffix('\r').unwrap_or(&text);
        let redacted = match &self.redactor {
            Some(redactor) => redactor.redact_line(text),
            None => text.to_owned(),
        };
        tracing::debug!(server = %self.server, "{}", cut(&redacted, MAX_LINE_BYTES));
    }

    /// A second passed: report what was dropped in it.
    fn second(&mut self) {
        if self.dropped > 0 {
            tracing::debug!(
                server = %self.server,
                dropped_lines = self.dropped,
                "the server wrote more than {LINES_PER_SECOND} stderr lines in a second; the \
                 rest were not logged",
            );
        }
        self.dropped = 0;
        self.this_second = 0;
    }
}

/// `text` cut to at most `max` bytes, at a character boundary.
fn cut(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crd_003_cuts_fall_on_character_boundaries() {
        assert_eq!(cut("abc", 4096), "abc");
        assert_eq!(cut("ééé", 3), "é");
        assert_eq!(cut("ééé", 4), "éé");
    }

    #[test]
    fn crd_003_lines_are_split_and_bounded_as_they_arrive() {
        let mut lines = Lines {
            server: "s".into(),
            redactor: None,
            line: Vec::new(),
            overlong: false,
            this_second: 0,
            dropped: 0,
        };
        lines.push(b"one\ntw");
        assert_eq!(lines.line, b"tw");
        lines.push(b"o\n");
        assert!(lines.line.is_empty());
        lines.push(&vec![b'x'; MAX_READ_BYTES + 10]);
        assert_eq!(lines.line.len(), MAX_READ_BYTES);
        assert!(lines.overlong);
        lines.push(b"\n");
        assert!(lines.line.is_empty() && !lines.overlong);
    }
}
