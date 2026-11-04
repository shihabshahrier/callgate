//! What a stdio server writes, seen line by line under rmcp (#162).
//!
//! rmcp's stdio transport drops a line (one JSON-RPC message) longer than
//! [`MAX_MESSAGE_BYTES`] and keeps the connection open, so the request it
//! answered would wait for its timeout. [`Lines`] sees every byte before
//! rmcp does: it counts each line and scans it, as it streams and in fixed
//! memory, for the top-level `id` of an answer. An answer over the bound is
//! recorded in [`Oversized`] by its id, where the request waiting for it
//! finds it.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, ready};

use rmcp::model::RequestId;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::Notify;

use crate::listing::MAX_MESSAGE_BYTES;

/// Most ids of oversized answers kept for requests still to look for them.
const KEPT: usize = 64;

/// The ids of answers over the bound, on one connection.
#[derive(Debug, Default)]
pub(crate) struct Oversized {
    ids: Mutex<VecDeque<RequestId>>,
    seen: Notify,
}

impl Oversized {
    fn record(&self, id: RequestId) {
        {
            let mut ids = self.ids.lock().unwrap_or_else(|p| p.into_inner());
            if ids.len() == KEPT {
                ids.pop_front();
            }
            ids.push_back(id);
        }
        self.seen.notify_waiters();
    }

    /// Takes `id` out, when its answer was over the bound.
    fn take(&self, id: &RequestId) -> bool {
        let mut ids = self.ids.lock().unwrap_or_else(|p| p.into_inner());
        match ids.iter().position(|seen| seen == id) {
            Some(at) => {
                ids.remove(at);
                true
            }
            None => false,
        }
    }

    /// Returns once the answer to request `id` is seen over the bound; never
    /// for an answer within it.
    pub(crate) async fn answered(&self, id: &RequestId) {
        loop {
            let notified = self.seen.notified();
            tokio::pin!(notified);
            // Registered before the check, so a record in between wakes it.
            notified.as_mut().enable();
            if self.take(id) {
                return;
            }
            notified.await;
        }
    }
}

/// A stdio server's stdout, as rmcp reads it, with each line counted and
/// scanned (see the module docs).
pub(crate) struct Lines<R> {
    inner: R,
    scan: Scan,
    oversized: std::sync::Arc<Oversized>,
}

impl<R> Lines<R> {
    pub(crate) fn new(inner: R, oversized: std::sync::Arc<Oversized>) -> Self {
        Self {
            inner,
            scan: Scan::new(MAX_MESSAGE_BYTES),
            oversized,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Lines<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let this = &mut *self;
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        for &byte in &buf.filled()[before..] {
            if let Some(id) = this.scan.byte(byte) {
                tracing::debug!(
                    "a server's answer is over the {} MiB bound on one message; rmcp drops it",
                    MAX_MESSAGE_BYTES / 1_048_576
                );
                this.oversized.record(id);
            }
        }
        Poll::Ready(Ok(()))
    }
}

/// What the reader reports for `bytes` with lines bounded at `bound` bytes,
/// their `\n` included: each report with the index of the line it is in.
/// For the fuzz target (`fuzz/fuzz_targets/stdio_line_scan.rs`).
pub fn scan_lines(bytes: &[u8], bound: usize) -> Vec<(usize, RequestId)> {
    let mut scan = Scan::new(bound);
    let mut line = 0;
    let mut reports = Vec::new();
    for &byte in bytes {
        if let Some(id) = scan.byte(byte) {
            reports.push((line, id));
        }
        if byte == b'\n' {
            line += 1;
        }
    }
    reports
}

/// Longest key, in its JSON form, read at the top of a message: enough for
/// `"id"`, `"method"`, `"result"` and `"error"` written with escapes.
const MAX_KEY: usize = 48;
/// Longest `id` value, in its JSON form, read.
const MAX_ID: usize = 256;

/// Where the scan is in a line's top-level object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Expect {
    /// Before the line's first byte that is not white space.
    #[default]
    Start,
    Key,
    Colon,
    Value,
    /// After a value: `,` or `}`.
    Next,
    /// The line is not one JSON object as the scan reads it: nothing in it
    /// is taken for an id.
    Unreadable,
}

/// One line's scan: its length, and what its top-level object holds so far.
#[derive(Debug, Default)]
struct Scan {
    /// The longest line within the bound, its `\n` included.
    bound: usize,
    /// Bytes of the line so far, its `\n` included.
    length: usize,
    /// Nesting: 1 inside the top-level object.
    depth: usize,
    in_string: bool,
    escaped: bool,
    expect: Expect,
    /// The JSON form of the top-level key being read, or of the last one.
    key: Vec<u8>,
    /// Whether the key was longer than [`MAX_KEY`].
    key_long: bool,
    /// The JSON form of the top-level `id` value being read.
    value: Option<Vec<u8>>,
    /// The line's top-level `id`, once read whole.
    id: Option<RequestId>,
    /// A top-level `method`: a request or a notification, not an answer.
    method: bool,
    /// A top-level `result` or `error`: an answer.
    answer: bool,
    /// Whether this line's id was reported.
    reported: bool,
}

impl Scan {
    fn new(bound: usize) -> Self {
        Self {
            bound,
            ..Self::default()
        }
    }

    /// Takes one byte of the stream. Returns the id of an answer once it is
    /// known to be over the bound: as soon as the line passes the bound when
    /// its id and a `result` or `error` were seen first, otherwise at the
    /// line's end. Each line is reported at most once.
    fn byte(&mut self, byte: u8) -> Option<RequestId> {
        self.length = self.length.saturating_add(1);
        if byte == b'\n' {
            // rmcp ends a message at every `\n`, inside a string or not.
            let reported = self.over() && !self.method && !self.reported;
            let id = self.id.take().filter(|_| reported);
            *self = Scan::new(self.bound);
            return id;
        }
        self.read(byte);
        if self.over() && self.answer && !self.method && !self.reported && self.id.is_some() {
            self.reported = true;
            return self.id.clone();
        }
        None
    }

    fn over(&self) -> bool {
        self.length > self.bound
    }

    fn read(&mut self, byte: u8) {
        if self.expect == Expect::Unreadable {
            return;
        }
        if self.in_string {
            self.keep(byte);
            if self.escaped {
                self.escaped = false;
            } else if byte == b'\\' {
                self.escaped = true;
            } else if byte == b'"' {
                self.in_string = false;
                if self.depth == 1 {
                    self.ended_string();
                }
            }
            return;
        }
        match byte {
            b' ' | b'\t' | b'\r' => self.ended_literal(),
            b'"' => {
                if self.depth == 1 {
                    match self.expect {
                        Expect::Key => {
                            self.key.clear();
                            self.key_long = false;
                        }
                        Expect::Value => {}
                        _ => return self.unreadable(),
                    }
                }
                self.in_string = true;
                self.keep(byte);
            }
            b'{' | b'[' => {
                match (self.depth, self.expect) {
                    (0, Expect::Start) if byte == b'{' => self.expect = Expect::Key,
                    (0, _) => return self.unreadable(),
                    // A container is no id: what an id is, is a number or a
                    // string.
                    (1, Expect::Value) => self.value = None,
                    (1, _) => return self.unreadable(),
                    _ => {}
                }
                self.depth = self.depth.saturating_add(1);
            }
            b'}' | b']' => {
                self.ended_literal();
                match self.depth {
                    0 => return self.unreadable(),
                    1 if byte == b'}' && matches!(self.expect, Expect::Key | Expect::Next) => {
                        // The object ended; anything after it but white
                        // space is not read.
                        self.expect = Expect::Unreadable;
                    }
                    1 => return self.unreadable(),
                    2 => self.expect = Expect::Next,
                    _ => {}
                }
                self.depth -= 1;
            }
            b':' if self.depth == 1 => {
                if self.expect != Expect::Colon {
                    return self.unreadable();
                }
                self.expect = Expect::Value;
                let key = self.key_name();
                match key.as_deref() {
                    Some("id") => self.value = Some(Vec::new()),
                    Some("method") => self.method = true,
                    Some("result" | "error") => self.answer = true,
                    _ => {}
                }
            }
            b',' if self.depth == 1 => {
                self.ended_literal();
                if self.expect != Expect::Next {
                    return self.unreadable();
                }
                self.expect = Expect::Key;
            }
            _ if self.depth == 1 => match self.expect {
                // A literal value (a number, `true`, `false`, `null`).
                Expect::Value | Expect::Next => {
                    self.expect = Expect::Next;
                    self.keep(byte);
                }
                Expect::Start => {}
                _ => self.unreadable(),
            },
            _ if self.depth == 0 => self.unreadable(),
            _ => {}
        }
    }

    /// Adds `byte` to the top-level key or `id` value being read.
    fn keep(&mut self, byte: u8) {
        if self.depth != 1 {
            return;
        }
        match self.expect {
            Expect::Key if self.in_string || byte == b'"' => {
                if self.key.len() < MAX_KEY {
                    self.key.push(byte);
                } else {
                    self.key_long = true;
                }
            }
            Expect::Value | Expect::Next => {
                if let Some(value) = &mut self.value {
                    if value.len() < MAX_ID {
                        value.push(byte);
                    } else {
                        // Longer than any id callgate sends: not one of its
                        // requests.
                        self.value = None;
                    }
                }
            }
            _ => {}
        }
    }

    /// A top-level string ended: a key, or a string value.
    fn ended_string(&mut self) {
        match self.expect {
            Expect::Key => self.expect = Expect::Colon,
            Expect::Value => {
                self.expect = Expect::Next;
                self.ended_value();
            }
            _ => {}
        }
    }

    /// A top-level literal value ends at white space, `,` or `}`.
    fn ended_literal(&mut self) {
        if self.depth == 1 && self.expect == Expect::Next {
            self.ended_value();
        }
    }

    /// The top-level `id` value, if this was it, read whole: kept when it
    /// is the first.
    fn ended_value(&mut self) {
        if let Some(value) = self.value.take()
            && self.id.is_none()
            && let Ok(id) = serde_json::from_slice::<RequestId>(&value)
        {
            self.id = Some(id);
        }
    }

    /// The top-level key just read, decoded, unless it was too long.
    fn key_name(&self) -> Option<String> {
        if self.key_long {
            return None;
        }
        serde_json::from_slice::<String>(&self.key).ok()
    }

    fn unreadable(&mut self) {
        self.expect = Expect::Unreadable;
        self.value = None;
        self.id = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::{Value, json};

    /// The bound the scans below use, so a line over it is short.
    const BOUND: usize = 200;

    /// The ids a scan with `bound` reports for `line`, a `\n` added.
    fn reported_with(bound: usize, line: &[u8]) -> Vec<RequestId> {
        let mut scan = Scan::new(bound);
        let mut ids = Vec::new();
        for &byte in line.iter().chain(b"\n") {
            ids.extend(scan.byte(byte));
        }
        ids
    }

    fn reported(line: &[u8]) -> Vec<RequestId> {
        reported_with(BOUND, line)
    }

    /// The line of an object with `fields` in that order, and a string of
    /// `pad` bytes under `"pad"` first or last.
    fn line(fields: &[(&str, Value)], pad: usize, first: bool) -> Vec<u8> {
        let mut parts: Vec<String> = fields
            .iter()
            .map(|(key, value)| format!("{}:{value}", Value::from(*key)))
            .collect();
        let filler = format!("\"pad\":\"{}\"", "p".repeat(pad));
        if first {
            parts.insert(0, filler);
        } else {
            parts.push(filler);
        }
        format!("{{{}}}", parts.join(",")).into_bytes()
    }

    fn over(fields: &[(&str, Value)], first: bool) -> Vec<u8> {
        line(fields, BOUND, first)
    }

    fn answer(id: Value) -> Vec<(&'static str, Value)> {
        vec![
            ("jsonrpc", json!("2.0")),
            ("id", id),
            ("result", json!({"tools": []})),
        ]
    }

    /// #162: an answer over the bound is reported by its id, wherever the
    /// id is in it; an answer within the bound, a request, a notification
    /// and anything that is not one JSON object are not.
    #[test]
    fn con_003_an_answer_over_the_bound_is_reported_by_its_id() {
        assert_eq!(
            reported(&over(&answer(json!(7)), false)),
            vec![RequestId::Number(7)]
        );
        // The id after the bulk.
        assert_eq!(
            reported(&over(&answer(json!(7)), true)),
            vec![RequestId::Number(7)]
        );
        let mut fields = answer(json!("a\"b"));
        fields.reverse();
        assert_eq!(
            reported(&over(&fields, false)),
            vec![RequestId::String("a\"b".into())]
        );
        // Within the bound: the line is exactly the bound, its `\n` included.
        let base = line(&answer(json!(7)), 0, false).len();
        let fits = line(&answer(json!(7)), BOUND - base - 1, false);
        assert_eq!(fits.len() + 1, BOUND);
        assert_eq!(reported(&fits), vec![]);
        let one_over = line(&answer(json!(7)), BOUND - base, false);
        assert_eq!(reported(&one_over), vec![RequestId::Number(7)]);
        // A server's own request has an id of its own numbering.
        let request = [
            ("jsonrpc", json!("2.0")),
            ("id", json!(7)),
            ("method", json!("sampling/createMessage")),
        ];
        assert_eq!(reported(&over(&request, false)), vec![]);
        assert_eq!(reported(&over(&request, true)), vec![]);
        // Not an object, or no id.
        let mut array = b"[".to_vec();
        array.extend(over(&answer(json!(7)), false));
        array.push(b']');
        assert_eq!(reported(&array), vec![]);
        let anonymous = [("jsonrpc", json!("2.0")), ("result", json!({}))];
        assert_eq!(reported(&over(&anonymous, false)), vec![]);
        // A nested `id` is not the message's, and a container is no id.
        let nested = [("jsonrpc", json!("2.0")), ("result", json!({"id": 3}))];
        assert_eq!(reported(&over(&nested, false)), vec![]);
        assert_eq!(reported(&over(&answer(json!([1])), false)), vec![]);
        // Keys written with escapes are the same keys.
        let escaped = format!(
            "{{\"\\u0069d\":9,\"\\u0072esult\":{{}},\"pad\":\"{}\"}}",
            "p".repeat(BOUND)
        );
        assert_eq!(reported(escaped.as_bytes()), vec![RequestId::Number(9)]);
    }

    /// The real bound: rmcp's 16 MiB, its `\n` included.
    #[test]
    fn con_003_the_bound_is_rmcps() {
        let base = line(&answer(json!(1)), 0, false).len();
        let fits = line(&answer(json!(1)), MAX_MESSAGE_BYTES - base - 1, false);
        assert_eq!(reported_with(MAX_MESSAGE_BYTES, &fits), vec![]);
        let over = line(&answer(json!(1)), MAX_MESSAGE_BYTES - base, false);
        assert_eq!(
            reported_with(MAX_MESSAGE_BYTES, &over),
            vec![RequestId::Number(1)]
        );
    }

    /// Reported as soon as the bound is passed when the id and `result`
    /// came first; once per line; and the next line starts afresh.
    #[test]
    fn con_003_an_early_id_is_reported_at_the_bound_once() {
        let long = over(&answer(json!(5)), false);
        let mut scan = Scan::new(BOUND);
        let mut at = None;
        for (i, &byte) in long.iter().enumerate() {
            if scan.byte(byte).is_some() {
                assert!(at.is_none(), "reported twice");
                at = Some(i);
            }
        }
        assert_eq!(at, Some(BOUND));
        assert_eq!(scan.byte(b'\n'), None, "reported again at the end");
        let short = line(&answer(json!(5)), 0, false);
        for &byte in short.iter().chain(b"\n") {
            assert_eq!(scan.byte(byte), None);
        }
    }

    #[tokio::test]
    async fn con_003_a_request_waiting_for_its_id_is_woken() {
        let oversized = std::sync::Arc::new(Oversized::default());
        let waiting = tokio::spawn({
            let oversized = oversized.clone();
            async move { oversized.answered(&RequestId::Number(2)).await }
        });
        oversized.record(RequestId::Number(1));
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        oversized.record(RequestId::Number(2));
        tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
            .await
            .expect("woken")
            .expect("joined");
        // Kept for a request that looks after it was recorded.
        oversized.record(RequestId::Number(3));
        oversized.answered(&RequestId::Number(3)).await;
    }

    fn json_value() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            any::<i64>().prop_map(Value::from),
            "[a-z\"\\\\{}\\[\\]:,\n\u{e9}]{0,12}".prop_map(Value::String),
        ];
        leaf.prop_recursive(4, 32, 6, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
                prop::collection::btree_map("[a-z\"i]{0,6}", inner, 0..4)
                    .prop_map(|map| Value::Object(map.into_iter().collect())),
            ]
        })
    }

    proptest! {
        /// The scan agrees with serde on the id of any answer over the
        /// bound, whatever its fields and their order, and reports nothing
        /// for a request.
        #[test]
        fn con_003_the_scan_finds_what_serde_reads(
            id in prop_oneof![
                any::<i64>().prop_map(RequestId::Number),
                "[a-z\"\\\\]{0,10}".prop_map(|s| RequestId::String(s.into())),
            ],
            result in json_value(),
            order in any::<[u8; 4]>(),
            first in any::<bool>(),
            request in any::<bool>(),
        ) {
            // A request has a method and params where an answer has a
            // result.
            let (key, extra) = if request { ("params", Some(("method", json!("x")))) } else { ("result", None) };
            let mut fields = vec![
                ("jsonrpc", json!("2.0")),
                ("id", json!(id)),
                (key, result),
            ];
            fields.extend(extra);
            let mut keyed: Vec<_> = fields.into_iter().zip(order).collect();
            keyed.sort_by_key(|(_, key)| *key);
            let fields: Vec<_> = keyed.into_iter().map(|(field, _)| field).collect();
            let long = over(&fields, first);
            // serde reads the same id from the same line.
            let parsed: Value = serde_json::from_slice(&long).expect("JSON");
            prop_assert_eq!(&parsed["id"], &json!(id));
            let expected = if request { vec![] } else { vec![id] };
            prop_assert_eq!(reported(&long), expected);
        }

        /// Any bytes at all: no panic, and at most one report per line.
        #[test]
        fn con_003_the_scan_takes_any_bytes(bytes in prop::collection::vec(any::<u8>(), 0..2_048)) {
            let mut scan = Scan::new(16);
            let mut reports = 0;
            for byte in bytes {
                if scan.byte(byte).is_some() {
                    reports += 1;
                }
                prop_assert!(reports <= 1);
                if byte == b'\n' {
                    reports = 0;
                }
            }
        }
    }
}
