//! What a server sends, seen before rmcp parses it (#162, #170).
//!
//! rmcp bounds one message at [`MAX_MESSAGE_BYTES`]. On stdio it drops a
//! longer line and logs an error, and the request it answered waits for its
//! timeout. [`Lines`] sees every byte a stdio server writes before rmcp
//! does: it counts each line and scans it ([`Message`]), as it streams and
//! in fixed memory, for the top-level `id` of an answer. A line that reaches
//! the bound is cut there for rmcp (it gets a short line it cannot parse,
//! and ignores) and the rest of it is dropped. An answer over the bound is
//! recorded in [`Oversized`] by its id, where the request waiting for it
//! finds it and fails at once; any other message over the bound is logged
//! at `warn`, naming the server and the size. The HTTP transport does the
//! same for a body or an SSE event (`http.rs`, `sse.rs`).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use rmcp::model::RequestId;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::Notify;

use crate::listing::MAX_MESSAGE_BYTES;

/// Most ids of oversized answers kept for requests still to look for them.
const KEPT: usize = 64;

/// Why the transport ended a request without the server's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Ended {
    /// The answer was over the bound on one message, and was dropped.
    TooLarge,
    /// The request's POST was redirected to this URL, which `[servers]` does
    /// not admit (CON-006): nothing was sent there.
    NotAllowed(String),
}

/// The ids of requests the transport ended on one connection (answers over
/// the bound, and POSTs whose redirect `[servers]` refused), each with why,
/// and the requests waiting for theirs.
#[derive(Debug, Default)]
pub(crate) struct Oversized {
    ids: Mutex<VecDeque<(RequestId, Ended)>>,
    /// How many waits there are for each id.
    waiting: Mutex<HashMap<RequestId, usize>>,
    seen: Notify,
}

impl Oversized {
    /// Records that the answer to `id` was over the bound. Returns whether a
    /// request is waiting for it: one that is not was given up already.
    pub(crate) fn record(&self, id: RequestId) -> bool {
        self.end(id, Ended::TooLarge)
    }

    /// Records that request `id`'s POST was redirected to `url`, which
    /// `[servers]` does not admit. Returns whether a request is waiting for
    /// it.
    pub(crate) fn refuse(&self, id: RequestId, url: &str) -> bool {
        self.end(id, Ended::NotAllowed(url.to_owned()))
    }

    fn end(&self, id: RequestId, why: Ended) -> bool {
        let waited = self
            .waiting
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(&id);
        {
            let mut ids = self.ids.lock().unwrap_or_else(|p| p.into_inner());
            if ids.len() == KEPT {
                ids.pop_front();
            }
            ids.push_back((id, why));
        }
        self.seen.notify_waiters();
        waited
    }

    /// The ids recorded and not taken yet, oldest first.
    pub(crate) fn recorded(&self) -> Vec<RequestId> {
        let ids = self.ids.lock().unwrap_or_else(|p| p.into_inner());
        ids.iter().map(|(id, _)| id.clone()).collect()
    }

    /// Takes `id` out, when the transport ended it, with why.
    fn take(&self, id: &RequestId) -> Option<Ended> {
        let mut ids = self.ids.lock().unwrap_or_else(|p| p.into_inner());
        let at = ids.iter().position(|(seen, _)| seen == id)?;
        ids.remove(at).map(|(_, why)| why)
    }

    /// Returns, with why, once the transport ends request `id` (its answer
    /// seen over the bound, or its redirect refused); never for a request
    /// that gets its answer.
    pub(crate) async fn answered(&self, id: &RequestId) -> Ended {
        let _waiting = Waiting::new(self, id);
        loop {
            let notified = self.seen.notified();
            tokio::pin!(notified);
            // Registered before the check, so a record in between wakes it.
            notified.as_mut().enable();
            if let Some(why) = self.take(id) {
                return why;
            }
            notified.await;
        }
    }
}

/// One wait for an id, counted while it lasts.
struct Waiting<'o> {
    oversized: &'o Oversized,
    id: RequestId,
}

impl<'o> Waiting<'o> {
    fn new(oversized: &'o Oversized, id: &RequestId) -> Self {
        *oversized
            .waiting
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(id.clone())
            .or_default() += 1;
        Self {
            oversized,
            id: id.clone(),
        }
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        let mut waiting = self
            .oversized
            .waiting
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(count) = waiting.get_mut(&self.id) {
            *count -= 1;
            if *count == 0 {
                waiting.remove(&self.id);
            }
        }
    }
}

/// What a message over the bound was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Seen {
    /// The answer to request `id`.
    Answer(RequestId),
    /// Something else (a notification, a request of the server's own, or
    /// no JSON-RPC message), of this many bytes.
    Dropped(usize),
}

/// Records or logs what an oversized message was, for `server`.
pub(crate) fn handle(server: &str, oversized: &Oversized, seen: Seen) {
    let bound = MAX_MESSAGE_BYTES / 1_048_576;
    match seen {
        Seen::Answer(id) => {
            if oversized.record(id) {
                tracing::debug!(
                    server,
                    "an answer over the {bound} MiB bound on one message"
                );
            } else {
                tracing::warn!(
                    server,
                    "an answer over the {bound} MiB bound on one message was dropped: no \
                     request waits for it"
                );
            }
        }
        Seen::Dropped(bytes) => tracing::warn!(
            server,
            bytes,
            "a message of {bytes} bytes, over the {bound} MiB bound on one message, was dropped"
        ),
    }
}

/// One stdio line's scan: its length, and the message it holds so far. A
/// line that reaches the bound is cut there: the byte that would pass the
/// bound becomes the line's `\n`, and the rest of the line, up to its own
/// `\n`, is dropped. So no line rmcp reads is longer than the bound, its
/// `\n` included.
#[derive(Debug)]
pub(crate) struct LineScan {
    /// The longest line within the bound, its `\n` included.
    bound: usize,
    /// Bytes of the line so far, without its `\n`.
    length: usize,
    message: Message,
    /// Whether the line was cut.
    cut: bool,
    /// Whether this line's answer was reported.
    reported: bool,
}

/// What a stdio server writes: every line is scanned before rmcp reads it.
impl callgate_proto::UntrustedParser for LineScan {}

impl LineScan {
    pub(crate) fn new(bound: usize) -> Self {
        Self {
            bound,
            length: 0,
            message: Message::default(),
            cut: false,
            reported: false,
        }
    }

    /// Takes one byte of the stream: returns the byte to pass on, if any,
    /// and what an oversized line was, once that is known. Its answer is
    /// known as soon as the line passes the bound when its id and a
    /// `result` or `error` came first, otherwise at the line's end. Each
    /// line is reported at most once.
    pub(crate) fn byte(&mut self, byte: u8) -> (Option<u8>, Option<Seen>) {
        if byte == b'\n' {
            // rmcp ends a message at every `\n`, inside a string or not.
            let seen = (self.cut && !self.reported).then(|| match self.message.answer() {
                Some(id) => Seen::Answer(id.clone()),
                None => Seen::Dropped(self.length.saturating_add(1)),
            });
            // A cut line had its `\n` already.
            let pass = (!self.cut).then_some(b'\n');
            *self = Self::new(self.bound);
            return (pass, seen);
        }
        self.length = self.length.saturating_add(1);
        self.message.byte(byte);
        let pass = if self.cut {
            None
        } else if self.length.saturating_add(1) > self.bound {
            // With its `\n`, the line would pass the bound: it ends here for
            // rmcp.
            self.cut = true;
            Some(b'\n')
        } else {
            Some(byte)
        };
        let seen = if self.cut && !self.reported {
            self.message.answer_so_far().cloned().map(|id| {
                self.reported = true;
                Seen::Answer(id)
            })
        } else {
            None
        };
        (pass, seen)
    }
}

/// A stdio server's stdout, as rmcp reads it, with each line counted,
/// scanned and cut at the bound (see the module docs).
pub(crate) struct Lines<R> {
    inner: R,
    server: Arc<str>,
    scan: LineScan,
    oversized: Arc<Oversized>,
}

impl<R> Lines<R> {
    pub(crate) fn new(inner: R, server: &str, oversized: Arc<Oversized>) -> Self {
        Self {
            inner,
            server: server.into(),
            scan: LineScan::new(MAX_MESSAGE_BYTES),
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
        let this = &mut *self;
        let start = buf.filled().len();
        loop {
            ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
            let read = buf.filled().len() - start;
            if read == 0 {
                // The end of the stream.
                return Poll::Ready(Ok(()));
            }
            // Each byte read passes on as at most one byte, so the bytes
            // passed on are written over those read, in place.
            let filled = &mut buf.filled_mut()[start..];
            let mut kept = 0;
            for at in 0..read {
                let (pass, seen) = this.scan.byte(filled[at]);
                if let Some(byte) = pass {
                    filled[kept] = byte;
                    kept += 1;
                }
                if let Some(seen) = seen {
                    handle(&this.server, &this.oversized, seen);
                }
            }
            buf.set_filled(start + kept);
            if kept > 0 {
                return Poll::Ready(Ok(()));
            }
            // All of it was the dropped part of a cut line: read on, since
            // nothing passed on would read as the end of the stream.
        }
    }
}

/// What the reader does with `bytes`, its lines bounded at `bound` bytes
/// with their `\n`: the bytes it passes on, and each answer over the bound
/// with the index of its line. For the fuzz target
/// (`fuzz/fuzz_targets/stdio_line_scan.rs`).
pub fn scan_lines(bytes: &[u8], bound: usize) -> (Vec<u8>, Vec<(usize, RequestId)>) {
    let mut scan = LineScan::new(bound);
    let mut line = 0;
    let mut passed = Vec::with_capacity(bytes.len());
    let mut answers = Vec::new();
    for &byte in bytes {
        let (pass, seen) = scan.byte(byte);
        passed.extend(pass);
        if let Some(Seen::Answer(id)) = seen {
            answers.push((line, id));
        }
        if byte == b'\n' {
            line += 1;
        }
    }
    (passed, answers)
}

/// Longest key, in its JSON form, read at the top of a message: enough for
/// `"id"`, `"method"`, `"result"` and `"error"` written with escapes.
const MAX_KEY: usize = 48;
/// Longest `id` value, in its JSON form, read.
const MAX_ID: usize = 256;

/// Where the scan is in a message's top-level object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Expect {
    /// Before the message's first byte that is not white space.
    #[default]
    Start,
    Key,
    Colon,
    Value,
    /// After a value: `,` or `}`.
    Next,
    /// The message is not one JSON object as the scan reads it: nothing
    /// in it is taken for an id.
    Unreadable,
}

/// The scan of one message's top-level object, as it streams: its `id`, and
/// whether it is an answer (`result` or `error`) or a request or a
/// notification (`method`). Fixed memory: a key is kept to [`MAX_KEY`]
/// bytes and the id to [`MAX_ID`].
#[derive(Debug, Default)]
pub(crate) struct Message {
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
    /// The message's top-level `id`, once read whole.
    id: Option<RequestId>,
    /// A top-level `method`: a request or a notification, not an answer.
    method: bool,
    /// A top-level `result` or `error`: an answer.
    answer: bool,
}

impl Message {
    /// The id of the answer this is, as far as it was read: an id, and a
    /// `result` or `error`, and no `method` so far.
    pub(crate) fn answer_so_far(&self) -> Option<&RequestId> {
        self.id.as_ref().filter(|_| self.answer && !self.method)
    }

    /// The id of the answer this is, read whole: an id and no `method`.
    pub(crate) fn answer(&self) -> Option<&RequestId> {
        self.id.as_ref().filter(|_| !self.method)
    }

    /// Takes the next byte of the message. A `\n` is white space here: the
    /// caller ends a message.
    pub(crate) fn byte(&mut self, byte: u8) {
        self.read(byte);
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
            b' ' | b'\t' | b'\r' | b'\n' => self.ended_literal(),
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

    /// The answers a scan with `bound` reports for `line`, a `\n` added.
    fn reported_with(bound: usize, line: &[u8]) -> Vec<RequestId> {
        let mut bytes = line.to_vec();
        bytes.push(b'\n');
        scan_lines(&bytes, bound)
            .1
            .into_iter()
            .map(|(_, id)| id)
            .collect()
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

    /// Reported as soon as the line reaches the bound when the id and
    /// `result` came first; once per line; and the next line starts afresh.
    #[test]
    fn con_003_an_early_id_is_reported_at_the_bound_once() {
        let long = over(&answer(json!(5)), false);
        let mut scan = LineScan::new(BOUND);
        let mut at = None;
        for (i, &byte) in long.iter().enumerate() {
            if scan.byte(byte).1.is_some() {
                assert!(at.is_none(), "reported twice");
                at = Some(i);
            }
        }
        // The bound-th byte: with its `\n`, the line cannot fit.
        assert_eq!(at, Some(BOUND - 1));
        assert_eq!(scan.byte(b'\n'), (None, None), "reported again at the end");
        let short = line(&answer(json!(5)), 0, false);
        for &byte in short.iter() {
            assert_eq!(scan.byte(byte), (Some(byte), None));
        }
        assert_eq!(scan.byte(b'\n'), (Some(b'\n'), None));
    }

    /// #170: a line that reaches the bound is cut there for rmcp, which then
    /// reads no line longer than the bound; the rest of it is dropped, and
    /// the next line passes whole. A notification over the bound is
    /// reported as dropped, with its size.
    #[test]
    fn con_001_a_line_over_the_bound_is_cut_for_rmcp() {
        let notice = [
            ("jsonrpc", json!("2.0")),
            ("method", json!("notifications/message")),
        ];
        let long = over(&notice, false);
        let short = line(&answer(json!(1)), 0, false);
        let mut stream = long.clone();
        stream.push(b'\n');
        stream.extend(&short);
        stream.push(b'\n');
        let (passed, answers) = scan_lines(&stream, BOUND);
        assert!(answers.is_empty(), "{answers:?}");
        let lines: Vec<&[u8]> = passed.split_inclusive(|b| *b == b'\n').collect();
        assert_eq!(lines.len(), 2, "{passed:?}");
        assert_eq!(lines[0].len(), BOUND);
        assert_eq!(&lines[0][..BOUND - 1], &long[..BOUND - 1]);
        assert_eq!(lines[1], [&short[..], b"\n"].concat());
        // The notification is reported dropped, with every byte it had.
        let mut scan = LineScan::new(BOUND);
        let dropped: Vec<Seen> = stream.iter().filter_map(|&b| scan.byte(b).1).collect();
        assert_eq!(dropped, [Seen::Dropped(long.len() + 1)]);
    }

    #[tokio::test]
    async fn con_001_the_reader_passes_cut_lines_and_never_an_empty_read() {
        use tokio::io::AsyncReadExt as _;
        // A long line, read through a small buffer, so a whole read can be
        // the dropped part of it.
        let notice = [("jsonrpc", json!("2.0")), ("method", json!("x"))];
        let mut stream = line(&notice, 4 * MAX_MESSAGE_BYTES, false);
        stream.push(b'\n');
        stream.extend(b"{}\n");
        let oversized = Arc::new(Oversized::default());
        let mut lines = Lines::new(&stream[..], "s", oversized);
        let mut passed = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = lines.read(&mut chunk).await.expect("read");
            if n == 0 {
                break;
            }
            passed.extend(&chunk[..n]);
        }
        assert_eq!(passed.len(), MAX_MESSAGE_BYTES + 3);
        assert!(passed.ends_with(b"\n{}\n"));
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

        /// Any bytes at all: no panic, at most one report per line, and no
        /// line passed on is longer than the bound.
        #[test]
        fn con_003_the_scan_takes_any_bytes(bytes in prop::collection::vec(any::<u8>(), 0..2_048)) {
            let mut scan = LineScan::new(16);
            let mut reports = 0;
            let mut passed = Vec::new();
            for byte in bytes {
                let (pass, seen) = scan.byte(byte);
                passed.extend(pass);
                if seen.is_some() {
                    reports += 1;
                }
                prop_assert!(reports <= 1);
                if byte == b'\n' {
                    reports = 0;
                }
            }
            for line in passed.split_inclusive(|b| *b == b'\n') {
                prop_assert!(line.len() <= 16, "{line:?}");
            }
        }
    }
}
