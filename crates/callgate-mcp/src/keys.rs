//! Repeated keys in a protocol message (TRU-003, the ruling on #336). A
//! message whose object repeats a key, at any depth, reads two ways: serde
//! refuses a typed struct with it, while a free-form map keeps the last
//! value, so one message could be one thing to callgate and another to a
//! client or server. callgate's own scans refuse such a message before
//! rmcp reads it, so every protocol message has one reading.
//!
//! [`KeyScan`] reads a message one byte at a time, in one pass: it keeps
//! the keys of each object still open, compared after JSON unescaping (so
//! `"a"` and `"\u0061"` repeat), and nothing else. Its memory is bounded by
//! the message's size, and the scan is linear in it.

use std::collections::HashSet;

use crate::LineRedactor;
use crate::error::quoted;

/// Most objects and arrays a message nests (F4 of the architect's review of
/// #339): serde_json reads at most 127 levels into a value and refuses 128,
/// so a message nested 128 deep or more is refused, as a repeated key is.
pub const MAX_NESTING: usize = 127;

/// Most characters of a repeated key a refusal carries, raw: enough that a
/// secret starting inside the 64 characters a message shows is whole when
/// it is redacted (F3 of that review).
const MAX_CARRIED_CHARS: usize = 1_024;

/// Why a message is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// One of its objects repeats this key: its first
    /// [`MAX_CARRIED_CHARS`] characters, raw, named only through
    /// [`Refusal::named`]; `cut` when the key was longer.
    RepeatedKey {
        /// The key's first characters, raw.
        key: String,
        /// Whether the key was cut to its first characters.
        cut: bool,
    },
    /// It nests [`MAX_NESTING`] + 1 deep or more.
    TooDeep,
}

impl Refusal {
    /// What refused it, as a message or a log line names it: the key
    /// redacted with `redactor`, its control and invisible characters
    /// escaped, cut at 64 characters with no part of a secret at the cut
    /// (F3); or the nesting.
    pub fn named(&self, redactor: Option<&dyn LineRedactor>) -> String {
        match self {
            Self::RepeatedKey { key, cut } => {
                // A key cut before it was redacted may end in the start of
                // a secret the redactor cannot match: that start is dropped
                // as `quoted` drops one at its own cut (F1 of the re-review
                // of #339), and the cut is marked.
                match redactor {
                    Some(redactor) if *cut => {
                        let mut redacted = redactor.redact(key);
                        let mut end = redacted
                            .len()
                            .saturating_sub(redactor.partial_suffix(&redacted));
                        while !redacted.is_char_boundary(end) {
                            end -= 1;
                        }
                        redacted.truncate(end);
                        redacted.push('…');
                        quoted(&redacted, Some(redactor))
                    }
                    _ => quoted(key, redactor),
                }
            }
            Self::TooDeep => format!("nesting deeper than {MAX_NESTING}"),
        }
    }

    /// Why, as one clause: "it repeats the key `k` in one of its objects, so
    /// it reads two ways", or that it nests too deep.
    pub fn reason(&self, redactor: Option<&dyn LineRedactor>) -> String {
        match self {
            Self::RepeatedKey { .. } => format!(
                "it repeats the key `{}` in one of its objects, so it reads two ways",
                self.named(redactor)
            ),
            Self::TooDeep => {
                format!("it nests deeper than {MAX_NESTING}, which callgate does not read")
            }
        }
    }
}

/// What the scan is inside.
#[derive(Debug)]
enum Frame {
    /// An object: its keys so far, and whether a key comes next.
    Object {
        keys: HashSet<Vec<u16>>,
        expect_key: bool,
    },
    Array,
}

/// Where a string's escape stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Escape {
    None,
    /// After a backslash.
    Started,
    /// In `\uXXXX`: the hex digits read so far, and their value.
    Unicode(u8, u16),
}

/// The value of a top-level `id` being read, raw (F6).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Capture {
    /// Not reading one.
    Off,
    /// After `"id":`, before its value.
    Next,
    /// Inside a string id, or a number id.
    String(Vec<u8>),
    Number(Vec<u8>),
}

/// One message's scan (see the module docs).
#[derive(Debug)]
pub struct KeyScan {
    /// The frames open, at most [`MAX_NESTING`].
    frames: Vec<Frame>,
    /// How many objects and arrays are open, past the frames too.
    depth: usize,
    /// Inside a string, and whether it is a key it reads.
    string: Option<bool>,
    escape: Escape,
    /// The key being read, as UTF-16 code units.
    key: Vec<u16>,
    /// The bytes of a UTF-8 character not complete yet.
    pending: Vec<u8>,
    /// Why the message is refused, once it is.
    refused: Option<Refusal>,
    /// How many objects and arrays were open around a repeated key: 1 for
    /// a key of the message's top-level object.
    repeated_depth: usize,
    /// The top-level `id` keys seen, the first one's value as written (a
    /// string or a number), and whether a top-level `method` was seen: read
    /// to the end of the message, after a refusal too (F6, F7).
    ids: usize,
    id: Option<Vec<u8>>,
    capture: Capture,
    method: bool,
}

/// A message read before rmcp parses it.
impl callgate_proto::UntrustedParser for KeyScan {}

impl Default for KeyScan {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyScan {
    /// A scan of a new message.
    pub fn new() -> Self {
        Self {
            frames: Vec::new(),
            depth: 0,
            string: None,
            escape: Escape::None,
            key: Vec::new(),
            pending: Vec::new(),
            refused: None,
            repeated_depth: 0,
            ids: 0,
            id: None,
            capture: Capture::Off,
            method: false,
        }
    }

    /// Why the message is refused, once it is.
    pub fn refused(&self) -> Option<&Refusal> {
        self.refused.as_ref()
    }

    /// The first repeated key, named with no redactor, once one is found.
    pub fn repeated(&self) -> Option<String> {
        self.refused.as_ref().map(|refusal| refusal.named(None))
    }

    /// Takes one byte of the message. Returns the refusal the first time
    /// the message is refused. After that, the scan reads on only for the
    /// top level (its `id`s and `method`), keeping no keys.
    pub fn byte(&mut self, byte: u8) -> Option<&Refusal> {
        let was = self.refused.is_some();
        self.capture_byte(byte);
        match self.string {
            Some(is_key) => self.in_string(byte, is_key),
            None => self.outside(byte),
        }
        if was { None } else { self.refused.as_ref() }
    }

    /// The top-level `id` keys seen so far.
    pub(crate) fn top_level_ids(&self) -> usize {
        self.ids
    }

    /// The top-level id, when there is exactly one and it is a string or a
    /// number: as its JSON.
    pub(crate) fn top_level_id(&self) -> Option<serde_json::Value> {
        if self.ids != 1 {
            return None;
        }
        serde_json::from_slice::<serde_json::Value>(self.id.as_deref()?)
            .ok()
            .filter(|id| id.is_string() || id.is_number())
    }

    /// Whether the top level has a `method` key: a request or a
    /// notification, not an answer.
    pub(crate) fn has_method(&self) -> bool {
        self.method
    }

    fn refuse(&mut self, refusal: Refusal) {
        if self.refused.is_none() {
            self.refused = Some(refusal);
            // Nothing below the top level is read from now on.
            for frame in &mut self.frames {
                if let Frame::Object { keys, .. } = frame {
                    *keys = HashSet::new();
                }
            }
        }
    }

    /// A top-level id's value, as written, byte by byte.
    fn capture_byte(&mut self, byte: u8) {
        match &mut self.capture {
            Capture::Off => {}
            Capture::Next => match byte {
                b' ' | b'\t' | b'\r' | b'\n' | b':' => {}
                b'"' => self.capture = Capture::String(vec![b'"']),
                b'-' | b'0'..=b'9' => self.capture = Capture::Number(vec![byte]),
                // An object, an array, `true`, `false` or `null`: no id.
                _ => self.capture = Capture::Off,
            },
            Capture::String(value) => {
                value.push(byte);
                if byte == b'"' && self.escape == Escape::None {
                    self.id = Some(std::mem::take(value));
                    self.capture = Capture::Off;
                }
            }
            Capture::Number(value) => {
                if matches!(byte, b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n') {
                    self.id = Some(std::mem::take(value));
                    self.capture = Capture::Off;
                } else {
                    value.push(byte);
                }
            }
        }
    }

    fn outside(&mut self, byte: u8) {
        match byte {
            b'{' | b'[' => {
                self.depth += 1;
                if self.depth > MAX_NESTING {
                    self.refuse(Refusal::TooDeep);
                } else {
                    self.frames.push(if byte == b'{' {
                        Frame::Object {
                            keys: HashSet::new(),
                            expect_key: true,
                        }
                    } else {
                        Frame::Array
                    });
                }
            }
            b'}' | b']' => {
                if self.depth <= self.frames.len() {
                    self.frames.pop();
                }
                self.depth = self.depth.saturating_sub(1);
            }
            b',' | b':' => {
                if self.depth == self.frames.len()
                    && let Some(Frame::Object { expect_key, .. }) = self.frames.last_mut()
                {
                    *expect_key = byte == b',';
                }
            }
            b'"' => {
                let key_here = self.depth == self.frames.len()
                    && matches!(
                        self.frames.last(),
                        Some(Frame::Object {
                            expect_key: true,
                            ..
                        })
                    );
                // Once refused, only the top level's keys are read.
                let is_key = key_here && (self.refused.is_none() || self.depth == 1);
                self.string = Some(is_key);
                self.key.clear();
                self.pending.clear();
                self.escape = Escape::None;
            }
            _ => {}
        }
    }

    fn in_string(&mut self, byte: u8, is_key: bool) {
        match self.escape {
            Escape::Started => {
                self.escape = Escape::None;
                let unit = match byte {
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    b'n' => u16::from(b'\n'),
                    b'r' => u16::from(b'\r'),
                    b't' => u16::from(b'\t'),
                    b'u' => {
                        self.escape = Escape::Unicode(0, 0);
                        return;
                    }
                    // `\"`, `\\`, `\/`, and anything else as itself.
                    other => u16::from(other),
                };
                if is_key {
                    self.key.push(unit);
                }
            }
            Escape::Unicode(read, value) => {
                let digit = match byte {
                    b'0'..=b'9' => byte - b'0',
                    b'a'..=b'f' => byte - b'a' + 10,
                    b'A'..=b'F' => byte - b'A' + 10,
                    // Not JSON: the parser refuses the message.
                    _ => 0,
                };
                let value = (value << 4) | u16::from(digit);
                if read == 3 {
                    self.escape = Escape::None;
                    if is_key {
                        self.key.push(value);
                    }
                } else {
                    self.escape = Escape::Unicode(read + 1, value);
                }
            }
            Escape::None => match byte {
                b'\\' => self.escape = Escape::Started,
                b'"' => {
                    self.string = None;
                    if is_key {
                        self.end_key();
                    }
                }
                _ if is_key => self.key_byte(byte),
                _ => {}
            },
        }
    }

    /// A raw byte of a key: UTF-8, decoded to UTF-16 so it compares with
    /// its escaped form.
    fn key_byte(&mut self, byte: u8) {
        if self.pending.is_empty() && byte < 0x80 {
            self.key.push(u16::from(byte));
            return;
        }
        self.pending.push(byte);
        match std::str::from_utf8(&self.pending) {
            Ok(text) => {
                self.key.extend(text.encode_utf16());
                self.pending.clear();
            }
            Err(error) if error.error_len().is_some() => {
                // Not UTF-8: kept as its bytes, apart from any character.
                self.key
                    .extend(self.pending.drain(..).map(|b| 0xdc00 | u16::from(b)));
            }
            Err(_) => {}
        }
    }

    fn end_key(&mut self) {
        let key = std::mem::take(&mut self.key);
        if self.depth == 1 {
            if key == [u16::from(b'i'), u16::from(b'd')] {
                self.ids += 1;
                if self.ids == 1 {
                    self.capture = Capture::Next;
                }
            } else if key == "method".encode_utf16().collect::<Vec<u16>>() {
                self.method = true;
            }
        }
        if self.refused.is_some() {
            return;
        }
        if let Some(Frame::Object { keys, .. }) = self.frames.last_mut()
            && let Some(repeated) = keys.replace(key)
        {
            self.repeated_depth = self.depth;
            self.refuse(carried(&repeated));
        }
    }
}

/// The refusal for repeated `key`: its first [`MAX_CARRIED_CHARS`]
/// characters, raw, and whether it had more.
fn carried(key: &[u16]) -> Refusal {
    let whole = String::from_utf16_lossy(key);
    let mut chars = whole.chars();
    let key: String = chars.by_ref().take(MAX_CARRIED_CHARS).collect();
    Refusal::RepeatedKey {
        key,
        cut: chars.next().is_some(),
    }
}

/// Why `message` is refused: an object of it repeats a key, at any depth,
/// or it nests too deep; `None` when neither (TRU-003, the ruling on #336;
/// F4 of the review of #339).
pub fn refusal(message: &[u8]) -> Option<Refusal> {
    let mut scan = KeyScan::new();
    for &byte in message {
        if let Some(refusal) = scan.byte(byte) {
            return Some(refusal.clone());
        }
    }
    None
}

/// What refuses `message`, named as a log or a message names it with no
/// redactor ([`Refusal::named`]): the repeated key, escaped and cut at 64
/// characters, or the nesting; `None` when nothing does.
pub fn repeated_key(message: &[u8]) -> Option<String> {
    refusal(message).map(|refusal| refusal.named(None))
}

/// What callgate's own request gets when the client's answer to it is
/// refused (F7): the answer's content is not quoted.
pub(crate) const REFUSED_ANSWER: &str = "callgate refused the client's answer: it repeats a key in \
                                         one of its objects, or nests too deep, so it was not read";

/// Whether `error`, a client's answer to callgate's own request, is the one
/// callgate made of an answer it refused (F7; [`REFUSED_ANSWER`]): the
/// answer repeated a key or nested too deep, and was not read.
pub fn is_refused_answer(error: &rmcp::service::ServiceError) -> bool {
    matches!(error, rmcp::service::ServiceError::McpError(data) if data.message == REFUSED_ANSWER)
}

/// The method a client's message with a repeated key is replaced by, so
/// the front end answers its request with `-32600` (invalid request).
pub(crate) const REFUSED_METHOD: &str = "callgate/refused-repeated-key";

/// A client's stdio input, read a line at a time before rmcp: a line that
/// repeats a key, or nests too deep, is replaced or dropped as
/// [`refused_line`] says (TRU-003, the ruling on #336; F6 and F7 of the
/// architect's review of #339). In short: a request becomes a request for
/// [`REFUSED_METHOD`] with its id, which the front end refuses with
/// `-32600`; an answer to one of callgate's own requests becomes a
/// JSON-RPC error for that request ([`REFUSED_ANSWER`]), so it fails at
/// once; a line whose id cannot be told becomes `[]`; a notification is
/// dropped. A line longer than the bound on one message passes as it is,
/// for rmcp to refuse.
pub(crate) struct RefusingLines<R> {
    inner: R,
    line: Vec<u8>,
    /// Bytes ready for rmcp.
    pending: std::collections::VecDeque<u8>,
    /// The line passed the bound: the rest of it passes as it is.
    overflow: bool,
    logged: bool,
}

impl<R> RefusingLines<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            line: Vec::new(),
            pending: std::collections::VecDeque::new(),
            overflow: false,
            logged: false,
        }
    }

    /// One whole line, without its `\n`, as rmcp is to read it.
    fn finish_line(&mut self, newline: bool) {
        let line = std::mem::take(&mut self.line);
        match refused_line(&line) {
            None => {
                self.pending.extend(line);
                if newline {
                    self.pending.push_back(b'\n');
                }
            }
            Some((refusal, instead)) => {
                if !self.logged {
                    self.logged = true;
                    tracing::warn!(
                        refused = %refusal.named(None),
                        "a client message was refused: {}; later ones are logged at debug",
                        refusal.reason(None)
                    );
                } else {
                    tracing::debug!("another client message was refused");
                }
                if let Some(instead) = instead {
                    self.pending.extend(instead);
                    self.pending.push_back(b'\n');
                }
            }
        }
    }
}

// No `UntrustedParser` of its own: what it parses is [`KeyScan`]'s and
// serde_json's, and [`refuse_lines`], which the `repeated_keys` fuzz target
// drives, runs the same per-line rule.

/// What a client's refused line becomes: `None` when it is not refused;
/// else why, and the line rmcp gets instead, if any (#336; F6 and F7 of the
/// architect's review of #339). The whole line is read first, so its
/// top-level `id`s are counted to its end:
/// - a batch, or a message with more than one top-level `id`, or one whose
///   id is neither a string nor a number: `[]`, which rmcp answers with
///   `-32600` and no id, as it answers any batch: an id that cannot be told
///   is never guessed;
/// - a request (a top-level `method` and one string or number `id`): a
///   request for [`REFUSED_METHOD`] with that id, which the front end
///   refuses with `-32600`;
/// - a notification (a `method` and no `id`): dropped;
/// - an answer (no `method`), to one of callgate's own requests: never made
///   a request, which the front end would answer into the client's id space.
///   With one string or number `id`, it becomes, for rmcp, a JSON-RPC error
///   for that id (`-32600`), so callgate's request fails at once and
///   nothing of the answer is read: an approval it answered is not
///   approved, and expires. With no `id` that can be told, it is dropped
///   (F7, as ruled on #339).
fn refused_line(line: &[u8]) -> Option<(Refusal, Option<Vec<u8>>)> {
    let mut scan = KeyScan::new();
    for &byte in line {
        scan.byte(byte);
    }
    let refusal = scan.refused()?.clone();
    let batch = line.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'[');
    let ids = scan.top_level_ids();
    if !batch && !scan.has_method() {
        // An answer: none of it is passed on, only that it was refused.
        let error = scan.top_level_id().map(|id| {
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32600, "message": REFUSED_ANSWER},
            })
            .to_string()
            .into_bytes()
        });
        return Some((refusal, error));
    }
    if batch || ids > 1 {
        return Some((refusal, Some(b"[]".to_vec())));
    }
    let instead = match scan.top_level_id() {
        Some(id) => Some(
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": REFUSED_METHOD,
                "params": {"reason": refusal.reason(None)},
            })
            .to_string()
            .into_bytes(),
        ),
        None if ids == 1 => Some(b"[]".to_vec()),
        None => None,
    };
    Some((refusal, instead))
}

/// What [`RefusingLines`] passes on for `input`, a client's stdio input,
/// read whole: each line that repeats a key replaced or dropped
/// ([`refused_line`]), every other line as it is. For the `repeated_keys`
/// fuzz target.
pub fn refuse_lines(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut lines = input.split(|b| *b == b'\n').peekable();
    while let Some(line) = lines.next() {
        let newline = lines.peek().is_some();
        match refused_line(line) {
            None => {
                out.extend_from_slice(line);
                if newline {
                    out.push(b'\n');
                }
            }
            Some((_, Some(instead))) => {
                out.extend(instead);
                out.push(b'\n');
            }
            Some((_, None)) => {}
        }
    }
    out
}

impl<R: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for RefusingLines<R> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::{Poll, ready};
        let this = &mut *self;
        loop {
            if !this.pending.is_empty() {
                let take = this.pending.len().min(buf.remaining());
                let chunk: Vec<u8> = this.pending.drain(..take).collect();
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            let mut read = [0u8; 8192];
            let mut read_buf = tokio::io::ReadBuf::new(&mut read);
            ready!(std::pin::Pin::new(&mut this.inner).poll_read(cx, &mut read_buf))?;
            let filled = read_buf.filled();
            if filled.is_empty() {
                // The end of the input: a last line without its `\n`.
                if !this.line.is_empty() {
                    this.finish_line(false);
                    continue;
                }
                return Poll::Ready(Ok(()));
            }
            for &byte in filled {
                if this.overflow {
                    this.pending.push_back(byte);
                    if byte == b'\n' {
                        this.overflow = false;
                    }
                } else if byte == b'\n' {
                    this.finish_line(true);
                } else {
                    this.line.push(byte);
                    if this.line.len() > crate::listing::MAX_MESSAGE_BYTES {
                        this.overflow = true;
                        this.pending.extend(std::mem::take(&mut this.line));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tru_003_a_clients_refused_line_is_answered_by_its_id_or_none() {
        let refused = |line: &str| String::from_utf8(refuse_lines(line.as_bytes())).expect("utf-8");
        // A request: the refusal method, with its id.
        let request =
            refused(r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"a":1,"a":2}}"#);
        assert!(
            request.contains(REFUSED_METHOD) && request.contains(r#""id":7"#),
            "{request}"
        );
        // F1: its own id repeated at the top: answered with no id, never the last.
        assert_eq!(
            refused(r#"{"jsonrpc":"2.0","id":31,"id":32,"method":"x"}"#),
            "[]\n"
        );
        // An `id` repeated deeper is just a key: the request keeps its id.
        let deep = refused(r#"{"jsonrpc":"2.0","id":9,"method":"x","params":{"id":1,"id":2}}"#);
        assert!(deep.contains(r#""id":9"#), "{deep}");
        // F2: a batch, answered as any batch is.
        assert_eq!(
            refused(r#"[{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":1,"a":2}}]"#),
            "[]\n"
        );
        // A notification: dropped.
        assert_eq!(
            refused(r#"{"jsonrpc":"2.0","method":"x","params":{"a":1,"a":2}}"#),
            ""
        );
        // Clean lines pass byte for byte, around a refused one.
        let clean = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\"}";
        let input = format!("{clean}\n{{\"a\":1,\"a\":2}}\n{clean}");
        assert_eq!(refused(&input), format!("{clean}\n{clean}"));
    }

    #[test]
    fn tru_003_keys_compare_after_unescaping_and_utf8() {
        assert_eq!(repeated_key(br#"{"a":1,"\u0061":2}"#), Some("a".to_owned()));
        assert_eq!(
            repeated_key("{\"é\":1,\"\\u00e9\":2}".as_bytes()),
            Some("é".to_owned())
        );
        assert_eq!(
            repeated_key(br#"{"\ud83d\ude00":1,"\ud83d\ude00":2}"#),
            Some("😀".to_owned())
        );
        assert_eq!(repeated_key(br#"{"a":{"b":1},"c":{"b":2}}"#), None);
        assert_eq!(repeated_key(br#"{"a":"x\"a","a\"":1}"#), None);
        assert_eq!(repeated_key(br#"[{"a":1},{"a":1}]"#), None);
        assert_eq!(repeated_key(br#"{"a":[1,{"a":2}],"b":3}"#), None);
        assert_eq!(repeated_key(br#"{"a":[1,2],"a":3}"#), Some("a".to_owned()));
    }

    /// The scan's own bound on one object of a million keys (finding 1 of
    /// the review of #366).
    const MILLION_LIMIT: std::time::Duration = std::time::Duration::from_secs(120);

    #[test]
    fn tru_003_the_key_scan_is_linear_at_a_million_keys() {
        // One object of 1,000,000 distinct keys, about 12 MB, under the
        // transport's bound, scanned with no `serve` and no transport, so
        // the box's load moves the time only by a small factor. The key set
        // makes the scan linear: 4.5 to 6.2 s for each object in a debug
        // build at load 19, well under `MILLION_LIMIT`. A scan that compared
        // each key with every key before it (a `Vec` in place of the
        // `HashSet`) does 5 * 10^11 comparisons here, 100 times the
        // 100,000-key case of `tru_003_many_distinct_keys_pass_at_once`: it
        // took 3,588 s on the distinct object at load 5 to 18, so it fails
        // by the limit at any load.
        const KEYS: usize = 1_000_000;
        let object = |last: &str| {
            let mut object = String::with_capacity(13 * KEYS);
            object.push('{');
            for n in 0..KEYS - 1 {
                object.push_str(&format!(r#""k{n}":0,"#));
            }
            object.push_str(&format!(r#""{last}":0}}"#));
            object
        };
        // Distinct keys: nothing is refused.
        let distinct = object(&format!("k{}", KEYS - 1));
        assert!(
            distinct.len() < crate::listing::MAX_MESSAGE_BYTES,
            "{} bytes",
            distinct.len()
        );
        let started = std::time::Instant::now();
        assert_eq!(repeated_key(distinct.as_bytes()), None);
        let took = started.elapsed();
        assert!(took < MILLION_LIMIT, "distinct: took {took:?}");
        // The last key repeats the first: the scan reads to the end and
        // answers it, so the test cannot pass by not scanning.
        let repeated = object("k0");
        let started = std::time::Instant::now();
        assert_eq!(repeated_key(repeated.as_bytes()), Some("k0".to_owned()));
        let took = started.elapsed();
        assert!(took < MILLION_LIMIT, "repeated: took {took:?}");
    }
}
