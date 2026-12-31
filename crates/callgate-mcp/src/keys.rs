//! Repeated keys in a protocol message (TRU-003, the ruling on #336). A
//! message whose object repeats a key, at any depth, reads two ways: serde
//! refuses a typed struct with it, while a free-form map keeps the last
//! value, so one message could be one thing to callgate and another to a
//! client or server. callgate's own scans refuse such a message before
//! rmcp reads it, so every protocol message has one reading.
//!
//! An object with a key serde_json keeps for itself can read as something
//! else too: as a number, or not at all (#588,
//! `callgate_proto::private_key`).
//! The same scan refuses it, with a reason of its own.
//!
//! [`KeyScan`] reads a message one byte at a time, in one pass: it keeps
//! the keys of each object still open, compared after JSON unescaping (so
//! `"a"` and `"\u0061"` repeat), and nothing else. Its memory is bounded by
//! the message's size, and the scan is linear in it.

use std::collections::{HashSet, VecDeque};

use crate::LineRedactor;
use crate::error::quoted_start;
use callgate_proto::private_key::{PREFIX, private_name};
use rmcp::RoleServer;
use rmcp::model::{ErrorData, RequestId};
use rmcp::service::{RxJsonRpcMessage, TxJsonRpcMessage};
use rmcp::transport::Transport;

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
    /// One of its objects has a key serde_json keeps for itself, named as
    /// [`private_name`] names it (#588).
    PrivateKey(&'static str),
    /// It nests [`MAX_NESTING`] + 1 deep or more.
    TooDeep,
    /// As parsed, it holds a float that is not finite: a number its field
    /// cannot hold, which would be written back as `null` (#742;
    /// [`crate::parsed_refusal`]). Found after the parse, not by the scan.
    NotFinite,
}

impl Refusal {
    /// What refused it, as a message or a log line names it: the key
    /// redacted with `redactor`, its control and invisible characters
    /// escaped, cut at 64 characters with no part of a secret at the cut
    /// (F3); or the nesting.
    pub fn named(&self, redactor: Option<&dyn LineRedactor>) -> String {
        match self {
            Self::RepeatedKey { key, cut } => quoted_start(key, *cut, redactor),
            Self::PrivateKey(name) => (*name).to_owned(),
            Self::TooDeep => format!("nesting deeper than {MAX_NESTING}"),
            Self::NotFinite => "a number its field cannot hold".to_owned(),
        }
    }

    /// What the client that sent the message is told: callgate's own text,
    /// with no key or value of the message in it (the ruling 8133303546 on
    /// #588). A private key is named from callgate's list of them.
    pub(crate) fn told(&self) -> String {
        let reason = match self {
            Self::RepeatedKey { .. } => {
                "it repeats a key in one of its objects, so it reads two ways".to_owned()
            }
            Self::PrivateKey(_) | Self::TooDeep | Self::NotFinite => self.reason(None),
        };
        format!("callgate refused the message: {reason}")
    }

    /// Why, as one clause: "it repeats the key `k` in one of its objects, so
    /// it reads two ways", that it has a key serde_json keeps for
    /// itself, or that it nests too deep.
    pub fn reason(&self, redactor: Option<&dyn LineRedactor>) -> String {
        match self {
            Self::RepeatedKey { .. } => format!(
                "it repeats the key `{}` in one of its objects, so it reads two ways",
                self.named(redactor)
            ),
            Self::PrivateKey(name) => {
                format!(
                    "one of its objects has the key `{name}`, which serde_json keeps for itself"
                )
            }
            Self::TooDeep => {
                format!("it nests deeper than {MAX_NESTING}, which callgate does not read")
            }
            Self::NotFinite => {
                "it holds a number its field cannot hold, which would read as infinity".to_owned()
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

    /// The message's one top-level `id`, when it is a string or a whole
    /// number a JSON-RPC id can be ([`RequestId`]); `None` when there is
    /// more than one, or it is anything else: an id that cannot be told is
    /// never guessed (F1, F6; the ruling 8133303546 on #588).
    pub(crate) fn top_level_id(&self) -> Option<RequestId> {
        if self.ids != 1 {
            return None;
        }
        match serde_json::from_slice(self.id.as_deref()?).ok()? {
            serde_json::Value::String(id) => Some(RequestId::String(id.into())),
            serde_json::Value::Number(id) => id.as_i64().map(RequestId::Number),
            _ => None,
        }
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
        // The prefix is ASCII: as many units as bytes.
        let start = key.iter().copied().take(PREFIX.len());
        let private = start.eq(PREFIX.encode_utf16());
        if private && let Some(name) = private_name(&String::from_utf16_lossy(&key)) {
            self.refuse(Refusal::PrivateKey(name));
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
/// has a key serde_json keeps for itself (#588), or it nests too deep;
/// `None` when none does (TRU-003, the ruling on #336; F4 of the review of
/// #339).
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
/// characters, the key serde_json keeps for itself, or the nesting; `None`
/// when nothing does.
pub fn repeated_key(message: &[u8]) -> Option<String> {
    refusal(message).map(|refusal| refusal.named(None))
}

/// What callgate's own request gets when the client's answer to it is
/// refused (F7): the answer's content is not quoted.
pub(crate) const REFUSED_ANSWER: &str = "callgate refused the client's answer: it repeats a key in \
                                         one of its objects, has a key serde_json keeps for itself, \
                                         nests too deep, or holds a number its field cannot hold, so it \
                                         was not read";

/// Whether `error`, a client's answer to callgate's own request, is the one
/// callgate made of an answer it refused (F7; [`REFUSED_ANSWER`]): the
/// answer repeated a key or nested too deep, and was not read.
pub fn is_refused_answer(error: &rmcp::service::ServiceError) -> bool {
    matches!(error, rmcp::service::ServiceError::McpError(data) if data.message == REFUSED_ANSWER)
}

/// The answers to a client's refused requests and lines that are not JSON,
/// for [`Answering`] to send: each request's id, when it can be told, and
/// the error the client is told.
type Answers = std::sync::Arc<std::sync::Mutex<VecDeque<(Option<RequestId>, ErrorData)>>>;

/// What a client's line that is not JSON is told (#453): JSON-RPC 2.0's
/// parse error, with `id: null`.
pub(crate) const NOT_JSON: &str = "callgate could not read the line: it is not JSON, it is cut \
                                   short, or it has a byte that is not UTF-8";

/// A client's stdio input, read a line at a time before rmcp: a line that
/// repeats a key, has one serde_json keeps for itself, or nests too deep, is
/// taken out as [`refused_line`] says (TRU-003, the ruling on #336; F6 and
/// F7 of the architect's review of #339). In short: a request is answered
/// `-32600` by [`Answering`], and nothing of it reaches rmcp (#588); an
/// answer to one of callgate's own requests becomes a JSON-RPC error for
/// that request ([`REFUSED_ANSWER`]), so it fails at once; and a
/// notification is dropped. A line that is not JSON is answered `-32700`
/// with `id: null`, one answer for each, and nothing of it reaches rmcp,
/// which would drop it unanswered (#453); a line of white space alone is no
/// message, and passes. A line longer than the bound on one message passes
/// as it is, for rmcp to refuse.
pub(crate) struct RefusingLines<R> {
    inner: R,
    line: Vec<u8>,
    /// Bytes ready for rmcp.
    pending: VecDeque<u8>,
    /// The line passed the bound: the rest of it passes as it is.
    overflow: bool,
    /// Whether a refused message was logged: once at `warn`, then `debug`.
    /// Shared with [`Answering`], which refuses after rmcp's parse (#742).
    logged: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Nothing more is read while one waits to be sent.
    answers: Answers,
}

impl<R> RefusingLines<R> {
    fn new(
        inner: R,
        answers: Answers,
        logged: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        Self {
            answers,
            inner,
            line: Vec::new(),
            pending: VecDeque::new(),
            overflow: false,
            logged,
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
            Some((None, Becomes::Answered(None))) => {
                tracing::debug!("a client line that is not JSON was answered with a parse error");
                waiting(&self.answers).push_back((None, ErrorData::parse_error(NOT_JSON, None)));
            }
            Some((None, _)) => {}
            Some((Some(refusal), becomes)) => {
                log_refused(&self.logged, &refusal);
                match becomes {
                    Becomes::Answered(id) => waiting(&self.answers)
                        .push_back((id, ErrorData::invalid_request(refusal.told(), None))),
                    Becomes::Line(instead) => {
                        self.pending.extend(instead);
                        self.pending.push_back(b'\n');
                    }
                    Becomes::Nothing => {}
                }
            }
        }
    }
}

// No `UntrustedParser` of its own: what it parses is [`KeyScan`]'s and
// serde_json's, and [`refuse_lines`], which the `repeated_keys` fuzz target
// drives, runs the same per-line rule.

/// What a client's refused line becomes.
#[derive(Debug, PartialEq, Eq)]
enum Becomes {
    /// It is answered with this id, or without one, and rmcp gets nothing.
    Answered(Option<RequestId>),
    /// rmcp gets this line in its place.
    Line(Vec<u8>),
    /// It is dropped.
    Nothing,
}

/// `None` when a client's `line` is not refused; else why, and what becomes
/// of it (#336; F6 and F7 of the architect's review of #339; #588). A line
/// that is not JSON (#453) has no refusal of the key scan's, and is answered
/// without an `id` with a parse error: JSON-RPC 2.0 reads no id from it.
/// Nesting too deep is the key scan's refusal, though serde_json refuses it
/// too. Otherwise the whole line is read first, so its top-level `id`s are
/// counted to its end:
/// - a request (a top-level `method` and an `id`): answered with its one
///   `id`, or without one when that cannot be told
///   ([`KeyScan::top_level_id`]);
/// - a batch: answered without an `id`, as rmcp answers any batch;
/// - a notification (a `method` and no `id`): dropped;
/// - an answer (no `method`), to one of callgate's own requests: never
///   answered, which would be into the client's id space. With one `id` that
///   can be told, it becomes, for rmcp, a JSON-RPC error for that id
///   (`-32600`), so callgate's request fails at once and nothing of the
///   answer is read: an approval it answered is not approved, and expires.
///   With none, it is dropped (F7, as ruled on #339).
fn refused_line(line: &[u8]) -> Option<(Option<Refusal>, Becomes)> {
    if crate::syntax::read_line(line) == (crate::syntax::Read::NotJson { too_deep: false }) {
        return Some((None, Becomes::Answered(None)));
    }
    let mut scan = KeyScan::new();
    for &byte in line {
        scan.byte(byte);
    }
    let refusal = scan.refused()?.clone();
    let batch = line.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'[');
    let becomes = if batch {
        Becomes::Answered(None)
    } else if !scan.has_method() {
        // None of the answer is passed on, only that it was refused.
        scan.top_level_id().map_or(Becomes::Nothing, |id| {
            let error = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32600, "message": REFUSED_ANSWER},
            });
            Becomes::Line(error.to_string().into_bytes())
        })
    } else if scan.top_level_ids() == 0 {
        Becomes::Nothing
    } else {
        Becomes::Answered(scan.top_level_id())
    };
    Some((Some(refusal), becomes))
}

/// What [`RefusingLines`] passes on for `input`, a client's stdio input,
/// read whole: each refused line, and each line that is not JSON (#453),
/// taken out, or replaced when it is a refused answer ([`refused_line`]),
/// every other line as it is. For the `repeated_keys` fuzz target.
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
            Some((_, Becomes::Line(instead))) => {
                out.extend(instead);
                out.push(b'\n');
            }
            Some((_, Becomes::Answered(_) | Becomes::Nothing)) => {}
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
            // [`Answering`] sends it, then reads on.
            if !waiting(&this.answers).is_empty() {
                return Poll::Pending;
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

/// Logs a client's refused message: the first at `warn`, with why, and the
/// later ones at `debug`.
fn log_refused(logged: &std::sync::atomic::AtomicBool, refusal: &Refusal) {
    if logged.swap(true, std::sync::atomic::Ordering::Relaxed) {
        tracing::debug!("another client message was refused");
    } else {
        tracing::warn!(
            refused = %refusal.named(None),
            "a client message was refused: {}; later ones are logged at debug",
            refusal.reason(None)
        );
    }
}

fn waiting(
    answers: &Answers,
) -> std::sync::MutexGuard<'_, VecDeque<(Option<RequestId>, ErrorData)>> {
    answers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A client's stdio transport over [`RefusingLines`], which answers each
/// refused request itself. rmcp never sees one: it would hold it to what a
/// 2026-07-28 request must carry and say that is missing, or open a session
/// on it (#588). So a refused first message chooses no kind of session.
pub(crate) struct Answering<T> {
    inner: T,
    answers: Answers,
    logged: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// An answer still being written. It is kept here, since rmcp may drop
    /// a [`receive`](Transport::receive) half-way and call it again.
    sending: Option<std::pin::Pin<Box<dyn Future<Output = ()> + Send>>>,
}

/// The transport of a client that writes `input` and reads `output`.
pub(crate) fn stdio<R, W>(input: R, output: W) -> impl Transport<RoleServer, Error = std::io::Error>
where
    R: tokio::io::AsyncRead + Send + Unpin + 'static,
    W: tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    let answers = Answers::default();
    let logged = std::sync::Arc::default();
    let lines = RefusingLines::new(input, answers.clone(), std::sync::Arc::clone(&logged));
    let output = NullParseErrorIds::new(output);
    Answering {
        inner: rmcp::transport::async_rw::AsyncRwTransport::new(lines, output),
        answers,
        logged,
        sending: None,
    }
}

/// The start of a parse error with no `id` as rmcp's codec writes it: one
/// line of compact JSON, its fields in this order.
const PARSE_ERROR_START: &[u8] = br#"{"jsonrpc":"2.0","error":{"code":-32700,"#;
/// The same, with JSON-RPC 2.0's `"id":null`.
const NULL_ID_START: &[u8] = br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"#;

/// A client's stdio output under rmcp's codec, which writes each message as
/// one line of compact JSON. rmcp leaves an error's `id` out when it has
/// none; JSON-RPC 2.0 has a parse error's `id` `null`, as answer 3 on #453
/// does, so a `-32700` with no `id` (callgate's answer to a line that is not
/// JSON, [`NOT_JSON`]) is written with `"id":null`. Every other line passes
/// as it is: a refused request's `-32600` keeps no `id` key (#588). It holds
/// at most what rmcp wrote since the last time the client took it, plus the
/// start of one line.
pub(crate) struct NullParseErrorIds<W> {
    inner: W,
    /// Bytes for `inner`, as they are to be written.
    out: VecDeque<u8>,
    /// The start of the line being written, while it may be a parse error's.
    start: Vec<u8>,
    /// Whether the line being written is known not to start so, or was
    /// rewritten already.
    decided: bool,
}

impl<W> NullParseErrorIds<W> {
    pub(crate) fn new(inner: W) -> Self {
        Self {
            inner,
            out: VecDeque::new(),
            start: Vec::new(),
            decided: false,
        }
    }

    fn push(&mut self, byte: u8) {
        if self.decided {
            self.out.push_back(byte);
            self.decided = byte != b'\n';
            return;
        }
        self.start.push(byte);
        if byte == b'\n' || !PARSE_ERROR_START.starts_with(&self.start) {
            self.out.extend(self.start.drain(..));
            self.decided = byte != b'\n';
        } else if self.start.len() == PARSE_ERROR_START.len() {
            self.start.clear();
            self.out.extend(NULL_ID_START);
            self.decided = true;
        }
    }
}

impl<W: tokio::io::AsyncWrite + Unpin> NullParseErrorIds<W> {
    /// Writes out what is ready for `inner`.
    fn drain(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        use std::task::{Poll, ready};
        while !self.out.is_empty() {
            let (ready_bytes, _) = self.out.as_slices();
            let written = ready!(std::pin::Pin::new(&mut self.inner).poll_write(cx, ready_bytes))?;
            if written == 0 {
                return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
            }
            self.out.drain(..written);
        }
        Poll::Ready(Ok(()))
    }
}

impl<W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for NullParseErrorIds<W> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::ready!(self.drain(cx))?;
        for &byte in buf {
            self.push(byte);
        }
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::ready!(self.drain(cx))?;
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = &mut *self;
        this.out.extend(this.start.drain(..));
        std::task::ready!(this.drain(cx))?;
        std::pin::Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<T: Transport<RoleServer>> Transport<RoleServer> for Answering<T> {
    type Error = T::Error;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleServer>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        self.inner.send(item)
    }

    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleServer>> {
        use std::task::Poll;
        loop {
            if let Some(sending) = &mut self.sending {
                sending.await;
                self.sending = None;
            }
            let next = waiting(&self.answers).pop_front();
            if let Some((id, error)) = next {
                let sending = self
                    .inner
                    .send(TxJsonRpcMessage::<RoleServer>::error(error, id));
                // A write that fails means the client left, which ends the
                // session where stdout is watched.
                self.sending = Some(Box::pin(async move { drop(sending.await) }));
                continue;
            }
            // The transport's own `receive` may be dropped and called again,
            // as rmcp does.
            let answers = &self.answers;
            let mut receive = std::pin::pin!(self.inner.receive());
            let received = std::future::poll_fn(|cx| match receive.as_mut().poll(cx) {
                Poll::Ready(message) => Poll::Ready(Some(message)),
                Poll::Pending if !waiting(answers).is_empty() => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            })
            .await;
            let Some(message) = received else {
                continue;
            };
            let message = message?;
            // TRU-003 (#742): a float that is not finite is found only once
            // rmcp has parsed the message. It is refused as a line the scan
            // refuses ([`refused_line`]): a request is answered `-32600`, an
            // answer becomes an error for its id, and the rest is dropped.
            let Some(refusal) = crate::parsed_refusal(&message) else {
                return Some(message);
            };
            log_refused(&self.logged, &refusal);
            match message {
                rmcp::model::JsonRpcMessage::Request(request) => {
                    waiting(&self.answers).push_back((
                        Some(request.id),
                        ErrorData::invalid_request(refusal.told(), None),
                    ));
                }
                rmcp::model::JsonRpcMessage::Response(response) => {
                    return Some(RxJsonRpcMessage::<RoleServer>::error(
                        ErrorData::invalid_request(REFUSED_ANSWER, None),
                        Some(response.id),
                    ));
                }
                rmcp::model::JsonRpcMessage::Notification(_)
                | rmcp::model::JsonRpcMessage::Error(_) => {}
            }
        }
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.close()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tru_003_nothing_of_a_clients_refused_line_is_passed_on() {
        let refused = |line: &str| String::from_utf8(refuse_lines(line.as_bytes())).expect("utf-8");
        // A request, one with two ids and a batch: each is answered without
        // rmcp (#588; `tru_003_a_refused_message_gets_its_own_id_back_or_none`).
        for line in [
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"a":1,"a":2}}"#,
            r#"{"jsonrpc":"2.0","id":31,"id":32,"method":"x"}"#,
            r#"{"jsonrpc":"2.0","id":9,"method":"x","params":{"id":1,"id":2}}"#,
            r#"[{"jsonrpc":"2.0","id":1,"method":"x","params":{"a":1,"a":2}}]"#,
        ] {
            assert_eq!(refused(line), "", "{line}");
        }
        // An answer: the error it becomes, with its id and nothing else of it.
        let answer = refused(r#"{"jsonrpc":"2.0","id":3,"result":{"a":"x","a":"y"}}"#);
        let answer: serde_json::Value = serde_json::from_str(&answer).expect("one JSON line");
        assert_eq!(
            answer,
            serde_json::json!({"jsonrpc": "2.0", "id": 3, "error": {"code": -32600, "message": REFUSED_ANSWER}})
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

    /// rmcp drops `receive` whenever another branch of its loop is ready. An
    /// answer that waits then for the writer, behind another message, is
    /// still sent by the next `receive`, whole and once (#588).
    #[tokio::test]
    async fn tru_003_a_refusal_that_waits_for_the_writer_outlives_a_dropped_receive() {
        use futures_util::FutureExt as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (mut client_input, input) = tokio::io::duplex(1024);
        // A pipe so small that the first message fills it.
        let (output, mut client_output) = tokio::io::duplex(16);
        let mut transport = stdio(input, output);
        let text = "a message longer than the pipe holds";
        let mut first = Box::pin(transport.send(TxJsonRpcMessage::<RoleServer>::error(
            ErrorData::internal_error(text, None),
            Some(RequestId::Number(1)),
        )));
        assert!(
            first.as_mut().now_or_never().is_none(),
            "the write is in flight"
        );

        let refused = br#"{"jsonrpc":"2.0","id":7,"method":"a","method":"b"}"#;
        client_input.write_all(refused).await.unwrap();
        client_input.write_all(b"\n").await.unwrap();
        assert!(
            transport.receive().now_or_never().is_none(),
            "the answer waits for the writer"
        );
        drop(client_input);

        let mut written = String::new();
        let (read, ()) = tokio::join!(client_output.read_to_string(&mut written), async move {
            first.await.unwrap();
            assert!(transport.receive().await.is_none(), "the input has ended");
        });
        read.unwrap();
        let lines: Vec<serde_json::Value> = written
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 2, "{written}");
        assert_eq!(lines[0]["id"], 1);
        assert_eq!(lines[0]["error"]["message"], text);
        assert_eq!(lines[1]["id"], 7);
        assert_eq!(lines[1]["error"]["code"], -32600);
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

    /// TRU-003 (#742): a client's message with a number its 32-bit float
    /// field cannot hold (`1e39`) would read as infinity, and be written
    /// back with `null` in its place. rmcp gets no such message: a client's
    /// answer becomes a JSON-RPC error for its id ([`REFUSED_ANSWER`]), as
    /// an answer that repeats a key does. A number that narrows to a finite
    /// one passes, and keeps its value.
    #[tokio::test]
    async fn tru_003_a_clients_answer_with_a_number_its_float_cannot_hold_is_refused() {
        use tokio::io::AsyncWriteExt as _;

        let block = r#"{"type":"text","text":"t","annotations":{"priority":1e39}}"#;
        let answers = [
            (
                "one block",
                format!(r#"{{"model":"m","role":"assistant","content":{block}}}"#),
            ),
            (
                "in a list",
                format!(
                    r#"{{"model":"m","role":"assistant","content":[{{"type":"text","text":"a"}},{block}]}}"#
                ),
            ),
            (
                "inside a tool-result block",
                format!(
                    r#"{{"model":"m","role":"user","content":{{"type":"tool_result","toolUseId":"u","content":[{block}]}}}}"#
                ),
            ),
        ];
        let (mut client_input, input) = tokio::io::duplex(1 << 16);
        let (output, _client_output) = tokio::io::duplex(1 << 16);
        let mut transport = stdio(input, output);
        for (n, (what, result)) in answers.iter().enumerate() {
            let line = format!(r#"{{"jsonrpc":"2.0","id":{},"result":{result}}}"#, n + 1);
            client_input.write_all(line.as_bytes()).await.unwrap();
            client_input.write_all(b"\n").await.unwrap();
            let received = transport.receive().await.expect("a message");
            let written = serde_json::to_value(&received).unwrap();
            assert_eq!(written["id"], n + 1, "{what}: {written}");
            assert_eq!(written["error"]["code"], -32600, "{what}: {written}");
            assert_eq!(
                written["error"]["message"], REFUSED_ANSWER,
                "{what}: {written}"
            );
            assert!(!written.to_string().contains("null"), "{what}: {written}");
        }
        let finite = r#"{"jsonrpc":"2.0","id":9,"result":{"model":"m","role":"assistant","content":{"type":"text","text":"t","annotations":{"priority":1e38}}}}"#;
        client_input.write_all(finite.as_bytes()).await.unwrap();
        client_input.write_all(b"\n").await.unwrap();
        let received = transport.receive().await.expect("a message");
        let written = serde_json::to_value(&received).unwrap();
        assert_eq!(written["id"], 9, "{written}");
        let priority = written["result"]["content"]["annotations"]["priority"].as_f64();
        assert!(
            priority.is_some_and(|p| (p - 1e38).abs() < 1e32),
            "the finite value is kept: {written}"
        );
    }

    /// #453, answer 3 of the architect's 8013890575 and rules 2 and 7 of
    /// 8244720795: a client's line that is not JSON (text, a byte that is
    /// not UTF-8 after a readable `id`, JSON cut short, a BOM begun and not
    /// ended, a repeated key in a line cut short) is answered with a parse
    /// error and no `id`, and nothing of it passes on. A line of white space
    /// alone is no message: it passes as it came, unanswered. Nesting too
    /// deep stays the key scan's refusal.
    #[test]
    fn tru_002_a_client_line_that_is_not_json_is_answered_with_a_parse_error() {
        let not_json: [&[u8]; 5] = [
            b"hello, callgate",
            b"{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"ping\",\"x\":\"\xff\"}",
            br#"{"jsonrpc":"2.0","id":12,"method":"tools/li"#,
            b"\xef\xbb{\"jsonrpc\":\"2.0\",\"id\":13,\"method\":\"ping\"}",
            br#"{"jsonrpc":"2.0","id":14,"method":"ping","a":1,"a":2"#,
        ];
        for line in not_json {
            let shown = String::from_utf8_lossy(line);
            assert_eq!(
                refused_line(line),
                Some((None, Becomes::Answered(None))),
                "{shown}"
            );
            assert_eq!(refuse_lines(&[line, b"\n"].concat()), b"", "{shown}");
        }
        for line in [&b""[..], b"   ", b"\t\r", b"\xef\xbb\xbf \t"] {
            assert_eq!(refused_line(line), None, "{line:?}");
            let input = [line, b"\n"].concat();
            assert_eq!(refuse_lines(&input), input);
        }
        let deep = [&b"[".repeat(200)[..], &b"]".repeat(200)].concat();
        assert!(
            matches!(refused_line(&deep), Some((Some(Refusal::TooDeep), _))),
            "{:?}",
            refused_line(&deep)
        );
    }

    /// #453, answer 3: rmcp leaves an error's `id` out when it has none, and
    /// JSON-RPC 2.0 has a parse error's `id` `null`. The client's stdio
    /// writer gives a `-32700` with no `id` its `"id":null`, however rmcp's
    /// codec splits its writes; every other line, a refused request's
    /// `-32600` with no `id` among them (#588), passes as it is.
    #[tokio::test]
    async fn tru_002_a_parse_error_is_written_with_a_null_id() {
        use tokio::io::AsyncWriteExt as _;
        let lines = concat!(
            r#"{"jsonrpc":"2.0","error":{"code":-32700,"message":"not JSON"}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","error":{"code":-32600,"message":"refused"}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"error":{"code":-32700,"message":"has an id"}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":4,"result":{}}"#,
            "\n",
        );
        for chunk in [1, 7, 40, lines.len()] {
            let mut writer = NullParseErrorIds::new(Vec::new());
            for piece in lines.as_bytes().chunks(chunk) {
                writer.write_all(piece).await.expect("write");
            }
            writer.flush().await.expect("flush");
            let written = String::from_utf8(writer.inner).expect("UTF-8");
            let expected = lines.replacen(
                r#"{"jsonrpc":"2.0","error":{"code":-32700,"#,
                r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"#,
                1,
            );
            assert_eq!(written, expected, "chunks of {chunk}");
        }
    }

    /// #453, rule 7 of 8244720795: a client's first line, before
    /// `initialize`, that is not JSON gets its `-32700` with `id: null` too,
    /// and the session goes on: the `initialize` after it reaches rmcp. The
    /// answer is written when rmcp next asks for a message, as rmcp does
    /// at once after each one.
    #[tokio::test]
    async fn tru_002_a_first_client_line_that_is_not_json_is_answered_and_the_session_goes_on() {
        use tokio::io::AsyncReadExt as _;
        let input: &'static [u8] = b"hello, callgate\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"c\",\"version\":\"1\"}}}\n";
        let (output, mut written) = tokio::io::duplex(64 * 1024);
        let mut transport = stdio(input, output);
        let first = tokio::time::timeout(std::time::Duration::from_secs(10), transport.receive())
            .await
            .expect("in time")
            .expect("a message");
        assert!(
            matches!(&first, rmcp::model::JsonRpcMessage::Request(request) if request.id == RequestId::Number(1)),
            "{first:?}"
        );
        let end = tokio::time::timeout(std::time::Duration::from_secs(10), transport.receive())
            .await
            .expect("in time");
        assert!(end.is_none(), "{end:?}");
        drop(transport);
        let mut out = String::new();
        written.read_to_string(&mut out).await.expect("read");
        let answers: Vec<serde_json::Value> = out
            .lines()
            .map(|line| serde_json::from_str(line).expect("JSON"))
            .collect();
        assert_eq!(answers.len(), 1, "{out}");
        assert_eq!(answers[0]["error"]["code"], -32700, "{out}");
        assert_eq!(
            answers[0].get("id"),
            Some(&serde_json::Value::Null),
            "{out}"
        );
    }
}
