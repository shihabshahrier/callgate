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

/// Most bytes of a repeated key a refusal names, its escapes included.
pub const MAX_NAMED_KEY_BYTES: usize = 1_024;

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

/// One message's scan (see the module docs).
#[derive(Debug)]
pub struct KeyScan {
    frames: Vec<Frame>,
    /// Inside a string, and whether it is a key.
    string: Option<bool>,
    escape: Escape,
    /// The key being read, as UTF-16 code units.
    key: Vec<u16>,
    /// The bytes of a UTF-8 character not complete yet.
    pending: Vec<u8>,
    /// The first repeated key, named, once found.
    repeated: Option<String>,
    /// How many objects and arrays were open around it: 1 for a key of the
    /// message's top-level object.
    repeated_depth: usize,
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
            string: None,
            escape: Escape::None,
            key: Vec::new(),
            pending: Vec::new(),
            repeated: None,
            repeated_depth: 0,
        }
    }

    /// The repeated key and its depth (1: the top-level object's), once
    /// one is found.
    pub fn repeated_at(&self) -> Option<(&str, usize)> {
        self.repeated
            .as_deref()
            .map(|key| (key, self.repeated_depth))
    }

    /// The first repeated key, named escaped and bounded, once one is found.
    pub fn repeated(&self) -> Option<&str> {
        self.repeated.as_deref()
    }

    /// Takes one byte of the message. Returns the repeated key the first
    /// time one is found; after that, the scan reads nothing more.
    pub fn byte(&mut self, byte: u8) -> Option<&str> {
        if self.repeated.is_some() {
            return None;
        }
        match self.string {
            Some(is_key) => self.in_string(byte, is_key),
            None => self.outside(byte),
        }
        self.repeated.as_deref()
    }

    fn outside(&mut self, byte: u8) {
        match byte {
            b'{' => self.frames.push(Frame::Object {
                keys: HashSet::new(),
                expect_key: true,
            }),
            b'[' => self.frames.push(Frame::Array),
            b'}' | b']' => {
                self.frames.pop();
            }
            b',' => {
                if let Some(Frame::Object { expect_key, .. }) = self.frames.last_mut() {
                    *expect_key = true;
                }
            }
            b':' => {
                if let Some(Frame::Object { expect_key, .. }) = self.frames.last_mut() {
                    *expect_key = false;
                }
            }
            b'"' => {
                let is_key = matches!(
                    self.frames.last(),
                    Some(Frame::Object {
                        expect_key: true,
                        ..
                    })
                );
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
        let depth = self.frames.len();
        if let Some(Frame::Object { keys, .. }) = self.frames.last_mut()
            && let Some(repeated) = keys.replace(key)
        {
            self.repeated = Some(named(&repeated));
            self.repeated_depth = depth;
        }
    }
}

/// `key`, as a log or an error names it: control characters escaped, at
/// most [`MAX_NAMED_KEY_BYTES`] bytes.
fn named(key: &[u16]) -> String {
    let text = String::from_utf16_lossy(key);
    let mut out = String::new();
    for c in text.chars() {
        let shown: String = if c.is_control() {
            c.escape_default().collect()
        } else {
            c.to_string()
        };
        if out.len() + shown.len() > MAX_NAMED_KEY_BYTES - 3 {
            out.push('…');
            break;
        }
        out.push_str(&shown);
    }
    out
}

/// The first key `message` repeats in one of its objects, at any depth,
/// named escaped and bounded; `None` when it repeats none (TRU-003, the
/// ruling on #336).
pub fn repeated_key(message: &[u8]) -> Option<String> {
    let mut scan = KeyScan::new();
    for &byte in message {
        if let Some(key) = scan.byte(byte) {
            return Some(key.to_owned());
        }
    }
    None
}

/// The method a client's message with a repeated key is replaced by, so
/// the front end answers its request with `-32600` (invalid request).
pub(crate) const REFUSED_METHOD: &str = "callgate/refused-repeated-key";

/// A client's stdio input, read a line at a time before rmcp: a line that
/// repeats a key becomes a request for [`REFUSED_METHOD`] with the same id,
/// which the front end refuses, or is dropped when it has no id (TRU-003,
/// the ruling on #336). A line longer than the bound on one message passes
/// as it is, for rmcp to refuse.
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
            Some((key, instead)) => {
                if !self.logged {
                    self.logged = true;
                    tracing::warn!(
                        key = %key,
                        "a client message that repeats a key in one of its objects was refused: a \
                         message must read one way; later ones are logged at debug"
                    );
                } else {
                    tracing::debug!("another client message with a repeated key was refused");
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

/// What a client's line that repeats a key becomes: `None` when it repeats
/// none; else the key, and the line rmcp gets instead, if any (#336):
/// - a request (an object with a string or number `id`): a request for
///   [`REFUSED_METHOD`] with that id, which the front end refuses with
///   `-32600`;
/// - a batch, or a message whose own `id` repeats at the top level: `[]`,
///   which rmcp answers with `-32600` and no id, as it answers any batch,
///   since an id that cannot be told must not be guessed (F1 and F2 of the
///   tester's review of #339);
/// - anything else (a notification): nothing, dropped.
fn refused_line(line: &[u8]) -> Option<(String, Option<Vec<u8>>)> {
    let mut scan = KeyScan::new();
    for &byte in line {
        if scan.byte(byte).is_some() {
            break;
        }
    }
    let (key, depth) = scan.repeated_at()?;
    let key = key.to_owned();
    let batch = line.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'[');
    if batch || (depth == 1 && key == "id") {
        return Some((key, Some(b"[]".to_vec())));
    }
    let id = serde_json::from_slice::<serde_json::Value>(line)
        .ok()
        .and_then(|message| message.get("id").cloned())
        .filter(|id| id.is_string() || id.is_number());
    let instead = id.map(|id| {
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": REFUSED_METHOD,
            "params": {"key": key},
        })
        .to_string()
        .into_bytes()
    });
    Some((key, instead))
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
}
