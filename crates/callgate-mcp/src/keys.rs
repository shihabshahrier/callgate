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
        }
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
        if let Some(Frame::Object { keys, .. }) = self.frames.last_mut()
            && let Some(repeated) = keys.replace(key)
        {
            self.repeated = Some(named(&repeated));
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

#[cfg(test)]
mod tests {
    use super::*;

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
