//! Whether a message is one JSON text as serde_json reads it (#453).
//!
//! rmcp drops a stdio line serde_json cannot parse (a byte that is not
//! UTF-8, JSON cut short, anything that is not JSON) with a log line at
//! `debug` and nothing else (its issue #938), so the request it answered
//! would wait out its timeout. [`Syntax`] reads a message one byte at a time,
//! in one pass and in fixed memory, and says whether it is a JSON text
//! serde_json reads: RFC 8259's grammar, every string UTF-8 with its `\u`
//! escapes paired as serde_json pairs them when it reads a string, and
//! nesting within serde_json's limit. It keeps no value: one bit for each
//! container open, and where it is in the token it reads.
//!
//! The first byte it refuses is the first at which the bytes so far are no
//! start of any JSON text: whatever follows, serde_json refuses the message.
//! A line cut just after that byte is still one serde_json refuses, so rmcp
//! reads nothing of it.
//!
//! Numbers are checked for their grammar only, as serde_json reads them with
//! its `arbitrary_precision` feature, which `callgate-proto` turns on for the
//! whole build: `1e400` is a number, `01` and `1.` are not.

/// Containers open at most: serde_json refuses a value nested 128 deep, and
/// so does the key scan ([`crate::keys::MAX_NESTING`] is 127).
const MAX_DEPTH: u32 = crate::keys::MAX_NESTING as u32;

/// Where the check is in the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Before a value: at the start, after `:`, or after `,` in an array.
    Value,
    /// After `[`: a value or `]`.
    ValueOrClose,
    /// After `{`: a key or `}`.
    KeyOrClose,
    /// After `,` in an object: a key.
    Key,
    /// After a key: `:`.
    Colon,
    /// After a value: `,` or the container's close, or, at the top level,
    /// only white space.
    After,
    /// In a string.
    Text,
    /// After `\` in a string.
    Escape,
    /// In `\uXXXX`: the hex digits read and their value, and whether it is
    /// the second half of a surrogate pair.
    Hex {
        read: u8,
        value: u16,
        low: bool,
    },
    /// After the first half of a surrogate pair: `\` must come next.
    PairSlash,
    /// Then `u`.
    PairU,
    /// In a character of more than one byte: the bytes still to come, and
    /// the range the next one must be in.
    Utf8 {
        left: u8,
        low: u8,
        high: u8,
    },
    /// In a number: after `-`, a leading `0`, digits, `.`, digits after it,
    /// `e`, the exponent's sign, and its digits.
    Minus,
    Zero,
    Int,
    Dot,
    Frac,
    Exp,
    ExpSign,
    ExpDigits,
    /// In `true`, `false` or `null`: the word, and the bytes of it read.
    Word {
        word: &'static [u8],
        at: u8,
    },
    /// Not a JSON text, whatever follows.
    Broken,
}

/// One message's check (see the module docs).
#[derive(Debug, Clone)]
pub(crate) struct Syntax {
    state: State,
    /// One bit for each container open, the innermost lowest: 1 for an
    /// object, 0 for an array.
    open: u128,
    depth: u32,
    /// Whether the string being read is an object's key.
    key: bool,
    /// Whether it broke on a container past [`MAX_DEPTH`], which the key
    /// scan refuses as nesting too deep.
    too_deep: bool,
}

impl Default for Syntax {
    fn default() -> Self {
        Self::new()
    }
}

impl Syntax {
    /// The check of a new message.
    pub(crate) fn new() -> Self {
        Self {
            state: State::Value,
            open: 0,
            depth: 0,
            key: false,
            too_deep: false,
        }
    }

    /// Takes one byte of the message. Returns `false` once the bytes so far
    /// are no start of a JSON text: the first time, and every time after.
    pub(crate) fn byte(&mut self, byte: u8) -> bool {
        self.state = self.next(byte);
        self.state != State::Broken
    }

    /// Whether the bytes so far are one whole JSON text.
    pub(crate) fn whole(&self) -> bool {
        self.depth == 0
            && matches!(
                self.state,
                State::After | State::Zero | State::Int | State::Frac | State::ExpDigits
            )
    }

    /// Whether the bytes so far are white space only, or none: no message.
    pub(crate) fn blank(&self) -> bool {
        self.state == State::Value && self.depth == 0
    }

    /// Whether it broke on nesting past serde_json's limit, and on nothing
    /// before it.
    pub(crate) fn too_deep(&self) -> bool {
        self.too_deep
    }

    fn next(&mut self, byte: u8) -> State {
        use State::*;
        let space = matches!(byte, b' ' | b'\t' | b'\n' | b'\r');
        match self.state {
            Broken => Broken,
            Value | ValueOrClose if space => self.state,
            Value => self.value(byte),
            ValueOrClose if byte == b']' => self.close(),
            ValueOrClose => self.value(byte),
            KeyOrClose | Key if space => self.state,
            KeyOrClose if byte == b'}' => self.close(),
            KeyOrClose | Key if byte == b'"' => {
                self.key = true;
                Text
            }
            KeyOrClose | Key => Broken,
            Colon if space => Colon,
            Colon if byte == b':' => Value,
            Colon => Broken,
            After => self.after(byte),
            Text => match byte {
                b'"' => self.ended(),
                b'\\' => Escape,
                0x00..=0x1f => Broken,
                0x20..=0x7f => Text,
                0xc2..=0xdf => Utf8 {
                    left: 1,
                    low: 0x80,
                    high: 0xbf,
                },
                0xe0 => Utf8 {
                    left: 2,
                    low: 0xa0,
                    high: 0xbf,
                },
                0xe1..=0xec | 0xee..=0xef => Utf8 {
                    left: 2,
                    low: 0x80,
                    high: 0xbf,
                },
                // No UTF-16 surrogate is a character of UTF-8.
                0xed => Utf8 {
                    left: 2,
                    low: 0x80,
                    high: 0x9f,
                },
                0xf0 => Utf8 {
                    left: 3,
                    low: 0x90,
                    high: 0xbf,
                },
                0xf1..=0xf3 => Utf8 {
                    left: 3,
                    low: 0x80,
                    high: 0xbf,
                },
                0xf4 => Utf8 {
                    left: 3,
                    low: 0x80,
                    high: 0x8f,
                },
                _ => Broken,
            },
            Utf8 { left, low, high } if (low..=high).contains(&byte) => {
                if left == 1 {
                    Text
                } else {
                    Utf8 {
                        left: left - 1,
                        low: 0x80,
                        high: 0xbf,
                    }
                }
            }
            Utf8 { .. } => Broken,
            Escape => match byte {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => Text,
                b'u' => Hex {
                    read: 0,
                    value: 0,
                    low: false,
                },
                _ => Broken,
            },
            Hex { read, value, low } => {
                let Some(digit) = char::from(byte).to_digit(16) else {
                    return Broken;
                };
                // Four hex digits: at most 0xffff.
                let value = (value << 4) | digit as u16;
                if read < 3 {
                    return Hex {
                        read: read + 1,
                        value,
                        low,
                    };
                }
                // serde_json reads a string's escapes paired: a second half
                // alone, or a first half without its second, is refused.
                match (low, value) {
                    (false, 0xdc00..=0xdfff) => Broken,
                    (false, 0xd800..=0xdbff) => PairSlash,
                    (false, _) => Text,
                    (true, 0xdc00..=0xdfff) => Text,
                    (true, _) => Broken,
                }
            }
            PairSlash if byte == b'\\' => PairU,
            PairU if byte == b'u' => Hex {
                read: 0,
                value: 0,
                low: true,
            },
            PairSlash | PairU => Broken,
            Minus => match byte {
                b'0' => Zero,
                b'1'..=b'9' => Int,
                _ => Broken,
            },
            Zero => match byte {
                b'0'..=b'9' => Broken,
                b'.' => Dot,
                b'e' | b'E' => Exp,
                _ => self.after(byte),
            },
            Int => match byte {
                b'0'..=b'9' => Int,
                b'.' => Dot,
                b'e' | b'E' => Exp,
                _ => self.after(byte),
            },
            Dot => match byte {
                b'0'..=b'9' => Frac,
                _ => Broken,
            },
            Frac => match byte {
                b'0'..=b'9' => Frac,
                b'e' | b'E' => Exp,
                _ => self.after(byte),
            },
            Exp => match byte {
                b'+' | b'-' => ExpSign,
                b'0'..=b'9' => ExpDigits,
                _ => Broken,
            },
            ExpSign => match byte {
                b'0'..=b'9' => ExpDigits,
                _ => Broken,
            },
            ExpDigits => match byte {
                b'0'..=b'9' => ExpDigits,
                _ => self.after(byte),
            },
            Word { word, at } if word.get(usize::from(at)) == Some(&byte) => {
                if usize::from(at) + 1 == word.len() {
                    After
                } else {
                    Word { word, at: at + 1 }
                }
            }
            Word { .. } => Broken,
        }
    }

    /// The first byte of a value.
    fn value(&mut self, byte: u8) -> State {
        use State::*;
        match byte {
            b'{' => self.open(true),
            b'[' => self.open(false),
            b'"' => {
                self.key = false;
                Text
            }
            b'-' => Minus,
            b'0' => Zero,
            b'1'..=b'9' => Int,
            b't' => Word {
                word: b"true",
                at: 1,
            },
            b'f' => Word {
                word: b"false",
                at: 1,
            },
            b'n' => Word {
                word: b"null",
                at: 1,
            },
            _ => Broken,
        }
    }

    /// A string ended: a key wants `:`, a value is whole.
    fn ended(&self) -> State {
        if self.key { State::Colon } else { State::After }
    }

    /// The byte after a whole value.
    fn after(&mut self, byte: u8) -> State {
        use State::*;
        let object = self.open & 1 == 1;
        match byte {
            b' ' | b'\t' | b'\n' | b'\r' => After,
            b',' if self.depth > 0 && object => Key,
            b',' if self.depth > 0 => Value,
            b'}' if self.depth > 0 && object => self.close(),
            b']' if self.depth > 0 && !object => self.close(),
            _ => Broken,
        }
    }

    fn open(&mut self, object: bool) -> State {
        if self.depth >= MAX_DEPTH {
            self.too_deep = true;
            return State::Broken;
        }
        self.depth += 1;
        self.open = (self.open << 1) | u128::from(object);
        if object {
            State::KeyOrClose
        } else {
            State::ValueOrClose
        }
    }

    /// Closes the innermost container, which the caller checked is of the
    /// kind its byte closes.
    fn close(&mut self) -> State {
        self.depth -= 1;
        self.open >>= 1;
        State::After
    }
}

/// What a whole line is, as rmcp reads it (#453).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Read {
    /// One JSON text.
    Json,
    /// Nothing but white space, once a UTF-8 BOM rmcp drops is left out:
    /// no message. rmcp skips an empty line, and drops one of white space
    /// alone; neither is counted or answered.
    Blank,
    /// Not one JSON text: serde_json refuses it, and rmcp drops it.
    /// `too_deep` when what breaks it first is nesting past serde_json's
    /// limit, which the key scan refuses on its own.
    NotJson { too_deep: bool },
}

/// UTF-8's byte order mark, which rmcp drops from the start of a line before
/// it parses the line.
const BOM: &[u8] = b"\xef\xbb\xbf";

/// What `line`, without its `\n`, is as rmcp reads it ([`Read`]). rmcp drops
/// one `\r` at the end, which is white space here, and one BOM at the start.
pub(crate) fn read_line(line: &[u8]) -> Read {
    let line = line.strip_prefix(BOM).unwrap_or(line);
    let mut syntax = Syntax::new();
    for &byte in line {
        if !syntax.byte(byte) {
            return Read::NotJson {
                too_deep: syntax.too_deep(),
            };
        }
    }
    if syntax.whole() {
        Read::Json
    } else if syntax.blank() {
        Read::Blank
    } else {
        Read::NotJson { too_deep: false }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::Value;

    /// Whether `bytes` is one JSON text as [`Syntax`] reads it.
    fn is_json(bytes: &[u8]) -> bool {
        let mut syntax = Syntax::new();
        bytes.iter().all(|&byte| syntax.byte(byte)) && syntax.whole()
    }

    /// Whether serde_json reads `bytes` as one value.
    fn serde_reads(bytes: &[u8]) -> bool {
        serde_json::from_slice::<Value>(bytes).is_ok()
    }

    /// The index of the byte [`Syntax`] refuses first, if any.
    fn refused_at(bytes: &[u8]) -> Option<usize> {
        let mut syntax = Syntax::new();
        bytes.iter().position(|&byte| !syntax.byte(byte))
    }

    /// The build reads numbers with `arbitrary_precision`, as the module
    /// says: were it off, `1e400` would be refused by serde_json and read
    /// here, and rmcp would drop a line the scan let through.
    #[test]
    fn tru_002_numbers_are_read_with_arbitrary_precision() {
        assert!(serde_reads(b"1e400"));
        assert!(serde_reads(b"-123456789012345678901234567890"));
        assert!(is_json(b"1e400"));
    }

    /// #453: what serde_json reads, and what it refuses, with the byte at
    /// which the check breaks.
    #[test]
    fn tru_002_the_check_reads_what_serde_json_reads() {
        let reads: &[&[u8]] = &[
            b"{}",
            b"[]",
            b" {\"a\" : [1, -0, 0.5e+3, 2E-2, true, false, null, \"x\"]}\r\n\t",
            b"0",
            b"-0.0e0",
            b"\"\\ud83d\\ude00 \\u00e9 \\/ \\\" \\\\ \\b\\f\\n\\r\\t\"",
            "\"é ✓ 😀 \u{10ffff}\"".as_bytes(),
            b"{\"id\":7,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"pong\"}]}}",
        ];
        for bytes in reads {
            assert!(
                serde_reads(bytes),
                "serde: {:?}",
                String::from_utf8_lossy(bytes)
            );
            assert!(is_json(bytes), "{:?}", String::from_utf8_lossy(bytes));
        }
        // Each with the index of its first byte that no JSON text has there.
        let refused: &[(&[u8], Option<usize>)] = &[
            // Cut short: no byte is refused, the text is not whole.
            (b"{\"content\":[", None),
            (b"\"open", None),
            (b"1.", None),
            (b"-", None),
            (b"tru", None),
            (b"\"\\ud83d", None),
            // A byte that is not UTF-8, a surrogate in UTF-8, an overlong
            // form, and a code point past U+10FFFF.
            (b"\"\xff\"", Some(1)),
            (b"\"\xed\xa0\x80\"", Some(2)),
            (b"\"\xc0\xaf\"", Some(1)),
            (b"\"\xf4\x90\x80\x80\"", Some(2)),
            (b"\"\xe2\x82\"", Some(3)),
            // Escapes serde_json refuses: a second half alone, a first half
            // with no second, or with another escape after it.
            (b"\"\\udc00\"", Some(6)),
            (b"\"\\ud800\"", Some(7)),
            (b"\"\\ud800\\u0041\"", Some(12)),
            (b"\"\\ud800\\n\"", Some(8)),
            (b"\"\\x\"", Some(2)),
            (b"\"\\u12g4\"", Some(5)),
            // A raw control character in a string.
            (b"\"a\tb\"", Some(2)),
            // Numbers.
            (b"01", Some(1)),
            (b"1.e5", Some(2)),
            (b"+1", Some(0)),
            (b"1e+", None),
            (b".5", Some(0)),
            // UTF-8 that is not JSON, after a readable id.
            ("{\"id\":5,\"result\":pong, «more»".as_bytes(), Some(17)),
            // Trailing bytes, a second value, a missing or extra comma.
            (b"{} x", Some(3)),
            (b"{}{}", Some(2)),
            (b"[1 2]", Some(3)),
            (b"[1,]", Some(3)),
            (b"{\"a\":1,}", Some(7)),
            (b"{\"a\" 1}", Some(5)),
            (b"{1:2}", Some(1)),
            (b"]", Some(0)),
            (b"[}", Some(1)),
            (b"nul!", Some(3)),
            // White space JSON does not have.
            (b"\x0c{}", Some(0)),
            (b"\xc2\xa0{}", Some(0)),
            // A BOM: rmcp drops one before it parses, serde_json does not.
            (b"\xef\xbb\xbf{}", Some(0)),
        ];
        let mut wrong = Vec::new();
        for (bytes, at) in refused {
            let shown = String::from_utf8_lossy(bytes);
            if serde_reads(bytes) {
                wrong.push(format!("serde reads {shown:?}"));
            }
            if is_json(bytes) || refused_at(bytes) != *at {
                wrong.push(format!(
                    "{shown:?}: refused at {:?}, not {at:?}",
                    refused_at(bytes)
                ));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Nesting: 127 levels are read, the 128th container is refused, as
    /// serde_json refuses it; then `too_deep` says why.
    #[test]
    fn tru_002_nesting_past_serde_jsons_limit_is_refused_as_too_deep() {
        let nested = |depth: usize| [&b"[".repeat(depth)[..], &b"]".repeat(depth)].concat();
        assert!(serde_reads(&nested(127)) && is_json(&nested(127)));
        assert!(!serde_reads(&nested(128)) && !is_json(&nested(128)));
        assert_eq!(refused_at(&nested(128)), Some(127));
        assert_eq!(read_line(&nested(128)), Read::NotJson { too_deep: true });
        // Broken before the depth: not for its nesting.
        let mut early = b"[x".to_vec();
        early.extend(nested(200));
        assert_eq!(read_line(&early), Read::NotJson { too_deep: false });
        // Mixed: the innermost container closes with its own kind.
        assert!(is_json(b"[{\"a\":[{}]},{\"b\":[[]]}]"));
        assert!(!is_json(b"[{\"a\":[{]},{\"b\":[[]]}]"));
        assert!(!is_json(b"{\"a\":[}"));
    }

    /// A line as rmcp reads it: one BOM and one `\r` dropped; a line of
    /// white space alone is no message.
    #[test]
    fn tru_002_a_line_is_read_as_rmcp_reads_it() {
        for (line, read) in [
            (&b"{}"[..], Read::Json),
            (b"\xef\xbb\xbf{}", Read::Json),
            (b"{}\r", Read::Json),
            (b"", Read::Blank),
            (b"\r", Read::Blank),
            (b"  \t \r", Read::Blank),
            (b"\xef\xbb\xbf", Read::Blank),
            (
                b"\xef\xbb\xbf\xef\xbb\xbf{}",
                Read::NotJson { too_deep: false },
            ),
            (b"\xef\xbb{}", Read::NotJson { too_deep: false }),
            (b"hello", Read::NotJson { too_deep: false }),
            (b"{\"a\":", Read::NotJson { too_deep: false }),
        ] {
            assert_eq!(read_line(line), read, "{:?}", String::from_utf8_lossy(line));
        }
    }

    /// Bytes near JSON: its own tokens, bytes that break UTF-8, escapes
    /// that break pairs, and the bytes of numbers.
    fn near_json() -> impl Strategy<Value = Vec<u8>> {
        let piece = prop_oneof![
            Just(b"{".to_vec()),
            Just(b"}".to_vec()),
            Just(b"[".to_vec()),
            Just(b"]".to_vec()),
            Just(b":".to_vec()),
            Just(b",".to_vec()),
            Just(b"\"".to_vec()),
            Just(b"\"a\"".to_vec()),
            Just(b"\\".to_vec()),
            Just(b"\\u".to_vec()),
            Just(b"\\ud83d".to_vec()),
            Just(b"\\ude00".to_vec()),
            Just(b"\\u00e9".to_vec()),
            Just(b"\\n".to_vec()),
            Just(b" ".to_vec()),
            Just(b"\t".to_vec()),
            Just(b"\r".to_vec()),
            Just(b"\n".to_vec()),
            Just(b"true".to_vec()),
            Just(b"nul".to_vec()),
            Just(b"-".to_vec()),
            Just(b"0".to_vec()),
            Just(b"12".to_vec()),
            Just(b".".to_vec()),
            Just(b"e".to_vec()),
            Just(b"E+".to_vec()),
            Just(b"9".to_vec()),
            Just("é".as_bytes().to_vec()),
            Just("😀".as_bytes().to_vec()),
            Just(b"\xed\xa0\x80".to_vec()),
            Just(b"\xe2\x82".to_vec()),
            Just(b"\xff".to_vec()),
            Just(b"\x1f".to_vec()),
            any::<u8>().prop_map(|b| vec![b]),
        ];
        prop::collection::vec(piece, 0..24).prop_map(|pieces| pieces.concat())
    }

    /// JSON values serde_json writes, with strings of any characters.
    fn json_text() -> impl Strategy<Value = Vec<u8>> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            any::<i64>().prop_map(Value::from),
            any::<f64>()
                .prop_filter("finite", |f| f.is_finite())
                .prop_map(Value::from),
            any::<String>().prop_map(Value::String),
        ];
        let value = leaf.prop_recursive(5, 48, 6, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..5).prop_map(Value::Array),
                prop::collection::btree_map(any::<String>(), inner, 0..5)
                    .prop_map(|map| Value::Object(map.into_iter().collect())),
            ]
        });
        (value, any::<bool>()).prop_map(|(value, pretty)| {
            if pretty {
                serde_json::to_vec_pretty(&value).expect("writes")
            } else {
                serde_json::to_vec(&value).expect("writes")
            }
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4_096))]

        /// The check and serde_json agree on any bytes near JSON; and where
        /// the check refuses a byte, serde_json refuses the bytes up to it
        /// and every way they could go on (two tries of it).
        #[test]
        fn tru_002_the_check_agrees_with_serde_json(
            bytes in near_json(),
            tail in prop::collection::vec(any::<u8>(), 0..8),
        ) {
            prop_assert_eq!(is_json(&bytes), serde_reads(&bytes), "{:?}", String::from_utf8_lossy(&bytes));
            if let Some(at) = refused_at(&bytes) {
                let prefix = &bytes[..=at];
                prop_assert!(!serde_reads(prefix));
                prop_assert!(!serde_reads(&[prefix, &tail[..]].concat()));
                let closed = [prefix, &b"\"}]}"[..]].concat();
                prop_assert!(!serde_reads(&closed), "{:?}", String::from_utf8_lossy(&closed));
            }
        }

        /// What serde_json writes, the check reads; cut anywhere, it reads
        /// it as serde_json does.
        #[test]
        fn tru_002_the_check_reads_what_serde_json_writes(text in json_text(), cut in any::<prop::sample::Index>()) {
            prop_assert!(is_json(&text), "{:?}", String::from_utf8_lossy(&text));
            let short = &text[..cut.index(text.len() + 1)];
            prop_assert_eq!(is_json(short), serde_reads(short), "{:?}", String::from_utf8_lossy(short));
        }

        /// Any bytes at all: the same verdict as serde_json.
        #[test]
        fn tru_002_any_bytes_get_serde_jsons_verdict(bytes in prop::collection::vec(any::<u8>(), 0..64)) {
            prop_assert_eq!(is_json(&bytes), serde_reads(&bytes));
        }
    }
}
