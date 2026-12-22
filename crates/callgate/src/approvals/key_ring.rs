//! `callgate.approval-key`'s text, read by the host (APP-003; data.md,
//! "Keys and cryptography"). The gate gets each line's key and its expiry
//! in milliseconds ([`KeyRing::new`]), so the deciding crates need no time
//! library (the architect's ruling on #260).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use callgate_gate::approvals::{KeyLine, KeyRing, KeyRingError, MAX_KEYS};

/// The text of a key ring secret, `callgate.approval-key` or
/// `callgate.resume-key`, as the host reads it (APP-003; TRU-003, #272):
/// the type its parse is marked on. The text is the operator's, but it comes
/// from a file or the environment, so any text is parsed strictly, within a
/// bound, and refused cleanly.
#[derive(Debug, Clone, Copy)]
pub struct KeyRingText;

// Read from a secrets backend: fuzzed by `key_ring`.
impl callgate_proto::UntrustedParser for KeyRingText {}

impl KeyRingText {
    /// The ring `text` holds ([`parse_key_ring`]).
    pub fn parse(text: &str) -> Result<KeyRing, KeyRingError> {
        parse_key_ring(text)
    }
}

/// The base64 characters of a 32-byte key, padded: a longer field is
/// refused before it is decoded, so a line's length allocates nothing.
const KEY_CHARS: usize = 44;

/// The secret's value: 1 to [`MAX_KEYS`] lines, each a base64 key of
/// exactly 32 bytes, then optionally its expiry as an RFC 3339 time with an
/// offset. Surrounding whitespace is ignored; anything else is refused,
/// naming the line and never quoting it. What it allocates does not grow
/// with the text: at most [`MAX_KEYS`] lines are read, and no field is
/// decoded unless it has a key's length.
pub(crate) fn parse_key_ring(text: &str) -> Result<KeyRing, KeyRingError> {
    let whole = |message: &str| KeyRingError {
        line: 0,
        message: message.to_owned(),
    };
    let text = text.trim();
    if text.is_empty() {
        return Err(whole("the key ring is empty: it needs a base64 key"));
    }
    if text.lines().nth(MAX_KEYS).is_some() {
        return Err(whole(&format!(
            "the key ring holds more than {MAX_KEYS} lines, and at most {MAX_KEYS} keys are \
             allowed"
        )));
    }
    let mut keys = Vec::with_capacity(MAX_KEYS);
    for (index, line) in text.lines().enumerate() {
        let at = index + 1;
        let error = |message: &str| KeyRingError {
            line: at,
            message: message.to_owned(),
        };
        let mut fields = line.split_whitespace();
        let Some(encoded) = fields.next() else {
            return Err(error("the line is empty; each line holds one key"));
        };
        let expiry = fields.next();
        if fields.next().is_some() {
            return Err(error(
                "the line holds more than a key and its expiry, separated by a space",
            ));
        }
        let secret: [u8; 32] = Some(encoded)
            .filter(|encoded| encoded.len() == KEY_CHARS)
            .and_then(|encoded| STANDARD.decode(encoded).ok())
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| error("the key is not exactly 32 bytes in base64"))?;
        let expires_at_ms = match expiry {
            None => None,
            Some(expiry) => Some(parse_rfc3339_ms(expiry).ok_or_else(|| {
                error(
                    "the expiry is not an RFC 3339 time with an offset, such as \
                     2027-01-01T00:00:00Z",
                )
            })?),
        };
        keys.push(KeyLine {
            secret,
            expires_at_ms,
        });
    }
    KeyRing::new(keys)
}

/// An RFC 3339 time with an offset, in milliseconds since 1970; `None`
/// when it is not one, or is before 1970.
fn parse_rfc3339_ms(text: &str) -> Option<u64> {
    if !is_rfc3339(text) {
        return None;
    }
    let at: jiff::Timestamp = text.parse().ok()?;
    u64::try_from(at.as_millisecond()).ok()
}

/// Whether `text` has exactly RFC 3339's form,
/// `YYYY-MM-DDTHH:MM:SS[.fraction](Z|±HH:MM)` with upper-case `T` and `Z`,
/// each field in range (finding 10 on #241). jiff reads more than this (a
/// basic format, a lower-case `t` or `z`, `+00`, a `[UTC]` annotation,
/// `-00:00`, a leap second, a six-digit year, a comma), so this runs
/// first, and jiff then checks the day of the month.
fn is_rfc3339(text: &str) -> bool {
    let bytes = text.as_bytes();
    let digits = |at: usize, count: usize| {
        bytes
            .get(at..at + count)
            .is_some_and(|run| run.iter().all(u8::is_ascii_digit))
    };
    let two = |at: usize| u32::from(bytes[at] - b'0') * 10 + u32::from(bytes[at + 1] - b'0');
    let shape = digits(0, 4)
        && bytes.get(4) == Some(&b'-')
        && digits(5, 2)
        && bytes.get(7) == Some(&b'-')
        && digits(8, 2)
        && bytes.get(10) == Some(&b'T')
        && digits(11, 2)
        && bytes.get(13) == Some(&b':')
        && digits(14, 2)
        && bytes.get(16) == Some(&b':')
        && digits(17, 2);
    if !shape
        || !(1..=12).contains(&two(5))
        || !(1..=31).contains(&two(8))
        || two(11) > 23
        || two(14) > 59
        || two(17) > 59
    {
        return false;
    }
    let mut at = 19;
    if bytes.get(at) == Some(&b'.') {
        let fraction = bytes[at + 1..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if !(1..=9).contains(&fraction) {
            return false;
        }
        at += 1 + fraction;
    }
    match &bytes[at..] {
        b"Z" => true,
        [
            sign @ (b'+' | b'-'),
            b'0'..=b'9',
            b'0'..=b'9',
            b':',
            b'0'..=b'9',
            b'0'..=b'9',
        ] => {
            two(at + 1) <= 23
                && two(at + 4) <= 59
                && !(*sign == b'-' && &bytes[at + 1..] == b"00:00")
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    //! APP-003's key-ring parse tests, moved here from callgate-gate's
    //! `approvals.rs` and `approval_tokens.rs` with the parse (the
    //! architect's ruling on #260). Their cases and assertions are unchanged.

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    use super::parse_key_ring;

    fn key(byte: u8) -> String {
        STANDARD.encode([byte; 32])
    }

    /// The secret's value is parsed strictly. Errors name the line, never the
    /// value.
    #[test]
    fn app_003_a_bad_key_ring_names_the_line_never_the_value() {
        let short = STANDARD.encode([9u8; 31]);
        let nine = vec![key(1); 9].join("\n");
        let bad_date = format!("{}\n{} yesterday", key(1), key(2));
        let extra = format!("{} 2099-01-01T00:00:00Z extra", key(1));
        let cases: [(&str, Option<usize>); 6] = [
            ("", None),
            ("not-base64!!", Some(1)),
            (short.as_str(), Some(1)),
            (bad_date.as_str(), Some(2)),
            (extra.as_str(), Some(1)),
            (nine.as_str(), None),
        ];
        for (value, line) in cases {
            let error = parse_key_ring(value)
                .err()
                .unwrap_or_else(|| panic!("{value:?} is refused"));
            if let Some(line) = line {
                assert_eq!(error.line, line, "{value:?}: {error}");
            }
            let text = error.to_string();
            for part in value.split_whitespace() {
                assert!(!text.contains(part), "the error quotes the value: {text}");
            }
        }
    }

    /// Finding 10 on #241: a key's expiry is read only in RFC 3339's form,
    /// `YYYY-MM-DDTHH:MM:SS[.fraction](Z|±HH:MM)` with upper-case `T` and `Z`.
    /// The other forms jiff reads are refused, naming the line.
    #[test]
    fn app_003_a_key_expiry_is_strict_rfc_3339() {
        let key = STANDARD.encode([7u8; 32]);
        for good in [
            "2099-01-01T00:00:00Z",
            "2099-01-01T00:00:00.5Z",
            "2099-01-01T00:00:00.123456789+05:30",
            "2099-01-01T00:00:00-08:00",
            "2099-12-31T23:59:59+00:00",
        ] {
            assert!(parse_key_ring(&format!("{key} {good}")).is_ok(), "{good}");
        }
        for bad in [
            "2099-01-01T00Z",
            "20990101T000000Z",
            "2099-01-01t00:00:00Z",
            "2099-01-01T00:00:00z",
            "2099-01-01T00:00:00+00",
            "2099-01-01T00:00:00Z[UTC]",
            "2099-01-01T00:00:00-00:00",
            "2099-12-31T23:59:60Z",
            "+002099-01-01T00:00:00Z",
            "2099-01-01T00:00:00,5Z",
            "2099-01-01T00:00:00.Z",
            "2099-01-01T00:00:00.1234567890Z",
            "2099-13-01T00:00:00Z",
            "2099-02-30T00:00:00Z",
            "2099-01-01T24:00:00Z",
            "2099-01-01T00:00:00+24:00",
            "2099-01-01T00:00:00",
        ] {
            let error = parse_key_ring(&format!("{key} {bad}"))
                .err()
                .unwrap_or_else(|| panic!("{bad} is refused"));
            assert_eq!(error.line, 1, "{bad}");
            assert!(!error.message.contains(&key), "{bad}: {error}");
        }
    }
}
