//! The redactor (CRD-003; data.md, "Redaction"): every loaded secret value,
//! and its common encodings, become `[REDACTED:<secret name>]` before text
//! reaches the model, logs, the journal or disk.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::Arc;

use aho_corasick::{AhoCorasick, MatchKind};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Map, Value};

use crate::SecretName;

/// Encoded forms shorter than this are not matched: they would also match
/// ordinary text. The raw value is always matched, whatever its length.
const MIN_ENCODED_CHARS: usize = 4;

/// Replaces known secret values in text and JSON.
#[derive(Clone)]
pub struct Redactor {
    inner: Arc<Patterns>,
}

struct Patterns {
    /// `None` without any secret.
    automaton: Option<AhoCorasick>,
    /// For each pattern, the marker that replaces it.
    markers: Vec<String>,
    /// The patterns, for [`Redactor::partial_suffix`].
    texts: Vec<String>,
    /// Bytes of the longest pattern, for streaming.
    longest: usize,
}

impl fmt::Debug for Redactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Redactor")
            .field("patterns", &self.inner.markers.len())
            .finish_non_exhaustive()
    }
}

impl Redactor {
    /// A redactor for `secrets`. Each value is matched as written,
    /// JSON-escaped, Debug-escaped (as `{:?}` shows it), base64-encoded
    /// (standard and URL-safe, padded and not, and inside a longer base64
    /// string at each of the three byte alignments), and percent-encoded
    /// (upper- and lower-case hex, with `%20` or `+` for a space). Where
    /// matches overlap, the longest wins.
    pub fn new(secrets: impl IntoIterator<Item = (SecretName, SecretString)>) -> Redactor {
        // Pattern text to marker; for the same text, the first secret wins.
        let mut patterns: BTreeMap<String, String> = BTreeMap::new();
        for (name, value) in secrets {
            let marker = format!("[REDACTED:{name}]");
            for form in forms(value.expose_secret()) {
                patterns.entry(form).or_insert_with(|| marker.clone());
            }
        }
        let longest = patterns.keys().map(String::len).max().unwrap_or(0);
        let (texts, markers): (Vec<String>, Vec<String>) = patterns.into_iter().unzip();
        let automaton = (!texts.is_empty()).then(|| {
            AhoCorasick::builder()
                .match_kind(MatchKind::LeftmostLongest)
                .build(&texts)
                .expect("literal patterns always build")
        });
        Redactor {
            inner: Arc::new(Patterns {
                automaton,
                markers,
                texts,
                longest,
            }),
        }
    }

    /// How many bytes at the end of `text` are the start of a secret (of
    /// any form matched), cut short: what a cut there would leave of one.
    /// Dropping them before the cut leaves no partial secret (#133), as
    /// [`RedactingStream`] holds such bytes back. The longest such suffix,
    /// always on a character boundary; 0 when there is none.
    pub fn partial_suffix(&self, text: &str) -> usize {
        let mut longest = 0;
        for pattern in &self.inner.texts {
            for (start, _) in pattern.char_indices().skip(1) {
                let prefix = &pattern[..start];
                if prefix.len() > longest && text.ends_with(prefix) {
                    longest = prefix.len();
                }
            }
        }
        longest
    }

    /// How many bytes at the start of `text` are the end of a secret (of
    /// any form matched), cut short: what a cut before `text` left of one.
    /// The mirror of [`partial_suffix`](Self::partial_suffix), for text whose
    /// front was cut away, such as the last bytes of a stream (#147
    /// review). The longest such prefix, always on a character boundary; 0
    /// when there is none.
    pub fn partial_prefix(&self, text: &str) -> usize {
        let mut longest = 0;
        for pattern in &self.inner.texts {
            for (start, _) in pattern.char_indices().skip(1) {
                let suffix = &pattern[start..];
                if suffix.len() > longest && text.starts_with(suffix) {
                    longest = suffix.len();
                }
            }
        }
        longest
    }

    /// `text` with every secret replaced by its marker.
    pub fn redact(&self, text: &str) -> String {
        self.redact_until(text, text.len()).0
    }

    /// `value` with every string, every object key and every number that
    /// holds a secret redacted: the one function every path that shows or
    /// keeps JSON goes through (passthrough, `call_tool`, scripts, the
    /// journal; #290). A number is matched on its decimal text, as written,
    /// and on its value's plain digits ([`plain_digits`]), so a notation
    /// cannot hide it: one that holds a secret, whole or as a run of its
    /// digits, becomes the string of the first secret's marker, whatever
    /// else it holds (#290 criteria 1 and 2: fail-safe, and the type
    /// changes); any other number is unchanged, byte for byte. Booleans and `null` are left alone. Keys
    /// that meet once redacted are all kept ([`distinct_keys`]).
    pub fn redact_json(&self, value: &Value) -> Value {
        match value {
            Value::String(text) => Value::String(self.redact(text)),
            Value::Number(number) => {
                let text = number.to_string();
                let marker = self
                    .first_marker(&text)
                    .or_else(|| self.first_marker(&plain_digits(&text, self.inner.longest)));
                match marker {
                    Some(marker) => Value::String(marker.to_owned()),
                    None => value.clone(),
                }
            }
            Value::Array(items) => {
                Value::Array(items.iter().map(|v| self.redact_json(v)).collect())
            }
            Value::Object(entries) => Value::Object(distinct_keys(
                entries
                    .iter()
                    .map(|(key, v)| (key.clone(), self.redact(key), self.redact_json(v)))
                    .collect(),
            )),
            other => other.clone(),
        }
    }

    /// The marker of the first secret in `text`, if it holds one.
    fn first_marker(&self, text: &str) -> Option<&str> {
        let automaton = self.inner.automaton.as_ref()?;
        let found = automaton.find(text)?;
        Some(&self.inner.markers[found.pattern().as_usize()])
    }

    /// A redactor for text that arrives in pieces (worker output, a streamed
    /// result). What it emits joined is exactly [`redact`](Self::redact) of
    /// all the text, and no emitted piece holds part of a secret.
    pub fn stream(&self) -> RedactingStream {
        RedactingStream {
            redactor: self.clone(),
            pending: String::new(),
        }
    }

    /// The redacted text up to `limit` (extended past any match that starts
    /// before it), and the byte offset in `text` where that output ends.
    fn redact_until(&self, text: &str, limit: usize) -> (String, usize) {
        let Some(automaton) = &self.inner.automaton else {
            return (text[..limit].to_owned(), limit);
        };
        let mut out = String::with_capacity(limit);
        let mut at = 0;
        for found in automaton.find_iter(text) {
            if found.start() >= limit {
                break;
            }
            out.push_str(&text[at..found.start()]);
            out.push_str(&self.inner.markers[found.pattern().as_usize()]);
            at = found.end();
        }
        let end = limit.max(at);
        out.push_str(&text[at..end]);
        (out, end)
    }
}

/// See [`Redactor::stream`].
#[derive(Debug)]
pub struct RedactingStream {
    redactor: Redactor,
    /// Text not emitted yet: it may be the start of a secret.
    pending: String,
}

impl RedactingStream {
    /// Adds `chunk`, and returns what can be emitted now. It holds back at
    /// most the longest pattern minus one byte (plus a partial character).
    pub fn push(&mut self, chunk: &str) -> String {
        self.pending.push_str(chunk);
        let hold = self.redactor.inner.longest.saturating_sub(1);
        let mut limit = self.pending.len().saturating_sub(hold);
        while !self.pending.is_char_boundary(limit) {
            limit -= 1;
        }
        // A match that starts before `limit` is final: every pattern that
        // could start there is fully inside `pending`.
        let (out, end) = self.redactor.redact_until(&self.pending, limit);
        self.pending.drain(..end);
        out
    }

    /// Everything still held back, redacted.
    pub fn finish(self) -> String {
        self.redactor.redact(&self.pending)
    }
}

/// The value of the JSON number `text` as plain decimal digits: its sign,
/// point and exponent gone, the exponent applied (#290, from the tester's
/// review of #293). What `4.111111111111111e15`, `411111111111111.1e1` and
/// `41111111111111110e-1` give all hold `4111111111111111`, and `4.11e6`
/// gives `4110000`. The zeros the exponent adds on either side are
/// kept to at most `zeros`, the longest secret's length: a run of zeros
/// longer than any secret matches nothing more, so a secret is in the result
/// exactly when it is in the full expansion, and `1e999999999` stays short.
fn plain_digits(text: &str, zeros: usize) -> String {
    let unsigned = text.strip_prefix('-').unwrap_or(text);
    let (mantissa, exponent) = match unsigned.find(['e', 'E']) {
        Some(at) => (&unsigned[..at], &unsigned[at + 1..]),
        None => (unsigned, "0"),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    // An exponent too large for an i64 is as good as infinite: the zeros
    // are capped anyway.
    let magnitude = exponent
        .trim_start_matches(['+', '-'])
        .parse::<i64>()
        .unwrap_or(i64::MAX);
    let exponent = if exponent.starts_with('-') {
        -magnitude
    } else {
        magnitude
    };
    let digits = whole.len() + fraction.len();
    // Where the point falls among the digits once the exponent moves it.
    let point = i64::try_from(whole.len())
        .unwrap_or(i64::MAX)
        .saturating_add(exponent);
    let leading = usize::try_from(point.saturating_neg())
        .unwrap_or(0)
        .min(zeros);
    let trailing = usize::try_from(point.saturating_sub(i64::try_from(digits).unwrap_or(i64::MAX)))
        .unwrap_or(0)
        .min(zeros);
    let mut out = String::with_capacity(leading + digits + trailing);
    out.extend(std::iter::repeat_n('0', leading));
    out.push_str(whole);
    out.push_str(fraction);
    out.extend(std::iter::repeat_n('0', trailing));
    out
}

/// The forms of `value` that are matched.
fn forms(value: &str) -> Vec<String> {
    let mut forms = vec![value.to_owned()];
    if value.is_empty() {
        return Vec::new();
    }
    let mut encoded = Vec::new();
    // JSON-escaped, as the value appears inside a JSON string.
    if let Ok(quoted) = serde_json::to_string(value) {
        encoded.push(quoted[1..quoted.len() - 1].to_owned());
    }
    // Debug-escaped, as `{:?}` shows it (a panic's message, a quoted key):
    // unlike JSON for a control character other than `\n`, `\t` and `\r`,
    // and for a character Debug writes as `\u{…}` (#43 follow-up).
    let debug = format!("{value:?}");
    encoded.push(debug[1..debug.len() - 1].to_owned());
    // base64, whole.
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        encoded.push(engine.encode(value));
    }
    // base64, as part of a longer encoded string at each byte alignment:
    // only the characters that the value's bytes alone determine.
    for alphabet in [&STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
        for shift in 0..3 {
            encoded.push(base64_core(alphabet, value.as_bytes(), shift));
        }
    }
    // Percent-encoding.
    for upper in [true, false] {
        for plus in [false, true] {
            encoded.push(percent_encode(value, upper, plus));
        }
    }
    forms.extend(
        encoded
            .into_iter()
            .filter(|form| form.len() >= MIN_ENCODED_CHARS && form != value),
    );
    forms.sort_unstable();
    forms.dedup();
    forms
}

/// An object of `entries`, each an original key, that key as it is shown,
/// and its value. A key shown as it was keeps its name. A key that redaction
/// changed and that now meets a sibling's name is suffixed with the first
/// free `#2`, `#3`, …, so no entry is ever lost (decision on #97). The
/// result does not depend on the order of `entries`.
pub fn distinct_keys(entries: Vec<(String, String, Value)>) -> Map<String, Value> {
    let mut taken: HashSet<String> = entries
        .iter()
        .filter(|(original, shown, _)| original == shown)
        .map(|(_, shown, _)| shown.clone())
        .collect();
    let mut out = Map::new();
    for (original, shown, value) in entries {
        if original == shown {
            out.insert(shown, value);
            continue;
        }
        let mut key = shown.clone();
        let mut n = 1;
        while !taken.insert(key.clone()) {
            n += 1;
            key = format!("{shown}#{n}");
        }
        out.insert(key, value);
    }
    out
}

/// The base64 characters of `bytes` placed `shift` bytes into a group of
/// three, without the leading characters that mix in the bytes before and
/// the trailing ones that mix in the bytes after.
fn base64_core(engine: &base64::engine::GeneralPurpose, bytes: &[u8], shift: usize) -> String {
    let mut shifted = vec![0u8; shift];
    shifted.extend_from_slice(bytes);
    let encoded = engine.encode(&shifted);
    let (groups, rest) = (shifted.len() / 3, shifted.len() % 3);
    let end = 4 * groups + rest;
    let start = [0, 2, 3][shift];
    encoded.get(start..end).unwrap_or_default().to_owned()
}

/// `value` with every byte but `A-Za-z0-9-._~` as `%XX`, and a space as
/// `%20` or `+`.
fn percent_encode(value: &str, upper: bool, plus: bool) -> String {
    let mut out = String::with_capacity(value.len() * 3);
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(char::from(byte));
            }
            b' ' if plus => out.push('+'),
            _ if upper => out.push_str(&format!("%{byte:02X}")),
            _ => out.push_str(&format!("%{byte:02x}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn entry(original: &str, shown: &str, value: &str) -> (String, String, Value) {
        (original.into(), shown.into(), json!(value))
    }

    /// #290: a redactor holding the numeric secret `pin` = 4111111111111111.
    fn numeric() -> Redactor {
        Redactor::new([(
            SecretName::parse("pin").expect("name"),
            SecretString::from("4111111111111111".to_owned()),
        )])
    }

    /// `text` parsed as JSON, numbers kept exactly as written.
    fn parsed(text: &str) -> Value {
        serde_json::from_str(text).expect("JSON")
    }

    /// #290, criterion 1: a JSON number equal to a loaded secret becomes the
    /// string `[REDACTED:<name>]`, wherever it is: a field, an array item,
    /// nested, or the whole value. The string form is redacted as before.
    #[test]
    fn crd_003_a_number_equal_to_a_secret_is_redacted() {
        let redactor = numeric();
        for (case, input) in [
            ("a field", r#"{"acct": 4111111111111111}"#),
            ("an array item", r#"[1, 4111111111111111, 2]"#),
            ("nested", r#"{"a": {"b": [{"c": 4111111111111111}]}}"#),
            ("the whole value", "4111111111111111"),
            ("negative", r#"{"acct": -4111111111111111}"#),
            ("a string", r#"{"acct": "4111111111111111"}"#),
        ] {
            let redacted = redactor.redact_json(&parsed(input)).to_string();
            assert!(!redacted.contains("4111"), "{case}: {redacted}");
            assert!(redacted.contains("[REDACTED:pin]"), "{case}: {redacted}");
        }
        assert_eq!(
            redactor.redact_json(&parsed(r#"{"acct": 4111111111111111}"#)),
            json!({"acct": "[REDACTED:pin]"}),
            "the number becomes the marker string"
        );
    }

    /// #290, criterion 1, from the tester's review of #293: a number equal
    /// to the secret is redacted in every notation JSON allows, not only as
    /// the secret's own digits. A server that writes numbers in scientific
    /// notation (`4.111111111111111e15`) splits the digits with a `.`, so
    /// the secret is not a run of the number's text, yet the value is the
    /// secret.
    #[test]
    fn crd_003_a_number_equal_to_a_secret_in_any_notation_is_redacted() {
        let redactor = numeric();
        for input in [
            "4.111111111111111e15",
            "4.111111111111111E+15",
            "-4.111111111111111e15",
            "411111111111111.1e1",
            "0.4111111111111111e16",
            "41111111111111110e-1",
        ] {
            let redacted = redactor.redact_json(&parsed(&format!(r#"{{"n": {input}}}"#)));
            assert_eq!(redacted, json!({"n": "[REDACTED:pin]"}), "{input}");
        }
    }

    /// #290: a number's plain digits, in every notation JSON allows, with
    /// the zeros an exponent adds kept to the longest secret's length.
    #[test]
    fn crd_003_plain_digits_apply_the_exponent() {
        for (text, digits) in [
            ("4111111111111111", "4111111111111111"),
            ("-4.111111111111111e15", "4111111111111111"),
            ("4.111111111111111E+15", "4111111111111111"),
            ("411111111111111.1e1", "4111111111111111"),
            ("0.4111111111111111e16", "04111111111111111"),
            ("41111111111111110e-1", "41111111111111110"),
            ("4.11e6", "4110000"),
            ("1e-7", "000001"),
            ("0.1", "01"),
            ("-0", "0"),
            ("1.5e300", "1500000"),
            ("1e99999999999999999999999", "100000"),
            ("1e-99999999999999999999", "000001"),
        ] {
            assert_eq!(plain_digits(text, 5), digits, "{text}");
        }
    }

    /// #290, criterion 2: a number whose decimal text holds the secret's
    /// digits is redacted too, whole (fail-safe): an integer around them, a
    /// fraction, an exponent.
    #[test]
    fn crd_003_a_number_holding_a_secrets_digits_is_redacted_whole() {
        let redactor = numeric();
        for input in [
            "14111111111111111",
            "41111111111111119",
            "4111111111111111.5",
            "0.4111111111111111",
            "4111111111111111e3",
        ] {
            let redacted = redactor.redact_json(&parsed(&format!(r#"{{"n": {input}}}"#)));
            assert_eq!(redacted, json!({"n": "[REDACTED:pin]"}), "{input}");
        }
    }

    /// A redactor holding one secret, `name` = `value`.
    fn holding(name: &str, value: &str) -> Redactor {
        Redactor::new([(
            SecretName::parse(name).expect("name"),
            SecretString::from(value.to_owned()),
        )])
    }

    /// `number` in an object, through `redactor`: what it becomes, as JSON.
    fn shown(redactor: &Redactor, number: &str) -> String {
        redactor.redact_json(&parsed(&format!(r#"{{"n":{number}}}"#)))["n"].to_string()
    }

    /// #290, from the architect's review of #293 (a mutation that survived:
    /// the match on the number's text as written removed). The secret in a
    /// number's exponent is in no plain-digit form of its value, only in its
    /// text.
    #[test]
    fn crd_003_a_secret_in_an_exponent_is_redacted() {
        let redactor = numeric();
        for input in ["1e4111111111111111", "1E-4111111111111111"] {
            assert_eq!(shown(&redactor, input), "\"[REDACTED:pin]\"", "{input}");
        }
    }

    /// #290, from the architect's review of #293 (a mutation that survived:
    /// the zeros an exponent adds capped at 0). A secret that ends in zeros
    /// is made whole only by the zeros the exponent adds.
    #[test]
    fn crd_003_the_zeros_an_exponent_adds_complete_a_secret() {
        let redactor = holding("amt", "4110000000000000");
        for input in ["4.11e15", "411e13", "4110000000000000"] {
            assert_eq!(shown(&redactor, input), "\"[REDACTED:amt]\"", "{input}");
        }
    }

    /// #290, B2 of the architect's review of #293. JSON writes no leading
    /// zeros, so a server holding the secret `0004111111111` as a number
    /// sends `4111111111`. A secret's significant digits count: with 4 or
    /// more, a number holding them anywhere is redacted (criterion 2's
    /// fail-safe); with fewer, only a number whose value equals the secret.
    #[test]
    fn crd_003_a_secret_with_leading_zeros_is_matched_by_its_significant_digits() {
        let long = holding("acct", "0004111111111");
        for input in ["4111111111", "4111111111.0", "4.111111111e9", "94111111111"] {
            assert_eq!(shown(&long, input), "\"[REDACTED:acct]\"", "{input}");
        }
        let short = holding("pin", "0042");
        for input in ["42", "42.0", "4.2e1", "0.042e3"] {
            assert_eq!(shown(&short, input), "\"[REDACTED:pin]\"", "{input}");
        }
        for input in ["420", "142", "4.21e1", "0.42", "4200"] {
            assert_eq!(shown(&short, input), input, "{input}: only the value 42");
        }
    }

    /// #290, B2's ruling on #293, at the line itself: a secret of exactly 4
    /// significant digits is redacted wherever its digits appear in a
    /// number (criterion 2's fail-safe); one of 3 only on the exact value.
    #[test]
    fn crd_003_four_significant_digits_is_where_a_partial_match_starts() {
        let four = holding("acct", "01234");
        for input in ["1234", "91234", "12345", "1.2345e4", "0.1234"] {
            assert_eq!(shown(&four, input), "\"[REDACTED:acct]\"", "{input}");
        }
        let three = holding("pin", "0123");
        for input in ["123", "123.0", "1.23e2"] {
            assert_eq!(shown(&three, input), "\"[REDACTED:pin]\"", "{input}");
        }
        for input in ["1230", "9123", "1234", "12.3"] {
            assert_eq!(shown(&three, input), input, "{input}: only the value 123");
        }
    }

    /// #290, criterion 3, as the architect ruled on #293 (B6): a number
    /// that holds no secret keeps its value. Forms the JSON layer keeps as
    /// written come back as written; forms it respells (an exponent's sign
    /// or case) are listed with their respelling, so a new rewrite is
    /// caught here.
    #[test]
    fn crd_003_a_number_without_a_secret_is_unchanged_byte_for_byte() {
        let redactor = numeric();
        let many = "9".repeat(5000);
        let kept = [
            "1.0",
            "-0",
            "-0.0",
            "0.10",
            "100",
            "-7",
            "0",
            "5e-324",
            "1e+5",
            "1e-5",
            "2.5e-0",
            "1e-05",
            "1e-400",
            "-0e-0",
            "12e+34",
            "123456789012345678901234567890",
            "1.00000000000000000001",
            "411111111111111",
            "3.141592653589793",
            many.as_str(),
        ];
        for form in kept {
            assert_eq!(shown(&redactor, form), form, "changed");
        }
        for (form, respelled) in RESPELLED {
            assert_eq!(shown(&redactor, form), *respelled, "{form}");
        }
    }

    /// How the JSON layer (serde_json 1.0 with `arbitrary_precision`)
    /// respells a number as it parses it: an exponent's `E` becomes `e`,
    /// and an exponent with no sign gets `+`. Value-preserving, and older
    /// than #290.
    const RESPELLED: &[(&str, &str)] = &[
        ("1.7976931348623157e308", "1.7976931348623157e+308"),
        ("1e5", "1e+5"),
        ("1E5", "1e+5"),
        ("1E+5", "1e+5"),
        ("1E-5", "1e-5"),
        ("-1.5E+10", "-1.5e+10"),
        ("0e0", "0e+0"),
        ("1e05", "1e+05"),
        ("1e400", "1e+400"),
    ];

    /// #43 follow-up: a value shown with `{:?}` (a panic's message, a quoted
    /// unknown key) is Debug-escaped, which differs from JSON for a control
    /// character other than `\n`, `\t` and `\r` (`\u{1b}`, not `\u001b`) and
    /// for a character Debug shows as `\u{…}`. That form is matched too.
    #[test]
    fn crd_003_a_debug_escaped_value_is_redacted() {
        for value in [
            "tok\u{1b}[31mpanic-canary",
            "tok\u{200b}panic-canary",
            "tok\0panic-canary",
        ] {
            let redactor = Redactor::new([(
                SecretName::parse("tok").expect("name"),
                SecretString::from(value.to_owned()),
            )]);
            let shown = format!("{value:?}");
            let redacted = redactor.redact(&format!("panicked with {shown}"));
            assert!(
                !redacted.contains("panic-canary"),
                "{value:?}: the Debug form {shown} is not redacted: {redacted}"
            );
            assert!(redacted.contains("[REDACTED:tok]"), "{redacted}");
        }
    }

    #[test]
    fn crd_003_partial_suffix_finds_the_start_of_a_secret_at_the_end() {
        let redactor = Redactor::new([(
            SecretName::parse("tok").expect("name"),
            SecretString::from("tok-CANARY-straddle-0123456789abcdef"),
        )]);
        assert_eq!(redactor.partial_suffix("0000 tok-CANARY-stradd"), 17);
        assert_eq!(redactor.partial_suffix("0000 t"), 1);
        assert_eq!(redactor.partial_suffix("0000 tok-x"), 0);
        // The whole value is a match, not a partial one.
        assert_eq!(
            redactor.partial_suffix("tok-CANARY-straddle-0123456789abcdef"),
            0
        );
        // An encoded form counts too: the start of its base64.
        let base64 = STANDARD.encode("tok-CANARY-straddle-0123456789abcdef");
        assert_eq!(redactor.partial_suffix(&format!("x {}", &base64[..10])), 10);
        assert_eq!(Redactor::new([]).partial_suffix("anything"), 0);
    }

    #[test]
    fn crd_003_partial_prefix_finds_the_end_of_a_secret_at_the_start() {
        let redactor = Redactor::new([(
            SecretName::parse("tok").expect("name"),
            SecretString::from("tok-CANARY-straddle-0123456789abcdef"),
        )]);
        assert_eq!(redactor.partial_prefix("dle-0123456789abcdef 0000"), 20);
        assert_eq!(redactor.partial_prefix("f 0000"), 1);
        assert_eq!(redactor.partial_prefix("x-abcdef 0000"), 0);
        // A whole secret is not a partial one; redaction replaces it.
        assert_eq!(
            redactor.partial_prefix("tok-CANARY-straddle-0123456789abcdef"),
            0
        );
        assert_eq!(Redactor::new([]).partial_prefix("anything"), 0);
    }

    #[test]
    fn crd_003_redacted_keys_that_meet_a_sibling_are_suffixed_in_any_order() {
        let mark = "[REDACTED:t]";
        let entries = vec![
            entry("tok-1", mark, "first"),
            entry(mark, mark, "second"),
            entry(&format!("{mark}#2"), &format!("{mark}#2"), "third"),
            entry("tok-1-again", mark, "fourth"),
        ];
        let expected = json!({
            mark: "second",
            format!("{mark}#2"): "third",
            format!("{mark}#3"): "first",
            format!("{mark}#4"): "fourth",
        });
        assert_eq!(Value::Object(distinct_keys(entries.clone())), expected);

        let mut reversed = entries;
        reversed.reverse();
        let out = distinct_keys(reversed);
        assert_eq!(out.len(), 4, "{out:?}");
        assert_eq!(out[mark], json!("second"));
        assert_eq!(out[&format!("{mark}#2")], json!("third"));
    }
}
