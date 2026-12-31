//! fuzzes: callgate_mcp::KeyScan
//!
//! TRU-003, the ruling on #336: callgate refuses a protocol message whose
//! JSON repeats a key in one of its objects, so every message reads one
//! way. Two invariants, on any bytes:
//!
//! - `repeated_key` agrees with an independent reading: serde's, which
//!   collects each object's keys as serde_json unescapes them. Bytes that
//!   are not one JSON value (or nest past serde_json's limit) are skipped.
//!   It refuses a key serde_json keeps for itself too (#588), which
//!   `callgate_fuzz::holds_private_key` finds in the text.
//! - `refuse_lines`, the rule the stdio front end applies to a client's
//!   lines, never passes on a line that repeats a key, and passes every
//!   other line that is JSON, or white space alone, byte for byte, in
//!   order. A line that is not JSON is answered with a parse error and not
//!   passed on (#453): every line passed on is JSON or blank, as
//!   [`json_or_blank`] tells it the way serde_json does.
#![no_main]

use std::collections::HashSet;
use std::fmt;

use libfuzzer_sys::fuzz_target;
use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

/// Whether a value repeats a key in one of its objects.
struct Repeats;

impl<'de> DeserializeSeed<'de> for Repeats {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<bool, D::Error> {
        deserializer.deserialize_any(Repeats)
    }
}

impl<'de> Visitor<'de> for Repeats {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<bool, E> {
        Ok(false)
    }
    fn visit_i64<E>(self, _: i64) -> Result<bool, E> {
        Ok(false)
    }
    fn visit_u64<E>(self, _: u64) -> Result<bool, E> {
        Ok(false)
    }
    fn visit_f64<E>(self, _: f64) -> Result<bool, E> {
        Ok(false)
    }
    fn visit_str<E>(self, _: &str) -> Result<bool, E> {
        Ok(false)
    }
    fn visit_unit<E>(self) -> Result<bool, E> {
        Ok(false)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<bool, A::Error> {
        let mut found = false;
        while let Some(inner) = seq.next_element_seed(Repeats)? {
            found |= inner;
        }
        Ok(found)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        let mut keys = HashSet::new();
        let mut found = false;
        while let Some(key) = map.next_key::<String>()? {
            found |= !keys.insert(key);
            found |= map.next_value_seed(Repeats)?;
        }
        Ok(found)
    }
}

/// serde's reading of `data`, when it is one JSON value.
fn independent(data: &[u8]) -> Option<bool> {
    let mut deserializer = serde_json::Deserializer::from_slice(data);
    let found = Repeats.deserialize(&mut deserializer).ok()?;
    deserializer.end().ok()?;
    Some(found)
}

/// Whether `line` is one JSON value as serde_json reads it, or JSON's white
/// space alone, once one UTF-8 byte order mark is taken from its start, as
/// rmcp takes it.
fn json_or_blank(line: &[u8]) -> bool {
    let line = line.strip_prefix(b"\xef\xbb\xbf").unwrap_or(line);
    line.iter().all(|b| matches!(b, b' ' | b'\t' | b'\r'))
        || serde_json::from_slice::<serde_json::Value>(line).is_ok()
}

fuzz_target!(|data: &[u8]| {
    if let Some(found) = independent(data) {
        assert_eq!(
            callgate_mcp::repeated_key(data).is_some(),
            found || callgate_fuzz::holds_private_key(data),
            "the scan and serde disagree"
        );
    }
    let out = callgate_mcp::refuse_lines(data);
    let out_lines: Vec<&[u8]> = out.split(|b| *b == b'\n').collect();
    for line in &out_lines {
        assert!(
            callgate_mcp::repeated_key(line).is_none(),
            "a line that repeats a key was passed on"
        );
        // A line that is not JSON is answered and not passed on (#453).
        assert!(json_or_blank(line), "a line that is not JSON was passed on");
    }
    // Every clean input line is passed on, byte for byte, in order.
    let mut passed = out_lines.iter();
    for line in data.split(|b| *b == b'\n') {
        if callgate_mcp::repeated_key(line).is_none() && json_or_blank(line) {
            assert!(
                passed.any(|out| *out == line),
                "a clean line was changed or lost"
            );
        }
    }
});
