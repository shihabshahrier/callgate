//! The keys serde_json keeps for itself (#588). It hands some values on as a
//! map with one private key: with `arbitrary_precision`, which the workspace
//! needs so that a number keeps its digits, a number, under [`NUMBER_KEY`];
//! with `raw_value`, which a dependency can turn on, a raw text. So an
//! object somebody else wrote whose first key is such a one is read as
//! another value, or not at all; and one that holds it later is read, but
//! not once callgate has written it again, sorted by key. callgate therefore
//! refuses every key that starts with [`PREFIX`], whichever of them
//! serde_json reads in this build, wherever it reads JSON it did not write.
//!
//! The check is on the text. A `Value` no longer shows what the key made of
//! an object, and a serde visitor is given every real number as a map with
//! such a key.

/// How every key serde_json keeps for itself starts.
pub const PREFIX: &str = "$serde_json::private::";

/// The key it hands a number on with.
pub const NUMBER_KEY: &str = "$serde_json::private::Number";

/// The key it hands a raw text on with.
const RAW_VALUE_KEY: &str = "$serde_json::private::RawValue";

/// The name of `key` for a message or a log, when serde_json keeps it for
/// itself: `None` when it does not start with [`PREFIX`]. A key serde_json
/// does not have so far is named by its prefix alone, so the name never
/// holds text of whoever wrote the key.
pub fn private_name(key: &str) -> Option<&'static str> {
    key.starts_with(PREFIX).then_some(match key {
        NUMBER_KEY => NUMBER_KEY,
        RAW_VALUE_KEY => RAW_VALUE_KEY,
        _ => "$serde_json::private::…",
    })
}

/// Where a text first holds a private key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    /// The key, as [`private_name`] names it.
    pub name: &'static str,
    /// The line its opening quote is on, from 1.
    pub line: usize,
    /// The column its opening quote is at, from 1, in bytes: as serde_json
    /// gives the place of an error.
    pub column: usize,
}

/// The first private key of an object of `json`, as [`private_name`] names
/// it, and the byte its opening quote is at. The key counts at any depth, in
/// any place of its object, and however it is escaped; the same text as a
/// value, or inside another string, does not.
///
/// One pass over any bytes, with no recursion. In text that is no JSON, a
/// string with a colon after it still counts as a key: the parser refuses
/// such a text anyway.
fn find(json: &[u8]) -> Option<(usize, &'static str)> {
    let mut at = 0;
    loop {
        let start = at + json.get(at..)?.iter().position(|byte| *byte == b'"')?;
        let mut end = start + 1;
        loop {
            match json.get(end)? {
                b'"' => break,
                b'\\' => end += 2,
                _ => end += 1,
            }
        }
        at = end + 1;
        let next = json
            .get(at..)?
            .iter()
            .find(|byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n'));
        if next == Some(&b':')
            && let Some(name) = literal_name(json.get(start..at)?)
        {
            return Some((start, name));
        }
    }
}

/// [`private_name`] of `literal`, a JSON string with its quotes.
fn literal_name(literal: &[u8]) -> Option<&'static str> {
    // Only a key that starts as the prefix does, or with an escape, is one.
    if !matches!(literal.get(1), Some(b'$' | b'\\')) {
        return None;
    }
    private_name(&serde_json::from_slice::<String>(literal).ok()?)
}

/// The private key an object of `json` holds, as [`private_name`] names it;
/// `None` when none does.
pub fn private_key(json: &[u8]) -> Option<&'static str> {
    find(json).map(|(_, name)| name)
}

/// [`private_key`], with its place.
pub fn private_key_place(json: &[u8]) -> Option<Place> {
    let (at, name) = find(json)?;
    let before = json.get(..at)?;
    let line = before.iter().filter(|byte| **byte == b'\n').count() + 1;
    let line_start = before
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |at| at + 1);
    Some(Place {
        name,
        line,
        column: before.len() - line_start + 1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tru_003_only_a_key_that_starts_with_the_prefix_is_named() {
        assert_eq!(private_name(NUMBER_KEY), Some(NUMBER_KEY));
        for key in ["a$serde_json::private::Number", "$serde_json::private:", ""] {
            assert_eq!(private_name(key), None, "{key}");
        }
    }

    /// The place is the key's own, in whatever it is nested, and the text
    /// as a value or in a string is no key.
    #[test]
    fn tru_003_the_number_key_is_found_where_it_stands() {
        let other = "$serde_json::private::…";
        for (json, found) in [
            (
                r#"{"$serde_json::private::Number":"1"}"#,
                Some((NUMBER_KEY, 1, 2)),
            ),
            (
                "{\"a\": [1,\n  {\"b\": 2, \"$serde_json::private::Number\"\t:1}]}",
                Some((NUMBER_KEY, 2, 12)),
            ),
            (
                "{\"$serde_json::private::RawValue\"\r\n :1}",
                Some((RAW_VALUE_KEY, 1, 2)),
            ),
            (
                "{\"\\\"\\\\\":0,\"\\u0024serde_json::private::Number\":1}",
                Some((NUMBER_KEY, 1, 11)),
            ),
            (
                r#"{"$serde_json::private::Numbers":1}"#,
                Some((other, 1, 2)),
            ),
            (r#"{"$serde_json::private::":1}"#, Some((other, 1, 2))),
            (r#"["$serde_json::private::Number"]"#, None),
            (r#"{"a":"$serde_json::private::Number"}"#, None),
            (r#"{"a":"{\"$serde_json::private::Number\":1}"}"#, None),
            (r#"{"$serde_json::private:":1}"#, None),
            (r#"{"a$serde_json::private::Number":1}"#, None),
            (r#"{"$serde_json::private::Number"#, None),
            (r#"{"\"#, None),
            ("", None),
        ] {
            let place = private_key_place(json.as_bytes());
            let place = place.map(|place| (place.name, place.line, place.column));
            assert_eq!(place, found, "{json}");
            let name = private_key(json.as_bytes());
            assert_eq!(name, found.map(|(name, ..)| name), "{json}");
        }
    }
}
