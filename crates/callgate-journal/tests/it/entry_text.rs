//! JRN-001 (#425): what `append` writes is always read back. An entry whose
//! text is not the canonical text of its value is refused, so the canonical
//! text must be a fixed point: were it not, an honest run would end as one
//! whose chain cannot be trusted, and no retry would help.

use callgate_gate::canonical_json;
use callgate_journal::entry_data;
use proptest::prelude::*;
use serde_json::Value;

/// A number literal: any JSON allows, and the forms where a reader that
/// goes through a double, or through 64 bits, writes something else.
fn number() -> impl Strategy<Value = String> {
    let any_form = "-?(0|[1-9][0-9]{0,30})(\\.[0-9]{1,25})?([eE][+-]?[0-9]{1,3})?";
    prop_oneof![
        4 => proptest::string::string_regex(any_form).expect("a valid regex"),
        1 => any::<f64>()
            .prop_filter("JSON has no such number", |n| n.is_finite())
            .prop_map(|n| format!("{n:e}")),
        1 => proptest::sample::select(vec![
            "0", "-0", "-0.0", "0e0", "-0E-5", "1.0", "1.00", "1e2", "100", "1E+2", "1e400",
            "-1e400", "1e-400", "1e21", "1e20", "123456789012345678901234567890", "1e-6",
            "1e-7", "9007199254740993", "9007199254740993.0", "18446744073709551616",
            "-9223372036854775809", "5e-324", "1.7976931348623157e308", "0.1", "0.10",
        ])
        .prop_map(str::to_owned),
    ]
}

/// A string literal: raw text with what must be escaped escaped, and
/// escapes JSON allows but does not need. Half of it is past U+FFFF or just
/// under it, where an order by UTF-16 and one by code points differ.
fn string() -> impl Strategy<Value = String> {
    let part = prop_oneof![
        any::<char>().prop_map(raw),
        proptest::sample::select(vec![
            '\u{0}',
            '\u{1f}',
            '\u{7f}',
            '"',
            '\\',
            '/',
            '\u{2028}',
            '\u{d7ff}',
            '\u{e000}',
            '\u{fffd}',
            '\u{ffff}',
            '\u{10000}',
            '\u{1f600}',
            '\u{10ffff}',
        ])
        .prop_flat_map(|c| prop_oneof![Just(raw(c)), Just(escaped(c))]),
    ];
    proptest::collection::vec(part, 0..5).prop_map(|parts| format!("\"{}\"", parts.concat()))
}

/// `c` as a serializer writes it inside a literal.
fn raw(c: char) -> String {
    let quoted = Value::from(c.to_string()).to_string();
    quoted[1..quoted.len() - 1].to_owned()
}

/// `c` as `\u` escapes, which JSON allows for any character.
fn escaped(c: char) -> String {
    let mut units = [0; 2];
    let units = c.encode_utf16(&mut units);
    units.iter().map(|unit| format!("\\u{unit:04X}")).collect()
}

/// A JSON text, spaced, with its keys in any order and some repeated.
fn json_text() -> impl Strategy<Value = String> {
    let leaf = prop_oneof![
        4 => number(),
        2 => string(),
        1 => proptest::sample::select(vec!["true", "false", "null", "{}", "[ ]"])
            .prop_map(str::to_owned),
    ];
    leaf.prop_recursive(5, 40, 5, |inner| {
        let list = proptest::collection::vec(inner.clone(), 0..5)
            .prop_map(|items| format!("[{}]", items.join(" ,")));
        let object = proptest::collection::vec((string(), inner), 0..5).prop_map(|members| {
            let members: Vec<_> = members
                .into_iter()
                .map(|(key, value)| format!("{key} : {value}"))
                .collect();
            format!("{{ {} }}", members.join(", "))
        });
        prop_oneof![list, object]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2_048))]

    #[test]
    fn jrn_001_what_append_writes_is_read_back(text in json_text()) {
        let value: Value = serde_json::from_str(&text).expect("a JSON text");
        let written = canonical_json(&value);
        let read = entry_data(&written);
        prop_assert!(read.is_ok(), "{read:?}: {written} is refused, of {text}");
        prop_assert_eq!(canonical_json(&read.expect("read")), written);
    }
}
