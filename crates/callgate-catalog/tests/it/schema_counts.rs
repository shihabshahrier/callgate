//! #340 (GAT-002, TYP-003), the architect's ruling of 05:06: blind counts
//! that refuse, with a reason a server author can act on, a schema the
//! schema worker (#347) would otherwise be killed on. Each count reads no
//! structure:
//!
//! - patterns: every string under a key named `pattern`, and every key of
//!   an object under `patternProperties`, wherever they are; at most 256;
//! - embedded ids: every string under a key named `$id` or `id`, wherever
//!   it is (a property called `id`, with an object under it, does not
//!   count); at most 256;
//! - each pattern compiles within 256 KiB (`size_limit` and
//!   `dfa_size_limit`), builder 2's measurement under point 3.

use std::time::{Duration, Instant};

use callgate_catalog::ArgumentsError;
use serde_json::{Map, Value, json};

use crate::in_process::check_args;

fn check(schema: &Value, value: &Value) -> Result<(), ArgumentsError> {
    let Value::Object(schema) = schema.clone() else {
        panic!("a schema object")
    };
    check_args(&schema, value)
}

/// Whether `result` refuses the schema for a count of 256, naming `count`.
#[track_caller]
fn assert_refused_for(result: &Result<(), ArgumentsError>, what: &str, count: usize) {
    match result {
        Err(ArgumentsError::SchemaInvalid { reason }) => assert!(
            reason.contains("256") && reason.contains(&count.to_string()),
            "{what}: the reason names neither 256 nor {count}: {reason}"
        ),
        other => panic!("{what}: not refused: {other:?}"),
    }
}

/// `n` string properties, each with its own `pattern`.
fn patterns(n: usize) -> Map<String, Value> {
    (0..n)
        .map(|i| {
            (
                format!("p{i}"),
                json!({"type": "string", "pattern": format!("^a{i}$")}),
            )
        })
        .collect()
}

/// `n` properties, each with its own URI `$id`.
fn ids(n: usize, keyword: &str) -> Map<String, Value> {
    (0..n)
        .map(|i| {
            (
                format!("p{i}"),
                json!({keyword: format!("urn:x:{i}"), "type": "string"}),
            )
        })
        .collect()
}

// --- patterns per schema ---------------------------------------------------------------

#[test]
fn gat_002_a_schema_of_256_patterns_compiles_and_257_is_refused() {
    for (what, build) in [
        (
            "`pattern` strings",
            Box::new(|n: usize| json!({"type": "object", "properties": patterns(n)}))
                as Box<dyn Fn(usize) -> Value>,
        ),
        (
            "`patternProperties` keys",
            Box::new(|n: usize| {
                let keys: Map<String, Value> =
                    (0..n).map(|i| (format!("^k{i}$"), json!({}))).collect();
                json!({"type": "object", "patternProperties": keys})
            }),
        ),
        (
            "both, half each",
            Box::new(|n: usize| {
                let keys: Map<String, Value> =
                    (0..n / 2).map(|i| (format!("^k{i}$"), json!({}))).collect();
                json!({"type": "object", "properties": patterns(n - n / 2),
                       "patternProperties": keys})
            }),
        ),
    ] {
        assert_eq!(check(&build(256), &json!({})), Ok(()), "{what}: 256");
        assert_refused_for(&check(&build(257), &json!({})), what, 257);
    }
}

#[test]
fn gat_002_the_pattern_count_reads_no_structure() {
    // A `pattern` string anywhere counts: inside `default`, `enum`, `const`,
    // `examples` and a vendor key too. 256 real ones and one there: 257.
    for (keyword, extra) in [
        ("default", json!({"pattern": "x"})),
        ("enum", json!([{"pattern": "x"}])),
        ("const", json!({"pattern": "x"})),
        ("examples", json!([{"pattern": "x"}])),
        ("x-vendor", json!({"pattern": "x"})),
    ] {
        let mut schema = json!({"type": "object", "properties": patterns(256)});
        schema[keyword] = extra;
        assert_refused_for(&check(&schema, &json!({})), keyword, 257);
    }
}

// --- embedded ids per schema -----------------------------------------------------------

#[test]
fn gat_002_a_schema_of_256_embedded_ids_compiles_and_257_is_refused() {
    for keyword in ["$id", "id"] {
        let at = json!({"type": "object", "properties": ids(256, keyword)});
        assert_eq!(check(&at, &json!({})), Ok(()), "{keyword}: 256");
        let over = json!({"type": "object", "properties": ids(257, keyword)});
        assert_refused_for(&check(&over, &json!({})), keyword, 257);
    }
}

#[test]
fn gat_002_the_id_count_reads_no_structure_but_a_property_named_id_is_not_one() {
    // An `$id` string inside `default`, `enum`, `const`, `examples` or a
    // vendor key counts. A property called `id`, which has an object under
    // it, does not.
    for (keyword, extra) in [
        ("default", json!({"$id": "urn:y"})),
        ("enum", json!([{"id": "urn:y"}])),
        ("const", json!({"$id": "urn:y"})),
        ("examples", json!([{"$id": "urn:y"}])),
        ("x-vendor", json!({"id": "urn:y"})),
    ] {
        let mut schema = json!({"type": "object", "properties": ids(256, "$id")});
        schema[keyword] = extra;
        assert_refused_for(&check(&schema, &json!({})), keyword, 257);
    }
    let mut properties = ids(256, "$id");
    properties.insert("id".to_owned(), json!({"type": "string"}));
    let schema = json!({"type": "object", "properties": properties});
    assert_eq!(
        check(&schema, &json!({"id": "x"})),
        Ok(()),
        "a property named `id` was counted"
    );
}

// --- the size of one pattern ------------------------------------------------------------

#[test]
fn gat_002_each_pattern_compiles_within_256_kib() {
    // Builder 2's measurement under point 3: these compile at half of
    // 256 KiB; the two bounded repeats of large Unicode classes do not fit
    // in 256 KiB, and are refused, naming the pattern's size.
    for pattern in [
        r"^[\p{L}\p{M}\p{N} _.'-]{1,100}$",
        r"^[\p{L}\p{N}_-]{1,128}$",
        r"^[^\p{C}]{1,256}$",
        r"^\p{L}+$",
        r"^[a-z0-9-]{1,63}$",
        r"^\d{4}-\d{2}-\d{2}$",
    ] {
        let schema =
            json!({"type": "object", "properties": {"p": {"type": "string", "pattern": pattern}}});
        // Compiled: whether "x" matches is the check's business.
        let checked = check(&schema, &json!({"p": "x"}));
        assert!(
            !matches!(checked, Err(ArgumentsError::SchemaInvalid { .. })),
            "{pattern} was refused: {checked:?}"
        );
    }
    for pattern in [
        r"^\p{Lu}[\p{L}\p{M}' -]{1,63}$",
        r"^(?:[\p{L}\p{N}]+[ -]?){1,10}$",
    ] {
        let schema =
            json!({"type": "object", "properties": {"p": {"type": "string", "pattern": pattern}}});
        assert!(
            matches!(
                check(&schema, &json!({"p": "x"})),
                Err(ArgumentsError::SchemaInvalid { .. })
            ),
            "{pattern} compiled past 256 KiB"
        );
    }
}

/// This process's peak resident memory (`VmHWM`), in bytes, after setting
/// it back to what it holds now.
fn reset_peak() -> u64 {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
    peak()
}

fn peak() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|kib| kib.parse::<u64>().ok())
        })
        .map_or(0, |kib| kib * 1024)
}

#[test]
fn gat_002_the_worst_schema_of_patterns_compiles_within_the_limits() {
    // 256 patterns, each about the largest that compiles in 256 KiB
    // (`7.{195}`, builder 2's worst case: 316 ms and 118 MiB in a release
    // build): it compiles and checks within 256 MiB and 1 s (10 s in a debug
    // build), inside the schema worker's limits. Run it under the memory
    // rule (`ulimit -v`, and `timeout 60` around the run).
    let properties: Map<String, Value> = (0..256)
        .map(|i| {
            (
                format!("p{i}"),
                json!({"type": "string", "pattern": format!("{}.{{195}}", i % 10)}),
            )
        })
        .collect();
    let schema = json!({"type": "object", "properties": properties});
    let value: Map<String, Value> = (0..50)
        .map(|i| {
            (
                format!("p{i}"),
                json!(format!("{}{}", i % 10, "x".repeat(1999))),
            )
        })
        .collect();
    let before = reset_peak();
    let started = Instant::now();
    let checked = check(&schema, &Value::Object(value));
    let took = started.elapsed();
    let grew = peak().saturating_sub(before);
    assert!(
        !matches!(checked, Err(ArgumentsError::SchemaInvalid { .. })),
        "refused: {checked:?}"
    );
    let limit = if cfg!(debug_assertions) {
        Duration::from_secs(10)
    } else {
        Duration::from_secs(1)
    };
    assert!(took < limit, "took {took:?}");
    assert!(
        grew < 256 * 1024 * 1024,
        "held {} MiB",
        grew / (1024 * 1024)
    );
}

#[test]
fn gat_002_the_match_cache_of_256_patterns_stays_within_the_limits() {
    // Point 3 of the ruling: each pattern's lazy DFA caches at most 256 KiB
    // (`dfa_size_limit`), as it compiles within 256 KiB. `a[ab]{14}c` never
    // matches a string of `a`s and `b`s, and each new mix of the last 15
    // letters is a new DFA state, so a long random string fills the cache.
    // 256 of them, each checked against 8,000 letters, held 114 MiB with
    // the limit and 290 MiB without it (the regex crate's default of 2 MiB a
    // pattern; 681 MiB at 20,000 letters). Run it under the memory rule.
    let properties: Map<String, Value> = (0..256)
        .map(|i| {
            (
                format!("p{i}"),
                json!({"type": "string", "pattern": format!("a[ab]{{14}}c{i}")}),
            )
        })
        .collect();
    let schema = json!({"type": "object", "properties": properties});
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let value: Map<String, Value> = (0..256)
        .map(|i| {
            let letters: String = (0..8_000)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    if state & 1 == 0 { 'a' } else { 'b' }
                })
                .collect();
            (format!("p{i}"), json!(letters))
        })
        .collect();
    let before = reset_peak();
    let checked = check(&schema, &Value::Object(value));
    let grew = peak().saturating_sub(before);
    assert!(
        matches!(checked, Err(ArgumentsError::Invalid { .. })),
        "no string matches its pattern: {checked:?}"
    );
    assert!(
        grew < 200 * 1024 * 1024,
        "held {} MiB",
        grew / (1024 * 1024)
    );
}

// --- real schemas ------------------------------------------------------------------------

/// The two counts as the ruling defines them.
fn counts(value: &Value) -> (usize, usize) {
    let (mut patterns, mut ids) = (0, 0);
    let mut stack = vec![value];
    while let Some(value) = stack.pop() {
        match value {
            Value::Object(map) => {
                for (key, inner) in map {
                    match (key.as_str(), inner) {
                        ("pattern", Value::String(_)) => patterns += 1,
                        ("$id" | "id", Value::String(_)) => ids += 1,
                        ("patternProperties", Value::Object(keys)) => patterns += keys.len(),
                        _ => {}
                    }
                }
                stack.extend(map.values());
            }
            Value::Array(items) => stack.extend(items),
            _ => {}
        }
    }
    (patterns, ids)
}

#[test]
fn gat_002_every_fixture_schema_is_within_both_counts() {
    // The real schemas stay inside both counts; the largest of each is
    // printed, so the margin is known.
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/schemas");
    let (mut most_patterns, mut most_ids, mut seen) = (0, 0, 0);
    for entry in std::fs::read_dir(dir).expect("fixtures") {
        let path = entry.expect("entry").path();
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        let mut stack = vec![&value];
        while let Some(value) = stack.pop() {
            match value {
                Value::Object(map) => {
                    for key in ["inputSchema", "outputSchema"] {
                        if let Some(schema) = map.get(key) {
                            seen += 1;
                            let (patterns, ids) = counts(schema);
                            most_patterns = most_patterns.max(patterns);
                            most_ids = most_ids.max(ids);
                            if key == "inputSchema" && schema.is_object() {
                                let checked = check(schema, &json!({}));
                                assert!(
                                    !matches!(&checked, Err(ArgumentsError::SchemaInvalid { reason })
                                        if reason.contains("256")),
                                    "{}: {checked:?}",
                                    path.display()
                                );
                            }
                        }
                    }
                    stack.extend(map.values());
                }
                Value::Array(items) => stack.extend(items),
                _ => {}
            }
        }
    }
    println!(
        "{seen} fixture schemas: at most {most_patterns} patterns and {most_ids} embedded ids"
    );
    assert!(seen > 0);
    assert!(most_patterns <= 256 && most_ids <= 256);
}
