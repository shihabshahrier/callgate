//! TYP-003: normalize a tool's result for the script and for `call_tool`
//! (interface.md, "Result normalization"; details proposed on #39).
//!
//! 1. `isError: true` becomes `ToolError` with the server's message.
//! 2. `structuredContent` is preferred when present and valid against the
//!    tool's `outputSchema` (or when there is no schema).
//! 3. Otherwise a single text block holding a JSON object or array is parsed.
//! 4. Otherwise text, with images and other binary content as references,
//!    never inline bytes.

use callgate_catalog::Normalized;
use proptest::prelude::*;
use rmcp::model::CallToolResult;
use rstest::rstest;
use serde_json::{Value, json};

use crate::in_process::normalize;

/// A `tools/call` result as it arrives on the wire.
fn result(wire: Value) -> CallToolResult {
    serde_json::from_value(wire).expect("a valid CallToolResult")
}

fn text(t: &str) -> Value {
    json!({"type": "text", "text": t})
}

fn value(normalized: Normalized) -> Value {
    match normalized {
        Normalized::Value(value) => value,
        other => panic!("expected a value, got {other:?}"),
    }
}

fn issue_schema() -> Value {
    json!({
        "type": "object",
        "properties": {"number": {"type": "integer"}, "title": {"type": "string"}},
        "required": ["number", "title"]
    })
}

// --- 1. isError ----------------------------------------------------------------------

#[test]
fn typ_003_is_error_raises_tool_error_with_the_server_message() {
    let normalized = normalize(
        &result(json!({"content": [text("rate limited")], "isError": true})),
        None,
    );

    assert_eq!(
        normalized,
        Normalized::ToolError {
            message: "rate limited".into()
        }
    );
}

#[test]
fn typ_003_is_error_wins_over_structured_content_and_json_text() {
    let normalized = normalize(
        &result(json!({
            "content": [text("{\"error\": \"not found\"}")],
            "structuredContent": {"number": 1, "title": "x"},
            "isError": true
        })),
        Some(&issue_schema()),
    );

    assert_eq!(
        normalized,
        Normalized::ToolError {
            message: "{\"error\": \"not found\"}".into()
        }
    );
}

#[test]
fn typ_003_tool_error_message_joins_text_blocks() {
    let normalized = normalize(
        &result(
            json!({"content": [text("quota exceeded"), text("retry after 60 s")], "isError": true}),
        ),
        None,
    );

    assert_eq!(
        normalized,
        Normalized::ToolError {
            message: "quota exceeded\nretry after 60 s".into()
        }
    );
}

#[test]
fn typ_003_tool_error_without_text_still_has_a_message() {
    let Normalized::ToolError { message } =
        normalize(&result(json!({"content": [], "isError": true})), None)
    else {
        panic!("an error result is a ToolError");
    };

    assert!(!message.is_empty());
}

#[test]
fn typ_003_tool_error_message_is_bounded() {
    let long = "x".repeat(100_000);
    let Normalized::ToolError { message } = normalize(
        &result(json!({"content": [text(&long)], "isError": true})),
        None,
    ) else {
        panic!("an error result is a ToolError");
    };

    // #39: 2,000 characters of the server's message, then a truncation
    // marker (whose wording is the builder's; it gets a little room).
    let kept = message.chars().take_while(|&c| c == 'x').count();
    assert_eq!(kept, 2_000, "{} characters of the message were kept", kept);
    assert!(
        message.chars().count() <= 2_000 + 40,
        "{} characters in all",
        message.chars().count()
    );
    assert!(
        message.chars().count() > 2_000,
        "no truncation marker: the cut is silent"
    );
}

#[test]
fn typ_003_a_short_tool_error_message_has_no_marker() {
    let exact = "y".repeat(2_000);
    let Normalized::ToolError { message } = normalize(
        &result(json!({"content": [text(&exact)], "isError": true})),
        None,
    ) else {
        panic!("an error result is a ToolError");
    };

    assert_eq!(
        message, exact,
        "a message of exactly 2,000 characters is kept whole"
    );
}

#[test]
fn typ_003_is_error_false_is_a_normal_result() {
    let normalized = normalize(
        &result(json!({"content": [text("fine")], "isError": false})),
        None,
    );

    assert_eq!(value(normalized), json!("fine"));
}

// --- 2. structuredContent ------------------------------------------------------------

#[test]
fn typ_003_structured_content_valid_against_the_output_schema_is_used() {
    let normalized = normalize(
        &result(json!({
            "content": [text("Issue 7: Crash on start")],
            "structuredContent": {"number": 7, "title": "Crash on start"}
        })),
        Some(&issue_schema()),
    );

    assert_eq!(
        value(normalized),
        json!({"number": 7, "title": "Crash on start"})
    );
}

#[test]
fn typ_003_structured_content_without_an_output_schema_is_used() {
    let normalized = normalize(
        &result(json!({"content": [text("summary")], "structuredContent": {"rows": [1, 2]}})),
        None,
    );

    assert_eq!(value(normalized), json!({"rows": [1, 2]}));
}

#[test]
fn typ_003_invalid_structured_content_falls_back_to_the_content() {
    // `number` is a string: the server broke its own schema, so the
    // structured value is not trusted, and the text is used instead.
    let normalized = normalize(
        &result(json!({
            "content": [text("{\"number\": 7, \"title\": \"Crash on start\"}")],
            "structuredContent": {"number": "seven", "title": "Crash on start"}
        })),
        Some(&issue_schema()),
    );

    assert_eq!(
        value(normalized),
        json!({"number": 7, "title": "Crash on start"})
    );
}

#[test]
fn typ_003_an_output_schema_with_a_remote_ref_is_not_resolved() {
    // ADR-012: no remote or file `$ref` resolution for untrusted schemas. A
    // schema that cannot be checked does not vouch for the structured value.
    let schema = json!({"$ref": "http://127.0.0.1:9/schema.json"});
    let normalized = normalize(
        &result(json!({"content": [text("plain")], "structuredContent": {"a": 1}})),
        Some(&schema),
    );

    assert_eq!(value(normalized), json!("plain"));
}

// --- 3. text that holds JSON ---------------------------------------------------------

#[rstest]
#[case::object("{\"number\": 7, \"labels\": [\"bug\"]}", json!({"number": 7, "labels": ["bug"]}))]
#[case::array("[1, 2, 3]", json!([1, 2, 3]))]
#[case::surrounding_whitespace("\n  {\"a\": 1}  \n", json!({"a": 1}))]
#[case::nested("{\"a\": {\"b\": [null, true, 1.5]}}", json!({"a": {"b": [null, true, 1.5]}}))]
fn typ_003_one_text_block_with_a_json_object_or_array_is_parsed(
    #[case] body: &str,
    #[case] expected: Value,
) {
    let normalized = normalize(&result(json!({"content": [text(body)]})), None);

    assert_eq!(value(normalized), expected);
}

#[rstest]
#[case::number("42")]
#[case::boolean("true")]
#[case::null("null")]
#[case::quoted_string("\"hello\"")]
#[case::leading_zero_id("0012")]
#[case::not_json("Issue 7 is open")]
#[case::truncated_json("{\"a\": 1")]
#[case::json_then_more("{\"a\": 1} and more")]
#[case::empty("")]
fn typ_003_other_text_stays_text(#[case] body: &str) {
    let normalized = normalize(&result(json!({"content": [text(body)]})), None);

    assert_eq!(value(normalized), json!(body));
}

#[test]
fn typ_003_json_nested_too_deep_stays_text_without_panicking() {
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    let normalized = normalize(&result(json!({"content": [text(&deep)]})), None);

    assert_eq!(value(normalized), json!(deep));
}

// --- 4. everything else --------------------------------------------------------------

#[test]
fn typ_003_several_text_blocks_join_with_newlines() {
    // Each block is JSON, but there is more than one: no parsing.
    let normalized = normalize(
        &result(json!({"content": [text("{\"a\": 1}"), text("{\"b\": 2}")]})),
        None,
    );

    assert_eq!(value(normalized), json!("{\"a\": 1}\n{\"b\": 2}"));
}

#[test]
fn typ_003_no_content_is_null() {
    let normalized = normalize(&result(json!({"content": []})), None);

    assert_eq!(value(normalized), Value::Null);
}

#[test]
fn typ_003_images_are_references_never_bytes() {
    // "abc", whose SHA-256 is the FIPS 180-2 test vector.
    let normalized = normalize(
        &result(json!({"content": [
            text("chart attached"),
            {"type": "image", "data": "YWJj", "mimeType": "image/png"}
        ]})),
        None,
    );

    let parts = value(normalized);
    assert_eq!(
        parts,
        json!([
            {"type": "text", "text": "chart attached"},
            {
                "type": "image",
                "mime_type": "image/png",
                "size": 3,
                "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            }
        ])
    );
    assert!(
        !parts.to_string().contains("YWJj"),
        "the image bytes reached the script"
    );
}

#[test]
fn typ_003_audio_is_a_reference_too() {
    let normalized = normalize(
        &result(json!({"content": [{"type": "audio", "data": "YWJj", "mimeType": "audio/wav"}]})),
        None,
    );

    assert_eq!(
        value(normalized),
        json!([{
            "type": "audio",
            "mime_type": "audio/wav",
            "size": 3,
            "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        }])
    );
}

#[test]
fn typ_003_embedded_resources_and_resource_links() {
    let normalized = normalize(
        &result(json!({"content": [
            {"type": "resource", "resource": {"uri": "file:///notes.md", "mimeType": "text/markdown", "text": "# Notes"}},
            {"type": "resource", "resource": {"uri": "file:///logo.png", "mimeType": "image/png", "blob": "YWJj"}},
            {"type": "resource_link", "uri": "file:///report.pdf", "name": "report"}
        ]})),
        None,
    );

    let parts = value(normalized);
    assert_eq!(
        parts,
        json!([
            {"type": "resource", "uri": "file:///notes.md", "mime_type": "text/markdown", "text": "# Notes"},
            {
                "type": "resource",
                "uri": "file:///logo.png",
                "mime_type": "image/png",
                "size": 3,
                "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            },
            {"type": "resource_link", "uri": "file:///report.pdf", "name": "report"}
        ])
    );
    assert!(
        !parts.to_string().contains("YWJj"),
        "the blob reached the script"
    );
}

#[test]
fn typ_003_the_same_bytes_give_the_same_reference() {
    let image = |data: &str| {
        value(normalize(
            &result(json!({"content": [{"type": "image", "data": data, "mimeType": "image/png"}]})),
            None,
        ))
    };

    assert_eq!(image("YWJj"), image("YWJj"));
    assert_ne!(image("YWJj")[0]["sha256"], image("YWJk")[0]["sha256"]);
}

// --- robustness ----------------------------------------------------------------------

fn content_block() -> impl Strategy<Value = Value> {
    prop_oneof![
        any::<String>().prop_map(|t| text(&t)),
        "[A-Za-z0-9+/]{0,40}".prop_map(|d| {
            let padded = format!("{d}{}", "=".repeat((4 - d.len() % 4) % 4));
            json!({"type": "image", "data": padded, "mimeType": "image/png"})
        }),
        ("[a-z]{1,8}", any::<String>()).prop_map(|(name, t)| {
            json!({"type": "resource", "resource": {"uri": format!("file:///{name}"), "text": t}})
        }),
    ]
}

proptest! {
    /// Any result, error or not, normalizes without panicking, and the
    /// same result always normalizes the same way.
    #[test]
    fn typ_003_any_result_normalizes_deterministically(
        blocks in proptest::collection::vec(content_block(), 0..6),
        is_error in any::<Option<bool>>(),
        structured in proptest::option::of(any::<i64>().prop_map(|n| json!({"n": n}))),
    ) {
        let mut wire = json!({"content": blocks});
        if let Some(is_error) = is_error {
            wire["isError"] = json!(is_error);
        }
        if let Some(structured) = structured {
            wire["structuredContent"] = structured;
        }
        let result = result(wire);
        let first = normalize(&result, None);
        prop_assert_eq!(&first, &normalize(&result, None));
        if let Normalized::Value(v) = &first {
            prop_assert!(!v.to_string().contains("\"data\""), "bytes leaked: {}", v);
        }
    }
}

#[test]
fn typ_003_an_output_schema_with_a_file_ref_is_not_read() {
    // ADR-012, the file case (#333 moved `jsonschema` to 0.65): a `$ref` to
    // a file that exists, whose schema the structured value meets, is never
    // read. The schema does not compile, so it does not vouch for the
    // structured value, and the text stands.
    let dir =
        std::env::temp_dir().join(format!("callgate-typ-003-file-ref-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let file = dir.join("schema.json");
    std::fs::write(&file, r#"{"type": "object", "required": ["a"]}"#).expect("write");
    let schema = json!({"$ref": format!("file://{}", file.display())});
    let normalized = normalize(
        &result(json!({"content": [text("plain")], "structuredContent": {"a": 1}})),
        Some(&schema),
    );
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(value(normalized), json!("plain"));
}

#[test]
fn typ_003_an_output_schema_with_a_long_ref_chain_is_not_compiled() {
    // The output-schema path of the same shape: a server's `outputSchema`
    // whose `$ref`s chain 10,000 deep under `unevaluatedProperties: false`.
    // Compiled, it overflows the stack, which aborts `serve`. callgate does
    // not compile it, so it vouches for nothing, and the text stands.
    let mut defs = serde_json::Map::new();
    for i in 0..10_000 {
        defs.insert(
            format!("d{i}"),
            json!({"$ref": format!("#/$defs/d{}", i + 1)}),
        );
    }
    defs.insert("d10000".to_owned(), json!({"type": "object"}));
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$defs": defs,
        "$ref": "#/$defs/d0",
        "unevaluatedProperties": false
    });
    let normalized = normalize(
        &result(json!({"content": [text("plain")], "structuredContent": {"a": 1}})),
        Some(&schema),
    );

    assert_eq!(value(normalized), json!("plain"));
}
