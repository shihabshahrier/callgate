//! fuzzes: callgate_catalog::Normalized
//!
//! TRU-003 (#232), TYP-003: the result normalizer reads what a tool returns,
//! which its server controls, and parses JSON held in text (interface.md,
//! "Result normalization"). Any result, with any output schema, normalizes
//! without a panic, and as documented:
//!
//! - `isError: true` is a tool error whose message is at most 2,000
//!   characters and the truncation marker;
//! - the bytes of an image or audio block are never passed on;
//! - with no `structuredContent`, one text block holding a JSON object or
//!   array (whitespace around it allowed) is that value, and the same input
//!   always normalizes the same way.
#![no_main]

use std::sync::Arc;

use callgate_catalog::{MAX_ERROR_CHARS, Normalized, OutputSchemas};
use libfuzzer_sys::fuzz_target;
use rmcp::model::CallToolResult;
use serde_json::Value;

const MARKER: &str = " … [truncated]";

fuzz_target!(|data: &[u8]| {
    // The result, then optionally an output schema after a NUL.
    let (result, schema) = match data.iter().position(|b| *b == 0) {
        Some(at) => (&data[..at], Some(&data[at + 1..])),
        None => (data, None),
    };
    let Ok(result) = serde_json::from_slice::<CallToolResult>(result) else {
        return;
    };
    let schema = schema.and_then(|s| serde_json::from_slice::<Value>(s).ok());
    // The output schema is checked in process here; in `serve`, in a schema
    // worker (#347), whose answer the normalizer reads the same way.
    let schemas = OutputSchemas::new(Arc::new(callgate_schema::InProcess::new()));
    let normalize = |result| callgate_fuzz::now(schemas.normalize(result, schema.as_ref(), None));
    let normalized = normalize(&result);
    assert_eq!(normalized, normalize(&result), "not deterministic");

    let wire = serde_json::to_value(&result).expect("a result serializes");
    if result.is_error == Some(true) {
        let Normalized::ToolError { message } = &normalized else {
            panic!("isError: true gave {normalized:?}");
        };
        assert!(
            message.chars().count() <= MAX_ERROR_CHARS + MARKER.chars().count(),
            "a message of {} characters",
            message.chars().count()
        );
        return;
    }
    let Normalized::Value(value) = &normalized else {
        panic!("a result without isError gave {normalized:?}");
    };
    let shown = value.to_string();
    for block in wire["content"].as_array().into_iter().flatten() {
        let binary = matches!(block["type"].as_str(), Some("image" | "audio"));
        if let Some(bytes) = block["data"].as_str().filter(|d| binary && d.len() >= 16) {
            assert!(
                !shown.contains(bytes),
                "a {} block's bytes were passed on",
                block["type"]
            );
        }
    }
    let texts: Vec<&str> = wire["content"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|block| {
            (block["type"] == "text")
                .then(|| block["text"].as_str())
                .flatten()
        })
        .collect();
    let only_text = wire["content"].as_array().is_some_and(|c| c.len() == 1) && texts.len() == 1;
    if result.structured_content.is_none() && only_text {
        if let Ok(parsed @ (Value::Object(_) | Value::Array(_))) =
            serde_json::from_str::<Value>(texts[0].trim())
        {
            // One that serde_json reads as another value than it writes
            // stays the text it is (#588).
            if callgate_fuzz::holds_private_key(texts[0].trim().as_bytes()) {
                assert_eq!(value, &Value::String(texts[0].to_owned()));
            } else {
                assert_eq!(value, &parsed, "JSON in text was not parsed");
            }
        }
    }
});
