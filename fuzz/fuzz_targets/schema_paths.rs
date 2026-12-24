//! fuzzes: callgate_catalog::OverBound
//!
//! R6 of the review of #338 (#334, TRU-003): a tool's schemas are its
//! server's text. Any schema and any value go the whole schema path, with
//! no abort and in agreement with the bound:
//!
//! - the bounds (`check_bounds`): at most 4,096 objects and arrays, then
//!   #340's blind counts, at most 256 patterns and 256 embedded ids;
//! - a call's arguments checked against it as an `inputSchema`: a schema
//!   over a bound is refused for that bound, by its own reason, never
//!   compiled;
//! - a result's `structuredContent` checked against it as an
//!   `outputSchema`: a schema over the bound vouches for nothing, so the
//!   result is read from its (empty) content.
//!
//! Compiling and checking run in process here (`callgate_schema::InProcess`,
//! on a thread with the schema worker's stack, sized for the bounds), so an
//! input that aborts here is a bound that does not hold. In `serve` they
//! run in a schema worker with fixed limits (#347, ADR-019); here this
//! target runs with its own `-timeout=5 -rss_limit_mb=1024`
//! (`fuzz/flags/schema_paths`), and a timeout or an out-of-memory is a
//! shape the worker's limits would end. The input is the
//! schema, then optionally the value after a NUL.
#![no_main]

use std::sync::Arc;

use callgate_catalog::{ArgumentsError, InputSchemas, Normalized, OutputSchemas, check_bounds};
use libfuzzer_sys::fuzz_target;
use rmcp::model::CallToolResult;
use serde_json::{Value, json};

fuzz_target!(|data: &[u8]| {
    let (schema, value) = match data.iter().position(|b| *b == 0) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, &b"{}"[..]),
    };
    let Ok(Value::Object(schema)) = serde_json::from_slice::<Value>(schema) else {
        return;
    };
    let value = serde_json::from_slice::<Value>(value).unwrap_or_else(|_| json!({}));
    let whole = Value::Object(schema.clone());
    let bounded = check_bounds(&whole);

    // Checked in process here (on a thread with the schema worker's stack);
    // in `serve`, in a schema worker (#347).
    let checker = Arc::new(callgate_schema::InProcess::new());
    let checked = callgate_fuzz::now(InputSchemas::new(checker.clone()).check(&schema, &value));
    if let Err(over) = &bounded {
        let why = over.to_string();
        assert!(
            matches!(&checked, Err(ArgumentsError::SchemaInvalid { reason })
                if reason.contains(&why)),
            "a schema over a bound was not refused for it ({why}): {checked:?}"
        );
    }

    let Ok(result) = serde_json::from_value::<CallToolResult>(json!({
        "content": [],
        "structuredContent": value,
    })) else {
        return;
    };
    let normalized =
        callgate_fuzz::now(OutputSchemas::new(checker).normalize(&result, Some(&whole), None));
    if bounded.is_err() {
        assert_eq!(
            normalized,
            Normalized::Value(Value::Null),
            "a schema over the bound vouched for a result"
        );
    }
});
