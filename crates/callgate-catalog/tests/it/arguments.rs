//! Tool input schemas from servers are untrusted (threat model, A1): what
//! the `jsonschema` crate does with a hostile one, through callgate's own
//! `InputSchemas` (the arguments check before any rule, GAT-002). ADR-012:
//! no remote or file `$ref` is ever resolved. #333 moved `jsonschema` from
//! 0.60 to 0.65, whose changes include the time bound below.

use std::time::{Duration, Instant};

use callgate_catalog::{ArgumentsError, InputSchemas};
use serde_json::{Map, Value, json};

/// The time a hostile schema may take to compile and check, far above what
/// a linear build takes, far below what an exponential one does.
const BOUND: Duration = Duration::from_secs(10);

fn object(schema: Value) -> Map<String, Value> {
    let Value::Object(schema) = schema else {
        panic!("a schema object")
    };
    schema
}

#[test]
fn gat_002_a_file_ref_in_an_input_schema_is_never_read() {
    // A schema whose `$ref` names a file that exists, holding a schema
    // that would refuse a string. Read, it would make the check `Invalid`;
    // unread, the schema does not compile (`SchemaInvalid`), and nothing
    // of the file reaches the error.
    let dir =
        std::env::temp_dir().join(format!("callgate-gat-002-file-ref-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let file = dir.join("schema.json");
    std::fs::write(
        &file,
        r#"{"type": "integer", "description": "LOCAL-FILE-MARKER"}"#,
    )
    .expect("write");
    let url = format!("file://{}", file.display());
    for schema in [
        json!({"$ref": url}),
        json!({"type": "object", "properties": {"a": {"$ref": url}}}),
        json!({"$id": format!("file://{}/", dir.display()), "$ref": "schema.json"}),
    ] {
        let checked = InputSchemas::new().check(&object(schema.clone()), &json!({"a": "text"}));
        let shown = format!("{checked:?}");
        assert!(
            matches!(checked, Err(ArgumentsError::SchemaInvalid { .. })),
            "{schema}: {shown}"
        );
        assert!(!shown.contains("LOCAL-FILE-MARKER"), "{schema}: {shown}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gat_002_doubled_ref_targets_under_unevaluated_properties_take_linear_time() {
    // Forty layers, each applying the next one twice to the same value
    // (two `allOf` branches), under `unevaluatedProperties: false`: 2^40
    // paths, which `jsonschema` walked in exponential time before 0.65 (its
    // changelog). It compiles and checks within the bound.
    const LAYERS: usize = 40;
    let mut defs = Map::new();
    for i in 0..LAYERS {
        let next = format!("#/$defs/l{}", i + 1);
        defs.insert(
            format!("l{i}"),
            json!({"allOf": [{"$ref": next}, {"$ref": next}]}),
        );
    }
    defs.insert(
        format!("l{LAYERS}"),
        json!({"type": "object", "properties": {"x": {"type": "integer"}}}),
    );
    let schema = object(json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$defs": defs,
        "$ref": "#/$defs/l0",
        "unevaluatedProperties": false
    }));
    let started = Instant::now();
    let ok = InputSchemas::new().check(&schema, &json!({"x": 1}));
    let refused = InputSchemas::new().check(&schema, &json!({"x": 1, "y": 2}));
    let took = started.elapsed();
    assert!(took < BOUND, "took {took:?}");
    assert_eq!(ok, Ok(()), "a valid value was refused");
    assert!(
        refused.is_err(),
        "an unevaluated property passed: {refused:?}"
    );
}
