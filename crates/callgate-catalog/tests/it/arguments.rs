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

/// A schema whose `$defs` chain `links` `$ref`s, the last one an object,
/// with `unevaluatedProperties: false` at the root when `uneval`.
fn ref_chain(links: usize, uneval: bool) -> Map<String, Value> {
    let mut defs = Map::new();
    for i in 0..links {
        defs.insert(
            format!("d{i}"),
            json!({"$ref": format!("#/$defs/d{}", i + 1)}),
        );
    }
    defs.insert(format!("d{links}"), json!({"type": "object"}));
    let mut schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$defs": defs,
        "$ref": "#/$defs/d0"
    });
    if uneval {
        schema["unevaluatedProperties"] = json!(false);
    }
    object(schema)
}

#[test]
fn gat_002_a_long_ref_chain_in_an_input_schema_is_refused_not_compiled() {
    // A server's schema whose `$ref`s chain 10,000 deep under
    // `unevaluatedProperties: false`, and 50,000 deep without it: compiled,
    // either overflows the stack (an abort, which ends `serve`), even with
    // `jsonschema` 0.65 in a release build. callgate refuses it before
    // compiling, as a schema that does not compile, within the bound.
    for (links, uneval) in [(10_000, true), (50_000, false)] {
        let started = Instant::now();
        let checked = InputSchemas::new().check(&ref_chain(links, uneval), &json!({"x": 1}));
        let took = started.elapsed();
        assert!(took < BOUND, "{links} links: took {took:?}");
        assert!(
            matches!(checked, Err(ArgumentsError::SchemaInvalid { .. })),
            "{links} links, unevaluatedProperties {uneval}: {checked:?}"
        );
    }
}

#[test]
fn gat_002_deeply_nested_arguments_validate_on_a_default_stack() {
    // Arguments nested 125 deep (callgate parses at most 128) against
    // recursive schemas, under `unevaluatedProperties`, with a doubled
    // branch and an `anyOf`, validate when called from this test's 2 MiB
    // thread (R2 of the review of #338: validating runs on the schema
    // thread), within R3's budget.
    let mut arguments = json!({});
    for _ in 0..125 {
        arguments = json!({"c": arguments});
    }
    for (what, schema) in [
        (
            "a tree under unevaluatedProperties",
            json!({"$defs": {"n": {"type": "object", "properties": {"c": {"$ref": "#/$defs/n"}},
                                   "unevaluatedProperties": false}}, "$ref": "#/$defs/n"}),
        ),
        (
            "a tree through two allOf branches",
            json!({"$defs": {"n": {"allOf": [{"type": "object", "properties": {"c": {"$ref": "#/$defs/n"}}},
                                             {"properties": {"c": {"$ref": "#/$defs/n"}}}],
                                   "unevaluatedProperties": false}}, "$ref": "#/$defs/n"}),
        ),
        (
            "a tree through anyOf",
            json!({"$defs": {"n": {"anyOf": [{"type": "object", "properties": {"c": {"$ref": "#/$defs/n"}},
                                              "additionalProperties": false}, {"type": "null"}]}},
                   "$ref": "#/$defs/n"}),
        ),
    ] {
        let started = Instant::now();
        let checked = InputSchemas::new().check(&object(schema), &arguments);
        let took = started.elapsed();
        assert_eq!(checked, Ok(()), "{what}");
        assert!(took < BOUND, "{what}: took {took:?}");
    }
}
