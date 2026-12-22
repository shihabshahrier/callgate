//! The architect's review of #338 at 3f14c4c1 replaced #334's bounds on
//! `$ref` chains with rulings that read no reference (R1 to R5):
//!
//! - R1: a schema of more than [`MAX_SCHEMA_CONTAINERS`] JSON objects and
//!   arrays, wherever they are, is refused; nothing else is read.
//! - R2: compiling and validating run on a thread with a fixed large stack,
//!   never on the caller's, so a schema at the bound compiles from a 2 MiB
//!   thread (tokio's worker stack).
//! - R3: validation is refused, or vouches for nothing, above
//!   [`MAX_VALIDATION_COST`], the value's depth times the schema's
//!   containers.
//! - R5: the stub generator survives a long `$ref` chain, and a tool whose
//!   schema is refused gets `Any`, its stub saying why.
//!
//! Every check here runs on a 2 MiB thread, as `serve`'s callers do: an
//! overflow aborts the test's process, which names the test under nextest.

use std::sync::mpsc;
use std::time::Duration;

use callgate_catalog::{
    ArgumentsError, MAX_SCHEMA_CONTAINERS, MAX_SCHEMA_IDS, MAX_VALIDATION_COST, Normalized,
    OverBound, check_bounds, python_tool_stub,
};
use rmcp::model::CallToolResult;
use serde_json::{Map, Value, json};

use crate::in_process::{check_args, normalize};

/// tokio's worker threads have 2 MiB.
const WORKER_STACK: usize = 2 * 1024 * 1024;

/// How long one check may take, in a debug build, at the bound.
const LIMIT: Duration = Duration::from_secs(120);

/// `f` on a 2 MiB thread; `None` if it did not return within [`LIMIT`].
fn on_worker<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .stack_size(WORKER_STACK)
        .spawn(move || {
            let _ = tx.send(f());
        })
        .expect("spawn");
    rx.recv_timeout(LIMIT).ok()
}

fn object(schema: &Value) -> Map<String, Value> {
    let Value::Object(schema) = schema.clone() else {
        panic!("a schema object")
    };
    schema
}

/// The arguments check of `arguments` against `schema`, on a 2 MiB thread.
fn check(schema: &Value, arguments: &Value) -> Result<(), ArgumentsError> {
    let (schema, arguments) = (object(schema), arguments.clone());
    on_worker(move || check_args(&schema, &arguments))
        .expect("the arguments check did not return in time")
}

/// [`normalize`] of a result with text `plain` and `structured`, against
/// the output schema `schema`, on a 2 MiB thread.
fn normalized(schema: &Value, structured: &Value) -> Normalized {
    // From a value, not text: `serde_json`'s parser stops at 128 levels.
    let result = json!({"content": [{"type": "text", "text": "plain"}],
                        "structuredContent": structured});
    let schema = schema.clone();
    on_worker(move || {
        let result: CallToolResult = serde_json::from_value(result).expect("a result");
        normalize(&result, Some(&schema))
    })
    .expect("normalize did not return in time")
}

/// R1's count: every JSON object and array in `value`, wherever it is.
fn containers(value: &Value) -> usize {
    let mut count = 0;
    let mut stack = vec![value];
    while let Some(value) = stack.pop() {
        match value {
            Value::Object(map) => {
                count += 1;
                stack.extend(map.values());
            }
            Value::Array(items) => {
                count += 1;
                stack.extend(items);
            }
            _ => {}
        }
    }
    count
}

/// The depth of `value`: the containers on its deepest path (`{}` is 1).
fn depth(value: &Value) -> usize {
    let mut deepest = 0;
    let mut stack = vec![(value, 1)];
    while let Some((value, at)) = stack.pop() {
        match value {
            Value::Object(map) => {
                deepest = deepest.max(at);
                stack.extend(map.values().map(|v| (v, at + 1)));
            }
            Value::Array(items) => {
                deepest = deepest.max(at);
                stack.extend(items.iter().map(|v| (v, at + 1)));
            }
            _ => {}
        }
    }
    deepest
}

/// The largest `n` for which `build(n)` is within the container bound,
/// checked against `build(n + 1)`, which is over it.
fn fit(build: &dyn Fn(usize) -> Value) -> usize {
    let (one, two) = (containers(&build(1)), containers(&build(2)));
    let per = two - one;
    let n = (MAX_SCHEMA_CONTAINERS - (one - per)) / per;
    assert!(
        containers(&build(n)) <= MAX_SCHEMA_CONTAINERS,
        "fit: {n} is over"
    );
    assert!(
        containers(&build(n + 1)) > MAX_SCHEMA_CONTAINERS,
        "fit: {n} + 1 is within"
    );
    n
}

/// Whether `result` refuses the schema for R1's bound.
fn refused_for_the_bound(result: &Result<(), ArgumentsError>) -> bool {
    matches!(result, Err(ArgumentsError::SchemaInvalid { reason })
        if reason.contains(&MAX_SCHEMA_CONTAINERS.to_string()))
}

// --- R1: the container bound ---------------------------------------------------------

/// `{"type": "object", "properties": {"p0": {}, ...}}` with `n` properties:
/// `n + 2` containers.
fn flat(n: usize) -> Value {
    let properties: Map<String, Value> = (0..n).map(|i| (format!("p{i}"), json!({}))).collect();
    json!({"type": "object", "properties": properties})
}

#[test]
fn gat_002_a_schema_of_exactly_the_container_bound_compiles_and_one_more_is_refused() {
    assert_eq!(MAX_SCHEMA_CONTAINERS, 4096, "R1's bound");
    let at = flat(MAX_SCHEMA_CONTAINERS - 2);
    assert_eq!(containers(&at), MAX_SCHEMA_CONTAINERS);
    assert_eq!(check_bounds(&at), Ok(()));
    assert_eq!(check(&at, &json!({"p1": 1})), Ok(()));

    let over = flat(MAX_SCHEMA_CONTAINERS - 1);
    assert_eq!(
        check_bounds(&over),
        Err(OverBound::Containers(MAX_SCHEMA_CONTAINERS + 1)),
        "the refusal holds the count"
    );
    let checked = check(&over, &json!({"p1": 1}));
    assert!(refused_for_the_bound(&checked), "{checked:?}");
}

#[test]
fn gat_002_containers_count_wherever_they_are() {
    // R1 reads no keyword: containers inside `default`, `examples`, `enum`,
    // `const` and a keyword no draft has count as much as subschemas do.
    let filler = |n: usize| Value::Array((0..n).map(|_| json!([])).collect());
    for keyword in ["default", "examples", "enum", "const", "x-vendor"] {
        // The root, `properties`, `p0`, the keyword's own array and its
        // items.
        let build = |items: usize| {
            let mut schema = json!({"type": "object", "properties": {"p0": {}}});
            schema[keyword] = filler(items);
            schema
        };
        let at = build(MAX_SCHEMA_CONTAINERS - 4);
        assert_eq!(containers(&at), MAX_SCHEMA_CONTAINERS, "{keyword}");
        assert_eq!(check_bounds(&at), Ok(()), "{keyword}");
        let over = build(MAX_SCHEMA_CONTAINERS - 3);
        assert_eq!(
            check_bounds(&over),
            Err(OverBound::Containers(MAX_SCHEMA_CONTAINERS + 1)),
            "{keyword}"
        );
        assert!(
            refused_for_the_bound(&check(&over, &json!({}))),
            "{keyword}"
        );
    }
}

#[test]
fn gat_002_an_alias_loop_is_accepted_and_accepts_anything() {
    // R1: an alias loop is no longer refused on its own. The library
    // compiles it to a schema that accepts anything, and it cannot crash.
    for (what, schema) in [
        (
            "alias loop",
            json!({"$defs": {"a": {"$ref": "#/$defs/b"}, "b": {"$ref": "#/$defs/a"}},
                   "$ref": "#/$defs/a"}),
        ),
        (
            "alias loop with an embedded $id",
            json!({"$defs": {"a": {"$ref": "#/$defs/b"}, "b": {"$ref": "#/$defs/a"},
                             "c": {"$id": "urn:c", "type": "string"}}, "$ref": "#/$defs/a"}),
        ),
    ] {
        assert_eq!(check_bounds(&schema), Ok(()), "{what}");
        for value in [json!({"x": 1}), json!({})] {
            assert_eq!(check(&schema, &value), Ok(()), "{what}: {value}");
        }
    }
}

// --- R2: every way to reference, at the bound, from a 2 MiB thread --------------------

/// `links` entries under `container`, entry `i` being `make(i)` and the
/// last `last(links)`, added to `root`.
fn chained(
    links: usize,
    container: &str,
    key: &dyn Fn(usize) -> String,
    make: &dyn Fn(usize) -> Value,
    last: &dyn Fn(usize) -> Value,
    mut root: Value,
) -> Value {
    let mut map = Map::new();
    for i in 0..links {
        map.insert(key(i), make(i));
    }
    map.insert(key(links), last(links));
    root[container] = Value::Object(map);
    root
}

fn d(i: usize) -> String {
    format!("d{i}")
}

fn integer(_: usize) -> Value {
    json!({"type": "integer"})
}

/// Finding 2's table and #334's shapes, each a chain of `n` links ending in
/// an integer schema, most under `unevaluatedProperties: false`: whether
/// the library resolves the form or not, R1 bounds it.
fn form(name: &str, n: usize) -> Value {
    let all_of = |target: String| json!({"allOf": [{"$ref": target}]});
    match name {
        "pointer" => chained(
            n,
            "$defs",
            &d,
            &|i| all_of(format!("#/$defs/d{}", i + 1)),
            &integer,
            json!({"$ref": "#/$defs/d0", "unevaluatedProperties": false}),
        ),
        "bare pointer" => chained(
            n,
            "$defs",
            &d,
            &|i| json!({"$ref": format!("#/$defs/d{}", i + 1)}),
            &integer,
            json!({"$ref": "#/$defs/d0", "unevaluatedProperties": false}),
        ),
        "root $id, absolute" => chained(
            n,
            "$defs",
            &d,
            &|i| all_of(format!("https://x.test/s#/$defs/d{}", i + 1)),
            &integer,
            json!({"$id": "https://x.test/s", "$ref": "https://x.test/s#/$defs/d0", "unevaluatedProperties": false}),
        ),
        "root $id, relative" => chained(
            n,
            "$defs",
            &d,
            &|i| all_of(format!("s#/$defs/d{}", i + 1)),
            &integer,
            json!({"$id": "https://x.test/s", "$ref": "s#/$defs/d0", "unevaluatedProperties": false}),
        ),
        "root urn $id" => chained(
            n,
            "$defs",
            &d,
            &|i| all_of(format!("urn:r#/$defs/d{}", i + 1)),
            &integer,
            json!({"$id": "urn:r", "$ref": "urn:r#/$defs/d0", "unevaluatedProperties": false}),
        ),
        "default base" => chained(
            n,
            "$defs",
            &d,
            &|i| all_of(format!("json-schema:///#/$defs/d{}", i + 1)),
            &integer,
            json!({"$ref": "json-schema:///#/$defs/d0", "unevaluatedProperties": false}),
        ),
        "slash" => chained(
            n,
            "$defs",
            &d,
            &|i| all_of(format!("/#/$defs/d{}", i + 1)),
            &integer,
            json!({"$ref": "/#/$defs/d0", "unevaluatedProperties": false}),
        ),
        "dot slash" => chained(
            n,
            "$defs",
            &d,
            &|i| all_of(format!("./#/$defs/d{}", i + 1)),
            &integer,
            json!({"$ref": "./#/$defs/d0", "unevaluatedProperties": false}),
        ),
        "percent-encoded slashes" => chained(
            n,
            "$defs",
            &d,
            &|i| all_of(format!("#%2F$defs%2Fd{}", i + 1)),
            &integer,
            json!({"$ref": "#%2F$defs%2Fd0", "unevaluatedProperties": false}),
        ),
        "percent-encoded $" => chained(
            n,
            "$defs",
            &d,
            &|i| all_of(format!("#/%24defs/d{}", i + 1)),
            &integer,
            json!({"$ref": "#/%24defs/d0", "unevaluatedProperties": false}),
        ),
        "percent non-UTF-8" => chained(
            n,
            "$defs",
            &|i| format!("\u{fffd}{i}"),
            &|i| all_of(format!("#/$defs/%ff{}", i + 1)),
            &integer,
            json!({"$ref": "#/$defs/%ff0", "unevaluatedProperties": false}),
        ),
        "draft-04 id anchors" => chained(
            n,
            "definitions",
            &d,
            &|i| json!({"id": format!("#a{i}"), "allOf": [{"$ref": format!("#a{}", i + 1)}]}),
            &|i| json!({"id": format!("#a{i}"), "type": "integer"}),
            json!({"$schema": "http://json-schema.org/draft-04/schema#", "allOf": [{"$ref": "#a0"}]}),
        ),
        "draft-04 embedded ids" => chained(
            n,
            "definitions",
            &d,
            &|i| json!({"id": format!("urn:x:{i}"), "allOf": [{"$ref": format!("urn:x:{}", i + 1)}]}),
            &|i| json!({"id": format!("urn:x:{i}"), "type": "integer"}),
            json!({"$schema": "http://json-schema.org/draft-04/schema#", "allOf": [{"$ref": "urn:x:0"}]}),
        ),
        "draft-04 root id" => chained(
            n,
            "definitions",
            &d,
            &|i| all_of(format!("http://x.test/s#/definitions/d{}", i + 1)),
            &integer,
            json!({"$schema": "http://json-schema.org/draft-04/schema#", "id": "http://x.test/s",
                   "allOf": [{"$ref": "http://x.test/s#/definitions/d0"}]}),
        ),
        "draft-07 $id anchors" => chained(
            n,
            "definitions",
            &d,
            &|i| json!({"$id": format!("#a{i}"), "allOf": [{"$ref": format!("#a{}", i + 1)}]}),
            &|i| json!({"$id": format!("#a{i}"), "type": "integer"}),
            json!({"$schema": "http://json-schema.org/draft-07/schema#", "allOf": [{"$ref": "#a0"}]}),
        ),
        "draft-07 decoy $anchor" => chained(
            n,
            "definitions",
            &|i| format!("a{i:05}"),
            &|i| {
                json!({"$id": format!("#a{i}"), "allOf": [{"$ref": format!("#a{}", i + 1)}],
                        "x-decoy": {"$anchor": format!("a{i}")}})
            },
            &|i| json!({"$id": format!("#a{i}"), "type": "integer"}),
            json!({"$schema": "http://json-schema.org/draft-07/schema#", "allOf": [{"$ref": "#a0"}]}),
        ),
        "$anchor in properties" => chained(
            n,
            "properties",
            &|i| format!("p{i}"),
            &|i| json!({"$anchor": format!("a{i}"), "$ref": format!("#a{}", i + 1)}),
            &|i| json!({"$anchor": format!("a{i}"), "type": "integer"}),
            json!({"$ref": "#a0", "unevaluatedProperties": false}),
        ),
        "$id URIs in properties" => chained(
            n,
            "properties",
            &|i| format!("p{i}"),
            &|i| json!({"$id": format!("urn:x:{i}"), "$ref": format!("urn:x:{}", i + 1)}),
            &|i| json!({"$id": format!("urn:x:{i}"), "type": "integer"}),
            json!({"$ref": "urn:x:0", "unevaluatedProperties": false}),
        ),
        "pointers into properties" => chained(
            n,
            "properties",
            &|i| format!("p{i}"),
            &|i| json!({"$ref": format!("#/properties/p{}", i + 1)}),
            &integer,
            json!({"$ref": "#/properties/p0", "unevaluatedProperties": false}),
        ),
        "$dynamicRef, root $id" => chained(
            n,
            "$defs",
            &d,
            &|i| json!({"allOf": [{"$dynamicRef": format!("https://x.test/s#/$defs/d{}", i + 1)}]}),
            &integer,
            json!({"$id": "https://x.test/s", "$dynamicRef": "https://x.test/s#/$defs/d0"}),
        ),
        "$dynamicRef anchors" => chained(
            n,
            "properties",
            &|i| format!("p{i}"),
            &|i| json!({"$dynamicAnchor": format!("a{i}"), "$dynamicRef": format!("#a{}", i + 1)}),
            &|i| json!({"$dynamicAnchor": format!("a{i}"), "type": "integer"}),
            json!({"$dynamicRef": "#a0"}),
        ),
        "2019-09 root $id" => chained(
            n,
            "$defs",
            &d,
            &|i| all_of(format!("https://x.test/s#/$defs/d{}", i + 1)),
            &integer,
            json!({"$schema": "https://json-schema.org/draft/2019-09/schema", "$id": "https://x.test/s",
                   "$ref": "https://x.test/s#/$defs/d0", "unevaluatedProperties": false}),
        ),
        other => panic!("no form {other}"),
    }
}

#[rstest::rstest]
#[case::pointer("pointer")]
#[case::bare_pointer("bare pointer")]
#[case::root_id_absolute("root $id, absolute")]
#[case::root_id_relative("root $id, relative")]
#[case::root_urn_id("root urn $id")]
#[case::default_base("default base")]
#[case::slash("slash")]
#[case::dot_slash("dot slash")]
#[case::percent_encoded_slashes("percent-encoded slashes")]
#[case::percent_encoded_dollar("percent-encoded $")]
#[case::percent_non_utf8("percent non-UTF-8")]
#[case::draft_04_id_anchors("draft-04 id anchors")]
#[case::draft_04_embedded_ids("draft-04 embedded ids")]
#[case::draft_04_root_id("draft-04 root id")]
#[case::draft_07_id_anchors("draft-07 $id anchors")]
#[case::draft_07_decoy_anchor("draft-07 decoy $anchor")]
#[case::anchor_in_properties("$anchor in properties")]
#[case::id_uris_in_properties("$id URIs in properties")]
#[case::pointers_into_properties("pointers into properties")]
#[case::dynamic_ref_root_id("$dynamicRef, root $id")]
#[case::dynamic_ref_anchors("$dynamicRef anchors")]
#[case::draft_2019_09_root_id("2019-09 root $id")]
fn gat_002_every_way_to_reference_compiles_at_the_container_bound(#[case] name: &str) {
    // Finding 2 and R2: as many links of the form as fit in the bounds,
    // compiled and checked from a 2 MiB thread, return (an overflow aborts
    // this test); one link more is refused for the bound it passes. A form
    // with an `$id` or `id` string on every link is held by #340's count of
    // embedded ids (256) before R1's: the library compiles those in time
    // and memory quadratic in their number.
    let fitted = fit(&|n| form(name, n));
    let n = within_every_bound(&|n| form(name, n), fitted);
    let at = form(name, n);
    assert_eq!(check_bounds(&at), Ok(()), "{name}: {n} links");
    let checked = check(&at, &json!(1));
    assert!(
        !refused_for_a_bound(&checked),
        "{name}: {n} links within the bounds were refused for one: {checked:?}"
    );
    let over = check(&form(name, n + 1), &json!(1));
    assert!(
        refused_for_a_bound(&over),
        "{name}: {} links: {over:?}",
        n + 1
    );
}

/// The largest `n`, at most `fitted` (R1's fit), for which `build(n)` is
/// within every bound: R1's and #340's counts, each of which only grows
/// with `n`.
fn within_every_bound(build: &dyn Fn(usize) -> Value, fitted: usize) -> usize {
    let (mut low, mut high) = (0, fitted);
    while low < high {
        let mid = low + (high - low).div_ceil(2);
        if check_bounds(&build(mid)).is_ok() {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    low
}

/// Whether `result` refuses the schema for R1's bound or one of #340's
/// counts.
fn refused_for_a_bound(result: &Result<(), ArgumentsError>) -> bool {
    refused_for_the_bound(result)
        || matches!(result, Err(ArgumentsError::SchemaInvalid { reason })
            if reason.contains(&MAX_SCHEMA_IDS.to_string())
                && (reason.contains("embedded ids") || reason.contains("patterns")))
}

#[rstest::rstest]
#[case::once(1)]
#[case::five(5)]
#[case::thirty(30)]
#[case::fifty_five(55)]
fn gat_002_a_chain_nested_in_allof_compiles_at_the_container_bound(#[case] nest: usize) {
    // Finding 1: compile depth is the links times the nesting around each
    // `$ref`. At R1's bound, however the links are nested, the schema
    // compiles and validates from a 2 MiB thread (R2's stack: the deepest
    // schema within the bound, measured in a debug build, with room).
    let build = |targets: usize| {
        let mut defs = Map::new();
        for i in 0..targets {
            let mut entry = json!({"$ref": format!("#/$defs/a{}", i + 1)});
            for _ in 0..nest {
                entry = json!({"allOf": [entry]});
            }
            defs.insert(format!("a{i}"), entry);
        }
        defs.insert(format!("a{targets}"), json!({"type": "object"}));
        json!({"$defs": defs, "$ref": "#/$defs/a0", "unevaluatedProperties": false})
    };
    let targets = fit(&build);
    let at = build(targets);
    assert_eq!(
        check(&at, &json!({})),
        Ok(()),
        "{targets} targets x {nest} allOf"
    );
    let checked = check(&at, &json!({"x": 1}));
    assert!(
        matches!(checked, Err(ArgumentsError::Invalid { .. })),
        "{targets} targets x {nest} allOf: {checked:?}"
    );
}

#[test]
fn gat_002_recursive_schemas_real_servers_send_still_work() {
    let tree = json!({"type": "object", "properties": {"value": {"type": "string"},
        "children": {"type": "array", "items": {"$ref": "#"}}}, "additionalProperties": false});
    let defs_tree = json!({"type": "object", "properties": {"root": {"$ref": "#/$defs/node"}},
        "$defs": {"node": {"type": "object", "properties": {"name": {"type": "string"},
            "children": {"type": "array", "items": {"$ref": "#/$defs/node"}}}, "required": ["name"]}}});
    let filter = json!({"type": "object", "properties": {"filter": {"$ref": "#/definitions/filter"}},
    "definitions": {
        "filter": {"anyOf": [{"$ref": "#/definitions/and"}, {"$ref": "#/definitions/or"},
                             {"$ref": "#/definitions/leaf"}]},
        "and": {"type": "object", "properties": {"and": {"type": "array", "items": {"$ref": "#/definitions/filter"}}},
                "required": ["and"], "additionalProperties": false},
        "or": {"type": "object", "properties": {"or": {"type": "array", "items": {"$ref": "#/definitions/filter"}}},
               "required": ["or"], "additionalProperties": false},
        "leaf": {"type": "object", "properties": {"field": {"type": "string"}, "equals": {}},
                 "required": ["field"], "additionalProperties": false}
    }});
    for (what, schema, good, bad) in [
        (
            "$ref: # tree",
            tree,
            json!({"value": "a", "children": [{"value": "b", "children": []}]}),
            json!({"value": "a", "children": [{"value": 1}]}),
        ),
        (
            "$defs tree",
            defs_tree,
            json!({"root": {"name": "a", "children": [{"name": "b"}]}}),
            json!({"root": {"name": "a", "children": [{}]}}),
        ),
        (
            "filter tree",
            filter,
            json!({"filter": {"and": [{"field": "a"}, {"or": [{"field": "b"}]}]}}),
            json!({"filter": {"and": [{"nope": 1}]}}),
        ),
    ] {
        assert_eq!(check_bounds(&schema), Ok(()), "{what}");
        assert_eq!(check(&schema, &good), Ok(()), "{what}");
        assert!(
            matches!(check(&schema, &bad), Err(ArgumentsError::Invalid { .. })),
            "{what}"
        );
    }
}

#[test]
fn gat_002_every_fixture_schema_is_within_the_container_bound() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/schemas");
    let mut seen = 0;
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
                            assert_eq!(check_bounds(schema), Ok(()), "{}", path.display());
                        }
                    }
                    stack.extend(map.values());
                }
                Value::Array(items) => stack.extend(items),
                _ => {}
            }
        }
    }
    assert!(seen > 0, "no fixture schema");
}

// --- R3: the validation budget --------------------------------------------------------

/// A ring of `targets` definitions through `properties.c`, each hop inside
/// `pairs` double `not`s (finding 3's shape).
fn ring(targets: usize, pairs: usize) -> Value {
    let mut defs = Map::new();
    for i in 0..targets - 1 {
        let mut hop = json!({"$ref": format!("#/$defs/d{}", i + 1)});
        for _ in 0..pairs * 2 {
            hop = json!({"not": hop});
        }
        defs.insert(format!("d{i}"), hop);
    }
    defs.insert(
        format!("d{}", targets - 1),
        json!({"type": "object", "properties": {"c": {"$ref": "#/$defs/d0"}}}),
    );
    json!({"type": "object", "$defs": defs, "$ref": "#/$defs/d0"})
}

/// `{"c": {"c": ... {}}}`, `depth` deep by [`depth`].
fn nested(depth: usize) -> Value {
    let mut value = json!({});
    for _ in 1..depth {
        value = json!({"c": value});
    }
    value
}

/// For `schema`, the deepest value within the budget and the shallowest
/// over it, with a level of margin each way so either convention for a
/// value's depth (counting the innermost `{}` or not) gives the same side.
/// The schemas are near R1's bound, so the depths stay near what callgate
/// parses (128).
fn around_the_budget(schema: &Value) -> (Value, Value) {
    let count = u64::try_from(containers(schema)).expect("count");
    assert!(count <= MAX_SCHEMA_CONTAINERS as u64, "{count}");
    let deepest = usize::try_from(MAX_VALIDATION_COST / count).expect("depth");
    assert!(deepest >= 3, "{deepest}");
    let (within, over) = (nested(deepest - 1), nested(deepest + 2));
    assert_eq!(depth(&within), deepest - 1);
    (within, over)
}

#[test]
fn gat_002_a_schema_of_256_containers_validates_a_value_128_deep() {
    // R3's floor: the budget lets a schema of 256 containers take a value
    // 128 deep (callgate parses JSON at most 128 deep).
    const { assert!(MAX_VALIDATION_COST >= 256 * 128) };
    let schema = ring(252, 0);
    assert_eq!(containers(&schema), 256);
    let value = nested(128);
    assert_eq!(depth(&value), 128);
    assert_eq!(check(&schema, &value), Ok(()));
    assert_eq!(normalized(&schema, &value), Normalized::Value(value));
}

#[rstest::rstest]
#[case::plain_ring_at_the_bound(ring(4092, 0))]
#[case::ring_in_five_not_pairs(ring(372, 5))]
#[case::ring_in_thirty_one_not_pairs(ring(64, 31))]
fn gat_002_arguments_within_the_validation_budget_validate_and_over_it_are_refused(
    #[case] schema: Value,
) {
    // Finding 3 and R3 on the arguments path: at the budget the check runs
    // (on the schema thread, sized for it); over it, the call is refused
    // without validating, naming the depth and the count.
    let (within, over) = around_the_budget(&schema);
    assert_eq!(check(&schema, &within), Ok(()));
    match check(&schema, &over) {
        Err(ArgumentsError::TooDeep { depth, containers }) => {
            let cost = u64::try_from(depth * containers).expect("cost");
            assert!(cost > MAX_VALIDATION_COST, "{depth} x {containers}");
        }
        other => panic!("not refused as too deep: {other:?}"),
    }
}

#[rstest::rstest]
#[case::plain_ring_at_the_bound(ring(4092, 0))]
#[case::ring_in_five_not_pairs(ring(372, 5))]
#[case::ring_in_thirty_one_not_pairs(ring(64, 31))]
fn typ_003_a_result_over_the_validation_budget_is_not_vouched_for(#[case] schema: Value) {
    // Finding 3 and R3 on the result path, which needs nobody's help: the
    // server sends the output schema and the structured result. Within the
    // budget a valid result is vouched for; over it, it is not validated,
    // and the text stands, as for a result that fails its schema.
    let (within, over) = around_the_budget(&schema);
    assert_eq!(normalized(&schema, &within), Normalized::Value(within));
    assert_eq!(
        normalized(&schema, &over),
        Normalized::Value(json!("plain"))
    );
}

// --- R5: stubs ----------------------------------------------------------------------

fn tool(schema: Value) -> rmcp::model::Tool {
    serde_json::from_value(json!({"name": "t", "description": "d", "inputSchema": schema}))
        .expect("a tool")
}

#[test]
fn typ_001_a_stub_of_a_long_ref_chain_is_written_on_a_default_stack() {
    // Finding 4: the stub generator followed each `$ref` hop by recursion
    // without counting it. A 2,000-link chain is within R1's bound; its
    // stub is written from a 2 MiB thread.
    let mut defs = Map::new();
    for i in 0..2000 {
        defs.insert(
            format!("a{i}"),
            json!({"$ref": format!("#/$defs/a{}", i + 1)}),
        );
    }
    defs.insert("a2000".to_owned(), json!({"type": "string"}));
    let schema =
        json!({"type": "object", "properties": {"p": {"$ref": "#/$defs/a0"}}, "$defs": defs});
    assert_eq!(check_bounds(&schema), Ok(()));
    let tool = tool(schema);
    let stub = on_worker(move || python_tool_stub("svc", &tool)).expect("the stub in time");
    assert!(stub.contains("def t("), "{stub}");
}

#[test]
fn typ_001_a_tool_whose_schema_is_refused_gets_any_and_its_stub_says_why() {
    // R5: the stub of a tool whose schema R1 refuses types its arguments as
    // `Any` and says why; it lists none of the schema's properties.
    let schema = flat(MAX_SCHEMA_CONTAINERS);
    assert!(check_bounds(&schema).is_err());
    let tool = tool(schema);
    let stub = on_worker(move || python_tool_stub("svc", &tool)).expect("the stub in time");
    assert!(stub.contains("Any"), "{stub}");
    assert!(
        stub.contains(&MAX_SCHEMA_CONTAINERS.to_string()),
        "the stub says why: {stub}"
    );
    assert!(
        !stub.contains("p4000"),
        "a refused schema's properties became parameters"
    );
}

#[test]
fn gat_002_the_validation_budget_has_exact_edges() {
    // F3 of the re-review of #338: R3's arithmetic at its edges, on both
    // paths. Exactly the budget is checked; one container or one level over
    // is not. A scalar is depth 0 and `{}` depth 1; a wide value is no
    // deeper.
    assert_eq!(MAX_VALIDATION_COST, 65_536);
    for (count, deep, within) in [
        (4096, 16, true),
        (4096, 17, false),
        (512, 128, true),
        (513, 128, false),
        (514, 127, true),
        (256, 128, true),
        (4096, 1, true),
    ] {
        let schema = flat(count - 2);
        assert_eq!(containers(&schema), count);
        let value = nested(deep);
        assert_eq!(depth(&value), deep);
        let arguments = check(&schema, &value);
        let result = normalized(&schema, &value);
        if within {
            assert_eq!(arguments, Ok(()), "{count} x {deep}");
            assert_eq!(result, Normalized::Value(value), "{count} x {deep}");
        } else {
            assert!(
                matches!(arguments, Err(ArgumentsError::TooDeep { depth, containers })
                    if depth == deep && containers == count),
                "{count} x {deep}: {arguments:?}"
            );
            assert_eq!(
                result,
                Normalized::Value(json!("plain")),
                "{count} x {deep}"
            );
        }
    }
    let schema = flat(4094);
    for value in [json!(1), json!("s"), json!(null), json!([]), json!({})] {
        let checked = check(&schema, &value);
        assert!(
            !matches!(checked, Err(ArgumentsError::TooDeep { .. })),
            "{value}: {checked:?}"
        );
    }
    let wide = Value::Object((0..10_000).map(|i| (format!("k{i}"), json!({}))).collect());
    assert_eq!(depth(&wide), 2);
    let checked = check(&schema, &wide);
    assert!(
        !matches!(checked, Err(ArgumentsError::TooDeep { .. })),
        "{checked:?}"
    );
}
