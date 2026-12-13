//! #347, criterion 9: real schemas still work. Every fixture schema
//! (TYP-001's real-world tool definitions) and the recursive schemas real
//! servers send compile and check in the schema worker exactly as in
//! process: the same verdict, and the same first problem, pointer and
//! text. Each schema meets values that pass and values that fail in
//! several ways.

use std::io::Write;
use std::process::{Command, Stdio};

use callgate_proto::schema::{
    CheckPath, SchemaAnswer, SchemaOutcome, SchemaRequest, decode_schema_answer,
};
use serde_json::{Map, Value, json};

/// Every input and output schema of the fixtures, by name.
fn fixture_schemas() -> Vec<(String, Value)> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../callgate-catalog/tests/fixtures/schemas");
    let mut schemas = Vec::new();
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("the fixtures")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    for file in files {
        let tools: Vec<Value> =
            serde_json::from_str(&std::fs::read_to_string(&file).expect("read")).expect("json");
        for tool in tools {
            let name = tool["name"].as_str().unwrap_or("?").to_owned();
            for key in ["inputSchema", "outputSchema"] {
                if tool[key].is_object() {
                    schemas.push((
                        format!("{}:{name}:{key}", file.display()),
                        tool[key].clone(),
                    ));
                }
            }
        }
    }
    schemas
}

/// The recursive schemas of `gat_002_recursive_schemas_real_servers_send_still_work`.
fn recursive_schemas() -> Vec<(String, Value)> {
    vec![
        (
            "$ref: # tree".into(),
            json!({"type": "object", "properties": {"value": {"type": "string"},
                "children": {"type": "array", "items": {"$ref": "#"}}},
                "additionalProperties": false}),
        ),
        (
            "$defs tree".into(),
            json!({"type": "object", "properties": {"root": {"$ref": "#/$defs/node"}},
                "$defs": {"node": {"type": "object", "properties": {"name": {"type": "string"},
                "children": {"type": "array", "items": {"$ref": "#/$defs/node"}}},
                "required": ["name"]}}}),
        ),
        (
            "filter".into(),
            json!({"type": "object", "properties": {"filter": {"$ref": "#/definitions/filter"}},
            "definitions": {
                "filter": {"anyOf": [{"$ref": "#/definitions/and"}, {"$ref": "#/definitions/or"},
                                     {"$ref": "#/definitions/leaf"}]},
                "and": {"type": "object", "properties": {"and": {"type": "array",
                        "items": {"$ref": "#/definitions/filter"}}}, "required": ["and"],
                        "additionalProperties": false},
                "or": {"type": "object", "properties": {"or": {"type": "array",
                       "items": {"$ref": "#/definitions/filter"}}}, "required": ["or"],
                       "additionalProperties": false},
                "leaf": {"type": "object", "properties": {"field": {"type": "string"},
                         "equals": {}}, "required": ["field"], "additionalProperties": false}
            }}),
        ),
    ]
}

/// Values for `schema`: empty, an unknown key, and each property given
/// each of a few kinds, so each check passes or fails in several ways.
fn values(schema: &Value) -> Vec<Value> {
    let mut values = vec![
        json!({}),
        json!({"__unknown__": 1}),
        json!([]),
        json!("text"),
    ];
    if let Some(properties) = schema["properties"].as_object() {
        for kind in [
            json!(true),
            json!(1),
            json!("x"),
            json!([1]),
            json!({"a": null}),
        ] {
            let all: Map<String, Value> = properties
                .keys()
                .map(|key| (key.clone(), kind.clone()))
                .collect();
            values.push(Value::Object(all));
        }
    }
    values
}

/// What the worker binary answers each check, as one session: every
/// schema compiled once, then each value checked on both paths.
fn through_the_worker(cases: &[(String, Value, Value, CheckPath)]) -> Vec<SchemaOutcome> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_callgate-schema-worker"))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the worker starts");
    // Written from a thread while this one reads: the worker answers as it
    // goes, and a full pipe would stop both sides.
    let mut input = child.stdin.take().expect("stdin");
    let mut requests = Vec::new();
    for (n, (_, schema, value, path)) in cases.iter().enumerate() {
        let hash = format!("{n:064x}");
        let id = 2 * n as u64;
        requests.push(SchemaRequest::Compile {
            id: id + 1,
            hash: hash.clone(),
            schema: schema.to_string(),
            formats: *path == CheckPath::Result,
        });
        requests.push(SchemaRequest::Check {
            id: id + 2,
            hash,
            formats: *path == CheckPath::Result,
            value: value.to_string(),
            path: *path,
        });
    }
    let writer = std::thread::spawn(move || {
        for request in requests {
            input
                .write_all(&request.encode().expect("encodes"))
                .expect("sent");
        }
    });
    let output = child.wait_with_output().expect("it exits");
    writer.join().expect("the writer");
    assert!(output.status.success(), "{:?}", output.status);
    let mut rest = output.stdout.as_slice();
    let mut answers = Vec::new();
    while let Some((answer, used)) = decode_schema_answer(rest).expect("an answer") {
        answers.push(answer);
        rest = &rest[used..];
    }
    // `ready`, then a compile's answer and a check's for each case.
    assert!(matches!(answers.first(), Some(SchemaAnswer::Ready { .. })));
    answers[1..]
        .chunks(2)
        .map(|pair| match pair {
            [SchemaAnswer::Refused { reason, .. }, _] => SchemaOutcome::Refused(reason.clone()),
            [SchemaAnswer::Compiled { .. }, SchemaAnswer::Valid { .. }] => SchemaOutcome::Valid,
            [
                SchemaAnswer::Compiled { .. },
                SchemaAnswer::Invalid { problem, .. },
            ] => SchemaOutcome::Invalid(problem.clone()),
            other => panic!("unexpected answers: {other:?}"),
        })
        .collect()
}

#[test]
fn gat_002_real_schemas_check_in_the_worker_as_in_process() {
    let mut cases = Vec::new();
    for (name, schema) in fixture_schemas().into_iter().chain(recursive_schemas()) {
        for value in values(&schema) {
            for path in [CheckPath::Arguments, CheckPath::Result] {
                cases.push((name.clone(), schema.clone(), value.clone(), path));
            }
        }
    }
    assert!(cases.len() > 500, "only {} cases", cases.len());
    let worker = through_the_worker(&cases);
    assert_eq!(worker.len(), cases.len());
    let mut invalid = 0;
    for ((name, schema, value, path), from_worker) in cases.iter().zip(&worker) {
        let here = callgate_schema::InProcess::new().outcome(
            "0000000000000000000000000000000000000000000000000000000000000000",
            &schema.to_string(),
            *path == CheckPath::Result,
            &value.to_string(),
            *path,
        );
        assert_eq!(from_worker, &here, "{name} {path:?} {value}");
        if matches!(here, SchemaOutcome::Invalid(_)) {
            invalid += 1;
        }
    }
    // The values reach both verdicts, so the first-error text is compared.
    assert!(invalid > 100, "only {invalid} invalid");
}
