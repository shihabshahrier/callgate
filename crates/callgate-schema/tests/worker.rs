//! The schema worker's binary, as the host runs it: an empty environment,
//! stdin and stdout piped (ADR-019).

use std::io::Write;
use std::process::{Command, Stdio};

use callgate_proto::schema::{CheckPath, SchemaAnswer, SchemaRequest, decode_schema_answer};
use serde_json::{Map, Value, json};

const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Sends `requests` to a fresh worker, closes its input, and reads every
/// answer it sent before it exited, with its exit status.
fn exchange(requests: &[SchemaRequest]) -> (Vec<SchemaAnswer>, Option<i32>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_callgate-schema-worker"))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the worker starts");
    let mut input = child.stdin.take().expect("stdin");
    for request in requests {
        input
            .write_all(&request.encode().expect("encodes"))
            .expect("sent");
    }
    drop(input);
    let output = child.wait_with_output().expect("it exits");
    let mut rest = output.stdout.as_slice();
    let mut answers = Vec::new();
    while let Some((answer, used)) = decode_schema_answer(rest).expect("an answer") {
        answers.push(answer);
        rest = &rest[used..];
    }
    (answers, output.status.code())
}

/// A chain of `$ref`s at the host's bound of 4,096 containers, each hop
/// inside `levels` `allOf`: compiling it at 30 levels needs about 21.6 MiB
/// of stack in a debug build (R2 of the review of #338), more than a main
/// thread's default 8 MiB.
fn chain_at_the_bound(levels: usize) -> Value {
    let per = 2 * levels + 1;
    let n = (4096 - 3) / per;
    let mut defs = Map::new();
    for i in 0..n {
        let mut def = if i + 1 == n {
            json!({"type": "object"})
        } else {
            json!({"$ref": format!("#/$defs/a{}", i + 1)})
        };
        for _ in 0..levels {
            def = json!({"allOf": [def]});
        }
        defs.insert(format!("a{i}"), def);
    }
    json!({"$defs": defs, "$ref": "#/$defs/a0", "unevaluatedProperties": false})
}

#[test]
fn gat_002_the_worker_compiles_and_checks_with_an_empty_environment() {
    let (answers, code) = exchange(&[
        SchemaRequest::Compile {
            id: 1,
            hash: HASH.into(),
            schema: json!({"type": "object", "required": ["a"]}).to_string(),
            formats: false,
        },
        SchemaRequest::Check {
            id: 2,
            hash: HASH.into(),
            formats: false,
            value: "{}".into(),
            path: CheckPath::Arguments,
        },
        SchemaRequest::Check {
            id: 3,
            hash: HASH.into(),
            formats: false,
            value: r#"{"a":1}"#.into(),
            path: CheckPath::Result,
        },
    ]);
    assert_eq!(code, Some(0));
    assert_eq!(answers.len(), 4, "{answers:?}");
    assert!(matches!(answers[0], SchemaAnswer::Ready { .. }));
    assert_eq!(
        answers[1],
        SchemaAnswer::Compiled {
            id: 1,
            spent: false
        }
    );
    assert!(
        matches!(&answers[2], SchemaAnswer::Invalid { id: 2, problem: Some(p) } if p.pointer.is_empty())
    );
    assert_eq!(answers[3], SchemaAnswer::Valid { id: 3 });
}

#[test]
fn gat_002_the_worker_runs_on_a_deep_stack() {
    let (answers, code) = exchange(&[
        SchemaRequest::Compile {
            id: 1,
            hash: HASH.into(),
            schema: chain_at_the_bound(30).to_string(),
            formats: false,
        },
        SchemaRequest::Check {
            id: 2,
            hash: HASH.into(),
            formats: false,
            value: r#"{"x":1}"#.into(),
            path: CheckPath::Arguments,
        },
    ]);
    assert_eq!(code, Some(0), "{answers:?}");
    assert_eq!(
        answers.get(1),
        Some(&SchemaAnswer::Compiled {
            id: 1,
            spent: false
        })
    );
    assert!(
        matches!(answers.get(2), Some(SchemaAnswer::Invalid { id: 2, .. })),
        "{answers:?}"
    );
}
