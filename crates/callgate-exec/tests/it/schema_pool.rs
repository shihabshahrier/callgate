//! The schema workers' pool (#347, ADR-019): every compile and check of a
//! server's schema in a confined child, failing closed past its limits.

use callgate_exec::{Sandbox, SchemaPool};
use callgate_proto::schema::{CheckPath, SchemaOutcome};
use serde_json::{Map, Value, json};

use crate::support::schema_worker_path;

fn pool(workers: usize) -> SchemaPool {
    SchemaPool::new(Sandbox::new(schema_worker_path()), workers)
}

/// A distinct hash per schema, as the host keys them.
fn hash(n: u32) -> String {
    format!("{n:064x}")
}

/// The doubling shape of #347 (criterion 2): 40 levels, each `allOf` of
/// the next twice, the last a string, so `{}` fails at every leaf and
/// finding the first problem visits 2^40 of them.
fn doubling(levels: usize) -> Value {
    let mut defs = Map::new();
    for i in 0..levels {
        let next = json!({"$ref": format!("#/$defs/n{}", i + 1)});
        defs.insert(format!("n{i}"), json!({"allOf": [next.clone(), next]}));
    }
    defs.insert(format!("n{levels}"), json!({"type": "string"}));
    json!({"$defs": defs, "$ref": "#/$defs/n0"})
}

#[tokio::test]
async fn gat_002_a_check_compiles_in_the_child_first_and_then_answers() {
    let pool = pool(1);
    pool.start().await.expect("a schema worker starts");
    let schema =
        json!({"type": "object", "properties": {"n": {"type": "integer"}}, "required": ["n"]})
            .to_string();
    assert_eq!(
        pool.check(&hash(1), &schema, false, r#"{"n":1}"#, CheckPath::Arguments)
            .await,
        SchemaOutcome::Valid
    );
    let SchemaOutcome::Invalid(Some(problem)) = pool
        .check(
            &hash(1),
            &schema,
            false,
            r#"{"n":"x"}"#,
            CheckPath::Arguments,
        )
        .await
    else {
        panic!("not invalid with a problem");
    };
    assert_eq!(problem.pointer, "/n");
    assert_eq!(
        pool.check(&hash(1), &schema, false, r#"{"n":"x"}"#, CheckPath::Result)
            .await,
        SchemaOutcome::Invalid(None)
    );
}

#[tokio::test]
async fn gat_002_a_schema_that_does_not_compile_is_refused_with_its_reason() {
    let pool = pool(1);
    let verdict = pool
        .check(
            &hash(2),
            r#"{"type":"not-a-type"}"#,
            false,
            "{}",
            CheckPath::Arguments,
        )
        .await;
    assert!(matches!(verdict, SchemaOutcome::Refused(_)), "{verdict:?}");
    // The worker is unharmed and answers the next request.
    assert_eq!(
        pool.check(
            &hash(3),
            r#"{"type":"object"}"#,
            false,
            "{}",
            CheckPath::Arguments
        )
        .await,
        SchemaOutcome::Valid
    );
}

#[tokio::test]
async fn gat_002_a_check_that_grows_fails_closed_on_a_limit_and_the_next_one_works() {
    let pool = pool(1);
    let schema = doubling(40).to_string();
    let verdict = pool
        .check(&hash(4), &schema, false, "{}", CheckPath::Arguments)
        .await;
    let SchemaOutcome::CheckFailed(failure) = verdict else {
        panic!("not failed closed: {verdict:?}");
    };
    assert!(failure.limit, "{failure:?}");
    assert!(
        ["1 s of CPU time", "10 s", "512 MiB"].contains(&failure.what.as_str()),
        "{failure:?}"
    );
    // A fresh worker answers the next request.
    assert_eq!(
        pool.check(
            &hash(5),
            r#"{"type":"object"}"#,
            false,
            "{}",
            CheckPath::Arguments
        )
        .await,
        SchemaOutcome::Valid
    );
}

/// The ruling on #347 (criterion 10): the pool's idle workers are last in,
/// first out, so checks in a row of one schema go to the worker that has
/// compiled it, and it is compiled once. Two workers are idle first (two
/// checks at once of other schemas), so a pool that took the oldest would
/// compile it on both.
#[tokio::test]
async fn gat_002_checks_in_a_row_of_one_schema_compile_it_once() {
    let pool = pool(2);
    let (x, y) = (hash(20), hash(21));
    let (a, b) = tokio::join!(
        pool.check(
            &x,
            r#"{"type":"object"}"#,
            false,
            "{}",
            CheckPath::Arguments
        ),
        pool.check(&y, r#"{"type":"array"}"#, false, "[]", CheckPath::Arguments),
    );
    assert_eq!((a, b), (SchemaOutcome::Valid, SchemaOutcome::Valid));
    let before = pool.compiles();
    let schema = json!({"type": "object", "required": ["n"]}).to_string();
    for _ in 0..3 {
        assert_eq!(
            pool.check(
                &hash(22),
                &schema,
                false,
                r#"{"n":1}"#,
                CheckPath::Arguments
            )
            .await,
            SchemaOutcome::Valid
        );
    }
    assert_eq!(
        pool.compiles() - before,
        1,
        "compiled on more than one worker"
    );
}

/// F1 of the review of #372: one schema as one tool's input schema and
/// another's output schema, through one pool, in both orders. The input
/// check never asserts `format`; the output check does where its draft
/// does (draft-07). Neither verdict depends on which came first.
#[tokio::test]
async fn gat_002_a_schema_used_for_arguments_and_results_keeps_both_verdicts() {
    let schema = json!({"$schema": "http://json-schema.org/draft-07/schema#",
        "type": "object", "properties": {"when": {"type": "string", "format": "date"}}})
    .to_string();
    let value = r#"{"when":"soon"}"#;
    for arguments_first in [true, false] {
        let pool = pool(1);
        let key = hash(30);
        let arguments = || pool.check(&key, &schema, false, value, CheckPath::Arguments);
        let result = || pool.check(&key, &schema, true, value, CheckPath::Result);
        let (as_arguments, as_result) = if arguments_first {
            let a = arguments().await;
            (a, result().await)
        } else {
            let r = result().await;
            (arguments().await, r)
        };
        assert_eq!(
            as_arguments,
            SchemaOutcome::Valid,
            "arguments first: {arguments_first}"
        );
        assert_eq!(
            as_result,
            SchemaOutcome::Invalid(None),
            "arguments first: {arguments_first}"
        );
    }
}

/// A doubling shape whose every failing leaf is reported at a long path:
/// `levels` levels, each `allOf` of the next twice under a property named
/// by `key_bytes` bytes, against a value that many levels deep. Finding
/// the first problem collects 2^`levels` errors of `levels` × `key_bytes`
/// bytes each, so it holds 512 MiB in well under a second of CPU time.
fn long_paths(levels: usize, key_bytes: usize) -> (String, String) {
    let key = "k".repeat(key_bytes);
    let mut defs = Map::new();
    for i in 0..levels {
        let step = json!({"properties": {&key: {"$ref": format!("#/$defs/n{}", i + 1)}}});
        defs.insert(format!("n{i}"), json!({"allOf": [step.clone(), step]}));
    }
    defs.insert(format!("n{levels}"), json!({"type": "string"}));
    let mut value = json!(0);
    for _ in 0..levels {
        value = json!({&key: value});
    }
    (
        json!({"$defs": defs, "$ref": "#/$defs/n0"}).to_string(),
        value.to_string(),
    )
}

/// F2 of the review of #372: a check that grows fails closed on the
/// memory limit, which the worker counts itself on every platform, and
/// the pool names it by the worker's exit status. The next request gets a
/// fresh worker.
#[tokio::test]
async fn gat_002_a_check_that_holds_more_than_512_mib_fails_closed_on_memory() {
    let pool = pool(1);
    let (schema, value) = long_paths(24, 16_000);
    let verdict = pool
        .check(&hash(40), &schema, false, &value, CheckPath::Arguments)
        .await;
    let SchemaOutcome::CheckFailed(failure) = verdict else {
        panic!("not failed closed: {verdict:?}");
    };
    assert!(failure.limit, "{failure:?}");
    assert_eq!(failure.what, "512 MiB");
    assert_eq!(
        pool.check(
            &hash(41),
            r#"{"type":"object"}"#,
            false,
            "{}",
            CheckPath::Arguments
        )
        .await,
        SchemaOutcome::Valid
    );
}
