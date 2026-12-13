//! The schema workers' pool (#347, ADR-019): every compile and check of a
//! server's schema in a confined child, failing closed past its limits.

use callgate_exec::{Sandbox, SchemaFailure, SchemaPool, SchemaVerdict};
use callgate_proto::schema::CheckPath;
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
        SchemaVerdict::Valid
    );
    let SchemaVerdict::Invalid(Some(problem)) = pool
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
        SchemaVerdict::Invalid(None)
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
    assert!(matches!(verdict, SchemaVerdict::Refused(_)), "{verdict:?}");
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
        SchemaVerdict::Valid
    );
}

#[tokio::test]
async fn gat_002_a_check_that_grows_fails_closed_on_a_limit_and_the_next_one_works() {
    let pool = pool(1);
    let schema = doubling(40).to_string();
    let verdict = pool
        .check(&hash(4), &schema, false, "{}", CheckPath::Arguments)
        .await;
    let SchemaVerdict::CheckFailed(failure) = verdict else {
        panic!("not failed closed: {verdict:?}");
    };
    assert!(failure.is_limit(), "{failure:?}");
    assert!(
        matches!(
            failure,
            SchemaFailure::CpuTime(_) | SchemaFailure::WallTime(_) | SchemaFailure::Memory
        ),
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
        SchemaVerdict::Valid
    );
}
