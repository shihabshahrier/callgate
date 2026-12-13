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

/// A schema whose `enum` of 100,000 short strings is two containers and
/// about 10 MiB compiled.
fn large_enum(n: usize) -> (String, String) {
    let items: Vec<String> = (0..100_000).map(|i| format!("s{n}-{i:06}")).collect();
    (
        json!({"enum": items}).to_string(),
        json!(format!("s{n}-000001")).to_string(),
    )
}

/// F3 of the review of #372: one server's tools fill a worker with large
/// schemas (64 of about 10 MiB each, more than its 512 MiB together), then
/// another server's first call compiles its schema in that worker: it
/// works, and so did every call before it. The cache starts again past
/// 256 MiB, and a compile that passes a limit is tried in a fresh worker
/// before the schema is refused.
#[tokio::test]
async fn gat_002_a_worker_full_of_one_servers_schemas_still_compiles_anothers() {
    let pool = pool(1);
    for n in 0..64 {
        let (schema, value) = large_enum(n);
        let key = hash(1000 + u32::try_from(n).expect("small"));
        assert_eq!(
            pool.check(&key, &schema, false, &value, CheckPath::Arguments)
                .await,
            SchemaOutcome::Valid,
            "server A's tool {n}"
        );
    }
    assert_eq!(
        pool.check(
            &hash(2000),
            r#"{"type":"object"}"#,
            false,
            "{}",
            CheckPath::Arguments
        )
        .await,
        SchemaOutcome::Valid,
        "server B's first call"
    );
}

/// F3 (b): a compile that passes a limit is sent once more, to a fresh
/// worker, and only a second limit fails it, which the host then keeps
/// refused. Nested relative `$id`s of 1,000 bytes, 2,000 deep, make the
/// resolved base URIs grow quadratically as it compiles.
#[tokio::test]
async fn gat_002_a_compile_that_passes_a_limit_is_tried_once_more_in_a_fresh_worker() {
    let pool = pool(1);
    // As text: a `Value` 2,000 deep would overflow this thread's stack.
    let id = format!(r#"{{"$id":"{}/","properties":{{"a":"#, "a".repeat(1000));
    let schema = format!(
        r#"{{"$id":"http://example.test/","properties":{{"a":{}{{"type":"string"}}{}}}}}"#,
        id.repeat(2000),
        "}}".repeat(2000)
    );
    let before = pool.compiles();
    let verdict = pool
        .check(&hash(50), &schema, false, "{}", CheckPath::Arguments)
        .await;
    let SchemaOutcome::CompileFailed(failure) = verdict else {
        panic!("not failed closed: {verdict:?}");
    };
    assert!(failure.limit, "{failure:?}");
    assert_eq!(pool.compiles() - before, 2, "not tried in a fresh worker");
}

/// F4 of the review of #372: a value past the frame's 8 MiB is refused
/// before it is sent, naming its size, and the worker is kept: the next
/// check of the same schema needs no compile.
#[tokio::test]
async fn gat_002_a_request_past_the_frame_fails_closed_and_keeps_the_worker() {
    let pool = pool(1);
    let key = hash(60);
    let schema = r#"{"type":"string"}"#;
    assert_eq!(
        pool.check(&key, schema, false, r#""small""#, CheckPath::Arguments)
            .await,
        SchemaOutcome::Valid
    );
    let compiled = pool.compiles();
    let huge = format!("\"{}\"", "x".repeat(9 * 1024 * 1024));
    let verdict = pool
        .check(&key, schema, false, &huge, CheckPath::Arguments)
        .await;
    let SchemaOutcome::CheckFailed(failure) = verdict else {
        panic!("not failed closed: {verdict:?}");
    };
    assert!(
        failure.what.contains("bytes") && failure.what.contains("8 MiB"),
        "{failure:?}"
    );
    assert_eq!(
        pool.check(&key, schema, false, r#""small""#, CheckPath::Arguments)
            .await,
        SchemaOutcome::Valid
    );
    assert_eq!(pool.compiles(), compiled, "the worker was replaced");
}

/// The pids of this test process's schema workers, from `/proc` (Linux).
#[cfg(target_os = "linux")]
fn schema_children() -> Vec<String> {
    let mut pids = Vec::new();
    for task in std::fs::read_dir("/proc/self/task").expect("tasks") {
        let children = task.expect("task").path().join("children");
        let Ok(text) = std::fs::read_to_string(children) else {
            continue;
        };
        for pid in text.split_whitespace() {
            let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
            if comm.starts_with("callgate-schem") {
                pids.push(pid.to_owned());
            }
        }
    }
    pids
}

/// Sends `signal` to each of `pids` with `kill`.
#[cfg(target_os = "linux")]
fn signal(pids: &[String], signal: &str) {
    for pid in pids {
        let done = std::process::Command::new("kill")
            .args([signal, pid])
            .status()
            .expect("kill");
        assert!(done.success(), "kill {signal} {pid}");
    }
}

/// F5 of the review of #372: an idle worker killed from outside is
/// replaced at checkout, and the next check works.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn gat_002_an_idle_worker_killed_from_outside_is_replaced() {
    let pool = pool(1);
    let schema = r#"{"type":"object"}"#;
    assert_eq!(
        pool.check(&hash(70), schema, false, "{}", CheckPath::Arguments)
            .await,
        SchemaOutcome::Valid
    );
    let workers = schema_children();
    assert_eq!(workers.len(), 1, "{workers:?}");
    signal(&workers, "-KILL");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(
        pool.check(&hash(70), schema, false, "{}", CheckPath::Arguments)
            .await,
        SchemaOutcome::Valid
    );
}

/// F6: a send has the request's wall time. A stopped worker reads nothing,
/// so a value past the pipe's buffer blocks its send: it fails closed after
/// the check's 10 s, and never hangs.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn gat_002_a_send_to_a_worker_that_reads_nothing_ends_at_its_wall_time() {
    let pool = pool(1);
    let schema = r#"{"type":"string"}"#;
    assert_eq!(
        pool.check(&hash(71), schema, false, r#""a""#, CheckPath::Arguments)
            .await,
        SchemaOutcome::Valid
    );
    signal(&schema_children(), "-STOP");
    let large = format!("\"{}\"", "x".repeat(1024 * 1024));
    let verdict = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        pool.check(&hash(71), schema, false, &large, CheckPath::Arguments),
    )
    .await
    .expect("the send was not bounded");
    let SchemaOutcome::CheckFailed(failure) = verdict else {
        panic!("not failed closed: {verdict:?}");
    };
    assert!(failure.what.contains("10 s"), "{failure:?}");
}

/// F7: one server's checks hold at most `workers - 1` of a pool's workers.
/// With two, server A's two checks that run to their limit take one
/// worker, one after the other, and server B's check takes the other:
/// it answers while neither of A's has.
#[tokio::test]
async fn gat_002_one_server_cannot_hold_every_worker() {
    let pool = std::sync::Arc::new(pool(2));
    let slow = doubling(40).to_string();
    let run_a = |n: u32| {
        let pool = pool.clone();
        let slow = slow.clone();
        tokio::spawn(async move {
            pool.check_for("a", &hash(n), &slow, false, "{}", CheckPath::Arguments)
                .await
        })
    };
    let (a1, a2) = (run_a(80), run_a(81));
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let b = pool
        .check_for(
            "b",
            &hash(82),
            r#"{"type":"object"}"#,
            false,
            "{}",
            CheckPath::Arguments,
        )
        .await;
    let (a1_done, a2_done) = (a1.is_finished(), a2.is_finished());
    assert_eq!(b, SchemaOutcome::Valid);
    assert!(!a1_done && !a2_done, "B waited for one of A's checks");
    for a in [a1, a2] {
        assert!(matches!(
            a.await.expect("task"),
            SchemaOutcome::CheckFailed(_)
        ));
    }
}

/// Point 13 of #347 (from #340, the architect's note of 9 December): a slow
/// compile delays only the calls that need its schema. Two workers both
/// hold a compiled schema; a compile that runs to its limit (nested
/// relative `$id`s, as in F3's test) takes one of them, and a check of the
/// compiled schema answers from the other within 200 ms, compiling
/// nothing.
#[tokio::test]
async fn gat_002_a_slow_compile_delays_only_the_calls_that_need_its_schema() {
    use std::time::{Duration, Instant};

    let pool = std::sync::Arc::new(pool(2));
    let fast = r#"{"type":"object"}"#;
    let held = hash(90);
    let (b, c) = tokio::join!(
        pool.check_for("b", &held, fast, false, "{}", CheckPath::Arguments),
        pool.check_for("c", &held, fast, false, "{}", CheckPath::Arguments),
    );
    assert_eq!((b, c), (SchemaOutcome::Valid, SchemaOutcome::Valid));
    assert_eq!(pool.compiles(), 2, "not both workers hold it");
    let id = format!(r#"{{"$id":"{}/","properties":{{"a":"#, "a".repeat(1000));
    let slow = format!(
        r#"{{"$id":"http://example.test/","properties":{{"a":{}{{"type":"string"}}{}}}}}"#,
        id.repeat(2000),
        "}}".repeat(2000)
    );
    let before = pool.compiles();
    let compiling = {
        let pool = pool.clone();
        tokio::spawn(async move {
            pool.check_for("a", &hash(91), &slow, false, "{}", CheckPath::Arguments)
                .await
        })
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while pool.compiles() == before {
        assert!(Instant::now() < deadline, "the slow compile was not sent");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let started = Instant::now();
    let answered = pool
        .check_for("b", &held, fast, false, "{}", CheckPath::Arguments)
        .await;
    let took = started.elapsed();
    let slow_done = compiling.is_finished();
    compiling.abort();
    assert_eq!(answered, SchemaOutcome::Valid);
    assert!(!slow_done, "the slow compile ended first");
    assert!(took < Duration::from_millis(200), "waited {took:?}");
    assert_eq!(
        pool.compiles(),
        before + 1,
        "the compiled schema compiled again"
    );
}
