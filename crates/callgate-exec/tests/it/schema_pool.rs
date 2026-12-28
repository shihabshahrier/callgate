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

/// A doubling shape whose every failing leaf holds its own copy of one long
/// name: `levels` levels, each `allOf` of the next twice, the last
/// `required` of one property named by `name_bytes` bytes. Against `{}`,
/// finding the first problem collects 2^`levels` errors, and each error
/// owns a copy of the missing property's name (jsonschema 0.65's
/// `required`). So the check holds memory in large steps, one name at a
/// time, and not in many small ones (#607): at 8 levels and 4,000,000 bytes
/// it passes 512 MiB at about the 129th error.
///
/// Measured on #607 in a debug build: about 0.25 s of CPU time to reach
/// 512 MiB, most of it the kernel's, faulting in the pages the copies
/// write; the shape it replaces took 1.15 s to 1.2 s on the same machine,
/// against a bound of 1 s. Measured again at a jsonschema bump.
fn held_names(levels: usize, name_bytes: usize) -> (String, String) {
    let mut defs = Map::new();
    for i in 0..levels {
        let next = json!({"$ref": format!("#/$defs/n{}", i + 1)});
        defs.insert(format!("n{i}"), json!({"allOf": [next.clone(), next]}));
    }
    defs.insert(
        format!("n{levels}"),
        json!({"required": ["k".repeat(name_bytes)]}),
    );
    (
        json!({"$defs": defs, "$ref": "#/$defs/n0"}).to_string(),
        "{}".to_owned(),
    )
}

/// F2 of the review of #372: a check that grows fails closed on the
/// memory limit, which the worker counts itself on every platform, and
/// the pool names it by the worker's exit status. The next request gets a
/// fresh worker. The check reaches 512 MiB in a fraction of its 1 s of CPU
/// time ([`held_names`]), so its answer does not depend on how fast the
/// machine is (#607): only the memory bound ends it.
#[tokio::test]
async fn gat_002_a_check_that_holds_more_than_512_mib_fails_closed_on_memory() {
    let pool = pool(1);
    let (schema, value) = held_names(8, 4_000_000);
    let verdict = pool
        .check(&hash(40), &schema, false, &value, CheckPath::Arguments)
        .await;
    let SchemaOutcome::CheckFailed(failure) = verdict else {
        // A problem's message quotes the 4 MB name: only its start.
        let shown: String = format!("{verdict:?}").chars().take(300).collect();
        panic!("not failed closed: {shown}");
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

// --- the tester's tests for criteria 4 and 6 of #347 (Linux) ---------------------------------

/// The first `python3` on this test's `PATH`, which the fake child of
/// criterion 6 is written for.
#[cfg(target_os = "linux")]
fn python3() -> std::path::PathBuf {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .map(|dir| dir.join("python3"))
        .find(|p| p.is_file())
        .expect("python3 on PATH, for the fake schema worker")
}

/// Writes an executable `name` holding `text` in `dir`, and returns its path.
#[cfg(target_os = "linux")]
fn executable(dir: &std::path::Path, name: &str, text: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir.join(name);
    std::fs::write(&path, text).expect("write the program");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

/// A schema worker that answers its first request or two wrongly, as
/// `mode` says, then waits until it is killed or its stdin closes. Only
/// the first one started does: it writes its pid into `marker`, and every
/// later one finds the marker and execs the real worker in its place.
#[cfg(target_os = "linux")]
fn wrong_child(dir: &std::path::Path, mode: &str) -> std::path::PathBuf {
    let text = format!(
        r#"#!{python}
import json, os, struct, sys
REAL, MARKER, MODE, VERSION, PROTOCOL = {real:?}, {marker:?}, {mode:?}, {version:?}, {protocol}
try:
    fd = os.open(MARKER, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
except FileExistsError:
    os.execv(REAL, [REAL])
os.write(fd, str(os.getpid()).encode())
os.close(fd)
out, inp = sys.stdout.buffer, sys.stdin.buffer
def send(body, length=None):
    out.write(struct.pack(">I", len(body) if length is None else length) + body)
    out.flush()
def answer(**fields):
    send(json.dumps(fields).encode())
def read():
    head = inp.read(4)
    if len(head) < 4:
        sys.exit(0)
    return json.loads(inp.read(struct.unpack(">I", head)[0]))
answer(type="ready", protocol=PROTOCOL, version=VERSION)
request = read()
if MODE == "check_for_another_id":
    answer(type="valid", id=request["id"] + 1)
elif MODE == "compile_for_another_id":
    answer(type="unknown", id=request["id"], hash=request["hash"])
    request = read()
    answer(type="compiled", id=request["id"] + 1, spent=False)
elif MODE == "another_kind":
    answer(type="compiled", id=request["id"], spent=False)
elif MODE == "over_the_bound":
    out.write(struct.pack(">I", 64 * 1024 + 1))
    out.flush()
elif MODE == "cut_json":
    send(b'{{"type":"valid","id":')
elif MODE == "cut_frame":
    send(b'{{"type":"val', 100)
    sys.exit(0)
inp.read()
"#,
        python = python3().display(),
        real = schema_worker_path().display().to_string(),
        marker = dir.join("first").display().to_string(),
        mode = mode,
        version = callgate_exec::SCHEMA_WORKER_VERSION,
        protocol = callgate_proto::schema::SCHEMA_PROTOCOL_VERSION,
    );
    executable(dir, "wrong-schema-worker", &text)
}

/// Whether process `pid` is gone or a zombie, within `limit`.
#[cfg(target_os = "linux")]
async fn ends_within(pid: &str, limit: std::time::Duration) -> bool {
    let started = std::time::Instant::now();
    loop {
        let state = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|stat| {
                stat.rsplit_once(") ")
                    .and_then(|(_, rest)| rest.chars().next())
            });
        if matches!(state, None | Some('Z')) {
            return true;
        }
        if started.elapsed() > limit {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// Criterion 6 of #347, at the pool: a child that answers for another
/// request, with another kind of answer, over the answer bound (from its
/// header alone), with cut JSON, or with a cut frame then exits, is killed
/// and the request fails closed, not as a limit, well before its wall
/// time. The next check gets a fresh child and works.
#[cfg(target_os = "linux")]
#[rstest::rstest]
#[case::a_check_answered_for_another_request("check_for_another_id", false)]
#[case::a_compile_answered_for_another_request("compile_for_another_id", true)]
#[case::a_check_answered_with_another_kind("another_kind", false)]
#[case::an_answer_over_the_bound("over_the_bound", false)]
#[case::cut_json("cut_json", false)]
#[case::a_cut_frame_then_exit("cut_frame", false)]
#[tokio::test]
async fn gat_002_a_child_that_answers_wrongly_is_killed_and_fails_closed(
    #[case] mode: &str,
    #[case] at_compile: bool,
) {
    let dir = tempfile::tempdir().expect("dir");
    let pool = SchemaPool::new(Sandbox::new(wrong_child(dir.path(), mode)), 1);
    pool.start().await.expect("the fake child says ready");
    let schema = json!({"type": "object", "properties": {"n": {"type": "integer"}}}).to_string();
    let started = std::time::Instant::now();
    let outcome = pool
        .check(&hash(1), &schema, false, r#"{"n":1}"#, CheckPath::Arguments)
        .await;
    let took = started.elapsed();
    let failure = match (&outcome, at_compile) {
        (SchemaOutcome::CompileFailed(failure), true)
        | (SchemaOutcome::CheckFailed(failure), false) => failure,
        _ => panic!("{mode}: not failed closed: {outcome:?}"),
    };
    assert!(!failure.limit, "{mode}: named a limit: {failure:?}");
    assert!(
        took < std::time::Duration::from_secs(5),
        "{mode}: took {took:?}, as if it waited for the wall time"
    );
    let pid = std::fs::read_to_string(dir.path().join("first")).expect("the fake's pid");
    assert!(
        ends_within(&pid, std::time::Duration::from_secs(2)).await,
        "{mode}: the child {pid} was not killed"
    );
    assert_eq!(
        pool.check(&hash(1), &schema, false, r#"{"n":1}"#, CheckPath::Arguments)
            .await,
        SchemaOutcome::Valid,
        "{mode}: the next check"
    );
}

/// `levels` of `not`, each holding the next, around `{}`.
#[cfg(target_os = "linux")]
fn nested_not(levels: usize) -> String {
    let mut schema = String::from("{}");
    for _ in 0..levels {
        schema = format!(r#"{{"not":{schema}}}"#);
    }
    schema
}

/// Criterion 4 of #347: a compile that overflows the child's stack. The
/// child's hard stack limit is made small (`ulimit -H -s`, which the
/// worker raises its stack to at most) so `not` nested 200 deep, which a
/// worker on its own stack compiles in milliseconds, overflows it (256 KiB
/// holds about 20 levels in a debug build). The schema fails closed, not
/// as a limit, with the worker's end as the reason; the child is replaced,
/// and a check of another schema works in the next one, on the same small
/// stack.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn gat_002_a_compile_that_overflows_the_childs_stack_fails_closed_and_others_work() {
    const STACK_KIB: u32 = 256;
    let dir = tempfile::tempdir().expect("dir");
    let small = executable(
        dir.path(),
        "small-stack-schema-worker",
        &format!(
            "#!/bin/sh\nulimit -S -s {STACK_KIB} && ulimit -H -s {STACK_KIB} || exit 9\nexec {}\n",
            schema_worker_path().display()
        ),
    );
    let pool = SchemaPool::new(Sandbox::new(small), 1);
    pool.start()
        .await
        .expect("the worker starts on a small stack");
    let deep = nested_not(200);
    let normal = SchemaPool::new(Sandbox::new(schema_worker_path()), 1);
    assert_eq!(
        normal
            .check(&hash(1), &deep, false, "{}", CheckPath::Arguments)
            .await,
        SchemaOutcome::Valid,
        "the schema does not compile on a worker's own stack"
    );
    let started = std::time::Instant::now();
    let outcome = pool
        .check(&hash(1), &deep, false, "{}", CheckPath::Arguments)
        .await;
    let SchemaOutcome::CompileFailed(failure) = &outcome else {
        panic!("not failed closed: {outcome:?}");
    };
    assert!(!failure.limit, "named a limit: {failure:?}");
    assert!(failure.what.contains("ended"), "{failure:?}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "took {:?}",
        started.elapsed()
    );
    let schema = json!({"type": "object", "properties": {"n": {"type": "integer"}}}).to_string();
    assert_eq!(
        pool.check(&hash(2), &schema, false, r#"{"n":1}"#, CheckPath::Arguments)
            .await,
        SchemaOutcome::Valid,
        "another schema after the overflow"
    );
}

// --- builder 1's tests for the architect's re-check of `ac024fd1` on #372 --------------------

/// A stand-in schema worker: the first one started writes its pid into
/// `first` in `dir`, says `ready` of this protocol, and runs `body`
/// (Python, with `read()`, `answer(**fields)` and `wait()`); every later
/// one finds the marker and execs the real worker in its place.
#[cfg(target_os = "linux")]
fn scripted_child(dir: &std::path::Path, body: &str) -> std::path::PathBuf {
    let text = format!(
        r#"#!{python}
import json, os, struct, sys, time
REAL, MARKER, VERSION, PROTOCOL = {real:?}, {marker:?}, {version:?}, {protocol}
try:
    fd = os.open(MARKER, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
except FileExistsError:
    os.execv(REAL, [REAL])
os.write(fd, str(os.getpid()).encode())
os.close(fd)
out, inp = sys.stdout.buffer, sys.stdin.buffer
def answer(**fields):
    body = json.dumps(fields).encode()
    out.write(struct.pack(">I", len(body)) + body)
    out.flush()
def read_exactly(n):
    data = b""
    while len(data) < n:
        more = inp.read(n - len(data))
        if not more:
            sys.exit(0)
        data += more
    return data
def read():
    return json.loads(read_exactly(struct.unpack(">I", read_exactly(4))[0]))
def wait():
    inp.read()
    sys.exit(0)
answer(type="ready", protocol=PROTOCOL, version=VERSION)
{body}
"#,
        python = python3().display(),
        real = schema_worker_path().display().to_string(),
        marker = dir.join("first").display().to_string(),
        version = callgate_exec::SCHEMA_WORKER_VERSION,
        protocol = callgate_proto::schema::SCHEMA_PROTOCOL_VERSION,
    );
    executable(dir, "scripted-schema-worker", &text)
}

/// Item 1 of the re-check (A2, N1): the compile that makes a worker spent
/// (past its cache's bound with nothing kept) is answered as if it had
/// not been. The stand-in answers the check `unknown`, then the compile
/// `compiled` or `refused` saying it is spent, and waits. The call is
/// answered as a fresh worker answers it: `valid` after `compiled`, the
/// reason after `refused`. The spent worker is never sent another request
/// and is killed, and the next call on the pool works.
#[cfg(target_os = "linux")]
#[rstest::rstest]
#[case::compiled(
    r#"answer(type="compiled", id=compile["id"], spent=True)"#,
    SchemaOutcome::Valid
)]
#[case::refused(
    r#"answer(type="refused", id=compile["id"], reason="the stand-in's reason", spent=True)"#,
    SchemaOutcome::Refused("the stand-in's reason".to_owned())
)]
#[tokio::test]
async fn gat_002_the_call_that_spends_a_worker_is_answered_and_the_worker_retired(
    #[case] compiled: &str,
    #[case] expected: SchemaOutcome,
) {
    let dir = tempfile::tempdir().expect("dir");
    let body = format!(
        "check = read()\n\
         answer(type=\"unknown\", id=check[\"id\"], hash=check[\"hash\"])\n\
         compile = read()\n\
         {compiled}\n\
         if inp.read(1):\n    \
             open({sent:?}, \"w\").close()\n\
         wait()\n",
        sent = dir.path().join("sent").display().to_string(),
    );
    let pool = SchemaPool::new(Sandbox::new(scripted_child(dir.path(), &body)), 1);
    pool.start().await.expect("the stand-in says ready");
    let schema = json!({"type": "object", "properties": {"n": {"type": "integer"}}}).to_string();
    assert_eq!(
        pool.check(
            &hash(80),
            &schema,
            false,
            r#"{"n":1}"#,
            CheckPath::Arguments
        )
        .await,
        expected,
        "the call that spent the worker"
    );
    let pid = std::fs::read_to_string(dir.path().join("first")).expect("the stand-in's pid");
    assert!(
        ends_within(&pid, std::time::Duration::from_secs(2)).await,
        "the spent worker {pid} was not retired"
    );
    assert!(
        !dir.path().join("sent").exists(),
        "a request was sent to the spent worker"
    );
    assert_eq!(
        pool.check(
            &hash(81),
            &schema,
            false,
            r#"{"n":1}"#,
            CheckPath::Arguments
        )
        .await,
        SchemaOutcome::Valid,
        "the next call on the pool"
    );
}

/// Item 2 of the re-check (N4): one wall time bounds a whole request, its
/// send and its answer together. The stand-in reads a check's header, takes
/// 6 s to read the rest (a value past the pipe's buffer, so the send waits
/// for it), then 6 s to answer `valid`: 12 s in all, past the check's 10 s.
/// The check fails closed at 10 s, not at up to twice that.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn gat_002_a_worker_that_reads_slowly_then_answers_slowly_ends_at_one_wall_time() {
    let dir = tempfile::tempdir().expect("dir");
    let body = "\
head = read_exactly(4)\n\
time.sleep(6)\n\
check = json.loads(read_exactly(struct.unpack(\">I\", head)[0]))\n\
time.sleep(6)\n\
answer(type=\"valid\", id=check[\"id\"])\n\
wait()\n";
    let pool = SchemaPool::new(Sandbox::new(scripted_child(dir.path(), body)), 1);
    pool.start().await.expect("the stand-in says ready");
    let large = format!("\"{}\"", "x".repeat(1024 * 1024));
    let started = std::time::Instant::now();
    let verdict = pool
        .check(
            &hash(82),
            r#"{"type":"string"}"#,
            false,
            &large,
            CheckPath::Arguments,
        )
        .await;
    let took = started.elapsed();
    let SchemaOutcome::CheckFailed(failure) = &verdict else {
        panic!("not failed closed after {took:?}: {verdict:?}");
    };
    assert!(failure.what.contains("10 s"), "{failure:?}");
    assert!(
        took >= std::time::Duration::from_millis(9_500)
            && took < std::time::Duration::from_millis(11_500),
        "took {took:?}, not the check's one wall time of 10 s"
    );
}

/// Item 3 of the re-check (F5, N2): a worker is retired by the pool's own
/// rule before its lifetime CPU limit can end it inside a request, on every
/// platform. With a lifetime of 75 s, a worker 6 s old could not finish
/// the longest request (a check, a compile and the check again: 70 s of
/// wall time) inside it, so the next request gets a fresh worker, which
/// compiles the schema again. With the default lifetime the same worker
/// serves both, and compiles it once.
#[rstest::rstest]
#[case::retired(Some(75), 2)]
#[case::kept(None, 1)]
#[tokio::test]
async fn gat_002_a_worker_past_its_lifetime_is_retired_and_the_next_request_gets_a_fresh_one(
    #[case] lifetime: Option<u64>,
    #[case] compiles: u64,
) {
    let mut pool = pool(1);
    if let Some(seconds) = lifetime {
        pool = pool.lifetime(std::time::Duration::from_secs(seconds));
    }
    pool.start().await.expect("a schema worker starts");
    let schema = r#"{"type":"object"}"#;
    assert_eq!(
        pool.check(&hash(83), schema, false, "{}", CheckPath::Arguments)
            .await,
        SchemaOutcome::Valid
    );
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    assert_eq!(
        pool.check(&hash(83), schema, false, "{}", CheckPath::Arguments)
            .await,
        SchemaOutcome::Valid
    );
    assert_eq!(
        pool.compiles(),
        compiles,
        "the second request's worker (a fresh one compiles the schema again)"
    );
}

/// Item 6 of the re-check (F4's compile branch): a schema whose `compile`
/// would be past the frame's bound is refused, naming its size, which the
/// host remembers as it remembers any refused schema; the request is never
/// sent, so the worker is kept, and a schema it holds needs no new compile.
#[tokio::test]
async fn gat_002_a_schema_past_the_frame_is_refused_at_its_compile_and_keeps_the_worker() {
    let pool = pool(1);
    let small = r#"{"type":"string"}"#;
    assert_eq!(
        pool.check(&hash(84), small, false, r#""a""#, CheckPath::Arguments)
            .await,
        SchemaOutcome::Valid
    );
    let huge = json!({"type": "string", "description": "x".repeat(9 * 1024 * 1024)}).to_string();
    let verdict = pool
        .check(&hash(85), &huge, false, r#""a""#, CheckPath::Arguments)
        .await;
    let SchemaOutcome::Refused(reason) = &verdict else {
        panic!("not refused: {verdict:?}");
    };
    assert!(
        reason.contains("bytes") && reason.contains("8 MiB"),
        "{reason}"
    );
    let compiled = pool.compiles();
    assert_eq!(
        pool.check(&hash(84), small, false, r#""b""#, CheckPath::Arguments)
            .await,
        SchemaOutcome::Valid
    );
    assert_eq!(pool.compiles(), compiled, "the worker was replaced");
}

/// Whether process `pid` is gone, reaped: no `/proc` entry, not even a
/// zombie's, within `limit` (Linux).
#[cfg(target_os = "linux")]
async fn reaped_within(pid: &str, limit: std::time::Duration) -> bool {
    let started = std::time::Instant::now();
    while std::path::Path::new(&format!("/proc/{pid}")).exists() {
        if started.elapsed() > limit {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    true
}

/// #615, point 6 of the ruling 8143242573: a check whose future is dropped
/// while its worker holds the request (the stand-in reads it, says so, and
/// never answers) lets that worker go. Within 5 s the host has waited for
/// it itself (`children_waited`), and its pid is gone, not even a zombie.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn exe_002_the_schema_worker_of_a_cancelled_check_is_waited_for_by_the_host() {
    let dir = tempfile::tempdir().expect("dir");
    let asked = dir.path().join("asked");
    let body = format!(
        "read()\nopen({asked:?}, \"w\").close()\ntime.sleep(60)\n",
        asked = asked.display().to_string(),
    );
    let pool = std::sync::Arc::new(SchemaPool::new(
        Sandbox::new(scripted_child(dir.path(), &body)),
        1,
    ));
    pool.start().await.expect("the stand-in says ready");
    let pid = std::fs::read_to_string(dir.path().join("first")).expect("the stand-in's pid");
    let before = callgate_exec::children_waited();
    let checking = tokio::spawn({
        let pool = pool.clone();
        async move {
            pool.check(
                &hash(90),
                r#"{"type":"object"}"#,
                false,
                "{}",
                CheckPath::Arguments,
            )
            .await
        }
    });
    let began = std::time::Instant::now();
    while !asked.exists() {
        assert!(
            began.elapsed() < std::time::Duration::from_secs(10),
            "the stand-in did not read the check within 10 s"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    checking.abort();
    let ended = checking.await;
    assert!(
        ended
            .as_ref()
            .is_err_and(tokio::task::JoinError::is_cancelled),
        "{ended:?}"
    );
    let began = std::time::Instant::now();
    while callgate_exec::children_waited() == before
        && began.elapsed() < std::time::Duration::from_secs(5)
    {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(
        callgate_exec::children_waited() > before,
        "the host did not wait itself for the cancelled check's worker ({pid}) within 5 s"
    );
    assert!(
        reaped_within(&pid, std::time::Duration::from_secs(1)).await,
        "the cancelled check's worker {pid} is still there, as a zombie, though it was waited for"
    );
}
