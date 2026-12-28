//! The architect's review of #338 at 3f14c4c1, end to end: a server's
//! schema within R1's bound, or over it, never ends `callgate serve`
//! (findings 1 to 4). Each test asks that `serve` answers and is still
//! running afterwards; an overflow aborts it (SIGABRT), which these tests
//! report as `serve` having ended.

use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::Revision;
use callgate_testkit::stdio::{Scenario, StdioMock};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Map, Value, json};
use tokio::process::Command;

const LIMIT: Duration = Duration::from_secs(60);

/// `schema` inside `pairs` double `not`s: the same schema, nested.
fn nots(mut schema: Value, pairs: usize) -> Value {
    for _ in 0..pairs * 2 {
        schema = json!({"not": schema});
    }
    schema
}

/// 64 definitions in a ring through `properties.c`, each hop inside five
/// pairs of `not` (finding 3): about 700 containers.
fn ring() -> Value {
    let mut defs = Map::new();
    for i in 0..63 {
        defs.insert(
            format!("d{i}"),
            nots(json!({"$ref": format!("#/$defs/d{}", i + 1)}), 5),
        );
    }
    defs.insert(
        "d63".to_owned(),
        json!({"type": "object", "properties": {"c": {"$ref": "#/$defs/d0"}}}),
    );
    json!({"type": "object", "$defs": defs, "$ref": "#/$defs/d0"})
}

/// A value nested `levels` deep under `c`.
fn nested(levels: usize) -> Value {
    let mut value = json!({});
    for _ in 0..levels {
        value = json!({"c": value});
    }
    value
}

/// 1,300 links through `/#/$defs/aN`, which names the same document as
/// `#/$defs/aN` (callgate gives a schema no base URI), each in an `allOf`,
/// under `unevaluatedProperties`: 3,903 containers, within R1's bound
/// (finding 2).
fn slash_chain() -> Value {
    let mut defs = Map::new();
    for i in 0..1300 {
        defs.insert(
            format!("a{i}"),
            json!({"allOf": [{"$ref": format!("/#/$defs/a{}", i + 1)}]}),
        );
    }
    defs.insert("a1300".to_owned(), json!({"type": "object"}));
    json!({"type": "object", "$defs": defs, "$ref": "/#/$defs/a0", "unevaluatedProperties": false})
}

/// 64 targets, each `$ref` inside 55 nested `allOf`s, under
/// `unevaluatedProperties` (finding 1): within every bound of #334, over
/// R1's (7,104 containers).
fn nested_chain() -> Value {
    let mut defs = Map::new();
    for i in 0..63 {
        let mut entry = json!({"$ref": format!("#/$defs/a{}", i + 1)});
        for _ in 0..55 {
            entry = json!({"allOf": [entry]});
        }
        defs.insert(format!("a{i}"), entry);
    }
    defs.insert("a63".to_owned(), json!({"type": "object"}));
    json!({"$defs": defs, "$ref": "#/$defs/a0", "unevaluatedProperties": false})
}

/// A 2,000-link `$ref` chain under a property (finding 4): within R1's
/// bound, and deeper than the stub generator could recurse.
fn stub_chain() -> Value {
    let mut defs = Map::new();
    for i in 0..2000 {
        defs.insert(
            format!("a{i}"),
            json!({"$ref": format!("#/$defs/a{}", i + 1)}),
        );
    }
    defs.insert("a2000".to_owned(), json!({"type": "string"}));
    json!({"type": "object", "properties": {"p": {"$ref": "#/$defs/a0"}}, "$defs": defs})
}

/// What a call through `callgate serve --stdio` gave, and whether `serve`
/// was still running half a second later.
struct Served {
    answered: String,
    running: bool,
}

/// Starts `serve` in `mode` with a server `svc` offering `tool`, whose
/// call answers `response`, then calls `called` with `arguments`.
async fn serve_and_call(
    mode: &str,
    tool: Value,
    response: Value,
    called: &str,
    arguments: Value,
) -> Served {
    let name = tool["name"].as_str().expect("name").to_owned();
    let scenario = Scenario::from_json(
        &json!({"name": "svc", "tools": [tool], "responses": {name: response}}).to_string(),
    )
    .expect("a valid scenario");
    let dir = tempfile::tempdir().expect("dir");
    let svc = StdioMock::new(&scenario);
    let args: Vec<String> = svc.args().iter().map(|a| format!("{a:?}")).collect();
    let config = format!(
        "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\n\
         [server.svc]\ncommand = {command:?}\nargs    = [{args}]\n\n[[rule]]\nid      = \"svc\"\n\
         tools   = [\"svc.*\"]\nverdict = \"allow\"\n",
        journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
        command = svc.program().display().to_string(),
        args = args.join(", "),
    );
    callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
    let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(dir.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir.path())
        .env("TMPDIR", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join(".config"))
        .env("XDG_DATA_HOME", dir.path().join(".local/share"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("start callgate serve");
    let transport =
        IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
            child.stdout.take().expect("stdout"),
            child.stdin.take().expect("stdin"),
        ));
    let client = tokio::time::timeout(
        LIMIT,
        rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
    )
    .await
    .expect("handshake in time")
    .expect("handshake with callgate serve --stdio");
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(called.to_owned()).with_arguments(arguments)),
    )
    .await;
    let answered = match answer {
        Ok(Ok(result)) => format!(
            "result: {}",
            serde_json::to_string(&result).unwrap_or_default()
        ),
        Ok(Err(error)) => format!("error: {error}"),
        Err(_) => "no answer in 60 s".to_owned(),
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    let status = child.try_wait().expect("status");
    drop(client);
    Served {
        answered: answered.chars().take(600).collect(),
        running: status.is_none(),
    }
}

fn tool(name: &str, input: Value) -> Value {
    json!({"name": name, "description": "A tool.", "inputSchema": input})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_serve_survives_a_slash_reference_chain_within_the_bound() {
    // Finding 2: a chain the walk did not follow aborted `serve`. Within
    // R1's bound it compiles on the schema thread, and the call is made.
    let served = serve_and_call(
        "passthrough",
        tool("deep", slash_chain()),
        json!({"text": "ran"}),
        "svc__deep",
        json!({}),
    )
    .await;
    assert!(
        served.running,
        "serve ended; the call gave: {}",
        served.answered
    );
    assert!(served.answered.contains("ran"), "{}", served.answered);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_serve_refuses_a_nested_allof_chain_over_the_bound() {
    // Finding 1: 64 targets inside 55 nested `allOf`s passed #334's bounds
    // and aborted `serve`. Over R1's bound, it is refused as a schema that
    // does not compile, and nothing is called.
    let served = serve_and_call(
        "passthrough",
        tool("nested", nested_chain()),
        json!({"text": "ran"}),
        "svc__nested",
        json!({}),
    )
    .await;
    assert!(
        served.running,
        "serve ended; the call gave: {}",
        served.answered
    );
    assert!(
        served.answered.contains("tool_schema_invalid") && served.answered.contains("4096"),
        "{}",
        served.answered
    );
    assert!(!served.answered.contains("ran"), "{}", served.answered);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_serve_survives_nested_arguments_against_a_ring() {
    // Finding 3 on the arguments path: arguments 110 deep against a ring
    // of about 700 containers aborted `serve` validating on a tokio
    // worker. Validated on the schema thread, or refused over R3's budget,
    // `serve` answers.
    let served = serve_and_call(
        "passthrough",
        tool("ring", ring()),
        json!({"text": "ran"}),
        "svc__ring",
        nested(110),
    )
    .await;
    assert!(
        served.running,
        "serve ended; the call gave: {}",
        served.answered
    );
    assert!(
        served.answered.contains("ran") || served.answered.contains("invalid_arguments"),
        "{}",
        served.answered
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_003_serve_survives_a_nested_result_against_a_ring_output_schema() {
    // Finding 3 on the result path, which needs nobody's help: the server
    // sends the output schema and a structured result 110 deep. In code
    // mode `call_tool` normalizes the result (TYP-003); `serve` answers it.
    let served = serve_and_call(
        "code",
        json!({"name": "out", "description": "Out.", "inputSchema": {"type": "object"},
               "outputSchema": ring()}),
        json!({"result": {"content": [{"type": "text", "text": "plain"}],
                          "structuredContent": nested(110)}}),
        "call_tool",
        json!({"tool": "svc.out", "arguments": {}}),
    )
    .await;
    assert!(
        served.running,
        "serve ended; the call gave: {}",
        served.answered
    );
    assert!(
        served.answered.starts_with("result:"),
        "{}",
        served.answered
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_003_serve_answers_the_same_nested_result_against_a_plain_output_schema() {
    // The control for the test above: the same result, an output schema
    // without the ring.
    let served = serve_and_call(
        "code",
        json!({"name": "out", "description": "Out.", "inputSchema": {"type": "object"},
               "outputSchema": {"type": "object"}}),
        json!({"result": {"content": [{"type": "text", "text": "plain"}],
                          "structuredContent": nested(110)}}),
        "call_tool",
        json!({"tool": "svc.out", "arguments": {}}),
    )
    .await;
    assert!(
        served.running,
        "serve ended; the call gave: {}",
        served.answered
    );
    assert!(
        served.answered.starts_with("result:"),
        "{}",
        served.answered
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_001_serve_survives_a_script_run_with_a_long_ref_chain_in_a_stub() {
    // Finding 4: every script run writes the stubs of the tools it may
    // call, and the stub generator recursed once per `$ref` hop. A
    // 2,000-link chain, within R1's bound, aborted `serve` at the first
    // `execute_code`.
    let served = serve_and_call(
        "code",
        tool("chained", stub_chain()),
        json!({"text": "ran"}),
        "execute_code",
        json!({"code": "print('still here')\n"}),
    )
    .await;
    assert!(
        served.running,
        "serve ended; the run gave: {}",
        served.answered
    );
    assert!(
        served.answered.contains("still here"),
        "{}",
        served.answered
    );
}

/// Left out on macOS, by name, with the architect's yes (8138249586 on
/// #584; #601, criterion 3). Its one lever is an address-space limit the
/// worker inherits and cannot raise. macOS's `sh` refuses to set one, and
/// #601's rule 3 forbids starting a program under one there. What it holds,
/// that a worker which cannot confine itself stops `serve`'s start, runs
/// through code with no macOS branch above the call to `confine`.
/// `schema_worker::gat_002_serve_refuses_to_start_without_a_schema_worker_and_doctor_says_why`
/// holds the refusal on macOS.
#[cfg(not(target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gat_002_serve_does_not_start_without_its_schema_worker() {
    // F3 of the re-review of #338, moved by #347 (ADR-019): the schema work
    // and its deep stack are a schema worker's now, and `serve` starts one
    // and refuses to start without it. Under `ulimit -v 400000` the worker
    // cannot set its own 512 MiB of address space (the limit is inherited,
    // and cannot be raised): `serve` ends within 10 s, with an error naming
    // `callgate-schema-worker`. `serve` itself needs about 95 MB of address
    // space with one malloc arena, so 400,000 KiB holds it. One arena is
    // set: glibc gives each thread its own, 64 MiB of address space each,
    // and on 8 cores they fill the limit before a thread's stack is mapped.
    let scenario = Scenario::from_json(
        &json!({"name": "svc", "tools": [tool("ok", json!({"type": "object"}))],
                "responses": {"ok": {"text": "still-answering"}}})
        .to_string(),
    )
    .expect("a valid scenario");
    let dir = tempfile::tempdir().expect("dir");
    let svc = StdioMock::new(&scenario);
    let args: Vec<String> = svc.args().iter().map(|a| format!("{a:?}")).collect();
    let config = format!(
        "version = 1\n\n[expose]\nmode = \"passthrough\"\n\n[journal]\nstore = {journal:?}\n\n\
         [server.svc]\ncommand = {command:?}\nargs    = [{args}]\n\n[[rule]]\nid      = \"svc\"\n\
         tools   = [\"svc.*\"]\nverdict = \"allow\"\n",
        journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
        command = svc.program().display().to_string(),
        args = args.join(", "),
    );
    callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
    let mut child = Command::new("/bin/sh")
        .args([
            "-c",
            "ulimit -v 400000 && exec \"$0\" serve --stdio",
            env!("CARGO_BIN_EXE_callgate"),
        ])
        .current_dir(dir.path())
        .env_clear()
        .env("MALLOC_ARENA_MAX", "1")
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir.path())
        .env("TMPDIR", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join(".config"))
        .env("XDG_DATA_HOME", dir.path().join(".local/share"))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("start sh");
    let mut stderr = child.stderr.take().expect("stderr");
    let ended = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
    let mut said = String::new();
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::io::AsyncReadExt::read_to_string(&mut stderr, &mut said),
    )
    .await;
    let status = ended
        .unwrap_or_else(|_| panic!("serve started without its schema worker: {said}"))
        .expect("wait");
    assert!(!status.success(), "{status}: {said}");
    assert!(said.contains("callgate-schema-worker"), "{said}");
}
