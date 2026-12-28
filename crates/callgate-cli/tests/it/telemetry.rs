//! JRN-006 (#223): OpenTelemetry. With `[telemetry] otlp_endpoint` set,
//! `callgate serve` exports one span per run and one per call to an
//! OpenTelemetry collector, and passes each call's trace context to the
//! downstream server. The rulings on #223:
//!
//! - **Protocol (ruling 1).** OTLP/HTTP with protobuf, `POST
//!   <otlp_endpoint>/v1/traces`. `check` accepts `https` to any host, but
//!   `http` only to a loopback address, since spans carry tool names and run
//!   ids.
//! - **Names (ruling 2).** Spans `callgate.run` and `callgate.call`.
//!   Attributes `callgate.run.id`, `callgate.run.mode`, `callgate.tier`,
//!   `gen_ai.tool.name` (the `server.tool` name, redacted and escaped),
//!   `callgate.call.seq`, `callgate.decision.verdict`,
//!   `callgate.decision.rules`, `callgate.result.bytes` and
//!   `callgate.error.code`.
//! - **Drops (ruling 3).** The queue holds 2,048 spans and drops new ones
//!   when full, with one `warn` a minute giving the count. Each export has a
//!   timeout, so a hung collector can only fill the queue.
//! - **Headers (ruling 4).** `[telemetry] headers`, each value literal or
//!   `secret:<name>`, resolved when the exporter starts, redacted from logs
//!   and never exported.
//! - **Trace context (OQ2, OQ3).** A client's `traceparent` in its
//!   request's `_meta` becomes the run span's parent; it is parsed strictly,
//!   and an invalid one is ignored, so the run starts a new trace.
//!   `tracestate` is not read. With telemetry off, no `traceparent` goes
//!   downstream, not even the client's.
//!
//! The collector is the test kit's (`callgate_testkit::otlp`), and the
//! server `svc` a testkit stdio process, which records each request's
//! `_meta` as it arrived. Spans are read after serve has exited: a span
//! still queued is exported when serve stops, and a test that waits on the
//! collector waits for that.

use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use callgate_testkit::otlp::{Collector, Span};
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};

use crate::support::{assert_invalid, assert_mentions, assert_valid, callgate, callgate_with_env};

const LIMIT: Duration = Duration::from_secs(60);
/// The journal's MAC key, for a config that loads secrets.
const MAC: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

/// `svc`'s credential, in its environment from the `env` store.
const TOKEN: &str = "tok-CANARY-otel-5c2a";
/// The collector's credential, a `[telemetry] headers` secret.
const HEADER_SECRET: &str = "hdr-CANARY-otel-44f1";
/// Canaries for criterion 3: what no export may hold.
const ARGUMENT: &str = "arg-CANARY-otel-71d0";
const RESULT: &str = "result-CANARY-otel-a3f9";
const TOOL_ERROR: &str = "error-CANARY-otel-0b4e";
const SCRIPT: &str = "script-CANARY-otel-e81c";
const OUTPUT: &str = "output-CANARY-otel-9d27";

/// A config, `svc`, and the directory both live in.
struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
}

/// A running `callgate serve --stdio` and its client.
struct Serve {
    child: Child,
    client: Client,
}

impl Setup {
    fn new() -> Setup {
        Setup {
            dir: tempfile::tempdir().expect("dir"),
            svc: StdioMock::new(&scenario()),
        }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// `callgate.toml` in `mode`, ending with `telemetry` (a `[telemetry]`
    /// table, or nothing). Limits leave room for a long script.
    fn config(&self, mode: &str, telemetry: &str) {
        self.config_with_wall_ms(mode, telemetry, 300_000);
    }

    /// [`Setup::config`], with a script's wall time `wall_ms`.
    fn config_with_wall_ms(&self, mode: &str, telemetry: &str, wall_ms: u64) {
        self.config_with(mode, "", telemetry, wall_ms);
    }

    /// [`Setup::config`], with more `[expose]` lines `expose` and a
    /// script's wall time `wall_ms`.
    fn config_with(&self, mode: &str, expose: &str, telemetry: &str, wall_ms: u64) {
        let args: Vec<String> = self.svc.args().iter().map(|a| format!("{a:?}")).collect();
        let config = format!(
            r#"version = 1

[expose]
mode = "{mode}"
{expose}

[journal]
store = {journal:?}

[secrets]
backend = "env"

[execute.limits]
wall_ms = {wall_ms}
cpu_ms  = 300000

[limits]
calls_per_run = 6000

[server.svc]
command = {command:?}
args    = [{args}]
env     = {{ ECHO_SECRET = "secret:svc-token" }}

[[rule]]
id      = "svc"
tools   = ["svc.echo", "svc.fixed", "svc.whoami", "svc.broken", "svc.stall"]
verdict = "allow"

[[rule]]
id      = "odd"
tools   = ["svc.who-*", "svc.no-*"]
verdict = "allow"

{telemetry}
"#,
            journal = format!("sqlite:{}", self.path().join("journal.db").display()),
            command = self.svc.program().display().to_string(),
            args = args.join(", "),
        );
        callgate_testkit::home::write_config(&self.path().join("callgate.toml"), &config);
    }

    /// `serve --stdio <args>` with the secrets in `env`, its stderr in
    /// `stderr` (or inherited).
    fn command(&self, args: &[&str], env: &[(&str, &str)], stderr: Option<&Path>) -> Command {
        let dir = self.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .arg("serve")
            .args(args)
            .arg("--stdio")
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC)
            .env("CALLGATE_SECRET_SVC_TOKEN", TOKEN)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true);
        match stderr {
            Some(path) => {
                command.stderr(std::fs::File::create(path).expect("stderr file"));
            }
            None => {
                command.stderr(Stdio::inherit());
            }
        }
        for (key, value) in env {
            command.env(key, value);
        }
        command
    }

    async fn serve(&self, args: &[&str], env: &[(&str, &str)], stderr: Option<&Path>) -> Serve {
        let mut child = self
            .command(args, env, stderr)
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
        Serve { child, client }
    }

    /// The `_meta` of each `tools/call` `svc` received, in order.
    fn downstream_metas(&self) -> Vec<Value> {
        self.svc
            .requests()
            .into_iter()
            .filter(|r| r.method == "tools/call")
            .map(|r| {
                r.params
                    .as_ref()
                    .and_then(|p| p.get("_meta"))
                    .cloned()
                    .unwrap_or(Value::Null)
            })
            .collect()
    }

    /// The `svc` tools called, in order.
    fn downstream_tools(&self) -> Vec<String> {
        self.svc
            .requests()
            .into_iter()
            .filter(|r| r.method == "tools/call")
            .filter_map(|r| r.tool)
            .collect()
    }

    /// The runs in the journal.
    async fn run_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = crate::support::journal_entries(self.path())
            .await
            .into_iter()
            .map(|e| e.run_id)
            .collect();
        ids.dedup();
        ids
    }

    /// `runs show <id> --json`'s calls: each call's journaled result size.
    fn journaled_sizes(&self, run_id: &str) -> Vec<Value> {
        let shown = callgate_with_env(
            self.path(),
            self.path(),
            &[],
            &["runs", "show", run_id, "--json"],
        );
        assert_eq!(shown.code, Some(0), "runs show: {}", shown.stderr);
        let document: Value = serde_json::from_str(&shown.stdout).expect("one JSON document");
        document["calls"]
            .as_array()
            .expect("calls")
            .iter()
            .map(|c| c["result"]["size"].clone())
            .collect()
    }
}

impl Serve {
    /// Ends the session and waits, up to `LIMIT`, for serve to exit; how
    /// long that took.
    async fn stop(mut self) -> Duration {
        drop(self.client);
        let start = Instant::now();
        let exited = tokio::time::timeout(LIMIT, self.child.wait()).await;
        let took = start.elapsed();
        if exited.is_err() {
            let _ = self.child.start_kill();
            let _ = self.child.wait().await;
            panic!("serve did not exit within {LIMIT:?} of its session ending");
        }
        took
    }
}

fn scenario() -> Scenario {
    let tool = |name: &str| {
        json!({"name": name, "description": "A tool.",
               "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}})
    };
    let who = format!("who-{TOKEN}");
    Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [tool("echo"), tool("fixed"), tool("whoami"), tool("broken"),
                      tool("drop_table"), tool("stall"), tool(&who)],
            "responses": {
                "echo": "echo",
                "fixed": {"text": RESULT},
                "whoami": {"env": "ECHO_SECRET"},
                "broken": {"tool_error": TOOL_ERROR},
                "stall": "hang",
                who: {"text": "odd"}
            }
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

/// `[telemetry]` exporting to `collector`, with `more` lines.
fn telemetry(collector: &Collector, more: &str) -> String {
    format!(
        "[telemetry]\notlp_endpoint = {:?}\n{more}",
        collector.endpoint()
    )
}

/// `tool` with `arguments`, as the model gets the answer.
async fn call(client: &Client, tool: &str, arguments: Value) -> Value {
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments)),
    )
    .await
    .unwrap_or_else(|_| panic!("{tool}: no answer in time"))
    .unwrap_or_else(|e| panic!("{tool}: {e}"));
    serde_json::to_value(answer).expect("json")
}

/// `execute_code` with `code`: its `run_id`, after checking it ran.
async fn script(client: &Client, code: &str) -> String {
    let answer = call(client, "execute_code", json!({"code": code})).await;
    assert_ne!(
        answer["isError"],
        json!(true),
        "the script failed: {answer}"
    );
    answer["structuredContent"]["run_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no run_id: {answer}"))
        .to_owned()
}

/// Waits for `runs` run spans and `calls` call spans.
async fn spans(collector: &Collector, runs: usize, calls: usize) -> Vec<Span> {
    collector
        .wait_for(LIMIT, |spans| {
            named(spans, "callgate.run").len() >= runs
                && named(spans, "callgate.call").len() >= calls
        })
        .await
}

fn named<'a>(spans: &'a [Span], name: &str) -> Vec<&'a Span> {
    spans.iter().filter(|s| s.name == name).collect()
}

/// The run span with `callgate.run.id` `run_id`.
fn run_span<'a>(spans: &'a [Span], run_id: &str) -> &'a Span {
    let found: Vec<&Span> = named(spans, "callgate.run")
        .into_iter()
        .filter(|s| s.attributes.get("callgate.run.id") == Some(&json!(run_id)))
        .collect();
    assert_eq!(found.len(), 1, "one run span for {run_id}: {spans:#?}");
    found[0]
}

/// The call spans whose parent is `run`, by `callgate.call.seq`.
fn calls_of<'a>(spans: &'a [Span], run: &Span) -> Vec<&'a Span> {
    let mut calls: Vec<&Span> = named(spans, "callgate.call")
        .into_iter()
        .filter(|s| s.parent_span_id == run.span_id)
        .collect();
    calls.sort_by_key(|s| {
        s.attributes
            .get("callgate.call.seq")
            .and_then(Value::as_u64)
    });
    calls
}

/// A W3C `traceparent`'s trace id and parent id, if it is one, version
/// `00`, in lower-case hex.
fn traceparent(value: &Value) -> Option<(String, String)> {
    let text = value.as_str()?;
    let parts: Vec<&str> = text.split('-').collect();
    let hex = |s: &str, len: usize| {
        s.len() == len
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    (parts.len() == 4
        && parts[0] == "00"
        && hex(parts[1], 32)
        && hex(parts[2], 16)
        && hex(parts[3], 2))
    .then(|| (parts[1].to_owned(), parts[2].to_owned()))
}

/// Everything the collector received, headers and bodies, run together.
fn received(collector: &Collector) -> Vec<u8> {
    let mut bytes = Vec::new();
    for export in collector.exports() {
        for (name, value) in &export.headers {
            bytes.extend(name.as_bytes());
            bytes.push(b':');
            bytes.extend(value.as_bytes());
            bytes.push(b'\n');
        }
        bytes.extend(&export.body);
    }
    bytes
}

fn contains(bytes: &[u8], needle: &str) -> bool {
    bytes
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

/// A span tree for a snapshot: names, parents by name, attributes, with
/// the run id and the sizes (checked against the journal) replaced.
fn tree(run: &Span, calls: &[&Span], run_id: &str) -> String {
    let entry = |span: &Span, parent: Value| {
        let attributes: Map<String, Value> = span
            .attributes
            .iter()
            .map(|(key, value)| {
                let shown = match key.as_str() {
                    "callgate.run.id" if value == &json!(run_id) => json!("[run id]"),
                    "callgate.result.bytes" => json!("[size]"),
                    _ => value.clone(),
                };
                (key.clone(), shown)
            })
            .collect();
        let mut out = Map::new();
        out.insert("attributes".to_owned(), Value::Object(attributes));
        out.insert("name".to_owned(), json!(span.name));
        out.insert("parent".to_owned(), parent);
        Value::Object(out)
    };
    let mut all = vec![entry(run, Value::Null)];
    all.extend(calls.iter().map(|c| entry(c, json!("callgate.run"))));
    serde_json::to_string_pretty(&Value::Array(all)).expect("json")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_006_a_script_run_exports_a_run_span_with_a_child_per_call() {
    // Criterion 1: one span for the run, one child span per call, with the
    // verdict, rule ids, tier and sizes as attributes.
    let collector = Collector::start().await;
    let setup = Setup::new();
    setup.config("code", &telemetry(&collector, ""));
    let serve = setup.serve(&[], &[], None).await;
    let run_id = script(
        &serve.client,
        "svc.echo(text='a')\nsvc.fixed()\nprint('done')\n",
    )
    .await;
    serve.stop().await;

    let spans = spans(&collector, 1, 2).await;
    let run = run_span(&spans, &run_id);
    assert_eq!(run.parent_span_id, "", "the run span is a root: {run:#?}");
    assert_eq!(run.trace_id.len(), 32, "{run:#?}");
    assert_eq!(
        run.attributes["callgate.run.mode"],
        json!("code"),
        "{run:#?}"
    );
    assert_eq!(run.attributes["callgate.tier"], json!(0), "{run:#?}");

    let calls = calls_of(&spans, run);
    assert_eq!(calls.len(), 2, "two calls under the run: {spans:#?}");
    let sizes = setup.journaled_sizes(&run_id);
    for (index, (call, tool)) in calls.iter().zip(["svc.echo", "svc.fixed"]).enumerate() {
        let seq = index + 1;
        assert_eq!(call.trace_id, run.trace_id, "call {seq}: {call:#?}");
        assert_ne!(call.span_id, run.span_id, "call {seq}: {call:#?}");
        assert_eq!(
            call.attributes["gen_ai.tool.name"],
            json!(tool),
            "{call:#?}"
        );
        assert_eq!(
            call.attributes["callgate.call.seq"],
            json!(seq),
            "{call:#?}"
        );
        assert_eq!(
            call.attributes["callgate.decision.verdict"],
            json!("allow"),
            "{call:#?}"
        );
        assert_eq!(
            call.attributes["callgate.decision.rules"],
            json!(["svc"]),
            "{call:#?}"
        );
        assert_eq!(
            call.attributes["callgate.result.bytes"], sizes[index],
            "call {seq}'s size is the journal's: {call:#?}"
        );
        assert!(
            run.start_unix_nano <= call.start_unix_nano
                && call.start_unix_nano <= call.end_unix_nano
                && call.end_unix_nano <= run.end_unix_nano,
            "call {seq} lies within its run: {run:#?} {call:#?}"
        );
        assert!(
            !call.attributes.contains_key("callgate.error.code"),
            "an error code on a call that succeeded: {call:#?}"
        );
    }
    assert_ne!(calls[0].span_id, calls[1].span_id);

    insta::assert_snapshot!(tree(run, &calls, &run_id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_006_passthrough_and_call_tool_calls_export_a_run_and_a_call_span() {
    // Criterion 2: a direct call is a run of its own, with one call. A
    // denied call is a span too, with its verdict and the code the model
    // got.
    for (mode, tool, run_mode) in [
        ("passthrough", "svc__echo", "passthrough"),
        ("code", "call_tool", "direct"),
    ] {
        let collector = Collector::start().await;
        let setup = Setup::new();
        setup.config(mode, &telemetry(&collector, ""));
        let serve = setup.serve(&[], &[], None).await;
        let (allowed, denied) = if mode == "passthrough" {
            (
                call(&serve.client, tool, json!({"text": "a"})).await,
                call(&serve.client, "svc__drop_table", json!({})).await,
            )
        } else {
            (
                call(
                    &serve.client,
                    tool,
                    json!({"tool": "svc.echo", "arguments": {"text": "a"}}),
                )
                .await,
                call(
                    &serve.client,
                    tool,
                    json!({"tool": "svc.drop_table", "arguments": {}}),
                )
                .await,
            )
        };
        assert_ne!(allowed["isError"], json!(true), "{mode}: {allowed}");
        assert_eq!(denied["isError"], json!(true), "{mode}: {denied}");
        let code = denied["structuredContent"]["code"].clone();
        assert_eq!(code, json!("denied"), "{mode}: {denied}");
        serve.stop().await;

        let runs = setup.run_ids().await;
        assert_eq!(runs.len(), 2, "{mode}: two runs: {runs:?}");
        let spans = spans(&collector, 2, 2).await;
        let mut verdicts = Vec::new();
        for run_id in &runs {
            let run = run_span(&spans, run_id);
            assert_eq!(run.parent_span_id, "", "{mode}: {run:#?}");
            assert_eq!(
                run.attributes["callgate.run.mode"],
                json!(run_mode),
                "{mode}: {run:#?}"
            );
            let calls = calls_of(&spans, run);
            assert_eq!(calls.len(), 1, "{mode}: one call in {run_id}: {spans:#?}");
            let call = calls[0];
            assert_eq!(call.trace_id, run.trace_id, "{mode}: {call:#?}");
            assert_eq!(call.attributes["callgate.call.seq"], json!(1), "{mode}");
            verdicts.push((
                call.attributes["gen_ai.tool.name"].clone(),
                call.attributes["callgate.decision.verdict"].clone(),
                call.attributes.get("callgate.error.code").cloned(),
            ));
        }
        verdicts.sort_by_key(|v| v.0.to_string());
        assert_eq!(
            verdicts,
            [
                (json!("svc.drop_table"), json!("deny"), Some(code)),
                (json!("svc.echo"), json!("allow"), None),
            ],
            "{mode}: {spans:#?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_006_nothing_exported_holds_an_argument_a_result_a_script_or_a_secret() {
    // Criterion 3: a canary in an argument, a result, a tool error, a
    // script's text and its output, and a secret (in `svc`'s answer), in
    // a script and in a direct call: none is in anything the collector
    // receives, headers or bodies.
    let collector = Collector::start().await;
    let setup = Setup::new();
    setup.config("code", &telemetry(&collector, ""));
    let serve = setup.serve(&[], &[], None).await;
    let code = format!(
        "# {SCRIPT}\nnote = '{SCRIPT}'\nsvc.echo(text='{ARGUMENT}')\nsvc.fixed()\n\
         svc.whoami()\ntry:\n    svc.broken()\nexcept Exception:\n    pass\nprint('{OUTPUT}')\n"
    );
    let answer = call(&serve.client, "execute_code", json!({"code": code})).await;
    assert!(
        answer.to_string().contains(OUTPUT),
        "the script ran: {answer}"
    );
    let direct = call(
        &serve.client,
        "call_tool",
        json!({"tool": "svc.echo", "arguments": {"text": ARGUMENT}}),
    )
    .await;
    assert_ne!(direct["isError"], json!(true), "{direct}");
    serve.stop().await;

    spans(&collector, 2, 5).await;
    let bytes = received(&collector);
    for (what, canary) in [
        ("an argument", ARGUMENT),
        ("a result", RESULT),
        ("a tool error", TOOL_ERROR),
        ("the script", SCRIPT),
        ("the output", OUTPUT),
        ("svc-token", TOKEN),
    ] {
        assert!(!contains(&bytes, canary), "{what} was exported: {canary}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_006_each_downstream_call_carries_its_call_spans_traceparent() {
    // Criterion 4: `_meta.traceparent`, W3C version 00, with the trace id
    // and span id of the call's own span, from a script and from a direct
    // call.
    let collector = Collector::start().await;
    let setup = Setup::new();
    setup.config("code", &telemetry(&collector, ""));
    let serve = setup.serve(&[], &[], None).await;
    let run_id = script(&serve.client, "svc.echo(text='a')\nsvc.fixed()\n").await;
    let direct = call(
        &serve.client,
        "call_tool",
        json!({"tool": "svc.echo", "arguments": {"text": "b"}}),
    )
    .await;
    assert_ne!(direct["isError"], json!(true), "{direct}");
    serve.stop().await;

    let spans = spans(&collector, 2, 3).await;
    let script_calls = calls_of(&spans, run_span(&spans, &run_id));
    let runs = setup.run_ids().await;
    let direct_run = runs.iter().find(|r| **r != run_id).expect("the direct run");
    let direct_calls = calls_of(&spans, run_span(&spans, direct_run));
    let expected: Vec<(String, String)> = script_calls
        .iter()
        .chain(&direct_calls)
        .map(|s| (s.trace_id.clone(), s.span_id.clone()))
        .collect();

    let metas = setup.downstream_metas();
    assert_eq!(
        setup.downstream_tools(),
        ["echo", "fixed", "echo"],
        "{metas:?}"
    );
    let sent: Vec<Option<(String, String)>> = metas
        .iter()
        .map(|meta| traceparent(&meta["traceparent"]))
        .collect();
    let expected: Vec<Option<(String, String)>> = expected.into_iter().map(Some).collect();
    assert_eq!(sent, expected, "each call's own span: {metas:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_006_a_downstream_call_carries_its_traceparent_beside_its_idempotency_key() {
    // JRN-004 and JRN-006 share the downstream `_meta`: with telemetry on, a
    // call carries both its idempotency key and its span's traceparent.
    let collector = Collector::start().await;
    let setup = Setup::new();
    setup.config("code", &telemetry(&collector, ""));
    let serve = setup.serve(&[], &[], None).await;
    script(&serve.client, "svc.echo(text='a')\n").await;
    serve.stop().await;

    let metas = setup.downstream_metas();
    assert_eq!(metas.len(), 1, "{metas:?}");
    assert!(
        traceparent(&metas[0]["traceparent"]).is_some(),
        "no traceparent beside the key: {metas:?}"
    );
    assert!(
        metas[0]["io.callgate/idempotency-key"]
            .as_str()
            .is_some_and(|key| !key.is_empty()),
        "no idempotency key beside the traceparent: {metas:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_006_telemetry_is_off_unless_an_endpoint_is_set() {
    // Criterion 5 and OQ3: without `[telemetry]`, and with an empty
    // `otlp_endpoint`, nothing is exported, not even where OpenTelemetry's
    // own environment variables point, and no `traceparent` goes
    // downstream, not even the client's.
    let collector = Collector::start().await;
    let endpoint = collector.endpoint().to_owned();
    let traces = format!("{endpoint}/v1/traces");
    let otel_env = [
        ("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint.as_str()),
        ("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", traces.as_str()),
        ("OTEL_TRACES_EXPORTER", "otlp"),
        ("OTEL_SDK_DISABLED", "false"),
    ];
    let client_parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    for (what, table) in [
        ("no [telemetry]", ""),
        ("an empty endpoint", "[telemetry]\notlp_endpoint = \"\"\n"),
    ] {
        let setup = Setup::new();
        setup.config("code", table);
        let log = setup.path().join("serve.log");
        let mut raw = Raw::start(setup.command(&[], &otel_env, Some(&log))).await;
        let answer = raw
            .call(
                2,
                "execute_code",
                json!({"code": "svc.echo(text='a')\n"}),
                json!({"traceparent": client_parent}),
            )
            .await;
        assert_ne!(answer["result"]["isError"], json!(true), "{what}: {answer}");
        raw.stop().await;

        let metas = setup.downstream_metas();
        assert_eq!(metas.len(), 1, "{what}: {metas:?}");
        assert!(
            metas[0].get("traceparent").is_none(),
            "{what}: a traceparent went downstream: {metas:?}"
        );
        let log = String::from_utf8_lossy(&std::fs::read(&log).unwrap_or_default()).into_owned();
        assert!(
            !log.to_lowercase().contains("telemetry"),
            "{what}: serve says something of telemetry:\n{log}"
        );
    }
    assert!(
        collector.exports().is_empty(),
        "telemetry off exported: {:#?}",
        collector.spans()
    );
}

/// The most spans one export takes (`BATCH_SPANS` in callgate's
/// `telemetry/export.rs`).
const BATCH_SPANS: usize = 512;
/// How long the hung-collector test waits for a long script, or for the
/// exporter, on a loaded box (#304). Each wait ends as soon as its
/// condition holds, so an unloaded run takes about 30 s in all.
const LOADED: Duration = Duration::from_secs(150);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_006_a_hung_collector_never_blocks_a_call_and_drops_are_warned() {
    // Criterion 6 and ruling 3: a collector that takes each export and
    // never answers, so every export waits out its timeout and fails.
    // - A script whose calls make more spans than one export takes runs to
    //   the end, and later calls each answer within 5 s.
    // - serve warns that it dropped spans, with a count, and not again
    //   within the minute, however many more exports fail; once the test
    //   clock has moved a minute on, it warns again.
    // - serve still exits when its session ends.
    //
    // That the queue drops what does not fit is proven in
    // `telemetry::export::tests::jrn_006_drops_are_warned_while_a_collector_falls_behind`,
    // where spans are queued directly. It cannot be proven here at any
    // load: each hung export times out after 5 s and frees a batch, so the
    // exporter drains about 100 spans a second, and on a loaded box calls
    // make spans more slowly than that (#304).
    let collector = Collector::hanging().await;
    let setup = Setup::new();
    // The script's own wall-time limit, sized for a loaded box.
    setup.config_with_wall_ms("code", &telemetry(&collector, ""), 120_000);
    let clock = setup.path().join("clock");
    std::fs::write(&clock, "2026-11-10T12:00:00Z").expect("clock");
    let clock_env = clock.display().to_string();
    let log = setup.path().join("serve.log");
    let serve = setup
        .serve(
            &[],
            &[("CALLGATE_TEST_CLOCK", clock_env.as_str())],
            Some(&log),
        )
        .await;
    let warned = || -> Vec<String> {
        String::from_utf8_lossy(&std::fs::read(&log).unwrap_or_default())
            .lines()
            .filter(|l| l.contains("WARN") && l.contains("dropped") && l.contains("span"))
            .map(str::to_owned)
            .collect()
    };
    let calls = BATCH_SPANS + 1;
    let ran = tokio::time::timeout(
        LOADED,
        serve.client.call_tool(
            CallToolRequestParams::new("execute_code").with_arguments(
                json!({"code": format!(
                    "for i in range({calls}):\n    svc.echo(text='a')\nprint('all done')\n"
                )})
                .as_object()
                .expect("object")
                .clone(),
            ),
        ),
    )
    .await
    .expect("the script ends in time")
    .expect("an answer");
    let ran = serde_json::to_value(ran).expect("json");
    assert_ne!(ran["isError"], json!(true), "the script failed: {ran}");
    assert!(ran.to_string().contains("all done"), "{ran}");

    // Calls made while the collector hangs answer as quickly as ever.
    let mut made = 0;
    let prompt = |made: usize| {
        let client = &serve.client;
        async move {
            let start = Instant::now();
            let answer = call(
                client,
                "call_tool",
                json!({"tool": "svc.echo", "arguments": {"text": "b"}}),
            )
            .await;
            assert_ne!(answer["isError"], json!(true), "call {made}: {answer}");
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "call {made} took {:?} with the collector hung",
                start.elapsed()
            );
        }
    };
    let deadline = Instant::now() + LOADED;
    while warned().is_empty() && Instant::now() < deadline {
        prompt(made).await;
        made += 1;
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let first = warned();
    assert_eq!(
        first.len(),
        1,
        "not one warning of dropped spans:\n{}",
        String::from_utf8_lossy(&std::fs::read(&log).unwrap_or_default())
    );
    assert_counts(&first[0]);

    // More exports fail, two after the warning at least; the clock has not
    // moved, so there is no second warning.
    let seen = collector.export_count();
    let deadline = Instant::now() + LOADED;
    while (made < 20 || collector.export_count() < seen + 2) && Instant::now() < deadline {
        prompt(made).await;
        made += 1;
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(
        collector.export_count() >= seen + 2,
        "no more exports to fail: {} after {seen}",
        collector.export_count()
    );
    assert_eq!(
        warned(),
        first,
        "warned again within the minute of the test clock"
    );

    // A minute on, the spans lost since are warned of.
    std::fs::write(&clock, "2026-11-10T12:01:01Z").expect("clock");
    let deadline = Instant::now() + LOADED;
    while warned().len() < 2 && Instant::now() < deadline {
        prompt(made).await;
        made += 1;
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let all = warned();
    assert_eq!(all.len(), 2, "{all:#?}");
    assert_counts(&all[1]);

    let took = serve.stop().await;
    assert_eq!(warned().len(), 2, "{:#?}", warned());
    assert!(
        took < Duration::from_secs(30),
        "serve took {took:?} to exit with the collector hung"
    );
}

/// `warning` gives the spans it dropped as a count above 0 ("dropped N
/// spans"; the queue's size, also in it, is no count).
#[track_caller]
fn assert_counts(warning: &str) {
    let dropped = warning
        .split_once("dropped ")
        .and_then(|(_, rest)| rest.split_once(" spans"))
        .and_then(|(n, _)| n.parse::<u64>().ok());
    assert!(
        dropped.is_some_and(|n| n > 0),
        "the warning gives no count: {warning}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_006_a_collector_that_is_down_is_warned_once_a_minute() {
    // Ruling 1 on #252: spans a failed export loses count as dropped, so a
    // collector that is down is warned about like a full queue: one `warn`
    // a minute, naming both causes with their counts. The minute is the
    // test clock's (#206 ruling 1), and exports fail at once (nothing
    // listens).
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.local_addr().expect("address").port()
    };
    let setup = Setup::new();
    setup.config(
        "code",
        &format!("[telemetry]\notlp_endpoint = \"http://127.0.0.1:{port}\"\n"),
    );
    let clock = setup.path().join("clock");
    std::fs::write(&clock, "2026-11-10T12:00:00Z").expect("clock");
    let clock_env = clock.display().to_string();
    let log = setup.path().join("serve.log");
    let serve = setup
        .serve(
            &[],
            &[("CALLGATE_TEST_CLOCK", clock_env.as_str())],
            Some(&log),
        )
        .await;
    let warned = || -> Vec<String> {
        String::from_utf8_lossy(&std::fs::read(&log).unwrap_or_default())
            .lines()
            .filter(|l| l.contains("WARN") && l.contains("dropped"))
            .map(str::to_owned)
            .collect()
    };
    let calls = |n: usize| {
        let client = &serve.client;
        async move {
            for _ in 0..n {
                let answer = call(
                    client,
                    "call_tool",
                    json!({"tool": "svc.echo", "arguments": {"text": "a"}}),
                )
                .await;
                assert_ne!(answer["isError"], json!(true), "{answer}");
            }
        }
    };
    let wait_for = |count: usize| async move {
        let deadline = Instant::now() + LIMIT;
        while warned().len() < count && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };

    // 12:00:00: the first failed export is warned about at once.
    calls(3).await;
    wait_for(1).await;
    let first = warned();
    assert_eq!(first.len(), 1, "{first:#?}");
    for cause in ["export failed", "queue full"] {
        assert!(
            first[0].contains(cause),
            "the warning does not name `{cause}`: {}",
            first[0]
        );
    }
    let message = first[0].split_once("WARN").map_or("", |(_, m)| m);
    assert!(
        message
            .split(|c: char| !c.is_ascii_digit())
            .any(|n| n.parse::<u64>().is_ok_and(|n| n > 0)),
        "the warning gives no count: {}",
        first[0]
    );

    // 12:00:30: more spans are lost, but the minute has not passed.
    std::fs::write(&clock, "2026-11-10T12:00:30Z").expect("clock");
    calls(3).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(
        warned().len(),
        1,
        "a second warning within the minute: {:#?}",
        warned()
    );

    // 12:01:01: the minute has passed, and the next loss is warned about.
    std::fs::write(&clock, "2026-11-10T12:01:01Z").expect("clock");
    calls(1).await;
    wait_for(2).await;
    assert_eq!(warned().len(), 2, "{:#?}", warned());
    serve.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_006_a_collector_that_is_down_fails_no_call() {
    // Criterion 6: nothing listens at the endpoint. Every call answers, and
    // serve exits promptly when its session ends.
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.local_addr().expect("address").port()
    };
    let setup = Setup::new();
    setup.config(
        "code",
        &format!("[telemetry]\notlp_endpoint = \"http://127.0.0.1:{port}\"\n"),
    );
    let serve = setup.serve(&[], &[], None).await;
    let start = Instant::now();
    script(
        &serve.client,
        "for i in range(50):\n    svc.echo(text='a')\n",
    )
    .await;
    for n in 0..10 {
        let answer = call(
            &serve.client,
            "call_tool",
            json!({"tool": "svc.echo", "arguments": {"text": "b"}}),
        )
        .await;
        assert_ne!(answer["isError"], json!(true), "call {n}: {answer}");
    }
    assert!(
        start.elapsed() < Duration::from_secs(30),
        "the calls took {:?}",
        start.elapsed()
    );
    let took = serve.stop().await;
    assert!(
        took < Duration::from_secs(30),
        "serve took {took:?} to exit with the collector down"
    );
    assert_eq!(setup.downstream_tools().len(), 60);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_006_tool_names_in_attributes_are_redacted_and_escaped() {
    // Criterion 7: a tool name is untrusted text. A server's tool may be
    // named with a secret's value (callgate lists only names of letters,
    // digits, `_`, `-` and `.`, so a server's name holds no control
    // character): its call span shows it redacted. A name the model makes
    // up may hold anything, here the secret, an escape sequence and a
    // zero-width space: the call is refused, and nothing exported holds the
    // secret or a raw control or invisible character.
    let collector = Collector::start().await;
    let setup = Setup::new();
    setup.config("code", &telemetry(&collector, ""));
    let serve = setup.serve(&[], &[], None).await;
    let who = format!("who-{TOKEN}");
    let answer = call(
        &serve.client,
        "call_tool",
        json!({"tool": format!("svc.{who}"), "arguments": {}}),
    )
    .await;
    assert_ne!(answer["isError"], json!(true), "{answer}");
    let made_up = format!("svc.no-{TOKEN}\u{1b}[2J\u{200b}x");
    let refused = call(
        &serve.client,
        "call_tool",
        json!({"tool": made_up, "arguments": {}}),
    )
    .await;
    assert_eq!(
        refused["structuredContent"]["code"],
        json!("unknown_tool"),
        "{refused}"
    );
    assert_eq!(setup.downstream_tools(), [who.as_str()]);
    serve.stop().await;

    let spans = collector
        .wait_for(LIMIT, |spans| {
            named(spans, "callgate.call").iter().any(|s| {
                s.attributes
                    .get("gen_ai.tool.name")
                    .and_then(Value::as_str)
                    .is_some_and(|n| n.starts_with("svc.who-"))
            })
        })
        .await;
    let names: Vec<&Value> = named(&spans, "callgate.call")
        .iter()
        .filter_map(|s| s.attributes.get("gen_ai.tool.name"))
        .collect();
    assert!(
        names.contains(&&json!("svc.who-[REDACTED:svc-token]")),
        "{spans:#?}"
    );
    let bytes = received(&collector);
    assert!(!contains(&bytes, TOKEN), "the secret was exported");
    // The body is binary protobuf, where a lone 0x1b byte is ordinary (a
    // length of 27, a byte of a random span id): what must never be
    // exported is the escape sequence itself, or a raw control or invisible
    // character in any attribute's text.
    assert!(
        !contains(&bytes, "\u{1b}[2J"),
        "a raw escape sequence was exported: {names:?}"
    );
    let raw: Vec<String> = spans
        .iter()
        .flat_map(|span| span.attributes.values())
        .flat_map(|value| match value {
            Value::Array(items) => items.clone(),
            other => vec![other.clone()],
        })
        .filter_map(|value| value.as_str().map(str::to_owned))
        .filter(|text| text.chars().any(|c| c == '\u{1b}' || c == '\u{200b}'))
        .collect();
    assert!(
        raw.is_empty(),
        "a raw escape or zero-width space was exported: {raw:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_006_headers_reach_the_collector_and_no_log_or_export() {
    // Ruling 4: a literal header and one from the secret store go with every
    // export. The secret is in no log line (serve at `debug`) and in no
    // span.
    let collector = Collector::start().await;
    let setup = Setup::new();
    setup.config(
        "code",
        &telemetry(
            &collector,
            "headers = { \"x-api-key\" = \"secret:otel-key\", \"x-team\" = \"callgate\" }\n",
        ),
    );
    let log = setup.path().join("serve.log");
    let serve = setup
        .serve(
            &["--log-level", "debug"],
            &[("CALLGATE_SECRET_OTEL_KEY", HEADER_SECRET)],
            Some(&log),
        )
        .await;
    script(&serve.client, "svc.echo(text='a')\n").await;
    serve.stop().await;

    spans(&collector, 1, 1).await;
    let exports = collector.exports();
    assert!(!exports.is_empty());
    for export in &exports {
        let header = |name: &str| {
            export
                .headers
                .iter()
                .filter(|(n, _)| n == name)
                .map(|(_, v)| v.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(header("x-api-key"), [HEADER_SECRET], "{:?}", export.headers);
        assert_eq!(header("x-team"), ["callgate"], "{:?}", export.headers);
        assert!(
            !contains(&export.body, HEADER_SECRET),
            "the header's secret is in a span"
        );
    }
    let log = std::fs::read(&log).unwrap_or_default();
    assert!(!log.is_empty(), "serve logged nothing at debug");
    assert!(
        !contains(&log, HEADER_SECRET),
        "the header's secret is in serve's log:\n{}",
        String::from_utf8_lossy(&log)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_006_a_clients_traceparent_becomes_the_run_spans_parent() {
    // OQ2: in code mode and in passthrough, the client's trace continues:
    // the run span's parent is the client's span, and the downstream call
    // carries the client's trace id. `tracestate` is not read.
    let client_trace = "4bf92f3577b34da6a3ce929d0e0e4736";
    let client_span = "00f067aa0ba902b7";
    let parent = format!("00-{client_trace}-{client_span}-01");
    for (mode, tool, arguments) in [
        (
            "code",
            "execute_code",
            json!({"code": "svc.echo(text='a')\n"}),
        ),
        ("passthrough", "svc__echo", json!({"text": "a"})),
    ] {
        let collector = Collector::start().await;
        let setup = Setup::new();
        setup.config(mode, &telemetry(&collector, ""));
        let mut raw = Raw::start(setup.command(&[], &[], None)).await;
        let answer = raw
            .call(
                2,
                tool,
                arguments,
                json!({"traceparent": parent, "tracestate": "vendor=CANARY-state"}),
            )
            .await;
        assert_ne!(answer["result"]["isError"], json!(true), "{mode}: {answer}");
        raw.stop().await;

        let runs = setup.run_ids().await;
        assert_eq!(runs.len(), 1, "{mode}: {runs:?}");
        let spans = spans(&collector, 1, 1).await;
        let run = run_span(&spans, &runs[0]);
        assert_eq!(
            (run.trace_id.as_str(), run.parent_span_id.as_str()),
            (client_trace, client_span),
            "{mode}: the run span continues the client's trace: {run:#?}"
        );
        let calls = calls_of(&spans, run);
        assert_eq!(calls.len(), 1, "{mode}: {spans:#?}");
        assert_eq!(calls[0].trace_id, client_trace, "{mode}");
        let metas = setup.downstream_metas();
        assert_eq!(
            metas
                .iter()
                .map(|m| traceparent(&m["traceparent"]))
                .collect::<Vec<_>>(),
            [Some((client_trace.to_owned(), calls[0].span_id.clone()))],
            "{mode}: {metas:?}"
        );
        assert!(
            !contains(&received(&collector), "CANARY-state"),
            "{mode}: the client's tracestate was exported"
        );
        assert!(
            metas.iter().all(|m| m.get("tracestate").is_none()),
            "{mode}: the client's tracestate went downstream: {metas:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_006_an_invalid_client_traceparent_starts_a_new_trace() {
    // OQ2: a `traceparent` that is not exactly W3C's is ignored. The call
    // still runs, its run span is a root, and its trace is new.
    let trace = |n: u8| format!("4bf92f3577b34da6a3ce929d0e0e47{n:02x}");
    let span = "00f067aa0ba902b7";
    let cases: Vec<(&str, Value, String)> = vec![
        (
            "a zero trace id",
            json!(format!("00-{}-{span}-01", "0".repeat(32))),
            "0".repeat(32),
        ),
        (
            "a zero parent id",
            json!(format!("00-{}-{}-01", trace(1), "0".repeat(16))),
            trace(1),
        ),
        (
            "upper-case hex",
            json!(format!(
                "00-{}-{}-01",
                trace(2).to_uppercase(),
                span.to_uppercase()
            )),
            trace(2),
        ),
        (
            "version ff",
            json!(format!("ff-{}-{span}-01", trace(3))),
            trace(3),
        ),
        (
            "a short trace id",
            json!(format!("00-{}-{span}-01", &trace(4)[..31])),
            trace(4)[..31].to_owned(),
        ),
        (
            "a fifth field in version 00",
            json!(format!("00-{}-{span}-01-00", trace(5))),
            trace(5),
        ),
        (
            "flags that are not hex",
            json!(format!("00-{}-{span}-0g", trace(6))),
            trace(6),
        ),
        (
            "underscores for dashes",
            json!(format!("00_{}_{span}_01", trace(7))),
            trace(7),
        ),
        (
            "a space before it",
            json!(format!(" 00-{}-{span}-01", trace(8))),
            trace(8),
        ),
        ("a number", json!(42), trace(9)),
        (
            "an object",
            json!({"trace_id": trace(10), "span_id": span}),
            trace(10),
        ),
    ];
    let collector = Collector::start().await;
    let setup = Setup::new();
    setup.config("code", &telemetry(&collector, ""));
    let mut raw = Raw::start(setup.command(&[], &[], None)).await;
    let mut run_ids = Vec::new();
    for (index, (what, value, _)) in cases.iter().enumerate() {
        let id = 2 + index as u64;
        let answer = raw
            .call(
                id,
                "execute_code",
                json!({"code": "svc.echo(text='a')\n"}),
                json!({"traceparent": value}),
            )
            .await;
        let result = &answer["result"];
        assert_ne!(result["isError"], json!(true), "{what}: {answer}");
        run_ids.push(
            result["structuredContent"]["run_id"]
                .as_str()
                .unwrap_or_else(|| panic!("{what}: {answer}"))
                .to_owned(),
        );
    }
    raw.stop().await;

    let spans = spans(&collector, cases.len(), cases.len()).await;
    let mut wrong = Vec::new();
    for ((what, value, client_trace), run_id) in cases.iter().zip(&run_ids) {
        let run = run_span(&spans, run_id);
        if !run.parent_span_id.is_empty() || run.trace_id == *client_trace {
            wrong.push(format!("{what} ({value}) was continued: {run:#?}"));
        }
        if run.trace_id.len() != 32 || run.trace_id == "0".repeat(32) {
            wrong.push(format!("{what}: not a new trace id: {run:#?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    let traces: std::collections::BTreeSet<&str> = run_ids
        .iter()
        .map(|id| run_span(&spans, id).trace_id.as_str())
        .collect();
    assert_eq!(
        traces.len(),
        cases.len(),
        "each run a new trace: {traces:?}"
    );
}

/// `check` on a config with `[telemetry]` `body` added.
fn check_telemetry(body: &str) -> crate::support::Run {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(
        dir.path().join("callgate.toml"),
        format!("version = 1\n\n[server.github]\ncommand = \"github-mcp\"\n\n[telemetry]\n{body}"),
    )
    .expect("write config");
    callgate(dir.path(), &["check", "callgate.toml"])
}

#[test]
fn jrn_006_check_accepts_an_endpoint_and_headers_without_a_not_in_effect_warning() {
    // Criterion 5 and rulings 1 and 4: `otlp_endpoint` loses "Not in effect
    // yet", and `headers` is a key. `http` to a loopback address and
    // `https` to any host are accepted, with no warning.
    for body in [
        "otlp_endpoint = \"http://127.0.0.1:4318\"\n",
        "otlp_endpoint = \"http://127.8.9.10:4318/otel\"\n",
        "otlp_endpoint = \"http://[::1]:4318\"\n",
        "otlp_endpoint = \"https://collector.example:4318\"\n",
        "otlp_endpoint = \"https://otel.collector.example\"\n\
         headers = { \"x-api-key\" = \"secret:otel-key\", \"x-team\" = \"callgate\" }\n",
    ] {
        let result = check_telemetry(body);
        assert_valid(&result, "callgate.toml");
        assert!(
            !result.stderr.contains("warning"),
            "{body:?} warns:\n{}",
            result.stderr
        );
    }
}

#[test]
fn jrn_006_check_refuses_an_endpoint_that_could_send_spans_in_the_clear() {
    // Ruling 1: `http` only to a loopback address; `https` otherwise; any
    // other scheme, or no URL at all, is refused, at the key's line.
    for body in [
        "otlp_endpoint = \"http://collector.example:4318\"\n",
        "otlp_endpoint = \"http://10.0.0.5:4318\"\n",
        "otlp_endpoint = \"http://0.0.0.0:4318\"\n",
        "otlp_endpoint = \"ftp://127.0.0.1:4318\"\n",
        "otlp_endpoint = \"grpc://127.0.0.1:4317\"\n",
        "otlp_endpoint = \"127.0.0.1:4318\"\n",
        "otlp_endpoint = \"not a url\"\n",
    ] {
        let result = check_telemetry(body);
        assert_invalid(&result, "callgate.toml", Some(7));
        assert_mentions(&result.stderr, &["otlp_endpoint"]);
    }
}

#[test]
fn jrn_006_check_refuses_a_header_that_is_not_one() {
    // Ruling 4: each header is a name and a value, literal or `secret:<name>`.
    // A name that is not an HTTP token, a value with a line break, or a value
    // that is not a string is refused, at its line.
    for (body, key) in [
        (
            "otlp_endpoint = \"https://otel.example\"\nheaders = { \"x bad\" = \"v\" }\n",
            "x bad",
        ),
        (
            "otlp_endpoint = \"https://otel.example\"\nheaders = { \"x-a\" = \"v\\r\\nx-b: w\" }\n",
            "x-a",
        ),
        (
            "otlp_endpoint = \"https://otel.example\"\nheaders = { \"x-a\" = 3 }\n",
            "x-a",
        ),
        (
            "otlp_endpoint = \"https://otel.example\"\nheaders = \"x-a: v\"\n",
            "headers",
        ),
    ] {
        let result = check_telemetry(body);
        assert_invalid(&result, "callgate.toml", Some(8));
        assert_mentions(&result.stderr, &[key]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_006_a_made_up_tool_name_is_redacted_then_cut_before_it_is_exported() {
    // Every string from outside callgate is redacted, then cut (#146). A
    // name the model makes up is refused before the gate; the journal keeps
    // it redacted, then cut at 256 characters (`MAX_REJECTED_TOOL_CHARS`),
    // and its span's `gen_ai.tool.name` is bounded the same way. A client
    // message may be 8 MiB, so an uncut name could hold 2,048 queued spans
    // of megabytes each. The secret sits across the 256th character: a cut
    // before redaction would leave its start.
    let collector = Collector::start().await;
    let setup = Setup::new();
    setup.config("code", &telemetry(&collector, ""));
    let serve = setup.serve(&[], &[], None).await;
    let name = format!("svc.{}{TOKEN}{}", "x".repeat(248), "y".repeat(100_000));
    let refused = call(
        &serve.client,
        "call_tool",
        json!({"tool": name, "arguments": {}}),
    )
    .await;
    assert_eq!(
        refused["structuredContent"]["code"],
        json!("unknown_tool"),
        "{}",
        refused["structuredContent"]
    );
    serve.stop().await;

    let spans = spans(&collector, 1, 1).await;
    let names: Vec<&str> = named(&spans, "callgate.call")
        .iter()
        .filter_map(|s| s.attributes.get("gen_ai.tool.name").and_then(Value::as_str))
        .collect();
    assert_eq!(names.len(), 1, "one call span: {names:?}");
    assert!(names[0].starts_with("svc.xxxx"), "{:?}", &names[0][..40]);
    assert!(
        names[0].chars().count() <= 256,
        "a name of {} characters was exported",
        names[0].chars().count()
    );
    let bytes = received(&collector);
    // The name's `x`s run up to the secret: any start of it left after an
    // `x` is a cut made before redaction, however short.
    assert!(
        !contains(&bytes, "xt"),
        "the start of the secret was exported"
    );
    assert!(
        !contains(&bytes, &"y".repeat(64)),
        "the name was exported past the cut"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_006_a_call_refused_before_the_gate_exports_its_code() {
    // data.md, "OpenTelemetry spans": a call refused before the gate still
    // gets its `callgate.call` span, and a call that did not succeed carries
    // `callgate.error.code`, the model's code. Four refusals come before the
    // gate: a name that is no offered tool, arguments the tool's schema
    // refuses, and EXP-004's two calling modes (#227), a code-only tool
    // called directly and a direct-only one called from a script. None was
    // decided, so none has a verdict, and nothing reached `svc`.
    let collector = Collector::start().await;
    let setup = Setup::new();
    setup.config_with(
        "code",
        "code_only = [\"svc.fixed\"]\ndirect_only = [\"svc.whoami\"]",
        &telemetry(&collector, ""),
        300_000,
    );
    let serve = setup.serve(&[], &[], None).await;
    let mut codes = Vec::new();
    for (tool, arguments) in [
        ("svc.no-such", json!({})),
        ("svc.echo", json!({"text": 5})),
        ("svc.fixed", json!({})),
    ] {
        let refused = call(
            &serve.client,
            "call_tool",
            json!({"tool": tool, "arguments": arguments}),
        )
        .await;
        assert_eq!(refused["isError"], json!(true), "{tool}: {refused}");
        codes.push((json!(tool), refused["structuredContent"]["code"].clone()));
    }
    let run = script(
        &serve.client,
        "try:\n    svc.whoami()\nexcept PermissionError:\n    print('refused')\n",
    )
    .await;
    codes.push((json!("svc.whoami"), json!("not_callable_from_code")));
    serve.stop().await;

    assert_eq!(
        codes[..3],
        [
            (json!("svc.no-such"), json!("unknown_tool")),
            (json!("svc.echo"), json!("invalid_arguments")),
            (json!("svc.fixed"), json!("not_callable_directly")),
        ],
        "the refusals the model got"
    );
    assert_eq!(setup.downstream_tools(), Vec::<String>::new());
    let spans = spans(&collector, 4, 4).await;
    let runs = named(&spans, "callgate.run");
    let mut exported = Vec::new();
    for call in named(&spans, "callgate.call") {
        assert!(
            runs.iter()
                .any(|r| r.span_id == call.parent_span_id && r.trace_id == call.trace_id),
            "a call span with no run span: {call:#?}"
        );
        assert!(
            !call.attributes.contains_key("callgate.decision.verdict"),
            "the gate did not decide: {call:#?}"
        );
        exported.push((
            call.attributes["gen_ai.tool.name"].clone(),
            call.attributes
                .get("callgate.error.code")
                .cloned()
                .unwrap_or(Value::Null),
        ));
    }
    exported.sort_by_key(|e| e.0.to_string());
    codes.sort_by_key(|c| c.0.to_string());
    assert_eq!(exported, codes, "{spans:#?}");
    let script_run = run_span(&spans, &run);
    assert_eq!(calls_of(&spans, script_run).len(), 1, "{spans:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_006_a_call_cut_off_by_the_wall_time_still_exports_its_span() {
    // Criteria 1 and 4: a span per call, and each downstream call names its
    // own. A call still waiting when the run's wall time ends was sent with
    // its `traceparent`, so its span must reach the collector too, or the
    // server's trace has a parent no collector ever gets. It carries an
    // error code, as the journal records the call.
    let collector = Collector::start().await;
    let setup = Setup::new();
    setup.config_with_wall_ms("code", &telemetry(&collector, ""), 2_000);
    let serve = setup.serve(&[], &[], None).await;
    let answer = call(
        &serve.client,
        "execute_code",
        json!({"code": "svc.stall()\n"}),
    )
    .await;
    assert_eq!(
        answer["structuredContent"]["code"],
        json!("limit_exceeded"),
        "{answer}"
    );
    serve.stop().await;

    assert_eq!(setup.downstream_tools(), ["stall"]);
    let metas = setup.downstream_metas();
    let (trace, span) =
        traceparent(&metas[0]["traceparent"]).expect("a traceparent went downstream");
    let spans = collector
        .wait_for(LIMIT, |spans| spans.iter().any(|s| s.span_id == span))
        .await;
    let call = spans
        .iter()
        .find(|s| s.span_id == span)
        .expect("the call's span");
    assert_eq!(call.name, "callgate.call", "{call:#?}");
    assert_eq!(call.trace_id, trace, "{call:#?}");
    assert_eq!(
        call.attributes["gen_ai.tool.name"],
        json!("svc.stall"),
        "{call:#?}"
    );
    assert!(
        call.attributes.contains_key("callgate.error.code"),
        "{call:#?}"
    );
}

#[test]
fn jrn_006_check_refuses_a_header_callgate_sets_itself() {
    // Ruling 4, as for a server's `headers`: the headers that frame the
    // request are callgate's. `Content-Type` is the protobuf's, and `Host`,
    // `Content-Length` and `Connection` the HTTP client's. An operator's
    // value would send a second one, or a request the collector cannot read.
    for header in [
        "content-type",
        "Content-Type",
        "host",
        "content-length",
        "connection",
    ] {
        let result = check_telemetry(&format!(
            "otlp_endpoint = \"https://otel.example\"\nheaders = {{ \"{header}\" = \"v\" }}\n"
        ));
        assert_invalid(&result, "callgate.toml", Some(8));
        assert_mentions(&result.stderr, &[header]);
    }
}

/// One JSON-RPC message per line on `serve --stdio`, written and read by
/// hand, for requests whose `_meta` the test sets.
struct Raw {
    child: Child,
    stdin: tokio::process::ChildStdin,
    lines: tokio::io::Lines<tokio::io::BufReader<tokio::process::ChildStdout>>,
}

impl Raw {
    async fn start(mut command: Command) -> Raw {
        let mut child = command.spawn().expect("start callgate serve --stdio");
        let stdin = child.stdin.take().expect("stdin");
        let lines = tokio::io::BufReader::new(child.stdout.take().expect("stdout")).lines();
        let mut raw = Raw {
            child,
            stdin,
            lines,
        };
        raw.send(
            &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "raw", "version": "0"}}}),
        )
        .await;
        raw.until(1).await;
        raw.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
        raw
    }

    async fn send(&mut self, message: &Value) {
        let line = format!("{message}\n");
        self.stdin
            .write_all(line.as_bytes())
            .await
            .expect("write to serve");
    }

    /// `tools/call` of `tool` with `arguments` and `meta` as `_meta`: the
    /// response.
    async fn call(&mut self, id: u64, tool: &str, arguments: Value, meta: Value) -> Value {
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                          "params": {"name": tool, "arguments": arguments, "_meta": meta}}))
            .await;
        self.until(id).await.pop().expect("the response")
    }

    /// Every message up to and including the response with `id`.
    async fn until(&mut self, id: u64) -> Vec<Value> {
        let mut seen = Vec::new();
        loop {
            let line = tokio::time::timeout(LIMIT, self.lines.next_line())
                .await
                .unwrap_or_else(|_| panic!("no response {id} in time: {seen:?}"))
                .expect("read serve's stdout")
                .unwrap_or_else(|| panic!("serve closed stdout before response {id}: {seen:?}"));
            let message: Value =
                serde_json::from_str(&line).unwrap_or_else(|e| panic!("not JSON ({e}): {line:?}"));
            let done = message["id"] == json!(id);
            seen.push(message);
            if done {
                return seen;
            }
        }
    }

    async fn stop(mut self) {
        drop(self.stdin);
        if tokio::time::timeout(LIMIT, self.child.wait())
            .await
            .is_err()
        {
            let _ = self.child.start_kill();
            let _ = self.child.wait().await;
            panic!("serve did not exit within {LIMIT:?} of its stdin closing");
        }
    }
}

// --- the architect's review of #252 ----------------------------------------------------------

/// Finding 1: the exporter takes no proxy from the environment. With
/// `HTTP_PROXY`, `http_proxy`, `ALL_PROXY` and the rest pointing at a
/// second collector, every export, with its secret header, goes to the
/// endpoint, and the would-be proxy receives nothing (ruling 1: a header
/// never crosses a network unencrypted).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_006_spans_never_go_through_a_proxy() {
    let collector = Collector::start().await;
    let proxy = Collector::start().await;
    let setup = Setup::new();
    setup.config(
        "code",
        &telemetry(
            &collector,
            "headers = { \"x-api-key\" = \"secret:otel-key\" }\n",
        ),
    );
    let via = proxy.endpoint().to_owned();
    let mut env = vec![("CALLGATE_SECRET_OTEL_KEY", HEADER_SECRET)];
    for name in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        env.push((name, via.as_str()));
    }
    let serve = setup.serve(&[], &env, None).await;
    script(&serve.client, "svc.echo(text='a')\n").await;
    serve.stop().await;

    spans(&collector, 1, 1).await;
    assert!(!collector.exports().is_empty(), "the endpoint got nothing");
    assert_eq!(
        proxy.exports().len(),
        0,
        "the proxy got exports, with headers {:?}",
        proxy
            .exports()
            .iter()
            .map(|export| export.headers.clone())
            .collect::<Vec<_>>()
    );
}

/// Finding 6: `check` parses the endpoint as the exporter does. It refuses
/// one the exporter cannot parse, and one with a query or fragment, where
/// `/v1/traces` would land, at the key's line.
#[test]
fn jrn_006_check_refuses_an_endpoint_the_exporter_would_read_otherwise() {
    for body in [
        "otlp_endpoint = \"http://[::1]evil.com\"\n",
        "otlp_endpoint = \"http://127.0.0.1:4318/v1?x#y\"\n",
    ] {
        let result = check_telemetry(body);
        assert_invalid(&result, "callgate.toml", Some(7));
        assert_mentions(&result.stderr, &["otlp_endpoint"]);
    }
}

/// Finding 7: a call that breaks the sandbox protocol (here a name the
/// host never offered, with an escape sequence in it) is journaled as a
/// rejected call, and exports a `callgate.call` span too, in its run's
/// trace, with code `protocol_violation` and the name escaped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_006_a_protocol_violation_exports_a_call_span() {
    let collector = Collector::start().await;
    let setup = Setup::new();
    setup.config("code", &telemetry(&collector, ""));
    let worker = callgate_testkit::fake_worker::install_scripted(
        setup.path(),
        &[
            json!({"type": "call", "seq": 1, "tool": "nope\u{1b}[2J.x", "arguments": {},
                 "position": {"line": 1, "column": 1}}),
        ],
    );
    let serve = setup
        .serve(
            &[],
            &[("CALLGATE_WORKER", &worker.display().to_string())],
            None,
        )
        .await;
    let answer = call(&serve.client, "execute_code", json!({"code": "anything"})).await;
    assert_eq!(answer["isError"], json!(true), "{answer}");
    serve.stop().await;

    let spans = spans(&collector, 1, 1).await;
    let calls = named(&spans, "callgate.call");
    assert_eq!(calls.len(), 1, "{spans:#?}");
    let span = calls[0];
    assert_eq!(
        span.attributes.get("callgate.error.code"),
        Some(&json!("protocol_violation")),
        "{span:#?}"
    );
    let name = span
        .attributes
        .get("gen_ai.tool.name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(name.starts_with("nope"), "{span:#?}");
    assert!(!name.chars().any(char::is_control), "{name:?}");
    let run = named(&spans, "callgate.run")[0];
    assert_eq!(span.parent_span_id, run.span_id);
    assert_eq!(span.trace_id, run.trace_id);
    assert!(setup.downstream_tools().is_empty());
}
