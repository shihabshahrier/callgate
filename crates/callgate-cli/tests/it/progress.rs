//! EXP-001: what `callgate serve` forwards to a client from a downstream
//! server during a call (decision on #19):
//!
//! - **passthrough** forwards `notifications/progress` for an in-flight call,
//!   under the client's own `progressToken`, at most 10 per second per call
//!   (the excess dropped). Its `message` is untrusted server text: redacted
//!   (CRD-003), control characters escaped, and cut at 200 characters;
//! - **code mode** forwards nothing;
//! - **log messages** are not forwarded (callgate declares no `logging`).
//!
//! The server `svc` (a testkit stdio process, `Response::Notify`) reports
//! progress only when callgate's call to it carries a token, and its
//! credential reaches it from the `env` secret store.

use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{
    Heard, Listener, ListeningClient, Revision, call_tool_tracked, connect_http_listening,
};
use rmcp::RoleClient;
use rmcp::model::{CallToolRequestParams, ProgressNotificationParam, ProgressToken};
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};

const LIMIT: Duration = Duration::from_secs(60);
/// `svc`'s credential, which no forwarded message may carry.
const TOKEN: &str = "tok-CANARY-progress-41d7";

/// A config in `mode` with the server `svc`, every tool of it allowed.
struct Setup {
    dir: tempfile::TempDir,
    _svc: StdioMock,
}

impl Setup {
    fn new(mode: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(&scenario());
        let args: Vec<String> = svc.args().iter().map(|a| format!("{a:?}")).collect();
        let config = format!(
            r#"version = 1

[expose]
mode = "{mode}"

[journal]
store = {journal:?}

[secrets]
backend = "env"

[server.svc]
command = {command:?}
args    = [{args}]
env     = {{ ECHO_SECRET = "secret:svc-token" }}

[[rule]]
id      = "svc"
tools   = ["svc.*"]
verdict = "allow"
"#,
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = svc.program().display().to_string(),
            args = args.join(", "),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, _svc: svc }
    }

    /// `callgate serve <transport...>` in the setup's directory.
    fn command(&self, transport: &[&str]) -> Command {
        let dir = self.dir.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .arg("serve")
            .args(transport)
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env("CALLGATE_SECRET_SVC_TOKEN", TOKEN)
            .env(
                "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
            )
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        command
    }

    /// `serve --stdio` with an rmcp client that keeps what it hears.
    async fn stdio(&self) -> (Child, ListeningClient, Listener) {
        let mut child = self
            .command(&["--stdio"])
            .stdin(Stdio::piped())
            .spawn()
            .expect("start callgate serve --stdio");
        let transport =
            IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
                child.stdout.take().expect("stdout"),
                child.stdin.take().expect("stdin"),
            ));
        let listener = Listener::default();
        let client = tokio::time::timeout(
            LIMIT,
            rmcp::serve_client_with_lifecycle(
                listener.clone(),
                transport,
                Revision::V2026_07_28.lifecycle(),
            ),
        )
        .await
        .expect("handshake in time")
        .expect("handshake with callgate serve --stdio");
        (child, client, listener)
    }

    /// `serve --http` on a free loopback port, with an rmcp client of
    /// `revision` that keeps what it hears.
    async fn http(&self, revision: Revision) -> (Child, ListeningClient, Listener) {
        let mut child = self
            .command(&["--http", "127.0.0.1:0"])
            .stdin(Stdio::null())
            .spawn()
            .expect("start callgate serve --http");
        let mut lines = tokio::io::BufReader::new(child.stdout.take().expect("stdout")).lines();
        let line = tokio::time::timeout(LIMIT, lines.next_line())
            .await
            .expect("the listening line in time")
            .expect("read stdout")
            .expect(
                "serve --http printed no listening line: it did not start (its stderr is above)",
            );
        let url = line
            .strip_prefix("listening ")
            .unwrap_or_else(|| panic!("not a listening line: {line:?}"))
            .to_owned();
        let (client, listener) =
            tokio::time::timeout(LIMIT, connect_http_listening(&url, revision))
                .await
                .expect("connect in time")
                .expect("connect over HTTP");
        (child, client, listener)
    }
}

/// A progress notice of `svc`'s scenario.
fn progress(progress: u32, total: u32, message: &str) -> Value {
    json!({"progress": {"progress": progress, "total": total, "message": message}})
}

fn scenario() -> Scenario {
    let tool = |name: &str| {
        json!({"name": name, "description": format!("The {name} tool."),
               "inputSchema": {"type": "object", "properties": {}}})
    };
    // 50 notices at once, then a pause: far past 10 a second.
    let mut burst: Vec<Value> = (1..=50).map(|n| progress(n, 50, "burst")).collect();
    burst.push(json!({"wait": 1100}));
    Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [tool("steps"), tool("burst"), tool("dirty"), tool("chatty")],
            "responses": {
                // Three steps, 150 ms apart: within the rate bound.
                "steps": {"notify": {"notices": [
                    progress(1, 3, "step one"), {"wait": 150},
                    progress(2, 3, "step two"), {"wait": 150},
                    progress(3, 3, "step three"),
                ], "then": {"text": "done"}}},
                "burst": {"notify": {"notices": burst, "then": {"text": "done"}}},
                // The credential near the start, among control characters,
                // in a long message; then the credential across character
                // 200, so a cut before redaction would leak its start.
                "dirty": {"notify": {"notices": [
                    {"progress": {"progress": 1, "message": "token ", "message_env": "ECHO_SECRET",
                                  "message_suffix": format!(" \u{1b}[31mred\u{7}\r\nnext\u{0} \u{9b}2J{}", "x".repeat(300))}},
                    {"progress": {"progress": 2, "message": "y".repeat(190), "message_env": "ECHO_SECRET",
                                  "message_suffix": "z".repeat(50)}},
                ], "then": {"text": "done"}}},
                "chatty": {"notify": {"notices": [
                    {"log": {"level": "info", "data": "LOG-MARK-5c2a"}},
                    {"log": {"level": "error", "data": "LOG-MARK-5c2a error"}},
                    progress(1, 1, "chatty step"),
                ], "then": {"text": "done"}}}
            }
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

/// Calls `tool` with `arguments`; returns the token the client sent with
/// it and what the listener heard during the call.
async fn call(
    client: &ListeningClient,
    listener: &Listener,
    tool: &str,
    arguments: Value,
) -> (ProgressToken, Vec<Heard>) {
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    let before = listener.heard().len();
    let request = CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments);
    let (token, result) = tokio::time::timeout(LIMIT, call_tool_tracked(client, request))
        .await
        .unwrap_or_else(|_| panic!("{tool}: no answer in time"))
        .unwrap_or_else(|e| panic!("{tool}: {e}"));
    assert_ne!(result.is_error, Some(true), "{tool} failed: {result:?}");
    // A notification sent just before the answer may arrive just after it.
    tokio::time::sleep(Duration::from_millis(200)).await;
    (token, listener.heard()[before..].to_vec())
}

fn progress_of(heard: &[Heard]) -> Vec<ProgressNotificationParam> {
    heard
        .iter()
        .filter_map(|h| match h {
            Heard::Progress(p) => Some(p.clone()),
            Heard::Log { .. } => None,
        })
        .collect()
}

/// Ends a client and its `serve`: `--http` keeps listening, so it gets
/// SIGTERM.
async fn stop(mut child: Child, client: ListeningClient) {
    drop(client);
    if let Some(pid) = child.id()
        && tokio::time::timeout(Duration::from_secs(2), child.wait())
            .await
            .is_err()
    {
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status();
    }
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exp_001_passthrough_forwards_progress_under_the_clients_token() {
    let setup = Setup::new("passthrough");
    for (transport, revision) in [
        ("stdio", Revision::V2026_07_28),
        ("http", Revision::V2025_11_25),
        ("http", Revision::V2026_07_28),
    ] {
        let (child, client, listener) = if transport == "stdio" {
            setup.stdio().await
        } else {
            setup.http(revision).await
        };
        let what = format!("{transport} {}", revision.as_str());
        let (token, heard) = call(&client, &listener, "svc__steps", json!({})).await;
        // Put back in the order sent: rmcp's client hands each notification
        // to the `Listener` in a task of its own, so arrival order is not
        // kept. Wire order is checked over raw stdio, in
        // `exp_001_passthrough_forwards_at_most_10_progress_a_second`.
        let mut progress = progress_of(&heard);
        progress.sort_by(|a, b| a.progress.total_cmp(&b.progress));
        assert_eq!(progress.len(), 3, "{what}: every step: {heard:?}");
        for (n, (p, message)) in progress
            .iter()
            .zip(["step one", "step two", "step three"])
            .enumerate()
        {
            assert_eq!(
                p.progress_token, token,
                "{what}: the client's own token, not callgate's: {p:?}"
            );
            assert_eq!(p.progress, f64::from(u32::try_from(n + 1).expect("small")));
            assert_eq!(p.total, Some(3.0), "{what}: {p:?}");
            assert_eq!(p.message.as_deref(), Some(message), "{what}: {p:?}");
        }
        stop(child, client).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exp_001_passthrough_forwards_at_most_10_progress_a_second() {
    // 50 notifications at once, then the call runs on for 1.1 s: at most 10
    // reach the client, the excess dropped, in order. Read over raw stdio,
    // where line order is wire order: rmcp's client hands each notification
    // to its handler in a task of its own, so a burst can be recorded out of
    // order however callgate sent it.
    let setup = Setup::new("passthrough");
    let mut raw = Raw::start(&setup).await;
    raw.send(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                     "params": {"name": "svc__burst", "arguments": {},
                                "_meta": {"progressToken": "burst-1"}}}))
        .await;
    let messages = raw.until(2).await;
    raw.stop().await;
    let progress: Vec<&Value> = messages
        .iter()
        .filter(|m| m["method"] == "notifications/progress")
        .map(|m| &m["params"])
        .collect();
    assert!(
        (1..=10).contains(&progress.len()),
        "{} of 50 progress notifications were forwarded: {messages:?}",
        progress.len()
    );
    let values: Vec<f64> = progress
        .iter()
        .map(|p| p["progress"].as_f64().expect("a number"))
        .collect();
    assert!(
        values.windows(2).all(|pair| pair[0] < pair[1]),
        "out of order on the wire: {values:?}"
    );
    assert!(
        progress.iter().all(|p| p["progressToken"] == "burst-1"),
        "{progress:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exp_001_forwarded_progress_messages_are_redacted_escaped_and_cut() {
    let setup = Setup::new("passthrough");
    let (child, client, listener) = setup.stdio().await;
    let (_, heard) = call(&client, &listener, "svc__dirty", json!({})).await;
    let messages: Vec<String> = progress_of(&heard)
        .into_iter()
        .map(|p| p.message.unwrap_or_default())
        .collect();
    assert_eq!(messages.len(), 2, "{heard:?}");
    for message in &messages {
        assert!(
            !message.contains("CANARY") && !message.contains("tok-C"),
            "the credential, or its start, reached the client: {message:?}"
        );
        let control: Vec<char> = message.chars().filter(|c| c.is_control()).collect();
        assert!(
            control.is_empty(),
            "control characters {control:?} reached the client: {message:?}"
        );
        assert!(
            message.chars().count() <= 200,
            "{} characters, past 200: {message:?}",
            message.chars().count()
        );
    }
    // Found by content, not by position: the testkit `Listener` hands each
    // notification to rmcp's handler in a task of its own, so two can be
    // recorded in either order. The message that starts with the credential
    // shows the whole marker; the other is cut inside it.
    let first = messages
        .iter()
        .find(|m| m.starts_with("token "))
        .unwrap_or_else(|| panic!("no message starts with `token `: {messages:?}"));
    assert!(
        first.contains("[REDACTED:svc-token]"),
        "the credential is not redacted: {first:?}"
    );
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exp_001_code_mode_forwards_no_progress() {
    // Neither `call_tool` nor a script's call forwards the server's
    // progress, over stdio or HTTP.
    let setup = Setup::new("code");
    for transport in ["stdio", "http"] {
        let (child, client, listener) = if transport == "stdio" {
            setup.stdio().await
        } else {
            setup.http(Revision::V2025_11_25).await
        };
        let (_, via_call_tool) = call(
            &client,
            &listener,
            "call_tool",
            json!({"tool": "svc.steps", "arguments": {}}),
        )
        .await;
        let (_, via_script) = call(
            &client,
            &listener,
            "execute_code",
            json!({"code": "svc.steps()\nprint('ok')\n"}),
        )
        .await;
        for (path, heard) in [("call_tool", via_call_tool), ("execute_code", via_script)] {
            let forwarded: Vec<_> = progress_of(&heard)
                .into_iter()
                .filter(|p| p.message.as_deref().is_some_and(|m| m.contains("step")))
                .collect();
            assert!(
                forwarded.is_empty(),
                "{transport} {path} forwarded the server's progress: {forwarded:?}"
            );
        }
        stop(child, client).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exp_001_downstream_log_messages_are_not_forwarded() {
    let setup = Setup::new("passthrough");
    let (child, client, listener) = setup.stdio().await;
    let (_, heard) = call(&client, &listener, "svc__chatty", json!({})).await;
    let logs: Vec<&Heard> = heard
        .iter()
        .filter(|h| matches!(h, Heard::Log { .. }))
        .collect();
    assert!(logs.is_empty(), "log messages reached the client: {logs:?}");
    stop(child, client).await;
}

/// One JSON-RPC message per line on `serve --stdio`, written and read by
/// hand: rmcp's client gives every request a progress token, and these
/// requests need control over whether one is sent.
struct Raw {
    child: Child,
    stdin: tokio::process::ChildStdin,
    lines: tokio::io::Lines<tokio::io::BufReader<tokio::process::ChildStdout>>,
}

impl Raw {
    async fn start(setup: &Setup) -> Raw {
        let mut child = setup
            .command(&["--stdio"])
            .stdin(Stdio::piped())
            .spawn()
            .expect("start callgate serve --stdio");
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
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exp_001_progress_is_forwarded_only_when_the_client_asked() {
    // Without `_meta.progressToken`, the client gets no progress. With
    // one, a string here, every step comes back under exactly that token.
    let setup = Setup::new("passthrough");
    let mut raw = Raw::start(&setup).await;
    let progress = |messages: &[Value]| -> Vec<Value> {
        messages
            .iter()
            .filter(|m| m["method"] == "notifications/progress")
            .map(|m| m["params"].clone())
            .collect()
    };

    raw.send(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                     "params": {"name": "svc__steps", "arguments": {}}}))
        .await;
    let without = raw.until(2).await;
    assert!(
        progress(&without).is_empty(),
        "progress for a call that asked for none: {without:?}"
    );

    raw.send(&json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                     "params": {"name": "svc__steps", "arguments": {},
                                "_meta": {"progressToken": "raw-tok-9"}}}))
        .await;
    let with = raw.until(3).await;
    let forwarded = progress(&with);
    assert_eq!(forwarded.len(), 3, "{with:?}");
    for p in &forwarded {
        assert_eq!(p["progressToken"], json!("raw-tok-9"), "{p}");
    }
    raw.stop().await;
}
