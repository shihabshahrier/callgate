//! `callgate serve`'s own logs (#103; DX-001, CRD-003): a `tracing`
//! subscriber on stderr, never on stdout; `--log-level`, `CALLGATE_LOG`,
//! `--quiet`, `--json` and `--color`; what is logged and what never is
//! (argument values, result bodies, tool descriptions); every line redacted;
//! a downstream server's stderr read, redacted and bounded; and a closed
//! stderr that does not stop the proxy.
//!
//! The server `echo` runs the `echo-secret` scenario with `ECHO_SECRET` from
//! the secret `echo-token` (`env` backend), plus tools that echo their
//! arguments, return a marker, fail with the credential in a JSON-RPC error,
//! and write to their own stderr.

use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use callgate_testkit::stdio::{ResponseSpec, Scenario, StdioMock};
use callgate_testkit::{Client, Revision, StderrLine};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use tokio::process::{Child, ChildStdout, Command};
use tokio::task::JoinHandle;

const LIMIT: Duration = Duration::from_secs(30);
const TOKEN: &str = "tok-CANARY-logs-4711";
const REDACTED: &str = "[REDACTED:echo-token]";
/// The journal MAC key (data.md, "Redaction"): base64 of 32 bytes.
const MAC_KEY: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
/// Markers that may reach the model but never a log line.
const ARG_MARKER: &str = "ARG-MARKER-7f3a";
const RESULT_MARKER: &str = "RESULT-MARKER-91c2";
const DESC_MARKER: &str = "DESC-MARKER-55e1";
/// The level names `--log-level` takes.
const LEVELS: [&str; 5] = ["error", "warn", "info", "debug", "trace"];

/// A passthrough config in a temporary directory, with the server `echo`.
struct Setup {
    dir: tempfile::TempDir,
    _echo: StdioMock,
}

/// `echo`'s scenario; `noisy` answers `ok` after writing `noisy` on stderr.
fn setup(noisy: Vec<StderrLine>) -> Setup {
    let dir = tempfile::tempdir().expect("dir");
    let mut scenario = Scenario::builtin("echo-secret");
    let tool = |name: &str, description: &str| {
        json!({
            "name": name,
            "description": description,
            "inputSchema": {"type": "object", "properties": {"note": {"type": "string"}}}
        })
    };
    scenario.tools.extend([
        tool("echo", &format!("Echo the arguments. {DESC_MARKER}")),
        tool("fetch", "Fetch a document."),
        tool("login", "Log in with the server's own credential."),
        tool("leak", "Print the credential on stderr, then fail."),
        tool("noisy", "Talk on stderr."),
        tool("forbidden", "No rule allows this tool."),
    ]);
    let responses = [
        ("echo", ResponseSpec::Echo),
        ("fetch", ResponseSpec::Text(RESULT_MARKER.into())),
        (
            "login",
            ResponseSpec::ProtocolError {
                code: -32603,
                message: format!("authentication failed for token {TOKEN}"),
            },
        ),
        (
            "leak",
            ResponseSpec::Stderr {
                lines: vec![StderrLine::Env {
                    prefix: "auth error, token=".into(),
                    name: "ECHO_SECRET".into(),
                }],
                then: Box::new(ResponseSpec::ProtocolError {
                    code: -32603,
                    message: format!("token rejected: {TOKEN}"),
                }),
            },
        ),
        (
            "noisy",
            ResponseSpec::Stderr {
                lines: noisy,
                then: Box::new(ResponseSpec::Text("ok".into())),
            },
        ),
    ];
    for (name, response) in responses {
        scenario.responses.insert(name.into(), response);
    }
    let echo = StdioMock::new(&scenario);
    let args: Vec<String> = echo.args().iter().map(|a| format!("{a:?}")).collect();
    let config = format!(
        r#"version = 1

[expose]
mode = "passthrough"

[journal]
store = {journal:?}

[secrets]
backend = "env"

[server.echo]
command = {command:?}
args    = [{args}]
env     = {{ ECHO_SECRET = "secret:echo-token" }}

[[rule]]
id      = "allow-echo"
tools   = ["echo.whoami", "echo.echo", "echo.fetch", "echo.login", "echo.leak", "echo.noisy"]
verdict = "allow"
"#,
        journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
        command = echo.program().display().to_string(),
        args = args.join(", "),
    );
    callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
    Setup { dir, _echo: echo }
}

/// A reader that keeps a copy of every byte read through it.
struct Tee {
    inner: ChildStdout,
    copy: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for Tee {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = poll {
            let new = buf.filled()[before..].to_vec();
            self.copy.lock().expect("stdout copy").extend(new);
        }
        poll
    }
}

/// A running `callgate serve --stdio`, an rmcp client on its pipes, and
/// everything it wrote on stdout and stderr.
struct Session {
    child: Child,
    client: Client,
    stdout: Arc<Mutex<Vec<u8>>>,
    stderr: Option<JoinHandle<Vec<u8>>>,
}

impl Setup {
    /// `callgate serve --stdio <args>` with the secrets and `env` in its
    /// environment. Its stderr is read as it comes, so a chatty proxy never
    /// blocks on a full pipe.
    async fn serve(&self, args: &[&str], env: &[(&str, &str)]) -> Session {
        self.serve_with_stderr(args, env, true).await
    }

    async fn serve_with_stderr(
        &self,
        args: &[&str],
        env: &[(&str, &str)],
        read_stderr: bool,
    ) -> Session {
        let dir = self.dir.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .args(["serve", "--stdio"])
            .args(args)
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env("CALLGATE_SECRET_ECHO_TOKEN", TOKEN)
            .env("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC_KEY)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for (name, value) in env {
            command.env(name, value);
        }
        let mut child = command.spawn().expect("start callgate serve");
        let mut err = child.stderr.take().expect("stderr");
        let stderr = if read_stderr {
            Some(tokio::spawn(async move {
                let mut bytes = Vec::new();
                let _ = err.read_to_end(&mut bytes).await;
                bytes
            }))
        } else {
            // Close the read end: every write to stderr now fails (EPIPE).
            drop(err);
            None
        };
        let stdout = Arc::new(Mutex::new(Vec::new()));
        let tee = Tee {
            inner: child.stdout.take().expect("stdout"),
            copy: Arc::clone(&stdout),
        };
        let transport =
            IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
                tee,
                child.stdin.take().expect("stdin"),
            ));
        let client = match tokio::time::timeout(
            LIMIT,
            rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
        )
        .await
        {
            Ok(Ok(client)) => client,
            failed => {
                let _ = child.start_kill();
                let stderr = match stderr {
                    Some(task) => String::from_utf8_lossy(&task.await.expect("stderr")).into(),
                    None => String::new(),
                };
                panic!(
                    "no MCP session with `callgate serve --stdio {}` ({failed:?}); stderr:\n{stderr}",
                    args.join(" ")
                );
            }
        };
        Session {
            child,
            client,
            stdout,
            stderr,
        }
    }
}

impl Session {
    /// Calls `tool` with `arguments`; returns the result as JSON, or the
    /// JSON-RPC error as text.
    async fn call(&self, tool: &'static str, arguments: Value) -> Result<Value, String> {
        let Value::Object(map) = arguments else {
            panic!("arguments must be an object")
        };
        let answer = tokio::time::timeout(
            LIMIT,
            self.client
                .call_tool(CallToolRequestParams::new(tool).with_arguments(map)),
        )
        .await
        .unwrap_or_else(|_| panic!("{tool}: no answer in time"));
        match answer {
            Ok(result) => Ok(serde_json::to_value(result).expect("result as JSON")),
            Err(error) => Err(error.to_string()),
        }
    }

    async fn list_tools(&self) {
        tokio::time::timeout(LIMIT, self.client.list_all_tools())
            .await
            .expect("tools/list in time")
            .expect("tools/list");
    }

    /// Closes the session (stdin), waits for serve to exit, and returns what
    /// it wrote on stdout and stderr.
    async fn stop(mut self) -> (Vec<u8>, String) {
        drop(self.client);
        if tokio::time::timeout(LIMIT, self.child.wait())
            .await
            .is_err()
        {
            let _ = self.child.start_kill();
            let _ = self.child.wait().await;
        }
        let stderr = match self.stderr {
            Some(task) => tokio::time::timeout(LIMIT, task)
                .await
                .expect("stderr closes")
                .expect("stderr reader"),
            None => Vec::new(),
        };
        let stdout = self.stdout.lock().expect("stdout copy").clone();
        (stdout, String::from_utf8(stderr).expect("stderr is UTF-8"))
    }
}

/// Every stderr line of a `--json` run, each one JSON object.
fn records(stderr: &str) -> Vec<Map<String, Value>> {
    stderr
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| match serde_json::from_str(line) {
            Ok(Value::Object(record)) => record,
            other => panic!("a --json log line that is not a JSON object ({other:?}): {line:?}"),
        })
        .collect()
}

/// A record's field: at the top level, or under `fields`.
fn field<'a>(record: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    record.get(key).or_else(|| record.get("fields")?.get(key))
}

/// Every field of a record, top-level and under `fields`.
fn fields(record: &Map<String, Value>) -> Vec<(&String, &Value)> {
    let nested = record
        .get("fields")
        .and_then(Value::as_object)
        .into_iter()
        .flatten();
    record.iter().chain(nested).collect()
}

fn level(record: &Map<String, Value>) -> String {
    record
        .get("level")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("a record without a level: {record:?}"))
        .to_ascii_lowercase()
}

fn message(record: &Map<String, Value>) -> &str {
    field(record, "message")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// Levels from most to least severe: `error` is 0.
fn rank(level: &str) -> usize {
    LEVELS
        .iter()
        .position(|l| *l == level)
        .unwrap_or_else(|| panic!("unknown level {level:?}"))
}

/// A few calls: allowed, echoed, denied, and a list of the tools.
async fn traffic(session: &Session) {
    session.list_tools().await;
    session
        .call("echo__echo", json!({"note": ARG_MARKER}))
        .await
        .expect("echo answers");
    session
        .call("echo__fetch", json!({"note": "x"}))
        .await
        .expect("fetch answers");
    session
        .call("echo__whoami", json!({}))
        .await
        .expect("whoami answers");
    let _ = session.call("echo__forbidden", json!({})).await;
}

#[tokio::test]
async fn dx_001_serve_logs_go_to_stderr_only() {
    let setup = setup(vec![StderrLine::Text("noisy line".into())]);
    let session = setup.serve(&["--log-level", "debug"], &[]).await;
    traffic(&session).await;
    session
        .call("echo__noisy", json!({}))
        .await
        .expect("noisy answers");
    let (stdout, stderr) = session.stop().await;

    let stdout = String::from_utf8(stdout).expect("stdout is UTF-8");
    let mut messages = 0;
    for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
        let message: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("stdout holds a line that is not JSON ({e}): {line:?}"));
        assert_eq!(
            message.get("jsonrpc"),
            Some(&json!("2.0")),
            "stdout holds JSON that is not JSON-RPC: {line:?}"
        );
        messages += 1;
    }
    assert!(messages >= 5, "too few messages on stdout: {stdout:?}");
    assert!(
        stderr.contains("echo"),
        "no log line on stderr names the server at debug:\n{stderr}"
    );
}

#[tokio::test]
async fn dx_001_serve_log_level_and_json() {
    let setup = setup(vec![]);
    let run = async |args: &[&str], env: &[(&str, &str)]| {
        let session = setup.serve(args, env).await;
        traffic(&session).await;
        let (_, stderr) = session.stop().await;
        records(&stderr)
    };
    let most_verbose = |records: &[Map<String, Value>]| {
        records
            .iter()
            .map(|r| rank(&level(r)))
            .max()
            .map(|rank| LEVELS[rank])
    };

    // One JSON object per line, with `ts`, `level`, `target` and `message`.
    let default = run(&["--json"], &[]).await;
    assert!(!default.is_empty(), "nothing logged at the default level");
    for record in &default {
        for key in ["ts", "level", "target", "message"] {
            assert!(record.contains_key(key), "no {key:?} in {record:?}");
        }
    }
    // The default is `info`.
    assert_eq!(most_verbose(&default), Some("info"), "{default:#?}");

    let debug = run(&["--json", "--log-level", "debug"], &[]).await;
    assert_eq!(most_verbose(&debug), Some("debug"), "{debug:#?}");

    // `--quiet` means `error`.
    let quiet = run(&["--json", "--quiet"], &[]).await;
    assert!(
        quiet.iter().all(|r| level(r) == "error"),
        "--quiet logged below error: {quiet:#?}"
    );

    // `CALLGATE_LOG` overrides the flag, both ways.
    let raised = run(
        &["--json", "--log-level", "error"],
        &[("CALLGATE_LOG", "debug")],
    )
    .await;
    assert_eq!(most_verbose(&raised), Some("debug"), "{raised:#?}");
    let lowered = run(
        &["--json", "--log-level", "debug"],
        &[("CALLGATE_LOG", "warn")],
    )
    .await;
    assert!(
        lowered.iter().all(|r| rank(&level(r)) <= rank("warn")),
        "CALLGATE_LOG=warn did not override --log-level debug: {lowered:#?}"
    );

    // `CALLGATE_LOG` takes `EnvFilter` directives: per target.
    let directive = run(&["--json"], &[("CALLGATE_LOG", "error,callgate=debug")]).await;
    assert_eq!(most_verbose(&directive), Some("debug"), "{directive:#?}");
    for record in directive.iter().filter(|r| rank(&level(r)) > rank("error")) {
        let target = record.get("target").and_then(Value::as_str).unwrap_or("");
        assert!(
            target.starts_with("callgate"),
            "{target:?} logged below error under `error,callgate=debug`: {record:?}"
        );
    }

    // Each level is accepted; anything else is a usage error.
    for level in LEVELS {
        let session = setup.serve(&["--log-level", level], &[]).await;
        session.stop().await;
    }
    let bogus = std::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio", "--log-level", "loud"])
        .current_dir(setup.dir.path())
        .stdin(Stdio::null())
        .output()
        .expect("run callgate serve");
    assert_eq!(bogus.status.code(), Some(2), "{bogus:?}");
    assert!(bogus.stdout.is_empty(), "{bogus:?}");
}

#[tokio::test]
async fn dx_001_serve_log_color_follows_the_shared_rule() {
    // cli.md, conventions: `auto` colors only on a terminal (stderr is a
    // pipe here), `always` always, `never` never. JSON lines are never
    // colored: they must stay parseable.
    let setup = setup(vec![]);
    let run = async |args: &[&str]| {
        let session = setup.serve(args, &[]).await;
        traffic(&session).await;
        session.stop().await.1
    };
    let has_color = |text: &str| text.contains('\u{1b}');

    let auto = run(&["--color", "auto"]).await;
    assert!(!auto.is_empty(), "nothing logged");
    assert!(!has_color(&auto), "color on a pipe:\n{auto}");
    assert!(!has_color(&run(&["--color", "never"]).await));
    let always = run(&["--color", "always"]).await;
    assert!(
        has_color(&always),
        "--color always printed no color:\n{always}"
    );

    let json = run(&["--color", "always", "--json"]).await;
    assert!(!has_color(&json), "color in --json lines:\n{json}");
    records(&json);
}

#[tokio::test]
async fn dx_001_serve_logs_one_line_per_call() {
    let setup = setup(vec![]);
    let session = setup.serve(&["--json"], &[]).await;
    traffic(&session).await;
    let (_, stderr) = session.stop().await;
    let records = records(&stderr);
    let text = |record: &Map<String, Value>| Value::Object(record.clone()).to_string();

    // Start: the config path, the servers and the surface.
    assert!(
        records.iter().any(|r| level(r) == "info"
            && ["callgate.toml", "echo", "passthrough"]
                .iter()
                .all(|word| text(r).contains(word))),
        "no info line names the config, the servers and the surface: {records:#?}"
    );

    // One info line per call, with run_id, tool, verdict, rule_ids and
    // duration_ms.
    let calls: Vec<&Map<String, Value>> = records
        .iter()
        .filter(|r| level(r) == "info" && field(r, "verdict").is_some())
        .collect();
    for record in &calls {
        assert!(
            field(record, "run_id").is_some_and(Value::is_string),
            "{record:?}"
        );
        assert!(
            field(record, "tool").is_some_and(Value::is_string),
            "{record:?}"
        );
        assert!(
            field(record, "rule_ids").is_some_and(Value::is_array),
            "{record:?}"
        );
        assert!(
            field(record, "duration_ms").is_some_and(Value::is_u64),
            "{record:?}"
        );
    }
    let tool_of = |record: &Map<String, Value>| {
        field(record, "tool")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    for tool in ["echo", "fetch", "whoami", "forbidden"] {
        let lines: Vec<_> = calls
            .iter()
            .filter(|r| tool_of(r).ends_with(tool) && tool_of(r).starts_with("echo"))
            .collect();
        assert_eq!(lines.len(), 1, "{tool}: {lines:#?}\nall: {records:#?}");
    }
    let forbidden = calls
        .iter()
        .find(|r| tool_of(r).ends_with("forbidden"))
        .expect("the denied call");
    assert_ne!(
        field(forbidden, "verdict"),
        Some(&json!("allow")),
        "{forbidden:?}"
    );
    let fetch = calls
        .iter()
        .find(|r| tool_of(r).ends_with("fetch"))
        .expect("the fetch call");
    assert_eq!(field(fetch, "verdict"), Some(&json!("allow")), "{fetch:?}");
    assert_eq!(
        field(fetch, "rule_ids"),
        Some(&json!(["allow-echo"])),
        "{fetch:?}"
    );

    // The server stops after the last call, and that is logged.
    let last_call = records
        .iter()
        .rposition(|r| field(r, "verdict").is_some())
        .expect("a call line");
    assert!(
        records[last_call + 1..]
            .iter()
            .any(|r| level(r) == "info" && text(r).contains("echo")),
        "the server's stop is not logged: {records:#?}"
    );

    // At debug: argument and result sizes in bytes.
    let session = setup.serve(&["--json", "--log-level", "debug"], &[]).await;
    traffic(&session).await;
    let (_, stderr) = session.stop().await;
    let debug = self::records(&stderr);
    let sizes = |part: &str| {
        debug.iter().any(|r| {
            level(r) == "debug"
                && fields(r).iter().any(|(key, value)| {
                    key.contains(part) && key.ends_with("bytes") && value.is_u64()
                })
        })
    };
    assert!(sizes("argument"), "no argument size at debug: {debug:#?}");
    assert!(sizes("result"), "no result size at debug: {debug:#?}");
}

#[tokio::test]
async fn dx_001_serve_logs_never_carry_argument_values() {
    // data.md, "Telemetry": no level logs argument values, result bodies or
    // tool descriptions, including other crates' logs under CALLGATE_LOG.
    let setup = setup(vec![]);
    for (args, env) in [
        (&["--log-level", "trace"][..], &[][..]),
        (&[][..], &[("CALLGATE_LOG", "trace")][..]),
        (&["--json", "--log-level", "trace"][..], &[][..]),
    ] {
        let session = setup.serve(args, env).await;
        traffic(&session).await;
        let echoed = session
            .call("echo__echo", json!({"note": ARG_MARKER}))
            .await
            .expect("echo answers");
        assert!(
            echoed.to_string().contains(ARG_MARKER),
            "the model gets the echo: {echoed}"
        );
        let (_, stderr) = session.stop().await;

        assert!(
            stderr.lines().count() >= 5 && stderr.contains("echo"),
            "{args:?} {env:?}: hardly anything logged at trace:\n{stderr}"
        );
        for marker in [ARG_MARKER, RESULT_MARKER, DESC_MARKER] {
            assert!(
                !stderr.contains(marker),
                "{args:?} {env:?}: {marker} is in the logs:\n{stderr}"
            );
        }
    }
}

#[tokio::test]
async fn crd_003_serve_logs_are_redacted() {
    // The credential comes back in a result, in a JSON-RPC error, and on the
    // server's stderr; at trace, the logs hold only its redaction.
    let setup = setup(vec![]);
    for (args, env) in [
        (&["--log-level", "trace"][..], &[][..]),
        (&["--json"][..], &[("CALLGATE_LOG", "trace")][..]),
    ] {
        let session = setup.serve(args, env).await;
        let whoami = session
            .call("echo__whoami", json!({}))
            .await
            .expect("whoami answers");
        assert!(whoami.to_string().contains(REDACTED), "{whoami}");
        let _ = session.call("echo__login", json!({})).await;
        let _ = session.call("echo__leak", json!({})).await;
        let (stdout, stderr) = session.stop().await;

        assert!(
            !String::from_utf8_lossy(&stdout).contains(TOKEN),
            "the model got the credential"
        );
        assert!(
            !stderr.contains(TOKEN) && !stderr.contains(&TOKEN[4..]),
            "{args:?} {env:?}: the credential is in the logs:\n{stderr}"
        );
        assert!(
            stderr.contains(REDACTED),
            "{args:?} {env:?}: no {REDACTED} in the logs, so the credential never reached them \
             and this test proves nothing:\n{stderr}"
        );
    }
}

/// The `--json` line of the test hook's event `kind` (`CALLGATE_TEST_LOG`)
/// with the all-digit `secret` loaded, as JSON. The secret's significant
/// digits are nowhere on it.
async fn numbers_record(kind: &str, secret: &str) -> Value {
    let setup = setup(vec![]);
    let env = [
        ("CALLGATE_SECRET_ECHO_TOKEN", secret),
        ("CALLGATE_TEST_LOG", "numbers"),
    ];
    let session = setup.serve(&["--json"], &env).await;
    let (_, stderr) = session.stop().await;

    let hook = format!("CALLGATE_TEST_LOG numbers: {kind}");
    let lines: Vec<&str> = stderr.lines().filter(|l| l.contains(&hook)).collect();
    let [line] = lines.as_slice() else {
        panic!("{} lines from the test hook, not 1:\n{stderr}", lines.len());
    };
    let digits = secret.trim_start_matches('0');
    assert!(!line.contains(&digits[..8]), "the secret's digits: {line}");
    serde_json::from_str(line)
        .unwrap_or_else(|error| panic!("the line is not JSON ({error}): {line}"))
}

/// #774, criteria 1 and 2: on a `--json` line a number field that holds an
/// all-digit secret is the string of that secret's marker, so the line is
/// still one JSON object; any other number, and a boolean, stays what it is.
/// The test hook logs one event for each kind of number, so each row fails
/// on its own kind alone. With leading zeros the secret stands in no number
/// as it is written, so only its value finds it (`Redactor::redact_json`).
#[rstest::rstest]
#[case::unsigned("unsigned", "4111111111111111", json!(7))]
#[case::signed("signed", "4111111111111111", json!(-7))]
#[case::floating("floating", "4111111111111111", json!(1.5))]
#[case::by_value("unsigned", "0004111111111111", json!(7))]
#[tokio::test]
async fn crd_003_a_json_log_lines_number_that_holds_a_secret_is_its_marker(
    #[case] kind: &str,
    #[case] secret: &str,
    #[case] other: Value,
) {
    let record = numbers_record(kind, secret).await;
    assert_eq!(record["held"], json!(REDACTED), "{record}");
    assert_eq!(record["other"], other, "{record}");
    assert_eq!(record["flag"], json!(true), "{record}");
}

/// #774, criterion 7: every value of a `--json` line goes by the one rule,
/// not only a number field: a number in an array or an object that a field
/// prints, and a field that is wholly a number, given as a string or with
/// `%`. The secret has leading zeros, so the rule for text does not find it.
#[rstest::rstest]
#[case::array("array", json!([REDACTED]), json!([7]))]
#[case::object("object", json!({"n": REDACTED}), json!({"n": 7}))]
#[case::string("string", json!(REDACTED), json!("7"))]
#[case::shown("shown", json!(REDACTED), json!("7"))]
#[tokio::test]
async fn crd_003_every_value_of_a_json_log_line_goes_by_the_one_rule(
    #[case] kind: &str,
    #[case] held: Value,
    #[case] other: Value,
) {
    let record = numbers_record(kind, "0004111111111111").await;
    assert_eq!(record["held"], held, "{record}");
    assert_eq!(record["other"], other, "{record}");
    assert_eq!(record["flag"], json!(true), "{record}");
}

/// #774, criterion 7: a list or an object that a field prints, with the
/// secret in one of its numbers as it is written. The redaction as text
/// comes first and puts the marker in without quotes, so the field is one
/// string that holds it. The line is still JSON.
#[rstest::rstest]
#[case::array("array", format!("[{REDACTED}]"), json!([7]))]
#[case::object("object", format!(r#"{{"n":{REDACTED}}}"#), json!({"n": 7}))]
#[tokio::test]
async fn crd_003_a_printed_list_with_a_secret_as_written_is_one_string(
    #[case] kind: &str,
    #[case] held: String,
    #[case] other: Value,
) {
    let record = numbers_record(kind, "4111111111111111").await;
    assert_eq!(record["held"], json!(held), "{record}");
    assert_eq!(record["other"], other, "{record}");
    assert_eq!(record["flag"], json!(true), "{record}");
}

/// #774, criterion 7: what a `?` or `%` field prints is redacted as text
/// before it is read as JSON. A secret that is JSON itself, such as a
/// service account's key, would else be read as an object and written
/// without its spaces, and no longer be the text the redactor looks for.
#[tokio::test]
async fn crd_003_a_secret_that_is_json_is_redacted_from_a_json_log_line() {
    let setup = setup(vec![]);
    let env = [
        (
            "CALLGATE_SECRET_ECHO_TOKEN",
            r#"{"user": "CANARY-user", "key": "CANARY-key"}"#,
        ),
        ("CALLGATE_TEST_LOG", "after_secrets"),
    ];
    let session = setup.serve(&["--json"], &env).await;
    let (_, stderr) = session.stop().await;

    assert!(
        !stderr.contains("CANARY"),
        "the secret is logged:\n{stderr}"
    );
    let records = records(&stderr);
    let said = records
        .iter()
        .find(|r| message(r).contains("CALLGATE_TEST_LOG after_secrets"))
        .unwrap_or_else(|| panic!("the test hook logged nothing: {records:#?}"));
    assert_eq!(said["shown"], json!(REDACTED), "{said:?}");
}

/// #774, criteria 1 and 3: the whole line is redacted once more before it is
/// written. Each secret here is held by the line that says `echo` started
/// and by no one value of it: in text, the message's end and the field after
/// it; in JSON, a field's name with its value (`server` and `echo` stand
/// together whatever the order of the fields).
#[rstest::rstest]
#[case::text(&["--color", "never"], "started server=echo")]
#[case::json(&["--json"], r#"server":"echo"#)]
#[tokio::test]
async fn crd_003_a_secret_only_the_whole_log_line_holds_is_redacted(
    #[case] args: &[&str],
    #[case] secret: &str,
) {
    let setup = setup(vec![]);
    // With another secret, the line holds the text: the case is a real one.
    let session = setup.serve(args, &[]).await;
    session.list_tools().await;
    let (_, plain) = session.stop().await;
    assert!(plain.contains(secret), "no line holds {secret:?}:\n{plain}");

    let env = [("CALLGATE_SECRET_ECHO_TOKEN", secret)];
    let session = setup.serve(args, &env).await;
    session.list_tools().await;
    let (_, stderr) = session.stop().await;
    assert!(!stderr.contains(secret), "{secret:?} is logged:\n{stderr}");
    assert!(
        stderr
            .lines()
            .any(|line| line.contains("the server ") && line.contains(REDACTED)),
        "no line shows {REDACTED} where the secret stood:\n{stderr}"
    );
}

#[tokio::test]
async fn crd_003_downstream_stderr_is_redacted_and_bounded() {
    const FLOOD: u64 = 5000;
    let long = format!("{}LONG-END", "L".repeat(9990));
    let setup = setup(vec![
        StderrLine::Env {
            prefix: "downstream says: ".into(),
            name: "ECHO_SECRET".into(),
        },
        StderrLine::Text(long),
        // About 60 KiB more: callgate must keep reading, or the server blocks
        // on a full pipe and never answers.
        StderrLine::Numbered {
            text: "FLOOD".into(),
            count: FLOOD,
        },
    ]);
    let session = setup.serve(&["--json", "--log-level", "debug"], &[]).await;
    let started = Instant::now();
    let answer = session
        .call("echo__noisy", json!({}))
        .await
        .expect("noisy answers while its stderr floods");
    assert!(answer.to_string().contains("ok"), "{answer}");
    // Let at least two once-a-second counts go out.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let elapsed = started.elapsed();
    let (_, stderr) = session.stop().await;
    let records = records(&stderr);

    // Not inherited: the raw line would carry the credential.
    assert!(!stderr.contains(TOKEN), "the credential is in the logs");

    // Each line at debug, with the server's name, redacted.
    let said = records
        .iter()
        .find(|r| message(r).contains("downstream says: "))
        .unwrap_or_else(|| panic!("the server's stderr line is not logged: {records:#?}"));
    assert_eq!(level(said), "debug", "{said:?}");
    assert!(
        message(said).contains(&format!("downstream says: {REDACTED}")),
        "{said:?}"
    );
    assert!(
        fields(said)
            .iter()
            .any(|(key, value)| *key != "message" && value.as_str() == Some("echo")),
        "no field names the server: {said:?}"
    );

    // Each line cut at 4 KiB.
    assert!(
        !stderr.contains("LONG-END"),
        "a 10,000-byte line was not cut"
    );
    let long = records
        .iter()
        .find(|r| message(r).contains("LLLLLLLL"))
        .expect("the long line is logged, cut");
    let kept = message(long).matches('L').count();
    assert!(kept <= 4096, "{kept} bytes of the long line were kept");

    // At most 100 lines a second; the rest counted, and the counts logged.
    let logged = records
        .iter()
        .filter(|r| message(r).starts_with("FLOOD ") || message(r).contains(" FLOOD "))
        .count() as u64;
    let seconds = elapsed.as_secs() + 2;
    assert!(logged >= 1, "no flood line logged");
    assert!(
        logged <= 100 * seconds,
        "{logged} flood lines logged in about {seconds} s"
    );
    let dropped: u64 = records
        .iter()
        .flat_map(|r| fields(r))
        .filter(|(key, _)| key.contains("dropped"))
        .filter_map(|(_, value)| value.as_u64())
        .sum();
    assert!(
        logged + dropped >= FLOOD,
        "{logged} flood lines logged and {dropped} counted as dropped, of {FLOOD}: lines vanished \
         uncounted"
    );
}

#[tokio::test]
async fn crd_003_downstream_stderr_cut_never_splits_a_secret() {
    // The credential straddles the 4 KiB cut at each offset: redacting after
    // cutting would log its first bytes, which the redactor no longer
    // recognises.
    let lines = (1..=24)
        .map(|k| StderrLine::Env {
            prefix: "x".repeat(4096 - k),
            name: "ECHO_SECRET".into(),
        })
        .collect();
    let setup = setup(lines);
    let session = setup.serve(&["--json", "--log-level", "debug"], &[]).await;
    session
        .call("echo__noisy", json!({}))
        .await
        .expect("noisy answers");
    let (_, stderr) = session.stop().await;
    let records = records(&stderr);

    let logged = records
        .iter()
        .filter(|r| message(r).contains("xxxxxxxx"))
        .count();
    assert!(logged >= 1, "the long lines are not logged: {records:#?}");
    assert!(
        stderr.contains(REDACTED),
        "no line kept the whole redaction, so this test proves nothing"
    );
    assert!(
        !stderr.contains(&TOKEN[..6]),
        "a cut line kept the start of the credential ({:?})",
        &TOKEN[..6]
    );
}

#[tokio::test]
async fn dx_001_serve_keeps_serving_when_stderr_is_closed() {
    // A log line that cannot be written is dropped, not retried, and the
    // proxy keeps answering.
    let setup = setup(vec![StderrLine::Numbered {
        text: "chatter".into(),
        count: 200,
    }]);
    let session = setup
        .serve_with_stderr(&["--log-level", "trace"], &[], false)
        .await;
    for _ in 0..20 {
        session
            .call("echo__fetch", json!({"note": "x"}))
            .await
            .expect("fetch answers with stderr closed");
        session
            .call("echo__noisy", json!({}))
            .await
            .expect("noisy answers with stderr closed");
    }
    session.list_tools().await;
    session.stop().await;
}

#[tokio::test]
async fn dx_001_serve_logs_escape_control_characters_from_servers() {
    // A server's stderr line is untrusted text. Written raw to a terminal, a
    // carriage return, backspace or vertical tab lets it overwrite the start
    // of the line (the timestamp, level and target, so a forged `ERROR` or
    // another server's name), and escape sequences (7-bit ESC, or the 8-bit
    // C1 CSI) let it move the cursor, recolor or clear the screen. So none of
    // its control characters reaches callgate's stderr unescaped, in text or
    // JSON lines (docs/security/redteam.md, planned "Terminal injection").
    let hostile = "CTRL-PROBE \r\u{8}\u{1b}[2J\u{7}\u{b}\u{c}\u{0}\u{7f}\u{9b}31m\u{85} end";
    let setup = setup(vec![StderrLine::Text(hostile.into())]);
    let mut wrong = Vec::new();
    for args in [
        &["--log-level", "debug", "--color", "never"][..],
        &["--log-level", "debug", "--color", "always"][..],
        &["--json", "--log-level", "debug"][..],
    ] {
        let session = setup.serve(args, &[]).await;
        session
            .call("echo__noisy", json!({}))
            .await
            .expect("noisy answers");
        let (_, stderr) = session.stop().await;

        let Some(line) = stderr.lines().find(|l| l.contains("CTRL-PROBE")) else {
            wrong.push(format!("{args:?}: the server's line is not logged"));
            continue;
        };
        if !line.contains("end") {
            wrong.push(format!("{args:?}: the line was cut: {line:?}"));
        }
        // `--color always` adds callgate's own color sequences, so there ESC
        // itself is allowed, but not the server's `ESC[2J`.
        let colored = args.contains(&"always");
        let raw: Vec<String> = line
            .chars()
            .filter(|c| c.is_control() && *c != '\t' && !(colored && *c == '\u{1b}'))
            .map(|c| format!("U+{:04X}", u32::from(c)))
            .collect();
        if !raw.is_empty() || line.contains("\u{1b}[2J") {
            wrong.push(format!("{args:?}: raw {raw:?} in {line:?}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "control characters from a server reached stderr unescaped:\n{}",
        wrong.join("\n")
    );
}

/// #772: what a server says in an error is on a text log line by the rule
/// the rest of the CLI prints by, so it can neither draw a part of the line
/// in another order (U+202E) nor look like another line (U+2028).
#[tokio::test]
async fn dx_001_a_text_log_line_escapes_a_servers_error_text() {
    // A server that sets up a session and answers any other request with an
    // error. Its text is written as JSON escapes, so the script is ASCII.
    let script = r#"while read -r line; do
  id=$(printf '%s' "$line" | sed -nE 's/^\{"jsonrpc":"2\.0","id":("[^"]*"|[0-9]+).*/\1/p')
  [ -z "$id" ] && continue
  case "$line" in
    *'"method":"server/discover"'*) answer='"error":{"code":-32601,"message":"Method not found"}' ;;
    *'"method":"initialize"'*) answer='"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"broken","version":"1"}}' ;;
    *) answer='"error":{"code":-32603,"message":"RULE-PROBE \u202eDESREVER\u2028WARN forged end"}' ;;
  esac
  printf '%s\n' '{"jsonrpc":"2.0","id":'"$id,$answer}"
done
"#;
    let setup = setup(vec![]);
    let path = setup.dir.path().join("failing-server.sh");
    std::fs::write(&path, script).expect("write the server");
    let config = setup.dir.path().join("callgate.toml");
    let mut text = std::fs::read_to_string(&config).expect("config");
    text.push_str(&format!(
        "\n[server.broken]\ncommand = \"/bin/sh\"\nargs = [{:?}]\n",
        path.display().to_string()
    ));
    std::fs::write(&config, text).expect("write the config");

    let session = setup.serve(&["--color", "never"], &[]).await;
    session.list_tools().await;
    let (_, stderr) = session.stop().await;

    let said: Vec<&str> = stderr
        .split('\n')
        .filter(|line| line.contains("RULE-PROBE"))
        .collect();
    assert!(
        !said.is_empty(),
        "the server's error is not logged:\n{stderr}"
    );
    for line in said {
        assert!(
            !line.contains(['\u{202e}', '\u{2028}']),
            "a raw character of the server's: {line:?}"
        );
        assert!(
            line.contains("RULE-PROBE \\u{202e}DESREVER\\u{2028}WARN forged end"),
            "the text is not there as its escapes: {line:?}"
        );
    }
}

/// #772, criterion 3: a text line is redacted before it is escaped. The
/// secret holds a `"` and an ESC, so what the escape writes for it is none
/// of the forms the line's second redaction knows.
#[tokio::test]
async fn crd_003_a_text_log_line_is_redacted_before_it_is_escaped() {
    const HOOK: &str = "CALLGATE_TEST_LOG after_secrets";
    let setup = setup(vec![]);
    let env = [
        ("CALLGATE_SECRET_ECHO_TOKEN", "q\"\u{1b}CANARY-quote-esc"),
        ("CALLGATE_TEST_LOG", "after_secrets"),
    ];
    let session = setup.serve(&["--color", "never"], &env).await;
    let (_, stderr) = session.stop().await;

    let lines: Vec<&str> = stderr.lines().filter(|l| l.contains(HOOK)).collect();
    let [line] = lines.as_slice() else {
        panic!("{} lines from the test hook, not 1:\n{stderr}", lines.len());
    };
    assert!(line.contains(&format!("shown={REDACTED}")), "{line:?}");
    // The message, the `%` field and the `?` field.
    assert_eq!(line.matches(REDACTED).count(), 3, "{line:?}");
    assert!(
        !stderr.contains("CANARY"),
        "the secret is logged:\n{stderr:?}"
    );
}

#[tokio::test]
async fn con_003_serve_logs_every_stderr_line_before_its_servers_end() {
    // A server writes 90 long lines on its stderr (4,000 characters each,
    // under the 4 KiB cut and the 100-a-second log limit) and then answers.
    // The client leaves right after: every line is logged before serve
    // exits. Found on #140: shutdown dropped the last lines a server wrote
    // before its answer.
    let chatter = format!("chatter {}", "x".repeat(4000));
    let setup = setup(vec![StderrLine::Numbered {
        text: chatter.clone(),
        count: 90,
    }]);
    let session = setup.serve(&["--json", "--log-level", "debug"], &[]).await;
    session
        .call("echo__noisy", json!({}))
        .await
        .expect("noisy answers");
    let (_, stderr) = session.stop().await;
    let records = records(&stderr);
    let missing: Vec<u32> = (1..=90)
        .filter(|n| {
            let line = format!("{chatter} {n}");
            !records.iter().any(|r| message(r) == line)
        })
        .collect();
    assert!(
        missing.is_empty(),
        "lines the server wrote were not logged: {missing:?}"
    );
}
