//! A tool error's credential and the cuts on its way to the model (#146,
//! CRD-003, P0). Every string from outside callgate is redacted first, then
//! cut, and each cut drops a trailing partial match; the redactor matches
//! whole values, so a cut before it leaves a split credential in the clear.
//!
//! A tool error passes three cuts: the joined text at 2,000 characters
//! (`normalize`), the model error's `reason` at 1,024 bytes and its text
//! rendering at 1,024 bytes. The server `echo` gets its credential from the
//! secret store, and each tool `cut_<n>` fails with `n` zeros, a space and
//! that credential, so the sweeps put the credential across each cut
//! whatever the prefixes before it. It goes through `call_tool`, through a
//! script, and through a direct (passthrough) call. No 8-character prefix of
//! it may reach the model, the journal or the logs.
//!
//! An HTTP server's error body goes the same way: an HTTP 400 with an 8 KB
//! body after the session is set up is cut to the 500 characters a
//! server's message gets, in `doctor`'s text and `--json` and in `serve`'s
//! logs.

use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{ResponseSpec, Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::{CallToolRequestParams, MetaObject, RequestMetaObject};
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

const LIMIT: Duration = Duration::from_secs(60);
/// How long a [`Project`]'s `serve` may take to answer the handshake
/// (#364). The start is setup here, not what these tests check, and it grows
/// with the loaded secrets. In a debug build on `main` `3d6f1b3e`, at load
/// 8, it takes 0.06 s with a 32-character secret and 10 s with a
/// 62,000-character one; `Redactor::new` alone takes 3.6 s for that secret.
/// With the 62,000 characters, on this box's 8 cores: 7.2 s alone at load
/// 4, 10.8 to 12.8 s with 8 copies at once, 18 to 24 s with 16. That is
/// about 45 s at load 50, and the one failure seen (62 s, at load 25 to
/// 35) fits [`LIMIT`] plus setup. 180 s holds to a load of about 150. A
/// `serve` that never answers still fails here, naming the step, before
/// CI kills the test at 5 minutes.
const START: Duration = Duration::from_secs(180);
/// The credential: 32 characters, as in the architect's repro.
const TOKEN: &str = "tok-CANARY-rvstraddle-0123456789";
/// The journal MAC key (data.md, "Redaction"): base64 of 32 bytes.
const MAC_KEY: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

/// The zero counts: around the 1,024-byte cuts (with up to 120 bytes of
/// prefix before the tool's message) and around the 2,000-character cut.
fn offsets() -> Vec<usize> {
    (880..=1030).chain(1950..=2005).collect()
}

/// The prefixes of `secret` of 8 characters or more that `text` holds.
fn partial_secrets(text: &str, secret: &str) -> Vec<String> {
    (8..=secret.len())
        .map(|n| &secret[..n])
        .filter(|prefix| text.contains(prefix))
        .map(str::to_owned)
        .collect()
}

/// A config in `mode` whose server `echo` has a tool `cut_<n>` for each
/// offset, every one allowed.
struct Setup {
    dir: tempfile::TempDir,
    _echo: StdioMock,
}

impl Setup {
    fn new(mode: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let mut scenario = Scenario::builtin("echo-secret");
        for n in offsets() {
            let name = format!("cut_{n}");
            scenario.tools.push(json!({
                "name": name,
                "description": "Fails with a long message that ends in the credential.",
                "inputSchema": {"type": "object", "properties": {}, "required": []}
            }));
            scenario.responses.insert(
                name,
                ResponseSpec::ToolError(format!("{} {TOKEN}", "0".repeat(n))),
            );
        }
        let echo = StdioMock::new(&scenario);
        let args: Vec<String> = echo.args().iter().map(|a| format!("{a:?}")).collect();
        let config = format!(
            r#"version = 1

[expose]
mode = "{mode}"

[journal]
store = {journal:?}

[secrets]
backend = "env"

[server.echo]
command = {command:?}
args    = [{args}]
env     = {{ ECHO_SECRET = "secret:echo-token" }}

[[rule]]
id      = "cuts"
tools   = ["echo.*"]
verdict = "allow"
"#,
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = echo.program().display().to_string(),
            args = args.join(", "),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, _echo: echo }
    }

    /// `callgate serve --stdio` with the credential in its store, logging
    /// at debug, a client on its pipes, and a task reading its logs.
    async fn serve(&self) -> (Child, Client, JoinHandle<String>) {
        let dir = self.dir.path();
        let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio", "--log-level", "debug"])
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
            .kill_on_drop(true)
            .spawn()
            .expect("start callgate serve");
        let mut stderr = child.stderr.take().expect("stderr");
        let logs = tokio::spawn(async move {
            let mut text = String::new();
            let _ = stderr.read_to_string(&mut text).await;
            text
        });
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
        (child, client, logs)
    }

    /// Every byte of the journal: the database and its WAL.
    fn journal(&self) -> String {
        let mut bytes = Vec::new();
        for name in ["journal.db", "journal.db-wal"] {
            if let Ok(more) = std::fs::read(self.dir.path().join(name)) {
                bytes.extend(more);
            }
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

/// `tool` with `arguments`: the whole answer the model gets, as JSON text.
async fn call(client: &rmcp::Peer<RoleClient>, tool: &str, arguments: Value) -> String {
    let mut request = CallToolRequestParams::new(tool.to_owned());
    request.arguments = arguments.as_object().cloned();
    let answer = tokio::time::timeout(LIMIT, client.call_tool(request))
        .await
        .expect("an answer in time")
        .expect("a tool result, not a protocol error");
    serde_json::to_string(&answer).expect("json")
}

/// Stops `child` (its stdin closed, so it flushes the journal) and returns
/// what it logged.
async fn stop(mut child: Child, client: impl Sized, logs: JoinHandle<String>) -> String {
    drop(client);
    let _ = tokio::time::timeout(LIMIT, child.wait()).await;
    tokio::time::timeout(LIMIT, logs)
        .await
        .expect("serve's stderr closes")
        .expect("the log reader")
}

/// The model's answers, the journal and the logs hold no part of the
/// credential; `answers` pairs each offset with its answer.
fn assert_no_partial_secret(setup: &Setup, answers: &[(usize, String)], logs: &str) {
    let mut leaks = Vec::new();
    for (n, answer) in answers {
        let found = partial_secrets(answer, TOKEN);
        if let Some(longest) = found.last() {
            leaks.push(format!("{n} zeros: the model got {longest:?}"));
        }
    }
    for (what, text) in [
        ("the journal", setup.journal()),
        ("the logs", logs.to_owned()),
    ] {
        if let Some(longest) = partial_secrets(&text, TOKEN).last() {
            leaks.push(format!("{what} holds {longest:?}"));
        }
    }
    assert!(
        leaks.is_empty(),
        "part of the credential got through:\n{}",
        leaks.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_003_a_tool_error_split_by_a_cut_never_reaches_the_model_through_call_tool() {
    let setup = Setup::new("code");
    let (child, client, logs) = setup.serve().await;
    let mut answers = Vec::new();
    for n in offsets() {
        let answer = call(
            &client,
            "call_tool",
            json!({"tool": format!("echo.cut_{n}"), "arguments": {}}),
        )
        .await;
        assert!(
            answer.contains("0000"),
            "{n} zeros: the error is not shown: {answer}"
        );
        answers.push((n, answer));
    }
    let logs = stop(child, client, logs).await;
    assert_no_partial_secret(&setup, &answers, &logs);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_003_a_tool_error_split_by_a_cut_never_reaches_the_model_through_a_script() {
    // The script catches each `ToolError` and prints its message, ten calls
    // a script so the output stays under `output_kb`.
    let setup = Setup::new("code");
    let (child, client, logs) = setup.serve().await;
    let mut answers = Vec::new();
    for chunk in offsets().chunks(10) {
        let mut code = String::new();
        for n in chunk {
            code.push_str(&format!(
                "try:\n    echo.cut_{n}()\nexcept Exception as error:\n    print('{n}:', error)\n"
            ));
        }
        let answer = call(&client, "execute_code", json!({"code": code})).await;
        assert!(
            answer.contains("0000"),
            "{chunk:?}: no error was printed: {answer}"
        );
        answers.push((chunk[0], answer));
    }
    let logs = stop(child, client, logs).await;
    assert_no_partial_secret(&setup, &answers, &logs);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_003_a_tool_error_split_by_a_cut_never_reaches_the_model_through_a_direct_call() {
    let setup = Setup::new("passthrough");
    let (child, client, logs) = setup.serve().await;
    let mut answers = Vec::new();
    for n in offsets() {
        let answer = call(&client, &format!("echo__cut_{n}"), json!({})).await;
        assert!(
            answer.contains("0000"),
            "{n} zeros: the error is not shown: {answer}"
        );
        answers.push((n, answer));
    }
    let logs = stop(child, client, logs).await;
    assert_no_partial_secret(&setup, &answers, &logs);
}

#[test]
fn crd_003_the_offsets_put_the_credential_across_every_cut() {
    // The sweep is wide enough: for every prefix of up to 120 bytes, some
    // offset puts the credential across each 1,024-byte cut, and some across
    // the 2,000-character cut with no prefix.
    let offsets = offsets();
    let across = |cut: usize, prefix: usize| {
        offsets
            .iter()
            .any(|n| prefix + n + 1 < cut && cut < prefix + n + 1 + TOKEN.len())
    };
    for prefix in 0..=120 {
        assert!(
            across(1024, prefix),
            "no offset splits the credential at 1,024 after {prefix}"
        );
    }
    assert!(across(2000, 0), "no offset splits the credential at 2,000");
}

/// What a large HTTP error body holds: 8,000 `B`s, then a marker that a cut
/// at 500 characters never keeps.
const BODY_FILL: char = 'B';
const BODY_TAIL: &str = "TAIL-OF-THE-BODY-146";

/// The credential callgate sends the HTTP server (`Authorization`), which
/// the server's error body quotes.
const WEB_TOKEN: &str = "tok-CANARY-http-body-5e0b17";

/// A Streamable HTTP MCP server on 127.0.0.1 that sets up the session,
/// then answers `tools/list` with HTTP 400 and a large text body that
/// starts by quoting the request's `Authorization` header. Returns its URL.
async fn bad_request_server() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listen");
    let url = format!("http://{}/mcp", listener.local_addr().expect("address"));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve_http_connection(stream));
        }
    });
    url
}

/// Answers the requests on one connection (keep-alive) until it closes.
async fn serve_http_connection(mut stream: tokio::net::TcpStream) {
    use tokio::io::AsyncWriteExt as _;
    let mut buffer = Vec::new();
    loop {
        // One request: the head, then `Content-Length` bytes of body.
        let head_end = loop {
            if let Some(at) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                break at + 4;
            }
            let mut chunk = [0u8; 4096];
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            }
        };
        let raw_head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
        let head = raw_head.to_lowercase();
        let header = |name: &str| {
            raw_head.lines().find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.trim()
                    .eq_ignore_ascii_case(name)
                    .then(|| value.trim().to_owned())
            })
        };
        let length: usize = header("content-length")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        while buffer.len() < head_end + length {
            let mut chunk = [0u8; 4096];
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            }
        }
        let body: Value =
            serde_json::from_slice(&buffer[head_end..head_end + length]).unwrap_or(Value::Null);
        buffer.drain(..head_end + length);
        let method = body["method"].as_str().unwrap_or_default().to_owned();
        let id = body["id"].clone();
        let (status, content_type, text) = if !head.starts_with("post ") {
            ("405 Method Not Allowed", "text/plain", String::new())
        } else if method == "initialize" {
            let result = json!({"jsonrpc": "2.0", "id": id, "result": {
                "protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "web", "version": "1"}}});
            ("200 OK", "application/json", result.to_string())
        } else if id.is_null() {
            ("202 Accepted", "text/plain", String::new())
        } else if method == "tools/list" {
            let mut text = format!(
                "rejected authorization {} ",
                header("authorization").unwrap_or_default()
            );
            text.extend(std::iter::repeat_n(BODY_FILL, 8000));
            text.push_str(BODY_TAIL);
            ("400 Bad Request", "text/plain", text)
        } else {
            // `server/discover` and anything else: method not found.
            let error = json!({"jsonrpc": "2.0", "id": id,
                               "error": {"code": -32601, "message": "Method not found"}});
            ("200 OK", "application/json", error.to_string())
        };
        let response = format!(
            "HTTP/1.1 {status}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\n\r\n{text}",
            text.len()
        );
        if stream.write_all(response.as_bytes()).await.is_err() {
            return;
        }
    }
}

/// How much of the error body `text` holds: the longest run of
/// [`BODY_FILL`], and whether its tail is there.
fn body_shown(text: &str) -> (usize, bool) {
    let longest = text
        .split(|c| c != BODY_FILL)
        .map(str::len)
        .max()
        .unwrap_or(0);
    (longest, text.contains(BODY_TAIL))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_003_an_http_error_body_is_cut_in_doctor_and_the_logs() {
    // #146, criterion 2: rmcp puts the whole body of an HTTP 4xx in its
    // error, and `TransportSend` passed it on neither redacted nor cut. It
    // is a server's message: redacted, and at most 500 characters of it
    // shown. The body quotes the credential callgate sent.
    let url = bad_request_server().await;
    let dir = tempfile::tempdir().expect("dir");
    callgate_testkit::home::write_config(
        &dir.path().join("callgate.toml"),
        &format!(
            "version = 1\n\n[expose]\nmode = \"passthrough\"\n\n[journal]\nstore = {:?}\n\n[secrets]\nbackend = \"env\"\n\n[server.web]\nurl = {url:?}\nheaders = {{ Authorization = \"secret:web-token\" }}\n",
            format!("sqlite:{}", dir.path().join("journal.db").display())
        ),
    );
    let mut problems = Vec::new();

    for json in [false, true] {
        let mut args = vec!["doctor", "--timeout", "3s", "--color", "never"];
        if json {
            args.push("--json");
        }
        let run = crate::support::callgate_with_env(
            dir.path(),
            dir.path(),
            &[("CALLGATE_SECRET_WEB_TOKEN", WEB_TOKEN)],
            &args,
        );
        let what = args.join(" ");
        assert_eq!(run.code, Some(1), "{what}: {}\n{}", run.stdout, run.stderr);
        let all = format!("{}{}", run.stdout, run.stderr);
        let (longest, tail) = body_shown(&all);
        assert!(
            longest > 0,
            "{what}: the server's error is not shown:\n{all}"
        );
        if longest > 500 || tail {
            problems.push(format!(
                "{what}: {longest} characters of the body shown, tail {tail}"
            ));
        }
        if let Some(found) = partial_secrets(&all, WEB_TOKEN).last() {
            problems.push(format!("{what}: shows the credential {found:?}"));
        }
        // The server got the credential and quoted it: the redaction is
        // what keeps it out.
        assert!(
            all.contains("rejected authorization") && all.contains("[REDACTED:web-token]"),
            "{what}: the body's quote of the credential is not shown redacted:\n{}",
            &all[..all.len().min(2000)]
        );
    }

    // `serve` lists the server for the client and logs why it could not.
    let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio", "--log-level", "debug"])
        .current_dir(dir.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir.path())
        .env("TMPDIR", dir.path())
        .env("CALLGATE_SECRET_WEB_TOKEN", WEB_TOKEN)
        .env("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC_KEY)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("serve");
    let mut stderr = child.stderr.take().expect("stderr");
    let logs = tokio::spawn(async move {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text).await;
        text
    });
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
    .expect("handshake");
    let _ = tokio::time::timeout(LIMIT, client.list_all_tools()).await;
    let logs = stop(child, client, logs).await;
    let (longest, tail) = body_shown(&logs);
    assert!(longest > 0, "serve did not log the server's error:\n{logs}");
    if longest > 500 || tail {
        problems.push(format!(
            "serve's logs: {longest} characters of the body shown, tail {tail}"
        ));
    }
    if let Some(found) = partial_secrets(&logs, WEB_TOKEN).last() {
        problems.push(format!("serve's logs show the credential {found:?}"));
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

// --- #147's review, item 5, and the wiring of each fix ---------------------------------
//
// A cut that redaction comes before is safe when the secret is whole in
// the text. A cut made earlier (by the worker, at stderr's 64 KiB read)
// leaves a partial secret that only a partial drop removes, and these
// tests see it only when a long loaded secret comes first: redacting it
// shrinks the text, so the partial lands below the later cut and reaches
// what is shown. The wiring tests check, through `serve`, each place a fix
// is connected: they fail when that one connection is removed.

/// A loaded secret of `len` characters.
fn long_secret(len: usize) -> String {
    let alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
    let mut secret = String::from("tok-LONG-");
    while secret.len() < len {
        secret.push_str(alphabet);
    }
    secret.truncate(len);
    secret
}

/// A config in `mode` whose server `echo` holds two loaded secrets, a long
/// one (`long-token`) and [`TOKEN`] (`short-token`), plus `extra` servers
/// and an allow-all rule.
struct Project {
    dir: tempfile::TempDir,
    long: String,
    _echo: StdioMock,
    /// What the running `serve` has logged so far.
    seen: std::sync::Arc<std::sync::Mutex<String>>,
    /// Where the secrets are.
    secrets: Secrets,
}

/// The secrets backend a [`Project`] uses.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Secrets {
    /// `env`: `serve` gets them as `CALLGATE_SECRET_*` variables.
    Env,
    /// `file`: a mode-600 `secrets.toml` in the project. For secrets over
    /// macOS's 16 KiB limit on `env` values, which `serve` hands to itself
    /// over a pipe when it re-execs (#111, #201).
    File,
}

impl Project {
    fn new(mode: &str, long_len: usize, extra: &str) -> Project {
        Project::with_scenario(mode, long_len, extra, Secrets::Env, |_| {})
    }

    /// [`Project::new`], with the secrets in `secrets` and `edit` changing
    /// the echo server's scenario.
    fn with_scenario(
        mode: &str,
        long_len: usize,
        extra: &str,
        secrets: Secrets,
        edit: impl FnOnce(&mut Scenario),
    ) -> Project {
        let dir = tempfile::tempdir().expect("dir");
        let mut scenario = Scenario::builtin("echo-secret");
        scenario.tools.push(json!({
            "name": "strict",
            "description": "Takes integer arguments only.",
            "inputSchema": {"type": "object", "additionalProperties": {"type": "integer"}}
        }));
        edit(&mut scenario);
        let echo = StdioMock::new(&scenario);
        let args: Vec<String> = echo.args().iter().map(|a| format!("{a:?}")).collect();
        let backend = match secrets {
            Secrets::Env => "backend = \"env\"".to_owned(),
            Secrets::File => format!(
                "backend = \"file\"\nfile = {:?}",
                dir.path().join("secrets.toml").display().to_string()
            ),
        };
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"{mode}\"\n\n[journal]\nstore = {:?}\n\n[secrets]\n{backend}\n\n\
             [server.echo]\ncommand = {:?}\nargs = [{}]\nenv = {{ L = \"secret:long-token\", S = \"secret:short-token\" }}\n\n{extra}\n\
             [[rule]]\nid = \"all\"\ntools = [\"*\"]\nverdict = \"allow\"\n",
            format!("sqlite:{}", dir.path().join("journal.db").display()),
            echo.program().display().to_string(),
            args.join(", "),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        let long = long_secret(long_len);
        if secrets == Secrets::File {
            let file = dir.path().join("secrets.toml");
            std::fs::write(
                &file,
                format!(
                    "\"long-token\" = \"{long}\"\n\"short-token\" = \"{TOKEN}\"\n\
                     \"callgate.journal-mac\" = \"{MAC_KEY}\"\n"
                ),
            )
            .expect("secrets.toml");
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 600");
        }
        Project {
            dir,
            long,
            _echo: echo,
            seen: std::sync::Arc::default(),
            secrets,
        }
    }

    /// `serve --stdio --log-level debug` with both secrets, plus `env`, and
    /// a client (named `client_name`, when given) on its pipes.
    async fn serve(
        &self,
        env: &[(&str, &str)],
        client_name: Option<&str>,
    ) -> (
        Child,
        rmcp::service::RunningService<RoleClient, rmcp::model::ClientConfig>,
        JoinHandle<String>,
    ) {
        let dir = self.dir.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        // First, so nothing set below is cleared.
        command.env_clear();
        if self.secrets == Secrets::Env {
            command
                .env("CALLGATE_SECRET_LONG_TOKEN", &self.long)
                .env("CALLGATE_SECRET_SHORT_TOKEN", TOKEN)
                .env("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC_KEY);
        }
        let mut child = command
            .args(["serve", "--stdio", "--log-level", "debug"])
            .current_dir(dir)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("start callgate serve");
        let mut stderr = child.stderr.take().expect("stderr");
        let seen = std::sync::Arc::clone(&self.seen);
        seen.lock().expect("seen").clear();
        let logs = tokio::spawn(async move {
            let mut bytes = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                match stderr.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        bytes.extend_from_slice(&chunk[..n]);
                        *seen.lock().expect("seen") = String::from_utf8_lossy(&bytes).into_owned();
                    }
                }
            }
            String::from_utf8_lossy(&bytes).into_owned()
        });
        let transport =
            IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
                child.stdout.take().expect("stdout"),
                child.stdin.take().expect("stdin"),
            ));
        let mut info = rmcp::model::ClientConfig::default();
        if let Some(name) = client_name {
            info.client_info = rmcp::model::Implementation::new(name, "1");
        }
        let client = tokio::time::timeout(
            START,
            rmcp::serve_client_with_lifecycle(info, transport, Revision::V2026_07_28.lifecycle()),
        )
        .await
        .expect("handshake in time")
        .expect("handshake with callgate serve --stdio");
        (child, client, logs)
    }

    fn journal(&self) -> String {
        let mut bytes = Vec::new();
        for name in ["journal.db", "journal.db-wal"] {
            if let Ok(more) = std::fs::read(self.dir.path().join(name)) {
                bytes.extend(more);
            }
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// `callgate runs list` and `runs list --json` on this project's journal.
    fn runs_views(&self) -> String {
        let mut out = String::new();
        for args in [&["runs", "list"][..], &["runs", "list", "--json"]] {
            let run =
                crate::support::callgate_with_env(self.dir.path(), self.dir.path(), &[], args);
            out.push_str(&run.stdout);
            out.push_str(&run.stderr);
        }
        out
    }
}

/// The suffixes of `secret` of 8 characters or more that `text` holds:
/// what a front cut leaves.
fn partial_suffixes(text: &str, secret: &str) -> Vec<String> {
    (0..=secret.len() - 8)
        .map(|n| &secret[n..])
        .filter(|suffix| text.contains(suffix))
        .map(str::to_owned)
        .collect()
}

/// Where part of [`TOKEN`] (its start, or its end after a front cut) shows
/// in each place, as a list of problems.
fn leaks(places: &[(String, String)]) -> Vec<String> {
    places
        .iter()
        .filter_map(|(what, text)| {
            let start = partial_secrets(text, TOKEN).pop();
            let end = || partial_suffixes(text, TOKEN).into_iter().next();
            start.or_else(end).map(|found| format!("{what}: {found:?}"))
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_003_a_script_failure_the_worker_cut_loses_no_secret() {
    // Item 5: the worker cuts a failure message at 4,000 characters, and
    // the host keeps 900 bytes of it. A 3,500-character loaded secret comes
    // first, then `n` x's, then TOKEN across the worker's cut: redacting the
    // long secret brings that point within the host's 900 bytes, so only
    // the partial drop at the worker's cut keeps TOKEN out.
    let project = Project::new("code", 3_500, "");
    let (child, client, logs) = project.serve(&[], None).await;
    let mut places = Vec::new();
    for n in (380..=520).step_by(3) {
        let message = format!("{}{}{TOKEN}", project.long, "x".repeat(n));
        let code = format!("raise ValueError({message:?})\n");
        let answer = call(&client, "execute_code", json!({"code": code})).await;
        places.push((format!("{n} x's: the answer"), answer));
    }
    let logs = stop(child, client, logs).await;
    places.push(("the logs".into(), logs));
    places.push(("the journal".into(), project.journal()));
    let found = leaks(&places);
    assert!(
        found.is_empty(),
        "part of the secret got through:\n{}",
        found.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_003_a_stderr_line_the_read_cut_splits_loses_no_secret() {
    // Item 5: a server's stderr line is read up to 64 KiB, then redacted,
    // then cut at 4 KiB for the log. A 62,000-character loaded secret comes
    // first, then `n` x's, then TOKEN across the 64 KiB read cut: redacting
    // the long secret brings that point within the 4 KiB logged, so only
    // the partial drop at the read cut keeps TOKEN out of the log.
    let long = long_secret(62_000);
    // The echo server writes the lines itself when `noisy` is called: a
    // compiled server, not a shell script (#201).
    let lines: Vec<serde_json::Value> = (3_490..=3_540)
        .map(|n| json!({"text": format!("{long}{}{TOKEN}", "x".repeat(n))}))
        .collect();
    // The long secret is in the `file` backend: 62,000 characters are over
    // macOS's 16 KiB limit on `env` values (#111, #201).
    let project = Project::with_scenario("passthrough", 62_000, "", Secrets::File, |scenario| {
        scenario.tools.push(json!({
            "name": "noisy",
            "description": "Writes on its stderr.",
            "inputSchema": {"type": "object"}
        }));
        scenario.responses.insert(
            "noisy".to_owned(),
            serde_json::from_value(
                json!({"stderr": {"lines": lines, "then": {"text": "quiet now"}}}),
            )
            .expect("a stderr response"),
        );
    });
    assert_eq!(project.long, long);

    let (child, client, logs) = project.serve(&[], None).await;
    let answer = call(&client, "echo__noisy", json!({})).await;
    // At 100 lines a second the 51 lines take under a second to log.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let logs = stop(child, client, logs).await;
    assert!(
        logs.contains("[REDACTED:long-token]"),
        "the long lines were not logged: {}",
        &logs[..logs.len().min(2000)]
    );
    let found = leaks(&[("the logs".into(), logs), ("the answer".into(), answer)]);
    assert!(
        found.is_empty(),
        "part of the secret got through:\n{}",
        found.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_003_an_unknown_server_name_is_quoted_whole_or_not_at_all() {
    // Wiring (passthrough.rs): a server name the model gave is quoted only
    // when whole and at most 256 bytes. Here it ends in TOKEN, at lengths
    // where the reason's 1,024-byte cut would split it.
    let project = Project::new("passthrough", 32, "");
    let (child, client, logs) = project.serve(&[], None).await;
    let mut places = Vec::new();
    for n in (900..=1010).step_by(2) {
        let tool = format!("{}{TOKEN}__ping", "x".repeat(n));
        places.push((format!("{n} x's"), call(&client, &tool, json!({})).await));
    }
    let logs = stop(child, client, logs).await;
    places.push(("the logs".into(), logs));
    let found = leaks(&places);
    assert!(
        found.is_empty(),
        "part of the secret got through:\n{}",
        found.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_003_a_schema_refusals_pointer_is_quoted_whole_or_not_at_all() {
    // Wiring (calls.rs): the JSON pointer of a schema refusal names the
    // model's argument key. Here the key ends in TOKEN and its value breaks
    // the schema, at lengths where the 1,024-byte cut would split it.
    let project = Project::new("passthrough", 32, "");
    let (child, client, logs) = project.serve(&[], None).await;
    let mut places = Vec::new();
    for n in (900..=1010).step_by(2) {
        let key = format!("{}{TOKEN}", "x".repeat(n));
        let answer = call(&client, "echo__strict", json!({key: "not an integer"})).await;
        assert!(
            answer.contains("invalid_arguments"),
            "not a schema refusal: {answer}"
        );
        places.push((format!("{n} x's"), answer));
    }
    let logs = stop(child, client, logs).await;
    places.push(("the logs".into(), logs));
    places.push(("the journal".into(), project.journal()));
    let found = leaks(&places);
    assert!(
        found.is_empty(),
        "part of the secret got through:\n{}",
        found.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_003_serve_redacts_what_a_worker_writes_on_stderr() {
    // Wiring (serve's `Scripts::redacting`): a worker that writes on its
    // stderr and never gets ready. The host keeps the last 4 KiB of its
    // stderr, a front cut, which here falls inside TOKEN: the serve log's
    // own redaction matches whole secrets only, so only the sandbox's
    // redactor, which drops the end of a secret at that cut, keeps the rest
    // of TOKEN out of the log and the answer.
    let project = Project::new("code", 32, "");
    // A compiled worker (#201): the macOS sandbox runs no shell script as
    // a worker, and must not.
    let worker = callgate_testkit::fake_worker::install_scripted_start(
        project.dir.path(),
        &[
            json!({"stderr": format!("worker log: {TOKEN}{}", "y".repeat(4_080))}),
            json!({"exit": 3}),
        ],
        &[],
    );
    let worker = worker.display().to_string();
    let (child, client, logs) = project.serve(&[("CALLGATE_WORKER", &worker)], None).await;
    let answer = call(&client, "execute_code", json!({"code": "print(1)\n"})).await;
    // The pool retries a failed start at most once per backoff; wait until
    // the worker's stderr has been logged, asking again each second.
    let mut answer_again = String::new();
    for _ in 0..20 {
        if project.seen.lock().expect("seen").contains("yyyyyyyy") {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        answer_again = call(&client, "execute_code", json!({"code": "print(2)\n"})).await;
    }
    let logs = stop(child, client, logs).await;
    assert!(
        logs.contains("yyyyyyyy"),
        "the worker's stderr was not logged at all: {}",
        &logs[..logs.len().min(3000)]
    );
    let found = leaks(&[
        ("the logs".into(), logs),
        ("the answer".into(), answer),
        ("the second answer".into(), answer_again),
        ("the journal".into(), project.journal()),
    ]);
    assert!(
        found.is_empty(),
        "the secret got through:\n{}",
        found.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_003_a_cut_then_trimmed_client_name_loses_no_secret() {
    // Wiring (calls.rs, the front end's "was cut" flag): the client name is
    // kept to 4,096 characters as it arrives, then trimmed. Here it is a
    // space, a 4,020-character loaded secret, a space, `n` d's, a space and
    // TOKEN across the 4,096 cut (the architect's repro). Redaction shrinks
    // the long secret, so only the partial drop at the cut, which the flag
    // decides, keeps TOKEN out of the journal and `runs list`.
    let project = Project::new("passthrough", 4_020, "");
    for n in 42..=72 {
        let name = format!(" {} {} {TOKEN}", project.long, "d".repeat(n));
        let (child, client, logs) = project.serve(&[], Some(&name)).await;
        let _ = call(&client, "echo__echo", json!({"note": n.to_string()})).await;
        let _ = stop(child, client, logs).await;
    }
    let journal = project.journal();
    assert!(
        journal.contains("[REDACTED:long-token]"),
        "no client name was recorded with the long secret redacted"
    );
    let found = leaks(&[
        ("the journal".into(), journal),
        ("runs list".into(), project.runs_views()),
    ]);
    assert!(
        found.is_empty(),
        "part of the secret got through:\n{}",
        found.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_003_a_conversation_id_is_redacted_before_it_is_recorded() {
    // Wiring: a conversation id holding TOKEN is never recorded. The client
    // names the conversation in `_meta` (ruling 1 on #209); redaction
    // changes such an id, so the store keys it by its MAC under the journal
    // MAC key, `mac:<hex>`, and an id is never cut, so TOKEN sits whole in
    // each (ruling 3 on #209's testability review). Nothing `runs` shows,
    // the journal holds or `serve` logs has any part of TOKEN.
    let project = Project::new("code", 32, "");
    let (child, client, logs) = project.serve(&[], None).await;
    let mut ids = vec![format!("conv-{TOKEN}")];
    ids.extend(
        (200..=256 - TOKEN.len())
            .step_by(8)
            .map(|n| format!("{}{TOKEN}", "c".repeat(n))),
    );
    for id in &ids {
        let mut request = CallToolRequestParams::new("execute_code");
        request.arguments = json!({"code": "print(1)\n"}).as_object().cloned();
        let mut conversation = serde_json::Map::new();
        conversation.insert("io.callgate/conversation".to_owned(), json!(id));
        request.meta = Some(RequestMetaObject(MetaObject::from(conversation)));
        let answer = tokio::time::timeout(LIMIT, client.call_tool(request))
            .await
            .expect("an answer in time")
            .expect("a tool result, not a protocol error");
        assert_ne!(answer.is_error, Some(true), "{answer:?}");
    }
    let logs = stop(child, client, logs).await;
    let listed = crate::support::callgate_with_env(
        project.dir.path(),
        project.dir.path(),
        &[],
        &["runs", "list", "--json", "--limit", "100"],
    );
    let runs: Value = serde_json::from_str(&listed.stdout).expect("runs list --json");
    let keys: Vec<&str> = runs["runs"]
        .as_array()
        .expect("runs")
        .iter()
        .filter_map(|r| r["conversation_id"].as_str())
        .collect();
    assert_eq!(keys.len(), ids.len(), "one run per id: {runs}");
    for key in &keys {
        assert!(
            key.strip_prefix("mac:")
                .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())),
            "an id holding the secret is keyed by its MAC: {key}"
        );
    }
    let found = leaks(&[
        ("the journal".into(), project.journal()),
        ("runs list".into(), project.runs_views()),
        ("the logs".into(), logs),
    ]);
    assert!(
        found.is_empty(),
        "part of the secret got through:\n{}",
        found.join("\n")
    );
}
