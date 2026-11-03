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
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

const LIMIT: Duration = Duration::from_secs(60);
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
        std::fs::write(dir.path().join("callgate.toml"), config).expect("write config");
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
async fn call(client: &Client, tool: &str, arguments: Value) -> String {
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
async fn stop(mut child: Child, client: Client, logs: JoinHandle<String>) -> String {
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
    std::fs::write(
        dir.path().join("callgate.toml"),
        format!(
            "version = 1\n\n[expose]\nmode = \"passthrough\"\n\n[journal]\nstore = {:?}\n\n[secrets]\nbackend = \"env\"\n\n[server.web]\nurl = {url:?}\nheaders = {{ Authorization = \"secret:web-token\" }}\n",
            format!("sqlite:{}", dir.path().join("journal.db").display())
        ),
    )
    .expect("config");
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
