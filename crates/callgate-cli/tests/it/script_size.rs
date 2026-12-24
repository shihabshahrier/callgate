//! EXE-003 (#486; the architect's ruling 8045617870 on #251): the largest
//! script `execute_code` takes is 1 MiB (`MAX_SCRIPT_BYTES`, 1,048,576
//! bytes of its `code` as UTF-8, after JSON decoding). A longer one is
//! refused with `limit_exceeded`, naming the limit (`script_bytes`), its
//! value and the script's size, before its plan and before any worker:
//! none of its tool calls is made. Exactly 1 MiB runs. Both fronts share
//! the one check, so it is tested on stdio and on HTTP.
//!
//! The journal records the refused run as it records a script whose plan
//! is refused: `run_started`, with the script cut at 1 MiB and marked
//! `script_truncated`, then `run_finished` with state `failed` and the
//! answer's code.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_journal::EntryKind;
use callgate_testkit::model::Answer;
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision, connect_http};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::io::AsyncBufReadExt;
use tokio::process::{Child, Command};

use crate::support::journal_entries;

const LIMIT: Duration = Duration::from_secs(120);

/// The largest script, in bytes.
const MAX: usize = 1024 * 1024;

struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
}

impl Setup {
    /// `svc` with one tool, `fetch`, allowed, in code mode, and no approval
    /// channel.
    fn new() -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let scenario = Scenario::from_json(
            &json!({
                "name": "svc",
                "tools": [{"name": "fetch", "description": "The fetch tool.",
                           "inputSchema": {"type": "object", "properties": {}}}],
                "responses": {"fetch": {"text": "fetched"}}
            })
            .to_string(),
        )
        .expect("a valid scenario");
        let svc = StdioMock::new(&scenario);
        let args: Vec<String> = svc.args().iter().map(|a| format!("{a:?}")).collect();
        let config = format!(
            r#"version = 1

[expose]
mode = "code"

[journal]
store = {journal:?}

[secrets]
backend = "env"

[server.svc]
command = {command:?}
args    = [{args}]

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
        Setup { dir, svc }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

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
            .env(
                "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
            )
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        command
    }

    async fn serve_stdio(&self) -> (Child, Client) {
        let mut child = self
            .command(&["--stdio"])
            .stdin(Stdio::piped())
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
        (child, client)
    }

    async fn serve_http(&self) -> (Child, Client) {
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
            .expect("a listening line");
        let url = line
            .strip_prefix("listening ")
            .unwrap_or_else(|| panic!("not a listening line: {line:?}"))
            .to_owned();
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
        let client = tokio::time::timeout(LIMIT, connect_http(&url, Revision::V2026_07_28))
            .await
            .expect("connect in time")
            .expect("connect over HTTP");
        (child, client)
    }

    /// How many `tools/call` requests `svc` received.
    fn calls(&self) -> usize {
        self.svc
            .requests()
            .iter()
            .filter(|request| request.method == "tools/call")
            .count()
    }
}

async fn execute(client: &Client, code: &str) -> Answer {
    let Value::Object(arguments) = json!({"code": code}) else {
        unreachable!()
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new("execute_code").with_arguments(arguments)),
    )
    .await
    .expect("an answer in time");
    match answer {
        Ok(result) => Answer::Result(result),
        Err(rmcp::ServiceError::McpError(error)) => Answer::Rpc(error),
        Err(error) => panic!("callgate serve failed: {error}"),
    }
}

async fn stop(mut child: Child, client: Client) {
    drop(client);
    if let Some(pid) = child.id() {
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status();
    }
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

/// A script of exactly `bytes` bytes that calls `svc.fetch` and prints
/// what it got, then a comment of two-byte characters (and one `x` when
/// the rest is odd), so that its size in bytes is not its size in
/// characters.
fn script(bytes: usize) -> String {
    let start = "print(svc.fetch())\n# ";
    let rest = bytes - start.len() - 1;
    let code = format!("{start}{}{}\n", "é".repeat(rest / 2), "x".repeat(rest % 2));
    assert_eq!(code.len(), bytes);
    code
}

/// The text of the refusal of a script of `bytes` bytes.
fn refusal(bytes: usize) -> String {
    format!(
        "limit_exceeded: The script was not run: it is {bytes} bytes, more than the {MAX} \
         bytes (1 MiB) a script may have (`script_bytes`). callgate refuses a script this long \
         before it reads its tool calls or runs any of it; the limit is not a setting. Send a \
         shorter script: keep large data out of its text, or split the work into several \
         scripts."
    )
}

/// Checks the answers to a script of 1 MiB and one of 1 MiB and a byte on
/// `client`; the second's run id.
async fn check_the_bound(setup: &Setup, client: &Client, wrong: &mut Vec<String>) -> String {
    let fits = execute(client, &script(MAX)).await;
    if fits.failed() || !fits.text().contains("fetched") {
        wrong.push(format!("1 MiB: {}", cut(&fits.text())));
    }
    let made = setup.calls();
    let over = execute(client, &script(MAX + 1)).await;
    let value = over.value().unwrap_or(Value::Null);
    if !over.failed() {
        wrong.push(format!("1 MiB + 1 ran: {}", cut(&over.text())));
    }
    let Answer::Result(result) = &over else {
        wrong.push(format!(
            "1 MiB + 1: not a tool result: {}",
            cut(&over.text())
        ));
        return String::new();
    };
    let first = result
        .content
        .first()
        .and_then(|block| block.as_text())
        .map(|text| text.text.clone())
        .unwrap_or_default();
    if first != refusal(MAX + 1) {
        wrong.push(format!("1 MiB + 1: the text is {first:?}"));
    }
    if value["code"] != "limit_exceeded"
        || value["details"]["limit"] != "script_bytes"
        || value["details"]["limit_bytes"] != MAX
        || value["details"]["script_bytes"] != MAX + 1
    {
        wrong.push(format!("1 MiB + 1: the structured answer is {value}"));
    }
    if setup.calls() != made {
        wrong.push(format!(
            "1 MiB + 1: svc got {} calls from the refused script",
            setup.calls() - made
        ));
    }
    value["details"]["run_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

fn cut(text: &str) -> String {
    text.chars().take(400).collect()
}

/// What the journal holds for the refused run: its start keeps the first
/// 1 MiB, marked cut with the whole script's size, and its end is
/// `failed` with the answer's code.
async fn check_the_record(setup: &Setup, run_id: &str, wrong: &mut Vec<String>) {
    let entries = journal_entries(setup.path()).await;
    let run: Vec<_> = entries
        .iter()
        .filter(|entry| entry.run_id == run_id)
        .collect();
    let kinds: Vec<EntryKind> = run.iter().map(|entry| entry.kind).collect();
    if kinds != [EntryKind::RunStarted, EntryKind::RunFinished] {
        wrong.push(format!("{run_id}: the journal holds {kinds:?}"));
        return;
    }
    let (started, finished) = (&run[0].data, &run[1].data);
    let kept = started["script"].as_str().unwrap_or_default().len();
    if started["script_truncated"] != true || started["script_bytes"] != MAX + 1 || kept > MAX {
        wrong.push(format!(
            "{run_id}: run_started keeps {kept} bytes, script_truncated {}, script_bytes {}",
            started["script_truncated"], started["script_bytes"]
        ));
    }
    if finished["state"] != "failed" || finished["code"] != "limit_exceeded" {
        wrong.push(format!("{run_id}: run_finished is {finished}"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_a_script_of_1_mib_runs_and_one_byte_more_is_refused_on_stdio() {
    let setup = Setup::new();
    let (child, client) = setup.serve_stdio().await;
    let mut wrong = Vec::new();
    let run_id = check_the_bound(&setup, &client, &mut wrong).await;
    stop(child, client).await;
    if !run_id.is_empty() {
        check_the_record(&setup, &run_id, &mut wrong).await;
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_a_script_of_1_mib_runs_and_one_byte_more_is_refused_on_http() {
    let setup = Setup::new();
    let (child, client) = setup.serve_http().await;
    let mut wrong = Vec::new();
    let run_id = check_the_bound(&setup, &client, &mut wrong).await;
    stop(child, client).await;
    if !run_id.is_empty() {
        check_the_record(&setup, &run_id, &mut wrong).await;
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
