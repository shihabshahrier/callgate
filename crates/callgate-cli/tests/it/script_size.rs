//! EXE-003 (#486; the architect's ruling 8045617870 on #251, and 8110750378
//! on #580): the largest script `execute_code` takes is 64 KiB
//! (`MAX_SCRIPT_BYTES`, 65,536 bytes of its `code` as UTF-8, after JSON
//! decoding; 1 MiB before #580). A longer one is refused with
//! `limit_exceeded`, naming the limit (`script_bytes`), its value and the
//! script's size, before its plan and before any worker: none of its tool
//! calls is made. Exactly the bound runs. Both fronts share the one check,
//! so it is tested on stdio and on HTTP.
//!
//! The journal records the refused run as it records a script whose plan
//! is refused: `run_started`, with the script cut at the bound and marked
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
const MAX: usize = callgate_proto::MAX_SCRIPT_BYTES;

/// The terminal approval channel, so that `serve` reads every script's
/// plan before it runs (APP-001's preview).
const TERMINAL: &str = "[approvals]\nchannels = [\"terminal\"]\ntimeout = \"60s\"\n";

struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
    /// Whether `serve` gets the approval secrets (the key ring, the result
    /// and resume keys) that an approval channel needs.
    approvals: bool,
}

impl Setup {
    /// `svc` with one tool, `fetch`, allowed, in code mode, and no approval
    /// channel.
    fn new() -> Setup {
        Setup::with_approvals("")
    }

    /// [`Setup::new`] with the terminal approval channel, so every script's
    /// plan is read in `serve` before it runs (APP-001's preview).
    fn with_channel() -> Setup {
        Setup::with_approvals(TERMINAL)
    }

    /// [`Setup::new`], with `approvals` in its config.
    fn with_approvals(approvals: &str) -> Setup {
        Setup::with_rule("allow", approvals)
    }

    /// [`Setup::with_approvals`], with `svc`'s tools given `verdict`.
    fn with_rule(verdict: &str, approvals: &str) -> Setup {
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
verdict = {verdict:?}

{approvals}"#,
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = svc.program().display().to_string(),
            args = args.join(", "),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup {
            dir,
            svc,
            approvals: !approvals.is_empty(),
        }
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
        if self.approvals {
            command.envs(crate::approval_flows::Setup::env());
        }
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
         bytes (64 KiB) a script may have (`script_bytes`). callgate refuses a script this long \
         before it reads its tool calls or runs any of it; the limit is not a setting. Send a \
         shorter script: pass larger data to a tool directly, not in the script's text, or \
         split the work into several scripts."
    )
}

/// Checks the answers to a script at the bound and one a byte past it on
/// `client`; the second's run id.
async fn check_the_bound(setup: &Setup, client: &Client, wrong: &mut Vec<String>) -> String {
    let fits = execute(client, &script(MAX)).await;
    if fits.failed() || !fits.text().contains("fetched") {
        wrong.push(format!("the bound: {}", cut(&fits.text())));
    }
    let made = setup.calls();
    let over = execute(client, &script(MAX + 1)).await;
    let value = over.value().unwrap_or(Value::Null);
    if !over.failed() {
        wrong.push(format!("the bound + 1 ran: {}", cut(&over.text())));
    }
    let Answer::Result(result) = &over else {
        wrong.push(format!(
            "the bound + 1: not a tool result: {}",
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
        wrong.push(format!("the bound + 1: the text is {first:?}"));
    }
    if value["code"] != "limit_exceeded"
        || value["details"]["limit"] != "script_bytes"
        || value["details"]["limit_bytes"] != MAX
        || value["details"]["script_bytes"] != MAX + 1
    {
        wrong.push(format!("the bound + 1: the structured answer is {value}"));
    }
    if setup.calls() != made {
        wrong.push(format!(
            "the bound + 1: svc got {} calls from the refused script",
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
/// `MAX` bytes, marked cut with the whole script's size, and its end is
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
async fn exe_003_a_script_at_the_byte_bound_runs_and_one_byte_more_is_refused_on_stdio() {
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
async fn exe_003_a_script_at_the_byte_bound_runs_and_one_byte_more_is_refused_on_http() {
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

/// Shape 1 of 8045485017 (`x = a.. .. ..`), `bytes` long: about three
/// levels of tree a byte, 700,000 at 1 MiB.
fn shape_1(bytes: usize) -> String {
    let head = "x = a";
    let mut code = format!("{head}{}", ".. ".repeat((bytes - head.len() - 1) / 3));
    code.push_str(&" ".repeat(bytes - code.len() - 1));
    code.push('\n');
    assert_eq!(code.len(), bytes);
    code
}

/// The proof of #486 through `serve` (proof 2 of the architect's read of
/// #494): shape 1 at about 4 MiB, the most the HTTP front's 4 MiB body
/// carries, sent on stdio and on HTTP to a `serve` whose plan reads every
/// script (a terminal channel). Since #486 it is refused with
/// `limit_exceeded` before its plan, and the same `serve` answers the next
/// script. Before the cap nothing stopped a script this long before its
/// plan; the PR says what `main` did with this one. A `serve` that ends is
/// named with how it ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_a_deep_script_past_the_cap_is_refused_and_serve_lives_on() {
    const BYTES: usize = 4 * 1024 * 1024 - 4096;
    let deep = shape_1(BYTES);
    let mut wrong = Vec::new();
    for front in ["stdio", "http"] {
        let setup = Setup::with_channel();
        let (mut child, client) = if front == "stdio" {
            setup.serve_stdio().await
        } else {
            setup.serve_http().await
        };
        let mut answers = Vec::new();
        for code in [deep.as_str(), "print('still here')\n"] {
            let Value::Object(arguments) = json!({"code": code}) else {
                unreachable!()
            };
            let sent = client
                .call_tool(CallToolRequestParams::new("execute_code").with_arguments(arguments));
            match tokio::time::timeout(LIMIT, sent).await {
                Ok(Ok(result)) => answers.push(Answer::Result(result)),
                Ok(Err(error)) => {
                    let ended = tokio::time::timeout(LIMIT, child.wait()).await;
                    wrong.push(format!(
                        "{front}: no answer ({error}); serve ended: {ended:?}"
                    ));
                    break;
                }
                Err(_) => {
                    wrong.push(format!("{front}: no answer in {LIMIT:?}"));
                    break;
                }
            }
        }
        if let [refused, next] = answers.as_slice() {
            let value = refused.value().unwrap_or(Value::Null);
            if value["code"] != "limit_exceeded" || value["details"]["script_bytes"] != BYTES {
                wrong.push(format!(
                    "{front}: the deep script answered {}",
                    cut(&refused.text())
                ));
            }
            if next.failed() || !next.text().contains("still here") {
                wrong.push(format!(
                    "{front}: the next script answered {}",
                    cut(&next.text())
                ));
            }
        }
        if let Ok(Some(status)) = child.try_wait() {
            wrong.push(format!("{front}: serve exited: {status}"));
        }
        stop(child, client).await;
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A script of exactly `bytes` bytes that the plan's scan refuses: a list
/// nested 201 deep, past the scan's 200 levels of brackets, then a comment.
fn past_the_scan(bytes: usize) -> String {
    let start = format!("x = {}1{}\n# ", "[".repeat(201), "]".repeat(201));
    let code = format!("{start}{}\n", "x".repeat(bytes - start.len() - 1));
    assert_eq!(code.len(), bytes);
    code
}

/// How many approval requests the store `serve` left in `dir` holds.
async fn approval_requests(dir: &Path) -> Result<i64, sqlx::Error> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(dir.join("journal.db")))
        .await?;
    let count = sqlx::query_scalar("SELECT COUNT(*) FROM approvals")
        .fetch_one(&pool)
        .await;
    pool.close().await;
    count
}

/// Point 4 of the tester's read of #494 (8054744989): the cap comes before
/// the plan. `svc`'s tools are `ask` and a terminal channel reads every
/// plan. At the bound the scan refuses a list nested past 200 levels with
/// `script_error`. One byte more, that script and one whose plan would ask
/// are each refused with `limit_exceeded`, before the plan: no approval
/// request is raised, no `script_error` is answered, `svc` gets no call, and
/// each run's record is the cap's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_a_script_past_the_cap_is_refused_before_its_plan_asks_or_its_scan_refuses() {
    let setup = Setup::with_rule("ask", TERMINAL);
    let (child, client) = setup.serve_stdio().await;
    let mut wrong = Vec::new();
    let scanned = execute(&client, &past_the_scan(MAX)).await;
    let value = scanned.value().unwrap_or(Value::Null);
    if value["code"] != "script_error" {
        wrong.push(format!(
            "the bound, past the scan: {}",
            cut(&scanned.text())
        ));
    }
    let mut refused = Vec::new();
    for (row, code) in [
        ("a plan that would ask", script(MAX + 1)),
        ("a scan that would refuse", past_the_scan(MAX + 1)),
    ] {
        let over = execute(&client, &code).await;
        let value = over.value().unwrap_or(Value::Null);
        if value["code"] != "limit_exceeded" || value["details"]["script_bytes"] != MAX + 1 {
            wrong.push(format!("{row}, the bound + 1: {}", cut(&over.text())));
        }
        if let Some(run_id) = value["details"]["run_id"].as_str() {
            refused.push(run_id.to_owned());
        }
    }
    stop(child, client).await;
    match approval_requests(setup.path()).await {
        Ok(0) => {}
        Ok(asked) => wrong.push(format!("{asked} approval requests were raised")),
        Err(error) => wrong.push(format!("the store's approvals cannot be read: {error}")),
    }
    if setup.calls() != 0 {
        wrong.push(format!("svc got {} calls", setup.calls()));
    }
    for run_id in &refused {
        check_the_record(&setup, run_id, &mut wrong).await;
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
