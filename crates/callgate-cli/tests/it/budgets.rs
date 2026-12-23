//! GAT-007 (#211): budgets and rate limits, per run, per user and per tool.
//! The rulings on #211:
//!
//! - `[[budget]]` entries: a required, unique `id`; `scope` `run`, `user` or
//!   `tool`; a `tools` pattern list; `run` takes only `max_calls`, `user`
//!   and `tool` take only `per` (`"<N>/<unit>"`, N from 1 to 1,000,000, the
//!   unit `s`, `min`, `h` or `d`). `check` refuses any other shape.
//! - `run` counts one run's matching calls; `user` the user's matching
//!   calls across runs and direct calls (the one local principal in Phase
//!   2); `tool` keeps one counter per matching tool. For `run` and `user`,
//!   every matching tool shares one counter.
//! - A fixed window starts at the first counted call: refused while `count
//!   == N` and `now < window_start + interval`; it resets at `window_start
//!   + interval`.
//! - A call counts when the gate returns a permit for it, allowed or an
//!   approved ask, even if it then fails downstream. Nothing else counts.
//! - Hitting a budget is a gate deny, `budget_exceeded`, which a script
//!   catches as `PermissionError`. It is checked before a person is asked.
//! - Counters live in the store: a restart keeps them. The check and the
//!   take are one transaction, so concurrent calls take exactly the budget,
//!   in one process or two on one store.
//! - The decision records `budgets`: every budget that applied, sorted by
//!   id, `[{"id", "limit", "count"}]` with `resets_at` for a window (`runs
//!   show`, cli.md); `count` is before the call, so a refusal shows `count
//!   == limit` (data.md, "Phase 2 records").
//!
//! Time passes through the test clock (#206 ruling 1): under `test-hooks`,
//! `CALLGATE_TEST_CLOCK=<file>` makes serve read "now" from that file, as
//! RFC 3339, on every reading.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision, connect_http};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::io::AsyncBufReadExt;
use tokio::process::{Child, Command};

use crate::support::{
    Run, assert_invalid, assert_mentions, assert_valid, callgate, callgate_with_env,
};

const LIMIT: Duration = Duration::from_secs(60);
/// The clock's start, for the tests that move time.
const T0: &str = "2026-11-10T12:00:00Z";

fn scenario() -> Scenario {
    let tool = |name: &str| {
        json!({"name": name, "description": format!("The {name} tool."),
               "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}})
    };
    Scenario::from_json(
        &json!({"name": "svc",
                "tools": [tool("echo"), tool("read"), tool("write"), tool("danger"),
                          tool("blocked"), tool("fails"), tool("broken")],
                "responses": {"echo": "echo",
                              "fails": {"tool_error": "it failed"},
                              "broken": {"protocol_error": {"code": -32603, "message": "it broke"}}}})
        .to_string(),
    )
    .expect("scenario")
}

struct Project {
    dir: tempfile::TempDir,
    svc: StdioMock,
}

impl Project {
    /// `svc` in code mode: rules allow `svc.echo`, `read`, `write`, `fails`
    /// (a tool error) and `broken` (a JSON-RPC error), ask for
    /// `svc.danger`, deny `svc.blocked`; then `budgets`.
    fn new(budgets: &str) -> Project {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(&scenario());
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {:?}\n\n\
             [server.svc]\ncommand = {:?}\nargs = {:?}\n\n\
             [[rule]]\nid = \"ok\"\ntools = [\"svc.echo\", \"svc.read\", \"svc.write\", \"svc.fails\", \"svc.broken\"]\nverdict = \"allow\"\n\n\
             [[rule]]\nid = \"careful\"\ntools = [\"svc.danger\"]\nverdict = \"ask\"\n\n\
             [[rule]]\nid = \"never\"\ntools = [\"svc.blocked\"]\nverdict = \"deny\"\n\n{budgets}",
            format!("sqlite:{}", dir.path().join("journal.db").display()),
            svc.program().display().to_string(),
            svc.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        std::fs::write(dir.path().join("clock"), T0).expect("clock");
        Project { dir, svc }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Moves the test clock to `rfc3339`.
    fn set_clock(&self, rfc3339: &str) {
        std::fs::write(self.path().join("clock"), rfc3339).expect("clock");
    }

    fn command(&self, args: &[&str]) -> Command {
        let dir = self.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .arg("serve")
            .args(args)
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env("CALLGATE_TEST_CLOCK", dir.join("clock"))
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        command
    }

    async fn serve(&self) -> (Child, Client) {
        let mut child = self
            .command(&["--stdio"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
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

    /// `serve --http` on a free loopback port, and a client of it.
    async fn serve_http(&self) -> (Child, Client) {
        let mut child = self
            .command(&["--http", "127.0.0.1:0"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start callgate serve --http");
        let mut lines = tokio::io::BufReader::new(child.stdout.take().expect("stdout")).lines();
        let line = tokio::time::timeout(LIMIT, lines.next_line())
            .await
            .expect("the listening line in time")
            .expect("read stdout")
            .expect("serve --http printed no listening line");
        let url = line
            .strip_prefix("listening ")
            .expect("a listening line")
            .to_owned();
        let client = tokio::time::timeout(LIMIT, connect_http(&url, Revision::V2026_07_28))
            .await
            .expect("connect in time")
            .expect("connect over HTTP");
        (child, client)
    }

    fn callgate(&self, args: &[&str]) -> Run {
        callgate_with_env(self.path(), self.path(), &[], args)
    }

    /// The `tools/call` requests `svc` received for `tool`.
    fn received(&self, tool: &str) -> usize {
        self.svc
            .requests()
            .iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .count()
    }

    /// Every call in the journal, oldest run first, each run's calls in
    /// order.
    fn calls(&self) -> Vec<Value> {
        let list = self.callgate(&["runs", "list", "--json", "--limit", "10000"]);
        assert_eq!(list.code, Some(0), "runs list: {}", list.stderr);
        let runs: Value = serde_json::from_str(&list.stdout).expect("runs list --json");
        let mut ids: Vec<String> = runs["runs"]
            .as_array()
            .expect("runs")
            .iter()
            .map(|r| r["id"].as_str().expect("an id").to_owned())
            .collect();
        ids.reverse();
        let mut calls = Vec::new();
        for id in ids {
            let show = self.callgate(&["runs", "show", &id, "--json"]);
            let shown: Value = serde_json::from_str(&show.stdout).expect("runs show --json");
            calls.extend(shown["calls"].as_array().cloned().unwrap_or_default());
        }
        calls
    }
}

async fn call(client: &Client, tool: &str, arguments: Value) -> Value {
    let Value::Object(map) = arguments else {
        panic!("arguments must be an object")
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(map)),
    )
    .await
    .expect("an answer in time")
    .expect("a tool result");
    serde_json::to_value(answer).expect("json")
}

/// A direct call to `svc.<tool>`; its error code, or `None` when it ran.
async fn direct(client: &Client, tool: &str) -> Option<String> {
    let answer = call(
        client,
        "call_tool",
        json!({"tool": format!("svc.{tool}"), "arguments": {"text": "x"}}),
    )
    .await;
    answer["structuredContent"]["code"]
        .as_str()
        .map(str::to_owned)
}

/// `code` in a script; what it printed.
async fn script(client: &Client, code: &str) -> String {
    let answer = call(client, "execute_code", json!({"code": code})).await;
    assert_ne!(
        answer["isError"],
        json!(true),
        "the script failed: {answer}"
    );
    answer["structuredContent"]["output"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// A script that calls each `svc` tool in `tools`, in order, catching
/// `PermissionError`, and prints `ok` or the error for each, one a line.
fn calling(tools: &[&str]) -> String {
    let mut code = String::from("out = []\n");
    for tool in tools {
        code.push_str(&format!(
            "try:\n    svc.{tool}(text='x')\n    out.append('ok')\nexcept PermissionError as e:\n    \
             out.append('refused: ' + str(e))\n"
        ));
    }
    code.push_str("print('\\n'.join(out))\n");
    code
}

/// The outcome of each line `calling` printed: `ok` or `budget_exceeded`
/// (or the line itself, for anything else).
fn outcomes(printed: &str) -> Vec<String> {
    printed
        .lines()
        .map(|line| {
            if line == "ok" {
                "ok".to_owned()
            } else if line.contains("budget_exceeded") {
                "budget_exceeded".to_owned()
            } else {
                line.to_owned()
            }
        })
        .collect()
}

fn n(outcome: &str, count: usize) -> Vec<String> {
    vec![outcome.to_owned(); count]
}

fn cat(parts: &[Vec<String>]) -> Vec<String> {
    parts.concat()
}

// --- criterion 1: a run budget --------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn gat_007_the_eleventh_call_in_a_run_with_a_budget_of_ten_is_refused() {
    let project = Project::new(
        "[[budget]]\nid = \"run-ten\"\nscope = \"run\"\ntools = [\"svc.*\"]\nmax_calls = 10\n",
    );
    let (_serve, client) = project.serve().await;
    let printed = script(&client, &calling(&["echo"; 11])).await;
    assert_eq!(
        outcomes(&printed),
        cat(&[n("ok", 10), n("budget_exceeded", 1)]),
        "{printed}"
    );
    assert!(
        printed.contains("run-ten"),
        "the refusal names the budget: {printed}"
    );
    assert_eq!(project.received("echo"), 10);

    let calls = project.calls();
    assert_eq!(calls.len(), 11, "{calls:#?}");
    for (index, record) in calls.iter().enumerate() {
        assert_eq!(
            record["decision"]["budgets"],
            json!([{"id": "run-ten", "limit": 10, "count": index}]),
            "call {}: {record:#}",
            index + 1
        );
    }
    let last = &calls[10]["decision"];
    assert_eq!(last["verdict"], json!("deny"), "{last:#}");
    assert_eq!(last["code"], json!("budget_exceeded"), "{last:#}");
}

#[tokio::test(flavor = "multi_thread")]
async fn gat_007_a_run_budget_starts_again_in_each_run() {
    let project = Project::new(
        "[[budget]]\nid = \"run-two\"\nscope = \"run\"\ntools = [\"svc.*\"]\nmax_calls = 2\n",
    );
    let (_serve, client) = project.serve().await;
    for _ in 0..2 {
        let printed = script(&client, &calling(&["echo"; 3])).await;
        assert_eq!(
            outcomes(&printed),
            cat(&[n("ok", 2), n("budget_exceeded", 1)]),
            "{printed}"
        );
    }
    assert_eq!(project.received("echo"), 4);
}

// --- criterion 2: tools ---------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn gat_007_a_budget_counts_only_the_tools_it_names() {
    let project = Project::new(
        "[[budget]]\nid = \"writes\"\nscope = \"run\"\ntools = [\"svc.write\"]\nmax_calls = 2\n",
    );
    let (_serve, client) = project.serve().await;
    let printed = script(
        &client,
        &calling(&["write", "read", "write", "read", "read", "write", "read"]),
    )
    .await;
    assert_eq!(
        outcomes(&printed),
        cat(&[n("ok", 5), n("budget_exceeded", 1), n("ok", 1)]),
        "{printed}"
    );
    assert_eq!(
        (project.received("write"), project.received("read")),
        (2, 4)
    );
    let reads: Vec<Value> = project
        .calls()
        .into_iter()
        .filter(|c| c["tool"] == json!("svc.read"))
        .map(|c| c["decision"].clone())
        .collect();
    assert!(
        reads.iter().all(|d| d.get("budgets").is_none()),
        "a read's decision names a budget that does not apply to it: {reads:#?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn gat_007_a_tool_budget_keeps_one_counter_per_tool() {
    let project = Project::new(
        "[[budget]]\nid = \"each\"\nscope = \"tool\"\ntools = [\"svc.*\"]\nper = \"1/min\"\n",
    );
    let (_serve, client) = project.serve().await;
    let printed = script(
        &client,
        &calling(&["echo", "write", "echo", "write", "read"]),
    )
    .await;
    assert_eq!(
        outcomes(&printed),
        cat(&[n("ok", 2), n("budget_exceeded", 2), n("ok", 1)]),
        "{printed}"
    );
}

// --- criterion 3: a user budget -------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn gat_007_a_user_budget_counts_across_runs_and_direct_calls() {
    let project = Project::new(
        "[[budget]]\nid = \"mine\"\nscope = \"user\"\ntools = [\"svc.*\"]\nper = \"3/h\"\n",
    );
    let (_serve, client) = project.serve().await;
    let printed = script(&client, &calling(&["echo", "read"])).await;
    assert_eq!(outcomes(&printed), n("ok", 2), "{printed}");
    assert_eq!(direct(&client, "write").await, None, "the third call runs");
    assert_eq!(
        direct(&client, "echo").await.as_deref(),
        Some("budget_exceeded"),
        "the fourth, a direct call, is refused"
    );
    let printed = script(&client, &calling(&["read"])).await;
    assert_eq!(
        outcomes(&printed),
        n("budget_exceeded", 1),
        "and in a new run: {printed}"
    );
    assert_eq!(
        project.received("echo") + project.received("read") + project.received("write"),
        3
    );
}

// --- criterion 4: a rate window -------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn gat_007_a_window_refuses_until_it_resets_then_starts_again() {
    let project = Project::new(
        "[[budget]]\nid = \"rate\"\nscope = \"user\"\ntools = [\"svc.*\"]\nper = \"2/min\"\n",
    );
    let (_serve, client) = project.serve().await;
    assert_eq!(direct(&client, "echo").await, None);
    project.set_clock("2026-11-10T12:00:30Z");
    assert_eq!(direct(&client, "echo").await, None);
    assert_eq!(
        direct(&client, "echo").await.as_deref(),
        Some("budget_exceeded")
    );
    // The window started at the first counted call, 12:00:00.
    project.set_clock("2026-11-10T12:00:59Z");
    assert_eq!(
        direct(&client, "echo").await.as_deref(),
        Some("budget_exceeded")
    );
    project.set_clock("2026-11-10T12:01:00Z");
    assert_eq!(
        direct(&client, "echo").await,
        None,
        "the window reset at 12:01:00"
    );
    assert_eq!(project.received("echo"), 3);

    let refused: Vec<Value> = project
        .calls()
        .into_iter()
        .filter(|c| c["decision"]["code"] == json!("budget_exceeded"))
        .collect();
    assert_eq!(refused.len(), 2, "{refused:#?}");
    for record in &refused {
        let budgets = &record["decision"]["budgets"];
        assert_eq!(
            (
                &budgets[0]["id"],
                &budgets[0]["limit"],
                &budgets[0]["count"]
            ),
            (&json!("rate"), &json!(2), &json!(2)),
            "{record:#}"
        );
        assert_eq!(budgets.as_array().map(Vec::len), Some(1), "{record:#}");
        assert!(
            budgets[0]["resets_at"]
                .as_str()
                .is_some_and(|at| at.starts_with("2026-11-10T12:01:00")),
            "the window resets at 12:01:00: {record:#}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn gat_007_the_refusal_says_when_the_window_resets() {
    let project = Project::new(
        "[[budget]]\nid = \"rate\"\nscope = \"user\"\ntools = [\"svc.*\"]\nper = \"1/h\"\n",
    );
    let (_serve, client) = project.serve().await;
    assert_eq!(direct(&client, "echo").await, None);
    let answer = call(
        &client,
        "call_tool",
        json!({"tool": "svc.echo", "arguments": {}}),
    )
    .await;
    let text = answer.to_string();
    for word in ["budget_exceeded", "rate", "13:00:00"] {
        assert!(text.contains(word), "{word} is not in the refusal: {text}");
    }
}

// --- criterion 5: the store -----------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn gat_007_counters_outlive_a_restart() {
    let project = Project::new(
        "[[budget]]\nid = \"mine\"\nscope = \"user\"\ntools = [\"svc.*\"]\nper = \"2/h\"\n",
    );
    {
        let (mut serve, client) = project.serve().await;
        assert_eq!(direct(&client, "echo").await, None);
        assert_eq!(direct(&client, "read").await, None);
        drop(client);
        let _ = tokio::time::timeout(LIMIT, serve.wait()).await;
    }
    let (_serve, client) = project.serve().await;
    assert_eq!(
        direct(&client, "write").await.as_deref(),
        Some("budget_exceeded")
    );
}

// --- what counts (ruling 6) and step 5 (criterion 6) ----------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn gat_007_only_permitted_calls_count() {
    // Denied calls and calls refused before the gate take nothing.
    let project = Project::new(
        "[[budget]]\nid = \"two\"\nscope = \"run\"\ntools = [\"svc.*\"]\nmax_calls = 2\n",
    );
    let (_serve, client) = project.serve().await;
    let code = format!(
        // EXE-005 refuses a script that names `svc.nope` before it runs, so
        // the unknown tool is reached through a parameter the type check
        // cannot see into; the worker refuses it as before.
        "{}def unknown(server):\n    server.nope(text='x')\n\ntry:\n    unknown(svc)\nexcept Exception:\n    pass\n{}",
        calling(&["blocked", "blocked", "blocked"]).replace("print('\\n'.join(out))\n", ""),
        calling(&["echo", "echo", "echo"]).replace("out = []\n", ""),
    );
    let printed = script(&client, &code).await;
    let got = outcomes(&printed);
    assert_eq!(got.len(), 6, "{printed}");
    assert_eq!(
        &got[3..],
        cat(&[n("ok", 2), n("budget_exceeded", 1)]),
        "{printed}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn gat_007_a_budget_is_checked_before_anyone_is_asked() {
    // `svc.danger` needs an approval. With the run's budget spent, the call
    // is refused for the budget, not sent to an approver.
    let project = Project::new(
        "[[budget]]\nid = \"one\"\nscope = \"run\"\ntools = [\"svc.*\"]\nmax_calls = 1\n",
    );
    let (_serve, client) = project.serve().await;
    let printed = script(&client, &calling(&["echo", "danger"])).await;
    assert_eq!(
        outcomes(&printed),
        cat(&[n("ok", 1), n("budget_exceeded", 1)]),
        "{printed}"
    );
    assert_eq!(project.received("danger"), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn gat_007_an_ask_holds_no_slot() {
    // Ruling 7: a pending ask holds no slot. `svc.danger` needs an approval
    // that no channel gives here, so it is refused, and the run's one slot
    // is still there for `svc.echo`.
    let project = Project::new(
        "[[budget]]\nid = \"one\"\nscope = \"run\"\ntools = [\"svc.*\"]\nmax_calls = 1\n",
    );
    let (_serve, client) = project.serve().await;
    let printed = script(&client, &calling(&["danger", "echo"])).await;
    let got = outcomes(&printed);
    assert_eq!(got.len(), 2, "{printed}");
    assert!(got[0].starts_with("refused: "), "{printed}");
    assert_eq!(got[1], "ok", "the ask took the run's slot: {printed}");
    assert_eq!(project.received("danger"), 0);
    assert_eq!(project.received("echo"), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn gat_007_a_rule_deny_keeps_its_code_when_the_budget_is_spent() {
    // Step 5 applies to a call the rules allow or ask about. A call a rule
    // denies is refused by that rule, with its own code, even once the
    // budget is spent.
    let project = Project::new(
        "[[budget]]\nid = \"one\"\nscope = \"run\"\ntools = [\"svc.*\"]\nmax_calls = 1\n",
    );
    let (_serve, client) = project.serve().await;
    let printed = script(&client, &calling(&["echo", "blocked"])).await;
    let got = outcomes(&printed);
    assert_eq!(got.len(), 2, "{printed}");
    assert_eq!(got[0], "ok", "{printed}");
    assert!(got[1].starts_with("refused: "), "{printed}");
    assert_eq!(project.received("blocked"), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn gat_007_a_call_that_fails_downstream_still_takes_its_slot() {
    // Ruling 6: a call counts when the gate permits it, even if it then
    // fails downstream. A tool error and a JSON-RPC error each take one of
    // the run's two slots, so the third call is refused and nothing reaches
    // the server for it.
    let project = Project::new(
        "[[budget]]\nid = \"two\"\nscope = \"run\"\ntools = [\"svc.*\"]\nmax_calls = 2\n",
    );
    let (_serve, client) = project.serve().await;
    let mut code = String::from("out = []\n");
    for tool in ["fails", "broken", "echo"] {
        code.push_str(&format!(
            "try:\n    svc.{tool}(text='x')\n    out.append('ok')\nexcept Exception as e:\n    \
             out.append('error: ' + str(e))\n"
        ));
    }
    code.push_str("print('\\n'.join(out))\n");
    let printed = script(&client, &code).await;
    let got = outcomes(&printed);
    assert_eq!(got.len(), 3, "{printed}");
    for (line, tool) in got.iter().zip(["fails", "broken"]) {
        assert!(
            line.starts_with("error: "),
            "svc.{tool} did not fail downstream: {printed}"
        );
    }
    assert_eq!(got[2], "budget_exceeded", "{printed}");
    assert_eq!(project.received("fails"), 1);
    assert_eq!(project.received("broken"), 1);
    assert_eq!(
        project.received("echo"),
        0,
        "the refused call reached the server"
    );
}

// --- ruling 8: exact under concurrency ------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_007_concurrent_calls_take_exactly_the_budget() {
    let project = Project::new(
        "[[budget]]\nid = \"five\"\nscope = \"user\"\ntools = [\"svc.*\"]\nper = \"5/h\"\n",
    );
    let (_serve, client) = project.serve().await;
    let answers = futures_join(&client, 10).await;
    let refused = answers
        .iter()
        .filter(|a| a.as_deref() == Some("budget_exceeded"))
        .count();
    assert_eq!((answers.len() - refused, refused), (5, 5), "{answers:?}");
    assert_eq!(project.received("echo"), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_007_two_serves_on_one_store_share_a_budget() {
    let project = Project::new(
        "[[budget]]\nid = \"five\"\nscope = \"user\"\ntools = [\"svc.*\"]\nper = \"5/h\"\n",
    );
    let (_one, first) = project.serve_http().await;
    let (_two, second) = project.serve_http().await;
    let (a, b) = tokio::join!(futures_join(&first, 6), futures_join(&second, 6));
    let ran = a.iter().chain(&b).filter(|code| code.is_none()).count();
    assert_eq!(ran, 5, "{a:?} {b:?}");
    assert_eq!(project.received("echo"), 5);
}

/// `count` direct calls to `svc.echo` at once; each one's error code, or
/// `None` for a call that ran.
async fn futures_join(client: &Client, count: usize) -> Vec<Option<String>> {
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..count {
        let peer = client.peer().clone();
        set.spawn(async move {
            let Value::Object(arguments) = json!({"tool": "svc.echo", "arguments": {"text": "x"}})
            else {
                unreachable!()
            };
            let params =
                CallToolRequestParams::new("call_tool".to_owned()).with_arguments(arguments);
            let answer = tokio::time::timeout(LIMIT, peer.call_tool(params))
                .await
                .expect("an answer in time")
                .expect("a tool result");
            serde_json::to_value(answer).expect("json")["structuredContent"]["code"]
                .as_str()
                .map(str::to_owned)
        });
    }
    set.join_all().await
}

// --- criterion 9: check ---------------------------------------------------------------------

/// `check` on a config with one server and `budgets` from line 6.
fn check_budgets(budgets: &str) -> Run {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(
        dir.path().join("callgate.toml"),
        format!("version = 1\n\n[server.svc]\ncommand = \"svc\"\n\n{budgets}"),
    )
    .expect("write config");
    callgate(dir.path(), &["check", "callgate.toml"])
}

#[test]
fn gat_007_check_accepts_each_scope_in_its_shape() {
    let result = check_budgets(
        "[[budget]]\nid = \"run\"\nscope = \"run\"\ntools = [\"svc.*\"]\nmax_calls = 10\n\n\
         [[budget]]\nid = \"user\"\nscope = \"user\"\ntools = [\"*\"]\nper = \"100/h\"\n\n\
         [[budget]]\nid = \"tool\"\nscope = \"tool\"\ntools = [\"svc.write\"]\nper = \"1000000/d\"\n\n\
         [[budget]]\nid = \"fast\"\nscope = \"user\"\ntools = [\"svc.*\"]\nper = \"1/s\"\n\n\
         [[budget]]\nid = \"slow\"\nscope = \"tool\"\ntools = [\"svc.*\"]\nper = \"5/min\"\n",
    );
    assert_valid(&result, "callgate.toml");
}

#[test]
fn gat_007_check_refuses_a_budget_of_the_wrong_shape() {
    let entry = |id: &str, scope: &str, rest: &str| {
        format!("[[budget]]\nid = {id:?}\nscope = {scope:?}\ntools = [\"svc.*\"]\n{rest}")
    };
    for (budgets, line, word) in [
        // `user` and `tool` take only `per`; `run` takes only `max_calls`.
        (entry("a", "user", "max_calls = 5\n"), 10, "max_calls"),
        (entry("a", "tool", "max_calls = 5\n"), 10, "max_calls"),
        (entry("a", "run", "per = \"5/min\"\n"), 10, "per"),
        (
            entry("a", "run", "max_calls = 5\nper = \"5/min\"\n"),
            11,
            "per",
        ),
        (entry("a", "user", ""), 6, "per"),
        // The rate grammar.
        (entry("a", "user", "per = \"0/min\"\n"), 10, "per"),
        (entry("a", "user", "per = \"1000001/s\"\n"), 10, "per"),
        (entry("a", "user", "per = \"10/week\"\n"), 10, "per"),
        (entry("a", "user", "per = \"10 per min\"\n"), 10, "per"),
        (entry("a", "user", "per = \"/min\"\n"), 10, "per"),
        // An unknown scope, and an id that is missing or repeated.
        (entry("a", "conversation", "per = \"5/min\"\n"), 8, "scope"),
        (
            "[[budget]]\nscope = \"run\"\ntools = [\"svc.*\"]\nmax_calls = 5\n".to_owned(),
            6,
            "id",
        ),
        (
            format!(
                "{}\n{}",
                entry("same", "run", "max_calls = 5\n"),
                entry("same", "user", "per = \"5/min\"\n")
            ),
            13,
            "same",
        ),
    ] {
        let result = check_budgets(&budgets);
        assert_invalid(&result, "callgate.toml", Some(line));
        assert_mentions(&result.stderr, &[word]);
    }
}

#[test]
fn gat_007_config_md_documents_budget() {
    let text = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/config.md"),
    )
    .expect("config.md");
    assert!(
        text.contains("## `[[budget]]`"),
        "config.md has no [[budget]] section"
    );
    for key in ["`id`", "`scope`", "`tools`", "`max_calls`", "`per`"] {
        let section = &text[text.find("## `[[budget]]`").unwrap_or(0)..];
        assert!(section.contains(key), "[[budget]] does not document {key}");
    }
}
