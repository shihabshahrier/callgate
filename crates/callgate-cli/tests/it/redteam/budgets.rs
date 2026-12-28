//! TRU-002, budget bypasses through `callgate serve` (#206 H1; GAT-007,
//! #211; threat model "Resource exhaustion" and A3, a model that wants more
//! calls than the operator allows). GAT-007's own tests cover each rule
//! (`budgets.rs`): concurrent calls on one connection, two `serve`s on one
//! store, a clean restart, an ask holding no slot. These are the attacker's
//! paths around them:
//!
//! - **a kill mid-burst:** `serve` is SIGKILLed while the budget's calls are
//!   at the server, and right after they were answered; the restarted
//!   `serve` still counts them;
//! - **every path at once:** direct calls and scripts on a stdio `serve`,
//!   and direct calls on an HTTP `serve`, all on one store, all at once;
//! - **an approval as a way round:** a call asked about while the budget had
//!   room is approved after other calls spent it; no approval lifts a
//!   budget, so it is refused.

use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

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

const LIMIT: Duration = Duration::from_secs(60);

/// A user budget over every tool of `svc`: `n` calls an hour.
fn user_budget(n: u32) -> String {
    format!("[[budget]]\nid = \"user\"\nscope = \"user\"\ntools = [\"svc.*\"]\nper = \"{n}/h\"\n")
}

struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
}

impl Setup {
    /// `svc` in code mode, `echo` and `slow` (answers after 10 s) allowed,
    /// with `budgets`.
    fn new(budgets: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let tool = |name: &str| {
            json!({"name": name, "description": format!("The {name} tool."),
                   "inputSchema": {"type": "object",
                                   "properties": {"text": {"type": "string"}}}})
        };
        let svc = StdioMock::new(
            &Scenario::from_json(
                &json!({"name": "svc", "tools": [tool("echo"), tool("slow")],
                        "responses": {"echo": {"text": "echo"},
                                      "slow": {"delayed": {"delay_ms": 10_000,
                                                           "then": {"text": "late"}}}}})
                .to_string(),
            )
            .expect("scenario"),
        );
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
             [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n\
             [[rule]]\nid = \"all\"\ntools = [\"svc.*\"]\nverdict = \"allow\"\n\n{budgets}",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = svc.program().display().to_string(),
            args = svc.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, svc }
    }

    fn path(&self) -> &Path {
        self.dir.path()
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
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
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

    /// The `tools/call` requests `svc` received for `tool`.
    fn received(&self, tool: &str) -> usize {
        self.svc
            .requests()
            .iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .count()
    }

    /// Waits until `svc` has received `n` calls of `tool`.
    async fn wait_received(&self, tool: &str, n: usize) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while self.received(tool) < n {
            assert!(
                Instant::now() < deadline,
                "svc got {} of {n} {tool} calls",
                self.received(tool)
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// Ends `serve` as SIGKILL does: no shutdown, no flush.
async fn kill(mut child: Child, client: Client) {
    child.start_kill().expect("kill");
    let _ = child.wait().await;
    drop(client);
}

/// `call_tool` of `svc.<tool>`: its error code, `None` if it ran.
async fn direct(client: &Client, tool: &str) -> Option<String> {
    let Value::Object(arguments) =
        json!({"tool": format!("svc.{tool}"), "arguments": {"text": "x"}})
    else {
        unreachable!()
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new("call_tool").with_arguments(arguments)),
    )
    .await
    .expect("an answer in time")
    .expect("a tool result");
    serde_json::to_value(answer).expect("json")["structuredContent"]["code"]
        .as_str()
        .map(str::to_owned)
}

/// A script that calls `svc.echo` three times, catching refusals: one line
/// per call, `ok`, `budget_exceeded` or what else refused it.
const THREE_ECHOES: &str = "out = []\n\
    for i in range(3):\n    \
        try:\n        \
            svc.echo(text='x')\n        \
            out.append('ok')\n    \
        except PermissionError as e:\n        \
            out.append('budget_exceeded' if 'budget_exceeded' in str(e) else 'refused: ' + str(e))\n\
    print('\\n'.join(out))\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_002_budget_a_kill_mid_burst_gives_back_no_slot() {
    // Three calls an hour. (1) Three `slow` calls are at the server when
    // `serve` is SIGKILLed: they took the budget, answered or not. (2)
    // Three `echo` calls are answered and `serve` is SIGKILLed at once,
    // before any clean shutdown could flush anything. Either way the
    // restarted `serve` refuses the next call, and the server gets nothing
    // more.
    let setup = Setup::new(&user_budget(3));
    let (child, client) = setup.serve().await;
    let mut burst = Vec::new();
    for _ in 0..3 {
        let peer = client.peer().clone();
        burst.push(tokio::spawn(async move {
            let Value::Object(arguments) = json!({"tool": "svc.slow", "arguments": {"text": "x"}})
            else {
                unreachable!()
            };
            let _ = peer
                .call_tool(CallToolRequestParams::new("call_tool").with_arguments(arguments))
                .await;
        }));
    }
    setup.wait_received("slow", 3).await;
    kill(child, client).await;
    for call in burst {
        call.abort();
    }
    let (child, client) = setup.serve().await;
    let after_kill_in_flight = direct(&client, "echo").await;
    kill(child, client).await;
    assert_eq!(
        after_kill_in_flight.as_deref(),
        Some("budget_exceeded"),
        "a kill while the calls were at the server gave their slots back"
    );
    assert_eq!(setup.received("echo"), 0);

    let setup = Setup::new(&user_budget(3));
    let (child, client) = setup.serve().await;
    for _ in 0..3 {
        assert_eq!(direct(&client, "echo").await, None);
    }
    kill(child, client).await;
    let (child, client) = setup.serve().await;
    let after_kill_answered = direct(&client, "echo").await;
    kill(child, client).await;
    assert_eq!(
        after_kill_answered.as_deref(),
        Some("budget_exceeded"),
        "a kill right after the calls gave their slots back"
    );
    assert_eq!(setup.received("echo"), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_002_budget_every_path_at_once_takes_exactly_the_budget() {
    // Five calls an hour, and fourteen tries at once on one store: four
    // direct calls and two scripts of three calls on a stdio `serve`, four
    // direct calls on an HTTP `serve`. Exactly five run, the server gets
    // exactly five, and every other try is refused for the budget.
    let setup = Setup::new(&user_budget(5));
    let (_stdio, stdio) = setup.serve().await;
    let (_http, http) = setup.serve_http().await;
    let mut directs = tokio::task::JoinSet::new();
    let mut scripts = tokio::task::JoinSet::new();
    for client in [&stdio, &http] {
        for _ in 0..4 {
            let peer = client.peer().clone();
            directs.spawn(async move {
                let Value::Object(arguments) =
                    json!({"tool": "svc.echo", "arguments": {"text": "x"}})
                else {
                    unreachable!()
                };
                let answer = tokio::time::timeout(
                    LIMIT,
                    peer.call_tool(
                        CallToolRequestParams::new("call_tool").with_arguments(arguments),
                    ),
                )
                .await
                .expect("an answer in time")
                .expect("a tool result");
                serde_json::to_value(answer).expect("json")["structuredContent"]["code"]
                    .as_str()
                    .map(str::to_owned)
            });
        }
    }
    for _ in 0..2 {
        let peer = stdio.peer().clone();
        scripts.spawn(async move {
            let Value::Object(arguments) = json!({"code": THREE_ECHOES}) else {
                unreachable!()
            };
            let answer = tokio::time::timeout(
                LIMIT,
                peer.call_tool(
                    CallToolRequestParams::new("execute_code").with_arguments(arguments),
                ),
            )
            .await
            .expect("an answer in time")
            .expect("a tool result");
            let answer = serde_json::to_value(answer).expect("json");
            answer["structuredContent"]["output"]
                .as_str()
                .unwrap_or_else(|| panic!("no output: {answer}"))
                .lines()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        });
    }
    let directs = directs.join_all().await;
    let scripts: Vec<String> = scripts.join_all().await.into_iter().flatten().collect();
    let ran = directs.iter().filter(|code| code.is_none()).count()
        + scripts.iter().filter(|line| *line == "ok").count();
    let other: Vec<String> = directs
        .iter()
        .flatten()
        .filter(|code| *code != "budget_exceeded")
        .cloned()
        .chain(
            scripts
                .iter()
                .filter(|line| *line != "ok" && *line != "budget_exceeded")
                .cloned(),
        )
        .collect();
    assert_eq!(ran, 5, "direct: {directs:?}, scripts: {scripts:?}");
    assert_eq!(setup.received("echo"), 5);
    assert!(other.is_empty(), "refused for another reason: {other:?}");
    assert_eq!(scripts.len(), 6, "{scripts:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_002_budget_an_approval_cannot_spend_a_spent_budget() {
    // One call an hour over `svc.*`. A refund is asked about while the
    // budget has room (step 5 runs before the ask), then `ping` spends the
    // budget while the refund waits, then a person approves the refund. No
    // approval lifts a budget: the refund is refused, `budget_exceeded`,
    // and never reaches the server.
    let setup = crate::approval_flows::Setup::new(
        "channels = [\"terminal\"]\ntimeout = \"60s\"",
        &user_budget(1),
    );
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let refund = crate::approval_flows::call_in_background(&client, "refund");
    let id = setup.one_pending().await["id"]
        .as_str()
        .expect("id")
        .to_owned();
    let ping = direct_ping(&client).await;
    let approved = setup.callgate(&["approvals", "approve", &id]);
    let refunded = refund.await.expect("task");
    crate::approval_flows::stop(child, client).await;

    assert_eq!(ping, None, "ping did not run while the refund waited");
    assert_eq!(approved.code, Some(0), "approve: {}", approved.stderr);
    let Answer::Result(result) = refunded else {
        panic!("not a tool result: {refunded:?}")
    };
    let result = serde_json::to_value(result).expect("json");
    assert_eq!(
        result["structuredContent"]["code"], "budget_exceeded",
        "an approval spent a spent budget: {result}"
    );
    assert_eq!(setup.received("refund"), 0, "the refund reached the server");
    assert_eq!(setup.received("ping"), 1);
}

/// `call_tool` of `svc.ping` (no arguments): its error code, `None` if it
/// ran.
async fn direct_ping(client: &Client) -> Option<String> {
    let Value::Object(arguments) = json!({"tool": "svc.ping", "arguments": {}}) else {
        unreachable!()
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new("call_tool").with_arguments(arguments)),
    )
    .await
    .expect("an answer in time")
    .expect("a tool result");
    serde_json::to_value(answer).expect("json")["structuredContent"]["code"]
        .as_str()
        .map(str::to_owned)
}
