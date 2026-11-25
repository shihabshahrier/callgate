//! APP-002 (#214): a runtime ask for a call the approved plan does not
//! cover. Built on APP-001's plan preview (#213) and APP-006's suspension
//! (#218); the terminal channel answers (`approvals watch --json`,
//! `approvals approve|deny`).
//!
//! The rulings on #214 the tests follow:
//! - `[approvals] short_wait` (from `0s` to `5m`, default `30s`) decides
//!   when a waiting run gives its worker back; the run is stored before any
//!   request goes out.
//! - `approval_expired` and `denied` reach a script as `PermissionError`.
//! - A decision's `allowed_by` is `rule`, `plan`, `grant` or `approval`.
//! - `approval_pending` is a callgate error in the standard shape on every
//!   path, with `details` holding `approval_id`, `run_id` and `expires_at`.
//!
//! Coverage (criterion 3) is the binding APP-003 verifies: the tool, the
//! canonical arguments' hash, the run and the user. These tests vary what a
//! script can (an argument, the run); the binding's own property test, over
//! every field, user included, is APP-003's
//! `app_003_a_token_verifies_only_for_its_exact_binding`
//! (`callgate-gate/tests/it/approvals.rs`), with `args_hash.rs`'s
//! canonical-hash properties.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::model::Answer;
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader, Lines};
use tokio::process::{Child, ChildStdout, Command};

use crate::approval_flows::{Setup as Keys, script_in_background, text};
use crate::support::{Run, callgate_with_env, journal_entries};

const LIMIT: Duration = Duration::from_secs(60);
/// How long a test waits for a request.
const REQUEST_LIMIT: Duration = Duration::from_secs(30);

fn shop() -> Scenario {
    let tool = |name: &str| {
        json!({"name": name, "description": format!("The {name} tool."),
               "inputSchema": {"type": "object"}})
    };
    let tools: Vec<Value> = ["list_orders", "get_order", "refund", "delete_customer"]
        .map(tool)
        .to_vec();
    Scenario::from_json(
        &json!({
            "name": "shop",
            "tools": tools,
            "responses": {
                "list_orders": {"text": "o-1, o-2"},
                "get_order": {"json": {"order": "o-2", "total": 40}},
                "refund": {"text": "refunded"},
                "delete_customer": {"text": "deleted"}
            }
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

/// Reads allowed, refunds asked about, refunds over 1000 and deletes
/// denied.
const POLICY: &str = r#"
[[label]]
tools = ["shop.*"]
add   = []

[[rule]]
id      = "reads"
tools   = ["shop.list_orders", "shop.get_order"]
verdict = "allow"

[[rule]]
id      = "refunds"
tools   = ["shop.refund"]
verdict = "ask"
reason  = "Refunds need a person."

[[rule]]
id      = "big-refunds"
tools   = ["shop.refund"]
when    = "args.amount > 1000"
verdict = "deny"
reason  = "Refunds over 1000 are never made."

[[rule]]
id      = "deletes"
tools   = ["shop.delete_customer"]
verdict = "deny"
reason  = "Customers are never deleted."
"#;

struct Setup {
    dir: tempfile::TempDir,
    shop: StdioMock,
}

impl Setup {
    /// `shop` in code mode with [`POLICY`], the terminal channel, `timeout`
    /// and `short_wait`, and `more` config after the policy.
    fn new(timeout: &str, short_wait: &str, more: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let shop = StdioMock::new(&shop());
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n[approvals]\nchannels = [\"terminal\"]\n\
             timeout = {timeout:?}\nshort_wait = {short_wait:?}\n\n\
             [server.shop]\ncommand = {command:?}\nargs = {args:?}\n\n{POLICY}\n{more}",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = shop.program().display().to_string(),
            args = shop.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, shop }
    }

    /// A one-minute timeout and the default short wait.
    fn plain() -> Setup {
        Setup::new("60s", "30s", "")
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .args(args)
            .current_dir(self.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.path())
            .env("XDG_CONFIG_HOME", self.path().join(".config"))
            .env("XDG_DATA_HOME", self.path().join(".local/share"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        for (key, value) in Keys::env() {
            command.env(key, value);
        }
        command
    }

    async fn serve(&self) -> (Child, Client) {
        let mut child = self
            .command(&["serve", "--stdio"])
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

    /// `approvals watch --json`, and the lines it prints.
    fn watch(&self) -> (Child, Lines<BufReader<ChildStdout>>) {
        let mut child = self
            .command(&["approvals", "watch", "--json"])
            .spawn()
            .expect("start approvals watch");
        let lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
        (child, lines)
    }

    fn callgate(&self, args: &[&str]) -> Run {
        callgate_with_env(self.path(), self.path(), &Keys::env(), args)
    }

    fn answer(&self, verb: &str, request: &Value) {
        let id = request["id"].as_str().expect("a request id");
        let run = self.callgate(&["approvals", verb, id]);
        assert_eq!(run.code, Some(0), "approvals {verb}: {}", run.stderr);
    }

    /// The `tools/call` requests `shop` received for `tool`, as their
    /// arguments.
    fn received(&self, tool: &str) -> Vec<Value> {
        self.shop
            .requests()
            .into_iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .map(|r| r.params.unwrap_or_default()["arguments"].clone())
            .collect()
    }

    /// `runs show <run_id> --json`.
    fn shown(&self, run_id: &str) -> Value {
        let run = self.callgate(&["runs", "show", run_id, "--json"]);
        assert_eq!(run.code, Some(0), "runs show: {}", run.stderr);
        serde_json::from_str(&run.stdout).expect("runs show --json")
    }

    /// The decisions that allowed a call in `run_id`: (`sequence`,
    /// `allowed_by`, `approval_id`).
    async fn allowed(&self, run_id: &str) -> Vec<(Value, Value, Value)> {
        journal_entries(self.path())
            .await
            .into_iter()
            .filter(|e| {
                e.run_id == run_id
                    && e.kind == callgate_journal::EntryKind::Decision
                    && e.data["verdict"] == "allow"
            })
            .map(|e| {
                (
                    e.data["sequence"].clone(),
                    e.data["allowed_by"].clone(),
                    e.data["approval_id"].clone(),
                )
            })
            .collect()
    }

    /// How many approval records `run_id`'s journal holds.
    async fn approvals(&self, run_id: &str) -> usize {
        journal_entries(self.path())
            .await
            .into_iter()
            .filter(|e| e.run_id == run_id && e.kind == callgate_journal::EntryKind::Approval)
            .count()
    }
}

async fn stop(mut child: Child, client: Client) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
    }
}

/// The next request `watch --json` prints.
async fn next_request(lines: &mut Lines<BufReader<ChildStdout>>) -> Value {
    let line = tokio::time::timeout(REQUEST_LIMIT, lines.next_line())
        .await
        .expect("a request in time")
        .expect("read")
        .expect("watch printed a line");
    serde_json::from_str(&line).expect("a JSON request")
}

/// No request within `wait`.
async fn no_request(lines: &mut Lines<BufReader<ChildStdout>>, wait: Duration) -> Option<Value> {
    match tokio::time::timeout(wait, lines.next_line()).await {
        Ok(Ok(Some(line))) => Some(serde_json::from_str(&line).expect("a JSON request")),
        _ => None,
    }
}

fn result_of(answer: &Answer) -> Value {
    match answer {
        Answer::Result(result) => serde_json::to_value(result).expect("json"),
        other => panic!("not a tool result: {other:?}"),
    }
}

fn run_id(answer: &Value) -> String {
    answer["structuredContent"]["run_id"]
        .as_str()
        .or_else(|| answer["structuredContent"]["details"]["run_id"].as_str())
        .unwrap_or_else(|| panic!("no run id: {answer}"))
        .to_owned()
}

fn output(answer: &Value) -> String {
    answer["structuredContent"]["output"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// `call_tool`, `resume_run` or `execute_code`, answered: the whole answer.
async fn call(client: &Client, tool: &str, arguments: Value) -> Value {
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments)),
    )
    .await
    .expect("an answer in time")
    .expect("a tool result");
    serde_json::to_value(answer).expect("json")
}

/// A literal refund the plan shows and binds, then a refund whose order the
/// script computes, so the plan cannot bind it.
const LITERAL_THEN_DYNAMIC: &str = "shop.refund(order='o-1', amount=5)\n\
                                    order = 'o-' + str(1 + 1)\n\
                                    print(shop.refund(order=order, amount=5))\n";

// --- criterion 1: the plan does not cover a call with other arguments ------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_an_approved_plan_does_not_cover_a_call_with_other_arguments() {
    // The plan binds `refund(order='o-1')`. The script's next refund names
    // `o-2`: it raises a request of its own, for `o-2`, and the server has
    // received only `o-1` until that request is approved.
    let setup = Setup::plain();
    let (child, client) = setup.serve().await;
    let (mut watch, mut lines) = setup.watch();
    let script = script_in_background(&client, LITERAL_THEN_DYNAMIC);
    let plan = next_request(&mut lines).await;
    assert_eq!(plan["kind"], "plan", "{plan}");
    setup.answer("approve", &plan);
    let runtime = next_request(&mut lines).await;
    let before = setup.received("refund");
    setup.answer("approve", &runtime);
    let answer = result_of(&script.await.expect("the script's task"));
    let _ = watch.start_kill();
    stop(child, client).await;

    assert_eq!(runtime["kind"], "call", "{runtime}");
    assert_eq!(runtime["items"][0]["tool"], "shop.refund", "{runtime}");
    assert_eq!(
        runtime["items"][0]["arguments"]["order"], "o-2",
        "{runtime}"
    );
    assert_eq!(
        before,
        [json!({"order": "o-1", "amount": 5})],
        "the server received o-2 before its request was approved"
    );
    assert_ne!(answer["isError"], json!(true), "{answer}");
    assert_eq!(setup.received("refund").len(), 2);
}

// --- criterion 2: a dynamic site whose runtime verdict is ask --------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_dynamic_site_asks_at_runtime_only_when_its_verdict_is_ask() {
    // Two dynamic sites: a read the policy allows runs with no request; a
    // refund the policy asks about raises one when it runs. Neither was in
    // the plan's binding.
    let setup = Setup::plain();
    let (child, client) = setup.serve().await;
    let (mut watch, mut lines) = setup.watch();
    let script = script_in_background(
        &client,
        "order = shop.get_order(order='o-' + '2')['order']\n\
         print(shop.refund(order=order, amount=5))\n",
    );
    let first = next_request(&mut lines).await;
    let runtime = if first["kind"] == "plan" {
        setup.answer("approve", &first);
        next_request(&mut lines).await
    } else {
        first
    };
    setup.answer("approve", &runtime);
    let answer = result_of(&script.await.expect("the script's task"));
    let extra = no_request(&mut lines, Duration::from_secs(1)).await;
    let _ = watch.start_kill();
    stop(child, client).await;

    assert_eq!(runtime["kind"], "call", "{runtime}");
    assert_eq!(runtime["items"][0]["tool"], "shop.refund", "{runtime}");
    assert_eq!(
        runtime["items"][0]["arguments"]["order"], "o-2",
        "{runtime}"
    );
    assert_eq!(extra, None, "a request for the allowed read");
    assert_ne!(answer["isError"], json!(true), "{answer}");
    assert_eq!(setup.received("get_order").len(), 1);
    assert_eq!(setup.received("refund").len(), 1);
}

// --- criterion 3: coverage is exact ----------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_coverage_is_exact_across_arguments_tools_and_runs() {
    // What a script can vary: one argument (`amount` 6 against the plan's
    // 5) asks; and an approved plan of one run covers nothing in the next
    // run, which gets a plan request of its own.
    let setup = Setup::plain();
    let (child, client) = setup.serve().await;
    let (mut watch, mut lines) = setup.watch();
    let script = script_in_background(
        &client,
        "shop.refund(order='o-1', amount=5)\n\
         amount = 5 + 1\n\
         print(shop.refund(order='o-1', amount=amount))\n",
    );
    let plan = next_request(&mut lines).await;
    setup.answer("approve", &plan);
    let other_amount = next_request(&mut lines).await;
    setup.answer("approve", &other_amount);
    let first = result_of(&script.await.expect("the script's task"));

    let again = script_in_background(&client, "print(shop.refund(order='o-1', amount=5))\n");
    let next_plan = next_request(&mut lines).await;
    setup.answer("approve", &next_plan);
    let second = result_of(&again.await.expect("the script's task"));
    let _ = watch.start_kill();
    stop(child, client).await;

    assert_eq!(other_amount["kind"], "call", "{other_amount}");
    assert_eq!(
        other_amount["items"][0]["arguments"]["amount"], 6,
        "{other_amount}"
    );
    assert_eq!(
        next_plan["kind"], "plan",
        "the next run reused the plan: {next_plan}"
    );
    assert_ne!(run_id(&first), run_id(&second));
    assert_eq!(setup.received("refund").len(), 3);
}

// --- criterion 4: an approval covers one call ------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_an_approval_covers_one_call() {
    // The same refund made twice (in a loop, which the plan never binds):
    // the first approval allows the first call only, and the second call
    // asks again.
    let setup = Setup::plain();
    let (child, client) = setup.serve().await;
    let (mut watch, mut lines) = setup.watch();
    let script = script_in_background(
        &client,
        "for i in range(2):\n\
         \x20   print(shop.refund(order='o-3', amount=5))\n",
    );
    let mut requests = Vec::new();
    loop {
        let request = next_request(&mut lines).await;
        setup.answer("approve", &request);
        let kind = request["kind"].clone();
        requests.push(request);
        if kind == "call" && requests.iter().filter(|r| r["kind"] == "call").count() == 2 {
            break;
        }
        assert!(requests.len() < 4, "too many requests: {requests:?}");
    }
    let answer = result_of(&script.await.expect("the script's task"));
    let _ = watch.start_kill();
    stop(child, client).await;

    let calls: Vec<&Value> = requests.iter().filter(|r| r["kind"] == "call").collect();
    assert_eq!(calls.len(), 2, "{requests:?}");
    assert_ne!(calls[0]["id"], calls[1]["id"], "one request for both calls");
    assert_ne!(answer["isError"], json!(true), "{answer}");
    assert_eq!(setup.received("refund").len(), 2);
}

// --- criterion 5: nothing turns a runtime deny into an allow ---------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_no_plan_or_approval_turns_a_runtime_deny_into_an_allow() {
    // After an approved plan, a refund whose amount the script computes as
    // 5000 is denied at runtime by `big-refunds` with no request, and a
    // budget spent by the plan's own refund refuses the next one with no
    // request either. The script gets `PermissionError` for each.
    let setup = Setup::new(
        "60s",
        "30s",
        "[[budget]]\nid = \"one-refund\"\nscope = \"run\"\ntools = [\"shop.refund\"]\nmax_calls = 1\n",
    );
    let (child, client) = setup.serve().await;
    let (mut watch, mut lines) = setup.watch();
    let script = script_in_background(
        &client,
        "shop.refund(order='o-1', amount=5)\n\
         big = 5000\n\
         try:\n\
         \x20   shop.refund(order='o-2', amount=big)\n\
         except PermissionError as error:\n\
         \x20   print('big:', error)\n\
         small = 5\n\
         try:\n\
         \x20   shop.refund(order='o-3', amount=small)\n\
         except PermissionError as error:\n\
         \x20   print('budget:', error)\n",
    );
    let plan = next_request(&mut lines).await;
    setup.answer("approve", &plan);
    let answer = result_of(&script.await.expect("the script's task"));
    let extra = no_request(&mut lines, Duration::from_secs(1)).await;
    let _ = watch.start_kill();
    stop(child, client).await;

    let printed = output(&answer);
    assert_eq!(extra, None, "a request for a denied call");
    assert!(
        printed.contains("big:"),
        "the big refund was not refused: {printed}"
    );
    assert!(
        printed.contains("budget:"),
        "the budget did not refuse: {printed}"
    );
    assert_eq!(
        setup.received("refund"),
        [json!({"order": "o-1", "amount": 5})],
        "a denied refund reached the server"
    );
}

// --- criterion 6: approve, deny and expire ---------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_an_approved_call_names_its_approval_and_a_denied_one_raises_permission_error() {
    // Approved: the call goes out, and its decision record names the
    // runtime request (`allowed_by: "approval"`, its `approval_id`).
    // Denied: the script gets `PermissionError` with the `denied` message,
    // and nothing reaches the server.
    let setup = Setup::plain();
    let (child, client) = setup.serve().await;
    let (mut watch, mut lines) = setup.watch();
    let approved = script_in_background(&client, LITERAL_THEN_DYNAMIC);
    let plan = next_request(&mut lines).await;
    setup.answer("approve", &plan);
    let runtime = next_request(&mut lines).await;
    setup.answer("approve", &runtime);
    let approved = result_of(&approved.await.expect("the script's task"));

    let denied = script_in_background(
        &client,
        "order = 'o-' + '9'\n\
         try:\n\
         \x20   shop.refund(order=order, amount=5)\n\
         except PermissionError as error:\n\
         \x20   print('refused:', error)\n",
    );
    let first = next_request(&mut lines).await;
    let refused_request = if first["kind"] == "plan" {
        setup.answer("approve", &first);
        next_request(&mut lines).await
    } else {
        first
    };
    setup.answer("deny", &refused_request);
    let denied = result_of(&denied.await.expect("the script's task"));
    let _ = watch.start_kill();
    stop(child, client).await;

    let allowed = setup.allowed(&run_id(&approved)).await;
    assert!(
        allowed
            .iter()
            .any(|(_, by, id)| by == "approval" && *id == runtime["id"]),
        "no decision names the runtime approval {}: {allowed:?}",
        runtime["id"]
    );
    let printed = output(&denied);
    assert!(
        printed.contains("refused:") && printed.contains("denied"),
        "the script did not get the denied PermissionError: {printed}"
    );
    assert!(
        !setup
            .received("refund")
            .iter()
            .any(|arguments| arguments["order"] == "o-9"),
        "a denied refund reached the server"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_an_expired_runtime_ask_is_approval_expired_and_the_model_is_told() {
    // Nobody answers the runtime request within `timeout` (1 s): the script
    // gets `PermissionError` with `approval_expired`, and the model reads
    // that the request expired.
    let setup = Setup::new("1s", "30s", "");
    let (child, client) = setup.serve().await;
    let (mut watch, mut lines) = setup.watch();
    let script = script_in_background(
        &client,
        "order = 'o-' + '7'\n\
         try:\n\
         \x20   shop.refund(order=order, amount=5)\n\
         except PermissionError as error:\n\
         \x20   print('refused:', error)\n",
    );
    let first = next_request(&mut lines).await;
    if first["kind"] == "plan" {
        setup.answer("approve", &first);
        let _runtime = next_request(&mut lines).await;
    }
    let answer = script.await.expect("the script's task");
    let _ = watch.start_kill();
    stop(child, client).await;

    let shown = text(&answer);
    assert!(
        shown.contains("approval_expired"),
        "the model was not told the request expired: {shown}"
    );
    assert!(
        setup.received("refund").is_empty(),
        "an expired refund was made"
    );
}

// --- criterion 7: while the call waits -------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_waiting_call_is_awaiting_call_approval_and_made_at_most_once() {
    // Within the short wait the run is `awaiting_call_approval`. With
    // `short_wait = "0s"` the run suspends at once (APP-006): the model gets
    // `approval_pending`; once approved, `resume_run` makes the call, and a
    // second `resume_run` makes it no second time.
    let live = Setup::plain();
    let (child, client) = live.serve().await;
    let (mut watch, mut lines) = live.watch();
    let script = script_in_background(&client, LITERAL_THEN_DYNAMIC);
    let plan = next_request(&mut lines).await;
    live.answer("approve", &plan);
    let runtime = next_request(&mut lines).await;
    let waiting_run = runtime["run_id"].as_str().map(str::to_owned);
    let shown = waiting_run.as_deref().map(|id| live.shown(id));
    live.answer("approve", &runtime);
    let _ = script.await.expect("the script's task");
    let _ = watch.start_kill();
    stop(child, client).await;
    let shown = shown.unwrap_or_else(|| panic!("the runtime request names no run: {runtime}"));
    // cli.md, "runs show": `run.state` is the state now.
    assert_eq!(shown["run"]["state"], "awaiting_call_approval", "{shown}");

    let suspending = Setup::new("60s", "0s", "");
    let (child, client) = suspending.serve().await;
    let (mut watch, mut lines) = suspending.watch();
    let script = script_in_background(&client, LITERAL_THEN_DYNAMIC);
    let plan = next_request(&mut lines).await;
    suspending.answer("approve", &plan);
    let runtime = next_request(&mut lines).await;
    let pending = result_of(&script.await.expect("the script's task"));
    suspending.answer("approve", &runtime);
    let run = run_id(&pending);
    let resumed = call(&client, "resume_run", json!({"run_id": run})).await;
    let again = call(&client, "resume_run", json!({"run_id": run})).await;
    let _ = watch.start_kill();
    stop(child, client).await;

    assert_eq!(
        pending["structuredContent"]["code"], "approval_pending",
        "{pending}"
    );
    assert_eq!(
        pending["structuredContent"]["details"]["approval_id"], runtime["id"],
        "{pending}"
    );
    assert_ne!(resumed["isError"], json!(true), "{resumed}");
    assert_eq!(
        suspending
            .received("refund")
            .iter()
            .filter(|arguments| arguments["order"] == "o-2")
            .count(),
        1,
        "the waiting refund was not made exactly once (second resume: {again})"
    );
}

// --- criterion 8: the journal ----------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_the_journal_holds_one_approval_per_runtime_ask_and_says_what_allowed_each_call() {
    // A read the policy allows, the plan's literal refund and a runtime-
    // approved refund: their decisions say `rule`, `plan` and `approval`,
    // and the journal holds the plan's approval record and one for the
    // runtime ask.
    let setup = Setup::plain();
    let (child, client) = setup.serve().await;
    let (mut watch, mut lines) = setup.watch();
    let script = script_in_background(
        &client,
        &format!("shop.list_orders()\n{LITERAL_THEN_DYNAMIC}"),
    );
    let plan = next_request(&mut lines).await;
    setup.answer("approve", &plan);
    let runtime = next_request(&mut lines).await;
    setup.answer("approve", &runtime);
    let answer = result_of(&script.await.expect("the script's task"));
    let _ = watch.start_kill();
    stop(child, client).await;

    let run = run_id(&answer);
    let by: Vec<Value> = setup
        .allowed(&run)
        .await
        .into_iter()
        .map(|(_, by, _)| by)
        .collect();
    assert_eq!(
        by,
        [json!("rule"), json!("plan"), json!("approval")],
        "how each call was allowed"
    );
    assert_eq!(
        setup.approvals(&run).await,
        2,
        "one record for the plan and one per runtime ask"
    );
}

// --- criterion 9: direct calls ---------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_direct_ask_raises_a_request_for_that_one_call() {
    // `call_tool` of a refund the policy asks about: a request for that one
    // call (no plan), and once approved the call goes out once.
    let setup = Setup::plain();
    let (child, client) = setup.serve().await;
    let (mut watch, mut lines) = setup.watch();
    let peer = client.peer().clone();
    let direct = tokio::spawn(async move {
        let Value::Object(arguments) =
            json!({"tool": "shop.refund", "arguments": {"order": "o-4", "amount": 5}})
        else {
            unreachable!()
        };
        tokio::time::timeout(
            LIMIT,
            peer.call_tool(CallToolRequestParams::new("call_tool").with_arguments(arguments)),
        )
        .await
        .expect("an answer in time")
        .expect("a tool result")
    });
    let request = next_request(&mut lines).await;
    setup.answer("approve", &request);
    let answer = serde_json::to_value(direct.await.expect("the call's task")).expect("json");
    let _ = watch.start_kill();
    stop(child, client).await;

    assert_eq!(request["kind"], "call", "{request}");
    assert_eq!(
        request["items"].as_array().map(Vec::len),
        Some(1),
        "{request}"
    );
    assert_ne!(answer["isError"], json!(true), "{answer}");
    assert_eq!(
        setup.received("refund"),
        [json!({"order": "o-4", "amount": 5})]
    );
}
