//! A value nested as deep as the sandbox protocol lets the other side read,
//! and one level deeper, both ways (EXE-001, #788, criterion 5).
//!
//! The protocol refuses a message nested deeper than
//! [`callgate_proto::MAX_NESTING_DEPTH`] levels, the message object
//! included. A `result` wraps the call's value in 2 levels
//! (`{"type": "result", ..., "outcome": {"value": V}}`) and a `call` wraps
//! each argument in 2 (`{"type": "call", ..., "arguments": {"v": V}}`); a
//! `calls` batch wraps each argument in 4, the deepest wrapping, so the
//! deepest value either side may send is [`VALUE_LIMIT`]
//! ([`callgate_proto::MAX_VALUE_DEPTH`], the ruling 8255965958). A value
//! "nested `n` levels" here is `n` arrays and objects, one inside the
//! other, around a scalar: `[[0]]` is nested 2 levels.
//!
//! The same holds for arguments in an `asyncio.gather`, whose `calls`
//! message wraps each in 4 levels. A script's final value past the limit
//! comes back with its deeper parts as their `repr()`, so `done` is never
//! past the protocol's limit either.
//!
//! A result at the limit reaches the script whole, and one level over is an
//! error of that call that the script catches, after which the run makes
//! its later calls and finishes. Arguments at the limit reach the server,
//! and one level over are refused in the worker with a `TypeError` the
//! script catches, and the server gets nothing. In each, the pool replaces
//! no worker and the client gets no `internal_error`.
//!
//! On `main` at `8aa452ee` the two rows at the limit pass: they guard the
//! limit, so a fix that refuses less than the other side reads turns them
//! red. With the limit at 62, the two rows one level over failed there: the
//! worker refused the result's message and exited, and the host refused the
//! call's message and stopped the worker, and in both the client got
//! `internal_error`. At 60 they fail on code without the fix, since a value
//! nested 61 still passes: the result reaches the script whole, and the
//! arguments are sent.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Stdio;
use std::time::{Duration, Instant};

use callgate_testkit::model::Answer;
use callgate_testkit::stdio::{ResponseSpec, Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

const LIMIT: Duration = Duration::from_secs(60);

/// The deepest value either side of the sandbox protocol may send: the
/// message's limit less the deepest wrapping, a batch's 4 (criterion 1).
const VALUE_LIMIT: usize = callgate_proto::MAX_VALUE_DEPTH;

/// `{"v": [[...[0]...]]}`, nested `levels` levels in all (at least 1).
fn nested(levels: usize) -> Value {
    let mut inner = json!(0);
    for _ in 1..levels {
        inner = json!([inner]);
    }
    json!({ "v": inner })
}

/// How deep `value` nests: arrays and objects, one inside the other.
fn depth(value: &Value) -> usize {
    match value {
        Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        Value::Object(map) => 1 + map.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// A project whose server `svc` has `deep_at` (a result nested
/// [`VALUE_LIMIT`] levels), `deep_over` (one level more), `take` (answers
/// `taken`, whatever its arguments) and `ping`; one warm worker.
struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
}

impl Setup {
    fn new() -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let mut scenario = Scenario::from_json(
            &json!({
                "name": "svc",
                "tools": [
                    {"name": "deep_at", "description": "A result nested to the limit.",
                     "inputSchema": {"type": "object", "properties": {}}},
                    {"name": "deep_over", "description": "A result nested one level past the limit.",
                     "inputSchema": {"type": "object", "properties": {}}},
                    {"name": "take", "description": "Takes any value.",
                     "inputSchema": {"type": "object", "properties": {"v": {}}}},
                    {"name": "ping", "description": "Answers pong.",
                     "inputSchema": {"type": "object", "properties": {}}}
                ],
                "responses": {
                    "take": {"text": "taken"},
                    "ping": {"text": "pong"}
                }
            })
            .to_string(),
        )
        .expect("a valid scenario");
        scenario
            .responses
            .insert("deep_at".into(), ResponseSpec::Json(nested(VALUE_LIMIT)));
        scenario.responses.insert(
            "deep_over".into(),
            ResponseSpec::Json(nested(VALUE_LIMIT + 1)),
        );
        let svc = StdioMock::new(&scenario);
        let args: Vec<String> = svc.args().iter().map(|a| format!("{a:?}")).collect();
        let config = format!(
            r#"version = 1

[expose]
mode = "code"

[journal]
store = {journal:?}

[execute]
pool_size = 1

[server.svc]
command = {command:?}
args    = [{args}]

[[rule]]
id      = "svc"
tools   = ["svc.deep_at", "svc.deep_over", "svc.take", "svc.ping"]
verdict = "allow"
"#,
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = svc.program().display().to_string(),
            args = args.join(", "),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, svc }
    }

    /// `callgate serve --stdio` in the project, past its handshake.
    async fn serve(&self) -> Session {
        let dir = self.dir.path();
        let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .expect("start callgate serve");
        let pid = child.id().expect("serve's pid");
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
        Session { child, client, pid }
    }

    /// The `tools/call` requests `svc` received for `tool`.
    fn calls_to(&self, tool: &str) -> Vec<callgate_testkit::Request> {
        self.svc
            .requests()
            .into_iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .collect()
    }
}

struct Session {
    child: Child,
    client: Client,
    pid: u32,
}

impl Session {
    async fn execute(&self, code: &str) -> Answer {
        let Value::Object(arguments) = json!({"code": code}) else {
            unreachable!()
        };
        let answer = tokio::time::timeout(
            LIMIT,
            self.client
                .call_tool(CallToolRequestParams::new("execute_code").with_arguments(arguments)),
        )
        .await
        .unwrap_or_else(|_| panic!("no answer in {LIMIT:?} to {code:?}"));
        match answer {
            Ok(result) => Answer::Result(result),
            Err(rmcp::ServiceError::McpError(error)) => Answer::Rpc(error),
            Err(error) => panic!("callgate serve failed on {code:?}: {error}"),
        }
    }

    /// Runs `code` and checks what each row checks: it succeeds, with no
    /// `internal_error`, and the pool still has the worker it had before.
    async fn runs_on_the_same_worker(&self, code: &str) -> String {
        let before = stable_workers(self.pid).await;
        let answer = self.execute(code).await;
        assert_ne!(
            answer.error_code().as_deref(),
            Some("internal_error"),
            "{}",
            answer.text()
        );
        assert!(!answer.failed(), "the script failed: {}", answer.text());
        let after = stable_workers(self.pid).await;
        assert_eq!(
            after,
            before,
            "the pool replaced its worker: {}",
            answer.text()
        );
        answer.text()
    }

    async fn stop(mut self) {
        drop(self.client);
        if tokio::time::timeout(LIMIT, self.child.wait())
            .await
            .is_err()
        {
            let _ = self.child.start_kill();
            let _ = self.child.wait().await;
        }
    }
}

/// Every live `callgate-worker` process below `root`.
fn workers(root: u32) -> BTreeSet<u32> {
    let out = std::process::Command::new("ps")
        .args(["-A", "-o", "pid=,ppid=,stat=,comm="])
        .output()
        .expect("run ps");
    let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut info: BTreeMap<u32, (String, String)> = BTreeMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split_whitespace();
        let (Some(pid), Some(ppid), Some(stat)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let (Ok(pid), Ok(ppid)) = (pid.parse::<u32>(), ppid.parse::<u32>()) else {
            continue;
        };
        let comm = parts.collect::<Vec<_>>().join(" ");
        children.entry(ppid).or_default().push(pid);
        info.insert(pid, (stat.to_owned(), comm));
    }
    let mut found = BTreeSet::new();
    let mut pending = vec![root];
    while let Some(pid) = pending.pop() {
        for &child in children.get(&pid).into_iter().flatten() {
            pending.push(child);
            if let Some((stat, comm)) = info.get(&child)
                && comm.ends_with("callgate-worker")
                && !stat.starts_with('Z')
            {
                found.insert(child);
            }
        }
    }
    found
}

/// The pool's workers once they have been the same for 300 ms: at least one.
async fn stable_workers(root: u32) -> BTreeSet<u32> {
    let deadline = Instant::now() + LIMIT;
    let mut last = BTreeSet::new();
    let mut since = Instant::now();
    loop {
        let now = workers(root);
        if now != last {
            last = now;
            since = Instant::now();
        } else if !last.is_empty() && since.elapsed() >= Duration::from_millis(300) {
            return last;
        }
        assert!(
            Instant::now() < deadline,
            "the pool never settled: {last:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A script line that prints how deep `name`, a value [`nested`] builds,
/// nests: `depth <n>`.
fn print_depth(name: &str) -> String {
    format!("x = {name}['v']\nd = 1\nwhile x != 0:\n    x = x[0]\n    d += 1\nprint('depth', d)\n")
}

/// A script line that sets `v` to a value nested `levels` levels.
fn build(levels: usize) -> String {
    format!("v = 0\nfor i in range({levels}):\n    v = [v]\n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_001_a_result_at_the_limit_reaches_the_script() {
    let setup = Setup::new();
    let session = setup.serve().await;
    let code = format!("r = svc.deep_at()\n{}", print_depth("r"));
    let text = session.runs_on_the_same_worker(&code).await;
    assert!(
        text.contains(&format!("depth {VALUE_LIMIT}")),
        "the script did not get the whole value: {text}"
    );
    session.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_001_a_result_one_level_over_is_caught_and_the_run_finishes_its_later_calls() {
    let setup = Setup::new();
    let session = setup.serve().await;
    let code = "try:\n    r = svc.deep_over()\n    print('MARK-REACHED')\n\
                except Exception as e:\n    print('caught:', e)\n\
                print(svc.ping())\nprint('finished')\n";
    let text = session.runs_on_the_same_worker(code).await;
    let caught = text
        .lines()
        .find(|line| line.contains("caught:"))
        .unwrap_or_else(|| panic!("the script caught nothing: {text}"));
    // Criterion 2: the error gives the limit.
    assert!(
        caught.contains(&VALUE_LIMIT.to_string()),
        "the error does not give the limit, {VALUE_LIMIT}: {caught}"
    );
    assert!(!text.contains("MARK-REACHED"), "{text}");
    assert!(
        text.contains("pong") && text.contains("finished"),
        "the run did not go on after the error: {text}"
    );
    // The call was made, once, and so was the later one.
    assert_eq!(setup.calls_to("deep_over").len(), 1, "{text}");
    assert_eq!(setup.calls_to("ping").len(), 1, "{text}");
    session.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_001_arguments_at_the_limit_are_sent() {
    let setup = Setup::new();
    let session = setup.serve().await;
    let code = format!("{}print(svc.take(v=v))\n", build(VALUE_LIMIT));
    let text = session.runs_on_the_same_worker(&code).await;
    assert!(text.contains("taken"), "{text}");
    let calls = setup.calls_to("take");
    assert_eq!(calls.len(), 1, "{text}");
    let sent = calls[0].arguments.as_ref().expect("arguments");
    assert_eq!(
        depth(&sent["v"]),
        VALUE_LIMIT,
        "the server did not get the whole value"
    );
    session.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_001_arguments_one_level_over_are_caught_by_the_script() {
    let setup = Setup::new();
    let session = setup.serve().await;
    let code = format!(
        "{}try:\n    svc.take(v=v)\n    print('MARK-SENT')\n\
         except TypeError as e:\n    print('caught:', e)\n\
         print(svc.ping())\nprint('finished')\n",
        build(VALUE_LIMIT + 1)
    );
    let text = session.runs_on_the_same_worker(&code).await;
    assert!(
        text.contains("caught:"),
        "the script caught no TypeError: {text}"
    );
    assert!(!text.contains("MARK-SENT"), "{text}");
    assert!(
        text.contains("pong") && text.contains("finished"),
        "the run did not go on after the error: {text}"
    );
    assert!(setup.calls_to("take").is_empty(), "the server got the call");
    assert_eq!(setup.calls_to("ping").len(), 1, "{text}");
    session.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_001_in_a_gather_arguments_at_the_limit_are_sent() {
    // A batch (`calls`) wraps each argument in 4 levels, the deepest
    // wrapping: at the limit its message is at the protocol's 64.
    let setup = Setup::new();
    let session = setup.serve().await;
    let code = format!(
        "import asyncio\n{}print(await asyncio.gather(svc.take(v=v), svc.ping()))\n",
        build(VALUE_LIMIT)
    );
    let text = session.runs_on_the_same_worker(&code).await;
    assert!(text.contains("taken") && text.contains("pong"), "{text}");
    let calls = setup.calls_to("take");
    assert_eq!(calls.len(), 1, "{text}");
    let sent = calls[0].arguments.as_ref().expect("arguments");
    assert_eq!(
        depth(&sent["v"]),
        VALUE_LIMIT,
        "the server did not get the whole value"
    );
    assert_eq!(setup.calls_to("ping").len(), 1, "{text}");
    session.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_001_in_a_gather_arguments_one_level_over_are_caught_by_the_script() {
    let setup = Setup::new();
    let session = setup.serve().await;
    let code = format!(
        "import asyncio\n{}try:\n    await asyncio.gather(svc.take(v=v), svc.take(v=v))\n    \
         print('MARK-SENT')\nexcept TypeError as e:\n    print('caught:', e)\n\
         print(svc.ping())\nprint('finished')\n",
        build(VALUE_LIMIT + 1)
    );
    let text = session.runs_on_the_same_worker(&code).await;
    let caught = text
        .lines()
        .find(|line| line.contains("caught:"))
        .unwrap_or_else(|| panic!("the script caught no TypeError: {text}"));
    assert!(
        caught.contains(&VALUE_LIMIT.to_string()),
        "the error does not give the limit, {VALUE_LIMIT}: {caught}"
    );
    assert!(!text.contains("MARK-SENT"), "{text}");
    assert!(
        text.contains("pong") && text.contains("finished"),
        "the run did not go on after the error: {text}"
    );
    assert!(setup.calls_to("take").is_empty(), "the server got the call");
    assert_eq!(setup.calls_to("ping").len(), 1, "{text}");
    session.stop().await;
}

/// The script's final value, the JSON line its output ends with.
fn final_value(text: &str) -> Value {
    text.lines()
        .rev()
        .find_map(|line| {
            serde_json::from_str::<Value>(line)
                .ok()
                .filter(Value::is_array)
        })
        .unwrap_or_else(|| panic!("no final value: {text}"))
}

/// A final value built by [`build`] `levels` deep, as the worker writes it:
/// its [`VALUE_LIMIT`] outer lists, the innermost holding the `repr()` of
/// what was deeper.
fn written_final_value(levels: usize) -> Value {
    let deeper = levels - VALUE_LIMIT;
    let mut value = json!(format!("{}0{}", "[".repeat(deeper), "]".repeat(deeper)));
    for _ in 0..VALUE_LIMIT {
        value = json!([value]);
    }
    value
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_001_a_final_value_one_level_over_comes_back_with_its_deeper_parts_as_repr() {
    // `done` wraps the final value in 1 level, but the limit is one for
    // every value (criterion 4): the parts past it are written as their
    // `repr()`, as a final value's parts with no JSON form are.
    let setup = Setup::new();
    let session = setup.serve().await;
    let code = format!("{}v\n", build(VALUE_LIMIT + 1));
    let text = session.runs_on_the_same_worker(&code).await;
    assert_eq!(
        final_value(&text),
        written_final_value(VALUE_LIMIT + 1),
        "{text}"
    );
    session.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_001_a_final_value_nested_64_levels_ends_the_run_with_no_worker_replaced() {
    // As deep as a message may nest: a `done` that carried it whole would
    // be past the protocol's limit.
    let setup = Setup::new();
    let session = setup.serve().await;
    let levels = callgate_proto::MAX_NESTING_DEPTH;
    let code = format!("{}v\n", build(levels));
    let text = session.runs_on_the_same_worker(&code).await;
    assert_eq!(final_value(&text), written_final_value(levels), "{text}");
    session.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_001_the_journal_has_a_call_whose_result_was_too_deep_as_made_with_what_stood_for_it() {
    // Criterion 2's last part: the call was made, so its result entry says
    // `ok`, and `too_deep` stands for the result the script was not given,
    // with how deep it nests and the limit.
    let setup = Setup::new();
    let session = setup.serve().await;
    let answer = session
        .execute("try:\n    svc.deep_over()\nexcept Exception as e:\n    print('caught:', e)\n")
        .await;
    session.stop().await;
    let text = answer.text();
    assert!(text.contains("caught:"), "{text}");
    let run_id = answer
        .value()
        .and_then(|value| value["run_id"].as_str().map(str::to_owned))
        .unwrap_or_else(|| panic!("no run id: {text}"));
    let dir = setup.dir.path();
    let shown =
        crate::support::callgate_with_env(dir, dir, &[], &["runs", "show", &run_id, "--json"]);
    assert_eq!(shown.code, Some(0), "{}", shown.stderr);
    let run: Value = serde_json::from_str(&shown.stdout).expect("runs show --json");
    let calls = run["calls"].as_array().expect("calls");
    let call = calls
        .iter()
        .find(|call| call["tool"] == "svc.deep_over")
        .unwrap_or_else(|| panic!("no svc.deep_over call: {run}"));
    let result = &call["result"];
    assert_eq!(result["status"], "ok", "the call was made: {result}");
    assert_eq!(
        result["too_deep"],
        json!({"depth": VALUE_LIMIT + 1, "limit": VALUE_LIMIT}),
        "{result}"
    );
    assert_eq!(setup.calls_to("deep_over").len(), 1, "{text}");
    // The text view says it on the call's result line.
    let shown = crate::support::callgate_with_env(dir, dir, &[], &["runs", "show", &run_id]);
    assert_eq!(shown.code, Some(0), "{}", shown.stderr);
    let says = format!(
        "nests {} levels, deeper than the {VALUE_LIMIT} a script is given",
        VALUE_LIMIT + 1
    );
    assert!(
        shown
            .stdout
            .lines()
            .any(|line| line.trim_start().starts_with("result     ok") && line.ends_with(&says)),
        "{}",
        shown.stdout
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_001_the_journal_has_a_result_at_the_limit_as_given_with_no_too_deep_mark() {
    // The other side of the journal's mark (the architect, on the tester's
    // live mutant of the mark's limit one lower): a result nested exactly
    // [`VALUE_LIMIT`] levels is given to the script, so its result entry
    // says `ok` with its size and no `too_deep`. One level over has the
    // mark, which the row above holds at `VALUE_LIMIT + 1`.
    let setup = Setup::new();
    let session = setup.serve().await;
    let answer = session
        .execute(&format!("r = svc.deep_at()\n{}", print_depth("r")))
        .await;
    session.stop().await;
    let text = answer.text();
    assert!(text.contains(&format!("depth {VALUE_LIMIT}")), "{text}");
    let run_id = answer
        .value()
        .and_then(|value| value["run_id"].as_str().map(str::to_owned))
        .unwrap_or_else(|| panic!("no run id: {text}"));
    let dir = setup.dir.path();
    let shown =
        crate::support::callgate_with_env(dir, dir, &[], &["runs", "show", &run_id, "--json"]);
    assert_eq!(shown.code, Some(0), "{}", shown.stderr);
    let run: Value = serde_json::from_str(&shown.stdout).expect("runs show --json");
    let calls = run["calls"].as_array().expect("calls");
    let call = calls
        .iter()
        .find(|call| call["tool"] == "svc.deep_at")
        .unwrap_or_else(|| panic!("no svc.deep_at call: {run}"));
    let result = &call["result"];
    assert_eq!(result["status"], "ok", "{result}");
    assert!(
        result["size"].as_u64().is_some_and(|size| size > 0),
        "{result}"
    );
    assert!(
        result.get("too_deep").is_none(),
        "marked too deep: {result}"
    );
    assert!(result["error_code"].is_null(), "{result}");
    // The text view's result line says nothing of depth.
    let shown = crate::support::callgate_with_env(dir, dir, &[], &["runs", "show", &run_id]);
    assert_eq!(shown.code, Some(0), "{}", shown.stderr);
    let line = shown
        .stdout
        .lines()
        .find(|line| line.trim_start().starts_with("result     ok"))
        .unwrap_or_else(|| panic!("no result line: {}", shown.stdout));
    assert!(!line.contains("deeper than"), "{line}");
}

/// A project like [`Setup`]'s whose `svc` has `deep_over`, `ping` and
/// `refund`, the refund asked about at the terminal with a `short_wait` of
/// 0 s, and the keys a stored run needs: a script that asks is stored, and
/// resumed from its record once approved (APP-006).
struct Asking {
    setup: Setup,
}

impl Asking {
    fn new() -> Asking {
        let dir = tempfile::tempdir().expect("dir");
        let mut scenario = Scenario::from_json(
            &json!({
                "name": "svc",
                "tools": [
                    {"name": "deep_over", "description": "A result nested one level past the limit.",
                     "inputSchema": {"type": "object", "properties": {}}},
                    {"name": "ping", "description": "Answers pong.",
                     "inputSchema": {"type": "object", "properties": {}}},
                    {"name": "refund", "description": "Refunds an order.",
                     "inputSchema": {"type": "object",
                                     "properties": {"order": {"type": "string"}}}}
                ],
                "responses": {
                    "ping": {"text": "pong"},
                    "refund": {"text": "refunded"}
                }
            })
            .to_string(),
        )
        .expect("a valid scenario");
        scenario.responses.insert(
            "deep_over".into(),
            ResponseSpec::Json(nested(VALUE_LIMIT + 1)),
        );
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

[approvals]
channels = ["terminal"]
short_wait = "0s"
timeout = "1h"

[execute]
pool_size = 1

[server.svc]
command = {command:?}
args    = [{args}]

[[rule]]
id      = "all"
verdict = "allow"

[[rule]]
id      = "refunds"
tools   = ["svc.refund"]
verdict = "ask"
"#,
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = svc.program().display().to_string(),
            args = args.join(", "),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Asking {
            setup: Setup { dir, svc },
        }
    }

    /// `callgate serve --stdio` with the keys, past its handshake.
    async fn serve(&self) -> Session {
        let dir = self.setup.dir.path();
        let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .envs(crate::approval_flows::Setup::env())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .expect("start callgate serve");
        let pid = child.id().expect("serve's pid");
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
        Session { child, client, pid }
    }

    /// `callgate` in the project, with the keys.
    fn callgate(&self, args: &[&str]) -> crate::support::Run {
        let dir = self.setup.dir.path();
        crate::support::callgate_with_env(dir, dir, &crate::approval_flows::Setup::env(), args)
    }

    /// Approves request `id` at the terminal.
    fn approve(&self, id: &str) {
        let run = self.callgate(&["approvals", "approve", id]);
        assert_eq!(run.code, Some(0), "approve {id}: {}", run.stderr);
    }

    /// The run of `code`, which asks: its plan approved, then the request
    /// of the refund its plan does not bind, then the run resumed from its
    /// record. The resumed run's answer and its id.
    async fn resumed(&self, session: &Session, code: &str) -> (Answer, String) {
        let (run_id, plan) = waiting(&session.execute(code).await);
        self.approve(&plan);
        let (same, refund) = waiting(&session.resume(&run_id).await);
        assert_eq!(same, run_id);
        self.approve(&refund);
        (session.resume(&run_id).await, run_id)
    }
}

impl Session {
    /// `resume_run` of `run_id`.
    async fn resume(&self, run_id: &str) -> Answer {
        let Value::Object(arguments) = json!({"run_id": run_id}) else {
            unreachable!()
        };
        let answer = tokio::time::timeout(
            LIMIT,
            self.client
                .call_tool(CallToolRequestParams::new("resume_run").with_arguments(arguments)),
        )
        .await
        .unwrap_or_else(|_| panic!("no answer in {LIMIT:?} to resume_run"));
        match answer {
            Ok(result) => Answer::Result(result),
            Err(rmcp::ServiceError::McpError(error)) => Answer::Rpc(error),
            Err(error) => panic!("callgate serve failed on resume_run: {error}"),
        }
    }
}

/// The run an `approval_pending` answer names, and its one request.
fn waiting(answer: &Answer) -> (String, String) {
    let value = answer
        .value()
        .unwrap_or_else(|| panic!("no structured answer: {}", answer.text()));
    assert_eq!(value["code"], "approval_pending", "{}", answer.text());
    let details = &value["details"];
    let run_id = details["run_id"].as_str().expect("run_id").to_owned();
    let id = details["approval_id"]
        .as_str()
        .or_else(|| details["approvals"][0]["approval_id"].as_str())
        .unwrap_or_else(|| panic!("no request: {}", answer.text()))
        .to_owned();
    (run_id, id)
}

/// What a script printed for the error it caught (`caught: <error>`).
fn caught(text: &str) -> &str {
    text.lines()
        .find_map(|line| line.trim_start_matches('"').strip_prefix("caught: "))
        .unwrap_or_else(|| panic!("the script caught nothing: {text}"))
}

/// The run's `calls` line for `svc.deep_over`, as its answer lists it.
fn deep_line(text: &str) -> &str {
    text.lines()
        .find(|line| line.starts_with("#1 svc.deep_over"))
        .unwrap_or_else(|| panic!("no line for svc.deep_over: {text}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_001_a_call_whose_result_was_too_deep_is_listed_ok_with_its_code_live_and_resumed() {
    // The reviewer's three lines (8257433707, finding 1), and interface.md:
    // the call was made and answered, so a run lists it `ok`, with the code
    // the script got, and a resumed run lists it as the live run did. The
    // script catches the error, makes its next call, then asks.
    const CATCHES: &str = "try:\n    svc.deep_over()\nexcept Exception as e:\n    \
                           print('caught: ' + str(e))\nprint(svc.ping())\n";
    let asking = Asking::new();
    let session = asking.serve().await;

    // 1. No suspension after the call: `calls` has it `ok`, with
    // `error_code`.
    let live = session.execute(CATCHES).await;
    let text = live.text();
    let said = caught(&text).to_owned();
    assert!(
        said.contains(&format!("nests {} levels", VALUE_LIMIT + 1)),
        "{said}"
    );
    assert_eq!(
        deep_line(&text),
        "#1 svc.deep_over ok (unsupported_response)"
    );
    let structured = live.value().expect("structured content");
    assert_eq!(
        structured["calls"][0],
        json!({"seq": 1, "tool": "svc.deep_over", "status": "ok",
               "error_code": "unsupported_response"}),
        "{text}"
    );

    // 2. Resumed after it: the script is given the same error, from the
    // record, and the call is listed as it was live.
    let made = asking.setup.calls_to("deep_over").len();
    let script =
        format!("{CATCHES}for _ in range(1):\n    svc.refund(order='o-1')\nprint('done')\n");
    let (resumed, run_id) = asking.resumed(&session, &script).await;
    let text = resumed.text();
    assert!(!resumed.failed(), "{text}");
    assert_eq!(
        caught(&text),
        said,
        "the script was not given the same error"
    );
    assert!(text.contains("done"), "{text}");
    assert_eq!(
        deep_line(&text),
        "#1 svc.deep_over ok (unsupported_response)"
    );
    let structured = resumed.value().expect("structured content");
    assert_eq!(
        structured["calls"][0],
        json!({"seq": 1, "tool": "svc.deep_over", "status": "ok",
               "error_code": "unsupported_response"}),
        "{text}"
    );
    assert_eq!(
        asking.setup.calls_to("deep_over").len(),
        made + 1,
        "the resume called svc.deep_over again"
    );
    let shown = asking.callgate(&["runs", "show", &run_id, "--json"]);
    assert_eq!(shown.code, Some(0), "{}", shown.stderr);
    let run: Value = serde_json::from_str(&shown.stdout).expect("runs show --json");
    let call = run["calls"]
        .as_array()
        .and_then(|calls| calls.iter().find(|call| call["tool"] == "svc.deep_over"))
        .unwrap_or_else(|| panic!("no svc.deep_over call: {run}"));
    assert_eq!(
        call["result"]["replayed"], 1,
        "not served from the record: {call}"
    );

    // 3. Resumed, and the script fails later: its report counts the call
    // as completed, with the size the script got, and its outcome known.
    let script = format!(
        "{CATCHES}for _ in range(1):\n    svc.refund(order='o-1')\nraise ValueError('late')\n"
    );
    let (failed, _) = asking.resumed(&session, &script).await;
    let text = failed.text();
    assert!(failed.failed(), "{text}");
    assert!(text.contains("3 calls completed"), "{text}");
    assert_eq!(
        deep_line(&text),
        format!(
            "#1 svc.deep_over ok (unsupported_response), {} bytes",
            said.len()
        )
    );
    let details = &failed.value().expect("structured content")["details"]["calls"][0];
    assert_eq!(
        *details,
        json!({"seq": 1, "tool": "svc.deep_over", "status": "ok",
               "error_code": "unsupported_response", "size": said.len()}),
        "{text}"
    );
    session.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_001_callgate_replay_gives_a_recorded_value_past_the_limit_as_it_is_and_reports_its_worker()
 {
    // The architect's ruling 8258338033: `callgate replay` serves a
    // recording as it is, unmeasured, since a replay's promise is what the
    // script had the first time. Only a build before #788 recorded a value
    // past the limit; this row writes one in its place. A run's record
    // for `svc.ping` is swapped for one holding a value nested 63 levels,
    // sealed under the same key (the `results` table refuses an update, not
    // a delete). Replayed, the worker refuses the message: the replay
    // reports it and exits, with no panic and no hang.
    let setup = crate::replay::Setup::new("code", true, "", "");
    let (run_id, output) = crate::replay::record(&setup, "print(svc.ping())\n").await;
    assert!(output.contains("pong"), "{output}");

    let depth = VALUE_LIMIT + 3;
    let deep = (0..depth).fold(json!(0), |inner, _| json!([inner]));
    let key: [u8; 32] = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        crate::replay::RESULT_KEY,
    )
    .expect("base64")
    .try_into()
    .expect("32 bytes");
    let sealed = callgate_journal::ResultKey::new(key)
        .seal(
            &run_id,
            1,
            &serde_json::to_vec(&json!({"result": deep})).expect("JSON"),
        )
        .expect("sealed");
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    let removed = sqlx::query("DELETE FROM results WHERE run_id = ? AND sequence = 1")
        .bind(&run_id)
        .execute(&pool)
        .await
        .expect("delete the recorded result");
    assert_eq!(removed.rows_affected(), 1, "no recorded result for call #1");
    sqlx::query("INSERT INTO results (run_id, sequence, sealed) VALUES (?, 1, ?)")
        .bind(&run_id)
        .bind(sealed)
        .execute(&pool)
        .await
        .expect("insert the deep result");
    pool.close().await;

    let dir = setup.path();
    let env = [(
        "CALLGATE_SECRET_CALLGATE_RESULT_KEY",
        crate::replay::RESULT_KEY,
    )];
    // What the worker said, and that the run was not replayed.
    let says = |message: &str| {
        message.starts_with("the replay's worker failed: the worker stopped")
            && message.contains("sandbox protocol: message nests deeper than 64 levels")
            && message.ends_with(&format!("so run {run_id} was not replayed"))
    };
    // The text view: one line on stderr, nothing on stdout, exit 1. The
    // runner fails the row past 60 s, so it did not hang.
    let replayed = crate::support::callgate_with_env(dir, dir, &env, &["replay", &run_id]);
    assert_eq!(replayed.code, Some(1), "{}", replayed.stderr);
    assert!(!replayed.stderr.contains("panicked"), "{}", replayed.stderr);
    assert!(replayed.stdout.is_empty(), "{}", replayed.stdout);
    let line = replayed
        .stderr
        .trim_end()
        .strip_prefix("callgate replay: error: ")
        .unwrap_or_else(|| panic!("{}", replayed.stderr));
    assert!(says(line), "{line}");
    // `--json`: the refusal as `io_error`, as cli.md's failures table has a
    // worker that dies.
    let replayed =
        crate::support::callgate_with_env(dir, dir, &env, &["replay", &run_id, "--json"]);
    assert_eq!(replayed.code, Some(1), "{}", replayed.stderr);
    assert!(!replayed.stderr.contains("panicked"), "{}", replayed.stderr);
    let document: Value = serde_json::from_str(&replayed.stdout).expect("one JSON document");
    assert_eq!(document["error"]["code"], "io_error", "{document}");
    assert!(
        says(document["error"]["message"].as_str().unwrap_or_default()),
        "{document}"
    );
}
