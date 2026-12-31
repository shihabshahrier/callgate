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
