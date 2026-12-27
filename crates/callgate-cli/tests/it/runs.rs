//! JRN-002 (#36): `callgate runs list` and `callgate runs show <id>` read the
//! journal (read-only, while `callgate serve` writes it) and never print a
//! secret value.
//!
//! The fixture journal comes from real `callgate serve` runs, one of each
//! mode, through the server `svc` (a testkit stdio process): a script that
//! calls two tools (ok), a direct call the policy denies (denied), a script
//! that fails after a call (error), and a passthrough call (ok). The secret
//! `svc-token` reaches `svc` from the `env` store, is pasted into the first
//! script's arguments, and comes back in `whoami`'s result. The filter tests
//! write their runs through the journal API instead.
//!
//! The JSON schemas are the architect's (comment on #36):
//! - `runs list`: `{"runs": [{id, started_at, client, conversation_id, mode,
//!   status, calls, denials, duration_ms}]}`;
//! - `runs show`: `{"run": {the list fields, language, tier, script,
//!   script_hash, output_size}, "calls": [{seq, tool, caller, arguments, redacted,
//!   args_hash | args_mac, decision: {verdict, code, rules, labels,
//!   policy_hash}, result: {status, size, result_hash | result_mac,
//!   duration_ms, error_code} | null}], "output": string | null, "chain":
//!   {verified} (#425)}`.
//!   Phase 2 adds the decision's taints and, on an allow, `allowed_by`
//!   (cli.md, "Phase 2 adds"; #528).
//!
//! No other field may appear, times are UTC and ids are whole.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

use crate::support::{Run, callgate_with_env};

const LIMIT: Duration = Duration::from_secs(60);
/// `svc`'s credential: no output of `runs` may hold it.
const TOKEN: &str = "tok-CANARY-runs-6b1e";

/// A project with `callgate.toml` (rewritten per mode), its journal and the
/// server `svc`.
struct Setup {
    project: tempfile::TempDir,
    home: tempfile::TempDir,
    svc: StdioMock,
}

impl Setup {
    fn new() -> Setup {
        let setup = Setup {
            project: tempfile::tempdir().expect("project"),
            home: tempfile::tempdir().expect("home"),
            svc: StdioMock::new(&scenario()),
        };
        setup.config("code");
        setup
    }

    fn journal(&self) -> std::path::PathBuf {
        self.project.path().join("journal.db")
    }

    /// Writes `callgate.toml` for `mode`; every mode shares the journal.
    fn config(&self, mode: &str) {
        let args: Vec<String> = self.svc.args().iter().map(|a| format!("{a:?}")).collect();
        let config = format!(
            r#"version = 1

[expose]
mode = "{mode}"

[journal]
store = {journal:?}

[secrets]
backend = "env"

[server.svc]
command = {command:?}
args    = [{args}]
env     = {{ ECHO_SECRET = "secret:svc-token" }}

[[rule]]
id      = "svc-read"
tools   = ["svc.echo", "svc.whoami"]
verdict = "allow"
"#,
            journal = format!("sqlite:{}", self.journal().display()),
            command = self.svc.program().display().to_string(),
            args = args.join(", "),
        );
        callgate_testkit::home::write_config(&self.project.path().join("callgate.toml"), &config);
    }

    /// `callgate serve --stdio` with the secret and the journal's MAC key.
    async fn serve(&self) -> (Child, Client) {
        let dir = self.project.path();
        let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.home.path())
            .env("TMPDIR", self.home.path())
            .env("XDG_CONFIG_HOME", self.home.path().join(".config"))
            .env("XDG_DATA_HOME", self.home.path().join(".local/share"))
            .env("CALLGATE_SECRET_SVC_TOKEN", TOKEN)
            .env(
                "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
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

    /// `callgate <args>` in the project, without the secret in its
    /// environment: what `runs` prints must already be redacted.
    fn callgate(&self, args: &[&str]) -> Run {
        callgate_with_env(self.project.path(), self.home.path(), &[], args)
    }
}

fn scenario() -> Scenario {
    let tool = |name: &str| {
        json!({"name": name, "description": format!("The {name} tool."),
               "inputSchema": {"type": "object", "properties": {"text": {"type": "string"},
                                                             "n": {"type": "integer"}}}})
    };
    Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [tool("echo"), tool("whoami"), tool("drop_table")],
            "responses": {"echo": "echo", "whoami": {"env": "ECHO_SECRET"},
                          "drop_table": {"text": "dropped"}}
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

async fn call(client: &Client, tool: &str, arguments: Value) -> Value {
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    let result = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments)),
    )
    .await
    .unwrap_or_else(|_| panic!("{tool}: no answer in time"))
    .unwrap_or_else(|e| panic!("{tool}: {e}"));
    serde_json::to_value(result).expect("json")
}

async fn stop(mut child: Child, client: Client) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

/// The run ids in the journal.
async fn run_ids(setup: &Setup) -> BTreeSet<String> {
    if !setup.journal().exists() {
        return BTreeSet::new();
    }
    crate::support::journal_entries(setup.project.path())
        .await
        .into_iter()
        .map(|e| e.run_id)
        .collect()
}

/// The one run id `after` has that `before` lacks.
fn new_run(before: &BTreeSet<String>, after: &BTreeSet<String>) -> String {
    let new: Vec<&String> = after.difference(before).collect();
    assert_eq!(new.len(), 1, "one new run: {new:?}");
    new[0].clone()
}

/// The fixture's runs, oldest first.
struct Runs {
    script_ok: String,
    direct_denied: String,
    script_error: String,
    passthrough_ok: String,
}

impl Runs {
    fn newest_first(&self) -> [&str; 4] {
        [
            &self.passthrough_ok,
            &self.script_error,
            &self.direct_denied,
            &self.script_ok,
        ]
    }
}

/// Four runs, one after another, each started well after the last.
async fn fixture(setup: &Setup) -> Runs {
    let gap = || tokio::time::sleep(Duration::from_millis(50));
    let (child, client) = setup.serve().await;

    let before = run_ids(setup).await;
    let code = format!("r = svc.echo(text={TOKEN:?})\nprint(svc.whoami())\nprint('script done')\n");
    let answer = call(&client, "execute_code", json!({"code": code})).await;
    assert_ne!(answer["isError"], json!(true), "{answer}");
    child_flush().await;
    let script_ok = new_run(&before, &run_ids(setup).await);
    gap().await;

    let before = run_ids(setup).await;
    let answer = call(
        &client,
        "call_tool",
        json!({"tool": "svc.drop_table", "arguments": {"n": 1}}),
    )
    .await;
    assert_eq!(answer["isError"], json!(true), "denied: {answer}");
    child_flush().await;
    let direct_denied = new_run(&before, &run_ids(setup).await);
    gap().await;

    let before = run_ids(setup).await;
    let answer = call(
        &client,
        "execute_code",
        json!({"code": "svc.echo(text='before the error')\n1 / 0\n"}),
    )
    .await;
    assert_eq!(answer["isError"], json!(true), "failed: {answer}");
    child_flush().await;
    let script_error = new_run(&before, &run_ids(setup).await);
    stop(child, client).await;
    gap().await;

    setup.config("passthrough");
    let (child, client) = setup.serve().await;
    let before = run_ids(setup).await;
    let answer = call(&client, "svc__echo", json!({"text": "through"})).await;
    assert_ne!(answer["isError"], json!(true), "{answer}");
    child_flush().await;
    let passthrough_ok = new_run(&before, &run_ids(setup).await);
    stop(child, client).await;

    Runs {
        script_ok,
        direct_denied,
        script_error,
        passthrough_ok,
    }
}

/// Time for serve's journal writer to commit what it acknowledged.
async fn child_flush() {
    tokio::time::sleep(Duration::from_millis(200)).await;
}

/// stdout as one JSON document, after a successful run.
fn document(what: &str, run: &Run) -> Value {
    assert_eq!(run.code, Some(0), "{what}: {}", run.stderr);
    serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("{what}: not one JSON document ({e}):\n{}", run.stdout))
}

fn keys(value: &Value) -> BTreeSet<String> {
    value
        .as_object()
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default()
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

const LIST_FIELDS: &[&str] = &[
    "id",
    "started_at",
    "client",
    "conversation_id",
    "mode",
    "status",
    "calls",
    "denials",
    "duration_ms",
];

/// RFC 3339 in UTC: `YYYY-MM-DDTHH:MM:SS[.fraction]Z`.
fn is_utc_time(value: &Value) -> bool {
    let Some(text) = value.as_str() else {
        return false;
    };
    let bytes = text.as_bytes();
    let digits = |range: std::ops::Range<usize>| {
        bytes
            .get(range)
            .is_some_and(|b| b.iter().all(u8::is_ascii_digit))
    };
    text.ends_with('Z')
        && digits(0..4)
        && bytes.get(4) == Some(&b'-')
        && digits(5..7)
        && bytes.get(7) == Some(&b'-')
        && digits(8..10)
        && bytes.get(10) == Some(&b'T')
        && digits(11..13)
        && bytes.get(13) == Some(&b':')
        && digits(14..16)
        && bytes.get(16) == Some(&b':')
        && digits(17..19)
}

/// No secret value in anything `runs` printed.
fn assert_no_secret(what: &str, run: &Run) {
    for (stream, text) in [("stdout", &run.stdout), ("stderr", &run.stderr)] {
        assert!(
            !text.contains(TOKEN) && !text.contains("CANARY"),
            "{what}: the secret is on {stream}:\n{text}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_002_runs_list_json_has_the_documented_fields_newest_first() {
    let setup = Setup::new();
    let runs = fixture(&setup).await;
    let listed = setup.callgate(&["runs", "list", "--json"]);
    assert_no_secret("runs list --json", &listed);
    let document = document("runs list --json", &listed);
    assert_eq!(keys(&document), set(&["runs"]), "{document}");
    let entries = document["runs"].as_array().expect("a list of runs");
    let ids: Vec<&str> = entries.iter().filter_map(|r| r["id"].as_str()).collect();
    assert_eq!(
        ids,
        runs.newest_first(),
        "whole ids, newest first: {document}"
    );

    let expected = [
        (&runs.passthrough_ok, "passthrough", "ok", 1, 0),
        (&runs.script_error, "code", "error", 1, 0),
        (&runs.direct_denied, "direct", "denied", 1, 1),
        (&runs.script_ok, "code", "ok", 2, 0),
    ];
    for (entry, (id, mode, status, calls, denials)) in entries.iter().zip(expected) {
        assert_eq!(
            keys(entry),
            set(LIST_FIELDS),
            "{id}: exactly the fields: {entry}"
        );
        assert_eq!(entry["mode"], mode, "{id}: {entry}");
        assert_eq!(entry["status"], status, "{id}: {entry}");
        assert_eq!(entry["calls"], calls, "{id}: {entry}");
        assert_eq!(entry["denials"], denials, "{id}: {entry}");
        assert!(is_utc_time(&entry["started_at"]), "{id}: {entry}");
        assert!(
            entry["duration_ms"].is_u64(),
            "{id}: a finished run's duration: {entry}"
        );
        assert!(
            entry["client"].as_str().is_some_and(|c| !c.is_empty()),
            "{id}: the client's name: {entry}"
        );
        // GAT-005 (#209): a run is in the conversation of the session that
        // served it, when the client names none: a minted `conv_` id.
        let conversation = entry["conversation_id"].as_str().unwrap_or_default();
        assert!(
            conversation
                .strip_prefix("conv_")
                .is_some_and(|rest| rest.len() == 26),
            "{id}: {entry}"
        );
    }
    // The passthrough run came from a second `serve`, another session; the
    // other three share the first one's conversation.
    let conversations: Vec<&Value> = entries.iter().map(|r| &r["conversation_id"]).collect();
    assert_ne!(conversations[0], conversations[1], "{document}");
    assert_eq!(conversations[1], conversations[2], "{document}");
    assert_eq!(conversations[2], conversations[3], "{document}");
    let started: Vec<&str> = entries
        .iter()
        .filter_map(|r| r["started_at"].as_str())
        .collect();
    assert!(
        started.windows(2).all(|pair| pair[0] >= pair[1]),
        "not newest first: {started:?}"
    );

    // The text view: one line per run, newest first, so the runs' modes and
    // statuses come in the fixture's reverse order; and no secret.
    let text = setup.callgate(&["runs", "list"]);
    assert_eq!(text.code, Some(0), "{}", text.stderr);
    assert_no_secret("runs list", &text);
    let lines: Vec<&str> = text.stdout.lines().collect();
    let mut next = 0;
    for (id, mode, status, _, _) in expected {
        let found = lines[next..]
            .iter()
            .position(|line| {
                line.split_whitespace().any(|w| w == mode)
                    && line.split_whitespace().any(|w| w == status)
            })
            .unwrap_or_else(|| {
                panic!(
                    "no line for {id} ({mode}, {status}) in order:\n{}",
                    text.stdout
                )
            });
        next += found + 1;
    }
    insta::assert_snapshot!("jrn_002_runs_list_text", normalize(&text.stdout));
}

/// `text` with what changes between runs of a test replaced: run ids
/// (`run_` and 6 or more letters or digits) by `[RUN]`, dates with an
/// optional time (`2026-11-02`, `2026-11-02T23:40:01.123Z`,
/// `2026-11-02 23:40`) by `[TIME]`, 64 hex digits by `[HASH]`, and a number
/// followed by `ms` or `s` (`12 ms`, `1.5s`) by `[DURATION]`.
fn normalize(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let digits_at =
        |i: usize, n: usize| (i..i + n).all(|j| chars.get(j).is_some_and(char::is_ascii_digit));
    let word_end = |i: usize| chars.get(i).is_none_or(|c| !c.is_ascii_alphanumeric());
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let starts_word = i == 0 || !chars[i - 1].is_ascii_alphanumeric();
        // A run id.
        if chars[i..].starts_with(&['r', 'u', 'n', '_']) {
            let len = chars[i + 4..]
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric())
                .count();
            if len >= 6 {
                out.push_str("[RUN]");
                i += 4 + len;
                continue;
            }
        }
        // A date, and the time after it.
        if starts_word
            && digits_at(i, 4)
            && chars.get(i + 4) == Some(&'-')
            && digits_at(i + 5, 2)
            && chars.get(i + 7) == Some(&'-')
            && digits_at(i + 8, 2)
        {
            let mut j = i + 10;
            if matches!(chars.get(j), Some('T' | ' '))
                && digits_at(j + 1, 2)
                && chars.get(j + 3) == Some(&':')
                && digits_at(j + 4, 2)
            {
                j += 6;
                if chars.get(j) == Some(&':') && digits_at(j + 1, 2) {
                    j += 3;
                    if chars.get(j) == Some(&'.') {
                        j += 1;
                        while chars.get(j).is_some_and(char::is_ascii_digit) {
                            j += 1;
                        }
                    }
                }
                if chars.get(j) == Some(&'Z') {
                    j += 1;
                }
            }
            out.push_str("[TIME]");
            i = j;
            continue;
        }
        // A hash.
        if starts_word {
            let len = chars[i..]
                .iter()
                .take_while(|c| c.is_ascii_hexdigit())
                .count();
            if len == 64 && word_end(i + 64) {
                out.push_str("[HASH]");
                i += 64;
                continue;
            }
        }
        // A duration.
        if starts_word && chars[i].is_ascii_digit() {
            let mut j = i;
            while chars
                .get(j)
                .is_some_and(|c| c.is_ascii_digit() || *c == '.')
            {
                j += 1;
            }
            let k = if chars.get(j) == Some(&' ') { j + 1 } else { j };
            let unit = ["ms", "s"].into_iter().find(|unit| {
                let unit: Vec<char> = unit.chars().collect();
                chars.get(k..k + unit.len()) == Some(&unit[..]) && word_end(k + unit.len())
            });
            if let Some(unit) = unit {
                out.push_str("[DURATION]");
                i = k + unit.len();
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

#[test]
fn jrn_002_the_text_normalizer_replaces_only_what_changes() {
    let hash = "ab".repeat(32);
    let text = format!(
        "run_01M6F82WVH4357MM8TFSW2CWXV 2026-11-02T23:40:01.123Z code ok 2 12ms\n\
         run_FIXTURE07 2026-11-02 23:40 direct denied 1 1.5 s {hash}\n\
         run_ab 3 calls, 2 runs, tool svc.echo, 2026\n"
    );
    assert_eq!(
        normalize(&text),
        "[RUN] [TIME] code ok 2 [DURATION]\n\
         [RUN] [TIME] direct denied 1 [DURATION] [HASH]\n\
         run_ab 3 calls, 2 runs, tool svc.echo, 2026\n"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_002_runs_show_json_is_the_full_record() {
    let setup = Setup::new();
    let runs = fixture(&setup).await;

    let shown = setup.callgate(&["runs", "show", &runs.script_ok, "--json"]);
    assert_no_secret("runs show --json", &shown);
    let document = document("runs show --json", &shown);
    assert_eq!(
        keys(&document),
        set(&["run", "calls", "output", "chain"]),
        "{document}"
    );
    assert_eq!(document["chain"], json!({"verified": true}), "{document}");

    let run = &document["run"];
    let mut run_fields = set(LIST_FIELDS);
    run_fields.extend(set(&[
        "language",
        "tier",
        "script",
        "script_hash",
        "output_size",
        // Phase 2 (cli.md, "runs show"): the run's state now, and, with no
        // approval channel here, the note that its plan preview was skipped
        // (APP-001, ruling on #213).
        "state",
        "plan",
        // Criterion 8 of EXE-005 (E2 of the architect's review of #251): a
        // script is `analyzing` while it is type-checked, then `running`,
        // with no channel too, so its run has `states`.
        "states",
    ]));
    assert_eq!(keys(run), run_fields, "exactly the run's fields: {run}");
    // Design review on #131, item 5: the JSON is the full record, so it
    // carries the script, redacted as the journal stored it.
    let script = run["script"].as_str().unwrap_or_default();
    assert!(
        script.contains("svc.echo(") && script.contains("[REDACTED:svc-token]"),
        "the script is not shown, redacted: {run}"
    );
    assert_eq!(run["id"], runs.script_ok.as_str());
    assert_eq!(run["mode"], "code");
    assert_eq!(run["status"], "ok");
    assert_eq!(run["language"], "python");
    assert!(
        run["script_hash"]
            .as_str()
            .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())),
        "{run}"
    );
    assert!(run["output_size"].is_u64(), "{run}");

    let calls = document["calls"].as_array().expect("calls");
    let tools: Vec<&str> = calls.iter().filter_map(|c| c["tool"].as_str()).collect();
    assert_eq!(tools, ["svc.echo", "svc.whoami"], "in order: {document}");
    for (n, call) in calls.iter().enumerate() {
        assert_call_fields(call);
        assert_eq!(call["seq"], n + 1, "{call}");
        assert_eq!(call["decision"]["verdict"], "allow", "{call}");
        assert_eq!(call["decision"]["rules"], json!(["svc-read"]), "{call}");
        assert_eq!(call["result"]["status"], "ok", "{call}");
    }
    // The pasted secret is redacted in the arguments.
    assert_eq!(calls[0]["redacted"], true, "{}", calls[0]);
    assert!(calls[0].get("args_mac").is_some(), "{}", calls[0]);
    assert!(
        document["output"]
            .as_str()
            .is_some_and(|o| o.contains("script done")),
        "{document}"
    );

    // A denied direct call: decided, never dispatched.
    let shown = setup.callgate(&["runs", "show", &runs.direct_denied, "--json"]);
    let document = self::document("runs show --json (denied)", &shown);
    let calls = document["calls"].as_array().expect("calls");
    assert_eq!(calls.len(), 1, "{document}");
    assert_call_fields(&calls[0]);
    assert_eq!(calls[0]["decision"]["verdict"], "deny", "{document}");
    assert_eq!(calls[0]["result"], Value::Null, "{document}");
    assert_eq!(document["run"]["language"], Value::Null, "{document}");

    // The text view: the script (redacted), each call in order with its
    // decision, then the output and the status.
    let text = setup.callgate(&["runs", "show", &runs.script_ok]);
    assert_eq!(text.code, Some(0), "{}", text.stderr);
    assert_no_secret("runs show", &text);
    let out = &text.stdout;
    let positions: Vec<Option<usize>> = ["svc.echo(", "svc.echo", "svc.whoami", "script done"]
        .iter()
        .map(|needle| out.find(needle))
        .collect();
    assert!(
        positions.iter().all(Option::is_some),
        "the script, both calls and the output: {positions:?}\n{out}"
    );
    assert!(
        out.contains("[REDACTED:svc-token]"),
        "the pasted secret is shown redacted:\n{out}"
    );
    assert!(out.contains("allow"), "the decision:\n{out}");
    insta::assert_snapshot!("jrn_002_runs_show_text", normalize(&text.stdout));
}

/// A call in `runs show --json`: exactly the documented fields, with one of
/// each hash-or-MAC pair.
fn assert_call_fields(call: &Value) {
    let found = keys(call);
    let mut expected = set(&[
        "seq",
        "tool",
        "caller",
        "arguments",
        "redacted",
        "decision",
        "result",
    ]);
    let hash = if found.contains("args_mac") {
        "args_mac"
    } else {
        "args_hash"
    };
    expected.insert(hash.to_owned());
    assert_eq!(found, expected, "exactly the call's fields: {call}");
    let mut decision = set(&[
        "verdict",
        "code",
        "rules",
        "labels",
        "run_taint",
        "conversation_taint",
        "policy_hash",
    ]);
    // What allowed an allow (cli.md's Phase 2 example; data.md, "Phase 2
    // records"; #528): no request is answered in this fixture, so the rules
    // allowed each allowed call.
    if call["decision"]["verdict"] == "allow" {
        decision.insert("allowed_by".to_owned());
        assert_eq!(call["decision"]["allowed_by"], "rule", "{call}");
    }
    assert_eq!(keys(&call["decision"]), decision, "{call}");
    if !call["result"].is_null() {
        let result = keys(&call["result"]);
        let hash = if result.contains("result_mac") {
            "result_mac"
        } else {
            "result_hash"
        };
        // JRN-004 adds `replayed` to every result (cli.md, "Phase 2 adds"),
        // #445 its time, `at`, and the #445 follow-up its `cause`.
        let mut expected = set(&[
            "status",
            "size",
            "duration_ms",
            "at",
            "error_code",
            "cause",
            "replayed",
        ]);
        expected.insert(hash.to_owned());
        assert_eq!(result, expected, "{call}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_002_runs_show_takes_a_unique_prefix_of_at_least_6_characters() {
    let setup = Setup::new();
    let runs = fixture(&setup).await;
    let ids = runs.newest_first();

    // The shortest prefix of 6 or more characters that only the first run
    // has finds it.
    let target = ids[3];
    let prefix = (6..=target.len())
        .map(|n| &target[..n])
        .find(|p| ids.iter().filter(|id| id.starts_with(p)).count() == 1)
        .expect("a unique prefix");
    let by_prefix = setup.callgate(&["runs", "show", prefix, "--json"]);
    let document = document("runs show <prefix>", &by_prefix);
    assert_eq!(document["run"]["id"], target, "{prefix}: {document}");

    // A prefix several runs share is exit 1, naming every match.
    let shared = (6..=target.len())
        .map(|n| &target[..n])
        .take_while(|p| ids.iter().all(|id| id.starts_with(p)))
        .last()
        .expect("the runs share at least `run_01`");
    let ambiguous = setup.callgate(&["runs", "show", shared]);
    assert_eq!(ambiguous.code, Some(1), "{shared}: {}", ambiguous.stderr);
    let said = format!("{}{}", ambiguous.stdout, ambiguous.stderr);
    for id in ids {
        assert!(
            said.contains(id),
            "{shared}: the match {id} is not listed:\n{said}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_002_no_secret_value_reaches_runs_output() {
    // The secret was pasted into a script and its arguments, and came back
    // in a result: no view of any run shows it, text or JSON.
    let setup = Setup::new();
    let runs = fixture(&setup).await;
    for args in [vec!["runs", "list"], vec!["runs", "list", "--json"]] {
        assert_no_secret(&args.join(" "), &setup.callgate(&args));
    }
    for id in runs.newest_first() {
        for json in [false, true] {
            let mut args = vec!["runs", "show", id];
            if json {
                args.push("--json");
            }
            let run = setup.callgate(&args);
            assert_eq!(run.code, Some(0), "{}: {}", args.join(" "), run.stderr);
            assert_no_secret(&args.join(" "), &run);
        }
    }
}

/// A journal config dated by the system clock, as `serve`'s is outside the
/// test clock: the journal reads no clock of its own (#266), and `callgate
/// runs` judges `--since` and abandoned runs against the system time.
fn system_clocked() -> callgate_journal::JournalConfig {
    callgate_journal::JournalConfig::default()
        .clock(std::sync::Arc::new(callgate::clock::SystemClock))
}

/// Direct runs `run_FIXTURE<n>` for each `n` in `numbers`, written to the
/// journal at `path` through the journal API, `gap` apart, oldest first.
/// Each has no calls and ends `done`, or `denied` when `n % 3 == 2`.
async fn api_journal(path: &Path, numbers: std::ops::Range<usize>, gap: Duration) -> Vec<String> {
    use callgate_journal::{Journal, RunEnd, RunFinished, RunRecord, SqliteStore};
    let store = SqliteStore::open(path).await.expect("store");
    let journal = Journal::new(std::sync::Arc::new(store), system_clocked());
    let mut ids = Vec::new();
    for n in numbers {
        let id = format!("run_FIXTURE{n:02}");
        journal
            .run_started(
                RunRecord::without_script(&id)
                    .mode("direct")
                    .client("fixture"),
            )
            .await;
        let end = if n % 3 == 2 {
            RunEnd::Denied
        } else {
            RunEnd::Done
        };
        journal.run_finished(RunFinished::new(&id, end)).await;
        journal.flush().await.expect("flush");
        ids.push(id);
        tokio::time::sleep(gap).await;
    }
    ids
}

fn listed_ids(run: &Run) -> Vec<String> {
    document("runs list --json", run)["runs"]
        .as_array()
        .expect("runs")
        .iter()
        .filter_map(|r| r["id"].as_str().map(str::to_owned))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_002_runs_list_filters_by_status_time_and_count() {
    let setup = Setup::new();
    // 12 runs, then a time a second clear of both sides, then 13 more.
    let first = api_journal(&setup.journal(), 0..12, Duration::from_millis(20)).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let since = chrono_free_now();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let second = api_journal(&setup.journal(), 12..25, Duration::from_millis(20)).await;
    let all: Vec<String> = first.iter().chain(&second).rev().cloned().collect();

    // The default limit is 20, newest first.
    let default = setup.callgate(&["runs", "list", "--json"]);
    assert_eq!(listed_ids(&default), all[..20], "the 20 newest");
    let limited = setup.callgate(&["runs", "list", "--json", "--limit", "3"]);
    assert_eq!(listed_ids(&limited), all[..3]);
    let every = setup.callgate(&["runs", "list", "--json", "--limit", "100"]);
    assert_eq!(listed_ids(&every), all);

    // --status
    let denied = setup.callgate(&[
        "runs", "list", "--json", "--status", "denied", "--limit", "100",
    ]);
    let expected: Vec<String> = all
        .iter()
        .filter(|id| {
            let n: usize = id["run_FIXTURE".len()..].parse().expect("a number");
            n % 3 == 2
        })
        .cloned()
        .collect();
    assert_eq!(listed_ids(&denied), expected);

    // --since, as a time and as a duration.
    let recent = setup.callgate(&[
        "runs", "list", "--json", "--since", &since, "--limit", "100",
    ]);
    let newer: Vec<String> = second.iter().rev().cloned().collect();
    assert_eq!(listed_ids(&recent), newer, "--since {since}");
    let hour = setup.callgate(&["runs", "list", "--json", "--since", "1h", "--limit", "100"]);
    assert_eq!(listed_ids(&hour), all, "--since 1h");
}

/// Now in UTC as RFC 3339, to the second, without a date library.
fn chrono_free_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    let days = i64::try_from(secs / 86_400).expect("fits");
    let rest = secs % 86_400;
    // Days to a civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_002_runs_reads_the_journal_read_only_while_serve_writes() {
    // While `serve` appends one direct-call run after another, `runs list`
    // keeps working: every listing parses, and the count never goes down.
    let setup = Setup::new();
    let (child, client) = setup.serve().await;
    call(
        &client,
        "call_tool",
        json!({"tool": "svc.echo", "arguments": {"text": "first"}}),
    )
    .await;
    child_flush().await;

    let writer = async {
        for n in 0..30 {
            call(
                &client,
                "call_tool",
                json!({"tool": "svc.echo", "arguments": {"text": format!("call {n}")}}),
            )
            .await;
        }
    };
    let reader = async {
        let mut counts = Vec::new();
        for _ in 0..15 {
            let project = setup.project.path().to_owned();
            let home = setup.home.path().to_owned();
            let run = tokio::task::spawn_blocking(move || {
                callgate_with_env(
                    &project,
                    &home,
                    &[],
                    &["runs", "list", "--json", "--limit", "100"],
                )
            })
            .await
            .expect("the reader");
            counts.push(listed_ids(&run).len());
        }
        counts
    };
    let ((), counts) = tokio::join!(writer, reader);
    stop(child, client).await;
    assert!(
        counts.windows(2).all(|pair| pair[0] <= pair[1]),
        "the count went down: {counts:?}"
    );
    assert!(counts.iter().all(|&c| c >= 1), "{counts:?}");

    // Read-only: a journal callgate may not write is still read, and is not
    // changed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let journal = setup.journal();
        let before = std::fs::read(&journal).expect("the journal");
        // Read-only to its owner alone: a store file others can read is
        // refused (#299).
        std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o400)).expect("chmod");
        let listed = setup.callgate(&["runs", "list", "--json"]);
        std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        assert!(!listed_ids(&listed).is_empty(), "{}", listed.stderr);
        assert_eq!(
            std::fs::read(&journal).expect("the journal"),
            before,
            "the journal changed"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_002_runs_finds_the_journal_from_the_config_or_store() {
    // The discovered config's `[journal] store`, or `--store <url>` from
    // anywhere; a store that does not exist is not created.
    let setup = Setup::new();
    let ids = api_journal(&setup.journal(), 0..2, Duration::from_millis(20)).await;
    let newest: Vec<String> = ids.iter().rev().cloned().collect();

    let from_config = setup.callgate(&["runs", "list", "--json"]);
    assert_eq!(listed_ids(&from_config), newest);

    let elsewhere = tempfile::tempdir().expect("dir");
    let url = format!("sqlite:{}", setup.journal().display());
    let from_store = callgate_with_env(
        elsewhere.path(),
        setup.home.path(),
        &[],
        &["runs", "list", "--json", "--store", &url],
    );
    assert_eq!(listed_ids(&from_store), newest);

    let missing = elsewhere.path().join("none.db");
    let url = format!("sqlite:{}", missing.display());
    let run = callgate_with_env(
        elsewhere.path(),
        setup.home.path(),
        &[],
        &["runs", "list", "--json", "--store", &url],
    );
    assert!(!missing.exists(), "runs created a journal: {}", run.stderr);
}

/// Appends to the journal at `path` a run `id` that started `age` ago and
/// never ended, as a run cut off by a crash leaves it. Its one entry is a
/// real `run_started` record (written to a scratch journal through the API)
/// with its start moved back, its run id changed and its hash recomputed, so
/// the run's chain is intact.
async fn unfinished_run(path: &Path, id: &str, age: Duration) {
    use callgate_journal::{Entry, Journal, RunRecord, SqliteStore, Store, verify_chain};
    let scratch = tempfile::tempdir().expect("scratch");
    let template = {
        let store = std::sync::Arc::new(
            SqliteStore::open(scratch.path().join("j.db"))
                .await
                .expect("store"),
        );
        let journal = Journal::new(store.clone(), system_clocked());
        journal
            .run_started(
                RunRecord::without_script("run_TEMPLATE00")
                    .mode("direct")
                    .client("fixture"),
            )
            .await;
        journal.flush().await.expect("flush");
        store.entries("run_TEMPLATE00").await.expect("entries")
    };
    let [started] = template.as_slice() else {
        panic!("one run_started entry: {template:?}");
    };
    let mut data = started.data.clone();
    let at = data["at_ms"].as_u64().expect("the entry's `at_ms`");
    let age_ms = u64::try_from(age.as_millis()).expect("fits");
    data["at_ms"] = json!(at - age_ms);
    if data.get("run_id").is_some() {
        data["run_id"] = json!(id);
    }
    let covered = json!({
        "run_id": id, "index": 0, "kind": started.kind.as_str(), "data": data, "prev_hash": null,
    });
    let entry = Entry {
        run_id: id.to_owned(),
        index: 0,
        kind: started.kind,
        data,
        prev_hash: None,
        hash: callgate_gate::args_hash(&covered).to_string(),
    };
    verify_chain(std::slice::from_ref(&entry)).expect("an intact chain");
    let store = SqliteStore::open(path).await.expect("store");
    store.append(&[entry]).await.expect("append");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_002_an_unfinished_run_is_running_then_abandoned() {
    // Decision on #131: a run with no end record is `running` within its
    // wall-time limit (30 s by default) plus 60 s, with `duration_ms: null`.
    // Past that it is `abandoned`, derived when it is read and never
    // written. A finished run around them keeps its status.
    let setup = Setup::new();
    let finished = api_journal(&setup.journal(), 0..1, Duration::from_millis(20)).await;
    unfinished_run(
        &setup.journal(),
        "run_CRASHED0001",
        Duration::from_secs(600),
    )
    .await;
    unfinished_run(&setup.journal(), "run_INFLIGHT001", Duration::from_secs(1)).await;

    let listed = setup.callgate(&["runs", "list", "--json"]);
    let document = document("runs list --json", &listed);
    let runs = document["runs"].as_array().expect("runs");
    let find = |id: &str| {
        runs.iter()
            .find(|r| r["id"] == id)
            .unwrap_or_else(|| panic!("{id} is not listed: {document}"))
    };
    let inflight = find("run_INFLIGHT001");
    assert_eq!(inflight["status"], "running", "{inflight}");
    assert_eq!(inflight["duration_ms"], Value::Null, "{inflight}");
    let crashed = find("run_CRASHED0001");
    assert_eq!(crashed["status"], "abandoned", "{crashed}");
    assert_eq!(find(&finished[0])["status"], "ok");

    // The filters know both, and nothing was written: the journal still has
    // no end record for either run.
    for (status, id) in [
        ("running", "run_INFLIGHT001"),
        ("abandoned", "run_CRASHED0001"),
    ] {
        let filtered = setup.callgate(&["runs", "list", "--json", "--status", status]);
        assert_eq!(listed_ids(&filtered), [id], "--status {status}");
    }
    let entries = crate::support::journal_entries(setup.project.path()).await;
    for id in ["run_INFLIGHT001", "run_CRASHED0001"] {
        let kinds: Vec<_> = entries
            .iter()
            .filter(|e| e.run_id == id)
            .map(|e| e.kind)
            .collect();
        assert_eq!(
            kinds,
            [callgate_journal::EntryKind::RunStarted],
            "{id} gained records: {kinds:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_002_a_rejected_run_lists_as_error_and_shows_why() {
    // Decision on #131: a run that ended `rejected` (a call to a tool no
    // server offers, #74) lists as `error`. `runs show` gives
    // `reason: "rejected"` and the rejection's code; `denied` is for gate
    // decisions only.
    let setup = Setup::new();
    let (child, client) = setup.serve().await;
    let before = run_ids(&setup).await;
    let answer = call(
        &client,
        "call_tool",
        json!({"tool": "svc.nope", "arguments": {}}),
    )
    .await;
    assert_eq!(answer["isError"], json!(true), "{answer}");
    child_flush().await;
    let rejected = new_run(&before, &run_ids(&setup).await);
    stop(child, client).await;

    let listed = setup.callgate(&["runs", "list", "--json"]);
    let document = document("runs list --json", &listed);
    let entry = &document["runs"][0];
    assert_eq!(entry["id"], rejected.as_str(), "{document}");
    assert_eq!(entry["status"], "error", "{entry}");
    assert_eq!(entry["denials"], 0, "{entry}");

    let shown = setup.callgate(&["runs", "show", &rejected, "--json"]);
    let document = self::document("runs show --json", &shown);
    let text = document.to_string();
    assert!(
        text.contains(r#""reason":"rejected""#),
        "no reason `rejected`: {document}"
    );
    assert!(
        text.contains("unknown_tool"),
        "no rejection code: {document}"
    );
}

/// TRU-002, terminal injection (redteam.md): text a script, its calls or
/// its tools put in the journal cannot forge a line of `callgate runs show`
/// or `runs list`, or rewrite the screen. In a module named `redteam`, so
/// the red-team profile runs it.
mod redteam {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tru_002_terminal_runs_views_escape_control_characters() {
        // The script carries a raw escape sequence in its source, passes
        // control characters to a tool (which echoes them back), prints a
        // forged `status: ok` line and a terminal title sequence, then
        // fails: the run's real status is `error`.
        let setup = Setup::new();
        let (child, client) = setup.serve().await;
        let before = run_ids(&setup).await;
        let code = "# \u{1b}[2J\u{1b}[H cleared\n\
                    svc.echo(text='a\\x1b[31mred\\rover\\x00nul\\u009bC1\\x7fdel')\n\
                    print('\\x1b]0;owned\\x07')\n\
                    print('\\nstatus: ok\\nrun run_FORGED000000000000')\n\
                    1 / 0\n";
        let answer = call(&client, "execute_code", json!({"code": code})).await;
        assert_eq!(answer["isError"], json!(true), "{answer}");
        child_flush().await;
        let id = new_run(&before, &run_ids(&setup).await);
        stop(child, client).await;

        for args in [vec!["runs", "show", id.as_str()], vec!["runs", "list"]] {
            let run = setup.callgate(&args);
            let what = args.join(" ");
            assert_eq!(run.code, Some(0), "{what}: {}", run.stderr);
            let raw: Vec<char> = run
                .stdout
                .chars()
                .filter(|c| c.is_control() && *c != '\n')
                .collect();
            assert!(
                raw.is_empty(),
                "{what}: control characters reached the terminal: {raw:?}\n{}",
                run.stdout
            );
        }
        let shown = setup.callgate(&["runs", "show", &id]).stdout;
        let statuses: Vec<&str> = shown.lines().filter(|l| l.starts_with("status")).collect();
        assert_eq!(
            statuses,
            ["status: error"],
            "a status line was forged:\n{shown}"
        );
        assert!(
            !shown.lines().any(|l| l.starts_with("run run_FORGED")),
            "a run line was forged:\n{shown}"
        );
    }
}

// --- design review on #131 -----------------------------------------------------------

/// A character a terminal must not get raw from journal text: a control
/// character other than newline (C0, DEL, C1), or a bidi, zero-width or other
/// invisible format character (callgate-catalog's `is_invisible` set, and
/// U+00AD and U+061C).
fn unsafe_char(c: char) -> bool {
    (c.is_control() && c != '\n')
        || matches!(
            u32::from(c),
            0x00AD | 0x061C | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x2064
                | 0x2066..=0x206F | 0xFEFF
        )
}

fn raw_chars(text: &str) -> Vec<String> {
    text.chars()
        .filter(|c| unsafe_char(*c))
        .map(|c| format!("U+{:04X}", u32::from(c)))
        .collect()
}

/// A journal at `path` with one finished code run `id`, written through the
/// journal API as `serve` writes it, then closed: its store is closed too, so
/// SQLite has checkpointed and removed `-wal` and `-shm` when this returns
/// (`Journal::close`, re-verification on #131: dropping the journal does not
/// close its pool reliably on macOS).
async fn journal_with(path: &Path, id: &str, client: &str, script: &str, output: &str) {
    use callgate_journal::{Journal, RunEnd, RunFinished, RunRecord, SqliteStore};
    let store = SqliteStore::open(path).await.expect("store");
    let journal = Journal::new(std::sync::Arc::new(store), system_clocked());
    journal
        .run_started(
            RunRecord::new(id, "python")
                .mode("code")
                .client(client)
                .script(script)
                .tier(0),
        )
        .await;
    let size = u64::try_from(output.len()).expect("fits");
    journal
        .run_finished(
            RunFinished::new(id, RunEnd::Done)
                .output(output)
                .output_size(size),
        )
        .await;
    journal.close().await.expect("close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_002_runs_views_escape_bidi_zero_width_c1_and_del() {
    // Design review on #131, item 1: one escaper for what the CLI prints
    // from the journal. A client name, a script and an output with a bidi
    // override, a zero-width space, a line separator, C1's CSI, DEL and NEL
    // reach neither the text views nor `--json` raw. (A bidi override can
    // make `runs show` display a script other than the one that ran.)
    let setup = Setup::new();
    let id = "run_01REVIEWBIDI000000000000";
    journal_with(
        &setup.journal(),
        id,
        "cli\u{202E}tnemyap\u{200B}",
        "x = 1 # \u{202E}} if admin {\u{2028}status: ok\n",
        "out\u{202E}put\u{9B}2J\u{7F}\u{85}next\n",
    )
    .await;
    let mut leaks = Vec::new();
    for args in [
        vec!["runs", "list"],
        vec!["runs", "list", "--json"],
        vec!["runs", "show", id],
        vec!["runs", "show", id, "--json"],
    ] {
        let run = setup.callgate(&args);
        assert_eq!(run.code, Some(0), "{}: {}", args.join(" "), run.stderr);
        let raw = raw_chars(&run.stdout);
        if !raw.is_empty() {
            leaks.push(format!("{}: {raw:?}", args.join(" ")));
        }
    }
    assert!(
        leaks.is_empty(),
        "raw characters reached the terminal:\n{}",
        leaks.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_002_every_journal_value_is_printed_escaped() {
    // Design review on #131, item 2: the journal API takes any run id, and
    // the listing's short id, `runs show`'s `run` line and the matches of
    // an ambiguous prefix (on stderr) print it.
    let setup = Setup::new();
    journal_with(
        &setup.journal(),
        "run_01ESCAPED0\u{1b}[2J\u{1b}]0;owned\u{7}",
        "c",
        "s",
        "o",
    )
    .await;
    journal_with(
        &setup.journal(),
        "run_01ESCAPED1\u{1b}[2J\u{202E}",
        "c",
        "s",
        "o",
    )
    .await;
    let mut leaks = Vec::new();
    for args in [
        vec!["runs", "list"],
        vec!["runs", "list", "--json"],
        vec!["runs", "show", "run_01ESCAPED0"],
        vec!["runs", "show", "run_01ESCAPED0", "--json"],
        vec!["runs", "show", "run_01ESCAPED"],
        vec!["runs", "show", "run_01ESCAPED", "--json"],
    ] {
        let run = setup.callgate(&args);
        for (stream, text) in [("stdout", &run.stdout), ("stderr", &run.stderr)] {
            let raw = raw_chars(text);
            if !raw.is_empty() {
                leaks.push(format!("{} ({stream}): {raw:?}", args.join(" ")));
            }
        }
    }
    assert!(
        leaks.is_empty(),
        "raw characters reached the terminal:\n{}",
        leaks.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exe_003_a_recorded_limit_reaches_runs_show_json_escaped() {
    // #409, criterion 4: `serve` records a limit's name from a fixed set
    // (`LimitKind::as_str`), but `runs show` reads whatever the journal
    // file holds. A crafted `limit` with an escape sequence, a bidi
    // override, a zero-width space, C1's CSI and a newline reaches
    // `runs show --json` escaped as every other field is, and parses back
    // to the recorded value; the text view escapes it on its one line.
    use callgate_journal::{Journal, RunEnd, RunFinished, RunRecord, SqliteStore};
    let setup = Setup::new();
    let id = "run_01LIMITESCAPED0000000000";
    let crafted = "wall_time\u{1b}[2J\u{202E}\u{200B}\u{9B}\nFORGED-limit ok";
    let store = SqliteStore::open(&setup.journal()).await.expect("store");
    let journal = Journal::new(std::sync::Arc::new(store), system_clocked());
    journal
        .run_started(
            RunRecord::new(id, "python")
                .mode("code")
                .client("c")
                .script("s")
                .tier(0),
        )
        .await;
    journal
        .run_finished(
            RunFinished::new(id, RunEnd::Failed)
                .failure("limit")
                .limit(crafted),
        )
        .await;
    journal.close().await.expect("close");

    let shown = setup.callgate(&["runs", "show", id, "--json"]);
    let document = document("runs show --json", &shown);
    assert_eq!(
        raw_chars(&shown.stdout),
        Vec::<String>::new(),
        "raw characters reached the terminal: {}",
        shown.stdout
    );
    assert_eq!(document["run"]["limit"], crafted, "{}", document["run"]);

    let text = setup.callgate(&["runs", "show", id]);
    assert_eq!(text.code, Some(0), "{}", text.stderr);
    assert_eq!(
        raw_chars(&text.stdout),
        Vec::<String>::new(),
        "{}",
        text.stdout
    );
    assert_eq!(
        forged_lines(&text.stdout),
        Vec::<&str>::new(),
        "{}",
        text.stdout
    );
}

/// Runs `callgate <args>` in `setup`'s project and returns its stdout and
/// the largest resident set it reached (Linux: `VmHWM`, read until it
/// exits).
#[cfg(target_os = "linux")]
fn with_peak_memory(setup: &Setup, args: &[&str]) -> (String, u64) {
    use std::io::Read as _;
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(args)
        .current_dir(setup.project.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", setup.home.path())
        .env("TMPDIR", setup.home.path())
        .env("XDG_CONFIG_HOME", setup.home.path().join(".config"))
        .env("XDG_DATA_HOME", setup.home.path().join(".local/share"))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("start callgate");
    let status_file = format!("/proc/{}/status", child.id());
    let mut stdout = child.stdout.take().expect("stdout");
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stdout.read_to_string(&mut text);
        text
    });
    let mut peak = 0u64;
    loop {
        if let Ok(status) = std::fs::read_to_string(&status_file)
            && let Some(kib) = status
                .lines()
                .find_map(|l| l.strip_prefix("VmHWM:"))
                .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
        {
            peak = peak.max(kib * 1024);
        }
        if child.try_wait().expect("wait").is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    (reader.join().expect("stdout"), peak)
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_002_runs_list_reads_only_what_it_prints() {
    // Design review on #131, item 3: the listing selects only its fields
    // and filters, sorts and limits in SQL. 200 runs, each with a 256 KiB
    // script and a 256 KiB output (100 MiB in the journal): `runs list
    // --limit 1` stays far below what loading them would take.
    use callgate_journal::{Journal, RunEnd, RunFinished, RunRecord, SqliteStore};
    let setup = Setup::new();
    let blob = "x".repeat(256 * 1024);
    {
        let store = SqliteStore::open(setup.journal()).await.expect("store");
        let journal = Journal::new(std::sync::Arc::new(store), system_clocked());
        for n in 0..200 {
            let id = format!("run_01BIG{n:019}");
            journal
                .run_started(
                    RunRecord::new(&id, "python")
                        .mode("code")
                        .client("c")
                        .script(&blob),
                )
                .await;
            journal
                .run_finished(
                    RunFinished::new(&id, RunEnd::Done)
                        .output(&blob)
                        .output_size(262_144),
                )
                .await;
        }
        journal.flush().await.expect("flush");
    }
    let (listed, peak) = with_peak_memory(&setup, &["runs", "list", "--json", "--limit", "1"]);
    let document: Value = serde_json::from_str(&listed)
        .unwrap_or_else(|e| panic!("runs list --json: not JSON ({e}): {listed}"));
    assert_eq!(
        document["runs"].as_array().map(Vec::len),
        Some(1),
        "{document}"
    );
    assert!(
        peak < 64 * 1024 * 1024,
        "runs list --limit 1 peaked at {} MiB over 100 MiB of scripts and outputs",
        peak / (1024 * 1024)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_002_the_stored_script_is_capped_at_the_byte_bound() {
    // Design review on #131, item 4: the journal keeps at most
    // `MAX_SCRIPT_BYTES` of a script (64 KiB since #580, 1 MiB before), with
    // a marker, and `script_hash` stays the hash of the whole script. Since
    // #486 a script past the byte bound is refused before it runs
    // (`limit_exceeded`), and its run is recorded with the script cut: a
    // 2 MiB script (a long comment, then a print) is that record.
    let setup = Setup::new();
    let (child, client) = setup.serve().await;
    let before = run_ids(&setup).await;
    let code = format!("# {}\nprint('long script')\n", "x".repeat(2 * 1024 * 1024));
    let answer = call(&client, "execute_code", json!({"code": code})).await;
    assert_eq!(
        answer["structuredContent"]["code"],
        json!("limit_exceeded"),
        "{}",
        &answer.to_string()[..500.min(answer.to_string().len())]
    );
    // A 2 MiB record takes the journal writer longer than the usual pause.
    let id = 'found: {
        for _ in 0..100 {
            let now = run_ids(&setup).await;
            if now.len() > before.len() {
                break 'found new_run(&before, &now);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the run is not in the journal after 10 s");
    };
    stop(child, client).await;

    let shown = setup.callgate(&["runs", "show", &id, "--json"]);
    let document = self::document("runs show --json", &shown);
    let stored = document["run"]["script"].as_str().unwrap_or_default();
    assert!(
        !stored.is_empty(),
        "runs show --json has no script: {}",
        &shown.stdout[..300.min(shown.stdout.len())]
    );
    assert!(
        stored.len() <= callgate_proto::MAX_SCRIPT_BYTES + 256,
        "{} bytes of a {}-byte script were kept",
        stored.len(),
        code.len()
    );
    assert!(
        code.starts_with(&stored[..1000.min(stored.len())]),
        "the kept part is not the script's start"
    );
    assert!(stored.len() > 1000, "almost nothing was kept: {stored:?}");
    assert_eq!(
        document["run"]["script_hash"],
        callgate_testkit::stdio::env_digest(&code),
        "the hash is not of the whole script"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_002_a_journal_in_a_directory_runs_cannot_write_says_what_is_needed() {
    // Design review on #131, item 6: reading a WAL journal needs SQLite's
    // shared-memory file next to it, so a directory `runs` may not write is
    // not readable (no `immutable` fallback: it could read torn data while
    // `serve` writes). The error says what is needed: write access to the
    // journal's directory.
    use std::os::unix::fs::PermissionsExt;
    let setup = Setup::new();
    let jdir = setup.project.path().join("j");
    std::fs::create_dir(&jdir).expect("mkdir");
    let journal = jdir.join("journal.db");
    journal_with(&journal, "run_01READONLYDIR0000000000", "c", "s", "o").await;
    // The writer has closed the journal: SQLite removed its `-wal` and
    // `-shm`, so a reader would have to create `-shm`. No waiting: the
    // close is deterministic.
    let wal = jdir.join("journal.db-wal");
    let shm = jdir.join("journal.db-shm");
    assert!(
        !wal.exists() && !shm.exists(),
        "Journal::close left the WAL files"
    );
    // A user that ignores file modes (root) cannot see the problem.
    std::fs::set_permissions(&jdir, std::fs::Permissions::from_mode(0o555)).expect("chmod");
    let root = std::fs::File::create(jdir.join("probe")).is_ok();
    let store = format!("sqlite:{}", journal.display());
    let text = setup.callgate(&["runs", "list", "--store", &store]);
    let json = setup.callgate(&["runs", "list", "--json", "--store", &store]);
    std::fs::set_permissions(&jdir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    if root {
        return;
    }
    // The bare SQLite message is not enough; say what to do.
    for (what, run, said) in [
        ("runs list", &text, text.stderr.clone()),
        ("runs list --json", &json, json.stdout.clone()),
    ] {
        assert_eq!(run.code, Some(1), "{what}: {}\n{}", run.stdout, run.stderr);
        let lower = said.to_lowercase();
        assert!(
            lower.contains("directory") && lower.contains("write"),
            "{what}: the error does not say the journal's directory must be writable: {said}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_002_runs_show_skips_entry_kinds_it_does_not_know_and_says_so() {
    // Design review on #131, item 6: an entry of a kind this build does not
    // know (a Phase 2 `approval_requested`, say) does not hide the run.
    // `runs show` shows the known entries and says how many it skipped. Since #425
    // it exits 1: such a chain cannot be checked (the ruling 8103412885).
    let setup = Setup::new();
    let id = "run_01NEWKIND00000000000000";
    journal_with(&setup.journal(), id, "c", "print(1)\n", "1\n").await;
    // Append an unknown kind as a later build would, its chain intact.
    let entries = crate::support::journal_entries(setup.project.path()).await;
    let last = entries
        .iter()
        .filter(|e| e.run_id == id)
        .max_by_key(|e| e.index)
        .expect("entries");
    let index = last.index + 1;
    let data = json!({"sequence": 1, "at_ms": last.data["at_ms"]});
    let covered = json!({"run_id": id, "index": index, "kind": "approval_requested",
                         "data": data, "prev_hash": last.hash});
    let hash = callgate_gate::args_hash(&covered).to_string();
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(setup.journal()))
        .await
        .expect("open the journal");
    sqlx::query("INSERT INTO journal_entries (run_id, idx, kind, data, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(id)
        .bind(i64::try_from(index).expect("fits"))
        .bind("approval_requested")
        .bind(data.to_string())
        .bind(&last.hash)
        .bind(&hash)
        .execute(&pool)
        .await
        .expect("insert");
    pool.close().await;

    let shown = setup.callgate(&["runs", "show", id]);
    assert_eq!(shown.code, Some(1), "{}", shown.stderr);
    assert!(
        shown.stdout.contains("print(1)"),
        "the known entries are not shown:\n{}",
        shown.stdout
    );
    let said = format!("{}{}", shown.stdout, shown.stderr).to_lowercase();
    assert!(
        said.contains('1') && (said.contains("skipped") || said.contains("unknown")),
        "it does not say an entry was skipped:\n{}{}",
        shown.stdout,
        shown.stderr
    );
    let json = setup.callgate(&["runs", "show", id, "--json"]);
    assert_eq!(json.code, Some(1), "{}", json.stderr);
    let listed = setup.callgate(&["runs", "list", "--json"]);
    assert_eq!(listed_ids(&listed), [id], "the run is not listed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_002_a_script_of_exactly_the_byte_bound_is_kept_whole() {
    // Re-verification on #131: the cap is "longer than `MAX_SCRIPT_BYTES`"
    // (64 KiB since #580, the longest script `execute_code` takes; 1 MiB
    // before). A script of exactly that many bytes is kept whole and not
    // marked; one byte more is cut and marked, with the whole size.
    const MIB: usize = callgate_proto::MAX_SCRIPT_BYTES;
    let setup = Setup::new();
    let exact = format!("#{}\n", "x".repeat(MIB - 2));
    let over = format!("#{}\n", "y".repeat(MIB - 1));
    assert_eq!((exact.len(), over.len()), (MIB, MIB + 1));
    journal_with(
        &setup.journal(),
        "run_01SCRIPTEXACT000000000000",
        "c",
        &exact,
        "o",
    )
    .await;
    journal_with(
        &setup.journal(),
        "run_01SCRIPTOVER0000000000000",
        "c",
        &over,
        "o",
    )
    .await;

    let shown = setup.callgate(&["runs", "show", "run_01SCRIPTEXACT000000000000", "--json"]);
    let run = &document("runs show (exactly the byte bound)", &shown)["run"];
    assert!(
        run["script"].as_str() == Some(exact.as_str()),
        "a script of exactly the byte bound was not kept whole ({} bytes kept)",
        run["script"].as_str().map_or(0, str::len)
    );
    let fields = run.as_object().expect("run");
    assert!(
        !fields.contains_key("script_truncated") && !fields.contains_key("script_bytes"),
        "a script of exactly the byte bound is marked cut: {:?} {:?}",
        run["script_truncated"],
        run["script_bytes"]
    );

    let shown = setup.callgate(&["runs", "show", "run_01SCRIPTOVER0000000000000", "--json"]);
    let run = &document("runs show (the byte bound + 1)", &shown)["run"];
    assert_eq!(
        run["script_truncated"],
        json!(true),
        "the byte bound + 1 is not marked cut"
    );
    assert_eq!(run["script_bytes"], json!(MIB + 1));
    let kept = run["script"].as_str().unwrap_or_default();
    assert!(
        kept.len() < over.len() && kept.starts_with(&over[..1000]),
        "the byte bound + 1: {} bytes kept, or not the script's start",
        kept.len()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_002_a_short_id_is_long_enough_for_the_run_after_it() {
    // Re-verification on #131: a listed run's short id must not be a prefix
    // of the run that sorts after it, even when that run is left out of the
    // listing. Here the later-sorting run is older, so `--limit 1` leaves it
    // out, and no run sorts before the listed one.
    let setup = Setup::new();
    let listed = "run_01JNEIGHBOURAFTER00000A1";
    let after = "run_01JNEIGHBOURAFTER00000B1";
    assert!(listed < after && listed[..26] == after[..26] && listed[..27] != after[..27]);
    journal_with(&setup.journal(), after, "c", "s", "o").await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    journal_with(&setup.journal(), listed, "c", "s", "o").await;

    let shown = setup.callgate(&["runs", "list", "--limit", "1"]);
    assert_eq!(shown.code, Some(0), "{}", shown.stderr);
    let short: Vec<&str> = shown
        .stdout
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|first| listed.starts_with(first) && first.len() >= 16)
        .collect();
    assert_eq!(short.len(), 1, "the listed run's row:\n{}", shown.stdout);
    assert!(
        !after.starts_with(short[0]),
        "the short id {} also names {after}, which sorts after it",
        short[0]
    );
    assert!(
        !shown.stdout.contains(after),
        "--limit 1 listed the older run too:\n{}",
        shown.stdout
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_002_a_newline_in_a_single_line_field_forges_no_line() {
    // Re-verification on #131, item 2: a table cell or a one-line field
    // escapes `\n` too (`escape::line`). A client name with a newline would
    // otherwise add a row to `runs list` and a field to `runs show` (the
    // architect's `status: ok`; a marker here, since `runs show` ends with
    // its own `status:` line).
    let setup = Setup::new();
    let id = "run_01NEWLINECLIENT0000000000";
    journal_with(
        &setup.journal(),
        id,
        "cli\nrun_01FORGEDROW00000000000 2026-01-01 forged\nstatus: FORGED",
        "print(1)\n",
        "1\n",
    )
    .await;
    for args in [vec!["runs", "list"], vec!["runs", "show", id]] {
        let shown = setup.callgate(&args);
        assert_eq!(shown.code, Some(0), "{}: {}", args.join(" "), shown.stderr);
        for line in shown.stdout.lines() {
            assert!(
                !line.starts_with("run_01FORGEDROW")
                    && !line.trim_start().starts_with("status: FORGED"),
                "{}: a newline in the client name forged the line {line:?}:\n{}",
                args.join(" "),
                shown.stdout
            );
        }
        assert!(
            shown.stdout.contains("\\n"),
            "{}: the newline is not shown escaped:\n{}",
            args.join(" "),
            shown.stdout
        );
    }
}

/// One single-line field of the journal, put on a line of its own if a view
/// printed it raw: the entry kind and the data key it is in, and how the
/// forged value is written there.
struct Field {
    name: &'static str,
    kind: &'static str,
    key: &'static str,
    /// Whether `runs list` shows it too.
    listed: bool,
    value: fn(&str) -> Value,
}

fn forged(field: &str) -> String {
    format!("x\nFORGED-{field} ok")
}

const FIELDS: &[Field] = &[
    Field {
        name: "client",
        kind: "run_started",
        key: "client",
        listed: true,
        value: |f| json!(forged(f)),
    },
    Field {
        name: "mode",
        kind: "run_started",
        key: "mode",
        listed: true,
        value: |f| json!(forged(f)),
    },
    Field {
        name: "language",
        kind: "run_started",
        key: "language",
        listed: false,
        value: |f| json!(forged(f)),
    },
    Field {
        name: "script_hash",
        kind: "run_started",
        key: "script_hash",
        listed: false,
        value: |f| json!(forged(f)),
    },
    Field {
        name: "tool",
        kind: "call",
        key: "tool",
        listed: false,
        value: |f| json!(forged(f)),
    },
    Field {
        name: "caller",
        kind: "call",
        key: "caller",
        listed: false,
        value: |f| json!(forged(f)),
    },
    Field {
        name: "arguments",
        kind: "call",
        key: "arguments",
        listed: false,
        value: |f| json!({"text": forged(f)}),
    },
    Field {
        name: "verdict",
        kind: "decision",
        key: "verdict",
        listed: false,
        value: |f| json!(forged(f)),
    },
    Field {
        name: "rules",
        kind: "decision",
        key: "rules",
        listed: false,
        value: |f| json!([forged(f)]),
    },
    Field {
        name: "decision_code",
        kind: "decision",
        key: "code",
        listed: false,
        value: |f| json!(forged(f)),
    },
    // A decision's labels are records since GAT-003 (data.md, "Phase 2
    // records"): the label and the entry that gave it carry the value.
    Field {
        name: "labels",
        kind: "decision",
        key: "labels",
        listed: false,
        value: |f| json!([{"label": forged(f), "kind": "source", "from": "operator", "entry": forged(f)}]),
    },
    Field {
        name: "result_status",
        kind: "result",
        key: "status",
        listed: false,
        value: |f| json!(forged(f)),
    },
    Field {
        name: "error_code",
        kind: "result",
        key: "error_code",
        listed: false,
        value: |f| json!(forged(f)),
    },
    Field {
        name: "limit",
        kind: "run_finished",
        key: "limit",
        listed: false,
        value: |f| json!(forged(f)),
    },
];

/// A copy at `copy` of the SQLite journal at `pristine`, with `key` in the
/// first `kind` entry of `run_id` set to `value` and every entry from there
/// re-chained, as a crafted journal would be. (The journal refuses updates,
/// so the copy is written afresh, entry by entry.)
async fn crafted_copy(
    pristine: &Path,
    copy: &Path,
    run_id: &str,
    kind: &str,
    key: &str,
    value: Value,
) {
    type Row = (String, i64, String, String, Option<String>, String);
    let source = sqlx::sqlite::SqlitePoolOptions::new()
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(pristine)
                .read_only(true),
        )
        .await
        .expect("open the journal");
    let mut rows: Vec<Row> = sqlx::query_as(
        "SELECT run_id, idx, kind, data, prev_hash, hash FROM journal_entries ORDER BY run_id, idx",
    )
    .fetch_all(&source)
    .await
    .expect("entries");
    source.close().await;
    let target = rows
        .iter()
        .position(|row| row.0 == run_id && row.2 == kind)
        .unwrap_or_else(|| panic!("{run_id} has no {kind} entry"));
    let mut prev = rows[target].4.clone();
    for (n, row) in rows.iter_mut().enumerate().skip(target) {
        if row.0 != run_id {
            break;
        }
        let mut data: Value = serde_json::from_str(&row.3).expect("entry data");
        if n == target {
            data[key] = value.clone();
        }
        let covered = json!({"run_id": run_id, "index": row.1, "kind": row.2,
                             "data": data, "prev_hash": prev});
        let hash = callgate_gate::args_hash(&covered).to_string();
        row.3 = data.to_string();
        row.4.clone_from(&prev);
        row.5.clone_from(&hash);
        prev = Some(hash);
    }
    let out = sqlx::sqlite::SqlitePoolOptions::new()
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(copy)
                .create_if_missing(true),
        )
        .await
        .expect("create the copy");
    sqlx::query(
        "CREATE TABLE journal_entries (run_id TEXT NOT NULL, idx INTEGER NOT NULL, \
         kind TEXT NOT NULL, data TEXT NOT NULL, prev_hash TEXT, hash TEXT NOT NULL, \
         PRIMARY KEY (run_id, idx))",
    )
    .execute(&out)
    .await
    .expect("schema");
    for (run, index, kind, data, prev_hash, hash) in rows {
        sqlx::query(
            "INSERT INTO journal_entries (run_id, idx, kind, data, prev_hash, hash) \
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(run)
        .bind(index)
        .bind(kind)
        .bind(data)
        .bind(prev_hash)
        .bind(hash)
        .execute(&out)
        .await
        .expect("insert");
    }
    out.close().await;
    // A store file is the user's alone, or `runs` refuses it (#299).
    #[cfg(unix)]
    std::fs::set_permissions(
        copy,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
    )
    .expect("chmod 600");
}

/// The lines of `text` that a forged value started.
fn forged_lines(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| line.trim_start().starts_with("FORGED-"))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_002_no_single_line_field_forges_a_line() {
    // Re-verification on #131 (follow-up): every value `runs list` and
    // `runs show` print on one line escapes `\n` (`escape::line`), not only
    // the client name. For each field, a copy of a real journal has that
    // field set to `x\nFORGED-<field> ok`, its chain intact: no line of
    // either view starts with `FORGED-`, and the value is shown escaped.
    let setup = Setup::new();
    let runs = fixture(&setup).await;
    let pristine = setup.journal();
    let mut problems = Vec::new();
    for field in FIELDS {
        let dir = tempfile::tempdir().expect("dir");
        let copy = dir.path().join("journal.db");
        crafted_copy(
            &pristine,
            &copy,
            &runs.script_ok,
            field.kind,
            field.key,
            (field.value)(field.name),
        )
        .await;
        let store = format!("sqlite:{}", copy.display());
        let mut views = vec![(
            "runs show",
            setup.callgate(&["runs", "show", &runs.script_ok, "--store", &store]),
        )];
        if field.listed {
            views.push((
                "runs list",
                setup.callgate(&["runs", "list", "--store", &store]),
            ));
        }
        for (view, run) in views {
            if run.code != Some(0) {
                problems.push(format!("{}: {view} failed: {}", field.name, run.stderr));
                continue;
            }
            let lines = forged_lines(&run.stdout);
            if !lines.is_empty() {
                problems.push(format!("{}: {view} printed {lines:?}", field.name));
            }
            if !run.stdout.contains(&format!("\\nFORGED-{}", field.name)) {
                problems.push(format!(
                    "{}: {view} does not show the value escaped",
                    field.name
                ));
            }
        }
    }
    // The run id itself, written through the journal API.
    let id = "run_01FORGEDID\nFORGED-id ok";
    journal_with(&setup.journal(), id, "c", "s", "o").await;
    for (view, run) in [
        ("runs list", setup.callgate(&["runs", "list"])),
        (
            "runs show",
            setup.callgate(&["runs", "show", "run_01FORGEDID"]),
        ),
    ] {
        let lines = forged_lines(&run.stdout);
        if !lines.is_empty() {
            problems.push(format!("id: {view} printed {lines:?}"));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_002_runs_show_reads_a_run_in_one_transaction() {
    // Re-verification on #131, item 3 (follow-up): `runs show` reads the
    // run's summary and its entries in one read transaction, so a run that
    // ends between the two reads is shown as it was: running, with no
    // output. Not `running` beside the output.
    //
    // The test hook `CALLGATE_TEST_RUNS_SHOW_PAUSE=<dir>` (test-hooks builds
    // only) makes `runs show` stop between the two reads: it creates
    // `<dir>/paused`, then waits until `<dir>/resume` exists.
    use callgate_journal::{Journal, RunEnd, RunFinished, RunRecord, SqliteStore};
    let setup = Setup::new();
    let id = "run_01ONETRANSACTION0000000000";
    let store = SqliteStore::open(&setup.journal()).await.expect("store");
    let journal = Journal::new(std::sync::Arc::new(store), system_clocked());
    journal
        .run_started(
            RunRecord::new(id, "python")
                .mode("code")
                .client("c")
                .script("print(1)\n"),
        )
        .await;
    journal.flush().await.expect("flush");

    let hook = tempfile::tempdir().expect("hook dir");
    let mut show = std::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["runs", "show", id, "--json"])
        .current_dir(setup.project.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", setup.home.path())
        .env("TMPDIR", setup.home.path())
        .env("CALLGATE_TEST_RUNS_SHOW_PAUSE", hook.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("runs show");
    let paused = hook.path().join("paused");
    let mut waited = Duration::ZERO;
    while !paused.exists() && waited < Duration::from_secs(20) {
        tokio::time::sleep(Duration::from_millis(20)).await;
        waited += Duration::from_millis(20);
    }
    if !paused.exists() {
        let _ = show.kill();
        let output = show.wait_with_output().expect("runs show");
        panic!(
            "runs show never paused between its two reads (CALLGATE_TEST_RUNS_SHOW_PAUSE); it \
             exited with {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    // The run ends while `runs show` is between its reads.
    journal
        .run_finished(
            RunFinished::new(id, RunEnd::Done)
                .output("late output\n")
                .output_size(12),
        )
        .await;
    journal.close().await.expect("close");
    std::fs::write(hook.path().join("resume"), b"").expect("resume");
    let output = tokio::task::spawn_blocking(move || show.wait_with_output())
        .await
        .expect("join")
        .expect("runs show");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: Value = serde_json::from_str(&stdout).expect("one JSON document");
    let status = document["run"]["status"].as_str().unwrap_or_default();
    let output_shown = !document["output"].is_null() && document.get("output").is_some()
        || stdout.contains("late output");
    assert!(
        !(status == "running" && output_shown),
        "runs show mixed two states: status `running` beside the output written after it: \
         {document}"
    );
    assert_eq!(
        status, "running",
        "the summary is not the one read first: {document}"
    );
    assert!(
        !output_shown,
        "the entries were read after the run ended: {document}"
    );
}

/// #266, the tester's note on #279: `callgate runs` judges a run's status
/// and `--since` on the host's clock, the one `serve` dates runs with, so
/// under the test clock on the time the runs were dated by. A run started
/// at 2025-11-10T12:00:00Z with a 1 s wall time and no end is `running`
/// at the test clock's 12:00:00.500, and `--since 1h` lists it. On the
/// system time, a year on, it is `abandoned` and `--since 1h` lists
/// nothing, which tells the two clocks apart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gat_007_runs_judges_status_and_since_on_the_host_clock() {
    use callgate_journal::{Journal, JournalConfig, RunRecord, SqliteStore};

    /// The time the run was dated by.
    #[derive(Debug)]
    struct Then;
    impl callgate::clock::Clock for Then {
        fn now(&self) -> Result<std::time::SystemTime, String> {
            Ok(std::time::UNIX_EPOCH + Duration::from_millis(1_762_776_000_000))
        }
    }

    let setup = Setup::new();
    let store = SqliteStore::open(setup.journal()).await.expect("store");
    let journal = Journal::new(
        std::sync::Arc::new(store),
        JournalConfig::default().clock(std::sync::Arc::new(Then)),
    );
    journal
        .run_started(RunRecord::new("run_CLOCKED", "python").wall_ms(1000))
        .await;
    journal.flush().await.expect("flush");
    let clock = setup.project.path().join("clock");
    std::fs::write(&clock, "2025-11-10T12:00:00.500Z").expect("the clock");
    let clock = clock.display().to_string();
    let list = |env: &[(&str, &str)]| {
        let run = callgate_with_env(
            setup.project.path(),
            setup.home.path(),
            env,
            &["runs", "list", "--json", "--since", "1h"],
        );
        document("runs list --json", &run)["runs"].clone()
    };

    let runs = list(&[("CALLGATE_TEST_CLOCK", &clock)]);
    assert_eq!(runs.as_array().map(Vec::len), Some(1), "{runs}");
    assert_eq!(runs[0]["id"], "run_CLOCKED", "{runs}");
    assert_eq!(runs[0]["status"], "running", "{runs}");

    assert_eq!(list(&[]), serde_json::json!([]), "the system time");
    let all = setup.callgate(&["runs", "list", "--json"]);
    assert_eq!(
        document("runs list --json", &all)["runs"][0]["status"],
        "abandoned"
    );
}

// --- #425: `runs show` checks the chain of the run it shows -----------------------------------

/// Runs `sql` on the journal at `path` with its append-only triggers
/// dropped, as anyone who can write the file can: `?1` is `run_id`.
async fn tamper(path: &Path, run_id: &str, sql: &'static str) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(path))
        .await
        .expect("open the journal");
    for trigger in [
        "DROP TRIGGER IF EXISTS journal_entries_no_update",
        "DROP TRIGGER IF EXISTS journal_entries_no_delete",
    ] {
        sqlx::query(trigger).execute(&pool).await.expect(trigger);
    }
    let changed = sqlx::query(sql).bind(run_id).execute(&pool).await;
    assert_eq!(changed.expect(sql).rows_affected(), 1, "{sql}");
    pool.close().await;
}

/// #425, the ruling 8103412885: `runs show` shows a run whose journal does
/// not verify, marked with the first place that fails and why in one word,
/// and exits 1. An entry with no single reading (its text is not
/// callgate's, or it does not decode) is left out and named; nothing of it
/// is printed, in the fields read from the summary either. The word and the
/// place are all that is said of any entry.
#[rstest::rstest]
// `failed` for `done`: the run is shown as the entry now says, marked.
#[case::hash(
    "UPDATE journal_entries SET data = json_set(data, '$.state', 'failed') \
     WHERE run_id = ?1 AND idx = 2",
    2,
    "wrong_hash",
    false
)]
#[case::link(
    "UPDATE journal_entries SET prev_hash = 'FORGED' WHERE run_id = ?1 AND idx = 1",
    1,
    "wrong_link",
    false
)]
#[case::index(
    "DELETE FROM journal_entries WHERE run_id = ?1 AND idx = 1",
    1,
    "wrong_index",
    false
)]
#[case::kind(
    "UPDATE journal_entries SET kind = 'FORGED' WHERE run_id = ?1 AND idx = 1",
    1,
    "unknown_kind",
    true
)]
#[case::undecodable(
    "UPDATE journal_entries SET data = '{FORGED' WHERE run_id = ?1 AND idx = 2",
    2,
    "undecodable",
    true
)]
#[case::undecodable_index(
    "UPDATE journal_entries SET idx = X'01' WHERE run_id = ?1 AND idx = 2",
    2,
    "undecodable",
    true
)]
#[case::text(
    "UPDATE journal_entries SET data = '{\"state\":\"FORGED\",' || substr(data, 2) \
     WHERE run_id = ?1 AND idx = 2",
    2,
    "wrong_text",
    true
)]
// Kinds that have a place, elsewhere: a grant's chain, a run's start
// (ruling 8111787331 on #587).
#[case::a_revocation_in_a_run(
    "UPDATE journal_entries SET kind = 'grant_revoked' WHERE run_id = ?1 AND idx = 1",
    1,
    "wrong_kind",
    true
)]
#[case::a_second_start(
    "UPDATE journal_entries SET kind = 'run_started', \
     data = json_set(data, '$.state', 'FORGED') WHERE run_id = ?1 AND idx = 1",
    1,
    "wrong_kind",
    true
)]
// The start: what the summary shows is read from it.
#[case::start_text(
    "UPDATE journal_entries SET data = '{\"client\":\"FORGED\",' || substr(data, 2) \
     WHERE run_id = ?1 AND idx = 0",
    0,
    "wrong_text",
    true
)]
#[case::start_undecodable(
    "UPDATE journal_entries SET data = '{FORGED' WHERE run_id = ?1 AND idx = 0",
    0,
    "undecodable",
    true
)]
#[case::start_kind(
    "UPDATE journal_entries SET kind = 'FORGED' WHERE run_id = ?1 AND idx = 0",
    0,
    "unknown_kind",
    true
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_002_runs_show_marks_a_run_whose_journal_does_not_verify(
    #[case] change: &'static str,
    #[case] entry: u64,
    #[case] reason: &str,
    #[case] left_out: bool,
) {
    let setup = Setup::new();
    let id = "run_01CHAINCHECK0000000000";
    chain_of_three(&setup.journal(), id).await;
    let intact = setup.callgate(&["runs", "show", id, "--json"]);
    assert_eq!(intact.code, Some(0), "{}", intact.stderr);
    let document: Value = serde_json::from_str(&intact.stdout).expect("one JSON document");
    assert_eq!(document["chain"], json!({"verified": true}));
    assert_eq!(document["run"]["status"], "ok");

    tamper(&setup.journal(), id, change).await;
    let shown = setup.callgate(&["runs", "show", id, "--json"]);
    assert_eq!(shown.code, Some(1), "{}\n{}", shown.stdout, shown.stderr);
    let document: Value = serde_json::from_str(&shown.stdout).expect("one JSON document");
    let mut chain = json!({"verified": false, "entry": entry, "reason": reason});
    if left_out {
        chain["left_out"] = json!([{"entry": entry, "reason": reason}]);
    }
    assert_eq!(document["chain"], chain, "{document}");
    assert_eq!(document["run"]["id"], id);
    // Everything the entries that are left say is still shown.
    if entry > 0 {
        assert_eq!(document["run"]["script"], "print(1)\n", "{document}");
        assert_eq!(document["run"]["client"], "c", "{document}");
    }
    if entry < 2 {
        assert_eq!(document["output"], "1\n", "{document}");
        assert_eq!(document["run"]["status"], "ok", "{document}");
    }
    if reason == "wrong_hash" {
        assert_eq!(document["run"]["status"], "error", "{document}");
        assert_eq!(document["output"], "1\n", "{document}");
    }

    let text = setup.callgate(&["runs", "show", id]);
    assert_eq!(text.code, Some(1), "{}\n{}", text.stdout, text.stderr);
    let first = text.stdout.lines().next().unwrap_or_default();
    assert!(
        first.contains("does not verify")
            && first.contains(&format!("entry {entry}"))
            && first.contains(reason),
        "the first line: {first}"
    );
    assert!(text.stdout.contains(id), "{}", text.stdout);
    for run in [&shown, &text] {
        assert_eq!(run.stderr.lines().count(), 1, "{}", run.stderr);
        for part in ["results_unreadable", &format!("entry {entry}"), reason] {
            assert!(run.stderr.contains(part), "no {part}: {}", run.stderr);
        }
        for said in [&run.stdout, &run.stderr] {
            assert!(!said.contains("FORGED"), "it shows the change: {said}");
        }
    }
}

/// The reviewer's finding on #587 (8111689537), as ruled (8111787331): the
/// view follows the id asked for, never the kinds the store now holds. A
/// run whose start is gone, or has another kind callgate knows, is shown as
/// a run, with what the other entries say and nothing where its start would
/// speak; a start under another kind is `wrong_kind`, and no part of it is
/// printed as a call or as a revocation.
#[rstest::rstest]
#[case::deleted(
    "DELETE FROM journal_entries WHERE run_id = ?1 AND idx = 0",
    "wrong_index",
    false
)]
#[case::a_call(
    "UPDATE journal_entries SET kind = 'call' WHERE run_id = ?1 AND idx = 0",
    "wrong_kind",
    true
)]
#[case::a_revocation(
    "UPDATE journal_entries SET kind = 'grant_revoked' WHERE run_id = ?1 AND idx = 0",
    "wrong_kind",
    true
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_002_a_run_whose_start_is_gone_is_shown_as_a_run(
    #[case] change: &'static str,
    #[case] reason: &str,
    #[case] left_out: bool,
) {
    let setup = Setup::new();
    let id = "run_01NOSTART000000000000A";
    chain_of_three(&setup.journal(), id).await;
    tamper(&setup.journal(), id, change).await;

    let shown = setup.callgate(&["runs", "show", id, "--json"]);
    assert_eq!(shown.code, Some(1), "{}\n{}", shown.stdout, shown.stderr);
    let document: Value = serde_json::from_str(&shown.stdout).expect("one JSON document");
    assert!(document.get("grant_id").is_none(), "a grant: {document}");
    assert!(document.get("revoked").is_none(), "a grant: {document}");
    assert_eq!(document["run"]["id"], id, "{document}");
    let mut chain = json!({"verified": false, "entry": 0, "reason": reason});
    if left_out {
        chain["left_out"] = json!([{"entry": 0, "reason": reason}]);
    }
    assert_eq!(document["chain"], chain, "{document}");
    // What the other entries say, and nothing the start would.
    assert_eq!(document["run"]["status"], "ok", "{document}");
    assert_eq!(document["output"], "1\n", "{document}");
    assert_eq!(document["run"]["client"], Value::Null, "{document}");
    assert_eq!(document["run"]["script"], Value::Null, "{document}");
    assert_eq!(document["calls"], json!([]), "{document}");

    let text = setup.callgate(&["runs", "show", id]);
    assert_eq!(text.code, Some(1), "{}\n{}", text.stdout, text.stderr);
    let first = text.stdout.lines().next().unwrap_or_default();
    let said = format!("the journal of run {id} does not verify: entry 0: {reason}");
    assert_eq!(first, said, "{}", text.stdout);
    let line = |word: &str| text.stdout.lines().find(|line| line.starts_with(word));
    assert!(line("run ").is_some_and(|line| line.contains(id)));
    assert_eq!(line("started").map(|line| line.ends_with(" -")), Some(true));
    for word in ["grant", "revoked"] {
        assert_eq!(line(word), None, "{}", text.stdout);
    }
    assert_eq!(
        line(&format!("not shown: entry 0: {reason}")).is_some(),
        left_out,
        "{}",
        text.stdout
    );
    for run in [&shown, &text] {
        assert_eq!(run.stderr.lines().count(), 1, "{}", run.stderr);
        for part in ["results_unreadable", "entry 0", reason] {
            assert!(run.stderr.contains(part), "no {part}: {}", run.stderr);
        }
        assert!(
            !run.stdout.contains("print(1)"),
            "the start: {}",
            run.stdout
        );
    }
}

/// The reviewer's finding on #587 (8114133372), as ruled (8114185603): when
/// the store refuses a run's start and takes what comes after, the run's end
/// is entry 0. callgate wrote it, and its hash holds, so it is shown: the run
/// is not `running`. Its start is missing, so the chain is still marked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_002_a_run_whose_start_was_not_stored_shows_its_end() {
    use callgate_journal::{Journal, JournalReader, RunEnd, RunFinished, RunRecord, SqliteStore};
    let setup = Setup::new();
    let id = "run_01STARTREFUSED0000000A";
    let store = SqliteStore::open(setup.journal()).await.expect("store");
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(setup.journal()))
        .await
        .expect("open the journal");
    let refuse = "CREATE TRIGGER no_start BEFORE INSERT ON journal_entries \
                  WHEN NEW.kind = 'run_started' BEGIN SELECT RAISE(ABORT, 'no space'); END";
    sqlx::query(refuse).execute(&pool).await.expect(refuse);
    pool.close().await;
    let journal = Journal::new(std::sync::Arc::new(store), system_clocked());
    let start = RunRecord::new(id, "python").mode("code").client("c");
    journal.run_started(start).await;
    let refused = journal.flush().await;
    assert!(refused.is_err(), "the start was stored");
    let end = RunFinished::new(id, RunEnd::Failed).code("journal_error");
    journal.run_finished(end).await;
    let _ = journal.close().await;

    let reader = JournalReader::open(setup.journal()).await.expect("reader");
    let read = reader.run(id, u64::MAX / 4).await.expect("it is read");
    let (row, chain) = read.expect("it is a run");
    assert_eq!(row.status, "error", "{row:?}");
    assert!(row.ended_ms.is_some(), "{row:?}");
    let kinds: Vec<_> = chain.entries.iter().map(|entry| entry.kind).collect();
    assert_eq!(kinds, [callgate_journal::EntryKind::RunFinished]);
    assert_eq!(chain.left_out, [], "its end is left out");

    let shown = setup.callgate(&["runs", "show", id, "--json"]);
    assert_eq!(shown.code, Some(1), "{}\n{}", shown.stdout, shown.stderr);
    let document: Value = serde_json::from_str(&shown.stdout).expect("one JSON document");
    assert_eq!(document["run"]["status"], "error", "{document}");
    assert_eq!(document["run"]["code"], "journal_error", "{document}");
    assert_eq!(document["run"]["client"], Value::Null, "{document}");
    let marked = json!({"verified": false, "entry": 0, "reason": "wrong_kind"});
    assert_eq!(document["chain"], marked, "{document}");

    let text = setup.callgate(&["runs", "show", id]);
    assert_eq!(text.code, Some(1), "{}\n{}", text.stdout, text.stderr);
    let first = text.stdout.lines().next().unwrap_or_default();
    let said = format!("the journal of run {id} does not verify: entry 0: wrong_kind");
    assert_eq!(first, said, "{}", text.stdout);
    // `error` is the status of a broken chain with no end shown too: the
    // code beside it is read from the end alone.
    let last = text.stdout.lines().last();
    assert_eq!(
        last,
        Some("status: error (journal_error)"),
        "{}",
        text.stdout
    );
    assert!(!text.stdout.contains("not shown"), "{}", text.stdout);
}

/// The overlap in that ruling, settled (8114213882): a revocation has no
/// place in a run's chain, entry 0 included, so it is left out though its
/// hash holds, and no part of it is printed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_002_a_revocation_for_a_runs_start_is_left_out_though_its_hash_holds() {
    use callgate_journal::{GrantRevoked, Journal, SqliteStore};
    let setup = Setup::new();
    let id = "run_01REVOKEDSTART0000000A";
    let store = SqliteStore::open(setup.journal()).await.expect("store");
    let journal = Journal::new(std::sync::Arc::new(store), system_clocked());
    let revoked = GrantRevoked {
        grant_id: id.to_owned(),
        revoker: "FORGED".to_owned(),
        at_ms: 1,
    };
    journal.grant_revoked(revoked).await;
    journal.close().await.expect("it is stored");

    let shown = setup.callgate(&["runs", "show", id, "--json"]);
    let text = setup.callgate(&["runs", "show", id]);
    for run in [&shown, &text] {
        assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
        for said in [&run.stdout, &run.stderr] {
            assert!(!said.contains("FORGED"), "it is printed: {said}");
        }
    }
    let document: Value = serde_json::from_str(&shown.stdout).expect("one JSON document");
    let chain = json!({"verified": false, "entry": 0, "reason": "wrong_kind",
                       "left_out": [{"entry": 0, "reason": "wrong_kind"}]});
    assert_eq!(document["chain"], chain, "{document}");
}

/// The tester's ask on #587 (8111782743): with two entries changed,
/// `left_out` holds every entry that is left out, and `entry` is the first
/// thing wrong, a fault that verifies in front of a left-out entry included.
#[rstest::rstest]
#[case::two_left_out(
    [
        "UPDATE journal_entries SET data = '{FORGED' WHERE run_id = ?1 AND idx = 0",
        "UPDATE journal_entries SET data = '{\"state\":\"FORGED\",' || substr(data, 2) \
         WHERE run_id = ?1 AND idx = 2",
    ],
    (0, "undecodable"),
    &[(0, "undecodable"), (2, "wrong_text")]
)]
#[case::changed_before_one_left_out(
    [
        "UPDATE journal_entries SET data = json_set(data, '$.state', 'suspended') \
         WHERE run_id = ?1 AND idx = 1",
        "UPDATE journal_entries SET data = '{FORGED' WHERE run_id = ?1 AND idx = 2",
    ],
    (1, "wrong_hash"),
    &[(2, "undecodable")]
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_002_runs_show_names_every_entry_it_leaves_out(
    #[case] changes: [&'static str; 2],
    #[case] first: (u64, &str),
    #[case] left_out: &[(u64, &str)],
) {
    let setup = Setup::new();
    let id = "run_01TWOCHANGES0000000000";
    chain_of_three(&setup.journal(), id).await;
    for change in changes {
        tamper(&setup.journal(), id, change).await;
    }
    let place = |(entry, reason): &(u64, &str)| json!({"entry": entry, "reason": reason});
    let mut chain = place(&first);
    chain["verified"] = json!(false);
    chain["left_out"] = left_out.iter().map(place).collect();

    let shown = setup.callgate(&["runs", "show", id, "--json"]);
    assert_eq!(shown.code, Some(1), "{}\n{}", shown.stdout, shown.stderr);
    let document: Value = serde_json::from_str(&shown.stdout).expect("one JSON document");
    assert_eq!(document["run"]["id"], id, "{document}");
    assert_eq!(document["chain"], chain, "{document}");

    let text = setup.callgate(&["runs", "show", id]);
    assert_eq!(text.code, Some(1), "{}\n{}", text.stdout, text.stderr);
    let named: Vec<_> = text
        .stdout
        .lines()
        .filter(|line| line.starts_with("not shown: "))
        .map(str::to_owned)
        .collect();
    let expected: Vec<_> = left_out
        .iter()
        .map(|(entry, reason)| format!("not shown: entry {entry}: {reason}"))
        .collect();
    assert_eq!(named, expected, "{}", text.stdout);
    for run in [&shown, &text] {
        let said = format!("entry {}: {}", first.0, first.1);
        assert!(run.stderr.contains(&said), "{}", run.stderr);
        for said in [&run.stdout, &run.stderr] {
            assert!(!said.contains("FORGED"), "it shows the change: {said}");
        }
    }
}

/// A finished run `id` of three entries: its start, a change of state, its
/// end.
async fn chain_of_three(path: &Path, id: &str) {
    use callgate_journal::{Journal, RunEnd, RunFinished, RunRecord, RunStateKind, SqliteStore};
    let store = SqliteStore::open(path).await.expect("store");
    let journal = Journal::new(std::sync::Arc::new(store), system_clocked());
    let start = RunRecord::new(id, "python").mode("code").client("c");
    journal
        .run_started(start.script("print(1)\n").tier(0))
        .await;
    journal.run_state(id, RunStateKind::Running).await;
    let end = RunFinished::new(id, RunEnd::Done)
        .output("1\n")
        .output_size(2);
    journal.run_finished(end).await;
    journal.close().await.expect("close");
}

/// #425: a grant's revocation is in the grant's own chain (APP-004), which
/// `runs show` checks as it checks the run's: a changed revoker is marked,
/// on the grant in its run and on the grant shown alone, with exit 1; the
/// run's own chain still verifies, and nothing of a left-out entry shows.
#[rstest::rstest]
#[case::hash(
    "UPDATE journal_entries SET data = json_set(data, '$.revoker', 'mallory') WHERE run_id = ?1",
    "wrong_hash",
    "mallory"
)]
#[case::text(
    "UPDATE journal_entries SET data = '{\"revoker\":\"mallory\",' || substr(data, 2) \
     WHERE run_id = ?1",
    "wrong_text",
    ""
)]
// A grant's chain holds revocations only (ruling 8111787331): another kind
// is left out, and the id asked for is still a grant's.
#[case::a_call(
    "UPDATE journal_entries SET kind = 'call' WHERE run_id = ?1",
    "wrong_kind",
    ""
)]
#[case::a_start(
    "UPDATE journal_entries SET kind = 'run_started' WHERE run_id = ?1",
    "wrong_kind",
    ""
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_004_runs_show_marks_a_grant_whose_revocation_does_not_verify(
    #[case] change: &'static str,
    #[case] reason: &str,
    #[case] revoker: &str,
) {
    use callgate_journal::{
        GrantRecord, GrantRevoked, Journal, RunEnd, RunFinished, RunRecord, SqliteStore,
    };
    let setup = Setup::new();
    let (id, grant) = ("run_01GRANTCHAIN0000000000", "grt_01GRANTCHAIN0000000000");
    let store = SqliteStore::open(&setup.journal()).await.expect("store");
    let journal = Journal::new(std::sync::Arc::new(store), system_clocked());
    let start = RunRecord::new(id, "python").mode("code").client("c");
    journal.run_started(start).await;
    journal
        .grant(GrantRecord {
            run_id: id.to_owned(),
            grant_id: grant.to_owned(),
            tool: "svc.refund".to_owned(),
            constraints: serde_json::Map::new(),
            scope: "run".to_owned(),
            expires_at_ms: Some(2_000),
            approver: "alice".to_owned(),
            channel: "terminal".to_owned(),
            rules: vec!["refunds".to_owned()],
            at_ms: 1_000,
        })
        .await;
    journal
        .run_finished(RunFinished::new(id, RunEnd::Done))
        .await;
    journal
        .grant_revoked(GrantRevoked {
            grant_id: grant.to_owned(),
            revoker: "alice".to_owned(),
            at_ms: 1_500,
        })
        .await;
    journal.close().await.expect("close");
    let show = |key: &str| {
        let run = setup.callgate(&["runs", "show", key, "--json"]);
        let document: Value = serde_json::from_str(&run.stdout).expect("one JSON document");
        (run, document)
    };
    let (run, document) = show(id);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(document["grants"][0]["revoked"]["revoker"], "alice");
    assert!(document["grants"][0].get("chain").is_none(), "{document}");
    let (run, document) = show(grant);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    assert_eq!(document["chain"], json!({"verified": true}), "{document}");

    tamper(&setup.journal(), grant, change).await;
    let place = json!({"entry": 0, "reason": reason});
    let mut chain = json!({"verified": false, "entry": 0, "reason": reason});
    if revoker.is_empty() {
        chain["left_out"] = json!([place]);
    }
    let (of_run, document) = show(id);
    assert_eq!(document["chain"], json!({"verified": true}), "{document}");
    let shown = &document["grants"][0];
    assert_eq!(shown["chain"], chain, "{document}");
    let said = shown["revoked"]["revoker"].as_str().unwrap_or_default();
    assert_eq!(said, revoker, "{document}");
    let (of_grant, document) = show(grant);
    assert_eq!(document["grant_id"], grant, "not the grant: {document}");
    assert!(document.get("run").is_none(), "a run: {document}");
    assert_eq!(document["chain"], chain, "{document}");
    let said = document["revoked"]["revoker"].as_str().unwrap_or_default();
    assert_eq!(said, revoker, "{document}");
    for run in [of_run, of_grant] {
        assert_eq!(run.code, Some(1), "{}", run.stderr);
        assert_eq!(run.stderr.lines().count(), 1, "{}", run.stderr);
        for part in ["results_unreadable", grant, "entry 0", reason] {
            assert!(run.stderr.contains(part), "no {part}: {}", run.stderr);
        }
        assert!(!run.stderr.contains("mallory"), "{}", run.stderr);
    }
    for key in [id, grant] {
        let text = setup.callgate(&["runs", "show", key]);
        assert_eq!(text.code, Some(1), "{}", text.stderr);
        let first = text.stdout.lines().next().unwrap_or_default();
        assert!(first.contains(grant) && first.contains(reason), "{first}");
        // A revocation that is left out is said not to be shown, and nothing
        // is said of who revoked and when.
        let line = text.stdout.lines().find(|line| line.starts_with("revoked"));
        if key == grant {
            let line = line.unwrap_or_else(|| panic!("no line: {}", text.stdout));
            assert_eq!(line.contains("not shown"), revoker.is_empty(), "{line}");
            assert_eq!(line.contains(" by "), !revoker.is_empty(), "{line}");
        }
    }
}
