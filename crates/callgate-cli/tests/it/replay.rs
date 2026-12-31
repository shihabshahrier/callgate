//! JRN-005 (#222): `callgate replay <run>` re-runs a recorded script in a
//! fresh sandboxed worker, serves every call from the run's recorded
//! results (JRN-004's sealed result store), and compares the output with the
//! recording.
//!
//! The rulings on #222 the tests follow:
//! - **OQ1:** the stubs are recorded (their hash in `run_started`, the stubs
//!   in the result store), so a replay binds the names the run had.
//! - **OQ2:** direct and passthrough runs are refused.
//! - **OQ3:** the output as shown is compared, and its total size.
//! - **Item 1:** `run_started` has `seed`, `clock_ms`, `stubs_hash` and every
//!   limit in effect (all of `[execute.limits]`, and `calls_per_run`).
//! - **Item 2:** each call's outcome is served as the script saw it, a
//!   recorded denial included: never decided again.
//! - **Item 3:** `replay` resolves `callgate.result-key` and nothing else.
//! - **Item 4:** `results_missing` names the first sequence without a result
//!   (with a hint naming `record_results`); `results_unreadable` is a row
//!   that does not open.
//! - **Item 5:** the test kit reads a recorded run back
//!   (`callgate_testkit::replay::Recorded::from_store`).
//!
//! A mismatch needs a worker that does what the recording did not, so those
//! tests replay with the test kit's scripted fake worker (`CALLGATE_WORKER`).

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use callgate_journal::{
    ApprovalInvalid, DeliveryFailed, EntryKind, Journal, JournalConfig, SqliteStore, verify_chain,
};
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

use crate::support::{Run, callgate_with_env, journal_entries};

const LIMIT: Duration = Duration::from_secs(60);
pub(crate) const RESULT_KEY: &str = "cmVzdWx0LWtleS1hcHAtMDA1LXRlc3RzLTMyLWJ5dGU=";
const OTHER_RESULT_KEY: &str = "b3RoZXIta2V5LWpybi0wMDUtdGVzdHMtMzItYnl0ZXM=";
const JOURNAL_MAC: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
/// `svc`'s credential: a loaded secret, which redaction keeps out of the
/// journal.
const TOKEN: &str = "svc-token-jrn-005-8c41d2";

fn scenario() -> Scenario {
    let tool = |name: &str| {
        json!({"name": name, "description": format!("The {name} tool."),
               "inputSchema": {"type": "object"}})
    };
    Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [tool("fetch"), tool("ping"), tool("secret")],
            "responses": {
                "fetch": {"json": {"n": 7, "text": "fetched"}},
                "ping": {"text": "pong"},
                "secret": {"text": "the secret"}
            }
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

pub(crate) struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
}

impl Setup {
    /// `svc` in `mode`, recording results when `record` is true, every call
    /// allowed but those `extra_rules` deny.
    pub(crate) fn new(mode: &str, record: bool, limits: &str, extra_rules: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(&scenario());
        let setup = Setup { dir, svc };
        setup.write_config(mode, record, limits, extra_rules, true);
        setup
    }

    pub(crate) fn write_config(
        &self,
        mode: &str,
        record: bool,
        limits: &str,
        rules: &str,
        server: bool,
    ) {
        let server = if server {
            format!(
                "[server.svc]\ncommand = {:?}\nargs = {:?}\nenv = {{ TOKEN = \"secret:svc-token\" }}\n\n",
                self.svc.program().display().to_string(),
                self.svc.args(),
            )
        } else {
            String::new()
        };
        let config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\
             record_results = {record}\n\n[secrets]\nbackend = \"env\"\n\n\
             [execute.limits]\n{limits}\n\n{server}{rules}\n\
             [[rule]]\nid = \"all\"\nverdict = \"allow\"\n",
            journal = format!("sqlite:{}", self.path().join("journal.db").display()),
        );
        callgate_testkit::home::write_config(&self.path().join("callgate.toml"), &config);
    }

    pub(crate) fn path(&self) -> &Path {
        self.dir.path()
    }

    async fn serve(&self) -> (Child, Client) {
        let dir = self.path();
        let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env("CALLGATE_SECRET_CALLGATE_RESULT_KEY", RESULT_KEY)
            .env("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", JOURNAL_MAC)
            .env("CALLGATE_SECRET_SVC_TOKEN", TOKEN)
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

    /// `callgate replay <args>` with only the result key `key` in the
    /// environment (item 3), and `env` beside it.
    fn replay(&self, key: &str, env: &[(&str, &str)], args: &[&str]) -> Run {
        let mut all = vec![("CALLGATE_SECRET_CALLGATE_RESULT_KEY", key)];
        all.extend_from_slice(env);
        let mut command = vec!["replay"];
        command.extend_from_slice(args);
        callgate_with_env(self.path(), self.path(), &all, &command)
    }

    /// Every request `svc` has received, process starts included.
    fn svc_requests(&self) -> usize {
        self.svc.requests().len()
    }

    /// The bytes of `journal.db` and of its `-wal` (none when there is no
    /// `-wal`). A read-only reader creates the WAL's side files when they
    /// are missing and leaves them empty of entries (cli.md, `callgate
    /// runs`); what it must never change is the journal or its WAL.
    fn journal_bytes(&self) -> Vec<(String, Vec<u8>)> {
        ["journal.db", "journal.db-wal"]
            .into_iter()
            .map(|name| {
                (
                    name.to_owned(),
                    std::fs::read(self.path().join(name)).unwrap_or_default(),
                )
            })
            .collect()
    }
}

async fn stop(mut child: Child, client: Client) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

async fn call(client: &Client, tool: &str, arguments: Value) -> Value {
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments)),
    )
    .await
    .unwrap_or_else(|_| panic!("{tool}: no answer in time"))
    .unwrap_or_else(|e| panic!("{tool}: {e}"));
    serde_json::to_value(answer).expect("json")
}

/// Runs `code` in `setup`'s `serve`: its run id and the output shown.
pub(crate) async fn record(setup: &Setup, code: &str) -> (String, String) {
    let (child, client) = setup.serve().await;
    let answer = call(&client, "execute_code", json!({"code": code})).await;
    stop(child, client).await;
    let structured = &answer["structuredContent"];
    let run_id = structured["run_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no run_id: {answer}"))
        .to_owned();
    let output = structured["output"].as_str().unwrap_or_default().to_owned();
    (run_id, output)
}

/// A script that calls `svc` twice and prints what depends on the run: its
/// results, its seed and its clock.
const SCRIPT: &str = "import random\nimport time\n\
                      a = svc.fetch(q='one')\n\
                      b = svc.ping()\n\
                      print(a, b)\n\
                      print(random.random(), random.randint(0, 1000000))\n\
                      print(time.time())\n";

fn json_of(run: &Run) -> Value {
    serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("--json printed no one document ({e}): {}", run.stdout))
}

// --- criteria 1, 2, 3 and 5: a replay that matches --------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_replay_reproduces_the_output_with_no_downstream_calls() {
    // Criterion 1: byte for byte, no server started (the mock records each
    // process start), every call from the record. Criterion 5: the journal
    // is opened read-only and nothing is written. Item 3: only the result
    // key is in the environment, though the config refers to `svc-token`.
    let setup = Setup::new("code", true, "", "");
    let (run_id, output) = record(&setup, SCRIPT).await;
    assert!(output.contains("pong"), "{output}");
    let before = setup.svc_requests();
    let journal = setup.journal_bytes();

    let replayed = setup.replay(RESULT_KEY, &[], &[&run_id]);
    assert_eq!(
        replayed.code,
        Some(0),
        "{}\n{}",
        replayed.stdout,
        replayed.stderr
    );
    assert_eq!(
        setup.svc_requests(),
        before,
        "a server was started or called"
    );
    assert_eq!(setup.journal_bytes(), journal, "the journal changed");

    let json = setup.replay(RESULT_KEY, &[], &[&run_id, "--json"]);
    assert_eq!(json.code, Some(0), "{}", json.stderr);
    let document = json_of(&json);
    assert_eq!(document["matched"], json!(true), "{document}");
    assert_eq!(document["output"], json!(output), "{document}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_replay_gives_the_script_the_runs_seed_clock_limits_and_stubs() {
    // Criterion 2 and item 1: `run_started` records the seed, the clock, the
    // stubs' hash and every limit; the replay runs with them, though the
    // config has since changed its limits and dropped the server whose stubs
    // the script used.
    let setup = Setup::new("code", true, "output_kb = 1", "");
    let code = format!("{SCRIPT}print('z' * 3000)\n");
    let (run_id, output) = record(&setup, &code).await;
    assert!(
        output.len() <= 1024,
        "the output was not cut: {}",
        output.len()
    );

    let started: Vec<Value> = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.run_id == run_id && e.kind == callgate_journal::EntryKind::RunStarted)
        .map(|e| e.data)
        .collect();
    assert_eq!(started.len(), 1, "{started:#?}");
    for field in [
        "seed",
        "clock_ms",
        "stubs_hash",
        "wall_ms",
        "cpu_ms",
        "memory_mb",
        "output_kb",
        "recursion",
        "calls_per_run",
    ] {
        assert!(
            started[0].get(field).is_some_and(|v| !v.is_null()),
            "run_started has no {field}: {}",
            started[0]
        );
    }
    assert_eq!(started[0]["output_kb"], 1, "{}", started[0]);

    setup.write_config("code", true, "", "", false);
    let replayed = setup.replay(RESULT_KEY, &[], &[&run_id]);
    assert_eq!(
        replayed.code,
        Some(0),
        "{}\n{}",
        replayed.stdout,
        replayed.stderr
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_recorded_denial_is_served_again_not_decided_again() {
    // Item 2: the script saw `svc.secret` denied. The policy now allows it;
    // the replay serves the recorded denial, and the output still matches.
    let setup = Setup::new(
        "code",
        true,
        "",
        "[[rule]]\nid = \"no-secret\"\ntools = [\"svc.secret\"]\nverdict = \"deny\"\nreason = \"Not that one.\"\n\n",
    );
    let (run_id, output) = record(
        &setup,
        "try:\n    svc.secret()\nexcept PermissionError as e:\n    print('refused:', e)\n",
    )
    .await;
    assert!(output.contains("refused"), "{output}");
    setup.write_config("code", true, "", "", true);
    let replayed = setup.replay(RESULT_KEY, &[], &[&run_id]);
    assert_eq!(
        replayed.code,
        Some(0),
        "{}\n{}",
        replayed.stdout,
        replayed.stderr
    );
}

// --- criteria 3 and 8: a replay that does not match -------------------------------------------

/// A scripted fake worker in `dir` that sends `messages`, then `done` with
/// `output`.
fn worker(dir: &Path, messages: &[Value], output: &str) -> String {
    let mut all = messages.to_vec();
    all.push(json!({"type": "done", "output": output, "value": null,
                    "stats": {"duration_ms": 1, "calls": 0, "peak_memory_bytes": 0}}));
    callgate_testkit::fake_worker::install_scripted(dir, &all)
        .display()
        .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_different_output_exits_1_with_an_escaped_diff() {
    let setup = Setup::new("code", true, "", "");
    let (run_id, _) = record(&setup, "print('the original')\n").await;
    let fake = worker(setup.path(), &[], "something else\u{1b}[2J\n");
    let replayed = setup.replay(
        RESULT_KEY,
        &[("CALLGATE_WORKER", fake.as_str())],
        &[&run_id],
    );
    assert_eq!(
        replayed.code,
        Some(1),
        "{}\n{}",
        replayed.stdout,
        replayed.stderr
    );
    let printed = format!("{}{}", replayed.stdout, replayed.stderr);
    assert!(
        printed.contains("the original") && printed.contains("something else"),
        "no diff: {printed}"
    );
    assert!(
        !printed.contains('\u{1b}'),
        "a raw control character: {printed:?}"
    );
    assert!(printed.contains("\\u{1b}"), "{printed:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_the_same_shown_output_of_another_size_does_not_match() {
    // OQ3: the output as shown and its total size. The recording printed
    // 3,000 bytes, of which 1 KiB was shown; a replay that prints the same
    // shown bytes and stops there is a mismatch.
    let setup = Setup::new("code", true, "output_kb = 1", "");
    let (run_id, shown) = record(&setup, "print('z' * 3000)\n").await;
    let fake = worker(setup.path(), &[], &shown);
    let replayed = setup.replay(
        RESULT_KEY,
        &[("CALLGATE_WORKER", fake.as_str())],
        &[&run_id, "--json"],
    );
    assert_eq!(
        replayed.code,
        Some(1),
        "{}\n{}",
        replayed.stdout,
        replayed.stderr
    );
    assert_eq!(json_of(&replayed)["matched"], json!(false));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_call_the_record_lacks_exits_1_naming_it() {
    // The recording's first call is `svc.fetch`; the replay's is
    // `svc.ping`, with other arguments. The error names its sequence, tool
    // and arguments hash.
    let setup = Setup::new("code", true, "", "");
    let (run_id, _) = record(&setup, "print(svc.fetch(q='one'))\n").await;
    let before = setup.svc_requests();
    let arguments = json!({"n": 1});
    let fake = worker(
        setup.path(),
        &[
            json!({"type": "call", "seq": 1, "tool": "svc.ping", "arguments": arguments,
                 "position": {"line": 1, "column": 1}}),
        ],
        "",
    );
    let replayed = setup.replay(
        RESULT_KEY,
        &[("CALLGATE_WORKER", fake.as_str())],
        &[&run_id],
    );
    assert_eq!(
        replayed.code,
        Some(1),
        "{}\n{}",
        replayed.stdout,
        replayed.stderr
    );
    let printed = format!("{}{}", replayed.stdout, replayed.stderr);
    let hash = callgate_gate::args_hash(&arguments).to_string();
    for part in ["1", "svc.ping", hash.as_str()] {
        assert!(printed.contains(part), "{part}: {printed}");
    }
    // The call the record lacks reaches no server: replay starts none.
    assert_eq!(
        setup.svc_requests(),
        before,
        "a server was started or called"
    );
}

// --- criterion 4: runs that cannot be replayed --------------------------------------------------

/// `replay --json` of `run_id` with `key`: exit 1 and `error.code` `code`.
fn refused(setup: &Setup, key: &str, run_id: &str, code: &str) -> Value {
    let replayed = setup.replay(key, &[], &[run_id, "--json"]);
    assert_eq!(
        replayed.code,
        Some(1),
        "{code}: {}\n{}",
        replayed.stdout,
        replayed.stderr
    );
    let document = json_of(&replayed);
    assert_eq!(document["error"]["code"], code, "{document}");
    document
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_script_cut_at_1_mib_is_refused() {
    // Since #486 `execute_code` refuses a script past `MAX_SCRIPT_BYTES`
    // (64 KiB since #580, 1 MiB before) and journals its start cut there
    // (`script_truncated`); the refusal names the
    // run in its details.
    let setup = Setup::new("code", true, "", "");
    let code = format!("# {}\nprint('long')\n", "x".repeat(1_100_000));
    let (child, client) = setup.serve().await;
    let answer = call(&client, "execute_code", json!({"code": code})).await;
    stop(child, client).await;
    let structured = &answer["structuredContent"];
    assert_eq!(structured["code"], "limit_exceeded", "{answer}");
    let run_id = structured["details"]["run_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no run_id: {answer}"));
    refused(&setup, RESULT_KEY, run_id, "script_truncated");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_runs_show_and_replay_name_the_bytes_the_journal_kept_of_a_cut_script() {
    // The reviewer's finding 2 of 8114954764 on #580, taken in the
    // architect's 8114999768: a store can hold scripts cut at 1 MiB (before
    // #580) and at 64 KiB (since), so `callgate runs show` and `callgate
    // replay` name the stored script's own length, never a constant. A
    // 100,000-byte script is refused and its start stored cut at 65,536
    // bytes: both name 65,536 bytes kept of 100,000, and neither says 1 MiB.
    // In the same store, a start an earlier build cut at 1 MiB (1,048,576
    // bytes kept of 1,100,000) is named by its own length too.
    const KEPT: usize = callgate_proto::MAX_SCRIPT_BYTES;
    const WHOLE: usize = 100_000;
    const OLD_KEPT: usize = 1 << 20;
    const OLD_WHOLE: usize = 1_100_000;
    let setup = Setup::new("code", true, "", "");
    let head = "print('long')\n# ";
    let code = format!("{head}{}\n", "x".repeat(WHOLE - head.len() - 1));
    assert_eq!(code.len(), WHOLE);
    let (child, client) = setup.serve().await;
    let answer = call(&client, "execute_code", json!({"code": code})).await;
    stop(child, client).await;
    let structured = &answer["structuredContent"];
    assert_eq!(structured["code"], "limit_exceeded", "{answer}");
    let run_id = structured["details"]["run_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no run_id: {answer}"))
        .to_owned();
    let (old_id, _) = record(&setup, "print(svc.ping())\n").await;
    rewrite(setup.path(), &old_id, true, |rows| {
        assert_eq!(rows[0].0, "run_started");
        rows[0].1["script"] = json!("#".repeat(OLD_KEPT));
        rows[0].1["script_truncated"] = json!(true);
        rows[0].1["script_bytes"] = json!(OLD_WHOLE);
    })
    .await;
    for (id, kept, whole) in [
        (run_id.as_str(), KEPT, WHOLE),
        (old_id.as_str(), OLD_KEPT, OLD_WHOLE),
    ] {
        let shown = callgate_with_env(setup.path(), setup.path(), &[], &["runs", "show", id]);
        assert_eq!(shown.code, Some(0), "{}{}", shown.stdout, shown.stderr);
        let line = shown
            .stdout
            .lines()
            .find(|line| line.starts_with("script (sha256 "))
            .unwrap_or_else(|| panic!("runs show prints no script line:\n{}", shown.stdout));
        let document = refused(&setup, RESULT_KEY, id, "script_truncated");
        let refusal = document["error"]["message"].as_str().unwrap_or_default();
        for (what, text) in [("runs show", line), ("replay", refusal)] {
            for part in [format!("first {kept} bytes"), format!("{whole} bytes")] {
                assert!(text.contains(&part), "{what}: {part}: {text}");
            }
            assert!(!text.contains("MiB"), "{what} names a constant: {text}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_redacted_script_is_refused() {
    // The script holds `svc`'s credential, so the journal keeps it redacted:
    // the script to replay is not the one that ran.
    let setup = Setup::new("code", true, "", "");
    let (run_id, _) = record(&setup, &format!("t = {TOKEN:?}\nprint(len(t))\n")).await;
    refused(&setup, RESULT_KEY, &run_id, "script_redacted");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_run_with_no_recorded_results_is_refused() {
    // Item 4: `results_missing` names the first sequence with no result,
    // and its hint names `record_results`.
    let setup = Setup::new("code", false, "", "");
    let (run_id, _) = record(&setup, "print(svc.ping())\n").await;
    let document = refused(&setup, RESULT_KEY, &run_id, "results_missing");
    let said = document["error"].to_string();
    assert!(
        said.contains('1') && said.contains("record_results"),
        "{document}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_results_that_do_not_open_are_refused() {
    // Item 4: sealed under another key.
    let setup = Setup::new("code", true, "", "");
    let (run_id, _) = record(&setup, "print(svc.ping())\n").await;
    refused(&setup, OTHER_RESULT_KEY, &run_id, "results_unreadable");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_direct_or_passthrough_run_is_refused() {
    // OQ2: such a run has no script.
    for mode in ["code", "passthrough"] {
        let setup = Setup::new(mode, true, "", "");
        let (child, client) = setup.serve().await;
        let answer = if mode == "code" {
            call(
                &client,
                "call_tool",
                json!({"tool": "svc.ping", "arguments": {}}),
            )
            .await
        } else {
            call(&client, "svc__ping", json!({})).await
        };
        assert_ne!(answer["isError"], json!(true), "{mode}: {answer}");
        stop(child, client).await;
        let runs = callgate_with_env(setup.path(), setup.path(), &[], &["runs", "list", "--json"]);
        let listed: Value = serde_json::from_str(&runs.stdout).expect("runs list --json");
        let run_id = listed["runs"][0]["id"].as_str().expect("a run").to_owned();
        refused(&setup, RESULT_KEY, &run_id, "not_a_script_run");
    }
}

// --- criterion 6: cli.md ----------------------------------------------------------------------

// --- #629 (the architect's ruling 8139799145 on #651): replay takes a stop ---

/// A script that computes `count` steps and calls nothing, so its replay is
/// still in its worker when the test sends its signal, and still would be
/// when the row looks for the worker's end. How long a count takes depends
/// on the machine (10.4 s for 20,000,000 on a hosted runner, up to 53.7 s
/// here under load), so the row finds its own count ([`record_long_enough`];
/// the architect's ruling 8143167035 on #651).
#[cfg(unix)]
fn computes(count: u64) -> String {
    format!("x = 0\nfor i in range({count}):\n    x = (x + i) % 1000003\nprint(x)\n")
}

/// The count the row records first.
#[cfg(unix)]
const FIRST_COUNT: u64 = 20_000_000;

/// The most recordings the row makes to find its count.
#[cfg(unix)]
const RECORDINGS: usize = 3;

/// The row's whole window after its worker is seen: 500 ms before the
/// signal, 5 s for `replay`'s exit, then 2 s for the worker's end. The
/// recorded run of [`computes`] must last longer than this, with room, or
/// the row could not tell a killed worker from a script that ended by
/// itself (the architect's read of #651, 8140722724).
#[cfg(unix)]
const WINDOW: Duration = Duration::from_millis(7_500);

/// The `wall_ms` (and `cpu_ms`) the replay rows' run of [`computes`] has,
/// and how long its recording waits for the run's answer: one constant, so
/// the two cannot drift apart (the reviewer's 8141458851 on #651). The
/// slowest recording here lasted 53.7 s, close to [`LIMIT`].
#[cfg(unix)]
const COMPUTES_WALL_MS: u64 = 120_000;

/// Records a run of [`computes`] of `count` in `setup`'s `serve`, waiting for
/// it as long as its own `wall_ms`: its run id and the output shown. `tried`
/// is what the row recorded before, named if this one has no answer in time.
#[cfg(unix)]
async fn record_computes(setup: &Setup, count: u64, tried: &[(u64, Duration)]) -> (String, String) {
    let (child, client) = setup.serve().await;
    let Value::Object(arguments) = json!({"code": computes(count)}) else {
        unreachable!("an object")
    };
    let wait = Duration::from_millis(COMPUTES_WALL_MS);
    let answer = tokio::time::timeout(
        wait,
        client.call_tool(
            CallToolRequestParams::new("execute_code".to_owned()).with_arguments(arguments),
        ),
    )
    .await
    .unwrap_or_else(|_| {
        panic!(
            "the recording of COMPUTES at {count} had no answer within its wall_ms, {wait:?};\
             tried before: {tried:?}"
        )
    })
    .unwrap_or_else(|e| panic!("the recording of COMPUTES at {count}: {e}"));
    let answer = serde_json::to_value(answer).expect("json");
    stop(child, client).await;
    let structured = &answer["structuredContent"];
    let run_id = structured["run_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no run_id: {answer}"))
        .to_owned();
    let output = structured["output"].as_str().unwrap_or_default().to_owned();
    (run_id, output)
}

/// How long the run `run_id` lasted, as its own record says (`runs list
/// --json`'s `duration_ms`).
#[cfg(unix)]
fn recorded_duration(setup: &Setup, run_id: &str) -> Duration {
    let listed = callgate_with_env(setup.path(), setup.path(), &[], &["runs", "list", "--json"]);
    assert_eq!(listed.code, Some(0), "{}", listed.stderr);
    let document: Value = serde_json::from_str(&listed.stdout).expect("runs list --json");
    let runs = document
        .as_array()
        .or_else(|| document["runs"].as_array())
        .unwrap_or_else(|| panic!("no runs in {document}"));
    let run = runs
        .iter()
        .find(|run| run["id"] == run_id)
        .unwrap_or_else(|| panic!("no run {run_id} in {document}"));
    let ms = run["duration_ms"]
        .as_u64()
        .unwrap_or_else(|| panic!("no duration_ms in {run}"));
    Duration::from_millis(ms)
}

/// The `callgate-worker` processes whose parent is `parent` (`ps`).
#[cfg(unix)]
fn workers_of(parent: u32) -> Vec<u32> {
    let out = std::process::Command::new("ps")
        .args(["-A", "-o", "pid=,ppid=,args="])
        .output()
        .expect("ps");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let pid: u32 = fields.next()?.parse().ok()?;
            let ppid: u32 = fields.next()?.parse().ok()?;
            let program = fields.next()?.rsplit('/').next()?;
            (ppid == parent && program == "callgate-worker").then_some(pid)
        })
        .collect()
}

/// Whether process `pid` is still there (`kill -0`).
#[cfg(unix)]
fn exists(pid: u32) -> bool {
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Records [`computes`] until a run lasts twice [`WINDOW`], at most
/// [`RECORDINGS`] times: first at [`FIRST_COUNT`], then at a count scaled by
/// what was missing, never less than double. The last run's id and output,
/// and every count tried with how long its run lasted. The caller still
/// requires 1.5 times `WINDOW` of that run: fail loud, never pass.
#[cfg(unix)]
async fn record_long_enough(setup: &Setup) -> (String, String, Vec<(u64, Duration)>) {
    let mut count = FIRST_COUNT;
    let mut tried: Vec<(u64, Duration)> = Vec::new();
    loop {
        let (run_id, output) = record_computes(setup, count, &tried).await;
        let lasted = recorded_duration(setup, &run_id);
        eprintln!("#629: the recorded run of COMPUTES at {count} lasted {lasted:?}");
        tried.push((count, lasted));
        if lasted >= WINDOW * 2 || tried.len() == RECORDINGS {
            return (run_id, output, tried);
        }
        let missing = (WINDOW * 2).as_secs_f64() / lasted.as_secs_f64().max(0.001);
        // Rounded up, so the scaled count is never under what was missing.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let scaled = (count as f64 * missing).ceil() as u64;
        count = scaled.max(count * 2);
    }
}

/// Replays a run of [`computes`] and sends `signal` (`INT`, `TERM`) to
/// `replay`'s pid alone, not its group, once its worker runs: `replay`
/// exits with `status` within 5 s, says it was stopped, and no worker it
/// started is there 2 s after it exited, while the recorded script would
/// still compute ([`WINDOW`]). Sent to the pid alone, the row does not
/// depend on which process group the worker is in.
#[cfg(unix)]
async fn replay_stopped_by(signal: &str, status: i32, name: &str) {
    let setup = Setup::new(
        "code",
        true,
        &format!("wall_ms = {COMPUTES_WALL_MS}\ncpu_ms = {COMPUTES_WALL_MS}"),
        "",
    );
    let (run_id, output, tried) = record_long_enough(&setup).await;
    assert!(!output.is_empty(), "the recorded run printed nothing");
    // The row can tell only while the script would still compute: it fails
    // loud, never passes, when no count tried was long enough here.
    let (_, lasted) = *tried.last().expect("one recording at least");
    assert!(
        lasted >= WINDOW * 3 / 2,
        "no recorded run of COMPUTES lasted 1.5 times the row's {WINDOW:?}; counts tried and how \
         long each lasted: {tried:?}"
    );
    let home = setup.path();
    let mut replay = std::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["replay", &run_id])
        .current_dir(home)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("NO_COLOR", "1")
        .env("HOME", home)
        .env("TMPDIR", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("CALLGATE_SECRET_CALLGATE_RESULT_KEY", RESULT_KEY)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start callgate replay");
    let pid = replay.id();
    let began = std::time::Instant::now();
    let mut workers = Vec::new();
    while workers.is_empty() && began.elapsed() < LIMIT {
        workers = workers_of(pid);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !workers.is_empty(),
        "replay ({pid}) started no worker within {LIMIT:?}"
    );
    // The worker is up and computing the replayed script.
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        replay.try_wait().expect("try_wait").is_none(),
        "the replay ended before the signal: make COMPUTES longer"
    );
    let sent = std::process::Command::new("kill")
        .args([&format!("-{signal}"), &pid.to_string()])
        .status()
        .expect("kill");
    assert!(sent.success(), "kill -{signal} {pid}");
    let signalled = std::time::Instant::now();
    let ended = loop {
        if let Some(ended) = replay.try_wait().expect("try_wait") {
            break Some(ended);
        }
        if signalled.elapsed() > Duration::from_secs(5) {
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let Some(ended) = ended else {
        let _ = replay.kill();
        let _ = replay.wait();
        for worker in &workers {
            let _ = std::process::Command::new("kill")
                .args(["-KILL", &worker.to_string()])
                .status();
        }
        panic!("replay did not exit within 5 s of SIG{signal}");
    };
    let mut stderr = String::new();
    if let Some(mut pipe) = replay.stderr.take() {
        use std::io::Read as _;
        let _ = pipe.read_to_string(&mut stderr);
    }
    // The kill is sent before `replay` exits, so 2 s is room enough; the
    // script would compute well past it (`WINDOW`).
    let exited = std::time::Instant::now();
    let mut left: Vec<u32> = workers.clone();
    while !left.is_empty() && exited.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(20));
        left.retain(|w| exists(*w));
    }
    for worker in &left {
        let _ = std::process::Command::new("kill")
            .args(["-KILL", &worker.to_string()])
            .status();
    }
    assert_eq!(
        ended.code(),
        Some(status),
        "SIG{signal}: {ended:?}\n{stderr}"
    );
    assert!(
        stderr.contains(&format!("stopped by {name}")),
        "SIG{signal}: replay did not say it was stopped:\n{stderr}"
    );
    assert!(
        left.is_empty(),
        "SIG{signal}: still there 2 s after replay exited: {left:?} (of {workers:?})"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_001_629_replay_stopped_by_ctrl_c_ends_its_worker_and_exits_130() {
    replay_stopped_by("INT", 130, "Ctrl-C").await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_001_629_replay_stopped_by_sigterm_ends_its_worker_and_exits_143() {
    replay_stopped_by("TERM", 143, "SIGTERM").await;
}

#[test]
fn jrn_005_cli_md_documents_replay() {
    let cli = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/cli.md"),
    )
    .expect("cli.md");
    for needle in [
        "callgate replay",
        "script_truncated",
        "script_redacted",
        "results_missing",
        "results_unreadable",
        "not_a_script_run",
    ] {
        assert!(cli.contains(needle), "cli.md does not say {needle:?}");
    }
}

// --- criterion 7: a regression test from a recorded run --------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_the_test_kit_reads_a_recorded_run_back() {
    // Item 5 and criterion 7: the Phase 1 end-to-end flow on the test kit's
    // `repo` server (list the issues, read one, read a file), recorded with
    // `record_results = true`, read back as a regression test: its script,
    // its stubs and one result per call; and `replay` gives the same run
    // again (F6 of the architect's review of #277).
    let dir = tempfile::tempdir().expect("dir");
    let setup = Setup {
        dir,
        svc: StdioMock::new(&Scenario::builtin("repo")),
    };
    setup.write_config("code", true, "", "", true);
    // The script is the corpus's (criterion 5 of EXE-005), so a false
    // `type_error` fails this flow and the corpus test.
    let code = crate::corpus::recorded_run("svc");
    let code = code.as_str();
    let (run_id, output) = record(&setup, code).await;
    assert_eq!(output, "2 Docs typo\nDATABASE_HOST=db.example.com\n");
    let recorded = callgate_testkit::replay::Recorded::from_store(
        &setup.path().join("journal.db"),
        &run_id,
        RESULT_KEY,
    )
    .await
    .expect("the recorded run");
    assert_eq!(recorded.script, code);
    assert_eq!(recorded.results.len(), 3, "{:?}", recorded.results);
    for tool in ["list_issues", "get_issue", "read_file"] {
        assert!(recorded.stubs.contains(tool), "{tool}: {}", recorded.stubs);
    }
    assert_eq!(recorded.output, output);
    let before = setup.svc_requests();
    let replayed = setup.replay(RESULT_KEY, &[], &[&run_id, "--json"]);
    assert_eq!(replayed.code, Some(0), "{}", replayed.stderr);
    let document = json_of(&replayed);
    assert_eq!(document["matched"], json!(true), "{document}");
    assert_eq!(document["output"], json!(output), "{document}");
    assert_eq!(setup.svc_requests(), before, "the replay sent a call");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_call_whose_arguments_were_recorded_redacted_is_named_unmatchable() {
    // L1 of the tester's review of #277: a script that builds `svc`'s loaded
    // secret at run time has no whole secret in its text, so the script is
    // not `script_redacted`, but its call's arguments are recorded redacted,
    // bound by their MAC under the journal MAC key, which replay never
    // loads. Replay exits 1 and says the record's arguments are redacted;
    // it does not say the record lacks the call.
    let setup = Setup::new("code", true, "", "");
    let script = "t = 'svc-token-' + 'jrn-005-8c41d2'\nprint(svc.ping(x=t))\n";
    let (run_id, output) = record(&setup, script).await;
    assert!(output.contains("pong"), "{output}");
    let replayed = setup.replay(RESULT_KEY, &[], &[&run_id]);
    assert_eq!(
        replayed.code,
        Some(1),
        "{}\n{}",
        replayed.stdout,
        replayed.stderr
    );
    assert!(
        replayed.stdout.contains("redacted"),
        "the message does not say the arguments are redacted: {}",
        replayed.stdout
    );
    assert!(
        !replayed.stdout.contains("does not hold"),
        "the message blames the record: {}",
        replayed.stdout
    );
    let json = setup.replay(RESULT_KEY, &[], &[&run_id, "--json"]);
    let document = json_of(&json);
    assert_eq!(document["matched"], json!(false), "{document}");
    assert_eq!(
        document["divergence"]["redacted"],
        json!(true),
        "{document}"
    );
    assert_eq!(document["divergence"]["sequence"], json!(1), "{document}");
    // F2: an unkeyed hash of arguments the journal bound only by MAC would
    // be a guessing oracle, so it is left out.
    assert!(
        document["divergence"].get("args_hash").is_none(),
        "{document}"
    );
}

// --- the architect's review of #277 at 2f55cb6 (F1 to F7), from its probes ---------------------

/// One stored entry of a run: its kind, data, and the chain fields.
type Row = (String, Value, Option<String>, String);

/// Changes run `run_id`'s journal entries as whoever can write the store
/// can: `edit` gets them in order as (kind, data). With `rechain`, every
/// hash is then recomputed, so `verify_chain` passes (threat-model B5: the
/// chain is not keyed); without, the stored hashes stay.
async fn rewrite(dir: &Path, run_id: &str, rechain: bool, edit: impl FnOnce(&mut Vec<Row>)) {
    use sha2::Digest as _;
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(dir.join("journal.db")))
        .await
        .expect("open the store");
    let stored: Vec<(String, String, Option<String>, String)> = sqlx::query_as(
        "SELECT kind, data, prev_hash, hash FROM journal_entries WHERE run_id = ?1 ORDER BY idx",
    )
    .bind(run_id)
    .fetch_all(&pool)
    .await
    .expect("the run's entries");
    let mut rows: Vec<Row> = stored
        .into_iter()
        .map(|(kind, data, prev, hash)| {
            (kind, serde_json::from_str(&data).expect("data"), prev, hash)
        })
        .collect();
    edit(&mut rows);
    for drop in [
        "DROP TRIGGER IF EXISTS journal_entries_no_update",
        "DROP TRIGGER IF EXISTS journal_entries_no_delete",
    ] {
        sqlx::query(drop)
            .execute(&pool)
            .await
            .expect("drop the trigger");
    }
    sqlx::query("DELETE FROM journal_entries WHERE run_id = ?1")
        .bind(run_id)
        .execute(&pool)
        .await
        .expect("delete");
    let mut previous: Option<String> = None;
    for (index, (kind, data, prev, hash)) in rows.into_iter().enumerate() {
        let (prev, hash) = if rechain {
            let covered = json!({"run_id": run_id, "index": index, "kind": kind,
                                 "data": data, "prev_hash": previous});
            let digest = sha2::Sha256::digest(callgate_gate::canonical_json(&covered).as_bytes());
            let hash: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
            (previous.clone(), hash)
        } else {
            (prev, hash)
        };
        sqlx::query(
            "INSERT INTO journal_entries (run_id, idx, kind, data, prev_hash, hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(run_id)
        .bind(i64::try_from(index).expect("index"))
        .bind(&kind)
        .bind(callgate_gate::canonical_json(&data))
        .bind(&prev)
        .bind(&hash)
        .execute(&pool)
        .await
        .expect("insert");
        previous = Some(hash);
    }
    pool.close().await;
}

/// `replay --json <run_id>`: its exit code and its one document.
fn replay_json(setup: &Setup, env: &[(&str, &str)], run_id: &str) -> (Option<i32>, Value, String) {
    let run = setup.replay(RESULT_KEY, env, &[run_id, "--json"]);
    let document = serde_json::from_str(&run.stdout).unwrap_or(Value::Null);
    (
        run.code,
        document,
        format!("{}\n{}", run.stdout, run.stderr),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_an_edited_journal_is_refused_before_anything_runs() {
    // The integrity check: an entry edited in place (its hash left as it
    // was) is refused with `results_unreadable`, and no worker is started.
    let setup = Setup::new("code", true, "", "");
    let (run_id, _) = record(&setup, "print(svc.ping())\n").await;
    rewrite(setup.path(), &run_id, false, |rows| {
        rows[0].1["script"] = json!("print('not what ran')\n");
    })
    .await;
    let marker = setup.path().join("worker-started");
    let wrapper = setup.path().join("worker.sh");
    std::fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\n: > {:?}\nexit 1\n",
            marker.display().to_string()
        ),
    )
    .expect("wrapper");
    std::fs::set_permissions(
        &wrapper,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755),
    )
    .expect("chmod");
    let worker = wrapper.display().to_string();
    let (code, document, said) =
        replay_json(&setup, &[("CALLGATE_WORKER", worker.as_str())], &run_id);
    assert_eq!(code, Some(1), "{said}");
    assert_eq!(document["error"]["code"], "results_unreadable", "{said}");
    assert!(
        !marker.exists(),
        "a worker was started for a journal that does not verify"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_run_whose_stored_text_was_changed_is_not_replayed() {
    // #425: a repeated key put before the real one parses to the same
    // value, so every hash still holds, and a reader that takes the first
    // reads another tool. `replay` refuses the run as one whose journal does
    // not verify, says that the text is not callgate's, and shows none of it.
    let setup = Setup::new("code", true, "", "");
    let (run_id, _) = record(&setup, "print(svc.ping())\n").await;
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    sqlx::query("DROP TRIGGER IF EXISTS journal_entries_no_update")
        .execute(&pool)
        .await
        .expect("drop the trigger");
    let changed = sqlx::query(
        "UPDATE journal_entries SET data = '{\"tool\":\"svc.forged\",' || substr(data, 2) \
         WHERE run_id = ?1 AND kind = 'call'",
    )
    .bind(&run_id)
    .execute(&pool)
    .await
    .expect("change the text")
    .rows_affected();
    pool.close().await;
    assert_eq!(changed, 1, "the run has no call");
    let (code, document, said) = replay_json(&setup, &[], &run_id);
    assert_eq!(code, Some(1), "{said}");
    assert_eq!(document["error"]["code"], "results_unreadable", "{said}");
    let message = document["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("not the text callgate writes"), "{said}");
    assert!(!said.contains("forged"), "{said}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_stubs_that_are_not_the_starts_are_refused() {
    // `stubs_hash` binds the sealed stubs row to the run's start.
    let setup = Setup::new("code", true, "", "");
    let (run_id, _) = record(&setup, "print(svc.ping())\n").await;
    rewrite(setup.path(), &run_id, true, |rows| {
        rows[0].1["stubs_hash"] = json!("0".repeat(64));
    })
    .await;
    let (code, document, said) = replay_json(&setup, &[], &run_id);
    assert_eq!(code, Some(1), "{said}");
    assert_eq!(document["error"]["code"], "results_unreadable", "{said}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_run_recorded_before_the_replay_fields_is_refused() {
    // An older-format journal: `run_started` as `main` wrote it before
    // this change (no seed, clock, stubs hash or limits beside `wall_ms`).
    let setup = Setup::new("code", true, "", "");
    let (run_id, _) = record(&setup, "print(svc.ping())\n").await;
    rewrite(setup.path(), &run_id, true, |rows| {
        let data = rows[0].1.as_object_mut().expect("object");
        for field in [
            "seed",
            "clock_ms",
            "stubs_hash",
            "cpu_ms",
            "memory_mb",
            "output_kb",
            "recursion",
            "calls_per_run",
        ] {
            data.remove(field);
        }
    })
    .await;
    let (code, document, said) = replay_json(&setup, &[], &run_id);
    assert_eq!(code, Some(1), "{said}");
    assert_eq!(document["error"]["code"], "results_missing", "{said}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_recorded_limits_past_the_configs_bounds_are_refused() {
    // The journal is an input (threat-model B5: whoever can write the store
    // can rewrite and re-chain a run). config.md bounds `[execute.limits]`:
    // wall_ms and cpu_ms at 600,000, memory_mb at 4,096, output_kb at
    // 1,024, recursion at 10,000. A replay must not run a script under
    // limits no config could set.
    let setup = Setup::new("code", true, "", "");
    let (run_id, _) = record(&setup, "print('x')\n").await;
    rewrite(setup.path(), &run_id, true, |rows| {
        let data = &mut rows[0].1;
        data["wall_ms"] = json!(u64::MAX);
        data["cpu_ms"] = json!(u64::MAX);
        data["memory_mb"] = json!(u64::MAX);
        data["output_kb"] = json!(u64::MAX);
        data["recursion"] = json!(u32::MAX);
        data["calls_per_run"] = json!(u32::MAX);
    })
    .await;
    let (code, document, said) = replay_json(&setup, &[], &run_id);
    // F3 of the architect's review of #277: refused before a worker
    // starts, as `results_unreadable`, naming the field.
    assert_eq!(code, Some(1), "ran with unbounded limits: {said}");
    assert_eq!(document["error"]["code"], "results_unreadable", "{said}");
    let message = document["error"]["message"].as_str().unwrap_or_default();
    assert!(
        [
            "wall_ms",
            "cpu_ms",
            "memory_mb",
            "output_kb",
            "recursion",
            "calls_per_run"
        ]
        .iter()
        .any(|field| message.contains(field)),
        "the refusal names no field: {said}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_replay_refuses_a_start_whose_script_is_past_the_byte_bound() {
    // #486 (ruling 8045829884): `execute_code` takes at most
    // `MAX_SCRIPT_BYTES` (64 KiB since #580, 1 MiB before), and `callgate
    // replay` refuses a start that records a longer script, with the same
    // constant. A store an earlier build wrote holds one whose chain holds
    // (up to 1 MiB, kept whole), and so does a rewritten, re-chained store
    // (threat-model B5). Replay cannot tell the two apart, so its refusal
    // (the architect's 8114999768 on #580, the reviewer's finding 1 of
    // 8114954764) says only what it sees: a script of N bytes, longer than
    // the bytes this build runs. It never says the journal was changed, for
    // any N; the chain's own check is what says that. It is refused before
    // a worker starts.
    const MAX: usize = callgate_proto::MAX_SCRIPT_BYTES;
    let setup = Setup::new("code", true, "", "");
    let (run_id, _) = record(&setup, "print(svc.ping())\n").await;
    let marker = setup.path().join("worker-started");
    let wrapper = setup.path().join("worker.sh");
    std::fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\n: > {:?}\nexit 1\n",
            marker.display().to_string()
        ),
    )
    .expect("wrapper");
    std::fs::set_permissions(
        &wrapper,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755),
    )
    .expect("chmod");
    let worker = wrapper.display().to_string();
    // One byte past the bound, and one byte past what a build before #580
    // kept whole.
    for bytes in [MAX + 1, (1 << 20) + 1] {
        let head = "print(svc.ping())\n# ";
        let script = format!("{head}{}\n", "x".repeat(bytes - head.len() - 1));
        assert_eq!(script.len(), bytes);
        rewrite(setup.path(), &run_id, true, |rows| {
            assert_eq!(rows[0].0, "run_started");
            rows[0].1["script"] = json!(script);
        })
        .await;
        let (code, document, said) =
            replay_json(&setup, &[("CALLGATE_WORKER", worker.as_str())], &run_id);
        assert_eq!(code, Some(1), "{bytes}: {said}");
        assert_eq!(
            document["error"]["code"], "results_unreadable",
            "{bytes}: {said}"
        );
        let message = document["error"]["message"].as_str().unwrap_or_default();
        for part in [
            format!("a script of {bytes} bytes"),
            format!("longer than the {MAX} bytes this build runs"),
        ] {
            assert!(message.contains(&part), "{bytes}: {part}: {said}");
        }
        assert!(
            !said.contains("changed"),
            "{bytes}: the refusal says the journal was changed: {said}"
        );
        assert!(
            !marker.exists(),
            "{bytes}: a worker was started for a script past the byte bound"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_output_the_journal_keeps_redacted_is_not_printed_by_replay() {
    // The live run redacts loaded secrets from the output it shows and
    // journals (CRD-003). The replay loads no secret, so what the script
    // prints is shown whole: a value the script put together at run time,
    // which the journal's script and output do not hold in one piece.
    let setup = Setup::new("code", true, "", "");
    let code = "t = 'svc-token-' + 'jrn-005-' + '8c41d2'\nprint('token:', t)\n";
    let (run_id, output) = record(&setup, code).await;
    assert!(!output.contains(TOKEN), "the live output: {output}");
    // The store's main file and its WAL: a write still in the WAL is not in
    // the main file until a checkpoint (#531, 8117052734).
    for name in ["journal.db", "journal.db-wal"] {
        // The store must be there; its WAL may not be (#531, 8117492437).
        let read = std::fs::read(setup.path().join(name));
        let bytes = if name == "journal.db" {
            read.expect("the store")
        } else {
            read.unwrap_or_default()
        };
        assert!(
            !bytes.windows(TOKEN.len()).any(|w| w == TOKEN.as_bytes()),
            "the journal holds the token, in {name}"
        );
    }
    for args in [vec![run_id.as_str()], vec![run_id.as_str(), "--json"]] {
        let replayed = setup.replay(RESULT_KEY, &[], &args);
        let printed = format!("{}{}", replayed.stdout, replayed.stderr);
        assert!(
            !printed.contains(TOKEN),
            "replay {args:?} (exit {:?}) printed the secret the journal keeps redacted:\n{printed}",
            replayed.code
        );
    }
    // F2: `run_finished` says the output was redacted, and replay refuses
    // the run with `output_redacted` before a worker starts.
    refused(&setup, RESULT_KEY, &run_id, "output_redacted");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_secret_decoded_from_a_result_is_not_printed_by_replay() {
    // The same from a tool's answer: `svc.secret` returns the token
    // reversed, which redaction does not know, and the script turns it
    // round and prints it. Live, the output is redacted; the journal and
    // the store never hold the token; `replay` prints it.
    let reversed: String = TOKEN.chars().rev().collect();
    let tool = json!({"name": "secret", "description": "The secret tool.",
                      "inputSchema": {"type": "object"}});
    let scenario = Scenario::from_json(
        &json!({"name": "svc", "tools": [tool], "responses": {"secret": {"text": reversed}}})
            .to_string(),
    )
    .expect("a valid scenario");
    let setup = Setup {
        dir: tempfile::tempdir().expect("dir"),
        svc: StdioMock::new(&scenario),
    };
    setup.write_config("code", true, "", "", true);
    let (run_id, output) = record(&setup, "r = svc.secret()\nprint('got', r[::-1])\n").await;
    assert!(output.contains("got"), "{output}");
    assert!(!output.contains(TOKEN), "the live output: {output}");
    let replayed = setup.replay(RESULT_KEY, &[], &[&run_id]);
    let printed = format!("{}{}", replayed.stdout, replayed.stderr);
    assert!(
        !printed.contains(TOKEN),
        "replay (exit {:?}) printed the secret:\n{printed}",
        replayed.code
    );
    refused(&setup, RESULT_KEY, &run_id, "output_redacted");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_run_with_no_end_is_refused_not_diffed() {
    // A run still in flight, or one `serve` died in, has no `run_finished`:
    // there is no recorded output to compare with. (Cutting a run's tail
    // leaves a chain that verifies, so this is also the truncated journal.)
    let setup = Setup::new("code", true, "", "");
    let (run_id, _) = record(&setup, "print(svc.ping())\n").await;
    rewrite(setup.path(), &run_id, false, |rows| {
        let end = rows.pop().expect("an entry");
        assert_eq!(end.0, "run_finished");
    })
    .await;
    let (code, document, said) = replay_json(&setup, &[], &run_id);
    // F4: refused before a worker starts, naming the run's state.
    assert_eq!(code, Some(1), "{said}");
    assert_eq!(
        document["error"]["code"], "run_not_finished",
        "a run with no end was replayed and diffed against nothing: {said}"
    );
    let message = document["error"]["message"].as_str().unwrap_or_default();
    assert!(
        ["running", "waiting", "interrupted", "abandoned"]
            .iter()
            .any(|state| message.contains(state)),
        "the refusal names no state: {said}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_run_that_kept_no_output_is_refused() {
    // F4: a `run_finished` that kept no output (a host stop, an internal
    // failure) has nothing to compare with: `output_missing`, before a
    // worker starts.
    let setup = Setup::new("code", true, "", "");
    let (run_id, _) = record(&setup, "print(svc.ping())\n").await;
    rewrite(setup.path(), &run_id, true, |rows| {
        let end = rows.last_mut().expect("an entry");
        assert_eq!(end.0, "run_finished");
        if let Some(fields) = end.1.as_object_mut() {
            fields.remove("output");
        }
    })
    .await;
    refused(&setup, RESULT_KEY, &run_id, "output_missing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_the_same_tool_with_other_arguments_is_a_divergence() {
    let setup = Setup::new("code", true, "", "");
    let (run_id, output) = record(&setup, "print(svc.fetch(q='one'))\n").await;
    let arguments = json!({"q": "two"});
    let fake = worker(
        setup.path(),
        &[
            json!({"type": "call", "seq": 1, "tool": "svc.fetch", "arguments": arguments,
                 "position": {"line": 1, "column": 1}}),
        ],
        &output,
    );
    let (code, document, said) =
        replay_json(&setup, &[("CALLGATE_WORKER", fake.as_str())], &run_id);
    assert_eq!(code, Some(1), "{said}");
    assert_eq!(document["matched"], json!(false), "{said}");
    assert_eq!(document["divergence"]["sequence"], 1, "{said}");
    assert_eq!(
        document["divergence"]["args_hash"],
        callgate_gate::args_hash(&arguments).to_string(),
        "{said}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_call_past_the_recorded_ones_is_a_divergence() {
    let setup = Setup::new("code", true, "", "");
    let (run_id, output) = record(&setup, "print(svc.fetch(q='one'))\n").await;
    let call = |seq: u64| {
        json!({"type": "call", "seq": seq, "tool": "svc.fetch", "arguments": {"q": "one"},
               "position": {"line": 1, "column": 1}})
    };
    let fake = worker(setup.path(), &[call(1), call(2)], &output);
    let (code, document, said) =
        replay_json(&setup, &[("CALLGATE_WORKER", fake.as_str())], &run_id);
    assert_eq!(code, Some(1), "{said}");
    assert_eq!(document["divergence"]["sequence"], 2, "{said}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_divergence_after_served_calls_of_a_batch_is_reported_at_once() {
    // N4 of the re-check of #291 at `7030a333`: a batch whose first call
    // the record serves and whose second diverges. What was gathered
    // before the divergence is delivered first, so the worker is not left
    // waiting for its lower-`seq` result until its wall time (60 s here):
    // the divergence is reported within seconds, at call 2.
    let setup = Setup::new("code", true, "wall_ms = 60000", "");
    let (run_id, output) = record(
        &setup,
        "import asyncio\nprint(await asyncio.gather(svc.fetch(q='one'), svc.fetch(q='two')))\n",
    )
    .await;
    let call = |seq: u64, q: &str| {
        json!({"seq": seq, "tool": "svc.fetch", "arguments": {"q": q},
               "position": {"line": 2, "column": 1}})
    };
    let fake = worker(
        setup.path(),
        &[json!({"type": "calls", "calls": [call(1, "one"), call(2, "three")]})],
        &output,
    );
    let begun = std::time::Instant::now();
    let (code, document, said) =
        replay_json(&setup, &[("CALLGATE_WORKER", fake.as_str())], &run_id);
    let took = begun.elapsed();
    assert_eq!(code, Some(1), "{said}");
    assert_eq!(document["divergence"]["sequence"], 2, "{said}");
    assert!(
        took < std::time::Duration::from_secs(20),
        "the divergence took {took:?}: {said}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_recorded_calls_in_another_order_are_a_divergence() {
    let setup = Setup::new("code", true, "", "");
    let (run_id, output) = record(
        &setup,
        "a = svc.fetch(q='one')\nb = svc.ping()\nprint(a, b)\n",
    )
    .await;
    let fake = worker(
        setup.path(),
        &[
            json!({"type": "call", "seq": 1, "tool": "svc.ping", "arguments": {},
                 "position": {"line": 1, "column": 1}}),
        ],
        &output,
    );
    let (code, document, said) =
        replay_json(&setup, &[("CALLGATE_WORKER", fake.as_str())], &run_id);
    assert_eq!(code, Some(1), "{said}");
    assert_eq!(document["divergence"]["tool"], "svc.ping", "{said}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_replay_that_skips_a_recorded_call_does_not_match() {
    // F1 (c): the recording made one call; the replay makes none and
    // prints the same output. A match needs every recorded call consumed
    // (`Replayed::matched` says "every call was the recorded one").
    let setup = Setup::new("code", true, "", "");
    let (run_id, output) = record(&setup, "print(svc.fetch(q='one'))\n").await;
    let fake = worker(setup.path(), &[], &output);
    let (code, document, said) =
        replay_json(&setup, &[("CALLGATE_WORKER", fake.as_str())], &run_id);
    assert_eq!(document["matched"], json!(false), "{said}");
    assert_eq!(code, Some(1), "{said}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_recorded_read_output_is_served_from_the_record() {
    // Criterion 1 for `callgate.read_output`: run B read run A's kept
    // output; the replay of B is served that read from the record, in
    // another process, long after the session's output store is gone.
    let setup = Setup::new("code", true, "output_kb = 1", "");
    let (child, client) = setup.serve().await;
    let first = call(
        &client,
        "execute_code",
        json!({"code": "print('z' * 3000)\n"}),
    )
    .await;
    let handle = first["structuredContent"]["truncated"]["handle"]
        .as_str()
        .unwrap_or_else(|| panic!("no handle: {first}"))
        .to_owned();
    let code = format!(
        "more = callgate.read_output({handle:?}, offset=1024, limit=100)\nprint(len(more), more[:5])\n"
    );
    let second = call(&client, "execute_code", json!({"code": code})).await;
    stop(child, client).await;
    let run_id = second["structuredContent"]["run_id"]
        .as_str()
        .expect("run id")
        .to_owned();
    let before = setup.svc_requests();
    let (code, document, said) = replay_json(&setup, &[], &run_id);
    assert_eq!(code, Some(0), "{said}");
    assert_eq!(
        document["output"], second["structuredContent"]["output"],
        "{said}"
    );
    assert_eq!(setup.svc_requests(), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_failed_script_replays_to_the_same_partial_output() {
    let setup = Setup::new("code", true, "", "");
    let (child, client) = setup.serve().await;
    let code = "print(svc.ping())\nraise ValueError('no')\n";
    let answer = call(&client, "execute_code", json!({"code": code})).await;
    stop(child, client).await;
    assert_eq!(answer["isError"], json!(true), "{answer}");
    let runs = callgate_with_env(setup.path(), setup.path(), &[], &["runs", "list", "--json"]);
    let listed: Value = serde_json::from_str(&runs.stdout).expect("runs list --json");
    let run_id = listed["runs"][0]["id"].as_str().expect("a run").to_owned();
    let (code, document, said) = replay_json(&setup, &[], &run_id);
    assert_eq!(code, Some(0), "{said}");
    assert_eq!(document["output"], "pong\n", "{said}");
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_replay_keeps_no_env_secret_in_its_exec_time_environment() {
    // reexec.rs: a command that starts a worker keeps no `CALLGATE_SECRET_*`
    // in its exec-time environment, where an escaped script could read it
    // (threat-model B1/B2; #111, #312). `serve`, `doctor` and `tools`
    // re-exec without them. The worker here is a wrapper that counts those
    // variables in its parent's `/proc/<pid>/environ`, then runs the real
    // worker.
    let setup = Setup::new("code", true, "", "");
    let (run_id, _) = record(&setup, "print('x')\n").await;
    let real = Path::new(env!("CARGO_BIN_EXE_callgate")).with_file_name("callgate-worker");
    let count = setup.path().join("parent-secrets");
    let wrapper = setup.path().join("worker.sh");
    std::fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\n/usr/bin/tr '\\0' '\\n' < /proc/$PPID/environ | /usr/bin/grep -c '^CALLGATE_SECRET_' > {:?}\nexec {:?} \"$@\"\n",
            count.display().to_string(),
            real.display().to_string(),
        ),
    )
    .expect("wrapper");
    std::fs::set_permissions(
        &wrapper,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755),
    )
    .expect("chmod");
    let worker = wrapper.display().to_string();
    let replayed = setup.replay(
        RESULT_KEY,
        &[
            ("CALLGATE_WORKER", worker.as_str()),
            ("CALLGATE_SECRET_SVC_TOKEN", TOKEN),
        ],
        &[&run_id],
    );
    assert_eq!(
        replayed.code,
        Some(0),
        "{}\n{}",
        replayed.stdout,
        replayed.stderr
    );
    let counted = std::fs::read_to_string(&count).expect("the wrapper ran");
    assert_eq!(
        counted.trim(),
        "0",
        "`callgate replay` ran a script's worker with CALLGATE_SECRET_* in its own exec-time environment"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_direct_run_keeps_no_row_at_all_in_results() {
    // The `test-change` at 769da63 makes idempotency.rs's `result_rows`
    // count `sequence > 0`; its "direct calls record no results" needs
    // every row counted, the stubs row included.
    let setup = Setup::new("code", true, "", "");
    let (child, client) = setup.serve().await;
    call(
        &client,
        "call_tool",
        json!({"tool": "svc.ping", "arguments": {}}),
    )
    .await;
    stop(child, client).await;
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(setup.path().join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open");
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM results")
        .fetch_one(&pool)
        .await
        .expect("count");
    pool.close().await;
    assert_eq!(rows, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_replay_that_fails_where_the_recording_finished_does_not_match() {
    // F1 (b): the recording ended `done`; the replay raises after printing
    // the same bytes. A match needs the same end, not only the same
    // output.
    let setup = Setup::new("code", true, "", "");
    let (run_id, output) = record(&setup, "print('a')\n").await;
    let failed = json!({"type": "failed", "kind": "runtime", "message": "boom", "line": 2,
                        "partial_output": output, "limit": null});
    let fake = callgate_testkit::fake_worker::install_scripted(setup.path(), &[failed])
        .display()
        .to_string();
    let (code, document, said) =
        replay_json(&setup, &[("CALLGATE_WORKER", fake.as_str())], &run_id);
    // F1: the same output with another end is a divergence, not a match.
    assert_eq!(document["matched"], json!(false), "{said}");
    assert!(
        document["error"].is_null(),
        "a comparison, not a refusal: {said}"
    );
    assert_eq!(code, Some(1), "{said}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_worker_that_dies_does_not_match_a_recording_that_printed_nothing() {
    // The recording printed nothing. The replay's worker dies mid-run
    // (exit 3): that is no replay at all, and must not read as a match.
    let setup = Setup::new("code", true, "", "");
    let (run_id, output) = record(&setup, "x = 1\n").await;
    assert_eq!(output, "");
    let fake = callgate_testkit::fake_worker::install_scripted(setup.path(), &[json!({"exit": 3})])
        .display()
        .to_string();
    let (code, document, said) =
        replay_json(&setup, &[("CALLGATE_WORKER", fake.as_str())], &run_id);
    // F1: a worker that dies is a refusal (`io_error`), not a comparison.
    assert_ne!(document["matched"], json!(true), "{said}");
    assert_eq!(document["error"]["code"], "io_error", "{said}");
    assert_eq!(code, Some(1), "{said}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_the_replay_runs_under_the_recorded_recursion_limit() {
    // Criterion 2's limits beside `output_kb`: the run was recorded under
    // `recursion = 40` and stopped there. The config has the default
    // (1,000) again; the replay must stop at 40 as the run did.
    let setup = Setup::new("code", true, "recursion = 40", "");
    let code = "def f(n):\n    return 0 if n == 0 else 1 + f(n - 1)\n\
                print('start')\nprint(f(200))\n";
    let (child, client) = setup.serve().await;
    let answer = call(&client, "execute_code", json!({"code": code})).await;
    stop(child, client).await;
    assert_eq!(
        answer["isError"],
        json!(true),
        "the run was not stopped: {answer}"
    );
    let runs = callgate_with_env(setup.path(), setup.path(), &[], &["runs", "list", "--json"]);
    let listed: Value = serde_json::from_str(&runs.stdout).expect("runs list --json");
    let run_id = listed["runs"][0]["id"].as_str().expect("a run").to_owned();
    setup.write_config("code", true, "", "", true);
    let (code, document, said) = replay_json(&setup, &[], &run_id);
    assert_eq!(code, Some(0), "{said}");
    assert_eq!(document["output"], "start\n", "{said}");
}

/// The other limits a run records (the architect's review of #277: a
/// replay that used the default limits passed every test but the recursion
/// one). Each run was stopped, or its output cut, by a limit set below its
/// default; the config then has the defaults again, and the replay must end
/// as the run did, at the recorded limit. `wall_ms` and `cpu_ms` are
/// recorded at 300 ms against a default of 30 s: a replay under the default
/// would take 30 s, so the replay is also timed.
#[rstest::rstest]
#[case::output_kb("output_kb = 1", "", "print('z' * 3000)\n", false)]
#[case::calls_per_run(
    "",
    "[limits]\ncalls_per_run = 1\n\n",
    "print(svc.ping())\nprint(svc.ping())\n",
    true
)]
#[case::memory_mb(
    "memory_mb = 16",
    "",
    "print('start')\nx = 'a' * (64 * 1024 * 1024)\nprint(len(x))\n",
    true
)]
#[case::wall_ms("wall_ms = 300", "", "print('start')\nwhile True:\n    pass\n", true)]
// CPU time is limited on Linux only: elsewhere the live run itself ends on
// its wall time (EXE-003; #601, ruled in 8119713206; #603 has the limit).
#[cfg_attr(
    target_os = "linux",
    case::cpu_ms("cpu_ms = 300", "", "print('start')\nwhile True:\n    pass\n", true)
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_the_replay_runs_under_every_recorded_limit(
    #[case] limits: &str,
    #[case] rules: &str,
    #[case] code: &str,
    #[case] stopped: bool,
) {
    let setup = Setup::new("code", true, limits, rules);
    let (child, client) = setup.serve().await;
    let answer = call(&client, "execute_code", json!({"code": code})).await;
    stop(child, client).await;
    assert_eq!(
        answer["isError"] == json!(true),
        stopped,
        "the live run under {limits:?}{rules:?}: {answer}"
    );
    let runs = callgate_with_env(setup.path(), setup.path(), &[], &["runs", "list", "--json"]);
    let listed: Value = serde_json::from_str(&runs.stdout).expect("runs list --json");
    let run_id = listed["runs"][0]["id"].as_str().expect("a run").to_owned();
    setup.write_config("code", true, "", "", true);
    let started = std::time::Instant::now();
    let (exit, document, said) = replay_json(&setup, &[], &run_id);
    let took = started.elapsed();
    assert_eq!(exit, Some(0), "{said}");
    assert_eq!(document["matched"], json!(true), "{said}");
    assert!(
        took < Duration::from_secs(15),
        "the replay took {took:?}, as if under the default limits: {said}"
    );
}

/// #584, the reviewer's finding 2 (8130507018): a replay starts its worker
/// for the run's recorded `memory_mb`. A run recorded at 512 MiB, above the
/// default, replays and matches once the config is back at the default: a
/// worker started for the default would refuse the run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_a_replay_starts_its_worker_for_the_runs_recorded_memory_limit() {
    let setup = Setup::new("code", true, "memory_mb = 512", "");
    let (run_id, output) = record(&setup, "print('at 512')\n").await;
    assert_eq!(output, "at 512\n");
    setup.write_config("code", true, "", "", true);
    let (exit, document, said) = replay_json(&setup, &[], &run_id);
    assert_eq!(exit, Some(0), "{said}");
    assert_eq!(document["matched"], json!(true), "{said}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_005_a_prefix_of_two_runs_is_ambiguous_and_an_unknown_one_is_not_found() {
    let setup = Setup::new("code", true, "", "");
    let (child, client) = setup.serve().await;
    for text in ["one", "two"] {
        call(
            &client,
            "execute_code",
            json!({"code": format!("print({text:?})\n")}),
        )
        .await;
    }
    stop(child, client).await;
    // Every run id starts `run_01`: six characters, the shortest prefix.
    let (code, document, said) = replay_json(&setup, &[], "run_01");
    assert_eq!(code, Some(1), "{said}");
    assert_eq!(document["error"]["code"], "ambiguous_run", "{said}");
    let (code, document, said) = replay_json(&setup, &[], "run_01ZZZZZZZZZZZZZZZZZZZZZZZZ");
    assert_eq!(code, Some(1), "{said}");
    assert_eq!(document["error"]["code"], "run_not_found", "{said}");
}

// --- #393: an entry stored after `run_finished` -----------------------------------------------

/// `callgate <args> --json` in `setup`'s directory: its one document.
fn shown(setup: &Setup, args: &[&str]) -> Value {
    let run = callgate_with_env(setup.path(), setup.path(), &[], args);
    assert_eq!(
        run.code,
        Some(0),
        "{args:?}: {}\n{}",
        run.stdout,
        run.stderr
    );
    json_of(&run)
}

/// Run `run_id` as `runs list --json` lists it.
fn listed(setup: &Setup, run_id: &str) -> Value {
    let document = shown(setup, &["runs", "list", "--json"]);
    document["runs"]
        .as_array()
        .and_then(|runs| runs.iter().find(|run| run["id"] == run_id))
        .cloned()
        .unwrap_or_else(|| panic!("{run_id} is not listed: {document}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_an_entry_stored_after_run_finished_leaves_the_run_as_it_ended() {
    // Item 2 of the architect's review of #394. With two `serve` processes
    // on one store, a record one of them writes for a run the other has
    // since ended is built on the stored head (#393), so it is stored after
    // the run's `run_finished`: an `approval_delivery_failed` whose check
    // raced the end, or a late answer's `approval_invalid`. Every reader
    // finds the run's end by its kind, never as the last entry:
    // - `runs list` and `runs show` show the run as it ended, unchanged;
    //   `runs show` lists the `approval_invalid` with the run's others;
    // - the chain verifies;
    // - `callgate replay` gives the same document as before the two
    //   records, matched, and serves nothing from them: no server starts.
    let setup = Setup::new("code", true, "", "");
    let (run_id, output) = record(&setup, SCRIPT).await;
    let list_before = listed(&setup, &run_id);
    assert_eq!(list_before["status"], "ok", "{list_before}");
    let show_before = shown(&setup, &["runs", "show", &run_id, "--json"]);
    let (code, replay_before, text) = replay_json(&setup, &[], &run_id);
    assert_eq!(code, Some(0), "{text}");

    // Another process's journal on the same store, after the run ended: it
    // holds no head of the run, so it reads the stored one. It is dated by
    // the system clock, as `serve`'s is, so its records are dated after the
    // run's end, as they are when they race it.
    let store = SqliteStore::open(&setup.path().join("journal.db"))
        .await
        .expect("open the store");
    let other = Journal::new(
        Arc::new(store),
        JournalConfig::default().clock(Arc::new(callgate::clock::SystemClock)),
    );
    other
        .approval_delivery_failed(DeliveryFailed {
            run_id: run_id.clone(),
            approval_id: "apr_393".into(),
            channel: "callback".into(),
            error: "status 500".into(),
            capped: false,
        })
        .await;
    other
        .approval_invalid(ApprovalInvalid {
            run_id: run_id.clone(),
            approval_id: "apr_393".into(),
            reason: "wrong_binding".into(),
        })
        .await;
    other.flush().await.expect("both records are stored");
    other.close().await.expect("the store closes");

    let entries: Vec<_> = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|entry| entry.run_id == run_id)
        .collect();
    let last: Vec<EntryKind> = entries.iter().rev().take(3).map(|e| e.kind).collect();
    assert_eq!(
        last,
        [
            EntryKind::ApprovalInvalid,
            EntryKind::ApprovalDeliveryFailed,
            EntryKind::RunFinished
        ],
        "the two records follow the run's end"
    );
    verify_chain(&entries).expect("the chain verifies");

    assert_eq!(listed(&setup, &run_id), list_before, "runs list");
    let show_after = shown(&setup, &["runs", "show", &run_id, "--json"]);
    for part in ["run", "calls", "output"] {
        assert_eq!(show_after[part], show_before[part], "runs show: {part}");
    }
    let invalid = &show_after["approvals_invalid"];
    assert_eq!(
        invalid.as_array().map(Vec::len),
        Some(1),
        "runs show: {show_after}"
    );
    assert_eq!(invalid[0]["reason"], "wrong_binding", "{show_after}");

    let requests = setup.svc_requests();
    let (code, replay_after, text) = replay_json(&setup, &[], &run_id);
    assert_eq!(code, Some(0), "{text}");
    assert_eq!(replay_after, replay_before, "callgate replay");
    assert_eq!(replay_after["matched"], json!(true), "{replay_after}");
    assert_eq!(replay_after["output"], json!(output), "{replay_after}");
    assert_eq!(
        setup.svc_requests(),
        requests,
        "a server was started or called"
    );
}
