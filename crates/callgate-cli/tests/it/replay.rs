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
use std::time::Duration;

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
const RESULT_KEY: &str = "cmVzdWx0LWtleS1hcHAtMDA1LXRlc3RzLTMyLWJ5dGU=";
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

struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
}

impl Setup {
    /// `svc` in `mode`, recording results when `record` is true, every call
    /// allowed but those `extra_rules` deny.
    fn new(mode: &str, record: bool, limits: &str, extra_rules: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(&scenario());
        let setup = Setup { dir, svc };
        setup.write_config(mode, record, limits, extra_rules, true);
        setup
    }

    fn write_config(&self, mode: &str, record: bool, limits: &str, rules: &str, server: bool) {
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

    fn path(&self) -> &Path {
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
async fn record(setup: &Setup, code: &str) -> (String, String) {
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
    assert_eq!(setup.svc_requests(), setup.svc.requests().len());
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
    let setup = Setup::new("code", true, "", "");
    let code = format!("# {}\nprint('long')\n", "x".repeat(1_100_000));
    let (run_id, _) = record(&setup, &code).await;
    refused(&setup, RESULT_KEY, &run_id, "script_truncated");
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
    // Item 5: the Phase 1 end-to-end flow of the test kit's `repo` server
    // (read issues, read a file), recorded with `record_results = true`,
    // read back as a regression test: its script, its stubs and one result
    // per call; and `replay` gives its output again.
    let setup = Setup::new("code", true, "", "");
    let code = "issues = svc.fetch(q='issues')\nfile = svc.ping()\nprint(issues, file)\n";
    let (run_id, output) = record(&setup, code).await;
    let recorded = callgate_testkit::replay::Recorded::from_store(
        &setup.path().join("journal.db"),
        &run_id,
        RESULT_KEY,
    )
    .await
    .expect("the recorded run");
    assert_eq!(recorded.script, code);
    assert_eq!(recorded.results.len(), 2, "{:?}", recorded.results);
    assert!(recorded.stubs.contains("fetch"), "{}", recorded.stubs);
    assert_eq!(recorded.output, output);
    let replayed = setup.replay(RESULT_KEY, &[], &[&run_id]);
    assert_eq!(replayed.code, Some(0), "{}", replayed.stderr);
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
}
