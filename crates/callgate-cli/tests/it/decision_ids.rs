//! #298 (GAT-001's decision records): a decision id is unique within a
//! journal, not only within one process. Today `Gate` numbers decisions
//! `dec_1`, `dec_2`, … from 1 in every process, so each `serve` start, a
//! second `serve` on the same store, and a run resumed in another `serve`
//! (APP-006) repeat ids.
//!
//! Acceptance (the architect's, on #298):
//! 1. unique across restarts, two processes on one store, and a resumed
//!    run;
//! 2. the gate stays deterministic (no clock, randomness or I/O inside
//!    policy evaluation): `gat_003_clippy_refuses_every_clock_io_and_environment_call`
//!    keeps guarding the gate crates;
//! 3. decisions outside a run (passthrough, a direct `call_tool`) too;
//! 4. journals with `dec_<n>` ids still read (`runs list`, `runs show`);
//! 5. the tests below.

use std::collections::BTreeMap;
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

use crate::support::{callgate_with_env, journal_entries};

const LIMIT: Duration = Duration::from_secs(60);
const JOURNAL_MAC: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
const APPROVAL_KEY: &str = "YXBwcm92YWwta2V5LWFwcC0wMDUtdGVzdC1rZXktMzI=";
const RESULT_KEY: &str = "cmVzdWx0LWtleS1hcHAtMDA1LXRlc3RzLTMyLWJ5dGU=";
const RESUME_KEY: &str = "cmVzdW1lLWtleS1hcHAtMDA2LXRlc3RzLTMyLWJ5dGU=";

fn env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", JOURNAL_MAC),
        ("CALLGATE_SECRET_CALLGATE_APPROVAL_KEY", APPROVAL_KEY),
        ("CALLGATE_SECRET_CALLGATE_RESULT_KEY", RESULT_KEY),
        ("CALLGATE_SECRET_CALLGATE_RESUME_KEY", RESUME_KEY),
    ]
}

struct Setup {
    dir: tempfile::TempDir,
    _svc: StdioMock,
}

impl Setup {
    /// `svc` (`ping` allowed, `refund` asked about) in `mode`; `approvals`
    /// as the body of `[approvals]`, if any.
    fn new(mode: &str, approvals: Option<&str>) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let tool = |name: &str| {
            json!({"name": name, "description": format!("The {name} tool."),
                   "inputSchema": {"type": "object"}})
        };
        let svc = StdioMock::new(
            &Scenario::from_json(
                &json!({"name": "svc", "tools": [tool("ping"), tool("refund"), tool("fetch")],
                        "responses": {"ping": {"text": "pong"}, "refund": {"text": "refunded"},
                                      "fetch": {"text": "fetched"}}})
                .to_string(),
            )
            .expect("scenario"),
        );
        let approvals = approvals
            .map(|body| format!("[approvals]\n{body}\n\n"))
            .unwrap_or_default();
        let config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n{approvals}\
             [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n\
             [[rule]]\nid = \"reads\"\ntools = [\"svc.ping\", \"svc.fetch\"]\nverdict = \"allow\"\n\n\
             [[rule]]\nid = \"refunds\"\ntools = [\"svc.refund\"]\nverdict = \"ask\"\n",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = svc.program().display().to_string(),
            args = svc.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, _svc: svc }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    async fn serve(&self) -> (Child, Client) {
        let dir = self.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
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
            .kill_on_drop(true);
        for (key, value) in env() {
            command.env(key, value);
        }
        let mut child = command.spawn().expect("start callgate serve");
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

    fn callgate(&self, args: &[&str]) -> crate::support::Run {
        callgate_with_env(self.path(), self.path(), &env(), args)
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

/// Every decision id in the journal, with how often it appears.
async fn decision_ids(dir: &Path) -> BTreeMap<String, usize> {
    let mut ids = BTreeMap::new();
    for entry in journal_entries(dir).await {
        if entry.kind == callgate_journal::EntryKind::Decision {
            let id = entry.data["decision_id"]
                .as_str()
                .unwrap_or_else(|| panic!("a decision without an id: {}", entry.data))
                .to_owned();
            *ids.entry(id).or_insert(0) += 1;
        }
    }
    ids
}

#[track_caller]
fn assert_unique(ids: &BTreeMap<String, usize>, at_least: usize) {
    let repeated: Vec<_> = ids.iter().filter(|(_, n)| **n > 1).collect();
    assert!(repeated.is_empty(), "repeated decision ids: {repeated:?}");
    assert!(ids.len() >= at_least, "{} decisions: {ids:?}", ids.len());
}

/// One direct call and one script with two calls: three decisions.
async fn some_decisions(client: &Client) {
    let direct = call(
        client,
        "call_tool",
        json!({"tool": "svc.ping", "arguments": {}}),
    )
    .await;
    assert_ne!(direct["isError"], json!(true), "{direct}");
    let script = call(
        client,
        "execute_code",
        json!({"code": "svc.ping()\nsvc.fetch()\nprint('done')\n"}),
    )
    .await;
    assert_ne!(script["isError"], json!(true), "{script}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_001_decision_ids_are_unique_across_serve_restarts() {
    // Criteria 1 and 3: two `serve` starts on one store, each with a direct
    // call and a script; then a passthrough `serve` on the same store, whose
    // calls are decided outside any script.
    let setup = Setup::new("code", None);
    for _ in 0..2 {
        let (child, client) = setup.serve().await;
        some_decisions(&client).await;
        stop(child, client).await;
    }
    let config = std::fs::read_to_string(setup.path().join("callgate.toml")).expect("config");
    let passthrough = config.replace("mode = \"code\"", "mode = \"passthrough\"");
    assert_ne!(passthrough, config);
    std::fs::write(setup.path().join("callgate.toml"), passthrough).expect("config");
    let (child, client) = setup.serve().await;
    for _ in 0..2 {
        let answer = call(&client, "svc__ping", json!({})).await;
        assert_ne!(answer["isError"], json!(true), "{answer}");
    }
    stop(child, client).await;
    assert_unique(&decision_ids(setup.path()).await, 8);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_001_a_decision_id_has_the_documented_form() {
    // Criterion 4, as data.md documents it on #302: `dec_<instance>_<n>`,
    // `<instance>` 16 Crockford base32 digits that each `serve` process
    // draws when it starts, `<n>` counting that process's decisions from 1.
    // So two `serve` starts on one store give two instances, each numbering
    // its own decisions 1, 2, 3.
    let setup = Setup::new("code", None);
    for _ in 0..2 {
        let (child, client) = setup.serve().await;
        some_decisions(&client).await;
        stop(child, client).await;
    }
    let ids = decision_ids(setup.path()).await;
    let mut instances: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for id in ids.keys() {
        let parts: Vec<&str> = id.split('_').collect();
        let [dec, instance, n] = parts[..] else {
            panic!("{id:?} is not dec_<instance>_<n>");
        };
        assert_eq!(dec, "dec", "{id:?}");
        assert!(
            instance.len() == 16
                && instance
                    .bytes()
                    .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b)),
            "{id:?}: the instance is not 16 Crockford base32 digits"
        );
        let number: u64 = n
            .parse()
            .unwrap_or_else(|_| panic!("{id:?}: <n> is no number"));
        assert_eq!(number.to_string(), n, "{id:?}: <n> is not written plainly");
        instances
            .entry(instance.to_owned())
            .or_default()
            .push(number);
    }
    assert_eq!(instances.len(), 2, "one instance per serve: {ids:?}");
    for (instance, mut numbers) in instances {
        numbers.sort_unstable();
        assert_eq!(numbers, [1, 2, 3], "{instance}: {ids:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_001_decision_ids_are_unique_across_two_serves_on_one_store() {
    // Criterion 1: two `serve` processes alive at once on one store, their
    // calls interleaved.
    let setup = Setup::new("code", None);
    let (child_a, client_a) = setup.serve().await;
    let (child_b, client_b) = setup.serve().await;
    for _ in 0..2 {
        some_decisions(&client_a).await;
        some_decisions(&client_b).await;
    }
    stop(child_a, client_a).await;
    stop(child_b, client_b).await;
    assert_unique(&decision_ids(setup.path()).await, 12);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_001_a_run_resumed_in_another_serve_repeats_no_decision_id() {
    // Criterion 1, APP-006: a run suspends at its refund in one `serve`
    // and is resumed in another, which decides the refund again. No id
    // repeats within the run, or in the journal. Needs APP-006 (#280).
    let setup = Setup::new(
        "code",
        Some("channels = [\"terminal\"]\nshort_wait = \"0s\""),
    );
    let (child, client) = setup.serve().await;
    // The script's plan request comes first (APP-001, ruling on #288): it
    // is approved while the script waits on it. The refund is in a loop of
    // one, so the plan does not bind it, and it asks when it runs, as it
    // did before plans.
    let (waiting, (plan, _)) = tokio::join!(
        call(
            &client,
            "execute_code",
            json!({"code": "svc.ping()\nfor _ in range(1):\n    svc.refund()\nsvc.fetch()\nprint('done')\n"}),
        ),
        crate::support::approve_plan(|args| setup.callgate(args)),
    );
    // #397: under `"0s"` the plan's wait is stored with its run, so the call
    // answered `approval_pending` for the plan, and the script has not run.
    // `resume_run` runs it under the approved plan, and it suspends at the
    // refund, as the call did when the plan waited live.
    let waiting = if waiting["structuredContent"]["details"]["approval_id"] == json!(plan) {
        let run = waiting["structuredContent"]["details"]["run_id"].clone();
        call(&client, "resume_run", json!({"run_id": run})).await
    } else {
        waiting
    };
    stop(child, client).await;
    assert_eq!(waiting["isError"], json!(true), "{waiting}");
    let listed = setup.callgate(&["approvals", "list", "--json"]);
    let pending: Value = serde_json::from_str(&listed.stdout).expect("approvals list --json");
    let one = &pending[0];
    let (approval, run_id) = (
        one["id"].as_str().expect("approval id").to_owned(),
        one["run_id"].as_str().expect("run id").to_owned(),
    );
    let approved = setup.callgate(&["approvals", "approve", &approval]);
    assert_eq!(approved.code, Some(0), "{}", approved.stderr);

    let (child, client) = setup.serve().await;
    let resumed = call(&client, "resume_run", json!({"run_id": run_id})).await;
    stop(child, client).await;
    assert_ne!(resumed["isError"], json!(true), "{resumed}");
    assert_unique(&decision_ids(setup.path()).await, 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_001_a_journal_with_dec_n_ids_still_reads() {
    // Criterion 4: `fixtures/journal-dec-n-ids.db` was written by `main`
    // before #298 (a script run whose ping is allowed and whose refund asks
    // with no channel, then a direct call): decisions `dec_1` to `dec_3`.
    // `runs list` and `runs show` read it: every call with its decision,
    // and any decision id shown as it was written.
    let setup = Setup::new("code", None);
    let journal = setup.path().join("journal.db");
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/it/fixtures/journal-dec-n-ids.db"),
        &journal,
    )
    .expect("copy the fixture");
    // Private, as every store file must be (#299, ruling B): the copy has
    // the checkout's mode.
    #[cfg(unix)]
    std::fs::set_permissions(
        &journal,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
    )
    .expect("chmod");
    let listed = setup.callgate(&["runs", "list", "--json"]);
    assert_eq!(listed.code, Some(0), "{}", listed.stderr);
    let runs: Value = serde_json::from_str(&listed.stdout).expect("runs list --json");
    let ids: Vec<String> = runs["runs"]
        .as_array()
        .expect("runs")
        .iter()
        .map(|r| r["id"].as_str().expect("id").to_owned())
        .collect();
    assert_eq!(ids.len(), 2, "{runs}");
    let mut tools = Vec::new();
    for id in &ids {
        let show = setup.callgate(&["runs", "show", id, "--json"]);
        assert_eq!(show.code, Some(0), "{id}: {}", show.stderr);
        let document: Value = serde_json::from_str(&show.stdout).expect("runs show --json");
        for call in document["calls"].as_array().expect("calls") {
            tools.push(call["tool"].as_str().unwrap_or_default().to_owned());
            assert!(
                !call["decision"].is_null(),
                "{id}: a call without its decision: {call}"
            );
            // Where `runs show` gives a decision's id, an old one is shown
            // as it was written.
            if let Some(decision) = call["decision"]["decision_id"].as_str() {
                assert!(
                    ["dec_1", "dec_2", "dec_3"].contains(&decision),
                    "{id}: {decision}"
                );
            }
        }
    }
    tools.sort();
    assert_eq!(tools, ["svc.ping", "svc.ping", "svc.refund"], "{tools:?}");
}
