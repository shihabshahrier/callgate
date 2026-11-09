//! JRN-004 (#221): idempotency keys. Every downstream call carries its
//! deterministic key in `_meta["io.callgate/idempotency-key"]`: the
//! lowercase hex SHA-256 of the canonical JSON of `[run_id, sequence, tool,
//! args_hash]` (data.md, "Idempotency"), so a server that honours it can
//! deduplicate a call callgate sent but never saw complete. A redacted call
//! is journaled by its key's MAC, but the server still gets the plain key,
//! since it sees the arguments anyway.
//!
//! The key's worked example is `jrn_001_idempotency_key_matches_the_worked_example`
//! (callgate-journal). Serving recorded results on resume (criteria 1, 4, 6
//! and 7) needs APP-006's resume and is tested there.

use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;

use callgate_gate::args_hash;
use callgate_journal::idempotency_key;
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

use crate::support::callgate_with_env;

const LIMIT: Duration = Duration::from_secs(30);
const KEY_FIELD: &str = "io.callgate/idempotency-key";
const TOKEN: &str = "tok-CANARY-jrn004-5d1e";
const MAC_KEY: &str = "anJuLTAwNC1qb3VybmFsLW1hYy1rZXktZm9yLXRlc3Q=";

struct Project {
    dir: tempfile::TempDir,
    repo: StdioMock,
    env: Vec<(&'static str, &'static str)>,
}

impl Project {
    /// The `repo` scenario server in `mode`, every call allowed; `secret`
    /// gives the server a credential from the `env` store, so its value is
    /// loaded and redacted.
    fn new(mode: &str, secret: bool) -> Project {
        let dir = tempfile::tempdir().expect("dir");
        let repo = StdioMock::new(&Scenario::builtin("repo"));
        let journal = format!("sqlite:{}", dir.path().join("journal.db").display());
        let env_line = if secret {
            "env = { REPO_TOKEN = \"secret:repo-token\" }\n"
        } else {
            ""
        };
        let config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n\
             [server.repo]\ncommand = {:?}\nargs = {:?}\n{env_line}\n\
             [[rule]]\nid      = \"all\"\nverdict = \"allow\"\n",
            repo.program().display().to_string(),
            repo.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        let env = if secret {
            vec![
                ("CALLGATE_SECRET_REPO_TOKEN", TOKEN),
                ("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC_KEY),
            ]
        } else {
            Vec::new()
        };
        Project { dir, repo, env }
    }

    async fn serve(&self) -> (Child, Client) {
        let dir = self.dir.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .args(["serve", "--stdio"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        for (name, value) in &self.env {
            command.env(name, value);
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
        callgate_with_env(self.dir.path(), self.dir.path(), &self.env, args)
    }

    /// Every run in the journal: its id and its calls as (sequence, tool).
    fn runs(&self) -> Vec<(String, Vec<(u64, String)>)> {
        let list = self.callgate(&["runs", "list", "--json", "--limit", "10000"]);
        assert_eq!(list.code, Some(0), "runs list: {}", list.stderr);
        let runs: Value = serde_json::from_str(&list.stdout).expect("runs list --json");
        let mut all = Vec::new();
        for run in runs["runs"].as_array().expect("runs") {
            let id = run["id"].as_str().expect("an id").to_owned();
            let show = self.callgate(&["runs", "show", &id, "--json"]);
            assert_eq!(show.code, Some(0), "runs show {id}: {}", show.stderr);
            let shown: Value = serde_json::from_str(&show.stdout).expect("runs show --json");
            let calls = shown["calls"]
                .as_array()
                .expect("calls")
                .iter()
                .map(|c| {
                    (
                        c["seq"].as_u64().expect("a seq"),
                        c["tool"].as_str().expect("a tool").to_owned(),
                    )
                })
                .collect();
            all.push((id, calls));
        }
        all
    }

    /// The `tools/call` requests the server received: (arguments, the key
    /// in `_meta`), in order.
    fn received(&self) -> Vec<(Value, Option<String>)> {
        self.repo
            .requests()
            .into_iter()
            .filter(|r| r.method == "tools/call")
            .map(|r| {
                let params = r.params.unwrap_or_default();
                let key = params["_meta"][KEY_FIELD].as_str().map(str::to_owned);
                (params["arguments"].clone(), key)
            })
            .collect()
    }
}

async fn call(client: &Client, tool: &str, arguments: Value) -> CallToolResult {
    let Value::Object(map) = arguments else {
        panic!("arguments must be an object")
    };
    tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(map)),
    )
    .await
    .expect("an answer in time")
    .expect("a tool result, not a protocol error")
}

#[track_caller]
fn assert_key_shape(key: &str) {
    assert_eq!(key.len(), 64, "{key}");
    assert!(
        key.chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
        "64 lowercase hex characters: {key}"
    );
}

/// Passthrough: each call is a run of its own, sequence 1. The key the
/// server receives is the one data.md defines for that run, and the same
/// arguments in another run get another key.
#[tokio::test(flavor = "multi_thread")]
async fn jrn_004_a_passthrough_call_carries_its_idempotency_key() {
    let project = Project::new("passthrough", false);
    let (_serve, client) = project.serve().await;
    let args = json!({"owner": "acme", "repo": "docs"});
    call(&client, "repo__list_issues", args.clone()).await;
    call(&client, "repo__list_issues", args.clone()).await;

    let received = project.received();
    assert_eq!(received.len(), 2, "{received:?}");
    let runs = project.runs();
    assert_eq!(runs.len(), 2, "{runs:?}");
    let mut expected: Vec<String> = runs
        .iter()
        .map(|(run, calls)| {
            assert_eq!(calls, &[(1, "repo.list_issues".to_owned())], "{run}");
            idempotency_key(run, 1, "repo.list_issues", &args_hash(&args))
        })
        .collect();
    let mut sent: Vec<String> = received
        .iter()
        .map(|(_, key)| {
            key.clone()
                .unwrap_or_else(|| panic!("no `{KEY_FIELD}`: {received:?}"))
        })
        .collect();
    for key in &sent {
        assert_key_shape(key);
    }
    assert_ne!(
        sent[0], sent[1],
        "two runs, two keys, even with the same arguments"
    );
    expected.sort();
    sent.sort();
    assert_eq!(sent, expected);
}

/// Code mode: `call_tool` is a run of its own, and a script's calls are
/// sequences 1, 2, … of its run, so two identical calls in one script get
/// different keys.
#[tokio::test(flavor = "multi_thread")]
async fn jrn_004_call_tool_and_script_calls_carry_their_keys() {
    let project = Project::new("code", false);
    let (_serve, client) = project.serve().await;
    let args = json!({"owner": "acme", "repo": "docs"});
    call(
        &client,
        "call_tool",
        json!({"tool": "repo.list_issues", "arguments": args}),
    )
    .await;
    let script = "a = repo.list_issues(owner=\"acme\", repo=\"docs\")\n\
                  b = repo.list_issues(owner=\"acme\", repo=\"docs\")\n\
                  print(\"done\")\n";
    let result = call(&client, "execute_code", json!({"code": script})).await;
    assert_ne!(result.is_error, Some(true), "the script ran: {result:?}");

    let received = project.received();
    assert_eq!(received.len(), 3, "{received:?}");
    let mut expected: BTreeMap<String, (String, u64)> = BTreeMap::new();
    for (run, calls) in project.runs() {
        for (seq, tool) in calls {
            assert_eq!(tool, "repo.list_issues");
            expected.insert(
                idempotency_key(&run, seq, &tool, &args_hash(&args)),
                (run.clone(), seq),
            );
        }
    }
    assert_eq!(expected.len(), 3, "three distinct keys: {expected:?}");
    for (arguments, key) in &received {
        assert_eq!(arguments, &args);
        let key = key
            .clone()
            .unwrap_or_else(|| panic!("no `{KEY_FIELD}`: {received:?}"));
        assert_key_shape(&key);
        assert!(
            expected.contains_key(&key),
            "{key} is no call's key: {expected:?}"
        );
    }
}

/// Criterion 5: a call whose arguments hold a loaded secret is journaled by
/// its key's MAC, but the server receives the plain key, of the plain
/// arguments.
#[tokio::test(flavor = "multi_thread")]
async fn jrn_004_a_redacted_call_sends_the_plain_key() {
    let project = Project::new("passthrough", true);
    let (_serve, client) = project.serve().await;
    let args = json!({"owner": TOKEN, "repo": "docs"});
    call(&client, "repo__list_issues", args.clone()).await;

    let received = project.received();
    assert_eq!(received.len(), 1, "{received:?}");
    let runs = project.runs();
    assert_eq!(runs.len(), 1, "{runs:?}");
    let (run, _) = &runs[0];
    let plain = idempotency_key(run, 1, "repo.list_issues", &args_hash(&args));
    assert_eq!(
        received[0].1.as_deref(),
        Some(plain.as_str()),
        "{received:?}"
    );
    for file in ["journal.db", "journal.db-wal"] {
        let Ok(bytes) = std::fs::read(project.dir.path().join(file)) else {
            continue;
        };
        assert!(
            !bytes.windows(plain.len()).any(|w| w == plain.as_bytes()),
            "{file} holds the plain key of a redacted call"
        );
    }
}
