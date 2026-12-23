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
/// 32 bytes, base64: `callgate.result-key`.
const RESULT_KEY: &str = "anJuLTAwNC1yZXN1bHQta2V5LWZvci10aGUtdGVzdHM=";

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
        Project::build(mode, secret, "", &Scenario::builtin("repo"))
    }

    /// `repo`, whose tools answer `answer`, with `[journal] record_results
    /// = true` and the keys recording needs: `callgate.result-key`, and the
    /// journal MAC key in case a loaded key makes redaction apply.
    fn recording(mode: &str, answer: &str) -> Project {
        let mut repo = serde_json::to_value(Scenario::builtin("repo")).expect("scenario");
        repo["responses"] = json!({
            "list_issues": {"text": answer},
            "read_file": {"text": answer},
        });
        let scenario = Scenario::from_json(&repo.to_string()).expect("scenario");
        let mut project = Project::build(mode, false, "record_results = true\n", &scenario);
        project.env = vec![
            ("CALLGATE_SECRET_CALLGATE_RESULT_KEY", RESULT_KEY),
            ("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC_KEY),
        ];
        project
    }

    fn build(mode: &str, secret: bool, journal_extra: &str, scenario: &Scenario) -> Project {
        let dir = tempfile::tempdir().expect("dir");
        let repo = StdioMock::new(scenario);
        let journal = format!("sqlite:{}", dir.path().join("journal.db").display());
        let env_line = if secret {
            "env = { REPO_TOKEN = \"secret:repo-token\" }\n"
        } else {
            ""
        };
        let config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n{journal_extra}\n\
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
            .env("TMPDIR", dir)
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

// --- the sealed result store (ruling 1 on #221, data.md "Recorded results") ---------------------

/// The calls' rows of the `results` table, read after `serve` has ended:
/// those of a sequence past 0, where a run keeps its stubs (JRN-005).
async fn result_rows(dir: &std::path::Path) -> i64 {
    count_rows(dir, "SELECT COUNT(*) FROM results WHERE sequence > 0").await
}

/// Every row of the `results` table, the stubs' included, read after
/// `serve` has ended (F7 of the review of #277).
async fn all_result_rows(dir: &std::path::Path) -> i64 {
    count_rows(dir, "SELECT COUNT(*) FROM results").await
}

/// What `query`, a count of the store's rows, gives.
async fn count_rows(dir: &std::path::Path, query: &'static str) -> i64 {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store read-only");
    let rows: i64 = sqlx::query_scalar(query)
        .fetch_one(&pool)
        .await
        .expect("the `results` table");
    pool.close().await;
    rows
}

/// Whether `needle` is in the store's file or its WAL.
fn at_rest(dir: &std::path::Path, needle: &str) -> bool {
    ["journal.db", "journal.db-wal"].iter().any(|file| {
        std::fs::read(dir.join(file))
            .is_ok_and(|bytes| bytes.windows(needle.len()).any(|w| w == needle.as_bytes()))
    })
}

/// Ends `serve`: the client goes, `serve` reads the end of its input and
/// exits, so every queued write is in the store.
async fn stop(mut serve: Child, client: Client) {
    drop(client);
    let _ = tokio::time::timeout(LIMIT, serve.wait()).await;
}

/// With `record_results = true`, a script's calls each get one row in
/// `results`, and the values are sealed: a canary in the tool's answer is
/// nowhere in the store's file or WAL.
#[tokio::test(flavor = "multi_thread")]
async fn jrn_004_a_scripts_results_are_recorded_sealed() {
    let canary = "RESULT-CANARY-jrn004-77ab";
    let project = Project::recording("code", canary);
    let (serve, client) = project.serve().await;
    let script = "a = repo.list_issues(owner=\"acme\", repo=\"docs\")\n\
                  b = repo.read_file(owner=\"acme\", repo=\"docs\", path=\"README.md\")\n\
                  print(\"done\")\n";
    let result = call(&client, "execute_code", json!({"code": script})).await;
    assert_ne!(result.is_error, Some(true), "the script ran: {result:?}");
    stop(serve, client).await;

    assert_eq!(result_rows(project.dir.path()).await, 2, "one row per call");
    assert!(
        !at_rest(project.dir.path(), canary),
        "a tool's answer is in the store unsealed"
    );
}

/// Direct calls record no results: passthrough calls and `call_tool` runs
/// are never resumed, so nothing of theirs is kept.
#[tokio::test(flavor = "multi_thread")]
async fn jrn_004_direct_calls_record_no_results() {
    let canary = "RESULT-CANARY-jrn004-direct";
    let args = json!({"owner": "acme", "repo": "docs"});

    let passthrough = Project::recording("passthrough", canary);
    let (serve, client) = passthrough.serve().await;
    call(&client, "repo__list_issues", args.clone()).await;
    stop(serve, client).await;
    assert_eq!(
        all_result_rows(passthrough.dir.path()).await,
        0,
        "passthrough"
    );

    let code = Project::recording("code", canary);
    let (serve, client) = code.serve().await;
    call(
        &client,
        "call_tool",
        json!({"tool": "repo.list_issues", "arguments": args}),
    )
    .await;
    stop(serve, client).await;
    assert_eq!(all_result_rows(code.dir.path()).await, 0, "call_tool");
    for project in [&passthrough, &code] {
        assert!(!at_rest(project.dir.path(), canary));
    }
}

/// `callgate.result-key` is needed exactly when results are recorded: with
/// `record_results`, or with approvals in use (the policy can ask and a
/// channel is set; ruling 3 on #221). Missing from the `env` or `file`
/// backend, it stops `serve` with the journal MAC key's error, naming the
/// secret and how to create it. Without recording, nothing new is needed.
#[test]
fn jrn_004_the_result_key_is_needed_exactly_when_results_are_recorded() {
    let dir = tempfile::tempdir().expect("dir");
    let journal = format!("sqlite:{}", dir.path().join("journal.db").display());
    let write = |backend: &str, journal_extra: &str, rest: &str| {
        let config = format!(
            "version = 1\n\n[journal]\nstore = {journal:?}\n{journal_extra}\n\
             [secrets]\n{backend}\n\n{rest}"
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
    };
    let serve = |env: &[(&str, &str)]| {
        callgate_with_env(dir.path(), dir.path(), env, &["serve", "--stdio"])
    };
    let allow = "[[rule]]\nid      = \"all\"\nverdict = \"allow\"\n";
    let asks = "[approvals]\nchannels = [\"terminal\"]\n\n[[rule]]\nid      = \"ask\"\nverdict = \"ask\"\n";
    let mac = ("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC_KEY);
    let fails_naming = |run: &crate::support::Run, needle: &str| {
        assert_ne!(run.code, Some(0), "serve started without the result key");
        for part in ["callgate.result-key", needle] {
            assert!(
                run.stderr.contains(part),
                "the error does not say {part:?}:\n{}",
                run.stderr
            );
        }
        assert!(!run.stderr.contains(RESULT_KEY));
    };

    write("backend = \"env\"", "record_results = true\n", allow);
    fails_naming(
        &serve(&[mac]),
        "export CALLGATE_SECRET_CALLGATE_RESULT_KEY=",
    );
    let started = serve(&[mac, ("CALLGATE_SECRET_CALLGATE_RESULT_KEY", RESULT_KEY)]);
    assert_eq!(started.code, Some(0), "with the key: {}", started.stderr);
    assert!(!started.stderr.contains(RESULT_KEY), "the key was printed");

    // Approvals in use record results too.
    let approval_key = ("CALLGATE_SECRET_CALLGATE_APPROVAL_KEY", RESULT_KEY);
    write("backend = \"env\"", "", asks);
    fails_naming(
        &serve(&[mac, approval_key]),
        "export CALLGATE_SECRET_CALLGATE_RESULT_KEY=",
    );

    // The `file` backend.
    let file = dir.path().join("secrets.toml");
    callgate_testkit::home::write_secrets_file(&file, &[("callgate.journal-mac", MAC_KEY)]);
    let backend = format!(
        "backend = \"file\"\nfile = {:?}",
        file.display().to_string()
    );
    write(&backend, "record_results = true\n", allow);
    fails_naming(&serve(&[]), r#""callgate.result-key" = "<base64>""#);

    // Nothing recorded, nothing new needed.
    write("backend = \"env\"", "", allow);
    let plain = serve(&[]);
    assert_eq!(
        plain.code,
        Some(0),
        "a config that records nothing: {}",
        plain.stderr
    );
}

/// Finding 3 of the review of #242: passthrough makes no code-mode run, so
/// `record_results` records nothing there and `serve` needs no result key.
/// The same config in code mode needs it.
#[test]
fn jrn_004_passthrough_records_nothing_and_needs_no_result_key() {
    let dir = tempfile::tempdir().expect("dir");
    let journal = format!("sqlite:{}", dir.path().join("journal.db").display());
    let write = |mode: &str| {
        let config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\
             record_results = true\n\n[secrets]\nbackend = \"env\"\n\n\
             [[rule]]\nid      = \"all\"\nverdict = \"allow\"\n"
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
    };
    let mac = ("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC_KEY);

    write("passthrough");
    let run = callgate_with_env(dir.path(), dir.path(), &[mac], &["serve", "--stdio"]);
    assert_eq!(
        run.code,
        Some(0),
        "passthrough asked for a result key it never uses: {}",
        run.stderr
    );
    assert!(
        !run.stderr.contains("callgate.result-key"),
        "{}",
        run.stderr
    );

    write("code");
    let run = callgate_with_env(dir.path(), dir.path(), &[mac], &["serve", "--stdio"]);
    assert_ne!(
        run.code,
        Some(0),
        "code mode started without the result key"
    );
    assert!(run.stderr.contains("callgate.result-key"), "{}", run.stderr);
}

/// `[journal] record_results` is a key `check` accepts, `false` by default.
#[test]
fn jrn_004_check_accepts_record_results() {
    let dir = tempfile::tempdir().expect("dir");
    for value in ["true", "false"] {
        std::fs::write(
            dir.path().join("callgate.toml"),
            format!("version = 1\n\n[journal]\nrecord_results = {value}\n"),
        )
        .expect("write");
        let check = crate::support::callgate(dir.path(), &["check", "callgate.toml"]);
        crate::support::assert_valid(&check, "callgate.toml");
    }
}
