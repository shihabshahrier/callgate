//! #266 (from finding 7b of the architect's review of #260, GAT-007): one
//! time source in `serve`. Every wall-clock read in `serve`'s path goes
//! through the host's `Clock`, passed down to the journal and the executor,
//! so under the test clock (`CALLGATE_TEST_CLOCK`, #206 ruling 1) a run's
//! id, its journal's `at_ms`, the worker's `time.time()` and a budget's
//! window all read the same time. Monotonic timers (`Instant`) for timeouts
//! are unchanged.

use std::path::{Path, PathBuf};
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

use crate::support::journal_entries;

const LIMIT: Duration = Duration::from_secs(60);
/// The test clock: far from the box's own time, so a reading of the system
/// clock cannot pass for it.
const NOW: &str = "2031-05-06T07:08:09Z";
const NOW_MS: i64 = 1_935_817_689_000;

struct Setup {
    dir: tempfile::TempDir,
    _svc: StdioMock,
}

impl Setup {
    /// `svc` in code mode, every call allowed, and `more` (a `[[budget]]`).
    fn new(more: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(
            &Scenario::from_json(
                &json!({"name": "svc",
                        "tools": [{"name": "ping", "inputSchema": {"type": "object"}}],
                        "responses": {"ping": {"text": "pong"}}})
                .to_string(),
            )
            .expect("a valid scenario"),
        );
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
             [server.svc]\ncommand = {:?}\nargs = {:?}\n\n{more}\n\
             [[rule]]\nid = \"all\"\nverdict = \"allow\"\n",
            svc.program().display().to_string(),
            svc.args(),
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        std::fs::write(dir.path().join("clock"), NOW).expect("the clock");
        Setup { dir, _svc: svc }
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
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env("CALLGATE_TEST_CLOCK", dir.join("clock"))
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
}

async fn stop(mut child: Child, client: Client) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

/// `execute_code` with `code`: its run id and output.
async fn script(client: &Client, code: &str) -> (String, String) {
    let Value::Object(arguments) = json!({"code": code}) else {
        unreachable!()
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new("execute_code").with_arguments(arguments)),
    )
    .await
    .expect("an answer in time")
    .expect("execute_code");
    let answer = serde_json::to_value(answer).expect("json");
    assert_ne!(answer["isError"], json!(true), "{answer}");
    (
        answer["structuredContent"]["run_id"]
            .as_str()
            .expect("run_id")
            .to_owned(),
        answer["structuredContent"]["output"]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
    )
}

/// The time a ULID's first ten Crockford base32 characters hold, in ms.
fn ulid_ms(ulid: &str) -> i64 {
    const CROCKFORD: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    ulid.as_bytes()[..10].iter().fold(0_i64, |ms, byte| {
        let digit = CROCKFORD
            .iter()
            .position(|c| c == byte)
            .unwrap_or_else(|| panic!("not Crockford base32: {ulid}"));
        ms * 32 + i64::try_from(digit).expect("small")
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_007_one_time_source_dates_the_run_its_journal_and_its_worker() {
    // Criterion 1: the run id, every journal entry's `at_ms` and the
    // worker's clock all read the test clock.
    let setup = Setup::new("");
    let (child, client) = setup.serve().await;
    let (run_id, output) = script(
        &client,
        "import time\nprint(int(time.time()))\nsvc.ping()\n",
    )
    .await;
    stop(child, client).await;

    assert_eq!(
        output.lines().next(),
        Some((NOW_MS / 1000).to_string().as_str()),
        "the worker's clock: {output}"
    );
    let ulid = run_id.strip_prefix("run_").expect("run_");
    assert_eq!(ulid_ms(ulid), NOW_MS, "the run id's time: {run_id}");
    let entries = journal_entries(setup.path()).await;
    let run: Vec<_> = entries.iter().filter(|e| e.run_id == run_id).collect();
    assert!(!run.is_empty(), "no journal entries for {run_id}");
    for entry in run {
        assert_eq!(
            entry.data["at_ms"].as_i64(),
            Some(NOW_MS),
            "{:?}'s at_ms: {}",
            entry.kind,
            entry.data
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_007_a_budgets_window_and_its_decision_read_one_clock() {
    // Criterion 2: one budgeted call's decision has `at_ms` equal to the
    // test clock's time, and its budget's `resets_at_ms` that time plus the
    // window (GAT-007's `[[budget]]`, #260).
    let setup = Setup::new(
        "[[budget]]\nid = \"pings\"\nscope = \"user\"\ntools = [\"svc.ping\"]\nper = \"10/h\"\n\n",
    );
    let (child, client) = setup.serve().await;
    let (run_id, _) = script(&client, "svc.ping()\n").await;
    stop(child, client).await;
    let decisions: Vec<Value> = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.run_id == run_id && e.kind == callgate_journal::EntryKind::Decision)
        .map(|e| e.data)
        .collect();
    assert_eq!(decisions.len(), 1, "{decisions:#?}");
    let decision = &decisions[0];
    assert_eq!(decision["at_ms"].as_i64(), Some(NOW_MS), "{decision}");
    let budget = &decision["budgets"][0];
    assert_eq!(budget["id"], "pings", "{decision}");
    assert_eq!(
        budget["resets_at_ms"].as_i64(),
        Some(NOW_MS + 3_600_000),
        "{decision}"
    );
}

/// The `.rs` files under `dir`, recursively.
fn sources(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read_dir").flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(sources(&path));
        } else if path.extension().is_some_and(|e| e == "rs") {
            found.push(path);
        }
    }
    found
}

#[test]
fn gat_007_only_the_clock_reads_the_system_time() {
    // Criterion 3: `SystemTime::now` is refused in callgate, callgate-journal
    // and callgate-exec outside the clock module: each crate's clippy.toml
    // names it under `disallowed-methods`, and no code outside the clock
    // module (tests aside) calls it.
    let crates = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .to_path_buf();
    let clock = crates.join("callgate/src/clock.rs");
    let mut wrong = Vec::new();
    for name in ["callgate", "callgate-journal", "callgate-exec"] {
        let dir = crates.join(name);
        let clippy = std::fs::read_to_string(dir.join("clippy.toml")).unwrap_or_default();
        if !(clippy.contains("disallowed-methods") && clippy.contains("std::time::SystemTime::now"))
        {
            wrong.push(format!(
                "{name}'s clippy.toml does not refuse SystemTime::now"
            ));
        }
        for path in sources(&dir.join("src")) {
            if path == clock {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("source");
            // Unit tests come last in a file, after `#[cfg(test)]`.
            let code = text.split("#[cfg(test)]").next().unwrap_or_default();
            for (number, line) in code.lines().enumerate() {
                let line = line.split("//").next().unwrap_or_default();
                if line.contains("SystemTime::now") {
                    wrong.push(format!("{}:{}", path.display(), number + 1));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
