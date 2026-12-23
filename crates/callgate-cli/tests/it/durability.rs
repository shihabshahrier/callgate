//! JRN-001: the journal's durability (`[journal] durability`; decision on
//! #122). In both modes a decision is committed before the call it permits
//! is sent, so it survives a crash of callgate itself: SIGKILL right after
//! the call reached the server leaves the decision in the journal, and the
//! run's hash chain intact. (What `fsync` adds, surviving a power loss or an
//! OS crash, cannot be caused from a test.)

use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use rstest::rstest;
use serde_json::{Value, json};
use tokio::process::Command;

const LIMIT: Duration = Duration::from_secs(30);

/// A passthrough config with `svc.wait` allowed; `wait` never answers, so
/// the call is still in flight when serve is killed.
fn setup(dir: &Path, durability: &str) -> StdioMock {
    let svc = StdioMock::new(
        &Scenario::from_json(
            &json!({
                "name": "svc",
                "tools": [{"name": "wait", "description": "Never answers.",
                           "inputSchema": {"type": "object",
                                           "properties": {"n": {"type": "integer"}}}}],
                "responses": {"wait": "hang"}
            })
            .to_string(),
        )
        .expect("a valid scenario"),
    );
    let args: Vec<String> = svc.args().iter().map(|a| format!("{a:?}")).collect();
    let config = format!(
        "version = 1\n\n[expose]\nmode = \"passthrough\"\n\n[journal]\nstore = {journal:?}\n\
         durability = {durability:?}\n\n[server.svc]\ncommand = {command:?}\nargs    = [{args}]\n\n\
         [[rule]]\nid      = \"wait\"\ntools   = [\"svc.wait\"]\nverdict = \"allow\"\n",
        journal = format!("sqlite:{}", dir.join("journal.db").display()),
        command = svc.program().display().to_string(),
        args = args.join(", "),
    );
    callgate_testkit::home::write_config(&dir.join("callgate.toml"), &config);
    svc
}

#[rstest]
#[case::process("process")]
#[case::fsync("fsync")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_001_a_decision_survives_sigkill_right_after_dispatch(#[case] durability: &str) {
    let dir = tempfile::tempdir().expect("dir");
    let svc = setup(dir.path(), durability);
    let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(dir.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir.path())
        .env("TMPDIR", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join(".config"))
        .env("XDG_DATA_HOME", dir.path().join(".local/share"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("start callgate serve");
    let transport =
        IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
            child.stdout.take().expect("stdout"),
            child.stdin.take().expect("stdin"),
        ));
    let client: Client = tokio::time::timeout(
        LIMIT,
        rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
    )
    .await
    .expect("handshake in time")
    .expect("handshake with callgate serve --stdio");

    // The call goes out and never comes back.
    let arguments = json!({"n": 7});
    let Value::Object(map) = arguments.clone() else {
        unreachable!()
    };
    let pending = tokio::spawn(async move {
        let _ = client
            .call_tool(CallToolRequestParams::new("svc__wait").with_arguments(map))
            .await;
        client
    });

    // As soon as the server has the call (it was dispatched), SIGKILL.
    let started = Instant::now();
    while !svc
        .requests()
        .iter()
        .any(|r| r.method == "tools/call" && r.tool.as_deref() == Some("wait"))
    {
        assert!(
            started.elapsed() < LIMIT,
            "the call never reached the server"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    child.start_kill().expect("SIGKILL");
    let status = tokio::time::timeout(LIMIT, child.wait())
        .await
        .expect("serve dies")
        .expect("serve's status");
    {
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(status.signal(), Some(9), "{status:?}");
    }
    pending.abort();

    // Reopen the journal as a restarted serve would.
    use callgate_journal::Store as _;
    let path = dir.path().join("journal.db");
    let store = callgate_journal::SqliteStore::open(&path)
        .await
        .expect("the journal reopens after the crash");
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&path)
                .read_only(true),
        )
        .await
        .expect("open the journal read-only");
    let runs: Vec<String> = sqlx::query_scalar("SELECT DISTINCT run_id FROM journal_entries")
        .fetch_all(&pool)
        .await
        .expect("the run ids");
    pool.close().await;
    let hash = callgate_gate::args_hash(&arguments).to_string();
    let mut found = Vec::new();
    for run in &runs {
        let entries = store.entries(run).await.expect("a run's entries");
        callgate_journal::verify_chain(&entries)
            .unwrap_or_else(|error| panic!("{durability}: run {run}'s chain: {error}"));
        found.extend(entries.into_iter().filter(|e| {
            e.kind == callgate_journal::EntryKind::Decision
                && e.data["tool"] == "svc.wait"
                && e.data["args_hash"] == hash.as_str()
        }));
    }
    assert_eq!(
        found.len(),
        1,
        "{durability}: the dispatched call's decision after SIGKILL: {found:#?}"
    );
    assert_eq!(found[0].data["verdict"], "allow", "{:?}", found[0]);
}
