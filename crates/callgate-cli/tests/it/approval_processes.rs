//! APP-005 (#217): several processes on one store, from the architect's
//! review of #273 at `3b184df`.
//!
//! - **Finding 4:** only the process whose call waits journals that
//!   request's decision, and a wait expires only its own request. A process
//!   never writes into another process's run, so both keep working.
//! - **Ruling (b):** a second `serve` with the callback channel starts
//!   without the listener and warns, naming the address. The process holding
//!   the listener stores the answers it takes, and the waiting process picks
//!   them up from the store.
//! - **I3 and B5 on the call path (finding 3):** a process that can write the
//!   store but has no approval key, and marks a waiting request approved,
//!   makes no call.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_journal::{ApprovalState, ApprovalStore, SqliteStore};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

use crate::approval_flows::{
    Setup, answer, call_in_background, callback_setup, free_port, id_of, receiver,
    script_in_background, stop, text,
};

/// `serve --stdio` in `setup`'s directory with its stderr in `stderr`.
async fn serve_logging(setup: &Setup, stderr: &Path) -> (Child, Client) {
    let dir = setup.path();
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
        .stderr(std::fs::File::create(stderr).expect("stderr file"))
        .kill_on_drop(true);
    for (key, value) in Setup::env() {
        command.env(key, value);
    }
    let mut child = command.spawn().expect("start callgate serve");
    let transport =
        IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
            child.stdout.take().expect("stdout"),
            child.stdin.take().expect("stdin"),
        ));
    let started = tokio::time::timeout(
        Duration::from_secs(30),
        rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
    )
    .await;
    let logged = || std::fs::read_to_string(stderr).unwrap_or_default();
    let client = match started {
        Ok(Ok(client)) => client,
        Ok(Err(error)) => panic!("the second serve did not start ({error}): {}", logged()),
        Err(_) => panic!("no handshake in time: {}", logged()),
    };
    (child, client)
}

/// The script's output, from `execute_code`'s answer.
fn output(answer: &callgate_testkit::model::Answer) -> String {
    match answer {
        callgate_testkit::model::Answer::Result(result) => result
            .structured_content
            .as_ref()
            .and_then(|s| s["output"].as_str())
            .unwrap_or_default()
            .to_owned(),
        other => panic!("no result: {}", other.text()),
    }
}

// --- finding 4: a process journals only its own runs -------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_process_never_journals_into_another_processs_run() {
    // Serve B asks and goes away with its request pending. Serve A, on the
    // same store, asks and its request expires. A's wait expires only A's
    // own request: B's run gets no record from A, so no process ever appends
    // to a run it does not own (its chain index would go stale). B's lock
    // file is removed after the kill, so nothing proves B gone (#589,
    // criterion 3): B's run is held to its deadline, and no sweep of A's
    // ends it within this test.
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"3s\"", "");
    let (mut child_b, client_b) = setup.serve_with((), Revision::V2026_07_28).await;
    let _call_b = call_in_background(&client_b, "refund");
    let pending_b = setup.one_pending().await;
    let run_b = pending_b["run_id"].as_str().expect("run_id").to_owned();
    child_b.start_kill().expect("kill serve B");
    let _ = child_b.wait().await;
    drop(client_b);
    if let Ok(files) = std::fs::read_dir(setup.path().join("held")) {
        for file in files.flatten() {
            std::fs::remove_file(file.path()).expect("remove a lock file");
        }
    }
    let before = setup.approvals_of(&run_b);

    let (child_a, client_a) = setup.serve_with((), Revision::V2026_07_28).await;
    let answer = call_in_background(&client_a, "refund").await.expect("task");
    assert_eq!(
        answer.error_code().as_deref(),
        Some("approval_expired"),
        "{}",
        text(&answer)
    );
    stop(child_a, client_a).await;
    assert_eq!(
        setup.approvals_of(&run_b),
        before,
        "serve A journaled into serve B's run"
    );
}

// --- ruling (b) and finding 4: the listener in another process ------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_second_serve_starts_without_the_listener_and_its_call_is_answered() {
    // Two `serve`s of one project (two stdio clients), the callback channel
    // listed. A holds `listen`; B starts without it and warns, naming the
    // address. B's script asks; the receiver answers through A's listener;
    // A stores the answer, and B, whose call waits, picks it up, journals it
    // in its own run once, and goes on. Both then keep working.
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = callback_setup(&receiver, &listen, "[\"callback\", \"terminal\"]", "60s");
    let (child_a, client_a) = setup.serve_with((), Revision::V2026_07_28).await;
    let stderr_b = setup.path().join("serve-b.stderr");
    let (child_b, client_b) = serve_logging(&setup, &stderr_b).await;
    let warned = std::fs::read_to_string(&stderr_b).unwrap_or_default();
    assert!(
        warned.to_lowercase().contains("warn") && warned.contains(&listen),
        "serve B did not warn that another process holds {listen}: {warned}"
    );

    let script = script_in_background(
        &client_b,
        "print(svc.refund(order='o-1'))\nprint(svc.ping())\n",
    );
    let request: Value =
        serde_json::from_slice(&receiver.delivery(1).await.body).expect("a JSON request");
    let id = request["id"].as_str().expect("id").to_owned();
    let run_b = request["run_id"].as_str().expect("run_id").to_owned();
    let (status, body) = answer(&listen, &id, &json!({"id": id, "answer": "approve"})).await;
    assert_eq!(status, 204, "{body}");
    let done = tokio::time::timeout(Duration::from_secs(30), script)
        .await
        .expect("B's script went on")
        .expect("task");
    assert_eq!(output(&done), "refunded\npong\n", "{}", text(&done));

    // A keeps working too: its own ask, answered through the terminal.
    let call_a = call_in_background(&client_a, "refund");
    let pending: Vec<Value> = {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            let pending = setup.pending();
            if !pending.is_empty() || std::time::Instant::now() >= deadline {
                break pending;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    assert_eq!(pending.len(), 1, "{pending:?}");
    let id_a = id_of(&pending[0]);
    assert_eq!(
        setup.callgate(&["approvals", "approve", &id_a]).code,
        Some(0)
    );
    assert_eq!(text(&call_a.await.expect("task")), "refunded");

    stop(child_b, client_b).await;
    stop(child_a, client_a).await;
    let approvals = setup.approvals_of(&run_b);
    assert_eq!(approvals.len(), 1, "B's run: {approvals:?}");
    assert_eq!(approvals[0]["channel"], "callback", "{approvals:?}");
    assert_eq!(setup.received("refund"), 2);
}

// --- I3 and B5: a store writer without the key permits nothing ------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_store_writer_without_the_key_permits_nothing() {
    // A process that can write `journal.db` but holds no approval key marks
    // a waiting request approved. No token was signed, so the waiting call's
    // permit check refuses it, and nothing reaches `svc` (invariant I3,
    // threat B5).
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let call = call_in_background(&client, "refund");
    let id = id_of(&setup.one_pending().await);
    let store = SqliteStore::open(&setup.path().join("journal.db"))
        .await
        .expect("open the store");
    let mut row = store.approval(&id).await.expect("read").expect("the row");
    let now = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_millis(),
    )
    .expect("ms");
    row.state = ApprovalState::Approved;
    row.approver = Some("local".to_owned());
    row.channel = Some("terminal".to_owned());
    row.decided_ms = Some(now);
    assert!(store.decide_approval(&row, now).await.expect("decide"));

    let answer = tokio::time::timeout(Duration::from_secs(30), call)
        .await
        .expect("the call ended")
        .expect("task");
    assert!(
        answer.failed(),
        "a forged approval was taken: {}",
        text(&answer)
    );
    assert_eq!(
        setup.received("refund"),
        0,
        "a forged approval made the call"
    );
    stop(child, client).await;
}
