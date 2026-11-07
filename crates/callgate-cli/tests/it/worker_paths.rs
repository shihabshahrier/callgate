//! The worker found through symlinks, end to end (#144, EXE-002). `serve`
//! looks for `callgate-worker` next to its own executable; on macOS
//! `current_exe` gives the path as it was run, so a `callgate` started
//! through a linked directory (a Homebrew-style `bin/`) names its worker
//! through the link, and Seatbelt refuses it. The default scratch root is
//! `$TMPDIR`, which macOS keeps under `/var/folders`, a link into
//! `/private/var`. A script must run either way.
#![cfg(unix)]

use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use serde_json::json;

const LIMIT: Duration = Duration::from_secs(30);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exe_002_serve_started_through_a_symlinked_directory_runs_a_script() {
    let dir = tempfile::tempdir().expect("dir");
    // `callgate` and `callgate-worker` as cargo built them, through a link.
    let built = Path::new(env!("CARGO_BIN_EXE_callgate"))
        .canonicalize()
        .expect("callgate's canonical path");
    let bin = dir.path().join("linked-bin");
    symlink(built.parent().expect("callgate's directory"), &bin).expect("link");
    // A temporary directory through a link, as macOS's `$TMPDIR` is.
    let real_tmp = dir.path().join("real-tmp");
    std::fs::create_dir(&real_tmp).expect("tmp");
    let tmp = dir.path().join("linked-tmp");
    symlink(&real_tmp, &tmp).expect("link");

    let svc = StdioMock::new(
        &Scenario::from_json(
            &json!({"name": "svc",
                    "tools": [{"name": "ping", "description": "Answers pong.",
                               "inputSchema": {"type": "object"}}],
                    "responses": {"ping": {"text": "pong"}}})
            .to_string(),
        )
        .expect("svc"),
    );
    let args: Vec<String> = svc.args().iter().map(|a| format!("{a:?}")).collect();
    callgate_testkit::home::write_config(
        &dir.path().join("callgate.toml"),
        &format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {:?}\n\n[server.svc]\ncommand = {:?}\nargs = [{}]\n\n[[rule]]\nid = \"all\"\ntools = [\"svc.ping\"]\nverdict = \"allow\"\n",
            format!("sqlite:{}", dir.path().join("journal.db").display()),
            svc.program().display().to_string(),
            args.join(", ")
        ),
    );

    let mut child = tokio::process::Command::new(bin.join("callgate"))
        .args(["serve", "--stdio"])
        .current_dir(dir.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir.path())
        .env("TMPDIR", &tmp)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("serve");
    let transport = rmcp::transport::IntoTransport::<
        rmcp::RoleClient,
        std::io::Error,
        rmcp::transport::async_rw::TransportAdapterAsyncRW,
    >::into_transport((
        child.stdout.take().expect("stdout"),
        child.stdin.take().expect("stdin"),
    ));
    let client = tokio::time::timeout(
        LIMIT,
        rmcp::serve_client_with_lifecycle(
            (),
            transport,
            callgate_testkit::Revision::V2026_07_28.lifecycle(),
        ),
    )
    .await
    .expect("handshake in time")
    .expect("handshake");
    let mut request = rmcp::model::CallToolRequestParams::new("execute_code");
    request.arguments = json!({"code": "print(6 * 7)"}).as_object().cloned();
    let answer = tokio::time::timeout(LIMIT, client.call_tool(request))
        .await
        .expect("an answer in time")
        .expect("execute_code");
    let text = serde_json::to_string(&answer).expect("json");
    drop(client);
    let _ = tokio::time::timeout(LIMIT, child.wait()).await;
    assert_ne!(
        answer.is_error,
        Some(true),
        "the script did not run: {text}"
    );
    assert!(
        text.contains("42"),
        "the script's output is not in the answer: {text}"
    );
}
