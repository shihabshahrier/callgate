//! #383, criterion 7 (A of the architect's review of #388 at `52dd9d12`):
//! `serve`'s stop shuts the dispatcher down, then waits up to `STOP_RUNS`
//! for the runs still under way. A run that goes on calling in that time
//! starts no server again and sends nothing: once the shutdown has begun,
//! the dispatcher gives no lease and starts no server, and the call is
//! answered `server_unavailable` (cause `stopping`).

use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use callgate_testkit::Revision;
use callgate_testkit::stdio::{Scenario, StdioMock};
use rmcp::RoleClient;
use rmcp::model::{CallToolRequestParams, ClientConfig};
use rmcp::service::RunningService;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::json;
use tokio::process::{Child, Command};

use crate::approval_flows::Setup as Keys;

const LIMIT: Duration = Duration::from_secs(60);

/// A call in flight when the stop comes (`hang` answers after a minute),
/// whose failure the script catches, then a call made after the servers
/// were shut down.
const CALLS_ON: &str = "try:\n    svc.hang()\nexcept Exception as error:\n    print('hang:', error)\n\
                        try:\n    print(svc.ping())\nexcept Exception as error:\n    print('ping:', error)\n";

fn svc() -> Scenario {
    let tool = |name: &str| {
        json!({"name": name, "description": format!("The {name} tool."),
               "inputSchema": {"type": "object"}})
    };
    Scenario::from_json(
        &json!({"name": "svc", "tools": [tool("hang"), tool("ping")],
                "responses": {"ping": {"text": "pong"},
                              "hang": {"delayed": {"delay_ms": 60_000, "then": {"text": "late"}}}}})
        .to_string(),
    )
    .expect("a valid scenario")
}

/// `svc` in code mode, every call allowed, no approval channel.
fn setup(dir: &Path, mock: &StdioMock) {
    let config = format!(
        "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
         [secrets]\nbackend = \"env\"\n\n\
         [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n\
         [[rule]]\nid = \"all\"\nverdict = \"allow\"\n",
        journal = format!("sqlite:{}", dir.join("journal.db").display()),
        command = mock.program().display().to_string(),
        args = mock.args(),
    );
    callgate_testkit::home::write_config(&dir.join("callgate.toml"), &config);
    let pinned = svc().server().expect("svc").listed_tools();
    std::fs::write(
        dir.join(callgate_testkit::home::LOCK_FILE),
        callgate_testkit::home::lock_text(&[("svc".to_owned(), pinned)]),
    )
    .expect("write the lock");
}

async fn serve(dir: &Path) -> (Child, RunningService<RoleClient, ClientConfig>) {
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
    for (key, value) in Keys::env() {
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
        rmcp::serve_client_with_lifecycle(
            crate::approval_mcp::answering_client(),
            transport,
            Revision::V2026_07_28.lifecycle(),
        ),
    )
    .await
    .expect("handshake in time")
    .expect("handshake with callgate serve --stdio");
    (child, client)
}

/// The `tools/call` requests `mock` got for `tool`.
fn received(mock: &StdioMock, tool: &str) -> usize {
    mock.requests()
        .iter()
        .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
        .count()
}

/// Whether process `pid` still runs: on Linux, from `/proc/<pid>/stat`, a
/// zombie or a dead process not counted. Elsewhere it cannot tell, and
/// says no.
fn still_runs(pid: u32) -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let state = stat
        .rsplit_once(')')
        .and_then(|(_, rest)| rest.trim_start().chars().next());
    !matches!(state, None | Some('Z' | 'X'))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_call_a_run_makes_after_the_stop_shut_its_servers_down_is_not_sent() {
    // A script's `hang` call is in flight when `serve` gets SIGTERM. The
    // stop shuts the dispatcher down, which ends the call; the script
    // catches that and calls `ping`, while the stop waits for its run. The
    // second call starts no server again and is not sent: it is answered
    // `server_unavailable`, the server was started once, and no process of
    // it is left once `serve` has exited.
    let dir = tempfile::tempdir().expect("dir");
    let mock = StdioMock::new(&svc());
    setup(dir.path(), &mock);
    let (mut child, client) = serve(dir.path()).await;
    let peer = client.peer().clone();
    let running = tokio::spawn(async move {
        peer.call_tool_once(
            CallToolRequestParams::new("execute_code")
                .with_arguments(crate::approval_mcp::object(json!({"code": CALLS_ON}))),
        )
        .await
    });
    let deadline = Instant::now() + LIMIT;
    while received(&mock, "hang") == 0 {
        assert!(Instant::now() < deadline, "the hang call was not sent");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let pid = child.id().expect("pid");
    let _ = std::process::Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
    let status = tokio::time::timeout(Duration::from_secs(30), child.wait())
        .await
        .expect("serve did not exit in 30 s after its stop")
        .expect("wait");
    running.abort();
    drop(client);
    assert!(status.success(), "serve exited with {status:?}");
    let left: Vec<u32> = mock
        .pids()
        .into_iter()
        .filter(|pid| still_runs(*pid))
        .collect();
    assert!(left.is_empty(), "processes of svc left: {left:?}");
    assert_eq!(
        received(&mock, "ping"),
        0,
        "the call after the shutdown was sent"
    );
    assert_eq!(
        mock.pids().len(),
        1,
        "svc was started again after the shutdown"
    );
    use callgate_journal::EntryKind;
    let entries = crate::support::journal_entries(dir.path()).await;
    let ping = entries
        .iter()
        .find(|entry| {
            entry.kind == EntryKind::Call
                && entry.data["tool"]
                    .as_str()
                    .is_some_and(|tool| tool.ends_with("ping"))
        })
        .unwrap_or_else(|| panic!("no record of the ping call: {entries:#?}"));
    // Refused at its lookup, the call's record has the code; refused as it
    // was to be sent, its result has it. The journal keeps no result's
    // text: the unit tests of `dispatch_error` check it.
    let code = if ping.data["status"] == "rejected" {
        ping.data["code"].clone()
    } else {
        entries
            .iter()
            .find(|entry| {
                entry.kind == EntryKind::Result
                    && entry.run_id == ping.run_id
                    && entry.data["sequence"] == ping.data["sequence"]
            })
            .unwrap_or_else(|| panic!("no result of the ping call: {entries:#?}"))
            .data["error_code"]
            .clone()
    };
    assert_eq!(code, "server_unavailable", "the ping call: {}", ping.data);
}
