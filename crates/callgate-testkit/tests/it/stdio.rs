//! The mock MCP server as a child process (`mock-mcp-server`): what CON-001
//! and CON-003 will start and restart.

use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{START_METHOD, Scenario, StdioMock, env_digest, mock_server_path};
use callgate_testkit::{Client, Outcome, Revision, connect_http};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use rstest::rstest;
use serde_json::{Value, json};
use tokio::io::AsyncBufReadExt;
use tokio::process::Child;

const LIMIT: Duration = Duration::from_secs(20);

fn github_scenario() -> Scenario {
    let fixture: Value =
        serde_json::from_str(include_str!("../fixtures/github-tools.json")).expect("fixture");
    Scenario::from_json(
        &json!({
            "name": "github",
            "tools": fixture["tools"],
            "responses": {
                "get_issue": {"json": {"number": 7, "title": "Crash on start", "state": "open"}},
                "create_issue": {"sequence": [{"tool_error": "rate limited"}, {"text": "created"}]}
            }
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

/// Starts the process and connects an rmcp client to its stdio.
async fn start(mock: &StdioMock, revision: Revision) -> (Child, Client) {
    let mut child = mock
        .command()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn mock-mcp-server");
    let stdout = child.stdout.take().expect("stdout");
    let stdin = child.stdin.take().expect("stdin");
    let transport =
        IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
            stdout, stdin,
        ));
    let client = tokio::time::timeout(
        LIMIT,
        rmcp::serve_client_with_lifecycle((), transport, revision.lifecycle()),
    )
    .await
    .expect("handshake within the limit")
    .expect("handshake");
    (child, client)
}

async fn call(client: &Client, tool: &'static str, args: Value) -> rmcp::model::CallToolResult {
    let Value::Object(map) = args else {
        panic!("arguments must be an object")
    };
    tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool).with_arguments(map)),
    )
    .await
    .expect("answer within the limit")
    .expect("tools/call")
}

async fn stop(child: &mut Child, client: Client) -> Option<i32> {
    drop(client);
    tokio::time::timeout(LIMIT, child.wait())
        .await
        .expect("the process ends when its client goes away")
        .expect("wait")
        .code()
}

#[test]
fn the_binary_is_found() {
    assert!(
        mock_server_path().is_file(),
        "{}",
        mock_server_path().display()
    );
}

#[rstest]
#[case::session(Revision::V2025_11_25)]
#[case::stateless(Revision::V2026_07_28)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serves_and_records_over_stdio(#[case] revision: Revision) {
    let mock = StdioMock::new(&github_scenario());
    let (mut child, client) = start(&mock, revision).await;

    let tools = client.list_all_tools().await.expect("tools/list");
    let issue = call(
        &client,
        "get_issue",
        json!({"owner": "acme", "repo": "api", "issue_number": 7}),
    )
    .await;
    let first = call(
        &client,
        "create_issue",
        json!({"owner": "acme", "repo": "api", "title": "t"}),
    )
    .await;
    let second = call(
        &client,
        "create_issue",
        json!({"owner": "acme", "repo": "api", "title": "t"}),
    )
    .await;
    let status = stop(&mut child, client).await;

    assert_eq!(tools.len(), 2);
    assert_eq!(
        issue.structured_content,
        Some(json!({"number": 7, "title": "Crash on start", "state": "open"}))
    );
    assert_eq!(first.is_error, Some(true));
    assert_ne!(second.is_error, Some(true));
    assert_eq!(status, Some(0), "a closed client is a clean exit");

    let requests = mock.requests();
    assert_eq!(requests[0].method, START_METHOD);
    let calls: Vec<_> = requests
        .iter()
        .filter(|r| r.method == "tools/call")
        .collect();
    assert_eq!(calls.len(), 3);
    assert_eq!(
        calls[0].arguments,
        Some(json!({"owner": "acme", "repo": "api", "issue_number": 7}))
    );
    assert!(calls.iter().all(|c| c.outcome == Some(Outcome::Result)));
    assert!(
        calls
            .iter()
            .all(|c| c.protocol.as_deref() == Some(revision.as_str()))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn records_environment_digests_never_values() {
    let mut scenario = github_scenario();
    scenario.record_env = vec!["GITHUB_TOKEN".into(), "NOT_SET_ANYWHERE".into()];
    let mock = StdioMock::new(&scenario);
    let mut command = mock.command();
    command
        .env("GITHUB_TOKEN", "ghp-CANARY-secret")
        .env_remove("NOT_SET_ANYWHERE");
    let child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn");

    // The start record is written before the handshake.
    let wait = async {
        loop {
            if !mock.requests().is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(LIMIT, wait)
        .await
        .expect("the start record appears");
    drop(child);

    let start = &mock.requests()[0];
    let env = &start.params.as_ref().expect("params")["env"];
    assert_eq!(env["GITHUB_TOKEN"], env_digest("ghp-CANARY-secret"));
    assert_eq!(env["NOT_SET_ANYWHERE"], Value::Null);
    let log = std::fs::read_to_string(mock.record_path()).expect("record file");
    assert!(
        !log.contains("CANARY"),
        "the record file holds an environment value"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crashes_after_the_configured_number_of_calls() {
    let mut scenario = github_scenario();
    scenario.crash = Some(callgate_testkit::stdio::Crash {
        after_calls: 2,
        exit_code: 3,
    });
    let mock = StdioMock::new(&scenario);
    let (mut child, client) = start(&mock, Revision::V2026_07_28).await;

    call(
        &client,
        "get_issue",
        json!({"owner": "acme", "repo": "api", "issue_number": 1}),
    )
    .await;
    call(
        &client,
        "get_issue",
        json!({"owner": "acme", "repo": "api", "issue_number": 2}),
    )
    .await;
    let third = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new("get_issue")),
    )
    .await
    .expect("the client notices the crash");

    assert!(third.is_err(), "the third call gets no answer: {third:?}");
    let status = tokio::time::timeout(LIMIT, child.wait())
        .await
        .expect("exit")
        .expect("wait");
    assert_eq!(status.code(), Some(3));
    let calls: Vec<_> = mock
        .requests()
        .into_iter()
        .filter(|r| r.method == "tools/call")
        .collect();
    assert_eq!(
        calls.len(),
        3,
        "the third call was recorded before the crash"
    );
    assert_eq!(calls[2].outcome, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hanging_tool_never_answers() {
    let mut scenario = github_scenario();
    scenario.responses.insert(
        "get_issue".into(),
        serde_json::from_value(json!("hang")).expect("hang"),
    );
    let mock = StdioMock::new(&scenario);
    let (mut child, client) = start(&mock, Revision::V2026_07_28).await;

    let answer = tokio::time::timeout(
        Duration::from_secs(2),
        client.call_tool(CallToolRequestParams::new("get_issue")),
    )
    .await;

    assert!(answer.is_err(), "a hanging tool answered: {answer:?}");
    let _ = child.start_kill();
    let calls: Vec<_> = mock
        .requests()
        .into_iter()
        .filter(|r| r.method == "tools/call")
        .collect();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].outcome, None,
        "a call without an answer has no outcome"
    );
}

#[rstest]
#[case::unknown_field(r#"{"name": "x", "tools": [], "colour": "blue"}"#, "colour")]
#[case::response_for_unknown_tool(
    r#"{"name": "x", "tools": [], "responses": {"ghost": {"text": "boo"}}}"#,
    "ghost"
)]
#[case::empty_name(r#"{"name": "", "tools": []}"#, "name")]
#[case::bad_response(r#"{"name": "x", "tools": [{"name": "t", "inputSchema": {"type": "object"}}], "responses": {"t": {"shout": "x"}}}"#, "shout")]
fn invalid_scenarios_are_usage_errors(#[case] text: &str, #[case] needle: &str) {
    let dir = std::env::temp_dir().join(format!(
        "callgate-bad-scenario-{}-{needle}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("scenario.json");
    std::fs::write(&path, text).expect("write");

    let output = std::process::Command::new(mock_server_path())
        .arg("--scenario")
        .arg(&path)
        .arg("--record")
        .arg(dir.join("record.jsonl"))
        .output()
        .expect("run");
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(needle), "{stderr}");
}

#[rstest]
#[case::session(Revision::V2025_11_25)]
#[case::stateless(Revision::V2026_07_28)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serves_http_as_a_process(#[case] revision: Revision) {
    let mock = StdioMock::new(&github_scenario());
    let mut child = mock
        .command()
        .args(["--http", "127.0.0.1:0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn");
    let mut lines = tokio::io::BufReader::new(child.stdout.take().expect("stdout")).lines();
    let first = tokio::time::timeout(LIMIT, lines.next_line())
        .await
        .expect("the URL line")
        .expect("read")
        .expect("a line");
    let url = first
        .strip_prefix("listening ")
        .expect("listening <url>")
        .to_owned();

    let client = connect_http(&url, revision).await.expect("connect");
    call(
        &client,
        "get_issue",
        json!({"owner": "acme", "repo": "api", "issue_number": 7}),
    )
    .await;
    drop(client);
    drop(child.stdin.take()); // closing stdin stops the server
    let status = tokio::time::timeout(LIMIT, child.wait())
        .await
        .expect("exit")
        .expect("wait");

    assert_eq!(status.code(), Some(0));
    let calls: Vec<_> = mock
        .requests()
        .into_iter()
        .filter(|r| r.method == "tools/call")
        .collect();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].channel, callgate_testkit::Channel::Http);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_legacy_only_process_falls_back_to_initialize() {
    let mut scenario = github_scenario();
    scenario.legacy_only = true;
    let mock = StdioMock::new(&scenario);
    let mut child = mock
        .command()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn");
    let transport =
        IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
            child.stdout.take().expect("stdout"),
            child.stdin.take().expect("stdin"),
        ));
    let auto = rmcp::service::ClientLifecycleMode::Auto {
        preferred_versions: vec![rmcp::model::ProtocolVersion::V_2026_07_28],
        legacy_version: Some(rmcp::model::ProtocolVersion::V_2025_11_25),
    };
    let client = tokio::time::timeout(
        LIMIT,
        rmcp::serve_client_with_lifecycle((), transport, auto),
    )
    .await
    .expect("within the limit")
    .expect("fallback to initialize");
    call(
        &client,
        "get_issue",
        json!({"owner": "acme", "repo": "api", "issue_number": 7}),
    )
    .await;
    stop(&mut child, client).await;

    let methods: Vec<String> = mock.requests().into_iter().map(|r| r.method).collect();
    assert_eq!(
        methods,
        [
            START_METHOD,
            "server/discover",
            "initialize",
            "notifications/initialized",
            "tools/call"
        ]
    );
}

async fn ping(client: &Client) -> Result<rmcp::model::ServerResult, rmcp::ServiceError> {
    client
        .send_request(rmcp::model::ClientRequest::PingRequest(Default::default()))
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn processes_of_a_restarted_server_share_one_record_file() {
    let mock = StdioMock::new(&github_scenario());
    for issue in [1, 2] {
        let (mut child, client) = start(&mock, Revision::V2026_07_28).await;
        call(
            &client,
            "get_issue",
            json!({"owner": "acme", "repo": "api", "issue_number": issue}),
        )
        .await;
        stop(&mut child, client).await;
    }

    let pids = mock.pids();
    assert_eq!(pids.len(), 2);
    assert_ne!(pids[0], pids[1]);
    let requests = mock.requests();
    let calls: Vec<_> = requests
        .iter()
        .filter(|r| r.method == "tools/call")
        .collect();
    assert_eq!(
        calls.len(),
        2,
        "both processes' calls are kept: {requests:#?}"
    );
    assert_eq!(
        calls[0].arguments.as_ref().expect("arguments")["issue_number"],
        1
    );
    assert_eq!(
        calls[1].arguments.as_ref().expect("arguments")["issue_number"],
        2
    );
    let starts: Vec<usize> = requests
        .iter()
        .enumerate()
        .filter(|(_, r)| r.method == START_METHOD)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        starts[0], 0,
        "each process's records follow its start record"
    );
    assert!(
        requests[starts[1]..]
            .iter()
            .any(|r| r.is_call_to("get_issue"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kill_ends_the_process_at_once() {
    let mock = StdioMock::new(&github_scenario());
    let (mut child, client) = start(&mock, Revision::V2026_07_28).await;
    call(
        &client,
        "get_issue",
        json!({"owner": "acme", "repo": "api", "issue_number": 7}),
    )
    .await;

    let pid = mock.pids()[0];
    assert_eq!(Some(pid), child.id());
    StdioMock::kill(pid);
    let status = tokio::time::timeout(LIMIT, child.wait())
        .await
        .expect("exit")
        .expect("wait");

    assert!(!status.success(), "{status}");
    let failed = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new("get_issue")),
    )
    .await
    .expect("the client notices");
    assert!(failed.is_err(), "a killed server answered: {failed:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frozen_server_answers_nothing_but_stays_alive() {
    let mut scenario = github_scenario();
    scenario.freeze_after_calls = Some(1);
    let mock = StdioMock::new(&scenario);
    // A 2025-era session, because 2026-07-28 has no `ping`.
    let (mut child, client) = start(&mock, Revision::V2025_11_25).await;

    call(
        &client,
        "get_issue",
        json!({"owner": "acme", "repo": "api", "issue_number": 1}),
    )
    .await;
    let before = ping(&client).await;
    assert!(before.is_ok(), "answers before the freeze: {before:?}");
    let frozen = tokio::time::timeout(
        Duration::from_millis(500),
        client.call_tool(CallToolRequestParams::new("get_issue")),
    )
    .await;
    let pinged = tokio::time::timeout(Duration::from_millis(500), ping(&client)).await;

    assert!(
        frozen.is_err(),
        "the call after the freeze was answered: {frozen:?}"
    );
    assert!(
        pinged.is_err(),
        "a ping after the freeze was answered: {pinged:?}"
    );
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "the process exited"
    );
    let calls: Vec<_> = mock
        .requests()
        .into_iter()
        .filter(|r| r.method == "tools/call")
        .collect();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].outcome, None);
    let _ = child.start_kill();
}

#[test]
fn args_name_the_scenario_and_the_record() {
    let mock = StdioMock::new(&github_scenario());
    let args = mock.args();

    assert_eq!(args[0], "--scenario");
    assert!(std::path::Path::new(&args[1]).is_file());
    assert_eq!(args[2], "--record");
    assert_eq!(std::path::Path::new(&args[3]), mock.record_path());
    assert_eq!(mock.program(), mock_server_path());
}
