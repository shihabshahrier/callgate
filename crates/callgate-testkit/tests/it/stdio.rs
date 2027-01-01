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
use serde_json::{Map, Value, json};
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

/// Runs the mock on scenario `text` with `extra` arguments, and returns its
/// exit code and stderr.
fn run_scenario(text: &str, extra: &[&str]) -> (Option<i32>, String) {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("scenario.json");
    std::fs::write(&path, text).expect("write");

    let output = std::process::Command::new(mock_server_path())
        .arg("--scenario")
        .arg(&path)
        .arg("--record")
        .arg(dir.path().join("record.jsonl"))
        .args(extra)
        .stdin(Stdio::null())
        .output()
        .expect("run");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[rstest]
#[case::unknown_field(r#"{"name": "x", "tools": [], "colour": "blue"}"#, "colour")]
#[case::response_for_unknown_tool(
    r#"{"name": "x", "tools": [], "responses": {"ghost": {"text": "boo"}}}"#,
    "ghost"
)]
#[case::empty_name(r#"{"name": "", "tools": []}"#, "name")]
#[case::bad_response(r#"{"name": "x", "tools": [{"name": "t", "inputSchema": {"type": "object"}}], "responses": {"t": {"shout": "x"}}}"#, "shout")]
#[case::exit_code_zero(
    r#"{"name": "x", "crash": {"after_calls": 1, "exit_code": 0}}"#,
    "1 to 255"
)]
#[case::exit_code_too_large(
    r#"{"name": "x", "crash": {"after_calls": 1, "exit_code": 256}}"#,
    "1 to 255"
)]
fn invalid_scenarios_are_usage_errors(#[case] text: &str, #[case] needle: &str) {
    let (code, stderr) = run_scenario(text, &[]);

    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains(needle), "{stderr}");
}

#[rstest]
#[case::crash(r#"{"name": "x", "crash": {"after_calls": 1, "exit_code": 3}}"#)]
#[case::freeze(r#"{"name": "x", "freeze_after_calls": 1}"#)]
fn crash_and_freeze_are_refused_over_http(#[case] text: &str) {
    let (code, stderr) = run_scenario(text, &["--http", "127.0.0.1:0"]);

    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("stdio only"), "{stderr}");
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
    mock.kill(pid);
    let status = tokio::time::timeout(LIMIT, child.wait())
        .await
        .expect("the killed process exits within the limit")
        .expect("wait");

    assert!(!status.success(), "{status}");
    let quit = tokio::time::timeout(LIMIT, client.waiting())
        .await
        .expect("the client notices the closed connection within the limit")
        .expect("the client task");
    assert!(
        matches!(quit, rmcp::service::QuitReason::Closed),
        "{quit:?}"
    );
}

/// The panic message of `f`, which must panic.
fn panic_message(f: impl FnOnce()) -> String {
    let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        .expect_err("it should have panicked");
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        .unwrap_or_default()
}

#[cfg(unix)]
#[test]
fn kill_refuses_a_process_that_is_not_this_mock() {
    let mock = StdioMock::new(&github_scenario());
    let mut other = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep");

    let message = panic_message(|| mock.kill(other.id()));

    let alive = other.try_wait().expect("try_wait").is_none();
    let _ = other.kill();
    let _ = other.wait();
    assert!(alive, "kill killed a process that is not the mock");
    assert!(
        message.contains("not one of this mock's processes"),
        "{message}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kill_of_a_process_that_has_exited_says_so() {
    let mock = StdioMock::new(&github_scenario());
    let (mut child, client) = start(&mock, Revision::V2026_07_28).await;
    let pid = mock.pids()[0];
    stop(&mut child, client).await;

    let message = panic_message(|| mock.kill(pid));

    assert!(message.contains("already exited"), "{message}");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mock_whose_parent_dies_exits() {
    // A frozen mock reads nothing, so only its parent's death can end it. The
    // parent is a shell that starts the mock in the background, with stdin
    // still open (held by this test), and exits once the mock has started
    // (its start record is written after it notes its parent).
    let mut scenario = github_scenario();
    scenario.freeze_after_calls = Some(0);
    let mock = StdioMock::new(&scenario);
    let mut shell = tokio::process::Command::new("sh")
        .arg("-c")
        // A background job's stdin is /dev/null unless redirected explicitly.
        .arg(concat!(
            r#"exec 3<&0; "$0" "$@" <&3 >/dev/null &"#,
            r#" while [ ! -s "$RECORD" ]; do sleep 0.05; done; exit 0"#
        ))
        .arg(mock_server_path())
        .args(mock.args())
        .env("RECORD", mock.record_path())
        .stdin(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn sh");
    let stdin = shell.stdin.take().expect("stdin");
    let exited = tokio::time::timeout(LIMIT, shell.wait())
        .await
        .expect("the shell exits")
        .expect("wait");
    assert!(exited.success(), "{exited}");

    let pid = tokio::time::timeout(LIMIT, async {
        loop {
            if let Some(&pid) = mock.pids().first() {
                return pid;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the mock starts");
    let gone = tokio::time::timeout(LIMIT, async {
        loop {
            // Exited: no such process, or a zombie nobody has reaped yet.
            let stat = std::process::Command::new("ps")
                .args(["-p", &pid.to_string(), "-o", "stat="])
                .output()
                .expect("ps");
            let stat = String::from_utf8_lossy(&stat.stdout);
            if stat.trim().is_empty() || stat.trim().starts_with('Z') {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    drop(stdin);

    assert!(gone.is_ok(), "the orphaned mock {pid} is still running");
}

/// One line of a record file, as process 7 writes it.
fn record_line(index: usize, method: &str) -> String {
    let mut request = callgate_testkit::Request::new(method);
    request.index = index;
    json!({"pid": 7, "request": request}).to_string()
}

#[test]
fn a_record_file_with_an_unterminated_last_line_reads_without_it() {
    let mock = StdioMock::new(&github_scenario());
    let start = record_line(0, START_METHOD);
    let call = record_line(1, "tools/call");
    std::fs::write(
        mock.record_path(),
        format!("{start}\n{call}\n{{\"pid\": 7, \"requ"),
    )
    .expect("write");

    let methods: Vec<String> = mock.requests().into_iter().map(|r| r.method).collect();

    assert_eq!(methods, [START_METHOD, "tools/call"]);
}

#[test]
fn a_record_file_with_a_broken_line_is_an_error_not_an_empty_log() {
    let mock = StdioMock::new(&github_scenario());
    let start = record_line(0, START_METHOD);
    std::fs::write(
        mock.record_path(),
        format!("{{\"pid\": 7, \"requ{start}\n{start}\n"),
    )
    .expect("write");

    let error = callgate_testkit::stdio::read_log(mock.record_path()).expect_err("a broken line");
    let message = panic_message(|| {
        mock.requests();
    });

    assert!(error.to_string().contains("line 1"), "{error}");
    assert!(message.contains("record file"), "{message}");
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn writes_scenario_lines_to_stderr_then_answers() {
    let scenario = Scenario::from_json(
        &json!({
            "name": "noisy",
            "tools": [{"name": "talk", "inputSchema": {"type": "object"}}],
            "responses": {
                "talk": {"stderr": {
                    "lines": [
                        {"text": "hello"},
                        {"env": {"prefix": "token=", "name": "NOISY_TOKEN"}},
                        {"env": {"prefix": "missing=", "name": "NOT_SET_ANYWHERE"}},
                        {"numbered": {"text": "line", "count": 3}}
                    ],
                    "then": {"text": "ok"}
                }}
            }
        })
        .to_string(),
    )
    .expect("a valid scenario");
    let mock = StdioMock::new(&scenario);
    let mut command = mock.command();
    command
        .env("NOISY_TOKEN", "tok-CANARY-noisy")
        .env_remove("NOT_SET_ANYWHERE")
        .stderr(Stdio::piped());
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn");
    let stderr = child.stderr.take().expect("stderr");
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
    .expect("handshake within the limit")
    .expect("handshake");

    let result = call(&client, "talk", json!({})).await;
    assert_eq!(
        result.content[0].as_text().map(|t| t.text.as_str()),
        Some("ok")
    );
    stop(&mut child, client).await;

    let mut lines = Vec::new();
    let mut reader = tokio::io::BufReader::new(stderr).lines();
    while let Some(line) = reader.next_line().await.expect("stderr") {
        lines.push(line);
    }
    let start = lines
        .iter()
        .position(|l| l == "hello")
        .unwrap_or_else(|| panic!("no hello on stderr: {lines:?}"));
    assert_eq!(
        lines[start..start + 6],
        [
            "hello",
            "token=tok-CANARY-noisy",
            "missing=NOT_SET_ANYWHERE is not set",
            "line 1",
            "line 2",
            "line 3",
        ],
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn records_every_environment_variable_by_digest_when_asked() {
    let mut scenario = github_scenario();
    scenario.record_all_env = true;
    let mock = StdioMock::new(&scenario);
    let mut command = mock.command();
    command
        .env_clear()
        .env("ONLY_THIS", "tok-CANARY-all-env")
        .env("AND_THIS", "plain");
    let child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn");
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
    let env = start.params.as_ref().expect("params")["env"]
        .as_object()
        .expect("env")
        .clone();
    let names = recorded_names(&env, std::env::consts::OS);
    assert_eq!(names, ["AND_THIS", "ONLY_THIS"], "{env:?}");
    assert_eq!(env["ONLY_THIS"], env_digest("tok-CANARY-all-env"));
    let log = std::fs::read_to_string(mock.record_path()).expect("record file");
    assert!(!log.contains("CANARY"), "the record file holds a value");
}

/// The name CoreFoundation sets in every process that loads it, on macOS.
const COREFOUNDATION_NAME: &str = "__CF_USER_TEXT_ENCODING";

/// The names of a start record's environment, but CoreFoundation's own on
/// macOS (#842). The mock loads CoreFoundation there when it is built in one
/// resolution with `callgate-mcp`, as the CI archive's build makes it: rmcp's
/// `reqwest` feature turns on reqwest's `rustls`, whose
/// `rustls-platform-verifier` links `core-foundation` on macOS. Built alone,
/// as nextest's setup script builds it, it does not. That name's value must
/// still be a digest, and every other name is kept.
fn recorded_names<'a>(env: &'a Map<String, Value>, system: &str) -> Vec<&'a str> {
    env.iter()
        .filter(|(name, value)| {
            let the_systems = system == "macos" && *name == COREFOUNDATION_NAME;
            if the_systems {
                let digest = value.as_str().unwrap_or_default();
                assert!(
                    digest.len() == 64
                        && digest
                            .bytes()
                            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                    "{name} is recorded as {value}, not as a digest"
                );
            }
            !the_systems
        })
        .map(|(name, _)| name.as_str())
        .collect()
}

/// #842: only macOS leaves a name out, only CoreFoundation's, and only when
/// its value is a digest.
#[test]
fn the_recorded_names_leave_out_corefoundations_own_on_macos_only() {
    let map = |pairs: &[(&str, Value)]| -> Map<String, Value> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.clone()))
            .collect()
    };
    let digest = json!(env_digest("0x1F5:0x0:0x0"));
    let with_it = map(&[
        ("AND_THIS", digest.clone()),
        ("ONLY_THIS", digest.clone()),
        (COREFOUNDATION_NAME, digest.clone()),
    ]);
    assert_eq!(recorded_names(&with_it, "macos"), ["AND_THIS", "ONLY_THIS"]);
    assert_eq!(
        recorded_names(&with_it, "linux"),
        ["AND_THIS", "ONLY_THIS", COREFOUNDATION_NAME]
    );
    let another = map(&[
        ("AND_THIS", digest.clone()),
        ("ONLY_THIS", digest.clone()),
        ("__CF_OTHER", digest.clone()),
    ]);
    assert_eq!(
        recorded_names(&another, "macos"),
        ["AND_THIS", "ONLY_THIS", "__CF_OTHER"]
    );
    for value in [
        json!("0x1F5:0x0:0x0"),
        json!(digest.as_str().map(str::to_uppercase)),
        json!(null),
    ] {
        let raw = map(&[(COREFOUNDATION_NAME, value.clone())]);
        let refused = std::panic::catch_unwind(|| recorded_names(&raw, "macos").len());
        assert!(refused.is_err(), "{value} is taken as a digest");
    }
}

/// #297: the `write_file` response writes the call's `content` to its
/// `path`, so I4's tests can check that a protected file stays unchanged
/// because callgate never sent the call, not because the mock ignores it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn write_file_writes_the_content_to_the_path() {
    let dir = tempfile::tempdir().expect("dir");
    let scenario = Scenario::from_json(
        &json!({"name": "fs",
                "tools": [{"name": "write_file", "description": "Writes a file.",
                           "inputSchema": {"type": "object"}}],
                "responses": {"write_file": "write_file"}})
        .to_string(),
    )
    .expect("scenario");
    let mock = StdioMock::new(&scenario);
    let (mut child, client) = start(&mock, Revision::V2026_07_28).await;
    let target = dir.path().join("note.txt");
    let wrote = call(
        &client,
        "write_file",
        json!({"path": target.display().to_string(), "content": "hello"}),
    )
    .await;
    let missing = call(&client, "write_file", json!({"path": 7})).await;
    stop(&mut child, client).await;
    assert_ne!(wrote.is_error, Some(true), "{wrote:?}");
    assert_eq!(std::fs::read_to_string(&target).expect("written"), "hello");
    assert_eq!(missing.is_error, Some(true), "{missing:?}");
}

/// CON-005: a scenario's `list_result` fields reach the client in every
/// page of the `tools/list` result: here the 2026-07-28 caching hints.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adds_its_list_result_fields_to_every_listing() {
    let tool = |name: &str| json!({"name": name, "inputSchema": {"type": "object"}});
    let mock = StdioMock::new(
        &Scenario::from_json(
            &json!({"name": "hinted", "tools": [tool("a"), tool("b")], "tools_page_size": 1,
                    "list_result": {"ttlMs": 60000, "cacheScope": "private"}})
            .to_string(),
        )
        .expect("a valid scenario"),
    );
    let (mut child, client) = start(&mock, Revision::V2026_07_28).await;
    let first = tokio::time::timeout(LIMIT, client.peer().list_tools(None))
        .await
        .expect("in time")
        .expect("the first page");
    let second = tokio::time::timeout(
        LIMIT,
        client.peer().list_tools(Some(
            rmcp::model::PaginatedRequestParams::default().with_cursor(first.next_cursor.clone()),
        )),
    )
    .await
    .expect("in time")
    .expect("the second page");
    for page in [&first, &second] {
        assert_eq!(page.ttl_ms, Some(60_000), "{page:?}");
        assert_eq!(
            page.cache_scope,
            Some(rmcp::model::CacheScope::Private),
            "{page:?}"
        );
    }
    stop(&mut child, client).await;
}

/// #692 (OPS-004), criterion 7: a mock in a container of its own listens on
/// another address than loopback, and then only for the host name it is
/// given; the default is unchanged.
#[rstest]
#[case::no_host(&["--http", "0.0.0.0:0"], "--http-host")]
#[case::no_http(&["--http-host", "mock"], "--http")]
#[case::not_an_address(&["--http", "mock:80", "--http-host", "mock"], "--http")]
#[case::empty_host(&["--http", "0.0.0.0:0", "--http-host", ""], "--http-host")]
fn ops_004_a_wider_address_needs_a_host_name(#[case] args: &[&str], #[case] needle: &str) {
    let (code, stderr) = run_scenario(r#"{"name": "x"}"#, args);

    assert_eq!(code, Some(2), "{stderr}");
    let error = stderr.lines().next().unwrap_or_default();
    assert!(error.contains(needle), "{stderr}");
}

/// #692 (OPS-004), criterion 7: it answers a request for that host, and
/// refuses one for any other, as it does on loopback.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_004_a_mock_on_a_wider_address_answers_to_its_host_name() {
    let mock = StdioMock::new(&github_scenario());
    let mut child = mock
        .command()
        .args(["--http", "0.0.0.0:0", "--http-host", "mock"])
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
    let port = first
        .strip_prefix("listening http://0.0.0.0:")
        .and_then(|rest| rest.strip_suffix("/mcp"))
        .expect("listening http://0.0.0.0:<port>/mcp");
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-11-25", "capabilities": {},
        "clientInfo": {"name": "t", "version": "0"}}})
    .to_string();
    let client = reqwest::Client::new();
    let mut statuses = Vec::new();
    for host in [format!("mock:{port}"), format!("other:{port}")] {
        let response = client
            .post(format!("http://127.0.0.1:{port}/mcp"))
            .header("host", host)
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(body.clone())
            .send()
            .await
            .expect("an answer");
        statuses.push(response.status().as_u16());
    }
    assert_eq!(statuses, [200, 403]);
}
