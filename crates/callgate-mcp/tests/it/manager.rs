//! CON-003: the connection manager. Lazy start, health checks, restart of
//! crashed stdio servers, per-server timeouts and concurrency limits.
//!
//! Acceptance (requirements.md): a stdio server killed mid-session is
//! restarted on the next call; a call to a hung server fails with a timeout
//! error naming the server within the configured limit; concurrency above
//! the limit queues rather than fails. Details proposed on #18: lazy start,
//! no retry of a call whose server died under it, `notifications/cancelled`
//! after a timeout, health probes (`ping` on 2025-era connections,
//! `server/discover` on 2026-07-28), the queue wait not counting toward the
//! timeout, and a crash-loop backoff.

use std::time::{Duration, Instant};

use callgate_mcp::{Dispatcher, Health, ServerConfig};
use callgate_testkit::stdio::{Crash, Scenario, StdioMock};
use callgate_testkit::{MockServer, Response};
use rstest::rstest;
use serde_json::{Value, json};

use crate::support::{
    LIMIT, call, github_mock, github_process, issue, permit, stdio_config, within,
};

fn issue_number(n: u64) -> Value {
    json!({"owner": "acme", "repo": "api", "issue_number": n})
}

/// Calls `github.get_issue` for issue `n`.
async fn get_issue(
    dispatcher: &Dispatcher,
    n: u64,
) -> Result<rmcp::model::CallToolResult, callgate_mcp::DispatchError> {
    let call = call("github.get_issue", issue_number(n));
    let permit = permit(&call).await;
    within(dispatcher.call(permit, call)).await
}

/// A GitHub stdio scenario with `change` applied.
fn github_scenario(change: impl FnOnce(&mut Scenario)) -> StdioMock {
    let mut scenario = Scenario::from_json(
        &json!({
            "name": "github",
            "tools": crate::support::github_tools(),
            "responses": {"get_issue": {"json": issue()}}
        })
        .to_string(),
    )
    .expect("a valid scenario");
    change(&mut scenario);
    StdioMock::new(&scenario)
}

/// How long a frozen server is given to answer before it counts as hung.
/// Starting a server and calling it must also fit, so it is generous: on a
/// loaded machine a start takes far longer than an idle one (#96).
const HUNG_AFTER: Duration = Duration::from_secs(3);

/// Whether process `pid` still exists.
fn running(pid: u32) -> bool {
    #[cfg(unix)]
    let found = std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success());
    #[cfg(windows)]
    let found = std::process::Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/NH"])
        .output()
        .is_ok_and(|out| String::from_utf8_lossy(&out.stdout).contains(&pid.to_string()));
    found
}

/// Waits until process `pid` has exited, failing the test after [`LIMIT`].
/// An event to wait for, not a time: how long it takes depends on the load.
async fn exited(pid: u32) {
    let deadline = Instant::now() + LIMIT;
    while running(pid) {
        assert!(
            Instant::now() < deadline,
            "process {pid} still runs after {LIMIT:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The issue numbers of the calls each process received, process by process.
fn calls_per_process(mock: &StdioMock) -> Vec<Vec<u64>> {
    let mut processes: Vec<Vec<u64>> = Vec::new();
    for request in mock.requests() {
        if request.method == callgate_testkit::stdio::START_METHOD {
            processes.push(Vec::new());
        } else if request.method == "tools/call" {
            let n = request
                .arguments
                .as_ref()
                .and_then(|a| a["issue_number"].as_u64())
                .expect("an issue number");
            processes.last_mut().expect("a start record first").push(n);
        }
    }
    processes
}

// --- lazy start --------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_stdio_server_starts_at_first_use_and_is_reused() {
    let mock = github_process(false);
    let dispatcher = Dispatcher::new(vec![stdio_config("github", &mock)]).expect("a valid config");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(mock.pids().is_empty(), "started before first use");

    within(dispatcher.list_tools("github"))
        .await
        .expect("tools/list");
    for n in 1..=3 {
        get_issue(&dispatcher, n).await.expect("tools/call");
    }

    assert_eq!(mock.pids().len(), 1, "one process for every request");
    assert_eq!(calls_per_process(&mock), [vec![1, 2, 3]]);
    within(dispatcher.shutdown()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_http_server_is_not_contacted_before_first_use() {
    let server = github_mock(false);
    let http = server.serve_http().await.expect("serve");
    let dispatcher =
        Dispatcher::new(vec![ServerConfig::http("github", http.url())]).expect("a valid config");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        server.recorder().requests().is_empty(),
        "contacted before first use"
    );

    get_issue(&dispatcher, 1).await.expect("tools/call");

    assert_eq!(server.recorder().calls_to("get_issue").len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_only_the_server_used_is_started() {
    let github = github_process(false);
    let other = github_process(false);
    let dispatcher = Dispatcher::new(vec![
        stdio_config("github", &github),
        stdio_config("other", &other),
    ])
    .expect("a valid config");

    get_issue(&dispatcher, 1).await.expect("tools/call");

    assert_eq!(github.pids().len(), 1);
    assert!(other.pids().is_empty(), "an unused server was started");
    within(dispatcher.shutdown()).await;
}

// --- restart -----------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_a_killed_stdio_server_is_restarted_on_the_next_call() {
    let mock = github_process(false);
    let dispatcher = Dispatcher::new(vec![stdio_config("github", &mock)]).expect("a valid config");
    get_issue(&dispatcher, 1).await.expect("first call");
    let first = mock.pids()[0];

    mock.kill(first);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let result = get_issue(&dispatcher, 2)
        .await
        .expect("the next call succeeds");

    assert_eq!(result.structured_content, Some(issue()));
    let pids = mock.pids();
    assert_eq!(pids.len(), 2, "{pids:?}");
    assert_ne!(pids[1], first);
    assert_eq!(calls_per_process(&mock), [vec![1], vec![2]]);
    within(dispatcher.shutdown()).await;
}

/// #691: a stdio server that prints a line that is not JSON on its stdout,
/// before each result, as MCP-Universe's `yfinance` server does on an error.
/// callgate drops the line (rmcp logs it at `debug` only: "Ignoring
/// unparsable incoming message"), the call gets the server's answer, and the
/// connection stays: no code, no restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_a_line_on_a_servers_stdout_that_is_not_json_is_dropped() {
    let mock = github_scenario(|s| {
        s.stdout_before_results = Some("Error: getting the issue: not found".into());
    });
    let dispatcher = Dispatcher::new(vec![stdio_config("github", &mock)]).expect("a valid config");

    let first = get_issue(&dispatcher, 1)
        .await
        .expect("the first call is answered");
    let second = get_issue(&dispatcher, 2)
        .await
        .expect("the second call is answered");

    assert_eq!(first.structured_content, Some(issue()));
    assert_eq!(second.structured_content, Some(issue()));
    assert_eq!(mock.pids().len(), 1, "the server was started again");
    within(dispatcher.shutdown()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_a_crash_during_a_call_fails_that_call_without_retrying_it() {
    let mock = github_scenario(|s| {
        s.crash = Some(Crash {
            after_calls: 1,
            exit_code: 3,
        });
    });
    let dispatcher = Dispatcher::new(vec![stdio_config("github", &mock)]).expect("a valid config");

    get_issue(&dispatcher, 1).await.expect("first call");
    let error = get_issue(&dispatcher, 2)
        .await
        .expect_err("the server died during the call");
    let third = get_issue(&dispatcher, 3)
        .await
        .expect("the next call restarts the server");

    assert_eq!(error.code(), "server_unavailable");
    assert_eq!(error.server(), Some("github"));
    assert!(error.to_string().contains("github"), "{error}");
    assert_eq!(third.structured_content, Some(issue()));
    // Call 2 reached the first process, which died before answering. Its
    // outcome is unknown, so it is not sent again to the second process.
    assert_eq!(calls_per_process(&mock), [vec![1, 2], vec![3]]);
    within(dispatcher.shutdown()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_a_crash_loop_backs_off_instead_of_respawning() {
    // Every process exits at its first call.
    let mock = github_scenario(|s| {
        s.crash = Some(Crash {
            after_calls: 0,
            exit_code: 1,
        });
    });
    let dispatcher = Dispatcher::new(vec![stdio_config("github", &mock)]).expect("a valid config");

    for n in 1..=3 {
        let error = get_issue(&dispatcher, n)
            .await
            .expect_err("the process crashes");
        assert_eq!(error.code(), "server_unavailable");
    }
    let started = Instant::now();
    let error = get_issue(&dispatcher, 4).await.expect_err("backing off");

    assert_eq!(error.code(), "server_unavailable");
    assert!(error.to_string().contains("github"), "{error}");
    assert_eq!(
        mock.pids().len(),
        3,
        "a fourth process started during the backoff"
    );
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "the error waits for the backoff"
    );
    within(dispatcher.shutdown()).await;
}

// --- timeouts ----------------------------------------------------------------------

#[rstest]
#[case::stdio(true)]
#[case::http(false)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_a_hung_call_times_out_naming_the_server_within_the_limit(#[case] stdio: bool) {
    // The server's one timeout bounds its start too, which this test makes
    // first (`list_tools`). 5 s, so the start fits on a box at a load of 50
    // (#358, as #267 did for the neighbouring tests); the hung call waits it
    // out.
    let limit = Duration::from_secs(5);
    let process = github_scenario(|s| {
        s.responses.insert(
            "get_issue".into(),
            serde_json::from_value(json!("hang")).expect("hang"),
        );
    });
    let server = github_mock(false);
    server.set_response(
        "get_issue",
        Response::delayed(Duration::from_secs(3600), Response::json(issue())),
    );
    let http = server.serve_http().await.expect("serve");
    let config = if stdio {
        stdio_config("github", &process)
    } else {
        ServerConfig::http("github", http.url())
    };
    let dispatcher = Dispatcher::new(vec![config.timeout(limit)]).expect("a valid config");
    within(dispatcher.list_tools("github"))
        .await
        .expect("connected");

    let started = Instant::now();
    let error = get_issue(&dispatcher, 1).await.expect_err("a timeout");
    let took = started.elapsed();

    assert_eq!(error.code(), "timeout");
    assert_eq!(error.server(), Some("github"));
    assert!(error.to_string().contains("github"), "{error}");
    assert!(took >= limit, "gave up early: {took:?}");
    // With a margin that holds on a loaded box (#267).
    assert!(took < limit + Duration::from_secs(5), "too late: {took:?}");
    // On stdio the server is told that callgate gave up on the request. (A
    // stateless 2026-07-28 HTTP request is cancelled by closing it instead.)
    if stdio {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let requests = process.requests();
            if requests
                .iter()
                .any(|r| r.method == "notifications/cancelled")
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "no notifications/cancelled: {requests:#?}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    within(dispatcher.shutdown()).await;
}

/// A server that never answers its handshake (a wrong command, a wrapper
/// waiting on a prompt) must not hold its callers, or the next caller,
/// beyond the server's timeout: the limit covers starting the server too.
/// Past it, the server is unavailable, and the error says it did not
/// answer within its `timeout` (#477, criterion 3); `timeout` is a call's
/// code.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_a_server_that_never_answers_its_handshake_times_out() {
    let limit = Duration::from_millis(500);
    let dispatcher = Dispatcher::new(vec![
        ServerConfig::stdio("mute", "/bin/sleep")
            .args(["3600"])
            .timeout(limit),
    ])
    .expect("a valid config");

    for attempt in 0..2 {
        let started = Instant::now();
        let error = within(dispatcher.list_tools("mute"))
            .await
            .expect_err("no handshake");
        let took = started.elapsed();

        assert_eq!(
            error.code(),
            "server_unavailable",
            "attempt {attempt}: {error}"
        );
        assert!(
            error
                .to_string()
                .contains("it did not answer within 0.5 s (`timeout`)"),
            "attempt {attempt}: {error}"
        );
        assert_eq!(error.server(), Some("mute"));
        // Within the timeout, with a margin that holds on a loaded box
        // (#267); `within`'s 20 s would catch a caller that waits forever.
        assert!(
            took < limit + Duration::from_secs(5),
            "attempt {attempt} waited {took:?}"
        );
    }
    within(dispatcher.shutdown()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_a_hung_tool_does_not_stop_the_server() {
    let mock = github_scenario(|s| {
        s.responses.insert(
            "get_issue".into(),
            serde_json::from_value(json!("hang")).expect("hang"),
        );
    });
    // The timeout is the server's, so the healthy call gets it too: 5 s, so
    // that call answers in time on a loaded box (#267). The hung one waits
    // it out.
    let dispatcher = Dispatcher::new(vec![
        stdio_config("github", &mock).timeout(Duration::from_secs(5)),
    ])
    .expect("a valid config");

    let error = get_issue(&dispatcher, 1).await.expect_err("a timeout");
    assert_eq!(error.code(), "timeout", "{error}");
    let call = call(
        "github.create_issue",
        json!({"owner": "acme", "repo": "api", "title": "t"}),
    );
    let permit = permit(&call).await;
    within(dispatcher.call(permit, call))
        .await
        .expect("another tool still answers");

    assert_eq!(
        mock.pids().len(),
        1,
        "the process was replaced after a tool timed out"
    );
    within(dispatcher.shutdown()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_timeouts_are_per_server() {
    let answer_after = Duration::from_millis(800);
    let slow = |name: &str| {
        MockServer::builder(name)
            .tools_from_json(json!({"tools": crate::support::github_tools()}))
            .expect("tools")
            .respond(
                "get_issue",
                Response::delayed(answer_after, Response::json(issue())),
            )
            .build()
    };
    let (patient, impatient) = (slow("patient"), slow("impatient"));
    let (patient_http, impatient_http) = (
        patient.serve_http().await.expect("serve"),
        impatient.serve_http().await.expect("serve"),
    );
    let dispatcher = Dispatcher::new(vec![
        ServerConfig::http("patient", patient_http.url()).timeout(Duration::from_secs(5)),
        ServerConfig::http("impatient", impatient_http.url()).timeout(Duration::from_millis(300)),
    ])
    .expect("a valid config");

    let ok = call("patient.get_issue", issue_number(1));
    let permit_ok = permit(&ok).await;
    let late = call("impatient.get_issue", issue_number(1));
    let permit_late = permit(&late).await;
    let (ok, late) = tokio::join!(
        within(dispatcher.call(permit_ok, ok)),
        within(dispatcher.call(permit_late, late)),
    );

    assert_eq!(
        ok.expect("within its 5 s").structured_content,
        Some(issue())
    );
    let error = late.expect_err("over its 300 ms");
    assert_eq!(error.code(), "timeout");
    assert_eq!(error.server(), Some("impatient"));
}

// --- concurrency -------------------------------------------------------------------

/// Arrival times at the server of every `get_issue` call, sorted.
fn arrivals(server: &MockServer) -> Vec<Duration> {
    let mut times: Vec<Duration> = server
        .recorder()
        .requests()
        .into_iter()
        .filter(|r| r.is_call_to("get_issue"))
        .map(|r| r.received_at)
        .collect();
    times.sort();
    times
}

/// Fires `count` calls to `server_name.get_issue` at once and waits for all.
async fn burst(
    dispatcher: &Dispatcher,
    server_name: &str,
    count: u64,
) -> Vec<Result<rmcp::model::CallToolResult, callgate_mcp::DispatchError>> {
    let mut calls = Vec::new();
    for n in 1..=count {
        let call = call(&format!("{server_name}.get_issue"), issue_number(n));
        let permit = permit(&call).await;
        calls.push((permit, call));
    }
    let futures = calls
        .into_iter()
        .map(|(permit, call)| dispatcher.call(permit, call));
    within(futures_util::future::join_all(futures)).await
}

fn slow_github(delay: Duration) -> MockServer {
    let server = github_mock(false);
    server.set_response(
        "get_issue",
        Response::delayed(delay, Response::json(issue())),
    );
    server
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_003_calls_above_the_concurrency_limit_queue_rather_than_fail() {
    let delay = Duration::from_millis(300);
    let server = slow_github(delay);
    let http = server.serve_http().await.expect("serve");
    let dispatcher = Dispatcher::new(vec![
        ServerConfig::http("github", http.url())
            .concurrency(2)
            .timeout(Duration::from_secs(5)),
    ])
    .expect("a valid config");

    let results = burst(&dispatcher, "github", 6).await;

    for result in &results {
        assert!(result.is_ok(), "a call over the limit failed: {result:?}");
    }
    let times = arrivals(&server);
    assert_eq!(times.len(), 6);
    // At most 2 in flight: each call arrives no earlier than one answer after
    // the call two places before it.
    for k in 2..times.len() {
        let gap = times[k] - times[k - 2];
        assert!(
            gap >= delay - Duration::from_millis(50),
            "3 calls in flight: {times:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_003_waiting_in_the_queue_does_not_count_toward_the_timeout() {
    // 5 calls of 1.5 s through 1 slot: the last waits at least 6 s in the
    // queue, longer than the 5 s timeout, and still succeeds. Each call's own
    // 1.5 s leaves 3.5 s of the timeout for a loaded box (#267); load only
    // makes the queue longer.
    let timeout = Duration::from_secs(5);
    let server = slow_github(Duration::from_millis(1500));
    let http = server.serve_http().await.expect("serve");
    let dispatcher = Dispatcher::new(vec![
        ServerConfig::http("github", http.url())
            .concurrency(1)
            .timeout(timeout),
    ])
    .expect("a valid config");

    let results = burst(&dispatcher, "github", 5).await;

    for result in &results {
        assert!(result.is_ok(), "{result:?}");
    }
    // The last call did queue past the timeout: it reached the server more
    // than 5 s after the first.
    let times = arrivals(&server);
    assert_eq!(times.len(), 5);
    assert!(
        times[4] - times[0] > timeout,
        "the last call queued less than the timeout: {times:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_003_concurrency_limits_are_per_server() {
    let delay = Duration::from_millis(400);
    let (a, b) = (slow_github(delay), slow_github(delay));
    let (a_http, b_http) = (
        a.serve_http().await.expect("serve"),
        b.serve_http().await.expect("serve"),
    );
    let dispatcher = Dispatcher::new(vec![
        ServerConfig::http("a", a_http.url()).concurrency(1),
        ServerConfig::http("b", b_http.url()).concurrency(1),
    ])
    .expect("a valid config");

    let (first, second) = tokio::join!(burst(&dispatcher, "a", 1), burst(&dispatcher, "b", 1));
    assert!(first[0].is_ok() && second[0].is_ok());

    // The calls overlap at the servers: the one that arrived second arrived
    // before the first was answered. Measured where the calls run, so the
    // time to start two sessions does not count (#151); run one after the
    // other, the second would arrive only after the first's 400 ms.
    let window = |server: &MockServer| {
        let call = server
            .recorder()
            .requests()
            .into_iter()
            .find(|r| r.is_call_to("get_issue"))
            .expect("the call reached the server");
        (
            call.arrived.expect("arrived"),
            call.answered.expect("answered"),
        )
    };
    let ((a_in, a_out), (b_in, b_out)) = (window(&a), window(&b));
    let last_in = a_in.max(b_in);
    let first_out = a_out.min(b_out);
    assert!(
        last_in < first_out,
        "the two servers' calls ran one after the other: the second arrived {:?} after the \
         first was answered",
        last_in.saturating_duration_since(first_out)
    );
}

// --- health checks -----------------------------------------------------------------

#[rstest]
#[case::stateless_2026(false)]
#[case::session_2025(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_health_finds_a_hung_server_and_it_is_replaced(#[case] legacy: bool) {
    let mock = github_scenario(|s| {
        s.legacy_only = legacy;
        s.freeze_after_calls = Some(1);
    });
    let dispatcher = Dispatcher::new(vec![stdio_config("github", &mock).timeout(HUNG_AFTER)])
        .expect("a valid config");
    assert_eq!(
        within(dispatcher.health("github")).await.expect("known"),
        Health::NotStarted
    );
    assert!(mock.pids().is_empty(), "a health check started the server");

    get_issue(&dispatcher, 1).await.expect("first call");
    assert_eq!(
        within(dispatcher.health("github")).await.expect("known"),
        Health::Healthy
    );
    get_issue(&dispatcher, 2)
        .await
        .expect_err("the server froze");
    let health = within(dispatcher.health("github")).await.expect("known");
    assert!(matches!(health, Health::Unhealthy { .. }), "{health:?}");
    exited(mock.pids()[0]).await;

    // Had the call gone to the hung process, it would have failed: no call
    // is sent twice. Its success on a second process is the proof.
    get_issue(&dispatcher, 3)
        .await
        .expect("a new process answers");
    assert_eq!(mock.pids().len(), 2);
    assert_eq!(calls_per_process(&mock), [vec![1, 2], vec![3]]);
    within(dispatcher.shutdown()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_health_checks_run_on_their_own() {
    let mock = github_scenario(|s| s.freeze_after_calls = Some(1));
    let dispatcher = Dispatcher::new(vec![stdio_config("github", &mock).timeout(HUNG_AFTER)])
        .expect("a valid config")
        .with_health_interval(Duration::from_millis(200));

    get_issue(&dispatcher, 1).await.expect("first call");
    get_issue(&dispatcher, 2)
        .await
        .expect_err("the server froze");
    // Nobody asks: only the periodic check can stop the hung process, and
    // nothing else ends it (it reads nothing more, so it never sees EOF).
    exited(mock.pids()[0]).await;
    get_issue(&dispatcher, 3)
        .await
        .expect("a new process answers");

    assert_eq!(calls_per_process(&mock), [vec![1, 2], vec![3]]);
    within(dispatcher.shutdown()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_health_of_an_unknown_server_is_an_error() {
    let dispatcher = Dispatcher::new(Vec::new()).expect("an empty config");

    let error = within(dispatcher.health("github"))
        .await
        .expect_err("unknown");

    assert_eq!(error.code(), "unknown_server");
}

// --- shutdown ----------------------------------------------------------------------

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_003_shutdown_stops_stdio_processes() {
    let mock = github_process(false);
    let dispatcher = Dispatcher::new(vec![stdio_config("github", &mock)]).expect("a valid config");
    get_issue(&dispatcher, 1).await.expect("first call");
    let pid = mock.pids()[0];

    within(dispatcher.shutdown()).await;

    let alive = std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(std::process::Stdio::null())
        .status()
        .expect("kill -0")
        .success();
    assert!(!alive, "process {pid} still runs after shutdown");
}

// --- a server's stderr at shutdown ---------------------------------------------------

/// A process-wide `tracing` subscriber that counts the events whose message
/// holds [`DRAIN_MARK`]: the server's stderr lines as callgate logs them.
mod logged {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tracing::field::{Field, Visit};
    use tracing::{Event, Metadata, Subscriber, span};

    pub static LINES: AtomicUsize = AtomicUsize::new(0);

    struct Counter;
    struct Message(String);

    impl Visit for Message {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0 = format!("{value:?}");
            }
        }
    }

    impl Subscriber for Counter {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }
        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
        fn event(&self, event: &Event<'_>) {
            let mut message = Message(String::new());
            event.record(&mut message);
            if message.0.contains(super::DRAIN_MARK) {
                LINES.fetch_add(1, Ordering::SeqCst);
            }
        }
        fn enter(&self, _: &span::Id) {}
        fn exit(&self, _: &span::Id) {}
    }

    pub fn install() {
        let _ = tracing::subscriber::set_global_default(Counter);
    }
}

const DRAIN_MARK: &str = "drain-140-line";

/// A redactor that holds the first line until [`open`](Self::open), and with
/// it the drain that logs a server's lines. It then takes no time.
#[derive(Default)]
struct HeldRedactor {
    open: std::sync::Mutex<bool>,
    opened: std::sync::Condvar,
}

impl HeldRedactor {
    fn open(&self) {
        *self.open.lock().expect("the gate") = true;
        self.opened.notify_all();
    }
}

impl callgate_mcp::LineRedactor for HeldRedactor {
    fn redact(&self, line: &str) -> String {
        // The drain runs on one of the runtime's threads: its other work,
        // `shutdown`'s included, moves to another while this one is held.
        tokio::task::block_in_place(|| {
            let open = self.open.lock().expect("the gate");
            drop(
                self.opened
                    .wait_while(open, |open| !*open)
                    .expect("the gate"),
            );
        });
        line.to_owned()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_003_shutdown_returns_once_every_stderr_line_is_logged() {
    // #140's design review (optional item): `Dispatcher::shutdown` waits for
    // each server's stderr to be read and logged. The server writes 10
    // stderr lines as it exits, so only after `shutdown` has closed its
    // input, and the redactor holds the first. While it does, `shutdown` has
    // only the logging left to wait for, so it must not have returned after
    // 500 ms. Then the lines are let go, inside the 2 s that `shutdown`
    // waits, and all 10 are logged when it returns. How fast a line is
    // logged decides nothing: a row that raced it failed on a busy machine
    // (#725).
    use std::sync::atomic::Ordering;

    logged::install();
    let mock = github_scenario(|_| {});
    let quoted: Vec<String> = std::iter::once(mock.program().display().to_string())
        .chain(mock.args().iter().cloned())
        .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
        .collect();
    let script = format!(
        "{}\ni=1\nwhile [ \"$i\" -le 10 ]; do\n  echo \"{DRAIN_MARK} $i\" >&2\n  i=$((i + 1))\ndone\n",
        quoted.join(" ")
    );
    let held = std::sync::Arc::new(HeldRedactor::default());
    let dispatcher = Dispatcher::new(vec![
        ServerConfig::stdio("github", "/bin/sh").args(["-c".to_owned(), script]),
    ])
    .expect("a valid config")
    .with_stderr_redactor(held.clone());
    get_issue(&dispatcher, 1).await.expect("the server answers");
    let before = logged::LINES.load(Ordering::SeqCst);
    let stopping = tokio::spawn(async move { dispatcher.shutdown().await });
    // On a thread of its own, so it looks, and lets the lines go, whatever
    // the runtime's threads are doing.
    let watched = stopping.abort_handle();
    let look = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        let returned = watched.is_finished();
        held.open();
        returned
    });
    within(stopping).await.expect("shutdown");
    let returned = look.join().expect("the look");
    let after = logged::LINES.load(Ordering::SeqCst);
    assert_eq!(
        before, 0,
        "a line was logged before the server's input closed"
    );
    assert!(
        !returned,
        "shutdown returned while the server's lines were still to be logged"
    );
    assert_eq!(after, 10, "lines logged when shutdown returned");
}
