//! Helpers for the CON-001 and GAT-001 dispatcher tests.

use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use callgate_gate::{Call, Gate, InForce, MemoryDecisionLog, Outcome, Permit, RunState};
use callgate_mcp::ServerConfig;
use callgate_policy::{Policy, Rule, Verdict};
use callgate_testkit::gate::FixedState as _;
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{MockServer, Response};
use serde_json::{Value, json};

/// Longest a dispatcher operation may take in these tests before the test
/// fails instead of hanging.
pub const LIMIT: Duration = Duration::from_secs(20);

/// Awaits `future`, failing the test if it takes longer than [`LIMIT`].
pub async fn within<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, future)
        .await
        .expect("finished within the test limit")
}

/// The GitHub tools fixture from the test kit.
pub fn github_tools() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../callgate-testkit/tests/fixtures/github-tools.json");
    let text = std::fs::read_to_string(path).expect("read the tools fixture");
    let fixture: Value = serde_json::from_str(&text).expect("the fixture is JSON");
    fixture["tools"].clone()
}

pub fn issue() -> Value {
    json!({"number": 7, "title": "Crash on start", "state": "open"})
}

/// An in-process GitHub mock (for HTTP); `legacy_only` makes it 2025-era only.
pub fn github_mock(legacy_only: bool) -> MockServer {
    let mut builder = MockServer::builder("github")
        .tools_from_json(json!({"tools": github_tools()}))
        .expect("fixture tools")
        .respond("get_issue", Response::json(issue()));
    if legacy_only {
        builder = builder.legacy_only();
    }
    builder.build()
}

/// The same GitHub mock as a stdio process.
pub fn github_process(legacy_only: bool) -> StdioMock {
    let scenario = Scenario::from_json(
        &json!({
            "name": "github",
            "tools": github_tools(),
            "responses": {"get_issue": {"json": issue()}},
            "legacy_only": legacy_only
        })
        .to_string(),
    )
    .expect("a valid scenario");
    StdioMock::new(&scenario)
}

/// A `[server.<name>]` entry that starts `mock`.
pub fn stdio_config(name: &str, mock: &StdioMock) -> ServerConfig {
    ServerConfig::stdio(name, mock.program()).args(mock.args())
}

/// A call as the gate sees it.
pub fn call(tool: &str, args: Value) -> Call {
    Call::new(tool, args)
}

/// A permit for `call` from a gate whose policy allows everything.
pub async fn permit(call: &Call) -> Permit {
    let policy = Policy::new(vec![Rule::new("allow-all", Verdict::Allow)]).expect("a valid policy");
    let in_force = InForce::of(policy);
    let gate = Gate::new(Arc::new(MemoryDecisionLog::new()));
    match gate
        .check_fixed(&in_force, call, &RunState::new("run_dispatch_test"))
        .await
    {
        Outcome::Allowed(permit) => permit,
        other => panic!("an allow-all gate did not allow {}: {other:?}", call.tool()),
    }
}

/// The arguments of the issue call used throughout.
pub fn issue_args() -> Value {
    json!({"owner": "acme", "repo": "api", "issue_number": 7})
}
