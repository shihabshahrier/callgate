//! APP-005, ruling 1 on #217 (the builder's test): a run waiting live for
//! an approval keeps its worker, and its wall time does not count the
//! wait. With `wall_ms` at 1.5 s, a script whose call is approved after
//! 3 s still finishes; a script that runs past its wall time without
//! waiting still stops with `limit_exceeded`.

use std::time::Duration;

use rmcp::model::CallToolRequestParams;
use serde_json::{Value, json};

use crate::approval_flows::{Setup, stop};
use callgate_testkit::Revision;

const LIMITS: &str = "[execute.limits]\nwall_ms = 1500\n";

fn script(code: &str) -> CallToolRequestParams {
    let Value::Object(arguments) = json!({"code": code}) else {
        unreachable!()
    };
    CallToolRequestParams::new("execute_code").with_arguments(arguments)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_wait_for_approval_does_not_count_against_wall_time() {
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", LIMITS);
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let peer = client.peer().clone();
    let run = tokio::spawn(async move {
        peer.call_tool(script(
            "print(svc.ping())\nprint(svc.refund(order='o-1'))\n",
        ))
        .await
    });
    let id = setup.one_pending().await["id"]
        .as_str()
        .expect("id")
        .to_owned();
    // Twice the run's wall time, waiting for the person.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(setup.callgate(&["approvals", "approve", &id]).code, Some(0));
    let result = run.await.expect("task").expect("a result");
    let output = result
        .structured_content
        .as_ref()
        .and_then(|content| content["output"].as_str())
        .map(str::to_owned);
    assert_eq!(output.as_deref(), Some("pong\nrefunded\n"), "{result:?}");
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_wall_time_still_counts_what_is_not_a_wait() {
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", LIMITS);
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let result = client
        .peer()
        .call_tool(script("while True:\n    pass\n"))
        .await
        .expect("a result");
    let code = result
        .structured_content
        .as_ref()
        .and_then(|content| content["code"].as_str())
        .map(str::to_owned);
    assert_eq!(code.as_deref(), Some("limit_exceeded"), "{result:?}");
    stop(child, client).await;
}
