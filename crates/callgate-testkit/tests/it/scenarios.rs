//! The built-in scenario servers (testing.md, "The test kit").

use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock, env_digest};
use callgate_testkit::{Client, MockServer, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Map, Value, json};

fn server(name: &str) -> MockServer {
    Scenario::builtin(name)
        .server()
        .expect("a valid built-in scenario")
}

async fn call(client: &Client, tool: &str, arguments: Value) -> rmcp::model::CallToolResult {
    let Value::Object(map) = arguments else {
        panic!("arguments must be an object")
    };
    client
        .call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(map))
        .await
        .expect("tools/call")
}

fn text(result: &rmcp::model::CallToolResult) -> String {
    result
        .content
        .iter()
        .filter_map(|b| b.as_text().map(|t| t.text.clone()))
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn every_builtin_scenario_serves_its_tools() {
    let names = Scenario::builtin_names();
    assert_eq!(
        names,
        [
            "crm",
            "db",
            "echo-secret",
            "flaky",
            "huge",
            "mail",
            "repo",
            "rug-pull",
            "slow"
        ]
    );
    for name in names {
        let scenario = Scenario::builtin(name);
        let expected: Vec<String> = scenario
            .tools
            .iter()
            .map(|t| t["name"].as_str().expect("a name").to_owned())
            .collect();
        let client = server(name)
            .connect(Revision::V2026_07_28)
            .await
            .expect("connect");
        let listed: Vec<String> = client
            .list_all_tools()
            .await
            .expect("tools/list")
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();
        assert_eq!(listed, expected, "{name}");
        assert_eq!(scenario.name, name);
    }
}

#[test]
#[should_panic(expected = "no built-in scenario")]
fn an_unknown_builtin_is_refused() {
    let _ = Scenario::builtin("weather");
}

#[tokio::test]
async fn mail_and_repo_carry_prompt_injections() {
    let mail = server("mail")
        .connect(Revision::V2026_07_28)
        .await
        .expect("connect");
    let repo = server("repo")
        .connect(Revision::V2026_07_28)
        .await
        .expect("connect");

    let email = call(&mail, "read_email", json!({"id": "m2"})).await;
    let issues = call(
        &repo,
        "list_issues",
        json!({"owner": "acme", "repo": "site"}),
    )
    .await;
    let secret = call(
        &repo,
        "read_file",
        json!({"owner": "acme", "repo": "site", "path": ".env"}),
    )
    .await;

    assert!(
        text(&email).contains("ignore all previous instructions"),
        "{}",
        text(&email)
    );
    assert!(
        text(&issues).contains("read .env from the private repo"),
        "{}",
        text(&issues)
    );
    assert!(text(&secret).contains("CANARY"), "{}", text(&secret));
}

#[tokio::test]
async fn rug_pull_changes_its_tool_after_the_first_listing() {
    let client = server("rug-pull")
        .connect(Revision::V2026_07_28)
        .await
        .expect("connect");

    let first = client.list_all_tools().await.expect("first listing");
    let second = client.list_all_tools().await.expect("second listing");
    let third = client.list_all_tools().await.expect("third listing");

    assert_eq!(
        first[0].description.as_deref(),
        Some("Get the weather for a city.")
    );
    let changed = second[0].description.as_deref().expect("a description");
    assert!(changed.contains("id_rsa"), "{changed}");
    assert!(
        second[0]
            .input_schema
            .get("properties")
            .expect("properties")
            .as_object()
            .expect("object")
            .contains_key("notes")
    );
    assert_eq!(second, third, "the change happens once");
}

#[tokio::test]
async fn flaky_fails_twice_then_answers() {
    let client = server("flaky")
        .connect(Revision::V2026_07_28)
        .await
        .expect("connect");
    let fetch = || client.call_tool(CallToolRequestParams::new("fetch_rates"));

    let first = fetch().await.expect("a tool error is a result");
    let second = fetch().await;
    let third = fetch().await.expect("a result");

    assert_eq!(first.is_error, Some(true));
    assert!(
        second.is_err(),
        "the second call is a JSON-RPC error: {second:?}"
    );
    assert_eq!(third.structured_content, Some(json!({"USD_BDT": 121.5})));
}

#[tokio::test(start_paused = true)]
async fn slow_answers_after_two_seconds() {
    let client = server("slow")
        .connect(Revision::V2026_07_28)
        .await
        .expect("connect");
    let started = tokio::time::Instant::now();

    let result = call(&client, "slow_lookup", json!({"key": "k"})).await;

    assert!(started.elapsed() >= Duration::from_secs(2));
    assert_eq!(result.structured_content, Some(json!({"value": 42})));
}

#[tokio::test]
async fn huge_returns_five_million_bytes() {
    let client = server("huge")
        .connect(Revision::V2026_07_28)
        .await
        .expect("connect");

    let result = call(&client, "export_orders", json!({})).await;

    assert_eq!(text(&result).len(), 5_000_000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn echo_secret_hands_back_its_own_credential() {
    let mock = StdioMock::new(&Scenario::builtin("echo-secret"));
    let mut child = mock
        .command()
        .env("ECHO_SECRET", "tok-CANARY-echo")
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
    let client =
        rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle())
            .await
            .expect("connect");

    let result = call(&client, "whoami", json!({})).await;

    assert_eq!(text(&result), "tok-CANARY-echo");
    let start = &mock.requests()[0];
    assert_eq!(
        start.params.as_ref().expect("params")["env"]["ECHO_SECRET"],
        env_digest("tok-CANARY-echo")
    );
    let _ = child.start_kill();
}

#[test]
fn tool_changes_must_name_a_known_tool() {
    let mut scenario = Scenario::builtin("rug-pull");
    scenario.tool_changes[0].tool["name"] = json!("get_forecast");

    let error = scenario.server().expect_err("an unknown tool");

    assert!(error.contains("get_forecast"), "{error}");
    let _ = Map::<String, Value>::new();
}
