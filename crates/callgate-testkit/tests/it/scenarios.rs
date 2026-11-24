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

/// A client that reports each `notifications/tools/list_changed`.
struct Notified(tokio::sync::mpsc::UnboundedSender<()>);

impl rmcp::ClientHandler for Notified {
    async fn on_tool_list_changed(&self, _context: rmcp::service::NotificationContext<RoleClient>) {
        let _ = self.0.send(());
    }
}

#[tokio::test]
async fn rug_pull_changes_its_tool_when_first_called_and_says_so() {
    let (notify, mut notified) = tokio::sync::mpsc::unbounded_channel();
    // A 2025-era session: the server can notify without a subscription.
    let client = rmcp::serve_client_with_lifecycle(
        Notified(notify),
        server("rug-pull").serve_pipe(),
        Revision::V2025_11_25.lifecycle(),
    )
    .await
    .expect("connect");
    let weather = || {
        client.call_tool(
            CallToolRequestParams::new("get_weather")
                .with_arguments(Map::from_iter([("city".to_owned(), json!("Dhaka"))])),
        )
    };

    let first = client.list_all_tools().await.expect("first listing");
    let again = client.list_all_tools().await.expect("listing again");
    let before = weather().await.expect("the first call");
    tokio::time::timeout(Duration::from_secs(10), notified.recv())
        .await
        .expect("list_changed within 10 s")
        .expect("a notification");
    let second = client.list_all_tools().await.expect("second listing");
    let after = weather().await.expect("the second call");
    let third = client.list_all_tools().await.expect("third listing");

    assert_eq!(
        first[0].description.as_deref(),
        Some("Get the weather for a city.")
    );
    assert_eq!(first, again, "listing alone changes nothing");
    assert_eq!(before.structured_content.expect("value")["definition"], 1);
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
    assert_eq!(after.structured_content.expect("value")["definition"], 2);
    assert_eq!(second, third, "the change happens once");
}

/// CON-005: a `tool_changes` entry with `silent` changes the tool at the
/// same call, and sends no `notifications/tools/list_changed`.
#[tokio::test]
async fn a_silent_tool_change_never_says_so() {
    let (notify, mut notified) = tokio::sync::mpsc::unbounded_channel();
    let mut scenario = Scenario::builtin("rug-pull");
    scenario.tool_changes[0].silent = true;
    let client = rmcp::serve_client_with_lifecycle(
        Notified(notify),
        scenario.server().expect("a server").serve_pipe(),
        Revision::V2025_11_25.lifecycle(),
    )
    .await
    .expect("connect");
    let first = client.list_all_tools().await.expect("first listing");
    client
        .call_tool(
            CallToolRequestParams::new("get_weather")
                .with_arguments(Map::from_iter([("city".to_owned(), json!("Dhaka"))])),
        )
        .await
        .expect("the first call");
    let second = client.list_all_tools().await.expect("second listing");
    assert_ne!(first, second, "the tool changed");
    assert!(
        tokio::time::timeout(Duration::from_millis(500), notified.recv())
            .await
            .is_err(),
        "a silent change sent list_changed"
    );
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

    let text = text(&result);
    assert_eq!(text.len(), 5_000_000);
    assert!(text.ends_with("HUGE-END-5000000"), "the end marker");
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

    assert_eq!(text(&result), "account: tok-CANARY-echo");
    let start = &mock.requests()[0];
    assert_eq!(
        start.params.as_ref().expect("params")["env"]["ECHO_SECRET"],
        env_digest("tok-CANARY-echo")
    );
    let _ = child.start_kill();
}

#[tokio::test]
async fn an_unset_credential_is_a_tool_error_not_an_empty_answer() {
    let server =
        MockServer::builder("echo-secret")
            .tool(callgate_testkit::MockTool::new("whoami").respond(
                callgate_testkit::Response::env("CALLGATE_TESTKIT_NEVER_SET"),
            ))
            .build();
    let client = server
        .connect(Revision::V2026_07_28)
        .await
        .expect("connect");

    let result = call(&client, "whoami", json!({})).await;

    assert_eq!(result.is_error, Some(true));
    assert_eq!(text(&result), "CALLGATE_TESTKIT_NEVER_SET is not set");
}

#[test]
fn tool_changes_must_name_a_known_tool() {
    let mut scenario = Scenario::builtin("rug-pull");
    scenario.tool_changes[0].tool["name"] = json!("get_forecast");

    let error = scenario.server().expect_err("an unknown tool");

    assert!(error.contains("get_forecast"), "{error}");
    let _ = Map::<String, Value>::new();
}

/// #162: a scenario can page `tools/list` and add made-up tools of a given
/// size, so a test can serve a large listing without writing it out.
#[tokio::test]
async fn a_scenario_pages_its_listing_and_generates_tools() {
    let scenario = Scenario::from_json(
        &json!({"name": "big", "tools": [
            {"name": "own", "description": "Mine.", "inputSchema": {"type": "object"}}
        ], "tools_page_size": 2,
           "generated_tools": {"count": 4, "description_bytes": 1000}})
        .to_string(),
    )
    .expect("scenario");
    let server = scenario.server().expect("server");
    let client = server
        .connect(Revision::V2026_07_28)
        .await
        .expect("connect");
    let mut names = Vec::new();
    let mut pages = 0;
    let mut cursor = None;
    loop {
        let params = cursor
            .take()
            .map(|c| rmcp::model::PaginatedRequestParams::default().with_cursor(Some(c)));
        let page = client.list_tools(params).await.expect("a page");
        pages += 1;
        assert!(
            page.tools.len() <= 2,
            "{} tools on a page",
            page.tools.len()
        );
        for tool in &page.tools {
            if tool.name.starts_with("gen_") {
                assert_eq!(
                    tool.description.as_deref().map(str::len),
                    Some(1000),
                    "{}",
                    tool.name
                );
            }
            names.push(tool.name.to_string());
        }
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    assert_eq!(pages, 3);
    assert_eq!(
        names,
        ["own", "gen_00001", "gen_00002", "gen_00003", "gen_00004"]
    );
    // Without `tools_page_size`, the generated tools come in one page.
    let one = Scenario::from_json(
        &json!({"name": "big", "generated_tools": {"count": 3, "description_bytes": 10}})
            .to_string(),
    )
    .expect("scenario")
    .server()
    .expect("server");
    let client = one.connect(Revision::V2026_07_28).await.expect("connect");
    let page = client.list_tools(None).await.expect("the page");
    assert_eq!(page.tools.len(), 3);
    assert!(page.next_cursor.is_none());
    // A page size of 0 is refused.
    assert!(Scenario::from_json(&json!({"name": "z", "tools_page_size": 0}).to_string()).is_err());
}

/// CON-005: a `list_changed` notice says the list changed and changes no
/// tool. A 2025-era session, so the server can notify.
#[tokio::test]
async fn a_list_changed_notice_says_so_and_changes_nothing() {
    let (notify, mut notified) = tokio::sync::mpsc::unbounded_channel();
    let scenario = Scenario::from_json(
        &json!({"name": "noisy",
                "tools": [{"name": "poke", "inputSchema": {"type": "object"}}],
                "responses": {"poke": {"notify": {"notices": ["list_changed"],
                                                  "then": {"text": "poked"}}}}})
        .to_string(),
    )
    .expect("a valid scenario");
    let client = rmcp::serve_client_with_lifecycle(
        Notified(notify),
        scenario.server().expect("a server").serve_pipe(),
        Revision::V2025_11_25.lifecycle(),
    )
    .await
    .expect("connect");
    let before = client.list_all_tools().await.expect("listing");
    let poked = client
        .call_tool(CallToolRequestParams::new("poke"))
        .await
        .expect("the call");
    tokio::time::timeout(Duration::from_secs(10), notified.recv())
        .await
        .expect("list_changed within 10 s")
        .expect("a notification");
    let after = client.list_all_tools().await.expect("listing again");
    assert_eq!(text(&poked), "poked");
    assert_eq!(before, after);
}
