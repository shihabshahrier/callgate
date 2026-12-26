//! EXE-005, criteria 4 and 5 of #228: a script that runs is never refused.
//! Section A of the architect's review of #251 at `77f4f27e` (A1 and A2):
//! the stubs are stricter than the schemas (an `enum` is a `Literal[...]`,
//! an object with properties a closed class, an observed field may be
//! `str | None`), so a diagnostic refuses only
//!
//! - when the innermost call around it is the tool call itself: a
//!   diagnostic inside `", ".join(...)` or `d.get(...)` within a tool
//!   call's keyword refuses nothing; and
//! - for a mistyped keyword, only when the keyword's value is a literal
//!   constant (a number, with a unary minus, a string, bytes, `True`,
//!   `False` or `None`). A name, an attribute, a subscript, a call or a
//!   container display refuses nothing.
//!
//! Each valid script here runs in a project whose stubs the catalog writes
//! from real schemas, so the checker reads what a model's script meets:
//! the script is checked (its run has no `type_check` entry, which only an
//! unchecked script gets), it is not refused, and its call reaches the
//! server with the arguments it computed. Criterion 4 has its own test,
//! with an observed `str | None` field. A literal of the wrong type, and a
//! string outside an enum, still refuse.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

use crate::support::{Run, callgate_with_env};

const LIMIT: Duration = Duration::from_secs(60);

/// `shop`, every tool allowed:
/// - `list_orders(state, label)`: `state` an `enum`, so `Literal["open",
///   "closed"]` in the stub;
/// - `search_orders(filters)`: `filters` an object with properties, so a
///   closed class;
/// - `count_orders(limit)`: an `integer`;
/// - `customer(id)`, with no `outputSchema`: it answers `email: null`, then
///   a string, then that again, so two samples observe `email: str | None`
///   and later calls get the string;
/// - `send_mail(to, body)`: `to` a `string`.
fn scenario() -> Scenario {
    let text = |name: &str| json!({"text": format!("{name} done")});
    Scenario::from_json(
        &json!({
            "name": "shop",
            "tools": [
                {"name": "list_orders", "description": "Lists orders.",
                 "inputSchema": {"type": "object", "properties": {
                     "state": {"type": "string", "enum": ["open", "closed"]},
                     "label": {"type": "string"}},
                  "required": ["state"]}},
                {"name": "search_orders", "description": "Searches orders.",
                 "inputSchema": {"type": "object", "properties": {
                     "filters": {"type": "object", "properties": {
                         "state": {"type": "string"},
                         "label": {"type": "string"}}}},
                  "required": ["filters"]}},
                {"name": "count_orders", "description": "Counts orders.",
                 "inputSchema": {"type": "object", "properties": {
                     "limit": {"type": "integer"}},
                  "required": ["limit"]}},
                {"name": "customer", "description": "Reads a customer.",
                 "inputSchema": {"type": "object", "properties": {
                     "id": {"type": "integer"}},
                  "required": ["id"]}},
                {"name": "send_mail", "description": "Sends a mail.",
                 "inputSchema": {"type": "object", "properties": {
                     "to": {"type": "string"},
                     "body": {"type": "string"}},
                  "required": ["to", "body"]}}
            ],
            "responses": {
                "list_orders": text("list_orders"),
                "search_orders": text("search_orders"),
                "count_orders": text("count_orders"),
                "send_mail": text("send_mail"),
                "customer": {"sequence": [
                    {"json": {"id": 1, "email": null}},
                    {"json": {"id": 2, "email": "rahima@example.test"}}
                ]}
            }
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

struct Setup {
    dir: tempfile::TempDir,
    shop: StdioMock,
}

impl Setup {
    /// `shop` in code mode, every call allowed.
    fn new() -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let shop = StdioMock::new(&scenario());
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n\
             [server.shop]\ncommand = {command:?}\nargs = {args:?}\n\n\
             [[rule]]\nid = \"all\"\nverdict = \"allow\"\n",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = shop.program().display().to_string(),
            args = shop.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, shop }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn env() -> Vec<(&'static str, &'static str)> {
        vec![(
            "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
            "ZXhlLTAwNS12YWxpZC1zY3JpcHRzLW1hYy1rZXk=",
        )]
    }

    fn callgate(&self, args: &[&str]) -> Run {
        callgate_with_env(self.path(), self.path(), &Self::env(), args)
    }

    async fn serve(&self) -> (Child, Client) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(self.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.path())
            .env("TMPDIR", self.path())
            .env("XDG_CONFIG_HOME", self.path().join(".config"))
            .env("XDG_DATA_HOME", self.path().join(".local/share"))
            .envs(Self::env())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .expect("start callgate serve");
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
        .expect("handshake in time")
        .expect("handshake with callgate serve --stdio");
        (child, client)
    }

    /// The arguments of each `tools/call` `shop` received for `tool`.
    fn calls_to(&self, tool: &str) -> Vec<Value> {
        self.shop
            .requests()
            .into_iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .map(|r| {
                r.params
                    .and_then(|p| p.get("arguments").cloned())
                    .unwrap_or(Value::Null)
            })
            .collect()
    }

    /// The newest run, from `runs show --json`.
    fn newest_run(&self) -> Value {
        let list = self.callgate(&["runs", "list", "--json"]);
        assert_eq!(list.code, Some(0), "runs list: {}", list.stderr);
        let runs: Value = serde_json::from_str(&list.stdout).expect("runs list --json");
        let id = runs["runs"][0]["id"].as_str().expect("a run").to_owned();
        let show = self.callgate(&["runs", "show", &id, "--json"]);
        assert_eq!(show.code, Some(0), "runs show: {}", show.stderr);
        serde_json::from_str(&show.stdout).expect("runs show --json")
    }
}

async fn call(client: &Client, tool: &str, arguments: Value) -> CallToolResult {
    let Value::Object(map) = arguments else {
        panic!("arguments must be an object")
    };
    tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(map)),
    )
    .await
    .expect("an answer in time")
    .expect("a tool result, not a protocol error")
}

fn code(result: &CallToolResult) -> Option<String> {
    result
        .structured_content
        .as_ref()
        .and_then(|s| s.get("code"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn text(result: &CallToolResult) -> String {
    let content = serde_json::to_value(&result.content).expect("json");
    content
        .as_array()
        .map(|blocks| {
            blocks
                .iter()
                .filter_map(|b| b["text"].as_str().map(str::to_owned))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

/// Runs `script`, which must run: it is checked and found clean (its run
/// has no `type_check` entry), it is not refused, it ends without an
/// error, and `tool` received exactly `arguments`.
async fn runs_as_written(
    setup: &Setup,
    client: &Client,
    script: &str,
    tool: &str,
    arguments: Value,
) {
    let result = call(client, "execute_code", json!({"code": script})).await;
    assert_ne!(
        code(&result).as_deref(),
        Some("type_error"),
        "a script that runs was refused:\n{script}\n=> {}",
        text(&result)
    );
    assert_ne!(
        result.is_error,
        Some(true),
        "{script}\n=> {}",
        text(&result)
    );
    let shown = setup.newest_run();
    assert!(
        shown["run"]["type_check"].is_null(),
        "the script was not checked, so this test shows nothing: {:#}",
        shown["run"]["type_check"]
    );
    assert_eq!(
        setup.calls_to(tool),
        [arguments],
        "{script}\n=> {}",
        text(&result)
    );
}

/// A1: a `str` variable to an `enum` parameter (`Literal["open",
/// "closed"]` in the stub). `ty` reports `invalid-argument-type`; the value
/// is a name, not a literal, so it refuses nothing.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_a_str_variable_to_an_enum_parameter_is_not_refused() {
    let setup = Setup::new();
    let (_serve, client) = setup.serve().await;
    let script = "def by_state(state: str):\n    return shop.list_orders(state=state)\n\n\
                  print(by_state(\"open\"))\n";
    runs_as_written(
        &setup,
        &client,
        script,
        "list_orders",
        json!({"state": "open"}),
    )
    .await;
}

/// A1: a `dict` built in the script, to a parameter whose schema is an
/// object with properties (a closed class in the stub).
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_a_dict_variable_to_a_class_parameter_is_not_refused() {
    let setup = Setup::new();
    let (_serve, client) = setup.serve().await;
    let script = "f = {\"state\": \"open\"}\nf[\"label\"] = \"bug\"\n\
                  print(shop.search_orders(filters=f))\n";
    runs_as_written(
        &setup,
        &client,
        script,
        "search_orders",
        json!({"filters": {"state": "open", "label": "bug"}}),
    )
    .await;
}

/// A1: `int | None` (`dict.get`) to an `int` parameter.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_an_optional_int_from_get_to_an_int_parameter_is_not_refused() {
    let setup = Setup::new();
    let (_serve, client) = setup.serve().await;
    let script = "ids = {\"a\": 1}\nprint(shop.count_orders(limit=ids.get(\"a\")))\n";
    runs_as_written(&setup, &client, script, "count_orders", json!({"limit": 1})).await;
}

/// Criterion 4 (A1): an observed type never refuses a run. Two results of
/// `shop.customer` observe `email: str | None`; a script that passes the
/// field to `send_mail(to: str)` runs, and gets the string.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_an_observed_optional_field_never_refuses_a_run() {
    let setup = Setup::new();
    let (_serve, client) = setup.serve().await;
    for id in [1, 2] {
        let sample = call(
            &client,
            "call_tool",
            json!({"tool": "shop.customer", "arguments": {"id": id}}),
        )
        .await;
        assert_ne!(sample.is_error, Some(true), "{}", text(&sample));
    }
    // `get_tool` waits for the samples queued before it to be merged.
    let shown = call(&client, "get_tool", json!({"name": "shop.customer"})).await;
    assert!(
        text(&shown).contains("email: str | None"),
        "the observed type is the premise: {}",
        text(&shown)
    );
    let script = "c = shop.customer(id=2)\n\
                  print(shop.send_mail(to=c[\"email\"], body=\"Your order shipped.\"))\n";
    runs_as_written(
        &setup,
        &client,
        script,
        "send_mail",
        json!({"to": "rahima@example.test", "body": "Your order shipped."}),
    )
    .await;
    // Observed types do not reach the checker (the ruling on #251): to it,
    // the result of a tool with no `outputSchema` is `Any`. Unpacked into a
    // tool that takes `limit`, a `CustomerResult` would be a missing
    // argument at the tool call itself, which a check refuses whatever its
    // value; `Any` is not, so the script runs and the host's schema check
    // refuses the call.
    let unpacked = call(
        &client,
        "execute_code",
        json!({"code": "c = shop.customer(id=2)\nprint(shop.count_orders(**c))\n"}),
    )
    .await;
    assert_ne!(
        code(&unpacked).as_deref(),
        Some("type_error"),
        "the checker saw the observed type: {}",
        text(&unpacked)
    );
    assert!(
        text(&unpacked).contains("invalid_arguments"),
        "{}",
        text(&unpacked)
    );
    assert_eq!(setup.calls_to("count_orders"), Vec::<Value>::new());
}

/// A2: a diagnostic inside `len(...)` within a tool call's keyword belongs
/// to `len`, the innermost call, not to the tool call. `items` is
/// `list[str] | None` to `ty`, which `len` does not take
/// (`invalid-argument-type`); at run time it is a list.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_a_diagnostic_inside_a_nested_len_is_not_charged_to_the_tool_call() {
    let setup = Setup::new();
    let (_serve, client) = setup.serve().await;
    let script = "def count(items: list[str] | None):\n    return shop.count_orders(limit=len(items))\n\n\
                  print(count([\"a\", \"b\"]))\n";
    runs_as_written(&setup, &client, script, "count_orders", json!({"limit": 2})).await;
}

/// A2, alone: a diagnostic inside a method call on a value, within a tool
/// call's keyword, and the value the keyword gets is of the right type.
/// `list.index` has one signature, so `ty` reports `invalid-argument-type`
/// for `key` (`str | None` where `str` is taken) and the call's value is an
/// `int`, as `limit` takes. At run time `key` is `"b"`.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_a_diagnostic_inside_a_nested_method_call_is_not_charged_to_the_tool_call() {
    let setup = Setup::new();
    let (_serve, client) = setup.serve().await;
    let script = "def position(names: list[str], key: str | None):\n    \
                  return shop.count_orders(limit=names.index(key))\n\n\
                  print(position([\"a\", \"b\"], \"b\"))\n";
    runs_as_written(&setup, &client, script, "count_orders", json!({"limit": 1})).await;
}

/// A2: a diagnostic inside `", ".join(...)` within a tool call's keyword.
/// `owners` is `list[str | None]` to `ty`; at run time it holds strings.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_a_diagnostic_inside_a_nested_join_is_not_charged_to_the_tool_call() {
    let setup = Setup::new();
    let (_serve, client) = setup.serve().await;
    let script = "def labelled(owners: list[str | None]):\n    \
                  return shop.list_orders(state=\"open\", label=\", \".join(owners))\n\n\
                  print(labelled([\"rahima\", \"karim\"]))\n";
    runs_as_written(
        &setup,
        &client,
        script,
        "list_orders",
        json!({"state": "open", "label": "rahima, karim"}),
    )
    .await;
}

/// A2: a diagnostic inside `d.get(...)` within a tool call's keyword.
/// `key` is `str | None` to `ty`, which `dict[str, int].get` does not take;
/// at run time it is `"open"`.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_a_diagnostic_inside_a_nested_get_is_not_charged_to_the_tool_call() {
    let setup = Setup::new();
    let (_serve, client) = setup.serve().await;
    let script = "def open_count(counts: dict[str, int], key: str | None):\n    \
                  return shop.count_orders(limit=counts.get(key))\n\n\
                  print(open_count({\"open\": 3}, \"open\"))\n";
    runs_as_written(&setup, &client, script, "count_orders", json!({"limit": 3})).await;
}

/// A2, the same rule for `too-many-positional-arguments`: one inside a call
/// to a script's own function, within a tool call's keyword, refuses
/// nothing. The script is wrong, so it fails when it runs, with the
/// worker's error, and the tool is never called.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_a_positional_mistake_in_a_nested_call_is_left_to_the_run() {
    let setup = Setup::new();
    let (_serve, client) = setup.serve().await;
    let script = "def double(n):\n    return n * 2\n\n\
                  print(shop.count_orders(limit=double(2, 3)))\n";
    let result = call(&client, "execute_code", json!({"code": script})).await;
    assert_eq!(result.is_error, Some(true), "{}", text(&result));
    assert_ne!(
        code(&result).as_deref(),
        Some("type_error"),
        "a mistake in a call to the script's own function was charged to the tool call: {}",
        text(&result)
    );
    assert!(text(&result).contains("double"), "{}", text(&result));
    assert_eq!(setup.calls_to("count_orders"), Vec::<Value>::new());
}

/// The rule's other side: a literal of the wrong type, and a string literal
/// outside an `enum`, still refuse before anything runs.
#[rstest::rstest]
#[case::a_str_literal_to_an_int("print(shop.count_orders(limit=\"7\"))\n", "limit")]
#[case::a_misspelt_enum_literal("print(shop.list_orders(state=\"opne\"))\n", "state")]
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_a_literal_of_the_wrong_type_still_refuses(
    #[case] script: &str,
    #[case] argument: &str,
) {
    let setup = Setup::new();
    let (_serve, client) = setup.serve().await;
    let result = call(&client, "execute_code", json!({"code": script})).await;
    assert_eq!(result.is_error, Some(true), "{}", text(&result));
    assert_eq!(
        code(&result).as_deref(),
        Some("type_error"),
        "{}",
        text(&result)
    );
    assert!(
        text(&result).contains(&format!("got the wrong type for argument \"{argument}\"")),
        "{}",
        text(&result)
    );
    assert_eq!(
        setup
            .shop
            .requests()
            .iter()
            .filter(|r| r.method == "tools/call")
            .count(),
        0,
        "a refused script made a call"
    );
}
