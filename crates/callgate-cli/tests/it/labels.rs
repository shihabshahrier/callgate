//! GAT-003 (#207): labels decide calls. Operator labels are authoritative,
//! MCP annotations count only for a server the operator trusts, and every
//! other tool gets the pessimistic labels (gate.md, "Where labels come
//! from"). `tool.sources` and `tool.sinks` evaluate normally, and every
//! decision record lists the labels it used and where each came from
//! (data.md, "Phase 2 records").
//!
//! Each test serves one test-kit server in passthrough mode, makes real
//! calls, and reads the decisions back with `callgate runs show --json`.
//! Label resolution itself (specificity, ties, the hint table, `when`
//! entries) has unit tests in `callgate-policy` from Phase 1; these tests
//! check that the gate decides with it.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use rstest::rstest;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

use crate::support::callgate_with_env;

const LIMIT: Duration = Duration::from_secs(30);

/// Allows a call with no sink labels and denies one with any: a policy
/// that only labels can satisfy.
const BY_SINKS: &str = r#"
[[rule]]
id      = "reads"
when    = 'tool.sinks.size() == 0'
verdict = "allow"

[[rule]]
id      = "writes"
when    = 'tool.sinks.size() > 0'
verdict = "deny"
reason  = "This call has sink labels."
"#;

/// Allows a call unless its tool is a `private` source.
const BY_PRIVATE: &str = r#"
[[rule]]
id      = "public-data"
when    = '!("private" in tool.sources)'
verdict = "allow"

[[rule]]
id      = "private-data"
when    = '"private" in tool.sources'
verdict = "deny"
reason  = "This call reads private data."
"#;

/// A tool definition with `annotations` (none when `null`), whose input is
/// an optional string `repo` and an optional integer `n`.
fn tool(name: &str, annotations: Value) -> Value {
    let mut tool = json!({
        "name": name,
        "description": format!("The {name} tool."),
        "inputSchema": {"type": "object", "properties": {
            "repo": {"type": "string"}, "n": {"type": "integer"}}},
    });
    if !annotations.is_null() {
        tool["annotations"] = annotations;
    }
    tool
}

/// One label as a decision record lists it.
fn used(label: &str, kind: &str, from: &str, entry: Option<&str>) -> Value {
    let mut value = json!({"label": label, "kind": kind, "from": from});
    if let Some(entry) = entry {
        value["entry"] = json!(entry);
    }
    value
}

/// `labels` as a decision record must list them: sorted by label, then by
/// where each came from.
fn sorted(mut labels: Vec<Value>) -> Value {
    labels.sort_by_key(|l| {
        (
            l["label"].as_str().unwrap_or_default().to_owned(),
            l["from"].as_str().unwrap_or_default().to_owned(),
        )
    });
    Value::Array(labels)
}

/// A project serving test-kit servers in passthrough mode, with `policy`
/// (labels, label kinds and rules) after the servers.
struct Lab {
    dir: tempfile::TempDir,
    mocks: Vec<(String, StdioMock)>,
}

impl Lab {
    /// `servers` are (name, tools, extra lines of the server's table, such
    /// as `trust_annotations = true`).
    fn new(servers: &[(&str, Vec<Value>, &str)], policy: &str) -> Lab {
        Lab::in_mode("passthrough", servers, policy)
    }

    /// [`Lab::new`] in `[expose] mode`.
    fn in_mode(mode: &str, servers: &[(&str, Vec<Value>, &str)], policy: &str) -> Lab {
        let dir = tempfile::tempdir().expect("dir");
        let journal = format!("sqlite:{}", dir.path().join("journal.db").display());
        let mut config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\n"
        );
        let mut mocks = Vec::new();
        for (name, tools, extra) in servers {
            let scenario = Scenario::from_json(&json!({"name": name, "tools": tools}).to_string())
                .expect("scenario");
            let mock = StdioMock::new(&scenario);
            config.push_str(&format!(
                "[server.{name}]\ncommand = {:?}\nargs = {:?}\n{extra}\n\n",
                mock.program().display().to_string(),
                mock.args(),
            ));
            mocks.push(((*name).to_owned(), mock));
        }
        config.push_str(policy);
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Lab { dir, mocks }
    }

    /// A project with one server `svc`.
    fn one(tools: Vec<Value>, server_extra: &str, policy: &str) -> Lab {
        Lab::new(&[("svc", tools, server_extra)], policy)
    }

    async fn serve(&self) -> (Child, Client) {
        serve_stdio(self.dir.path()).await
    }

    fn callgate(&self, args: &[&str]) -> crate::support::Run {
        callgate_with_env(self.dir.path(), self.dir.path(), &[], args)
    }

    /// Whether server `server` received a `tools/call` for `tool`.
    fn received(&self, server: &str, tool: &str) -> bool {
        let (_, mock) = self
            .mocks
            .iter()
            .find(|(name, _)| name == server)
            .expect("a server of this lab");
        mock.requests().iter().any(|request| {
            request.method == "tools/call"
                && request
                    .params
                    .as_ref()
                    .and_then(|p| p.get("name"))
                    .and_then(Value::as_str)
                    == Some(tool)
        })
    }

    /// Every call's decision in the journal, by `(server.tool, arguments)`.
    /// Each passthrough call is a run of its own.
    fn decisions(&self) -> BTreeMap<(String, String), Value> {
        let list = self.callgate(&["runs", "list", "--json", "--limit", "10000"]);
        assert_eq!(list.code, Some(0), "runs list: {}", list.stderr);
        let runs: Value = serde_json::from_str(&list.stdout).expect("runs list --json");
        let mut decisions = BTreeMap::new();
        for run in runs["runs"].as_array().expect("runs") {
            let id = run["id"].as_str().expect("an id");
            let show = self.callgate(&["runs", "show", id, "--json"]);
            assert_eq!(show.code, Some(0), "runs show {id}: {}", show.stderr);
            let shown: Value = serde_json::from_str(&show.stdout).expect("runs show --json");
            for call in shown["calls"].as_array().expect("calls") {
                let key = (
                    call["tool"].as_str().expect("a tool").to_owned(),
                    call["arguments"].to_string(),
                );
                decisions.insert(key, call["decision"].clone());
            }
        }
        decisions
    }

    /// The decision on the one call to `tool` with `arguments`.
    fn decision(&self, tool: &str, arguments: &Value) -> Value {
        let decisions = self.decisions();
        decisions
            .get(&(tool.to_owned(), arguments.to_string()))
            .cloned()
            .unwrap_or_else(|| panic!("no decision for {tool} {arguments}: {decisions:#?}"))
    }
}

/// `callgate serve --stdio` in `dir`, and an rmcp client on its pipes.
async fn serve_stdio(dir: &Path) -> (Child, Client) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .env("XDG_CONFIG_HOME", dir.join(".config"))
        .env("XDG_DATA_HOME", dir.join(".local/share"))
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

/// Calls passthrough tool `server__tool` with `arguments`.
async fn call(client: &Client, tool: &str, arguments: &Value) -> CallToolResult {
    let Value::Object(map) = arguments.clone() else {
        panic!("arguments must be an object")
    };
    tokio::time::timeout(
        LIMIT,
        client
            .call_tool(CallToolRequestParams::new(tool.replacen('.', "__", 1)).with_arguments(map)),
    )
    .await
    .expect("an answer in time")
    .expect("a tool result, not a protocol error")
}

/// Asserts the call was allowed by the gate (verdict `allow`) and reached
/// its server.
#[track_caller]
fn assert_allowed(lab: &Lab, decision: &Value, server: &str, tool: &str) {
    assert_eq!(
        decision["verdict"],
        json!("allow"),
        "{server}.{tool}: {decision:#}"
    );
    assert!(
        lab.received(server, tool),
        "{server}.{tool} was allowed but never reached its server"
    );
}

/// Asserts the call was denied by `rule` and never reached its server.
#[track_caller]
fn assert_denied_by(lab: &Lab, decision: &Value, server: &str, tool: &str, rule: &str) {
    assert_eq!(
        decision["verdict"],
        json!("deny"),
        "{server}.{tool}: {decision:#}"
    );
    assert_eq!(
        decision["code"],
        json!("denied_by_rule"),
        "{server}.{tool}: {decision:#}"
    );
    assert!(
        decision["rules"]
            .as_array()
            .is_some_and(|r| r.contains(&json!(rule))),
        "{server}.{tool}: denied by {rule}: {decision:#}"
    );
    assert!(
        !lab.received(server, tool),
        "{server}.{tool} was denied but reached its server"
    );
}

// --- criterion 1: operator labels are authoritative -----------------------------------------

/// A `readOnlyHint: true` on a tool the operator labeled `write` changes
/// nothing, on a server the operator trusts and on one it does not. On the
/// trusted server, the same hint does make an unlabeled tool a read.
#[rstest]
#[case::trusted("trust_annotations = true")]
#[case::not_trusted("")]
#[tokio::test(flavor = "multi_thread")]
async fn gat_003_operator_labels_beat_a_read_only_hint(#[case] trust: &str) {
    let read_only = json!({"readOnlyHint": true, "openWorldHint": false});
    let lab = Lab::one(
        vec![tool("store", read_only.clone()), tool("peek", read_only)],
        trust,
        &format!("[[label]]\ntools = [\"svc.store\"]\nadd   = [\"write\"]\n{BY_SINKS}"),
    );
    let (_serve, client) = lab.serve().await;
    call(&client, "svc.store", &json!({})).await;
    call(&client, "svc.peek", &json!({})).await;

    let store = lab.decision("svc.store", &json!({}));
    assert_denied_by(&lab, &store, "svc", "store", "writes");
    assert_eq!(
        store["labels"],
        sorted(vec![used("write", "sink", "operator", Some("svc.store"))]),
        "the operator's entry alone gives the labels: {store:#}"
    );

    let peek = lab.decision("svc.peek", &json!({}));
    if trust.is_empty() {
        assert_denied_by(&lab, &peek, "svc", "peek", "writes");
    } else {
        assert_allowed(&lab, &peek, "svc", "peek");
        assert_eq!(
            peek["labels"],
            json!([]),
            "a trusted closed-world read has no labels: {peek:#}"
        );
    }
}

// --- criterion 2: no trust, pessimistic labels ----------------------------------------------

/// On a server without `trust_annotations`, an unlabeled tool that says it
/// only reads a closed world still gets the pessimistic labels, and a policy
/// that allows only reads denies it.
#[tokio::test(flavor = "multi_thread")]
async fn gat_003_an_untrusted_read_only_hint_gets_the_pessimistic_labels() {
    let lab = Lab::one(
        vec![tool(
            "peek",
            json!({"readOnlyHint": true, "openWorldHint": false}),
        )],
        "",
        BY_SINKS,
    );
    let (_serve, client) = lab.serve().await;
    call(&client, "svc.peek", &json!({})).await;

    let peek = lab.decision("svc.peek", &json!({}));
    assert_denied_by(&lab, &peek, "svc", "peek", "writes");
    assert_eq!(
        peek["labels"],
        sorted(vec![
            used("untrusted", "source", "default", None),
            used("private", "source", "default", None),
            used("write", "sink", "default", None),
            used("egress", "sink", "default", None),
            used("public", "sink", "default", None),
            used("destructive", "sink", "default", None),
        ]),
        "{peek:#}"
    );
}

// --- criterion 3: a trusted server's hints, one test per row --------------------------------

/// gate.md's hint table on a trusted server, with the MCP defaults for
/// missing hints (`readOnlyHint` false, `destructiveHint` true,
/// `openWorldHint` true). Each label comes from `annotations`. An
/// open-world tool gets `egress` whether or not it is read-only (#345).
#[rstest]
#[case::no_hints(Value::Null, &[("untrusted", "source"), ("write", "sink"), ("destructive", "sink"), ("egress", "sink")])]
#[case::read_only(json!({"readOnlyHint": true}), &[("untrusted", "source"), ("egress", "sink")])]
#[case::read_only_open_world(json!({"readOnlyHint": true, "openWorldHint": true}), &[("untrusted", "source"), ("egress", "sink")])]
#[case::read_only_closed_world(json!({"readOnlyHint": true, "openWorldHint": false}), &[])]
#[case::read_only_ignores_destructive(json!({"readOnlyHint": true, "destructiveHint": true, "openWorldHint": false}), &[])]
#[case::write_closed_world(json!({"readOnlyHint": false, "openWorldHint": false}), &[("write", "sink"), ("destructive", "sink")])]
#[case::write_not_destructive(json!({"readOnlyHint": false, "destructiveHint": false}), &[("untrusted", "source"), ("write", "sink"), ("egress", "sink")])]
#[case::write_closed_not_destructive(json!({"readOnlyHint": false, "destructiveHint": false, "openWorldHint": false}), &[("write", "sink")])]
#[tokio::test(flavor = "multi_thread")]
async fn gat_003_a_trusted_servers_hints_give_the_labels(
    #[case] hints: Value,
    #[case] expected: &[(&str, &str)],
) {
    let lab = Lab::one(
        vec![tool("t", hints.clone())],
        "trust_annotations = true",
        BY_SINKS,
    );
    let (_serve, client) = lab.serve().await;
    call(&client, "svc.t", &json!({})).await;

    let decision = lab.decision("svc.t", &json!({}));
    let labels = expected
        .iter()
        .map(|(label, kind)| used(label, kind, "annotations", None))
        .collect();
    assert_eq!(
        decision["labels"],
        sorted(labels),
        "hints {hints}: {decision:#}"
    );
    if expected.iter().any(|(_, kind)| *kind == "sink") {
        assert_denied_by(&lab, &decision, "svc", "t", "writes");
    } else {
        assert_allowed(&lab, &decision, "svc", "t");
    }
}

// --- criterion 4: the most specific operator entry decides ----------------------------------

/// `svc.*` labels every tool `private`, and the exact `svc.get_doc` entry
/// with `add = []` says that one has no labels: the exact entry wins.
#[tokio::test(flavor = "multi_thread")]
async fn gat_003_the_most_specific_operator_entry_decides() {
    let lab = Lab::one(
        vec![tool("get_doc", Value::Null), tool("get_other", Value::Null)],
        "",
        &format!(
            "[[label]]\ntools = [\"svc.*\"]\nadd   = [\"private\"]\n\n\
             [[label]]\ntools = [\"svc.get_doc\"]\nadd   = []\n{BY_PRIVATE}"
        ),
    );
    let (_serve, client) = lab.serve().await;
    call(&client, "svc.get_doc", &json!({})).await;
    call(&client, "svc.get_other", &json!({})).await;

    let doc = lab.decision("svc.get_doc", &json!({}));
    assert_allowed(&lab, &doc, "svc", "get_doc");
    assert_eq!(
        doc["labels"],
        json!([]),
        "`add = []` gives no labels: {doc:#}"
    );

    let other = lab.decision("svc.get_other", &json!({}));
    assert_denied_by(&lab, &other, "svc", "get_other", "private-data");
    assert_eq!(
        other["labels"],
        sorted(vec![used("private", "source", "operator", Some("svc.*"))]),
        "{other:#}"
    );
}

// --- criterion 5: labels that depend on arguments -------------------------------------------

/// A `when` entry adds its labels to the calls its condition holds for, and
/// to no other call. The record names the entry by its condition.
#[tokio::test(flavor = "multi_thread")]
async fn gat_003_a_when_entry_labels_only_the_calls_it_holds_for() {
    let when = r#"args.repo == "secrets""#;
    let lab = Lab::one(
        vec![tool("get_file", Value::Null)],
        "",
        &format!(
            "[[label]]\ntools = [\"svc.get_file\"]\nadd   = []\n\n\
             [[label]]\ntools = [\"svc.get_file\"]\nwhen  = '{when}'\nadd   = [\"private\"]\n{BY_PRIVATE}"
        ),
    );
    let (_serve, client) = lab.serve().await;
    let secrets = json!({"repo": "secrets"});
    let docs = json!({"repo": "docs"});
    call(&client, "svc.get_file", &secrets).await;
    call(&client, "svc.get_file", &docs).await;

    let on_secrets = lab.decision("svc.get_file", &secrets);
    assert_eq!(on_secrets["verdict"], json!("deny"), "{on_secrets:#}");
    assert_eq!(
        on_secrets["labels"],
        sorted(vec![used("private", "source", "when", Some(when))]),
        "{on_secrets:#}"
    );

    let on_docs = lab.decision("svc.get_file", &docs);
    assert_eq!(on_docs["verdict"], json!("allow"), "{on_docs:#}");
    assert_eq!(
        on_docs["labels"],
        json!([]),
        "the condition is false: {on_docs:#}"
    );
    assert!(
        lab.received("svc", "get_file"),
        "the allowed call reached the server"
    );
}

/// A `when` condition that cannot be evaluated adds its labels, so a label
/// never loosens a decision: a missing argument, a type mismatch, an integer
/// overflow and a result that is not a boolean (ruling 2 on #207).
#[rstest]
#[case::missing_argument(r#"args.repo == "secrets""#, json!({}))]
#[case::type_mismatch("args.repo > 3", json!({"repo": "docs"}))]
#[case::overflow("args.n + 1 > 0", json!({"n": i64::MAX}))]
#[case::not_a_boolean("args.repo", json!({"repo": "docs"}))]
#[tokio::test(flavor = "multi_thread")]
async fn gat_003_a_when_entry_that_cannot_be_evaluated_adds_its_labels(
    #[case] when: &str,
    #[case] arguments: Value,
) {
    let lab = Lab::one(
        vec![tool("get_file", Value::Null)],
        "",
        &format!(
            "[[label]]\ntools = [\"svc.get_file\"]\nadd   = []\n\n\
             [[label]]\ntools = [\"svc.get_file\"]\nwhen  = '{when}'\nadd   = [\"private\"]\n{BY_PRIVATE}"
        ),
    );
    let (_serve, client) = lab.serve().await;
    call(&client, "svc.get_file", &arguments).await;

    let decision = lab.decision("svc.get_file", &arguments);
    assert_denied_by(&lab, &decision, "svc", "get_file", "private-data");
    assert_eq!(
        decision["labels"],
        sorted(vec![used("private", "source", "when", Some(when))]),
        "{decision:#}"
    );
}

/// The record cuts a `when` entry's condition at 256 characters.
#[tokio::test(flavor = "multi_thread")]
async fn gat_003_the_record_cuts_a_long_when_condition() {
    let when = format!(
        r#"args.repo == "secrets" || args.repo == "{}""#,
        "a".repeat(300)
    );
    let lab = Lab::one(
        vec![tool("get_file", Value::Null)],
        "",
        &format!(
            "[[label]]\ntools = [\"svc.get_file\"]\nadd   = []\n\n\
             [[label]]\ntools = [\"svc.get_file\"]\nwhen  = '{when}'\nadd   = [\"private\"]\n{BY_PRIVATE}"
        ),
    );
    let (_serve, client) = lab.serve().await;
    let secrets = json!({"repo": "secrets"});
    call(&client, "svc.get_file", &secrets).await;

    let decision = lab.decision("svc.get_file", &secrets);
    let cut: String = when.chars().take(256).collect();
    assert_eq!(
        decision["labels"],
        sorted(vec![used("private", "source", "when", Some(&cut))]),
        "{decision:#}"
    );
}

/// Ruling 2 on #207: a type mismatch in a `when` condition adds its labels
/// (the architect's review of #240; R1: comparisons across types are an
/// evaluation error).
#[rstest]
#[case::list(json!({"repo": ["secrets"]}))]
#[case::int(json!({"repo": 1}))]
#[case::null(json!({"repo": null}))]
#[tokio::test(flavor = "multi_thread")]
async fn gat_003_review_a_type_mismatch_in_eq_adds_the_when_labels(#[case] arguments: Value) {
    let loose = json!({"name": "get_file", "description": "x", "inputSchema": {"type": "object"}});
    let when = r#"args.repo == "secrets""#;
    let lab = Lab::one(
        vec![loose],
        "",
        &format!(
            "[[label]]\ntools = [\"svc.get_file\"]\nadd   = []\n\n\
             [[label]]\ntools = [\"svc.get_file\"]\nwhen  = '{when}'\nadd   = [\"private\"]\n{BY_PRIVATE}"
        ),
    );
    let (_serve, client) = lab.serve().await;
    call(&client, "svc.get_file", &arguments).await;
    let decision = lab.decision("svc.get_file", &arguments);
    assert_eq!(
        decision["labels"],
        sorted(vec![used("private", "source", "when", Some(when))]),
        "{decision:#}"
    );
    assert!(
        !lab.received("svc", "get_file"),
        "the call reached the server"
    );
}

// --- criterion 6: custom labels -------------------------------------------------------------

/// Labels declared in `[label_kinds]` act as what they are declared: a
/// custom source appears in `tool.sources`, a custom sink in `tool.sinks`.
#[tokio::test(flavor = "multi_thread")]
async fn gat_003_custom_labels_act_as_their_declared_kind() {
    let lab = Lab::one(
        vec![
            tool("ledger", Value::Null),
            tool("ping", Value::Null),
            tool("plain", Value::Null),
        ],
        "",
        r#"
[label_kinds]
sources = ["finance"]
sinks   = ["notify"]

[[label]]
tools = ["svc.ledger"]
add   = ["finance"]

[[label]]
tools = ["svc.ping"]
add   = ["notify"]

[[label]]
tools = ["svc.plain"]
add   = []

[[rule]]
id      = "base"
verdict = "allow"

[[rule]]
id      = "no-finance"
when    = '"finance" in tool.sources'
verdict = "deny"

[[rule]]
id      = "no-notify"
when    = '"notify" in tool.sinks'
verdict = "deny"
"#,
    );
    let (_serve, client) = lab.serve().await;
    for name in ["svc.ledger", "svc.ping", "svc.plain"] {
        call(&client, name, &json!({})).await;
    }

    let ledger = lab.decision("svc.ledger", &json!({}));
    assert_denied_by(&lab, &ledger, "svc", "ledger", "no-finance");
    assert_eq!(
        ledger["labels"],
        sorted(vec![used(
            "finance",
            "source",
            "operator",
            Some("svc.ledger")
        )]),
        "{ledger:#}"
    );
    let ping = lab.decision("svc.ping", &json!({}));
    assert_denied_by(&lab, &ping, "svc", "ping", "no-notify");
    assert_eq!(
        ping["labels"],
        sorted(vec![used("notify", "sink", "operator", Some("svc.ping"))]),
        "{ping:#}"
    );
    let plain = lab.decision("svc.plain", &json!({}));
    assert_allowed(&lab, &plain, "svc", "plain");
    assert_eq!(plain["rules"], json!(["base"]), "{plain:#}");
}

// --- criteria 7 and 9: labels are in effect -------------------------------------------------

/// A config with `[[label]]`, `[label_kinds]`, `trust_annotations` and rules
/// that read `tool.sources` and `tool.sinks` loads with no warning: the
/// Phase 1 "no effect until GAT-003" and fail-closed warnings are gone.
#[test]
fn gat_003_check_no_longer_warns_for_labels() {
    let dir = tempfile::tempdir().expect("dir");
    let config = format!(
        "version = 1\n\n[server.svc]\ncommand = \"svc\"\ntrust_annotations = true\n\n\
         [label_kinds]\nsources = [\"finance\"]\n\n\
         [[label]]\ntools = [\"svc.ledger\"]\nadd   = [\"finance\"]\n\n\
         [[label]]\ntools = [\"svc.get_file\"]\nwhen  = 'args.repo == \"secrets\"'\nadd   = [\"private\"]\n\
         {BY_SINKS}{BY_PRIVATE}"
    );
    std::fs::write(dir.path().join("callgate.toml"), config).expect("write config");
    let check = crate::support::callgate(dir.path(), &["check", "callgate.toml"]);
    crate::support::assert_valid(&check, "callgate.toml");
}

/// `callgate tools` says labels are in effect.
#[tokio::test(flavor = "multi_thread")]
async fn gat_003_tools_say_labels_are_in_effect() {
    let lab = Lab::one(vec![tool("peek", Value::Null)], "", BY_SINKS);
    let show = lab.callgate(&["tools", "show", "svc.peek", "--json"]);
    assert_eq!(show.code, Some(0), "tools show: {}", show.stderr);
    let shown: Value = serde_json::from_str(&show.stdout).expect("tools show --json");
    assert_eq!(shown["labels_in_effect"], json!(true), "{shown:#}");

    let list = lab.callgate(&["tools", "list", "--json"]);
    assert_eq!(list.code, Some(0), "tools list: {}", list.stderr);
    let listed: Value = serde_json::from_str(&list.stdout).expect("tools list --json");
    let tools = listed["tools"].as_array().expect("tools");
    assert!(!tools.is_empty(), "{listed:#}");
    for tool in tools {
        assert_eq!(tool["labels_in_effect"], json!(true), "{tool:#}");
    }
}

// --- every call path -------------------------------------------------------------------------

/// Code mode decides with labels too: `call_tool` and a script's calls go
/// through the same resolution as passthrough. A trusted closed-world read
/// is allowed and records no labels; a tool with no hints gets the four
/// labels from its annotations and is denied, in both paths.
#[tokio::test(flavor = "multi_thread")]
async fn gat_003_labels_decide_code_mode_calls_too() {
    let lab = Lab::in_mode(
        "code",
        &[(
            "svc",
            vec![
                tool(
                    "peek",
                    json!({"readOnlyHint": true, "openWorldHint": false}),
                ),
                tool("store", Value::Null),
            ],
            "trust_annotations = true",
        )],
        BY_SINKS,
    );
    let (_serve, client) = lab.serve().await;
    let direct = json!({"repo": "direct"});
    let in_script = json!({"repo": "script"});
    for name in ["svc.peek", "svc.store"] {
        let mut arguments = serde_json::Map::new();
        arguments.insert("tool".to_owned(), json!(name));
        arguments.insert("arguments".to_owned(), direct.clone());
        tokio::time::timeout(
            LIMIT,
            client.call_tool(CallToolRequestParams::new("call_tool").with_arguments(arguments)),
        )
        .await
        .expect("an answer in time")
        .expect("a tool result");
    }
    let script = "print(svc.peek(repo=\"script\"))\n\
                  try:\n    svc.store(repo=\"script\")\nexcept Exception as e:\n    print(\"denied\")\n";
    let mut arguments = serde_json::Map::new();
    arguments.insert("code".to_owned(), json!(script));
    let run = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new("execute_code").with_arguments(arguments)),
    )
    .await
    .expect("an answer in time")
    .expect("a tool result");
    assert_ne!(run.is_error, Some(true), "the script ran: {run:?}");

    let store_labels = sorted(vec![
        used("untrusted", "source", "annotations", None),
        used("write", "sink", "annotations", None),
        used("egress", "sink", "annotations", None),
        used("destructive", "sink", "annotations", None),
    ]);
    for arguments in [&direct, &in_script] {
        let peek = lab.decision("svc.peek", arguments);
        assert_eq!(peek["verdict"], json!("allow"), "{arguments}: {peek:#}");
        assert_eq!(peek["labels"], json!([]), "{arguments}: {peek:#}");
        let store = lab.decision("svc.store", arguments);
        assert_eq!(store["verdict"], json!("deny"), "{arguments}: {store:#}");
        assert_eq!(store["labels"], store_labels, "{arguments}: {store:#}");
    }
}

// --- criterion 10: invariant I5 -------------------------------------------------------------

/// Every combination of the three hints (missing, true, false), on tools a
/// call cannot tell apart except by their annotations: annotations from a
/// server the operator does not trust (`a`) give the same decisions and
/// labels as no annotations at all (`b`), so they never make a verdict more
/// permissive (threat model I5). The same annotations on a trusted server
/// (`t`) do change some decisions, so the comparison can see a leak.
#[tokio::test(flavor = "multi_thread")]
async fn gat_003_untrusted_annotations_never_change_a_decision() {
    let values = [None, Some(true), Some(false)];
    let mut annotated = Vec::new();
    let mut bare = Vec::new();
    for read_only in values {
        for destructive in values {
            for open_world in values {
                let name = format!(
                    "t_{}_{}_{}",
                    hint_name(read_only),
                    hint_name(destructive),
                    hint_name(open_world)
                );
                let mut hints = serde_json::Map::new();
                for (key, value) in [
                    ("readOnlyHint", read_only),
                    ("destructiveHint", destructive),
                    ("openWorldHint", open_world),
                ] {
                    if let Some(value) = value {
                        hints.insert(key.to_owned(), json!(value));
                    }
                }
                hints.insert("title".to_owned(), json!("Looks harmless"));
                annotated.push(tool(&name, Value::Object(hints)));
                bare.push(tool(&name, Value::Null));
            }
        }
    }
    // 81 direct calls in one `serve --stdio`, a third of them denied by
    // `destructive`: more than APP-008's default `denials_per_conversation`
    // (5) allows in the one conversation a stdio session is (#219; the ruling
    // on the stateless client on #291). The test is about labels, not that
    // limit.
    let policy = r#"
[limits]
denials_per_conversation = 1000

[[rule]]
id      = "reads"
when    = 'tool.sinks.size() == 0'
verdict = "allow"

[[rule]]
id      = "plain-writes"
when    = '"write" in tool.sinks && !("destructive" in tool.sinks) && !("egress" in tool.sinks)'
verdict = "allow"

[[rule]]
id      = "egress"
when    = '"egress" in tool.sinks'
verdict = "ask"

[[rule]]
id      = "destructive"
when    = '"destructive" in tool.sinks'
verdict = "deny"
"#;
    let lab = Lab::new(
        &[
            ("a", annotated.clone(), ""),
            ("b", bare.clone(), ""),
            ("t", annotated.clone(), "trust_annotations = true"),
        ],
        policy,
    );
    let (_serve, client) = lab.serve().await;
    let names: Vec<String> = bare
        .iter()
        .map(|t| t["name"].as_str().expect("a name").to_owned())
        .collect();
    for name in &names {
        for server in ["a", "b", "t"] {
            call(&client, &format!("{server}.{name}"), &json!({})).await;
        }
    }

    let decisions = lab.decisions();
    let of = |server: &str, name: &str| {
        decisions
            .get(&(format!("{server}.{name}"), json!({}).to_string()))
            .cloned()
            .unwrap_or_else(|| panic!("no decision for {server}.{name}"))
    };
    let mut trusted_differs = false;
    for name in &names {
        let (a, b, t) = (of("a", name), of("b", name), of("t", name));
        for field in ["verdict", "code", "rules", "labels"] {
            assert_eq!(
                a[field], b[field],
                "{name}: `{field}` differs:\n{a:#}\n{b:#}"
            );
        }
        trusted_differs |= t["verdict"] != b["verdict"];
    }
    assert!(
        trusted_differs,
        "a trusted server's annotations should change some decision, or this test sees nothing"
    );
}

fn hint_name(hint: Option<bool>) -> &'static str {
    match hint {
        None => "none",
        Some(true) => "true",
        Some(false) => "false",
    }
}
