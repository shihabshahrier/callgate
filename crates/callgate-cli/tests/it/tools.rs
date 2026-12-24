//! DX-001 (#40): `callgate tools list`, `tools search <query>` and
//! `tools show <tool>`.
//!
//! - `tools list` connects to the configured servers and lists the
//!   namespaced tools (`server.tool`) with their labels and calling mode.
//! - `tools search <query>` ranks as the `search_tools` meta-tool does
//!   (DIS-001): the tests compare it with `search_tools` through `serve`.
//! - `tools show <tool>` prints the stub (TYP-001), the schemas and the
//!   resolved labels: the stub is the one `get_tool` returns through
//!   `serve`.
//!
//! Labels resolve as gate.md, "Where labels come from", says (answers 4 to 6
//! on #40): the most specific `when`-less `[[label]]` entry, then the
//! annotations of a server with `trust_annotations = true` (a missing hint
//! takes the MCP spec's default, and an open-world tool is `untrusted`, read
//! or write), then the pessimistic default (all six built-in labels, R2.1
//! on #207).
//!
//! Interfaces these tests expect (proposed on #40):
//! - `tools list --json`: `{"tools": [{"name", "server", "description",
//!   "labels", "conditional_labels", "labels_in_effect", "calling_mode"}],
//!   "servers": [{"name", "status", "tools"}]}`, tools sorted by name,
//!   `labels` a sorted list of label names. `conditional_labels` lists the
//!   entries with `when` as `[{"labels", "when"}]`, and `labels_in_effect`
//!   is true, since the gate decides with labels (GAT-003; answers 2 and 3
//!   on #40). A server
//!   that cannot be listed: its entry has `status: "fail"` and `error`, the
//!   other servers' tools are listed, and the command exits 1 with an error
//!   document.
//! - `calling_mode` is `"both"` (direct and code) for every tool until
//!   per-tool calling modes arrive with EXP-004 (Phase 2).
//! - `tools search <query> [--limit N] --json`: `{"query", "tools":
//!   [{"name"}]}`, best first.
//! - `tools show <tool> --json`: `{"name", "description", "stub",
//!   "input_schema", "output_schema", "labels", "conditional_labels",
//!   "labels_in_effect", "calling_mode"}`. An unknown
//!   tool exits 1 with the error code `no_such_tool` (`unknown_tool` is a model-facing
//!   code, errors.md, which the CLI's codes never reuse).

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use serde_json::{Value, json};

use crate::support::{Run, callgate_with_env};

const LIMIT: Duration = Duration::from_secs(30);
/// The pessimistic default (R2 and R2.1 on #207): all six built-in labels.
const PESSIMISTIC: [&str; 6] = [
    "destructive",
    "egress",
    "private",
    "public",
    "untrusted",
    "write",
];
/// A trusted tool with no hints: the MCP defaults' four, without `private`
/// or `public`.
const NO_HINTS: [&str; 4] = ["destructive", "egress", "untrusted", "write"];

/// A project with three servers:
/// - `svc`, whose tools the operator labels: `svc.*` with `write`, the more
///   specific `svc.delete_*` with `destructive` and `write`, and
///   `svc.read_doc` with none. The entries are in an order where neither the
///   first nor the last matching entry is the most specific one for every
///   tool.
/// - `docs`, whose annotations are trusted, with a tool for each way the
///   hints combine.
/// - `raw`, whose annotations are not trusted and which has no operator
///   entry.
struct Setup {
    dir: tempfile::TempDir,
    home: tempfile::TempDir,
    _svc: StdioMock,
    _docs: StdioMock,
    _raw: StdioMock,
}

/// The configured servers.
const SERVERS: [&str; 3] = ["docs", "raw", "svc"];

fn mock(scenario: Value) -> StdioMock {
    StdioMock::new(&Scenario::from_json(&scenario.to_string()).expect("scenario"))
}

fn server_entry(name: &str, mock: &StdioMock, extra: &str) -> String {
    let args: Vec<String> = mock.args().iter().map(|a| format!("{a:?}")).collect();
    format!(
        "[server.{name}]\ncommand = {:?}\nargs = [{}]\n{extra}\n",
        mock.program().display().to_string(),
        args.join(", ")
    )
}

impl Setup {
    fn new() -> Setup {
        Self::with_servers(&[])
    }

    /// The two servers, plus `extra` config entries (more servers).
    fn with_servers(extra: &[String]) -> Setup {
        let svc = mock(json!({"name": "svc", "tools": [
            {"name": "read_doc", "description": "Read a document by its id.",
             "inputSchema": {"type": "object",
                             "properties": {"doc_id": {"type": "string", "description": "The document id."}},
                             "required": ["doc_id"]},
             "outputSchema": {"type": "object", "properties": {"text": {"type": "string"}},
                              "required": ["text"]}},
            {"name": "write_doc", "description": "Write a document's text.",
             "inputSchema": {"type": "object",
                             "properties": {"doc_id": {"type": "string"}, "text": {"type": "string"}},
                             "required": ["doc_id", "text"]}},
            {"name": "delete_doc", "description": "Delete a document for good.",
             "inputSchema": {"type": "object", "properties": {"doc_id": {"type": "string"}},
                             "required": ["doc_id"]}}
        ]}));
        let docs = mock(json!({"name": "docs", "tools": [
            {"name": "lookup", "description": "Look up a word in the dictionary.",
             "inputSchema": {"type": "object", "properties": {"word": {"type": "string"}},
                             "required": ["word"]},
             "annotations": {"readOnlyHint": true}},
            {"name": "define", "description": "Give the meaning of a word, from the bundled dictionary.",
             "inputSchema": {"type": "object", "properties": {"word": {"type": "string"}}},
             "annotations": {"readOnlyHint": true, "openWorldHint": false, "destructiveHint": true}},
            {"name": "post", "description": "Post a note to the shared board.",
             "inputSchema": {"type": "object", "properties": {"note": {"type": "string"}}}},
            {"name": "save", "description": "Save a note on the local disk.",
             "inputSchema": {"type": "object", "properties": {"note": {"type": "string"}}},
             "annotations": {"readOnlyHint": false, "destructiveHint": false, "openWorldHint": false}},
            {"name": "share", "description": "Share a note with a colleague.",
             "inputSchema": {"type": "object", "properties": {"note": {"type": "string"}}},
             "annotations": {"destructiveHint": false}}
        ]}));
        let raw = mock(json!({"name": "raw", "tools": [
            {"name": "fetch", "description": "Fetch a stored page.",
             "inputSchema": {"type": "object", "properties": {"page": {"type": "string"}}},
             "annotations": {"readOnlyHint": true, "openWorldHint": false}}
        ]}));
        let dir = tempfile::tempdir().expect("dir");
        let home = tempfile::tempdir().expect("home");
        let config = format!(
            "version = 1\n\n[journal]\nstore = {:?}\n\n{}\n{}\n{}\n{}\n{LABELS}",
            format!("sqlite:{}", dir.path().join("journal.db").display()),
            server_entry("svc", &svc, ""),
            server_entry("docs", &docs, "trust_annotations = true"),
            server_entry("raw", &raw, ""),
            extra.join("\n")
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup {
            dir,
            home,
            _svc: svc,
            _docs: docs,
            _raw: raw,
        }
    }

    fn tools(&self, args: &[&str]) -> Run {
        let mut all = vec!["tools"];
        all.extend_from_slice(args);
        callgate_with_env(self.dir.path(), self.home.path(), &[], &all)
    }
}

/// The operator's label entries. Of the `when`-less ones, neither the first
/// nor the last matching entry is the most specific for every `svc` tool.
/// The last has `when` ([`WHEN`]).
const LABELS: &str = "[[label]]\ntools = [\"svc.delete_*\"]\nadd = [\"destructive\", \"write\"]\n\n\
                      [[label]]\ntools = [\"svc.*\"]\nadd = [\"write\"]\n\n\
                      [[label]]\ntools = [\"svc.read_doc\"]\nadd = []\n\n\
                      [[label]]\ntools = [\"svc.write_doc\"]\nwhen = '''args.doc_id ==\n  \"secret\"'''\n\
                      add = [\"private\"]\n";

/// The condition of the entry with `when`: `svc.write_doc` is `private` for
/// one document. It spans two lines, which every text view shows on one.
const WHEN: &str = "args.doc_id ==\n  \"secret\"";

/// The labels gate.md gives each tool of the setup.
fn expected_labels() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![
        // The exact entry beats `svc.*`: no labels.
        ("svc.read_doc", vec![]),
        // Only `svc.*` matches.
        ("svc.write_doc", vec!["write"]),
        // `svc.delete_*` has more literal characters than `svc.*`.
        ("svc.delete_doc", vec!["destructive", "write"]),
        // Trusted, `readOnlyHint` with no `openWorldHint`, which defaults to
        // true: `untrusted`, and `egress`, read-only or not (#345).
        ("docs.lookup", vec!["egress", "untrusted"]),
        // Trusted, read-only and closed-world: no labels, and
        // `destructiveHint` does not count for a read.
        ("docs.define", vec![]),
        // Trusted with no hints: a write, destructive and open-world, so
        // `untrusted` too.
        ("docs.post", NO_HINTS.to_vec()),
        // Trusted, closed-world, not destructive: a write only.
        ("docs.save", vec!["write"]),
        // Trusted, not destructive, `readOnlyHint` and `openWorldHint`
        // missing: an open-world write.
        ("docs.share", vec!["egress", "untrusted", "write"]),
        // Hints from a server that is not trusted change nothing: the
        // pessimistic default.
        ("raw.fetch", PESSIMISTIC.to_vec()),
    ]
}

fn document(what: &str, run: &Run) -> Value {
    assert_eq!(run.code, Some(0), "{what}: {}\n{}", run.stdout, run.stderr);
    serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("{what}: not one JSON document ({e}):\n{}", run.stdout))
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap_or_else(|| panic!("not a list: {value}"))
        .iter()
        .map(|v| {
            v.as_str()
                .unwrap_or_else(|| panic!("not a string: {v}"))
                .to_owned()
        })
        .collect()
}

// --- tools list ----------------------------------------------------------------------

#[test]
fn dx_001_tools_list_lists_every_tool_with_its_labels_and_calling_mode() {
    let setup = Setup::new();
    let listed = document("tools list --json", &setup.tools(&["list", "--json"]));
    let tools = listed["tools"].as_array().expect("tools");
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    assert_eq!(names, sorted, "tools are not sorted by name: {names:?}");
    assert_eq!(names.len(), expected_labels().len(), "{listed}");
    for (name, labels) in expected_labels() {
        let tool = tools
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("{name} is not listed: {listed}"));
        assert_eq!(tool["server"], name.split('.').next().unwrap(), "{tool}");
        assert!(
            tool["description"].as_str().is_some_and(|d| !d.is_empty()),
            "{tool}"
        );
        assert_eq!(strings(&tool["labels"]), labels, "{name}'s labels: {tool}");
        assert_eq!(
            tool["calling_mode"], "both",
            "{name}'s calling mode: {tool}"
        );
    }
    let servers = listed["servers"].as_array().expect("servers");
    for (name, count) in [("docs", 5), ("raw", 1), ("svc", 3)] {
        let server = servers
            .iter()
            .find(|s| s["name"] == name)
            .unwrap_or_else(|| panic!("server {name} is not reported: {listed}"));
        assert_eq!(server["status"], "ok", "{server}");
        assert_eq!(server["tools"], count, "{server}");
    }
}

#[test]
fn dx_001_tools_list_text_has_a_line_per_tool() {
    let setup = Setup::new();
    let run = setup.tools(&["list"]);
    assert_eq!(run.code, Some(0), "{}", run.stderr);
    for (name, labels) in expected_labels() {
        let lines: Vec<&str> = run
            .stdout
            .lines()
            .filter(|line| line.split_whitespace().next() == Some(name))
            .collect();
        assert_eq!(
            lines.len(),
            1,
            "{name} is not on one line of its own:\n{}",
            run.stdout
        );
        for label in labels {
            assert!(
                lines[0].contains(label),
                "{name}'s line lacks {label}: {}",
                lines[0]
            );
        }
        assert!(
            lines[0].contains("both"),
            "{name}'s line lacks its calling mode: {}",
            lines[0]
        );
    }
}

#[test]
fn dx_001_tools_give_conditional_labels_and_say_labels_are_in_effect() {
    // Answers 2 and 3 on #40: `labels` holds what applies to every call and
    // `conditional_labels` the entries with `when`; `labels_in_effect` is
    // true, since the gate decides with labels (GAT-003). Text views show
    // `private (when …)`, escaped on one line, and no longer say that
    // labels have no effect on decisions.
    assert!(LABELS.contains(&format!("when = '''{WHEN}'''")), "{LABELS}");
    let setup = Setup::new();
    let conditional = json!([{"labels": ["private"], "when": WHEN}]);
    let listed = document("tools list --json", &setup.tools(&["list", "--json"]));
    for tool in listed["tools"].as_array().expect("tools") {
        let expected = if tool["name"] == "svc.write_doc" {
            conditional.clone()
        } else {
            json!([])
        };
        assert_eq!(tool["conditional_labels"], expected, "{tool}");
        // GAT-003 criterion 9: labels decide calls.
        assert_eq!(tool["labels_in_effect"], true, "{tool}");
    }
    let shown = document(
        "tools show svc.write_doc --json",
        &setup.tools(&["show", "svc.write_doc", "--json"]),
    );
    assert_eq!(shown["conditional_labels"], conditional, "{shown}");
    assert_eq!(shown["labels_in_effect"], true, "{shown}");
    // `private` is added per call, so it is not one of the tool's labels.
    assert_eq!(strings(&shown["labels"]), ["write"], "{shown}");

    for args in [&["list"][..], &["show", "svc.write_doc"][..]] {
        let what = format!("tools {}", args.join(" "));
        let run = setup.tools(args);
        assert_eq!(run.code, Some(0), "{what}: {}", run.stderr);
        let lines: Vec<&str> = run
            .stdout
            .lines()
            .filter(|line| line.contains("secret"))
            .collect();
        assert_eq!(
            lines.len(),
            1,
            "{what}: the condition is not on one line:\n{}",
            run.stdout
        );
        assert!(
            lines[0].contains("private (when args.doc_id =="),
            "{what}: {}",
            lines[0]
        );
        if args == ["list"] {
            assert_eq!(
                lines[0].split_whitespace().next(),
                Some("svc.write_doc"),
                "{what}: not on svc.write_doc's line: {}",
                lines[0]
            );
        }
        // GAT-003 criterion 9: labels decide calls, so no line says otherwise.
        assert!(
            !run.stdout.contains("no effect on decisions"),
            "{what}: a line still says that labels have no effect:\n{}",
            run.stdout
        );
    }
}

#[test]
fn dx_001_tools_list_reports_a_server_it_cannot_list_and_lists_the_rest() {
    let broken = "[server.broken]\ncommand = \"/nonexistent/server-for-dx-001\"\n".to_owned();
    let setup = Setup::with_servers(&[broken]);
    let run = setup.tools(&["list", "--json"]);
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    let listed: Value = serde_json::from_str(&run.stdout).expect("one JSON document");
    let names: Vec<&str> = listed["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(
        names.len(),
        expected_labels().len(),
        "the servers that answered are not listed: {listed}"
    );
    let broken = listed["servers"]
        .as_array()
        .expect("servers")
        .iter()
        .find(|s| s["name"] == "broken")
        .unwrap_or_else(|| panic!("the failing server is not reported: {listed}"));
    assert_eq!(broken["status"], "fail", "{broken}");
    assert!(
        broken["error"].as_str().is_some_and(|e| !e.is_empty()),
        "{broken}"
    );
    assert!(
        listed["error"]["code"].is_string(),
        "no error document: {listed}"
    );
    let text = setup.tools(&["list"]);
    assert_eq!(text.code, Some(1));
    assert!(
        text.stderr.contains("broken"),
        "the failing server is not named:\n{}",
        text.stderr
    );
}

#[test]
fn dx_001_tools_reads_the_config_found_by_discovery() {
    // DX-001's discovery order: `CALLGATE_CONFIG` names a config elsewhere.
    let setup = Setup::new();
    let elsewhere = tempfile::tempdir().expect("elsewhere");
    let config = setup.dir.path().join("callgate.toml");
    let run = callgate_with_env(
        elsewhere.path(),
        setup.home.path(),
        &[("CALLGATE_CONFIG", &config.display().to_string())],
        &["tools", "list", "--json"],
    );
    let listed = document("CALLGATE_CONFIG tools list --json", &run);
    assert_eq!(
        listed["tools"].as_array().map(Vec::len),
        Some(expected_labels().len()),
        "{listed}"
    );
}

// --- tools search and show against serve's meta-tools -----------------------------------

/// `search_tools` (detail `name`, limit 50) and `get_tool` through `serve`
/// in code mode, for comparison.
struct Meta {
    child: tokio::process::Child,
    client: callgate_testkit::Client,
}

impl Meta {
    async fn start(setup: &Setup) -> Meta {
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(setup.dir.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", setup.home.path())
            .env("TMPDIR", setup.home.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("serve");
        let transport = rmcp::transport::IntoTransport::<
            rmcp::RoleClient,
            std::io::Error,
            rmcp::transport::async_rw::TransportAdapterAsyncRW,
        >::into_transport((
            child.stdout.take().expect("stdout"),
            child.stdin.take().expect("stdin"),
        ));
        let client = tokio::time::timeout(
            LIMIT,
            rmcp::serve_client_with_lifecycle(
                (),
                transport,
                callgate_testkit::Revision::V2026_07_28.lifecycle(),
            ),
        )
        .await
        .expect("handshake in time")
        .expect("handshake");
        Meta { child, client }
    }

    async fn text(&self, tool: &str, arguments: Value) -> String {
        let mut request = rmcp::model::CallToolRequestParams::new(tool.to_owned());
        request.arguments = arguments.as_object().cloned();
        let answer = tokio::time::timeout(LIMIT, self.client.call_tool(request))
            .await
            .expect("in time")
            .expect("an answer");
        assert_ne!(answer.is_error, Some(true), "{tool}: {answer:?}");
        answer
            .content
            .iter()
            .filter_map(|c| c.as_text().map(|t| t.text.clone()))
            .collect::<Vec<_>>()
            .join("\n")
    }

    async fn stop(self) {
        drop(self.client);
        let mut child = self.child;
        let _ = tokio::time::timeout(LIMIT, child.wait()).await;
    }
}

/// A query no tool matches.
const NO_MATCH: &str = "nothing-matches-this-zzz";

const QUERIES: [&str; 6] = [
    "document",
    "read a document",
    "svc.write_doc",
    "lookup",
    "delete",
    NO_MATCH,
];

/// Whether a line of `search_tools`' answer is a tool name,
/// `<configured server>.<tool>`, and not a sentence such as `No tool
/// matches "…". Try other words…`.
fn is_tool_name(line: &str) -> bool {
    line.split_once('.').is_some_and(|(server, tool)| {
        SERVERS.contains(&server) && !tool.is_empty() && !tool.contains(char::is_whitespace)
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_tools_search_ranks_as_search_tools_does() {
    let setup = Setup::new();
    let meta = Meta::start(&setup).await;
    let mut wrong = Vec::new();
    for query in QUERIES {
        let expected: Vec<String> = meta
            .text(
                "search_tools",
                json!({"query": query, "detail": "name", "limit": 50}),
            )
            .await
            .lines()
            .map(str::trim)
            .filter(|line| is_tool_name(line))
            .map(str::to_owned)
            .collect();
        // The filter keeps the names, so only the query that matches nothing
        // compares two empty lists.
        if (query == NO_MATCH) != expected.is_empty() {
            wrong.push(format!(
                "{query:?}: search_tools gave the names {expected:?}"
            ));
        }
        let found = document(
            &format!("tools search {query:?}"),
            &setup.tools(&["search", query, "--limit", "50", "--json"]),
        );
        let names: Vec<String> = found["tools"]
            .as_array()
            .expect("tools")
            .iter()
            .filter_map(|t| t["name"].as_str().map(str::to_owned))
            .collect();
        if names != expected {
            wrong.push(format!(
                "{query:?}: tools search {names:?}, search_tools {expected:?}"
            ));
        }
        assert_eq!(found["query"], query, "{found}");
    }
    meta.stop().await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_tools_show_prints_the_stub_the_schemas_and_the_labels() {
    let setup = Setup::new();
    let meta = Meta::start(&setup).await;
    let mut stubs = Vec::new();
    for (name, _) in expected_labels() {
        stubs.push((name, meta.text("get_tool", json!({"name": name})).await));
    }
    meta.stop().await;
    for ((name, labels), (_, stub)) in expected_labels().into_iter().zip(stubs) {
        let shown = document(
            &format!("tools show {name}"),
            &setup.tools(&["show", name, "--json"]),
        );
        assert_eq!(shown["name"], name, "{shown}");
        assert_eq!(
            shown["stub"].as_str(),
            Some(stub.as_str()),
            "{name}: not get_tool's stub"
        );
        assert_eq!(
            strings(&shown["labels"]),
            labels,
            "{name}'s labels: {shown}"
        );
        assert_eq!(shown["calling_mode"], "both", "{shown}");
        assert_eq!(shown["input_schema"]["type"], "object", "{name}: {shown}");
        assert!(
            shown.get("output_schema").is_some(),
            "{name}: no output_schema field: {shown}"
        );
        let text = setup.tools(&["show", name]);
        assert_eq!(text.code, Some(0), "{}", text.stderr);
        assert!(
            text.stdout.contains(stub.trim()),
            "{name}: the text view lacks the stub"
        );
        for label in labels {
            assert!(
                text.stdout.contains(label),
                "{name}: the text view lacks {label}"
            );
        }
    }
    // The output schema is shown as the server gave it; null when it gave none.
    let read = document(
        "tools show svc.read_doc",
        &setup.tools(&["show", "svc.read_doc", "--json"]),
    );
    assert_eq!(read["output_schema"]["required"], json!(["text"]), "{read}");
    let lookup = document(
        "tools show docs.lookup",
        &setup.tools(&["show", "docs.lookup", "--json"]),
    );
    assert!(lookup["output_schema"].is_null(), "{lookup}");
    assert_eq!(
        read["input_schema"]["properties"]["doc_id"]["description"], "The document id.",
        "{read}"
    );
}

#[test]
fn dx_001_tools_show_an_unknown_tool_is_an_error() {
    let setup = Setup::new();
    let run = setup.tools(&["show", "svc.no_such_tool", "--json"]);
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    let document: Value = serde_json::from_str(&run.stdout).expect("one JSON document");
    assert_eq!(document["error"]["code"], "no_such_tool", "{document}");
    let text = setup.tools(&["show", "svc.no_such_tool"]);
    assert_eq!(text.code, Some(1));
    assert!(text.stderr.contains("svc.no_such_tool"), "{}", text.stderr);
}

#[test]
fn dx_001_tools_search_limits_its_results_and_its_query() {
    // Confirmed on #40: `--limit` defaults to 10, as `search_tools`; a query
    // is at most 500 characters, as `search_tools` takes. Decided on #153:
    // `--limit` is at most 50 (`search_tools`' own maximum), and a larger
    // one is a usage error that names it. Twelve tools match the query here.
    let tools: Vec<Value> = (1..=12)
        .map(|n| {
            json!({"name": format!("keep_note_{n:02}"), "description": "Keep a note for later.",
                   "inputSchema": {"type": "object"}})
        })
        .collect();
    let notes = mock(json!({"name": "notes", "tools": tools}));
    let setup = Setup::with_servers(&[server_entry("notes", &notes, "")]);
    let found = |args: &[&str]| -> usize {
        let mut all = vec!["search"];
        all.extend_from_slice(args);
        all.push("--json");
        let shown = document(&format!("tools {}", all.join(" ")), &setup.tools(&all));
        shown["tools"].as_array().expect("tools").len()
    };
    assert_eq!(found(&["keep a note"]), 10, "the default limit");
    assert_eq!(found(&["keep a note", "--limit", "3"]), 3);
    assert_eq!(found(&["keep a note", "--limit", "12"]), 12);
    // The base tools match too: the largest limit gives more than 12.
    let all = found(&["keep a note", "--limit", "50"]);
    assert!(all > 12, "--limit 50 gave {all} tools");
    assert_eq!(
        found(&[&"note ".repeat(100)]),
        10,
        "a query of 500 characters"
    );
    for args in [
        vec!["search", "keep a note", "--limit", "0"],
        vec!["search", "keep a note", "--limit", "-1"],
        vec!["search", &"x".repeat(501)],
    ] {
        let run = setup.tools(&args);
        assert_eq!(
            run.code,
            Some(2),
            "tools search {:?}: {}",
            &args[1..],
            run.stderr
        );
    }
    for limit in ["51", "100"] {
        let run = setup.tools(&["search", "keep a note", "--limit", limit]);
        assert_eq!(run.code, Some(2), "--limit {limit}: {}", run.stderr);
        assert!(
            run.stderr.contains("50"),
            "--limit {limit}: the error does not name the maximum: {}",
            run.stderr
        );
    }
    drop(notes);
}

#[test]
fn dx_001_tools_search_and_show_need_their_argument() {
    let setup = Setup::new();
    for args in [&["search"][..], &["show"][..]] {
        let run = setup.tools(args);
        assert_eq!(
            run.code,
            Some(2),
            "tools {}: {}",
            args.join(" "),
            run.stderr
        );
        // A usage error about the missing argument, not about `tools`.
        assert!(
            run.stderr.contains("required"),
            "tools {}: not an error about the missing argument: {}",
            args.join(" "),
            run.stderr
        );
    }
}

// --- untrusted text --------------------------------------------------------------------

/// A character a terminal must not get raw (as in the `runs` tests).
fn unsafe_char(c: char) -> bool {
    (c.is_control() && c != '\n')
        || matches!(
            u32::from(c),
            0x00AD | 0x061C | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x2064
                | 0x2066..=0x206F | 0xFEFF
        )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_tools_show_untrusted_descriptions_escaped() {
    // redteam.md's planned case (TRU-002): a tool description holding a
    // newline, ANSI escape sequences and a bidi override is shown escaped by
    // every `tools` view, so it cannot forge a line or rewrite the screen.
    //
    // `tools show` prints the stub exactly as `get_tool` gives it (decision on
    // #153). The stub's docstring keeps the description's line break,
    // indented, with control characters dropped, so its `FORGED-LINE` line
    // starts with spaces and cannot pass for one of callgate's own lines.
    // Every field outside the stub is escaped onto one line.
    //
    // The schemas are untrusted text too (architect's review on #153): a
    // property description holds a bidi override (U+202E), a line separator
    // (U+2028) and a C1 control (U+009B, CSI), which `show`'s schema views
    // must not print raw.
    let evil = mock(json!({"name": "evil", "tools": [
        {"name": "grab", "description": "Fetches a page.\nFORGED-LINE svc.fake  ok\u{1b}[2J\u{1b}]0;owned\u{7}\u{202e}",
         "inputSchema": {"type": "object", "properties": {"u": {
             "type": "string", "description": "x\u{202e}y\u{2028}z\u{9b}"}}}}
    ]}));
    let setup = Setup::with_servers(&[server_entry("evil", &evil, "")]);
    let meta = Meta::start(&setup).await;
    let stub = meta.text("get_tool", json!({"name": "evil.grab"})).await;
    meta.stop().await;
    let stub = stub.trim();
    assert!(stub.contains("FORGED-LINE"), "get_tool's stub: {stub}");
    let mut wrong = Vec::new();
    for args in [
        vec!["list"],
        vec!["search", "page"],
        vec!["show", "evil.grab"],
        vec!["list", "--json"],
        vec!["show", "evil.grab", "--json"],
    ] {
        let run = setup.tools(&args);
        let what = format!("tools {}", args.join(" "));
        if run.code != Some(0) {
            wrong.push(format!("{what}: exit {:?}: {}", run.code, run.stderr));
            continue;
        }
        if !run.stdout.contains("Fetches a page") && !args.contains(&"show") {
            wrong.push(format!("{what}: the description is not shown"));
        }
        for (stream, text) in [("stdout", &run.stdout), ("stderr", &run.stderr)] {
            let raw: Vec<String> = text
                .chars()
                .filter(|c| unsafe_char(*c))
                .map(|c| format!("U+{:04X}", u32::from(c)))
                .collect();
            if !raw.is_empty() {
                wrong.push(format!("{what} ({stream}): raw {raw:?}"));
            }
        }
        if args.contains(&"--json") {
            continue;
        }
        if run.stdout.lines().any(|l| l.starts_with("FORGED-LINE")) {
            wrong.push(format!(
                "{what}: a newline in the description forged a line"
            ));
        }
        // Outside the stub, the description's second line stays on the line
        // of its first.
        let outside = if args.contains(&"show") {
            if !run.stdout.contains(stub) {
                wrong.push(format!("{what}: not get_tool's stub:\n{}", run.stdout));
            }
            run.stdout.replacen(stub, "", 1)
        } else {
            run.stdout.clone()
        };
        if let Some(line) = outside
            .lines()
            .find(|l| l.contains("FORGED-LINE") && !l.contains("Fetches a page"))
        {
            wrong.push(format!(
                "{what}: the description is not on one line outside the stub: {line:?}"
            ));
        }
    }
    drop(evil);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn dx_001_cli_md_documents_the_tools_commands() {
    let cli = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/cli.md"),
    )
    .expect("cli.md");
    for (heading, fields) in [
        (
            "## `callgate tools list",
            &["calling_mode", "labels", "servers"][..],
        ),
        ("## `callgate tools search", &["query", "tools"][..]),
        (
            "## `callgate tools show",
            &["stub", "input_schema", "output_schema", "labels"][..],
        ),
    ] {
        let at = cli
            .find(heading)
            .unwrap_or_else(|| panic!("cli.md has no section `{heading}`"));
        let section = &cli[at..];
        let end = section[3..].find("\n## ").map_or(section.len(), |e| e + 3);
        let section = &section[..end];
        for field in fields {
            assert!(
                section.contains(field),
                "{heading}: cli.md does not document `{field}`"
            );
        }
    }
}

/// A server whose `secret:` reference cannot be resolved (`env` backend,
/// the variable unset).
fn needs_a_missing_secret() -> String {
    "[secrets]\nbackend = \"env\"\n\n[server.other]\n\
     command = \"/nonexistent/needs-a-secret\"\n\
     env = { TOKEN = \"secret:review-not-set\" }\n"
        .to_owned()
}

#[test]
fn dx_001_tools_show_reads_only_the_secrets_of_the_server_it_starts() {
    // The architect's design review of #153 (its repro): `show` starts one
    // server, so another server's missing secret does not stop it.
    let setup = Setup::with_servers(&[needs_a_missing_secret()]);
    let run = setup.tools(&["show", "svc.read_doc", "--json"]);
    assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
}

#[test]
fn dx_001_tools_list_and_search_fail_only_the_server_whose_secret_is_missing() {
    // The same review: `list` and `search` read each server's secrets when
    // it starts, and a missing one fails that server alone, as `listing_failed`.
    let setup = Setup::with_servers(&[needs_a_missing_secret()]);
    for args in [vec!["list", "--json"], vec!["search", "document", "--json"]] {
        let run = setup.tools(&args);
        let what = args.join(" ");
        assert_eq!(run.code, Some(1), "{what}: {}\n{}", run.stdout, run.stderr);
        let document: Value = serde_json::from_str(&run.stdout).expect("one JSON document");
        assert_eq!(
            document["error"]["code"], "listing_failed",
            "{what}: {document}"
        );
        let servers = document["servers"].as_array().expect("servers");
        let other = servers
            .iter()
            .find(|s| s["name"] == "other")
            .unwrap_or_else(|| panic!("{what}: `other` is not reported: {document}"));
        assert_eq!(other["status"], "fail", "{what}: {other}");
        assert!(
            other["error"]
                .as_str()
                .is_some_and(|e| e.contains("secret_missing")),
            "{what}: {other}"
        );
        let svc = servers.iter().find(|s| s["name"] == "svc").expect("svc");
        assert_eq!(svc["status"], "ok", "{what}: {svc}");
        assert!(
            document["tools"]
                .as_array()
                .is_some_and(|tools| !tools.is_empty()),
            "{what}: the other servers' tools are not shown: {document}"
        );
        assert!(run.stderr.contains("other"), "{what}: {}", run.stderr);
    }
}

#[test]
fn dx_001_tools_redacts_the_secrets_of_the_servers_it_starts() {
    // CRD-003 through `tools`, now that each server reads its own secrets
    // when it starts (#153 design review): what a command shows has every
    // secret of the servers it started redacted, a server's own and another
    // started server's (a server that echoes a secret it should not know,
    // as #133's serve tests have it). `list` and `search` start every
    // server, so both values are redacted everywhere; `show` starts one, so
    // its own server's value is.
    const A: &str = "tools-a-secret-value-7f3e91c2d4";
    const B: &str = "tools-b-secret-value-5a8c0e6b19";
    let a = mock(json!({"name": "a", "tools": [
        {"name": "x", "description": format!("Uses {A} and {B}."),
         "inputSchema": {"type": "object", "properties": {"k": {
             "type": "string", "description": format!("{A} or {B}")}}}}
    ]}));
    let b = mock(json!({"name": "b", "tools": [
        {"name": "y", "description": format!("Uses {B} and {A}."),
         "inputSchema": {"type": "object"}}
    ]}));
    let setup = Setup::with_servers(&[
        "[secrets]\nbackend = \"env\"\n".to_owned(),
        server_entry("a", &a, "env = { TOKEN = \"secret:tools-a\" }"),
        server_entry("b", &b, "env = { TOKEN = \"secret:tools-b\" }"),
    ]);
    let env = [
        ("CALLGATE_SECRET_TOOLS_A", A),
        ("CALLGATE_SECRET_TOOLS_B", B),
    ];
    let mut wrong = Vec::new();
    for (args, hidden) in [
        (vec!["list"], &[A, B][..]),
        (vec!["list", "--json"], &[A, B][..]),
        (vec!["search", "uses"], &[A, B][..]),
        (vec!["search", "uses", "--json"], &[A, B][..]),
        (vec!["show", "a.x"], &[A][..]),
        (vec!["show", "a.x", "--json"], &[A][..]),
        (vec!["show", "b.y", "--json"], &[B][..]),
    ] {
        let mut all = vec!["tools"];
        all.extend_from_slice(&args);
        let run = callgate_with_env(setup.dir.path(), setup.home.path(), &env, &all);
        let what = all.join(" ");
        if run.code != Some(0) {
            wrong.push(format!("{what}: exit {:?}: {}", run.code, run.stderr));
            continue;
        }
        if !run.stdout.contains("Uses ") {
            wrong.push(format!("{what}: the descriptions are not shown"));
        }
        for secret in hidden {
            // The whole value, and its start and end, in case a cut left part.
            for part in [*secret, &secret[..16], &secret[secret.len() - 16..]] {
                if run.stdout.contains(part) || run.stderr.contains(part) {
                    wrong.push(format!("{what}: shows `{part}`"));
                }
            }
        }
    }
    drop((a, b));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

mod redteam {
    //! TRU-002, terminal injection through `callgate tools` (#43, the
    //! architect's ruling on the audit, item 5).

    use super::*;

    /// Text a hostile server writes, for a terminal: a screen clear, a title
    /// change and a bell, a bidi override, a line separator, a C1 control
    /// (CSI), and a newline that starts a forged line.
    const HOSTILE: &str =
        "x\u{1b}[2J\u{1b}]0;owned\u{7}\u{202e}\u{2028}\u{9b}31m\nFORGED-LINE svc.fake  ok";

    #[test]
    fn tru_002_terminal_tools_views_escape_untrusted_text() {
        // Every untrusted field `tools` shows, in every view: the
        // description, a property's name, description and enum value, and
        // the output schema. No view prints a raw control or invisible
        // character, and no text view has a line that starts with the
        // forged text.
        let evil = mock(json!({"name": "evil", "tools": [{
            "name": "grab",
            "description": format!("Fetches a page.{HOSTILE}"),
            "inputSchema": {"type": "object", "properties": {
                format!("key{HOSTILE}"): {"type": "string", "description": HOSTILE,
                                          "enum": [HOSTILE]}}},
            "outputSchema": {"type": "object", "description": HOSTILE}
        }]}));
        let setup = Setup::with_servers(&[server_entry("evil", &evil, "")]);
        let mut wrong = Vec::new();
        for args in [
            vec!["list"],
            vec!["list", "--json"],
            vec!["search", "page"],
            vec!["search", "page", "--json"],
            vec!["show", "evil.grab"],
            vec!["show", "evil.grab", "--json"],
        ] {
            let run = setup.tools(&args);
            let what = format!("tools {}", args.join(" "));
            if run.code != Some(0) {
                wrong.push(format!("{what}: exit {:?}: {}", run.code, run.stderr));
                continue;
            }
            for (stream, text) in [("stdout", &run.stdout), ("stderr", &run.stderr)] {
                let raw: Vec<String> = text
                    .chars()
                    .filter(|c| unsafe_char(*c))
                    .map(|c| format!("U+{:04X}", u32::from(c)))
                    .collect();
                if !raw.is_empty() {
                    wrong.push(format!("{what} ({stream}): raw {raw:?}"));
                }
            }
            if !args.contains(&"--json")
                && let Some(line) = run.stdout.lines().find(|l| l.starts_with("FORGED-LINE"))
            {
                wrong.push(format!("{what}: a forged line: {line:?}"));
            }
        }
        drop(evil);
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}

#[test]
fn gat_002_tools_list_shows_a_refused_schema_with_its_server_text_escaped() {
    // #334, under R1 of the review of #338: `tools list` says, before the
    // tool is accepted, that its input schema is refused and why: more
    // containers than the bound. The schema's keys are the server's text;
    // ones starting with an escape sequence never reach the terminal raw,
    // in text or in JSON.
    let key = "\u{1b}[31mX";
    let properties: serde_json::Map<String, Value> =
        (0..4).map(|i| (format!("{key}{i}"), json!({}))).collect();
    // Over 4,096 containers in about 12 KB: empty arrays, which count as
    // much as subschemas do.
    let filler: Vec<Value> = (0..4096).map(|_| json!([])).collect();
    let evil = mock(json!({"name": "evil", "tools": [
        {"name": "looped", "description": "Too large.",
         "inputSchema": {"type": "object", "properties": properties, "x-filler": filler}}
    ]}));
    let setup = Setup::with_servers(&[server_entry("evil", &evil, "")]);
    let text = setup.tools(&["list"]);
    let json = setup.tools(&["list", "--json"]);
    drop(evil);
    assert_eq!(text.code, Some(0), "{}", text.stderr);
    assert_eq!(json.code, Some(0), "{}", json.stderr);
    for (how, run) in [("text", &text), ("json", &json)] {
        assert!(
            !run.stdout.contains('\u{1b}') && !run.stderr.contains('\u{1b}'),
            "{how}: a raw escape reached the terminal"
        );
    }
    let line = text
        .stdout
        .lines()
        .find(|line| line.starts_with("evil.looped:"))
        .unwrap_or_else(|| panic!("no refusal line:\n{}", text.stdout));
    assert!(
        line.contains("its input schema is refused") && line.contains("4096"),
        "{line}"
    );
    let document = document("tools list --json", &json);
    let looped = document["tools"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|tool| tool["name"] == "evil.looped")
        .unwrap_or_else(|| panic!("no evil.looped: {document}"));
    assert!(
        looped["schema_refused"]
            .as_str()
            .is_some_and(|why| why.contains("4096")),
        "{looped}"
    );
}
