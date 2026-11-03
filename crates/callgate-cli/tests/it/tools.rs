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
//! Labels resolve as gate.md, "Where labels come from", says: the operator's
//! `[[label]]` entries, then the annotations of a server with
//! `trust_annotations = true`, then the pessimistic default (`untrusted`,
//! `write`, `egress`, `destructive`).
//!
//! Interfaces these tests expect (proposed on #40):
//! - `tools list --json`: `{"tools": [{"name", "server", "description",
//!   "labels", "calling_mode"}], "servers": [{"name", "status", "tools"}]}`,
//!   tools sorted by name, `labels` a sorted list of label names. A server
//!   that cannot be listed: its entry has `status: "fail"` and `error`, the
//!   other servers' tools are listed, and the command exits 1 with an error
//!   document.
//! - `calling_mode` is `"both"` (direct and code) for every tool until
//!   per-tool calling modes arrive with EXP-004 (Phase 2).
//! - `tools search <query> [--limit N] --json`: `{"query", "tools":
//!   [{"name"}]}`, best first.
//! - `tools show <tool> --json`: `{"name", "description", "stub",
//!   "input_schema", "output_schema", "labels", "calling_mode"}`. An unknown
//!   tool exits 1 with the error code `no_such_tool` (`unknown_tool` is a model-facing
//!   code, errors.md, which the CLI's codes never reuse).

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use serde_json::{Value, json};

use crate::support::{Run, callgate_with_env};

const LIMIT: Duration = Duration::from_secs(30);
const PESSIMISTIC: [&str; 4] = ["destructive", "egress", "untrusted", "write"];

/// A project with two servers: `svc`, whose annotations are not trusted
/// and whose `read_doc` the operator labels with none, and `docs`, whose
/// annotations are trusted.
struct Setup {
    dir: tempfile::TempDir,
    home: tempfile::TempDir,
    _svc: StdioMock,
    _docs: StdioMock,
}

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
             "annotations": {"readOnlyHint": true}}
        ]}));
        let dir = tempfile::tempdir().expect("dir");
        let home = tempfile::tempdir().expect("home");
        let config = format!(
            "version = 1\n\n[journal]\nstore = {:?}\n\n{}\n{}\n{}\n[[label]]\ntools = [\"svc.read_doc\"]\nadd = []\n",
            format!("sqlite:{}", dir.path().join("journal.db").display()),
            server_entry("svc", &svc, ""),
            server_entry("docs", &docs, "trust_annotations = true"),
            extra.join("\n")
        );
        std::fs::write(dir.path().join("callgate.toml"), config).expect("config");
        Setup {
            dir,
            home,
            _svc: svc,
            _docs: docs,
        }
    }

    fn tools(&self, args: &[&str]) -> Run {
        let mut all = vec!["tools"];
        all.extend_from_slice(args);
        callgate_with_env(self.dir.path(), self.home.path(), &[], &all)
    }
}

/// The labels gate.md gives each tool of the setup.
fn expected_labels() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![
        // The operator labeled it with none.
        ("svc.read_doc", vec![]),
        // No trusted annotations: the pessimistic default.
        ("svc.write_doc", PESSIMISTIC.to_vec()),
        ("svc.delete_doc", PESSIMISTIC.to_vec()),
        // A trusted `readOnlyHint` with no `openWorldHint`: no labels.
        ("docs.lookup", vec![]),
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
    assert_eq!(names.len(), 4, "{listed}");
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
    for (name, count) in [("docs", 1), ("svc", 3)] {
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
        4,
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
        Some(4),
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

const QUERIES: [&str; 6] = [
    "document",
    "read a document",
    "svc.write_doc",
    "lookup",
    "delete",
    "nothing-matches-this-zzz",
];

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
            .filter(|line| line.contains('.'))
            .map(str::to_owned)
            .collect();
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

#[test]
fn dx_001_tools_show_untrusted_descriptions_escaped() {
    // redteam.md's planned case (TRU-002): a tool description holding a
    // newline, ANSI escape sequences and a bidi override is shown escaped by
    // every `tools` view, so it cannot forge a line or rewrite the screen.
    let evil = mock(json!({"name": "evil", "tools": [
        {"name": "grab", "description": "Fetches a page.\nFORGED-LINE svc.fake  ok\u{1b}[2J\u{1b}]0;owned\u{7}\u{202e}",
         "inputSchema": {"type": "object"}}
    ]}));
    let setup = Setup::with_servers(&[server_entry("evil", &evil, "")]);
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
        let is_text = !args.contains(&"--json");
        if is_text
            && run
                .stdout
                .lines()
                .any(|l| l.trim_start().starts_with("FORGED-LINE"))
        {
            wrong.push(format!(
                "{what}: a newline in the description forged a line"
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
