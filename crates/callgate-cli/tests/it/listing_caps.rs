//! CON-003, DIS-001 (#162): a downstream server's tool listing is capped.
//!
//! The architect's ruling on #162: four global keys under `[limits]`,
//! checked per page as pages arrive, with no further page requested once a
//! cap is passed:
//!
//! | Key | Default | Bounds | Counts |
//! |---|---|---|---|
//! | `listing_mb` | 16 | 1–256 | every tool of the listing, as decoded |
//! | `listing_tools` | 2,000 | 1–10,000 | the tools of the listing |
//! | `tool_description_kb` | 64 | 1–1,024 | one tool's description and title together |
//! | `tool_schema_kb` | 64 | 1–1,024 | one tool's `inputSchema` and `outputSchema` together |
//!
//! Going over a cap fails that server's listing with `listing_too_large`,
//! whose message names the cap; the other servers are unaffected. A message
//! over the MCP transport's own 16 MiB bound fails the same way, its message
//! naming that bound.
//!
//! What these tests assume, for the builder (the ruling leaves the measure
//! to the tests):
//! - a kilobyte or megabyte is 1,024 or 1,048,576 bytes, and a value equal to
//!   a cap is within it;
//! - a description and a title count their UTF-8 bytes; a schema counts its
//!   compact JSON;
//! - `listing_mb` counts each tool as decoded, the length of its compact JSON
//!   serialization (`serde_json::to_vec` of rmcp's `Tool`);
//! - the error names the cap by its key, and the per-message bound as
//!   `16 MiB` (all five confirmed on #168).
//!
//! In `serve`, a capped server is `server_unavailable` to the model, with no
//! new model code (the architect's ruling on #168): a call to its tool is
//! not sent, the text names `listing_too_large` and the key, and `details`
//! is `{"server", "cause": "listing_too_large", "limit"}`.
//! `listing_too_large` is a CLI status, in cli.md's table.

use std::io::{BufRead as _, Write as _};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use serde_json::{Value, json};

use crate::support::{Run, callgate_with_env};

const LIMIT: Duration = Duration::from_secs(60);

/// The four keys, their defaults and their largest values.
const KEYS: [(&str, u64, u64); 4] = [
    ("listing_mb", 16, 256),
    ("listing_tools", 2_000, 10_000),
    ("tool_description_kb", 64, 1_024),
    ("tool_schema_kb", 64, 1_024),
];

/// Whether `text` holds `number`, written plainly or with thousands
/// separators (`10000` or `10,000`).
fn has_number(text: &str, number: u64) -> bool {
    let plain = number.to_string();
    let mut grouped = String::new();
    for (i, digit) in plain.chars().enumerate() {
        if i > 0 && (plain.len() - i).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    text.contains(&plain) || text.contains(&grouped)
}

fn mock(scenario: Value) -> StdioMock {
    StdioMock::new(&Scenario::from_json(&scenario.to_string()).expect("scenario"))
}

fn server_entry(name: &str, mock: &StdioMock) -> String {
    let args: Vec<String> = mock.args().iter().map(|a| format!("{a:?}")).collect();
    format!(
        "[server.{name}]\ncommand = {:?}\nargs = [{}]\n",
        mock.program().display().to_string(),
        args.join(", ")
    )
}

/// A tool named `name` with a description of `bytes` bytes.
fn tool(name: &str, bytes: usize) -> Value {
    json!({"name": name, "description": "d".repeat(bytes), "inputSchema": {"type": "object"}})
}

/// A project: the servers in `servers`, `[limits]` as `limits` says, a
/// journal, and a rule allowing every tool.
struct Project {
    dir: tempfile::TempDir,
    home: tempfile::TempDir,
}

impl Project {
    fn new(mode: &str, limits: &str, servers: &[String]) -> Project {
        Project::with(mode, limits, servers, true)
    }

    /// [`Project::new`] with no `callgate.lock`: every tool is new to the
    /// lock, so quarantined, but listed all the same.
    fn without_lock(mode: &str, limits: &str, servers: &[String]) -> Project {
        Project::with(mode, limits, servers, false)
    }

    /// `pinned`: a lock pinning every mock tool, as `write_config` writes it.
    fn with(mode: &str, limits: &str, servers: &[String], pinned: bool) -> Project {
        let dir = tempfile::tempdir().expect("dir");
        let home = tempfile::tempdir().expect("home");
        let path = dir.path().join("callgate.toml");
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"{mode}\"\n\n[journal]\nstore = {:?}\n\n[limits]\n{limits}\n\n{}\n[[rule]]\nid = \"all\"\ntools = [\"*\"]\nverdict = \"allow\"\n",
            format!("sqlite:{}", dir.path().join("journal.db").display()),
            servers.join("\n")
        );
        if pinned {
            callgate_testkit::home::write_config(&path, &config);
        } else {
            std::fs::write(&path, &config).expect("write the config");
        }
        Project { dir, home }
    }

    fn callgate(&self, args: &[&str]) -> Run {
        callgate_with_env(self.dir.path(), self.home.path(), &[], args)
    }

    /// `tools list --json`.
    fn list(&self) -> (Run, Value) {
        let run = self.callgate(&["tools", "list", "--json"]);
        let document = serde_json::from_str(&run.stdout).unwrap_or_else(|e| {
            panic!(
                "not one JSON document ({e}): {}\n{}",
                run.stdout, run.stderr
            )
        });
        (run, document)
    }
}

/// The entry for `name` in `tools list --json`'s `servers`.
fn server<'d>(document: &'d Value, name: &str) -> &'d Value {
    document["servers"]
        .as_array()
        .expect("servers")
        .iter()
        .find(|s| s["name"] == name)
        .unwrap_or_else(|| panic!("server {name} is not reported: {document}"))
}

fn listed(document: &Value, prefix: &str) -> usize {
    document["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter(|t| t["name"].as_str().is_some_and(|n| n.starts_with(prefix)))
        .count()
}

/// What a listing within its caps gives: `big` ok with `tools` tools,
/// `small` ok, exit 0.
#[track_caller]
fn assert_within(what: &str, (run, document): &(Run, Value), tools: usize) {
    assert_eq!(run.code, Some(0), "{what}: {document}\n{}", run.stderr);
    assert_eq!(
        server(document, "big")["status"],
        "ok",
        "{what}: {document}"
    );
    assert_eq!(listed(document, "big."), tools, "{what}: {document}");
    assert_eq!(listed(document, "small."), 1, "{what}: {document}");
}

/// What a listing over a cap gives: `big` failed with `listing_too_large`
/// naming `cap`, `small` still listed, exit 1.
#[track_caller]
fn assert_over(what: &str, (run, document): &(Run, Value), cap: &str) {
    assert_eq!(run.code, Some(1), "{what}: {document}\n{}", run.stderr);
    let big = server(document, "big");
    assert_eq!(big["status"], "fail", "{what}: {big}");
    let error = big["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("listing_too_large") && error.contains(cap),
        "{what}: the error does not say `listing_too_large` and name `{cap}`: {big}"
    );
    assert_eq!(listed(document, "big."), 0, "{what}: {document}");
    assert_eq!(
        server(document, "small")["status"],
        "ok",
        "{what}: {document}"
    );
    assert_eq!(listed(document, "small."), 1, "{what}: {document}");
}

fn small() -> StdioMock {
    mock(json!({"name": "small", "tools": [tool("ping", 10)]}))
}

/// `tools/list` requests `mock` received.
fn listings(mock: &StdioMock) -> usize {
    mock.requests()
        .iter()
        .filter(|r| r.method == "tools/list")
        .count()
}

// --- the keys ------------------------------------------------------------------------

#[test]
fn con_003_check_bounds_the_listing_limits() {
    let dir = tempfile::tempdir().expect("dir");
    let check = |key: &str, value: &str| {
        callgate_testkit::home::write_config(
            &dir.path().join("callgate.toml"),
            &format!("version = 1\n\n[limits]\n{key} = {value}\n"),
        );
        crate::support::callgate(dir.path(), &["check", "callgate.toml"])
    };
    let mut wrong = Vec::new();
    for (key, default, max) in KEYS {
        for value in ["1".to_owned(), default.to_string(), max.to_string()] {
            let run = check(key, &value);
            if run.code != Some(0) {
                wrong.push(format!("{key} = {value} refused: {}", run.stderr));
            }
        }
        for value in [
            "0".to_owned(),
            "-1".to_owned(),
            (max + 1).to_string(),
            "1.5".to_owned(),
            format!("\"{default}\""),
        ] {
            let run = check(key, &value);
            if run.code != Some(1) {
                wrong.push(format!("{key} = {value} accepted: exit {:?}", run.code));
            } else if !run.stderr.contains(key) || !has_number(&run.stderr, max) {
                wrong.push(format!(
                    "{key} = {value}: the error does not name the key and {max}: {}",
                    run.stderr
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// --- each cap: just within, just over ----------------------------------------------------

#[test]
fn con_003_a_listing_over_the_tool_count_cap_fails_that_server() {
    for (tools, over) in [(5, false), (6, true)] {
        let big = mock(json!({"name": "big",
            "tools": (1..=tools).map(|n| tool(&format!("t{n}"), 10)).collect::<Vec<_>>()}));
        let small = small();
        let project = Project::new(
            "code",
            "listing_tools = 5",
            &[server_entry("big", &big), server_entry("small", &small)],
        );
        let result = project.list();
        let what = format!("{tools} tools, listing_tools = 5");
        if over {
            assert_over(&what, &result, "listing_tools");
        } else {
            assert_within(&what, &result, tools);
        }
    }
}

#[test]
fn con_003_no_page_is_requested_once_a_cap_is_passed() {
    // 20 tools in pages of 2, `listing_tools = 5`: the third page passes the
    // cap, so the fourth to tenth are never requested.
    let big = mock(json!({"name": "big", "tools_page_size": 2,
        "generated_tools": {"count": 20, "description_bytes": 10}}));
    let small = small();
    let project = Project::new(
        "code",
        "listing_tools = 5",
        &[server_entry("big", &big), server_entry("small", &small)],
    );
    let result = project.list();
    assert_over("20 tools in pages of 2", &result, "listing_tools");
    let pages = listings(&big);
    assert!(
        (1..=3).contains(&pages),
        "{pages} pages were requested; the third passes the cap"
    );
}

#[test]
fn con_003_a_description_over_its_cap_fails_that_server() {
    // `tool_description_kb = 1`: 1,024 bytes of description and title
    // together.
    for (description, title, over) in [
        (1_024, None, false),
        (1_025, None, true),
        (1_000, Some(24), false),
        (1_000, Some(25), true),
    ] {
        let mut described = tool("t1", description);
        if let Some(title) = title {
            described["title"] = json!("T".repeat(title));
        }
        let big = mock(json!({"name": "big", "tools": [described]}));
        let small = small();
        let project = Project::new(
            "code",
            "tool_description_kb = 1",
            &[server_entry("big", &big), server_entry("small", &small)],
        );
        let result = project.list();
        let what = format!("description {description} bytes, title {title:?}");
        if over {
            assert_over(&what, &result, "tool_description_kb");
        } else {
            assert_within(&what, &result, 1);
        }
    }
}

#[test]
fn con_003_schemas_over_their_cap_fail_that_server() {
    // `tool_schema_kb = 1`: the compact JSON of `inputSchema` and
    // `outputSchema` together, 1,024 bytes.
    let output = json!({"type": "object"});
    let input = |filler: usize| json!({"type": "object", "description": "s".repeat(filler)});
    let size = |value: &Value| serde_json::to_vec(value).expect("JSON").len();
    let base = size(&input(0)) + size(&output);
    for (total, over) in [(1_024, false), (1_025, true)] {
        let schema = input(total - base);
        assert_eq!(size(&schema) + size(&output), total);
        let big = mock(json!({"name": "big", "tools": [{
            "name": "t1", "description": "Has schemas.",
            "inputSchema": schema, "outputSchema": output}]}));
        let small = small();
        let project = Project::new(
            "code",
            "tool_schema_kb = 1",
            &[server_entry("big", &big), server_entry("small", &small)],
        );
        let result = project.list();
        let what = format!("schemas of {total} bytes");
        if over {
            assert_over(&what, &result, "tool_schema_kb");
        } else {
            assert_within(&what, &result, 1);
        }
    }
}

#[test]
fn con_003_a_listing_over_its_byte_cap_fails_that_server() {
    // `listing_mb = 1`: 1,048,576 bytes of tools, each counted as decoded
    // (the compact JSON of rmcp's `Tool`). Four tools in pages of one; the
    // last one's description sets the total to the cap, or one byte past it.
    const CAP: usize = 1_048_576;
    let decoded = |tool: &Value| {
        let tool: rmcp::model::Tool = serde_json::from_value(tool.clone()).expect("a tool");
        serde_json::to_vec(&tool).expect("JSON").len()
    };
    let first: Vec<Value> = (1..=3).map(|n| tool(&format!("t{n}"), 250_000)).collect();
    let first_bytes: usize = first.iter().map(decoded).sum();
    let base = decoded(&tool("t4", 0));
    for (total, over) in [(CAP, false), (CAP + 1, true)] {
        let mut tools = first.clone();
        tools.push(tool("t4", total - first_bytes - base));
        assert_eq!(tools.iter().map(decoded).sum::<usize>(), total);
        let big = mock(json!({"name": "big", "tools": tools, "tools_page_size": 1}));
        let small = small();
        let project = Project::new(
            "code",
            "listing_mb = 1\ntool_description_kb = 1024",
            &[server_entry("big", &big), server_entry("small", &small)],
        );
        let result = project.list();
        let what = format!("{total} bytes of tools");
        if over {
            assert_over(&what, &result, "listing_mb");
        } else {
            assert_within(&what, &result, 4);
        }
    }
}

#[test]
fn con_003_a_message_over_the_transport_bound_fails_as_too_large() {
    // One page of 17 MiB: past the MCP transport's 16 MiB per message, with
    // every cap at its largest. The listing fails with `listing_too_large`
    // naming that bound, not as a broken connection.
    let big = mock(json!({"name": "big",
        "generated_tools": {"count": 1, "description_bytes": 17 * 1_048_576}}));
    let small = small();
    // A short timeout: before #162 the message is dropped and the request
    // is never answered.
    let project = Project::new(
        "code",
        "listing_mb = 256\ntool_description_kb = 1024\ntool_schema_kb = 1024",
        &[
            format!("{}timeout = \"15s\"\n", server_entry("big", &big)),
            server_entry("small", &small),
        ],
    );
    let result = project.list();
    assert_over("a 17 MiB message", &result, "16 MiB");
}

// --- where a listing shows ------------------------------------------------------------

/// `serve --stdio`, connected.
struct Serve {
    child: tokio::process::Child,
    client: callgate_testkit::Client,
}

impl Serve {
    async fn start(project: &Project) -> Serve {
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(project.dir.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", project.home.path())
            .env("TMPDIR", project.home.path())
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
        Serve { child, client }
    }

    async fn call(&self, tool: &str, arguments: Value) -> rmcp::model::CallToolResult {
        let mut request = rmcp::model::CallToolRequestParams::new(tool.to_owned());
        request.arguments = arguments.as_object().cloned();
        tokio::time::timeout(LIMIT, self.client.call_tool(request))
            .await
            .expect("in time")
            .expect("an answer")
    }

    async fn stop(self) {
        drop(self.client);
        let mut child = self.child;
        let _ = tokio::time::timeout(LIMIT, child.wait()).await;
    }
}

fn text(result: &rmcp::model::CallToolResult) -> String {
    result
        .content
        .iter()
        .filter_map(|c| c.as_text().map(|t| t.text.clone()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A `big` server one tool over `listing_tools = 5`, and `small`.
fn over_count() -> (StdioMock, StdioMock) {
    let big = mock(json!({"name": "big",
        "tools": (1..=6).map(|n| tool(&format!("t{n}"), 10)).collect::<Vec<_>>()}));
    (big, small())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dis_001_serve_leaves_a_server_over_a_cap_out_and_says_why() {
    let (big, small) = over_count();
    let servers = [server_entry("big", &big), server_entry("small", &small)];
    // Passthrough: `tools/list` has `small`'s tool and none of `big`'s; a
    // call to one of `big`'s fails with `listing_too_large`.
    let project = Project::new("passthrough", "listing_tools = 5", &servers);
    let serve = Serve::start(&project).await;
    let names: Vec<String> = tokio::time::timeout(LIMIT, serve.client.list_all_tools())
        .await
        .expect("in time")
        .expect("tools/list")
        .into_iter()
        .map(|t| t.name.to_string())
        .collect();
    assert!(names.contains(&"small__ping".to_owned()), "{names:?}");
    assert!(!names.iter().any(|n| n.starts_with("big__")), "{names:?}");
    let answer = serve.call("big__t1", json!({})).await;
    assert_unavailable(&answer);
    assert_eq!(
        text(&answer),
        "server_unavailable: The call to `big__t1` failed: server `big` is unavailable. Its \
         tool listing is over callgate's `listing_tools` limit (listing_too_large), so callgate \
         does not offer its tools. The call was not sent. Ask the user to raise the limit under \
         [limits] or to check the server.",
        "{answer:?}"
    );
    serve.stop().await;
    // Code mode: `search_tools` finds `small`'s tool and none of `big`'s.
    let project = Project::new("code", "listing_tools = 5", &servers);
    let serve = Serve::start(&project).await;
    let search = |query: &'static str| {
        serve.call(
            "search_tools",
            json!({"query": query, "detail": "name", "limit": 50}),
        )
    };
    let found = text(&search("ping").await);
    assert!(found.contains("small.ping"), "{found}");
    // A hit is a line `server.tool`; the no-match sentence quotes the query,
    // so only whole lines are read as hits (as on #153).
    let found = text(&search("big.t1").await);
    assert!(
        !found.lines().any(|line| line.starts_with("big.")),
        "{found}"
    );
    let answer = serve
        .call("call_tool", json!({"tool": "big.t1", "arguments": {}}))
        .await;
    assert_unavailable(&answer);
    serve.stop().await;
    // Neither call reached `big`.
    let calls = big
        .requests()
        .iter()
        .filter(|r| r.method == "tools/call")
        .count();
    assert_eq!(calls, 0, "a call was sent to the server over the cap");
}

/// A call to a tool of `big`, over `listing_tools`: `server_unavailable`
/// (no new model code), saying why and that the call was not sent.
#[track_caller]
fn assert_unavailable(answer: &rmcp::model::CallToolResult) {
    assert_eq!(answer.is_error, Some(true), "{answer:?}");
    let structured = answer.structured_content.clone().unwrap_or(Value::Null);
    assert_eq!(structured["code"], "server_unavailable", "{answer:?}");
    assert_eq!(
        structured["details"],
        json!({"server": "big", "cause": "listing_too_large", "limit": "listing_tools"}),
        "{answer:?}"
    );
    let said = text(answer);
    for part in [
        "listing_too_large",
        "`listing_tools`",
        "The call was not sent.",
    ] {
        assert!(said.contains(part), "the text lacks {part:?}: {said}");
    }
    assert!(
        !said.contains("may or may not have taken effect"),
        "the call was never sent: {said}"
    );
}

#[test]
fn con_003_doctor_reports_a_server_over_a_cap() {
    let (big, small) = over_count();
    let project = Project::new(
        "code",
        "listing_tools = 5",
        &[server_entry("big", &big), server_entry("small", &small)],
    );
    let run = project.callgate(&["doctor", "--json", "--timeout", "30s"]);
    let document: Value = serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("not one JSON document ({e}): {}", run.stdout));
    let check = document["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|c| c["name"] == "servers")
        .unwrap_or_else(|| panic!("no servers check: {document}"));
    assert_eq!(check["status"], "fail", "{check}");
    let reports = check["details"]["servers"].as_array().expect("servers");
    let report = |name: &str| {
        reports
            .iter()
            .find(|r| r["name"] == name)
            .unwrap_or_else(|| panic!("{name} is not reported: {check}"))
    };
    let big_report = report("big");
    assert_eq!(big_report["status"], "fail", "{big_report}");
    let error = big_report["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("listing_too_large") && error.contains("listing_tools"),
        "{big_report}"
    );
    assert_eq!(report("small")["status"], "ok", "{check}");
}

// --- memory --------------------------------------------------------------------------

/// Peak resident memory of process `pid` (`VmHWM`), in bytes.
#[cfg(target_os = "linux")]
fn peak_memory(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("status");
    let line = status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .expect("VmHWM");
    let kib: u64 = line
        .split_whitespace()
        .nth(1)
        .and_then(|n| n.parse().ok())
        .expect("a number");
    kib * 1_024
}

#[cfg(target_os = "linux")]
#[test]
fn con_003_a_huge_listing_keeps_memory_bounded() {
    // A server streams 100 pages of 250 tools with 65,000-byte descriptions:
    // each page just under the transport's 16 MiB, each description just
    // under `tool_description_kb`'s 64 KiB, every cap at its default. The
    // second page passes `listing_mb`, so callgate stops there.
    //
    // The bound on `serve`'s peak memory over its idle peak: 16 MiB (the
    // cap) + 16 MiB (one message) + 32 MiB (the decoded tools, the cap plus
    // one page) + 64 MiB of margin for a message's transient copies (the
    // line, its JSON, the tools) = 128 MiB. Reading every page (main, before
    // #162) holds about 1.6 GB of tools; the test stops `serve` as soon as
    // its peak passes the bound, so a failing run costs little.
    const BOUND: u64 = 128 * 1_048_576;
    let flood = mock(json!({"name": "flood", "tools_page_size": 250,
        "generated_tools": {"count": 25_000, "description_bytes": 65_000}}));
    // No lock: one pinning every tool of the flood would be 1.6 GB, which
    // `serve` refuses as over what the listing caps allow a lock (#243
    // review). The tools are still listed, and quarantined.
    //
    // `load = "first_use"` (CON-001, #485): this row measures one listing,
    // the request's, against `serve`'s idle peak; with the default the load
    // lists the flood before that peak is read. The same bound at the load
    // is `con_003_the_load_stops_a_huge_listing_at_its_second_page`.
    let project = Project::without_lock(
        "passthrough",
        "",
        &[
            "[servers]\nload = \"first_use\"\n".to_owned(),
            server_entry("flood", &flood),
        ],
    );
    let mut serve = std::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(project.dir.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", project.home.path())
        .env("TMPDIR", project.home.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("serve");
    let pid = serve.id();
    let mut stdin = serve.stdin.take().expect("stdin");
    let mut stdout = std::io::BufReader::new(serve.stdout.take().expect("stdout"));
    let mut send = |message: Value| writeln!(stdin, "{message}").expect("write");
    send(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                           "clientInfo": {"name": "memory", "version": "1"}}}));
    let mut line = String::new();
    stdout.read_line(&mut line).expect("the initialize answer");
    send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    let idle = peak_memory(pid);
    send(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
    let (answered, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = stdout.read_line(&mut line);
        let _ = answered.send(line);
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(300);
    let mut peak = idle;
    let result = loop {
        peak = peak.max(peak_memory(pid));
        if peak - idle > BOUND {
            break Err(format!(
                "serve's peak memory grew by {} MiB, past the {} MiB bound",
                (peak - idle) / 1_048_576,
                BOUND / 1_048_576
            ));
        }
        match answer.recv_timeout(Duration::from_millis(20)) {
            Ok(line) => break Ok(line),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                break Err("serve closed its stdout".to_owned());
            }
        }
        if std::time::Instant::now() > deadline {
            break Err("no answer to tools/list within 300 s".to_owned());
        }
    };
    let _ = serve.kill();
    let _ = serve.wait();
    let pages = listings(&flood);
    let answer = result.unwrap_or_else(|why| panic!("{why}; {pages} pages were requested"));
    assert!(answer.contains("\"id\":2"), "{answer}");
    assert!(
        pages <= 2,
        "{pages} pages were requested; the second passes `listing_mb`"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn con_003_the_load_stops_a_huge_listing_at_its_second_page() {
    // CON-001 (#485; 8250416638 on #786): the bound of
    // `con_003_a_huge_listing_keeps_memory_bounded` holds at the load at
    // `serve`'s start as at a request. The same flood; `serve` with
    // `load = "start"`, the default, and no request: the load asks for two
    // pages and stops, and `serve`'s peak memory grows by no more than the
    // same 128 MiB over the idle peak of a `serve` that loads nothing
    // (`first_use`) on the same config.
    const BOUND: u64 = 128 * 1_048_576;
    let flood = mock(json!({"name": "flood", "tools_page_size": 250,
        "generated_tools": {"count": 25_000, "description_bytes": 65_000}}));
    let start = |load: &str| {
        let project = Project::without_lock(
            "passthrough",
            "",
            &[
                format!("[servers]\nload = {load:?}\n"),
                server_entry("flood", &flood),
            ],
        );
        let mut serve = std::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(project.dir.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", project.home.path())
            .env("TMPDIR", project.home.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("serve");
        let mut stdin = serve.stdin.take().expect("stdin");
        let mut stdout = std::io::BufReader::new(serve.stdout.take().expect("stdout"));
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                   "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                              "clientInfo": {"name": "memory", "version": "1"}}})
        )
        .expect("write");
        let mut line = String::new();
        stdout.read_line(&mut line).expect("the initialize answer");
        (project, serve, stdin, stdout)
    };
    // The idle peak of a `serve` that loads nothing.
    let (_idle_project, mut idle_serve, _idle_in, _idle_out) = start("first_use");
    std::thread::sleep(Duration::from_secs(2));
    let idle = peak_memory(idle_serve.id());
    let _ = idle_serve.kill();
    let _ = idle_serve.wait();
    assert_eq!(listings(&flood), 0, "a `first_use` serve listed the flood");
    // The load's: two pages, then nothing more while it is watched.
    let (_project, mut serve, _stdin, _stdout) = start("start");
    let pid = serve.id();
    let deadline = std::time::Instant::now() + Duration::from_secs(300);
    let mut peak = idle;
    let mut settled = None;
    let result = loop {
        peak = peak.max(peak_memory(pid));
        if peak.saturating_sub(idle) > BOUND {
            break Err(format!(
                "serve's peak memory grew by {} MiB at the load, past the {} MiB bound",
                (peak - idle) / 1_048_576,
                BOUND / 1_048_576
            ));
        }
        let pages = listings(&flood);
        if pages >= 2 {
            let since = *settled.get_or_insert_with(std::time::Instant::now);
            if since.elapsed() >= Duration::from_secs(2) {
                break Ok(pages);
            }
        }
        if std::time::Instant::now() > deadline {
            break Err(format!("the load asked for {pages} pages within 300 s"));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let _ = serve.kill();
    let _ = serve.wait();
    let pages = result.unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(
        pages, 2,
        "the load asked for {pages} pages; the second passes `listing_mb`"
    );
}

// --- docs ----------------------------------------------------------------------------

#[test]
fn con_003_the_docs_give_the_listing_caps() {
    // The architect's ruling on #168: `listing_too_large` is a CLI status
    // (cli.md's table, next to `listing_failed`), and errors.md's
    // `server_unavailable` covers a server over a listing limit.
    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
    let read = |path: &str| std::fs::read_to_string(docs.join(path)).expect(path);
    let cli = read("reference/cli.md");
    assert!(
        cli.lines()
            .any(|line| line.starts_with('|') && line.contains("listing_too_large")),
        "cli.md's code table has no `listing_too_large`"
    );
    let errors = read("reference/errors.md");
    let start = errors
        .find("### server_unavailable")
        .expect("errors.md has a server_unavailable section");
    let section = &errors[start..];
    let section = &section[..section[4..]
        .find("\n#")
        .map_or(section.len(), |end| end + 4)];
    assert!(
        section.contains("listing_too_large") && section.contains("not sent"),
        "errors.md's server_unavailable does not cover a server over a listing limit:\n{section}"
    );
    let mut texts = Vec::new();
    for dir in ["architecture", "reference", "security"] {
        for entry in std::fs::read_dir(docs.join(dir)).expect("docs") {
            let path = entry.expect("entry").path();
            if path.extension().is_some_and(|e| e == "md") {
                texts.push((
                    path.display().to_string(),
                    std::fs::read_to_string(&path).expect("doc"),
                ));
            }
        }
    }
    assert!(
        texts.iter().any(|(_, text)| KEYS
            .iter()
            .all(|(key, _, max)| text.contains(key) && has_number(text, *max))),
        "no config doc gives all four keys with their bounds"
    );
    let resources = ["architecture/data.md", "security/threat-model.md"];
    assert!(
        texts
            .iter()
            .any(|(path, text)| resources.iter().any(|r| path.ends_with(r))
                && text.contains("16 MiB")
                && text.contains("listing")),
        "neither data.md nor the threat model says that every downstream message is bounded at 16 MiB and listings by the caps"
    );
}
