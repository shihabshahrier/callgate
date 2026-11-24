//! DAT-002 (#231): size controls on tool results. The rulings on #231:
//!
//! - `[limits] result_kb` (default 64, 1 to 16,384) is the most of one
//!   direct or passthrough result the client gets; `run_results_mb`
//!   (default 64, 1 to 1,024) is the most all of a script's results may add
//!   up to.
//! - Where the session offers `execute_code` (code mode), a cut `call_tool`
//!   result is cut at a character boundary at or below the limit, carries
//!   EXE-004's notice line, and keeps the rest behind an EXE-004 handle that
//!   a later script reads with `callgate.read_output`. The handle follows
//!   EXE-004's rules: `out_` and 128 random bits, kept per session, inside
//!   the session's 64 MiB.
//! - In passthrough there is no `read_output`, so a cut result has the
//!   notice and `handle: null`, and nothing is kept. The size counts the
//!   serialized result; text blocks are cut in order until the limit; a
//!   non-text block that does not fit becomes a text notice naming its type
//!   and size; `structuredContent` is dropped when anything was cut, and the
//!   notice says so. `_meta["io.callgate/truncated"]` holds EXE-004's
//!   `truncated` object, and the notice is a final text block.
//! - A script's results are never cut. A run whose results together pass
//!   `run_results_mb` ends with `limit_exceeded` and `limit: "results"`:
//!   the result that crossed the limit never reaches the script, and no
//!   further call is made.
//! - Kept content is redacted before it is kept (CRD-003). The journal
//!   records sizes and the handle, never the cut content.
//!
//! Where `call_tool`'s `truncated` object goes is asked on #231; these tests
//! read the handle from the notice line, which the criteria fix, until it is
//! ruled. Criterion 6 (a cut result taints as the whole) needs GAT-004's
//! taint and lands with it.
//!
//! The server `svc` (a testkit stdio process) offers `fetch` (a short text),
//! `big` (200,000 bytes ending in `HUGE-END-200000`), `wide` (`x` and
//! 100,000 two-byte characters), `huge` (5,000,000 bytes), `chunk` (600,000
//! bytes), `leaky` (a long text with the server's credential after the
//! first 64 KB) and `mixed` (text, an image and text, with structured
//! content).

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::model::Answer;
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision, connect_http};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::io::AsyncBufReadExt;
use tokio::process::{Child, Command};

use crate::support::{assert_invalid, assert_mentions, assert_valid, callgate};

const LIMIT: Duration = Duration::from_secs(60);
const TOKEN: &str = "tok-CANARY-sizes-4471";
/// What `leaky` ends with, after its credential: content past the cut.
const TAIL: &str = "LEAKY-TAIL-9c2d";
/// The default `result_kb`, in bytes.
const RESULT_BYTES: usize = 64 * 1024;
/// The passthrough notice block's metadata key (ruling 4 on #231).
const META_KEY: &str = "io.callgate/truncated";

fn leaky_text() -> String {
    format!("{} account: {TOKEN} {TAIL}", "a".repeat(70_000))
}

fn mixed_result() -> Value {
    json!({
        "content": [
            {"type": "text", "text": format!("{}A-END", "a".repeat(40_000))},
            {"type": "image", "data": "A".repeat(40_000), "mimeType": "image/png"},
            {"type": "text", "text": format!("{}B-END", "b".repeat(40_000))}
        ],
        "structuredContent": {"kind": "mixed", "parts": 3}
    })
}

fn scenario() -> Scenario {
    let tool = |name: &str| {
        json!({"name": name, "description": format!("The {name} tool."),
               "inputSchema": {"type": "object", "properties": {}}})
    };
    let tools = ["fetch", "big", "wide", "huge", "chunk", "leaky", "mixed"].map(tool);
    let mut scenario = Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": tools,
            "responses": {
                "fetch": {"text": "a short document"},
                "big": {"huge": 200_000},
                "wide": {"text": format!("x{}", "é".repeat(100_000))},
                "huge": {"huge": 5_000_000},
                "chunk": {"huge": 600_000},
                "leaky": {"text": leaky_text()},
                "mixed": {"result": mixed_result()}
            }
        })
        .to_string(),
    )
    .expect("a valid scenario");
    scenario.record_env = vec!["ECHO_SECRET".into()];
    scenario
}

struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
}

impl Setup {
    /// `svc` in `mode` (`code` or `passthrough`), every tool allowed, with
    /// `limits` as the body of `[limits]`.
    fn new(mode: &str, limits: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(&scenario());
        let args: Vec<String> = svc.args().iter().map(|a| format!("{a:?}")).collect();
        let config = format!(
            r#"version = 1

[expose]
mode = "{mode}"

[journal]
store = {journal:?}

[secrets]
backend = "env"

[limits]
{limits}

[server.svc]
command = {command:?}
args    = [{args}]
env     = {{ ECHO_SECRET = "secret:svc-token" }}

[[rule]]
id      = "svc"
tools   = ["svc.*"]
verdict = "allow"
"#,
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = svc.program().display().to_string(),
            args = args.join(", "),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, svc }
    }

    fn command(&self, transport: &[&str]) -> Command {
        let dir = self.dir.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .arg("serve")
            .args(transport)
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env("CALLGATE_SECRET_SVC_TOKEN", TOKEN)
            .env(
                "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
            )
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        command
    }

    async fn serve(&self) -> Session {
        let mut child = self
            .command(&["--stdio"])
            .stdin(Stdio::piped())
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
        Session {
            child: Some(child),
            client,
        }
    }

    /// `callgate serve --http` on a free loopback port, and its URL.
    async fn serve_http(&self) -> (Child, String) {
        let mut child = self
            .command(&["--http", "127.0.0.1:0"])
            .stdin(Stdio::null())
            .spawn()
            .expect("start callgate serve --http");
        let mut lines = tokio::io::BufReader::new(child.stdout.take().expect("stdout")).lines();
        let line = tokio::time::timeout(LIMIT, lines.next_line())
            .await
            .expect("the listening line in time")
            .expect("read stdout")
            .expect("serve --http printed no listening line (its stderr is above)");
        let url = line
            .strip_prefix("listening ")
            .unwrap_or_else(|| panic!("not a listening line: {line:?}"))
            .to_owned();
        (child, url)
    }

    /// The `tools/call` requests `svc` received for `tool`.
    fn received(&self, tool: &str) -> usize {
        self.svc
            .requests()
            .iter()
            .filter(|r| {
                r.method == "tools/call"
                    && r.params
                        .as_ref()
                        .and_then(|p| p.get("name"))
                        .and_then(Value::as_str)
                        == Some(tool)
            })
            .count()
    }
}

struct Session {
    child: Option<Child>,
    client: Client,
}

impl Session {
    /// Calls `name` (a meta-tool, or a passthrough tool) with `arguments`.
    async fn call(&self, name: &str, arguments: Value) -> Answer {
        let Value::Object(arguments) = arguments else {
            panic!("arguments are an object")
        };
        let answer = tokio::time::timeout(
            LIMIT,
            self.client
                .call_tool(CallToolRequestParams::new(name.to_owned()).with_arguments(arguments)),
        )
        .await
        .unwrap_or_else(|_| panic!("no answer in {LIMIT:?} from {name}"));
        match answer {
            Ok(result) => Answer::Result(result),
            Err(rmcp::ServiceError::McpError(error)) => Answer::Rpc(error),
            Err(error) => panic!("callgate serve failed on {name}: {error}"),
        }
    }

    /// `call_tool` of `svc.<tool>`, which must succeed; its whole result as
    /// JSON.
    async fn call_tool(&self, tool: &str) -> Value {
        let answer = self
            .call(
                "call_tool",
                json!({"tool": format!("svc.{tool}"), "arguments": {}}),
            )
            .await;
        assert!(!answer.failed(), "svc.{tool} failed: {}", answer.text());
        result_json(&answer)
    }

    async fn execute(&self, code: &str) -> Answer {
        self.call("execute_code", json!({"code": code})).await
    }

    /// A script that must succeed; what it printed.
    async fn printed(&self, code: &str) -> String {
        let answer = self.execute(code).await;
        assert!(!answer.failed(), "{code:?} failed: {}", answer.text());
        let value = answer.value().expect("a structured answer");
        value["output"].as_str().expect("output").to_owned()
    }

    async fn stop(self) {
        drop(self.client);
        if let Some(mut child) = self.child
            && tokio::time::timeout(LIMIT, child.wait()).await.is_err()
        {
            let _ = child.start_kill();
            let _ = child.wait().await;
        }
    }
}

async fn http_session(url: &str) -> Session {
    let client = tokio::time::timeout(LIMIT, connect_http(url, Revision::V2025_11_25))
        .await
        .expect("connect in time")
        .expect("connect over HTTP");
    Session {
        child: None,
        client,
    }
}

async fn stop_http(mut child: Child) {
    if let Some(pid) = child.id() {
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status();
    }
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

/// The answer's tool result, as the JSON MCP sends.
fn result_json(answer: &Answer) -> Value {
    let Answer::Result(result) = answer else {
        panic!("not a tool result: {}", answer.text())
    };
    serde_json::to_value(result).expect("a result serializes")
}

/// The text of each content block of `result`, in order (`None` for a
/// block that is not text).
fn blocks(result: &Value) -> Vec<Option<String>> {
    result["content"]
        .as_array()
        .expect("content")
        .iter()
        .map(|block| {
            (block["type"] == "text").then(|| block["text"].as_str().expect("text").to_owned())
        })
        .collect()
}

/// A `call_tool` answer's text block, split into what it shows of the
/// result and EXE-004's notice line, when there is one.
fn body_and_notice(result: &Value) -> (String, Option<String>) {
    let texts: Vec<String> = blocks(result).into_iter().flatten().collect();
    assert_eq!(
        texts.len(),
        1,
        "call_tool answers with one text block: {result}"
    );
    let text = &texts[0];
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    match trimmed.rsplit_once('\n') {
        Some((body, line)) if line.starts_with("[output truncated") => {
            (body.to_owned(), Some(line.to_owned()))
        }
        _ => (text.clone(), None),
    }
}

/// The handle and offset a notice line points `callgate.read_output` at.
fn read_output_call(notice: &str) -> (String, usize) {
    let start = notice
        .find("callgate.read_output(\"")
        .unwrap_or_else(|| panic!("the notice names no read_output call: {notice}"))
        + "callgate.read_output(\"".len();
    let rest = &notice[start..];
    let (handle, rest) = rest.split_once('"').expect("a quoted handle");
    let offset = rest
        .strip_prefix(", offset=")
        .and_then(|r| r.split(')').next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no offset in {notice}"));
    (handle.to_owned(), offset)
}

/// A script that reads an ASCII output `handle` from `offset` to its end,
/// 64 KiB at a time, and prints how many bytes it read and the last 15.
fn read_rest(handle: &str, offset: usize) -> String {
    format!(
        "h = {handle:?}\n\
         text = ''\n\
         offset = {offset}\n\
         while True:\n\
         \x20   page = callgate.read_output(h, offset=offset, limit=65536)\n\
         \x20   if page == '':\n\
         \x20       break\n\
         \x20   text += page\n\
         \x20   offset += len(page)\n\
         print(len(text), text[-15:])\n"
    )
}

/// The bytes of every file of the journal database.
fn journal_bytes(dir: &Path) -> Vec<u8> {
    let mut bytes = Vec::new();
    for entry in std::fs::read_dir(dir).expect("dir").flatten() {
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("journal.db")
        {
            bytes.extend(std::fs::read(entry.path()).unwrap_or_default());
        }
    }
    bytes
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

// --- criterion 1: a call_tool result past result_kb ----------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dat_002_call_tool_cuts_a_result_past_result_kb_and_a_script_reads_the_rest() {
    let setup = Setup::new("code", "");
    let session = setup.serve().await;
    let result = session.call_tool("big").await;
    let (body, notice) = body_and_notice(&result);
    let notice =
        notice.unwrap_or_else(|| panic!("a 200,000-byte result was not cut: {}", body.len()));
    assert_eq!(body.len(), RESULT_BYTES, "cut at the default 64 KB");
    assert!(!body.contains("HUGE-END"), "the end came back");
    assert!(notice.contains("64 KB"), "{notice}");
    let (handle, offset) = read_output_call(&notice);
    assert!(handle.starts_with("out_"), "{handle}");
    let id = &handle["out_".len()..];
    assert!(
        id.len() >= 26 && id.chars().all(|c| c.is_ascii_alphanumeric()),
        "a 128-bit random id: {handle}"
    );
    assert_eq!(offset, RESULT_BYTES, "{notice}");
    // The ruling on #231: EXE-004's notice line word for word, and its
    // `truncated` object in `_meta["io.callgate/truncated"]`, as passthrough
    // carries it.
    assert_eq!(
        notice,
        format!(
            "[output truncated: 64 KB of 195.3 KB shown. Read more in a script with \
             callgate.read_output(\"{handle}\", offset={RESULT_BYTES})]"
        )
    );
    assert_eq!(
        passthrough_truncated(&result),
        &json!({"handle": handle, "total_bytes": 200_000, "returned_bytes": RESULT_BYTES}),
    );

    // A later script in the same session reads the rest.
    let printed = session.printed(&read_rest(&handle, offset)).await;
    assert_eq!(
        printed,
        format!("{} HUGE-END-200000\n", 200_000 - RESULT_BYTES),
        "the rest is not the result's last {} bytes",
        200_000 - RESULT_BYTES
    );
    assert_eq!(setup.received("big"), 1, "read_output calls no tool");
    session.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dat_002_call_tool_cuts_on_a_character_boundary() {
    // `x` and 100,000 `é`: byte 65,536 falls inside a character, so the cut
    // moves down to 65,535.
    let setup = Setup::new("code", "");
    let session = setup.serve().await;
    let result = session.call_tool("wide").await;
    let (body, notice) = body_and_notice(&result);
    assert!(notice.is_some(), "not cut");
    assert_eq!(body.len(), RESULT_BYTES - 1, "cut at a character boundary");
    assert!(format!("x{}", "é".repeat(100_000)).starts_with(&body));
    let (_, offset) = read_output_call(&notice.expect("a notice"));
    assert_eq!(offset, RESULT_BYTES - 1);
    session.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dat_002_result_kb_sets_the_limit() {
    let setup = Setup::new("code", "result_kb = 1");
    let session = setup.serve().await;
    let result = session.call_tool("big").await;
    let (body, notice) = body_and_notice(&result);
    let notice = notice.expect("cut at 1 KB");
    assert_eq!(body.len(), 1024, "{notice}");
    assert!(notice.contains("1 KB"), "{notice}");
    assert_eq!(read_output_call(&notice).1, 1024);
    session.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dat_002_a_result_within_the_limit_is_unchanged() {
    let setup = Setup::new("code", "");
    let session = setup.serve().await;
    let result = session.call_tool("fetch").await;
    assert_eq!(
        body_and_notice(&result),
        ("a short document".to_owned(), None)
    );
    assert!(
        result
            .get("_meta")
            .is_none_or(|m| m.get(META_KEY).is_none()),
        "{result}"
    );
    session.stop().await;
}

/// `result` as the model gets it, for a golden file: the JSON MCP sends,
/// with each handle's random id replaced.
fn golden(result: &Value) -> String {
    let text = serde_json::to_string_pretty(result).expect("json");
    let mut out = String::new();
    let mut rest = text.as_str();
    while let Some(at) = rest.find("out_") {
        out.push_str(&rest[..at]);
        let after = &rest[at + 4..];
        let len = after
            .chars()
            .take_while(char::is_ascii_alphanumeric)
            .count();
        out.push_str(if len >= 20 { "out_[HANDLE]" } else { "out_" });
        rest = &after[if len >= 20 { len } else { 0 }..];
    }
    out.push_str(rest);
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dat_002_call_tool_answers_match_their_golden_files() {
    // The ruling on #231: a model-facing golden for one cut answer and one
    // under the limit. At 1 KB, so the cut answer's golden stays short.
    let setup = Setup::new("code", "result_kb = 1");
    let session = setup.serve().await;
    let cut = session.call_tool("big").await;
    insta::assert_snapshot!("dat_002_golden_call_tool_cut", golden(&cut));
    let within = session.call_tool("fetch").await;
    insta::assert_snapshot!("dat_002_golden_call_tool_within_the_limit", golden(&within));
    session.stop().await;
}

// --- passthrough: cut, no handle -----------------------------------------------------------

/// The `_meta["io.callgate/truncated"]` object of a passthrough result.
fn passthrough_truncated(result: &Value) -> &Value {
    result
        .get("_meta")
        .and_then(|m| m.get(META_KEY))
        .unwrap_or_else(|| panic!("no _meta[{META_KEY:?}]: {}", short(result)))
}

/// `result` with long strings shortened, for messages.
fn short(result: &Value) -> String {
    let text = result.to_string();
    if text.len() > 600 {
        format!(
            "{}…({} bytes)",
            &text[..text.floor_char_boundary(600)],
            text.len()
        )
    } else {
        text
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dat_002_passthrough_cuts_with_no_handle() {
    let setup = Setup::new("passthrough", "");
    let session = setup.serve().await;
    let answer = session.call("svc__big", json!({})).await;
    assert!(!answer.failed(), "{}", answer.text());
    let result = result_json(&answer);

    let truncated = passthrough_truncated(&result);
    assert_eq!(
        truncated["handle"],
        Value::Null,
        "nothing is kept in passthrough: {truncated}"
    );
    let total = truncated["total_bytes"].as_u64().expect("total_bytes");
    let returned = truncated["returned_bytes"]
        .as_u64()
        .expect("returned_bytes");
    assert!(total >= 200_000, "{truncated}");
    assert!(returned <= RESULT_BYTES as u64, "{truncated}");

    let texts: Vec<String> = blocks(&result).into_iter().flatten().collect();
    assert!(
        texts.len() >= 2,
        "the cut text and a notice block: {}",
        short(&result)
    );
    assert!(!texts.concat().contains("HUGE-END"), "the end came back");
    let notice = texts.last().expect("a notice");
    assert!(notice.contains("truncated"), "{notice}");
    assert!(
        !notice.contains("read_output"),
        "the notice points at read_output, which passthrough does not offer: {notice}"
    );
    assert_eq!(setup.received("big"), 1);
    session.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dat_002_passthrough_cuts_blocks_in_order_and_names_what_it_drops() {
    // 40 KB of text, a 40 KB image, 40 KB of text and structured content,
    // under the default 64 KB: the first text fits, the image does not and
    // becomes a text notice naming its type, the second text is cut, and the
    // structured content is dropped, which the final notice says.
    let setup = Setup::new("passthrough", "");
    let session = setup.serve().await;
    let answer = session.call("svc__mixed", json!({})).await;
    assert!(!answer.failed(), "{}", answer.text());
    let result = result_json(&answer);

    let content = blocks(&result);
    assert!(
        content.iter().all(Option::is_some),
        "a block that did not fit is still there: {}",
        short(&result)
    );
    let texts: Vec<String> = content.into_iter().flatten().collect();
    assert_eq!(
        texts[0],
        format!("{}A-END", "a".repeat(40_000)),
        "the first text fits whole"
    );
    assert!(
        texts[1..].iter().any(|t| t.contains("image")),
        "no notice names the image: {}",
        short(&result)
    );
    assert!(
        !texts.concat().contains("B-END"),
        "the second text was not cut"
    );
    assert!(
        result.get("structuredContent").is_none(),
        "structured content kept on a cut result: {}",
        short(&result)
    );
    let notice = texts.last().expect("a notice");
    assert!(
        notice.contains("truncated") && notice.contains("structured"),
        "{notice}"
    );
    assert_eq!(passthrough_truncated(&result)["handle"], Value::Null);
    session.stop().await;
}

// --- scripts: not cut; the per-run total -----------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dat_002_a_script_gets_a_tool_result_whole() {
    // Ruling OQ3 (a): a script's results are never cut, even past result_kb.
    let setup = Setup::new("code", "result_kb = 1");
    let session = setup.serve().await;
    let printed = session
        .printed("r = svc.big()\nprint(len(r), r[-15:])\n")
        .await;
    assert_eq!(printed, "200000 HUGE-END-200000\n");
    session.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dat_002_a_run_past_run_results_mb_ends_with_limit_exceeded() {
    // Two 600,000-byte results pass 1 MiB: the second never reaches the
    // script, and the third call is never made.
    let setup = Setup::new("code", "run_results_mb = 1");
    let session = setup.serve().await;
    let answer = session
        .execute(
            "a = svc.chunk()\nprint('one', len(a))\n\
             b = svc.chunk()\nprint('two', len(b))\n\
             c = svc.chunk()\nprint('three')\n",
        )
        .await;
    assert!(answer.failed(), "the run went on: {}", answer.text());
    assert_eq!(
        answer.error_code().as_deref(),
        Some("limit_exceeded"),
        "{}",
        answer.text()
    );
    let text = answer.text();
    assert_mentions(&text, &["run_results_mb", "1"]);
    assert!(
        text.contains("one 600000"),
        "the output before the limit: {text}"
    );
    assert!(
        !text.contains("two"),
        "the result that crossed the limit reached the script: {text}"
    );
    assert_eq!(
        setup.received("chunk"),
        2,
        "a call after the limit was made"
    );
    let run_id = answer.value().expect("a structured answer")["details"]["run_id"]
        .as_str()
        .expect("details.run_id")
        .to_owned();
    session.stop().await;

    let entries = {
        use callgate_journal::Store as _;
        let store = callgate_journal::SqliteStore::open(&setup.dir.path().join("journal.db"))
            .await
            .expect("the journal store");
        store.entries(&run_id).await.expect("the run's entries")
    };
    let limits: Vec<&str> = entries
        .iter()
        .filter(|e| e.kind == callgate_journal::EntryKind::RunFinished)
        .filter_map(|e| e.data.get("limit")?.as_str())
        .collect();
    assert_eq!(
        limits,
        ["results"],
        "the journal does not end the run on `results`"
    );
}

// --- criterion 2: handles follow EXE-004 ------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dat_002_a_handle_belongs_to_its_session() {
    // Two 2025-11-25 sessions of one `serve --http`: a handle one session's
    // call_tool kept is unknown to the other.
    let setup = Setup::new("code", "");
    let (child, url) = setup.serve_http().await;
    let first = http_session(&url).await;
    let second = http_session(&url).await;
    let (_, notice) = body_and_notice(&first.call_tool("big").await);
    let (handle, _) = read_output_call(&notice.expect("cut"));

    let read = format!("print(len(callgate.read_output({handle:?}, offset=0, limit=10)))\n");
    assert_eq!(first.printed(&read).await, "10\n");
    let answer = second.execute(&read).await;
    assert!(
        answer.failed(),
        "another session read {handle}: {}",
        answer.text()
    );
    assert!(
        answer.text().contains("unknown_handle"),
        "not unknown_handle: {}",
        answer.text()
    );
    first.stop().await;
    second.stop().await;
    stop_http(child).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dat_002_kept_results_share_the_sessions_64_mib() {
    // Fourteen 5,000,000-byte results keep about 66 MB past the cut, over
    // the session's 64 MiB: the oldest is evicted, the newest is readable.
    let setup = Setup::new("code", "");
    let session = setup.serve().await;
    let mut handles = Vec::new();
    for _ in 0..14 {
        let (_, notice) = body_and_notice(&session.call_tool("huge").await);
        handles.push(read_output_call(&notice.expect("cut")).0);
    }
    let read = |handle: &str| {
        format!("print(len(callgate.read_output({handle:?}, offset=0, limit=10)))\n")
    };
    assert_eq!(session.printed(&read(&handles[13])).await, "10\n");
    let answer = session.execute(&read(&handles[0])).await;
    assert!(answer.failed(), "the oldest result was kept past 64 MiB");
    assert!(
        answer.text().contains("unknown_handle"),
        "{}",
        answer.text()
    );
    session.stop().await;
}

// --- criterion 4: redacted before kept; never journaled ---------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dat_002_kept_content_is_redacted_and_never_journaled() {
    // `leaky` holds the server's credential after the first 64 KB.
    let setup = Setup::new("code", "");
    let session = setup.serve().await;
    let result = session.call_tool("leaky").await;
    let (_, notice) = body_and_notice(&result);
    let (handle, offset) = read_output_call(&notice.expect("cut"));
    // The script does not print the rest: what a script prints is journaled
    // as its run's output (JRN-002), so printing it would put the cut
    // content in the journal through the reading run, not through the cut.
    // It prints the rest's length, how many redaction marks it holds and
    // its last 4 characters instead.
    let expected = format!(
        "{} account: [REDACTED:svc-token] {TAIL}",
        "a".repeat(70_000 - offset)
    );
    let printed = session
        .printed(&format!(
            "r = callgate.read_output({handle:?}, offset={offset}, limit=65536)\n\
             print(len(r), r.count('[REDACTED:svc-token]'), r[-4:])\n"
        ))
        .await;
    assert_eq!(
        printed,
        format!("{} 1 {}\n", expected.len(), &TAIL[TAIL.len() - 4..]),
        "the kept rest is not the redacted rest: the credential, or not the tail"
    );
    session.stop().await;

    let journal = journal_bytes(setup.dir.path());
    assert!(
        !contains(&journal, TOKEN),
        "the journal holds the credential"
    );
    assert!(
        !contains(&journal, TAIL),
        "the journal holds the cut content"
    );
    assert!(
        contains(&journal, &handle),
        "the journal does not record the handle"
    );
}

// --- criterion 5: check and config.md ---------------------------------------------------------

fn check_limits(limits: &str) -> crate::support::Run {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(
        dir.path().join("callgate.toml"),
        format!("version = 1\n\n[limits]\n{limits}"),
    )
    .expect("write");
    callgate(dir.path(), &["check", "callgate.toml"])
}

#[test]
fn dat_002_check_accepts_the_size_limits_in_bounds() {
    for limits in [
        "result_kb = 64\nrun_results_mb = 64\n",
        "result_kb = 1\nrun_results_mb = 1\n",
        "result_kb = 16384\nrun_results_mb = 1024\n",
    ] {
        assert_valid(&check_limits(limits), "callgate.toml");
    }
}

#[test]
fn dat_002_check_refuses_size_limits_out_of_bounds() {
    for (limits, word) in [
        ("result_kb = 0\n", "result_kb"),
        ("result_kb = 16385\n", "result_kb"),
        ("result_kb = -1\n", "result_kb"),
        ("result_kb = \"64\"\n", "result_kb"),
        ("run_results_mb = 0\n", "run_results_mb"),
        ("run_results_mb = 1025\n", "run_results_mb"),
        ("run_results_mb = 1.5\n", "run_results_mb"),
    ] {
        let run = check_limits(limits);
        assert_invalid(&run, "callgate.toml", Some(4));
        assert_mentions(&run.stderr, &[word]);
        // Refused for its value, not as a key `check` does not know.
        assert!(
            !run.stderr.contains("unknown key"),
            "{limits}: {}",
            run.stderr
        );
    }
}

fn config_md() -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/config.md"),
    )
    .expect("config.md")
}

#[test]
fn dat_002_config_md_documents_the_size_limits() {
    let doc = config_md();
    for (key, default, values) in [
        ("result_kb", "`64`", "1 to 16,384"),
        ("run_results_mb", "`64`", "1 to 1,024"),
    ] {
        let row = doc
            .lines()
            .find(|line| line.starts_with(&format!("| `{key}` |")))
            .unwrap_or_else(|| panic!("config.md has no `{key}` row in a table"));
        assert!(
            row.contains(default) && row.contains(values),
            "the `{key}` row does not give default {default} and values {values}: {row}"
        );
    }
}

// --- criterion 7: the model-facing text --------------------------------------------------------

#[test]
fn dat_002_errors_md_names_the_results_limit() {
    let doc = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/errors.md"),
    )
    .expect("errors.md");
    let section = doc
        .split("### limit_exceeded")
        .nth(1)
        .and_then(|rest| rest.split("\n### ").next())
        .expect("errors.md has a limit_exceeded section");
    assert!(
        section.contains("run_results_mb"),
        "limit_exceeded does not list `run_results_mb` among the limits it names"
    );
}
