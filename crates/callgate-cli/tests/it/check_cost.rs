//! GAT-002 (#846): a call whose check for protected paths costs more than one
//! call may is refused before anything is sent, with a code and words of its
//! own, on every path a call takes.
//!
//! `serve` runs with a lower count (`CALLGATE_TEST_CHECK_UNITS`, test-hooks
//! builds), still past the check's second, so a check here waits for its
//! session's turn as a dear one does. The two texts of each row, a byte apart,
//! are found by asking `serve`: the longest that is made, and the next. The
//! rows for a resumed run and for a read after an approval are in
//! `durable_resume` and in `callgate`'s own tests.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

use crate::support::{Run, callgate_with_env, journal_entries};

const LIMIT: Duration = Duration::from_secs(60);
const JOURNAL_MAC: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
const APPROVAL_KEY: &str = "YXBwcm92YWwta2V5LWFwcC0wMDUtdGVzdC1rZXktMzI=";
const RESULT_KEY: &str = "cmVzdWx0LWtleS1hcHAtMDA1LXRlc3RzLTMyLWJ5dGU=";
const RESUME_KEY: &str = "cmVzdW1lLWtleS1hcHAtMDA1LXRlc3RzLTMyLWJ5dGU=";

/// The count of these rows, in the check's units: past its second count,
/// 2,500,000.
pub const COUNT: &str = "3000000";

/// What the texts repeat. It names no protected path, and no character in it
/// is escaped in a Python literal.
const PIECE: &str = "a%b c/state ";

/// The code of the refusal.
pub const CODE: &str = "arguments_too_costly";

/// A text of `len` bytes.
pub fn pad(len: usize) -> String {
    let mut text = PIECE.repeat(len / PIECE.len() + 1);
    text.truncate(len);
    text
}

/// A Python expression that makes [`pad`]`(len)` in a variable `n` of a loop,
/// so a plan's preview does not know it.
pub fn made_pad(len: usize) -> String {
    let (whole, rest) = (len / PIECE.len(), len % PIECE.len());
    format!("{PIECE:?} * {whole} * n + {PIECE:?}[:{rest}]")
}

/// The longest text `made` says is made, and the next, which is not.
pub async fn a_byte_apart(made: impl AsyncFn(usize) -> bool) -> (usize, usize) {
    let (mut under, mut over) = (1, 1 << 20);
    assert!(made(under).await, "a call with one byte is refused");
    assert!(!made(over).await, "a call with 1 MiB is made");
    while over - under > 1 {
        let middle = usize::midpoint(under, over);
        if made(middle).await {
            under = middle;
        } else {
            over = middle;
        }
    }
    (under, over)
}

struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
}

impl Setup {
    /// `svc.put` in `mode` with `verdict`, and the terminal's approvals when
    /// `approvals`.
    fn new(mode: &str, verdict: &str, approvals: bool) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(
            &Scenario::from_json(
                &json!({"name": "svc",
                        "tools": [{"name": "put", "description": "Keeps a text.",
                                   "inputSchema": {"type": "object",
                                                   "properties": {"pad": {"type": "string"}}}}],
                        "responses": {"put": {"text": "kept"}}})
                .to_string(),
            )
            .expect("a valid scenario"),
        );
        callgate_testkit::home::write_secrets_file(
            &dir.path().join("secrets.toml"),
            &[
                ("callgate.journal-mac", JOURNAL_MAC),
                ("callgate.approval-key", APPROVAL_KEY),
                ("callgate.result-key", RESULT_KEY),
                ("callgate.resume-key", RESUME_KEY),
            ],
        );
        let approvals = if approvals {
            "[approvals]\nchannels = [\"terminal\"]\ntimeout = \"2s\"\n\n"
        } else {
            ""
        };
        let config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"file\"\nfile = {secrets:?}\n\n{approvals}\
             [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n\
             [[rule]]\nid = \"puts\"\ntools = [\"svc.put\"]\nverdict = {verdict:?}\n",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            secrets = dir.path().join("secrets.toml").display().to_string(),
            command = svc.program().display().to_string(),
            args = svc.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, svc }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn callgate(&self, args: &[&str]) -> Run {
        callgate_with_env(self.path(), self.path(), &[], args)
    }

    async fn serve(&self) -> (Child, Client) {
        let dir = self.path();
        let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env("CALLGATE_TEST_CHECK_UNITS", COUNT)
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

    /// The `pad` lengths `svc` was sent.
    fn sent(&self) -> Vec<usize> {
        self.svc
            .requests()
            .iter()
            .filter(|r| r.method == "tools/call")
            .map(|r| {
                let params = r.params.clone().unwrap_or_default();
                params["arguments"]["pad"].as_str().map_or(0, str::len)
            })
            .collect()
    }

    /// The data of the journal's records of `kind`.
    async fn records(&self, kind: callgate_journal::EntryKind) -> Vec<Value> {
        journal_entries(self.path())
            .await
            .into_iter()
            .filter(|entry| entry.kind == kind)
            .map(|entry| entry.data)
            .collect()
    }
}

async fn stop(mut child: Child, client: Client) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

async fn call(client: &Client, tool: &str, arguments: Value) -> Value {
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments)),
    )
    .await
    .unwrap_or_else(|_| panic!("{tool}: no answer in time"))
    .unwrap_or_else(|e| panic!("{tool}: {e}"));
    serde_json::to_value(answer).expect("json")
}

/// `svc.put` with a text of `len` bytes, by `how`: `passthrough`,
/// `call_tool`, or `script`, which makes the text itself.
async fn put(client: &Client, how: &str, len: usize) -> Value {
    match how {
        "passthrough" => call(client, "svc__put", json!({"pad": pad(len)})).await,
        "call_tool" => {
            let arguments = json!({"pad": pad(len)});
            call(
                client,
                "call_tool",
                json!({"tool": "svc.put", "arguments": arguments}),
            )
            .await
        }
        _ => {
            let text = made_pad(len);
            let code = format!(
                "for n in range(1, 2):\n    try:\n        svc.put(pad={text})\n        \
                 print('sent')\n    except PermissionError as error:\n        \
                 print('refused', error)\n"
            );
            call(client, "execute_code", json!({"code": code})).await
        }
    }
}

/// What `answer` says: its text, or what its script printed.
fn said(answer: &Value) -> String {
    if let Some(printed) = answer["structuredContent"]["output"].as_str() {
        return printed.to_owned();
    }
    answer["content"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|block| block["text"].as_str())
        .collect()
}

/// The refusal of a call to `tool`, whole: nothing of the arguments is in it.
fn words(tool: &str) -> String {
    format!(
        "arguments_too_costly: `{tool}` was not made: checking its arguments costs too much. \
         {REASON} Send the text in smaller parts, each in a call of its own; do not retry this \
         call as it is."
    )
}

/// Its reason, as the journal has it too.
const REASON: &str = "callgate reads every argument for the paths it protects, and reading these \
                      costs more than one call may.";

#[rstest::rstest]
#[case::passthrough("passthrough")]
#[case::call_tool("call_tool")]
#[case::script("script")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_846_a_call_past_the_third_count_is_refused(#[case] how: &str) {
    // Acceptance 2 to 5, on a direct call, `call_tool`, and a script's call
    // decided as it runs.
    let mode = if how == "passthrough" {
        "passthrough"
    } else {
        "code"
    };
    let direct = if how == "script" { "call_tool" } else { how };
    let setup = Setup::new(mode, "allow", false);
    let (child, client) = setup.serve().await;
    let (under, over) =
        a_byte_apart(async |len| said(&put(&client, direct, len).await) == "kept").await;

    let before = setup.sent().len();
    let refused = said(&put(&client, how, over).await);
    let after = setup.sent().len();
    // The check that was refused gave back its slot and its session's turn:
    // the next one of that session that needs both is made.
    let made = said(&put(&client, how, under).await);
    stop(child, client).await;

    let tool = if how == "passthrough" {
        "svc__put"
    } else {
        "svc.put"
    };
    assert!(refused.contains(&words(tool)), "{over} bytes: {refused}");
    assert!(!refused.contains(PIECE.trim()), "the arguments: {refused}");
    assert_eq!(after, before, "a refused call was sent");
    assert!(
        made.contains("sent") || made == "kept",
        "{under} bytes: {made}"
    );
    assert_eq!(setup.sent().last(), Some(&under));
    let last = setup
        .records(callgate_journal::EntryKind::Decision)
        .await
        .into_iter()
        .rfind(|decision| decision["verdict"] == "deny")
        .expect("no refusal is in the journal");
    assert_eq!(last["code"], CODE, "{last}");
    assert_eq!(last["rules"], json!([]), "{last}");
    assert_eq!(last["reason"], REASON, "{last}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_846_a_site_past_the_third_count_refuses_its_script_at_the_preview() {
    // Acceptance 3: the plan's preview shows the refusal for that site, and
    // no worker runs the script. The record of the site has the code.
    let setup = Setup::new("code", "allow", true);
    let (child, client) = setup.serve().await;
    let (under, over) =
        a_byte_apart(async |len| said(&put(&client, "call_tool", len).await) == "kept").await;
    let script =
        |len: usize| json!({"code": format!("print('on')\nprint(svc.put(pad={:?}))\n", pad(len))});
    let before = setup.sent().len();
    let refused = call(&client, "execute_code", script(over)).await;
    let after = setup.sent().len();
    let made = call(&client, "execute_code", script(under)).await;
    stop(child, client).await;

    let (error, text) = (&refused["structuredContent"], said(&refused));
    assert_eq!(error["code"], CODE, "{text}");
    assert_eq!(error["details"]["line"], 2, "{error}");
    assert_eq!(error["details"]["tool"], "svc.put", "{error}");
    assert!(text.contains("The script was not run"), "{text}");
    assert!(text.contains("smaller parts"), "{text}");
    assert!(
        !text.contains("protects.") && !text.contains(PIECE.trim()),
        "{text}"
    );
    assert_eq!(after, before, "a refused script's call was sent");
    assert_eq!(said(&made), "on\nkept\n", "{under} bytes");
    let sites = setup
        .records(callgate_journal::EntryKind::SiteRefused)
        .await;
    let codes: Vec<&Value> = sites.iter().map(|site| &site["code"]).collect();
    assert_eq!(codes, [CODE], "the sites refused");
    let run_id = error["details"]["run_id"].as_str().expect("a run id");
    let shown = setup.callgate(&["runs", "show", run_id]);
    assert!(
        shown.stdout.contains("costs too much to check"),
        "{}",
        shown.stdout
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_846_nobody_is_asked_about_a_call_past_the_third_count() {
    // Acceptance 3: no approval can stand in for it, so none is asked for.
    let setup = Setup::new("code", "ask", true);
    let (child, client) = setup.serve().await;
    let answer = put(&client, "call_tool", 1 << 20).await;
    stop(child, client).await;
    assert_eq!(
        answer["structuredContent"]["code"],
        CODE,
        "{}",
        said(&answer)
    );
    let asked = setup.records(callgate_journal::EntryKind::Approval).await;
    assert!(asked.is_empty(), "{asked:?}");
    assert!(setup.sent().is_empty());
}
