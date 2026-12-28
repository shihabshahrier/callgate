//! APP-005, #350: the journal records why an approval channel failed.
//!
//! The architect's acceptance criteria on #350 (2026-12-13):
//!
//! 1. The `mcp` channel journals each failure as `approval_delivery_failed`
//!    with `channel: "mcp"` and an `error` that is one of six constants,
//!    chosen by the branch taken.
//! 2. Nothing of the client's message is in the record: not its answer, its
//!    error's `message`, `data` or `code`, nor a key name.
//! 3. At most 16 `mcp` failure records per request, the 16th `capped`,
//!    counted with the request's stored row, so a restart does not reset it.
//! 4. The closing `approval` record counts them in `delivery_failures`,
//!    present only when one was written.
//! 5. A failure changes nothing else: the request stays pending for the
//!    other channels, and expires as it would.
//! 6. The journal stays sound: every run's chain verifies, a resumed run
//!    ignores the records, and each comes before its request's `approval`.
//! 8. data.md names the values, `capped`, the bound and `delivery_failures`.
//!
//! Not here: `the client was not asked`, which a test cannot make happen
//! (a unit test in `approvals/mcp.rs` covers it). `the client went away` is
//! tested over `serve --http` and by a cancelled call (the architect's
//! ruling of 05:20 on #350); over stdio the client going away ends `serve`
//! with it.
//! Criterion 7 is the builder's list in the PR. Criterion 6's replay waits
//! for JRN-005's `callgate replay`.

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use callgate_journal::{Entry, EntryKind, SqliteStore, Store as _, verify_chain};
use callgate_testkit::Revision;
use rmcp::RoleClient;
use rmcp::handler::client::ClientHandler;
use rmcp::model::{
    CallToolRequestParams, ClientConfig, ElicitRequestParams, ElicitResult, ErrorCode, ErrorData,
    Implementation,
};
use rmcp::service::RequestContext;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

use crate::approval_flows::{
    SVC_TOKEN, Setup, answer, callback_setup, contains, free_port, receiver, stop,
};
use crate::approval_mcp::{
    answering_client, approve, can_elicit, complete, input_required, object, once, refund, retry,
    texts, the_request,
};
use crate::repeated_key_paths::RawResponse;

/// Put in a client's error and in a refused answer's key name, so the test
/// can check that none of it reaches the journal or the store.
const MARKER: &str = "marker-350-5e1d-c0ffee";

/// The client's JSON-RPC error code. It is never journaled.
const CLIENT_CODE: i64 = 7_357_350;

/// `svc` gets `secret:svc-token`, so [`SVC_TOKEN`] is a loaded secret.
fn with_svc_secret(setup: Setup) -> Setup {
    let config = setup.path().join("callgate.toml");
    let text = std::fs::read_to_string(&config).expect("config");
    let with_env = text.replacen(
        "\n\n[[rule]]\nid = \"ping\"",
        "\nenv = { SVC_TOKEN = \"secret:svc-token\" }\n\n[[rule]]\nid = \"ping\"",
        1,
    );
    assert_ne!(with_env, text, "the config has no `[[rule]]` after `svc`");
    std::fs::write(&config, with_env).expect("write the config");
    setup
}

/// Every run's entries, each run's chain verified (criterion 6).
async fn verified_entries(dir: &Path) -> Vec<Entry> {
    let path = dir.join("journal.db");
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&path)
                .read_only(true),
        )
        .await
        .expect("open the journal read-only");
    let ids: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT run_id FROM journal_entries ORDER BY run_id")
            .fetch_all(&pool)
            .await
            .expect("the run ids");
    pool.close().await;
    let store = SqliteStore::open(&path).await.expect("the journal store");
    let mut entries = Vec::new();
    for id in ids {
        let run = store.entries(&id).await.expect("a run's entries");
        verify_chain(&run).unwrap_or_else(|error| panic!("run {id}: {error}"));
        entries.extend(run);
    }
    entries
}

/// The `mcp` channel's `approval_delivery_failed` records, and the one
/// `approval` record. Every failure record must come before the approval
/// record (criterion 6).
async fn failures_then_approval(dir: &Path) -> (Vec<Value>, Value) {
    let mut failures = Vec::new();
    let mut approval: Option<Value> = None;
    for entry in verified_entries(dir).await {
        if entry.kind == EntryKind::ApprovalDeliveryFailed {
            assert!(
                approval.is_none(),
                "a failure record after the request's `approval` record: {}",
                entry.data
            );
            if entry.data["channel"] == "mcp" {
                failures.push(entry.data);
            }
        } else if entry.kind == EntryKind::Approval {
            assert!(approval.is_none(), "two `approval` records: {}", entry.data);
            approval = Some(entry.data);
        }
    }
    (failures, approval.expect("an `approval` record"))
}

/// The journal's and the store's bytes hold nothing of the client's
/// message (criterion 2). They share `journal.db`.
fn holds_nothing_of_the_client(setup: &Setup) {
    let bytes = setup.journal_bytes();
    assert!(!bytes.is_empty(), "no journal");
    for (what, needle) in [
        ("the marker", MARKER.to_owned()),
        ("the vault secret", SVC_TOKEN.to_owned()),
        ("the client's error code", CLIENT_CODE.to_string()),
    ] {
        assert!(!contains(&bytes, &needle), "{what} is in the journal");
    }
}

/// Waits up to 20 s for an `mcp` failure record. It does not fail when
/// none comes: the assertions after it say what is missing.
async fn wait_for_an_mcp_failure(dir: &Path) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let entries = crate::support::journal_entries(dir).await;
        if entries
            .iter()
            .any(|e| e.kind == EntryKind::ApprovalDeliveryFailed && e.data["channel"] == "mcp")
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

// --- each failure, and nothing of the client's message (criteria 1, 2, 4, 5a, 6) -----------

/// `serve --stdio` for `setup`, and a raw 2025-11-25 client that can
/// elicit. The client calls `svc.refund` through `call_tool` and answers
/// callgate's first `elicitation/create` with `reply(id)`. The reply is a
/// whole JSON-RPC message, as text, so it can hold what a JSON parser would
/// refuse. Then the client's input closes. Gives the call's response,
/// within 60 s.
async fn raw_elicited_call(setup: &Setup, reply: fn(&Value) -> String) -> Value {
    let dir = setup.path();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"));
    command
        .args(["serve", "--stdio"])
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .env("XDG_CONFIG_HOME", dir.join(".config"))
        .env("XDG_DATA_HOME", dir.join(".local/share"))
        .envs(Setup::env())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = command.spawn().expect("serve");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let mut send = async |line: &str| {
        stdin.write_all(line.as_bytes()).await.expect("write");
        stdin.write_all(b"\n").await.expect("write");
        stdin.flush().await.expect("flush");
    };
    send(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"elicitation":{"form":{}}},"clientInfo":{"name":"raw","version":"1"}}}"#).await;
    send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).await;
    send(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"call_tool","arguments":{"tool":"svc.refund","arguments":{"order":"o-1"}}}}"#).await;
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut asked = false;
    let mut call = None;
    while call.is_none() && Instant::now() < deadline {
        let Ok(Ok(Some(line))) =
            tokio::time::timeout(Duration::from_secs(1), lines.next_line()).await
        else {
            continue;
        };
        let message: Value = serde_json::from_str(&line).expect("a JSON line");
        if message["method"] == "elicitation/create" && !asked {
            send(&reply(&message["id"])).await;
            asked = true;
        } else if message["id"] == 2 && message.get("method").is_none() {
            call = Some(message);
        }
    }
    drop(send);
    // The client goes as a client does: its output to `serve` closes.
    drop(stdin);
    if tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .is_err()
    {
        let _ = child.start_kill();
    }
    assert!(asked, "callgate did not ask the client");
    call.expect("the call was answered within 60 s")
}

/// A JSON-RPC error whose `message` and `data` hold [`MARKER`] and the
/// vault secret, with the client's own code.
fn an_error(id: &Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": CLIENT_CODE,
            "message": format!("{MARKER} {SVC_TOKEN}"),
            "data": {"marker": MARKER, "secret": SVC_TOKEN},
        },
    })
    .to_string()
}

/// An elicitation result with a repeated key whose name holds [`MARKER`]
/// and the vault secret: refused unread (TRU-003, #336).
fn a_repeated_key(id: &Value) -> String {
    let key = format!("{MARKER} {SVC_TOKEN}");
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"result":{{"action":"accept","content":{{"answer":"approve","{key}":1,"{key}":2}}}}}}"#
    )
}

/// Another result type: a `roots/list` result.
fn another_result(id: &Value) -> String {
    json!({"jsonrpc": "2.0", "id": id, "result": {"roots": []}}).to_string()
}

/// An elicitation result `take` refuses: an answer the form does not offer.
fn a_refused_answer(id: &Value) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {"action": "accept", "content": {"answer": "maybe"}},
    })
    .to_string()
}

#[rstest::rstest]
#[case::an_error("the client answered with an error", an_error)]
#[case::a_repeated_key("the answer was refused unread", a_repeated_key)]
#[case::another_result("the answer was not an elicitation result", another_result)]
#[case::a_refused_answer("the answer was refused", a_refused_answer)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_an_mcp_failure_is_journaled_as_its_constant_and_the_request_still_expires(
    #[case] error: &str,
    #[case] reply: fn(&Value) -> String,
) {
    // #350, criteria 1, 2, 4, 5 (a) and 6. The only channel is `mcp`, and
    // its client fails it once. The request stays pending and expires
    // (`timeout = "2s"`): the call is denied as an expired approval is
    // today. The journal has one failure record with callgate's constant,
    // then `approval` with `response: "expired"`, `channel: null` and
    // `delivery_failures: {"mcp": 1}`. Nothing the client sent is in it.
    let setup = with_svc_secret(Setup::new("channels = [\"mcp\"]\ntimeout = \"2s\"", ""));
    let call = raw_elicited_call(&setup, reply).await;
    assert_eq!(
        call["result"]["structuredContent"]["code"], "approval_expired",
        "{error}: {call}"
    );
    assert_eq!(setup.received("refund"), 0, "{error}: the refund was made");
    let (failures, approval) = failures_then_approval(setup.path()).await;
    assert_eq!(failures.len(), 1, "{error}: {failures:?}");
    assert_eq!(failures[0]["error"], error, "{error}: {failures:?}");
    assert_ne!(failures[0]["capped"], json!(true), "{failures:?}");
    assert_eq!(
        failures[0]["approval_id"], approval["approval_id"],
        "{error}: {failures:?}"
    );
    assert_eq!(approval["response"], "expired", "{error}: {approval}");
    assert_eq!(approval["channel"], Value::Null, "{error}: {approval}");
    assert_eq!(
        approval["delivery_failures"],
        json!({"mcp": 1}),
        "{error}: {approval}"
    );
    holds_nothing_of_the_client(&setup);
}

/// A 2025-era client that answers every elicitation with a JSON-RPC error
/// holding [`MARKER`] and the vault secret.
#[derive(Clone)]
struct Failing;

impl ClientHandler for Failing {
    fn get_info(&self) -> ClientConfig {
        ClientConfig::new(can_elicit(), Implementation::new("failing", "0"))
    }

    async fn create_elicitation(
        &self,
        _request: ElicitRequestParams,
        _context: RequestContext<RoleClient>,
    ) -> Result<ElicitResult, ErrorData> {
        Err(ErrorData::new(
            ErrorCode(i32::try_from(CLIENT_CODE).expect("an i32")),
            format!("{MARKER} {SVC_TOKEN}"),
            Some(json!({"marker": MARKER, "secret": SVC_TOKEN})),
        ))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_an_mcp_failure_leaves_the_request_to_the_callback() {
    // #350, criterion 5 (b). `mcp` fails and the callback approves. The
    // failure is journaled. The `approval` record says `approved` by
    // `callback`, with `delivery_failures: {"mcp": 1}`, and the refund is
    // made once.
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = with_svc_secret(callback_setup(
        &receiver,
        &listen,
        "[\"mcp\", \"callback\"]",
        "60s",
    ));
    let (child, client) = setup.serve_with(Failing, Revision::V2025_11_25).await;
    let peer = client.peer().clone();
    let call = tokio::spawn(async move { peer.call_tool(refund()).await });
    let request: Value =
        serde_json::from_slice(&receiver.delivery(1).await.body).expect("a JSON request");
    let id = request["id"].as_str().expect("id").to_owned();
    wait_for_an_mcp_failure(setup.path()).await;
    let (status, body) = answer(&listen, &id, &json!({"id": id, "answer": "approve"})).await;
    assert_eq!(status, 204, "{body}");
    let result = tokio::time::timeout(Duration::from_secs(30), call)
        .await
        .expect("the call ended")
        .expect("task")
        .expect("a result");
    assert_eq!(texts(&result), "refunded", "{result:?}");
    stop(child, client).await;
    assert_eq!(setup.received("refund"), 1, "not made once");
    let (failures, approval) = failures_then_approval(setup.path()).await;
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_eq!(
        failures[0]["error"], "the client answered with an error",
        "{failures:?}"
    );
    assert_eq!(approval["response"], "approved", "{approval}");
    assert_eq!(approval["channel"], "callback", "{approval}");
    assert_eq!(
        approval["delivery_failures"],
        json!({"mcp": 1}),
        "{approval}"
    );
    holds_nothing_of_the_client(&setup);
}

/// A 2025-era client whose person never answers.
#[derive(Clone)]
struct Silent;

impl ClientHandler for Silent {
    fn get_info(&self) -> ClientConfig {
        ClientConfig::new(can_elicit(), Implementation::new("silent", "0"))
    }

    async fn create_elicitation(
        &self,
        _request: ElicitRequestParams,
        _context: RequestContext<RoleClient>,
    ) -> Result<ElicitResult, ErrorData> {
        tokio::time::sleep(Duration::from_secs(120)).await;
        Err(ErrorData::internal_error("nobody answered", None))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_dialog_callgate_cancels_is_no_failure() {
    // #350, criteria 1 and 4. The terminal decides while the client's dialog
    // is open, and callgate cancels the dialog. That is no failure: there is
    // no failure record, and the `approval` record has no
    // `delivery_failures`.
    let setup = Setup::new("channels = [\"mcp\", \"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve_with(Silent, Revision::V2025_11_25).await;
    let peer = client.peer().clone();
    let call = tokio::spawn(async move { peer.call_tool(refund()).await });
    let id = setup.one_pending().await["id"]
        .as_str()
        .expect("id")
        .to_owned();
    // The elicitation is out before the terminal answers.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(setup.callgate(&["approvals", "approve", &id]).code, Some(0));
    let result = tokio::time::timeout(Duration::from_secs(30), call)
        .await
        .expect("the call ended")
        .expect("task")
        .expect("a result");
    assert_eq!(texts(&result), "refunded", "{result:?}");
    // Long enough for the cancel to be sent.
    tokio::time::sleep(Duration::from_millis(500)).await;
    stop(child, client).await;
    let (failures, approval) = failures_then_approval(setup.path()).await;
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(approval["response"], "approved", "{approval}");
    assert!(
        approval.get("delivery_failures").is_none(),
        "no failure was written: {approval}"
    );
}

// --- the bound, across a restart (criteria 3, 4, 6) ------------------------------------------

fn execute(code: &str) -> CallToolRequestParams {
    CallToolRequestParams::new("execute_code").with_arguments(object(json!({"code": code})))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_at_most_16_mcp_failures_of_a_request_are_journaled_across_a_restart() {
    // #350, criterion 3. A run waits for a person (`short_wait = "0s"`, so
    // it is stored). 40 retries in a row answer it with an answer `take`
    // refuses, and `serve` restarts after the 10th. The journal has 16
    // failure records, the 16th `capped`: the count is kept with the
    // request's stored row. The request stays pending, so a 41st retry
    // approves it, and the resumed run completes (criterion 6). The
    // `approval` record counts the 16 records written (criterion 4).
    let setup = Setup::new(
        "channels = [\"mcp\"]\ntimeout = \"10m\"\nshort_wait = \"0s\"",
        "",
    );
    let code = "print(svc.refund(order='o-1'))\n";
    let refused = json!({"action": "accept", "content": {"answer": "maybe"}});
    let (child, client) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let (_, state) = the_request(&input_required(once(&client, execute(code)).await));
    for _ in 0..10 {
        once(&client, retry(execute(code), &state, refused.clone())).await;
    }
    stop(child, client).await;
    let (child, client) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    for _ in 10..40 {
        once(&client, retry(execute(code), &state, refused.clone())).await;
    }
    assert_eq!(setup.received("refund"), 0, "a refused answer approved");
    let done = complete(once(&client, retry(execute(code), &state, approve())).await);
    stop(child, client).await;
    assert_ne!(done.is_error, Some(true), "{done:?}");
    assert!(texts(&done).contains("refunded"), "{done:?}");
    assert_eq!(setup.received("refund"), 1);
    let (failures, approval) = failures_then_approval(setup.path()).await;
    assert_eq!(failures.len(), 16, "{failures:?}");
    for failure in &failures {
        assert_eq!(failure["error"], "the answer was refused", "{failure}");
    }
    for failure in &failures[..15] {
        assert_ne!(failure["capped"], json!(true), "capped early: {failure}");
    }
    assert_eq!(failures[15]["capped"], json!(true), "{:?}", failures[15]);
    assert_eq!(approval["response"], "approved", "{approval}");
    assert_eq!(approval["channel"], "mcp", "{approval}");
    assert_eq!(
        approval["delivery_failures"],
        json!({"mcp": 16}),
        "{approval}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_run_with_a_failure_record_replays_to_its_result() {
    // #350, criterion 6, as the architect read it on 13 Dec: a run with a
    // failure record and a later approved request replays to the same
    // result, and `callgate replay` does not count the record as a
    // divergence. `callgate runs show` and `callgate replay`, which verify
    // the run's chain before anything else, both accept the run. Approvals
    // in use record results (JRN-004), so the run can be replayed.
    let setup = Setup::new(
        "channels = [\"mcp\"]\ntimeout = \"10m\"\nshort_wait = \"0s\"",
        "",
    );
    let code = "print(svc.ping())\nprint(svc.refund(order='o-1'))\nprint('done')\n";
    let refused = json!({"action": "accept", "content": {"answer": "maybe"}});
    let (child, client) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let (_, state) = the_request(&input_required(once(&client, execute(code)).await));
    once(&client, retry(execute(code), &state, refused)).await;
    let done = complete(once(&client, retry(execute(code), &state, approve())).await);
    stop(child, client).await;
    assert_ne!(done.is_error, Some(true), "{done:?}");
    let done = serde_json::to_value(&done).expect("json");
    let run_id = done["structuredContent"]["run_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no run id: {done}"))
        .to_owned();
    let output = done["structuredContent"]["output"].clone();
    assert!(
        output.as_str().is_some_and(|o| o.ends_with("done\n")),
        "{done}"
    );

    let shown = setup.callgate(&["runs", "show", &run_id, "--json"]);
    assert_eq!(shown.code, Some(0), "runs show: {}", shown.stderr);
    let replayed = setup.callgate(&["replay", &run_id, "--json"]);
    assert_eq!(
        replayed.code,
        Some(0),
        "replay: {}\n{}",
        replayed.stdout,
        replayed.stderr
    );
    let document: Value = serde_json::from_str(&replayed.stdout).expect("replay --json");
    assert_eq!(document["matched"], json!(true), "{document}");
    assert_eq!(document["output"], output, "{document}");

    // The run's journal holds the record the replay passed over.
    let (failures, approval) = failures_then_approval(setup.path()).await;
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_eq!(
        failures[0]["error"], "the answer was refused",
        "{failures:?}"
    );
    assert_eq!(
        approval["delivery_failures"],
        json!({"mcp": 1}),
        "{approval}"
    );
}

// --- the docs (criterion 8) ------------------------------------------------------------------

#[test]
fn app_005_data_md_names_the_mcp_failures_and_delivery_failures() {
    let data = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/architecture/data.md"),
    )
    .expect("data.md");
    let row = |kind: &str| {
        data.lines()
            .find(|line| line.starts_with(&format!("| `{kind}` ")))
            .unwrap_or_else(|| panic!("data.md has no `{kind}` row"))
            .to_owned()
    };
    let failed = row("approval_delivery_failed");
    for part in [
        "the client was not asked",
        "the client went away",
        "the client answered with an error",
        "the answer was refused unread",
        "the answer was not an elicitation result",
        "the answer was refused",
        "`capped`",
        "16",
        "`mcp`",
    ] {
        assert!(failed.contains(part), "the row lacks {part}: {failed}");
    }
    let approval = row("approval");
    assert!(
        approval.contains("`delivery_failures`"),
        "the `approval` row lacks `delivery_failures`"
    );
}

// --- the client going away (criterion 1, the architect's ruling of 05:20) -------------------

/// `serve --http` for `setup`: the child, and its `host:port`.
async fn serve_http(setup: &Setup) -> (tokio::process::Child, String) {
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--http", "127.0.0.1:0"])
        .current_dir(setup.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", setup.path())
        .env("TMPDIR", setup.path())
        .envs(Setup::env())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("serve --http");
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let line = tokio::time::timeout(Duration::from_secs(60), lines.next_line())
        .await
        .expect("the listening line in time")
        .expect("read")
        .expect("a listening line");
    let authority = line
        .strip_prefix("listening http://")
        .and_then(|rest| rest.split('/').next())
        .expect("listening http://host:port")
        .to_owned();
    (child, authority)
}

/// A 2025-11-25 session that can elicit, on `authority`: it calls
/// `svc.refund` and reads callgate's elicitation on its event stream.
/// Gives the session's id, and the call's response, still open.
async fn elicited_over_http(authority: &str) -> (String, RawResponse) {
    let mut initialized = RawResponse::post(
        authority,
        None,
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"elicitation":{"form":{}}},"clientInfo":{"name":"raw","version":"1"}}}"#,
    )
    .await;
    assert_eq!(initialized.status, 200, "initialize");
    let session = initialized
        .header("mcp-session-id")
        .map(str::to_owned)
        .expect("a session");
    initialized.message().await.expect("initialize's answer");
    let notified = RawResponse::post(
        authority,
        Some(&session),
        br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    )
    .await;
    assert!(notified.status < 300, "initialized: {}", notified.status);
    let mut events = RawResponse::events(authority, Some(&session)).await;
    assert_eq!(events.status, 200, "the session's event stream");
    let call = RawResponse::post(
        authority,
        Some(&session),
        br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"call_tool","arguments":{"tool":"svc.refund","arguments":{"order":"o-1"}}}}"#,
    )
    .await;
    assert_eq!(call.status, 200, "tools/call");
    loop {
        let message = tokio::time::timeout(Duration::from_secs(30), events.message())
            .await
            .expect("an elicitation within 30 s")
            .expect("callgate asked the client");
        if message["method"] == "elicitation/create" {
            return (session, call);
        }
    }
}

/// SIGTERM to `child`, then a kill if it does not exit in 20 s.
async fn terminate(mut child: tokio::process::Child) {
    if let Some(pid) = child.id() {
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status();
    }
    if tokio::time::timeout(Duration::from_secs(20), child.wait())
        .await
        .is_err()
    {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

/// Each `approval` record of `dir`'s journal, and the `mcp` failure records
/// of its request, with the chain verified.
async fn approvals_and_failures(dir: &Path) -> Vec<(Value, Vec<Value>)> {
    let mut approvals = Vec::new();
    let mut failures: Vec<Value> = Vec::new();
    for entry in verified_entries(dir).await {
        if entry.kind == EntryKind::ApprovalDeliveryFailed && entry.data["channel"] == "mcp" {
            failures.push(entry.data);
        } else if entry.kind == EntryKind::Approval {
            approvals.push(entry.data);
        }
    }
    approvals
        .into_iter()
        .map(|approval| {
            let own = failures
                .iter()
                .filter(|f| f["approval_id"] == approval["approval_id"])
                .cloned()
                .collect();
            (approval, own)
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_an_http_session_that_ends_before_it_answers_is_one_went_away_each_time() {
    // The ruling of 05:20 on #350. 20 rounds: a 2025-11-25 session over
    // `serve --http` gets the elicitation, then ends with DELETE while its
    // call waits. Each request records `the client went away` exactly once
    // (never 0, never 2: the session ending and the call ending are one
    // event), stays pending, and expires with `delivery_failures:
    // {"mcp": 1}`. No refund is made, and `serve` serves on. rmcp ends a
    // closed session's calls after a 5 s drain, so the requests last 10 s.
    const ROUNDS: usize = 20;
    let setup = with_svc_secret(Setup::new("channels = [\"mcp\"]\ntimeout = \"10s\"", ""));
    let (mut child, authority) = serve_http(&setup).await;
    for _ in 0..ROUNDS {
        let (session, mut call) = elicited_over_http(&authority).await;
        let ended = RawResponse::request(&authority, "DELETE", Some(&session), None).await;
        assert!(ended.status < 300, "DELETE: {}", ended.status);
        let answered = tokio::time::timeout(Duration::from_secs(10), call.message()).await;
        assert!(
            matches!(answered, Ok(None)),
            "the call was answered in an ended session: {answered:?}"
        );
    }
    // Past the last request's expiry, with time for its `approval` record.
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline && approvals_and_failures(setup.path()).await.len() < ROUNDS {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(
        child.try_wait().expect("wait").is_none(),
        "`serve` ended with a session"
    );
    terminate(child).await;
    assert_eq!(setup.received("refund"), 0, "a refund was made");
    let closed = approvals_and_failures(setup.path()).await;
    assert_eq!(closed.len(), ROUNDS, "{closed:#?}");
    for (approval, failures) in &closed {
        assert_eq!(failures.len(), 1, "{approval}: {failures:?}");
        assert_eq!(failures[0]["error"], "the client went away", "{failures:?}");
        assert_eq!(approval["response"], "expired", "{approval}");
        assert_eq!(
            approval["delivery_failures"],
            json!({"mcp": 1}),
            "{approval}"
        );
    }
}

/// A 2025-era client whose person never answers, and which says when an
/// elicitation reaches it, so a test acts while the dialog is up (finding 2
/// of the tester's read of `f2ea83e6` on #359).
#[derive(Clone)]
struct Watching(Arc<tokio::sync::Notify>);

impl ClientHandler for Watching {
    fn get_info(&self) -> ClientConfig {
        ClientConfig::new(can_elicit(), Implementation::new("watching", "0"))
    }

    async fn create_elicitation(
        &self,
        _request: ElicitRequestParams,
        _context: RequestContext<RoleClient>,
    ) -> Result<ElicitResult, ErrorData> {
        self.0.notify_one();
        tokio::time::sleep(Duration::from_secs(120)).await;
        Err(ErrorData::internal_error("nobody answered", None))
    }
}

/// Waits up to 30 s for `asked`'s client to get its elicitation.
async fn dialog_up(asked: &tokio::sync::Notify) {
    tokio::time::timeout(Duration::from_secs(30), asked.notified())
        .await
        .expect("the client got the elicitation within 30 s");
}

/// `svc.refund` through `call_tool`, sent so that it can be cancelled.
async fn cancellable_refund(
    peer: &rmcp::Peer<RoleClient>,
) -> rmcp::service::RequestHandle<RoleClient> {
    peer.send_cancellable_request(
        rmcp::model::ClientRequest::CallToolRequest(rmcp::model::Request::new(refund())),
        rmcp::service::PeerRequestOptions::no_options(),
    )
    .await
    .expect("sent")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_client_that_cancels_its_call_is_the_client_going_away() {
    // The ruling of 05:20: a 2025 client that cancels its call
    // (`notifications/cancelled`) while the dialog is up has gone away for
    // that request: one `the client went away`, and the request expires
    // with `delivery_failures: {"mcp": 1}`.
    let setup = with_svc_secret(Setup::new("channels = [\"mcp\"]\ntimeout = \"4s\"", ""));
    let asked = Arc::new(tokio::sync::Notify::new());
    let (child, client) = setup
        .serve_with(Watching(asked.clone()), Revision::V2025_11_25)
        .await;
    let handle = cancellable_refund(client.peer()).await;
    // The call is cancelled while the dialog is up.
    dialog_up(&asked).await;
    handle
        .cancel(Some("the client gave up".to_owned()))
        .await
        .expect("cancelled");
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline && approvals_and_failures(setup.path()).await.is_empty() {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    stop(child, client).await;
    assert_eq!(setup.received("refund"), 0, "the refund was made");
    let closed = approvals_and_failures(setup.path()).await;
    assert_eq!(closed.len(), 1, "{closed:#?}");
    let (approval, failures) = &closed[0];
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_eq!(failures[0]["error"], "the client went away", "{failures:?}");
    assert_eq!(approval["response"], "expired", "{approval}");
    assert_eq!(
        approval["delivery_failures"],
        json!({"mcp": 1}),
        "{approval}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_the_callback_approving_while_the_dialog_is_up_is_no_failure() {
    // The ruling of 05:20, criterion 1 unchanged: the callback approves
    // while the client's dialog is open, and the call's wait ends with the
    // decision. No failure record; no `delivery_failures`.
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = with_svc_secret(callback_setup(
        &receiver,
        &listen,
        "[\"mcp\", \"callback\"]",
        "60s",
    ));
    let asked = Arc::new(tokio::sync::Notify::new());
    let (child, client) = setup
        .serve_with(Watching(asked.clone()), Revision::V2025_11_25)
        .await;
    let peer = client.peer().clone();
    let call = tokio::spawn(async move { peer.call_tool(refund()).await });
    let request: Value =
        serde_json::from_slice(&receiver.delivery(1).await.body).expect("a JSON request");
    let id = request["id"].as_str().expect("id").to_owned();
    // The callback answers while the dialog is up.
    dialog_up(&asked).await;
    let (status, body) = answer(&listen, &id, &json!({"id": id, "answer": "approve"})).await;
    assert_eq!(status, 204, "{body}");
    let result = tokio::time::timeout(Duration::from_secs(30), call)
        .await
        .expect("the call ended")
        .expect("task")
        .expect("a result");
    assert_eq!(texts(&result), "refunded", "{result:?}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    stop(child, client).await;
    let (failures, approval) = failures_then_approval(setup.path()).await;
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(approval["response"], "approved", "{approval}");
    assert!(approval.get("delivery_failures").is_none(), "{approval}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_request_that_expires_while_its_call_waits_is_no_failure() {
    // The ruling of 05:20: the request expires while the 2025 client's
    // call is still open and its dialog up. The wait ends on its own, so
    // nothing went away: no failure record, no `delivery_failures`.
    let setup = with_svc_secret(Setup::new("channels = [\"mcp\"]\ntimeout = \"2s\"", ""));
    let (child, client) = setup.serve_with(Silent, Revision::V2025_11_25).await;
    let result = tokio::time::timeout(Duration::from_secs(30), client.peer().call_tool(refund()))
        .await
        .expect("the call ended")
        .expect("a result");
    assert!(texts(&result).starts_with("approval_expired"), "{result:?}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    stop(child, client).await;
    let (failures, approval) = failures_then_approval(setup.path()).await;
    assert!(failures.is_empty(), "{failures:?}");
    assert_eq!(approval["response"], "expired", "{approval}");
    assert!(approval.get("delivery_failures").is_none(), "{approval}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_call_that_serve_stops_records_nothing_across_a_restart() {
    // The ruling of 05:20, addition 3: `serve --http` gets SIGTERM while a
    // 2025 call waits on its dialog. Its shutdown cancels the call and ends
    // the session, which is callgate going away, not the client: after a
    // restart the journal has no failure record for the request, and the
    // store has no count for it.
    let setup = with_svc_secret(Setup::new("channels = [\"mcp\"]\ntimeout = \"60s\"", ""));
    let (child, authority) = serve_http(&setup).await;
    let (_session, _call) = elicited_over_http(&authority).await;
    let id = setup.one_pending().await["id"]
        .as_str()
        .expect("id")
        .to_owned();
    terminate(child).await;
    let (child, _authority) = serve_http(&setup).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    terminate(child).await;
    let failures: Vec<Value> = verified_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.kind == EntryKind::ApprovalDeliveryFailed)
        .map(|e| e.data)
        .collect();
    assert!(failures.is_empty(), "{failures:?}");
    let pool = sqlx::SqlitePool::connect(&format!(
        "sqlite:{}",
        setup.path().join("journal.db").display()
    ))
    .await
    .expect("the store");
    let counted: Vec<(String, i64)> =
        sqlx::query_as("SELECT channel, count FROM approval_failures WHERE approval_id = ?1")
            .bind(&id)
            .fetch_all(&pool)
            .await
            .expect("read");
    pool.close().await;
    assert!(counted.is_empty(), "{id}: {counted:?}");
}
