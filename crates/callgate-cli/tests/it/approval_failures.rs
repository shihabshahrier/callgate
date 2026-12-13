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
