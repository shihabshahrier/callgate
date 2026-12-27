//! APP-005 (#588): a request row that no read takes back is never stored,
//! and one that is in the store all the same (whoever can write the file can
//! damage a row) hides no other request, and ends as any request does.
//!
//! The rulings the tests follow are the issue's criteria and the
//! architect's amendments (8113453249):
//! - every arguments value a request holds nests at most [`BOUND`] deep, the
//!   arguments object counted, on each path, a plan's allowed sites too; one
//!   deeper is `invalid_arguments`, before anything is stored, asked or sent;
//! - `approvals list` gives every request it can read and names each other
//!   row in one word (`undecodable`, `wrong_type`), and exits 1;
//! - a row's id is as untrusted as its text: one that is no approval id is
//!   shown as its rowid;
//! - an answer to such a row is `approval_unreadable` while it is pending,
//!   and the one who waits for it is told what any waiter is told;
//! - a row's state and expiry are its columns, never its text (the
//!   correction 8113522769).
//!
//! In `approvals list --json` a row that cannot be read is an element with
//! `id` (or `null` and `rowid`) and `unreadable`.

use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use callgate_testkit::model::Answer;
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::model::CallToolRequestParams;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};

use crate::approval_flows::{
    Setup, answer, call_in_background, call_in_background_with, callback_setup, free_port, id_of,
    receiver, script_in_background, stop, text,
};
use crate::approval_mcp as mcp;
use crate::support::Run;

const LIMIT: Duration = Duration::from_secs(60);

/// The most levels the arguments of a call that asks nest, the arguments
/// object counted: serde_json reads 127, and the row adds 4 around them.
const BOUND: usize = 123;

/// The most levels serde_json reads.
const SERDE_JSON_READS: usize = 127;

/// How deep JSON `text` nests, its strings passed over.
fn depth(text: &str) -> usize {
    let (mut open, mut most, mut in_string, mut escaped) = (0_usize, 0, false, false);
    for byte in text.bytes() {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if in_string => escaped = true,
            b'"' => in_string = !in_string,
            b'[' | b'{' if !in_string => {
                open += 1;
                most = most.max(open);
            }
            b']' | b'}' if !in_string => open -= 1,
            _ => {}
        }
    }
    most
}

/// Request `id`'s row text, as the store holds it, and its expiry.
async fn stored_row(setup: &Setup, id: &str) -> (String, i64) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(setup.path().join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store");
    let row = "SELECT data, expires_at_ms FROM approvals WHERE approval_id = ?1";
    let row = sqlx::query_as(row).bind(id).fetch_one(&pool).await;
    pool.close().await;
    row.expect("the row")
}

/// How many requests the store holds, whatever their state.
async fn request_rows(setup: &Setup) -> i64 {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(setup.path().join("journal.db"))
        .read_only(true);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("open the store");
    let rows = sqlx::query_scalar("SELECT count(*) FROM approvals");
    let rows = rows.fetch_one(&pool).await.expect("the requests");
    pool.close().await;
    rows
}

/// `levels` lists, one in the other.
fn lists(levels: usize) -> String {
    format!("{}{}", "[".repeat(levels), "]".repeat(levels))
}

fn nested(levels: usize) -> Value {
    serde_json::from_str(&lists(levels)).expect("nested lists")
}

fn terminal(timeout: &str) -> Setup {
    terminal_with(timeout, "")
}

fn terminal_with(timeout: &str, more: &str) -> Setup {
    let approvals = format!("channels = [\"terminal\"]\ntimeout = \"{timeout}\"");
    Setup::new(&approvals, more)
}

/// A second server for the scripts, `books`: `refund` asks and `ping` is
/// allowed, as `svc`'s, and both take any argument, so the type check of a
/// script lets a deep one through to its plan. And its part of the config.
fn books() -> (StdioMock, String) {
    let tool = |name: &str| {
        json!({"name": name, "description": format!("The {name} tool."),
               "inputSchema": {"type": "object"}})
    };
    let scenario = json!({
        "name": "books",
        "tools": [tool("refund"), tool("ping")],
        "responses": {"refund": {"text": "refunded"}, "ping": {"text": "pong"}}
    });
    let scenario = Scenario::from_json(&scenario.to_string()).expect("a valid scenario");
    let mock = StdioMock::new(&scenario);
    let config = format!(
        "[server.books]\ncommand = {:?}\nargs = {:?}\n\n\
         [[rule]]\nid = \"books-ping\"\ntools = [\"books.ping\"]\nverdict = \"allow\"\n\n\
         [[rule]]\nid = \"books-refund\"\ntools = [\"books.refund\"]\nverdict = \"ask\"\n",
        mock.program().display().to_string(),
        mock.args()
    );
    (mock, config)
}

/// The calls `books` got.
fn sent_to(books: &StdioMock) -> usize {
    let requests = books.requests();
    requests.iter().filter(|r| r.method == "tools/call").count()
}

/// How a call that asks reaches the gate.
#[derive(Debug, Clone, Copy)]
enum Path {
    Direct,
    Passthrough,
    /// A script whose one site, the refund, asks.
    Plan,
    /// A script whose refund asks, and whose deep literal is at a site that
    /// is allowed: the plan's request holds that one too.
    AllowedSite,
}

impl Path {
    fn setup(self) -> (Setup, StdioMock) {
        let (books, config) = books();
        let setup = terminal_with("60s", &config);
        if matches!(self, Path::Passthrough) {
            let config = setup.path().join("callgate.toml");
            let text = std::fs::read_to_string(&config).expect("the config");
            let mode = "mode = \"code\"";
            assert_eq!(text.matches(mode).count(), 1, "{text}");
            let text = text.replace(mode, "mode = \"passthrough\"");
            std::fs::write(&config, text).expect("write the config");
        }
        (setup, books)
    }

    /// A refund whose arguments nest `depth` deep, their object counted.
    fn refund(self, client: &Client, depth: usize) -> tokio::task::JoinHandle<Answer> {
        match self {
            Path::Direct => {
                call_in_background_with(client, "refund", json!({"note": nested(depth - 1)}))
            }
            Path::Passthrough => {
                let Value::Object(arguments) = json!({"note": nested(depth - 1)}) else {
                    unreachable!()
                };
                let call = CallToolRequestParams::new("svc__refund").with_arguments(arguments);
                let peer = client.peer().clone();
                tokio::spawn(async move {
                    match tokio::time::timeout(LIMIT, peer.call_tool(call)).await {
                        Err(late) => panic!("no answer in time: {late}"),
                        Ok(Ok(result)) => Answer::Result(result),
                        Ok(Err(rmcp::ServiceError::McpError(error))) => Answer::Rpc(error),
                        Ok(Err(error)) => Answer::Transport(error.to_string()),
                    }
                })
            }
            Path::Plan => {
                let code = format!("print(books.refund(note={}))\n", lists(depth - 1));
                script_in_background(client, &code)
            }
            Path::AllowedSite => {
                let code = format!(
                    "print(books.ping(note={}))\nprint(books.refund(order='o-1'))\n",
                    lists(depth - 1)
                );
                script_in_background(client, &code)
            }
        }
    }
}

/// The answer, within [`LIMIT`].
async fn answered(call: tokio::task::JoinHandle<Answer>) -> Answer {
    tokio::time::timeout(LIMIT, call)
        .await
        .expect("an answer in time")
        .expect("task")
}

/// Criteria 1, 2 and 7: past the bound the call is refused with the reason,
/// nobody is asked, nothing is sent, and the list still works.
#[rstest::rstest]
#[case::direct(Path::Direct, BOUND + 1)]
#[case::passthrough(Path::Passthrough, BOUND + 1)]
#[case::plan(Path::Plan, BOUND + 1)]
#[case::plan_far_past(Path::Plan, 191)]
#[case::plan_allowed_site(Path::AllowedSite, BOUND + 1)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_arguments_too_deep_to_ask_about_are_refused(
    #[case] path: Path,
    #[case] depth: usize,
) {
    let (setup, books) = path.setup();
    let (child, client) = setup.serve().await;
    let answer = answered(path.refund(&client, depth)).await;
    let said = text(&answer);
    assert_eq!(
        answer.error_code().as_deref(),
        Some("invalid_arguments"),
        "{path:?}: {said}"
    );
    for number in [depth, BOUND] {
        assert!(said.contains(&number.to_string()), "no {number}: {said}");
    }
    let sent = setup.received("refund") + sent_to(&books);
    assert_eq!(sent, 0, "{path:?}: it was sent");
    let pending = setup.pending();
    assert!(
        pending.is_empty(),
        "{path:?}: somebody is asked: {pending:?}"
    );
    stop(child, client).await;
}

/// The ruling 8131433496, point 1: such a call was answered, so it has a
/// result as any call that failed: `failed`, with the code its caller got.
/// Nobody was asked, so no request is recorded, and nothing was sent. A
/// script's call cannot nest so deep, so the two ways in are these.
#[rstest::rstest]
#[case::direct(Path::Direct)]
#[case::passthrough(Path::Passthrough)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_call_nobody_can_be_asked_about_has_its_result(#[case] path: Path) {
    let (setup, _books) = path.setup();
    let (child, client) = setup.serve().await;
    let answer = answered(path.refund(&client, BOUND + 1)).await;
    let code = answer.error_code().expect("a code");
    stop(child, client).await;
    let entries = crate::support::journal_entries(setup.path()).await;
    let run_id = &entries
        .iter()
        .find(|entry| entry.kind.as_str() == "call")
        .expect("the call")
        .run_id;
    let of = |kind: &str| -> Vec<&Value> {
        let run = entries.iter().filter(|entry| entry.run_id == *run_id);
        run.filter(|entry| entry.kind.as_str() == kind)
            .map(|entry| &entry.data)
            .collect()
    };
    let decisions = of("decision");
    assert_eq!(decisions.len(), 1, "{path:?}: {decisions:?}");
    assert_eq!(decisions[0]["verdict"], "ask", "{path:?}");
    let results = of("result");
    assert_eq!(results.len(), 1, "{path:?}: {entries:#?}");
    assert_eq!(results[0]["status"], "failed", "{path:?}: {}", results[0]);
    assert_eq!(results[0]["error_code"], json!(code), "{path:?}");
    assert_eq!(results[0]["sequence"], decisions[0]["sequence"]);
    assert!(results[0].get("reason").is_none(), "{}", results[0]);
    assert!(of("approval").is_empty(), "{path:?}: a request's record");
    let ends = of("run_finished");
    assert_eq!(ends.len(), 1, "{path:?}: {ends:?}");
    assert_eq!(ends[0]["status"], "rejected", "{path:?}: {}", ends[0]);

    let shown = setup.callgate(&["runs", "show", run_id]);
    assert_eq!(shown.code, Some(0), "{}", shown.stderr);
    let line = shown.stdout.lines().find(|line| line.contains("result "));
    assert!(
        line.is_some_and(|line| line.contains("failed (invalid_arguments)")),
        "{path:?}: {}",
        shown.stdout
    );
}

/// Criterion 2, at the bound: the request is made, listed, and what is
/// approved is what is sent.
#[rstest::rstest]
#[case::direct(Path::Direct)]
#[case::passthrough(Path::Passthrough)]
#[case::plan(Path::Plan)]
#[case::plan_allowed_site(Path::AllowedSite)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_arguments_at_the_bound_are_asked_about(#[case] path: Path) {
    let (setup, books) = path.setup();
    let (child, client) = setup.serve().await;
    let call = path.refund(&client, BOUND);
    let id = id_of(&setup.one_pending().await);
    // Where [`BOUND`] comes from: the row callgate stored nests as deep as
    // serde_json reads, and no deeper.
    let (row, _) = stored_row(&setup, &id).await;
    assert_eq!(depth(&row), SERDE_JSON_READS, "{path:?}: the row's levels");
    if matches!(path, Path::Plan | Path::AllowedSite) {
        // The plan's one site is a literal; a value this deep is past what a
        // script's own call may hold, so only the request is this test's.
        let denied = setup.callgate(&["approvals", "deny", &id]);
        assert_eq!(denied.code, Some(0), "{}", denied.stderr);
        let answer = answered(call).await;
        assert_eq!(answer.error_code().as_deref(), Some("approval_denied"));
        assert_eq!(sent_to(&books), 0, "{path:?}: a denied plan ran");
    } else {
        let approved = setup.callgate(&["approvals", "approve", &id]);
        assert_eq!(approved.code, Some(0), "{}", approved.stderr);
        let answer = answered(call).await;
        assert_eq!(text(&answer), "refunded", "{path:?}");
        assert_eq!(setup.received("refund"), 1, "{path:?}");
    }
    stop(child, client).await;
}

/// The last line of criterion 1, with the reviewer's second way in: a plan
/// literal with serde_json's own key for numbers. No row is stored that
/// does not read back. The plan refuses the literal itself since part 2, at
/// its line, and names the key (the ruling 8128717952).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_plan_whose_request_would_not_read_back_asks_nobody() {
    let (books, config) = books();
    let setup = terminal_with("60s", &config);
    let (child, client) = setup.serve().await;
    let code = "print(books.refund(note={'a': 1, '$serde_json::private::Number': 'x'}))\n";
    let answer = answered(script_in_background(&client, code)).await;
    assert_eq!(
        answer.error_code().as_deref(),
        Some("invalid_arguments"),
        "{}",
        text(&answer)
    );
    let said = text(&answer);
    for part in ["line 1", "`$serde_json::private::Number`"] {
        assert!(said.contains(part), "no {part}: {said}");
    }
    assert_eq!(sent_to(&books), 0);
    assert_eq!(request_rows(&setup).await, 0, "a request was stored");
    stop(child, client).await;
}

/// The reviewer's arguments (8113489163, point 4): the key is not first, so
/// the request reads back, but the grant the approver is offered would hold
/// it first, and the row their yes writes would not. So would a request whose
/// whole offer reads back, but not the part of it an approver may keep.
/// Since part 2 the client's message is refused for the key, before there is
/// a call: nobody is asked, and nothing is stored or sent.
#[rstest::rstest]
#[case::the_whole_offer(json!({"!": [1], "$serde_json::private::Number": "x"}))]
#[case::a_part_of_the_offer(json!({"!": 1, "$serde_json::private::Number": "x"}))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_request_whose_yes_could_not_be_stored_is_refused_when_asked(
    #[case] arguments: Value,
) {
    let setup = terminal("60s");
    let (child, client) = setup.serve().await;
    let answer = answered(call_in_background_with(&client, "refund", arguments)).await;
    let Answer::Rpc(error) = &answer else {
        panic!("it was read: {answer:?}");
    };
    assert_eq!(error.code.0, -32600, "{error:?}");
    assert!(
        error.message.contains("$serde_json::private::Number"),
        "{error:?}"
    );
    assert_eq!(setup.received("refund"), 0);
    assert_eq!(request_rows(&setup).await, 0, "a request was stored");
    stop(child, client).await;
    let entries = crate::support::journal_entries(setup.path()).await;
    let calls = entries.iter().filter(|entry| entry.kind.as_str() == "call");
    assert_eq!(calls.count(), 0, "a call is recorded: {entries:#?}");
}

// --- a damaged row -----------------------------------------------------------------------------

async fn on_store(setup: &Setup, sql: &str, id: &str) {
    let options =
        sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db"));
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options.busy_timeout(Duration::from_secs(10)))
        .await
        .expect("open the store");
    let done = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
        .bind(id)
        .execute(&pool)
        .await;
    assert_eq!(done.expect("damage").rows_affected(), 1, "{sql}");
    pool.close().await;
}

/// Two refunds that wait, and a third whose row is damaged with `sql`, made
/// between them: the good ids and the damaged one's.
async fn one_bad_of_three(
    setup: &Setup,
    client: &Client,
    sql: &str,
) -> (Vec<String>, String, Vec<tokio::task::JoinHandle<Answer>>) {
    let mut ids: Vec<String> = Vec::new();
    let mut calls = Vec::new();
    for order in ["o-1", "o-2", "o-3"] {
        calls.push(call_in_background_with(
            client,
            "refund",
            json!({"order": order}),
        ));
        let deadline = std::time::Instant::now() + LIMIT;
        while ids.len() < calls.len() {
            assert!(std::time::Instant::now() < deadline, "no request {order}");
            tokio::time::sleep(Duration::from_millis(50)).await;
            for row in setup.pending() {
                let id = id_of(&row);
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
        }
    }
    let bad = ids.remove(1);
    on_store(setup, sql, &bad).await;
    (ids, bad, calls)
}

/// `run` printed nothing of what the damage put into the row.
fn says_nothing_of_it(run: &Run) {
    for said in [&run.stdout, &run.stderr] {
        assert!(!said.contains("FORGED"), "it shows the row: {said}");
        assert!(!said.contains('\u{1b}'), "a raw control byte: {said:?}");
    }
}

/// Criterion 4: every lister gives the two good requests, names the bad row
/// by its id and one word, and `approvals list` exits 1. `runs list` reads
/// every request's row for its run's state, so it is one of them.
#[rstest::rstest]
#[case::not_json(
    "UPDATE approvals SET data = '{FORGED' WHERE approval_id = ?1",
    "undecodable"
)]
#[case::too_deep(
    "UPDATE approvals SET data = json_set(data, '$.items[0].detail.FORGED', \
     json(replace(hex(zeroblob(200)), '00', '[') || replace(hex(zeroblob(200)), '00', ']'))) \
     WHERE approval_id = ?1",
    "undecodable"
)]
#[case::a_field_missing(
    "UPDATE approvals SET data = json_remove(data, '$.run_id') WHERE approval_id = ?1",
    "undecodable"
)]
#[case::a_blob(
    "UPDATE approvals SET data = X'01' WHERE approval_id = ?1",
    "wrong_type"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_damaged_request_hides_no_other(#[case] damage: &str, #[case] word: &str) {
    let setup = terminal("60s");
    let (child, client) = setup.serve().await;
    let (good, bad, calls) = one_bad_of_three(&setup, &client, damage).await;

    let listed = setup.callgate(&["approvals", "list", "--json"]);
    assert_eq!(listed.code, Some(1), "{}\n{}", listed.stdout, listed.stderr);
    says_nothing_of_it(&listed);
    let rows: Vec<Value> = serde_json::from_str(&listed.stdout).expect("a JSON array");
    let (unread, read): (Vec<_>, Vec<_>) = rows
        .into_iter()
        .partition(|row| row.get("unreadable").is_some());
    assert_eq!(read.iter().map(id_of).collect::<Vec<_>>(), good);
    assert_eq!(unread, [json!({"id": bad, "unreadable": word})]);

    let shown = setup.callgate(&["approvals", "list"]);
    assert_eq!(shown.code, Some(1), "{}\n{}", shown.stdout, shown.stderr);
    says_nothing_of_it(&shown);
    for id in &good {
        assert!(shown.stdout.contains(id.as_str()), "{}", shown.stdout);
    }
    let line = shown.stdout.lines().find(|line| line.contains(&bad));
    assert!(
        line.is_some_and(|line| line.contains(word)),
        "{}",
        shown.stdout
    );
    assert!(
        shown.stderr.contains("approval_unreadable"),
        "{}",
        shown.stderr
    );

    let runs = setup.callgate(&["runs", "list", "--json"]);
    assert_eq!(runs.code, Some(0), "runs list: {}", runs.stderr);
    says_nothing_of_it(&runs);
    // `runs show` of any run joins every request too.
    let rows: Value = serde_json::from_str(&runs.stdout).expect("runs list --json");
    let run = rows["runs"][0]["id"].as_str().expect("a run").to_owned();
    let shown = setup.callgate(&["runs", "show", &run, "--json"]);
    assert_eq!(shown.code, Some(0), "runs show: {}", shown.stderr);
    says_nothing_of_it(&shown);

    // The good ones are answered as ever, and the bad one has its own code.
    let refused = setup.callgate(&["approvals", "approve", &bad]);
    assert_eq!(refused.code, Some(1), "{}", refused.stderr);
    assert!(
        refused.stderr.contains("approval_unreadable"),
        "{}",
        refused.stderr
    );
    says_nothing_of_it(&refused);
    for id in &good {
        let approved = setup.callgate(&["approvals", "approve", id]);
        assert_eq!(approved.code, Some(0), "{}", approved.stderr);
    }
    let mut calls = calls.into_iter();
    for n in [0, 2] {
        let call = calls.nth(usize::from(n == 2)).expect("a call");
        assert_eq!(text(&answered(call).await), "refunded", "call {n}");
    }
    assert_eq!(setup.received("refund"), 2, "the damaged one was sent");
    stop(child, client).await;
}

/// Criterion 4 for the terminal channel (8115141192): `approvals watch`
/// beside a damaged row prints the good requests, one made after the damage
/// too, and nothing of the row's text on either stream. One line on stderr
/// names the row (8115703459), once and not at every poll: the request made
/// after the damage comes by a later poll than the row's.
#[rstest::rstest]
#[case::not_json(
    "UPDATE approvals SET data = '{FORGED' WHERE approval_id = ?1",
    "undecodable"
)]
#[case::a_blob(
    "UPDATE approvals SET data = CAST('{FORGED' AS BLOB) WHERE approval_id = ?1",
    "wrong_type"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_watch_prints_the_requests_beside_a_damaged_one(
    #[case] damage: &str,
    #[case] word: &str,
) {
    let setup = terminal("60s");
    let (child, client) = setup.serve().await;
    let (good, bad, _calls) = one_bad_of_three(&setup, &client, damage).await;
    let mut watch = setup
        .watch_command(&["--json"], Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start approvals watch");
    let mut printed = BufReader::new(watch.stdout.take().expect("stdout")).lines();
    let mut next = async || {
        let line = tokio::time::timeout(LIMIT, printed.next_line()).await;
        let line = line.expect("a request in time").expect("read");
        line.expect("watch ended beside a damaged row")
    };
    let mut lines = vec![next().await, next().await];
    let _later = call_in_background_with(&client, "refund", json!({"order": "o-4"}));
    lines.push(next().await);
    drop(watch.stdin.take());
    let done = tokio::time::timeout(LIMIT, watch.wait_with_output()).await;
    let done = done.expect("watch ends with its stdin").expect("wait");
    assert!(done.status.success(), "{:?}", done.status);
    while let Ok(Some(line)) = printed.next_line().await {
        lines.push(line);
    }

    let ids: Vec<String> = lines
        .iter()
        .map(|line| id_of(&serde_json::from_str(line).expect("a JSON request")))
        .collect();
    assert_eq!(ids.len(), 3, "{ids:?}");
    assert_eq!(ids[..2], good[..], "{ids:?}");
    assert!(!ids.contains(&bad), "{ids:?}");
    let stderr = String::from_utf8_lossy(&done.stderr);
    for said in [lines.join("\n").as_str(), &stderr] {
        assert!(!said.contains("FORGED"), "it shows the row: {said}");
    }
    let named: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("approval_unreadable"))
        .collect();
    assert_eq!(named.len(), 1, "one line for the row: {stderr}");
    assert!(
        named[0].contains(word) && named[0].contains(&bad),
        "{stderr}"
    );
    assert_eq!(stderr.matches(&bad).count(), 1, "its id once: {stderr}");
    stop(child, client).await;
}

/// Amendment 3: the id of a row that cannot be read is untrusted too. One
/// that is no approval id is never printed: the row is named by its rowid.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_damaged_requests_own_id_is_not_printed() {
    let setup = terminal("60s");
    let (child, client) = setup.serve().await;
    let damage = "UPDATE approvals SET data = '{FORGED', \
                  approval_id = 'apr_' || char(27) || '[2JFORGED' WHERE approval_id = ?1";
    let (good, _, _calls) = one_bad_of_three(&setup, &client, damage).await;
    let listed = setup.callgate(&["approvals", "list", "--json"]);
    assert_eq!(listed.code, Some(1), "{}\n{}", listed.stdout, listed.stderr);
    says_nothing_of_it(&listed);
    let rows: Vec<Value> = serde_json::from_str(&listed.stdout).expect("a JSON array");
    let unread: Vec<_> = rows
        .iter()
        .filter(|row| row.get("unreadable").is_some())
        .collect();
    assert_eq!(unread.len(), 1, "{rows:?}");
    assert_eq!(unread[0]["id"], Value::Null, "{rows:?}");
    let rowid = unread[0]["rowid"].as_i64().expect("its rowid");
    assert_eq!(rows.len(), good.len() + 1, "{rows:?}");
    let shown = setup.callgate(&["approvals", "list"]);
    assert_eq!(shown.code, Some(1), "{}\n{}", shown.stdout, shown.stderr);
    says_nothing_of_it(&shown);
    // The text view names the row too, by the word and the rowid.
    let line = shown.stdout.lines().find(|l| l.contains("undecodable"));
    let named = format!("rowid {rowid}");
    assert!(
        line.is_some_and(|line| line.contains(&named)),
        "no {named}: {}",
        shown.stdout
    );
    stop(child, client).await;
}

/// Criterion 5 and amendment 4: a damaged row ends when its expiry passes,
/// by the columns. The call that waits is told `approval_expired`, as any
/// waiter is, and an answer after it gets what any late answer gets.
#[rstest::rstest]
#[case::not_json("UPDATE approvals SET data = '{FORGED' WHERE approval_id = ?1")]
#[case::a_blob("UPDATE approvals SET data = X'01' WHERE approval_id = ?1")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_damaged_request_expires_as_any_does(#[case] damage: &str) {
    let setup = terminal("10s");
    let (child, client) = setup.serve().await;
    let call = call_in_background(&client, "refund");
    let id = id_of(&setup.one_pending().await);
    let (_, expires_at_ms) = stored_row(&setup, &id).await;
    on_store(&setup, damage, &id).await;
    let early = setup.callgate(&["approvals", "approve", &id]);
    assert_eq!(early.code, Some(1), "{}", early.stderr);
    assert!(
        early.stderr.contains("approval_unreadable"),
        "{}",
        early.stderr
    );
    // It waits as for any request, until the row's expiry and no less.
    assert!(!call.is_finished(), "the call did not wait");
    let answer = answered(call).await;
    let answered_ms = SystemTime::now().duration_since(UNIX_EPOCH).expect("now");
    assert!(
        answered_ms.as_millis() >= u128::try_from(expires_at_ms).expect("a time"),
        "answered before its expiry, {expires_at_ms}: {answered_ms:?}"
    );
    assert_eq!(
        answer.error_code().as_deref(),
        Some("approval_expired"),
        "{}",
        text(&answer)
    );
    assert_eq!(setup.received("refund"), 0);
    let late = setup.callgate(&["approvals", "approve", &id]);
    assert_eq!(late.code, Some(1), "{}", late.stderr);
    assert!(late.stderr.contains("approval_decided"), "{}", late.stderr);
    says_nothing_of_it(&late);
    assert!(setup.pending().is_empty(), "it is still listed");
    stop(child, client).await;
}

/// The correction's point 1: a request's expiry is its column. One that is
/// no integer counts as due, though the text still gives a time ahead, and
/// the call that waits ends `approval_expired` at once rather than going
/// round on a row that is expired by its column and pending in its text.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_an_expiry_column_that_is_no_time_is_due() {
    let setup = terminal("60s");
    let (child, client) = setup.serve().await;
    let call = call_in_background(&client, "refund");
    let id = id_of(&setup.one_pending().await);
    let damage = "UPDATE approvals SET expires_at_ms = 'FORGED' WHERE approval_id = ?1";
    on_store(&setup, damage, &id).await;
    assert!(setup.pending().is_empty(), "it is due, and still listed");
    let late = setup.callgate(&["approvals", "approve", &id]);
    assert_eq!(late.code, Some(1), "{}\n{}", late.stdout, late.stderr);
    assert!(late.stderr.contains("approval_decided"), "{}", late.stderr);
    says_nothing_of_it(&late);
    // Far within the 60 s its text still gives it.
    let answer = tokio::time::timeout(Duration::from_secs(20), answered(call))
        .await
        .expect("it waits for the time in its text");
    assert_eq!(
        answer.error_code().as_deref(),
        Some("approval_expired"),
        "{}",
        text(&answer)
    );
    assert_eq!(setup.received("refund"), 0);
    let shown = setup.callgate(&["runs", "list", "--json"]);
    assert_eq!(shown.code, Some(0), "{}", shown.stderr);
    says_nothing_of_it(&shown);
    stop(child, client).await;
}

/// Criterion 4 for the callback: an answer to a damaged row that is pending
/// is refused 409 `approval_unreadable`, and once it expired, as any late
/// answer, 409 `approval_decided`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_the_callback_refuses_an_answer_to_a_damaged_request() {
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = callback_setup(&receiver, &listen, "[\"callback\"]", "10s");
    let (child, client) = setup.serve().await;
    let call = call_in_background(&client, "refund");
    let delivered = receiver.delivery(1).await;
    let request: Value = serde_json::from_slice(&delivered.body).expect("a JSON request");
    let id = id_of(&request);
    let damage = "UPDATE approvals SET data = '{FORGED' WHERE approval_id = ?1";
    on_store(&setup, damage, &id).await;
    let yes = json!({"id": id, "answer": "approve"});
    let (status, body) = answer(&listen, &id, &yes).await;
    let refused = (409, json!("approval_unreadable"));
    assert_eq!((status, body["code"].clone()), refused, "{body}");
    assert!(!body.to_string().contains("FORGED"), "{body}");
    let ended = answered(call).await;
    assert_eq!(ended.error_code().as_deref(), Some("approval_expired"));
    let (status, body) = answer(&listen, &id, &yes).await;
    let late = (409, json!("approval_decided"));
    assert_eq!((status, body["code"].clone()), late, "{body}");
    assert_eq!(setup.received("refund"), 0);
    stop(child, client).await;
}

/// Criterion 4 for the MCP channel: a retry that answers a damaged row that
/// is pending is refused `approval_unreadable`, and once it expired the
/// client gets its call's result, `approval_expired`, as for any request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_an_mcp_answer_to_a_damaged_request_is_refused() {
    let setup = Setup::new("channels = [\"mcp\"]\ntimeout = \"10s\"", "");
    let (child, client) = setup
        .serve_with(mcp::answering_client(), Revision::V2026_07_28)
        .await;
    let asked = mcp::input_required(mcp::once(&client, mcp::refund()).await);
    let (_, state) = mcp::the_request(&asked);
    let id = id_of(&setup.one_pending().await);
    let damage = "UPDATE approvals SET data = '{FORGED' WHERE approval_id = ?1";
    on_store(&setup, damage, &id).await;
    let (_, expires_at_ms) = stored_row(&setup, &id).await;
    let yes = || mcp::retry(mcp::refund(), &state, mcp::approve());
    let refused = mcp::complete(mcp::once(&client, yes()).await);
    let code = mcp::code(&refused);
    assert_eq!(code.as_deref(), Some("approval_unreadable"), "{refused:?}");
    assert!(!mcp::texts(&refused).contains("FORGED"), "{refused:?}");
    let past = u64::try_from(expires_at_ms).expect("a time") + 500;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("now");
    tokio::time::sleep(Duration::from_millis(past).saturating_sub(now)).await;
    let late = mcp::complete(mcp::once(&client, yes()).await);
    let code = mcp::code(&late);
    assert_eq!(code.as_deref(), Some("approval_expired"), "{late:?}");
    assert_eq!(setup.received("refund"), 0);
    stop(child, client).await;
}
