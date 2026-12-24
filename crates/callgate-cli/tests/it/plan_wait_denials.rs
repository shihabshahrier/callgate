//! APP-008 (#219, reopened) with #397: a script that waited for its plan
//! past the short wait is a stored run. Its plan's refusal counts one
//! denial in the conversation, and an approval of it resets the count, at
//! the point the answer is journaled once (rule 1 of the architect's
//! 7987645961 on #291):
//!
//! - `continue_plan` (a `resume_run`, the identical script or a
//!   `requestState` retry that goes on with the run) and `end_refused` (a
//!   refusal's end, by a continuation or the sweep) meet at the request's
//!   `approval` record. The claimer that writes it is the one that counts:
//!   a denial (the person's `deny`, or the request's expiry) adds one, of
//!   the plan's first site that asks; an approval resets.
//! - A claimer that finds the record already in the run's chain (its row
//!   claimed again, the earlier claimer stopped) counts nothing.
//! - A broken seal is no person's answer: it counts nothing.
//! - What stays: a claimer stopped between the record and the count loses
//!   that one count (data.md), and a later denial still counts.
//!
//! A claimer that stopped is built as the H tests of #419 build it: its
//! row edited in the store (taken, its lease past, its plan spent or not),
//! or `serve` killed where the test stage `approval_journaled` holds, once
//! the record is stored and before the run ends.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::Revision;
use callgate_testkit::stdio::{Scenario, StdioMock};
use rmcp::RoleClient;
use rmcp::model::{CallToolRequestParams, ClientConfig, MetaObject, RequestMetaObject};
use rmcp::service::RunningService;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

use crate::approval_flows::Setup as Keys;
use crate::approval_mcp::{
    approve, code, complete, input_required, once, retry, texts, the_request,
};

type Client = RunningService<RoleClient, ClientConfig>;

const LIMIT: Duration = Duration::from_secs(60);

/// The conversation every request names.
const CONVERSATION: &str = "c1";

/// A refund the plan preview (APP-001) asks about before any worker runs
/// it, and binds once the plan is approved: the script then runs to its
/// end with no other request.
const PLAN: &str = "print(svc.refund(n=1))\n";

/// `ping` allowed, `blocked` denied, `refund` asked about.
const POLICY: &str = r#"
[[rule]]
id      = "reads"
tools   = ["svc.ping"]
verdict = "allow"

[[rule]]
id      = "blocked"
tools   = ["svc.blocked"]
verdict = "deny"
reason  = "Blocked calls are never made."

[[rule]]
id      = "refunds"
tools   = ["svc.refund"]
verdict = "ask"
"#;

fn svc() -> Scenario {
    let tool = |name: &str| {
        json!({"name": name, "description": format!("The {name} tool."),
               "inputSchema": {"type": "object", "properties": {"n": {"type": "integer"}}}})
    };
    Scenario::from_json(
        &json!({"name": "svc", "tools": [tool("ping"), tool("blocked"), tool("refund")],
                "responses": {"ping": {"text": "pong"}, "blocked": {"text": "blocked ran"},
                              "refund": {"text": "refunded"}}})
        .to_string(),
    )
    .expect("a valid scenario")
}

struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
    /// The test clock's file, when `serve` and the terminal channel run on
    /// it (`CALLGATE_TEST_CLOCK`).
    clock: Option<String>,
}

impl Setup {
    /// `svc` in code mode, asking through the MCP channel with a 0 s short
    /// wait, so a plan's wait is stored at once, and through the terminal
    /// channel, for a person's `approvals approve` and `deny`. Requests
    /// last an hour: none expires in a test.
    fn new() -> Setup {
        Setup::with("1h", "0s", false)
    }

    /// As [`new`](Self::new), with requests that last `timeout`, a short
    /// wait of `short_wait`, and, with `clock`, `serve` and the terminal
    /// channel on the test clock, at its time 0 ([`set_clock`]).
    fn with(timeout: &str, short_wait: &str, clock: bool) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let scenario = svc();
        let mock = StdioMock::new(&scenario);
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n[approvals]\nchannels = [\"mcp\", \"terminal\"]\n\
             short_wait = {short_wait:?}\ntimeout = {timeout:?}\n\n\
             [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n{POLICY}",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = mock.program().display().to_string(),
            args = mock.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        let pinned = scenario.server().expect("svc").listed_tools();
        std::fs::write(
            dir.path().join(callgate_testkit::home::LOCK_FILE),
            callgate_testkit::home::lock_text(&[("svc".to_owned(), pinned)]),
        )
        .expect("write the lock");
        std::fs::create_dir(dir.path().join("hold")).expect("the hold's dir");
        let clock = clock.then(|| {
            let file = dir.path().join("clock");
            set_clock(&file, 0);
            file.display().to_string()
        });
        Setup {
            dir,
            svc: mock,
            clock,
        }
    }

    /// The keys `serve` and the terminal channel need, and the test clock
    /// when the setup runs on it.
    fn env(&self) -> Vec<(&str, &str)> {
        let mut env = Keys::env();
        if let Some(clock) = &self.clock {
            env.push(("CALLGATE_TEST_CLOCK", clock.as_str()));
        }
        env
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Where the stages hold.
    fn hold(&self) -> PathBuf {
        self.path().join("hold")
    }

    /// Waits up to 20 s for `serve` to hold at `stage`.
    async fn held(&self, stage: &str) {
        let held = self.hold().join(stage_file(stage, "held"));
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while !held.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "`serve` did not hold at `{stage}` in 20 s"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Lets `serve` go on from `stage`.
    fn release(&self, stage: &str) {
        std::fs::write(self.hold().join(stage_file(stage, "release")), b"").expect("release");
    }

    /// `callgate serve --stdio`, holding at `stage` when one is named, for
    /// a 2026-07-28 client that answers `input_required`.
    async fn serve(&self, stage: Option<&str>) -> (Child, Client) {
        self.serve_env(stage, &[]).await
    }

    /// [`serve`](Self::serve), with `extra` in its environment.
    async fn serve_env(&self, stage: Option<&str>, extra: &[(&str, &str)]) -> (Child, Client) {
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .args(["serve", "--stdio"])
            .current_dir(self.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.path())
            .env("XDG_CONFIG_HOME", self.path().join(".config"))
            .env("XDG_DATA_HOME", self.path().join(".local/share"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        if let Some(stage) = stage {
            command.env(
                "CALLGATE_TEST_STORE",
                format!("hold:{stage}:{}", self.hold().display()),
            );
        }
        for (key, value) in self.env().into_iter().chain(extra.iter().copied()) {
            command.env(key, value);
        }
        let mut child = command.spawn().expect("start callgate serve");
        let transport =
            IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
                child.stdout.take().expect("stdout"),
                child.stdin.take().expect("stdin"),
            ));
        let client = tokio::time::timeout(
            LIMIT,
            rmcp::serve_client_with_lifecycle(
                crate::approval_mcp::answering_client(),
                transport,
                Revision::V2026_07_28.lifecycle(),
            ),
        )
        .await
        .expect("handshake in time")
        .expect("handshake with callgate serve --stdio");
        (child, client)
    }

    /// `callgate <args>` on this setup: the terminal channel's commands.
    fn callgate(&self, args: &[&str]) -> crate::support::Run {
        crate::support::callgate_with_env(self.path(), self.path(), &self.env(), args)
    }

    /// A person's `approvals <verdict> <approval_id>` (`approve`, `deny`).
    fn answer(&self, verdict: &str, approval_id: &str) {
        let decided = self.callgate(&["approvals", verdict, approval_id]);
        assert_eq!(
            decided.code,
            Some(0),
            "approvals {verdict} {approval_id}: {}",
            decided.stderr
        );
    }

    /// The store, with `read_only`.
    async fn store(&self, read_only: bool) -> sqlx::SqlitePool {
        sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(self.path().join("journal.db"))
                    .read_only(read_only),
            )
            .await
            .expect("open the store")
    }

    /// The denials counted in [`CONVERSATION`] (APP-008).
    async fn denials(&self) -> i64 {
        self.denials_in(CONVERSATION).await
    }

    /// The denials counted in `conversation`, read by its key, so a count
    /// or a reset under another key is seen (the review of #444).
    async fn denials_in(&self, conversation: &str) -> i64 {
        let pool = self.store(true).await;
        let n: Option<i64> = sqlx::query_scalar("SELECT denials FROM conversations WHERE key = ?1")
            .bind(conversation)
            .fetch_optional(&pool)
            .await
            .unwrap_or_else(|e| panic!("the denials of {conversation}: {e}"));
        pool.close().await;
        n.unwrap_or(0)
    }

    /// Runs `statement` on the store with `binds`: how many rows it changed.
    async fn edit(&self, statement: &'static str, binds: &[&str]) -> u64 {
        let pool = self.store(false).await;
        let mut query = sqlx::query(statement);
        for bind in binds {
            query = query.bind((*bind).to_owned());
        }
        let changed = query.execute(&pool).await.expect(statement).rows_affected();
        pool.close().await;
        changed
    }

    /// Marks run `run_id`'s row as a claimer that stopped leaves it: taken,
    /// its lease long past; with `plan`, that plan request spent
    /// (`claim_plan`), as H of the review of #419 builds it.
    async fn stopped_claimer(&self, run_id: &str, plan: Option<&str>) {
        let taken = self
            .edit(
                "UPDATE suspended SET taken = 1, claimer = 'stopped', lease_until_ms = 1 \
                 WHERE run_id = ?1",
                &[run_id],
            )
            .await;
        assert_eq!(taken, 1, "no row for {run_id}");
        if let Some(request) = plan {
            let spent = self
                .edit(
                    "INSERT INTO approval_spends (approval_id, item) VALUES (?1, 0)",
                    &[request],
                )
                .await;
            assert_eq!(spent, 1, "the plan {request} was not spent");
        }
    }

    /// Run `run_id`'s claim, taken by a claimer that was killed: its lease
    /// past, so the next continuation claims it again.
    async fn lease_past(&self, run_id: &str) {
        let lease = self
            .edit(
                "UPDATE suspended SET lease_until_ms = 1 WHERE run_id = ?1 AND taken = 1",
                &[run_id],
            )
            .await;
        assert_eq!(lease, 1, "the stopped claimer's row is not taken");
    }

    /// `execute_code` of [`PLAN`]: its plan asked by `input_required`, and
    /// the run stored past the 0 s short wait, free for a continuation. The
    /// run, its plan request and the request's `requestState`.
    async fn stored_plan(&self, client: &Client) -> (String, String, String) {
        let asked = input_required(once(client, execute()).await);
        let (message, state) = the_request(&asked);
        assert!(message.contains("Plan approval needed"), "{message}");
        let pool = self.store(true).await;
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let (run_id, approval_id) = loop {
            let row: Option<(String, String)> =
                sqlx::query_as("SELECT run_id, approval_id FROM suspended")
                    .fetch_optional(&pool)
                    .await
                    .expect("read the stored runs");
            if let Some(row) = row {
                break row;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the plan's wait was not stored in 20 s"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        pool.close().await;
        crate::approval_mcp::wait_until_stored_and_free(
            &self.path().join("journal.db"),
            &run_id,
            &message,
        )
        .await;
        (run_id, approval_id, state)
    }

    /// Request `approval_id`'s `approval` and `approval_invalid` records in
    /// the journal, and run `run_id`'s `run_finished` records.
    async fn records(&self, run_id: &str, approval_id: &str) -> (usize, usize, usize) {
        use callgate_journal::EntryKind;
        let entries = crate::support::journal_entries(self.path()).await;
        let of = |kind: EntryKind| {
            entries
                .iter()
                .filter(|e| e.kind == kind && e.data["approval_id"] == json!(approval_id))
                .count()
        };
        let ends = entries
            .iter()
            .filter(|e| e.run_id == run_id && e.kind == EntryKind::RunFinished)
            .count();
        (
            of(EntryKind::Approval),
            of(EntryKind::ApprovalInvalid),
            ends,
        )
    }

    /// The `tools/call` requests the mock got for `tool`.
    fn received(&self, tool: &str) -> usize {
        self.svc
            .requests()
            .iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .count()
    }
}

/// The file of hold stage `stage` that says `what` (`held` or
/// `release`): `end_refused`'s are the bare names.
fn stage_file(stage: &str, what: &str) -> String {
    if stage == "end_refused" {
        what.to_owned()
    } else {
        format!("{stage}-{what}")
    }
}

/// Writes `seconds` past the test clock's time 0, 2031-05-06T07:08:09Z,
/// to `file`, as `denial_escalation.rs` does.
fn set_clock(file: &Path, seconds: u64) {
    let total = 7 * 3600 + 8 * 60 + 9 + seconds;
    let at = format!(
        "2031-05-06T{:02}:{:02}:{:02}Z",
        total / 3600,
        total % 3600 / 60,
        total % 60
    );
    std::fs::write(file, at).expect("write the clock");
}

/// `tool` with `arguments`, in [`CONVERSATION`].
fn params(tool: &str, arguments: Value) -> CallToolRequestParams {
    let mut params = CallToolRequestParams::new(tool.to_owned())
        .with_arguments(crate::approval_mcp::object(arguments));
    let mut meta = serde_json::Map::new();
    meta.insert("io.callgate/conversation".to_owned(), json!(CONVERSATION));
    params.meta = Some(RequestMetaObject(MetaObject::from(meta)));
    params
}

/// `execute_code` of [`PLAN`].
fn execute() -> CallToolRequestParams {
    params("execute_code", json!({"code": PLAN}))
}

/// The client's decline of the plan, by its retry.
fn decline() -> Value {
    json!({"action": "decline"})
}

/// The direct call of `svc.blocked`, which the policy denies: one denial.
async fn blocked(client: &Client) {
    let call = params("call_tool", json!({"tool": "svc.blocked", "arguments": {}}));
    let answer = complete(once(client, call).await);
    assert_eq!(
        code(&answer).as_deref(),
        Some("denied"),
        "{}",
        texts(&answer)
    );
}

/// `resume_run` of `run_id`.
async fn resume_run(client: &Client, run_id: &str) -> rmcp::model::CallToolResult {
    complete(once(client, params("resume_run", json!({"run_id": run_id}))).await)
}

/// The complete answer of a retry or a resume that ran [`PLAN`].
fn refunded(answer: &rmcp::model::CallToolResult, what: &str) {
    assert_eq!(code(answer), None, "{what}: {}", texts(answer));
    assert!(
        texts(answer).contains("refunded"),
        "{what}: {}",
        texts(answer)
    );
}

/// The refusal `what` was answered: `approval_denied`.
fn denied(answer: &rmcp::model::CallToolResult, what: &str) {
    assert_eq!(
        code(answer).as_deref(),
        Some("approval_denied"),
        "{what}: {}",
        texts(answer)
    );
}

/// Sends `params` to `client`'s `serve`, waits until it holds at `stage`,
/// then kills it: a claimer that stopped there.
async fn killed_at(
    setup: &Setup,
    stage: &str,
    mut child: Child,
    client: Client,
    sent: CallToolRequestParams,
) {
    let held = setup.hold().join(format!("{stage}-held"));
    let peer = client.peer().clone();
    let sending = tokio::spawn(async move { peer.call_tool_once(sent).await });
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !held.exists() {
        if sending.is_finished() {
            let answer = sending.await.expect("task").map(complete);
            let answer = answer.as_ref().map(texts);
            panic!("the request was answered before `serve` held at `{stage}`: {answer:?}");
        }
        assert!(
            std::time::Instant::now() < deadline,
            "`serve` did not hold at `{stage}` in 20 s"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    child.start_kill().expect("kill serve");
    let _ = child.wait().await;
    sending.abort();
    drop(client);
}

async fn stop(mut child: Child, client: Client) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
    }
}

// --- an approval resets ------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_stored_plan_approved_by_its_retry_resets_the_conversations_denials() {
    // One denial in c1, then a script whose plan waits past the short
    // wait. The client's approving retry claims the plan and journals its
    // approval (`continue_plan`): that resets c1's count to none, as the
    // live wait's approval does, and the script runs.
    let setup = Setup::new();
    let (child, client) = setup.serve(None).await;
    blocked(&client).await;
    let (_, _, state) = setup.stored_plan(&client).await;
    let before = setup.denials().await;
    let done = complete(once(&client, retry(execute(), &state, approve())).await);
    stop(child, client).await;
    assert_eq!(before, 1, "the blocked call's denial");
    refunded(&done, "the approving retry");
    assert_eq!(
        setup.denials().await,
        0,
        "the stored plan's approval did not reset the count"
    );
    assert_eq!(setup.received("refund"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_stored_plan_approved_and_claimed_again_resets_once_its_record_is_written() {
    // A person approves the stored plan. A claimer took the run and spent
    // the plan, and stopped before it journaled the approval. `resume_run`
    // claims the run again, finds no `approval` record in its chain and
    // writes it (`journal_decided_once`): it is the claimer that resets.
    let setup = Setup::new();
    let (child, client) = setup.serve(None).await;
    blocked(&client).await;
    let (run, request, _) = setup.stored_plan(&client).await;
    setup.answer("approve", &request);
    setup.stopped_claimer(&run, Some(&request)).await;
    let done = resume_run(&client, &run).await;
    stop(child, client).await;
    refunded(&done, "resume_run of the run claimed again");
    assert_eq!(
        setup.records(&run, &request).await.0,
        1,
        "the approval was not journaled once"
    );
    assert_eq!(
        setup.denials().await,
        0,
        "the claimer that journaled the approval did not reset the count"
    );
}

// --- a denial counts once ----------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_denied_plan_claimed_again_by_a_retry_counts_once() {
    // A claimer took the stored run and stopped before it claimed the
    // plan. The client declines the plan by its retry, which claims the
    // run again (`continue_plan`, `again`), claims the plan and writes its
    // `approval` record: it is the claimer that counts the one denial. Or
    // the sweep the decline woke takes the run first (`end_refused`), and
    // the retry waits for its end: then the sweep counts. Either way, one
    // record and one denial; the next test fixes the sweep's order.
    let setup = Setup::new();
    let (child, client) = setup.serve(None).await;
    let (run, request, state) = setup.stored_plan(&client).await;
    setup.stopped_claimer(&run, None).await;
    let ended = complete(once(&client, retry(execute(), &state, decline())).await);
    stop(child, client).await;
    denied(&ended, "the declining retry");
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the denial's record, and the run's end, not once"
    );
    assert_eq!(
        setup.denials().await,
        1,
        "the claimer that journaled the denial did not count it once"
    );
    assert_eq!(setup.received("refund"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_retry_waits_for_the_sweep_its_decline_woke_which_counts_once() {
    // A claimer took the stored run and stopped. The client declines the
    // plan by its retry, and the decline wakes this process's sweep. The
    // sweep is held before it marks its end (`end_begin`), and the retry
    // once it has read the run (`claim_reread`): it read the stopped
    // claimer's row, whose lease has passed. The sweep then marks its end,
    // takes the run under a new lease, and holds (`end_refused`). The retry
    // goes on: it waits for that end, as for any end of this process under
    // way (F3 of the review of the race fixes on #291), and does not answer
    // `run_resuming`. The sweep's end writes the denial's record and counts
    // it; the retry is answered `approval_denied`, and counts nothing.
    let setup = Setup::new();
    std::fs::create_dir_all(setup.hold()).expect("the hold dir");
    let (child, client) = setup
        .serve(Some("claim_reread,end_begin,end_refused"))
        .await;
    let (run, request, state) = setup.stored_plan(&client).await;
    setup.stopped_claimer(&run, None).await;
    let peer = client.peer().clone();
    let declining = tokio::spawn(async move {
        peer.call_tool_once(retry(execute(), &state, decline()))
            .await
    });
    setup.held("end_begin").await;
    setup.held("claim_reread").await;
    setup.release("end_begin");
    setup.held("end_refused").await;
    setup.release("claim_reread");
    tokio::time::sleep(Duration::from_secs(1)).await;
    if declining.is_finished() {
        let answer = declining.await.expect("task").map(complete);
        panic!(
            "the retry was answered while this process's sweep was ending its run: {:?}",
            answer.as_ref().map(texts)
        );
    }
    setup.release("end_refused");
    let ended = complete(
        tokio::time::timeout(LIMIT, declining)
            .await
            .expect("the retry was not answered")
            .expect("task")
            .expect("an answer"),
    );
    stop(child, client).await;
    denied(&ended, "the retry that waited for the sweep");
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the denial's record, and the run's end, not once"
    );
    assert_eq!(
        setup.denials().await,
        1,
        "the sweep that journaled the denial did not count it once"
    );
    assert_eq!(setup.received("refund"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_denial_a_stopped_retry_counted_is_not_counted_again_by_resume_run() {
    // As above, but `serve` is killed where the retry's claimer holds,
    // once the denial's record is stored and before the run ends
    // (`approval_journaled`). `resume_run` on the next `serve` ends the
    // run (`end_refused`, claimed again): it finds the record in the chain
    // and counts nothing. The one denial is the stopped claimer's.
    let setup = Setup::new();
    let (child, client) = setup.serve(Some("approval_journaled")).await;
    let (run, request, state) = setup.stored_plan(&client).await;
    setup.stopped_claimer(&run, None).await;
    killed_at(
        &setup,
        "approval_journaled",
        child,
        client,
        retry(execute(), &state, decline()),
    )
    .await;
    let at_stop = (setup.records(&run, &request).await, setup.denials().await);
    setup.lease_past(&run).await;
    let (child, client) = setup.serve(None).await;
    let ended = resume_run(&client, &run).await;
    stop(child, client).await;
    assert_eq!(
        at_stop,
        ((1, 0, 0), 1),
        "at `approval_journaled`: the record stored and counted by the stopped claimer, the run \
         not ended"
    );
    denied(&ended, "resume_run of the run claimed again");
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the denial's record, and the run's end, not once"
    );
    assert_eq!(setup.denials().await, 1, "the denial was not counted once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_denial_a_stopped_resume_counted_is_not_counted_again_by_the_next() {
    // A person denies the stored plan. `resume_run` ends the run
    // (`end_refused`); `serve` is killed where it holds once the denial's
    // record is stored, before the run ends. The next `serve`'s
    // `resume_run` claims the run again, finds the record in the chain and
    // counts nothing.
    let setup = Setup::new();
    let (child, client) = setup.serve(Some("approval_journaled")).await;
    let (run, request, _) = setup.stored_plan(&client).await;
    setup.answer("deny", &request);
    killed_at(
        &setup,
        "approval_journaled",
        child,
        client,
        params("resume_run", json!({"run_id": run})),
    )
    .await;
    let at_stop = (setup.records(&run, &request).await, setup.denials().await);
    setup.lease_past(&run).await;
    let (child, client) = setup.serve(None).await;
    let ended = resume_run(&client, &run).await;
    stop(child, client).await;
    assert_eq!(
        at_stop,
        ((1, 0, 0), 1),
        "at `approval_journaled`: the record stored and counted by the stopped claimer, the run \
         not ended"
    );
    denied(&ended, "resume_run of the run claimed again");
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the denial's record, and the run's end, not once"
    );
    assert_eq!(setup.denials().await, 1, "the denial was not counted once");
}

// --- a broken seal counts nothing --------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_denied_plan_whose_seal_is_broken_counts_nothing() {
    // A person denies the stored plan while `serve` is down; a writer to
    // the store then changes the request's first item. The run's end (the
    // next `serve`'s sweep at its start, or `resume_run`) reads a seal that
    // does not hold: it journals `approval_invalid` for the request and no
    // `approval` record, and that is no person's answer, so nothing is
    // counted. A later denial still counts.
    let setup = Setup::new();
    let (child, client) = setup.serve(None).await;
    let (run, request, _) = setup.stored_plan(&client).await;
    stop(child, client).await;
    setup.answer("deny", &request);
    let changed = setup
        .edit(
            "UPDATE approvals SET data = json_set(data, '$.items[0].tool', 'svc.ping') \
             WHERE approval_id = ?1",
            &[&request],
        )
        .await;
    assert_eq!(changed, 1, "no plan request {request}");
    let (child, client) = setup.serve(None).await;
    let ended = resume_run(&client, &run).await;
    let after_end = setup.denials().await;
    blocked(&client).await;
    stop(child, client).await;
    assert!(code(&ended).is_some(), "the run went on: {}", texts(&ended));
    let (records, invalid, ends) = setup.records(&run, &request).await;
    assert_eq!(
        (records, ends),
        (0, 1),
        "an `approval` record for a broken seal, or the run not ended once"
    );
    assert!(invalid >= 1, "the broken seal was not journaled");
    assert_eq!(after_end, 0, "the broken seal's refusal was counted");
    assert_eq!(setup.denials().await, 1, "the later denial did not count");
    assert_eq!(setup.received("refund"), 0);
}
