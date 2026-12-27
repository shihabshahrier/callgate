//! APP-008 (#219, reopened) with #397: a script that waited for its plan
//! past the short wait is a stored run. Its plan's refusal counts one
//! denial in the conversation, and an approval of it resets the count, at
//! the point the answer is journaled once (rule 1 of the architect's
//! 7987645961 on #291):
//!
//! - `continue_plan` (a `resume_run`, the identical script or a
//!   `requestState` retry that goes on with the run), `end_refused` (a
//!   refusal's end, by a continuation or the sweep) and the live wait meet
//!   at the request's `approval` record. Whoever sets the request's
//!   `counted` mark, once the record is in the run's chain, is the one
//!   that counts (the delta read of #444 at `4d07f52c`): a denial (the
//!   person's `deny`, or the request's expiry) adds one, of the plan's
//!   first site that asks; an approval resets.
//! - A claimer that finds the mark set counts nothing; one that finds the
//!   record with the mark unset counts, whoever wrote the record, so a
//!   claimer stopped between the record and the count is counted by the
//!   next.
//! - A broken seal is no person's answer: it counts nothing.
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

    /// Moves the test clock to `seconds` past its time 0.
    fn set_clock(&self, seconds: u64) {
        let file = self.clock.as_deref().expect("a setup on the test clock");
        set_clock(Path::new(file), seconds);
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

    /// [`serve`](Self::serve) holding `stage` while the store fails what
    /// `fails` names (`fail:<operation>` items, comma-separated): one
    /// `CALLGATE_TEST_STORE` value with both, the failures first
    /// (`callgate_journal::hold::named_hold`).
    async fn serve_failing(&self, stage: &str, fails: &str) -> (Child, Client) {
        let hook = format!("{fails},hold:{stage}:{}", self.hold().display());
        self.serve_env(None, &[("CALLGATE_TEST_STORE", hook.as_str())])
            .await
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

    /// The denials counted in [`CONVERSATION`] (APP-008), once no other
    /// conversation holds a count: a count or a reset under another key
    /// fails here, in every test that reads the count (the delta read of
    /// #444 at `4d07f52c`).
    async fn denials(&self) -> i64 {
        let pool = self.store(true).await;
        let elsewhere: Vec<(String, i64)> = sqlx::query_as(
            "SELECT key, denials FROM conversations WHERE key != ?1 AND denials != 0",
        )
        .bind(CONVERSATION)
        .fetch_all(&pool)
        .await
        .expect("the denials of the other conversations");
        pool.close().await;
        assert!(
            elsewhere.is_empty(),
            "denials counted outside {CONVERSATION}: {elsewhere:?}"
        );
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

    /// Waits up to 20 s for the one run the store holds, as it is stored
    /// before its request goes out, whether or not it is free: the run and
    /// its request.
    async fn until_stored(&self) -> (String, String) {
        let pool = self.store(true).await;
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let row = loop {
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
                "no run was stored in 20 s"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        pool.close().await;
        row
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
    // and counts nothing. The one denial is the stopped claimer's. No
    // sweep ends the run on either `serve` (`sweep_held`): the claimer is
    // the one the test names.
    let setup = Setup::new();
    let (child, client) = setup.serve(Some("approval_journaled,sweep_held")).await;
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
    let (child, client) = setup.serve(Some("sweep_held")).await;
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
    // counts nothing. No sweep ends the run on either `serve`
    // (`sweep_held`): the claimer is the one the test names.
    let setup = Setup::new();
    let (child, client) = setup.serve(Some("approval_journaled,sweep_held")).await;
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
    let (child, client) = setup.serve(Some("sweep_held")).await;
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

// --- #468: an end the store did not take is not kept ------------------------------------

/// The criterion added to #468 from item 9 of the architect's read of #519
/// (8088191475), for `continue_plan`'s end: an end the store did not take
/// is not kept as the run's answer.
///
/// A person approves the stored plan while `serve` is down, and a writer
/// to the store then changes the request's first item, so its seal does
/// not hold and the continuation ends the run, refused. A trigger refuses
/// every `run_finished` the store is given, so the end is not stored, and
/// no other claim has the row. The `resume_run` that ended it still gets
/// the refusal. The row keeps no answer and its lease is over, the chain
/// holds no end, and no denial is counted. With the trigger gone, the next
/// `resume_run` gets the same refusal, and the run has one end. Before,
/// the row kept the first refusal, so the run never ended in the journal.
///
/// With `same_serve`, the next `resume_run` comes to the `serve` whose end
/// the store refused, where the run is still marked failed, and the checks
/// between run while it serves (point 6 of the design note on #468,
/// 8100597339; the architect's comment on #576).
#[rstest::rstest]
#[case::a_new_serve(false)]
#[case::the_same_serve(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_plans_end_the_store_refused_is_not_kept(#[case] same_serve: bool) {
    let setup = Setup::new();
    let (child, client) = setup.serve(None).await;
    let (run, request, _) = setup.stored_plan(&client).await;
    stop(child, client).await;
    setup.answer("approve", &request);
    let changed = setup
        .edit(
            "UPDATE approvals SET data = json_set(data, '$.items[0].tool', 'svc.ping') \
             WHERE approval_id = ?1",
            &[&request],
        )
        .await;
    assert_eq!(changed, 1, "no plan request {request}");
    setup
        .edit(
            "CREATE TRIGGER refuse_ends BEFORE INSERT ON journal_entries \
             WHEN NEW.kind = 'run_finished' \
             BEGIN SELECT RAISE(ABORT, 'the test refuses this end'); END",
            &[],
        )
        .await;
    let (child, client) = setup.serve(None).await;
    let first = resume_run(&client, &run).await;
    let running = if same_serve {
        Some((child, client))
    } else {
        stop(child, client).await;
        None
    };
    let told = code(&first);
    assert!(
        told.as_deref().is_some_and(|code| code != "run_resuming"),
        "not the end's answer: {}",
        texts(&first)
    );
    let pool = setup.store(true).await;
    let row: Option<(i64, i64)> = sqlx::query_as(
        "SELECT answer IS NOT NULL, lease_until_ms FROM suspended WHERE run_id = ?1",
    )
    .bind(&run)
    .fetch_optional(&pool)
    .await
    .expect("read the row");
    pool.close().await;
    assert_eq!(
        row,
        Some((0, 0)),
        "(kept an answer, lease) of the row: an end the store refused was kept"
    );
    assert_eq!(
        setup.records(&run, &request).await.2,
        0,
        "an end was stored"
    );
    assert_eq!(setup.denials().await, 0, "a denial was counted");

    setup.edit("DROP TRIGGER refuse_ends", &[]).await;
    let (child, client) = match running {
        Some(running) => running,
        None => setup.serve(None).await,
    };
    let second = resume_run(&client, &run).await;
    stop(child, client).await;
    assert_eq!(
        second.structured_content,
        first.structured_content,
        "the next resume_run: {}",
        texts(&second)
    );
    assert_eq!(setup.records(&run, &request).await.2, 1, "not one end");
    assert_eq!(setup.received("refund"), 0);
}

// --- the review of #444 at `022c7594`: F1 to F4 and the gaps -----------------------------

/// `tool` with `arguments`, in `conversation`.
fn params_in(conversation: &str, tool: &str, arguments: Value) -> CallToolRequestParams {
    let mut params = CallToolRequestParams::new(tool.to_owned())
        .with_arguments(crate::approval_mcp::object(arguments));
    let mut meta = serde_json::Map::new();
    meta.insert("io.callgate/conversation".to_owned(), json!(conversation));
    params.meta = Some(RequestMetaObject(MetaObject::from(meta)));
    params
}

/// The direct call of `svc.blocked` in `conversation`: one denial there.
async fn blocked_in(client: &Client, conversation: &str) {
    let call = params_in(
        conversation,
        "call_tool",
        json!({"tool": "svc.blocked", "arguments": {}}),
    );
    let answer = complete(once(client, call).await);
    assert_eq!(
        code(&answer).as_deref(),
        Some("denied"),
        "{}",
        texts(&answer)
    );
}

/// The refusal `what` was answered: `approval_expired`.
fn expired(answer: &rmcp::model::CallToolResult, what: &str) {
    assert_eq!(
        code(answer).as_deref(),
        Some("approval_expired"),
        "{what}: {}",
        texts(answer)
    );
}

/// Waits up to `within` for run `run_id`'s `run_finished` in the journal.
async fn until_finished(setup: &Setup, run_id: &str, within: Duration) {
    use callgate_journal::EntryKind;
    let deadline = std::time::Instant::now() + within;
    loop {
        let entries = crate::support::journal_entries(setup.path()).await;
        if entries
            .iter()
            .any(|e| e.run_id == run_id && e.kind == EntryKind::RunFinished)
        {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "run {run_id} did not finish in {within:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// The code run `run_id`'s `run_finished` records: what the run ended
/// with, whichever answer carried it to the client.
async fn end_code(setup: &Setup, run_id: &str) -> Option<String> {
    use callgate_journal::EntryKind;
    crate::support::journal_entries(setup.path())
        .await
        .iter()
        .find(|e| e.run_id == run_id && e.kind == EntryKind::RunFinished)
        .and_then(|e| e.data["code"].as_str().map(str::to_owned))
}

/// Changes run `run_id`'s first journal entry in the store, as the H tests
/// of #419 do (`resubmission.rs`): its trigger dropped first, as anyone
/// who can write the file can.
async fn break_chain(setup: &Setup, run_id: &str) {
    setup
        .edit("DROP TRIGGER IF EXISTS journal_entries_no_update", &[])
        .await;
    let changed = setup
        .edit(
            "UPDATE journal_entries SET data = json_set(data, '$.changed', 1) \
             WHERE run_id = ?1 AND idx = 0",
            &[run_id],
        )
        .await;
    assert_eq!(changed, 1, "run {run_id} has no first entry");
}

/// Makes run `run_id`'s first journal entry one that does not decode: its
/// `kind` becomes one no build knows, its trigger dropped first (#498).
async fn entry_that_does_not_decode(setup: &Setup, run_id: &str) {
    setup
        .edit("DROP TRIGGER IF EXISTS journal_entries_no_update", &[])
        .await;
    let changed = setup
        .edit(
            "UPDATE journal_entries SET kind = 'a_kind_of_a_later_build' \
             WHERE run_id = ?1 AND idx = 0",
            &[run_id],
        )
        .await;
    assert_eq!(changed, 1, "run {run_id} has no first entry");
}

/// The code of each `run_finished` entry of run `run_id`, as stored, in
/// order: read from the table, since a chain with an entry that does not
/// decode does not read through the journal.
async fn stored_ends(setup: &Setup, run_id: &str) -> Vec<Option<String>> {
    let pool = setup.store(true).await;
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT data FROM journal_entries WHERE run_id = ?1 AND kind = 'run_finished' \
         ORDER BY idx",
    )
    .bind(run_id)
    .fetch_all(&pool)
    .await
    .expect("the run's ends");
    pool.close().await;
    rows.iter()
        .map(|row| {
            serde_json::from_str::<serde_json::Value>(row).expect("an end's data")["code"]
                .as_str()
                .map(str::to_owned)
        })
        .collect()
}

/// Run `run_id`'s row in `suspended`: whether it keeps an answer, and
/// whether a claim holds it (`taken`); `None` once it is gone.
async fn stored_row(setup: &Setup, run_id: &str) -> Option<(bool, bool)> {
    let pool = setup.store(true).await;
    let row: Option<(bool, bool)> =
        sqlx::query_as("SELECT answer IS NOT NULL, taken != 0 FROM suspended WHERE run_id = ?1")
            .bind(run_id)
            .fetch_optional(&pool)
            .await
            .expect("read the row");
    pool.close().await;
    row
}

// F1: the record is stored first, then counted.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_claimer_killed_between_its_stored_record_and_its_count_is_counted_by_the_next() {
    // F1, as the delta read of #444 at `4d07f52c` rules it (8032492977):
    // whoever sets the request's `counted` mark counts, once the record
    // is in the run's stored chain. The declining retry's claimer is
    // killed where it holds once it found the denial's record in the
    // chain, before it set the mark and counted (`plan_recorded`). The
    // next `serve`'s `resume_run` (its sweep held, so the resume is the
    // claimer) claims the run again, finds the record in the chain and
    // the mark unset: it counts the denial, once. A later denial still
    // counts.
    let setup = Setup::new();
    let (child, client) = setup.serve(Some("plan_recorded,sweep_held")).await;
    let (run, request, state) = setup.stored_plan(&client).await;
    setup.stopped_claimer(&run, None).await;
    killed_at(
        &setup,
        "plan_recorded",
        child,
        client,
        retry(execute(), &state, decline()),
    )
    .await;
    let at_kill = (setup.records(&run, &request).await, setup.denials().await);
    setup.lease_past(&run).await;
    let (child, client) = setup.serve(Some("sweep_held")).await;
    let ended = resume_run(&client, &run).await;
    let after_end = setup.denials().await;
    blocked(&client).await;
    stop(child, client).await;
    assert_eq!(
        at_kill,
        ((1, 0, 0), 0),
        "at `plan_recorded`: the record stored, nothing counted, the run not ended"
    );
    denied(&ended, "resume_run of the run claimed again");
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the denial's record, and the run's end, not once"
    );
    assert_eq!(
        after_end, 1,
        "the claimer that found the record and the mark unset did not count it once"
    );
    assert_eq!(setup.denials().await, 2, "the later denial did not count");
}

#[rstest::rstest]
#[case::denied("decline")]
#[case::approved("accept")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_plan_record_the_store_did_not_take_counts_nothing_until_a_claimer_stores_it(
    #[case] action: &str,
) {
    // F1: the retry claims the run (its `serve`'s sweep held, so a decline
    // does not wake a sweep that claims it first) and writes the plan's
    // record, and the store does not take it (`fail:approval_record`): a
    // decline's claimer ends the run (`end_refused`), an accept's goes on
    // with it (`continue_plan`). Either counts nothing (no denial added,
    // no reset) and does not end or run anything: it answers
    // `journal_error`, and the row stays to its lease. Once the lease
    // passed, `resume_run` on the next `serve` (its sweep held, so the
    // resume is the claimer) claims the run again, finds no record,
    // writes it and counts once: a decline's one denial, an accept's
    // reset of the denial counted before.
    let setup = Setup::new();
    let (child, client) = setup
        .serve_failing("sweep_held", "fail:approval_record")
        .await;
    let before = if action == "accept" {
        blocked(&client).await;
        1
    } else {
        0
    };
    let (run, request, state) = setup.stored_plan(&client).await;
    let answer = if action == "accept" {
        approve()
    } else {
        decline()
    };
    let failed = complete(once(&client, retry(execute(), &state, answer)).await);
    stop(child, client).await;
    let at_failure = (setup.records(&run, &request).await, setup.denials().await);
    assert_eq!(
        code(&failed).as_deref(),
        Some("journal_error"),
        "the retry whose record was not stored: {}",
        texts(&failed)
    );
    assert_eq!(
        at_failure,
        ((0, 0, 0), before),
        "a record the store did not take, yet counted, or the run ended"
    );
    setup.lease_past(&run).await;
    let (child, client) = setup.serve(Some("sweep_held")).await;
    let ended = resume_run(&client, &run).await;
    stop(child, client).await;
    if action == "accept" {
        refunded(&ended, "resume_run of the run claimed again");
        assert_eq!(setup.received("refund"), 1);
    } else {
        denied(&ended, "resume_run of the run claimed again");
        assert_eq!(setup.received("refund"), 0);
    }
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the plan's record, and the run's end, not once"
    );
    assert_eq!(
        setup.denials().await,
        1 - before,
        "the claimer that stored the record did not count it once"
    );
}

// F2: an approval `end_refused` journals resets the run's own conversation.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_approval_left_unused_resets_the_conversation_the_run_started_in_only() {
    // F2: one denial in c1 and one in c2. A script in c1 waits for its plan,
    // stored; a person approves it, and nobody resumes the run before the
    // request's expiry. The sweep ends the run `approval_expired`
    // (`end_refused`, the approval unused), writes the approval's record,
    // and resets the conversation the run started in, by its sealed state:
    // c1 counts none, c2 keeps its one. An approval the person gave
    // resets, used or not (ruling 2 on #219).
    let setup = Setup::with("60s", "0s", true);
    let (child, client) = setup.serve(None).await;
    blocked_in(&client, CONVERSATION).await;
    blocked_in(&client, "c2").await;
    let (run, request, _) = setup.stored_plan(&client).await;
    setup.answer("approve", &request);
    setup.set_clock(61);
    until_finished(&setup, &run, Duration::from_secs(60)).await;
    stop(child, client).await;
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the approval's record, and the run's end, not once"
    );
    assert_eq!(
        setup.denials_in(CONVERSATION).await,
        0,
        "the unused approval did not reset the run's conversation"
    );
    assert_eq!(
        setup.denials_in("c2").await,
        1,
        "the unused approval reset another conversation"
    );
    assert_eq!(setup.received("refund"), 0);
}

// F3: the retry goes round again whenever the lease is newer.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_retry_whose_second_read_found_an_end_that_then_finished_answers_that_end() {
    // F3: as `app_008_a_retry_waits_for_the_sweep_its_decline_woke_which_
    // counts_once`, but the sweep's end finishes between the retry's second
    // read of the run and its check of the end under way here
    // (`ending_peeked`). The row it read is stale: claimed under the
    // sweep's newer lease, with no answer. The retry reads the run again,
    // and is answered with the refusal the sweep kept, not `run_resuming`.
    let setup = Setup::new();
    let (child, client) = setup
        .serve(Some("claim_reread,end_begin,end_refused,ending_peeked"))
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
    setup.held("ending_peeked").await;
    setup.release("end_refused");
    until_finished(&setup, &run, Duration::from_secs(20)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    setup.release("ending_peeked");
    let ended = complete(
        tokio::time::timeout(LIMIT, declining)
            .await
            .expect("the retry was not answered")
            .expect("task")
            .expect("an answer"),
    );
    stop(child, client).await;
    denied(&ended, "the retry whose second read was stale");
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the denial's record, and the run's end, not once"
    );
    assert_eq!(setup.denials().await, 1, "the denial was not counted once");
}

// F4: an expiry counts once, by whoever's expiry took effect.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_plan_whose_live_wait_expired_its_request_counts_once() {
    // F4: the run is stored before its plan request goes out, and waits for
    // it live within its short wait (5 s), under its own process: no other
    // claimer or sweep may take it then. The request expires within that
    // wait, so the live wait's expiry is the one that takes effect. The
    // run ends `approval_expired`, its expiry journaled once, and it counts
    // one denial.
    let setup = Setup::with("60s", "5s", true);
    let (child, client) = setup.serve(None).await;
    let peer = client.peer().clone();
    let asking = tokio::spawn(async move { peer.call_tool_once(execute()).await });
    let (run, request) = setup.until_stored().await;
    setup.set_clock(61);
    tokio::time::timeout(LIMIT, asking)
        .await
        .expect("the script was not answered")
        .expect("task")
        .expect("an answer");
    until_finished(&setup, &run, Duration::from_secs(60)).await;
    stop(child, client).await;
    assert_eq!(
        end_code(&setup, &run).await.as_deref(),
        Some("approval_expired"),
        "the run's end, as its `run_finished` records it"
    );
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the expiry's record, and the run's end, not once"
    );
    assert_eq!(
        setup.denials().await,
        1,
        "the expiry the live wait took was not counted once"
    );
    assert_eq!(setup.received("refund"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_pending_plan_past_its_expiry_claimed_again_ends_as_an_expiry() {
    // F4: a claimer took the stored run and stopped before it claimed the
    // plan; the plan's request is still pending. The client's retry finds
    // the request unexpired, and is held before the engine takes its
    // answer (`answer_judging`); the request expires meanwhile. The answer
    // comes too late, and the retry claims the run again with its request
    // still pending past its expiry. It ends as an expiry does:
    // `approval_expired`, the expiry journaled once and counted once, not
    // `approval_unavailable` with no record and no count. (A sweep of this
    // process that ends the run first would give the same answer, kept:
    // its sweep is held, `sweep_held`, so the retry is what ends it.)
    let setup = Setup::with("60s", "0s", true);
    std::fs::create_dir_all(setup.hold()).expect("the hold dir");
    let (child, client) = setup.serve(Some("answer_judging,sweep_held")).await;
    let (run, request, state) = setup.stored_plan(&client).await;
    setup.stopped_claimer(&run, None).await;
    let peer = client.peer().clone();
    let approving = tokio::spawn(async move {
        peer.call_tool_once(retry(execute(), &state, approve()))
            .await
    });
    setup.held("answer_judging").await;
    setup.set_clock(61);
    setup.release("answer_judging");
    let ended = complete(
        tokio::time::timeout(LIMIT, approving)
            .await
            .expect("the retry was not answered")
            .expect("task")
            .expect("an answer"),
    );
    stop(child, client).await;
    expired(&ended, "the retry of the plan past its expiry");
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the expiry's record, and the run's end, not once"
    );
    assert_eq!(setup.denials().await, 1, "the expiry was not counted once");
    assert_eq!(setup.received("refund"), 0);
}

// The gaps the review names.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_stored_plans_expiry_counts_once() {
    // A stored plan left to expire: the sweep ends the run within a minute
    // of the expiry, `approval_expired`, and counts one denial at the
    // expiry's record. The first `resume_run` after is answered with the
    // kept refusal, and counts nothing more.
    let setup = Setup::with("60s", "0s", true);
    let (child, client) = setup.serve(None).await;
    let (run, request, _) = setup.stored_plan(&client).await;
    setup.set_clock(61);
    until_finished(&setup, &run, Duration::from_secs(60)).await;
    let swept = setup.denials().await;
    let answered = resume_run(&client, &run).await;
    stop(child, client).await;
    expired(&answered, "resume_run after the sweep");
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the expiry's record, and the run's end, not once"
    );
    assert_eq!(swept, 1, "the sweep did not count the expiry once");
    assert_eq!(
        setup.denials().await,
        1,
        "resume_run counted the expiry again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_denied_plan_over_a_chain_that_does_not_verify_counts_nothing() {
    // A person denies the stored plan while `serve` is down, and the run's
    // chain is then changed in the store. The next continuation reads a
    // chain that does not verify and ends the run there, nothing run, with
    // `journal_error` (its claimer's one read of the chain, #466): that is
    // no person's answer it can stand on, so nothing is counted. A later
    // denial still counts. The second `serve`'s sweep is held
    // (`sweep_held`), so `resume_run` is the continuation.
    let setup = Setup::new();
    let (child, client) = setup.serve(None).await;
    let (run, request, _) = setup.stored_plan(&client).await;
    stop(child, client).await;
    setup.answer("deny", &request);
    break_chain(&setup, &run).await;
    let (child, client) = setup.serve(Some("sweep_held")).await;
    let ended = resume_run(&client, &run).await;
    let after_end = setup.denials().await;
    blocked(&client).await;
    stop(child, client).await;
    assert_eq!(
        code(&ended).as_deref(),
        Some("journal_error"),
        "resume_run over the broken chain: {}",
        texts(&ended)
    );
    assert_eq!(after_end, 0, "a denial over a broken chain was counted");
    assert_eq!(setup.denials().await, 1, "the later denial did not count");
    assert_eq!(setup.received("refund"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_denied_plan_over_an_entry_that_does_not_decode_counts_nothing() {
    // #498, criterion 4: as the test above, with the run's first entry one
    // that does not decode (a `kind` no build knows) in place of one
    // changed. The chain is read and cannot be trusted: the continuation
    // ends the run with `journal_error`, once, and counts nothing. A later
    // denial still counts. Before #498 the run read as a store that cannot
    // be read, and never ended.
    let setup = Setup::new();
    let (child, client) = setup.serve(None).await;
    let (run, request, _) = setup.stored_plan(&client).await;
    stop(child, client).await;
    setup.answer("deny", &request);
    entry_that_does_not_decode(&setup, &run).await;
    let (child, client) = setup.serve(Some("sweep_held")).await;
    let ended = resume_run(&client, &run).await;
    let after_end = setup.denials().await;
    blocked(&client).await;
    stop(child, client).await;
    assert_eq!(
        code(&ended).as_deref(),
        Some("journal_error"),
        "resume_run over the entry: {}",
        texts(&ended)
    );
    let ends = stored_ends(&setup, &run).await;
    assert_eq!(
        ends,
        vec![Some("journal_error".to_owned())],
        "the run's ends"
    );
    assert_eq!(after_end, 0, "a denial over the entry was counted");
    assert_eq!(setup.denials().await, 1, "the later denial did not count");
    assert_eq!(setup.received("refund"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_sweep_over_an_entry_that_does_not_decode_ends_the_run_once() {
    // #498, criterion 4: a person denies the stored plan while `serve` is
    // down, and the run's first entry is then one that does not decode. The
    // next `serve`'s sweep, with nobody continuing the run, reads a chain
    // that cannot be trusted and ends the run once, `journal_error`,
    // counting nothing. A later `serve`'s sweep, and a resume, journal no
    // other end: the resume is answered with the kept `journal_error`.
    // Before #498 the sweep read the run as a store that cannot be read,
    // claimed it again on every pass, and never ended it.
    let setup = Setup::new();
    let (child, client) = setup.serve(None).await;
    let (run, request, _) = setup.stored_plan(&client).await;
    stop(child, client).await;
    setup.answer("deny", &request);
    entry_that_does_not_decode(&setup, &run).await;
    let (child, client) = setup.serve(None).await;
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while stored_ends(&setup, &run).await.is_empty() {
        assert!(
            std::time::Instant::now() < deadline,
            "the sweep did not end run {run} in 60 s"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let swept = setup.denials().await;
    stop(child, client).await;
    // Nit 3 of tester 2's read of #530: the sweep answered the row, which
    // keeps the next pass from claiming the run again.
    assert_eq!(
        stored_row(&setup, &run).await,
        Some((true, true)),
        "the sweep did not keep its answer on the row"
    );
    let (child, client) = setup.serve(None).await;
    let answered = resume_run(&client, &run).await;
    stop(child, client).await;
    assert_eq!(
        stored_ends(&setup, &run).await,
        vec![Some("journal_error".to_owned())],
        "the run's ends"
    );
    assert_eq!(swept, 0, "the sweep counted a denial over the entry");
    assert_eq!(setup.denials().await, 0, "a later pass counted it");
    assert_eq!(
        code(&answered).as_deref(),
        Some("journal_error"),
        "resume_run after the sweep: {}",
        texts(&answered)
    );
    assert_eq!(setup.received("refund"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_sweep_that_ends_a_denied_plan_with_no_caller_counts_once() {
    // A person denies the stored plan, and nobody continues the run. The
    // sweep ends it, answering nobody: it writes the denial's record and
    // counts it, once. The first `resume_run` after is answered with the
    // kept refusal, and counts nothing more.
    let setup = Setup::new();
    let (child, client) = setup.serve(None).await;
    let (run, request, _) = setup.stored_plan(&client).await;
    setup.answer("deny", &request);
    until_finished(&setup, &run, Duration::from_secs(60)).await;
    let swept = setup.denials().await;
    let answered = resume_run(&client, &run).await;
    stop(child, client).await;
    denied(&answered, "resume_run after the sweep");
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the denial's record, and the run's end, not once"
    );
    assert_eq!(swept, 1, "the sweep did not count the denial once");
    assert_eq!(
        setup.denials().await,
        1,
        "resume_run counted the denial again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_the_identical_script_sent_again_counts_a_denied_plan_once() {
    // A person denies the stored plan. The identical script, sent again,
    // joins the stored run and ends it with the denial: one record, one
    // denial. The second `serve`'s sweep, the one at its start included,
    // is held (`sweep_held`), so the identical script is what ends it.
    let setup = Setup::new();
    let (child, client) = setup.serve(None).await;
    let (run, request, _) = setup.stored_plan(&client).await;
    stop(child, client).await;
    setup.answer("deny", &request);
    let (child, client) = setup.serve(Some("sweep_held")).await;
    let ended = complete(once(&client, execute()).await);
    stop(child, client).await;
    denied(&ended, "the identical script sent again");
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the denial's record, and the run's end, not once"
    );
    assert_eq!(setup.denials().await, 1, "the denial was not counted once");
    assert_eq!(setup.received("refund"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_denied_stored_plan_ended_by_end_refused_counts_exactly_one() {
    // Hazard 2 of the review of #444: `end_refused` counts a plan's denial
    // at its record and never again at `run_finished`. A person denies the
    // stored plan; `resume_run` ends the run (`end_refused`, answering):
    // exactly one denial.
    let setup = Setup::new();
    let (child, client) = setup.serve(None).await;
    let (run, request, _) = setup.stored_plan(&client).await;
    setup.answer("deny", &request);
    let ended = resume_run(&client, &run).await;
    stop(child, client).await;
    denied(&ended, "resume_run of the denied plan");
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the denial's record, and the run's end, not once"
    );
    assert_eq!(
        setup.denials().await,
        1,
        "the denial was not counted exactly once"
    );
}

#[rstest::rstest]
#[case::denied("deny")]
#[case::approved("approve")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_continuation_from_another_conversation_counts_in_the_runs_own(
    #[case] verdict: &str,
) {
    // The script starts in c1 and its plan waits, stored; one denial in c1
    // and one in c2 first. A person answers the plan, and `resume_run`
    // comes from c2. The count and the reset land on the conversation the
    // run started in: a denial adds one to c1, an approval resets c1, and
    // c2 keeps its one either way.
    let setup = Setup::new();
    let (child, client) = setup.serve(None).await;
    blocked_in(&client, CONVERSATION).await;
    blocked_in(&client, "c2").await;
    let (run, request, _) = setup.stored_plan(&client).await;
    setup.answer(verdict, &request);
    let answer = complete(
        once(
            &client,
            params_in("c2", "resume_run", json!({"run_id": run})),
        )
        .await,
    );
    stop(child, client).await;
    let (c1, c2) = (
        setup.denials_in(CONVERSATION).await,
        setup.denials_in("c2").await,
    );
    if verdict == "deny" {
        denied(&answer, "resume_run from c2");
        assert_eq!(c1, 2, "the denial did not count in the run's conversation");
    } else {
        refunded(&answer, "resume_run from c2");
        assert_eq!(c1, 0, "the approval did not reset the run's conversation");
    }
    assert_eq!(
        c2, 1,
        "the continuation's conversation was counted or reset"
    );
}

// --- the delta read of #444 at `4d07f52c`: the counted mark ------------------------------
//
// A plan's answer is counted by whoever sets the request's `counted` mark,
// by compare-and-set, and by nobody else; and only once the request's
// `approval` record is in the run's stored chain, read after a flush, with
// the chain verified and the seals holding (8032492977).

/// Kills `child`'s `serve` at once: a process that stopped where it was.
async fn kill(mut child: Child, client: Client) {
    child.start_kill().expect("kill serve");
    let _ = child.wait().await;
    drop(client);
}

/// The denials in [`CONVERSATION`] once they reach `want`, or after
/// `within`, whichever comes first.
async fn until_denials(setup: &Setup, want: i64, within: Duration) -> i64 {
    let deadline = std::time::Instant::now() + within;
    loop {
        let denials = setup.denials().await;
        if denials >= want || std::time::Instant::now() >= deadline {
            return denials;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The answer of the call `task` sends, in time.
async fn answered<E: std::fmt::Debug>(
    task: tokio::task::JoinHandle<Result<rmcp::model::CallToolResponse, E>>,
    what: &str,
) -> rmcp::model::CallToolResult {
    complete(
        tokio::time::timeout(LIMIT, task)
            .await
            .unwrap_or_else(|_| panic!("{what} was not answered"))
            .expect("task")
            .expect("an answer"),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_claimer_whose_record_is_stored_late_counts_nothing_another_counted() {
    // Item 2: the declining retry's claimer, A, writes the denial's
    // record, and its store is slow: the record is queued and not stored
    // (`approval_storing`, on A's `serve`). A's lease passes. `resume_run`
    // on a second `serve`, B, claims the run again, finds no record in
    // the chain, writes one, counts it, and holds before it ends the run
    // (`run_ending`). A's record then reaches the store, late, which takes
    // none under a claim that was lost (#435, part 3). A counts nothing,
    // and, its lease past, it finds B's claim and ends nothing. One count;
    // one record, B's; one end, B's. No sweep takes the run on any `serve`. The lease
    // passes on the test clock, which every `serve` reads, so A's own
    // reading of its lease agrees with the store's (a claimer trusts its
    // lease until its clock passes it: `Suspensions::still_holds`). A's
    // lease is its claim's time plus the run's wall time (30 s, the
    // default) plus the 30 s grace: the clock moves to 120 s.
    let setup = Setup::with("1h", "0s", true);
    let (child, client) = setup.serve(Some("sweep_held")).await;
    let (run, request, state) = setup.stored_plan(&client).await;
    stop(child, client).await;
    let (a_child, a_client) = setup.serve(Some("approval_storing,sweep_held")).await;
    let peer = a_client.peer().clone();
    let declining = tokio::spawn(async move {
        peer.call_tool_once(retry(execute(), &state, decline()))
            .await
    });
    setup.held("approval_storing").await;
    setup.set_clock(120);
    let (b_child, b_client) = setup.serve(Some("run_ending,sweep_held")).await;
    let peer = b_client.peer().clone();
    let run_id = run.clone();
    let resuming = tokio::spawn(async move {
        peer.call_tool_once(params("resume_run", json!({"run_id": run_id})))
            .await
    });
    setup.held("run_ending").await;
    let b_counted = setup.denials().await;
    setup.release("approval_storing");
    let late = answered(declining, "A's retry").await;
    let after_late = setup.denials().await;
    setup.release("run_ending");
    let ended = answered(resuming, "B's resume_run").await;
    stop(a_child, a_client).await;
    stop(b_child, b_client).await;
    assert_eq!(
        b_counted, 1,
        "B, which found no record and wrote one, did not count it"
    );
    assert_eq!(
        after_late,
        1,
        "A, whose record was stored late, counted the denial again: {}",
        texts(&late)
    );
    denied(&ended, "B's resume_run");
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "B's record alone, not A's late one, and one end"
    );
    assert_eq!(setup.denials().await, 1, "the denial was not counted once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_record_the_store_failed_once_is_counted_by_the_next_claimer_in_that_serve() {
    // Item 1: the store fails the first `approval` record of this `serve`
    // (`fail:approval_record_once`), the declining retry's, which claims
    // the run (the `serve`'s sweep held, so none claims it first). Its
    // claimer counts nothing, answers `journal_error` and leaves the row
    // to its lease. Once the lease passed, `resume_run` on the same
    // `serve` claims the run again, finds no record in the chain and
    // writes it, and the store takes it: it counts the one denial and
    // ends the run, `approval_denied`, not a second `journal_error`. No
    // restart: what the failure left in this process does not decide the
    // count.
    let setup = Setup::new();
    let (child, client) = setup
        .serve_failing("sweep_held", "fail:approval_record_once")
        .await;
    let (run, request, state) = setup.stored_plan(&client).await;
    let failed = complete(once(&client, retry(execute(), &state, decline())).await);
    let at_failure = (setup.records(&run, &request).await, setup.denials().await);
    setup.lease_past(&run).await;
    let ended = resume_run(&client, &run).await;
    stop(child, client).await;
    assert_eq!(
        code(&failed).as_deref(),
        Some("journal_error"),
        "the retry whose record was not stored: {}",
        texts(&failed)
    );
    assert_eq!(
        at_failure,
        ((0, 0, 0), 0),
        "a record the store did not take, yet counted, or the run ended"
    );
    denied(
        &ended,
        "resume_run on the same serve, once the lease passed",
    );
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the denial's record, and the run's end, not once"
    );
    assert_eq!(
        setup.denials().await,
        1,
        "the claimer whose record is in the chain did not count it once"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_live_plan_wait_killed_before_its_record_is_stored_counted_nothing() {
    // Item 3: the run is stored before its plan request goes out, and
    // waits for it live, within its short wait. A person denies the plan
    // in that wait. The live wait's record is queued and not stored
    // (`approval_storing`), and `serve` is killed there. It counted
    // nothing: a count needs the record in the chain. (The count the live
    // path used to make with no flush came at once after the record was
    // queued: the test gives it 5 s to show.) The next `serve`'s
    // `resume_run`, once the lease passed, writes the record and counts
    // the denial: one.
    let setup = Setup::with("1h", "30s", false);
    let (child, client) = setup.serve(Some("approval_storing,sweep_held")).await;
    let peer = client.peer().clone();
    let asking = tokio::spawn(async move { peer.call_tool_once(execute()).await });
    let (run, request) = setup.until_stored().await;
    setup.answer("deny", &request);
    setup.held("approval_storing").await;
    let live = until_denials(&setup, 1, Duration::from_secs(5)).await;
    asking.abort();
    kill(child, client).await;
    setup.lease_past(&run).await;
    let (child, client) = setup.serve(Some("sweep_held")).await;
    let ended = resume_run(&client, &run).await;
    stop(child, client).await;
    assert_eq!(
        live, 0,
        "the live wait counted a denial whose record was not stored"
    );
    denied(&ended, "resume_run of the run the live wait left");
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the denial's record, and the run's end, not once"
    );
    assert_eq!(setup.denials().await, 1, "the denial was not counted once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_live_plan_wait_killed_between_its_record_and_its_count_is_counted_by_the_next() {
    // Item 3: as above, but the live wait's record is stored, and `serve`
    // is killed where it holds once it found the record in the chain,
    // before it set the mark and counted (`plan_recorded`). The next
    // `serve`'s `resume_run`, once the lease passed, finds the record in
    // the chain and the mark unset: it counts the denial, once.
    let setup = Setup::with("1h", "30s", false);
    let (child, client) = setup.serve(Some("plan_recorded,sweep_held")).await;
    let peer = client.peer().clone();
    let asking = tokio::spawn(async move { peer.call_tool_once(execute()).await });
    let (run, request) = setup.until_stored().await;
    setup.answer("deny", &request);
    setup.held("plan_recorded").await;
    let at_kill = (setup.records(&run, &request).await, setup.denials().await);
    asking.abort();
    kill(child, client).await;
    setup.lease_past(&run).await;
    let (child, client) = setup.serve(Some("sweep_held")).await;
    let ended = resume_run(&client, &run).await;
    stop(child, client).await;
    assert_eq!(
        at_kill,
        ((1, 0, 0), 0),
        "at `plan_recorded`: the record stored, nothing counted, the run not ended"
    );
    denied(&ended, "resume_run of the run the live wait left");
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the live wait's record, and the run's end, not once"
    );
    assert_eq!(
        setup.denials().await,
        1,
        "the claimer that found the record and the mark unset did not count it once"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_expiry_the_store_could_not_make_leaves_the_run_to_a_later_claimer() {
    // Item 4: a stored plan past its expiry, its request still pending.
    // The sweep at the next `serve`'s start claims the run, and the store
    // cannot expire the request (`fail:expire_approval`): it gives up as
    // a failed claim of the plan does. Nothing is journaled, counted or
    // ended, and the row is left to its lease. The next `serve`'s
    // `resume_run` (its sweep held), once the lease passed, expires the
    // request, journals the expiry and counts it, once, and the run ends
    // `approval_expired`.
    let setup = Setup::with("60s", "0s", true);
    let (child, client) = setup.serve(Some("sweep_held")).await;
    let (run, request, _) = setup.stored_plan(&client).await;
    stop(child, client).await;
    setup.set_clock(61);
    let (child, client) = setup
        .serve_env(None, &[("CALLGATE_TEST_STORE", "fail:expire_approval")])
        .await;
    stop(child, client).await;
    let at_failure = (setup.records(&run, &request).await, setup.denials().await);
    setup.lease_past(&run).await;
    let (child, client) = setup.serve(Some("sweep_held")).await;
    let ended = resume_run(&client, &run).await;
    stop(child, client).await;
    assert_eq!(
        at_failure,
        ((0, 0, 0), 0),
        "an expiry the store could not make, yet journaled, counted or ended"
    );
    expired(&ended, "resume_run once the lease passed");
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the expiry's record, and the run's end, not once"
    );
    assert_eq!(setup.denials().await, 1, "the expiry was not counted once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_plan_denied_between_its_read_and_its_expiry_ends_as_denied() {
    // Item 4: a stored plan past its expiry; `resume_run`'s end reads its
    // request pending (`expiry_read`). A person denies it before the
    // expiry is made (the test clock is set back for the deny), so the
    // expiry does not take effect here. The claimer reads the request
    // again and ends the run as decided: the denial journaled once and
    // counted once, `approval_denied`; not an expiry with no record and
    // no count.
    let setup = Setup::with("60s", "0s", true);
    let (child, client) = setup.serve(Some("sweep_held")).await;
    let (run, request, _) = setup.stored_plan(&client).await;
    stop(child, client).await;
    setup.set_clock(61);
    let (child, client) = setup.serve(Some("expiry_read,sweep_held")).await;
    let peer = client.peer().clone();
    let run_id = run.clone();
    let resuming = tokio::spawn(async move {
        peer.call_tool_once(params("resume_run", json!({"run_id": run_id})))
            .await
    });
    setup.held("expiry_read").await;
    setup.set_clock(30);
    setup.answer("deny", &request);
    setup.set_clock(61);
    setup.release("expiry_read");
    let ended = answered(resuming, "resume_run").await;
    stop(child, client).await;
    denied(
        &ended,
        "resume_run of the plan denied before its expiry took effect",
    );
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the denial's record, and the run's end, not once"
    );
    assert_eq!(setup.denials().await, 1, "the denial was not counted once");
    assert_eq!(setup.received("refund"), 0);
}

/// Request `approval_id`'s stored `data`, the text its row is read from.
async fn request_data(setup: &Setup, approval_id: &str) -> String {
    let pool = setup.store(true).await;
    let data: String = sqlx::query_scalar("SELECT data FROM approvals WHERE approval_id = ?1")
        .bind(approval_id)
        .fetch_one(&pool)
        .await
        .expect("the request's data");
    pool.close().await;
    data
}

/// Request `approval_id`'s stored `data` set to `data`: text that does not
/// parse makes every read of the request fail, as a store that cannot read
/// it does.
async fn set_request_data(setup: &Setup, approval_id: &str, data: &str) {
    let changed = setup
        .edit(
            "UPDATE approvals SET data = ?2 WHERE approval_id = ?1",
            &[approval_id, data],
        )
        .await;
    assert_eq!(changed, 1, "no request {approval_id}");
}

#[rstest::rstest]
#[case::first_read("first_read")]
#[case::read_again("read_again")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_plans_request_that_cannot_be_read_leaves_the_run_to_a_later_claimer(
    #[case] read: &str,
) {
    // Item 1 of the delta read of #444 at `e1aa31fa`: `resume_run`'s end of
    // a denied stored plan cannot read the plan's request, as a store
    // that fails the read: the request's text no longer parses
    // (`first_read`: once the end holds at `end_refused`, before its first
    // read; `read_again`: past its expiry, read pending at `expiry_read`,
    // then denied, so the expiry does not take effect and the end reads
    // it again). The claimer gives up, as when it cannot expire the
    // request: `journal_error`, nothing journaled, counted or ended, the
    // row left to its lease. Once the request reads again, the next
    // `serve`'s `resume_run`, the lease past, ends the run as denied, with
    // the denial's record and its count, once. Not a run ended with no
    // record and no count, which no later claimer could count.
    let first = read == "first_read";
    let setup = if first {
        Setup::new()
    } else {
        Setup::with("60s", "0s", true)
    };
    let (child, client) = setup.serve(Some("sweep_held")).await;
    let (run, request, _) = setup.stored_plan(&client).await;
    stop(child, client).await;
    let stage = if first {
        setup.answer("deny", &request);
        "end_refused"
    } else {
        setup.set_clock(61);
        "expiry_read"
    };
    let stages = format!("{stage},sweep_held");
    let (child, client) = setup.serve(Some(stages.as_str())).await;
    let peer = client.peer().clone();
    let run_id = run.clone();
    let resuming = tokio::spawn(async move {
        peer.call_tool_once(params("resume_run", json!({"run_id": run_id})))
            .await
    });
    setup.held(stage).await;
    if !first {
        setup.set_clock(30);
        setup.answer("deny", &request);
        setup.set_clock(61);
    }
    let data = request_data(&setup, &request).await;
    set_request_data(&setup, &request, "{garbled").await;
    setup.release(stage);
    let failed = answered(resuming, "resume_run").await;
    let at_failure = (setup.records(&run, &request).await, setup.denials().await);
    stop(child, client).await;
    assert_eq!(
        code(&failed).as_deref(),
        Some("journal_error"),
        "resume_run whose end could not read the plan's request: {}",
        texts(&failed)
    );
    assert_eq!(
        at_failure,
        ((0, 0, 0), 0),
        "a request that could not be read, yet journaled, counted or ended"
    );
    set_request_data(&setup, &request, &data).await;
    setup.lease_past(&run).await;
    let (child, client) = setup.serve(Some("sweep_held")).await;
    let ended = resume_run(&client, &run).await;
    stop(child, client).await;
    denied(&ended, "resume_run once the request reads again");
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the denial's record, and the run's end, not once"
    );
    assert_eq!(setup.denials().await, 1, "the denial was not counted once");
    assert_eq!(setup.received("refund"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_plan_approved_between_its_read_and_its_expiry_ends_as_approved_and_unused() {
    // Item 3 of the delta read of #444 at `e1aa31fa`: one denial in c1; a
    // stored plan past its expiry, read pending by `resume_run`'s end
    // (`expiry_read`). A person approves it before the expiry is made (the
    // test clock is set back for the approval), so the expiry does not
    // take effect here, and the end reads it again: approved, past its
    // expiry, never used. The run ends `approval_expired` with the text of
    // an approval left unused, not one that says nobody answered. The
    // approval's record is journaled once, and it resets c1, as an
    // approval left unused does.
    let setup = Setup::with("60s", "0s", true);
    let (child, client) = setup.serve(Some("sweep_held")).await;
    blocked(&client).await;
    let (run, request, _) = setup.stored_plan(&client).await;
    stop(child, client).await;
    setup.set_clock(61);
    let (child, client) = setup.serve(Some("expiry_read,sweep_held")).await;
    let peer = client.peer().clone();
    let run_id = run.clone();
    let resuming = tokio::spawn(async move {
        peer.call_tool_once(params("resume_run", json!({"run_id": run_id})))
            .await
    });
    setup.held("expiry_read").await;
    setup.set_clock(30);
    setup.answer("approve", &request);
    setup.set_clock(61);
    setup.release("expiry_read");
    let ended = answered(resuming, "resume_run").await;
    stop(child, client).await;
    expired(
        &ended,
        "resume_run of the plan approved before its expiry took effect",
    );
    assert!(
        texts(&ended).contains("its plan was approved"),
        "an approval that came, answered as none: {}",
        texts(&ended)
    );
    assert_eq!(
        end_code(&setup, &run).await.as_deref(),
        Some("approval_expired")
    );
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the approval's record, and the run's end, not once"
    );
    assert_eq!(
        setup.denials().await,
        0,
        "the approval left unused did not reset c1"
    );
    assert_eq!(setup.received("refund"), 0);
}

// Item 2 of the delta read of #444 at `e1aa31fa`: the branches of the rule
// that no test pinned, each with the mutant it kills.

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_expiry_whose_record_is_not_stored_leaves_the_run_to_a_later_claimer() {
    // Item 2a. A stored plan past its expiry, its request still pending.
    // `resume_run`'s end expires it, and the store takes no `approval`
    // record (`fail:approval_record`), so the expiry is not in the run's
    // chain: the claimer counts nothing, answers `journal_error` and
    // leaves the row to its lease, the run not ended. (Mutant: the expiry
    // arm ignores the count's `Err` and goes on, and ends the run with no
    // record and no count.) The next `serve`'s `resume_run`, once the
    // lease passed, journals the expiry it finds, counts it once, and ends
    // the run `approval_expired`.
    let setup = Setup::with("60s", "0s", true);
    let (child, client) = setup.serve(Some("sweep_held")).await;
    let (run, request, _) = setup.stored_plan(&client).await;
    stop(child, client).await;
    setup.set_clock(61);
    let (child, client) = setup
        .serve_failing("sweep_held", "fail:approval_record")
        .await;
    let failed = resume_run(&client, &run).await;
    let at_failure = (setup.records(&run, &request).await, setup.denials().await);
    stop(child, client).await;
    assert_eq!(
        code(&failed).as_deref(),
        Some("journal_error"),
        "resume_run whose expiry's record was not stored: {}",
        texts(&failed)
    );
    assert_eq!(
        at_failure,
        ((0, 0, 0), 0),
        "an expiry whose record the store did not take, yet counted or ended"
    );
    setup.lease_past(&run).await;
    let (child, client) = setup.serve(Some("sweep_held")).await;
    let ended = resume_run(&client, &run).await;
    stop(child, client).await;
    expired(&ended, "resume_run once the lease passed");
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the expiry's record, and the run's end, not once"
    );
    assert_eq!(setup.denials().await, 1, "the expiry was not counted once");
}

#[rstest::rstest]
#[case::denial("deny", "fail:add_conversation_denial")]
#[case::reset("approve", "fail:reset_conversation_denials")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_plan_answer_the_store_cannot_count_leaves_the_run_to_a_later_claimer(
    #[case] verdict: &str,
    #[case] fails: &str,
) {
    // Item 2b. One denial in c1 for the approval's case. A person answers
    // the stored plan; `resume_run` journals the answer, finds its record
    // in the chain and the mark unset, and the store cannot count it
    // (`fail:add_conversation_denial` for the denial, `fail:reset_…` for
    // the approval's reset). The claimer marks nothing, answers
    // `journal_error` and leaves the row to its lease: the run neither
    // goes on nor ends. (Mutant: the count's `Err` becomes `Ok(())`, and
    // the run ends or runs with its answer never counted.) The next
    // `serve`'s `resume_run`, once the lease passed, counts it once, and
    // the run ends denied or runs.
    let approve = verdict == "approve";
    let setup = Setup::new();
    let (child, client) = setup.serve_failing("sweep_held", fails).await;
    if approve {
        blocked(&client).await;
    }
    let (run, request, _) = setup.stored_plan(&client).await;
    setup.answer(verdict, &request);
    let failed = resume_run(&client, &run).await;
    let at_failure = (setup.records(&run, &request).await, setup.denials().await);
    stop(child, client).await;
    assert_eq!(
        code(&failed).as_deref(),
        Some("journal_error"),
        "resume_run whose count the store could not make: {}",
        texts(&failed)
    );
    assert_eq!(
        at_failure,
        ((1, 0, 0), i64::from(approve)),
        "a count the store could not make, yet the run ended, or the count changed"
    );
    setup.lease_past(&run).await;
    let (child, client) = setup.serve(Some("sweep_held")).await;
    let ended = resume_run(&client, &run).await;
    stop(child, client).await;
    if approve {
        refunded(&ended, "resume_run once the lease passed");
    } else {
        denied(&ended, "resume_run once the lease passed");
    }
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the answer's record, and the run's end, not once"
    );
    assert_eq!(
        setup.denials().await,
        i64::from(!approve),
        "the answer was not counted once"
    );
    assert_eq!(setup.received("refund"), usize::from(approve));
}

#[rstest::rstest]
#[case::denied("deny", "fail:add_conversation_denial")]
#[case::approved("approve", "fail:reset_conversation_denials")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_live_plan_wait_whose_count_fails_leaves_the_stored_run_to_a_later_claimer(
    #[case] verdict: &str,
    #[case] fails: &str,
) {
    // Item 2c. One denial in c1 for the approval's case. The run is stored
    // before its plan request goes out, and waits for it live, within its
    // short wait; a person answers it there. The live wait's record is
    // stored, and the store cannot count it. A row stores the run, so the
    // live wait gives up: the run neither goes on nor ends, and the row is
    // left to its lease. (Its `journal_error` stays with the client's call,
    // which this 2026-07-28 client got as `input_required`: the test reads
    // the store, and gives a run that goes on or ends 5 s to show.)
    // (Mutant: the live count always says `Ok(())`, and the run ends or
    // runs with its answer never counted.) The next `serve`'s
    // `resume_run`, once the lease passed, counts it once.
    let approve = verdict == "approve";
    let setup = Setup::with("1h", "30s", false);
    let (child, client) = setup.serve_failing("sweep_held", fails).await;
    if approve {
        blocked(&client).await;
    }
    let peer = client.peer().clone();
    let asking = tokio::spawn(async move { peer.call_tool_once(execute()).await });
    let (run, request) = setup.until_stored().await;
    setup.answer(verdict, &request);
    let recorded = std::time::Instant::now() + Duration::from_secs(20);
    while setup.records(&run, &request).await.0 == 0 {
        assert!(
            std::time::Instant::now() < recorded,
            "the live wait's record was not stored in 20 s"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    let at_failure = (
        setup.records(&run, &request).await,
        setup.denials().await,
        setup.received("refund"),
    );
    asking.abort();
    stop(child, client).await;
    assert_eq!(
        at_failure,
        ((1, 0, 0), i64::from(approve), 0),
        "a live count the store could not make, yet the run ended or ran, or the count changed"
    );
    setup.lease_past(&run).await;
    let (child, client) = setup.serve(Some("sweep_held")).await;
    let ended = resume_run(&client, &run).await;
    stop(child, client).await;
    if approve {
        refunded(&ended, "resume_run of the run the live wait left");
    } else {
        denied(&ended, "resume_run of the run the live wait left");
    }
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the live wait's record, and the run's end, not once"
    );
    assert_eq!(
        setup.denials().await,
        i64::from(!approve),
        "the answer was not counted once"
    );
    assert_eq!(setup.received("refund"), usize::from(approve));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_ended_runs_approved_plan_found_unmarked_by_continue_plan_resets_nothing() {
    // Item 2d. A person approves the stored plan, and `resume_run` runs it
    // to its end: the approval's record, the reset's mark, the run's end.
    // Then the store looks as if that claimer stopped after the run's end
    // and before it kept the end on its row: the row is put back as it was
    // stored, taken, its lease past,
    // and the store is one from before the `counted` column, so the next
    // `serve` reads the mark unset. c1 gets one denial. The next
    // `resume_run` claims the row again and goes on through
    // `continue_plan`, which finds the record in the chain and the mark
    // unset: only the count's own check of `run_finished` keeps it from
    // counting the reset a second time. (Mutant: that check deleted, and
    // c1's denial is reset.) What the claimer then does with the ended run
    // is printed, not asserted: item 2d asks for the count's check.
    let setup = Setup::new();
    let (child, client) = setup.serve(Some("sweep_held")).await;
    let (run, request, _) = setup.stored_plan(&client).await;
    for statement in [
        "CREATE TABLE suspended_kept AS SELECT * FROM suspended",
        "CREATE TABLE suspended_requests_kept AS SELECT * FROM suspended_requests",
    ] {
        setup.edit(statement, &[]).await;
    }
    setup.answer("approve", &request);
    let ran = resume_run(&client, &run).await;
    stop(child, client).await;
    refunded(&ran, "resume_run of the approved plan");
    assert_eq!(
        (
            setup.records(&run, &request).await,
            counted(&setup, &request).await
        ),
        ((1, 0, 1), 1),
        "the run that went on: its record, its end and the reset's mark"
    );
    for statement in [
        "INSERT OR REPLACE INTO suspended SELECT * FROM suspended_kept",
        "INSERT OR REPLACE INTO suspended_requests SELECT * FROM suspended_requests_kept",
        "DROP TABLE suspended_kept",
        "DROP TABLE suspended_requests_kept",
    ] {
        setup.edit(statement, &[]).await;
    }
    setup.stopped_claimer(&run, None).await;
    drop_counted_column(&setup).await;
    let (child, client) = setup.serve(Some("sweep_held")).await;
    blocked(&client).await;
    let again = resume_run(&client, &run).await;
    stop(child, client).await;
    eprintln!(
        "the ended run's row claimed again: {:?} {}; refunds sent {}, records {:?}",
        code(&again),
        texts(&again),
        setup.received("refund"),
        setup.records(&run, &request).await,
    );
    assert_eq!(
        setup.denials().await,
        1,
        "the approval of an ended run was counted again"
    );
    assert_eq!(
        counted(&setup, &request).await,
        0,
        "the ended run's request was marked again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_approved_plan_over_a_chain_that_does_not_verify_resets_nothing() {
    // One denial in c1. A person approves the stored plan while `serve` is
    // down, and the run's chain is then changed in the store. The next
    // `serve`'s `resume_run` (its sweep held) reads a chain that does not
    // verify and ends the run, nothing run: no reset, so c1 keeps its one.
    let setup = Setup::new();
    let (child, client) = setup.serve(Some("sweep_held")).await;
    blocked(&client).await;
    let (run, request, _) = setup.stored_plan(&client).await;
    stop(child, client).await;
    setup.answer("approve", &request);
    break_chain(&setup, &run).await;
    let (child, client) = setup.serve(Some("sweep_held")).await;
    let ended = resume_run(&client, &run).await;
    stop(child, client).await;
    assert_eq!(
        code(&ended).as_deref(),
        Some("journal_error"),
        "resume_run over the broken chain: {}",
        texts(&ended)
    );
    assert_eq!(
        setup.denials().await,
        1,
        "an approval over a broken chain reset the conversation"
    );
    assert_eq!(setup.received("refund"), 0);
}

/// The store as it was before `approvals.counted`: the table made again
/// with the four columns it had, its rows kept.
async fn drop_counted_column(setup: &Setup) {
    for statement in [
        "CREATE TABLE approvals_then (
             approval_id   TEXT    NOT NULL PRIMARY KEY,
             state         TEXT    NOT NULL,
             expires_at_ms INTEGER NOT NULL,
             data          TEXT    NOT NULL
         )",
        "INSERT INTO approvals_then SELECT approval_id, state, expires_at_ms, data FROM approvals",
        "DROP TABLE approvals",
        "ALTER TABLE approvals_then RENAME TO approvals",
    ] {
        setup.edit(statement, &[]).await;
    }
}

/// Request `approval_id`'s `counted` column.
async fn counted(setup: &Setup, approval_id: &str) -> i64 {
    let pool = setup.store(true).await;
    let counted: i64 = sqlx::query_scalar("SELECT counted FROM approvals WHERE approval_id = ?1")
        .bind(approval_id)
        .fetch_one(&pool)
        .await
        .expect("the counted column");
    pool.close().await;
    counted
}

#[rstest::rstest]
#[case::removed("removed")]
#[case::kept("kept")]
#[case::unanswered("unanswered")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_ended_runs_plan_from_a_store_before_the_counted_mark_counts_nothing_more(
    #[case] how: &str,
) {
    // The architect's answer on the column (8040463079 on #444): a store
    // made before `approvals.counted` reads every request not counted. A
    // plan denied, its run ended and its denial counted then, is not
    // counted again once the column is added, since the path to the mark
    // is gated before it (data.md, "Records"):
    // - `removed`: `resume_run` ended the run and removed its row. The next
    //   `resume_run` finds no row, and answers from the journal.
    // - `kept`: the sweep ended it, and the row keeps the refusal. A row
    //   with an answer is never claimed: the refusal is given.
    // - `unanswered`: the row is left claimed with no answer and its lease
    //   past, as an end stopped after its `run_finished` was stored leaves
    //   it. The claimer finds `run_finished` in the journal: it journals
    //   and counts nothing, and removes the row.
    // Each time: one record, one end, one denial, and the mark never set.
    let setup = Setup::new();
    let stages = if how == "removed" {
        Some("sweep_held")
    } else {
        None
    };
    let (child, client) = setup.serve(stages).await;
    let (run, request, _) = setup.stored_plan(&client).await;
    setup.answer("deny", &request);
    if how == "removed" {
        denied(
            &resume_run(&client, &run).await,
            "the resume_run that ended it",
        );
    } else {
        until_finished(&setup, &run, Duration::from_secs(60)).await;
    }
    stop(child, client).await;
    if how == "unanswered" {
        let cleared = setup
            .edit(
                "UPDATE suspended SET answer = NULL, taken = 1, claimer = 'stopped', \
                 lease_until_ms = 1 WHERE run_id = ?1",
                &[run.as_str()],
            )
            .await;
        assert_eq!(cleared, 1, "the swept run's row is not kept");
    }
    let before = (setup.records(&run, &request).await, setup.denials().await);
    drop_counted_column(&setup).await;
    let (child, client) = setup.serve(Some("sweep_held")).await;
    let again = resume_run(&client, &run).await;
    stop(child, client).await;
    assert_eq!(before, ((1, 0, 1), 1), "the run's end, before the column");
    denied(&again, "resume_run once the column is added");
    assert_eq!(
        setup.records(&run, &request).await,
        (1, 0, 1),
        "the denial's record, and the run's end, not once"
    );
    assert_eq!(
        setup.denials().await,
        1,
        "the ended run's denial was counted again"
    );
    assert_eq!(
        counted(&setup, &request).await,
        0,
        "the path to the mark was reached for an ended run"
    );
}
