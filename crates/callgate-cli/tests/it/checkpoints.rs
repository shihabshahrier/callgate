//! #378 (JRN-001; H10 of #206): a call's answer never waits for a
//! checkpoint of the WAL into `journal.db`. No write `serve` makes runs a
//! checkpoint (`wal_autocheckpoint = 0`; the unit tests of
//! `callgate-journal` check every connection). A checkpoint task of the
//! store's own checkpoints the WAL on a connection of its own, on a count
//! trigger, a quiet trigger and the WAL's bound B (64 MiB), and makes the
//! small write that restarts the WAL after a checkpoint that copied all of
//! it.
//!
//! - **Holds.** The tests stop the task at its stages with
//!   `CALLGATE_TEST_STORE=hold:<stage>[,<stage>…]:<dir>` (test-hooks builds
//!   only; the protocol of #291 and #414). A stage creates
//!   `<dir>/<stage>-held`, then waits for `<dir>/<stage>-release`. The
//!   stages (named on #378):
//!   - `checkpoint`: right before the task's `wal_checkpoint(PASSIVE)`, on
//!     its own connection, the write turn not held;
//!   - `restart_write`: after a checkpoint that copied the whole WAL,
//!     before the task takes the write turn for its restart write;
//!   - `restart_commit`: inside the restart write, the turn held and its
//!     row written, before its commit;
//!   - `trigger`: each time a trigger wakes the task, before it acts;
//!     held and never released, the task is stopped;
//!   - `quiet`: the quiet trigger's wait; its release is the test stepping
//!     the task's clock by the quiet time. It is also the wait before the
//!     task tries a close again after one that could not finish (10b);
//!   - `checkpointed`: right after each checkpoint the task runs returns,
//!     a close's tail included, before it reads what it copied;
//!   - `close`: right before the task takes the write turn to close a
//!     cycle at R.
//!
//!   `checkpointed` and `close` hold at every hit: once released, the task
//!   removes both files, and the next hit holds again. The others hold
//!   once; after their release, later hits go on at once.
//! - **The WAL, read from its file.** No test runs a checkpoint of its
//!   own. A restart is seen as the checkpoint sequence in the `-wal`
//!   header (bytes 12 to 15) moving on. The WAL in use is its frames whose
//!   salts are the header's. A record "in `journal.db`" is in a copy of
//!   `journal.db` alone, without its `-wal`.
//! - **Filling the WAL.** Scripts call `svc.blob`, which answers 4 MiB of
//!   text; with `record_results = true` each answer is one sealed row of
//!   about 4 MiB in `results`, so a few scripts take the WAL past B.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use rstest::rstest;
use serde_json::{Map, Value, json};
use tokio::process::{Child, Command};

/// The most one call, one script or one exit may take: a hang bound only.
const LIMIT: Duration = Duration::from_secs(30);

/// The most a test waits for the task to reach a stage it holds at, or
/// for the WAL to restart: a hang bound only, far past the 1 s quiet
/// trigger on a loaded machine.
const WITHIN: Duration = Duration::from_secs(60);

/// The WAL's bound B (data.md, #378).
const WAL_BOUND: u64 = 64 << 20;

/// What `svc.blob` answers: 4 MiB of text.
const BLOB: u64 = 4 << 20;

/// 32 bytes, base64: `callgate.result-key`.
const RESULT_KEY: &str = "anJuLTAwNC1yZXN1bHQta2V5LWZvci10aGUtdGVzdHM=";
/// The journal MAC key, base64.
const MAC_KEY: &str = "anJuLTAwNC1qb3VybmFsLW1hYy1rZXktZm9yLXRlc3Q=";

/// A store, its config and the `svc` server: `note` answers "ok",
/// `blob` answers [`BLOB`] bytes of text. Code mode, every call allowed,
/// results recorded, durability `process`.
struct Setup {
    dir: tempfile::TempDir,
    _svc: StdioMock,
}

/// A running `serve --stdio --json`, its log in a file of its own.
struct Serve {
    child: Child,
    client: Client,
    log: PathBuf,
}

impl Setup {
    fn new() -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(
            &Scenario::from_json(
                &json!({
                    "name": "svc",
                    "tools": [
                        {"name": "note", "description": "Answers ok.",
                         "inputSchema": {"type": "object"}},
                        {"name": "blob", "description": "Answers 4 MiB of text.",
                         "inputSchema": {"type": "object"}}
                    ],
                    "responses": {"note": {"text": "ok"}, "blob": {"huge": BLOB}}
                })
                .to_string(),
            )
            .expect("a valid scenario"),
        );
        let journal = format!("sqlite:{}", dir.path().join("journal.db").display());
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n\
             [journal]\nstore = {journal:?}\ndurability = \"process\"\nrecord_results = true\n\n\
             [limits]\ncalls_per_run = 2000\nresult_kb = 8192\nrun_results_mb = 1024\n\n\
             [secrets]\nbackend = \"env\"\n\n\
             [server.svc]\ncommand = {:?}\nargs = {:?}\n\n\
             [[rule]]\nid      = \"all\"\nverdict = \"allow\"\n",
            svc.program().display().to_string(),
            svc.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, _svc: svc }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// The directory the holds use.
    fn holds(&self) -> PathBuf {
        let holds = self.path().join("holds");
        std::fs::create_dir_all(&holds).expect("the holds' dir");
        holds
    }

    /// `serve --stdio --json`, its log in `<name>.log`, holding at
    /// `stages` (none: no hook).
    async fn serve(&self, name: &str, stages: &[&str]) -> Serve {
        let dir = self.path();
        let log = dir.join(format!("{name}.log"));
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .args(["serve", "--stdio", "--json"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env("CALLGATE_SECRET_CALLGATE_RESULT_KEY", RESULT_KEY)
            .env("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC_KEY)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(std::fs::File::create(&log).expect("the log file"))
            .kill_on_drop(true);
        if !stages.is_empty() {
            let hook = format!("hold:{}:{}", stages.join(","), self.holds().display());
            command.env("CALLGATE_TEST_STORE", hook);
        }
        let mut child = command.spawn().expect("start callgate serve");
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
        Serve { child, client, log }
    }

    /// Waits until the task holds at `stage`.
    async fn held(&self, stage: &str) {
        let held = self.holds().join(format!("{stage}-held"));
        let deadline = Instant::now() + WITHIN;
        while !held.exists() {
            assert!(
                Instant::now() < deadline,
                "the checkpoint task did not reach its `{stage}` stage within {WITHIN:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Lets the task go on from `stage`, now and each later time.
    fn release(&self, stage: &str) {
        std::fs::write(self.holds().join(format!("{stage}-release")), b"").expect("release");
    }

    fn journal(&self) -> PathBuf {
        self.path().join("journal.db")
    }

    fn wal(&self) -> PathBuf {
        self.path().join("journal.db-wal")
    }
}

impl Serve {
    /// Ends `serve` as a client does: its input ends, it stores every
    /// record, closes the store and exits.
    async fn stop(self) {
        let Serve {
            mut child, client, ..
        } = self;
        drop(client);
        let status = tokio::time::timeout(LIMIT, child.wait())
            .await
            .expect("serve exits once its input ends")
            .expect("serve's status");
        assert!(status.success(), "serve: {status}");
    }

    /// SIGKILL, and its death.
    async fn kill(self) {
        let Serve {
            mut child, client, ..
        } = self;
        child.start_kill().expect("SIGKILL");
        let status = tokio::time::timeout(LIMIT, child.wait())
            .await
            .expect("serve dies")
            .expect("serve's status");
        drop(client);
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(status.signal(), Some(9), "{status:?}");
    }

    /// The `WARN` events of its log that say `held_by = <held_by>`.
    fn warnings(&self, held_by: &str) -> Vec<Map<String, Value>> {
        let text = std::fs::read_to_string(&self.log).unwrap_or_default();
        text.lines()
            .filter_map(|line| serde_json::from_str::<Map<String, Value>>(line).ok())
            .filter(|record| {
                record
                    .get("level")
                    .and_then(Value::as_str)
                    .is_some_and(|level| level.eq_ignore_ascii_case("warn"))
                    && field(record, "held_by").and_then(Value::as_str) == Some(held_by)
            })
            .collect()
    }
}

/// A field of a log record: beside `message`, or in `fields`.
fn field<'a>(record: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    record
        .get(name)
        .or_else(|| record.get("fields").and_then(|f| f.get(name)))
}

/// A tool of callgate's, answered within [`LIMIT`] and not an error.
async fn call(client: &Client, tool: &str, arguments: Value) -> CallToolResult {
    let Value::Object(map) = arguments else {
        panic!("arguments must be an object")
    };
    let result = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(map)),
    )
    .await
    .unwrap_or_else(|_| panic!("{tool} was not answered within {LIMIT:?}"))
    .expect("a tool result, not a protocol error");
    assert_ne!(result.is_error, Some(true), "{tool}: {result:?}");
    result
}

/// One direct call of `svc.note`.
async fn note(client: &Client) {
    call(
        client,
        "call_tool",
        json!({"tool": "svc.note", "arguments": {}}),
    )
    .await;
}

/// One script that calls `svc.<tool>` `times` times.
async fn script(client: &Client, tool: &str, times: u64) {
    let code = format!("for _ in range({times}):\n    svc.{tool}()\nprint(\"done\")\n");
    call(client, "execute_code", json!({"code": code})).await;
}

/// The `-wal` file's checkpoint sequence, which each restart moves on;
/// `None` without a header.
fn wal_checkpoint_sequence(wal: &Path) -> Option<u32> {
    let bytes = std::fs::read(wal).ok()?;
    let field = bytes.get(12..16)?;
    Some(u32::from_be_bytes(field.try_into().ok()?))
}

/// The bytes of pages the WAL holds now: its frames after the 32-byte
/// header whose salts are the header's.
fn wal_in_use(wal: &Path) -> u64 {
    let Ok(bytes) = std::fs::read(wal) else {
        return 0;
    };
    let Some(header) = bytes.get(..32) else {
        return 0;
    };
    let page = u64::from(u32::from_be_bytes(
        header[8..12].try_into().expect("four bytes"),
    ));
    let salts = &header[16..24];
    let frame = usize::try_from(24 + page).expect("a frame's size");
    let mut frames = 0;
    let mut at = 32;
    while bytes.get(at + 8..at + 16) == Some(salts) && at + frame <= bytes.len() {
        frames += 1;
        at += frame;
    }
    frames * page
}

/// Waits until the WAL's checkpoint sequence is no longer `before`,
/// making a call of `client`'s every 200 ms when one is given, so a task
/// that waits for a commit gets one.
async fn restarted(setup: &Setup, before: Option<u32>, client: Option<&Client>, after: &str) {
    let deadline = Instant::now() + WITHIN;
    while wal_checkpoint_sequence(&setup.wal()) == before {
        assert!(
            Instant::now() < deadline,
            "the WAL did not restart within {WITHIN:?} after {after}"
        );
        if let Some(client) = client {
            note(client).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// A read-only pool on the store, through its WAL.
async fn reader(journal: &Path) -> sqlx::SqlitePool {
    sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(journal))
        .await
        .expect("open the store")
}

/// The closes `wal_restart`'s row counts (criterion 18), read through the
/// WAL; 0 before its first count.
async fn closes(journal: &Path) -> i64 {
    let pool = reader(journal).await;
    let closes: Option<i64> = sqlx::query_scalar("SELECT closes FROM wal_restart WHERE id = 1")
        .fetch_optional(&pool)
        .await
        .expect("wal_restart's row");
    pool.close().await;
    closes.unwrap_or(0)
}

/// The decisions about `svc.<tool>` the store holds, read through the WAL.
async fn decisions(journal: &Path, tool: &str) -> i64 {
    let pool = reader(journal).await;
    let count = sqlx::query_scalar(
        "SELECT count(*) FROM journal_entries
         WHERE kind = 'decision' AND json_extract(data, '$.tool') = ?",
    )
    .bind(format!("svc.{tool}"))
    .fetch_one(&pool)
    .await
    .expect("the decisions");
    pool.close().await;
    count
}

/// The decisions about `svc.<tool>` in `journal.db` alone: a copy of the
/// file without its `-wal`, so only what a checkpoint has copied. A copy
/// with no journal yet holds none.
async fn decisions_in_journal_db(setup: &Setup, tool: &str) -> i64 {
    let copy = tempfile::tempdir().expect("dir");
    let file = copy.path().join("copy.db");
    std::fs::copy(setup.journal(), &file).expect("copy journal.db");
    let pool = reader(&file).await;
    let count = sqlx::query_scalar(
        "SELECT count(*) FROM journal_entries
         WHERE kind = 'decision' AND json_extract(data, '$.tool') = ?",
    )
    .bind(format!("svc.{tool}"))
    .fetch_one(&pool)
    .await;
    pool.close().await;
    match count {
        Ok(count) => count,
        Err(error) if error.to_string().contains("no such table") => 0,
        Err(error) => panic!("the copy of journal.db: {error}"),
    }
}

/// Every run's chain verifies, the store opened as a restarted `serve`
/// opens it.
async fn every_chain_verifies(journal: &Path, after: &str) {
    use callgate_journal::Store as _;
    let store = callgate_journal::SqliteStore::open(journal)
        .await
        .unwrap_or_else(|e| panic!("{after}: the journal does not reopen: {e}"));
    let pool = reader(journal).await;
    let runs: Vec<String> = sqlx::query_scalar("SELECT DISTINCT run_id FROM journal_entries")
        .fetch_all(&pool)
        .await
        .expect("the run ids");
    pool.close().await;
    assert!(!runs.is_empty(), "{after}: no run in the journal");
    for run in &runs {
        let entries = store.entries(run).await.expect("a run's entries");
        callgate_journal::verify_chain(&entries)
            .unwrap_or_else(|error| panic!("{after}: run {run}'s chain: {error}"));
    }
    store.close().await;
}

/// #378, criterion 8: with the task held inside a checkpoint, direct calls
/// are still answered, and their records are in the store: through the
/// WAL, and not yet in `journal.db`. A task that took the write turn for
/// its checkpoint, or a pool connection a call needs, would hold them up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_calls_are_answered_while_the_task_is_inside_a_checkpoint() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["checkpoint"]).await;
    note(&serve.client).await;
    setup.held("checkpoint").await;

    for _ in 0..20 {
        note(&serve.client).await;
    }
    assert_eq!(
        decisions(&setup.journal(), "note").await,
        21,
        "every answered call's decision is in the store"
    );
    assert_eq!(
        decisions_in_journal_db(&setup, "note").await,
        0,
        "a decision reached journal.db while the task was held before its checkpoint"
    );

    setup.release("checkpoint");
    serve.stop().await;
}

/// #378, criterion 9: with the task held after a checkpoint that copied
/// the whole WAL, before its restart write, the next call's commit
/// restarts the WAL itself (SQLite's own fallback) and is answered. Once
/// the task goes on, nothing waits on the write turn: later calls are
/// answered too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_call_restarts_the_wal_itself_while_the_task_waits_to() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["restart_write"]).await;
    note(&serve.client).await;
    setup.held("restart_write").await;

    let before = wal_checkpoint_sequence(&setup.wal()).expect("a WAL header");
    note(&serve.client).await;
    assert_eq!(
        wal_checkpoint_sequence(&setup.wal()),
        Some(before.wrapping_add(1)),
        "the call's commit did not restart the WAL"
    );

    setup.release("restart_write");
    for _ in 0..5 {
        note(&serve.client).await;
    }
    assert_eq!(decisions(&setup.journal(), "note").await, 7);
    serve.stop().await;
}

/// #378, criterion 10 (Case 2): with the task stopped, the WAL grows past
/// B, and the commit that finds it past B runs one checkpoint under the
/// write turn, with the restart write: the WAL restarts once, and only
/// once it passed B; the event is logged once (`held_by = writers`, the
/// WAL's size in `wal_bytes`); and the WAL in use is under B after it.
/// Every call is answered meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_past_b_with_the_task_stopped_one_commit_checkpoints_under_the_turn() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["trigger"]).await;
    note(&serve.client).await;
    setup.held("trigger").await;

    let first = wal_checkpoint_sequence(&setup.wal()).expect("a WAL header");
    let mut in_use = wal_in_use(&setup.wal());
    let mut scripts = 0;
    while wal_checkpoint_sequence(&setup.wal()) == Some(first) {
        assert!(
            in_use <= WAL_BOUND,
            "the WAL holds {in_use} bytes, past B, and no commit checkpointed it"
        );
        script(&serve.client, "blob", 1).await;
        scripts += 1;
        assert!(scripts < 64, "the WAL never restarted");
        // The script's records are committed by the journal's writer as it
        // answers, and Case 2 runs after that commit, under its turn (the
        // ruling of 22 Dec, 22:36): a read at the answer can come before
        // it. So wait, up to the hang bound, until the WAL has restarted
        // or is in use at most B; one that stays past B fails here.
        let deadline = Instant::now() + WITHIN;
        while wal_checkpoint_sequence(&setup.wal()) == Some(first)
            && wal_in_use(&setup.wal()) > WAL_BOUND
        {
            assert!(
                Instant::now() < deadline,
                "the WAL stayed past B for {WITHIN:?} after a commit and did not restart"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if wal_checkpoint_sequence(&setup.wal()) == Some(first) {
            in_use = wal_in_use(&setup.wal());
        }
    }
    assert!(
        in_use + BLOB + (1 << 20) > WAL_BOUND,
        "the WAL restarted at {in_use} bytes and one script, before it passed B"
    );
    assert_eq!(
        wal_checkpoint_sequence(&setup.wal()),
        Some(first.wrapping_add(1)),
        "more than one restart"
    );
    assert!(
        wal_in_use(&setup.wal()) < WAL_BOUND,
        "the WAL is past B after the checkpoint"
    );

    let warned = serve.warnings("writers");
    assert_eq!(
        warned.len(),
        1,
        "the Case 2 checkpoint is logged once: {warned:?}"
    );
    let bytes = field(&warned[0], "wal_bytes").and_then(Value::as_u64);
    assert!(
        bytes.is_some_and(|b| b > WAL_BOUND),
        "the event names the WAL's size past B: {warned:?}"
    );
    note(&serve.client).await;
    // The task, held at `trigger` all along, goes on, so `serve` can stop
    // it as it exits.
    setup.release("trigger");
    serve.stop().await;
}

/// The WAL's size at which the task closes a cycle under the write turn,
/// R (data.md; the second ruling on #378).
const WAL_CLOSE: u64 = 16 << 20;

/// A read transaction of the test's own on the store, begun now: its read
/// mark is the WAL's frames at this moment, so no checkpoint copies past
/// it and no writer restarts the WAL while it is held.
struct Snapshot {
    pool: sqlx::SqlitePool,
    transaction: sqlx::Transaction<'static, sqlx::Sqlite>,
}

impl Snapshot {
    async fn begin(journal: &Path) -> Snapshot {
        let pool = reader(journal).await;
        let mut transaction = pool.begin().await.expect("a read transaction");
        let _: i64 = sqlx::query_scalar("SELECT count(*) FROM journal_entries")
            .fetch_one(&mut *transaction)
            .await
            .expect("a snapshot");
        Snapshot { pool, transaction }
    }

    async fn let_go(self) {
        self.transaction
            .rollback()
            .await
            .expect("the reader lets go");
        self.pool.close().await;
    }
}

/// Waits until `stage`, held at every hit, has been let go: its `-held`
/// and `-release` files are gone.
async fn gone_on(setup: &Setup, stage: &str) {
    let held = setup.holds().join(format!("{stage}-held"));
    let release = setup.holds().join(format!("{stage}-release"));
    let deadline = Instant::now() + WITHIN;
    while held.exists() || release.exists() {
        assert!(
            Instant::now() < deadline,
            "the task did not go on from `{stage}`"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// #378, criterion 10a: the close at R. A reader of the test's own is held
/// across every checkpoint, begun while frames are not yet copied and
/// before a write, so each checkpoint copies only up to it and none copies
/// the whole WAL (as writes during a checkpoint do under load; the ruling
/// of 22 Dec, 22:36). Nothing restarts the WAL meanwhile. While the WAL in
/// use is at or under R the task never takes the write turn: it reaches
/// neither `close` nor `restart_write`, the stages before each place it
/// takes the turn, and the WAL does not restart. Once the WAL is past R
/// the task goes to close the cycle: at `close` the test lets its reader
/// go, the tail checkpoint copies everything, and the restart write
/// restarts the WAL exactly once, under R after it. Nothing is logged as a
/// warning (a close is counted, criterion 18).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_with_writes_inside_every_checkpoint_the_task_closes_the_cycle_once_at_r() {
    let setup = Setup::new();
    // `restart_write` never holds here: its `-held` file only says the task
    // reached it. `checkpointed` and `close` hold at every hit.
    setup.release("restart_write");
    let serve = setup
        .serve(
            "serve",
            &["checkpoint", "checkpointed", "close", "restart_write"],
        )
        .await;
    let held = |stage: &str| setup.holds().join(format!("{stage}-held")).exists();
    note(&serve.client).await;
    // The task's first checkpoint waits. The note's frames are not copied,
    // so the first reader gets a read mark; a write after it leaves frames
    // past that mark, which the checkpoint cannot copy.
    setup.held("checkpoint").await;
    let mut snapshot = Some(Snapshot::begin(&setup.journal()).await);
    note(&serve.client).await;
    setup.release("checkpoint");

    let first = wal_checkpoint_sequence(&setup.wal()).expect("a WAL header");
    let mut past_r = false;
    let mut checkpoints = 0;
    loop {
        // The next checkpoint has returned, or the task is about to close.
        let deadline = Instant::now() + WITHIN;
        while !held("checkpointed") && !held("close") {
            assert_eq!(
                wal_checkpoint_sequence(&setup.wal()),
                Some(first),
                "the WAL restarted with no close"
            );
            assert!(
                Instant::now() < deadline,
                "no checkpoint returned within {WITHIN:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        if held("close") {
            break;
        }
        checkpoints += 1;
        assert!(checkpoints < 200, "the task never went to close the cycle");
        let in_use = wal_in_use(&setup.wal());
        assert!(
            !held("restart_write"),
            "the task went to its restart write with a reader holding frames"
        );
        assert_eq!(
            wal_checkpoint_sequence(&setup.wal()),
            Some(first),
            "the WAL restarted with no close"
        );
        past_r = in_use > WAL_CLOSE;
        // In this order: a reader begun while frames are uncopied, then a
        // write past its mark, then the last reader let go, then the task.
        let next = Snapshot::begin(&setup.journal()).await;
        script(&serve.client, "blob", 1).await;
        if let Some(last) = snapshot.replace(next) {
            last.let_go().await;
        }
        setup.release("checkpointed");
        gone_on(&setup, "checkpointed").await;
    }
    assert!(
        past_r,
        "the task went to take the write turn with the WAL in use not past R"
    );
    assert!(
        !held("restart_write"),
        "the task went to its restart write before its close"
    );

    // The close: the reader goes, so the tail checkpoint, under the turn,
    // copies everything; the restart write restarts the WAL.
    if let Some(last) = snapshot.take() {
        last.let_go().await;
    }
    setup.release("close");
    gone_on(&setup, "close").await;
    setup.held("checkpointed").await;
    setup.release("checkpointed");
    gone_on(&setup, "checkpointed").await;
    restarted(&setup, Some(first), None, "the close").await;
    assert_eq!(
        closes(&setup.journal()).await,
        1,
        "the WAL restarted, but not by one close"
    );
    assert!(
        !held("close"),
        "the task went to close again after its restart"
    );
    assert_eq!(
        wal_checkpoint_sequence(&setup.wal()),
        Some(first.wrapping_add(1)),
        "the close restarts the WAL once"
    );
    assert!(
        wal_in_use(&setup.wal()) < WAL_CLOSE,
        "the WAL is past R after the close"
    );
    for held_by in ["reader", "writers"] {
        let warned = serve.warnings(held_by);
        assert!(warned.is_empty(), "a close is no warning: {warned:?}");
    }
    serve.kill().await;
}

/// The hits of a stage held at every hit, each let go at once, counted.
struct EveryHit {
    hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl EveryHit {
    fn start(setup: &Setup, stage: &str) -> EveryHit {
        let held = setup.holds().join(format!("{stage}-held"));
        let release = setup.holds().join(format!("{stage}-release"));
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&hits);
        let task = tokio::spawn(async move {
            loop {
                // A hit holds until its release; the task then removes
                // both files before the next hit can make `-held` again.
                if held.exists() && !release.exists() {
                    counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    std::fs::write(&release, b"").expect("release");
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });
        EveryHit { hits, task }
    }

    fn hits(&self) -> usize {
        self.hits.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// After a commit past the count trigger: direct calls of `svc.note`
    /// until there have been more than `than` hits. The task reads the
    /// WAL's size for its count trigger on the first commit after a
    /// checkpoint began and on every 16th (`BOUND_EVERY`); one script's
    /// commits can be fewer, so the calls make the commits it reads on.
    ///
    /// With `no_close`, the task must not go to close meanwhile: a close
    /// held at its stage stops the checkpoints this waits for, so it is
    /// looked for at each step.
    async fn count_trigger(&self, client: &Client, than: usize, no_close: Option<&Path>) {
        let deadline = Instant::now() + WITHIN;
        while self.hits() <= than {
            if let Some(close) = no_close {
                assert!(
                    !close.exists(),
                    "the task went to close again before a quiet interval had passed"
                );
            }
            assert!(
                Instant::now() < deadline,
                "no checkpoint within {WITHIN:?} of writes past the count trigger"
            );
            note(client).await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Waits until there have been more than `than` hits.
    async fn more_than(&self, than: usize, after: &str) {
        let deadline = Instant::now() + WITHIN;
        while self.hits() <= than {
            assert!(
                Instant::now() < deadline,
                "no checkpoint within {WITHIN:?} after {after}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

impl Drop for EveryHit {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// #378, criterion 10b: a close that cannot finish is not tried again at
/// once. A reader holds frames while the WAL in use is between R and B,
/// and writes go on. The task's first close finds the tail not fully
/// copied: no restart write, and the turn given back. Then, however many
/// count triggers fire and background checkpoints run, it does not go to
/// close again until one quiet interval has passed. The `quiet` stage
/// stands for that interval: held, it has not passed; released, it has.
/// Once it has, the next close comes, and with the reader gone it restarts
/// the WAL. Every call is answered throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_close_a_reader_keeps_from_finishing_waits_a_quiet_interval_to_try_again() {
    let setup = Setup::new();
    setup.release("restart_write");
    let serve = setup
        .serve(
            "serve",
            &["quiet", "checkpointed", "close", "restart_write"],
        )
        .await;
    let held = |stage: &str| setup.holds().join(format!("{stage}-held")).exists();
    let checkpoints = EveryHit::start(&setup, "checkpointed");
    note(&serve.client).await;
    // With `quiet` held, no quiet trigger fires, and one note is far below
    // the count trigger: its frames are not copied, so this reader holds
    // them.
    let snapshot = Snapshot::begin(&setup.journal()).await;
    let first = wal_checkpoint_sequence(&setup.wal()).expect("a WAL header");

    // Past R: the first close, which the reader keeps from finishing.
    let mut scripts = 0;
    while !held("close") {
        let in_use = wal_in_use(&setup.wal());
        assert!(
            in_use < WAL_BOUND - 3 * BLOB,
            "the WAL is in use at {in_use} bytes and the task never went to close"
        );
        let before = checkpoints.hits();
        script(&serve.client, "blob", 1).await;
        scripts += 1;
        assert!(scripts < 12, "the task never went to close past R");
        checkpoints.count_trigger(&serve.client, before, None).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let at_close = wal_in_use(&setup.wal());
    assert!(
        at_close > WAL_CLOSE,
        "a close at {at_close} bytes, not past R"
    );
    let before = checkpoints.hits();
    setup.release("close");
    gone_on(&setup, "close").await;
    checkpoints.more_than(before, "the close's tail").await;
    assert!(
        !held("restart_write"),
        "a close whose tail did not copy everything made its restart write"
    );
    // The close counts itself in one small write after its tail, still
    // under the turn.
    let deadline = Instant::now() + WITHIN;
    while closes(&setup.journal()).await < 1 {
        assert!(
            Instant::now() < deadline,
            "the close was not counted within {WITHIN:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        closes(&setup.journal()).await,
        1,
        "the close is counted once"
    );
    assert_eq!(
        wal_checkpoint_sequence(&setup.wal()),
        Some(first),
        "the WAL restarted with a reader holding frames"
    );

    // Count triggers and background checkpoints go on; no second close
    // before the quiet interval has passed.
    let close_held = setup.holds().join("close-held");
    assert!(
        !close_held.exists(),
        "the task went to close again before a quiet interval had passed"
    );
    let after_close = checkpoints.hits();
    for _ in 0..5 {
        let before = checkpoints.hits();
        script(&serve.client, "blob", 1).await;
        checkpoints
            .count_trigger(&serve.client, before, Some(&close_held))
            .await;
        assert!(
            !held("close"),
            "the task went to close again before a quiet interval had passed"
        );
        assert!(
            wal_in_use(&setup.wal()) < WAL_BOUND,
            "the WAL passed B, which is Case 1's, not this test's"
        );
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !held("close"),
        "the task went to close again before a quiet interval had passed"
    );
    assert!(
        checkpoints.hits() >= after_close + 5,
        "fewer background checkpoints than count triggers after the close"
    );
    assert!(
        !held("restart_write"),
        "a restart write with a reader holding frames"
    );
    assert_eq!(
        closes(&setup.journal()).await,
        1,
        "a second close before a quiet interval had passed"
    );

    // The quiet interval passes: the next close comes; with the reader gone
    // it finishes, and the WAL restarts.
    setup.release("quiet");
    let deadline = Instant::now() + WITHIN;
    while !held("close") {
        assert!(
            Instant::now() < deadline,
            "no close within {WITHIN:?} once the quiet interval had passed"
        );
        note(&serve.client).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    snapshot.let_go().await;
    setup.release("close");
    gone_on(&setup, "close").await;
    restarted(&setup, Some(first), None, "the second close").await;
    assert_eq!(
        closes(&setup.journal()).await,
        2,
        "the WAL restarted, but not by the second close"
    );
    assert!(
        wal_in_use(&setup.wal()) < WAL_CLOSE,
        "the WAL is past R after the close"
    );
    for held_by in ["reader", "writers"] {
        let warned = serve.warnings(held_by);
        assert!(warned.is_empty(), "no warning under B: {warned:?}");
    }
    drop(checkpoints);
    serve.kill().await;
}

/// #378, criterion 11 (Case 1): a reader holds a snapshot while the WAL
/// passes B. One warning (`held_by = reader`, the WAL's size in
/// `wal_bytes`), and writes go on. More writes past B warn no more. Once
/// the reader lets go and the WAL has restarted under B, the warning is
/// armed again: a reader that holds it past B again is warned about again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_reader_holding_the_wal_past_b_is_warned_about_once_until_it_restarts() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &[]).await;
    note(&serve.client).await;

    for round in 1..=2 {
        let pool = reader(&setup.journal()).await;
        let mut snapshot = pool.begin().await.expect("a read transaction");
        let _: i64 = sqlx::query_scalar("SELECT count(*) FROM journal_entries")
            .fetch_one(&mut *snapshot)
            .await
            .expect("a snapshot");
        let mut scripts = 0;
        while wal_in_use(&setup.wal()) <= WAL_BOUND + 4 * BLOB {
            script(&serve.client, "blob", 2).await;
            scripts += 1;
            assert!(scripts < 64, "round {round}: the WAL never passed B");
        }
        let warned = serve.warnings("reader");
        assert_eq!(
            warned.len(),
            round,
            "round {round}: one warning per time a reader holds the WAL past B: {warned:?}"
        );
        let bytes = field(&warned[round - 1], "wal_bytes").and_then(Value::as_u64);
        assert!(
            bytes.is_some_and(|b| b > WAL_BOUND),
            "round {round}: the warning names the WAL's size past B: {warned:?}"
        );

        let before = wal_checkpoint_sequence(&setup.wal());
        snapshot.rollback().await.expect("the reader lets go");
        pool.close().await;
        restarted(&setup, before, Some(&serve.client), "the reader let go").await;
        let deadline = Instant::now() + WITHIN;
        while wal_in_use(&setup.wal()) >= WAL_BOUND {
            assert!(
                Instant::now() < deadline,
                "round {round}: the WAL stays past B"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    serve.stop().await;
}

/// #378, criterion 16, the older case (#131; the architect's ruling of 22
/// Dec, 22:36, on builder 3's third change): a client that goes away right
/// after a call, with no hold anywhere, and `serve` exits with 0 and leaves
/// neither `-wal` nor `-shm`. Before #378 `serve` never closed its pending
/// tools' pool, so whichever connection closed last decided whether the
/// files went. Five times, each on a store of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_client_that_goes_away_right_after_a_call_leaves_no_wal_or_shm() {
    for time in 1..=5 {
        let setup = Setup::new();
        let serve = setup.serve("serve", &[]).await;
        note(&serve.client).await;
        serve.stop().await;
        let left: Vec<&str> = ["journal.db-wal", "journal.db-shm"]
            .into_iter()
            .filter(|file| setup.path().join(file).exists())
            .collect();
        assert!(
            left.is_empty(),
            "time {time}: serve exited and left {left:?} beside journal.db"
        );
    }
}

/// SQLite's checkpoint lock, `WAL_CKPT_LOCK` in wal.c: lock 1 of the
/// WAL's, which the unix VFS takes on byte `UNIX_SHM_BASE` (120) + 1 of the
/// `-shm` file. A checkpoint holds it, exclusively, while it runs; a
/// PASSIVE checkpoint that finds it held is busy at once.
const WAL_CKPT_LOCK_BYTE: i64 = 121;

/// Takes `WAL_CKPT_LOCK` on `shm` for this process, as another process's
/// checkpoint in progress holds it, until the file is dropped. (An fcntl
/// lock never conflicts within its own process, so the store's
/// connections in this process must stay closed meanwhile.)
fn take_checkpoint_lock(shm: &Path) -> std::fs::File {
    use nix::fcntl::{FcntlArg, fcntl};
    use nix::libc;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(shm)
        .expect("the -shm file");
    let lock = libc::flock {
        l_type: libc::F_WRLCK as _,
        l_whence: libc::SEEK_SET as _,
        l_start: WAL_CKPT_LOCK_BYTE,
        l_len: 1,
        l_pid: 0,
    };
    fcntl(&file, FcntlArg::F_SETLK(&lock)).expect("WAL_CKPT_LOCK is free");
    file
}

/// `wal_checkpoint(PASSIVE)` from another process (this test binary,
/// running [`checkpoint_probe`]): whether it was busy.
fn a_checkpoint_is_busy(journal: &Path) -> bool {
    let output = std::process::Command::new(std::env::current_exe().expect("this binary"))
        .args([
            "checkpoints::checkpoint_probe",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env("CALLGATE_378_PROBE", journal)
        .output()
        .expect("run the probe");
    let stdout = String::from_utf8_lossy(&output.stdout);
    match stdout.lines().find_map(|l| l.strip_prefix("probe busy=")) {
        Some("1") => true,
        Some("0") => false,
        _ => panic!(
            "the probe said nothing: {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        ),
    }
}

/// Not a test: the process [`a_checkpoint_is_busy`] starts, so that a
/// checkpoint is tried from another process than the one that holds
/// `WAL_CKPT_LOCK`. Without `CALLGATE_378_PROBE` it does nothing.
#[tokio::test]
#[ignore = "a helper process of the two-serves test (#378), not a test"]
async fn checkpoint_probe() {
    use sqlx::Row as _;
    let Some(journal) = std::env::var_os("CALLGATE_378_PROBE") else {
        return;
    };
    let pool = reader(Path::new(&journal)).await;
    let row = sqlx::query("PRAGMA wal_checkpoint(PASSIVE)")
        .fetch_one(&pool)
        .await
        .expect("the checkpoint");
    println!("probe busy={}", row.get::<i64, _>(0));
    pool.close().await;
}

/// #378, criterion 13: two `serve` processes on one store, each with its
/// checkpoint task. While another process's checkpoint is in progress
/// (this test holds `WAL_CKPT_LOCK`, as that checkpoint would), each
/// task's checkpoint is busy and both `serve`s keep answering; once it is
/// over, a later trigger checkpoints, with no new call, and the WAL
/// restarts. Over 50,000 records, written by both at once, the WAL stays
/// under B.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_two_serves_on_one_store_keep_answering_and_the_wal_under_b() {
    let setup = Setup::new();
    let one = setup.serve("one", &[]).await;
    let two = setup.serve("two", &[]).await;
    note(&one.client).await;
    note(&two.client).await;

    let lock = take_checkpoint_lock(&setup.path().join("journal.db-shm"));
    assert!(
        a_checkpoint_is_busy(&setup.journal()),
        "holding WAL_CKPT_LOCK did not make another process's checkpoint busy"
    );
    let before = wal_checkpoint_sequence(&setup.wal());
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        note(&one.client).await;
        note(&two.client).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        wal_checkpoint_sequence(&setup.wal()),
        before,
        "the WAL restarted while another checkpoint was in progress"
    );
    drop(lock);
    // No call after it: the WAL left behind by the busy checkpoints is the
    // quiet trigger's to checkpoint, and the task's restart write restarts
    // it. (Today a call's own autocheckpoint would.)
    restarted(&setup, before, None, "the other checkpoint ended").await;

    let records = || async {
        let pool = reader(&setup.journal()).await;
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM journal_entries")
            .fetch_one(&pool)
            .await
            .expect("the records");
        pool.close().await;
        count
    };
    let mut most = 0;
    while records().await < 50_000 {
        tokio::join!(
            script(&one.client, "note", 500),
            script(&two.client, "note", 500)
        );
        most = most.max(wal_in_use(&setup.wal()));
        assert!(most < WAL_BOUND, "the WAL holds {most} bytes, past B");
    }
    one.stop().await;
    two.stop().await;
}

/// #378, criterion 14: one commit, then nothing. Once the task's clock has
/// moved by the quiet time, the WAL is checkpointed and the record is in
/// `journal.db`. The test steps the clock (the `quiet` hold's release)
/// instead of sleeping, and nothing else checkpoints before that step.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_commit_then_quiet_is_checkpointed_when_the_clock_moves() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["quiet"]).await;
    note(&serve.client).await;
    setup.held("quiet").await;
    assert_eq!(
        decisions_in_journal_db(&setup, "note").await,
        0,
        "checkpointed before the quiet time had passed"
    );

    setup.release("quiet");
    let deadline = Instant::now() + WITHIN;
    while decisions_in_journal_db(&setup, "note").await != 1 {
        assert!(
            Instant::now() < deadline,
            "the record did not reach journal.db within {WITHIN:?} of the quiet time"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    serve.stop().await;
}

/// Where criterion 15 kills `serve`.
#[derive(Debug, Clone, Copy)]
enum Kill {
    /// After records were committed, before any checkpoint.
    BeforeACheckpoint,
    /// While a checkpoint copies a WAL of 16 MiB into `journal.db`.
    InsideACheckpoint,
    /// After a checkpoint that copied the whole WAL, before the restart
    /// write.
    BeforeTheRestartWrite,
    /// Inside the restart write, before its commit.
    InsideTheRestartWrite,
}

/// #378, criterion 15: a `serve` killed between a record's commit and the
/// next checkpoint, inside a checkpoint, or around and inside the restart
/// write loses no record: every answered call's decision is in the store
/// and every run's chain verifies, both after the kill and after `serve`
/// has run again on the store.
#[rstest]
#[case::before_a_checkpoint(Kill::BeforeACheckpoint)]
#[case::inside_a_checkpoint(Kill::InsideACheckpoint)]
#[case::before_the_restart_write(Kill::BeforeTheRestartWrite)]
#[case::inside_the_restart_write(Kill::InsideTheRestartWrite)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_serve_killed_around_a_checkpoint_loses_no_record(#[case] kill: Kill) {
    let setup = Setup::new();
    let stage = match kill {
        Kill::BeforeACheckpoint | Kill::InsideACheckpoint => "checkpoint",
        Kill::BeforeTheRestartWrite => "restart_write",
        Kill::InsideTheRestartWrite => "restart_commit",
    };
    let serve = setup.serve("serve", &[stage]).await;
    let blobs = match kill {
        Kill::InsideACheckpoint => 4,
        _ => 0,
    };
    if blobs > 0 {
        script(&serve.client, "blob", blobs).await;
    }
    for _ in 0..3 {
        note(&serve.client).await;
    }
    setup.held(stage).await;

    if let Kill::InsideACheckpoint = kill {
        // The copy into journal.db has begun once the file changes.
        let size = |p: &Path| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        let before = size(&setup.journal());
        setup.release(stage);
        let deadline = Instant::now() + WITHIN;
        while size(&setup.journal()) == before {
            assert!(
                Instant::now() < deadline,
                "the checkpoint never wrote journal.db"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    serve.kill().await;

    let after = format!("{kill:?}");
    every_chain_verifies(&setup.journal(), &after).await;
    assert_eq!(decisions(&setup.journal(), "note").await, 3, "{after}");
    assert_eq!(
        decisions(&setup.journal(), "blob").await,
        i64::try_from(blobs).expect("a count"),
        "{after}"
    );

    let again = setup.serve("again", &[]).await;
    note(&again.client).await;
    again.stop().await;
    let after = format!("{kill:?}, then serve again");
    every_chain_verifies(&setup.journal(), &after).await;
    assert_eq!(decisions(&setup.journal(), "note").await, 4, "{after}");
}

/// #378, criterion 16: at shutdown the task is stopped with a checkpoint
/// in flight allowed to finish: `serve` does not exit while the task is
/// held inside a checkpoint, and once it goes on, `serve` exits 0 and
/// leaves no `-wal` and no `-shm` (#131), every record in `journal.db`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_shutdown_lets_a_checkpoint_in_flight_finish_and_leaves_no_wal() {
    let setup = Setup::new();
    let Serve {
        mut child, client, ..
    } = setup.serve("serve", &["checkpoint"]).await;
    note(&client).await;
    setup.held("checkpoint").await;

    drop(client);
    // Shutdown has begun; the checkpoint in flight holds it. (Slower than
    // this, an exit that does not wait would go unseen here, never the
    // reverse.)
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "serve exited while its checkpoint task was inside a checkpoint"
    );
    setup.release("checkpoint");
    let status = tokio::time::timeout(LIMIT, child.wait())
        .await
        .expect("serve exits once the checkpoint is done")
        .expect("serve's status");
    assert!(status.success(), "serve: {status}");
    for leftover in ["journal.db-wal", "journal.db-shm"] {
        assert!(
            !setup.path().join(leftover).exists(),
            "{leftover} is left after shutdown"
        );
    }
    assert_eq!(decisions_in_journal_db(&setup, "note").await, 1);
}
