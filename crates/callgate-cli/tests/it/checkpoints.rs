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
//!   own on `serve`'s store. A restart is seen as the first salt in the
//!   `-wal` header (bytes 16 to 19) moving on: SQLite adds 1 to it at every
//!   restart, whichever connection makes it, where the checkpoint sequence
//!   (bytes 12 to 15) is the restarting connection's own count (#472). The
//!   WAL in use is its frames whose
//!   salts are the header's. A record "in `journal.db`" is in a copy of
//!   `journal.db` alone, without its `-wal`, read while no checkpoint
//!   wrote the file: SQLite's own counters in the `-shm` tell (#456).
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

/// The most one call, one script or one exit may take: a hang bound only,
/// inside nextest's 300 s for a test (600 s for the row of two `serve`s,
/// which makes many). A call that waits for something that
/// never comes, such as a lock the test holds, meets it at any size, and
/// none that is only slow on a loaded machine does (#736).
const LIMIT: Duration = Duration::from_secs(240);

/// The most a test waits for the task to reach a stage it holds at, or
/// for the WAL to restart: a hang bound only, far past the 1 s quiet
/// trigger on a loaded machine.
const WITHIN: Duration = Duration::from_secs(60);

/// The WAL's bound B (data.md, #378).
const WAL_BOUND: u64 = 64 << 20;

/// B for a test that takes the WAL past it and is not about its size
/// ([`Setup::small_bound`], #488): 4 blobs, not 16.
const SMALL_BOUND: u64 = WAL_BOUND / 4;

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
    /// B as its `serve` has it, when not the product's.
    bound: Option<u64>,
}

/// A running `serve --stdio --json`, its log in a file of its own.
struct Serve {
    child: Child,
    client: Client,
    log: PathBuf,
}

impl Setup {
    fn new() -> Setup {
        Setup::with_durability("process")
    }

    /// A project whose journal has `durability = <durability>`.
    fn with_durability(durability: &str) -> Setup {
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
             [journal]\nstore = {journal:?}\ndurability = {durability:?}\nrecord_results = true\n\n\
             [limits]\ncalls_per_run = 2000\nresult_kb = 8192\nrun_results_mb = 1024\n\n\
             [execute.limits]\nwall_ms = 600000\n\n\
             [secrets]\nbackend = \"env\"\n\n\
             [server.svc]\ncommand = {:?}\nargs = {:?}\n\n\
             [[rule]]\nid      = \"all\"\nverdict = \"allow\"\n",
            svc.program().display().to_string(),
            svc.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup {
            dir,
            _svc: svc,
            bound: None,
        }
    }

    /// A project whose `serve` has B at [`SMALL_BOUND`], and R and the
    /// `-wal` file's limit a quarter of the product's too
    /// (`CALLGATE_TEST_WAL_BOUND`, test-hooks builds only): its WAL passes
    /// B after a few writes, so the test does not wait for 64 MiB of them
    /// on a loaded machine (#488).
    fn small_bound() -> Setup {
        Setup {
            bound: Some(SMALL_BOUND),
            ..Setup::new()
        }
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
            .env("TMPDIR", dir)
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
        if let Some(bound) = self.bound {
            command.env("CALLGATE_TEST_WAL_BOUND", bound.to_string());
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

    /// Lets one hit of a stage held at every hit go, and waits until the
    /// task has taken the release: it removes `-held` before `-release`, so
    /// from then on `-held` is the next hit's.
    async fn let_one_go(&self, stage: &str) {
        let release = self.holds().join(format!("{stage}-release"));
        std::fs::write(&release, b"").expect("release");
        let deadline = Instant::now() + WITHIN;
        while release.exists() {
            assert!(
                Instant::now() < deadline,
                "the task did not take `{stage}`'s release within {WITHIN:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Whether the task is held at `stage` now.
    fn holds_at(&self, stage: &str) -> bool {
        self.holds().join(format!("{stage}-held")).exists()
    }

    /// Takes the release of a stage held once away, and its `-held`, so
    /// that the stage holds again at its next hit.
    fn hold_again(&self, stage: &str) {
        for file in ["held", "release"] {
            let _ = std::fs::remove_file(self.holds().join(format!("{stage}-{file}")));
        }
    }

    /// `-shm`, beside the store.
    fn shm(&self) -> PathBuf {
        self.path().join("journal.db-shm")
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

/// The `-wal` header's first salt (#472); `None` without a header. SQLite
/// adds 1 to it at every restart, whichever connection restarts the WAL,
/// so every check of whether the WAL restarted reads it. The header's
/// checkpoint sequence (bytes 12 to 15) is the restarting connection's own
/// count: two connections that each restart the WAL once both write 1, so
/// it tells restarts apart only when one connection makes them all, which
/// is a property of the code under test, not of the test. No test reads it
/// to decide anything; [`WalState`] shows it in failure messages.
fn wal_first_salt(wal: &Path) -> Option<u32> {
    let bytes = std::fs::read(wal).ok()?;
    let field = bytes.get(16..20)?;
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

/// Waits until the WAL's first salt ([`wal_first_salt`]) is no longer
/// `before`: the WAL restarted, whichever connection restarted it,
/// making a call of `client`'s every 200 ms when one is given, so a task
/// that waits for a commit gets one.
async fn restarted(setup: &Setup, before: Option<u32>, client: Option<&Client>, after: &str) {
    let deadline = Instant::now() + WITHIN;
    while wal_first_salt(&setup.wal()) == before {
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

/// Waits until `serve` has logged `n` Case 1 warnings, and no more. One
/// comes at the task's second checkpoint at least a quiet interval after
/// the first that found a reader holding the WAL past B (the second review
/// of #417), not as the WAL passes B; the task checkpoints once a quiet
/// interval while frames are left, with no call needed.
async fn reader_warnings(serve: &Serve, n: usize, what: &str) -> Vec<Map<String, Value>> {
    let deadline = Instant::now() + WITHIN;
    loop {
        let warned = serve.warnings("reader");
        if warned.len() >= n {
            assert_eq!(
                warned.len(),
                n,
                "{what}: one warning per time a reader holds the WAL past B: {warned:?}"
            );
            return warned;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: {n} Case 1 warnings were not logged within {WITHIN:?}: {warned:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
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

/// `wal_restart`'s row once a reader sees a restart write past `before`
/// (its `restart_writes` then), within [`WITHIN`]. The `-wal` header shows
/// a restart as SQLite begins the restart write, before that write commits
/// (#430): a count read when [`restarted`] returns can be the row before
/// it. So what a restart write counts is read from the row that shows it.
/// The restart itself is counted once seen, after the write (#472): from
/// the next count write, or the flush as `serve` stops.
async fn counted_restart_write(setup: &Setup, before: i64, what: &str) -> Counts {
    let deadline = Instant::now() + WITHIN;
    loop {
        let now = counts(&setup.journal()).await;
        if now.restart_writes > before {
            return now;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: the WAL restarted, but no restart write was counted within {WITHIN:?}: {now:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// `wal_restart`'s row once it counts `n` Case 1 warnings, within
/// [`WITHIN`]. A warning is logged as the checkpoint sees the reader, and
/// counted after it, in a write under the turn (#430), so the row read when
/// the log line shows can be the one before it.
async fn counted_warnings(setup: &Setup, n: i64, what: &str) -> Counts {
    let deadline = Instant::now() + WITHIN;
    loop {
        let now = counts(&setup.journal()).await;
        if now.reader_warnings >= n {
            return now;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: {n} Case 1 warnings were logged, but not counted within {WITHIN:?}: {now:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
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
/// with no journal yet holds none. The copy is read while no checkpoint
/// wrote the file ([`sound_copy`]), so a copy SQLite does not find intact
/// is the journal's fault, not the copy's, and fails the test.
async fn decisions_in_journal_db(setup: &Setup, tool: &str) -> i64 {
    let copy = tempfile::tempdir().expect("dir");
    let file = copy.path().join("copy.db");
    std::fs::write(&file, sound_copy(&setup.journal()).await).expect("write the copy");
    let pool = reader(&file).await;
    let intact = integrity(&pool).await;
    let count = sqlx::query_scalar(
        "SELECT count(*) FROM journal_entries
         WHERE kind = 'decision' AND json_extract(data, '$.tool') = ?",
    )
    .bind(format!("svc.{tool}"))
    .fetch_one(&pool)
    .await;
    pool.close().await;
    assert!(
        matches!(&intact, Ok(found) if found == &["ok"]),
        "the copy of journal.db, read while no checkpoint wrote it, is not intact: {intact:?}"
    );
    match count {
        Ok(count) => count,
        Err(error) if error.to_string().contains("no such table") => 0,
        Err(error) => panic!("the copy of journal.db: {error}"),
    }
}

/// What `PRAGMA integrity_check` finds in the store `pool` reads: `["ok"]`
/// when it is intact.
async fn integrity(pool: &sqlx::SqlitePool) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar("PRAGMA integrity_check")
        .fetch_all(pool)
        .await
}

/// `PRAGMA integrity_check` on the store itself, through a reader: on
/// `journal.db` and, while `serve` runs, its WAL (#456).
async fn journal_is_intact(journal: &Path, when: &str) {
    let pool = reader(journal).await;
    let found = integrity(&pool).await;
    pool.close().await;
    assert!(
        matches!(&found, Ok(rows) if rows == &["ok"]),
        "{when}: the journal is not intact: {found:?}"
    );
}

/// `journal`'s bytes, read while no checkpoint wrote them. A copy of a
/// file a checkpoint is writing holds pages from before and after it, and
/// SQLite finds it malformed (builder 1 on #396, 2026-12-23).
///
/// Reading until two reads 5 ms apart were the same, as this did before
/// #456, did not rule that out: a checkpoint writes `journal.db` one page
/// at a time, and under load its thread can stop between two writes for
/// longer than 5 ms, so both reads fall in that gap and match.
///
/// SQLite's own counters tell instead ([`WalIndex`]). A checkpoint sets
/// `nBackfillAttempted` past `nBackfill` before its first write to
/// `journal.db`, and moves `nBackfill` up to it after its last write, its
/// truncation and its sync (`walCheckpoint`, SQLite 3.51). So bytes read
/// between two reads of the wal-index that are the same, with the two
/// counters equal, were read while no checkpoint wrote: none was writing
/// at the first read, and one that began after it moved
/// `nBackfillAttempted` by the second. A WAL restart sets both counters to
/// 0 and changes the salt, so a restart and a checkpoint that brought the
/// counters back to the same values are told apart too.
///
/// The backup API and `VACUUM INTO` read through the WAL, so they would
/// count records only the `-wal` holds. The read lock that keeps
/// checkpoints off `journal.db` (read mark 0) is taken by a reader only
/// once the WAL is wholly copied. Neither gives `journal.db` alone.
///
/// The files are read through [`kept_open`], which never closes them.
async fn sound_copy(journal: &Path) -> Vec<u8> {
    let deadline = Instant::now() + WITHIN;
    loop {
        let before = WalIndex::read(journal);
        let file = kept_open(journal).expect("journal.db is there");
        let bytes = read_all(file).unwrap_or_else(|e| panic!("read journal.db: {e}"));
        let after = WalIndex::read(journal);
        if before == after && !before.checkpointing() {
            return bytes;
        }
        assert!(
            Instant::now() < deadline,
            "a checkpoint was writing journal.db at every copy for {WITHIN:?}: \
             {before:?}, then {after:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A file of the store, opened once and kept open for the rest of the test
/// (one test per process, under nextest); `None` when it is not there.
///
/// A process that closes a file descriptor loses every POSIX lock it holds
/// on that file, through any descriptor, SQLite's own included. A test's
/// reader holding frames in the WAL holds a read lock in the `-shm`, and
/// [`take_checkpoint_lock`] holds one there too: a copy that opened and
/// closed the `-shm` or `journal.db` would let them go. So a file is found
/// by its device and inode through `stat`, which opens nothing, and a
/// descriptor opened for it is never closed.
fn kept_open(path: &Path) -> Option<&'static std::fs::File> {
    use std::collections::HashMap;
    use std::collections::hash_map::Entry;
    use std::os::unix::fs::MetadataExt as _;
    use std::sync::{Mutex, OnceLock};
    static KEPT: OnceLock<Mutex<HashMap<(u64, u64), &'static std::fs::File>>> = OnceLock::new();
    let absent = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(e) if absent(&e) => return None,
        Err(e) => panic!("stat {}: {e}", path.display()),
    };
    let mut kept = KEPT
        .get_or_init(Mutex::default)
        .lock()
        .expect("the kept files");
    if let Some(file) = kept.get(&(meta.dev(), meta.ino())) {
        return Some(file);
    }
    let file: &'static std::fs::File = match std::fs::File::open(path) {
        Ok(file) => Box::leak(Box::new(file)),
        Err(e) if absent(&e) => return None,
        Err(e) => panic!("open {}: {e}", path.display()),
    };
    // The path may name a newer file than the `stat` saw; a second
    // descriptor of a file already kept is kept too (leaked), not closed.
    let meta = file.metadata().expect("a kept file's metadata");
    Some(match kept.entry((meta.dev(), meta.ino())) {
        Entry::Occupied(slot) => slot.get(),
        Entry::Vacant(slot) => slot.insert(file),
    })
}

/// All of `file`, read from its start to its end as it is now.
fn read_all(file: &std::fs::File) -> std::io::Result<Vec<u8>> {
    use std::os::unix::fs::FileExt as _;
    let mut bytes = Vec::new();
    let mut chunk = vec![0u8; 1 << 16];
    loop {
        let offset = u64::try_from(bytes.len()).expect("an offset");
        match file.read_at(&mut chunk, offset)? {
            0 => return Ok(bytes),
            n => bytes.extend_from_slice(&chunk[..n]),
        }
    }
}

/// What a copy of `journal.db` alone needs from the wal-index
/// (`journal.db-shm`; SQLite's walformat.html, "The WAL-Index Header"),
/// read from the file as another process sees it, taking no lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WalIndex {
    /// No `-shm`: no connection has the store open in WAL mode, so nothing
    /// checkpoints. (No test opens a store while it copies one.)
    Absent,
    /// A `-shm` shorter than its header: being set up, nothing copied yet.
    Short {
        /// The file's device and inode.
        file: (u64, u64),
        len: u64,
    },
    /// The header.
    Header {
        /// The file's device and inode: a new `-shm` is a new opening.
        file: (u64, u64),
        /// `aSalt` of the header's first copy (bytes 32 to 39), which
        /// changes at each WAL restart.
        salt: [u8; 8],
        /// `nBackfill` (bytes 96 to 99): the frames checkpoints have
        /// copied into `journal.db`.
        backfill: u32,
        /// `nBackfillAttempted` (bytes 128 to 131): the frames a checkpoint
        /// has begun to copy.
        attempted: u32,
    },
}

impl WalIndex {
    /// The bytes of the header at the start of the `-shm`.
    const HEADER: usize = 136;

    fn read(journal: &Path) -> Self {
        use std::os::unix::fs::{FileExt as _, MetadataExt as _};
        let Some(shm) = kept_open(&journal.with_extension("db-shm")) else {
            return Self::Absent;
        };
        let meta = shm.metadata().expect("journal.db-shm's metadata");
        let file = (meta.dev(), meta.ino());
        let mut header = [0u8; Self::HEADER];
        if let Err(e) = shm.read_exact_at(&mut header, 0) {
            assert_eq!(
                e.kind(),
                std::io::ErrorKind::UnexpectedEof,
                "read journal.db-shm: {e}"
            );
            return Self::Short {
                file,
                len: meta.len(),
            };
        }
        // The counters are in the host's byte order, as SQLite keeps them.
        let word = |at: usize| {
            u32::from_ne_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
        };
        let mut salt = [0u8; 8];
        salt.copy_from_slice(&header[32..40]);
        Self::Header {
            file,
            salt,
            backfill: word(96),
            attempted: word(128),
        }
    }

    /// Whether a checkpoint may be writing `journal.db`: one began to copy
    /// frames it has not said it copied. (After a recovery the counters
    /// stay apart until the next checkpoint, which copies.)
    fn checkpointing(&self) -> bool {
        matches!(self, Self::Header { backfill, attempted, .. } if attempted != backfill)
    }
}

/// What a failure of the restart test shows (#460): the wal-index
/// header's counters and read marks (`journal.db-shm`, read through
/// [`kept_open`], taking no lock), and the `-wal` header's checkpoint
/// sequence and salts. `None` for a file, or a part, that is not there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code, reason = "read through Debug, in failure messages")]
struct WalState {
    /// `mxFrame` (bytes 16 to 19): the frames in the WAL.
    mx_frame: Option<u32>,
    /// `nBackfill` (bytes 96 to 99): the frames copied into `journal.db`.
    backfill: Option<u32>,
    /// `nBackfillAttempted` (bytes 128 to 131).
    attempted: Option<u32>,
    /// `aReadMark[0..5]` (bytes 100 to 119).
    read_marks: Option<[u32; 5]>,
    /// The `-wal` header's checkpoint sequence (bytes 12 to 15).
    sequence: Option<u32>,
    /// The `-wal` header's salts (bytes 16 to 23).
    salts: Option<[u32; 2]>,
}

impl WalState {
    fn read(setup: &Setup) -> Self {
        use std::os::unix::fs::FileExt as _;
        let mut header = [0u8; WalIndex::HEADER];
        let shm =
            kept_open(&setup.shm()).is_some_and(|shm| shm.read_exact_at(&mut header, 0).is_ok());
        // The counters are in the host's byte order, as SQLite keeps them.
        let word = |at: usize| {
            u32::from_ne_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
        };
        // `-wal` is read whole: SQLite takes no lock on it, so opening and
        // closing it lets none go.
        let wal = std::fs::read(setup.wal()).unwrap_or_default();
        let big = |at: usize| {
            wal.get(at..at + 4)
                .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        };
        Self {
            mx_frame: shm.then(|| word(16)),
            backfill: shm.then(|| word(96)),
            attempted: shm.then(|| word(128)),
            read_marks: shm.then(|| std::array::from_fn(|i| word(100 + 4 * i))),
            sequence: big(12),
            salts: big(16).zip(big(20)).map(|(one, two)| [one, two]),
        }
    }

    /// Every frame in the WAL is copied, and there is one: the state in
    /// which a commit that finds no reader restarts the WAL.
    fn all_copied(&self) -> bool {
        matches!((self.mx_frame, self.backfill), (Some(frames), Some(copied)) if frames > 0 && copied == frames)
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
///
/// The hold is the one after the cycle that copied the first call's
/// frames (#460). The store's open arms the task too, so the `quiet` stage
/// stands in for the quiet time: without it, the first trigger a second
/// after the open could copy the open's frames and hold before the first
/// call commits, and that call's commit would restart the WAL before
/// `before` is read. The stage is released only once every record of the
/// first call is committed (its run's, and its type sample, which
/// `get_tool` waits for), so no commit comes between that cycle and the
/// test's call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_call_restarts_the_wal_itself_while_the_task_waits_to() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["quiet", "restart_write"]).await;
    note(&serve.client).await;
    call(&serve.client, "get_tool", json!({"name": "svc.note"})).await;
    finished_runs(&setup.journal(), 1).await;
    setup.held("quiet").await;
    setup.release("quiet");
    setup.held("restart_write").await;

    let at_before = WalState::read(&setup);
    assert!(
        at_before.all_copied(),
        "the task held before its restart write with the WAL not all copied: {at_before:?}; \
         serve's log:\n{}",
        std::fs::read_to_string(&serve.log).unwrap_or_default()
    );
    let before = wal_first_salt(&setup.wal()).expect("a WAL header");
    note(&serve.client).await;
    let after = WalState::read(&setup);
    assert_eq!(
        wal_first_salt(&setup.wal()),
        Some(before.wrapping_add(1)),
        "the call's commit did not restart the WAL: at `before` {at_before:?}, after the \
         call {after:?}; serve's log:\n{}",
        std::fs::read_to_string(&serve.log).unwrap_or_default()
    );

    setup.release("restart_write");
    for _ in 0..5 {
        note(&serve.client).await;
    }
    assert_eq!(decisions(&setup.journal(), "note").await, 7);
    serve.stop().await;
}

/// #472: a restart write that a reader keeps from restarting the WAL is
/// not a restart. The task is held at its first quiet trigger (the open
/// arms it) until every record of the first call is committed; a reader
/// then opens a read transaction, whose snapshot holds every frame. The
/// cycle's `PASSIVE` copies the whole WAL, as no frame is newer than the
/// reader's snapshot, so the task makes its restart write; SQLite cannot
/// restart the WAL under the reader and appends the write instead. The WAL
/// did not restart, so `restarts` must not count one, neither then nor
/// after `serve` stops and flushes what it kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_restart_write_a_reader_keeps_from_restarting_counts_no_restart() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["quiet", "restart_write"]).await;
    note(&serve.client).await;
    call(&serve.client, "get_tool", json!({"name": "svc.note"})).await;
    finished_runs(&setup.journal(), 1).await;
    setup.held("quiet").await;
    let (pool, snapshot) = snapshot(&setup.journal()).await;
    let salt = wal_first_salt(&setup.wal()).expect("a WAL header");
    let before = counts(&setup.journal()).await;
    let writes = restart_writes(&setup.journal()).await;
    let in_use = wal_in_use(&setup.wal());
    setup.release("quiet");
    setup.held("restart_write").await;
    assert!(
        WalState::read(&setup).all_copied(),
        "the task held before its restart write with the WAL not all copied"
    );
    setup.release("restart_write");
    let deadline = Instant::now() + WITHIN;
    while wal_in_use(&setup.wal()) <= in_use {
        assert!(
            Instant::now() < deadline,
            "the restart write was never made"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        wal_first_salt(&setup.wal()),
        Some(salt),
        "the WAL restarted under the reader"
    );
    assert_eq!(
        written_past(&setup, writes, "the restart write").await,
        writes + 1,
        "the restart write is counted as one, restart or not"
    );
    let during = counts(&setup.journal()).await;
    serve.stop().await;
    let after = counts(&setup.journal()).await;
    let after_writes = restart_writes(&setup.journal()).await;
    snapshot.rollback().await.expect("the reader lets go");
    pool.close().await;
    assert_eq!(
        after_writes,
        writes + 1,
        "restart writes after `serve` stopped"
    );
    assert_eq!(
        during.restarts, before.restarts,
        "a restart write the reader kept from restarting counted a restart: {before:?}, then \
         {during:?}"
    );
    assert_eq!(
        after.restarts, before.restarts,
        "after `serve` stopped: {before:?}, then {after:?}"
    );
}

/// #472, criterion 4, through a close: a close whose tail checkpoint
/// copies everything, with a reader at the latest snapshot, makes its
/// restart write, and SQLite cannot restart the WAL under the reader. A
/// first reader holds while the WAL grows past R, so the cycles copy only
/// up to it and the task goes to close. At `close` that reader lets go and
/// a second begins, its snapshot holding every frame: the tail's `FULL`
/// copies everything, and the restart write is appended instead of
/// restarting the WAL. The close is counted, not short; no restart is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_close_whose_restart_a_reader_blocks_counts_the_close_and_no_restart() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["close"]).await;
    note(&serve.client).await;
    let first = Snapshot::begin(&setup.journal()).await;
    let mut scripts = 0;
    while wal_in_use(&setup.wal()) <= WAL_CLOSE {
        script(&serve.client, "blob", 1).await;
        scripts += 1;
        assert!(scripts < 12, "the WAL never passed R");
    }
    setup.held("close").await;
    let before = counts(&setup.journal()).await;
    let writes = restart_writes(&setup.journal()).await;
    let salt = wal_first_salt(&setup.wal()).expect("a WAL header");
    first.let_go().await;
    let latest = Snapshot::begin(&setup.journal()).await;
    setup.release("close");
    gone_on(&setup, "close").await;
    let later = EveryHit::start(&setup, "close");
    let deadline = Instant::now() + WITHIN;
    let during = loop {
        let now = counts(&setup.journal()).await;
        if now.closes > before.closes {
            break now;
        }
        assert!(
            Instant::now() < deadline,
            "the close was never counted: {now:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(
        wal_first_salt(&setup.wal()),
        Some(salt),
        "the WAL restarted under the reader"
    );
    assert_eq!(
        (during.closes, during.short_closes),
        (before.closes + 1, before.short_closes),
        "not one close that copied everything: {before:?}, then {during:?}"
    );
    // The close's restart write counts itself with the close, in one write.
    assert_eq!(
        restart_writes(&setup.journal()).await,
        writes + 1,
        "the close's restart write is counted as one, restart or not"
    );
    serve.stop().await;
    drop(later);
    let after = counts(&setup.journal()).await;
    let after_writes = restart_writes(&setup.journal()).await;
    latest.let_go().await;
    assert_eq!(
        after_writes,
        writes + 1,
        "restart writes after `serve` stopped (the later closes fall short and make none)"
    );
    assert_eq!(
        during.restarts, before.restarts,
        "a close whose restart write the reader blocked counted a restart: {before:?}, then \
         {during:?}"
    );
    assert_eq!(
        after.restarts, before.restarts,
        "after `serve` stopped: {before:?}, then {after:?}"
    );
}

/// #472, criterion 4, through Case 2: with the task stopped, the WAL grows
/// past B and a writer's Case 2 job takes the write turn. At
/// `bound_checkpoint` (the turn held, before its checkpoint) a reader
/// begins, its snapshot holding every frame, as no writer can commit while
/// the job holds the turn. The job's `FULL` copies everything, and its
/// restart write is appended instead of restarting the WAL. The Case 2
/// checkpoint is counted; no restart is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_case_2_restart_a_reader_blocks_counts_the_checkpoint_and_no_restart() {
    let setup = Setup::small_bound();
    let serve = setup.serve("serve", &["trigger", "bound_checkpoint"]).await;
    note(&serve.client).await;
    setup.held("trigger").await;
    let salt = wal_first_salt(&setup.wal()).expect("a WAL header");
    // The writes go on until a turn's end starts the job, which then holds
    // the turn: a write after that waits for the job, so the writes run
    // beside the wait for the hold, and are let go only after it.
    let mut writes = Box::pin(async {
        let mut scripts = 0;
        loop {
            if wal_in_use(&setup.wal()) <= SMALL_BOUND {
                script(&serve.client, "blob", 1).await;
                scripts += 1;
                assert!(scripts < 64, "the WAL never passed B");
            } else {
                note(&serve.client).await;
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    });
    tokio::select! {
        () = setup.held("bound_checkpoint") => {}
        () = &mut writes => unreachable!("the writes never end"),
    }
    let before = counts(&setup.journal()).await;
    let writes_before = restart_writes(&setup.journal()).await;
    let latest = Snapshot::begin(&setup.journal()).await;
    setup.release("bound_checkpoint");
    let deadline = Instant::now() + WITHIN;
    while serve.warnings("writers").is_empty() {
        assert!(Instant::now() < deadline, "the Case 2 job gave no warning");
        tokio::select! {
            () = tokio::time::sleep(Duration::from_millis(20)) => {}
            () = &mut writes => unreachable!("the writes never end"),
        }
    }
    let during = counts(&setup.journal()).await;
    assert_eq!(
        wal_first_salt(&setup.wal()),
        Some(salt),
        "the WAL restarted under the reader"
    );
    assert_eq!(
        during.bound_checkpoints,
        before.bound_checkpoints + 1,
        "not one Case 2 checkpoint: {before:?}, then {during:?}"
    );
    // The job's restart write counts itself with the checkpoint, in one
    // write.
    assert_eq!(
        restart_writes(&setup.journal()).await,
        writes_before + 1,
        "the Case 2 restart write is counted as one, restart or not"
    );
    drop(writes);
    setup.release("trigger");
    serve.stop().await;
    let after = counts(&setup.journal()).await;
    let after_writes = restart_writes(&setup.journal()).await;
    latest.let_go().await;
    assert_eq!(
        after_writes,
        writes_before + 1,
        "restart writes after `serve` stopped (the task's cycles stop at the reader and make none)"
    );
    assert_eq!(
        during.restarts, before.restarts,
        "a Case 2 restart write the reader blocked counted a restart: {before:?}, then \
         {during:?}"
    );
    assert_eq!(
        after.restarts, before.restarts,
        "after `serve` stopped: {before:?}, then {after:?}"
    );
}

/// #472, the twin of
/// [`jrn_001_a_restart_write_a_reader_keeps_from_restarting_counts_no_restart`]
/// with no reader: the same steps, and the restart write restarts the WAL.
/// The task is held at its first quiet trigger until every record of the
/// first call is committed, so its cycle begins after the last commit and
/// no later cycle follows. The restart write is counted as one at once;
/// the restart, seen after it, by the time `serve` has stopped and flushed
/// what it kept. Nothing else is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_restart_write_with_no_reader_counts_its_restart() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["quiet", "restart_write"]).await;
    note(&serve.client).await;
    call(&serve.client, "get_tool", json!({"name": "svc.note"})).await;
    finished_runs(&setup.journal(), 1).await;
    setup.held("quiet").await;
    let salt = wal_first_salt(&setup.wal()).expect("a WAL header");
    let before = counts(&setup.journal()).await;
    let writes = restart_writes(&setup.journal()).await;
    setup.release("quiet");
    setup.held("restart_write").await;
    assert!(
        WalState::read(&setup).all_copied(),
        "the task held before its restart write with the WAL not all copied"
    );
    setup.release("restart_write");
    assert_eq!(
        written_past(&setup, writes, "the restart write").await,
        writes + 1,
        "the restart write is counted as one"
    );
    assert_eq!(
        wal_first_salt(&setup.wal()),
        Some(salt.wrapping_add(1)),
        "the restart write did not restart the WAL once"
    );
    serve.stop().await;
    let after = counts(&setup.journal()).await;
    assert_eq!(
        after.restarts,
        before.restarts + 1,
        "the WAL restarted once, and once is counted: {before:?}, then {after:?}"
    );
    assert_eq!(
        restart_writes(&setup.journal()).await,
        writes + 1,
        "restart writes after `serve` stopped"
    );
    assert_eq!(
        (after.closes, after.short_closes, after.bound_checkpoints),
        (before.closes, before.short_closes, before.bound_checkpoints),
        "a restart write counted something else: {before:?}, then {after:?}"
    );
}

/// #472, the twin of
/// [`jrn_001_a_close_whose_restart_a_reader_blocks_counts_the_close_and_no_restart`]
/// with no second reader. The task is held at its first trigger while the
/// WAL grows past R with the first reader holding, and let go once every
/// run has finished, so its one cycle begins after the last commit: it
/// copies up to the reader and goes to close. At `close` the reader lets
/// go and none begins; the tail's `FULL` copies everything and the restart
/// write restarts the WAL. No commit follows, so no later cycle restarts
/// it again. The close is counted, not short, with its restart write at
/// once; the restart by the time `serve` has stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_close_with_no_reader_counts_the_close_and_its_restart() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["close", "trigger"]).await;
    note(&serve.client).await;
    let first = Snapshot::begin(&setup.journal()).await;
    let mut scripts = 0;
    while wal_in_use(&setup.wal()) <= WAL_CLOSE {
        script(&serve.client, "blob", 1).await;
        scripts += 1;
        assert!(scripts < 12, "the WAL never passed R");
    }
    call(&serve.client, "get_tool", json!({"name": "svc.note"})).await;
    finished_runs(&setup.journal(), scripts + 1).await;
    setup.release("trigger");
    setup.held("close").await;
    let before = counts(&setup.journal()).await;
    let writes = restart_writes(&setup.journal()).await;
    let salt = wal_first_salt(&setup.wal()).expect("a WAL header");
    first.let_go().await;
    setup.release("close");
    gone_on(&setup, "close").await;
    let later = EveryHit::start(&setup, "close");
    let deadline = Instant::now() + WITHIN;
    let during = loop {
        let now = counts(&setup.journal()).await;
        if now.closes > before.closes {
            break now;
        }
        assert!(
            Instant::now() < deadline,
            "the close was never counted: {now:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(
        wal_first_salt(&setup.wal()),
        Some(salt.wrapping_add(1)),
        "the close did not restart the WAL once"
    );
    assert_eq!(
        (during.closes, during.short_closes),
        (before.closes + 1, before.short_closes),
        "not one close that copied everything: {before:?}, then {during:?}"
    );
    assert_eq!(
        restart_writes(&setup.journal()).await,
        writes + 1,
        "the close's restart write is counted as one"
    );
    serve.stop().await;
    drop(later);
    let after = counts(&setup.journal()).await;
    assert_eq!(
        after.restarts,
        before.restarts + 1,
        "the close restarted the WAL once, and once is counted: {before:?}, then {after:?}"
    );
    assert_eq!(
        restart_writes(&setup.journal()).await,
        writes + 1,
        "restart writes after `serve` stopped"
    );
    assert_eq!(
        (after.closes, after.short_closes, after.bound_checkpoints),
        (
            before.closes + 1,
            before.short_closes,
            before.bound_checkpoints
        ),
        "{before:?}, then {after:?}"
    );
}

/// #472, the twin of
/// [`jrn_001_a_case_2_restart_a_reader_blocks_counts_the_checkpoint_and_no_restart`]
/// with no reader. With the task held at `trigger`, writes take the WAL
/// past B until a turn's end begins the Case 2 job; they stop at
/// `bound_job` (the job begun, before it takes the turn), so nothing is
/// committed after the job. The job's `FULL` copies everything and its
/// restart write restarts the WAL: the Case 2 checkpoint and the restart
/// write are counted at once. The task, held at `trigger` all along, must
/// go on for `serve` to stop: the cycle it holds then copies the job's
/// restart write and restarts the WAL once more, by a restart write of its
/// own. So two restarts happen, the job's first, and after `serve` stops
/// both are counted. The restarts are told by the `-wal` header's first
/// salt ([`wal_first_salt`]): the job and the task restart the WAL on two
/// connections, so the checkpoint sequence reads 1 after each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_case_2_with_no_reader_counts_the_checkpoint_and_its_restart() {
    let setup = Setup::small_bound();
    let serve = setup.serve("serve", &["trigger", "bound_job"]).await;
    note(&serve.client).await;
    setup.held("trigger").await;
    let salt = wal_first_salt(&setup.wal()).expect("a WAL header");
    let stop_writing = std::sync::atomic::AtomicBool::new(false);
    let mut writes = Box::pin(async {
        let mut scripts = 0;
        while !stop_writing.load(std::sync::atomic::Ordering::SeqCst) {
            if wal_in_use(&setup.wal()) <= SMALL_BOUND {
                script(&serve.client, "blob", 1).await;
                scripts += 1;
                assert!(scripts < 64, "the WAL never passed B");
            } else {
                note(&serve.client).await;
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    });
    tokio::select! {
        () = setup.held("bound_job") => {}
        () = &mut writes => unreachable!("the writes end only once the job has begun"),
    }
    // The call in hand ends (the job does not hold the turn yet), then the
    // writes stop.
    stop_writing.store(true, std::sync::atomic::Ordering::SeqCst);
    writes.await;
    let before = counts(&setup.journal()).await;
    let writes_before = restart_writes(&setup.journal()).await;
    assert_eq!(
        wal_first_salt(&setup.wal()),
        Some(salt),
        "the WAL restarted before the job"
    );
    setup.release("bound_job");
    let deadline = Instant::now() + WITHIN;
    while serve.warnings("writers").is_empty() {
        assert!(Instant::now() < deadline, "the Case 2 job gave no warning");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let during = counts(&setup.journal()).await;
    assert_eq!(
        wal_first_salt(&setup.wal()),
        Some(salt.wrapping_add(1)),
        "the Case 2 restart write did not restart the WAL once"
    );
    assert_eq!(
        during.bound_checkpoints,
        before.bound_checkpoints + 1,
        "not one Case 2 checkpoint: {before:?}, then {during:?}"
    );
    assert_eq!(
        restart_writes(&setup.journal()).await,
        writes_before + 1,
        "the Case 2 restart write is counted as one"
    );
    setup.release("trigger");
    let deadline = Instant::now() + WITHIN;
    while wal_first_salt(&setup.wal()) == Some(salt.wrapping_add(1)) {
        assert!(
            Instant::now() < deadline,
            "the WAL did not restart within {WITHIN:?} after the task was let go"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        wal_first_salt(&setup.wal()),
        Some(salt.wrapping_add(2)),
        "the task's restart write did not restart the WAL once"
    );
    assert_eq!(
        written_past(&setup, writes_before + 1, "the task's restart write").await,
        writes_before + 2,
        "the task's restart write is counted as one"
    );
    serve.stop().await;
    let after = counts(&setup.journal()).await;
    assert_eq!(
        after.restarts,
        before.restarts + 2,
        "the job and then the task restarted the WAL, and both are counted: {before:?}, then \
         {after:?}"
    );
    assert_eq!(
        restart_writes(&setup.journal()).await,
        writes_before + 2,
        "restart writes after `serve` stopped"
    );
    assert_eq!(
        (after.closes, after.short_closes, after.bound_checkpoints),
        (
            before.closes,
            before.short_closes,
            before.bound_checkpoints + 1
        ),
        "{before:?}, then {after:?}"
    );
}

/// #472: a restart write with nothing else to count still restarts the WAL
/// when no reader holds it, on a store's second `serve` as on its first. A
/// write that changes no value in `wal_restart`'s row appends no frame, and
/// a commit with no frame restarts nothing; so every restart write must
/// change the row. Each `serve` makes one call; its task is held before
/// its first checkpoint until the call is in the WAL, so the restart comes
/// after the WAL's header is read, and the run's records are all committed
/// before the task goes on, so one restart follows and no other. Each
/// restart is seen in the WAL's header, and counted once `serve` stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_restart_write_with_nothing_else_to_count_restarts_the_wal_on_each_serve() {
    let setup = Setup::new();
    for (n, name) in [(1, "serve-1"), (2, "serve-2")] {
        for file in ["checkpoint-held", "checkpoint-release"] {
            let _ = std::fs::remove_file(setup.holds().join(file));
        }
        let serve = setup.serve(name, &["checkpoint"]).await;
        note(&serve.client).await;
        call(&serve.client, "get_tool", json!({"name": "svc.note"})).await;
        finished_runs(&setup.journal(), n).await;
        setup.held("checkpoint").await;
        let salt = wal_first_salt(&setup.wal());
        assert!(salt.is_some(), "{name}: no WAL after a call");
        setup.release("checkpoint");
        restarted(&setup, salt, None, &format!("{name}'s call")).await;
        serve.stop().await;
        let counted = counts(&setup.journal()).await;
        assert_eq!(
            counted.restarts, n,
            "{name}: one restart a `serve`, each counted: {counted:?}"
        );
    }
}

/// #472: a store whose `wal_restart` table was made before
/// `restart_writes` gets the column when `serve` opens it, with 0 restart
/// writes, and keeps its other totals; the first restart write counts 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_store_from_before_restart_writes_gets_the_column_and_keeps_its_totals() {
    let setup = Setup::new();
    {
        // `wal_restart` as #378 made it, with a row, in a file of its own.
        let options = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(setup.journal())
            .create_if_missing(true);
        let mut old = <sqlx::SqliteConnection as sqlx::Connection>::connect_with(&options)
            .await
            .expect("connect");
        for statement in [
            "CREATE TABLE wal_restart (
                id                INTEGER PRIMARY KEY CHECK (id = 1),
                restarts          INTEGER NOT NULL DEFAULT 0,
                closes            INTEGER NOT NULL DEFAULT 0,
                short_closes      INTEGER NOT NULL DEFAULT 0,
                bound_checkpoints INTEGER NOT NULL DEFAULT 0,
                reader_warnings   INTEGER NOT NULL DEFAULT 0,
                last_bound_ms     INTEGER,
                last_reader_ms    INTEGER
            )",
            "INSERT INTO wal_restart VALUES (1, 7, 3, 1, 2, 4, 5, 6)",
        ] {
            sqlx::query(statement).execute(&mut old).await.expect("old");
        }
        sqlx::Connection::close(old).await.expect("close");
        std::fs::set_permissions(
            setup.journal(),
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
        )
        .expect("chmod");
    }
    let seeded = Counts {
        restart_writes: 0,
        restarts: 7,
        closes: 3,
        short_closes: 1,
        bound_checkpoints: 2,
        reader_warnings: 4,
        last_bound_ms: Some(5),
        last_reader_ms: Some(6),
    };
    let serve = setup.serve("serve", &["checkpoint"]).await;
    note(&serve.client).await;
    call(&serve.client, "get_tool", json!({"name": "svc.note"})).await;
    finished_runs(&setup.journal(), 1).await;
    setup.held("checkpoint").await;
    assert_eq!(
        restart_writes(&setup.journal()).await,
        0,
        "restart writes on a store from before the column"
    );
    assert_eq!(counts(&setup.journal()).await, seeded, "the totals kept");
    let salt = wal_first_salt(&setup.wal());
    setup.release("checkpoint");
    restarted(&setup, salt, None, "the call").await;
    assert_eq!(
        written_past(&setup, 0, "the restart write").await,
        1,
        "the first restart write"
    );
    serve.stop().await;
    assert_eq!(
        counts(&setup.journal()).await,
        Counts {
            restart_writes: 1,
            restarts: 8,
            ..seeded
        },
        "the restart counted on the totals kept"
    );
}

/// #378, criterion 10 (Case 2): with the task stopped, the WAL grows past
/// B, and a commit that finds it past B once the task is late starts one
/// checkpoint under the write turn, with the restart write: the WAL
/// restarts once, and only once it passed B; the event is logged once (`held_by = writers`, the
/// WAL's size in `wal_bytes`); and the WAL in use is under B after it.
/// Every call is answered meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_past_b_with_the_task_stopped_one_commit_checkpoints_under_the_turn() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["trigger"]).await;
    note(&serve.client).await;
    setup.held("trigger").await;

    let first = wal_first_salt(&setup.wal()).expect("a WAL header");
    let mut in_use = wal_in_use(&setup.wal());
    let mut scripts = 0;
    while wal_first_salt(&setup.wal()) == Some(first) {
        assert!(
            in_use <= WAL_BOUND,
            "the WAL holds {in_use} bytes, past B, and no commit checkpointed it"
        );
        script(&serve.client, "blob", 1).await;
        scripts += 1;
        assert!(scripts < 64, "the WAL never restarted");
        // Case 2 is a job that a turn's end starts once it finds `-wal`
        // past B and the task late (the second review of #417): held at
        // `trigger`, the task is late once it has had commits to copy for
        // `TASK_LATE` (2 s) and finished no cycle. How long the scripts
        // took must not decide it, so while the WAL is past B a direct call
        // is made every 200 ms: each one's turn ends with a read of
        // `-wal`'s size (every turn's end reads it while the file is past
        // 32 MiB, so at B whatever the records' sizes), and the first one
        // after the task is late starts the job. A WAL that stays past B
        // for the hang bound fails here.
        let deadline = Instant::now() + WITHIN;
        while wal_first_salt(&setup.wal()) == Some(first) && wal_in_use(&setup.wal()) > WAL_BOUND {
            assert!(
                Instant::now() < deadline,
                "the WAL stayed past B for {WITHIN:?} after a commit and did not restart"
            );
            note(&serve.client).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        if wal_first_salt(&setup.wal()) == Some(first) {
            in_use = wal_in_use(&setup.wal());
        }
    }
    assert!(
        in_use + BLOB + (1 << 20) > WAL_BOUND,
        "the WAL restarted at {in_use} bytes and one script, before it passed B"
    );
    assert_eq!(
        wal_first_salt(&setup.wal()),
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

/// Waits until `stage`, held at every hit, has been let go: its
/// `-release` file is gone. The task removes `-held` before `-release`,
/// so a `-held` there from then on is the next hit's, which may come
/// before this looks.
async fn gone_on(setup: &Setup, stage: &str) {
    let release = setup.holds().join(format!("{stage}-release"));
    let deadline = Instant::now() + WITHIN;
    while release.exists() {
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

    let first = wal_first_salt(&setup.wal()).expect("a WAL header");
    let mut past_r = false;
    let mut checkpoints = 0;
    loop {
        // The next checkpoint has returned, or the task is about to close.
        let deadline = Instant::now() + WITHIN;
        while !held("checkpointed") && !held("close") {
            assert_eq!(
                wal_first_salt(&setup.wal()),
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
            wal_first_salt(&setup.wal()),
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
    // copies everything; the restart write restarts the WAL, and counts
    // itself and the close in that one write, read from the row that shows
    // it (#430). The restart is counted once seen, after the write, so it
    // is read once `serve` has stopped (#472).
    let before = counts(&setup.journal()).await;
    if let Some(last) = snapshot.take() {
        last.let_go().await;
    }
    setup.release("close");
    gone_on(&setup, "close").await;
    setup.held("checkpointed").await;
    setup.release("checkpointed");
    gone_on(&setup, "checkpointed").await;
    restarted(&setup, Some(first), None, "the close").await;
    let after = counted_restart_write(&setup, before.restart_writes, "the close").await;
    assert_eq!(
        after.closes, 1,
        "the WAL restarted, but not by one close: {after:?}"
    );
    assert!(
        !held("close"),
        "the task went to close again after its restart"
    );
    assert_eq!(
        wal_first_salt(&setup.wal()),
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
    // The stages held at every hit are let go, so `serve` can stop; its
    // flush writes the restart seen.
    let lets_go = [
        EveryHit::start(&setup, "checkpointed"),
        EveryHit::start(&setup, "close"),
    ];
    serve.stop().await;
    drop(lets_go);
    let stopped = counts(&setup.journal()).await;
    assert_eq!(
        (stopped.restart_writes, stopped.restarts, stopped.closes),
        (before.restart_writes + 1, before.restarts + 1, 1),
        "the close's one restart write restarted the WAL once, and once is counted: {stopped:?}"
    );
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

/// #378, criterion 10b: a close that cannot finish is not tried again
/// before a quiet interval has passed. A reader holds frames while the WAL
/// in use is between R and B, and writes go on. The test steps the quiet
/// trigger (the `quiet` stage) past R, one release a script; the task's
/// first close finds the tail not fully copied: no restart write, nothing
/// written (its count is kept, E2 of the third read), and the turn given
/// back. Then:
/// - With `quiet` held, five scripts bring no checkpoint and no close: the
///   cycle copied nothing, so the count trigger is off (the second review
///   of #417, A).
/// - Three cycles past R follow, each started by a release of `quiet` that
///   the test takes back while the task is held at `checkpointed`, before
///   it decides on a close: the close's own quiet interval has not passed
///   (`wait_over` reads the same stage), so none goes to close.
/// - Once it has (`quiet` released, and left so), the next cycle closes,
///   and with the reader gone the close restarts the WAL; its write
///   carries both closes.
///
/// Every call is answered throughout.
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
    note(&serve.client).await;
    setup.held("quiet").await;
    // The note's frames are not copied yet; the reader holds the frames
    // written after it.
    let snapshot = Snapshot::begin(&setup.journal()).await;
    let first = wal_first_salt(&setup.wal()).expect("a WAL header");

    // Past R by the quiet trigger: the first close, which the reader keeps
    // from finishing. A cycle that copies frames (the first copies the
    // note's) may be followed by one more at once, by the count.
    let mut scripts = 0;
    loop {
        let in_use = wal_in_use(&setup.wal());
        assert!(
            in_use < WAL_BOUND - 3 * BLOB,
            "the WAL is in use at {in_use} bytes and the task never went to close"
        );
        script(&serve.client, "blob", 1).await;
        scripts += 1;
        assert!(scripts < 12, "the task never went to close past R");
        setup.release("quiet");
        if next_stop(&setup, &["close", "checkpointed"], "past R").await == "close"
            || to_quiet_or_close(&setup, 1, "past R").await == "close"
        {
            break;
        }
    }
    let at_close = wal_in_use(&setup.wal());
    assert!(
        at_close > WAL_CLOSE,
        "a close at {at_close} bytes, not past R"
    );
    setup.release("close");
    gone_on(&setup, "close").await;
    // The close's tail.
    setup.held("checkpointed").await;
    setup.let_one_go("checkpointed").await;
    assert!(
        !held("restart_write"),
        "a close whose tail did not copy everything made its restart write"
    );
    // A close that falls short writes nothing of its own: its count is
    // kept for the next count write (E2 of the third read of #417).
    assert_eq!(
        closes(&setup.journal()).await,
        0,
        "a close that fell short wrote its count"
    );
    assert_eq!(
        wal_first_salt(&setup.wal()),
        Some(first),
        "the WAL restarted with a reader holding frames"
    );
    // The cycle left frames: the task waits for the quiet interval.
    setup.held("quiet").await;

    // With `quiet` held: no checkpoint, and so no close, however much is
    // written.
    for n in 1..=5 {
        script(&serve.client, "blob", 1).await;
        assert!(
            !held("checkpointed") && !held("close"),
            "script {n} after the close: the task checkpointed with `quiet` held, after a \
             cycle that copied nothing"
        );
        assert!(
            wal_in_use(&setup.wal()) < WAL_BOUND,
            "the WAL passed B, which is Case 1's, not this test's"
        );
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        !held("checkpointed") && !held("close"),
        "the task checkpointed with `quiet` held, after a cycle that copied nothing"
    );

    // Cycles past R before the close's quiet interval has passed: none
    // goes to close.
    for step in 1..=3 {
        setup.release("quiet");
        setup.held("checkpointed").await;
        assert_eq!(
            to_quiet_or_close(
                &setup,
                0,
                "a cycle before the close's quiet interval had passed"
            )
            .await,
            "quiet",
            "step {step}: the task went to close again before a quiet interval had passed"
        );
    }
    assert!(
        !held("restart_write"),
        "a restart write with a reader holding frames"
    );
    assert_eq!(
        closes(&setup.journal()).await,
        0,
        "a count written before the WAL restarted: a close that fell short wrote it, or a \
         second close came before a quiet interval had passed"
    );

    // The close's quiet interval passes (`quiet` released, and left so):
    // the next cycle goes to close; with the reader gone it finishes, and
    // the WAL restarts.
    let checkpoints = EveryHit::start(&setup, "checkpointed");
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
    let before = counts(&setup.journal()).await;
    setup.release("close");
    gone_on(&setup, "close").await;
    restarted(&setup, Some(first), None, "the second close").await;
    // The notes go on, so the task may restart the WAL again at once:
    // only the closes are exact.
    let after = counted_restart_write(&setup, before.restart_writes, "the second close").await;
    assert_eq!(
        after.closes, 2,
        "the second close's restart write carries both closes: {after:?}"
    );
    assert!(
        wal_in_use(&setup.wal()) < WAL_CLOSE,
        "the WAL is past R after the close"
    );
    for held_by in ["reader", "writers"] {
        let warned = serve.warnings(held_by);
        assert!(warned.is_empty(), "no warning under B: {warned:?}");
    }
    // The restart is counted once seen, after its write: read once `serve`
    // has stopped, whose flush writes it (#472).
    let closes = EveryHit::start(&setup, "close");
    serve.stop().await;
    drop((checkpoints, closes));
    let stopped = counts(&setup.journal()).await;
    assert!(
        stopped.restarts > before.restarts,
        "the second close's restart was not counted: {stopped:?}"
    );
}

/// #378, criterion 11 (Case 1): a reader holds a snapshot while the WAL
/// passes B. One warning (`held_by = reader`, the WAL's size in
/// `wal_bytes`), at the task's second checkpoint that finds the reader, a
/// quiet interval after the first, and writes go on. More writes past B
/// warn no more. Once
/// the reader lets go and the WAL has restarted under B, the warning is
/// armed again: a reader that holds it past B again is warned about again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_reader_holding_the_wal_past_b_is_warned_about_once_until_it_restarts() {
    let setup = Setup::small_bound();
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
        while wal_in_use(&setup.wal()) <= SMALL_BOUND + 4 * BLOB {
            script(&serve.client, "blob", 1).await;
            scripts += 1;
            assert!(scripts < 64, "round {round}: the WAL never passed B");
        }
        // The warning comes at the task's second checkpoint a quiet
        // interval after the first that found the reader past B (the second
        // review of #417), however long the writes took.
        let warned = reader_warnings(&serve, round, &format!("round {round}")).await;
        let bytes = field(&warned[round - 1], "wal_bytes").and_then(Value::as_u64);
        assert!(
            bytes.is_some_and(|b| b > SMALL_BOUND),
            "round {round}: the warning names the WAL's size past B: {warned:?}"
        );
        // More writes past B, and two quiet intervals of the task's
        // checkpoints after them, warn no more. (A negative window: it can
        // only pass falsely.)
        script(&serve.client, "blob", 1).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(
            serve.warnings("reader").len(),
            round,
            "round {round}: more writes past B warned again"
        );

        let before = wal_first_salt(&setup.wal());
        snapshot.rollback().await.expect("the reader lets go");
        pool.close().await;
        restarted(&setup, before, Some(&serve.client), "the reader let go").await;
        let deadline = Instant::now() + WITHIN;
        while wal_in_use(&setup.wal()) >= SMALL_BOUND {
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
    let before = wal_first_salt(&setup.wal());
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        note(&one.client).await;
        note(&two.client).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        wal_first_salt(&setup.wal()),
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
/// The store itself is intact at the end, read through the WAL while
/// `serve` runs and alone once it has stopped (#456).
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
    journal_is_intact(&setup.journal(), "with serve running").await;
    serve.stop().await;
    journal_is_intact(&setup.journal(), "once serve stopped").await;
}

/// #456: [`sound_copy`] takes no bytes of `journal.db` while a checkpoint
/// may be writing it. A `-shm` whose header says a checkpoint began to
/// copy frames it has not said it copied (`nBackfillAttempted` 7,
/// `nBackfill` 0) stands for one paused between two page writes, as a
/// thread is under load: the copy waits, and once the header says the
/// checkpoint is done it is the file as the checkpoint left it.
#[tokio::test]
async fn jrn_001_the_copy_of_journal_db_waits_out_a_checkpoint_writing_it() {
    let dir = tempfile::tempdir().expect("dir");
    let journal = dir.path().join("journal.db");
    let shm = journal.with_extension("db-shm");
    let header = |backfill: u32, attempted: u32| {
        let mut header = vec![0u8; WalIndex::HEADER];
        header[32..40].copy_from_slice(b"saltsalt");
        header[96..100].copy_from_slice(&backfill.to_ne_bytes());
        header[128..132].copy_from_slice(&attempted.to_ne_bytes());
        header
    };
    std::fs::write(&journal, b"pages from before and after").expect("journal.db");
    std::fs::write(&shm, header(0, 7)).expect("the -shm");
    assert!(WalIndex::read(&journal).checkpointing());

    let done = Duration::from_millis(300);
    let checkpoint = {
        let (journal, shm) = (journal.clone(), shm.clone());
        tokio::spawn(async move {
            tokio::time::sleep(done).await;
            std::fs::write(&journal, b"the checkpoint's pages").expect("journal.db");
            std::fs::write(&shm, header(7, 7)).expect("the -shm");
        })
    };
    let started = Instant::now();
    let copy = sound_copy(&journal).await;
    assert!(
        started.elapsed() >= done,
        "copied after {:?}, while the checkpoint was writing",
        started.elapsed()
    );
    assert_eq!(copy, b"the checkpoint's pages");
    checkpoint.await.expect("the checkpoint");
}

/// #456: [`WalIndex`] reads SQLite's own counters, which [`sound_copy`]
/// needs to tell a checkpoint writing `journal.db`. On a store of the
/// test's own (not `serve`'s), with its autocheckpoint off: a commit
/// leaves the counters as they were; a checkpoint sets both to the frames
/// it copied, as `wal_checkpoint` reports them; the commit after a
/// checkpoint that copied the whole WAL restarts it, which sets both to 0
/// and changes the salt.
#[tokio::test]
async fn jrn_001_the_copy_of_journal_db_reads_sqlites_checkpoint_counters() {
    let dir = tempfile::tempdir().expect("dir");
    let journal = dir.path().join("journal.db");
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&journal)
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .pragma("wal_autocheckpoint", "0");
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .expect("open the store");
    let write = async |rows: usize| {
        for _ in 0..rows {
            sqlx::query("INSERT INTO t (v) VALUES (zeroblob(3000))")
                .execute(&pool)
                .await
                .expect("a commit");
        }
    };
    let counters = |index: WalIndex| match index {
        WalIndex::Header {
            salt,
            backfill,
            attempted,
            ..
        } => (salt, backfill, attempted),
        other => panic!("no wal-index header: {other:?}"),
    };
    sqlx::query("CREATE TABLE t (v BLOB)")
        .execute(&pool)
        .await
        .expect("the table");
    write(1).await;
    let (salt, backfill, attempted) = counters(WalIndex::read(&journal));
    write(20).await;
    assert_eq!(
        counters(WalIndex::read(&journal)),
        (salt, backfill, attempted),
        "commits moved the checkpoint counters"
    );
    let (busy, log, copied): (i64, i64, i64) = sqlx::query_as("PRAGMA wal_checkpoint(PASSIVE)")
        .fetch_one(&pool)
        .await
        .expect("a checkpoint");
    assert_eq!(
        (busy, log),
        (0, copied),
        "the checkpoint copied the whole WAL"
    );
    let copied = u32::try_from(copied).expect("frames");
    assert!(copied > backfill, "the checkpoint copied nothing");
    let index = WalIndex::read(&journal);
    assert!(!index.checkpointing(), "{index:?}");
    assert_eq!(counters(index), (salt, copied, copied));
    write(1).await;
    let (restarted, backfill, attempted) = counters(WalIndex::read(&journal));
    assert_eq!((backfill, attempted), (0, 0), "the WAL did not restart");
    assert_ne!(restarted, salt, "a restart kept the salt");
    pool.close().await;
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
    // One script a blob: each is a call of its own under `LIMIT` (#488).
    for _ in 0..blobs {
        script(&serve.client, "blob", 1).await;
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
        i64::from(blobs),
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

// --- criterion 18: `callgate doctor` -------------------------------------------------------

/// `wal_restart`'s one row (criterion 18), read through the WAL: restart
/// writes (#472), restarts, closes, bound checkpoints, reader warnings, and
/// the times of the latest Case 2 and Case 1 events; all 0 and none before
/// its first count.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Counts {
    restart_writes: i64,
    restarts: i64,
    closes: i64,
    short_closes: i64,
    bound_checkpoints: i64,
    reader_warnings: i64,
    last_bound_ms: Option<i64>,
    last_reader_ms: Option<i64>,
}

/// `wal_restart`'s row as [`counts`] reads it, in [`Counts`]' order.
type CountsRow = (i64, i64, i64, i64, i64, i64, Option<i64>, Option<i64>);

async fn counts(journal: &Path) -> Counts {
    let pool = reader(journal).await;
    let row: Option<CountsRow> = sqlx::query_as(
        "SELECT restart_writes, restarts, closes, short_closes, bound_checkpoints, \
         reader_warnings, last_bound_ms, last_reader_ms FROM wal_restart WHERE id = 1",
    )
    .fetch_optional(&pool)
    .await
    .expect("wal_restart's row");
    pool.close().await;
    let (
        restart_writes,
        restarts,
        closes,
        short_closes,
        bound_checkpoints,
        reader_warnings,
        last_bound_ms,
        last_reader_ms,
    ) = row.unwrap_or_default();
    Counts {
        restart_writes,
        restarts,
        closes,
        short_closes,
        bound_checkpoints,
        reader_warnings,
        last_bound_ms,
        last_reader_ms,
    }
}

/// Runs `sql` on the store with `serve` stopped: how a test sets totals no
/// run of it could reach (1,000 restarts; closes at R), makes a store from
/// before the migration, or a row that does not decode.
async fn change_counts(journal: &Path, sql: &'static str) {
    let pool = reader(journal).await;
    sqlx::query(sql)
        .execute(&pool)
        .await
        .expect("change wal_restart's row");
    pool.close().await;
}

/// `callgate doctor --json`'s config check, where #378 reports the WAL, run
/// in the project as `serve` is; at `now_ms` on the test clock when given
/// (`CALLGATE_TEST_CLOCK`), on the host's clock otherwise.
fn doctor_config(setup: &Setup, now_ms: Option<i64>) -> Map<String, Value> {
    let dir = setup.path();
    let clock = dir.join("doctor-clock");
    let clock_text = clock.display().to_string();
    let mut env = vec![
        ("CALLGATE_SECRET_CALLGATE_RESULT_KEY", RESULT_KEY),
        ("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC_KEY),
    ];
    if let Some(now_ms) = now_ms {
        std::fs::write(&clock, callgate::clock::rfc3339_ms(now_ms)).expect("write the clock");
        env.push(("CALLGATE_TEST_CLOCK", clock_text.as_str()));
    }
    let run =
        crate::support::callgate_with_env(dir, dir, &env, &["doctor", "--json", "--timeout", "2s"]);
    let document: Value = serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("doctor --json: {e}\n{}\n{}", run.stdout, run.stderr));
    document["checks"]
        .as_array()
        .and_then(|checks| checks.iter().find(|check| check["name"] == "config"))
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_else(|| panic!("no config check: {document:#}"))
}

/// `doctor`'s 24 hours (#417's `WAL_EVENT_RECENT_MS`): an event this old
/// no longer warns; a minute younger still does.
const RECENT_MS: i64 = 24 * 60 * 60 * 1000;

/// What `doctor` says of the WAL: its message, its fix ("" when none) and
/// `details.wal`, which must hold `counts` and the two bounds. With `serve`
/// still running (`live`), its task may close or restart meanwhile, so
/// `restarts`, `closes` and `short_closes` need only be at least
/// `counts`'; the rest must be exact. The totals line is change 9's of the
/// review of #417: restart writes and (#472) WAL restarts, and closes
/// tried with those that fell short.
fn doctor_wal(
    config: &Map<String, Value>,
    counts: Counts,
    live: bool,
) -> (String, String, Map<String, Value>) {
    let message = config["message"].as_str().unwrap_or_default().to_owned();
    let fix = config
        .get("fix")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let wal = config["details"]["wal"]
        .as_object()
        .cloned()
        .unwrap_or_else(|| panic!("no details.wal: {config:#?}"));
    let exact = json!({
        "totals_read": true,
        "bound_checkpoints": counts.bound_checkpoints,
        "reader_warnings": counts.reader_warnings,
        "last_bound_ms": counts.last_bound_ms,
        "last_reader_ms": counts.last_reader_ms,
        "bound_bytes": WAL_BOUND,
        "close_at_bytes": WAL_CLOSE,
    });
    for (key, value) in exact.as_object().expect("an object") {
        assert_eq!(wal.get(key), Some(value), "details.wal.{key}: {wal:#?}");
    }
    let shown = |key: &str| wal.get(key).and_then(Value::as_i64).unwrap_or(-1);
    let (writes, restarts, closes, short) = (
        shown("restart_writes"),
        shown("restarts"),
        shown("closes"),
        shown("short_closes"),
    );
    if live {
        assert!(
            writes >= counts.restart_writes
                && restarts >= counts.restarts
                && closes >= counts.closes
                && short >= counts.short_closes,
            "details.wal's restart writes, restarts and closes went back: {counts:?}, {wal:#?}"
        );
    } else {
        assert_eq!(
            (writes, restarts, closes, short),
            (
                counts.restart_writes,
                counts.restarts,
                counts.closes,
                counts.short_closes
            ),
            "details.wal's restart writes, restarts and closes: {wal:#?}"
        );
    }
    // #472: restart writes (what callgate did) and restarts (what SQLite
    // did, each seen after a write), so a reader that keeps the WAL from
    // restarting shows as the first ahead of the second.
    let totals = format!(
        "{writes} WAL restart writes, {restarts} WAL restarts, {closes} closes at 16.0 MiB tried \
         ({short} fell short), {} bound checkpoints, {} reader warnings",
        counts.bound_checkpoints, counts.reader_warnings
    );
    assert!(message.contains(&totals), "the totals: {message}");
    (message, fix, wal)
}

/// The fixes `doctor` names for each cause (#417's `note_wal`), in part.
const PAST_B_NOW: &str = "the WAL is past its bound of 64.0 MiB now";
const READER_HELD: &str = "readers kept the WAL's checkpoints from copying it past its bound";
const WRITERS_CHECKPOINTED: &str = "the writers checkpointed the WAL past its bound";
const READER_FIX: &str = "end the reader that holds the journal open";
const PAST_B_FIX: &str = "end what holds the journal open past its bound";
const WRITERS_FIX: &str = "`serve`'s checkpoint task was stopped or could not keep up";

/// #378, criterion 18, on a quiet store: `doctor`'s config check is `ok` and
/// shows `-wal`'s size and the store's totals from `wal_restart`'s row. The
/// totals are the store's: a second `serve` starts from them and adds to
/// them, and nothing resets them at a start. Closes at R never warn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_doctor_shows_the_wal_and_the_stores_totals_and_no_warning_on_a_quiet_store() {
    let setup = Setup::new();
    // A call, then the quiet trigger: a checkpoint of the whole WAL and
    // its restart write, counted at once. The restart is counted once seen,
    // after the write, at the latest by the flush as `serve` stops (#472).
    let one_call = async |name: &str| {
        let serve = setup.serve(name, &[]).await;
        let before = counts(&setup.journal()).await;
        note(&serve.client).await;
        let deadline = Instant::now() + WITHIN;
        while counts(&setup.journal()).await.restart_writes <= before.restart_writes {
            assert!(
                Instant::now() < deadline,
                "{name}: no restart write counted after a call and a quiet interval"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        serve.stop().await;
        before
    };
    one_call("serve-1").await;
    let first = counts(&setup.journal()).await;
    assert!(
        first.restart_writes >= 1 && first.restarts >= 1,
        "{first:?}"
    );
    assert_eq!(
        (first.closes, first.bound_checkpoints, first.reader_warnings),
        (0, 0, 0),
        "{first:?}"
    );
    assert_eq!((first.last_bound_ms, first.last_reader_ms), (None, None));

    // Totals no run of this test could reach: 1,000 more restarts and 3
    // closes at R. The next `serve` starts from them and adds to them.
    change_counts(
        &setup.journal(),
        "UPDATE wal_restart SET restarts = restarts + 1000, closes = 3 WHERE id = 1",
    )
    .await;
    let seeded = counts(&setup.journal()).await;
    let at_start = one_call("serve-2").await;
    assert!(
        at_start.restarts >= seeded.restarts && at_start.closes == 3,
        "a start reset the store's totals: {seeded:?} then {at_start:?}"
    );
    let last = counts(&setup.journal()).await;
    assert!(
        last.restart_writes > seeded.restart_writes && last.restarts > seeded.restarts,
        "{seeded:?} then {last:?}"
    );
    assert_eq!(last.closes, 3, "{last:?}");

    // Closes at R never warn, however many.
    let config = doctor_config(&setup, None);
    assert_eq!(config["status"], "ok", "{config:#?}");
    let (message, fix, wal) = doctor_wal(&config, last, false);
    assert_eq!(
        wal["file_bytes"], 0,
        "serve's exit leaves no -wal: {wal:#?}"
    );
    assert!(message.contains("journal WAL 0.0 MiB"), "{message}");
    for cause in [PAST_B_NOW, READER_HELD, WRITERS_CHECKPOINTED] {
        assert!(!message.contains(cause), "{cause}: {message}");
    }
    assert!(fix.is_empty(), "a fix on a quiet store: {fix}");
}

/// #472, the operator's view (the tester's point 3 of 8042691643; ruled
/// in 8040462377): a restart write a reader keeps from restarting the WAL
/// is counted as a restart write and not as a restart, so `doctor` shows
/// restart writes ahead of restarts, in its text and in `--json`. The steps
/// are the blocked restart write's
/// (`jrn_001_a_restart_write_a_reader_keeps_from_restarting_counts_no_restart`):
/// the task, held at its first quiet trigger, makes its restart write once
/// a reader's snapshot holds every frame, and SQLite cannot restart the
/// WAL under it. `doctor` runs once `serve` has stopped and the reader has
/// let go, so its figures are exact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_doctor_shows_restart_writes_ahead_of_restarts_when_a_reader_blocked_one() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["quiet", "restart_write"]).await;
    note(&serve.client).await;
    call(&serve.client, "get_tool", json!({"name": "svc.note"})).await;
    finished_runs(&setup.journal(), 1).await;
    setup.held("quiet").await;
    let (pool, snapshot) = snapshot(&setup.journal()).await;
    let salt = wal_first_salt(&setup.wal()).expect("a WAL header");
    let before = counts(&setup.journal()).await;
    let in_use = wal_in_use(&setup.wal());
    setup.release("quiet");
    setup.held("restart_write").await;
    setup.release("restart_write");
    let deadline = Instant::now() + WITHIN;
    while wal_in_use(&setup.wal()) <= in_use {
        assert!(
            Instant::now() < deadline,
            "the restart write was never made"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        wal_first_salt(&setup.wal()),
        Some(salt),
        "the WAL restarted under the reader"
    );
    serve.stop().await;
    snapshot.rollback().await.expect("the reader lets go");
    pool.close().await;
    let after = counts(&setup.journal()).await;
    assert_eq!(
        (after.restart_writes, after.restarts),
        (before.restart_writes + 1, before.restarts),
        "the blocked restart write: {before:?}, then {after:?}"
    );

    // `--json`: both figures, exact, the first ahead of the second.
    let config = doctor_config(&setup, None);
    let (message, _, wal) = doctor_wal(&config, after, false);
    let shown = |key: &str| wal.get(key).and_then(Value::as_i64);
    assert!(
        shown("restart_writes") > shown("restarts"),
        "restart writes are not ahead of restarts: {wal:#?}"
    );
    let totals = format!(
        "{} WAL restart writes, {} WAL restarts,",
        after.restart_writes, after.restarts
    );
    assert!(message.contains(&totals), "--json's message: {message}");

    // The text `doctor` prints: the same figures.
    let dir = setup.path();
    let text = crate::support::callgate_with_env(
        dir,
        dir,
        &[
            ("CALLGATE_SECRET_CALLGATE_RESULT_KEY", RESULT_KEY),
            ("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC_KEY),
        ],
        &["doctor", "--timeout", "2s"],
    );
    assert!(
        text.stdout.contains(&totals),
        "doctor's text does not show {totals:?}:\n{}\n{}",
        text.stdout,
        text.stderr
    );
}

/// #378, criterion 18, Case 1: a reader holds the WAL past B. While `-wal`
/// is past B, `doctor` warns of that and of the reader's event, each with
/// its fix. Once the reader has let go and `serve` has stopped, the event
/// alone still warns, for 24 hours on doctor's clock; at 24 hours the check
/// is `ok` again and the totals still count it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_doctor_warns_while_the_wal_is_past_b_and_for_a_day_after_a_reader_held_it() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &[]).await;
    note(&serve.client).await;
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
        assert!(scripts < 64, "the WAL never passed B");
    }
    reader_warnings(&serve, 1, "the reader holds the WAL past B").await;

    // The reader still holds the WAL, past B on disk.
    let held = counted_warnings(&setup, 1, "the reader holds the WAL past B").await;
    assert_eq!(held.reader_warnings, 1, "{held:?}");
    assert!(held.last_reader_ms.is_some(), "{held:?}");
    let config = doctor_config(&setup, None);
    assert_eq!(config["status"], "warn", "{config:#?}");
    let (message, fix, wal) = doctor_wal(&config, held, true);
    assert!(
        wal["file_bytes"].as_u64().is_some_and(|b| b > WAL_BOUND),
        "-wal's size past B: {wal:#?}"
    );
    assert!(message.contains(PAST_B_NOW), "{message}");
    assert!(message.contains(READER_HELD), "{message}");
    assert!(!message.contains(WRITERS_CHECKPOINTED), "{message}");
    assert!(fix.contains(PAST_B_FIX), "{fix}");
    assert!(fix.contains(READER_FIX), "{fix}");

    // The reader lets go; `serve` restarts the WAL and stops, leaving none.
    let before = wal_first_salt(&setup.wal());
    snapshot.rollback().await.expect("the reader lets go");
    pool.close().await;
    restarted(&setup, before, Some(&serve.client), "the reader let go").await;
    serve.stop().await;
    let stopped = counts(&setup.journal()).await;
    assert_eq!(
        (stopped.reader_warnings, stopped.last_reader_ms),
        (held.reader_warnings, held.last_reader_ms),
        "{stopped:?}"
    );
    let config = doctor_config(&setup, None);
    assert_eq!(
        config["status"], "warn",
        "the event is under 24 h old: {config:#?}"
    );
    let (message, fix, wal) = doctor_wal(&config, stopped, false);
    assert_eq!(wal["file_bytes"], 0, "{wal:#?}");
    assert!(!message.contains(PAST_B_NOW), "{message}");
    assert!(message.contains(READER_HELD), "{message}");
    assert!(!fix.contains(PAST_B_FIX), "{fix}");
    assert!(fix.contains(READER_FIX), "{fix}");

    // On doctor's clock, a minute short of 24 hours after the reader's
    // event it still warns of it; at 24 hours it no longer does, and the
    // totals still count it. Once the reader let go, the WAL was still past
    // B on disk, so the next commit's writer may have checkpointed it (Case
    // 2, dated a little later): the check is `ok` 24 hours after the
    // latest event.
    let at = stopped.last_reader_ms.expect("the event's time");
    let config = doctor_config(&setup, Some(at + RECENT_MS - 60_000));
    assert_eq!(config["status"], "warn", "{config:#?}");
    let (message, fix, _) = doctor_wal(&config, stopped, false);
    assert!(
        message.contains(&format!("{READER_HELD} 23 h ago")),
        "{message}"
    );
    assert!(fix.contains(READER_FIX), "{fix}");
    let config = doctor_config(&setup, Some(at + RECENT_MS));
    let (message, fix, _) = doctor_wal(&config, stopped, false);
    assert!(!message.contains(READER_HELD), "{message}");
    assert!(!fix.contains(READER_FIX), "{fix}");
    let latest = at.max(stopped.last_bound_ms.unwrap_or(at));
    let config = doctor_config(&setup, Some(latest + RECENT_MS));
    assert_eq!(config["status"], "ok", "{config:#?}");
    let (_, fix, _) = doctor_wal(&config, stopped, false);
    assert!(fix.is_empty(), "{fix}");
}

/// #378, criterion 18, Case 2: with the task stopped, the writers
/// checkpoint the WAL past B. After `serve` has stopped, `doctor` warns of
/// that event, with the fix that names the checkpoint task, counts it, and
/// stops warning at 24 hours.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_doctor_warns_for_a_day_after_the_writers_checkpointed_past_b() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["trigger"]).await;
    note(&serve.client).await;
    setup.held("trigger").await;
    let first = wal_first_salt(&setup.wal()).expect("a WAL header");
    let mut scripts = 0;
    while wal_first_salt(&setup.wal()) == Some(first) {
        script(&serve.client, "blob", 1).await;
        scripts += 1;
        assert!(scripts < 64, "the WAL never restarted");
    }
    let deadline = Instant::now() + WITHIN;
    while serve.warnings("writers").is_empty() {
        assert!(Instant::now() < deadline, "no Case 2 event was logged");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    setup.release("trigger");
    serve.stop().await;

    let stopped = counts(&setup.journal()).await;
    assert_eq!(stopped.bound_checkpoints, 1, "{stopped:?}");
    assert!(stopped.last_bound_ms.is_some(), "{stopped:?}");
    assert_eq!(stopped.reader_warnings, 0, "{stopped:?}");
    let config = doctor_config(&setup, None);
    assert_eq!(config["status"], "warn", "{config:#?}");
    let (message, fix, wal) = doctor_wal(&config, stopped, false);
    assert_eq!(wal["file_bytes"], 0, "{wal:#?}");
    assert!(message.contains(WRITERS_CHECKPOINTED), "{message}");
    assert!(!message.contains(READER_HELD), "{message}");
    assert!(!message.contains(PAST_B_NOW), "{message}");
    assert!(fix.contains(WRITERS_FIX), "{fix}");
    assert!(!fix.contains(READER_FIX), "{fix}");

    // The same 24 hours as a reader's event.
    let at = stopped.last_bound_ms.expect("the event's time");
    let config = doctor_config(&setup, Some(at + RECENT_MS - 60_000));
    assert_eq!(config["status"], "warn", "{config:#?}");
    let config = doctor_config(&setup, Some(at + RECENT_MS));
    assert_eq!(config["status"], "ok", "{config:#?}");
    let (message, fix, _) = doctor_wal(&config, stopped, false);
    assert!(!message.contains(WRITERS_CHECKPOINTED), "{message}");
    assert!(fix.is_empty(), "{fix}");
}

/// #378, criterion 18, a store from before the migration (criterion 17):
/// `doctor` opens the store read-only, so nothing creates `wal_restart`.
/// The check is `ok`, with the size of `-wal` and totals of 0, and the
/// store is left as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_doctor_on_a_store_from_before_the_migration_shows_totals_of_0() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &[]).await;
    note(&serve.client).await;
    serve.stop().await;
    change_counts(&setup.journal(), "DROP TABLE wal_restart").await;

    let config = doctor_config(&setup, None);
    assert_eq!(config["status"], "ok", "{config:#?}");
    let (message, fix, wal) = doctor_wal(&config, Counts::default(), false);
    assert_eq!(wal["file_bytes"], 0, "{wal:#?}");
    assert!(message.contains("journal WAL 0.0 MiB"), "{message}");
    assert!(fix.is_empty(), "{fix}");

    let pool = reader(&setup.journal()).await;
    let tables: i64 =
        sqlx::query_scalar("SELECT count(*) FROM sqlite_master WHERE name = 'wal_restart'")
            .fetch_one(&pool)
            .await
            .expect("the store's tables");
    pool.close().await;
    assert_eq!(tables, 0, "doctor created wal_restart in the store");
}

/// #378, the review of #417, change 11: `doctor`'s warning that `-wal` is
/// past B now needs only the file's size, not `wal_restart`'s row. A reader
/// holds the WAL past B and `serve` is killed, so `-wal` stays past B on
/// disk; the row's Case 1 time is then made a text that does not decode.
/// `doctor` still warns that the WAL is past its bound now, with the fix,
/// and `details.wal` names the size.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_doctor_warns_of_a_wal_past_b_when_it_cannot_read_the_totals() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &[]).await;
    note(&serve.client).await;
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
        assert!(scripts < 64, "the WAL never passed B");
    }
    let deadline = Instant::now() + WITHIN;
    while counts(&setup.journal()).await.reader_warnings == 0 {
        assert!(Instant::now() < deadline, "no Case 1 warning was counted");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    serve.kill().await;

    // The row exists (the Case 1 count wrote it); its time becomes a text.
    change_counts(
        &setup.journal(),
        "UPDATE wal_restart SET last_reader_ms = 'not a time' WHERE id = 1",
    )
    .await;
    let file_bytes = std::fs::metadata(setup.wal()).expect("-wal").len();
    assert!(file_bytes > WAL_BOUND, "-wal is {file_bytes} bytes");

    let config = doctor_config(&setup, None);
    assert_eq!(config["status"], "warn", "{config:#?}");
    let message = config["message"].as_str().unwrap_or_default();
    let fix = config
        .get("fix")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(message.contains(PAST_B_NOW), "{message}");
    assert!(
        message.contains("its totals could not be read"),
        "{message}"
    );
    assert!(fix.contains(PAST_B_FIX), "{fix}");
    assert_eq!(
        config["details"]["wal"]["totals_read"], false,
        "{config:#?}"
    );
    assert!(
        config["details"]["wal"]["file_bytes"]
            .as_u64()
            .is_some_and(|b| b > WAL_BOUND),
        "details.wal names -wal's size: {config:#?}"
    );

    snapshot.rollback().await.expect("the reader lets go");
    pool.close().await;
}

// --- the review of #417 (comment of 23 Dec, 01:20): tests it found missing ---

/// A read snapshot of the store on a connection of the test's own, which
/// holds the WAL's frames from its start on until it is let go.
async fn snapshot(journal: &Path) -> (sqlx::SqlitePool, sqlx::Transaction<'static, sqlx::Sqlite>) {
    let pool = reader(journal).await;
    let mut snapshot = pool.begin().await.expect("a read transaction");
    let _: i64 = sqlx::query_scalar("SELECT count(*) FROM journal_entries")
        .fetch_one(&mut *snapshot)
        .await
        .expect("a snapshot");
    (pool, snapshot)
}

/// `wal_restart`'s `restart_writes` (#472): the restart writes made, each
/// counted in the write itself, so the row shows it once the write has
/// committed, whether or not SQLite restarted the WAL at it. 0 before the
/// first count. Read on its own, so the tests that read [`counts`] do not
/// depend on the column.
async fn restart_writes(journal: &Path) -> i64 {
    let pool = reader(journal).await;
    let found: Option<i64> =
        sqlx::query_scalar("SELECT restart_writes FROM wal_restart WHERE id = 1")
            .fetch_optional(&pool)
            .await
            .expect("wal_restart's restart_writes");
    pool.close().await;
    found.unwrap_or_default()
}

/// [`restart_writes`] once it is past `before`, within [`WITHIN`].
async fn written_past(setup: &Setup, before: i64, what: &str) -> i64 {
    let deadline = Instant::now() + WITHIN;
    loop {
        let now = restart_writes(&setup.journal()).await;
        if now > before {
            return now;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: no restart write was counted within {WITHIN:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Waits until the store holds `runs` `run_finished` entries, read through
/// the WAL: each call's records, which the journal's writer commits in
/// order after its answer, are then all committed.
async fn finished_runs(journal: &Path, runs: i64) {
    let deadline = Instant::now() + WITHIN;
    loop {
        let pool = reader(journal).await;
        let finished: i64 =
            sqlx::query_scalar("SELECT count(*) FROM journal_entries WHERE kind = 'run_finished'")
                .fetch_one(&pool)
                .await
                .expect("the runs finished");
        pool.close().await;
        if finished >= runs {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{finished} runs of {runs} finished within {WITHIN:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// #378, the review of #417, change 1: a `PASSIVE` checkpoint that a reader
/// kept short is tried again once the reader ends, with no further commit.
/// A reader's snapshot starts after one call's commit and before a
/// second's; the quiet trigger's checkpoint then cannot copy the second
/// call's frames. The reader ends and nothing else is written: the second
/// call's decision must still reach `journal.db`, as the quiet trigger
/// stays armed while anything is uncopied. The `quiet` stage stands in for
/// the quiet time, so no timer decides it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_checkpoint_a_reader_kept_short_is_tried_again_with_no_further_commit() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["quiet", "checkpointed"]).await;
    note(&serve.client).await;
    setup.held("quiet").await;
    let (pool, snapshot) = snapshot(&setup.journal()).await;
    note(&serve.client).await;
    // Nothing of `serve`'s may be written once the reader has let go: both
    // calls' records are committed, and `get_tool` waits for the samples
    // of their results to be merged into the observed type (TYP-004), which
    // its writer would otherwise store up to 150 ms later.
    call(&serve.client, "get_tool", json!({"name": "svc.note"})).await;
    finished_runs(&setup.journal(), 2).await;

    let checkpoints = EveryHit::start(&setup, "checkpointed");
    setup.release("quiet");
    checkpoints
        .more_than(0, "the quiet time, with the reader holding")
        .await;
    assert!(
        decisions_in_journal_db(&setup, "note").await < 2,
        "the reader did not keep the second call's decision out of journal.db"
    );

    snapshot.rollback().await.expect("the reader lets go");
    pool.close().await;
    let deadline = Instant::now() + WITHIN;
    while decisions_in_journal_db(&setup, "note").await < 2 {
        assert!(
            Instant::now() < deadline,
            "the decision a reader kept from the checkpoint was not in journal.db within \
             {WITHIN:?} of the reader ending, with no commit after it"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // The shutdown's checkpoint is let go too.
    serve.stop().await;
    drop(checkpoints);
}

/// #378, the review of #417 (a guard): the restart write does not arm the
/// task, so a `serve` with nothing to write does not checkpoint again. The
/// `quiet` stage is released once and stays released, so an armed task
/// checkpoints at once: a restart write that armed it would checkpoint and
/// restart again and again, hundreds of times in the window. A correct
/// task adds none: the call's records and its observed type are committed
/// before the quiet time; two are allowed for a write of `serve`'s own. A negative window:
/// it can only pass falsely, never fail falsely.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_an_idle_serve_does_not_checkpoint_again_after_its_restart_write() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["quiet", "checkpointed"]).await;
    note(&serve.client).await;
    setup.held("quiet").await;
    call(&serve.client, "get_tool", json!({"name": "svc.note"})).await;
    finished_runs(&setup.journal(), 1).await;
    let checkpoints = EveryHit::start(&setup, "checkpointed");
    setup.release("quiet");
    // Restart writes, counted in the write itself; a restart is counted
    // only once seen, with a later count write (#472).
    let deadline = Instant::now() + WITHIN;
    while counts(&setup.journal()).await.restart_writes == 0 {
        assert!(Instant::now() < deadline, "no restart write after a call");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (hits, writes) = (
        checkpoints.hits(),
        counts(&setup.journal()).await.restart_writes,
    );
    assert!(hits >= 1, "a restart write with no checkpoint before it");

    tokio::time::sleep(Duration::from_secs(3)).await;
    let (more_hits, more_writes) = (
        checkpoints.hits() - hits,
        counts(&setup.journal()).await.restart_writes - writes,
    );
    assert!(
        more_hits <= 2 && more_writes <= 2,
        "with nothing written, the task checkpointed {more_hits} more times and made \
         {more_writes} more restart writes in 3 s"
    );
    // The shutdown's checkpoint is let go too.
    serve.stop().await;
    drop(checkpoints);
}

/// #378, the review of #417 (a guard): the task does not hold the write
/// turn across its `PASSIVE` checkpoint. Held right after one (with no
/// close: the WAL is small), calls are answered and their decisions
/// stored; a turn held from before the checkpoint would keep each call's
/// write waiting until it failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_calls_are_answered_while_the_task_is_held_right_after_its_passive_checkpoint() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["checkpointed"]).await;
    note(&serve.client).await;
    setup.held("checkpointed").await;
    assert!(
        wal_in_use(&setup.wal()) < WAL_CLOSE,
        "the WAL is past R: this checkpoint could be a close's"
    );
    for _ in 0..5 {
        note(&serve.client).await;
    }
    assert_eq!(
        decisions(&setup.journal(), "note").await,
        6,
        "every answered call's decision is in the store"
    );
    setup.release("checkpointed");
    serve.stop().await;
}

/// #378, the review of #417, change 3: a reader that held the WAL past B
/// and lets go, with the task alive, is followed by the task's checkpoint,
/// not by a writer's Case 2. The calls after the reader ends commit while
/// `-wal` is still past B on disk; none of them checkpoints, no bound
/// checkpoint is counted and none is logged, and the WAL restarts.
///
/// The writers leave the WAL to the task for `TASK_LATE` after the last
/// reader event. `task_late` is named and never released, so that time
/// does not run out on a loaded box before the task's next checkpoint, on
/// its own 1 s timer, has copied the WAL and stamped the reader gone
/// (#461). The test is about who restarts the WAL, not about the 2 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_reader_that_lets_go_past_b_leaves_the_checkpoint_to_the_live_task() {
    let setup = Setup::small_bound();
    let serve = setup.serve("serve", &["task_late"]).await;
    note(&serve.client).await;
    let (pool, snapshot) = snapshot(&setup.journal()).await;
    let mut scripts = 0;
    while wal_in_use(&setup.wal()) <= SMALL_BOUND + 4 * BLOB {
        script(&serve.client, "blob", 1).await;
        scripts += 1;
        assert!(scripts < 64, "the WAL never passed B");
    }
    reader_warnings(&serve, 1, "the reader holds the WAL past B").await;

    let before = wal_first_salt(&setup.wal());
    let counted = counts(&setup.journal()).await;
    snapshot.rollback().await.expect("the reader lets go");
    pool.close().await;
    restarted(&setup, before, Some(&serve.client), "the reader let go").await;
    // Whoever restarted the WAL made a restart write, a writer's Case 2
    // counted with it: read from the row that shows the write (#430). The
    // restart is counted once seen, after the write, at the latest by the
    // flush as `serve` stops (#472).
    let after = counted_restart_write(&setup, counted.restart_writes, "the reader let go").await;
    assert!(
        serve.warnings("writers").is_empty(),
        "Case 2 was logged while the task was alive: {:?}; {after:?}",
        serve.warnings("writers")
    );
    assert_eq!(
        (after.bound_checkpoints, after.last_bound_ms),
        (0, None),
        "a writer checkpointed past B while the task was alive: {after:?}"
    );
    serve.stop().await;
    let stopped = counts(&setup.journal()).await;
    assert!(
        stopped.restarts > counted.restarts,
        "the WAL restarted, but no restart was counted: {stopped:?}"
    );
}

/// #378, the review of #417: the task under `durability = "fsync"` (every
/// other test runs under `process`). Held before its checkpoint, calls are
/// answered and nothing reaches `journal.db`; let go, it copies the WAL
/// and makes its restart write, counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_under_fsync_the_task_checkpoints_and_restarts_off_the_call_path() {
    let setup = Setup::with_durability("fsync");
    let serve = setup.serve("serve", &["checkpoint"]).await;
    note(&serve.client).await;
    setup.held("checkpoint").await;
    for _ in 0..5 {
        note(&serve.client).await;
    }
    assert_eq!(decisions(&setup.journal(), "note").await, 6);
    assert_eq!(
        decisions_in_journal_db(&setup, "note").await,
        0,
        "a decision reached journal.db while the task was held before its checkpoint"
    );
    let before = wal_first_salt(&setup.wal());
    let counted = counts(&setup.journal()).await;
    setup.release("checkpoint");
    restarted(&setup, before, None, "the task was let go").await;
    assert_eq!(decisions_in_journal_db(&setup, "note").await, 6);
    // The restart write is counted in itself, seen once it commits (#430);
    // the restart once seen, after the write, at the latest by the flush as
    // `serve` stops (#472).
    counted_restart_write(&setup, counted.restart_writes, "the task was let go").await;
    serve.stop().await;
    let stopped = counts(&setup.journal()).await;
    assert!(
        stopped.restarts > counted.restarts,
        "the task was let go: the WAL restarted, but no restart was counted: {stopped:?}"
    );
}

/// Doctor's clock in the future-dated test: 2027-01-15T08:00:00Z.
const DOCTOR_NOW_MS: i64 = 1_800_000_000_000;

/// #378, the review of #417, change 11 (the architect's answer of 23 Dec):
/// an event dated after `doctor`'s now (a clock set back, or another
/// host's) counts as recent, and the message says it is dated in the
/// future. The row is written as a store would hold it: one Case 2 an hour
/// ahead of doctor's clock and one Case 1 two hours ahead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_doctor_counts_an_event_dated_in_the_future_as_recent_and_says_so() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &[]).await;
    note(&serve.client).await;
    serve.stop().await;
    change_counts(
        &setup.journal(),
        "INSERT OR REPLACE INTO wal_restart (id, restarts, closes, bound_checkpoints, \
         reader_warnings, last_bound_ms, last_reader_ms) \
         VALUES (1, 2, 0, 1, 1, 1800003600000, 1800007200000)",
    )
    .await;
    let seeded = counts(&setup.journal()).await;
    assert_eq!(
        (seeded.last_bound_ms, seeded.last_reader_ms),
        (
            Some(DOCTOR_NOW_MS + 3_600_000),
            Some(DOCTOR_NOW_MS + 7_200_000)
        )
    );

    let config = doctor_config(&setup, Some(DOCTOR_NOW_MS));
    assert_eq!(config["status"], "warn", "{config:#?}");
    let (message, fix, _) = doctor_wal(&config, seeded, false);
    assert!(message.contains(WRITERS_CHECKPOINTED), "{message}");
    assert!(message.contains(READER_HELD), "{message}");
    assert_eq!(
        message.matches("in the future").count(),
        2,
        "each event says it is dated in the future: {message}"
    );
    assert!(!message.contains(" ago"), "{message}");
    assert!(
        fix.contains(WRITERS_FIX) && fix.contains(READER_FIX),
        "{fix}"
    );
}

// --- the second review of #417 (comment 7976410868): A, B and C ---------------------------

/// What keeps the task's checkpoints from copying the WAL.
#[derive(Debug, Clone, Copy)]
enum Holder {
    /// A read snapshot of the test's, taken before the frames.
    Reader,
    /// `WAL_CKPT_LOCK`, held by the test as another process's checkpoint
    /// would hold it: every checkpoint of the task finds another running.
    CheckpointLock,
}

/// #378, the second review of #417, change A, as ruled (a cycle that
/// copies frames arms the count trigger; one that copies none turns it
/// off): frames the task cannot copy are tried once per quiet interval.
/// Over 1,000 frames are committed that the task cannot copy (a reader
/// holds them, or another checkpoint holds the lock); the count trigger
/// checkpoints as they are written. The task is let go one checkpoint at a
/// time until it waits for the quiet interval. A reader's snapshot leaves
/// the frames written before it to copy, so its first checkpoint may copy
/// some, and one more may follow at once; with the lock held none copies
/// anything, and none may follow. From there, three times: no checkpoint
/// during a second of the wait; the quiet interval's end (the `quiet`
/// stage's release) brings one checkpoint, which copies nothing; and its
/// next stop is the quiet wait, with no checkpoint before it. The quiet
/// time is the stage's, so no timer decides it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[rstest]
#[case::a_reader_holds_them(Holder::Reader)]
#[case::another_checkpoint_holds_the_lock(Holder::CheckpointLock)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_frames_it_cannot_copy_are_tried_once_per_quiet_interval(#[case] holder: Holder) {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["quiet", "checkpointed"]).await;
    note(&serve.client).await;
    setup.held("quiet").await;
    // From here on, in `CheckpointLock`'s case, this process opens the
    // store no more: closing an fcntl-locked file's other handle would let
    // the lock go.
    let (reader, lock) = match holder {
        Holder::Reader => (Some(snapshot(&setup.journal()).await), None),
        Holder::CheckpointLock => (None, Some(take_checkpoint_lock(&setup.shm()))),
    };
    // Two scripts of 4 MiB results: over 2,000 frames, which the count
    // trigger checkpoints as they are written, short of all of them.
    script(&serve.client, "blob", 2).await;
    setup.held("checkpointed").await;
    let copies_first = match holder {
        Holder::Reader => 1,
        Holder::CheckpointLock => 0,
    };
    assert_eq!(
        to_quiet_or_close(&setup, copies_first, &format!("{holder:?}, before step 1")).await,
        "quiet"
    );

    for step in 1..=3 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(
            !setup.holds_at("checkpointed"),
            "{holder:?}, step {step}: the task checkpointed during the quiet interval"
        );
        setup.release("quiet");
        setup.held("checkpointed").await;
        assert_eq!(
            to_quiet_or_close(
                &setup,
                0,
                &format!(
                    "{holder:?}, step {step}: the task checkpointed again before the quiet \
                     interval's end"
                ),
            )
            .await,
            "quiet"
        );
    }

    let checkpoints = EveryHit::start(&setup, "checkpointed");
    drop(lock);
    if let Some((pool, snapshot)) = reader {
        snapshot.rollback().await.expect("the reader lets go");
        pool.close().await;
    }
    serve.stop().await;
    drop(checkpoints);
}

/// #378, the ruling on A's form (#417): a checkpoint that copies some
/// frames and leaves some arms the count trigger again, as in the ordinary
/// case of a short read that overlaps one checkpoint. A read begins after
/// a note and before three more; the quiet trigger's checkpoint copies the
/// first note's frames and leaves the others; the read then ends. With
/// `quiet` held from then on, and not released again, over 1,000 frames
/// are committed: a checkpoint must come. Only the count trigger can start
/// it: the WAL stays under B, and `quiet` holds for two minutes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_checkpoint_that_copies_some_frames_and_leaves_some_arms_the_count_trigger() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["quiet", "checkpointed"]).await;
    note(&serve.client).await;
    setup.held("quiet").await;
    let (pool, snapshot) = snapshot(&setup.journal()).await;
    for _ in 0..3 {
        note(&serve.client).await;
    }
    setup.release("quiet");
    setup.held("checkpointed").await;
    setup.hold_again("quiet");
    snapshot.rollback().await.expect("the reader lets go");
    pool.close().await;
    setup.let_one_go("checkpointed").await;

    script(&serve.client, "blob", 1).await;
    let deadline = Instant::now() + WITHIN;
    while !setup.holds_at("checkpointed") {
        assert!(
            Instant::now() < deadline,
            "no checkpoint within {WITHIN:?} of over 1,000 frames committed with `quiet` held, \
             after a checkpoint that copied some frames and left some: the count trigger is \
             off"
        );
        note(&serve.client).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        !setup.holds().join("quiet-release").exists(),
        "the test released `quiet`"
    );
    assert!(
        wal_in_use(&setup.wal()) < WAL_BOUND,
        "the WAL passed B: a writer past B may have started the checkpoint"
    );

    let checkpoints = EveryHit::start(&setup, "checkpointed");
    serve.stop().await;
    drop(checkpoints);
}

/// Waits until the task holds at one of `stages`, and gives the first of
/// them, in their order, that it holds at.
async fn next_stop<'a>(setup: &Setup, stages: &[&'a str], what: &str) -> &'a str {
    let deadline = Instant::now() + WITHIN;
    loop {
        if let Some(stage) = stages.iter().copied().find(|stage| setup.holds_at(stage)) {
            return stage;
        }
        assert!(
            Instant::now() < deadline,
            "{what}: the task held at none of {stages:?} within {WITHIN:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// From a hold at `checkpointed`: lets the task go on, one checkpoint at a
/// time, until its next stop is the quiet wait (a `quiet-held` made after
/// the last release was taken back) or a close, and gives that stop. At
/// most `more` further checkpoints may come before it.
async fn to_quiet_or_close(setup: &Setup, more: usize, what: &str) -> &'static str {
    for _ in 0..=more {
        setup.hold_again("quiet");
        setup.let_one_go("checkpointed").await;
        match next_stop(setup, &["close", "checkpointed", "quiet"], what).await {
            "checkpointed" => {}
            "close" => return "close",
            _ => return "quiet",
        }
    }
    panic!("{what}: more than {more} checkpoints before the task waited for the quiet interval");
}

/// #378, the second review of #417, change B: a reader sighting older than
/// `TASK_LATE` is no sighting. A checkpoint stops short at a reader; the
/// reader ends and another process's checkpoint takes the lock (the test
/// holds `WAL_CKPT_LOCK`) and keeps it, so each checkpoint of the task
/// from then on finds another running and leaves the sighting as it was.
/// The WAL is written past B: once the sighting is old, a Case 2 job
/// starts, and its `FULL`, which finds the lock taken too, warns with
/// `held_by = "checkpoint"` and the WAL's size past B.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_an_old_reader_sighting_does_not_keep_case_2_from_another_checkpoints_lock() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["checkpointed", "bound_job"]).await;
    let (pool, snapshot) = snapshot(&setup.journal()).await;
    note(&serve.client).await;
    // The quiet trigger's checkpoint, which the reader keeps short, held
    // before the task reads its report.
    setup.held("checkpointed").await;
    snapshot.rollback().await.expect("the reader lets go");
    pool.close().await;
    let lock = take_checkpoint_lock(&setup.shm());
    setup.let_one_go("checkpointed").await;
    let checkpoints = EveryHit::start(&setup, "checkpointed");
    checkpoints
        .more_than(0, "the reader's sighting, with the lock taken")
        .await;

    let mut scripts = 0;
    while wal_in_use(&setup.wal()) <= WAL_BOUND {
        script(&serve.client, "blob", 2).await;
        scripts += 1;
        assert!(scripts < 64, "the WAL never passed B");
    }
    let deadline = Instant::now() + WITHIN;
    while !setup.holds_at("bound_job") {
        assert!(
            Instant::now() < deadline,
            "no Case 2 job started within {WITHIN:?} of the WAL passing B, with only an old \
             reader sighting and another checkpoint holding the lock"
        );
        note(&serve.client).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    setup.release("bound_job");
    let deadline = Instant::now() + WITHIN;
    while serve.warnings("checkpoint").is_empty() {
        assert!(
            Instant::now() < deadline,
            "the Case 2 job gave no `held_by = \"checkpoint\"` warning"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let warned = serve.warnings("checkpoint");
    assert!(
        field(&warned[0], "wal_bytes")
            .and_then(Value::as_u64)
            .is_some_and(|b| b > WAL_BOUND),
        "the warning names the WAL's size past B: {warned:?}"
    );
    drop(lock);
    serve.stop().await;
    drop(checkpoints);
}

/// The `WARN` events of `serve`'s log whose message starts with `start`.
fn warned_that(serve: &Serve, start: &str) -> usize {
    warnings_that(serve, start).len()
}

/// #378, the second review of #417, change C: one failure of the task
/// costs nothing, a second within a minute waits. The task panics at a
/// trigger (the `panic` stage); the supervisor starts it again at once,
/// without waiting at `task_restart`, and the new task reaches its first
/// trigger. It panics again within the minute: this time the supervisor
/// waits (held at `task_restart`), and no task runs until its release.
/// Each end is warned once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_task_that_ends_starts_again_at_once_and_a_second_end_within_a_minute_waits() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["panic", "task_restart"]).await;
    note(&serve.client).await;
    setup.held("panic").await;

    // The first end: started again at once.
    setup.let_one_go("panic").await;
    let deadline = Instant::now() + WITHIN;
    while !setup.holds_at("panic") {
        assert!(
            !setup.holds_at("task_restart"),
            "the first end of the task waited before the task was started again"
        );
        assert!(
            Instant::now() < deadline,
            "the task was not started again within {WITHIN:?} of its first end"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!setup.holds_at("task_restart"));
    note(&serve.client).await;

    // The second end, within the minute: the supervisor waits.
    setup.let_one_go("panic").await;
    setup.held("task_restart").await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        !setup.holds_at("panic"),
        "a task ran while the supervisor waited to start it again"
    );
    note(&serve.client).await;
    setup.let_one_go("task_restart").await;
    setup.held("panic").await;

    let ended = warned_that(&serve, "the journal's checkpoint task ended");
    assert_eq!(ended, 2, "each end of the task is warned once");
    // The task is held at its trigger; a stop would wait for it.
    serve.kill().await;
}

/// #378, the mirror of change 3 (the architect's answer on #417): with the
/// task ended, a writer keeps B at once, and its warning says why. The
/// task panics at its triggers (the `panic` stage) until the supervisor
/// waits to start it again (at `task_restart`, so after one end or two,
/// as change C has it). Then the WAL is written past B: the turn's end that
/// first reads it past B starts a Case 2 job, with no further commit and
/// no wait for `TASK_LATE`; the job restarts the WAL and warns with
/// `held_by = "writers"` and `cause = "task_ended"`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_with_the_task_ended_a_writer_keeps_b_at_once_and_says_the_task_ended() {
    let setup = Setup::new();
    let serve = setup
        .serve("serve", &["panic", "task_restart", "bound_job"])
        .await;
    note(&serve.client).await;
    let mut ends = 0;
    while !setup.holds_at("task_restart") {
        setup.held("panic").await;
        setup.let_one_go("panic").await;
        ends += 1;
        assert!(ends <= 2, "the supervisor did not wait after two ends");
        let deadline = Instant::now() + WITHIN;
        while !setup.holds_at("task_restart") && !setup.holds_at("panic") {
            assert!(
                Instant::now() < deadline,
                "after the task's end {ends}, neither a new task nor the supervisor's wait"
            );
            note(&serve.client).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    let first = wal_first_salt(&setup.wal());
    let mut scripts = 0;
    while wal_in_use(&setup.wal()) <= WAL_BOUND {
        script(&serve.client, "blob", 1).await;
        scripts += 1;
        assert!(scripts < 64, "the WAL never passed B");
    }
    let deadline = Instant::now() + WITHIN;
    while !setup.holds_at("bound_job") {
        assert!(
            Instant::now() < deadline,
            "no Case 2 job started from the commits that took the WAL past B, with the task \
             ended"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    setup.release("bound_job");
    restarted(&setup, first, None, "the Case 2 job was let go").await;
    let deadline = Instant::now() + WITHIN;
    while serve.warnings("writers").is_empty() {
        assert!(Instant::now() < deadline, "the Case 2 job gave no warning");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let warned = serve.warnings("writers");
    assert_eq!(
        field(&warned[0], "cause").and_then(Value::as_str),
        Some("task_ended"),
        "{warned:?}"
    );
    assert!(
        field(&warned[0], "message")
            .and_then(Value::as_str)
            .is_some_and(|m| m.contains("the checkpoint task has ended")),
        "the warning says the task has ended: {warned:?}"
    );
    // The supervisor still waits at `task_restart`; a stop would wait too.
    serve.kill().await;
}

/// #378, the third read of #417, E2: a close that falls short writes
/// nothing of its own. An idle `serve` is past R with a reader holding the
/// frames, so the task goes to close once a quiet interval and each close
/// falls short. Over five such closes `-wal` does not grow, and
/// `wal_restart` does not change: the short closes' counts are kept. Once
/// the reader ends, the WAL restarts, by the next cycle's restart write
/// (its `PASSIVE` copies everything) or by a close whose `FULL` was
/// waiting when the reader let go. The counts are read after `serve`
/// stops, whose flush writes what is kept: every close, all short but at
/// most one that finished as the reader let go, and exactly one restart.
/// The task is held at its first trigger (the open arms it) until the
/// reader holds, so no cycle restarts the WAL before the reader (#472).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_an_idle_serve_past_r_with_a_reader_holding_writes_nothing_until_it_restarts() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["close", "trigger"]).await;
    let closes_seen = EveryHit::start(&setup, "close");
    note(&serve.client).await;
    let (pool, snapshot) = snapshot(&setup.journal()).await;
    // `trigger`, not `quiet`: a `quiet` let go stands for every later
    // quiet time too, so the closes would come with no quiet interval.
    setup.release("trigger");
    let first = wal_first_salt(&setup.wal()).expect("a WAL header");
    let mut scripts = 0;
    while wal_in_use(&setup.wal()) <= WAL_CLOSE {
        script(&serve.client, "blob", 1).await;
        scripts += 1;
        assert!(scripts < 12, "the WAL never passed R");
    }
    // The calls' type samples are stored (TYP-004); from here on the
    // `serve` makes no call and stores nothing of its own accord.
    call(&serve.client, "get_tool", json!({"name": "svc.note"})).await;
    let idle = closes_seen.hits();
    closes_seen.more_than(idle, "the last call, past R").await;

    let wal = std::fs::metadata(setup.wal()).expect("-wal").len();
    let in_use = wal_in_use(&setup.wal());
    let before = counts(&setup.journal()).await;
    let from = closes_seen.hits();
    closes_seen
        .more_than(
            from + 4,
            "five quiet intervals past R, with a reader holding",
        )
        .await;
    assert_eq!(
        (
            std::fs::metadata(setup.wal()).expect("-wal").len(),
            wal_in_use(&setup.wal())
        ),
        (wal, in_use),
        "-wal grew over five closes of an idle `serve` that fell short (its length, then the \
         bytes in use)"
    );
    assert_eq!(
        counts(&setup.journal()).await,
        before,
        "a close that fell short wrote its count"
    );

    snapshot.rollback().await.expect("the reader lets go");
    pool.close().await;
    restarted(&setup, Some(first), None, "the reader ended").await;
    assert!(
        wal_in_use(&setup.wal()) < WAL_CLOSE,
        "the WAL is past R after the restart"
    );
    // The architect on #417: the restart write may come before or after
    // the counts it would carry are kept, so they are read once `serve`
    // has stopped; its flush writes every count kept.
    serve.stop().await;
    let closes = i64::try_from(closes_seen.hits()).expect("a count");
    drop(closes_seen);
    let after = counts(&setup.journal()).await;
    assert_eq!(after.closes, closes, "every close is counted: {after:?}");
    assert!(
        after.short_closes == closes || after.short_closes == closes - 1,
        "every close short but at most one that finished as the reader let go: {after:?}"
    );
    assert_eq!(
        after.restarts, 1,
        "the WAL restarted once, and once is counted: {after:?}"
    );
}

/// #378, the third read of #417, E1: past B for `PAST_B_WARN` without a
/// restart, `serve` warns, whatever the cause. The case it is for: a
/// reader event kept fresh, so no writer acts, and Case 1's count reset
/// between sightings, so Case 1 never warns. The test makes it with the
/// `quiet` stage and a reader of its own that it hands over at each step
/// ([`hand_over`]): every step has one checkpoint that finds no reader and
/// one that finds the new reader holding frames, and the new reader keeps
/// the WAL from restarting. The WAL grows past B this way. With
/// `past_b_warn` named and not released, three steps past B bring no
/// warning; once it is released, the next step's writes warn once, with
/// the WAL's size and the bound, and three more steps warn no more. No
/// Case 1 or Case 2 warning comes, no Case 2 job starts (`bound_job` is
/// named, so one would hold there), and the WAL never restarts.
///
/// A fresh reader event is the premise, and `task_late`, named and never
/// released, keeps every reader event younger than `TASK_LATE` at the
/// writers' reads (#461). Without it each step's write had to commit
/// within 2 s of the checkpoint that stamped the event, a call's path
/// through `serve` that a loaded box can stretch past 2 s; a writer then
/// started a Case 2 job, as JRN-001 says it should. The warning's
/// `reader_event_age_ms` is the event's real age, so the test bounds it by
/// the time since its step began: the event is the one that step's
/// checkpoint stamped.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_past_b_for_ten_seconds_serve_warns_once_though_no_case_warned() {
    const PAST_B: &str = "the journal's WAL has stayed past its bound";
    let setup = Setup::new();
    let serve = setup
        .serve(
            "serve",
            &[
                "quiet",
                "checkpointed",
                "past_b_warn",
                "bound_job",
                "task_late",
            ],
        )
        .await;
    note(&serve.client).await;
    setup.held("quiet").await;
    let first = wal_first_salt(&setup.wal()).expect("a WAL header");
    let mut reader = snapshot(&setup.journal()).await;

    // Up to B and past it, one 4 MiB script a step.
    let mut steps = 0;
    while wal_in_use(&setup.wal()) <= WAL_BOUND {
        reader = hand_over(&setup, &serve, reader, StepWrite::Script).await;
        steps += 1;
        assert!(steps < 24, "the WAL never passed B");
    }
    for step in 1..=3 {
        reader = hand_over(&setup, &serve, reader, StepWrite::Note).await;
        assert_eq!(
            warnings_that(&serve, PAST_B).len(),
            0,
            "step {step} past B: the warning came with `past_b_warn` held"
        );
    }

    setup.release("past_b_warn");
    // Every reader event before this step is older than this.
    let step_began = Instant::now();
    reader = hand_over(&setup, &serve, reader, StepWrite::Note).await;
    let deadline = Instant::now() + WITHIN;
    while warnings_that(&serve, PAST_B).is_empty() {
        assert!(
            Instant::now() < deadline,
            "no warning within {WITHIN:?} of writes past B once `past_b_warn` was released"
        );
        note(&serve.client).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for _ in 0..3 {
        reader = hand_over(&setup, &serve, reader, StepWrite::Note).await;
    }
    let warned = warnings_that(&serve, PAST_B);
    assert_eq!(warned.len(), 1, "one warning a minute: {warned:?}");
    let number = |name: &str| field(&warned[0], name).and_then(Value::as_u64);
    assert!(
        number("wal_bytes").is_some_and(|bytes| bytes > WAL_BOUND),
        "the WAL's size, past B: {warned:?}"
    );
    assert_eq!(number("bound"), Some(WAL_BOUND), "{warned:?}");
    let step_ms = u64::try_from(step_began.elapsed().as_millis()).expect("ms");
    assert!(
        number("reader_event_age_ms").is_some_and(|age| age <= step_ms),
        "the last reader event, the one the warning step's checkpoint stamped (at most \
         {step_ms} ms old): {warned:?}"
    );
    assert_eq!(
        field(&warned[0], "last_elsewhere").and_then(Value::as_bool),
        Some(false),
        "{warned:?}"
    );

    for held_by in ["reader", "writers", "checkpoint"] {
        let other = serve.warnings(held_by);
        assert!(
            other.is_empty(),
            "a Case 1 or Case 2 warning: the case was not the one E1 is for: {other:?}"
        );
    }
    assert!(
        !setup.holds_at("bound_job"),
        "a writer started a Case 2 job: a reader event was older than TASK_LATE at a read \
         past B"
    );
    assert_eq!(
        wal_first_salt(&setup.wal()),
        Some(first),
        "the WAL restarted"
    );
    let (pool, snapshot) = reader;
    snapshot.rollback().await.expect("the reader lets go");
    pool.close().await;
    serve.kill().await;
}

/// What [`hand_over`] writes between its two checkpoints.
#[derive(Debug, Clone, Copy)]
enum StepWrite {
    /// One script with a 4 MiB result.
    Script,
    /// One note.
    Note,
}

/// One step of E1's test, from the task's quiet wait (`quiet` held) and a
/// reader of the test's that holds frames. A new reader begins at the
/// WAL's end and the old one ends. The quiet trigger's checkpoint then
/// finds no reader: it copies every frame, and the new reader keeps the
/// WAL from restarting, so the task's restart write appends. Then
/// `write`, and the next checkpoint (the quiet trigger's, or the count's
/// during a script) finds the new reader holding those frames; one more
/// may follow (the first close past R). The step ends at the quiet wait
/// and gives the new reader.
async fn hand_over(
    setup: &Setup,
    serve: &Serve,
    old: (sqlx::SqlitePool, sqlx::Transaction<'static, sqlx::Sqlite>),
    write: StepWrite,
) -> (sqlx::SqlitePool, sqlx::Transaction<'static, sqlx::Sqlite>) {
    // The calls' type samples are stored (TYP-004), so nothing is
    // committed between the new reader's start and the checkpoint.
    call(&serve.client, "get_tool", json!({"name": "svc.note"})).await;
    let new = snapshot(&setup.journal()).await;
    let (pool, snapshot) = old;
    snapshot.rollback().await.expect("the old reader lets go");
    pool.close().await;
    setup.release("quiet");
    setup.held("checkpointed").await;
    setup.hold_again("quiet");
    setup.let_one_go("checkpointed").await;
    // The task's restart write, which the new reader keeps from
    // restarting the WAL, is its own: it waits for a commit.
    match write {
        StepWrite::Script => script(&serve.client, "blob", 1).await,
        StepWrite::Note => note(&serve.client).await,
    }
    if next_stop(setup, &["checkpointed", "quiet"], "after the step's writes").await == "quiet" {
        setup.release("quiet");
        setup.held("checkpointed").await;
    }
    assert_eq!(
        to_quiet_or_close(setup, 2, "the checkpoint that finds the new reader").await,
        "quiet"
    );
    new
}

/// The warnings in `serve`'s log whose message starts with `start`.
fn warnings_that(serve: &Serve, start: &str) -> Vec<Map<String, Value>> {
    std::fs::read_to_string(&serve.log)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str::<Map<String, Value>>(line).ok())
        .filter(|event| {
            event
                .get("level")
                .and_then(Value::as_str)
                .is_some_and(|level| level.eq_ignore_ascii_case("warn"))
                && field(event, "message")
                    .and_then(Value::as_str)
                    .is_some_and(|message| message.starts_with(start))
        })
        .collect()
}

/// #378, the third read of #417, after E2: counts still kept when the
/// store stops are written once at the stop. E2's scenario: an idle
/// `serve` past R with a reader holding the frames, so each close falls
/// short and keeps its count. The `serve` is stopped with the reader still
/// holding: `wal_restart` then has every close the task went to, all
/// short, and `doctor` on the stopped store shows them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_short_closes_kept_when_serve_stops_are_written_and_doctor_shows_them() {
    let setup = Setup::new();
    let serve = setup.serve("serve", &["close"]).await;
    let closes_seen = EveryHit::start(&setup, "close");
    note(&serve.client).await;
    let (pool, snapshot) = snapshot(&setup.journal()).await;
    let mut scripts = 0;
    while wal_in_use(&setup.wal()) <= WAL_CLOSE {
        script(&serve.client, "blob", 1).await;
        scripts += 1;
        assert!(scripts < 12, "the WAL never passed R");
    }
    call(&serve.client, "get_tool", json!({"name": "svc.note"})).await;
    let idle = closes_seen.hits();
    closes_seen
        .more_than(
            idle + 2,
            "three quiet intervals past R, with a reader holding",
        )
        .await;

    serve.stop().await;
    let closes = i64::try_from(closes_seen.hits()).expect("a count");
    drop(closes_seen);
    let stopped = counts(&setup.journal()).await;
    assert_eq!(
        (stopped.closes, stopped.short_closes, stopped.restarts),
        (closes, closes, 0),
        "every close, all short, written at the stop: {stopped:?}"
    );
    let config = doctor_config(&setup, None);
    let (message, _, wal) = doctor_wal(&config, stopped, false);
    assert!(
        message.contains(&format!(
            "{closes} closes at 16.0 MiB tried ({closes} fell short)"
        )),
        "{message}"
    );
    assert_eq!(wal["short_closes"], closes, "{wal:#?}");
    snapshot.rollback().await.expect("the reader lets go");
    pool.close().await;
}
