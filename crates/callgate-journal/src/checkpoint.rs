//! The WAL's checkpoints, off the write path (#378; data.md, "Journal").
//!
//! SQLite checkpoints a WAL inside the commit that takes it past 1,000
//! frames, so a call's answer waited for the copy into `journal.db` and its
//! two syncs. The first commit after a complete checkpoint then restarts the
//! WAL, and waited for the new header's sync. A store that `serve` opens
//! ([`SqliteStore::open_serving`](crate::SqliteStore::open_serving)) turns
//! the autocheckpoint off on every connection (`wal_autocheckpoint = 0`)
//! and runs one task, on a connection of its own, that:
//!
//! - **checkpoints** (`PASSIVE`: no write lock, no busy handler) once
//!   [`CHECKPOINT_FRAMES`] frames are not yet copied, or
//!   [`CHECKPOINT_QUIET`] after the first commit not yet copied;
//! - **makes the restart write**, after a checkpoint that copied the whole
//!   WAL: one small write of its own under the write turn, so the WAL
//!   starts over on the task's connection, not in a call's commit;
//! - **closes the cycle** when a checkpoint did not copy the whole WAL
//!   (writes went on during it, or a reader held frames) and the WAL in use
//!   it found was past [`WAL_CLOSE_AT`] (R): under the write turn, a
//!   checkpoint of the tail and the restart write, then the turn is given
//!   back. Below R the task never takes the turn for a checkpoint.
//!
//! The WAL in use is the bytes of the pages written since its last restart,
//! without the frames' headers.
//!
//! Restarts, closes, Case 2 checkpoints and Case 1 warnings are counted in
//! `wal_restart`'s one row ([`WalCounts`]), each in the write its event
//! makes anyway where it makes one, so `doctor` can show them.
//!
//! [`WAL_BOUND`] (B) is the hard bound, kept by the writers: after every
//! [`BOUND_EVERY`]th commit of the journal's records, still under its
//! turn, the writer reads the size of `-wal`, and after every one while the
//! last read found it past [`WAL_FILE_LIMIT`] (the file is never larger
//! after a restart, so a larger one means the WAL in use is). Past B that
//! writer checkpoints and restarts the WAL itself (Case 2, a task stopped
//! or behind), or warns once that a reader holds the WAL (Case 1).
//!
//! The write turn is one process's. So that a close and Case 2 also hold
//! the WAL still against another `serve` on the same store, their
//! checkpoint is `FULL`, which takes SQLite's write lock for the copy when
//! no other process holds it. The task's connection and Case 2's have no
//! busy handler (`busy_timeout = 0`): nothing they do sleeps waiting for a
//! lock, and what finds one taken is tried again at the next trigger. Both
//! are opened with the store and kept, so a serving store holds six
//! connections on `journal.db`: the pool's four, the task's and the
//! bound's. Keeping the bound needs no open when it is passed.
//!
//! A close whose tail did not copy everything (a reader holds frames, or
//! another process checkpoints) is not tried again before
//! [`CHECKPOINT_QUIET`] has passed (in a test-hooks build that names the
//! `quiet` stage, until its release), so a long reader does not make every
//! trigger past R take the turn for a tail that cannot finish.
//!
//! `journal_size_limit` is [`WAL_FILE_LIMIT`], twice R: SQLite cuts the
//! file back to it at the first commit after a restart, so after a spike
//! the file is clearly under B again, and an ordinary cycle never
//! truncates.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use sqlx::{Connection as _, SqlitePool};
use tokio::sync::{Notify, watch};

use callgate_proto::clock::{Clock, now_ms};

use crate::hold::{CheckpointStage, hold_each_time, hold_if_asked, wait_over};
use crate::store::{StoreError, WriteTurn, sql};

/// The count trigger: the task checkpoints once the WAL holds this many
/// frames not yet copied into `journal.db`, as SQLite's own autocheckpoint
/// did, so what a power loss can lose under `process` is what it was.
pub const CHECKPOINT_FRAMES: i64 = 1_000;

/// The quiet trigger: the task checkpoints this long after the first commit
/// not yet copied, however few frames it wrote.
pub const CHECKPOINT_QUIET: Duration = Duration::from_secs(1);

/// R: a checkpoint that found more WAL in use than this and did not copy
/// the whole WAL is followed by a close of the cycle under the write turn.
pub const WAL_CLOSE_AT: u64 = 16 * 1024 * 1024;

/// B: the WAL's hard bound in use. Past it a writer checkpoints and
/// restarts the WAL under its own turn (Case 2), or warns once that a
/// reader holds it (Case 1).
pub const WAL_BOUND: u64 = 64 * 1024 * 1024;

/// The `-wal` file's `journal_size_limit`: twice R, so a close at R never
/// truncates the file, and after a spike the first commit after a restart
/// cuts it back to this, clearly under B, which keeps a writer's read of
/// the file's size against B sound.
pub const WAL_FILE_LIMIT: u64 = 2 * WAL_CLOSE_AT;

/// How often the write turn wakes the task (every this many turns), and
/// how often the journal's writer reads the size of `-wal` against
/// [`WAL_BOUND`] (every this many commits, while `-wal` is at most
/// [`WAL_FILE_LIMIT`]).
pub(crate) const BOUND_EVERY: u64 = 16;

/// At most one Case 2 warning in this long; the rest are counted.
const WARN_EVERY: Duration = Duration::from_secs(60);

/// The restart write's table: one row, `id = 1`, written by the restart
/// write and by each counted event. Created by every store's open; no row
/// before the first write.
pub(crate) const SCHEMA: &[&str] = &["CREATE TABLE IF NOT EXISTS wal_restart (
        id                INTEGER PRIMARY KEY CHECK (id = 1),
        restarts          INTEGER NOT NULL DEFAULT 0,
        closes            INTEGER NOT NULL DEFAULT 0,
        bound_checkpoints INTEGER NOT NULL DEFAULT 0,
        reader_warnings   INTEGER NOT NULL DEFAULT 0,
        last_bound_ms     INTEGER,
        last_reader_ms    INTEGER
    )"];

/// One write to `wal_restart`'s row: it adds the counts bound as `?1` to
/// `?4` and sets the times bound as `?5` and `?6` where they are not null.
/// A write with a restart in it is the restart write, the first write
/// after a complete checkpoint, which SQLite makes restart the WAL.
const COUNT_WRITE: &str = "INSERT INTO wal_restart
         (id, restarts, closes, bound_checkpoints, reader_warnings, last_bound_ms, last_reader_ms)
     VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)
     ON CONFLICT (id) DO UPDATE SET
         restarts          = restarts + excluded.restarts,
         closes            = closes + excluded.closes,
         bound_checkpoints = bound_checkpoints + excluded.bound_checkpoints,
         reader_warnings   = reader_warnings + excluded.reader_warnings,
         last_bound_ms     = coalesce(excluded.last_bound_ms, last_bound_ms),
         last_reader_ms    = coalesce(excluded.last_reader_ms, last_reader_ms)";

/// What `wal_restart`'s row holds: the store's totals, from every `serve`
/// that held it, and when Case 2 and Case 1 last happened.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WalCounts {
    /// Restart writes made.
    pub restarts: u64,
    /// Cycles the checkpoint task closed at R, under the write turn.
    pub closes: u64,
    /// Checkpoints a writer ran past B (Case 2).
    pub bound_checkpoints: u64,
    /// Warnings that a reader held the WAL past B (Case 1).
    pub reader_warnings: u64,
    /// When the latest Case 2 checkpoint ran, in ms since the Unix epoch;
    /// `None` before the first, or with no clock to date it.
    pub last_bound_ms: Option<u64>,
    /// When the latest Case 1 warning was raised, as `last_bound_ms`.
    pub last_reader_ms: Option<u64>,
}

/// `wal_restart`'s row in the store `pool` reads; the default with no row
/// yet, or no table in a store from before.
pub(crate) async fn wal_counts(pool: &SqlitePool) -> Result<WalCounts, StoreError> {
    type Row = (i64, i64, i64, i64, Option<i64>, Option<i64>);
    let tables: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'wal_restart'",
    )
    .fetch_one(pool)
    .await
    .map_err(sql)?;
    if tables == 0 {
        return Ok(WalCounts::default());
    }
    let row: Option<Row> = sqlx::query_as(
        "SELECT restarts, closes, bound_checkpoints, reader_warnings, last_bound_ms, last_reader_ms
         FROM wal_restart WHERE id = 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(sql)?;
    let count = |n: i64| u64::try_from(n).unwrap_or(0);
    let time = |ms: Option<i64>| ms.and_then(|ms| u64::try_from(ms).ok());
    Ok(
        row.map_or_else(WalCounts::default, |(r, c, b, w, lb, lr)| WalCounts {
            restarts: count(r),
            closes: count(c),
            bound_checkpoints: count(b),
            reader_warnings: count(w),
            last_bound_ms: time(lb),
            last_reader_ms: time(lr),
        }),
    )
}

/// What one write to `wal_restart`'s row counts.
#[derive(Debug, Clone, Copy, Default)]
struct Count {
    /// The restart write.
    restart: bool,
    /// A close at R.
    close: bool,
    /// A Case 2 checkpoint, dated.
    bound: bool,
    /// A Case 1 warning, dated.
    reader: bool,
}

/// The WAL in use, in bytes, with `frames` frames of `page` bytes since its
/// last restart: the pages they hold, without the headers. R and B are
/// measured in it.
fn in_use(frames: i64, page: u64) -> u64 {
    u64::try_from(frames).unwrap_or(0) * page
}

/// What `PRAGMA wal_checkpoint` reports.
#[derive(Debug, Clone, Copy)]
/// SQLite's first column, busy, is not kept: a `PASSIVE` checkpoint
/// reports busy only when another ran (`log` is then -1), and a `FULL` one
/// also when it found the write lock or a reader in its way, which
/// [`Wal::reader_held`] and [`Wal::all_copied`] tell apart.
struct Wal {
    /// Frames in the WAL; -1 when another checkpoint was running.
    log: i64,
    /// Of those, frames copied into `journal.db`.
    copied: i64,
}

impl Wal {
    /// Every frame the checkpoint saw is in `journal.db`. (A `FULL`
    /// checkpoint that found the write lock taken reports busy even then.)
    fn all_copied(self) -> bool {
        self.log >= 0 && self.copied == self.log
    }

    /// Another connection's checkpoint was running, so this one did
    /// nothing and saw nothing.
    fn elsewhere(self) -> bool {
        self.log < 0
    }

    /// A reader held frames the checkpoint could not copy.
    fn reader_held(self) -> bool {
        self.log >= 0 && self.copied < self.log
    }

    /// Whether the WAL restarted between `before` and this report. A
    /// restart sets the frames copied back to zero, and nothing else lowers
    /// them.
    fn restarted_since(self, before: Wal) -> bool {
        self.copied < before.copied
    }
}

/// A checkpoint that copies what no reader holds, with no write lock and
/// no busy handler.
const PASSIVE: &str = "PRAGMA wal_checkpoint(PASSIVE)";

/// A checkpoint that also takes SQLite's write lock for the copy, when no
/// other process holds it, so no other process writes meanwhile.
const FULL: &str = "PRAGMA wal_checkpoint(FULL)";

/// A checkpoint that copies nothing and only reports (SQLite 3.51).
const NOOP: &str = "PRAGMA wal_checkpoint(NOOP)";

/// Runs `checkpoint` ([`PASSIVE`], [`FULL`] or [`NOOP`]) and reads its
/// report.
async fn wal_checkpoint(
    conn: &mut SqliteConnection,
    checkpoint: &'static str,
) -> Result<Wal, StoreError> {
    let (_busy, log, copied): (i64, i64, i64) = sqlx::query_as(checkpoint)
        .fetch_one(&mut *conn)
        .await
        .map_err(sql)?;
    Ok(Wal { log, copied })
}

/// `count`, written to `wal_restart`'s row in a write transaction of its
/// own, its events dated `now_ms`. With `staged`, the `restart_commit`
/// stage holds after the row is written, before the commit. `false` when
/// another process held the write lock, so nothing was written: on a
/// connection with no busy handler that is not an error, and that
/// process's next commit restarts a WAL that was all copied.
async fn count_write(
    conn: &mut SqliteConnection,
    count: Count,
    now_ms: Option<i64>,
    staged: bool,
) -> Result<bool, StoreError> {
    let mut transaction = match conn.begin_with("BEGIN IMMEDIATE").await {
        Ok(transaction) => transaction,
        Err(error) if is_busy(&error) => return Ok(false),
        Err(error) => return Err(sql(error)),
    };
    sqlx::query(COUNT_WRITE)
        .bind(i64::from(count.restart))
        .bind(i64::from(count.close))
        .bind(i64::from(count.bound))
        .bind(i64::from(count.reader))
        .bind(now_ms.filter(|_| count.bound))
        .bind(now_ms.filter(|_| count.reader))
        .execute(&mut *transaction)
        .await
        .map_err(sql)?;
    if staged {
        hold_if_asked(CheckpointStage::RestartCommit.name()).await;
    }
    transaction.commit().await.map_err(sql)?;
    Ok(true)
}

/// Whether `error` is SQLite's `SQLITE_BUSY`, extended codes included.
fn is_busy(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(|error| error.code())
        .and_then(|code| code.parse::<i32>().ok())
        .is_some_and(|code| code & 0xff == 5)
}

/// What the write turn, the task and the writers share.
#[derive(Debug)]
pub(crate) struct Shared {
    /// Write turns ended (the commits, near enough).
    turns: AtomicU64,
    /// Commits of the journal's records, for the bound's reads.
    commits: AtomicU64,
    /// A turn ended since the task last began a checkpoint.
    dirty: AtomicBool,
    /// Wakes the task.
    wake: Notify,
    /// `<journal>-wal`.
    wal_path: PathBuf,
    /// The last read of `-wal` found it past [`WAL_FILE_LIMIT`]: every
    /// commit of the journal's reads it until one finds it back.
    bound_every_commit: AtomicBool,
    /// Case 2's connection, as `serve`'s connections with no busy handler:
    /// opened with the store and kept, taken under the write turn; `None`
    /// once the store is closing.
    bound: tokio::sync::Mutex<Option<SqliteConnection>>,
    /// The host's clock, which dates Case 2 and Case 1 in `wal_restart`.
    clock: OnceLock<Arc<dyn Clock>>,
    /// Case 1 warns once, then not again until the WAL has restarted under
    /// B.
    reader_warning_armed: AtomicBool,
    /// When Case 2 last warned, and how many it did not warn of since.
    writers_warned: Mutex<(Option<Instant>, u64)>,
}

impl Shared {
    /// What a store `serve` opens with `options`, its WAL at `wal_path`,
    /// shares, with the bound's own connection opened.
    pub(crate) async fn open(
        wal_path: PathBuf,
        options: &SqliteConnectOptions,
    ) -> Result<Self, StoreError> {
        let bound = SqliteConnection::connect_with(&options.clone().busy_timeout(Duration::ZERO))
            .await
            .map_err(sql)?;
        Ok(Self {
            bound_every_commit: AtomicBool::new(false),
            bound: tokio::sync::Mutex::new(Some(bound)),
            turns: AtomicU64::new(0),
            commits: AtomicU64::new(0),
            dirty: AtomicBool::new(false),
            wake: Notify::new(),
            wal_path,
            clock: OnceLock::new(),
            reader_warning_armed: AtomicBool::new(true),
            writers_warned: Mutex::new((None, 0)),
        })
    }

    /// A write turn ended: the first since the task began its last
    /// checkpoint arms its quiet trigger, and every [`BOUND_EVERY`]th lets
    /// it read the count. Neither waits.
    pub(crate) fn turn_ended(&self) {
        let turns = self.turns.fetch_add(1, Ordering::Relaxed) + 1;
        let first = !self.dirty.swap(true, Ordering::AcqRel);
        if first || turns.is_multiple_of(BOUND_EVERY) {
            self.wake.notify_one();
        }
    }

    /// Whether this commit of the journal's reads the size of `-wal`
    /// against B.
    pub(crate) fn bound_due(&self) -> bool {
        let commit = self.commits.fetch_add(1, Ordering::Relaxed);
        self.bound_every_commit.load(Ordering::Relaxed) || commit % BOUND_EVERY == BOUND_EVERY - 1
    }

    /// Dates Case 2 and Case 1 with `clock` from now on; a clock already
    /// set stays.
    pub(crate) fn set_clock(&self, clock: Arc<dyn Clock>) {
        let _ = self.clock.set(clock);
    }

    /// Now on the host's clock, in ms since the Unix epoch; `None` without
    /// one.
    fn now_ms(&self) -> Option<i64> {
        let clock = self.clock.get()?;
        i64::try_from(now_ms(clock.as_ref())).ok()
    }

    /// The bytes of `-wal` on disk, if it can be read. Past
    /// [`WAL_FILE_LIMIT`], every commit of the journal's reads it from now
    /// on, until a read finds it back.
    pub(crate) fn wal_file_bytes(&self) -> Option<u64> {
        let bytes = std::fs::metadata(&self.wal_path).ok()?.len();
        self.bound_every_commit
            .store(bytes > WAL_FILE_LIMIT, Ordering::Relaxed);
        Some(bytes)
    }

    /// Case 1: a checkpoint stopped short of a frame a reader holds, with
    /// `wal_bytes` in use. Past B it warns once, until the WAL restarts,
    /// and says so: the caller then counts it under the write turn.
    fn reader_holds(&self, wal_bytes: u64) -> bool {
        let warns =
            wal_bytes > WAL_BOUND && self.reader_warning_armed.swap(false, Ordering::AcqRel);
        if warns {
            tracing::warn!(
                wal_bytes,
                held_by = "reader",
                bound = WAL_BOUND,
                "the journal's WAL is past its bound and a reader of the store holds it: \
                 it cannot be copied into journal.db or restarted until that reader ends \
                 (`callgate runs`, or any SQLite client of the file); writes go on",
            );
        }
        warns
    }

    /// The WAL restarted, `wal_bytes` in use after it: under B, Case 1 may
    /// warn again.
    fn restarted(&self, wal_bytes: u64) {
        if wal_bytes <= WAL_BOUND {
            self.reader_warning_armed.store(true, Ordering::Release);
        }
    }

    /// Case 2, made by a writer that holds the write turn and found `-wal`
    /// past B: one `FULL` checkpoint and the restart write, on the bound's
    /// own connection, which has no busy handler. The restart write counts
    /// the checkpoint in `wal_restart`.
    pub(crate) async fn keep_bound(&self, file_bytes: u64) {
        let mut bound = self.bound.lock().await;
        let Some(conn) = bound.as_mut() else {
            return;
        };
        if let Err(error) = self.bound_checkpoint(conn, file_bytes).await {
            tracing::warn!(error = %error, "the journal's WAL is past its bound, and its checkpoint failed");
        }
    }

    /// Closes the bound's connection, as the store closes.
    pub(crate) async fn close_bound(&self) {
        if let Some(conn) = self.bound.lock().await.take()
            && let Err(error) = conn.close().await
        {
            tracing::warn!(error = %error, "the journal's bound connection did not close cleanly");
        }
    }

    async fn bound_checkpoint(
        &self,
        conn: &mut SqliteConnection,
        file_bytes: u64,
    ) -> Result<(), StoreError> {
        let wal = wal_checkpoint(conn, FULL).await?;
        if wal.elsewhere() {
            // Another checkpoint is running (the task's, or another
            // process's); the next bound read looks again.
            return Ok(());
        }
        if wal.reader_held() {
            if self.reader_holds(file_bytes) {
                let count = Count {
                    reader: true,
                    ..Count::default()
                };
                count_write(conn, count, self.now_ms(), false).await?;
            }
            return Ok(());
        }
        if !wal.all_copied() {
            return Ok(());
        }
        let count = Count {
            restart: true,
            bound: true,
            ..Count::default()
        };
        if !count_write(conn, count, self.now_ms(), false).await? {
            // Another process writes, and its commit restarts the WAL.
            return Ok(());
        }
        let after = wal_checkpoint(conn, NOOP).await?;
        if after.restarted_since(wal) {
            self.restarted(0);
        }
        let mut warned = self
            .writers_warned
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        if warned
            .0
            .is_none_or(|at| now.duration_since(at) >= WARN_EVERY)
        {
            let not_warned = warned.1;
            *warned = (Some(now), 0);
            drop(warned);
            tracing::warn!(
                wal_bytes = file_bytes,
                held_by = "writers",
                bound = WAL_BOUND,
                not_warned,
                "the journal's WAL passed its bound: the checkpoint task is stopped or \
                 behind the writers, so a writer checkpointed and restarted it under the \
                 write turn",
            );
        } else {
            warned.1 += 1;
        }
        Ok(())
    }
}

/// The checkpoint task of a store `serve` opened: its handle, and how to
/// stop it.
#[derive(Debug)]
pub(crate) struct Checkpointer {
    stop: watch::Sender<bool>,
    task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Checkpointer {
    /// Opens the task's own connection with `options`, with no busy
    /// handler, and starts the task.
    pub(crate) async fn start(
        options: &SqliteConnectOptions,
        shared: Arc<Shared>,
        turn: WriteTurn,
    ) -> Result<Self, StoreError> {
        let options = options.clone().busy_timeout(Duration::ZERO);
        let mut conn = SqliteConnection::connect_with(&options)
            .await
            .map_err(sql)?;
        let page: i64 = sqlx::query_scalar("PRAGMA page_size")
            .fetch_one(&mut conn)
            .await
            .map_err(sql)?;
        let (stop, stopped) = watch::channel(false);
        let task = Task {
            conn,
            unfinished_close: None,
            page: u64::try_from(page).unwrap_or(4096),
            shared,
            turn,
            stopped,
        };
        Ok(Self {
            stop,
            task: tokio::sync::Mutex::new(Some(tokio::spawn(task.run()))),
        })
    }

    /// Stops the task: a checkpoint in flight finishes, then its connection
    /// is closed. Later calls do nothing.
    pub(crate) async fn stop(&self) {
        let _ = self.stop.send(true);
        if let Some(task) = self.task.lock().await.take()
            && let Err(error) = task.await
        {
            tracing::warn!(error = %error, "the journal's checkpoint task ended with an error");
        }
    }
}

/// Why the task checkpoints.
#[derive(Debug, Clone, Copy)]
enum Trigger {
    Count,
    Quiet,
}

struct Task {
    conn: SqliteConnection,
    /// When the last close whose tail did not copy everything ended: no
    /// close for [`CHECKPOINT_QUIET`] after it (criterion 10b).
    unfinished_close: Option<tokio::time::Instant>,
    page: u64,
    shared: Arc<Shared>,
    turn: WriteTurn,
    stopped: watch::Receiver<bool>,
}

impl Task {
    async fn run(mut self) {
        while let Some(trigger) = self.next_trigger().await {
            hold_if_asked(CheckpointStage::Trigger.name()).await;
            if let Err(error) = self.cycle(trigger).await {
                tracing::warn!(error = %error, "the journal's checkpoint task could not checkpoint the WAL; it tries again at the next trigger");
            }
        }
        if let Err(error) = self.conn.close().await {
            tracing::warn!(error = %error, "the journal's checkpoint task could not close its connection");
        }
    }

    /// Waits for a commit not yet copied, then for the count or the quiet
    /// trigger. `None` once the store is closing.
    async fn next_trigger(&mut self) -> Option<Trigger> {
        let Task {
            conn,
            shared,
            stopped,
            ..
        } = self;
        // A commit not yet copied: the first since the last checkpoint
        // began wakes the task.
        while !shared.dirty.load(Ordering::Acquire) {
            if *stopped.borrow() {
                return None;
            }
            tokio::select! {
                () = shared.wake.notified() => {}
                changed = stopped.changed() => if changed.is_err() { return None; },
            }
        }
        let deadline = tokio::time::Instant::now() + CHECKPOINT_QUIET;
        let quiet = async {
            // A test can stand in for the quiet time (`quiet` stage).
            if !hold_if_asked(CheckpointStage::Quiet.name()).await {
                tokio::time::sleep_until(deadline).await;
            }
        };
        tokio::pin!(quiet);
        loop {
            if *stopped.borrow() {
                return None;
            }
            tokio::select! {
                () = &mut quiet => return Some(Trigger::Quiet),
                () = shared.wake.notified() => {
                    match wal_checkpoint(conn, NOOP).await {
                        Ok(wal) if wal.log - wal.copied >= CHECKPOINT_FRAMES => {
                            return Some(Trigger::Count);
                        }
                        Ok(_) => {}
                        Err(error) => {
                            tracing::warn!(error = %error, "the journal's checkpoint task could not read the WAL's size");
                        }
                    }
                }
                changed = stopped.changed() => if changed.is_err() { return None; },
            }
        }
    }

    /// One checkpoint, then the restart write or a close, as the WAL needs.
    async fn cycle(&mut self, trigger: Trigger) -> Result<(), StoreError> {
        // A commit from here on arms the next trigger.
        self.shared.dirty.store(false, Ordering::Release);
        hold_if_asked(CheckpointStage::Checkpoint.name()).await;
        let copy = wal_checkpoint(&mut self.conn, PASSIVE).await?;
        hold_each_time(CheckpointStage::Checkpointed.name()).await;
        if copy.elsewhere() {
            // Another process is checkpointing: tried again at the next
            // trigger, which this commit-less wait must still get.
            tracing::debug!(?trigger, "the WAL's checkpoint found another running");
            self.shared.dirty.store(true, Ordering::Release);
            return Ok(());
        }
        // The WAL in use as the checkpoint found it.
        let seen = in_use(copy.log, self.page);
        if copy.reader_held() && self.shared.reader_holds(seen) {
            // A reader holds frames the checkpoint could not copy, and the
            // WAL is past B: the warning is counted under the turn.
            hold_if_asked(CheckpointStage::Counted.name()).await;
            let _turn = self.turn.take_unsignalled().await?;
            let count = Count {
                reader: true,
                ..Count::default()
            };
            count_write(&mut self.conn, count, self.shared.now_ms(), false).await?;
        }
        let now = wal_checkpoint(&mut self.conn, NOOP).await?;
        if now.all_copied() {
            return self.restart().await;
        }
        if now.restarted_since(copy) {
            // A writer restarted the WAL meanwhile (SQLite's own fallback).
            self.shared.restarted(in_use(now.log, self.page));
            return Ok(());
        }
        // A test steps the wait with the `quiet` stage, as the quiet
        // trigger's own.
        let backing_off = self.unfinished_close.is_some_and(|since| {
            wait_over(CheckpointStage::Quiet.name(), since)
                .map_or_else(|| since.elapsed() < CHECKPOINT_QUIET, |over| !over)
        });
        if seen > WAL_CLOSE_AT && !backing_off {
            return self.close(seen).await;
        }
        Ok(())
    }

    /// The restart write after a checkpoint that copied the whole WAL,
    /// under the write turn, if no writer wrote first.
    async fn restart(&mut self) -> Result<(), StoreError> {
        hold_if_asked(CheckpointStage::RestartWrite.name()).await;
        let _turn = self.turn.take_unsignalled().await?;
        let before = wal_checkpoint(&mut self.conn, NOOP).await?;
        if !before.all_copied() || before.log == 0 {
            // A writer wrote first, and restarted the WAL itself if it
            // could; or the WAL is empty, with nothing to start over.
            return Ok(());
        }
        let count = Count {
            restart: true,
            ..Count::default()
        };
        if !count_write(&mut self.conn, count, None, true).await? {
            return Ok(());
        }
        let after = wal_checkpoint(&mut self.conn, NOOP).await?;
        if after.restarted_since(before) {
            self.shared.restarted(in_use(after.log, self.page));
        }
        Ok(())
    }

    /// A close at R, with `seen` bytes of WAL in use: under the write turn,
    /// a `FULL` checkpoint of the tail (another `serve` on the store does
    /// not write during the copy) and the restart write, which counts the
    /// close; nothing else, and no retry if a reader holds frames, which is
    /// Case 1's business. With no restart write, one small write counts the
    /// close while the turn is still held.
    async fn close(&mut self, seen: u64) -> Result<(), StoreError> {
        hold_each_time(CheckpointStage::Close.name()).await;
        let began = Instant::now();
        let turn = self.turn.take_unsignalled().await?;
        let tail = wal_checkpoint(&mut self.conn, FULL).await?;
        hold_each_time(CheckpointStage::Checkpointed.name()).await;
        let now_ms = self.shared.now_ms();
        let restarted = if tail.all_copied() {
            let count = Count {
                restart: true,
                close: true,
                ..Count::default()
            };
            if count_write(&mut self.conn, count, None, true).await? {
                let after = wal_checkpoint(&mut self.conn, NOOP).await?;
                let restarted = after.restarted_since(tail);
                if restarted {
                    self.shared.restarted(in_use(after.log, self.page));
                    self.unfinished_close = None;
                }
                restarted
            } else {
                // Another process held the write lock: its next commit
                // restarts the WAL, all of it copied.
                false
            }
        } else {
            // A reader holds frames, or another process checkpoints: no
            // close again before a quiet interval (criterion 10b).
            self.unfinished_close = Some(tokio::time::Instant::now());
            let reader =
                tail.reader_held() && self.shared.reader_holds(in_use(tail.log, self.page));
            let count = Count {
                close: true,
                reader,
                ..Count::default()
            };
            count_write(&mut self.conn, count, now_ms, false).await?;
            false
        };
        drop(turn);
        let held_ms = began.elapsed().as_secs_f64() * 1e3;
        tracing::debug!(
            wal_bytes = seen,
            held_ms,
            restarted,
            "the checkpoint task closed the WAL's cycle under the write turn",
        );
        Ok(())
    }
}
