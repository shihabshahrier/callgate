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
//!   [`CHECKPOINT_FRAMES`] frames are not yet copied (every turn's end
//!   wakes it to read the count), or [`CHECKPOINT_QUIET`] after the first
//!   commit not yet copied, or after a cycle that left frames it could not
//!   copy, and at open;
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
//! A supervisor owns the task: one that ends while the store is open (a
//! panic, or its connection lost) is logged once and started again on a
//! new connection, at once the first time and then at most once per
//! [`WARN_EVERY`].
//!
//! Restart writes, closes, Case 2 checkpoints and Case 1 warnings are
//! counted in `wal_restart`'s one row ([`WalCounts`]), each in the write
//! its event makes anyway where it makes one, so `doctor` can show them; a
//! count a write could not make is kept for the next.
//!
//! [`WAL_BOUND`] (B) is the hard bound. Every write turn's end reads the
//! size of `-wal` after every [`BOUND_EVERY`]th turn, and after every one
//! while the last read found it past [`WAL_FILE_LIMIT`] (the file is never
//! larger after a restart, so a larger one means the WAL in use is). Past
//! B, while the last reader event (the last checkpoint that found a
//! reader, or the first after it that found the reader gone) is younger
//! than [`TASK_LATE`], no writer does anything. Otherwise a writer wakes
//! the task at once, and only when the task is late by [`TASK_LATE`]
//! (ended, behind, or past B that long with the last reader event at least
//! that old) does it checkpoint and restart the WAL itself (Case 2), as a
//! job of its own under the next turn. Readers that kept two checkpoints a
//! quiet interval apart from copying the WAL past B are warned of once
//! (Case 1). Past B for [`PAST_B_WARN`] without a restart, `serve` warns
//! whatever the cause.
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
//! Every warning here but Case 1's is shown at most once per
//! [`WARN_EVERY`], with a count of those not shown; Case 1's is shown once
//! per episode, until the WAL restarts under B.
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

/// B, R and the file limit as this process uses them: [`WAL_BOUND`],
/// [`WAL_CLOSE_AT`] and [`WAL_FILE_LIMIT`]. A test-hooks build takes a
/// smaller B from `CALLGATE_TEST_WAL_BOUND=<bytes>`, with R and the file
/// limit in the same proportion to it, so a test takes the WAL past B in a
/// few writes (#488). `doctor` shows the product's own bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WalBounds {
    /// R ([`WAL_CLOSE_AT`]).
    pub(crate) close_at: u64,
    /// B ([`WAL_BOUND`]).
    pub(crate) bound: u64,
    /// `journal_size_limit` ([`WAL_FILE_LIMIT`]).
    pub(crate) file_limit: u64,
}

impl WalBounds {
    /// The product's bounds.
    const PRODUCT: Self = Self {
        close_at: WAL_CLOSE_AT,
        bound: WAL_BOUND,
        file_limit: WAL_FILE_LIMIT,
    };

    /// The bounds with B at `bound`, the others in the product's
    /// proportion to it.
    #[cfg(feature = "test-hooks")]
    const fn scaled(bound: u64) -> Self {
        Self {
            close_at: bound / (WAL_BOUND / WAL_CLOSE_AT),
            bound,
            file_limit: bound / (WAL_BOUND / WAL_FILE_LIMIT),
        }
    }
}

/// The bounds in force in this process.
#[cfg(not(feature = "test-hooks"))]
pub(crate) const fn wal_bounds() -> WalBounds {
    WalBounds::PRODUCT
}

/// The bounds in force in this process: `CALLGATE_TEST_WAL_BOUND`'s, read
/// once, else the product's. A value that is no number of bytes is a
/// mistake in the test, and panics.
#[cfg(feature = "test-hooks")]
pub(crate) fn wal_bounds() -> WalBounds {
    static BOUNDS: OnceLock<WalBounds> = OnceLock::new();
    *BOUNDS.get_or_init(|| match std::env::var("CALLGATE_TEST_WAL_BOUND") {
        Ok(bytes) => WalBounds::scaled(
            bytes
                .parse()
                .expect("CALLGATE_TEST_WAL_BOUND is a number of bytes"),
        ),
        Err(_) => WalBounds::PRODUCT,
    })
}

/// How often a turn's end reads the size of `-wal` against [`WAL_BOUND`]:
/// every this many turns, while `-wal` is at most [`WAL_FILE_LIMIT`].
pub(crate) const BOUND_EVERY: u64 = 16;

/// At most one of each of the WAL's warnings in this long; the rest are
/// counted, and the next one shown says how many were not.
const WARN_EVERY: Duration = Duration::from_secs(60);

/// One kind of warning, shown at most once per [`WARN_EVERY`].
#[derive(Debug, Default)]
struct Limited {
    /// When it was last shown.
    shown: Option<Instant>,
    /// How many were not shown since.
    not_shown: u64,
}

impl Limited {
    /// `Some(how many were not shown since the last)` when one is due now;
    /// else this one is counted, and `None`.
    fn due(&mut self) -> Option<u64> {
        let now = Instant::now();
        if self
            .shown
            .is_none_or(|at| now.duration_since(at) >= WARN_EVERY)
        {
            let not_shown = self.not_shown;
            *self = Self {
                shown: Some(now),
                not_shown: 0,
            };
            Some(not_shown)
        } else {
            self.not_shown += 1;
            None
        }
    }
}

/// [`Limited::due`] of a shared one.
fn due(limited: &Mutex<Limited>) -> Option<u64> {
    limited
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .due()
}

/// The restart write's table: one row, `id = 1`, written by the restart
/// write and by each counted event. Created by every store's open; no row
/// before the first write.
pub(crate) const SCHEMA: &[&str] = &["CREATE TABLE IF NOT EXISTS wal_restart (
        id                INTEGER PRIMARY KEY CHECK (id = 1),
        restart_writes    INTEGER NOT NULL DEFAULT 0,
        restarts          INTEGER NOT NULL DEFAULT 0,
        closes            INTEGER NOT NULL DEFAULT 0,
        short_closes      INTEGER NOT NULL DEFAULT 0,
        bound_checkpoints INTEGER NOT NULL DEFAULT 0,
        reader_warnings   INTEGER NOT NULL DEFAULT 0,
        last_bound_ms     INTEGER,
        last_reader_ms    INTEGER
    )"];

/// The column #472 added to `wal_restart`, with the statement that adds it
/// to a table made before it: such a store has made no restart write
/// counted yet.
pub(crate) const ADDED: &[(&str, &str)] = &[(
    "restart_writes",
    "ALTER TABLE wal_restart ADD COLUMN restart_writes INTEGER NOT NULL DEFAULT 0",
)];

/// One write to `wal_restart`'s row: it adds the counts bound as `?1` to
/// `?5` and `?8`, and sets the times bound as `?6` and `?7` where they are
/// not null. A write made after a complete checkpoint is the restart
/// write, which SQLite makes restart the WAL; it always adds 1 to
/// `restart_writes`, so it always changes the row: a write that changes no
/// value appends no frame, and a commit with no frame restarts nothing
/// (#472).
const COUNT_WRITE: &str = "INSERT INTO wal_restart
         (id, restarts, closes, short_closes, bound_checkpoints, reader_warnings,
          last_bound_ms, last_reader_ms, restart_writes)
     VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
     ON CONFLICT (id) DO UPDATE SET
         restart_writes    = restart_writes + excluded.restart_writes,
         restarts          = restarts + excluded.restarts,
         closes            = closes + excluded.closes,
         short_closes      = short_closes + excluded.short_closes,
         bound_checkpoints = bound_checkpoints + excluded.bound_checkpoints,
         reader_warnings   = reader_warnings + excluded.reader_warnings,
         last_bound_ms     = coalesce(excluded.last_bound_ms, last_bound_ms),
         last_reader_ms    = coalesce(excluded.last_reader_ms, last_reader_ms)";

/// What `wal_restart`'s row holds: the store's totals, from every `serve`
/// that held it, and when Case 2 and Case 1 last happened.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WalCounts {
    /// Restart writes made (#472): by the task after a complete checkpoint,
    /// by a close, and by Case 2, each counted in the write itself, whether
    /// or not SQLite restarted the WAL at it. A reader that keeps the WAL
    /// from restarting shows as this running ahead of
    /// [`restarts`](Self::restarts). 0 on a store from before the column
    /// until its first restart write.
    pub restart_writes: u64,
    /// WAL restarts: each seen after a restart write (by the task after a
    /// complete checkpoint, by a close, or by Case 2) to have restarted the
    /// WAL (#472). The write that asks for a restart never counts one: SQLite
    /// decides at its commit, and a reader can keep it from restarting the
    /// WAL. A restart seen is written with the next count write, or by the
    /// store's flush as it closes, so the stored total can be behind by the
    /// restarts not yet written (lost only if the process is killed before
    /// the next write), never ahead. A call's commit that restarts the WAL
    /// first is not one.
    pub restarts: u64,
    /// Closes at R the checkpoint task tried, under the write turn.
    pub closes: u64,
    /// Of those, the closes whose tail fell short (a reader held frames, or
    /// another process checkpointed), so the WAL did not restart.
    pub short_closes: u64,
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
    type Row = (i64, i64, i64, i64, i64, i64, Option<i64>, Option<i64>);
    let tables: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'wal_restart'",
    )
    .fetch_one(pool)
    .await
    .map_err(sql)?;
    if tables == 0 {
        return Ok(WalCounts::default());
    }
    // A store from before `restart_writes` that no `serve` has opened since
    // reads 0 for it (#472).
    let writes: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pragma_table_info('wal_restart') WHERE name = 'restart_writes'",
    )
    .fetch_one(pool)
    .await
    .map_err(sql)?;
    let row: Option<Row> = sqlx::query_as(if writes == 0 {
        "SELECT 0, restarts, closes, short_closes, bound_checkpoints, reader_warnings,
                last_bound_ms, last_reader_ms
         FROM wal_restart WHERE id = 1"
    } else {
        "SELECT restart_writes, restarts, closes, short_closes, bound_checkpoints,
                reader_warnings, last_bound_ms, last_reader_ms
         FROM wal_restart WHERE id = 1"
    })
    .fetch_optional(pool)
    .await
    .map_err(sql)?;
    let count = |n: i64| u64::try_from(n).unwrap_or(0);
    let time = |ms: Option<i64>| ms.and_then(|ms| u64::try_from(ms).ok());
    Ok(
        row.map_or_else(WalCounts::default, |(rw, r, c, sc, b, w, lb, lr)| {
            WalCounts {
                restart_writes: count(rw),
                restarts: count(r),
                closes: count(c),
                short_closes: count(sc),
                bound_checkpoints: count(b),
                reader_warnings: count(w),
                last_bound_ms: time(lb),
                last_reader_ms: time(lr),
            }
        }),
    )
}

/// What one write to `wal_restart`'s row adds: its own event, and any
/// count an earlier write could not make, kept in [`Shared`] until one
/// does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Count {
    /// Restart writes ([`WalCounts::restart_writes`]): 1 in a restart write,
    /// never kept for another write.
    restart_writes: u64,
    /// WAL restarts seen after a restart write ([`WalCounts::restarts`]).
    restarts: u64,
    /// Closes at R tried.
    closes: u64,
    /// Of those, closes whose tail fell short.
    short_closes: u64,
    /// Case 2 checkpoints.
    bound: u64,
    /// Case 1 warnings.
    reader: u64,
    /// When the latest Case 2 checkpoint here ran.
    last_bound_ms: Option<i64>,
    /// When the latest Case 1 warning here was raised.
    last_reader_ms: Option<i64>,
}

impl Count {
    /// `self` and `other` together: the sums, and the later of each date.
    fn and(self, other: Self) -> Self {
        Self {
            restart_writes: self.restart_writes + other.restart_writes,
            restarts: self.restarts + other.restarts,
            closes: self.closes + other.closes,
            short_closes: self.short_closes + other.short_closes,
            bound: self.bound + other.bound,
            reader: self.reader + other.reader,
            last_bound_ms: self.last_bound_ms.max(other.last_bound_ms),
            last_reader_ms: self.last_reader_ms.max(other.last_reader_ms),
        }
    }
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
    /// them. A report that saw nothing (another checkpoint was running) says
    /// nothing either way.
    fn restarted_since(self, before: Wal) -> bool {
        self.log >= 0 && before.log >= 0 && self.copied < before.copied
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

/// `count`, with every count kept in `pending` since a write could not
/// make it, written to `wal_restart`'s row in a write transaction of its
/// own. With `staged`, the `restart_commit` stage holds after the row is
/// written, before the commit. `false` when another process held the write
/// lock, so nothing was written: on a connection with no busy handler that
/// is not an error, and that process's next commit restarts a WAL that was
/// all copied. A count not written, for that or for an error, goes back
/// into `pending` for the next write.
async fn count_write(
    conn: &mut SqliteConnection,
    count: Count,
    pending: &Mutex<Count>,
    staged: bool,
) -> Result<bool, StoreError> {
    let all = {
        let mut pending = pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *pending).and(count)
    };
    let written = write_count(conn, all, staged).await;
    if !matches!(written, Ok(true)) {
        keep(pending, all);
    }
    written
}

/// `count`, kept in `pending` for the next write to `wal_restart`, as
/// events that happened and could not be counted yet. A restart write that
/// was not made is not one, so its `restart_writes` is not kept. Its
/// restarts are restarts seen ([`restart_written`]), never asked for, so
/// they are kept.
fn keep(pending: &Mutex<Count>, count: Count) {
    let kept = Count {
        restart_writes: 0,
        ..count
    };
    let mut pending = pending
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *pending = pending.and(kept);
}

/// After the restart write `site` made, with the WAL at `before` and then
/// at `after`: logs the write and, when the WAL restarted, keeps that
/// restart for the next count write or the store's flush as it closes, and
/// logs it too (#472). `true` when it restarted.
fn restart_written(pending: &Mutex<Count>, site: &'static str, before: Wal, after: Wal) -> bool {
    let restarted = after.restarted_since(before);
    tracing::debug!(
        site,
        frames_before = before.log,
        frames_after = after.log,
        restarted,
        "the journal made a restart write"
    );
    if restarted {
        keep(
            pending,
            Count {
                restarts: 1,
                ..Count::default()
            },
        );
        tracing::debug!(
            site,
            frames_before = before.log,
            frames_after = after.log,
            "the journal's WAL restarted after its restart write; the restart is counted at the \
             next count write"
        );
    }
    restarted
}

/// [`count_write`]'s transaction.
async fn write_count(
    conn: &mut SqliteConnection,
    count: Count,
    staged: bool,
) -> Result<bool, StoreError> {
    let mut transaction = match conn.begin_with("BEGIN IMMEDIATE").await {
        Ok(transaction) => transaction,
        Err(error) if is_busy(&error) => return Ok(false),
        Err(error) => return Err(sql(error)),
    };
    let n = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
    sqlx::query(COUNT_WRITE)
        .bind(n(count.restarts))
        .bind(n(count.closes))
        .bind(n(count.short_closes))
        .bind(n(count.bound))
        .bind(n(count.reader))
        .bind(count.last_bound_ms)
        .bind(count.last_reader_ms)
        .bind(n(count.restart_writes))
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
pub(crate) fn is_busy(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(|error| error.code())
        .and_then(|code| code.parse::<i32>().ok())
        .is_some_and(|code| code & 0xff == 5)
}

/// How long a writer that found `-wal` past B leaves the WAL to the task
/// before it checkpoints and restarts it itself (Case 2): twice
/// [`CHECKPOINT_QUIET`]. With frames not yet copied, a live task finishes
/// a cycle at least once per quiet interval, plus its checkpoint.
pub const TASK_LATE: Duration = Duration::from_secs(2);

/// How long `-wal` stays past B at the writers' reads, without the WAL
/// restarting, before `serve` warns of it whatever the cause, and whether
/// or not Case 1 or Case 2 warned too (the third read of #417, E1): 10 s.
pub const PAST_B_WARN: Duration = Duration::from_secs(10);

/// [`TASK_LATE`] in ms, as [`Shared`]'s times are kept.
#[allow(clippy::cast_possible_truncation)]
const TASK_LATE_MS: u64 = TASK_LATE.as_millis() as u64;

/// [`CHECKPOINT_QUIET`] in ms, as [`Shared`]'s times are kept.
#[allow(clippy::cast_possible_truncation)]
const QUIET_MS: u64 = CHECKPOINT_QUIET.as_millis() as u64;

/// Why a writer checkpointed past B itself (Case 2): the task did not keep
/// the bound, for one of three reasons, which its warning names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Late {
    /// The task has ended, and has not started again yet.
    Ended,
    /// The task has had commits to copy for [`TASK_LATE`] and finished no
    /// cycle in that time.
    Behind,
    /// `-wal` has been past B at the writers' reads for [`TASK_LATE`],
    /// and the last reader event is at least that old, or there was none.
    WithoutEffect,
}

impl Late {
    /// The warning's `cause` field.
    const fn cause(self) -> &'static str {
        match self {
            Self::Ended => "task_ended",
            Self::Behind => "task_behind",
            Self::WithoutEffect => "task_without_effect",
        }
    }

    /// What the warning says of the task.
    const fn what(self) -> &'static str {
        match self {
            Self::Ended => "the checkpoint task has ended and has not started again yet",
            Self::Behind => {
                "the checkpoint task has had commits to copy for 2 s and finished no cycle"
            }
            Self::WithoutEffect => {
                "the checkpoint task's cycles did not bring it back within 2 s, with no \
                 reader holding it"
            }
        }
    }
}

/// The mode of a `PRAGMA wal_checkpoint(<mode>)` statement, as its events
/// name it: taken from the statement itself, so the two cannot differ.
fn mode(statement: &'static str) -> &'static str {
    statement.split(['(', ')']).nth(1).unwrap_or(statement)
}

/// What the write turn, the task and the writers share.
#[derive(Debug)]
pub(crate) struct Shared {
    /// Write turns ended (the commits, near enough).
    turns: AtomicU64,
    /// A turn ended since the task last began a checkpoint, or the task's
    /// last cycle left frames it could not copy.
    dirty: AtomicBool,
    /// A writer found `-wal` past B and leaves it to the task: its next
    /// wake is a trigger at once.
    urgent: AtomicBool,
    /// Wakes the task.
    wake: Notify,
    /// `<journal>-wal`, beside the file `journal.db` resolves to.
    wal_path: PathBuf,
    /// The last read of `-wal` found it past [`WAL_FILE_LIMIT`]: every
    /// turn's end reads it until one finds it back.
    bound_every_turn: AtomicBool,
    /// Case 2's connection, as `serve`'s connections with no busy handler:
    /// opened with the store and kept, taken under the write turn; `None`
    /// once the store is closing.
    bound: tokio::sync::Mutex<Option<SqliteConnection>>,
    /// The page size, which turns frames into bytes in use.
    page: u64,
    /// A Case 2 job is queued or running: no turn's end starts another.
    bound_job: AtomicBool,
    /// The host's clock, which dates Case 2 and Case 1 in `wal_restart`.
    clock: OnceLock<Arc<dyn Clock>>,
    /// What the times below count from.
    epoch: Instant,
    /// The task runs: `false` from its end until the supervisor starts it
    /// again.
    task_alive: AtomicBool,
    /// When the task last finished a cycle, or started.
    cycle_ended: AtomicU64,
    /// When `dirty` was last set by a turn's end.
    armed_at: AtomicU64,
    /// The last reader event: when the last checkpoint (the task's or Case
    /// 2's) that found a reader holding frames ran, or the first after it
    /// that found the reader gone, whichever is later; 0 before any. A
    /// checkpoint that finds no reader never sets it back to none, and one
    /// that saw nothing (another checkpoint ran) does not touch it (the
    /// ruling on the tester's change 3 finding, #417).
    reader_event: AtomicU64,
    /// The last checkpoint that saw anything found a reader holding frames.
    reader_present: AtomicBool,
    /// When a writer first found `-wal` past B, since it was last found
    /// under it or the WAL restarted; 0 when it is under.
    past_b_since: AtomicU64,
    /// The warning that `-wal` has been past B for [`PAST_B_WARN`].
    past_b_warned: Mutex<Limited>,
    /// The last checkpoint report (the task's or Case 2's) found another
    /// checkpoint running, so it saw nothing.
    last_elsewhere: AtomicBool,
    /// When a checkpoint first stopped short at a reader with the WAL past
    /// B, since one last found no reader; 0 when none did.
    reader_past_b_since: AtomicU64,
    /// Case 1 warns once, then not again until the WAL has restarted under
    /// B.
    reader_warning_armed: AtomicBool,
    /// Counts a write to `wal_restart` could not make, for the next one.
    pending: Mutex<Count>,
    /// The task's `PASSIVE` checkpoint is running.
    task_checkpointing: AtomicBool,
    /// `PASSIVE` checkpoints the task began. With `task_checkpointing`,
    /// read before and after Case 2's `FULL`, it tells whether the
    /// checkpoint that held the lock was this process's task's.
    task_checkpoints: AtomicU64,
    /// Case 2's warning.
    writers_warned: Mutex<Limited>,
    /// The warning that `-wal` is past B with another process's checkpoint
    /// running.
    checkpoint_warned: Mutex<Limited>,
    /// The warning that Case 2 failed.
    bound_failed: Mutex<Limited>,
    /// The warning that the size of `-wal` could not be read.
    stat_failed: Mutex<Limited>,
    /// The task's connection's `busy_timeout`, read on it at each open.
    #[cfg(test)]
    task_busy_timeout: Mutex<Option<i64>>,
}

/// Whether the last reader event, at `reader` (0 for none), is younger
/// than [`TASK_LATE`] at `now`, as the writers' reads past B take it. In a
/// test-hooks build that names the `task_late` stage, an event is younger
/// until `task_late-release` exists, whatever its age, and older once it
/// does (#461); with none, there is no event to be young.
fn reader_young(now: u64, reader: u64) -> bool {
    if reader == 0 {
        return false;
    }
    let age_ms = now.saturating_sub(reader);
    wait_over(
        CheckpointStage::TaskLate.name(),
        tokio::time::Instant::now()
            .checked_sub(Duration::from_millis(age_ms))
            .unwrap_or_else(tokio::time::Instant::now),
    )
    .map_or(age_ms < TASK_LATE_MS, |over| !over)
}

/// A Case 2 job's claim on [`Shared::bound_job`]: made before the job is
/// spawned and moved into it, so the flag is cleared when the job ends
/// however it ends, a job dropped before it first ran included.
struct BoundJob(Arc<Shared>);

impl Drop for BoundJob {
    fn drop(&mut self) {
        self.0.bound_job.store(false, Ordering::Release);
    }
}

impl Shared {
    /// What a store `serve` opens with `options`, its WAL at `wal_path`,
    /// shares, with the bound's own connection opened.
    pub(crate) async fn open(
        wal_path: PathBuf,
        options: &SqliteConnectOptions,
    ) -> Result<Self, StoreError> {
        let mut bound =
            SqliteConnection::connect_with(&options.clone().busy_timeout(Duration::ZERO))
                .await
                .map_err(sql)?;
        let page: i64 = sqlx::query_scalar("PRAGMA page_size")
            .fetch_one(&mut bound)
            .await
            .map_err(sql)?;
        let shared = Self {
            turns: AtomicU64::new(0),
            // Armed at open: a WAL a killed `serve` left is checkpointed
            // within the quiet interval, not at the first commit.
            dirty: AtomicBool::new(true),
            urgent: AtomicBool::new(false),
            wake: Notify::new(),
            wal_path,
            bound_every_turn: AtomicBool::new(false),
            bound: tokio::sync::Mutex::new(Some(bound)),
            page: u64::try_from(page).unwrap_or(4096),
            bound_job: AtomicBool::new(false),
            clock: OnceLock::new(),
            epoch: Instant::now(),
            task_alive: AtomicBool::new(true),
            cycle_ended: AtomicU64::new(0),
            armed_at: AtomicU64::new(0),
            reader_event: AtomicU64::new(0),
            reader_present: AtomicBool::new(false),
            past_b_since: AtomicU64::new(0),
            past_b_warned: Mutex::default(),
            last_elsewhere: AtomicBool::new(false),
            reader_past_b_since: AtomicU64::new(0),
            reader_warning_armed: AtomicBool::new(true),
            pending: Mutex::new(Count::default()),
            task_checkpointing: AtomicBool::new(false),
            task_checkpoints: AtomicU64::new(0),
            writers_warned: Mutex::default(),
            checkpoint_warned: Mutex::default(),
            bound_failed: Mutex::default(),
            stat_failed: Mutex::default(),
            #[cfg(test)]
            task_busy_timeout: Mutex::new(None),
        };
        let now = shared.now();
        shared.cycle_ended.store(now, Ordering::Release);
        shared.armed_at.store(now, Ordering::Release);
        Ok(shared)
    }

    /// Ms since `epoch`, plus one, so 0 can mean never.
    fn now(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis())
            .unwrap_or(u64::MAX - 1)
            .saturating_add(1)
    }

    /// A write turn ended. It wakes the task, which reads the count (wakes
    /// that come during a read are one); the first since the task began its
    /// last checkpoint arms the quiet trigger; and every [`BOUND_EVERY`]th,
    /// or every one while `-wal` is past [`WAL_FILE_LIMIT`], reads the size
    /// of `-wal` against B. Nothing here waits: a checkpoint the writers
    /// make past B is a job of its own, under a later turn.
    pub(crate) fn turn_ended(self: &Arc<Self>, turn: &WriteTurn) {
        let turns = self.turns.fetch_add(1, Ordering::Relaxed) + 1;
        if !self.dirty.swap(true, Ordering::AcqRel) {
            self.armed_at.store(self.now(), Ordering::Release);
        }
        self.wake.notify_one();
        if (self.bound_every_turn.load(Ordering::Relaxed) || turns.is_multiple_of(BOUND_EVERY))
            && let Some(bytes) = self.wal_file_bytes()
        {
            self.bound_read(bytes, turn);
        }
    }

    /// A turn's end read `bytes` in `-wal`. Past B for [`PAST_B_WARN`],
    /// `serve` warns, whatever the cause. Past B, the WAL is the task's
    /// while it keeps it. While the last reader event is younger than
    /// [`TASK_LATE`], a writer does nothing: a reader that still holds
    /// would stop a `FULL` short too, and one that just let go leaves the
    /// task that long to copy and close the WAL. Otherwise a writer
    /// checkpoints itself (Case 2) when the task is [`Late`], and wakes it
    /// for a trigger at once when it is not.
    fn bound_read(self: &Arc<Self>, bytes: u64, turn: &WriteTurn) {
        if bytes <= wal_bounds().bound {
            self.past_b_since.store(0, Ordering::Release);
            return;
        }
        let now = self.now();
        let since =
            match self
                .past_b_since
                .compare_exchange(0, now, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => now,
                Err(since) => since,
            };
        let reader = self.reader_event.load(Ordering::Acquire);
        self.past_b_for(now, since, bytes, reader);
        if reader_young(now, reader) {
            return;
        }
        match self.late(now, since, reader) {
            Some(late) => self.start_bound_job(late, turn),
            None => {
                self.urgent.store(true, Ordering::Release);
                self.wake.notify_one();
            }
        }
    }

    /// `-wal`, at `bytes`, has been past B since `since`: once that is
    /// [`PAST_B_WARN`] (in a test-hooks build that names the `past_b_warn`
    /// stage, once its release exists), `serve` warns, at most once per
    /// [`WARN_EVERY`], with what the last checkpoints found (E1).
    fn past_b_for(&self, now: u64, since: u64, bytes: u64, reader: u64) {
        let past_ms = now.saturating_sub(since);
        let over = wait_over(
            CheckpointStage::PastBWarn.name(),
            tokio::time::Instant::now()
                .checked_sub(Duration::from_millis(past_ms))
                .unwrap_or_else(tokio::time::Instant::now),
        )
        .unwrap_or_else(|| Duration::from_millis(past_ms) >= PAST_B_WARN);
        if !over {
            return;
        }
        let Some(not_shown) = due(&self.past_b_warned) else {
            return;
        };
        let reader_event_age_ms = (reader != 0).then(|| now.saturating_sub(reader));
        tracing::warn!(
            wal_bytes = bytes,
            bound = wal_bounds().bound,
            past_b_ms = past_ms,
            reader_event_age_ms,
            last_elsewhere = self.last_elsewhere.load(Ordering::Acquire),
            not_shown,
            "the journal's WAL has stayed past its bound at the writers' reads, without \
             restarting, for 10 s or more; writes go on",
        );
    }

    /// Whether, at `now`, with `-wal` past B since `past_b_since` and the
    /// last reader event at `reader` (0 for none), the task is late with
    /// the bound, and why. Without effect: past B for [`TASK_LATE`], with
    /// the last reader event at least that old ([`reader_young`]).
    fn late(&self, now: u64, past_b_since: u64, reader: u64) -> Option<Late> {
        if !self.task_alive.load(Ordering::Acquire) {
            return Some(Late::Ended);
        }
        let waited =
            |at: &AtomicU64| now.saturating_sub(at.load(Ordering::Acquire)) >= TASK_LATE_MS;
        if waited(&self.cycle_ended) && waited(&self.armed_at) {
            return Some(Late::Behind);
        }
        if now.saturating_sub(past_b_since) >= TASK_LATE_MS && !reader_young(now, reader) {
            return Some(Late::WithoutEffect);
        }
        None
    }

    /// Starts a Case 2 job, unless one is queued or running.
    fn start_bound_job(self: &Arc<Self>, late: Late, turn: &WriteTurn) {
        if self.bound_job.swap(true, Ordering::AcqRel) {
            return;
        }
        let job = BoundJob(Arc::clone(self));
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let turn = turn.clone();
        runtime.spawn(async move {
            job.0.run_bound_job(late, &turn).await;
            drop(job);
        });
    }

    /// Case 2, as a job: under the write turn, on the bound's connection,
    /// unless the store is closing (the connection is gone) or the WAL in
    /// use is back under B by then.
    async fn run_bound_job(&self, late: Late, turn: &WriteTurn) {
        hold_if_asked(CheckpointStage::BoundJob.name()).await;
        let result = async {
            let _turn = turn.take_unsignalled().await?;
            let began = Instant::now();
            let mut bound = self.bound.lock().await;
            let Some(conn) = bound.as_mut() else {
                return Ok(());
            };
            hold_if_asked(CheckpointStage::BoundCheckpoint.name()).await;
            self.bound_checkpoint(conn, late, began).await
        }
        .await;
        if let Err(error) = result
            && let Some(not_shown) = due(&self.bound_failed)
        {
            tracing::warn!(
                error = %error,
                not_shown,
                "the journal's WAL is past its bound, and the writers' checkpoint of it failed",
            );
        }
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
    /// [`WAL_FILE_LIMIT`], every turn's end reads it from now on, until a
    /// read finds it back. A file that is not there holds nothing; a read
    /// that fails otherwise turns the writers' bound off until one works,
    /// and is said, at most once per [`WARN_EVERY`].
    fn wal_file_bytes(&self) -> Option<u64> {
        let bytes = match std::fs::metadata(&self.wal_path) {
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
            Err(error) => {
                if let Some(not_shown) = due(&self.stat_failed) {
                    tracing::warn!(
                        error = %error,
                        not_shown,
                        "the size of the journal's WAL cannot be read, so the writers cannot \
                         keep its bound until it can",
                    );
                }
                return None;
            }
        };
        self.bound_every_turn
            .store(bytes > wal_bounds().file_limit, Ordering::Relaxed);
        Some(bytes)
    }

    /// What a checkpoint's report `wal`, with `wal_bytes` in use, says of
    /// readers. One that stopped short at a reader, and the first after it
    /// that found the reader gone, set the last reader event, so writers
    /// leave the WAL alone for [`TASK_LATE`] after either. One that found
    /// none ends Case 1's episode; past B, the second checkpoint stopped
    /// short at least a quiet interval after the first raises Case 1's
    /// warning, once until the WAL restarts. `true` when it warned: the caller counts it under the
    /// write turn. (`serve`'s own reads pin frames as an outside reader
    /// does, and the report does not say whose; none of them lasts a
    /// second.)
    fn checkpoint_saw(&self, wal: Wal, wal_bytes: u64) -> bool {
        self.last_elsewhere
            .store(wal.elsewhere(), Ordering::Release);
        if wal.elsewhere() {
            return false;
        }
        let now = self.now();
        if !wal.reader_held() {
            if self.reader_present.swap(false, Ordering::AcqRel) {
                self.reader_event.store(now, Ordering::Release);
            }
            self.reader_past_b_since.store(0, Ordering::Release);
            return false;
        }
        self.reader_present.store(true, Ordering::Release);
        self.reader_event.store(now, Ordering::Release);
        if wal_bytes <= wal_bounds().bound {
            return false;
        }
        let first = match self.reader_past_b_since.compare_exchange(
            0,
            now,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return false,
            Err(first) => first,
        };
        let held_ms = now.saturating_sub(first);
        let warns = held_ms >= QUIET_MS && self.reader_warning_armed.swap(false, Ordering::AcqRel);
        if warns {
            tracing::warn!(
                wal_bytes,
                held_by = "reader",
                bound = wal_bounds().bound,
                held_ms,
                "the journal's WAL is past its bound and readers kept two checkpoints, held_ms \
                 apart, from copying it: it cannot be copied into journal.db or restarted \
                 while readers hold it (`callgate runs`, any SQLite client of the file, or \
                 `serve`'s own reads); writes go on",
            );
        }
        warns
    }

    /// The WAL restarted, `wal_bytes` in use after it: [`PAST_B_WARN`]'s
    /// time starts again, and under B, Case 1 may warn again.
    fn restarted(&self, wal_bytes: u64) {
        self.past_b_since.store(0, Ordering::Release);
        if wal_bytes <= wal_bounds().bound {
            self.reader_warning_armed.store(true, Ordering::Release);
        }
    }

    /// The checkpoints the task began, and whether one runs now.
    fn task_checkpoint_seen(&self) -> (u64, bool) {
        let running = self.task_checkpointing.load(Ordering::Acquire);
        (self.task_checkpoints.load(Ordering::Acquire), running)
    }

    /// Writes the counts kept for a later count write, once, as the store
    /// closes: after the task has stopped and before the bound's connection
    /// closes, on that connection, under the write turn. With none kept it
    /// writes nothing. One it cannot write (another process holds the write
    /// lock, or the write fails) is lost with the process, and logged at
    /// `debug`: an operator can do nothing about it.
    pub(crate) async fn flush_pending(&self, turn: &WriteTurn) {
        let kept = *self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if kept == Count::default() {
            return;
        }
        let written = async {
            let _turn = turn.take_unsignalled().await?;
            let mut bound = self.bound.lock().await;
            let Some(conn) = bound.as_mut() else {
                return Ok(false);
            };
            count_write(conn, Count::default(), &self.pending, false).await
        }
        .await;
        match written {
            Ok(true) => {}
            Ok(false) => tracing::debug!(
                "the journal's WAL counts kept for a later write were not written as the store \
                 closed: another process held the write lock; doctor's totals miss them",
            ),
            Err(error) => tracing::debug!(
                error = %error,
                "the journal's WAL counts kept for a later write could not be written as the \
                 store closed; doctor's totals miss them",
            ),
        }
    }

    /// Closes the bound's connection, as the store closes: after a Case 2
    /// job that holds it has finished. A job that takes it later finds it
    /// gone and does nothing.
    pub(crate) async fn close_bound(&self) {
        if let Some(conn) = self.bound.lock().await.take()
            && let Err(error) = conn.close().await
        {
            tracing::warn!(error = %error, "the journal's bound connection did not close cleanly");
        }
    }

    /// A short close's count, kept for a later count write as `close`
    /// keeps it (a test's stand-in for one).
    #[cfg(test)]
    pub(crate) fn keep_short_close(&self) {
        keep(
            &self.pending,
            Count {
                closes: 1,
                short_closes: 1,
                ..Count::default()
            },
        );
    }

    /// The `busy_timeout` of the bound's connection and of the task's, in
    /// ms, read on each (the task's when it last opened one).
    #[cfg(test)]
    pub(crate) async fn busy_timeouts(&self) -> (Option<i64>, Option<i64>) {
        let bound = match self.bound.lock().await.as_mut() {
            Some(conn) => sqlx::query_scalar("PRAGMA busy_timeout")
                .fetch_one(conn)
                .await
                .ok(),
            None => None,
        };
        let task = *self
            .task_busy_timeout
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (bound, task)
    }

    /// Case 2 on the bound's connection, under the write turn held since
    /// `began`: one `FULL` checkpoint and the restart write, which counts
    /// it in `wal_restart`.
    async fn bound_checkpoint(
        &self,
        conn: &mut SqliteConnection,
        late: Late,
        began: Instant,
    ) -> Result<(), StoreError> {
        let before = wal_checkpoint(conn, NOOP).await?;
        if in_use(before.log, self.page) <= wal_bounds().bound {
            // The task, or another process, brought it back meanwhile.
            return Ok(());
        }
        let task_before = self.task_checkpoint_seen();
        let wal = wal_checkpoint(conn, FULL).await?;
        let task_after = self.task_checkpoint_seen();
        let wal_bytes = in_use(before.log, self.page);
        if wal.elsewhere() {
            // Another checkpoint is running. This process's own task's
            // `PASSIVE`, running all through the `FULL`, ends soon, and a
            // later read looks again. Another process's may not, and the WAL
            // then grows past B with no one here able to bring it back.
            let task_throughout = task_before == task_after && task_before.1;
            let task_never = task_before == task_after && !task_before.1;
            if !task_throughout && let Some(not_shown) = due(&self.checkpoint_warned) {
                if task_never {
                    tracing::warn!(
                        wal_bytes,
                        held_by = "checkpoint",
                        bound = wal_bounds().bound,
                        not_shown,
                        "the journal's WAL is past its bound and another process's checkpoint \
                         of the store is running: it cannot be restarted until that checkpoint \
                         ends (another `serve` on the store, or any SQLite client of the file); \
                         writes go on",
                    );
                } else {
                    tracing::warn!(
                        wal_bytes,
                        held_by = "checkpoint",
                        bound = wal_bounds().bound,
                        not_shown,
                        "the journal's WAL is past its bound and a checkpoint of the store was \
                         running: it could not be restarted then; writes go on",
                    );
                }
            }
            return Ok(());
        }
        if self.checkpoint_saw(wal, wal_bytes) {
            let count = Count {
                reader: 1,
                last_reader_ms: self.now_ms(),
                ..Count::default()
            };
            count_write(conn, count, &self.pending, false).await?;
        }
        if !wal.all_copied() {
            return Ok(());
        }
        // The restart write counts itself and the checkpoint; a restart
        // only once it is seen (#472).
        let count = Count {
            restart_writes: 1,
            bound: 1,
            last_bound_ms: self.now_ms(),
            ..Count::default()
        };
        // Without the restart write, another process held the write lock,
        // and its commit restarts the WAL; the checkpoint is counted all
        // the same.
        let mut restarted = false;
        if count_write(conn, count, &self.pending, false).await? {
            let after = wal_checkpoint(conn, NOOP).await?;
            restarted = restart_written(&self.pending, "case_2", wal, after);
            if restarted {
                self.restarted(in_use(after.log, self.page));
            }
        }
        let held_ms = began.elapsed().as_secs_f64() * 1e3;
        if let Some(not_shown) = due(&self.writers_warned) {
            if restarted {
                tracing::warn!(
                    wal_bytes,
                    held_by = "writers",
                    cause = late.cause(),
                    mode = mode(FULL),
                    bound = wal_bounds().bound,
                    held_ms,
                    restarted,
                    not_shown,
                    "the journal's WAL passed its bound and {}, so a writer checkpointed and \
                     restarted it under the write turn",
                    late.what(),
                );
            } else {
                tracing::warn!(
                    wal_bytes,
                    held_by = "writers",
                    cause = late.cause(),
                    mode = mode(FULL),
                    bound = wal_bounds().bound,
                    held_ms,
                    restarted,
                    not_shown,
                    "the journal's WAL passed its bound and {}, so a writer checkpointed it \
                     under the write turn; it restarts at the next commit that can restart it",
                    late.what(),
                );
            }
        }
        Ok(())
    }
}

/// The checkpoint task of a store `serve` opened, under its supervisor:
/// how to stop it.
#[derive(Debug)]
pub(crate) struct Checkpointer {
    stop: watch::Sender<bool>,
    supervisor: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    ended: crate::task::Ended,
}

impl Checkpointer {
    /// Opens the task's own connection with `options`, with no busy
    /// handler, and starts the task under its supervisor.
    pub(crate) async fn start(
        options: &SqliteConnectOptions,
        shared: Arc<Shared>,
        turn: WriteTurn,
    ) -> Result<Self, StoreError> {
        let options = options.clone().busy_timeout(Duration::ZERO);
        let (conn, page) = connect(&options, &shared).await?;
        let (stop, stopped) = watch::channel(false);
        let supervisor = Supervisor {
            options,
            shared,
            turn,
            stopped,
            page,
            last_restart: None,
        };
        let (supervisor, ended) = crate::task::Watched::new(supervisor.run(conn), || {});
        Ok(Self {
            stop,
            supervisor: tokio::sync::Mutex::new(Some(tokio::spawn(supervisor))),
            ended,
        })
    }

    /// Ends once the supervisor has: `true` when it panicked (#385).
    pub(crate) fn ended(&self) -> crate::TaskEnd {
        self.ended.wait()
    }

    /// Stops the task and its supervisor: a checkpoint in flight finishes,
    /// then its connection is closed, and nothing starts again. Later calls
    /// do nothing.
    pub(crate) async fn stop(&self) {
        let _ = self.stop.send(true);
        if let Some(supervisor) = self.supervisor.lock().await.take()
            && let Err(joined) = supervisor.await
        {
            tracing::warn!(
                error = callgate_proto::text::join_error_text(joined.is_panic()),
                "the journal's checkpoint supervisor ended with an error",
            );
        }
    }
}

/// The task's connection, opened with `options`, and the page size.
async fn connect(
    options: &SqliteConnectOptions,
    shared: &Shared,
) -> Result<(SqliteConnection, u64), StoreError> {
    let mut conn = SqliteConnection::connect_with(options).await.map_err(sql)?;
    let page: i64 = sqlx::query_scalar("PRAGMA page_size")
        .fetch_one(&mut conn)
        .await
        .map_err(sql)?;
    #[cfg(test)]
    {
        let busy: Option<i64> = sqlx::query_scalar("PRAGMA busy_timeout")
            .fetch_one(&mut conn)
            .await
            .ok();
        *shared
            .task_busy_timeout
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = busy;
    }
    #[cfg(not(test))]
    let _ = shared;
    Ok((conn, u64::try_from(page).unwrap_or(4096)))
}

/// The supervisor's stage: held and released, it panics (#385).
async fn panic_if_asked() -> std::convert::Infallible {
    if hold_if_asked(CheckpointStage::SupervisorPanic.name()).await {
        panic!("the journal's checkpoint supervisor panics, as a test asked");
    }
    std::future::pending().await
}

/// Owns the task: when it ends while the store is open (a panic, or its
/// connection lost), says so once, at once, and starts it again on a new
/// connection, at once unless it last did so within [`WARN_EVERY`]
/// ([`Supervisor::reopen`]). Meanwhile the writers keep the bound (Case
/// 2). Nothing starts after the store's stop.
struct Supervisor {
    options: SqliteConnectOptions,
    shared: Arc<Shared>,
    turn: WriteTurn,
    stopped: watch::Receiver<bool>,
    page: u64,
    /// When the supervisor last started the task again (or tried to);
    /// `None` before the first time.
    last_restart: Option<tokio::time::Instant>,
}

impl Supervisor {
    async fn run(mut self, mut conn: SqliteConnection) {
        loop {
            let task = Task {
                conn,
                unfinished_close: None,
                count_armed: true,
                cycle_failed: Limited::default(),
                read_failed: Limited::default(),
                page: self.page,
                shared: Arc::clone(&self.shared),
                turn: self.turn.clone(),
                stopped: self.stopped.clone(),
            };
            let mut task = tokio::spawn(task.run());
            let ended = tokio::select! {
                ended = &mut task => ended,
                never = panic_if_asked() => match never {},
            };
            if *self.stopped.borrow() {
                if let Err(joined) = ended {
                    tracing::warn!(
                        error = callgate_proto::text::join_error_text(joined.is_panic()),
                        "the journal's checkpoint task ended with an error as the store closed",
                    );
                }
                return;
            }
            self.shared.task_alive.store(false, Ordering::Release);
            match ended {
                Ok(Ended::Stopped) => return,
                Ok(Ended::Gone(error)) => tracing::warn!(
                    error = %error,
                    "the journal's checkpoint task lost its connection and ended; the writers \
                     keep the WAL's bound until it starts again",
                ),
                Err(joined) => tracing::warn!(
                    error = callgate_proto::text::join_error_text(joined.is_panic()),
                    "the journal's checkpoint task ended; the writers keep the WAL's bound \
                     until it starts again",
                ),
            }
            let Some(next) = self.reopen().await else {
                return;
            };
            conn = next;
            self.shared
                .cycle_ended
                .store(self.shared.now(), Ordering::Release);
            // Armed, as at open: what was written meanwhile is copied
            // within the quiet interval.
            self.shared.dirty.store(true, Ordering::Release);
            self.shared.task_alive.store(true, Ordering::Release);
            tracing::info!("the journal's checkpoint task started again");
        }
    }

    /// A new connection for the task: at once when the supervisor last
    /// started it again at least [`WARN_EVERY`] ago (or never), so one
    /// failure costs nothing; otherwise once that time has passed, so a
    /// task that fails at every start is started once a minute (review of
    /// #417, C). In a test-hooks build that names the `task_restart`
    /// stage, a wait there is for its release instead. A connection that
    /// cannot be opened is tried again after the same wait. `None` once
    /// the store stops.
    async fn reopen(&mut self) -> Option<SqliteConnection> {
        let mut failed = Limited::default();
        loop {
            if let Some(due) = self
                .last_restart
                .map(|at| at + WARN_EVERY)
                .filter(|due| *due > tokio::time::Instant::now())
            {
                let wait = async {
                    if !hold_each_time(CheckpointStage::TaskRestart.name()).await {
                        tokio::time::sleep_until(due).await;
                    }
                };
                tokio::select! {
                    () = wait => {}
                    changed = self.stopped.changed() => if changed.is_err() { return None; },
                }
            }
            if *self.stopped.borrow() {
                return None;
            }
            self.last_restart = Some(tokio::time::Instant::now());
            match connect(&self.options, &self.shared).await {
                Ok((conn, page)) => {
                    // A stop that came during the connect: nothing starts,
                    // and nothing says it did (the third read of #417, E4).
                    if *self.stopped.borrow() {
                        if let Err(error) = conn.close().await {
                            tracing::debug!(
                                error = %error,
                                "the journal's checkpoint task's new connection did not close",
                            );
                        }
                        return None;
                    }
                    self.page = page;
                    return Some(conn);
                }
                Err(error) => {
                    if let Some(not_shown) = failed.due() {
                        tracing::warn!(
                            error = %error,
                            not_shown,
                            "the journal's checkpoint task could not open a new connection; it \
                             tries again in a minute",
                        );
                    }
                }
            }
        }
    }
}

/// Why the task checkpoints.
#[derive(Debug, Clone, Copy)]
enum Trigger {
    /// [`CHECKPOINT_FRAMES`] frames not yet copied.
    Count,
    /// [`CHECKPOINT_QUIET`] after the first commit not yet copied, or
    /// after a cycle that left frames it could not copy.
    Quiet,
    /// A writer found `-wal` past B.
    Bound,
}

/// A flag set while this lives, and cleared by its drop, a panic's
/// included.
struct Flag<'a>(&'a AtomicBool);

impl<'a> Flag<'a> {
    fn set(flag: &'a AtomicBool) -> Self {
        flag.store(true, Ordering::Release);
        Flag(flag)
    }
}

impl Drop for Flag<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// What one cycle did.
#[derive(Debug, Clone, Copy)]
struct Cycled {
    /// Its checkpoint left frames it saw uncopied (a reader held them, or
    /// another process's checkpoint ran); frames written while it ran are
    /// not that. The quiet trigger is armed again.
    left: bool,
    /// Its checkpoint copied at least one frame it had not copied before,
    /// or the WAL restarted after it: the count trigger counts.
    progress: bool,
}

/// What the task waits for next.
enum Next {
    Trigger(Trigger),
    Stopped,
    /// The task's connection is gone, after this error.
    Gone(StoreError),
}

/// How a task's run ended.
enum Ended {
    /// The store is closing.
    Stopped,
    /// The task's connection is gone, after this error.
    Gone(StoreError),
}

struct Task {
    conn: SqliteConnection,
    /// When the last close whose tail did not copy everything ended: no
    /// close for [`CHECKPOINT_QUIET`] after it (criterion 10b).
    unfinished_close: Option<tokio::time::Instant>,
    /// The count trigger counts: `true` after a cycle with progress (its
    /// checkpoint copied at least one frame it had not copied before, or
    /// the WAL restarted after it), whatever the cycle left. `false` after
    /// a cycle with none (a reader holds everything that is left, another
    /// process's checkpoint ran, or the cycle failed): the next cycle then
    /// starts at the quiet interval's end or when a writer finds `-wal`
    /// past B, and at nothing else, until a cycle makes progress. So the
    /// task does not spin on frames it cannot copy (the second review of
    /// #417, A, and the ruling on its form).
    count_armed: bool,
    /// The warning that a cycle failed.
    cycle_failed: Limited,
    /// The warning that the count trigger could not read the WAL's size.
    read_failed: Limited,
    page: u64,
    shared: Arc<Shared>,
    turn: WriteTurn,
    stopped: watch::Receiver<bool>,
}

impl Task {
    async fn run(mut self) -> Ended {
        loop {
            let trigger = match self.next_trigger().await {
                Next::Trigger(trigger) => trigger,
                Next::Stopped => break,
                Next::Gone(error) => return Ended::Gone(error),
            };
            hold_if_asked(CheckpointStage::Trigger.name()).await;
            if hold_each_time(CheckpointStage::Panic.name()).await {
                panic!("the journal's checkpoint task panics, as a test asked");
            }
            let cycled = match self.cycle(trigger).await {
                Ok(cycled) => cycled,
                Err(error) => {
                    if self.conn.ping().await.is_err() {
                        return Ended::Gone(error);
                    }
                    if let Some(not_shown) = self.cycle_failed.due() {
                        tracing::warn!(
                            error = %error,
                            not_shown,
                            "the journal's checkpoint task could not checkpoint the WAL; it \
                             tries again after the quiet interval",
                        );
                    }
                    Cycled {
                        left: true,
                        progress: false,
                    }
                }
            };
            self.shared
                .cycle_ended
                .store(self.shared.now(), Ordering::Release);
            // A cycle that left nothing it saw uncopied is no cycle
            // without progress (the third read of #417, E3).
            self.count_armed = cycled.progress || !cycled.left;
            if cycled.left {
                // Frames are left in the WAL: the quiet trigger stays armed,
                // with no further commit, and only it or a writer past B
                // starts the next cycle.
                self.shared.dirty.store(true, Ordering::Release);
            }
        }
        if let Err(error) = self.conn.close().await {
            tracing::warn!(error = %error, "the journal's checkpoint task could not close its connection");
        }
        Ended::Stopped
    }

    /// Waits for a commit not yet copied, then for a writer past B, the
    /// count, or the quiet trigger. While the count is armed it is read on
    /// every wake, so once per commit, and wakes that come during a read
    /// are one; while it is not (`count_armed`), only the quiet trigger or
    /// a writer past B ends the wait.
    async fn next_trigger(&mut self) -> Next {
        let Task {
            conn,
            shared,
            stopped,
            read_failed,
            count_armed,
            ..
        } = self;
        // A commit not yet copied: the first since the last checkpoint
        // began wakes the task.
        while !shared.dirty.load(Ordering::Acquire) {
            if *stopped.borrow() {
                return Next::Stopped;
            }
            tokio::select! {
                () = shared.wake.notified() => {}
                changed = stopped.changed() => if changed.is_err() { return Next::Stopped; },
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
                return Next::Stopped;
            }
            if shared.urgent.swap(false, Ordering::AcqRel) {
                return Next::Trigger(Trigger::Bound);
            }
            // The wake that brought the task here came with a commit, as
            // each later one does.
            if *count_armed {
                match wal_checkpoint(conn, NOOP).await {
                    Ok(wal) if wal.log - wal.copied >= CHECKPOINT_FRAMES => {
                        return Next::Trigger(Trigger::Count);
                    }
                    Ok(_) => {}
                    Err(error) => {
                        if conn.ping().await.is_err() {
                            return Next::Gone(error);
                        }
                        if let Some(not_shown) = read_failed.due() {
                            tracing::warn!(
                                error = %error,
                                not_shown,
                                "the journal's checkpoint task could not read the WAL's size",
                            );
                        }
                    }
                }
            }
            tokio::select! {
                () = &mut quiet => return Next::Trigger(Trigger::Quiet),
                () = shared.wake.notified() => {}
                changed = stopped.changed() => if changed.is_err() { return Next::Stopped; },
            }
        }
    }

    /// One checkpoint, then the restart write or a close, as the WAL needs.
    async fn cycle(&mut self, trigger: Trigger) -> Result<Cycled, StoreError> {
        // A commit from here on arms the next trigger.
        self.shared.dirty.store(false, Ordering::Release);
        hold_if_asked(CheckpointStage::Checkpoint.name()).await;
        // What was copied before, so the checkpoint's progress can be told.
        let before = wal_checkpoint(&mut self.conn, NOOP).await?;
        self.shared.task_checkpoints.fetch_add(1, Ordering::AcqRel);
        // Cleared by its drop, so a panic in the `PASSIVE` does not leave
        // it set (the third read of #417, E5).
        let checkpointing = Flag::set(&self.shared.task_checkpointing);
        let copy = wal_checkpoint(&mut self.conn, PASSIVE).await;
        drop(checkpointing);
        let copy = copy?;
        hold_each_time(CheckpointStage::Checkpointed.name()).await;
        if copy.elsewhere() {
            // Another process is checkpointing: tried again at the next
            // trigger, which this commit-less wait must still get.
            self.shared.last_elsewhere.store(true, Ordering::Release);
            tracing::debug!(?trigger, "the WAL's checkpoint found another running");
            return Ok(Cycled {
                left: true,
                progress: false,
            });
        }
        // A `before` that saw nothing (log -1) tells no progress by
        // itself (the third read of #417, E5).
        let progress =
            (before.log >= 0 && copy.copied > before.copied) || copy.restarted_since(before);
        // The WAL in use as the checkpoint found it.
        let seen = in_use(copy.log, self.page);
        if self.shared.checkpoint_saw(copy, seen) {
            // Case 1 warned: the warning is counted under the turn, or kept
            // for the next write when the turn cannot be taken.
            hold_if_asked(CheckpointStage::Counted.name()).await;
            let count = Count {
                reader: 1,
                last_reader_ms: self.shared.now_ms(),
                ..Count::default()
            };
            let _turn = match self.turn.take_unsignalled().await {
                Ok(turn) => turn,
                Err(error) => {
                    keep(&self.shared.pending, count);
                    return Err(error);
                }
            };
            count_write(&mut self.conn, count, &self.shared.pending, false).await?;
        }
        let now = wal_checkpoint(&mut self.conn, NOOP).await?;
        // The WAL restarts after this cycle: progress.
        let restarts = Cycled {
            left: false,
            progress: true,
        };
        if now.all_copied() {
            self.restart(now).await?;
            return Ok(restarts);
        }
        if now.restarted_since(copy) {
            // A writer restarted the WAL meanwhile (SQLite's own fallback);
            // its commit armed the next trigger.
            self.shared.restarted(in_use(now.log, self.page));
            return Ok(restarts);
        }
        // A test steps the wait with the `quiet` stage, as the quiet
        // trigger's own.
        let backing_off = self.unfinished_close.is_some_and(|since| {
            wait_over(CheckpointStage::Quiet.name(), since)
                .map_or_else(|| since.elapsed() < CHECKPOINT_QUIET, |over| !over)
        });
        if seen > wal_bounds().close_at && !backing_off {
            let closed = self.close(seen, copy).await?;
            return Ok(Cycled {
                left: closed.left,
                progress: progress || closed.progress,
            });
        }
        Ok(Cycled {
            left: copy.reader_held(),
            progress,
        })
    }

    /// The restart write after a checkpoint that copied the whole WAL (as
    /// the report `copied` found it), under the write turn, if no writer
    /// wrote first. A writer that restarted the WAL first re-arms Case 1's
    /// warning as the task's own restart would.
    async fn restart(&mut self, copied: Wal) -> Result<(), StoreError> {
        hold_if_asked(CheckpointStage::RestartWrite.name()).await;
        let _turn = self.turn.take_unsignalled().await?;
        let before = wal_checkpoint(&mut self.conn, NOOP).await?;
        if before.restarted_since(copied) {
            // A writer wrote first and restarted the WAL itself.
            self.shared.restarted(in_use(before.log, self.page));
            return Ok(());
        }
        if !before.all_copied() || before.log == 0 {
            // A writer wrote first and could not restart it; or the WAL is
            // empty, with nothing to start over.
            return Ok(());
        }
        // The restart write counts itself, never a restart: one is counted
        // only once it is seen (#472).
        let count = Count {
            restart_writes: 1,
            ..Count::default()
        };
        if !count_write(&mut self.conn, count, &self.shared.pending, true).await? {
            return Ok(());
        }
        let after = wal_checkpoint(&mut self.conn, NOOP).await?;
        if restart_written(&self.shared.pending, "task", before, after) {
            self.shared.restarted(in_use(after.log, self.page));
        }
        Ok(())
    }

    /// A close at R, with `seen` bytes of WAL in use: under the write turn,
    /// a `FULL` checkpoint of the tail (another `serve` on the store does
    /// not write during the copy) and the restart write, which counts the
    /// close; nothing else, and no retry if a reader holds frames, which is
    /// Case 1's business. A close that falls short writes nothing of its
    /// own: its count is kept for the next count write made anyway, so an
    /// idle `serve` past R with a reader holding does not grow its own WAL
    /// (the third read of #417, E2). `copy` is the report of the cycle's
    /// `PASSIVE`, against which the tail's progress is told.
    async fn close(&mut self, seen: u64, copy: Wal) -> Result<Cycled, StoreError> {
        hold_each_time(CheckpointStage::Close.name()).await;
        let turn = self.turn.take_unsignalled().await?;
        let began = Instant::now();
        let tail = match wal_checkpoint(&mut self.conn, FULL).await {
            Ok(tail) => tail,
            Err(error) => {
                // Tried, and fell short: counted at the next write.
                let count = Count {
                    closes: 1,
                    short_closes: 1,
                    ..Count::default()
                };
                keep(&self.shared.pending, count);
                return Err(error);
            }
        };
        hold_each_time(CheckpointStage::Checkpointed.name()).await;
        let now_ms = self.shared.now_ms();
        let pending = &self.shared.pending;
        let reader = self
            .shared
            .checkpoint_saw(tail, in_use(tail.log, self.page));
        let restarted = if tail.all_copied() {
            // The restart write counts itself and the close; a restart
            // only once it is seen (#472).
            let count = Count {
                restart_writes: 1,
                closes: 1,
                ..Count::default()
            };
            if count_write(&mut self.conn, count, pending, true).await? {
                let after = wal_checkpoint(&mut self.conn, NOOP).await?;
                let restarted = restart_written(pending, "close", tail, after);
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
            // close again before a quiet interval (criterion 10b). Its
            // count waits for the next count write (E2).
            self.unfinished_close = Some(tokio::time::Instant::now());
            let count = Count {
                closes: 1,
                short_closes: 1,
                reader: u64::from(reader),
                last_reader_ms: now_ms.filter(|_| reader),
                ..Count::default()
            };
            keep(pending, count);
            false
        };
        drop(turn);
        let held_ms = began.elapsed().as_secs_f64() * 1e3;
        tracing::debug!(
            wal_bytes = seen,
            mode = mode(FULL),
            held_ms,
            restarted,
            "the checkpoint task closed the WAL's cycle under the write turn",
        );
        Ok(Cycled {
            left: !tail.all_copied(),
            // A tail that copied all of it (the restart write follows) or
            // more than the cycle's `PASSIVE` did.
            progress: tail.all_copied() || tail.copied > copy.copied,
        })
    }
}

#[cfg(all(test, feature = "test-hooks"))]
mod tests {
    use super::*;
    use crate::hold::STORE_HOOK;
    use crate::store::wal_path;

    /// The supervisor panics while its task runs (#385, row 7a): its end
    /// says so, and the store still closes.
    #[tokio::test]
    async fn jrn_001_a_supervisor_that_panics_says_so_and_the_store_closes() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let hooks = dir.path().join("hooks");
        std::fs::create_dir(&hooks).expect("the hooks directory");
        STORE_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(format!("hold:supervisor_panic:{}", hooks.display()));
        });
        let store = crate::SqliteStore::open_serving(
            dir.path().join("journal.db"),
            crate::Durability::default(),
        )
        .await
        .expect("open");
        let end = || {
            let tasks = crate::Store::tasks(&store);
            let [(_, end)] = <[_; 1]>::try_from(tasks).ok().expect("one task");
            end
        };
        std::fs::write(hooks.join("supervisor_panic-release"), b"").expect("the release");
        let limit = std::time::Duration::from_secs(5);
        let panicked = tokio::time::timeout(limit, end()).await;
        assert_eq!(panicked, Ok(true), "the supervisor's end");
        let closed = tokio::time::timeout(limit, crate::Store::close(&store)).await;
        assert_eq!(closed, Ok(()), "the store's close");
        assert_eq!(tokio::time::timeout(limit, end()).await, Ok(true));
        STORE_HOOK.with(|hook| *hook.borrow_mut() = None);
    }

    /// The `task_late` stage (#461): named and not released, a reader event
    /// of any age counts as younger than `TASK_LATE`, so `late()` never
    /// answers `WithoutEffect` for it; released, `TASK_LATE` has passed
    /// and it does again. Unnamed, the 2 s clock decides, as before the
    /// stage.
    #[tokio::test]
    async fn jrn_001_task_late_named_keeps_a_reader_event_young_until_its_release() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let path = dir.path().join("journal.db");
        let options = SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(true);
        let shared = Shared::open(wal_path(&path), &options).await.expect("open");
        // A task that started a cycle just now is neither ended nor behind,
        // so only the reader event's age can make it late.
        let now = 600_000;
        shared.cycle_ended.store(now, Ordering::Release);
        shared.armed_at.store(now, Ordering::Release);
        let past_b_since = now - 60_000;
        let without_effect = |age_ms: u64| shared.late(now, past_b_since, now - age_ms);

        // Unnamed: the 2 s clock.
        assert_eq!(without_effect(TASK_LATE_MS - 1), None);
        assert_eq!(without_effect(TASK_LATE_MS), Some(Late::WithoutEffect));
        assert_eq!(shared.late(now, past_b_since, 0), Some(Late::WithoutEffect));

        // Named and not released: an event of any age is young; no event is
        // still none.
        let hooks = dir.path().join("hooks");
        std::fs::create_dir(&hooks).expect("the hooks directory");
        STORE_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(format!("hold:quiet,task_late:{}", hooks.display()));
        });
        for age_ms in [TASK_LATE_MS - 1, TASK_LATE_MS, 60_000, 119_000] {
            assert_eq!(
                without_effect(age_ms),
                None,
                "a reader event {age_ms} ms old"
            );
            assert!(
                reader_young(now, now - age_ms),
                "a reader event {age_ms} ms old"
            );
        }
        assert_eq!(shared.late(now, past_b_since, 0), Some(Late::WithoutEffect));
        // Named, it creates no `-held` file: a writer reads it, never waits.
        assert!(!hooks.join("task_late-held").exists());

        // Released: the release stands for `TASK_LATE` having passed, as
        // `quiet-release` and `past_b_warn-release` stand for their times,
        // so every event is old and `late()` answers `WithoutEffect` again.
        std::fs::write(hooks.join("task_late-release"), b"").expect("the release");
        for age_ms in [1, TASK_LATE_MS - 1, TASK_LATE_MS, 60_000] {
            assert_eq!(
                without_effect(age_ms),
                Some(Late::WithoutEffect),
                "a reader event {age_ms} ms old"
            );
        }

        STORE_HOOK.with(|hook| *hook.borrow_mut() = None);
    }

    /// #488: a test's smaller B keeps the product's proportions, so the
    /// order the task relies on (R, then the file's limit, then B) holds.
    #[test]
    fn jrn_001_a_tests_smaller_bound_scales_the_others_with_it() {
        assert_eq!(WalBounds::scaled(WAL_BOUND), WalBounds::PRODUCT);
        let small = WalBounds::scaled(WAL_BOUND / 4);
        assert_eq!(small.close_at, WAL_CLOSE_AT / 4);
        assert_eq!(small.file_limit, WAL_FILE_LIMIT / 4);
        assert!(small.close_at < small.file_limit && small.file_limit < small.bound);
    }
}
