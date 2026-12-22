//! Hold stages for tests: `CALLGATE_TEST_STORE=hold:<stage>[,<stage>…]:<dir>`
//! (test-hooks builds only).
//!
//! A stage that the variable names creates `<dir>/<stage>-held` when it is
//! reached, then waits until `<dir>/<stage>-release` exists, at most two
//! minutes, so a test can place a race or stop a task at a known point. It
//! is the protocol of #291's and #414's stages. Without the `test-hooks`
//! feature, [`hold_if_asked`] returns at once and the variable's name is
//! not in the build: `cargo xtask package` fails a release binary that
//! holds any `CALLGATE_TEST_` string.

/// The checkpoint task's stages (#378; the tester's plan, 7968537907, its
/// two more for criterion 10a, 7968829162, and `counted` for criterion 18,
/// as the architect accepted them, 7968555238, 7968878575 and 7969335522).
/// All eight are in the task that checkpoints the WAL of the store `serve`
/// opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointStage {
    /// Right before the task runs `PRAGMA wal_checkpoint(PASSIVE)` on its
    /// own connection: the connection is in hand, and the write turn is not
    /// held. Whatever the task holds during a checkpoint, it holds here.
    Checkpoint,
    /// Right after each `PRAGMA wal_checkpoint(PASSIVE)` the task runs
    /// returns, a close's tail checkpoint included, before the task reads
    /// what it copied to decide what comes next. Unlike the others it holds
    /// at every hit ([`hold_each_time`]).
    Checkpointed,
    /// Right before the task takes the write turn to close a cycle at R.
    /// With [`RestartWrite`](Self::RestartWrite) and
    /// [`Counted`](Self::Counted), it marks every place the task takes the
    /// turn. Like [`Checkpointed`](Self::Checkpointed) it holds at every
    /// hit ([`hold_each_time`]), so a test can count the closes the task
    /// attempts (criterion 10b).
    Close,
    /// Right before the task takes the write turn to count a Case 1
    /// warning it raised outside the turn, in `wal_restart`'s row.
    Counted,
    /// After a checkpoint that copied the whole WAL (`log ==
    /// checkpointed`), before the task takes the write turn for its
    /// restart write.
    RestartWrite,
    /// Inside the restart write: the task holds the write turn and has
    /// written its row to `wal_restart`, and has not yet committed.
    RestartCommit,
    /// Each time a trigger wakes the task (the count or the quiet time;
    /// the bound is kept by the writers), before it acts on it. Held and
    /// never released, the task is stopped.
    Trigger,
    /// The quiet trigger's wait: while the quiet timer is armed and this
    /// stage is named, the task waits for `quiet-release` instead of the
    /// quiet time. The release stands for the quiet time having passed.
    Quiet,
}

impl CheckpointStage {
    /// The stage's name in `CALLGATE_TEST_STORE`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Checkpoint => "checkpoint",
            Self::Checkpointed => "checkpointed",
            Self::Close => "close",
            Self::Counted => "counted",
            Self::RestartWrite => "restart_write",
            Self::RestartCommit => "restart_commit",
            Self::Trigger => "trigger",
            Self::Quiet => "quiet",
        }
    }
}

/// Holds at `stage` when `CALLGATE_TEST_STORE` names it: creates
/// `<dir>/<stage>-held`, then waits until `<dir>/<stage>-release` exists,
/// at most two minutes. `true` when it held, so a stage that stands for a
/// wait (such as [`CheckpointStage::Quiet`]) can skip the wait.
#[cfg(feature = "test-hooks")]
pub async fn hold_if_asked(stage: &str) -> bool {
    let Some(dir) = named_dir(stage) else {
        return false;
    };
    let release = dir.join(format!("{stage}-release"));
    if std::fs::write(dir.join(format!("{stage}-held")), b"").is_err() {
        return false;
    }
    for _ in 0..6_000 {
        if release.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    true
}

/// [`hold_if_asked`] for a stage that holds at every hit: once released,
/// it removes `<stage>-held` and `<stage>-release`, so the next hit holds
/// again.
#[cfg(feature = "test-hooks")]
pub async fn hold_each_time(stage: &str) -> bool {
    let held = hold_if_asked(stage).await;
    if held && let Some(dir) = named_dir(stage) {
        let _ = std::fs::remove_file(dir.join(format!("{stage}-held")));
        let _ = std::fs::remove_file(dir.join(format!("{stage}-release")));
    }
    held
}

/// The directory `CALLGATE_TEST_STORE` names for `stage`, if it names it.
#[cfg(feature = "test-hooks")]
fn named_dir(stage: &str) -> Option<std::path::PathBuf> {
    let named = std::env::var("CALLGATE_TEST_STORE").ok()?;
    let (stages, dir) = named.strip_prefix("hold:")?.split_once(':')?;
    stages
        .split(',')
        .any(|named| named == stage)
        .then(|| std::path::PathBuf::from(dir))
}

/// [`hold_if_asked`] in a build without test hooks: it never holds.
#[cfg(not(feature = "test-hooks"))]
pub async fn hold_if_asked(_stage: &str) -> bool {
    false
}

/// [`hold_each_time`] in a build without test hooks: it never holds.
#[cfg(not(feature = "test-hooks"))]
pub async fn hold_each_time(_stage: &str) -> bool {
    false
}
