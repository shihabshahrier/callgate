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

/// The checkpoint task's stages (#378; the tester's plan, 7968537907, as
/// the architect accepted it, 7968555238). All five are in the task that
/// checkpoints the WAL of the store `serve` opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointStage {
    /// Right before the task runs `PRAGMA wal_checkpoint(PASSIVE)` on its
    /// own connection: the connection is in hand, and the write turn is not
    /// held. Whatever the task holds during a checkpoint, it holds here.
    Checkpoint,
    /// After a checkpoint that copied the whole WAL (`log ==
    /// checkpointed`), before the task takes the write turn for its
    /// restart write.
    RestartWrite,
    /// Inside the restart write: the task holds the write turn and has
    /// written its row to `wal_restart`, and has not yet committed.
    RestartCommit,
    /// Each time a trigger wakes the task (the count, the quiet time or the
    /// bound), before it acts on it. Held and never released, the task is
    /// stopped.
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
    let Ok(named) = std::env::var("CALLGATE_TEST_STORE") else {
        return false;
    };
    let Some((stages, dir)) = named
        .strip_prefix("hold:")
        .and_then(|rest| rest.split_once(':'))
    else {
        return false;
    };
    if !stages.split(',').any(|named| named == stage) {
        return false;
    }
    let dir = std::path::Path::new(dir);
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

/// [`hold_if_asked`] in a build without test hooks: it never holds.
#[cfg(not(feature = "test-hooks"))]
pub async fn hold_if_asked(_stage: &str) -> bool {
    false
}
