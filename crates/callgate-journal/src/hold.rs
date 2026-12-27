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
/// as the architect accepted them, 7968555238, 7968878575 and 7969335522;
/// and four for the review of #417's changes 6 and 7). All are in the task
/// that checkpoints the WAL of the store `serve` opens, its supervisor, or
/// the writers' Case 2 job.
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
    /// Each time a trigger wakes the task (the count, the quiet time, or a
    /// writer that found `-wal` past B), before it acts on it. Held and
    /// never released, the task is stopped.
    Trigger,
    /// The quiet trigger's wait: while the quiet timer is armed and this
    /// stage is named, the task waits for `quiet-release` instead of the
    /// quiet time. The release stands for the quiet time having passed.
    /// It also ends the wait after a close whose tail did not copy
    /// everything (criterion 10b): while this stage is named, the task
    /// attempts no close until `quiet-release` exists ([`wait_over`]).
    Quiet,
    /// At each trigger, after [`Trigger`](Self::Trigger): held and released,
    /// the task panics (change 7). It holds at every hit
    /// ([`hold_each_time`]), so a task the supervisor started again holds
    /// here at its first trigger, which shows that it runs.
    Panic,
    /// While the supervisor waits for its task: held and released, the
    /// supervisor panics, and the task goes on without one (#385).
    SupervisorPanic,
    /// The supervisor's wait before it starts an ended task again, when
    /// there is one (its last restart was within a minute; the first
    /// restart has none): while this stage is named, the wait is for
    /// `task_restart-release` instead of the rest of the minute. It holds at
    /// every hit ([`hold_each_time`]).
    TaskRestart,
    /// A Case 2 job, begun by a turn's end that found `-wal` past B, before
    /// it waits for the write turn.
    BoundJob,
    /// A Case 2 job that holds the write turn and the bound's connection,
    /// before its checkpoint: the store's close waits for it here.
    BoundCheckpoint,
    /// [`PAST_B_WARN`](crate::PAST_B_WARN), the time `-wal` stays past B
    /// at the writers' reads before `serve` warns: while this stage is
    /// named, that time is over once `past_b_warn-release` exists, and not
    /// before (at most two minutes). Never held: a writer reads it.
    PastBWarn,
    /// [`TASK_LATE`](crate::TASK_LATE) for the last reader event, at the
    /// writers' reads past B (#461): while this stage is named, a reader
    /// event counts as younger than `TASK_LATE` until `task_late-release`
    /// exists (at most two minutes). The release stands for `TASK_LATE`
    /// having passed. A test that needs every reader event to stay young
    /// names it and never releases it, so it does not race the 2 s clock
    /// on a loaded box. Never held: a writer reads it.
    TaskLate,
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
            Self::Panic => "panic",
            Self::SupervisorPanic => "supervisor_panic",
            Self::TaskRestart => "task_restart",
            Self::BoundJob => "bound_job",
            Self::BoundCheckpoint => "bound_checkpoint",
            Self::PastBWarn => "past_b_warn",
            Self::TaskLate => "task_late",
        }
    }
}

/// The journal writer's stage, before it writes a batch that holds a
/// record: held and released, the writer panics, with the batch taken and
/// nothing of it stored (#385).
pub const WRITER_PANIC: &str = "writer_panic";

/// [`WRITER_PANIC`], before a batch that holds a call's result or a run's
/// end: what was decided is stored, and what came of it is lost.
pub const WRITER_PANIC_END: &str = "writer_panic_end";

/// The longest a stage holds when its release never comes.
#[cfg(feature = "test-hooks")]
const HOLD_AT_MOST: std::time::Duration = std::time::Duration::from_secs(120);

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
    let until = tokio::time::Instant::now() + HOLD_AT_MOST;
    while !release.exists() && tokio::time::Instant::now() < until {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    true
}

/// Whether a wait that began at `since`, and that `stage` stands for, is
/// over, when `CALLGATE_TEST_STORE` names the stage: once
/// `<dir>/<stage>-release` exists, or after two minutes, as a hold. It
/// does not wait and creates no `-held` file, so a caller that checks it
/// at every turn of a loop does not block. `None` when the stage is not
/// named: the caller's own clock decides.
#[cfg(feature = "test-hooks")]
pub fn wait_over(stage: &str, since: tokio::time::Instant) -> Option<bool> {
    let dir = named_dir(stage)?;
    Some(dir.join(format!("{stage}-release")).exists() || since.elapsed() >= HOLD_AT_MOST)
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

#[cfg(all(test, feature = "test-hooks"))]
thread_local! {
    /// A unit test's stand-in for `CALLGATE_TEST_STORE`, for its own
    /// thread only: read before the variable, so a test names a stage with
    /// no change to the process's environment, which other tests share.
    pub(crate) static STORE_HOOK: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

/// The directory `CALLGATE_TEST_STORE` names for `stage`, if it names it.
#[cfg(feature = "test-hooks")]
fn named_dir(stage: &str) -> Option<std::path::PathBuf> {
    #[cfg(test)]
    let named = STORE_HOOK
        .with(|hook| hook.borrow().clone())
        .or_else(|| std::env::var("CALLGATE_TEST_STORE").ok())?;
    #[cfg(not(test))]
    let named = std::env::var("CALLGATE_TEST_STORE").ok()?;
    let (stages, dir) = named_hold(&named)?;
    stages
        .split(',')
        .any(|named| named == stage)
        .then(|| std::path::PathBuf::from(dir))
}

/// The stages and the directory that the `hold:<stages>:<dir>` item of
/// `CALLGATE_TEST_STORE`'s value `value` names (test-hooks builds only).
/// The item comes first, or after `fail:<operation>` items, each followed
/// by a comma, so one `serve` can hold a stage while the store fails an
/// operation (#444: a failing store with its sweep held); the directory is
/// the rest of the value. `None` when the value names no hold.
#[cfg(feature = "test-hooks")]
pub fn named_hold(value: &str) -> Option<(&str, &str)> {
    let mut rest = value;
    loop {
        if let Some(hold) = rest.strip_prefix("hold:") {
            return hold.split_once(':');
        }
        let (item, after) = rest.split_once(',')?;
        if !item.starts_with("fail:") {
            return None;
        }
        rest = after;
    }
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

/// [`wait_over`] in a build without test hooks: the caller's clock decides.
#[cfg(not(feature = "test-hooks"))]
pub fn wait_over(_stage: &str, _since: tokio::time::Instant) -> Option<bool> {
    None
}

#[cfg(all(test, feature = "test-hooks"))]
mod named_hold_tests {
    use super::named_hold;

    /// A hold is read first in the value, or after `fail:` items, and its
    /// stages may be a list; a value with an item of another kind before
    /// it, or with no hold, names none.
    #[test]
    fn app_008_a_hold_may_follow_the_failures_of_one_value() {
        assert_eq!(named_hold("hold:a:/d"), Some(("a", "/d")));
        assert_eq!(named_hold("hold:a,b:/d"), Some(("a,b", "/d")));
        assert_eq!(
            named_hold("fail:approval_record,hold:sweep_held:/d"),
            Some(("sweep_held", "/d"))
        );
        assert_eq!(named_hold("fail:x,fail:y,hold:a,b:/d"), Some(("a,b", "/d")));
        assert_eq!(named_hold("fail:approval_record"), None);
        assert_eq!(named_hold("other,hold:a:/d"), None);
        assert_eq!(named_hold("hold:a"), None);
        assert_eq!(named_hold(""), None);
    }
}
