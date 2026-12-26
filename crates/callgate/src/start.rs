//! The steps of `serve`'s start that wait on something outside the process,
//! each held to a limit (#441; runtime.md, "Serve's start").
//!
//! `serve --stdio` reads its first request only after its start has
//! returned, so a step that never returns leaves a client with a server
//! that never answers `initialize`, and says nothing. Each such step runs
//! under its limit: past it, the start ends with an error that names the
//! step and the limit, and `serve` exits non-zero. Nothing is retried.
//! Each step's duration is logged at `debug`, and a start slower than
//! [`SLOW_START`] says so at `info`, naming its slowest step.

use std::future::Future;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::serve::ServeError;

/// Opening the secrets backend and reading what the start needs from it:
/// the servers' secrets, callgate's own keys and the telemetry headers'.
/// A keychain can wait on a locked keyring or on a secret service that
/// never answers.
pub const SECRETS_LIMIT: Duration = Duration::from_secs(30);

/// Opening the journal's store and the lock's pins in it, and sweeping the
/// grants that ended. Each statement waits at most the store's busy timeout
/// (5 s) for another process's lock; the store's setup runs several.
pub const JOURNAL_LIMIT: Duration = Duration::from_secs(30);

/// Starting the first schema worker. Its own ready handshake is held to
/// 10 s (`READY_LIMIT` in callgate-exec); the start of the process comes
/// before it.
pub const SCHEMA_WORKER_LIMIT: Duration = Duration::from_secs(20);

/// The sweep of stored runs refused while `serve` was down (A3 and A8 of
/// the review of #280): a read and an end per stored run, each through the
/// journal. Past it, no request is answered, so no run it could not end is
/// answered as waiting (fail closed).
pub const SWEEP_LIMIT: Duration = Duration::from_secs(60);

/// A start that took longer than this says so at `info`, naming its
/// slowest step.
pub const SLOW_START: Duration = Duration::from_secs(5);

/// A step of `serve`'s start that waits on something outside the process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// [`SECRETS_LIMIT`].
    Secrets,
    /// [`JOURNAL_LIMIT`].
    Journal,
    /// [`SCHEMA_WORKER_LIMIT`].
    SchemaWorker,
    /// [`SWEEP_LIMIT`].
    Sweep,
}

impl Step {
    /// The step's name in logs and in the test hooks.
    pub(crate) const fn key(self) -> &'static str {
        match self {
            Step::Secrets => "secrets",
            Step::Journal => "journal",
            Step::SchemaWorker => "schema_worker",
            Step::Sweep => "sweep",
        }
    }

    /// What the step does, as the error that ends a start names it.
    const fn said(self) -> &'static str {
        match self {
            Step::Secrets => "opening the secrets backend and reading from it",
            Step::Journal => "opening the journal",
            Step::SchemaWorker => "starting the schema worker",
            Step::Sweep => "the sweep of stored runs refused meanwhile",
        }
    }

    /// The step's limit.
    fn limit(self) -> Duration {
        #[cfg(feature = "test-hooks")]
        if let Some(limit) = hooks::limit() {
            return limit;
        }
        match self {
            Step::Secrets => SECRETS_LIMIT,
            Step::Journal => JOURNAL_LIMIT,
            Step::SchemaWorker => SCHEMA_WORKER_LIMIT,
            Step::Sweep => SWEEP_LIMIT,
        }
    }
}

/// How long each step of one start took, from when it began.
#[derive(Debug)]
pub(crate) struct Steps {
    began: Instant,
    took: Mutex<Vec<(Step, Duration)>>,
}

impl Steps {
    /// A start that begins now.
    pub(crate) fn new() -> Steps {
        Steps {
            began: Instant::now(),
            took: Mutex::new(Vec::new()),
        }
    }

    /// `work`, one part of `step`, under the step's limit: its result, or
    /// an error that names the step and the limit when it passes it. What
    /// `work` holds is dropped then, child processes included.
    pub(crate) async fn run<T>(
        &self,
        step: Step,
        work: impl Future<Output = Result<T, ServeError>>,
    ) -> Result<T, ServeError> {
        let began = Instant::now();
        let limit = step.limit();
        let done = tokio::time::timeout(limit, hooks::held(step, work)).await;
        let took = began.elapsed();
        self.took
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((step, took));
        tracing::debug!(
            step = %step.key(),
            took_ms = millis(took),
            "a step of serve's start ended",
        );
        done.map_err(|_| {
            ServeError::new(format!(
                "serve did not start: {} did not end within its limit of {}",
                step.said(),
                seconds(limit)
            ))
        })?
    }

    /// The start is done: past [`SLOW_START`], it says so, naming the step
    /// that took longest (its parts added up).
    pub(crate) fn done(&self) {
        let whole = self.began.elapsed();
        if whole <= SLOW_START {
            return;
        }
        let took = self
            .took
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut by_step: Vec<(Step, Duration)> = Vec::new();
        for (step, part) in took.iter() {
            match by_step.iter_mut().find(|(seen, _)| seen == step) {
                Some((_, sum)) => *sum += *part,
                None => by_step.push((*step, *part)),
            }
        }
        if let Some((slowest, slowest_took)) = by_step.iter().max_by_key(|(_, sum)| *sum) {
            tracing::info!(
                took_ms = millis(whole),
                slowest = %slowest.key(),
                slowest_ms = millis(*slowest_took),
                "serve's start was slow",
            );
        }
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// `limit` in seconds, as an operator reads it: whole when it is.
fn seconds(limit: Duration) -> String {
    if limit.subsec_millis() == 0 {
        format!("{} s", limit.as_secs())
    } else {
        format!("{:.1} s", limit.as_secs_f64())
    }
}

/// Test hooks (test-hooks builds only): `CALLGATE_TEST_START_HOLD=<step>`
/// holds that step after its work, for `CALLGATE_TEST_START_HOLD_MS`
/// (an hour when unset), and touches `CALLGATE_TEST_START_HELD` when the
/// hold begins; `CALLGATE_TEST_START_LIMIT_MS` is every step's limit.
#[cfg(feature = "test-hooks")]
mod hooks {
    use std::future::Future;
    use std::time::Duration;

    use super::Step;

    fn millis(name: &str) -> Option<Duration> {
        std::env::var(name)
            .ok()?
            .parse()
            .ok()
            .map(Duration::from_millis)
    }

    pub(super) fn limit() -> Option<Duration> {
        millis("CALLGATE_TEST_START_LIMIT_MS")
    }

    pub(super) async fn held<T>(step: Step, work: impl Future<Output = T>) -> T {
        let done = work.await;
        if std::env::var("CALLGATE_TEST_START_HOLD").as_deref() == Ok(step.key()) {
            if let Some(path) = std::env::var_os("CALLGATE_TEST_START_HELD") {
                let _ = std::fs::write(path, step.key());
            }
            let hold = millis("CALLGATE_TEST_START_HOLD_MS").unwrap_or(Duration::from_secs(3600));
            tokio::time::sleep(hold).await;
        }
        done
    }
}

#[cfg(not(feature = "test-hooks"))]
mod hooks {
    use std::future::Future;

    use super::Step;

    pub(super) async fn held<T>(_step: Step, work: impl Future<Output = T>) -> T {
        work.await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ops_441_each_step_has_its_own_limit_and_runtime_md_says_the_same() {
        // Without the test hook's limit.
        assert_eq!(SECRETS_LIMIT, Duration::from_secs(30));
        assert_eq!(JOURNAL_LIMIT, Duration::from_secs(30));
        assert_eq!(SCHEMA_WORKER_LIMIT, Duration::from_secs(20));
        assert_eq!(SWEEP_LIMIT, Duration::from_secs(60));
        assert_eq!(SLOW_START, Duration::from_secs(5));
        let mapped = [
            (Step::Secrets, SECRETS_LIMIT),
            (Step::Journal, JOURNAL_LIMIT),
            (Step::SchemaWorker, SCHEMA_WORKER_LIMIT),
            (Step::Sweep, SWEEP_LIMIT),
        ];
        for (step, limit) in mapped {
            // No test hook's limit is set in this test.
            assert_eq!(step.limit(), limit, "{step:?}");
        }
        let runtime = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../docs/architecture/runtime.md"),
        )
        .expect("runtime.md");
        for said in [
            "30 s (`SECRETS_LIMIT`)",
            "30 s (`JOURNAL_LIMIT`)",
            "20 s (`SCHEMA_WORKER_LIMIT`)",
            "60 s (`SWEEP_LIMIT`)",
            "5 s (`SLOW_START`)",
            "140 s",
        ] {
            assert!(runtime.contains(said), "runtime.md does not say {said}");
        }
    }

    #[test]
    fn ops_441_a_limit_is_said_in_seconds() {
        assert_eq!(seconds(Duration::from_secs(30)), "30 s");
        assert_eq!(seconds(Duration::from_millis(3_000)), "3 s");
        assert_eq!(seconds(Duration::from_millis(2_500)), "2.5 s");
    }
}
