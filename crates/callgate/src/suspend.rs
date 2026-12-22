//! Durable suspend and resume (APP-006; gate.md, "Suspension"; runtime.md,
//! "Suspend and resume"; rulings on #218).
//!
//! - **Stored first (ruling 4).** A code-mode run that asks a person is in
//!   the store before its request goes out: its results so far (the journal
//!   is flushed), then its [`Snapshot`], sealed under the result key with the
//!   run and its user ([`Suspend::store`]). A run that cannot be stored
//!   stops with `journal_error`, and no request exists (criterion 10).
//! - **Released after the short wait.** `[approvals] short_wait` only decides
//!   how long the run keeps its worker. An answer within it continues the
//!   live run, which first claims the stored run ([`Suspend::claim`]); past
//!   it, the worker is given back and the client gets [`waiting`].
//! - **Resumed by replay (ADR-008).** `resume_run` claims the stored run once
//!   (ruling 8), checks the journal's chain, and runs the script again in a
//!   fresh worker with the same code, stubs, seed and clock: recorded calls
//!   are served from the result store, and the pending call is decided again
//!   with its approval (ruling 6).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use callgate_exec::RunRequest;
use callgate_journal::{
    AlsoWaits, Claim, Journal, ResultKey, StoreError, SuspendedRow, SuspendedStore,
};

use crate::clock::Clock;
use callgate_proto::errors::{ErrorCode, ModelError};
use callgate_proto::{Language, Limits};
use rmcp::model::CallToolResult;
use serde::{Deserialize, Serialize};
use serde_json::json;

/// What a replay needs to start the same run again: the script, the stubs
/// and names it started with (#222 OQ1: a catalog change during the wait
/// changes nothing), its seed and clock, and its limits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snapshot {
    pub(crate) run_id: String,
    pub(crate) user: String,
    pub(crate) code: String,
    pub(crate) stubs: String,
    pub(crate) names: Vec<(String, String)>,
    pub(crate) seed: u64,
    pub(crate) clock_ms: u64,
    pub(crate) limits: Limits,
    pub(crate) max_calls: u32,
    pub(crate) cpu_ms: u64,
    /// `[limits] run_results_mb` when the run started (DAT-002): a resumed
    /// run keeps the limits it started with, as it keeps `max_calls`, so a
    /// limit lowered while it waits does not stop its replay (M1 of the
    /// review of #323). A row stored before it was kept has the default.
    #[serde(default = "default_run_results_mb")]
    pub(crate) run_results_mb: u64,
    /// `[limits] denials_per_run` when the run started (APP-008): kept as
    /// `run_results_mb` is, so a resumed run ends at the same denial as it
    /// would have without the wait (A8 on #291). A row stored before it was
    /// kept has none, as no run had one then.
    #[serde(default)]
    pub(crate) denials_per_run: Option<u32>,
    /// The conversation it belongs to, as the journal keeps it.
    pub(crate) conversation: Option<String>,
    /// The run's floor when it was stored (GAT-005): every label its
    /// conversations had while it ran. A resume starts from it, so a wait
    /// longer than `conversation_ttl` does not clear what the run's model
    /// had seen (J2 of the delta re-review of #281).
    #[serde(default)]
    pub(crate) floor: Vec<String>,
}

impl Snapshot {
    /// The snapshot of `request`, run `request.run_id` of `user`.
    pub(crate) fn of(request: &RunRequest, user: &str, conversation: Option<&str>) -> Self {
        Self {
            run_id: request.run_id.clone(),
            user: user.to_owned(),
            code: request.code.clone(),
            stubs: request.stubs.clone(),
            names: request
                .names
                .iter()
                .map(|(stub, tool)| (stub.clone(), tool.clone()))
                .collect(),
            seed: request.seed,
            clock_ms: request.clock_ms,
            limits: request.limits,
            max_calls: request.max_calls,
            cpu_ms: request.cpu_ms,
            run_results_mb: crate::sizes::DEFAULT_RUN_RESULTS_MB,
            denials_per_run: None,
            conversation: conversation.map(str::to_owned),
            floor: Vec::new(),
        }
    }

    /// This snapshot, for a run whose results may add up to `mb` MiB
    /// (`run_results_mb`).
    pub(crate) fn run_results_mb(mut self, mb: u64) -> Self {
        self.run_results_mb = mb;
        self
    }

    /// This snapshot, for a run that ends at its `limit`th denial
    /// (`denials_per_run`).
    pub(crate) fn denials_per_run(mut self, limit: Option<u32>) -> Self {
        self.denials_per_run = limit;
        self
    }

    /// The request that runs the same script again.
    pub(crate) fn request(&self) -> RunRequest {
        RunRequest::new(&self.run_id, Language::Python, &self.code)
            .tools(self.stubs.clone(), self.names.clone())
            .limits(self.limits)
            .seed(self.seed)
            .clock_ms(self.clock_ms)
            .max_calls(self.max_calls)
            .cpu_ms(self.cpu_ms)
    }
}

/// `run_results_mb` for a snapshot stored before it kept one.
fn default_run_results_mb() -> u64 {
    crate::sizes::DEFAULT_RUN_RESULTS_MB
}

/// What a stored run holds: its snapshot, and the calls that wait.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Stored {
    pub(crate) snapshot: Snapshot,
    /// The request the run waits for: its batch's first asking call's.
    pub(crate) approval_id: String,
    /// The sequence of the call that asked.
    pub(crate) sequence: u64,
    /// The batch's other asking calls, each with its own request, by
    /// sequence (EXE-006, K4 of the review of #285). Empty when one call
    /// asked.
    #[serde(default)]
    pub(crate) also: Vec<Waits>,
}

impl Stored {
    /// Every call the run waits on, by sequence: its own, then the rest.
    pub(crate) fn waits(&self) -> Vec<Waits> {
        let mut waits = vec![Waits {
            approval_id: self.approval_id.clone(),
            sequence: self.sequence,
        }];
        waits.extend(self.also.iter().cloned());
        waits
    }
}

/// A call a stored run waits on: the request it asked, and its sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Waits {
    pub(crate) approval_id: String,
    pub(crate) sequence: u64,
}

/// A request a stopped run waits on, still open: what `approval_pending`
/// names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Open {
    pub(crate) approval_id: String,
    pub(crate) sequence: u64,
    pub(crate) expires_at_ms: u64,
}

/// A resumed run's final answer, kept for every later `resume_run`
/// (ruling 8 on #218), with the taint its conversations took when it ended
/// (GAT-005): its run taint and its floor. A later resumer's conversation
/// takes the same before it gets the answer, since the answer carries the
/// run's output (J1 of the delta re-review of #281). Both are sealed
/// together, so a restart keeps the taint with the answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Kept {
    pub(crate) answer: CallToolResult,
    pub(crate) taint: Vec<String>,
}

/// Where suspended runs are kept, and what seals them.
pub(crate) struct Suspensions {
    store: Arc<dyn SuspendedStore>,
    key: Arc<ResultKey>,
    journal: Arc<Journal>,
    short_wait: Duration,
    /// What a claim's lease is measured by: `serve`'s one clock (#266).
    clock: Arc<dyn Clock>,
    /// This process, as its claims name it (A2 of the review of #280).
    claimer: String,
    /// The runs this process runs now, each counted once per run of it:
    /// no sweep here ends one (N2 of the re-check of #291).
    running: std::sync::Mutex<std::collections::HashMap<String, usize>>,
    /// Woken each time a run stops running here (#383).
    left: tokio::sync::Notify,
    /// The runs that wait live here for a person now, each counted once per
    /// wait ([`Suspensions::live_wait`]). When `serve` stops, each stops
    /// waiting and is released (#383).
    waiting: std::sync::Mutex<std::collections::HashMap<String, usize>>,
    /// Set once `serve` stops (#383): every live wait ends then.
    stopping: tokio::sync::watch::Sender<bool>,
    /// The rows that did not open, already warned of (N3 of the re-check
    /// of #291), at most [`UNOPENED_KEPT`].
    unopened: std::sync::Mutex<std::collections::HashSet<String>>,
    /// The rows found not to open, and not remembered, since a sweep pass
    /// last logged them ([`Unopened::Unremembered`]).
    unremembered: std::sync::atomic::AtomicU64,
}

/// How many rows that do not open a process remembers it warned of: past
/// that it remembers no more, and each sweep pass logs one line with how
/// many others it found (F4 of the re-check of #291 at `fc0021d5`).
const UNOPENED_KEPT: usize = 1_024;

/// A row found not to open, as the process that found it remembers it
/// ([`Suspensions::found_unopened`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unopened {
    /// The first time: warned of, and remembered.
    First,
    /// Warned of before.
    Again,
    /// Not remembered, since [`UNOPENED_KEPT`] rows are: counted, and each
    /// sweep pass logs the count once ([`Suspensions::unremembered`]).
    Unremembered,
}

/// Run `.1` runs in this process while this lives
/// ([`Suspensions::running_here`]).
pub(crate) struct Running<'a>(&'a Suspensions, String);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        let mut running = self.0.running();
        if let Some(count) = running.get_mut(&self.1) {
            *count -= 1;
            if *count == 0 {
                running.remove(&self.1);
            }
        }
        drop(running);
        self.0.left.notify_waiters();
    }
}

/// A stored run's live wait for a person ([`Suspensions::live_wait`]): it
/// lasts until its short wait passes, or until `serve` stops (#383).
pub(crate) struct LiveWait<'a> {
    suspensions: &'a Suspensions,
    run_id: String,
    /// When the short wait passes.
    pub(crate) until: std::time::Instant,
    stopping: tokio::sync::watch::Receiver<bool>,
}

impl LiveWait<'_> {
    /// Whether `serve` stops, which ends the wait.
    pub(crate) fn stopped(&self) -> bool {
        *self.stopping.borrow()
    }

    /// Resolves once `serve` stops.
    pub(crate) async fn stop(&self) {
        let mut stopping = self.stopping.clone();
        let stopped = stopping.wait_for(|stopped| *stopped).await.is_ok();
        if !stopped {
            // The sender is gone: `serve` never says it stops.
            std::future::pending::<()>().await;
        }
    }
}

impl Drop for LiveWait<'_> {
    fn drop(&mut self) {
        let mut waiting = self.suspensions.waiting();
        if let Some(count) = waiting.get_mut(&self.run_id) {
            *count -= 1;
            if *count == 0 {
                waiting.remove(&self.run_id);
            }
        }
    }
}

impl std::fmt::Debug for Suspensions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Suspensions")
            .field("short_wait", &self.short_wait)
            .finish_non_exhaustive()
    }
}

impl Suspensions {
    /// Runs kept in `store`, sealed under `key`, their results flushed
    /// through `journal` before each is stored; a run keeps its worker for
    /// `short_wait` while it waits.
    pub(crate) fn new(
        store: Arc<dyn SuspendedStore>,
        key: Arc<ResultKey>,
        journal: Arc<Journal>,
        short_wait: Duration,
    ) -> Self {
        Self {
            store: failing(store),
            key,
            journal,
            short_wait,
            clock: crate::clock::from_env(),
            claimer: crate::outputs::random_id("srv_").unwrap_or_else(|| "srv_".to_owned()),
            running: std::sync::Mutex::default(),
            left: tokio::sync::Notify::new(),
            waiting: std::sync::Mutex::default(),
            stopping: tokio::sync::watch::Sender::new(false),
            unopened: std::sync::Mutex::default(),
            unremembered: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Run `run_id`'s row does not open: whether this process found that
    /// before, and remembers it.
    pub(crate) fn found_unopened(&self, run_id: &str) -> Unopened {
        let mut unopened = self
            .unopened
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if unopened.contains(run_id) {
            return Unopened::Again;
        }
        if unopened.len() >= UNOPENED_KEPT {
            self.unremembered
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Unopened::Unremembered;
        }
        unopened.insert(run_id.to_owned());
        Unopened::First
    }

    /// How many rows were found not to open, and not remembered, since the
    /// last call.
    pub(crate) fn unremembered(&self) -> u64 {
        self.unremembered
            .swap(0, std::sync::atomic::Ordering::Relaxed)
    }

    fn running(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<String, usize>> {
        self.running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Marks run `run_id` as running in this process until the returned
    /// value is dropped: from its start, so from before it is stored, to
    /// its end or suspension.
    pub(crate) fn running_here(&self, run_id: &str) -> Running<'_> {
        *self.running().entry(run_id.to_owned()).or_default() += 1;
        Running(self, run_id.to_owned())
    }

    fn waiting(&self) -> std::sync::MutexGuard<'_, std::collections::HashMap<String, usize>> {
        self.waiting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A live wait of stored run `run_id` for a person, until `until`, the
    /// end of its short wait. The wait ends sooner if `serve` stops (#383).
    pub(crate) fn live_wait(&self, run_id: &str, until: std::time::Instant) -> LiveWait<'_> {
        *self.waiting().entry(run_id.to_owned()).or_default() += 1;
        LiveWait {
            suspensions: self,
            run_id: run_id.to_owned(),
            until,
            stopping: self.stopping.subscribe(),
        }
    }

    /// `serve` stops (#383): every live wait ends now, as at the end of its
    /// short wait. Each run that waited is stored already, so it stops
    /// running here and is released once its records are stored, and the
    /// next `serve` resumes it at once. Waits at most `bound` for those
    /// runs. One still running then is left to its deadline, as after a
    /// kill.
    pub(crate) async fn stop_waits(&self, bound: Duration) {
        let waited: Vec<String> = {
            // Under the lock a wait counts itself in: a wait counted after
            // this finds `stopping` set, and ends at once.
            let waiting = self.waiting();
            self.stopping.send_replace(true);
            waiting.keys().cloned().collect()
        };
        let all_stopped = async {
            loop {
                let left = self.left.notified();
                tokio::pin!(left);
                left.as_mut().enable();
                let stopped = {
                    let running = self.running();
                    waited.iter().all(|run_id| !running.contains_key(run_id))
                };
                if stopped {
                    return;
                }
                left.await;
            }
        };
        if tokio::time::timeout(bound, all_stopped).await.is_err() {
            let running = self.running();
            let runs = waited
                .iter()
                .filter(|run_id| running.contains_key(*run_id))
                .count();
            tracing::warn!(
                runs,
                "stored runs did not stop in time as serve stopped: each is free at its deadline",
            );
        }
    }

    /// Whether some process may still run stored run `row` at `now_ms`, so
    /// no sweep may end it (N2 of the re-check of #291): this one runs it,
    /// or the row says its run may run until later (another process's, or
    /// one that died running it, until its wall-time deadline).
    pub(crate) fn may_run(&self, row: &SuspendedRow, now_ms: u64) -> bool {
        now_ms < row.live_until_ms || self.running().contains_key(&row.run_id)
    }

    /// Run `run_id` no longer runs: it suspended or ended, so it is
    /// released. A sweep on any process may end its row at once, and a
    /// resume anywhere may claim it (#383). A failure leaves the row to its
    /// wall-time deadline, and is logged.
    pub(crate) async fn not_running(&self, run_id: &str) {
        if let Err(error) = self.store.not_running(run_id).await {
            tracing::warn!(
                run_id,
                error = %error,
                "a stored run could not be released: it is free at its deadline",
            );
        }
    }

    /// The runs, their claims' leases measured by `clock`, `serve`'s.
    pub(crate) fn clocked(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Now, on `serve`'s clock.
    pub(crate) fn now_ms(&self) -> u64 {
        crate::clock::now_ms(self.clock.as_ref())
    }

    /// How long a waiting run keeps its worker.
    pub(crate) fn short_wait(&self) -> Duration {
        self.short_wait
    }

    /// Run `run_id`'s row, claimed or not, without claiming it.
    pub(crate) async fn peek(&self, run_id: &str) -> Result<Option<SuspendedRow>, StoreError> {
        self.store.suspended(run_id).await
    }

    /// Removes run `run_id`'s row: it ended on its request's refusal (A8).
    pub(crate) async fn remove(&self, run_id: &str) {
        if let Err(error) = self.store.delete_suspended(run_id).await {
            tracing::warn!(run_id, error = %error, "an ended run's row could not be removed");
        }
    }

    /// The rows not claimed yet whose run id sorts after `after`, at most
    /// `limit`, by run id: runs that wait for a request, a page at a time.
    pub(crate) async fn unclaimed(
        &self,
        after: &str,
        limit: u32,
    ) -> Result<Vec<SuspendedRow>, StoreError> {
        self.store.unclaimed(after, limit).await
    }

    /// Claims run `run_id`'s row for request `approval_id`, under a lease:
    /// once, and again only once the lease passed with no answer kept (A2
    /// of the review of #280).
    pub(crate) async fn take(
        &self,
        run_id: &str,
        approval_id: &str,
    ) -> Result<Option<SuspendedRow>, StoreError> {
        let claim = Claim {
            claimer: self.claimer.clone(),
            now_ms: self.now_ms(),
        };
        self.store.take_suspended(run_id, approval_id, &claim).await
    }

    /// What `row` holds, if it opens for its run and user under the key.
    pub(crate) fn open(&self, row: &SuspendedRow) -> Result<Stored, String> {
        let bytes = self
            .key
            .open_state(&row.run_id, &row.user, &row.sealed)
            .map_err(|error| error.to_string())?;
        let stored: Stored = serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
        // The row's own fields are the ones claims compare: they must be
        // the sealed ones.
        let also: Vec<AlsoWaits> = stored
            .also
            .iter()
            .map(|waits| AlsoWaits {
                approval_id: waits.approval_id.clone(),
                sequence: waits.sequence,
            })
            .collect();
        if stored.snapshot.run_id != row.run_id
            || stored.snapshot.user != row.user
            || stored.approval_id != row.approval_id
            || stored.sequence != row.sequence
            || also != row.also
        {
            return Err("the row's fields are not the sealed ones".to_owned());
        }
        Ok(stored)
    }

    /// Keeps `kept`, the final answer of the run `row` holds and the taint
    /// it carries, in its row: what every later `resume_run` of the run
    /// gets (ruling 8).
    pub(crate) async fn keep_answer(&self, run_id: &str, user: &str, kept: &Kept) {
        let kept = serde_json::to_vec(kept)
            .map_err(|error| error.to_string())
            .and_then(|bytes| {
                self.key
                    .seal_answer(run_id, user, &bytes)
                    .map_err(|error| error.to_string())
            });
        let result = match kept {
            Ok(sealed) => self
                .store
                .put_answer(run_id, &sealed)
                .await
                .map_err(|error| error.to_string()),
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            tracing::warn!(run_id, error = %error, "a resumed run's answer could not be kept");
        }
    }

    /// The final answer `row` keeps, with its taint, if its run ended and
    /// it opens.
    pub(crate) fn answer_of(&self, row: &SuspendedRow) -> Option<Kept> {
        let sealed = row.answer.as_deref()?;
        let bytes = self
            .key
            .open_answer(&row.run_id, &row.user, sealed)
            .map_err(|error| {
                tracing::warn!(run_id = %row.run_id, error = %error, "a resumed run's answer does not open");
            })
            .ok()?;
        serde_json::from_slice(&bytes).ok()
    }

    /// Stores `snapshot`'s run, waiting on `waits`, by sequence (the first
    /// is the row's own), once its results so far are stored.
    async fn put(&self, snapshot: &Snapshot, waits: &[Waits]) -> Result<(), String> {
        let Some((first, also)) = waits.split_first() else {
            return Err("a stored run waits on no call".to_owned());
        };
        // The results the run made so far go through the journal's queue:
        // stored before the run is, so a resume finds them (data.md,
        // "Recorded results").
        self.journal
            .flush()
            .await
            .map_err(|error| error.to_string())?;
        let stored = Stored {
            snapshot: snapshot.clone(),
            approval_id: first.approval_id.clone(),
            sequence: first.sequence,
            also: also.to_vec(),
        };
        let bytes = serde_json::to_vec(&stored).map_err(|error| error.to_string())?;
        let sealed = self
            .key
            .seal_state(&snapshot.run_id, &snapshot.user, &bytes)
            .map_err(|error| error.to_string())?;
        // Its run may run until its wall-time deadline at the latest: what
        // is left of its wall time, plus the short wait, which does not
        // count against it (N2 of the re-check of #291), plus a claim's
        // grace for the run's own end, its last records (F3 of the re-check
        // at `fc0021d5`).
        let wait_ms = u64::try_from(self.short_wait.as_millis()).unwrap_or(u64::MAX);
        let row = SuspendedRow {
            run_id: snapshot.run_id.clone(),
            user: snapshot.user.clone(),
            approval_id: first.approval_id.clone(),
            sequence: first.sequence,
            taken: false,
            wall_ms: snapshot.limits.duration_ms,
            claimer: None,
            lease_until_ms: 0,
            live_until_ms: self
                .now_ms()
                .saturating_add(snapshot.limits.duration_ms)
                .saturating_add(wait_ms)
                .saturating_add(callgate_journal::LEASE_GRACE_MS),
            sealed,
            answer: None,
            also: also
                .iter()
                .map(|waits| AlsoWaits {
                    approval_id: waits.approval_id.clone(),
                    sequence: waits.sequence,
                })
                .collect(),
        };
        self.store
            .put_suspended(&row)
            .await
            .map_err(|error| error.to_string())
    }
}

/// One run's way to be stored and claimed while it asks (see the module's
/// docs).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Suspend<'a> {
    pub(crate) suspensions: &'a Suspensions,
    pub(crate) snapshot: &'a Snapshot,
    /// Whether the run has a row: set once it is stored (or, resumed, from
    /// the start), so only such a run keeps its answer.
    pub(crate) stored: &'a AtomicBool,
    /// A resumed run's requests, as its sealed state lists them; empty for
    /// a run not resumed. One still open when its call is decided again
    /// stores the run waiting on all of them again ([`Suspend::store_again`]).
    pub(crate) waited: &'a [Waits],
    /// The run's floor at the call that asks (GAT-005), stored with the
    /// run: [`Suspend::with_floor`] sets it for that call.
    pub(crate) floor: &'a [String],
}

impl<'a> Suspend<'a> {
    /// This way to store the run, with `floor`, the run's floor at the call
    /// that asks (J2 of the delta re-review of #281).
    pub(crate) fn with_floor(self, floor: &'a [String]) -> Self {
        Self { floor, ..self }
    }

    /// Stores the run, waiting for `approval_id` at call `sequence`: done
    /// before the request goes out. A run that cannot be stored stops with
    /// `journal_error`.
    pub(crate) async fn store(&self, approval_id: &str, sequence: u64) -> Result<(), ModelError> {
        self.store_all(&[Waits {
            approval_id: approval_id.to_owned(),
            sequence,
        }])
        .await
    }

    /// Stores a resumed run again, its call's request `approval_id` found
    /// still open: waiting on every request it waited on, never on that
    /// one alone, so a run waiting on a batch's requests loses none (F7 of
    /// the re-check of #285). A run not resumed waits on `approval_id` at
    /// `sequence`.
    pub(crate) async fn store_again(
        &self,
        approval_id: &str,
        sequence: u64,
    ) -> Result<(), ModelError> {
        if self.waited.iter().any(|w| w.approval_id == approval_id) {
            self.store_all(self.waited).await
        } else {
            self.store(approval_id, sequence).await
        }
    }

    /// Stores the run once, waiting on every call of `waits`, by sequence:
    /// a batch's asking calls, each with its own request (K4 of the review
    /// of #285), before any request goes out.
    pub(crate) async fn store_all(&self, waits: &[Waits]) -> Result<(), ModelError> {
        // The run's floor at the call that asks (GAT-005, J2), stored with
        // the run.
        let mut snapshot = self.snapshot.clone();
        snapshot.floor = self.floor.to_vec();
        self.suspensions
            .put(&snapshot, waits)
            .await
            .map_err(|error| {
                tracing::warn!(run_id = %self.snapshot.run_id, error = %error, "a run waiting for approval could not be stored");
                not_stored(&self.snapshot.run_id)
            })?;
        self.stored.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Keeps the run's final answer and the taint it carries for every
    /// later `resume_run`, when the run has a row.
    pub(crate) async fn answered(&self, kept: &Kept) {
        if self.stored.load(Ordering::Relaxed) {
            self.suspensions
                .keep_answer(&self.snapshot.run_id, &self.snapshot.user, kept)
                .await;
        }
    }

    /// Claims the stored run for `approval_id`: `true` once, for the live
    /// run whose answer came within the short wait; `false` when a resume
    /// on any replica claimed it first.
    pub(crate) async fn claim(&self, approval_id: &str) -> bool {
        match self
            .suspensions
            .take(&self.snapshot.run_id, approval_id)
            .await
        {
            Ok(taken) => taken.is_some(),
            Err(error) => {
                tracing::warn!(run_id = %self.snapshot.run_id, error = %error, "a stored run could not be claimed");
                false
            }
        }
    }

    /// How long the run keeps its worker while it waits.
    pub(crate) fn short_wait(&self) -> Duration {
        self.suspensions.short_wait()
    }

    /// The run's live wait for a person, from now: its short wait, or
    /// until `serve` stops (#383).
    pub(crate) fn live_wait(&self) -> LiveWait<'a> {
        self.suspensions.live_wait(
            &self.snapshot.run_id,
            std::time::Instant::now() + self.short_wait(),
        )
    }
}

/// `journal_error`: the run could not be stored before its request, so no
/// request went out and the run stopped (criterion 10).
fn not_stored(run_id: &str) -> ModelError {
    ModelError::new(
        ErrorCode::JournalError,
        "callgate could not store the run before asking for approval, so the run stopped.",
        "A run is stored before its approval request goes out, so no request exists without it.",
        "Try again later; if it keeps failing, tell the user the journal is unavailable.",
    )
    .details(json!({"run_id": run_id}))
}

/// `journal_error`: the store of suspended runs could not be read, so
/// nothing was resumed or sent.
pub(crate) fn store_unavailable(run_id: &str) -> ModelError {
    ModelError::new(
        ErrorCode::JournalError,
        "callgate could not read the stored run, so it did not resume it.",
        "A run is resumed only from what the store holds of it.",
        "Try again later; if it keeps failing, tell the user the journal is unavailable.",
    )
    .details(json!({"run_id": run_id}))
}

/// `journal_error`: the stored run does not open (changed, moved from
/// another run or user, or sealed under another key), so it is not
/// resumed and nothing is sent.
pub(crate) fn state_unreadable(run_id: &str) -> ModelError {
    ModelError::new(
        ErrorCode::JournalError,
        "callgate could not read the stored run, so the run stopped.",
        "A stored run that does not open is never resumed, and none of its calls is sent.",
        "Tell the user the stored state of this run cannot be read.",
    )
    .details(json!({"run_id": run_id}))
}

/// `unknown_run`: `resume_run` got an id that is no run of this caller that
/// waited for approval. One message for every case, so a refusal says
/// nothing of whether a run exists (forward note 1 of the review of #242).
/// A run that waited and finished gives its final answer instead (A7 of
/// the review of #280).
pub(crate) fn unknown_run() -> ModelError {
    ModelError::new(
        ErrorCode::UnknownRun,
        "There is no run waiting for approval with that id that you can resume.",
        "`resume_run` continues only a run of yours that `execute_code` reported as waiting for a person's approval.",
        "Use the `run_id` from that answer; to run a script again, submit it with `execute_code`.",
    )
}

/// `run_resuming`: another callgate process claimed run `run_id` to resume
/// it, and its claim's lease holds for `retry_after_ms` more (A2 of the
/// review of #280). Retryable: after the lease, a resume gets the run's
/// answer, or claims it again if that process stopped.
pub(crate) fn resuming(run_id: &str, retry_after_ms: u64) -> ModelError {
    ModelError::new(
        ErrorCode::RunResuming,
        format!("Run {run_id} is being resumed by another callgate process."),
        "Its request was answered, and a run is resumed in one place at a time; nothing more \
         was sent from here.",
        format!(
            "Call `resume_run` with run_id \"{run_id}\" again in {} seconds to get its result.",
            retry_after_ms.div_ceil(1000)
        ),
    )
    .details(json!({"run_id": run_id, "retry_after_ms": retry_after_ms}))
}

/// `run_resuming` for stored run `run_id`, which some callgate process may
/// still run ([`Suspensions::may_run`]; F2 of the re-check of #291 at
/// `fc0021d5`): it is neither resumed nor ended from here until that run
/// suspends or ends, at the latest in `retry_after_ms`.
pub(crate) fn still_runs(run_id: &str, retry_after_ms: u64) -> ModelError {
    ModelError::new(
        ErrorCode::RunResuming,
        format!("Run {run_id} is still running in a callgate process."),
        "A run that still runs is not resumed or ended from here; nothing more was sent from \
         here.",
        format!(
            "Call `resume_run` with run_id \"{run_id}\" again in {} seconds to get its result.",
            retry_after_ms.div_ceil(1000)
        ),
    )
    .details(json!({"run_id": run_id, "retry_after_ms": retry_after_ms}))
}

/// `approval_pending`: the answer to a run that waits for a person past the
/// short wait (APP-006). It is an error in the standard shape on every
/// path (#214's ruling, confirmed for `execute_code` on #280): `details`
/// always holds `approval_id`, `run_id` and `expires_at`, so a client never
/// parses the text, and `next` names how to answer and `resume_run`. The
/// text leaves the expiry to `details`, so it is the same for every wait.
pub(crate) fn pending(run_id: &str, approval_id: &str, expires_at_ms: u64) -> ModelError {
    let expires_at = crate::runs::rfc3339(expires_at_ms).unwrap_or_default();
    ModelError::new(
        ErrorCode::ApprovalPending,
        format!(
            "Run {run_id} is waiting for a person to approve a call (approval {approval_id}), \
             and nothing more was sent."
        ),
        "The policy asks a person before this call and nobody has answered yet, so the run \
         is stored without its worker until the request is answered or expires.",
        format!(
            "Ask the user to answer it (`callgate approvals approve {approval_id}` or \
             `callgate approvals deny {approval_id}`), then call `resume_run` with run_id \
             \"{run_id}\"; calls the run already made are not made again."
        ),
    )
    .details(json!({
        "approval_id": approval_id,
        "run_id": run_id,
        "expires_at": expires_at,
    }))
}

/// [`pending`] as the tool result a client gets.
pub(crate) fn waiting(run_id: &str, approval_id: &str, expires_at_ms: u64) -> CallToolResult {
    callgate_mcp::error_result(&pending(run_id, approval_id, expires_at_ms))
}

/// The most open requests [`pending_all`] lists in its `details`: with
/// their ids and expiries, they stay well inside
/// [`MAX_DETAILS_BYTES`](callgate_proto::errors::MAX_DETAILS_BYTES), however
/// many calls a batch asks (F2 of the re-check of #285).
pub(crate) const MAX_LISTED_REQUESTS: usize = 16;

/// `approval_pending` for a run that waits on `open`, by sequence: [`pending`]
/// for one request; for several (a batch's asking calls, K4 of the review of
/// #285), the same `details` for the first, `approvals` listing the first
/// [`MAX_LISTED_REQUESTS`] with their calls' `seq` and expiries, and
/// `approvals_total`. The text names no id, so it always ends with what to
/// do, and says that every request must be answered before the earliest
/// expiry (F2 and F3 of the re-check of #285).
pub(crate) fn pending_all(run_id: &str, open: &[Open]) -> ModelError {
    let first = match open {
        [] => return pending(run_id, "", 0),
        [one] => return pending(run_id, &one.approval_id, one.expires_at_ms),
        [first, ..] => first,
    };
    let rfc3339 = |ms| crate::runs::rfc3339(ms).unwrap_or_default();
    let total = open.len();
    let earliest = open
        .iter()
        .map(|one| one.expires_at_ms)
        .min()
        .unwrap_or(first.expires_at_ms);
    let listed = if total > MAX_LISTED_REQUESTS {
        format!(
            "`details.approvals` lists the first {MAX_LISTED_REQUESTS} of the {total}, and \
             `callgate approvals list` lists them all"
        )
    } else {
        "`details.approvals` lists them".to_owned()
    };
    ModelError::new(
        ErrorCode::ApprovalPending,
        format!(
            "Run {run_id} is waiting for a person to approve {total} calls, and nothing more \
             was sent."
        ),
        format!(
            "The policy asks a person before each of these calls, and the run is stored \
             without its worker until every request is answered. It resumes only once all \
             are, so answer each before the first of them expires, at {}: an approval not \
             used by then expires with it.",
            rfc3339(earliest)
        ),
        format!(
            "Ask the user to answer each request (`callgate approvals approve <id>` or \
             `callgate approvals deny <id>`; {listed}), then call `resume_run` with run_id \
             \"{run_id}\"; calls the run already made are not made again."
        ),
    )
    .details(json!({
        "approval_id": first.approval_id,
        "run_id": run_id,
        "expires_at": rfc3339(first.expires_at_ms),
        "approvals": open
            .iter()
            .take(MAX_LISTED_REQUESTS)
            .map(|one| json!({
                "approval_id": one.approval_id,
                "seq": one.sequence,
                "expires_at": rfc3339(one.expires_at_ms),
            }))
            .collect::<Vec<_>>(),
        "approvals_total": total,
    }))
}

/// Example `n` (from 1) of errors.md's section on `code`, for golden tests.
#[cfg(test)]
pub(crate) fn errors_md_example(code: &str, n: usize) -> String {
    let errors = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/errors.md"),
    )
    .expect("errors.md");
    let section = errors
        .split("\n### ")
        .find(|section| section.starts_with(&format!("{code}\n")))
        .unwrap_or_else(|| panic!("errors.md has a {code} section"));
    section
        .split("```text\n")
        .nth(n)
        .and_then(|example| example.split("\n```").next())
        .unwrap_or_else(|| panic!("errors.md's {code} has example {n}"))
        .to_owned()
}

/// [`pending_all`] as the tool result a client gets.
pub(crate) fn waiting_all(run_id: &str, open: &[Open]) -> CallToolResult {
    callgate_mcp::error_result(&pending_all(run_id, open))
}

/// `store`, with the write a test names failing (test-hooks builds only).
/// `CALLGATE_TEST_STORE=fail:put_suspended` (#206 ruling 2): every
/// `put_suspended` fails, so a test sees a run that cannot be stored.
/// `CALLGATE_TEST_STORE=fail:release` (#383, criterion 4): every
/// `not_running` fails, so a test sees a run that cannot be released.
#[cfg(feature = "test-hooks")]
fn failing(store: Arc<dyn SuspendedStore>) -> Arc<dyn SuspendedStore> {
    let named = std::env::var("CALLGATE_TEST_STORE").ok();
    let fault = match named.as_deref() {
        Some("fail:put_suspended") => Fault::Put,
        Some("fail:release") => Fault::Release,
        _ => return store,
    };
    Arc::new(Failing(store, fault))
}

#[cfg(not(feature = "test-hooks"))]
fn failing(store: Arc<dyn SuspendedStore>) -> Arc<dyn SuspendedStore> {
    store
}

/// The write a [`Failing`] store fails (test-hooks builds only).
#[cfg(feature = "test-hooks")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// `put_suspended`.
    Put,
    /// `not_running`: the release.
    Release,
}

/// A store whose write `.1` fails (test-hooks builds only).
#[cfg(feature = "test-hooks")]
struct Failing(Arc<dyn SuspendedStore>, Fault);

#[cfg(feature = "test-hooks")]
#[async_trait::async_trait]
impl SuspendedStore for Failing {
    async fn put_suspended(&self, row: &SuspendedRow) -> Result<(), StoreError> {
        if self.1 == Fault::Put {
            return Err(StoreError::new("put_suspended fails (CALLGATE_TEST_STORE)"));
        }
        self.0.put_suspended(row).await
    }

    async fn suspended(&self, run_id: &str) -> Result<Option<SuspendedRow>, StoreError> {
        self.0.suspended(run_id).await
    }

    async fn unclaimed(&self, after: &str, limit: u32) -> Result<Vec<SuspendedRow>, StoreError> {
        self.0.unclaimed(after, limit).await
    }

    async fn delete_suspended(&self, run_id: &str) -> Result<(), StoreError> {
        self.0.delete_suspended(run_id).await
    }

    async fn not_running(&self, run_id: &str) -> Result<(), StoreError> {
        if self.1 == Fault::Release {
            return Err(StoreError::new("not_running fails (CALLGATE_TEST_STORE)"));
        }
        self.0.not_running(run_id).await
    }

    async fn take_suspended(
        &self,
        run_id: &str,
        approval_id: &str,
        claim: &Claim,
    ) -> Result<Option<SuspendedRow>, StoreError> {
        self.0.take_suspended(run_id, approval_id, claim).await
    }

    async fn put_answer(&self, run_id: &str, sealed: &[u8]) -> Result<(), StoreError> {
        self.0.put_answer(run_id, sealed).await
    }
}

#[cfg(test)]
mod tests {
    use callgate_journal::{JournalConfig, MemoryStore};
    use rmcp::model::ContentBlock;

    use super::*;

    /// F5 of the re-check of #285: a run waiting on several requests
    /// answers errors.md's second `approval_pending` example, to the byte.
    #[test]
    fn exe_006_approval_pending_for_several_requests_is_errors_md_golden() {
        let open = [
            Open {
                approval_id: "apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P".to_owned(),
                sequence: 1,
                expires_at_ms: 1_795_524_000_000,
            },
            Open {
                approval_id: "apr_3C5E7G9J2L4N6Q8S1U3W5Y7A9B".to_owned(),
                sequence: 2,
                expires_at_ms: 1_795_524_000_050,
            },
        ];
        let text = pending_all("run_01JDA8Z0J5V3Q2F6K9M4N7P1R8", &open).text();
        eprintln!("GOLDEN approval_pending\n{text}");
        assert_eq!(text, errors_md_example("approval_pending", 2));
    }

    /// F2 and F3 of the re-check of #285: however many requests a batch
    /// raised, `approval_pending` keeps its details an object and its text
    /// whole, with what to do and the earliest expiry.
    #[test]
    fn exe_006_approval_pending_for_64_requests_stays_whole() {
        let run_id = "run_01JF3Z9K8Q7W6E5R4T3Y2U1I0P";
        for total in [2, 16, 17, 64] {
            let open: Vec<Open> = (0..total)
                .map(|n| Open {
                    // As long as a real id: `ap_` and a ULID.
                    approval_id: format!("ap_01JF3Z9K8Q7W6E5R4T3Y2U{n:04}"),
                    sequence: u64::try_from(n).expect("small") + 1,
                    expires_at_ms: 1_800_000_000_000 + u64::try_from(n).expect("small"),
                })
                .collect();
            let error = pending_all(run_id, &open);
            let text = error.text();
            assert!(
                !text.ends_with(callgate_proto::errors::TRUNCATED),
                "{total}: the text was cut: {text}"
            );
            assert!(text.contains("resume_run"), "{total}: {text}");
            assert!(text.contains("2027-01-15T08:00:00.000Z"), "{total}: {text}");
            assert_eq!(
                text.contains("`callgate approvals list` lists them all"),
                total > MAX_LISTED_REQUESTS,
                "{total}: {text}"
            );
            let details = error.details_value().expect("details");
            assert!(details.is_object(), "{total}: {details}");
            assert!(
                details.to_string().len() <= callgate_proto::errors::MAX_DETAILS_BYTES,
                "{total}"
            );
            let listed = details["approvals"].as_array().expect("approvals");
            assert_eq!(listed.len(), total.min(MAX_LISTED_REQUESTS), "{total}");
            assert_eq!(listed[0]["seq"], 1, "{total}");
            assert_eq!(details["approvals_total"], total, "{total}");
            assert_eq!(details["approval_id"], open[0].approval_id, "{total}");
        }
    }

    fn snapshot() -> Snapshot {
        let request = RunRequest::new("run_01", Language::Python, "print(1)\n")
            .tools(
                "# stubs\n",
                vec![("svc.ping".to_owned(), "svc.ping".to_owned())],
            )
            .seed(7)
            .clock_ms(1_935_817_689_000)
            .max_calls(9)
            .cpu_ms(500);
        Snapshot::of(&request, "local", Some("conv-1"))
    }

    #[tokio::test]
    async fn app_006_a_stored_run_opens_to_the_same_request() {
        let store = Arc::new(MemoryStore::new());
        let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
        let suspensions = Suspensions::new(
            store,
            Arc::new(ResultKey::new([3; 32])),
            journal,
            Duration::ZERO,
        );
        let snapshot = snapshot();
        let stored = AtomicBool::new(false);
        let suspend = Suspend {
            suspensions: &suspensions,
            snapshot: &snapshot,
            stored: &stored,
            waited: &[],
            floor: &[],
        };
        suspend.store("apr_1", 2).await.expect("stored");
        let row = suspensions
            .peek("run_01")
            .await
            .expect("peek")
            .expect("row");
        let stored = suspensions.open(&row).expect("opens");
        assert_eq!(stored.snapshot, snapshot);
        assert_eq!((stored.approval_id.as_str(), stored.sequence), ("apr_1", 2));
        let request = stored.snapshot.request();
        assert_eq!(
            (
                request.seed,
                request.clock_ms,
                request.max_calls,
                request.cpu_ms
            ),
            (7, 1_935_817_689_000, 9, 500)
        );
        assert_eq!(
            request.names.get("svc.ping").map(String::as_str),
            Some("svc.ping")
        );
        // Claimed once: by the live run or by one resume.
        assert!(suspend.claim("apr_1").await);
        assert!(!suspend.claim("apr_1").await);
        // Its answer is kept for every later resume, with the taint it
        // carries (GAT-005, J1 of the delta re-review of #281).
        let answer = Kept {
            answer: CallToolResult::success(vec![ContentBlock::text("done")]),
            taint: vec!["untrusted".to_owned()],
        };
        suspend.answered(&answer).await;
        let row = suspensions
            .peek("run_01")
            .await
            .expect("peek")
            .expect("row");
        let kept = suspensions.answer_of(&row).expect("an answer");
        assert_eq!(kept, answer);
        // A row whose fields were swapped does not open.
        let mut swapped = row.clone();
        swapped.sequence = 3;
        assert!(suspensions.open(&swapped).is_err());
        swapped = row;
        swapped.user = "someone".to_owned();
        assert!(suspensions.open(&swapped).is_err());
    }

    /// F7 of the re-check of #285: a resumed run whose call finds its
    /// request still open is stored again waiting on every request it
    /// waited on, never on that one alone; a run not resumed, on the one.
    #[tokio::test]
    async fn exe_006_a_resumed_run_is_stored_again_with_all_its_requests() {
        let store = Arc::new(MemoryStore::new());
        let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
        let suspensions = Suspensions::new(
            store,
            Arc::new(ResultKey::new([3; 32])),
            journal,
            Duration::ZERO,
        );
        let snapshot = snapshot();
        let stored = AtomicBool::new(true);
        let waited = [
            Waits {
                approval_id: "apr_1".to_owned(),
                sequence: 2,
            },
            Waits {
                approval_id: "apr_2".to_owned(),
                sequence: 3,
            },
        ];
        let resumed = Suspend {
            suspensions: &suspensions,
            snapshot: &snapshot,
            stored: &stored,
            waited: &waited,
            floor: &[],
        };
        resumed.store_again("apr_2", 3).await.expect("stored");
        let row = suspensions
            .peek("run_01")
            .await
            .expect("peek")
            .expect("row");
        assert_eq!(suspensions.open(&row).expect("opens").waits(), waited);
        let fresh = Suspend {
            waited: &[],
            ..resumed
        };
        fresh.store_again("apr_9", 4).await.expect("stored");
        let row = suspensions
            .peek("run_01")
            .await
            .expect("peek")
            .expect("row");
        let waits = suspensions.open(&row).expect("opens").waits();
        assert_eq!(
            waits,
            [Waits {
                approval_id: "apr_9".to_owned(),
                sequence: 4,
            }]
        );
    }

    /// A2 of the review of #280: a run another process is resuming answers
    /// `run_resuming`, retryable, with the time left on the claim's lease
    /// in `details`, and errors.md's golden text.
    #[test]
    fn app_006_a_run_being_resumed_elsewhere_answers_run_resuming() {
        let run_id = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
        let error = resuming(run_id, 30_500);
        assert_eq!(error.code(), ErrorCode::RunResuming);
        assert_eq!(
            error.details_value().expect("details"),
            &json!({"run_id": run_id, "retry_after_ms": 30_500})
        );
        let errors = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/errors.md"),
        )
        .expect("errors.md");
        let section = errors
            .split("\n### ")
            .find(|section| section.starts_with("run_resuming\n"))
            .expect("errors.md has a run_resuming section");
        let golden = section
            .split("```text\n")
            .nth(1)
            .and_then(|example| example.split("\n```").next())
            .expect("an example");
        assert_eq!(error.text(), golden);
    }

    /// The architect's answer to Q2 on #280 (#214's ruling): a run waiting
    /// past the short wait answers `approval_pending`, an error in the
    /// standard shape whose `details` hold the request, the run and the
    /// expiry, and whose text is errors.md's golden.
    #[test]
    fn app_006_a_waiting_run_answers_approval_pending_with_errors_md_golden() {
        let run_id = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
        let approval_id = "apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P";
        let answer = waiting(run_id, approval_id, 1_795_524_000_000);
        assert_eq!(answer.is_error, Some(true));
        let content = answer.structured_content.expect("structured");
        assert_eq!(content["code"], "approval_pending");
        assert_eq!(
            content["details"],
            json!({
                "approval_id": approval_id,
                "run_id": run_id,
                "expires_at": "2026-11-24T12:40:00.000Z",
            })
        );
        let next = content["next"].as_str().expect("next");
        for part in [
            "callgate approvals approve",
            "callgate approvals deny",
            "resume_run",
            run_id,
        ] {
            assert!(next.contains(part), "{part}: {next}");
        }
        // The one text block is the catalog's example, to the byte.
        let text = match answer.content.as_slice() {
            [block] => block.as_text().expect("text").text.clone(),
            other => panic!("one text block, not {other:?}"),
        };
        let errors = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/errors.md"),
        )
        .expect("errors.md");
        let section = errors
            .split("\n### ")
            .find(|section| section.starts_with("approval_pending\n"))
            .expect("errors.md has an approval_pending section");
        let golden = section
            .split("```text\n")
            .nth(1)
            .and_then(|example| example.split("\n```").next())
            .expect("an example");
        assert_eq!(text, golden);
    }
}
