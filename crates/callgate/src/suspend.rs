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
use callgate_journal::{Journal, ResultKey, StoreError, SuspendedRow, SuspendedStore};
use callgate_proto::errors::{ErrorCode, ModelError};
use callgate_proto::{Language, Limits};
use rmcp::model::{CallToolResult, ContentBlock};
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
    /// The conversation it belongs to, as the journal keeps it.
    pub(crate) conversation: Option<String>,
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
            conversation: conversation.map(str::to_owned),
        }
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

/// What a stored run holds: its snapshot, and the call that waits.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Stored {
    pub(crate) snapshot: Snapshot,
    /// The request the run waits for.
    pub(crate) approval_id: String,
    /// The sequence of the call that asked.
    pub(crate) sequence: u64,
}

/// Where suspended runs are kept, and what seals them.
pub(crate) struct Suspensions {
    store: Arc<dyn SuspendedStore>,
    key: Arc<ResultKey>,
    journal: Arc<Journal>,
    short_wait: Duration,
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
        }
    }

    /// How long a waiting run keeps its worker.
    pub(crate) fn short_wait(&self) -> Duration {
        self.short_wait
    }

    /// Run `run_id`'s row, claimed or not, without claiming it.
    pub(crate) async fn peek(&self, run_id: &str) -> Result<Option<SuspendedRow>, StoreError> {
        self.store.suspended(run_id).await
    }

    /// Claims run `run_id`'s row for request `approval_id`, once.
    pub(crate) async fn take(
        &self,
        run_id: &str,
        approval_id: &str,
    ) -> Result<Option<SuspendedRow>, StoreError> {
        self.store.take_suspended(run_id, approval_id).await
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
        if stored.snapshot.run_id != row.run_id
            || stored.snapshot.user != row.user
            || stored.approval_id != row.approval_id
            || stored.sequence != row.sequence
        {
            return Err("the row's fields are not the sealed ones".to_owned());
        }
        Ok(stored)
    }

    /// Keeps `answer`, the final answer of the run `row` holds, in its row:
    /// what every later `resume_run` of the run gets (ruling 8).
    pub(crate) async fn keep_answer(&self, run_id: &str, user: &str, answer: &CallToolResult) {
        let kept = serde_json::to_vec(answer)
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

    /// The final answer `row` keeps, if its run ended and it opens.
    pub(crate) fn answer_of(&self, row: &SuspendedRow) -> Option<CallToolResult> {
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

    /// Stores `snapshot`'s run, waiting for request `approval_id` at call
    /// `sequence`, once its results so far are stored.
    async fn put(
        &self,
        snapshot: &Snapshot,
        approval_id: &str,
        sequence: u64,
    ) -> Result<(), String> {
        // The results the run made so far go through the journal's queue:
        // stored before the run is, so a resume finds them (data.md,
        // "Recorded results").
        self.journal
            .flush()
            .await
            .map_err(|error| error.to_string())?;
        let stored = Stored {
            snapshot: snapshot.clone(),
            approval_id: approval_id.to_owned(),
            sequence,
        };
        let bytes = serde_json::to_vec(&stored).map_err(|error| error.to_string())?;
        let sealed = self
            .key
            .seal_state(&snapshot.run_id, &snapshot.user, &bytes)
            .map_err(|error| error.to_string())?;
        let row = SuspendedRow {
            run_id: snapshot.run_id.clone(),
            user: snapshot.user.clone(),
            approval_id: approval_id.to_owned(),
            sequence,
            taken: false,
            sealed,
            answer: None,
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
}

impl Suspend<'_> {
    /// Stores the run, waiting for `approval_id` at call `sequence`: done
    /// before the request goes out. A run that cannot be stored stops with
    /// `journal_error`.
    pub(crate) async fn store(&self, approval_id: &str, sequence: u64) -> Result<(), ModelError> {
        self.suspensions
            .put(self.snapshot, approval_id, sequence)
            .await
            .map_err(|error| {
                tracing::warn!(run_id = %self.snapshot.run_id, error = %error, "a run waiting for approval could not be stored");
                not_stored(&self.snapshot.run_id)
            })?;
        self.stored.store(true, Ordering::Relaxed);
        Ok(())
    }

    /// Keeps the run's final `answer` for every later `resume_run`, when the
    /// run has a row.
    pub(crate) async fn answered(&self, answer: &CallToolResult) {
        if self.stored.load(Ordering::Relaxed) {
            self.suspensions
                .keep_answer(&self.snapshot.run_id, &self.snapshot.user, answer)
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

/// `unknown_run`: `resume_run` got an id that is no run of this caller
/// suspended for approval. One message for every case, so a refusal says
/// nothing of whether a run exists (forward note 1 of the review of #242).
pub(crate) fn unknown_run() -> ModelError {
    ModelError::new(
        ErrorCode::UnknownRun,
        "There is no run waiting for approval with that id that you can resume.",
        "`resume_run` continues only a run of yours that `execute_code` reported as waiting for a person's approval; a finished run cannot be resumed.",
        "Use the `run_id` from that answer; to run a finished script again, submit it with `execute_code`.",
    )
}

/// The answer to a run that waits for a person (APP-005's criterion 5,
/// moved here): not an error. It names the run, the request to answer and
/// how, and `resume_run`.
pub(crate) fn waiting(run_id: &str, approval_id: &str) -> CallToolResult {
    let text = format!(
        "Run {run_id} is waiting for a person to approve a call (approval {approval_id}). \
         Nothing more was sent. Ask the user to answer it: `callgate approvals approve \
         {approval_id}`, or `callgate approvals deny {approval_id}`. Once it is answered, call \
         `resume_run` with run_id \"{run_id}\" to continue the run; calls it already made are \
         not made again."
    );
    let mut result = CallToolResult::success(vec![ContentBlock::text(text)]);
    result.structured_content = Some(json!({
        "status": "waiting",
        "run_id": run_id,
        "approval_id": approval_id,
    }));
    result
}

/// `CALLGATE_TEST_STORE=fail:put_suspended` (test-hooks builds only; #206
/// ruling 2): `store` whose `put_suspended` always fails, so a test sees a
/// run that cannot be stored.
#[cfg(feature = "test-hooks")]
fn failing(store: Arc<dyn SuspendedStore>) -> Arc<dyn SuspendedStore> {
    let named = std::env::var("CALLGATE_TEST_STORE").ok();
    match named.as_deref() {
        Some("fail:put_suspended") => Arc::new(FailingPut(store)),
        _ => store,
    }
}

#[cfg(not(feature = "test-hooks"))]
fn failing(store: Arc<dyn SuspendedStore>) -> Arc<dyn SuspendedStore> {
    store
}

/// A store whose `put_suspended` fails (test-hooks builds only).
#[cfg(feature = "test-hooks")]
struct FailingPut(Arc<dyn SuspendedStore>);

#[cfg(feature = "test-hooks")]
#[async_trait::async_trait]
impl SuspendedStore for FailingPut {
    async fn put_suspended(&self, _: &SuspendedRow) -> Result<(), StoreError> {
        Err(StoreError::new("put_suspended fails (CALLGATE_TEST_STORE)"))
    }

    async fn suspended(&self, run_id: &str) -> Result<Option<SuspendedRow>, StoreError> {
        self.0.suspended(run_id).await
    }

    async fn take_suspended(
        &self,
        run_id: &str,
        approval_id: &str,
    ) -> Result<Option<SuspendedRow>, StoreError> {
        self.0.take_suspended(run_id, approval_id).await
    }

    async fn put_answer(&self, run_id: &str, sealed: &[u8]) -> Result<(), StoreError> {
        self.0.put_answer(run_id, sealed).await
    }
}

#[cfg(test)]
mod tests {
    use callgate_journal::{JournalConfig, MemoryStore};

    use super::*;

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
        // Its answer is kept for every later resume.
        suspend.answered(&waiting("run_01", "apr_1")).await;
        let row = suspensions
            .peek("run_01")
            .await
            .expect("peek")
            .expect("row");
        let kept = suspensions.answer_of(&row).expect("an answer");
        assert_eq!(kept, waiting("run_01", "apr_1"));
        // A row whose fields were swapped does not open.
        let mut swapped = row.clone();
        swapped.sequence = 3;
        assert!(suspensions.open(&swapped).is_err());
        swapped = row;
        swapped.user = "someone".to_owned();
        assert!(suspensions.open(&swapped).is_err());
    }

    #[test]
    fn app_006_the_waiting_answer_names_the_run_the_request_and_resume_run() {
        let answer = waiting("run_01", "apr_1");
        assert_ne!(answer.is_error, Some(true));
        let content = answer.structured_content.expect("structured");
        assert_eq!(content["status"], "waiting");
        assert_eq!(content["run_id"], "run_01");
        let text = serde_json::to_string(&answer.content).expect("json");
        for part in [
            "run_01",
            "apr_1",
            "callgate approvals approve",
            "resume_run",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
    }
}
