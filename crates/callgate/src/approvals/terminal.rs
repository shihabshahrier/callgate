//! The terminal channel (APP-005, criterion 2; rulings on #217):
//! `callgate approvals list | approve <id> | deny <id> | watch`, run in
//! another shell than the client that owns `serve`'s terminal. It reaches
//! `serve` through the store: it lists the pending requests and stores an
//! answer by compare-and-set, with the approval key ring `serve` signs
//! with, and `serve`'s waiting call reads the answer, journals it and
//! goes on. It journals nothing itself, so no run's chain has two writers.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use callgate_journal::{ApprovalRow, SqliteStore};
pub use callgate_journal::{Unreadable, UnreadableRequest};
use serde_json::{Value, json};

use super::answer::{AnswerForm, Verdict};
use super::body::request_body;
use super::{Answer, AnswerError, Approvals, Found};
use crate::clock::Clock;
use crate::config::Loaded;
use crate::runs::store_failure;

/// Who answers through the terminal, until team mode (ruling 5 on #217).
const APPROVER: &str = "local";

/// The channel, as the journal names it.
const CHANNEL: &str = "terminal";

/// Why a terminal command failed: a code for `--json`, a message and a
/// hint. Messages name ids, never arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// `unknown_approval`, `approval_decided`, `invalid_answer`,
    /// `store_newer`, `store_busy` or `io_error`.
    pub code: &'static str,
    /// What went wrong.
    pub message: String,
    /// What to do instead, if anything.
    pub hint: Option<String>,
}

impl Refusal {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
        }
    }

    /// The store did not do this command's work ([`store_failure`]).
    fn store(error: &callgate_journal::StoreError) -> Self {
        let (code, message) = store_failure(error, error.to_string());
        Self::new(code, message)
    }

    fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }
}

/// One pending request, as `approvals list` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// The approval id.
    pub id: String,
    /// `call` or `plan`.
    pub kind: String,
    /// The run that asks.
    pub run_id: String,
    /// RFC 3339 UTC.
    pub expires_at: String,
    /// Each item's tool, in order.
    pub tools: Vec<String>,
}

impl Listed {
    /// `{"id", "kind", "run_id", "expires_at", "items": [{"item", "tool"}]}`.
    pub fn json(&self) -> Value {
        let items: Vec<Value> = self
            .tools
            .iter()
            .enumerate()
            .map(|(index, tool)| json!({"item": index + 1, "tool": tool}))
            .collect();
        json!({
            "id": self.id,
            "kind": self.kind,
            "run_id": self.run_id,
            "expires_at": self.expires_at,
            "items": items,
        })
    }
}

/// One request a person is asked about: its id, its JSON body (the
/// callback's request body) and its text.
#[derive(Debug, Clone, PartialEq)]
pub struct Shown {
    /// The approval id.
    pub id: String,
    /// The callback's request body.
    pub body: Value,
    /// The request as APP-003 renders it.
    pub text: String,
}

/// The terminal's view of the store.
pub struct Terminal {
    engine: Option<Approvals>,
    conversation_ttl: Duration,
    /// The host's clock (#266): the test clock in test builds.
    clock: Arc<dyn Clock>,
}

impl Terminal {
    /// The terminal of `loaded`: its journal's store, if it exists (no
    /// store, no request), and its approval key ring, read from its
    /// secrets backend.
    pub async fn open(loaded: &Loaded) -> Result<Terminal, Refusal> {
        // A conversation grant lasts at most the config's
        // `[taint] conversation_ttl` (APP-004, ruling 2 on #216).
        let conversation_ttl = loaded.conversation_ttl;
        let clock = crate::clock::from_env();
        let path: Option<PathBuf> = loaded.journal.path.clone();
        if let Some(path) = &path {
            crate::journal_store::migrate(path).map_err(|error| Refusal::new("io_error", error))?;
        }
        let Some(path) = path.filter(|path| path.exists()) else {
            return Ok(Terminal {
                engine: None,
                conversation_ttl,
                clock,
            });
        };
        // #299: refused as every opener refuses it.
        let cwd = std::env::current_dir().unwrap_or_default();
        crate::protected::journal_access(&path, Some(&loaded.path), &cwd)
            .map_err(|problem| Refusal::new("io_error", problem))?;
        let store = SqliteStore::open(&path).await.map_err(|error| {
            let shown = format!("cannot open the journal at {}: {error}", path.display());
            let (code, message) = store_failure(&error, shown);
            Refusal::new(code, message)
        })?;
        let ring = crate::serve::read_approval_key_ring(loaded)
            .await
            .map_err(|error| Refusal::new("io_error", error.to_string()))?;
        Ok(Terminal {
            engine: Some(
                Approvals::answering(Arc::new(ring), Arc::new(store))
                    .clocked(clock.clone())
                    .conversation_ttl(conversation_ttl),
            ),
            conversation_ttl,
            clock,
        })
    }

    /// Now on the host's clock, in milliseconds since 1970.
    fn now_ms(&self) -> u64 {
        crate::clock::now_ms(self.clock.as_ref())
    }

    /// Every pending request, oldest first.
    pub async fn pending(&self) -> Result<Vec<Listed>, Refusal> {
        Ok(self
            .rows()
            .await?
            .into_iter()
            .map(|row| Listed {
                expires_at: crate::runs::rfc3339(row.expires_at_ms).unwrap_or_default(),
                tools: row.items.iter().map(|item| item.tool.clone()).collect(),
                id: row.approval_id,
                kind: row.kind,
                run_id: row.run_id,
            })
            .collect())
    }

    /// The pending requests whose rows cannot be read (#588), which
    /// [`pending`](Self::pending) and [`shown`](Self::shown) leave out.
    pub async fn unreadable(&self) -> Result<Vec<UnreadableRequest>, Refusal> {
        let Some(engine) = &self.engine else {
            return Ok(Vec::new());
        };
        engine
            .unreadable(self.now_ms())
            .await
            .map_err(|error| Refusal::store(&error))
    }

    /// Every pending request whose seals verify, to show a person: a request
    /// changed in the store is never shown (R7.1 on #241).
    pub async fn shown(&self) -> Result<Vec<Shown>, Refusal> {
        let Some(engine) = &self.engine else {
            return Ok(Vec::new());
        };
        let mut shown = Vec::new();
        for row in self.rows().await? {
            if engine.shown(&row.approval_id, self.now_ms()).await.is_ok() {
                shown.push(Shown {
                    id: row.approval_id.clone(),
                    body: request_body(&row),
                    text: row.text.clone(),
                });
            }
        }
        Ok(shown)
    }

    /// Takes `form`, an answer, for its request: through the terminal, by
    /// `local`. A grant is checked against the request and approves it; the
    /// request keeps it, and the run that asked makes it (APP-004).
    pub async fn answer(&self, form: &AnswerForm) -> Result<(), Refusal> {
        let engine = self.engine.as_ref().ok_or_else(|| unknown(&form.id))?;
        let row = match engine.find(&form.id).await {
            Ok(Some(Found::Read(row))) => row,
            Ok(Some(Found::Unreadable(_))) => {
                return Err(match engine.to_answer(&form.id, self.now_ms()).await {
                    Err(AnswerError::Decided(_) | AnswerError::Expired) => {
                        self.decided(&form.id).await
                    }
                    _ => unreadable(&form.id),
                });
            }
            Ok(None) => return Err(self.not_found(&form.id).await),
            Err(error) => return Err(Refusal::store(&error)),
        };
        form.check(&row, self.conversation_ttl)
            .map_err(|refused| Refusal::new(refused.code(), refused.message()))?;
        let (answer, grants) = match &form.verdict {
            Verdict::Approve(grants) => (Answer::Approve, grants.as_slice()),
            Verdict::Deny => (Answer::Deny, &[][..]),
        };
        match engine
            .answer_with_grants(&form.id, answer, grants, APPROVER, CHANNEL, self.now_ms())
            .await
        {
            Ok(()) => Ok(()),
            Err(AnswerError::Unknown) => Err(unknown(&form.id)),
            Err(AnswerError::Decided(_) | AnswerError::Expired) => {
                Err(self.decided(&form.id).await)
            }
            Err(AnswerError::Invalid(invalid)) => Err(Refusal::new(
                "invalid_answer",
                format!(
                    "approval {} was changed in the store ({}), so it takes no answer",
                    form.id,
                    invalid.as_str()
                ),
            )),
            Err(AnswerError::Refused(why)) => Err(Refusal::new("invalid_answer", why)),
            Err(AnswerError::Unreadable) => Err(unreadable(&form.id)),
            Err(AnswerError::Store(error)) => Err(Refusal::store(&error)),
        }
    }

    /// `approve <id>` or `deny <id>`.
    pub async fn decide(&self, id: &str, approve: bool) -> Result<(), Refusal> {
        let answer = json!({"id": id, "answer": if approve { "approve" } else { "deny" }});
        let form = AnswerForm::from_value(&answer)
            .map_err(|refused| Refusal::new(refused.code(), refused.message()))?;
        self.answer(&form).await
    }

    async fn rows(&self) -> Result<Vec<ApprovalRow>, Refusal> {
        let Some(engine) = &self.engine else {
            return Ok(Vec::new());
        };
        engine
            .pending(self.now_ms())
            .await
            .map_err(|error| Refusal::store(&error))
    }

    /// `unknown_approval` for `id`, with the pending approval to answer
    /// instead when `id` is a run's (ruling 4 on #217).
    async fn not_found(&self, id: &str) -> Refusal {
        let pending = self.rows().await.unwrap_or_default();
        let of_run: Vec<&str> = pending
            .iter()
            .filter(|row| row.run_id == id)
            .map(|row| row.approval_id.as_str())
            .collect();
        match of_run.first() {
            Some(approval) => Refusal::new(
                "unknown_approval",
                format!("{id} is a run, not an approval"),
            )
            .hint(format!(
                "the run waits for approval {approval}: `callgate approvals approve {approval}`"
            )),
            None => unknown(id),
        }
    }

    /// `approval_decided`, naming who decided it and through which channel.
    async fn decided(&self, id: &str) -> Refusal {
        let row = match &self.engine {
            Some(engine) => engine.find(id).await.ok().flatten(),
            None => None,
        };
        let how = match row {
            Some(found) => found.decided_how(self.now_ms()),
            None => "it is no longer pending".to_owned(),
        };
        Refusal::new(
            "approval_decided",
            format!("approval {id} is decided already: {how}"),
        )
    }
}

/// `approval_unreadable` (#588): request `id` is pending, and its row cannot
/// be read. The id is the one the answer named, never the row's.
fn unreadable(id: &str) -> Refusal {
    Refusal::new(
        "approval_unreadable",
        format!("approval {id} cannot be read from the store, so it takes no answer"),
    )
    .hint("it ends when it expires, and its call is then refused")
}

fn unknown(id: &str) -> Refusal {
    Refusal::new("unknown_approval", format!("there is no approval {id}"))
        .hint("`callgate approvals list` shows the pending ones")
}

/// `CALLGATE_TEST_STORE=hold:<stage>[,<stage>…]:<dir>` (test-hooks builds
/// only; the ruling on the review of #414): each named stage holds when it
/// is reached, so a test can place a race. A stage creates
/// `<dir>/<stage>-held`, then waits until `<dir>/<stage>-release` exists,
/// at most two minutes. The stages:
///
/// - `new_requests`: `approvals watch`, right after a read of the store has
///   found the requests it has not shown yet, before it decides whether to
///   print them. So a test can end `watch --json`'s stdin while a request
///   that read found is in hand (criterion 3 of #412).
/// - `approval_journaled`: a continuation of a stored run (a resume, a
///   `requestState` retry, the same script or call, or the start-up sweep)
///   that journaled a request's `approval` record, once the record is in
///   the store and before the run goes on or ends; a one-call run's claimer
///   too (C of the architect's review of #396 at `d3c445c1`). So a test can
///   stop a claimer after its record was stored (H of the review of #419).
/// - `call_landed`: a direct call, as it reaches `Calls::run`, before it
///   begins its run task and joins a stored run. So a test can begin the
///   stop while the call is there (item 2 of the architect's read of #396
///   at `e838de3c`).
/// - `call_claimed`: a stored one-call run's claimer (a `resume_run`, a
///   `requestState` retry or the identical call), after its claim and its
///   chain's check, before the tool is looked up. So a test can make the
///   claimer slow past its time to send (B of the review of #396).
/// - `call_looked_up`: a stored one-call run's claimer, after its tool's
///   lookup, before its call is decided. With `call_claimed`, a test can
///   hold two claimers of one run in one `serve` in turn (B1 of the
///   architect's review of #396 at `34b9457c`).
/// - `call_asking`: a resume's call, decided (`ask`), right before it
///   checks its time to send again and takes the request's answer. So a
///   test can let that time run out between the two (N2 of the review at
///   `34b9457c`).
/// - `call_allowed`: a stored one-call run's call, once it is decided and
///   allowed and the journal is found writable, right before its time to
///   send is read for the dispatcher. So a test can let that time run out
///   between the decision and the send (N1 of the architect's review of
///   #396 at `7f02e192`).
/// - `call_answered`: a stored one-call run's call, once its send returned,
///   right before it checks that its claim still holds the row and
///   journals the result. So a test can let another claimer take the run
///   while the call is out (W of the architect's review of #396 at
///   `d3c445c1`).
/// - `call_refused_stopping`: a stored one-call run's claimer, or the live
///   run that claimed its own row, whose call was refused because callgate
///   is stopping, once its records are stored (the result with cause
///   `stopping` included), before it gives its approval's spend and its
///   row back. So a test can kill `serve` between the two (answer (i) on
///   item 2 of #396).
/// - `script_refused_stopping`: a script's call refused because callgate is
///   stopping, its result journaled, before the outcome the script saw is
///   recorded. So a test can kill `serve` between the two, the state a
///   script's replay then reads as not sent (item 3 of the architect's read
///   of #396 at `0507dcb3`).
/// - `outcome_journaled`: a claimer that ends a stored run whose request
///   has no approval row (#462) `unknown_outcome`, once the `unknown`
///   result it journaled for the call the run let out is in the store,
///   before the run's end. So a test can kill `serve` between the two
///   (item 2 of the architect's delta read of #466 at `b757a8dd`).
/// - `expiry_journaling`: whoever records the end of a request whose row
///   cannot be read (#588), once the row's state column says it ended and
///   the run's chain was found to hold no record of it, before the record
///   is queued. So a test can let its lease pass there and have the next
///   claimer write the record.
/// - `run_ending`: any claimer of a stored run (a script's replay, a plan's
///   continuation, a one-call send, an end of a refused run), and a live
///   run that has a row, right before it checks that its claim still holds
///   the row and journals `run_finished`. So a test can release a claimer
///   after its lease (B of the review of #396).
/// - `claim_held`: the same claimers, once that check said the claim holds
///   the row, before the run's end is journaled and kept. So a test can let
///   another claimer take the run between the check and the end (C of the
///   architect's review of #396 at `d3c445c1`).
/// - `run_stopping`: a run whose wait gave up past the short wait, a
///   script's or a one-call run's, right before it asks the store how it
///   stopped (`Suspensions::at_stop`: still waiting, claimed by another, or
///   ended). So a test can claim or end the run between the two (N10 of
///   the tester's list on #396).
/// - `answer_journaling`: a stored one-call run's claimer, at the start of
///   journaling the request's answer once, before the request is read. So
///   a test can change the request or the chain before that read (N11 of
///   the tester's list on #396).
/// - `refusal_journaled`: a resumed call refused by its request's denial
///   or expiry (`refused_before`), right after it asked for the refusal's
///   `approval` record once (`journal_answer_once`), whether or not that
///   journaled it, with the journal flushed, before the call's outcome is
///   recorded. So a test can stop that claimer there and have the next
///   claim decide the call again (tester 2's M2 on #503).
/// - `script_call`: a script's calls, a live run's or a resumed one's, as
///   they reach the host, before anything is decided, while the run holds
///   its worker. So a test can keep the pool's one worker busy (L of the
///   architect's review of #396 at `721a8899`).
/// - `worker_waiting`: a claimer that runs a worker (a script's replay, a
///   plan's continuation), right before it waits for one. So a test can
///   place its claim's time, and its wait, in its pre-run window (L).
/// - `grant_claim_checking`: a maker of a grant past its reads, before the
///   store's check that the run is still its claim's. So a test can let
///   another `serve` take the run first (item 2 of the architect's read of
///   #508).
/// - `grant_sealing`: a maker of a grant (`make_grants`, for a call or a
///   plan), past its claim's checks and its reads (the item's sealed
///   field, the grant's row), right before the store's transaction that
///   seals the grant's expiry. So a test can let another maker seal first
///   (criterion 1 of the ruling on #449).
/// - `grant_sealed`: the same maker once the expiry is sealed, before the
///   grant's record and its row. So a test can kill it there and leave a
///   seal with no row (criterion 2 of the ruling on #449).
/// - `ask_requesting`: a live call the gate decided `ask`, right before its
///   request is made (GAT-009; 8208998803). So a test can put a new policy
///   in force between the decision and its request, which shows the
///   decision's rules and its policy's hash all the same.
/// - `journal_reading`: `runs` and `replay`, once the journal is open and
///   before anything is read of it. So a test can lock the store's file
///   between the two (#638).
/// - `grant_revoking`: `grants revoke`, once the grant is revoked in the
///   store and before its record is journaled. So a test can lock the store
///   between its two writes (#638).
/// - `path_checking`: a call whose check for protected paths stopped at its
///   first count (#815), in its slot, right before the check is made again. So a test can change what its decision reads
///   meanwhile (#823).
///
/// It is the same protocol as the stages of #291's runs. Without the
/// `test-hooks` feature it does nothing, and the variable's name is not in
/// the build: `cargo xtask package` fails a release binary that holds any
/// `CALLGATE_TEST_` string.
#[cfg(feature = "test-hooks")]
pub async fn hold_if_asked(stage: &str) {
    let Some(dir) = asked_to_hold(stage) else {
        return;
    };
    let release = dir.join(format!("{stage}-release"));
    if std::fs::write(dir.join(format!("{stage}-held")), b"").is_err() {
        return;
    }
    for _ in 0..6_000 {
        if release.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The directory [`hold_if_asked`] holds `stage` in, when the variable
/// names that stage: for a stage that waits for the store before it holds,
/// and must not when nobody asked.
#[cfg(feature = "test-hooks")]
pub(crate) fn asked_to_hold(stage: &str) -> Option<std::path::PathBuf> {
    let named = std::env::var("CALLGATE_TEST_STORE").ok()?;
    let (stages, dir) = callgate_journal::hold::named_hold(&named)?;
    stages
        .split(',')
        .any(|named| named == stage)
        .then(|| std::path::PathBuf::from(dir))
}

/// [`hold_if_asked`] in a build without test hooks: nothing.
#[cfg(not(feature = "test-hooks"))]
pub async fn hold_if_asked(_stage: &str) {}

/// The test hook `held.json` (test-hooks builds only; C of the architect's
/// review of #396 at `d3c445c1`): with `CALLGATE_TEST_STORE=hold:…:<dir>`,
/// `serve` writes `<dir>/held.json` right before it returns each
/// `tools/call`: for each run it keeps anything for, the parts it keeps
/// ([`Calls::held`](crate::calls::Calls::held)), as a JSON object. So a test
/// can see that a claimer that stopped running a run left nothing behind.
/// Written whole, then renamed into place.
#[cfg(feature = "test-hooks")]
pub(crate) async fn write_held_if_asked(calls: &crate::calls::Calls) {
    static WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let Ok(named) = std::env::var("CALLGATE_TEST_STORE") else {
        return;
    };
    let Some((_, dir)) = callgate_journal::hold::named_hold(&named) else {
        return;
    };
    let dir = std::path::Path::new(dir);
    let Ok(text) = serde_json::to_vec(&calls.held().await) else {
        return;
    };
    let write = WRITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let partial = dir.join(format!("held.json.{}.{write}", std::process::id()));
    if std::fs::write(&partial, text).is_ok() {
        let _ = std::fs::rename(&partial, dir.join("held.json"));
    }
}

/// [`write_held_if_asked`] in a build without test hooks: nothing.
#[cfg(not(feature = "test-hooks"))]
pub(crate) async fn write_held_if_asked(_calls: &crate::calls::Calls) {}
