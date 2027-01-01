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
//! - **Found again (#341).** A stored run keeps its own conversation and
//!   its script's MAC under a key derived from the result key
//!   ([`Suspensions::script_mac`]),
//!   in its sealed state and as its row's script key. The same script sent
//!   again in the same conversation while the run waits joins it, and
//!   `resume_run` with no run id lists the conversation's runs.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use hmac::Mac as _;
use std::time::Duration;

use callgate_exec::RunRequest;
use callgate_journal::{
    AlsoWaits, ApprovalRow, Claim, Claimer, ConversationRun, Held, Journal, LEASE_GRACE_MS, LetGo,
    Proven, ResultKey, RunStateKind, StoreError, SuspendedJoin, SuspendedRow, SuspendedScript,
    SuspendedStore,
};

use crate::calls::ClaimToken;
use crate::clock::Clock;
use crate::given_once::Rebuilt;
use crate::recorded::{EndRead, read_end};
use callgate_proto::errors::{ErrorCode, ModelError};
use callgate_proto::{Language, Limits};
use rmcp::model::CallToolResult;
use serde::{Deserialize, Serialize};
use serde_json::json;

/// What a replay needs to start the same run again: the script, the stubs
/// and names it started with (#222 OQ1: a catalog change during the wait
/// changes nothing), its seed and clock, its limits, and the plan a person
/// approved before it ran (APP-001).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snapshot {
    pub(crate) run_id: String,
    pub(crate) user: String,
    pub(crate) code: String,
    pub(crate) stubs: String,
    pub(crate) names: Vec<(String, String)>,
    /// The renaming its stubs were written with (#399): for each function,
    /// its parameters' names in the stub and the property each is. `None`
    /// for a run stored before snapshots kept it: its resume maps with the
    /// names a run starting now gets ([`request_with`](Self::request_with)).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) parameters: Option<BTreeMap<String, Vec<(String, String)>>>,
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
    /// The request of the plan a person approved before the script ran
    /// (APP-001): its sites not yet spent still approve their calls after
    /// the resume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) plan: Option<String>,
    /// The run's floor when it was stored (GAT-005): every label its
    /// conversations had while it ran. A resume starts from it, so a wait
    /// longer than `conversation_ttl` does not clear what the run's model
    /// had seen (J2 of the delta re-review of #281).
    #[serde(default)]
    pub(crate) floor: Vec<String>,
    /// Whether `conversation` is the run's own: a client's, or one minted
    /// and returned to it, never one minted for a context that named none,
    /// which nobody gets back. A resumed run offers a `conversation` grant
    /// only then (R8 (d) of the re-check of #289 at `ca1ab657`); a run
    /// stored before this was kept offers none.
    #[serde(default)]
    pub(crate) own_conversation: bool,
    /// The script's MAC under the script key, derived from the result key
    /// (#341), which a
    /// resubmission of the same script in the same conversation is matched
    /// by: sealed, so a row's script key that differs from it is not
    /// joined. `None` for a run stored before it was kept, or with no key.
    #[serde(default)]
    pub(crate) script_mac: Option<String>,
    /// Whether callgate minted the run's conversation (a transport
    /// session's, or a request's that named none): such a conversation
    /// does not survive a restart (#341, criterion 9). Not sealed: it only
    /// decides `serve`'s log line.
    #[serde(skip)]
    pub(crate) minted: bool,
    /// The call of a one-call run, a direct or passthrough call that waits
    /// for a person (#390): what its resume decides again and sends, with
    /// no script and no worker. `None` for a script's run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) call: Option<StoredCall>,
}

/// The call of a one-call run (#390): a direct (`call_tool`) or passthrough
/// call that waited for a person past the short wait, sealed with its run as
/// a script's state is (data.md, "Hashes must not undo redaction"), so its
/// arguments are never in the clear in the store.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoredCall {
    /// The run's mode: `direct` or `passthrough`.
    pub(crate) mode: String,
    /// How the model named the tool, for messages.
    pub(crate) name: String,
    /// The tool's server.
    pub(crate) server: String,
    /// The tool, as its server names it.
    pub(crate) tool: String,
    /// The arguments the call was decided with.
    pub(crate) arguments: serde_json::Value,
}

impl StoredCall {
    /// The tool's full name, `server.tool`, as the gate and the journal
    /// name it.
    pub(crate) fn full_name(&self) -> String {
        format!("{}.{}", self.server, self.tool)
    }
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
            parameters: Some(request.parameters.clone()),
            seed: request.seed,
            clock_ms: request.clock_ms,
            limits: request.limits,
            max_calls: request.max_calls,
            cpu_ms: request.cpu_ms,
            run_results_mb: crate::sizes::DEFAULT_RUN_RESULTS_MB,
            denials_per_run: None,
            conversation: conversation.map(str::to_owned),
            plan: None,
            floor: Vec::new(),
            own_conversation: false,
            script_mac: None,
            minted: false,
            call: None,
        }
    }

    /// The snapshot of one-call run `run_id` of `user`, in `conversation`,
    /// whose call is `call` (#390), with `wall_ms` as its server's timeout:
    /// what a claim's lease is measured by. It has no script, so nothing of
    /// a worker's is kept.
    pub(crate) fn of_call(
        run_id: &str,
        user: &str,
        conversation: Option<&str>,
        call: StoredCall,
        wall_ms: u64,
    ) -> Self {
        Self {
            run_id: run_id.to_owned(),
            user: user.to_owned(),
            code: String::new(),
            stubs: String::new(),
            names: Vec::new(),
            // No stubs, so no parameters renamed (#399).
            parameters: None,
            seed: 0,
            clock_ms: 0,
            limits: Limits {
                memory_bytes: 0,
                recursion_depth: 0,
                duration_ms: wall_ms,
                suspensions: 0,
            },
            max_calls: 1,
            cpu_ms: 0,
            run_results_mb: crate::sizes::DEFAULT_RUN_RESULTS_MB,
            // One call, which a run's denial limit does not cover: a direct
            // call counts in its conversation (APP-008).
            denials_per_run: None,
            conversation: conversation.map(str::to_owned),
            plan: None,
            floor: Vec::new(),
            // Set by its builder (`own_conversation`), as a script's is.
            own_conversation: false,
            script_mac: None,
            minted: false,
            call: Some(call),
        }
    }

    /// This snapshot, whose conversation is the run's own when `own`.
    pub(crate) fn own_conversation(mut self, own: bool) -> Self {
        self.own_conversation = own;
        self
    }

    /// This snapshot, for a script whose MAC is `mac`, in a conversation
    /// callgate minted when `minted` (#341).
    pub(crate) fn script(mut self, mac: Option<String>, minted: bool) -> Self {
        self.script_mac = mac;
        self.minted = minted;
        self
    }

    /// The snapshot of a run under the plan of request `plan`, when a person
    /// approved one (APP-001).
    pub(crate) fn planned(mut self, plan: Option<&str>) -> Self {
        self.plan = plan.map(str::to_owned);
        self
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
            .parameters(self.parameters.clone().unwrap_or_default())
            .limits(self.limits)
            .seed(self.seed)
            .clock_ms(self.clock_ms)
            .max_calls(self.max_calls)
            .cpu_ms(self.cpu_ms)
    }

    /// [`request`](Self::request), mapping keywords with the renaming the
    /// run's stubs were written with, or, for a run stored before snapshots
    /// kept it, with `current`, the renaming a run starting now gets (#399,
    /// criterion 9). Such a run recorded its calls under the stub's names,
    /// so its replay diverges at the first call to a renamed parameter, and
    /// nothing is sent with other arguments.
    pub(crate) fn request_with(
        &self,
        current: &BTreeMap<String, Vec<(String, String)>>,
    ) -> RunRequest {
        let parameters = self.parameters.clone().unwrap_or_else(|| current.clone());
        self.request().parameters(parameters)
    }
}

/// `run_results_mb` for a snapshot stored before it kept one.
fn default_run_results_mb() -> u64 {
    crate::sizes::DEFAULT_RUN_RESULTS_MB
}

/// The sequence a plan's wait is stored at (#397): before the script's
/// first call, which is 1.
pub(crate) const PLAN_SEQUENCE: u64 = 0;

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
    /// Whether the run waits for its script's plan (APP-001, #397), before
    /// any worker ran it: `approval_id` is the plan's request, and
    /// `sequence` is 0, before the first call. Once the plan is approved
    /// the run starts under it; denied or expired, it ends with that
    /// refusal. Sealed with the rest, so a row cannot be turned into a
    /// plan's wait or out of one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) plan: bool,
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
    /// For a refusal a sweep kept, when no caller was answered: until when
    /// the first caller answered with it takes it, a resubmission of its
    /// script, a `resume_run`, a join or a `requestState` retry (point 3 of
    /// the re-check of #368; ruling 2 on #291's merge of #417), under the
    /// seal. `None` for a run's own answer, which stays. Set by
    /// [`again`](Self::again) alone.
    #[serde(default)]
    refused_until_ms: Option<u64>,
}

/// Whom an ended run's answer is kept for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeptFor {
    /// A caller got it, and every later one gets it from the row.
    Every,
    /// A sweep, which answers nobody: the first asker takes it, until this
    /// time.
    TheFirst { until_ms: u64 },
}

impl Kept {
    /// An answer every asker gets from the row, however late: any answer
    /// the journal could not give again.
    pub(crate) fn own(answer: CallToolResult, taint: Vec<String>) -> Self {
        Self {
            answer,
            taint,
            refused_until_ms: None,
        }
    }

    /// An answer the journal can give again ([`Rebuilt`]), so it may be
    /// given once.
    pub(crate) fn again(answer: &Rebuilt, taint: Vec<String>, kept_for: KeptFor) -> Self {
        Self {
            answer: answer.answer(),
            taint,
            refused_until_ms: match kept_for {
                KeptFor::Every => None,
                KeptFor::TheFirst { until_ms } => Some(until_ms),
            },
        }
    }

    /// Until when the first asker takes it, for an answer given once.
    pub(crate) fn given_once_until(&self) -> Option<u64> {
        self.refused_until_ms
    }
}

/// What a run stopped for a person finds of itself, a script's run or a
/// one-call run (#390; point 2 of the re-check of #368).
#[derive(Debug)]
pub(crate) enum AtStop {
    /// A resume elsewhere claimed its row: the run goes on there.
    Claimed(Box<SuspendedRow>),
    /// A join ended it meanwhile: its row is gone and its `run_finished`
    /// journaled. Nothing more is journaled.
    Ended,
    /// It waits, stored; its `suspended` state is journaled.
    Waiting,
    /// Its row is gone, and its journal cannot be read, so whether it ended
    /// is not known (item 4 of the architect's read of #466 at
    /// `1564b28a`). Nothing is journaled.
    Unread,
    /// Its row is gone, and its journal does not verify and shows no end
    /// (the architect's answer on that item): there is no run to resume,
    /// and nothing is journaled onto that chain.
    Broken,
}

/// A run whose claimer lets go of its claim `held`
/// ([`Suspensions::leaving`]): dropped before the store answered, the run
/// is still under `held` ([`LetGo::Kept`]).
struct Leaving<'a> {
    journal: &'a Journal,
    run_id: &'a str,
    held: &'a Held,
    how: LetGo,
}

impl Leaving<'_> {
    /// The store answered: it did what was asked, which let go of the row as
    /// `how` says, or another claim has the row.
    fn answered(mut self, done: bool, how: LetGo) {
        self.how = if done { how } else { LetGo::Lost };
    }
}

impl Drop for Leaving<'_> {
    fn drop(&mut self) {
        self.journal.settle_claim(self.run_id, self.held, self.how);
    }
}

/// A live run that claims the row it stored ([`Suspensions::claiming`]):
/// dropped before the claim, the row is still as it stored it.
struct Claiming<'a> {
    journal: &'a Journal,
    runner: &'a Claimer,
    lost: bool,
}

impl Drop for Claiming<'_> {
    fn drop(&mut self) {
        self.journal.settle_row(self.runner, self.lost);
    }
}

/// A row as its storer stored it: what names it among the rows its run was
/// stored in ([`SuspendedStore::not_running`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoredAs {
    /// The request the row waits on.
    pub(crate) approval_id: String,
    /// Its sealed state's [`SuspendedRow::mark`].
    pub(crate) mark: Vec<u8>,
    /// The `live_until_ms` it was stored with: what the live run's own
    /// claim of it carries (#589).
    pub(crate) live_until_ms: u64,
    /// When it was stored: its live wait is counted from here (#630).
    pub(crate) stored_at: std::time::Instant,
}

/// A stored run a claimer took ([`Suspensions::take_seen`]).
pub(crate) struct Taken {
    /// Its row as claimed.
    pub(crate) row: SuspendedRow,
    /// Whether it was taken when the claim took it, as the claim itself
    /// read it.
    pub(crate) again: bool,
    /// Kept until the claimer can journal nothing more for the run.
    pub(crate) claimer: Claimer,
}

/// What became of an end a claimer journaled ([`Suspensions::end_written`]).
#[derive(Debug)]
pub(crate) enum EndWritten {
    /// The store took it.
    Stored(EndStored),
    /// Another claim has the run's row, so the store took none of it.
    Lost,
    /// The store refused it, or did not answer in time: it may hold the end
    /// all the same, so the next claimer reads the chain (#468).
    NotStored,
}

/// The store took an end: made by [`Suspensions::end_written`] alone, so an
/// answer is kept for an end only once that end is stored (#468).
#[derive(Debug)]
pub(crate) struct EndStored(());

#[cfg(test)]
impl EndStored {
    /// For a test of what is kept, with no end journaled.
    pub(crate) fn assumed() -> Self {
        Self(())
    }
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
    /// The lock files beside the journal, when its file system is local
    /// (#589): what proves another process gone.
    held: Option<crate::held::Held>,
    /// Whether this process holds a lock file named [`claimer`]: only then
    /// does a row it stores name it as `holder`.
    ///
    /// [`claimer`]: Self::claimer
    own: bool,
    /// The runs this process runs now, each counted once per run of it:
    /// no sweep here ends one (N2 of the re-check of #291).
    running: std::sync::Mutex<std::collections::HashMap<String, usize>>,
    /// Set once `serve` stops (#383): every live wait ends then.
    stopping: tokio::sync::watch::Sender<bool>,
    /// The runs this process is ending now on their request's refusal
    /// ([`Suspensions::ending_here`]), each with how many such ends are
    /// under way and what closes when the last is done: a resume of one
    /// waits for that end (the stress run of #291 at `8f871d14`).
    ending: std::sync::Mutex<Ends>,
    /// The rows that did not open, already warned of (N3 of the re-check
    /// of #291), at most [`UNOPENED_KEPT`].
    unopened: std::sync::Mutex<std::collections::HashSet<String>>,
    /// The rows found not to open, and not remembered, since a sweep pass
    /// last logged them ([`Unopened::Unremembered`]).
    unremembered: std::sync::atomic::AtomicU64,
    /// The key a stored run's script MAC is made with ([`script_key`],
    /// #341). Without it, no run is found by its script.
    script_key: Option<[u8; 32]>,
    /// Whether `serve` has said once that a run was stored for a
    /// conversation it minted (#341, criterion 9).
    minted_said: AtomicBool,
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

/// The runs being ended in this process, by run id: how many ends of each
/// are under way, and the sender whose drop wakes the resumes that wait.
type Ends = std::collections::HashMap<String, (usize, tokio::sync::watch::Sender<()>)>;

/// An end of run `.1` on its request's refusal is under way in this
/// process while this lives ([`Suspensions::ending_here`]).
pub(crate) struct EndingHere<'a>(&'a Suspensions, String);

impl Drop for EndingHere<'_> {
    fn drop(&mut self) {
        let mut ending = self.0.ending();
        if let Some((count, _)) = ending.get_mut(&self.1) {
            *count -= 1;
            if *count == 0 {
                // Its sender goes with it, which wakes every resume that
                // waits for the end.
                ending.remove(&self.1);
            }
        }
    }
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
    }
}

/// A stored run's live wait for a person ([`Suspensions::live_wait`]): it
/// lasts until its short wait passes, or until `serve` stops (#383).
pub(crate) struct LiveWait {
    /// When the short wait passes.
    pub(crate) until: std::time::Instant,
    stopping: tokio::sync::watch::Receiver<bool>,
}

impl LiveWait {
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

impl std::fmt::Debug for Suspensions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Suspensions")
            .field("short_wait", &self.short_wait)
            .finish_non_exhaustive()
    }
}

/// A name for this process: `srv_` and 26 random Crockford digits. `None`
/// with no randomness, or with the test hook `CALLGATE_TEST_HELD=no-random`.
fn draw_name() -> Option<String> {
    if crate::held::test_held("no-random") {
        return None;
    }
    crate::outputs::random_id("srv_")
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
            claimer: draw_name().unwrap_or_else(|| "srv_".to_owned()),
            held: None,
            own: false,
            running: std::sync::Mutex::default(),
            stopping: tokio::sync::watch::Sender::new(false),
            ending: std::sync::Mutex::default(),
            unopened: std::sync::Mutex::default(),
            unremembered: std::sync::atomic::AtomicU64::new(0),
            script_key: None,
            minted_said: AtomicBool::new(false),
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

    fn ending(&self) -> std::sync::MutexGuard<'_, Ends> {
        self.ending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A live wait of a stored run for a person, until `until`, the end of
    /// its short wait. The wait ends sooner if `serve` stops (#383).
    pub(crate) fn live_wait(&self, until: std::time::Instant) -> LiveWait {
        LiveWait {
            until,
            stopping: self.stopping.subscribe(),
        }
    }

    /// `serve` stops (#383): every live wait ends now, as at the end of its
    /// short wait, and one that starts later ends at once. Each run that
    /// waited is stored already, so it stops running here and is released
    /// once its records are stored, and the next `serve` resumes it at
    /// once. `stop` waits for those runs with every other run task of the
    /// process ([`RunTasks`](crate::script::RunTasks), criterion 7).
    pub(crate) fn end_live_waits(&self) {
        self.stopping.send_replace(true);
    }

    /// Marks run `run_id` as being ended here, on its request's refusal,
    /// until the returned value is dropped. It is marked before its claim,
    /// so a resume that finds the claim also finds the mark.
    pub(crate) fn ending_here(&self, run_id: &str) -> EndingHere<'_> {
        self.ending()
            .entry(run_id.to_owned())
            .or_insert_with(|| (0, tokio::sync::watch::channel(()).0))
            .0 += 1;
        EndingHere(self, run_id.to_owned())
    }

    /// Waits until no end of run `run_id` is under way here
    /// ([`ending_here`](Self::ending_here)), or until `until_ms` on
    /// `serve`'s clock if that comes first. Returns whether an end was
    /// under way.
    pub(crate) async fn ended_here(&self, run_id: &str, until_ms: u64) -> bool {
        let done = self
            .ending()
            .get(run_id)
            .map(|(_, sender)| sender.subscribe());
        let Some(mut done) = done else {
            return false;
        };
        let left = Duration::from_millis(until_ms.saturating_sub(self.now_ms()));
        // Nothing is ever sent: `changed` returns once the sender is
        // dropped, when the last end is done.
        let _ = tokio::time::timeout(left, done.changed()).await;
        true
    }

    /// Whether some process may still run stored run `row` at `now_ms`, so
    /// no sweep may end it (N2 of the re-check of #291): this one runs it,
    /// or the row says its run may run until later (another process's, or
    /// one that died running it, until its wall-time deadline), and its
    /// holder is not proved gone (#589).
    pub(crate) fn may_run(&self, row: &SuspendedRow, now_ms: u64) -> bool {
        (now_ms < row.live_until_ms && !self.gone(row.holder.as_deref()))
            || self.running().contains_key(&row.run_id)
    }

    /// Whether this process runs run `run_id` now ([`running_here`]): for
    /// a row that does not decode, whose `live_until_ms` the store compares
    /// itself (item 6 of the review of #466).
    ///
    /// [`running_here`]: Self::running_here
    pub(crate) fn runs_here(&self, run_id: &str) -> bool {
        self.running().contains_key(run_id)
    }

    /// Run `run_id` no longer runs: it suspended or ended, so it is
    /// released. A sweep on any process may end its row at once, and a
    /// resume anywhere may claim it (#383). A failure leaves the row to its
    /// wall-time deadline, and is logged. `stored` is the row as this runner
    /// stored it ([`RowHold::stored_here`]): one a newer claimer stored
    /// again is left as it is (#435, criterion 12).
    pub(crate) async fn not_running(&self, run_id: &str, stored: &StoredAs) {
        if let Err(error) = self
            .store
            .not_running(run_id, &stored.approval_id, &stored.mark)
            .await
        {
            tracing::warn!(
                run_id,
                error = %error,
                "a stored run could not be released: it is free at its deadline",
            );
        }
    }

    /// The runs, their scripts' MACs made with `key` ([`script_key`], #341).
    pub(crate) fn scripts_keyed(mut self, key: Option<[u8; 32]>) -> Self {
        self.script_key = key;
        self
    }

    /// The MAC of Python script `code` under the script key, lowercase hex
    /// (#341, criterion 2): over a domain tag, the language and the
    /// script's bytes as decoded from the request, so two escapes of one
    /// script on the wire are one script. Never the script, and keyed, so a
    /// guess at a script cannot be checked against it without the key.
    pub(crate) fn script_mac(&self, code: &str) -> Option<String> {
        let key = self.script_key?;
        let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(&key)
            .expect("HMAC takes any key length");
        mac.update(SCRIPT_TAG);
        mac.update(b"\0python\0");
        mac.update(code.as_bytes());
        let bytes = mac.finalize().into_bytes();
        Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
    }

    /// The MAC of a one-call run's call to `tool` (`server.tool`) with
    /// `arguments` under the script key, lowercase hex (#390, criterion 6):
    /// over a domain tag of its own, the tool and the arguments' canonical
    /// JSON (data.md, "Canonical arguments"), so the same call sent with
    /// its keys in another order, other spacing or other escapes is the
    /// same call, and a call never matches a script. Never the arguments,
    /// and keyed, so a guess at a redacted value cannot be checked against
    /// it without the key.
    pub(crate) fn call_mac(&self, tool: &str, arguments: &serde_json::Value) -> Option<String> {
        let key = self.script_key?;
        let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(&key)
            .expect("HMAC takes any key length");
        mac.update(CALL_TAG);
        mac.update(b"\0");
        mac.update(tool.as_bytes());
        mac.update(b"\0");
        mac.update(callgate_gate::canonical_json(arguments).as_bytes());
        let bytes = mac.finalize().into_bytes();
        Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
    }

    /// The waiting runs of `user` in `conversation` whose script MAC is
    /// `script_mac`, by run id (#341).
    pub(crate) async fn waiting_scripts(
        &self,
        user: &str,
        conversation: &str,
        script_mac: &str,
    ) -> Result<Vec<String>, StoreError> {
        self.store
            .waiting_scripts(user, conversation, script_mac)
            .await
    }

    /// The runs of `user` with that script key that keep a refusal for a
    /// resubmission, newest first (point 3 and M1 of the re-checks of
    /// #368).
    pub(crate) async fn refused_scripts(
        &self,
        user: &str,
        conversation: &str,
        script_mac: &str,
    ) -> Result<Vec<String>, StoreError> {
        self.store
            .refused_scripts(user, conversation, script_mac)
            .await
    }

    /// Removes run `run_id`'s row and script key if it still keeps
    /// `answer`: `true` for the one caller that did.
    pub(crate) async fn take_kept(&self, run_id: &str, answer: &[u8]) -> Result<bool, StoreError> {
        self.store.take_kept(run_id, answer).await
    }

    /// Removes the refusals kept for a resubmission that never came, past
    /// their end (point 3 of the re-check of #368), at most `limit` of them
    /// by their end in clear, earliest first: however many other kept
    /// answers the store holds, none hides a refusal that is due (S1 of the
    /// tester's read of #368). The sealed end decides. A run whose sealed
    /// refusal is past its end goes; a clear end that disagrees with the
    /// sealed one is set back to it; one whose run keeps no refusal (gone,
    /// answered, not opening, or a row that does not decode) is dropped. A
    /// row that cannot be read for another reason (a busy store) is left
    /// for the next sweep. So each sweep removes or
    /// corrects every row it reads, and the next reads others.
    pub(crate) async fn sweep_kept_refusals(&self, limit: u32) {
        let now = self.now_ms();
        let due = match self.store.refusals_due(now, limit).await {
            Ok(due) => due,
            Err(error) => {
                tracing::warn!(error = %error, "the kept refusals cannot be read");
                return;
            }
        };
        for run_id in due {
            let mut sealed = None;
            let sealed_end = match self.peek(&run_id).await {
                Ok(Some(row)) => {
                    let end = self
                        .answer_of(&row)
                        .and_then(|kept| kept.given_once_until());
                    sealed = row.answer;
                    end
                }
                Ok(None) => None,
                // A row that does not decode shows no sealed refusal, so its
                // end is dropped as for a run that keeps none: else rows
                // like it would stay due and hide later refusals (N1 of the
                // tester's read of #368 at `00e4d9d1`).
                Err(error) if error.is_undecodable() => None,
                Err(error) => {
                    tracing::warn!(run_id, error = %error, "a kept refusal's run cannot be read");
                    continue;
                }
            };
            match sealed_end {
                Some(until) if until <= now => {
                    self.remove_kept(&run_id, sealed.as_deref().unwrap_or_default())
                        .await;
                }
                end => {
                    if let Err(error) = self.store.set_refusal_end(&run_id, end).await {
                        tracing::warn!(run_id, error = %error, "a kept refusal's end could not be set");
                    }
                }
            }
        }
    }

    /// The stored runs of `user` in `conversation`, at most `limit`:
    /// waiting ones first, oldest first, then finished ones, newest first
    /// (#341, criterion 6).
    pub(crate) async fn conversation_runs(
        &self,
        user: &str,
        conversation: &str,
        limit: u32,
    ) -> Result<Vec<ConversationRun>, StoreError> {
        self.store
            .conversation_runs(user, conversation, limit)
            .await
    }

    /// Records that a resubmission from `conversation` joined run `run_id`
    /// now (#341, criterion 7). One that cannot be recorded is logged: the
    /// join goes on.
    pub(crate) async fn joined(&self, run_id: &str, conversation: &str) {
        let join = SuspendedJoin {
            run_id: run_id.to_owned(),
            at_ms: self.now_ms(),
            conversation: conversation.to_owned(),
            count: 1,
        };
        if let Err(error) = self.store.put_join(&join).await {
            tracing::warn!(run_id, error = %error, "a resubmission that joined a run could not be recorded");
        }
    }

    /// The runs, their claims' leases measured by `clock`, `serve`'s.
    pub(crate) fn clocked(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Takes this process's lock file beside the journal at `journal`
    /// before anything is stored or claimed (#589): its exclusive lock
    /// holds until the process exits, and proves it alive to every other.
    /// Its name becomes this process's, as its claims and rows name it.
    /// With no file (no journal path, a file system not known to be local,
    /// or none could be made), it says so once: the rows it stores name no
    /// holder, and its claims and rows are freed by time alone.
    pub(crate) fn held_beside(mut self, journal: Option<&std::path::Path>) -> Self {
        self.held = journal.and_then(crate::held::Held::beside);
        let own = self
            .held
            .as_ref()
            .and_then(|held| held.own(&self.claimer, draw_name));
        match own {
            Some(name) => {
                self.claimer = name;
                self.own = true;
            }
            None => {
                // A name that never had a file: no file names a process
                // that holds no lock on it (finding 2 of the reviewer's
                // read 8116573322). The bare `srv_` only with no
                // randomness.
                self.claimer = draw_name().unwrap_or_else(|| "srv_".to_owned());
                tracing::warn!(
                    "no lock file for this process: a run it holds is freed only once its time \
                     bound passes, if this process stops"
                );
            }
        }
        self
    }

    /// Whether the process named `id`, holding a row, is proved gone: its
    /// lock file is there and nothing holds its lock (#589). Never this
    /// process, and never where the journal's file system is not local.
    fn gone(&self, id: Option<&str>) -> bool {
        match (id, &self.held) {
            (Some(id), Some(held)) if id != self.claimer => {
                held.prove(id) == crate::held::Proof::Gone
            }
            _ => false,
        }
    }

    /// Whether row `row`'s claim holds at `now_ms`: its lease is ahead, and
    /// its claimer is not proved gone (#589).
    pub(crate) fn claim_holds(&self, row: &SuspendedRow, now_ms: u64) -> bool {
        row.taken && now_ms < row.lease_until_ms && !self.gone(row.claimer.as_deref())
    }

    /// The holds of run `run_id`'s row proved gone, as the row is read now:
    /// what a claim of it carries and compares in its own statement (point
    /// 1 of the architect's amendments, 8112903064). The lock only ever
    /// shortens a hold: one whose time passed is claimed as before. `None`
    /// when the row, read now, has a live hold in force that is neither
    /// proved gone nor the live run's own (`own_live`, the deadline it
    /// stored the row with): no claim is tried then. The claim's own
    /// statement holds the same rule, so a row stored again after this read
    /// is not taken either (8117966185, point 3).
    async fn proven(&self, run_id: &str, own_live: Option<u64>) -> Option<Proven> {
        let Ok(Some(row)) = self.store.suspended(run_id).await else {
            return Some(Proven::default());
        };
        let now = self.now_ms();
        let holder = row.holder.as_deref();
        let live = now < row.live_until_ms;
        let holder_gone = live && self.gone(holder);
        let own = own_live == Some(row.live_until_ms);
        if live && !holder_gone && !own {
            return None;
        }
        let proven = Proven {
            claim: (row.taken && now < row.lease_until_ms && self.gone(row.claimer.as_deref()))
                .then(|| row.held()),
            holder: holder
                .filter(|_| holder_gone)
                .map(|holder| (holder.to_owned(), row.live_until_ms)),
        };
        if proven != Proven::default() {
            crate::script::hold_if_asked("gone_proven").await;
        }
        Some(proven)
    }

    /// The start's sweep of left-over lock files (#589, criterion 6): of at
    /// most 64 files of other processes, each that no row with no answer
    /// names with a hold in force is removed, under a shared lock, if that
    /// lock is got. The store is asked first, one file at a time, and a
    /// file is locked only to remove it, so a sweep never makes a proof
    /// read `Alive` (part A of the architect's read 8116596634).
    pub(crate) async fn sweep_held(&self) {
        let Some(held) = &self.held else {
            return;
        };
        let now = self.now_ms();
        let in_hand = held.unheld(self.own.then_some(self.claimer.as_str()));
        crate::script::hold_if_asked("sweep_in_hand").await;
        for (id, file) in in_hand {
            match self.store.names_in_force(&id, now).await {
                Ok(false) => held.remove(&id, file),
                Ok(true) => {}
                Err(error) => {
                    tracing::warn!(error = %error, "a left-over lock file is kept: the stored runs cannot be read");
                }
            }
        }
    }

    /// Now, on `serve`'s clock.
    pub(crate) fn now_ms(&self) -> u64 {
        crate::clock::now_ms(self.clock.as_ref())
    }

    /// A runner of run `run_id` for a test's own claim.
    #[cfg(test)]
    pub(crate) fn runner(&self, run_id: &str) -> Claimer {
        self.journal.runner(run_id)
    }

    /// What this process's claims name as their claimer.
    #[cfg(test)]
    pub(crate) fn claimer_name(&self) -> &str {
        &self.claimer
    }

    /// How long a waiting run keeps its worker.
    pub(crate) fn short_wait(&self) -> Duration {
        self.short_wait
    }

    /// Run `run_id`'s row, claimed or not, without claiming it.
    pub(crate) async fn peek(&self, run_id: &str) -> Result<Option<SuspendedRow>, StoreError> {
        self.store.suspended(run_id).await
    }

    /// The claimer of run `run_id` starts to let go of `held`: it stores the
    /// run again, gives its row back, ends its lease or removes the row.
    /// What the run journaled before is stored first, under `held`
    /// ([`Journal::flush_leaving`]). What it journals from here waits for
    /// the store's answer: written under no claim once the row is removed,
    /// under the row once the run is stored again, refused once the claim is
    /// let go of with the row still stored ([`LetGo::Left`]), and dropped,
    /// the claim lost, when another claim has the row
    /// (condition 1 of the architect's 8075889508 on #435, and item 1 of
    /// 8083933200 on #519).
    fn leaving<'a>(&'a self, run_id: &'a str, held: &'a Held) -> Leaving<'a> {
        self.journal.leave_claim(run_id, held);
        Leaving {
            journal: &self.journal,
            run_id,
            held,
            how: LetGo::Kept,
        }
    }

    /// `runner` is about to claim its run's row. A live run that stored the
    /// row writes its records under the row as it stored it (#544): what it
    /// queued so far is stored first, since no record of it is once the row
    /// is claimed, and what it journals from here waits for the store's
    /// answer. Any other claimer has no row yet, and this does nothing.
    async fn claiming<'a>(&'a self, runner: &'a Claimer) -> Claiming<'a> {
        if self.journal.leave_row(runner) {
            self.journal.wait_leaving().await;
        }
        Claiming {
            journal: &self.journal,
            runner,
            lost: false,
        }
    }

    /// Removes run `run_id`'s row under the claim `held`: its run ended on
    /// its request's refusal (A8), or was found ended with nothing to keep.
    /// Its records queued so far are stored first, while the row is there.
    /// `false`, and nothing removed, when that claim no longer holds the
    /// row, or the row keeps an answer (item 3 of the architect's
    /// 8083933200 on #519). A store that fails leaves the row: `Err`, logged.
    pub(crate) async fn remove(&self, run_id: &str, held: &Held) -> Result<bool, StoreError> {
        let leaving = self.leaving(run_id, held);
        self.journal.wait_leaving().await;
        match self.store.delete_suspended(run_id, held).await {
            Ok(removed) => {
                leaving.answered(removed, LetGo::Removed);
                if !removed {
                    tracing::warn!(
                        run_id,
                        "another claim took the run, or its end is kept; its row is not removed here"
                    );
                }
                Ok(removed)
            }
            Err(error) => {
                tracing::warn!(run_id, error = %error, "an ended run's row could not be removed");
                Err(error)
            }
        }
    }

    /// Removes run `run_id`'s row, which keeps `answer`, a refusal past its
    /// end, if it still does.
    pub(crate) async fn remove_kept(&self, run_id: &str, answer: &[u8]) {
        if let Err(error) = self.store.take_kept(run_id, answer).await {
            tracing::warn!(run_id, error = %error, "an ended run's row could not be removed");
        }
    }

    /// Decides the stop of run `run_id` for a person, a script's or a
    /// one-call run (#390), from its row
    /// and its journal, and journals `suspended` when it waits (point 2 of
    /// the re-check of #368): claimed, when a resume took its row; ended,
    /// when its row is gone and its `run_finished` is journaled, so no state
    /// follows its end; else waiting. A row that cannot be read is taken as
    /// waiting, as before; with the row gone, a journal that cannot be read
    /// is [`AtStop::Unread`], and one that does not verify and shows no end
    /// is [`AtStop::Broken`].
    pub(crate) async fn at_stop(&self, run_id: &str) -> AtStop {
        match self.peek(run_id).await {
            Ok(Some(row)) if row.taken => return AtStop::Claimed(Box::new(row)),
            Ok(None) => match read_end(&self.journal, run_id).await {
                EndRead::Ended(_) | EndRead::Broken { ended: true } => return AtStop::Ended,
                EndRead::Unread(error) => {
                    tracing::warn!(run_id, error = %error, "a stopped run's journal cannot be read");
                    return AtStop::Unread;
                }
                EndRead::Broken { ended: false } => {
                    tracing::warn!(run_id, "a stopped run's journal does not verify");
                    return AtStop::Broken;
                }
                EndRead::None => {}
            },
            Ok(Some(_)) | Err(_) => {}
        }
        self.journal
            .run_state(run_id, RunStateKind::Suspended)
            .await;
        AtStop::Waiting
    }

    /// The rows no claim holds now whose run id sorts after `after`, at
    /// most `limit`, by run id: runs that wait for a request, and runs
    /// whose claimer stopped, its lease passed (ruling 1 on the tester's H
    /// tests of #419), a page at a time.
    pub(crate) async fn unclaimed(
        &self,
        after: &str,
        limit: u32,
    ) -> Result<Vec<SuspendedRow>, StoreError> {
        self.store.unclaimed(self.now_ms(), after, limit).await
    }

    /// Claims run `run_id`'s row for request `approval_id`, under a lease:
    /// once, and again only once the lease passed with no answer kept (A2
    /// of the review of #280). The run's records of this process are then
    /// written under that claim ([`Journal::under_claim`]), as after every
    /// claim here.
    pub(crate) async fn take(
        &self,
        run_id: &str,
        approval_id: &str,
    ) -> Result<Option<(SuspendedRow, Claimer)>, StoreError> {
        self.take_as(self.journal.runner(run_id), approval_id, None)
            .await
    }

    /// [`take`](Self::take), for the live run's own claim of the row it
    /// stored with `live_until_ms` ([`Suspend::claim`]): the one claim that
    /// takes a row whose live hold is in force without proving it gone
    /// (#589; 8117966185, point 3).
    pub(crate) async fn take_own(
        &self,
        runner: Claimer,
        approval_id: &str,
        live_until_ms: u64,
    ) -> Result<Option<(SuspendedRow, Claimer)>, StoreError> {
        self.take_as(runner, approval_id, Some(live_until_ms)).await
    }

    async fn take_as(
        &self,
        claimer: Claimer,
        approval_id: &str,
        own_live: Option<u64>,
    ) -> Result<Option<(SuspendedRow, Claimer)>, StoreError> {
        let run_id = claimer.run_id();
        let Some(proven) = self.proven(run_id, own_live).await else {
            return Ok(None);
        };
        let mut claiming = self.claiming(&claimer).await;
        let claim = Claim {
            claimer: self.claimer.clone(),
            now_ms: self.now_ms(),
            proven,
            own_live,
        };
        let taken = self
            .store
            .take_suspended(run_id, approval_id, &claim)
            .await?;
        match &taken {
            Some(row) => self.journal.under_claim(&claimer, &row.held()),
            None => claiming.lost = true,
        }
        drop(claiming);
        Ok(taken.map(|row| (row, claimer)))
    }

    /// [`take`](Self::take), with whether the row was taken when the claim
    /// took it, as the claim itself read it (item 3 of the architect's read
    /// of #396 at `e838de3c`): a script's claimer goes on as one that
    /// claims the run again then, never from an earlier read of the row.
    pub(crate) async fn take_seen(
        &self,
        run_id: &str,
        approval_id: &str,
    ) -> Result<Option<Taken>, StoreError> {
        let claimer = self.journal.runner(run_id);
        let Some(proven) = self.proven(run_id, None).await else {
            return Ok(None);
        };
        let claim = Claim {
            claimer: self.claimer.clone(),
            now_ms: self.now_ms(),
            proven,
            own_live: None,
        };
        let taken = self
            .store
            .claim_suspended(run_id, approval_id, &claim)
            .await?;
        if let Some((row, _)) = &taken {
            self.journal.under_claim(&claimer, &row.held());
        }
        Ok(taken.map(|(row, again)| Taken {
            row,
            again,
            claimer,
        }))
    }

    /// Whether the claim `held` still holds run `run_id`'s row (rule 3 of
    /// B of the architect's review of #396), as the row says when it is
    /// read now: its claimer and lease are the claim's, it is taken, and it
    /// keeps no answer. Within its lease another claim takes the row only
    /// after this claim gave it back (`give_back` or `end_lease`), which
    /// its own claimer does; past its lease, any claim may. A row that
    /// cannot be read is taken as held: the store compares the claim again.
    ///
    /// The check is by clock, and saves a claimer that lost its row the
    /// work of an end. What makes the end safe is the write: every record
    /// of a claimed run is stored under its claim, checked in the write's
    /// transaction ([`Journal::under_claim`]), so a claimer that stalls
    /// after this check, past its lease, journals nothing once another
    /// claim has the row (#435, part 3).
    pub(crate) async fn still_holds(&self, run_id: &str, held: &Held) -> bool {
        // The store refused a record of the run already.
        if self.journal.claim_lost(run_id) {
            return false;
        }
        if self.now_ms() < held.lease_until_ms {
            return true;
        }
        match self.peek(run_id).await {
            Ok(Some(row)) => row.taken && row.answer.is_none() && row.held() == *held,
            Ok(None) => false,
            Err(error) => {
                tracing::warn!(run_id, error = %error, "a stored run cannot be read before its end");
                true
            }
        }
    }

    /// What became of the end this process just journaled for run `run_id`
    /// under its claim, once it is all written ([`Journal::under_claim`]).
    pub(crate) async fn end_written(&self, run_id: &str) -> EndWritten {
        let stored = self.journal.flush_run(run_id).await;
        if self.journal.claim_lost(run_id) {
            return EndWritten::Lost;
        }
        match stored {
            Ok(()) => EndWritten::Stored(EndStored(())),
            Err(error) => {
                tracing::warn!(
                    run_id,
                    error = %error,
                    "an ended run could not be recorded; its row stays claimed for the next claimer"
                );
                EndWritten::NotStored
            }
        }
    }

    /// Keeps `kept`, the end just journaled for run `run_id` under the claim
    /// `held`, for a claimer that answers a caller with it, once the store
    /// took it. An end the store did not take is the caller's answer alone:
    /// nothing is kept, and the claim's lease ends, so the next claimer ends
    /// the run at once (#468). `false` when another claim took the run
    /// first: it is that claimer's.
    #[must_use = "a run whose claim was lost answers as `lost_claim` does"]
    pub(crate) async fn keep_end(
        &self,
        run_id: &str,
        user: &str,
        held: &Held,
        kept: &Kept,
    ) -> bool {
        match self.end_written(run_id).await {
            EndWritten::Stored(stored) => {
                self.keep_answer(run_id, user, held, kept, &stored).await;
            }
            EndWritten::NotStored => {
                self.end_lease(run_id, held).await;
            }
            EndWritten::Lost => return false,
        }
        true
    }

    /// Claims run `run_id`'s row to end it, reading none of its columns:
    /// the claim, for the one caller that did (M2 of the re-check of
    /// #368), which its end is kept under (B of the review of #396). Its
    /// lease is [`LEASE_GRACE_MS`] from now, as every store sets it.
    /// `unless_live`: not a row whose run may still run (its
    /// `live_until_ms` is later), for a caller that is not the run (item 6
    /// of the review of #466); the run's own end claims its row whatever
    /// that says.
    pub(crate) async fn claim_to_end(
        &self,
        claimer: Claimer,
        unless_live: bool,
    ) -> Result<Option<(Held, Claimer)>, StoreError> {
        let run_id = claimer.run_id();
        // The guard is `take`'s; an end claims as before, its store
        // statement comparing what it must.
        let proven = self.proven(run_id, None).await.unwrap_or_default();
        let claim = Claim {
            claimer: self.claimer.clone(),
            now_ms: self.now_ms(),
            proven,
            own_live: None,
        };
        let mut claiming = self.claiming(&claimer).await;
        let claimed = if unless_live {
            self.store.claim_to_end_unless_live(run_id, &claim).await?
        } else {
            self.store.claim_to_end(run_id, &claim).await?
        };
        let held = claimed.then(|| Held {
            claimer: claim.claimer,
            lease_until_ms: claim.now_ms.saturating_add(LEASE_GRACE_MS),
        });
        match &held {
            Some(held) => self.journal.under_claim(&claimer, held),
            None => claiming.lost = true,
        }
        drop(claiming);
        Ok(held.map(|held| (held, claimer)))
    }

    /// Gives run `run_id`'s row back from the claim `held`, untaken, while
    /// that claim holds it and it keeps no answer (N4 of the architect's
    /// review of #396): its claimer stopped with nothing journaled for its
    /// call and nothing kept, so the next claimer takes it at once, not
    /// once its lease passed. A row another claim took, or the store
    /// failing, is left as it is: the lease then frees it. `true` when it
    /// was given back.
    pub(crate) async fn give_back(&self, run_id: &str, held: &Held) -> bool {
        let leaving = self.leaving(run_id, held);
        self.journal.wait_leaving().await;
        match self.store.give_back(run_id, held).await {
            Ok(given) => {
                leaving.answered(given, LetGo::Left);
                given
            }
            Err(error) => {
                tracing::warn!(run_id, error = %error, "a stored run's claim could not be given back");
                false
            }
        }
    }

    /// Ends the claim `held` on run `run_id`'s row at once, the row still
    /// taken, while that claim holds it and it keeps no answer
    /// ([`SuspendedStore::end_lease`]): a script's claimer with no worker by
    /// its start-by instant, which may have taken its plan or its request's
    /// answer already, so the next claimer and the sweep read the row as
    /// claimed before (finding 1 of the architect's read of #396 at
    /// `178378a6`). A row another claim took, or the store failing, is left
    /// as it is: the lease then frees it. `true` when it was ended.
    pub(crate) async fn end_lease(&self, run_id: &str, held: &Held) -> bool {
        let leaving = self.leaving(run_id, held);
        self.journal.wait_leaving().await;
        match self.store.end_lease(run_id, held).await {
            Ok(ended) => {
                leaving.answered(ended, LetGo::Left);
                ended
            }
            Err(error) => {
                tracing::warn!(run_id, error = %error, "a stored run's claim could not be ended");
                false
            }
        }
    }

    /// `row`, a script's row as its claim returned it, with the pre-run
    /// window, for a run whose wall time is `duration_ms` (finding 4 of the
    /// architect's read of #396 at `178378a6`). A row stored before the
    /// window has a `wall_ms` of the wall time only, so its claim leaves
    /// no time to start the run: its claimer sets `wall_ms` to the wall
    /// time plus [`RESUME_PRE_RUN_MS`] and its claim's lease
    /// [`RESUME_PRE_RUN_MS`] later, in one statement by compare-and-set on
    /// its own claim ([`SuspendedStore::widen_claim`]), before it reads the
    /// chain. That is the lease the claim would have set on a row stored
    /// with the window: a format update of an older row, once, and not a
    /// renewal. A row with the window is returned as it is; so is one
    /// whose claim is no longer this claimer's, or when the store fails:
    /// its start-by instant is then its claim's time, so it starts its run
    /// only if a worker is free at once (in the claim's own millisecond;
    /// the old lease still covers such a run).
    pub(crate) async fn with_window(
        &self,
        mut row: SuspendedRow,
        claimer: &Claimer,
        duration_ms: u64,
    ) -> SuspendedRow {
        if row.wall_ms != duration_ms {
            return row;
        }
        let wall_ms = duration_ms.saturating_add(RESUME_PRE_RUN_MS);
        let lease_until_ms = row.lease_until_ms.saturating_add(RESUME_PRE_RUN_MS);
        match self
            .store
            .widen_claim(&row.run_id, &row.held(), wall_ms, lease_until_ms)
            .await
        {
            Ok(true) => {
                row.wall_ms = wall_ms;
                row.lease_until_ms = lease_until_ms;
                self.journal.under_claim(claimer, &row.held());
            }
            // Another claim has the row.
            Ok(false) => self
                .journal
                .settle_claim(&row.run_id, &row.held(), LetGo::Lost),
            Err(error) => {
                tracing::warn!(run_id = %row.run_id, error = %error, "a stored run's claim could not be given its pre-run window");
            }
        }
        row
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

    /// Keeps `kept`, the final answer of a run whose end the store took
    /// (`_stored` says so; #468) and the taint it carries, in its row: what
    /// every later `resume_run` of the run gets (ruling 8).
    pub(crate) async fn keep_answer(
        &self,
        run_id: &str,
        user: &str,
        held: &Held,
        kept: &Kept,
        _stored: &EndStored,
    ) -> bool {
        self.keep(run_id, user, held, kept).await
    }

    /// [`keep_answer`](Self::keep_answer) for a run whose end this claimer
    /// read in the run's stored chain, and did not journal.
    pub(crate) async fn keep_found_end(
        &self,
        run_id: &str,
        user: &str,
        held: &Held,
        kept: &Kept,
    ) -> bool {
        self.keep(run_id, user, held, kept).await
    }

    /// Keeps the answer of a run whose plan another `serve` ran: that one
    /// ends the run, and nothing is journaled here.
    pub(crate) async fn keep_plan_claimed(
        &self,
        run_id: &str,
        user: &str,
        held: &Held,
        kept: &Kept,
    ) -> bool {
        self.keep(run_id, user, held, kept).await
    }

    /// Writes `kept` in run `run_id`'s row. Only under the claim `held`, the one that took the
    /// row (rule 3 of B of the architect's review of #396): `false` when
    /// another claim holds it now, or the store failed, and nothing was
    /// kept.
    async fn keep(&self, run_id: &str, user: &str, held: &Held, kept: &Kept) -> bool {
        let refused_until_ms = kept.refused_until_ms;
        let kept = serde_json::to_vec(kept)
            .map_err(|error| error.to_string())
            .and_then(|bytes| {
                self.key
                    .seal_answer(run_id, user, &bytes)
                    .map_err(|error| error.to_string())
            });
        // A refusal kept for a resubmission keeps its end in clear too, for
        // the sweep (S1 of the tester's read of #368).
        let result = match (kept, refused_until_ms) {
            (Ok(sealed), Some(until)) => self
                .store
                .put_refusal(run_id, &sealed, until, held)
                .await
                .map_err(|error| error.to_string()),
            (Ok(sealed), None) => self
                .store
                .put_answer(run_id, &sealed, held)
                .await
                .map_err(|error| error.to_string()),
            (Err(error), _) => Err(error),
        };
        match result {
            Ok(true) => {
                self.journal.end_claim(run_id, held);
                true
            }
            Ok(false) => {
                self.journal.settle_claim(run_id, held, LetGo::Lost);
                tracing::warn!(
                    run_id,
                    "a stored run's claim was taken again; its end is not kept"
                );
                false
            }
            Err(error) => {
                tracing::warn!(run_id, error = %error, "a resumed run's answer could not be kept");
                false
            }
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
    /// is the row's own), once its results so far are stored: its row, its
    /// script key (#341) and its new requests `requests` in one transaction
    /// (N1 of the re-check of #368), so no request is stored whose run is
    /// not, and no stored run lacks its requests or its key. A run stored
    /// already is stored again only under `held`, the claim its storer took
    /// its row with (#435, part 1): `None`, and nothing stored, when that
    /// claim no longer holds the row, else the row as it is stored.
    /// `runner`, whose run it is, writes its records under that row from
    /// then on (#544).
    async fn put(
        &self,
        snapshot: &Snapshot,
        waits: &[Waits],
        requests: &[ApprovalRow],
        plan: bool,
        (runner, held): (&Claimer, Option<&Held>),
    ) -> Result<Option<StoredAs>, StoreError> {
        let failed = |error: &dyn std::fmt::Display| StoreError::new(error.to_string());
        let Some((first, also)) = waits.split_first() else {
            return Err(StoreError::new("a stored run waits on no call"));
        };
        // The results the run made so far go through the journal's queue:
        // stored before the run is, so a resume finds them (data.md,
        // "Recorded results").
        //
        // What the run journals from here waits for the store's answer.
        let leaving = held.map(|held| self.leaving(&snapshot.run_id, held));
        self.journal
            .flush_leaving(&snapshot.run_id)
            .await
            .map_err(|error| failed(&error))?;
        let stored = Stored {
            snapshot: snapshot.clone(),
            approval_id: first.approval_id.clone(),
            sequence: first.sequence,
            also: also.to_vec(),
            plan,
        };
        let bytes = serde_json::to_vec(&stored).map_err(|error| failed(&error))?;
        let sealed = self
            .key
            .seal_state(&snapshot.run_id, &snapshot.user, &bytes)
            .map_err(|error| failed(&error))?;
        // Its run may run until its wall-time deadline at the latest: what
        // is left of its wall time, plus the short wait, which does not
        // count against it (N2 of the re-check of #291), plus a claim's
        // grace for the run's own end, its last records (F3 of the re-check
        // at `fc0021d5`). A script waiting for its plan runs in no worker,
        // so its row is held for its wait and the grace alone (#630): no
        // sweep, resume or retry takes the run under the call that waits.
        let wait_ms = u64::try_from(self.short_wait.as_millis()).unwrap_or(u64::MAX);
        let run_ms = if plan { 0 } else { snapshot.limits.duration_ms };
        // Both read here: the live wait ends before the hold does.
        let stored_at = std::time::Instant::now();
        let live_until_ms = self
            .now_ms()
            .saturating_add(run_ms)
            .saturating_add(wait_ms)
            .saturating_add(callgate_journal::LEASE_GRACE_MS);
        let row = SuspendedRow {
            run_id: snapshot.run_id.clone(),
            user: snapshot.user.clone(),
            approval_id: first.approval_id.clone(),
            sequence: first.sequence,
            // The storer's claim, which the store compares; the row is
            // stored unclaimed.
            taken: held.is_some(),
            // What a claim's lease is measured by: a one-call run's call's
            // wall time holds its time before the send already; a script's
            // run starts within the pre-run window of its claim (L of the
            // architect's review of #396 at `721a8899`).
            wall_ms: if snapshot.call.is_some() {
                snapshot.limits.duration_ms
            } else {
                snapshot
                    .limits
                    .duration_ms
                    .saturating_add(RESUME_PRE_RUN_MS)
            },
            claimer: held.map(|held| held.claimer.clone()),
            lease_until_ms: held.map_or(0, |held| held.lease_until_ms),
            live_until_ms,
            // The process that may still run it names itself, when its
            // lock file can show it gone (#589).
            holder: (live_until_ms > 0 && self.own).then(|| self.claimer.clone()),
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
        let script = match (&snapshot.conversation, &snapshot.script_mac) {
            (Some(conversation), Some(script_mac)) => Some(SuspendedScript {
                run_id: snapshot.run_id.clone(),
                user: snapshot.user.clone(),
                conversation: conversation.clone(),
                script_mac: script_mac.clone(),
            }),
            _ => None,
        };
        let stored = self
            .store
            .store_waiting(&row, script.as_ref(), requests)
            .await?;
        if stored {
            self.journal.row_stored(runner, &row);
        }
        if let Some(leaving) = leaving {
            // The store has the row, now the runner's own untaken one.
            leaving.answered(stored, LetGo::Left);
        }
        if !stored {
            return Ok(None);
        }
        if snapshot.minted && !self.minted_said.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                run_id = %snapshot.run_id,
                "a run waiting for approval was stored for a conversation callgate minted: \
                 after a restart, the client cannot find it by sending its script again or \
                 by `resume_run` with no `run_id`; a client must name its conversation \
                 (`_meta[\"io.callgate/conversation\"]` or the `Callgate-Conversation` \
                 header) for that. The person can still give the assistant the run id the \
                 request shows"
            );
        }
        Ok(Some(StoredAs {
            mark: row.mark().to_vec(),
            live_until_ms: row.live_until_ms,
            stored_at,
            approval_id: row.approval_id,
        }))
    }
}

/// The domain tag of a stored run's script MAC (#341).
const SCRIPT_TAG: &[u8] = b"callgate.script.v1";

/// The domain tag of a one-call run's call MAC (#390), so a call's key and
/// a script's never match.
const CALL_TAG: &[u8] = b"callgate.call.v1";

/// The label the script key is derived under (#341).
const SCRIPT_KEY_LABEL: &[u8] = b"callgate.script-key.v1";

/// The key a stored run's script MAC is made with (#341, criterion 2):
/// HMAC-SHA256 under `result_key`, the bytes of `callgate.result-key`, of
/// a label of its own. Every config that stores runs has the result key
/// (Q4 on #280), so no new secret is needed, and the key that seals a run
/// is never itself the MAC key.
pub(crate) fn script_key(result_key: &[u8; 32]) -> [u8; 32] {
    let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(result_key)
        .expect("HMAC takes any key length");
    mac.update(SCRIPT_KEY_LABEL);
    mac.finalize().into_bytes().into()
}

/// How long a one-call run's claimer has, from its claim, for everything
/// before its call is sent (rule 1 of B of the architect's review of #396):
/// the tool's lookup, which may start its server, the schema check, the
/// decision, and the wait for the server's concurrency slot. A one-call
/// run's lease is this, plus its server's request timeout, plus
/// [`LEASE_GRACE_MS`] (data.md, "Suspended runs").
pub(crate) const CALL_PRE_SEND_MS: u64 = 60_000;

/// How long a claimer that runs a worker (a script's replay, or the
/// continuation of a run that waited for its plan) has, from its claim, for
/// everything before its run starts (L of the architect's review of #396 at
/// `721a8899`): the chain's read, the listing and the wait for a worker. A
/// script's claim's lease is this, plus the run's wall time, plus
/// [`LEASE_GRACE_MS`], so a claimer that is not stalled is ended by its
/// wall-time kill within its lease. One that has no worker by the end of
/// it does not start its run, and gives its row back.
pub(crate) const RESUME_PRE_RUN_MS: u64 = 60_000;

/// The latest instant, on `serve`'s clock, at which a claimer that runs a
/// worker may still start its run, from its claim's lease
/// `lease_until_ms` and its run's wall time `duration_ms` (L of the
/// architect's review of #396 at `721a8899`): the lease, less the run's
/// wall time and the grace, so a run started by then is ended by its
/// wall-time kill within the lease. For a row stored with the pre-run
/// window, its claim's time plus [`RESUME_PRE_RUN_MS`].
pub(crate) fn start_by_ms(lease_until_ms: u64, duration_ms: u64) -> u64 {
    lease_until_ms
        .saturating_sub(duration_ms)
        .saturating_sub(LEASE_GRACE_MS)
}

/// A run's hold on its row (B of the architect's review of #396): whether
/// it has one, and the claim it took the row under once it took it. The
/// run and the [`Suspend`] its calls store it with share it, so the claim
/// a call makes is the one the run's end is kept under.
#[derive(Debug, Default)]
pub(crate) struct RowHold {
    stored: AtomicBool,
    /// The row as this runner last stored it, for the first time or again;
    /// `None` when it only resumed it from its row. While the row is that
    /// one, its `live_until_ms` is this runner's to clear (N2 of the
    /// re-check of #291; #435, criterion 12).
    stored_here: std::sync::Mutex<Option<StoredAs>>,
    held: std::sync::Mutex<Option<Held>>,
    /// The run's runner, once it stored the row or claimed it: kept until
    /// the run is done, since its batch's other calls may be answered after
    /// that.
    claimer: std::sync::Mutex<Option<Claimer>>,
    /// The requests whose answer its claimer journaled, or found journaled,
    /// once each (E of the architect's review of #396; #446 and the ruling
    /// on #503): one entry for each request, never one for the run, so one
    /// request's record stands in for no other's. `journal_answer_once`
    /// reserves a request here before it reads the run's chain, so two
    /// paths of one claim never journal one answer twice; a later claimer
    /// starts with none and reads the chain.
    answers: std::sync::Mutex<std::collections::BTreeSet<String>>,
    /// The claim on what this process keeps for the run that its runner
    /// holds (C of the architect's review of #396 at `d3c445c1`): taken
    /// at the run's start here, or at the resume that runs it here. Every
    /// removal of that state, its decisions and its end are given it, and
    /// do nothing (or are refused) once a newer claim here took the run.
    claim: std::sync::Mutex<Option<ClaimToken>>,
    /// The approval item its call's own decision spent, as a resume of a
    /// one-call run: the request, the item and the decision's id (answer
    /// (i) on item 2 of #396). Only this claimer knows it, and only it gives
    /// that spend back, when its own send was refused with `stopping`.
    spent: std::sync::Mutex<Option<OwnSpend>>,
}

/// The approval item a claimer's own decision spent ([`RowHold`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwnSpend {
    /// The request.
    pub(crate) approval_id: String,
    /// Its item.
    pub(crate) item: u32,
    /// The decision that spent it, which the spend row keeps.
    pub(crate) decision_id: String,
}

impl RowHold {
    /// A run with no row yet.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// A run resumed from `row`, as its claim returned it.
    pub(crate) fn claimed(row: &SuspendedRow) -> Self {
        Self {
            stored: AtomicBool::new(true),
            stored_here: std::sync::Mutex::new(None),
            held: std::sync::Mutex::new(Some(row.held())),
            claimer: std::sync::Mutex::new(None),
            answers: std::sync::Mutex::new(std::collections::BTreeSet::new()),
            claim: std::sync::Mutex::new(None),
            spent: std::sync::Mutex::new(None),
        }
    }

    /// Its call's own decision spent `spend` (answer (i) on item 2 of
    /// #396).
    pub(crate) fn note_spend(&self, spend: OwnSpend) {
        *self
            .spent
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(spend);
    }

    /// The approval item its call's own decision spent, if it spent one.
    pub(crate) fn own_spend(&self) -> Option<OwnSpend> {
        self.spent
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// The claim its runner holds on what this process keeps for the run;
    /// `None` before it took one, when it keeps nothing here.
    pub(crate) fn claim(&self) -> Option<ClaimToken> {
        *self
            .claim
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Its runner took `claim` on what this process keeps for the run.
    pub(crate) fn set_claim(&self, claim: ClaimToken) {
        *self
            .claim
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(claim);
    }

    /// Reserves request `approval_id`'s answer for its claimer to journal,
    /// or to find journaled: `true` when this call reserved it, `false`
    /// when it was reserved already, and so is not this call's.
    pub(crate) fn reserve_answer(&self, approval_id: &str) -> bool {
        self.answers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(approval_id.to_owned())
    }

    /// Gives back a reservation that journaled nothing: the request is
    /// still pending, and is no answer yet.
    pub(crate) fn release_answer(&self, approval_id: &str) {
        self.answers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(approval_id);
    }

    /// Whether the run has a row.
    pub(crate) fn is_stored(&self) -> bool {
        self.stored.load(Ordering::Relaxed)
    }

    /// The run's row as this runner last stored it, when it stored it, for the first time or again
    /// ([`is_stored`](Self::is_stored) is also true for a run resumed from
    /// its row).
    pub(crate) fn stored_here(&self) -> Option<StoredAs> {
        self.stored_here
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The run is stored, again or for the first time: its row is reset,
    /// untaken with no claimer, so whatever claim it held on the row it no
    /// longer holds (N3 of the architect's review of #396 at `7f02e192`).
    /// Its end then claims the row to end it, as a run that never claimed
    /// it does, unless its next wait claims it first.
    fn set_stored(&self, stored: StoredAs) {
        self.stored.store(true, Ordering::Relaxed);
        *self
            .stored_here
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(stored);
        *self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// Run `run_id`'s runner, kept from here ([`Journal::runner`]).
    fn runner(&self, journal: &Journal, run_id: &str) -> Claimer {
        self.claimer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(|| journal.runner(run_id))
            .clone()
    }

    fn hold(&self, held: Held, claimer: Claimer) {
        *self
            .claimer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(claimer);
        *self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(held);
    }

    /// The claim the run took its row under, once it took it.
    pub(crate) fn held(&self) -> Option<Held> {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Whether the run may journal its end now and keep it (rule 3 of B of
    /// the architect's review of #396), asked right before its end is
    /// journaled: a run with no row may; a run that claimed its row may
    /// while that claim holds it ([`Suspensions::still_holds`]); a run
    /// with a row it never claimed claims it to end it now. `false` when
    /// another claim holds the row, or the store cannot say: the run then
    /// journals no end and keeps nothing. The test stage `run_ending` holds here.
    pub(crate) async fn ending(&self, suspensions: &Suspensions, run_id: &str) -> bool {
        crate::approvals::terminal::hold_if_asked("run_ending").await;
        if !self.is_stored() {
            return true;
        }
        let runner = self.runner(&suspensions.journal, run_id);
        let holds = match self.held() {
            Some(held) => suspensions.still_holds(run_id, &held).await,
            None => match suspensions.claim_to_end(runner, false).await {
                Ok(Some((held, claimer))) => {
                    self.hold(held, claimer);
                    true
                }
                Ok(None) => false,
                // A store that cannot be read is no claim: an end journaled
                // now would be checked against none (item 7 of the
                // architect's 8083933200 on #519). The run is left to its
                // row, which the next claimer or the sweep ends.
                Err(error) => {
                    tracing::warn!(run_id, error = %error, "a stored run could not be claimed to end it; it is not ended here");
                    false
                }
            },
        };
        // The test stage `claim_held`: a claimer whose check said yes,
        // before it journals its end (window (b) of C of the architect's
        // review of #396 at `d3c445c1`).
        if holds {
            crate::approvals::terminal::hold_if_asked("claim_held").await;
        }
        holds
    }

    /// Keeps `kept`, the end just journaled for run `run_id`, on its row when
    /// it has one, under the claim it took the row with, as
    /// [`Suspensions::keep_end`] does: only once the store took the end.
    /// `false` when that end was dropped because another claim has the row
    /// ([`Journal::under_claim`]; rule 3): the run ends there, and this one
    /// answers as a claimer that lost its claim. A run that has a row it
    /// never claimed (its request could not be asked, say) claims it to
    /// keep its end, as any end does.
    #[must_use = "a run whose claim was lost answers as `lost_claim` does"]
    pub(crate) async fn keep_end(
        &self,
        suspensions: &Suspensions,
        run_id: &str,
        user: &str,
        kept: &Kept,
    ) -> bool {
        if !self.is_stored() {
            return true;
        }
        let stored = match (suspensions.end_written(run_id).await, self.held()) {
            (EndWritten::Lost, _) => return false,
            (EndWritten::NotStored, Some(held)) => {
                suspensions.end_lease(run_id, &held).await;
                return true;
            }
            // No claim holds the row: its next claimer finds it free.
            (EndWritten::NotStored, None) => return true,
            (EndWritten::Stored(stored), _) => stored,
        };
        let runner = self.runner(&suspensions.journal, run_id);
        let held = match self.held() {
            Some(held) => held,
            None => match suspensions.claim_to_end(runner, false).await {
                Ok(Some((held, claimer))) => {
                    self.hold(held.clone(), claimer);
                    held
                }
                Ok(None) => return true,
                Err(error) => {
                    tracing::warn!(run_id, error = %error, "a stored run could not be claimed to keep its end");
                    return true;
                }
            },
        };
        suspensions
            .keep_answer(run_id, user, &held, kept, &stored)
            .await;
        true
    }
}

/// One run's way to be stored and claimed while it asks (see the module's
/// docs).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Suspend<'a> {
    pub(crate) suspensions: &'a Suspensions,
    pub(crate) snapshot: &'a Snapshot,
    /// Whether the run has a row, set once it is stored (or, resumed, from
    /// the start), so only such a run keeps its answer; and the claim it
    /// keeps it under.
    pub(crate) stored: &'a RowHold,
    /// A resumed run's requests, as its sealed state lists them; empty for
    /// a run not resumed. One still open when its call is decided again
    /// stores the run waiting on all of them again ([`Suspend::store_again`]).
    pub(crate) waited: &'a [Waits],
    /// The run's floor at the call that asks (GAT-005), stored with the
    /// run: [`Suspend::with_floor`] sets it for that call.
    pub(crate) floor: &'a [String],
    /// Whether the surface the run came through offers `resume_run`: a
    /// script's run's always does; a one-call run's does in code mode and
    /// hybrid, and not in passthrough, where the same call resumes it. Its
    /// request's text says so (C of the architect's review of #396).
    pub(crate) resume_run: bool,
}

impl<'a> Suspend<'a> {
    /// A one-call run's claim's time to decide and send its call (rules 1
    /// and 2 of B of the architect's review of #396): `Ok(Some(ms))` while
    /// it has `ms` left, `Err` with the claim's lease end once it has none.
    /// Its claim's lease then still has the server's timeout and
    /// [`LEASE_GRACE_MS`] left, so the send, its record and the kept
    /// answer all fit in the lease, and no other claimer can take the run
    /// meanwhile. `Ok(None)` for a script's run, which a wall-time kill
    /// ends within its lease, and for a run that holds no claim.
    pub(crate) fn send_window(&self) -> Result<Option<u64>, u64> {
        if self.snapshot.call.is_none() {
            return Ok(None);
        }
        let Some(held) = self.stored.held() else {
            return Ok(None);
        };
        // The claim's time, plus the time before the send: the lease less
        // the server's timeout and the grace.
        let send_by = held
            .lease_until_ms
            .saturating_sub(self.snapshot.limits.duration_ms)
            .saturating_sub(LEASE_GRACE_MS)
            .saturating_add(CALL_PRE_SEND_MS);
        let now = self.suspensions.now_ms();
        if now > send_by {
            return Err(held.lease_until_ms);
        }
        Ok(Some(send_by - now))
    }

    /// The longest a claimed one-call run's send may wait for its answer:
    /// the server's timeout stored at the ask, which its claim's lease is
    /// measured by (N9 of the architect's review of #396 at `34b9457c`).
    /// The dispatcher bounds the send by it when the server's timeout now
    /// is longer (after a restart with another config), so the send always
    /// ends within the lease. `None` as for [`send_window`](Self::send_window).
    pub(crate) fn send_timeout(&self) -> Option<std::time::Duration> {
        self.snapshot.call.as_ref()?;
        self.stored.held()?;
        Some(std::time::Duration::from_millis(
            self.snapshot
                .limits
                .duration_ms
                .saturating_sub(CALL_PRE_SEND_MS),
        ))
    }

    /// This way to store the run, with `floor`, the run's floor at the call
    /// that asks (J2 of the delta re-review of #281).
    pub(crate) fn with_floor(self, floor: &'a [String]) -> Self {
        Self { floor, ..self }
    }

    /// Stores the run, waiting for `approval_id` at call `sequence`, with
    /// its request `request`, all or none (N1 of the re-check of #368). A
    /// run that cannot be stored stops with `journal_error`, and no request
    /// exists.
    pub(crate) async fn store(
        &self,
        approval_id: &str,
        sequence: u64,
        request: &ApprovalRow,
    ) -> Result<bool, ModelError> {
        self.store_all(
            &[Waits {
                approval_id: approval_id.to_owned(),
                sequence,
            }],
            std::slice::from_ref(request),
        )
        .await
    }

    /// Stores a resumed run again, its call's request `approval_id` found
    /// still open: waiting on every request it waited on, never on that
    /// one alone, so a run waiting on a batch's requests loses none (F7 of
    /// the re-check of #285). A run not resumed waits on `approval_id` at
    /// `sequence`. The request is in the store already.
    pub(crate) async fn store_again(
        &self,
        approval_id: &str,
        sequence: u64,
    ) -> Result<bool, ModelError> {
        if self.waited.iter().any(|w| w.approval_id == approval_id) {
            self.store_all(self.waited, &[]).await
        } else {
            self.store_all(
                &[Waits {
                    approval_id: approval_id.to_owned(),
                    sequence,
                }],
                &[],
            )
            .await
        }
    }

    /// Stores the run once, waiting on every call of `waits`, by sequence,
    /// with its new requests `requests`, all or none: a batch's asking
    /// calls, each with its own request (K4 of the review of #285).
    pub(crate) async fn store_all(
        &self,
        waits: &[Waits],
        requests: &[ApprovalRow],
    ) -> Result<bool, ModelError> {
        self.put(waits, requests, false).await
    }

    /// Stores the run waiting for its script's plan (APP-001, #397), with
    /// the plan's request `request`, all or none, before the request goes
    /// out: no worker ran it yet, and it starts once the plan is approved.
    /// A run that cannot be stored stops with `journal_error`, and no
    /// request exists.
    pub(crate) async fn store_plan(&self, request: &ApprovalRow) -> Result<bool, ModelError> {
        let waits = [Waits {
            approval_id: request.approval_id.clone(),
            sequence: PLAN_SEQUENCE,
        }];
        self.put(&waits, std::slice::from_ref(request), true).await
    }

    /// [`store_all`](Self::store_all), for a plan's wait when `plan`.
    /// `false`, and nothing stored, when the run is stored already and its
    /// row is no longer under this runner's claim (#435, part 1): another
    /// claimer runs or ended the run, and this one stops there.
    async fn put(
        &self,
        waits: &[Waits],
        requests: &[ApprovalRow],
        plan: bool,
    ) -> Result<bool, ModelError> {
        // The run's floor at the call that asks (GAT-005, J2), stored with
        // the run.
        let mut snapshot = self.snapshot.clone();
        snapshot.floor = self.floor.to_vec();
        let held = self.stored.held();
        let runner = self
            .stored
            .runner(&self.suspensions.journal, &snapshot.run_id);
        let by = (&runner, held.as_ref());
        let stored = self
            .suspensions
            .put(&snapshot, waits, requests, plan, by)
            .await
            .map_err(|error| {
                tracing::warn!(run_id = %self.snapshot.run_id, error = %error, "a run waiting for approval could not be stored");
                if error.is_unstorable() {
                    // The store's own check of a request's row, the last
                    // line of #588: the arguments are refused, and the
                    // store did not fail.
                    return crate::approvals::ArgumentsRefused::Unstorable
                        .error("The run stopped before it asked for approval")
                        .details(json!({"run_id": self.snapshot.run_id}));
                }
                not_stored(&self.snapshot.run_id)
            })?;
        let is_stored = stored.is_some();
        if let Some(stored) = stored {
            self.stored.set_stored(stored);
        } else {
            tracing::warn!(
                run_id = %self.snapshot.run_id,
                "another claim took the run before it was stored again; nothing is stored here"
            );
        }
        Ok(is_stored)
    }

    /// Whether the run may journal its end now (rule 3 of B of the
    /// architect's review of #396): [`RowHold::ending`].
    pub(crate) async fn ending(&self) -> bool {
        self.stored
            .ending(self.suspensions, &self.snapshot.run_id)
            .await
    }

    /// Keeps the run's final answer and the taint it carries for every
    /// later `resume_run`, when the run has a row, once its end is stored
    /// ([`RowHold::keep_end`]). `false`, and nothing kept, when another
    /// claim took the run before its end was stored.
    #[must_use = "a run whose claim was lost answers as `lost_claim` does"]
    pub(crate) async fn answered(&self, kept: &Kept) -> bool {
        self.stored
            .keep_end(
                self.suspensions,
                &self.snapshot.run_id,
                &self.snapshot.user,
                kept,
            )
            .await
    }

    /// Claims the stored run for `approval_id`: `Ok(true)` once, for the
    /// live run whose answer came within the short wait; `Ok(false)` when
    /// a resume on any replica claimed it first. `Err` when the store
    /// cannot tell: the run was not claimed here, and is not known to be
    /// claimed elsewhere, so it stays stored for its next continuation (D
    /// of the review of #419).
    pub(crate) async fn claim(&self, approval_id: &str) -> Result<bool, StoreError> {
        // Its own claim, of the row it stored: it carries the deadline it
        // stored the row with (#589).
        let own_live = self.stored.stored_here().map(|stored| stored.live_until_ms);
        let taken = match own_live {
            Some(live) => {
                let journal = &self.suspensions.journal;
                let runner = self.stored.runner(journal, &self.snapshot.run_id);
                self.suspensions.take_own(runner, approval_id, live).await
            }
            None => {
                self.suspensions
                    .take(&self.snapshot.run_id, approval_id)
                    .await
            }
        };
        taken
            .map(|taken| {
                // The run's end is kept under this claim (rule 3 of B).
                taken
                    .map(|(row, claimer)| self.stored.hold(row.held(), claimer))
                    .is_some()
            })
            .inspect_err(|error| {
                tracing::warn!(run_id = %self.snapshot.run_id, error = %error, "a stored run could not be claimed");
            })
    }

    /// How long the run keeps its worker while it waits.
    pub(crate) fn short_wait(&self) -> Duration {
        self.suspensions.short_wait()
    }

    /// Whether the run is stored waiting with no live wait: its short wait
    /// is 0 s, so its worker goes back as soon as it asks, and its client
    /// is told it waits only once its row is free (#405).
    pub(crate) fn stores_at_once(&self) -> bool {
        self.short_wait().is_zero()
    }

    /// The run's live wait for a person: its short wait, or until `serve`
    /// stops (#383). It is counted from when the run was stored, as the
    /// row's `live_until_ms` is, so a request that is slow to go out never
    /// makes the wait outlive that hold (#630).
    pub(crate) fn live_wait(&self) -> LiveWait {
        let from = self
            .stored
            .stored_here()
            .map_or_else(std::time::Instant::now, |stored| stored.stored_at);
        self.suspensions.live_wait(from + self.short_wait())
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

/// `journal_error`: the record of a plan's answer is not in its run's
/// chain as the store holds it, or the store could not count it, so the
/// answer is not counted and the run neither goes on nor ends here
/// (APP-008; the delta read of #444 at `4d07f52c`). The run is left to its
/// lease: a later continuation writes the record if the chain lacks it,
/// and counts it.
pub(crate) fn record_unstored(run_id: &str) -> ModelError {
    ModelError::new(
        ErrorCode::JournalError,
        "callgate could not store the record of the plan's answer, read it back, or count it, so it did not go on with the run or end it.",
        "A plan's answer counts, and its run goes on or ends, only once its record is stored and the answer counted.",
        "Try again later; if it keeps failing, tell the user the journal is unavailable.",
    )
    .details(json!({"run_id": run_id}))
}

/// `journal_error`: the records of the call sites that refused a script at
/// its preview are not all in its run's chain, so the run does not end
/// `denied` as if they were (#510). The script never runs.
pub(crate) fn refusal_unstored(run_id: &str) -> ModelError {
    ModelError::new(
        ErrorCode::JournalError,
        "callgate could not store the record of the calls that refused the script, so the run stopped before the script ran.",
        "A script is refused by the policy only with what refused it in the journal, and none of its calls was sent.",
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

/// The cause a stored run whose request has no approval row ends with
/// (#462), in its `run_finished` and in its answer's `details`.
pub(crate) const REQUEST_MISSING: &str = "request_missing";

/// `journal_error`, cause `request_missing`: a request the stored run
/// waits on has no row in the approvals store (an outside edit, or a store
/// partly restored), so the run is not resumed and nothing is sent (#462).
pub(crate) fn request_missing(run_id: &str) -> ModelError {
    ModelError::new(
        ErrorCode::JournalError,
        "callgate could not find an approval request of the stored run, so the run stopped.",
        "A stored run whose approval request is not in the store is never resumed, and none \
         of its remaining calls is sent.",
        "Tell the user an approval request of this run is missing from the store.",
    )
    .details(json!({"run_id": run_id, "cause": REQUEST_MISSING}))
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
        "`resume_run` continues only a run of yours that was reported as waiting for a person's \
         approval: a script's run from `execute_code`, or a call that answered `approval_pending`.",
        "Use the `run_id` that `approval_pending` or the approval request named (the user can \
         also find it with `callgate runs list`), or call `resume_run` with no `run_id` to list \
         this conversation's runs; to run a script again, submit it with `execute_code`, and to \
         make a call again, make it as before.",
    )
}

/// `unknown_run`, for the same direct call made again (#390) whose waiting
/// run went while the call looked for it (D of the architect's review of
/// #396): the call named no run, so the text names none, and says the
/// call can be made again.
pub(crate) fn call_run_gone() -> ModelError {
    ModelError::new(
        ErrorCode::UnknownRun,
        "The run this call waited in is gone, so it was not resumed.",
        "It ended, or was removed, while this call looked for it; nothing was sent.",
        "Make the call again: it is a new call, and asks for approval again if the policy asks.",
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
        again_in(
            &format!("Call `resume_run` with run_id \"{run_id}\" again"),
            retry_after_ms,
        ),
    )
    .details(json!({"run_id": run_id, "retry_after_ms": retry_after_ms}))
}

/// `run_resuming`, for a one-call run (#390; D of the architect's review
/// of #396): another resume holds run `run_id`'s claim, or this one ran
/// out of time to send its call (B), for `retry_after_ms` more. The same
/// call again resumes the run on every surface, so the text names that,
/// and not `resume_run`, which passthrough does not offer.
pub(crate) fn resuming_call(run_id: &str, retry_after_ms: u64) -> ModelError {
    ModelError::new(
        ErrorCode::RunResuming,
        format!(
            "Run {run_id}'s call was not sent from here: another resume holds it, or this one \
             ran out of time to send it."
        ),
        "A call that waited for approval is sent by one resume at a time, and only within a \
         bounded time of being claimed, so it is never sent twice.",
        // A claim given back frees the run at once (N4 of the architect's
        // review of #396).
        again_in("Make the same call again", retry_after_ms),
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
        again_in(
            &format!("Call `resume_run` with run_id \"{run_id}\" again"),
            retry_after_ms,
        ),
    )
    .details(json!({"run_id": run_id, "retry_after_ms": retry_after_ms}))
}

/// `run_resuming` for script run `run_id`, whose claimer had no worker by
/// the end of its pre-run window and did not start it (L of the
/// architect's review of #396 at `721a8899`): `retry_after_ms` is 0 once
/// its row was given back, so a resume may claim it at once.
pub(crate) fn not_started(run_id: &str, retry_after_ms: u64) -> ModelError {
    ModelError::new(
        ErrorCode::RunResuming,
        format!("Run {run_id} was not resumed: no worker was free to run it in time."),
        "A resumed run starts only within a bounded time of being claimed, so it never runs \
         past its claim; nothing was run or sent from here.",
        again_in(
            &format!("Call `resume_run` with run_id \"{run_id}\" again"),
            retry_after_ms,
        ),
    )
    .details(json!({"run_id": run_id, "retry_after_ms": retry_after_ms}))
}

/// [`still_runs`] for one-call run `run_id` (D of the architect's review of
/// #396): the same call again resumes it on every surface, so the text
/// names that, and not `resume_run`, which passthrough does not offer.
pub(crate) fn still_runs_call(run_id: &str, retry_after_ms: u64) -> ModelError {
    ModelError::new(
        ErrorCode::RunResuming,
        format!("Run {run_id}'s call is still running in a callgate process."),
        "A call that still runs is not resumed or ended from here; nothing more was sent from \
         here.",
        again_in("Make the same call again", retry_after_ms),
    )
    .details(json!({"run_id": run_id, "retry_after_ms": retry_after_ms}))
}

/// The last sentence of a `run_resuming` text: `again` ("Make the same
/// call again", or "Call `resume_run` with run_id … again"), then the wait
/// of `retry_after_ms` in whole seconds, rounded up, then "to get its
/// result." It names no time at 0, and says "in 1 second" for one (point
/// 2 of the architect's ruling on #396, 8006709357). The wait itself is in
/// `details.retry_after_ms`.
pub(crate) fn again_in(again: &str, retry_after_ms: u64) -> String {
    match retry_after_ms.div_ceil(1000) {
        0 => format!("{again} to get its result."),
        1 => format!("{again} in 1 second to get its result."),
        seconds => format!("{again} in {seconds} seconds to get its result."),
    }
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

/// `approval_pending` for one-call run `run_id`, a direct or passthrough
/// call to the tool the model named `name` that waits for a person past
/// the short wait (#390): as [`pending`], with the same three `details`.
/// `next` names how to resume it on the surface that answers: `resume_run`
/// where it is offered (`resume_run`), else the same call again, which the
/// passthrough surface resumes it by. Either way the call is sent once.
pub(crate) fn pending_call(
    run_id: &str,
    approval_id: &str,
    expires_at_ms: u64,
    name: &str,
    resume_run: bool,
) -> ModelError {
    let expires_at = crate::runs::rfc3339(expires_at_ms).unwrap_or_default();
    // The model's own name, quoted only when it is whole, as a refusal
    // quotes it (#147 review).
    let named = if crate::calls::quotable(name) {
        format!("`{name}`")
    } else {
        "the tool".to_owned()
    };
    let then = if resume_run {
        format!(
            "call `resume_run` with run_id \"{run_id}\", or make the same call again in this \
             conversation"
        )
    } else {
        format!("call {named} again with the same arguments in this conversation")
    };
    ModelError::new(
        ErrorCode::ApprovalPending,
        format!(
            "The call to {named} is waiting for a person to approve it (approval \
             {approval_id}, run {run_id}), and it was not sent."
        ),
        "The policy asks a person before this call and nobody has answered yet, so the call \
         is stored until the request is answered or expires.",
        format!(
            "Ask the user to answer it (`callgate approvals approve {approval_id}` or \
             `callgate approvals deny {approval_id}`), then {then}; it is sent once, when it \
             is approved."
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

/// `approval_pending` for run `run_id`, stored while its plan waits for
/// request `approval_id` (APP-001, #397): [`pending`]'s `details`, and a
/// text that says the script has not run yet, so nothing of it is made
/// again either way.
pub(crate) fn plan_pending(run_id: &str, approval_id: &str, expires_at_ms: u64) -> ModelError {
    let expires_at = crate::runs::rfc3339(expires_at_ms).unwrap_or_default();
    ModelError::new(
        ErrorCode::ApprovalPending,
        format!(
            "Run {run_id} is waiting for a person to approve its script's plan (approval \
             {approval_id}), and the script has not run yet."
        ),
        "The policy asks a person before some of the script's calls, so the plan of all its \
         calls was sent for approval before any of them is made; nobody has answered yet, so \
         the run is stored until the request is answered or expires.",
        format!(
            "Ask the user to answer it (`callgate approvals approve {approval_id}` or \
             `callgate approvals deny {approval_id}`), then call `resume_run` with run_id \
             \"{run_id}\"; once approved, the script runs under the plan."
        ),
    )
    .details(json!({
        "approval_id": approval_id,
        "run_id": run_id,
        "expires_at": expires_at,
    }))
}

/// [`plan_pending`] as the tool result a client gets.
pub(crate) fn plan_waiting(run_id: &str, approval_id: &str, expires_at_ms: u64) -> CallToolResult {
    callgate_mcp::error_result(&plan_pending(run_id, approval_id, expires_at_ms))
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
        // A run stored while its plan waits (#397): its one request.
        [one] if one.sequence == PLAN_SEQUENCE => {
            return plan_pending(run_id, &one.approval_id, one.expires_at_ms);
        }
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
/// `CALLGATE_TEST_STORE=fail:unclaimed`: listing the runs not claimed (the
/// start's sweep) fails.
/// `CALLGATE_TEST_STORE=fail:release` (#383, criterion 4): every
/// `not_running` fails, so a test sees a run that cannot be released.
#[cfg(feature = "test-hooks")]
fn failing(store: Arc<dyn SuspendedStore>) -> Arc<dyn SuspendedStore> {
    let named = std::env::var("CALLGATE_TEST_STORE").ok();
    match named.as_deref() {
        Some("fail:put_suspended") => Arc::new(FailingPut(store, Fails::Put)),
        Some("fail:unclaimed") => Arc::new(FailingPut(store, Fails::Unclaimed)),
        Some("fail:release") => Arc::new(FailingPut(store, Fails::Release)),
        _ => store,
    }
}

#[cfg(not(feature = "test-hooks"))]
fn failing(store: Arc<dyn SuspendedStore>) -> Arc<dyn SuspendedStore> {
    store
}

/// A store whose `put_suspended`, `unclaimed` or `not_running` fails
/// (test-hooks builds only).
#[cfg(feature = "test-hooks")]
struct FailingPut(Arc<dyn SuspendedStore>, Fails);

/// What a [`FailingPut`] fails.
#[cfg(feature = "test-hooks")]
#[derive(PartialEq, Eq)]
enum Fails {
    /// Storing a waiting run.
    Put,
    /// Listing the runs not claimed (the start's sweep).
    Unclaimed,
    /// Releasing a run (`not_running`, #383 criterion 4).
    Release,
}

#[cfg(feature = "test-hooks")]
#[async_trait::async_trait]
impl SuspendedStore for FailingPut {
    async fn put_suspended(&self, row: &SuspendedRow) -> Result<bool, StoreError> {
        if self.1 == Fails::Put {
            return Err(StoreError::new("put_suspended fails (CALLGATE_TEST_STORE)"));
        }
        self.0.put_suspended(row).await
    }

    async fn store_waiting(
        &self,
        row: &SuspendedRow,
        script: Option<&SuspendedScript>,
        approvals: &[ApprovalRow],
    ) -> Result<bool, StoreError> {
        if self.1 == Fails::Put {
            return Err(StoreError::new("put_suspended fails (CALLGATE_TEST_STORE)"));
        }
        self.0.store_waiting(row, script, approvals).await
    }

    async fn suspended(&self, run_id: &str) -> Result<Option<SuspendedRow>, StoreError> {
        self.0.suspended(run_id).await
    }

    async fn unclaimed(
        &self,
        now_ms: u64,
        after: &str,
        limit: u32,
    ) -> Result<Vec<SuspendedRow>, StoreError> {
        if self.1 == Fails::Unclaimed {
            return Err(StoreError::new("unclaimed fails (CALLGATE_TEST_STORE)"));
        }
        self.0.unclaimed(now_ms, after, limit).await
    }

    async fn delete_suspended(&self, run_id: &str, held: &Held) -> Result<bool, StoreError> {
        self.0.delete_suspended(run_id, held).await
    }

    async fn not_running(
        &self,
        run_id: &str,
        approval_id: &str,
        mark: &[u8],
    ) -> Result<(), StoreError> {
        if self.1 == Fails::Release {
            return Err(StoreError::new("not_running fails (CALLGATE_TEST_STORE)"));
        }
        self.0.not_running(run_id, approval_id, mark).await
    }

    async fn claim_suspended(
        &self,
        run_id: &str,
        approval_id: &str,
        claim: &Claim,
    ) -> Result<Option<(SuspendedRow, bool)>, StoreError> {
        self.0.claim_suspended(run_id, approval_id, claim).await
    }

    async fn claim_to_end(&self, run_id: &str, claim: &Claim) -> Result<bool, StoreError> {
        self.0.claim_to_end(run_id, claim).await
    }

    async fn names_in_force(&self, id: &str, now_ms: u64) -> Result<bool, StoreError> {
        self.0.names_in_force(id, now_ms).await
    }

    async fn claim_to_end_unless_live(
        &self,
        run_id: &str,
        claim: &Claim,
    ) -> Result<bool, StoreError> {
        self.0.claim_to_end_unless_live(run_id, claim).await
    }

    async fn give_back(&self, run_id: &str, held: &Held) -> Result<bool, StoreError> {
        self.0.give_back(run_id, held).await
    }

    async fn end_lease(&self, run_id: &str, held: &Held) -> Result<bool, StoreError> {
        self.0.end_lease(run_id, held).await
    }

    async fn widen_claim(
        &self,
        run_id: &str,
        held: &Held,
        wall_ms: u64,
        lease_until_ms: u64,
    ) -> Result<bool, StoreError> {
        self.0
            .widen_claim(run_id, held, wall_ms, lease_until_ms)
            .await
    }

    async fn put_answer(
        &self,
        run_id: &str,
        sealed: &[u8],
        held: &Held,
    ) -> Result<bool, StoreError> {
        self.0.put_answer(run_id, sealed, held).await
    }

    async fn put_script(&self, script: &SuspendedScript) -> Result<(), StoreError> {
        self.0.put_script(script).await
    }

    async fn waiting_scripts(
        &self,
        user: &str,
        conversation: &str,
        script_mac: &str,
    ) -> Result<Vec<String>, StoreError> {
        self.0.waiting_scripts(user, conversation, script_mac).await
    }

    async fn refused_scripts(
        &self,
        user: &str,
        conversation: &str,
        script_mac: &str,
    ) -> Result<Vec<String>, StoreError> {
        self.0.refused_scripts(user, conversation, script_mac).await
    }

    async fn take_kept(&self, run_id: &str, answer: &[u8]) -> Result<bool, StoreError> {
        self.0.take_kept(run_id, answer).await
    }

    async fn put_refusal(
        &self,
        run_id: &str,
        sealed: &[u8],
        until_ms: u64,
        held: &Held,
    ) -> Result<bool, StoreError> {
        self.0.put_refusal(run_id, sealed, until_ms, held).await
    }

    async fn refusals_due(&self, now_ms: u64, limit: u32) -> Result<Vec<String>, StoreError> {
        self.0.refusals_due(now_ms, limit).await
    }

    async fn set_refusal_end(&self, run_id: &str, until_ms: Option<u64>) -> Result<(), StoreError> {
        self.0.set_refusal_end(run_id, until_ms).await
    }

    async fn conversation_runs(
        &self,
        user: &str,
        conversation: &str,
        limit: u32,
    ) -> Result<Vec<ConversationRun>, StoreError> {
        self.0.conversation_runs(user, conversation, limit).await
    }

    async fn put_join(&self, join: &SuspendedJoin) -> Result<(), StoreError> {
        self.0.put_join(join).await
    }

    async fn joins(&self, run_id: &str) -> Result<Vec<SuspendedJoin>, StoreError> {
        self.0.joins(run_id).await
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use callgate_journal::{JournalConfig, MemoryStore};
    use rmcp::model::ContentBlock;

    use super::*;

    /// #462: a stored run whose request has no approval row ends with
    /// errors.md's fourth `journal_error` example, to the byte, and its
    /// cause in `details`.
    #[test]
    fn app_006_a_request_with_no_approval_row_is_errors_md_golden() {
        let error = request_missing("run_01J9ZX4Q7R2M8N3P5T6V7W8X9Y");
        eprintln!("GOLDEN journal_error (request missing)\n{}", error.text());
        assert_eq!(error.text(), errors_md_example("journal_error", 4));
        assert_eq!(
            error.details_value().expect("details"),
            &json!({"run_id": "run_01J9ZX4Q7R2M8N3P5T6V7W8X9Y", "cause": "request_missing"})
        );
    }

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

    /// #397: a run stored while its plan waits answers `approval_pending`
    /// for the plan, as errors.md shows it: the script has not run, and
    /// `resume_run` runs it once the plan is approved. Its `details` are a
    /// call's, and every path that answers it (the wait, a resume, a join)
    /// reads the plan's sequence from the sealed waits.
    #[test]
    fn app_001_a_stored_plan_waits_approval_pending_names_its_plan() {
        let open = [Open {
            approval_id: "apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P".to_owned(),
            sequence: PLAN_SEQUENCE,
            expires_at_ms: 1_795_524_000_000,
        }];
        let run_id = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
        let error = pending_all(run_id, &open);
        let text = error.text();
        eprintln!("GOLDEN approval_pending (plan)\n{text}");
        assert_eq!(text, errors_md_example("approval_pending", 3));
        assert_eq!(
            error.details_value(),
            pending(run_id, &open[0].approval_id, open[0].expires_at_ms).details_value()
        );
        assert_eq!(
            plan_pending(run_id, &open[0].approval_id, open[0].expires_at_ms).text(),
            text
        );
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

    /// The stub parameter names of `svc.send`: `name` is `from`.
    fn send_parameters(name: &str) -> BTreeMap<String, Vec<(String, String)>> {
        BTreeMap::from([(
            "svc.send".to_owned(),
            vec![(name.to_owned(), "from".to_owned())],
        )])
    }

    /// #399, criterion 1: a stored run keeps the parameter names its stubs
    /// were written with, and its resume maps a call's keywords with them,
    /// not with the names a run starting now would get.
    #[test]
    fn typ_001_a_stored_run_keeps_its_parameter_names() {
        let request = RunRequest::new("run_01", Language::Python, "svc.send(from_='a')\n")
            .tools(
                "# stubs\n",
                vec![("svc.send".to_owned(), "svc.send".to_owned())],
            )
            .parameters(send_parameters("from_"));
        let snapshot = Snapshot::of(&request, "local", None);
        let stored: Snapshot =
            serde_json::from_value(serde_json::to_value(&snapshot).expect("a snapshot serializes"))
                .expect("a stored snapshot opens");
        assert_eq!(stored, snapshot);
        assert_eq!(
            stored.request_with(&send_parameters("from_2")).parameters,
            send_parameters("from_")
        );
    }

    /// #399, criterion 9: a run stored before snapshots kept parameter
    /// names resumes with the names a run starting now gets. It recorded
    /// its calls under the stub's names, so its replay diverges at the first
    /// call to a renamed parameter, and nothing is sent with other
    /// arguments.
    #[test]
    fn typ_001_a_run_stored_before_parameter_names_were_kept_maps_with_todays() {
        let mut stored = serde_json::to_value(snapshot()).expect("a snapshot serializes");
        let fields = stored.as_object_mut().expect("an object");
        assert!(fields.remove("parameters").is_some(), "{fields:?}");
        let old: Snapshot = serde_json::from_value(stored).expect("an older snapshot opens");
        assert_eq!(
            old.request_with(&send_parameters("from_")).parameters,
            send_parameters("from_")
        );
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

    /// The stress run of #291 at `8f871d14`: a resume that finds its run
    /// being ended here waits until every end of it under way is done, and
    /// no longer than its bound. A run with no end under way, or another
    /// run, is not waited for.
    #[tokio::test]
    async fn app_008_a_resume_waits_for_each_end_of_its_run_under_way_here() {
        let store = Arc::new(MemoryStore::new());
        let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
        let suspensions = Suspensions::new(
            store,
            Arc::new(ResultKey::new([3; 32])),
            journal,
            Duration::ZERO,
        );
        let far = suspensions.now_ms() + 60_000;
        assert!(
            !suspensions.ended_here("run_01", far).await,
            "none under way"
        );

        let first = suspensions.ending_here("run_01");
        let second = suspensions.ending_here("run_01");
        assert!(!suspensions.ended_here("run_02", far).await, "another run");
        let waited = async {
            let started = std::time::Instant::now();
            assert!(suspensions.ended_here("run_01", far).await);
            started.elapsed()
        };
        let ends = async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(first);
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(second);
        };
        let (elapsed, ()) = tokio::join!(waited, ends);
        assert!(
            elapsed >= Duration::from_millis(200),
            "it did not wait for both ends: {elapsed:?}"
        );
        assert!(!suspensions.ended_here("run_01", far).await, "both done");

        let _stuck = suspensions.ending_here("run_03");
        let started = std::time::Instant::now();
        assert!(
            suspensions
                .ended_here("run_03", suspensions.now_ms() + 100)
                .await
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "it waited past its bound: {:?}",
            started.elapsed()
        );
    }

    /// Runs stored in memory, their scripts keyed under the result key
    /// `result_key`'s script key.
    fn keyed(result_key: [u8; 32]) -> (Arc<MemoryStore>, Suspensions) {
        let store = Arc::new(MemoryStore::new());
        let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
        let suspensions = Suspensions::new(
            store.clone(),
            Arc::new(ResultKey::new(result_key)),
            journal,
            Duration::ZERO,
        )
        .scripts_keyed(Some(script_key(&result_key)));
        (store, suspensions)
    }

    /// A clock stopped at its milliseconds since 1970.
    #[derive(Debug)]
    struct At(u64);

    impl Clock for At {
        fn now(&self) -> Result<std::time::SystemTime, String> {
            Ok(std::time::SystemTime::UNIX_EPOCH + Duration::from_millis(self.0))
        }
    }

    /// L4 of the architect's review of #396 at `721a8899`: the claim of a
    /// script's row, for its replay, or of a row waiting for its plan, for
    /// the plan's continuation, has a lease of its claim's time, plus the
    /// time before its run starts ([`RESUME_PRE_RUN_MS`]), plus the run's
    /// wall time, plus [`LEASE_GRACE_MS`]. A one-call run's lease is as
    /// before: its claim's time, plus its call's wall time, which holds its
    /// own time before the send, plus the grace.
    #[tokio::test]
    async fn app_006_l4_a_script_claims_lease_has_its_pre_run_window() {
        const NOW: u64 = 1_935_817_689_000;
        for plan in [false, true] {
            let (_, suspensions) = keyed([3; 32]);
            let suspensions = suspensions.clocked(Arc::new(At(NOW)));
            let snapshot = snapshot();
            let stored = RowHold::new();
            let suspend = Suspend {
                suspensions: &suspensions,
                snapshot: &snapshot,
                stored: &stored,
                waited: &[],
                floor: &[],
                resume_run: true,
            };
            let asked = request("apr_1", "run_01");
            if plan {
                suspend.store_plan(&asked).await.expect("stored");
            } else {
                suspend.store("apr_1", 2, &asked).await.expect("stored");
            }
            let (row, _claimer) = suspensions
                // The run's own claim, with the deadline it stored the row
                // with (#589).
                .take_own(
                    suspensions.journal.claimer("run_01"),
                    "apr_1",
                    stored.stored_here().expect("stored").live_until_ms,
                )
                .await
                .expect("take")
                .expect("claimed");
            assert_eq!(
                row.lease_until_ms,
                NOW + RESUME_PRE_RUN_MS + snapshot.limits.duration_ms + LEASE_GRACE_MS,
                "plan: {plan}"
            );
        }
        let (_, suspensions) = keyed([3; 32]);
        let suspensions = suspensions.clocked(Arc::new(At(NOW)));
        let call = StoredCall {
            mode: "direct".to_owned(),
            name: "svc.refund".to_owned(),
            server: "svc".to_owned(),
            tool: "refund".to_owned(),
            arguments: json!({"order": "o-1"}),
        };
        let key = suspensions.call_mac(&call.full_name(), &call.arguments);
        let one_call =
            Snapshot::of_call("run_01", "local", Some("conv-1"), call, 90_000).script(key, false);
        let stored = RowHold::new();
        let suspend = Suspend {
            suspensions: &suspensions,
            snapshot: &one_call,
            stored: &stored,
            waited: &[],
            floor: &[],
            resume_run: true,
        };
        suspend
            .store("apr_1", 1, &request("apr_1", "run_01"))
            .await
            .expect("stored");
        let (row, _claimer) = suspensions
            // The run's own claim, with the deadline it stored the row
            // with (#589).
            .take_own(
                suspensions.journal.claimer("run_01"),
                "apr_1",
                stored.stored_here().expect("stored").live_until_ms,
            )
            .await
            .expect("take")
            .expect("claimed");
        assert_eq!(row.lease_until_ms, NOW + 90_000 + LEASE_GRACE_MS);
    }

    /// #341, criterion 2: a script's MAC is keyed (another result key gives
    /// another), is not the script's plain hash, and is the same for the
    /// same decoded script; the script key is not the result key.
    #[tokio::test]
    async fn app_006_a_scripts_mac_is_keyed_and_never_the_script() {
        let code = "svc.ping()\nsvc.refund(order='o-1')\n";
        let (_, one) = keyed([3; 32]);
        let (_, two) = keyed([4; 32]);
        let mac = one.script_mac(code).expect("a key");
        assert_eq!(mac.len(), 64);
        assert_eq!(one.script_mac(code), Some(mac.clone()));
        assert_ne!(two.script_mac(code), Some(mac.clone()));
        assert_ne!(one.script_mac("svc.ping()\n"), Some(mac.clone()));
        let plain: String = <sha2::Sha256 as sha2::Digest>::digest(code.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_ne!(mac, plain);
        assert!(!mac.contains("svc"));
        assert_ne!(script_key(&[3; 32]), [3; 32]);
        let store = Arc::new(MemoryStore::new());
        let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
        let unkeyed = Suspensions::new(
            store,
            Arc::new(ResultKey::new([3; 32])),
            journal,
            Duration::ZERO,
        );
        assert_eq!(unkeyed.script_mac(code), None, "no key, no MAC");
    }

    /// A pending request `approval_id` of run `run_id`, as a store holds it.
    fn request(approval_id: &str, run_id: &str) -> ApprovalRow {
        ApprovalRow {
            approval_id: approval_id.to_owned(),
            run_id: run_id.to_owned(),
            user: "local".to_owned(),
            kind: "call".to_owned(),
            text: "a request".to_owned(),
            created_ms: 0,
            expires_at_ms: u64::MAX,
            items: Vec::new(),
            state: callgate_journal::ApprovalState::Pending,
            tokens: std::collections::BTreeMap::new(),
            approver: None,
            channel: None,
            decided_ms: None,
        }
    }

    /// #341: a stored run keeps its script key with its row, from its
    /// snapshot, stored with its request; one with no conversation or no
    /// MAC keeps none.
    #[tokio::test]
    async fn app_006_a_stored_run_keeps_its_script_key() {
        let (store, suspensions) = keyed([3; 32]);
        let mac = suspensions.script_mac("print(1)\n");
        let unscripted = snapshot();
        let snapshot = unscripted.clone().script(mac.clone(), false);
        let stored = RowHold::new();
        let suspend = Suspend {
            suspensions: &suspensions,
            snapshot: &snapshot,
            stored: &stored,
            waited: &[],
            floor: &[],
            resume_run: true,
        };
        // With its request, in one write (N1 of the re-check of #368).
        suspend
            .store("apr_1", 2, &request("apr_1", &snapshot.run_id))
            .await
            .expect("stored");
        let found = suspensions
            .waiting_scripts("local", "conv-1", mac.as_deref().expect("mac"))
            .await
            .expect("read");
        assert_eq!(found, std::slice::from_ref(&snapshot.run_id));
        let row = store
            .suspended(&snapshot.run_id)
            .await
            .expect("read")
            .expect("row");
        let opened = suspensions.open(&row).expect("opens");
        assert_eq!(opened.snapshot.script_mac, mac, "sealed with the row");

        let (_, plain) = keyed([3; 32]);
        let suspend = Suspend {
            suspensions: &plain,
            snapshot: &unscripted,
            stored: &stored,
            waited: &[],
            floor: &[],
            resume_run: true,
        };
        suspend
            .store("apr_1", 2, &request("apr_1", &unscripted.run_id))
            .await
            .expect("stored");
        let none = plain
            .conversation_runs("local", "conv-1", 16)
            .await
            .expect("read");
        assert!(none.is_empty(), "{none:?}");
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
        let stored = RowHold::new();
        let suspend = Suspend {
            suspensions: &suspensions,
            snapshot: &snapshot,
            stored: &stored,
            waited: &[],
            floor: &[],
            resume_run: true,
        };
        suspend
            .store("apr_1", 2, &request("apr_1", "run_01"))
            .await
            .expect("stored");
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
        assert_eq!(suspend.claim("apr_1").await, Ok(true));
        assert_eq!(suspend.claim("apr_1").await, Ok(false));
        // Its answer is kept for every later resume, with the taint it
        // carries (GAT-005, J1 of the delta re-review of #281).
        let answer = Kept {
            answer: CallToolResult::success(vec![ContentBlock::text("done")]),
            taint: vec!["untrusted".to_owned()],
            refused_until_ms: None,
        };
        assert!(suspend.answered(&answer).await, "the claim holds the row");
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

    /// #390, criterion 6: a call's key is keyed (another result key gives
    /// another), is the same for the same tool with the same canonical
    /// arguments however they were written, differs for another tool or
    /// other arguments, never matches a script's MAC over the same text,
    /// and is neither the arguments nor their plain hash.
    #[tokio::test]
    async fn app_002_a_calls_key_is_keyed_canonical_and_never_its_arguments() {
        let (_, one) = keyed([3; 32]);
        let (_, two) = keyed([4; 32]);
        let arguments = json!({"order": "o-1", "pin": "4928"});
        let key = one.call_mac("svc.refund", &arguments).expect("a key");
        assert_eq!(key.len(), 64);
        let reordered: serde_json::Value =
            serde_json::from_str(r#"{ "pin" : "4928", "order":"o\u002d1" }"#).expect("json");
        assert_eq!(one.call_mac("svc.refund", &reordered), Some(key.clone()));
        assert_ne!(two.call_mac("svc.refund", &arguments), Some(key.clone()));
        assert_ne!(one.call_mac("svc.send", &arguments), Some(key.clone()));
        assert_ne!(
            one.call_mac("svc.refund", &json!({"order": "o-1", "pin": "4929"})),
            Some(key.clone())
        );
        let canonical = callgate_gate::canonical_json(&arguments);
        assert_ne!(one.script_mac(&canonical), Some(key.clone()));
        let plain: String = <sha2::Sha256 as sha2::Digest>::digest(canonical.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_ne!(key, plain);
        assert!(!key.contains("4928"));
        let store = Arc::new(MemoryStore::new());
        let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
        let unkeyed = Suspensions::new(
            store,
            Arc::new(ResultKey::new([3; 32])),
            journal,
            Duration::ZERO,
        );
        assert_eq!(unkeyed.call_mac("svc.refund", &arguments), None);
    }

    /// #390: a one-call run is stored with its call sealed in its state,
    /// and opens to the same call; its row holds neither its arguments nor
    /// its tool's name in the clear. A script's state, which has no call,
    /// is written without the field, so a run stored before #390 opens.
    #[tokio::test]
    async fn app_002_a_one_call_run_opens_to_its_call() {
        let (_, suspensions) = keyed([3; 32]);
        let call = StoredCall {
            mode: "direct".to_owned(),
            name: "svc.refund".to_owned(),
            server: "svc".to_owned(),
            tool: "refund".to_owned(),
            arguments: json!({"order": "o-1", "pin": "pin-of-the-order"}),
        };
        let key = suspensions.call_mac(&call.full_name(), &call.arguments);
        let one_call = Snapshot::of_call("run_01", "local", Some("conv-1"), call.clone(), 30_000)
            .script(key.clone(), false);
        let stored = RowHold::new();
        let suspend = Suspend {
            suspensions: &suspensions,
            snapshot: &one_call,
            stored: &stored,
            waited: &[],
            floor: &[],
            resume_run: true,
        };
        suspend
            .store("apr_1", 1, &request("apr_1", "run_01"))
            .await
            .expect("stored");
        let row = suspensions
            .peek("run_01")
            .await
            .expect("peek")
            .expect("row");
        let shown = format!("{row:?}");
        // A word, never digits: the row's text also holds `live_until_ms`, a
        // clock value, and the sealed bytes as decimal numbers, either of
        // which can hold any four digits by chance (#710).
        assert!(!shown.contains("pin-of-the-order"), "{shown}");
        assert!(!shown.contains("refund"), "{shown}");
        let opened = suspensions.open(&row).expect("opens");
        assert_eq!(opened.snapshot.call, Some(call));
        assert_eq!(opened.snapshot.script_mac, key);
        assert_eq!(opened.snapshot.limits.duration_ms, 30_000);
        let script = serde_json::to_value(snapshot()).expect("json");
        assert!(script.get("call").is_none(), "{script}");
    }

    /// Q4 on #390 (22 Dec): Phase 2 has one local principal, so "the same
    /// user" of criterion 2 is not varied end to end; this checks it in the
    /// join. A one-call run stored for another user, in the same
    /// conversation with the same call key, is not joined. The same run
    /// stored for the local user is.
    #[tokio::test]
    async fn app_002_a_one_call_run_of_another_user_is_not_joined() {
        let call = StoredCall {
            mode: "direct".to_owned(),
            name: "svc.refund".to_owned(),
            server: "svc".to_owned(),
            tool: "refund".to_owned(),
            arguments: json!({"order": "o-1"}),
        };
        let matches = |snapshot: &Snapshot| snapshot.call.as_ref() == Some(&call);
        let (calls, _) = join_calls();
        for (user, joins) in [("someone", false), (crate::calls::LOCAL_USER, true)] {
            let (_, suspensions) = keyed([3; 32]);
            let key = suspensions.call_mac(&call.full_name(), &call.arguments);
            let one_call = Snapshot::of_call("run_01", user, Some("conv-1"), call.clone(), 30_000)
                .script(key.clone(), false);
            let stored = RowHold::new();
            Suspend {
                suspensions: &suspensions,
                snapshot: &one_call,
                stored: &stored,
                waited: &[],
                floor: &[],
                resume_run: true,
            }
            .store("apr_1", 1, &request("apr_1", "run_01"))
            .await
            .expect("stored");
            let found = crate::script::waiting_run(
                &calls,
                &suspensions,
                "conv-1",
                key.as_deref().expect("keyed"),
                &matches,
                true,
            )
            .await
            .unwrap_or_else(|answer| panic!("{user}: {answer:?}"));
            let expected = joins.then(|| "run_01".to_owned());
            assert_eq!(found, expected, "the run stored for {user}");
        }
    }

    /// `Calls` over no servers, a default-deny gate and an in-memory
    /// journal, as `script.rs`'s tests build it: enough for a join.
    fn join_calls() -> (crate::calls::Calls, Arc<Journal>) {
        let journal = Arc::new(Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default(),
        ));
        let policy = callgate_policy::Policy::new(Vec::new()).expect("policy");
        let in_force = callgate_gate::InForce::of(policy);
        let gate = callgate_gate::Gate::new(journal.clone());
        let dispatcher = Arc::new(callgate_mcp::Dispatcher::new(Vec::new()).expect("dispatcher"));
        let calls = crate::calls::Calls::new(
            dispatcher,
            gate,
            journal.clone(),
            Vec::new(),
            crate::calls::RunIds::new(Arc::new(crate::clock::SystemClock)).expect("run ids"),
            Arc::new(crate::redaction::LoadedSecrets::default()),
            Arc::new(
                crate::pins::Pins::load(
                    std::path::PathBuf::from("no-such-directory/callgate.lock"),
                    1024,
                    Arc::new(callgate_journal::PendingTools::memory()),
                )
                .expect("no lock"),
            ),
            // The schema work in this process: a unit test has no worker.
            Arc::new(callgate_schema::InProcess::new()),
        )
        .in_force(in_force);
        (calls, journal)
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
        let stored = RowHold::new();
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
            resume_run: true,
        };
        assert!(resumed.store_again("apr_2", 3).await.expect("stored"));
        let row = suspensions
            .peek("run_01")
            .await
            .expect("peek")
            .expect("row");
        assert_eq!(suspensions.open(&row).expect("opens").waits(), waited);
        // A run stores again only under its claim (#435, part 1).
        assert!(resumed.claim("apr_1").await.expect("claim"));
        let fresh = Suspend {
            waited: &[],
            ..resumed
        };
        assert!(fresh.store_again("apr_9", 4).await.expect("stored"));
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

    /// D of the architect's review of #396: a one-call run's
    /// `run_resuming`, the same call's `unknown_run` and `resume_run`'s
    /// `unknown_run` are errors.md's, to the byte.
    #[test]
    fn app_002_d_one_call_texts_are_errors_md_golden() {
        let run_id = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
        let error = resuming_call(run_id, 30_500);
        assert_eq!(error.code(), ErrorCode::RunResuming);
        assert_eq!(
            error.details_value().expect("details"),
            &json!({"run_id": run_id, "retry_after_ms": 30_500})
        );
        assert_eq!(error.text(), errors_md_example("run_resuming", 2));
        assert_eq!(call_run_gone().code(), ErrorCode::UnknownRun);
        assert_eq!(call_run_gone().text(), errors_md_example("unknown_run", 2));
        assert_eq!(unknown_run().text(), errors_md_example("unknown_run", 1));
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

    /// #390: a direct or passthrough call waiting past the short wait
    /// answers `approval_pending` with the same three details as a script's
    /// run. Its `next` names `resume_run` where it is offered and the same
    /// call where it is not, and passthrough's text is errors.md's golden.
    #[test]
    fn app_002_a_waiting_call_answers_approval_pending_with_errors_md_golden() {
        let run_id = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
        let approval_id = "apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P";
        let details = json!({
            "approval_id": approval_id,
            "run_id": run_id,
            "expires_at": "2026-11-24T12:40:00.000Z",
        });
        let passthrough =
            pending_call(run_id, approval_id, 1_795_524_000_000, "svc__refund", false);
        assert_eq!(passthrough.code(), ErrorCode::ApprovalPending);
        assert_eq!(passthrough.details_value(), Some(&details));
        assert_eq!(passthrough.text(), errors_md_example("approval_pending", 4));
        let direct = pending_call(run_id, approval_id, 1_795_524_000_000, "svc.refund", true);
        assert_eq!(direct.details_value(), Some(&details));
        let next = direct.text();
        assert!(
            next.contains(&format!("call `resume_run` with run_id \"{run_id}\"")),
            "{next}"
        );
        // A name too long to quote whole is not quoted.
        let long = "x".repeat(crate::calls::MAX_QUOTED_NAME_BYTES + 1);
        let unquotable = pending_call(run_id, approval_id, 0, &long, false).text();
        assert!(!unquotable.contains(&long), "{unquotable}");
        assert!(unquotable.contains("call the tool again"), "{unquotable}");
    }

    /// Point 2 of the re-check of #368: a stop decides from the row and
    /// the journal. Untaken, the run waits and `suspended` is journaled;
    /// taken, it is claimed; its row gone and its `run_finished`
    /// journaled, it ended, and no `suspended` follows.
    #[tokio::test]
    async fn app_006_a_stop_decides_waiting_claimed_or_ended() {
        use callgate_journal::{EntryKind, RunEnd, RunFinished};

        let (_, suspensions) = keyed([3; 32]);
        let journal = suspensions.journal.clone();
        let snapshot = snapshot();
        let stored = RowHold::new();
        let suspend = Suspend {
            suspensions: &suspensions,
            snapshot: &snapshot,
            stored: &stored,
            waited: &[],
            floor: &[],
            resume_run: true,
        };
        suspend
            .store("apr_1", 2, &request("apr_1", &snapshot.run_id))
            .await
            .expect("stored");
        let run = snapshot.run_id.as_str();
        let runner = stored.runner(&journal, run);
        let stop = journal.as_runner(&runner, suspensions.at_stop(run)).await;
        assert!(matches!(stop, AtStop::Waiting));
        assert_eq!(suspend.claim("apr_1").await, Ok(true));
        assert!(matches!(suspensions.at_stop(run).await, AtStop::Claimed(_)));
        let held = stored.held().expect("the claim");
        assert_eq!(suspensions.remove(run, &held).await, Ok(true));
        let end = journal.run_finished(RunFinished::new(run, RunEnd::Denied));
        let runner = stored.runner(&journal, run);
        journal.as_runner(&runner, end).await;
        journal.flush().await.expect("flush");
        assert!(matches!(suspensions.at_stop(run).await, AtStop::Ended));
        journal.flush().await.expect("flush");
        let states = journal
            .entries(run)
            .await
            .expect("entries")
            .iter()
            .filter(|entry| entry.kind == EntryKind::RunState)
            .count();
        assert_eq!(states, 1, "only the waiting stop's");
    }

    /// A clock a test sets, in milliseconds since 1970.
    #[derive(Debug, Default)]
    struct SetClock(std::sync::atomic::AtomicU64);

    impl Clock for SetClock {
        fn now(&self) -> Result<std::time::SystemTime, String> {
            Ok(std::time::UNIX_EPOCH
                + Duration::from_millis(self.0.load(std::sync::atomic::Ordering::SeqCst)))
        }
    }

    impl SetClock {
        fn at(&self, ms: u64) {
            self.0.store(ms, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// #589, the question of the architect's read 8116596634, ruled in
    /// 8117120286: a claim takes nothing when the row, as `proven` reads it,
    /// has a live hold in force that is neither proved gone nor this
    /// process's own run. An untaken row whose `live_until_ms` is ahead and
    /// whose holder is alive (its lock file held here, through another open
    /// file) is taken neither by `take` nor by `take_seen`, and stays as it
    /// was. The same row is taken once `live_until_ms` has passed, and by
    /// the live run's own claim, which carries the deadline it stored the
    /// row with (8117966185, point 3), and by no other caller in the process
    /// that runs the run (8119255025).
    #[tokio::test]
    async fn app_006_589_a_live_hold_not_proved_gone_is_not_taken() {
        let dir = tempfile::tempdir().expect("dir");
        let journal = dir.path().join("journal.db");
        let alive = crate::held::Held::beside(&journal)
            .expect("a local held/")
            .own("srv_0000000000000000000000000A", || None)
            .expect("the holder's file, locked");
        let clock = Arc::new(SetClock::default());
        for case in ["alive", "passed", "own run"] {
            let (store, suspensions) = keyed([6; 32]);
            let suspensions = suspensions
                .clocked(clock.clone())
                .held_beside(Some(&journal));
            clock.at(1_000);
            let run_id = format!("run_{}", case.replace(' ', "_"));
            let row = SuspendedRow {
                live_until_ms: 50_000,
                holder: Some(alive.clone()),
                ..bare_row(&run_id)
            };
            store.put_suspended(&row).await.expect("put");
            match case {
                "alive" => {
                    let taken = suspensions.take(&run_id, "apr_1").await.expect("take");
                    assert!(taken.is_none(), "taken under a live holder");
                    let seen = suspensions
                        .take_seen(&run_id, "apr_1")
                        .await
                        .expect("take_seen");
                    assert!(seen.is_none(), "taken under a live holder (take_seen)");
                    assert_eq!(
                        store.suspended(&run_id).await.expect("peek"),
                        Some(row),
                        "the row changed"
                    );
                }
                "passed" => {
                    clock.at(50_000);
                    let taken = suspensions.take(&run_id, "apr_1").await.expect("take");
                    assert!(taken.is_some(), "not taken past its live_until_ms");
                }
                _ => {
                    // A second caller in the process that runs the run
                    // carries no deadline of its own: `take` and
                    // `take_seen` take nothing while the hold is in force
                    // (the tester's ask in 8119255025).
                    let _running = suspensions.running_here(&run_id);
                    let taken = suspensions.take(&run_id, "apr_1").await.expect("take");
                    assert!(taken.is_none(), "a second caller took the live run's row");
                    let seen = suspensions
                        .take_seen(&run_id, "apr_1")
                        .await
                        .expect("take_seen");
                    assert!(
                        seen.is_none(),
                        "a second caller took the live run's row (take_seen)"
                    );
                    // The live run's own claim, carrying the deadline it
                    // stored the row with (8117966185, point 3).
                    let taken = suspensions
                        .take_own(suspensions.journal.claimer(&run_id), "apr_1", 50_000)
                        .await
                        .expect("take_own");
                    assert!(taken.is_some(), "the live run's own claim was refused");
                }
            }
        }
    }

    /// #589, point 3 of the architect's read 8117966185: the row is stored
    /// again, by another claimer's run waiting live on the same request,
    /// between `proven`'s read and the claim. The claim's statement holds
    /// what was read: `take` and `take_seen` take nothing.
    #[tokio::test]
    async fn app_006_589_a_row_stored_again_after_the_read_is_not_taken() {
        use std::sync::atomic::Ordering::SeqCst;
        for how in ["take", "take_seen"] {
            let clock = Arc::new(SetClock::default());
            clock.at(2_000);
            let store = Arc::new(Pauses::default());
            let journal = Arc::new(Journal::new(store.rows.clone(), JournalConfig::default()));
            let suspensions = Suspensions::new(
                store.clone(),
                Arc::new(ResultKey::new([3; 32])),
                journal,
                Duration::ZERO,
            )
            .clocked(clock.clone());
            let run_id = format!("run_{how}");
            // Its live hold has passed.
            let row = SuspendedRow {
                live_until_ms: 1_000,
                ..bare_row(&run_id)
            };
            store.rows.put_suspended(&row).await.expect("put");
            store.claims.store(true, SeqCst);
            let claiming = async {
                if how == "take" {
                    suspensions
                        .take(&run_id, "apr_1")
                        .await
                        .map(|taken| taken.is_some())
                } else {
                    suspensions
                        .take_seen(&run_id, "apr_1")
                        .await
                        .map(|taken| taken.is_some())
                }
            };
            let again = async {
                store.entered.notified().await;
                // C claims the run, goes on, and stores it again waiting on
                // the same request, its own live hold ahead.
                let c = Claim {
                    claimer: "srv_c".to_owned(),
                    now_ms: 2_000,
                    ..Default::default()
                };
                let taken = store
                    .rows
                    .take_suspended(&run_id, "apr_1", &c)
                    .await
                    .expect("C's claim")
                    .expect("C claims the run");
                let stored = SuspendedRow {
                    live_until_ms: 60_000,
                    ..taken
                };
                assert!(
                    store
                        .rows
                        .put_suspended(&stored)
                        .await
                        .expect("C stores it again")
                );
                store.claims.store(false, SeqCst);
                store.go.notify_one();
            };
            let (claimed, ()) = tokio::join!(claiming, again);
            assert!(
                !claimed.expect("the claim"),
                "{how} took the row C stored again"
            );
        }
    }

    /// A stored run's row of `local`, whose state the sweep does not open.
    fn bare_row(run_id: &str) -> SuspendedRow {
        SuspendedRow {
            run_id: run_id.to_owned(),
            user: "local".to_owned(),
            approval_id: "apr_1".to_owned(),
            sequence: 1,
            taken: false,
            wall_ms: 0,
            claimer: None,
            lease_until_ms: 0,
            live_until_ms: 0,
            holder: None,
            sealed: b"state".to_vec(),
            answer: None,
            also: Vec::new(),
        }
    }

    /// Claims run `run_id`'s row to end it: the claim its end is kept
    /// under (B of the architect's review of #396).
    async fn ended(suspensions: &Suspensions, run_id: &str) -> Held {
        suspensions
            .claim_to_end(suspensions.journal.claimer(run_id), false)
            .await
            .expect("claim to end")
            .unwrap_or_else(|| panic!("{run_id} is not claimed"))
            .0
    }

    fn done() -> Kept {
        Kept {
            answer: CallToolResult::success(vec![ContentBlock::text("done")]),
            taint: Vec::new(),
            refused_until_ms: None,
        }
    }

    /// S1 of the tester's read of #368, its repro: 1,000 runs keep their
    /// final answer (never removed), then a refusal is kept under a later
    /// run id. Before its end the sweep keeps it; past it, the sweep
    /// removes it, and every run's own answer stays.
    #[tokio::test]
    async fn app_006_a_due_kept_refusal_is_swept_however_many_answers_are_kept() {
        let clock = Arc::new(SetClock::default());
        clock.at(1_000_000);
        let (store, suspensions) = keyed([5; 32]);
        let suspensions = suspensions.clocked(clock.clone());
        for n in 0..1_000 {
            let run_id = format!("run_{n:05}");
            store.put_suspended(&bare_row(&run_id)).await.expect("row");
            let held = ended(&suspensions, &run_id).await;
            assert!(
                suspensions
                    .keep_answer(&run_id, "local", &held, &done(), &EndStored::assumed())
                    .await
            );
        }
        store
            .put_suspended(&bare_row("run_99999"))
            .await
            .expect("row");
        let refused = Kept {
            refused_until_ms: Some(1_060_000),
            ..done()
        };
        let held = ended(&suspensions, "run_99999").await;
        assert!(
            suspensions
                .keep_answer("run_99999", "local", &held, &refused, &EndStored::assumed())
                .await
        );

        suspensions.sweep_kept_refusals(1_000).await;
        assert!(suspensions.peek("run_99999").await.expect("read").is_some());
        clock.at(1_060_000);
        suspensions.sweep_kept_refusals(1_000).await;
        assert!(
            suspensions.peek("run_99999").await.expect("read").is_none(),
            "the refusal past its end stayed"
        );
        for kept in ["run_00000", "run_00500", "run_00999"] {
            let row = suspensions.peek(kept).await.expect("read").expect(kept);
            assert_eq!(suspensions.answer_of(&row), Some(done()));
        }
    }

    /// S1: the clear end is only what the sweep reads first; the sealed end
    /// decides. A clear end moved into the past keeps the run and is set
    /// back to the sealed one; a clear end whose run is gone, or keeps a
    /// final answer instead, is dropped.
    #[tokio::test]
    async fn app_006_a_kept_refusals_clear_end_does_not_decide() {
        let clock = Arc::new(SetClock::default());
        clock.at(1_000_000);
        let (store, suspensions) = keyed([6; 32]);
        let suspensions = suspensions.clocked(clock.clone());
        let mut held = std::collections::BTreeMap::new();
        for run_id in ["run_a", "run_b"] {
            store.put_suspended(&bare_row(run_id)).await.expect("row");
            let refused = Kept {
                refused_until_ms: Some(1_060_000),
                ..done()
            };
            let claim = ended(&suspensions, run_id).await;
            assert!(
                suspensions
                    .keep_answer(run_id, "local", &claim, &refused, &EndStored::assumed())
                    .await
            );
            held.insert(run_id, claim);
        }
        // run_a's clear end is moved into the past, run_b's answer is
        // replaced by a final one with its clear end kept, and a clear end
        // is left for a run that is gone.
        store.set_refusal_end("run_a", Some(0)).await.expect("set");
        let sealed = ResultKey::new([6; 32])
            .seal_answer(
                "run_b",
                "local",
                &serde_json::to_vec(&done()).expect("json"),
            )
            .expect("seals");
        assert!(
            store
                .put_refusal("run_b", &sealed, 0, &held["run_b"])
                .await
                .expect("answer with a clear end")
        );
        store
            .set_refusal_end("run_gone", Some(0))
            .await
            .expect("set");

        suspensions.sweep_kept_refusals(1_000).await;
        assert!(suspensions.peek("run_a").await.expect("read").is_some());
        assert!(suspensions.peek("run_b").await.expect("read").is_some());
        assert_eq!(
            store.refusals_due(u64::MAX, 10).await.expect("due"),
            ["run_a"],
            "run_a's end is set back, the others are dropped"
        );
        assert!(
            store
                .refusals_due(1_059_999, 10)
                .await
                .expect("due")
                .is_empty()
        );
        clock.at(1_060_000);
        suspensions.sweep_kept_refusals(1_000).await;
        assert!(suspensions.peek("run_a").await.expect("read").is_none());
    }

    /// N4 of the architect's review of #396 at `7f02e192`: a resume that
    /// ran out of time gave its run back, so its `run_resuming` says to
    /// make the same call again now, as errors.md's third example shows.
    #[test]
    fn app_002_n4_a_given_back_runs_resuming_call_is_errors_md_golden() {
        let error = resuming_call("run_01JDA8Z0J5V3Q2F6K9M4N7P1R8", 0);
        let text = error.text();
        eprintln!("GOLDEN run_resuming (given back)\n{text}");
        assert_eq!(text, errors_md_example("run_resuming", 3));
        assert_eq!(error.details_value().expect("details")["retry_after_ms"], 0);
    }

    /// Point 2 of the architect's ruling on #396 (8006709357): every
    /// `run_resuming` text names its wait in whole seconds, rounded up, by
    /// one helper. At 0 it names no time, at 1 second it says "in 1
    /// second", and `details.retry_after_ms` is the wait as given.
    #[test]
    fn app_005_run_resuming_texts_name_no_wait_of_0_seconds_and_1_second() {
        const RUN: &str = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
        let resume = format!("Call `resume_run` with run_id \"{RUN}\" again");
        let call = "Make the same call again".to_owned();
        type Text = fn(&str, u64) -> ModelError;
        let texts: [(&str, Text, &String); 5] = [
            ("resuming", resuming, &resume),
            ("resuming_call", resuming_call, &call),
            ("still_runs", still_runs, &resume),
            ("still_runs_call", still_runs_call, &call),
            ("not_started", not_started, &resume),
        ];
        for (name, text, again) in texts {
            for (ms, wait) in [
                (0, ""),
                (1, " in 1 second"),
                (1_000, " in 1 second"),
                (1_001, " in 2 seconds"),
                (30_500, " in 31 seconds"),
            ] {
                let error = text(RUN, ms);
                assert_eq!(
                    error.next(),
                    format!("{again}{wait} to get its result."),
                    "{name} at {ms} ms"
                );
                assert_eq!(
                    error.details_value().expect("details")["retry_after_ms"],
                    ms,
                    "{name} at {ms} ms"
                );
            }
        }
    }

    /// L of the architect's review of #396 at `721a8899`: a script's resume
    /// with no worker by the end of its window, its row given back, is
    /// errors.md's sixth `run_resuming` example.
    #[test]
    fn app_006_l_a_resume_with_no_worker_in_time_is_errors_md_golden() {
        let error = not_started("run_01JDA8Z0J5V3Q2F6K9M4N7P1R8", 0);
        let text = error.text();
        eprintln!("GOLDEN run_resuming (not started)\n{text}");
        assert_eq!(text, errors_md_example("run_resuming", 6));
        assert_eq!(error.details_value().expect("details")["retry_after_ms"], 0);
    }

    /// N3 of the architect's review of #396 at `7f02e192`: a script's
    /// first request answered live under one claim, its run stored again
    /// for its second request, holds no claim the store no longer has.
    /// Storing resets the row (`taken = 0`, no claimer). In the review's
    /// case the second wait ends `Unavailable`, so the run goes on past it
    /// and ends. Its end must be kept on its row: else the row is left
    /// untaken with no answer, and the second request's approval lets
    /// `resume_run` claim it and replay a run that ended, sending the call
    /// that run did not get to send and journaling a second end.
    #[tokio::test]
    async fn app_002_n3_a_run_stored_again_after_its_claim_keeps_its_end() {
        let (_, suspensions) = keyed([3; 32]);
        let snapshot = snapshot();
        let run = snapshot.run_id.as_str();
        let stored = RowHold::new();
        let suspend = Suspend {
            suspensions: &suspensions,
            snapshot: &snapshot,
            stored: &stored,
            waited: &[],
            floor: &[],
            resume_run: true,
        };
        suspend
            .store("apr_1", 1, &request("apr_1", run))
            .await
            .expect("stored");
        // The first request is answered within the short wait: the live
        // run claims its row and goes on.
        assert_eq!(suspend.claim("apr_1").await, Ok(true));
        // Its second call asks: the run is stored again, waiting on it.
        suspend
            .store("apr_2", 2, &request("apr_2", run))
            .await
            .expect("stored again");
        // That wait ends `Unavailable`: the call is refused, and the run
        // goes on to its end, under no claim of anyone else's.
        assert!(suspend.ending().await, "no other claim holds the row");
        assert!(suspend.answered(&done()).await, "the claim holds the row");
        let row = suspensions
            .peek(run)
            .await
            .expect("peek")
            .expect("the run's row");
        assert!(row.answer.is_some(), "the run's end is not kept: {row:?}");
        assert_eq!(
            suspensions
                .take(run, "apr_2")
                .await
                .expect("take")
                .map(|(row, _)| row),
            None,
            "a run that ended is claimed again, to be replayed"
        );
    }

    /// A store of runs that holds a claimer in each way it lets go of its
    /// run, right before the store compares its claim, or right
    /// [`after`](Self::after) it did, its answer still on the way: from
    /// [`armed`](Self::armed) on, each says `entered`, then waits for `go`.
    #[derive(Default)]
    struct Pauses {
        rows: Arc<MemoryStore>,
        armed: std::sync::atomic::AtomicBool,
        after: std::sync::atomic::AtomicBool,
        entered: tokio::sync::Notify,
        go: tokio::sync::Notify,
        /// The store cannot be read or written: a claim to end a run and a
        /// read of its row fail.
        down: std::sync::atomic::AtomicBool,
        /// Each `claim_suspended` is held before it runs, as `hold` holds
        /// (#589).
        claims: std::sync::atomic::AtomicBool,
        /// A claim of a row is held right after the store answered it,
        /// before its claimer hears the answer (#544): it says `entered`,
        /// then waits for `go`. Apart from `armed`, which holds the ways a
        /// claimer lets go.
        claimed: std::sync::atomic::AtomicBool,
    }

    impl Pauses {
        /// Runs a claimer's store `call`, held before it or after it.
        async fn pause<T>(&self, call: impl Future<Output = T>) -> T {
            let after = self.after.load(std::sync::atomic::Ordering::SeqCst);
            if !after {
                self.hold().await;
            }
            let answer = call.await;
            if after {
                self.hold().await;
            }
            answer
        }

        async fn hold(&self) {
            if self.armed.load(std::sync::atomic::Ordering::SeqCst) {
                self.entered.notify_one();
                self.go.notified().await;
            }
        }

        fn up(&self) -> Result<(), StoreError> {
            if self.down.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(StoreError::new("the store is down (the test's)"));
            }
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl SuspendedStore for Pauses {
        async fn put_suspended(&self, row: &SuspendedRow) -> Result<bool, StoreError> {
            self.rows.put_suspended(row).await
        }

        async fn suspended(&self, run_id: &str) -> Result<Option<SuspendedRow>, StoreError> {
            self.up()?;
            self.rows.suspended(run_id).await
        }

        async fn unclaimed(
            &self,
            now_ms: u64,
            after: &str,
            limit: u32,
        ) -> Result<Vec<SuspendedRow>, StoreError> {
            self.rows.unclaimed(now_ms, after, limit).await
        }

        async fn delete_suspended(&self, run_id: &str, held: &Held) -> Result<bool, StoreError> {
            self.pause(self.rows.delete_suspended(run_id, held)).await
        }

        async fn not_running(
            &self,
            run_id: &str,
            approval_id: &str,
            mark: &[u8],
        ) -> Result<(), StoreError> {
            self.rows.not_running(run_id, approval_id, mark).await
        }

        async fn claim_suspended(
            &self,
            run_id: &str,
            approval_id: &str,
            claim: &Claim,
        ) -> Result<Option<(SuspendedRow, bool)>, StoreError> {
            if self.claims.load(std::sync::atomic::Ordering::SeqCst) {
                self.entered.notify_one();
                self.go.notified().await;
            }
            let answer = self.rows.claim_suspended(run_id, approval_id, claim).await;
            if self.claimed.load(std::sync::atomic::Ordering::SeqCst) {
                self.entered.notify_one();
                self.go.notified().await;
            }
            answer
        }

        async fn give_back(&self, run_id: &str, held: &Held) -> Result<bool, StoreError> {
            self.pause(self.rows.give_back(run_id, held)).await
        }

        async fn end_lease(&self, run_id: &str, held: &Held) -> Result<bool, StoreError> {
            self.pause(self.rows.end_lease(run_id, held)).await
        }

        async fn widen_claim(
            &self,
            run_id: &str,
            held: &Held,
            wall_ms: u64,
            lease_until_ms: u64,
        ) -> Result<bool, StoreError> {
            self.rows
                .widen_claim(run_id, held, wall_ms, lease_until_ms)
                .await
        }

        async fn put_answer(
            &self,
            run_id: &str,
            sealed: &[u8],
            held: &Held,
        ) -> Result<bool, StoreError> {
            self.rows.put_answer(run_id, sealed, held).await
        }

        async fn store_waiting(
            &self,
            row: &SuspendedRow,
            script: Option<&SuspendedScript>,
            approvals: &[ApprovalRow],
        ) -> Result<bool, StoreError> {
            self.pause(self.rows.store_waiting(row, script, approvals))
                .await
        }

        async fn claim_to_end(&self, run_id: &str, claim: &Claim) -> Result<bool, StoreError> {
            self.up()?;
            self.rows.claim_to_end(run_id, claim).await
        }

        async fn claim_to_end_unless_live(
            &self,
            run_id: &str,
            claim: &Claim,
        ) -> Result<bool, StoreError> {
            self.rows.claim_to_end_unless_live(run_id, claim).await
        }

        async fn put_script(&self, script: &SuspendedScript) -> Result<(), StoreError> {
            self.rows.put_script(script).await
        }

        async fn waiting_scripts(
            &self,
            user: &str,
            conversation: &str,
            script_mac: &str,
        ) -> Result<Vec<String>, StoreError> {
            self.rows
                .waiting_scripts(user, conversation, script_mac)
                .await
        }

        async fn refused_scripts(
            &self,
            user: &str,
            conversation: &str,
            script_mac: &str,
        ) -> Result<Vec<String>, StoreError> {
            self.rows
                .refused_scripts(user, conversation, script_mac)
                .await
        }

        async fn take_kept(&self, run_id: &str, answer: &[u8]) -> Result<bool, StoreError> {
            self.rows.take_kept(run_id, answer).await
        }

        async fn put_refusal(
            &self,
            run_id: &str,
            sealed: &[u8],
            until_ms: u64,
            held: &Held,
        ) -> Result<bool, StoreError> {
            self.rows.put_refusal(run_id, sealed, until_ms, held).await
        }

        async fn refusals_due(&self, now_ms: u64, limit: u32) -> Result<Vec<String>, StoreError> {
            self.rows.refusals_due(now_ms, limit).await
        }

        async fn set_refusal_end(
            &self,
            run_id: &str,
            until_ms: Option<u64>,
        ) -> Result<(), StoreError> {
            self.rows.set_refusal_end(run_id, until_ms).await
        }

        async fn conversation_runs(
            &self,
            user: &str,
            conversation: &str,
            limit: u32,
        ) -> Result<Vec<ConversationRun>, StoreError> {
            self.rows.conversation_runs(user, conversation, limit).await
        }

        async fn put_join(&self, join: &SuspendedJoin) -> Result<(), StoreError> {
            self.rows.put_join(join).await
        }

        async fn joins(&self, run_id: &str) -> Result<Vec<SuspendedJoin>, StoreError> {
            self.rows.joins(run_id).await
        }
    }

    /// Item 1 of the architect's read of #519 (8083933200): from the moment
    /// a claimer starts to let go of its run until the store answers, the
    /// run's new records are held. It stores the run again, gives its row
    /// back, ends its lease or removes the row; a call it sent beside the ask answers
    /// meanwhile, and is journaled. The run stored again, or its row removed:
    /// the record is stored. The row given back or its lease ended: the store
    /// still has it for the next claim, so the record is refused and the run
    /// fails (8246666209 on #781). Another claim had the row: the record is dropped, and
    /// the claim is marked lost, so nothing of a stale claimer is stored
    /// behind the newer one's records.
    #[tokio::test]
    async fn app_006_a_record_of_a_run_being_let_go_waits_for_the_stores_answer() {
        #[derive(Clone, Copy, Debug)]
        enum LetsGo {
            StoresAgain,
            GivesBack,
            EndsLease,
            Removes,
        }
        for how in [
            LetsGo::StoresAgain,
            LetsGo::GivesBack,
            LetsGo::EndsLease,
            LetsGo::Removes,
        ] {
            for lost in [false, true] {
                let what = format!("{how:?}, lost: {lost}");
                let clock = Arc::new(SetClock::default());
                clock.at(1_000_000);
                let store = Arc::new(Pauses::default());
                let journal = Arc::new(Journal::new(store.rows.clone(), JournalConfig::default()));
                let suspensions = Suspensions::new(
                    store.clone(),
                    Arc::new(ResultKey::new([3; 32])),
                    journal.clone(),
                    Duration::ZERO,
                )
                .clocked(clock.clone());
                let snapshot = snapshot();
                let run = snapshot.run_id.as_str();
                let stored = RowHold::new();
                let suspend = Suspend {
                    suspensions: &suspensions,
                    snapshot: &snapshot,
                    stored: &stored,
                    waited: &[],
                    floor: &[],
                    resume_run: true,
                };
                suspend
                    .store("apr_1", 1, &request("apr_1", run))
                    .await
                    .expect("stored");
                assert_eq!(suspend.claim("apr_1").await, Ok(true), "{what}");
                let held = stored.held().expect("the claim");

                // Released: the store let go already, and only its answer
                // is out, so a record written under the claim now would be
                // refused (item 5 of the architect's 8088191475 on #519).
                // Lost: another claim takes the row before the store looks.
                store
                    .after
                    .store(!lost, std::sync::atomic::Ordering::SeqCst);
                store.armed.store(true, std::sync::atomic::Ordering::SeqCst);
                let lets_go = async {
                    match how {
                        LetsGo::StoresAgain => {
                            suspend.store_again("apr_1", 1).await.expect("a store")
                        }
                        LetsGo::GivesBack => suspensions.give_back(run, &held).await,
                        LetsGo::EndsLease => suspensions.end_lease(run, &held).await,
                        LetsGo::Removes => suspensions.remove(run, &held).await.expect("a store"),
                    }
                };
                let meanwhile = async {
                    store.entered.notified().await;
                    let record = journal.rejected(callgate_journal::RejectedCall::new(
                        run,
                        2,
                        "svc.ping",
                        json!({}),
                        "invalid_arguments",
                    ));
                    let runner = stored.runner(&journal, run);
                    journal.as_runner(&runner, record).await;
                    if lost {
                        let later = Claim {
                            claimer: "srv_newer".to_owned(),
                            now_ms: held.lease_until_ms,
                            ..Default::default()
                        };
                        store
                            .rows
                            .take_suspended(run, "apr_1", &later)
                            .await
                            .expect("claim")
                            .expect("the lease passed");
                    }
                    store.go.notify_one();
                };
                let (gone, ()) = tokio::join!(lets_go, meanwhile);
                assert_eq!(gone, !lost, "{what}: whether the store let go");
                let _ = journal.flush().await;
                let left = matches!(how, LetsGo::GivesBack | LetsGo::EndsLease);
                assert_eq!(
                    journal.flush_run(run).await.is_err(),
                    lost || left,
                    "{what}"
                );
                assert_eq!(
                    journal.entries(run).await.expect("entries").len(),
                    usize::from(!lost && !left),
                    "{what}: the record queued meanwhile"
                );
                assert_eq!(journal.claim_lost(run), lost, "{what}: the claim's mark");
            }
        }
    }

    /// K of the architect's 8085417356: a claimer whose store call is
    /// dropped before it answered is still under its claim. What it journals
    /// then is stored while the claim holds the row, and dropped once
    /// another claim has it.
    #[tokio::test]
    async fn app_006_a_claimer_whose_store_call_was_dropped_is_still_under_its_claim() {
        let clock = Arc::new(SetClock::default());
        clock.at(1_000_000);
        let store = Arc::new(Pauses::default());
        let journal = Arc::new(Journal::new(store.rows.clone(), JournalConfig::default()));
        let suspensions = Suspensions::new(
            store.clone(),
            Arc::new(ResultKey::new([3; 32])),
            journal.clone(),
            Duration::ZERO,
        )
        .clocked(clock);
        let snapshot = snapshot();
        let run = snapshot.run_id.as_str();
        let stored = RowHold::new();
        let suspend = Suspend {
            suspensions: &suspensions,
            snapshot: &snapshot,
            stored: &stored,
            waited: &[],
            floor: &[],
            resume_run: true,
        };
        suspend
            .store("apr_1", 1, &request("apr_1", run))
            .await
            .expect("stored");
        assert_eq!(suspend.claim("apr_1").await, Ok(true));
        let held = stored.held().expect("the claim");
        store.armed.store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::select! {
            _ = suspensions.give_back(run, &held) => panic!("the store answered"),
            () = store.entered.notified() => {}
        }
        let held_by = &stored;
        for (stored, newer) in [(1, false), (1, true)] {
            if newer {
                let later = Claim {
                    claimer: "srv_newer".to_owned(),
                    now_ms: held.lease_until_ms,
                    ..Default::default()
                };
                let taken = store.rows.take_suspended(run, "apr_1", &later).await;
                taken.expect("claim").expect("the lease passed");
            }
            let runner = held_by.runner(&journal, run);
            let state = journal.run_state(run, RunStateKind::Running);
            journal.as_runner(&runner, state).await;
            let _ = journal.flush_run(run).await;
            assert_eq!(journal.claim_lost(run), newer);
            let entries = journal.entries(run).await.expect("entries");
            assert_eq!(entries.len(), stored, "another claim has it: {newer}");
        }
    }

    /// Item 6 of the architect's 8088191475 on #519: `not_running`'s compare
    /// in SQLite, over rows sealed as runs are stored. A stores the run, and
    /// its word frees its own row. A stores another, B claims it and stores
    /// it again on the same request, in the same millisecond: A's late word
    /// leaves B's row live, and B's frees it.
    #[tokio::test]
    async fn app_006_a_late_runner_frees_only_its_own_row_in_sqlite() {
        let dir = tempfile::tempdir().expect("a directory");
        let store = callgate_journal::SqliteStore::open(dir.path().join("journal.db")).await;
        let store = Arc::new(store.expect("a SQLite store"));
        let clock = Arc::new(SetClock::default());
        clock.at(1_000_000);
        let serve = || {
            let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
            let key = Arc::new(ResultKey::new([3; 32]));
            Suspensions::new(store.clone(), key, journal, Duration::ZERO).clocked(clock.clone())
        };
        let (a, b) = (serve(), serve());
        let row = async |run: &str| {
            let row = store.suspended(run).await.expect("read").expect("the row");
            assert!(row.sealed.len() > 2 * row.mark().len(), "a sealed state");
            row
        };
        for again in [false, true] {
            let mut snapshot = snapshot();
            snapshot.run_id = format!("{}_{again}", snapshot.run_id);
            let run = snapshot.run_id.as_str();
            let (a_stored, b_stored) = (RowHold::new(), RowHold::new());
            let of = |suspensions, stored| Suspend {
                suspensions,
                snapshot: &snapshot,
                stored,
                waited: &[],
                floor: &[],
                resume_run: true,
            };
            let approval = format!("apr_{again}");
            let mut asked = request(&approval, run);
            // A time SQLite's integers hold.
            asked.expires_at_ms = 2_000_000;
            let stored = of(&a, &a_stored).store(&approval, 1, &asked).await;
            assert_eq!(stored, Ok(true), "{again}");
            let first = row(run).await;
            assert_ne!(first.live_until_ms, 0, "{again}: the run is not live");
            if again {
                let b = of(&b, &b_stored);
                // B stands in for another process: it claims A's row once
                // A's live hold has passed (#589), and stores it again in
                // A's millisecond.
                let at = clock.0.load(std::sync::atomic::Ordering::SeqCst);
                clock.at(at.max(first.live_until_ms));
                assert_eq!(b.claim(&approval).await, Ok(true));
                clock.at(at);
                assert_eq!(b.store_again(&approval, 1).await, Ok(true));
                let second = row(run).await;
                assert_eq!(second.live_until_ms, first.live_until_ms, "one time");
            }
            a.not_running(run, &a_stored.stored_here().expect("A stored it"))
                .await;
            let live = row(run).await.live_until_ms;
            assert_eq!(live != 0, again, "stored again: {again}");
            if again {
                b.not_running(run, &b_stored.stored_here().expect("B stored it"))
                    .await;
                assert_eq!(row(run).await.live_until_ms, 0, "B's own row");
            }
        }
    }

    /// Who makes the run's next call when a newer claim, C2, takes the
    /// run's row (#544).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Runner {
        /// C1: claimed the row and took the process's token, as a replay
        /// does (criteria 1 and 3). C2 is a claim of the same process.
        Claimed,
        /// A run live in this process that never claimed its row (the third
        /// case of criterion 3, accepted on #544). C2 is a retry in the
        /// same process.
        Live,
        /// The same live run, with C2 made by a second `serve` on the same
        /// store (the architect's ruling on #544, criterion 4 as amended):
        /// the runner's process never hears of C2.
        LiveElsewhere,
    }

    /// How far the newer claim of this process, C2, went when the runner's
    /// next call is made (#544).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum Newer {
        /// No newer claim. The control: the runner's call is decided and
        /// sent, so the setup can send.
        None,
        /// C2's `take_seen`, held right after the store's answer to its
        /// claim: the store gave C2 the row, and this process's journal has
        /// not heard of it yet.
        Stored,
        /// C2's `take_seen` returned, after `under_claim`, so the journal
        /// writes the run's records under C2's claim, and C2 has not taken
        /// the process's token yet: the window #544 names. The test holds
        /// C2 there by not taking the token until the runner's call is
        /// over, as a pause between the two steps would.
        Journaled,
        /// C2 took the token too.
        Token,
    }

    /// #544: from the moment the store gave C2 the run's row, the runner's
    /// next call is decided nothing: it gets no result, `svc.refund` is not
    /// called, and nothing of the call is stored, then or after C2's own
    /// records, which are stored.
    ///
    /// With [`Runner::LiveElsewhere`], C2 is made by a second `serve`: its
    /// own journal and claimer, over the same store and result key. Its
    /// `Journaled` moment is its own journal's `under_claim`, which the
    /// runner's process does not see, and there is no `Token` moment: the
    /// token is the runner's process's, and a second `serve` takes none
    /// of it.
    async fn a_newer_claim_of_the_process_decides_for_the_run(runner: Runner) {
        use callgate_journal::{EntryKind, RunRecord};
        use callgate_policy::{Caller, Policy, Rule, Verdict};
        use callgate_testkit::{MockServer, MockTool, Response};

        use crate::calls::{CallEnd, Calls, Dispatch};

        // The run id of `snapshot()`.
        const RUN: &str = "run_01";
        // Each moment's failures, so a run names every moment that fails.
        let mut failed: Vec<String> = Vec::new();
        let mut check = |ok: bool, what: String| {
            if !ok {
                failed.push(what);
            }
        };
        let moments: &[Newer] = if runner == Runner::LiveElsewhere {
            &[Newer::None, Newer::Stored, Newer::Journaled]
        } else {
            &[Newer::None, Newer::Stored, Newer::Journaled, Newer::Token]
        };
        for &newer in moments {
            let what = format!("{runner:?}, {newer:?}");
            let mock = MockServer::builder("svc")
                .tool(
                    MockTool::new("refund")
                        .input_schema(
                            json!({"type": "object", "properties": {"n": {"type": "integer"}}}),
                        )
                        .respond(Response::text("refunded")),
                )
                .build();
            let http = mock.serve_http().await.expect("svc on loopback");
            let url = http.url().to_owned();
            let dir = tempfile::tempdir().expect("a directory");
            let config = format!("version = 1\n\n[server.svc]\nurl = {url:?}\n");
            callgate_testkit::home::write_lock(
                &dir.path().join("callgate.toml"),
                &config,
                &[("svc", &mock)],
            );
            let store = Arc::new(Pauses::default());
            let journal = Arc::new(Journal::new(store.rows.clone(), JournalConfig::default()));
            let policy = Policy::new(vec![Rule::new("all", Verdict::Allow)]).expect("policy");
            let dispatcher =
                callgate_mcp::Dispatcher::new(vec![callgate_mcp::ServerConfig::http("svc", url)]);
            let calls = Calls::new(
                Arc::new(dispatcher.expect("dispatcher")),
                callgate_gate::Gate::new(journal.clone()),
                journal.clone(),
                vec!["svc".to_owned()],
                crate::calls::RunIds::new(Arc::new(crate::clock::SystemClock)).expect("run ids"),
                Arc::new(crate::redaction::LoadedSecrets::default()),
                Arc::new(
                    crate::pins::Pins::load(
                        dir.path().join(callgate_testkit::home::LOCK_FILE),
                        1024,
                        Arc::new(callgate_journal::PendingTools::memory()),
                    )
                    .expect("the lock"),
                ),
                Arc::new(callgate_schema::InProcess::new()),
            )
            .in_force(callgate_gate::InForce::of(policy));
            let Ok(crate::listing::Lookup::Offered(tool, _)) = calls.lookup("svc", "refund").await
            else {
                panic!("svc offers refund");
            };
            let clock = Arc::new(SetClock::default());
            clock.at(1_935_817_689_000);
            let key = Arc::new(ResultKey::new([3; 32]));
            let suspensions =
                Suspensions::new(store.clone(), key.clone(), journal.clone(), Duration::ZERO)
                    .clocked(clock.clone());
            // Where C2 is made: this process, or a second `serve` on the
            // same store, with its own journal and claimer.
            let (c2_journal, elsewhere) = if runner == Runner::LiveElsewhere {
                let other = Arc::new(Journal::new(store.rows.clone(), JournalConfig::default()));
                let serve = Suspensions::new(store.clone(), key, other.clone(), Duration::ZERO)
                    .clocked(clock.clone());
                (other, Some(serve))
            } else {
                (journal.clone(), None)
            };
            let claiming = elsewhere.as_ref().unwrap_or(&suspensions);
            let (hold, c1) = match runner {
                // The run's row is stored; C1 claims it and takes the
                // process's token, as a replay does; C2 comes past C1's
                // lease.
                Runner::Claimed => {
                    let mut row = bare_row(RUN);
                    row.wall_ms = 1_000;
                    assert!(store.rows.put_suspended(&row).await.expect("put"), "stored");
                    let c1 = suspensions.take_seen(RUN, "apr_1").await.expect("claim");
                    let c1 = c1.expect("the row is free");
                    let hold = RowHold::claimed(&c1.row);
                    hold.set_claim(calls.take_claim(RUN));
                    clock.at(c1.row.lease_until_ms + 1);
                    (hold, c1.claimer)
                }
                // A run started here holds its start's token (as
                // `Calls::start_script` takes it) and never claims a row.
                Runner::Live | Runner::LiveElsewhere => {
                    let hold = RowHold::new();
                    hold.set_claim(calls.take_claim(RUN));
                    (hold, journal.claimer(RUN))
                }
            };
            let start = journal.run_started(RunRecord::new(RUN, "python"));
            journal.as_runner(&c1, start).await;
            journal
                .flush_run(RUN)
                .await
                .unwrap_or_else(|e| panic!("{what}: the run's start: {e:?}"));
            let snapshot = snapshot();
            if runner != Runner::Claimed {
                // The live run waits for `apr_1` and stores its row, which
                // it does not claim, so a retry may claim it.
                let suspend = Suspend {
                    suspensions: &suspensions,
                    snapshot: &snapshot,
                    stored: &hold,
                    waited: &[],
                    floor: &[],
                    resume_run: true,
                };
                let asked = request("apr_1", RUN);
                let stored = suspend.store("apr_1", 1, &asked);
                let stored = journal.as_runner(&c1, stored).await;
                assert_eq!(stored, Ok(true), "{what}: the live run stores its row");
                // Until its live hold passes, no other claim takes the row of
                // a run that is not proved gone (#589): C2 comes after it,
                // while the run still works.
                clock.at(hold.stored_here().expect("stored").live_until_ms);
            }

            // The runner's next call, made when C2 is as far as `newer`.
            let decided = async {
                let suspend = Suspend {
                    suspensions: &suspensions,
                    snapshot: &snapshot,
                    stored: &hold,
                    waited: &[],
                    floor: &[],
                    resume_run: true,
                };
                let call = Dispatch {
                    run_id: RUN,
                    seq: 1,
                    name: "svc.refund",
                    server: "svc",
                    tool: &tool,
                    listed_at: None,
                    caller: Caller::Code,
                    progress: None,
                    pause: None,
                    client: None,
                    suspend: Some(suspend),
                    resume: None,
                    recorded: None,
                    paths: None,
                };
                let end = calls.call(call, json!({"n": 1}), crate::sizes::Shaped::whole);
                let end = journal.as_runner(&c1, end).await;
                journal.wait_stored().await;
                end
            };
            let (end, c2) = match newer {
                Newer::None => (decided.await, None),
                Newer::Stored => {
                    // C2's claim is held after the store's answer while the
                    // runner calls, then goes on.
                    store
                        .claimed
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                    let held = async {
                        store.entered.notified().await;
                        let end = decided.await;
                        store
                            .claimed
                            .store(false, std::sync::atomic::Ordering::SeqCst);
                        store.go.notify_one();
                        end
                    };
                    let (taken, end) = tokio::join!(claiming.take_seen(RUN, "apr_1"), held);
                    (end, taken.expect("C2's claim"))
                }
                Newer::Journaled | Newer::Token => {
                    let taken = claiming.take_seen(RUN, "apr_1").await;
                    let taken = taken.expect("C2's claim");
                    if newer == Newer::Token {
                        calls.take_claim(RUN);
                    }
                    (decided.await, taken)
                }
            };
            let sent = mock.recorder().calls_to("refund").len();
            if newer == Newer::None {
                let decisions = journal
                    .entries(RUN)
                    .await
                    .expect("entries")
                    .iter()
                    .filter(|entry| entry.kind == EntryKind::Decision)
                    .count();
                assert!(matches!(end, CallEnd::Answered(..)), "{what}: {end:?}");
                assert_eq!((sent, decisions), (1, 1), "{what}: the control");
                continue;
            }
            let c2 = c2.unwrap_or_else(|| panic!("{what}: C2 took the row"));
            assert_eq!(
                c2.row.claimer,
                Some(claiming.claimer.clone()),
                "{what}: C2 is a claim of the process that made it"
            );
            if runner == Runner::LiveElsewhere {
                assert_ne!(
                    claiming.claimer, suspensions.claimer,
                    "{what}: C2 is another process's"
                );
            }
            check(
                !matches!(end, CallEnd::Answered(..) | CallEnd::Suspended { .. }),
                format!("{what}: the runner's call was decided under C2's claim: {end:?}"),
            );
            check(
                sent == 0,
                format!("{what}: the runner called refund {sent} times"),
            );

            // C2's records are its own, and stored.
            if newer < Newer::Token && runner != Runner::LiveElsewhere {
                calls.take_claim(RUN);
            }
            let state = c2_journal.run_state(RUN, RunStateKind::Running);
            c2_journal.as_runner(&c2.claimer, state).await;
            let stored = c2_journal.flush_run(RUN).await;
            check(stored.is_ok(), format!("{what}: C2's record: {stored:?}"));
            check(
                !c2_journal.claim_lost(RUN),
                format!("{what}: C2's claim was lost"),
            );
            if runner == Runner::LiveElsewhere {
                // Whatever the runner's process still holds for the run is
                // flushed too: "later" includes it.
                let _ = journal.flush_run(RUN).await;
            }

            // Nothing of the runner's call is stored, then or later.
            let entries = c2_journal.entries(RUN).await.expect("entries");
            let of_the_call: Vec<_> = entries
                .iter()
                .filter(|entry| {
                    [EntryKind::Call, EntryKind::Decision, EntryKind::Result].contains(&entry.kind)
                })
                .map(|entry| entry.kind)
                .collect();
            check(
                of_the_call.is_empty(),
                format!("{what}: the chain holds the runner's call: {of_the_call:?}"),
            );
        }
        assert!(failed.is_empty(), "{}", failed.join("\n"));
    }

    /// #544, criteria 1 and 3: C1 claimed the run's row and took the
    /// process's token; past its lease, C2, a newer claim of this process,
    /// takes the row. C1 decides nothing from the store's answer to C2 on.
    #[tokio::test]
    async fn app_006_a_claimer_whose_row_a_newer_claim_of_its_process_took_decides_nothing() {
        a_newer_claim_of_the_process_decides_for_the_run(Runner::Claimed).await;
    }

    /// #544, criterion 3's third case (builder 1's, accepted on the issue):
    /// a run live in this process that never claimed its row, while a retry
    /// in this process claims it. The run's next decision is refused, its
    /// call is not sent, and nothing of it is stored.
    #[tokio::test]
    async fn app_006_a_live_run_whose_row_a_retry_of_its_process_claimed_decides_nothing() {
        a_newer_claim_of_the_process_decides_for_the_run(Runner::Live).await;
    }

    /// #544, the cross-process form (the architect's ruling on the issue,
    /// criterion 4 as amended): a run live in one `serve` whose row a
    /// second `serve` claims. From the store's answer to that claim on, the
    /// first's next decision is refused, `refund` is not called by it, and
    /// nothing of its call is stored, while the second's records are.
    #[tokio::test]
    async fn app_006_a_live_run_whose_row_another_serve_claimed_decides_nothing() {
        a_newer_claim_of_the_process_decides_for_the_run(Runner::LiveElsewhere).await;
    }

    /// A journal's store whose next append waits before it runs, whatever
    /// the run's records are written under (#544).
    #[derive(Default)]
    struct HeldAppend {
        rows: Arc<MemoryStore>,
        armed: std::sync::atomic::AtomicBool,
        there: tokio::sync::Notify,
        go: tokio::sync::Notify,
    }

    impl HeldAppend {
        async fn pass(&self) {
            if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
                self.there.notify_one();
                self.go.notified().await;
            }
        }
    }

    #[async_trait::async_trait]
    impl callgate_journal::Store for HeldAppend {
        async fn append(&self, entries: &[callgate_journal::Entry]) -> Result<(), StoreError> {
            self.append_with_results(entries, &[]).await
        }

        async fn append_with_results(
            &self,
            entries: &[callgate_journal::Entry],
            results: &[callgate_journal::SealedResult],
        ) -> Result<(), StoreError> {
            self.pass().await;
            self.rows.append_with_results(entries, results).await
        }

        async fn append_held(
            &self,
            run_id: &str,
            entries: &[callgate_journal::Entry],
            results: &[callgate_journal::SealedResult],
            own: &callgate_journal::OwnRow,
        ) -> Result<bool, StoreError> {
            self.pass().await;
            self.rows.append_held(run_id, entries, results, own).await
        }

        async fn entries(&self, run_id: &str) -> Result<Vec<callgate_journal::Entry>, StoreError> {
            self.rows.entries(run_id).await
        }
    }

    /// #544, the live run's own steps on its row, each with a record of the
    /// run held in the journal's queue across it: the run is healthy, so it
    /// goes on, and every record of it is stored, in order.
    ///
    /// - It stores its row (point 4 of the design note, 8100509045): a
    ///   record queued before is written although its row is not there yet.
    /// - It claims its row, answered within the short wait (the ruling
    ///   8100553338): a record queued before the claim is written, and the
    ///   ones after it are written under the claim.
    ///
    /// The step gets every chance to finish while the record is held, and
    /// the record is let go only then: a step that does not wait for the
    /// queue is done by that time, and its row has changed.
    #[tokio::test]
    async fn app_006_a_live_run_goes_on_with_a_record_queued_across_its_own_step() {
        use callgate_journal::{EntryKind, RunRecord};
        use std::sync::atomic::Ordering::SeqCst;

        for claims in [false, true] {
            let what = if claims { "claims" } else { "stores" };
            let store = Arc::new(HeldAppend::default());
            let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
            let suspensions = Suspensions::new(
                store.rows.clone(),
                Arc::new(ResultKey::new([3; 32])),
                journal.clone(),
                Duration::from_secs(60),
            );
            let snapshot = snapshot();
            let run = snapshot.run_id.as_str();
            let stored = RowHold::new();
            let runner = journal.claimer(run);
            let suspend = Suspend {
                suspensions: &suspensions,
                snapshot: &snapshot,
                stored: &stored,
                waited: &[],
                floor: &[],
                resume_run: true,
            };
            let asked = request("apr_1", run);
            journal.run_started(RunRecord::new(run, "python")).await;
            journal.flush_run(run).await.expect("the run's start");
            if claims {
                let first = suspend.store("apr_1", 1, &asked);
                assert_eq!(journal.as_runner(&runner, first).await, Ok(true));
            }

            store.armed.store(true, SeqCst);
            let state = journal.run_state(run, RunStateKind::Running);
            journal.as_runner(&runner, state).await;
            store.there.notified().await;
            let step = async {
                if claims {
                    suspend.claim("apr_1").await.map_err(|e| e.to_string())
                } else {
                    let stored = suspend.store("apr_1", 1, &asked).await;
                    stored.map_err(|e| format!("{e:?}"))
                }
            };
            let let_go = async {
                // The stores are in memory, so a step that waits for nothing
                // is done after a few turns of this one thread.
                for _ in 0..1_000 {
                    tokio::task::yield_now().await;
                }
                store.go.notify_one();
            };
            let (done, ()) = tokio::join!(journal.as_runner(&runner, step), let_go);
            assert_eq!(done, Ok(true), "{what}: the run's own step");

            let state = journal.run_state(run, RunStateKind::Suspended);
            journal.as_runner(&runner, state).await;
            assert_eq!(journal.flush_run(run).await, Ok(()), "{what}: it goes on");
            assert!(!journal.claim_lost(run), "{what}: no other claim took it");
            let kinds: Vec<_> = journal
                .entries(run)
                .await
                .expect("entries")
                .iter()
                .map(|entry| entry.kind)
                .collect();
            let expected = [
                EntryKind::RunStarted,
                EntryKind::RunState,
                EntryKind::RunState,
            ];
            assert_eq!(kinds, expected, "{what}: every record of the run");
        }
    }

    /// Item 7 of the same read: a store that cannot be read is not a claim.
    /// A stored run that holds no claim and cannot claim its row, because
    /// the store is down, may not journal its end, since nothing would check
    /// it. Its answer says that the store could not be read, never that
    /// there is no such run.
    #[tokio::test]
    async fn app_006_a_run_that_cannot_claim_its_row_does_not_end() {
        let store = Arc::new(Pauses::default());
        let (calls, _) = join_calls();
        let journal = Arc::new(Journal::new(store.rows.clone(), JournalConfig::default()));
        let suspensions = Suspensions::new(
            store.clone(),
            Arc::new(ResultKey::new([3; 32])),
            journal,
            Duration::ZERO,
        );
        let snapshot = snapshot();
        let run = snapshot.run_id.as_str();
        let stored = RowHold::new();
        let suspend = Suspend {
            suspensions: &suspensions,
            snapshot: &snapshot,
            stored: &stored,
            waited: &[],
            floor: &[],
            resume_run: true,
        };
        suspend
            .store("apr_1", 1, &request("apr_1", run))
            .await
            .expect("stored");
        store.down.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(!suspend.ending().await, "an end under no claim");
        let from = callgate_mcp::CallContext::new();
        let answer = crate::script::lost_claim(&calls, &suspensions, run, None, &from).await;
        assert_eq!(
            answer.structured_content,
            callgate_mcp::error_result(&store_unavailable(run)).structured_content,
            "{answer:?}"
        );
        store.down.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(suspend.ending().await, "the store is back");
    }
}
