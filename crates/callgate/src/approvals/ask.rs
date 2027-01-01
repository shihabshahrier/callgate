//! Asking a person (APP-005; gate.md, "Channels" and "Suspension"; rulings
//! on #217). A call the gate asks about, with approvals in use, becomes a
//! request in the store (APP-003's engine), goes out to the channels that
//! push it, and waits live: the run keeps its worker and its wall time is
//! paused, until an answer or `[approvals] timeout`.
//!
//! - **Answers** come from any channel into the store, by compare-and-set,
//!   so the first valid one decides. The terminal answers from another
//!   process; the callback listener and the MCP channel answer in this
//!   one, and wake the wait at once. Otherwise the wait reads the request
//!   again every [`POLL`].
//! - **The journal** gets one `approval` record per request, from the
//!   process whose call waits, whoever answered and in whichever process
//!   ([`Approvals::journal_decided`]). The wait expires its own request
//!   only ([`Approvals::expire`]); an answer from any process is only
//!   stored (finding 4 of the architect's review of #273).
//! - **An approval** becomes a permit only through the engine's
//!   [`Approvals::permit`], which verifies the item's token against the
//!   call and spends it once (invariant I3). A token that does not verify
//!   refuses the call.
//! - **A script's run** (APP-006) is stored before its request goes out,
//!   and keeps its worker only for `[approvals] short_wait`
//!   ([`Suspend`]): past it, [`Waited::Suspended`] stops the run, and the
//!   client resumes it once the request is answered. A live answer first
//!   claims the stored run, so it continues in one place only. A resumed
//!   run's call answers from the request it asked the first time
//!   ([`Ask::resume`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use callgate_gate::approvals::{KeyRing, PlanSummary, Taint};
use callgate_gate::{Answered, Decision, Refused};
use callgate_journal::{
    ApprovalRow, ApprovalState, Journal, RunStateKind, StoreError, UnreadableRequest,
};
use callgate_mcp::{CallContext, ClientAsk};
use callgate_proto::errors::ModelError;
use serde_json::Value;
use tokio::sync::Notify;

use super::body::request_body;
use super::callback::Callback;
use super::mcp::McpChannel;
use super::{
    Approvals, Asked, Called, Found, Kind, Pending, PermitError, PlanItem, RequestError, ResumeLine,
};
use crate::recorded::ChainRead;
use crate::suspend::{LiveWait, Open, RowHold, Suspend, Waits};

/// How often a waiting call reads its request again, for an answer another
/// process stored.
pub(crate) const POLL: Duration = Duration::from_millis(100);

/// What `suspending_wait` adds to `[journal] write_timeout` (#429,
/// interface.md's `requestState` bullet): a retry that took its answer
/// waits for a call that is suspending at most that long
/// ([`Approver::suspending_wait`]).
pub(crate) const SUSPENDING_MARGIN: Duration = Duration::from_secs(5);

/// The time a run has spent waiting for people: what its wall time does not
/// count (ruling 1 on #217).
#[derive(Debug, Default)]
pub(crate) struct PauseClock {
    /// The waits that ended, and when the one in progress began.
    state: Mutex<(Duration, Option<Instant>)>,
}

impl PauseClock {
    /// The time paused so far, the wait in progress included.
    pub(crate) fn paused(&self) -> Duration {
        let (done, since) = *lock(&self.state);
        done + since.map_or(Duration::ZERO, |since| since.elapsed())
    }

    /// Pauses the clock until the guard drops. Waits do not nest: a run
    /// waits for one call's answer at a time, and a second start while one
    /// is in progress keeps the first.
    fn start(&self) -> Paused<'_> {
        let mut state = lock(&self.state);
        if state.1.is_none() {
            state.1 = Some(Instant::now());
        }
        Paused(self)
    }
}

/// A pause in progress.
struct Paused<'c>(&'c PauseClock);

impl Drop for Paused<'_> {
    fn drop(&mut self) {
        let mut state = lock(&self.0.state);
        if let Some(since) = state.1.take() {
            state.0 += since.elapsed();
        }
    }
}

/// One call to ask about.
pub(crate) struct Ask<'a> {
    pub(crate) run_id: &'a str,
    pub(crate) seq: u64,
    /// The tool, as `server.tool`.
    pub(crate) tool: &'a str,
    /// The call's real arguments: the engine redacts and binds them.
    pub(crate) arguments: &'a Value,
    /// The gate's decision to ask.
    pub(crate) decision: &'a Decision,
    /// The ids of the matching rules that ask, which a grant answers
    /// (APP-004, ruling 4 on #216).
    pub(crate) asking: Vec<String>,
    /// The scopes a grant of it may take: those that can cover a later call
    /// of its run (F1 and F7 of the review of #289).
    pub(crate) scopes: Vec<String>,
    /// The policy's hash the call was decided under, and its tool's pinned
    /// definition hash, sealed with the item (R2 of the re-check of #289).
    pub(crate) policy_hash: &'a str,
    pub(crate) tool_hash: &'a str,
    /// For each label of the run's taint, the call that first added it
    /// (GAT-004; ruling 5 on #215).
    pub(crate) why: Vec<Taint>,
    /// The run's clock, paused while it waits; `None` for a call that is a
    /// run of its own, which has no wall time.
    pub(crate) pause: Option<&'a PauseClock>,
    /// The call that brought it, and so its client, when one is to be
    /// asked: a direct or passthrough call's, or a script's run's.
    pub(crate) client: Option<&'a CallContext>,
    /// The run, stored before its request goes out and suspended past the
    /// short wait (APP-006): a script's run or a one-call run (#390), whose
    /// request's text says how to resume it ([`Suspend::resume_run`]).
    /// `None` for a call that waits live.
    pub(crate) suspend: Option<Suspend<'a>>,
    /// The request this call asked before the run was suspended: a resumed
    /// run's pending call answers from it, and asks nothing new.
    pub(crate) resume: Option<&'a str>,
}

/// A script's plan to ask about, before it runs (APP-001): one request
/// for its call sites.
pub(crate) struct PlanAsk<'a> {
    pub(crate) run_id: &'a str,
    /// The sites shown, at most 64 bound and 256 listed (ruling 9 of the
    /// review of #288), in the order of their lines.
    pub(crate) items: Vec<PlanItem>,
    /// The whole script's counts.
    pub(crate) summary: PlanSummary,
    /// The script, whose MAC the request keeps.
    pub(crate) script: &'a str,
    /// The call that brought the script, whose client can be asked.
    pub(crate) client: Option<&'a CallContext>,
    /// How the run is stored while it waits, when runs can be stored
    /// (#397): stored with its plan's request before the request goes out,
    /// it gives up its wait after the short wait, as a call's run does.
    pub(crate) suspend: Option<Suspend<'a>>,
}

/// How a plan's request ended (APP-001).
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum PlanAnswer {
    /// A person approved it: its bound sites permit their calls
    /// ([`Approvals::permit_plan`]).
    Approved { approval_id: String },
    /// A person denied it.
    Denied { approval_id: String },
    /// Nobody answered before it expired.
    Expired { approval_id: String },
    /// A `requestState` retry on another `serve` claimed the plan first,
    /// and goes on with it there: this one does nothing more.
    Elsewhere { approval_id: String },
    /// No request could be made or read.
    Unavailable,
    /// The plan's first site, on this line of its script, is too large for
    /// any request to show (#407): nobody was asked.
    TooLarge(usize),
    /// The short wait passed with request `approval_id` still pending
    /// (#397): the run is stored, waiting for it, until `expires_at_ms`,
    /// and its next continuation (`resume_run`, a `requestState` retry or
    /// the identical script) goes on with it.
    Stored {
        approval_id: String,
        expires_at_ms: u64,
    },
    /// The run could not be stored before its request (#397): no request
    /// exists, and the run stops with this error (`journal_error`).
    Failed(ModelError),
}

/// The answer for a plan of run `run_id` whose request was not made.
fn plan_not_asked(run_id: &str, error: &RequestError) -> PlanAnswer {
    tracing::warn!(run_id = %run_id, error = ?error, "a plan's approval request could not be made");
    match error {
        RequestError::SiteTooLarge(line) => PlanAnswer::TooLarge(*line),
        RequestError::Arguments(refused) => {
            PlanAnswer::Failed(refused.error("The script was not run"))
        }
        _ => PlanAnswer::Unavailable,
    }
}

/// How a call of `tool` whose request was not made ends: refused for its
/// arguments, with `invalid_arguments` (#588), or as with no channel.
fn call_not_asked(tool: &str, error: &RequestError) -> Waited {
    match error {
        RequestError::Arguments(refused) => {
            Waited::Failed(refused.error(&format!("`{tool}` was not called")))
        }
        _ => Waited::Answered(Answered::Unavailable),
    }
}

/// What request `approval_id`, ended in `state` by the columns of a row
/// that cannot be read (#588), means for its call: its denial and its expiry
/// refuse it as any request's do, and an approval whose token nobody can
/// read permits nothing.
fn unreadable_answer(approval_id: &str, state: ApprovalState) -> Answered {
    let approval_id = approval_id.to_owned();
    match state {
        ApprovalState::Denied => Answered::Denied { approval_id },
        ApprovalState::Expired => Answered::Expired { approval_id },
        ApprovalState::Approved | ApprovalState::Pending | ApprovalState::Closed => {
            Answered::Unavailable
        }
    }
}

/// How an ask ended.
#[derive(Debug)]
pub(crate) enum Waited {
    /// The answer, which the gate decides with.
    Answered(Answered),
    /// One ask of a batch: its request `approval_id` was approved and is
    /// journaled as decided, and nothing is spent yet. The approval becomes
    /// the call's permit proof only when the batch acts on the call, in
    /// `seq` order ([`Approver::spend`]), so a call the run never reaches
    /// spends nothing (R3 of the re-check of #291).
    Approved {
        /// The approved request.
        approval_id: String,
    },
    /// The run is stored and waits on without its worker: it stops at
    /// this call, and resumes once request `approval_id` is answered.
    Suspended {
        /// The request the run waits for.
        approval_id: String,
        /// When that request expires, in ms since the Unix epoch.
        expires_at_ms: u64,
    },
    /// The run could not be stored before its request, so no request went
    /// out: the run stops with this error (`journal_error`).
    Failed(ModelError),
    /// Another claim had the run when it was to be stored again (#435): no
    /// request was stored or went out. The run stops here and answers from
    /// its row, as any claimer that lost its claim, and never names a
    /// request no store holds.
    Lost,
}

/// How the asks of [`Approver::ask_each`] ended.
#[derive(Debug)]
pub(crate) enum EachWaited {
    /// Every request was answered within the short wait, and the live run
    /// claimed itself: one per ask, in order, an answer or an approval not
    /// yet spent ([`Waited::Answered`], [`Waited::Approved`]).
    Answered(Vec<Waited>),
    /// The run is stored and stops at its batch: each ask's request and
    /// its expiry, in order, and the requests still open, by sequence.
    Suspended {
        each: Vec<(String, u64)>,
        open: Vec<Open>,
    },
    /// The run could not be stored before its requests, so none went out:
    /// the run stops with this error (`journal_error`).
    Failed(ModelError),
    /// Another claim had the run, as [`Waited::Lost`].
    Lost,
}

/// How a wait for a request ended.
enum WaitEnd {
    /// It was decided (approved, denied, or expired elsewhere): the row as
    /// read.
    Decided(Box<ApprovalRow>),
    /// It ended elsewhere, and its row cannot be read: its state, as its
    /// column says it (#588).
    Unreadable(UnreadableRequest),
    /// It expired here, and was journaled with it.
    ExpiredHere,
    /// The short wait passed with the request still pending.
    ShortWaitOver,
    /// Another claimer closed it: its run ends elsewhere, with no decision
    /// on it (B of the architect's delta read of #466 at `30ecad76`).
    Closed,
    /// It could not be read.
    Unavailable,
}

/// How a resumed call's request stands before the call is decided
/// ([`Approver::refused_before`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Before {
    /// It refused nothing: the gate decides.
    Open,
    /// It refused the call.
    Refused(Refused),
    /// Another claimer closed it: the run ends elsewhere, and this call is
    /// neither decided nor sent.
    Closed,
}

/// Asks people, through the channels in use, and waits for their answer.
#[derive(Debug)]
pub(crate) struct Approver {
    engine: Arc<Approvals>,
    /// The journal, for what a channel journals itself (a failed delivery).
    journal: Arc<Journal>,
    /// The local callback, when `channels` lists it.
    callback: Option<Arc<Callback>>,
    /// The MCP channel's waiting calls, when `channels` lists `mcp`.
    mcp: Option<McpChannel>,
    /// The resume key ring, `callgate.resume-key`, which signs the
    /// `requestState` that resumes a suspended run (Q3 on #280).
    resume_keys: Option<Arc<KeyRing>>,
    /// The waits in progress, by request, each with whether an answer was
    /// taken in this process while it was registered and the stores of an
    /// answer in flight here (#851), under one lock. An answer taken here
    /// wakes its wait at once. A plan answered through the `mcp` channel
    /// elsewhere belongs to the retry that carried the answer, which runs
    /// its script on its own `serve` (APP-001).
    waiting: Arc<Mutex<HashMap<String, WaitEntry>>>,
    /// The `sent_out` stage in this process, for unit tests: when set, a
    /// request's call, batch or plan, once its request has gone out and
    /// before its wait reads it, notifies the first and waits for the
    /// second (S3 of the review of #431's fix).
    #[cfg(test)]
    pub(crate) sent_out_stage: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    /// The `answer_stored` stage in this process, for unit tests (#851):
    /// when set, a retry whose answer was stored, before it marks the
    /// answer as taken here, notifies the first and waits for the second.
    #[cfg(test)]
    pub(crate) answer_stored_stage: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    /// The `answer_judging` stage in this process, for unit tests (#851):
    /// when set, a retry whose answer was judged, before its store starts,
    /// notifies the first and waits for the second.
    #[cfg(test)]
    pub(crate) answer_judging_stage: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
}

/// Whether a wait that has an answer goes on with it here: its run was
/// not stored (`suspend`), or this wait claims it back first, waiting on
/// `approval_id`. `Ok(false)` when another claimer has it, and an error when
/// the store cannot tell.
///
/// Every wait that goes on passes here, whatever its answer is (the ruling
/// 8129675489 on #588). One whose run was stored with no live wait (#405)
/// handed `client` its request to hold until the run is torn down. This run
/// is not, so the request is taken back: the channel then gives the client
/// the call's result, and does not wait for a teardown that will not come.
async fn goes_on(
    suspend: Option<&Suspend<'_>>,
    approval_id: &str,
    client: Option<&CallContext>,
) -> Result<bool, StoreError> {
    let Some(suspend) = suspend else {
        return Ok(true);
    };
    let claimed = suspend.claim(approval_id).await?;
    if claimed
        && suspend.stores_at_once()
        && let Some(input) = client.and_then(CallContext::input)
    {
        input.send_replace(None);
    }
    Ok(claimed)
}

impl Approver {
    /// Asks through `engine`'s store, journaling to `journal`.
    pub(crate) fn new(engine: Arc<Approvals>, journal: Arc<Journal>) -> Self {
        Self {
            engine,
            journal,
            callback: None,
            mcp: None,
            resume_keys: None,
            waiting: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(test)]
            sent_out_stage: Mutex::new(None),
            #[cfg(test)]
            answer_stored_stage: Mutex::new(None),
            #[cfg(test)]
            answer_judging_stage: Mutex::new(None),
        }
    }

    /// The `sent_out` stage (`script.rs`, [`hold_if_asked`]): a request
    /// has gone out on every channel, its `input_required` handed, and its
    /// wait has not read it yet. An answer taken here finds the wait
    /// (#431).
    ///
    /// [`hold_if_asked`]: crate::script::hold_if_asked
    async fn sent_out(&self) {
        crate::script::hold_if_asked("sent_out").await;
        #[cfg(test)]
        {
            let stage = lock(&self.sent_out_stage).clone();
            if let Some((held, release)) = stage {
                held.notify_one();
                release.notified().await;
            }
        }
    }

    /// The test stages of a store of an answer in this process (#851),
    /// read before the store's task starts.
    pub(crate) fn store_stages(&self) -> StoreStages {
        StoreStages {
            #[cfg(test)]
            judging: lock(&self.answer_judging_stage).clone(),
            #[cfg(test)]
            stored: lock(&self.answer_stored_stage).clone(),
        }
    }

    /// Whether a wait for request `approval_id` is registered in this
    /// process, for #851's rows.
    #[cfg(test)]
    pub(crate) fn waits_for(&self, approval_id: &str) -> bool {
        lock(&self.waiting).contains_key(approval_id)
    }

    /// Asks clients that can answer too (`mcp` in `channels`).
    pub(crate) fn asking_clients(self) -> Self {
        self.asking(McpChannel::default())
    }

    /// Asks clients through `mcp`.
    pub(crate) fn asking(mut self, mcp: McpChannel) -> Self {
        self.mcp = Some(mcp);
        self
    }

    /// The MCP channel, when it is in use.
    pub(crate) fn mcp(&self) -> Option<&McpChannel> {
        self.mcp.as_ref()
    }

    /// `suspending_wait` (#429): how long a retry that took its answer
    /// waits at most for the call it drives once that call is suspending.
    /// The call has nothing left to wait for a person on; it stores its run
    /// and ends. `[journal] write_timeout` bounds the journal's writes; the
    /// stores of runs and approvals have no such bound, so the wait is that
    /// plus [`SUSPENDING_MARGIN`], read from the journal in effect, which
    /// leaves them room and does not promise that they fit.
    pub(crate) fn suspending_wait(&self) -> Duration {
        self.journal.write_timeout() + SUSPENDING_MARGIN
    }

    /// Signs the `requestState` of a run that is stored while it asks
    /// under `keys`, so a retry resumes it (Q3 on #280).
    pub(crate) fn resuming(mut self, keys: Arc<KeyRing>) -> Self {
        self.resume_keys = Some(keys);
        self
    }

    /// The resume key ring, when runs can be resumed by a retry.
    pub(crate) fn resume_keys(&self) -> Option<&KeyRing> {
        self.resume_keys.as_deref()
    }

    /// Asks through the local callback too: each request is delivered to it.
    pub(crate) fn callback(mut self, callback: Arc<Callback>) -> Self {
        self.callback = Some(callback);
        self
    }

    /// The engine, for the channels that take answers in this process.
    pub(crate) fn engine(&self) -> &Arc<Approvals> {
        &self.engine
    }

    /// Wakes the wait for request `approval_id`, once an answer to it was
    /// stored in this process through a channel whose store and this call
    /// run in one task (the local callback). A wait that is registered
    /// takes it, even one that has just found its short wait over
    /// ([`waited_here`](Self::waited_here)); a wait registers before its
    /// request goes out ([`register`](Self::register)), so an answer finds
    /// a wait that is there or one that has given up (#431).
    ///
    /// A retry's answer on `mcp` is announced to the wait before its store
    /// starts instead ([`storing`](Self::storing), #851). The order that
    /// holds: while a store is in flight here, the wait keeps its
    /// registration, so whatever the order of the store, its mark and the
    /// wait's reads, an answer this process stored ends the wait as
    /// answered here, and one another process stored ends it as elsewhere.
    pub(crate) fn answered(&self, approval_id: &str) {
        let mut waiting = lock(&self.waiting);
        if let Some(entry) = waiting.get_mut(approval_id) {
            entry.answered = true;
            entry.woken.notify_one();
        }
    }

    /// Announces a store of an answer to request `approval_id` about to
    /// start in this process (#851, rule 1). When this process's wait for
    /// the request is registered, the store is counted on that wait's entry,
    /// and the wait does not close while it is in flight
    /// ([`Registered::close`]). A store for a request cannot start before
    /// its wait is registered: the wait registers before its request goes
    /// out (`register` before `send_out` in all three askers), and a store
    /// needs an answer to a request that went out.
    ///
    /// The guard ends once: [`Storing::stored`] marks the wait it counted
    /// on as answered here, [`Storing::refused`] marks nothing, and a guard
    /// dropped with neither (a panic in the store, or the runtime ending)
    /// drops its count and marks nothing. The store and its end run in a
    /// task of their own, which the retry awaits, so a retry dropped in the
    /// middle of its store does not leave the store without its end.
    pub(crate) fn storing(&self, approval_id: &str) -> Storing {
        let counted = lock(&self.waiting).get_mut(approval_id).map(|entry| {
            entry.storing += 1;
            entry.woken.clone()
        });
        Storing {
            waiting: self.waiting.clone(),
            approval_id: approval_id.to_owned(),
            counted,
            ended: false,
        }
    }

    /// Registers this process's wait for request `approval_id`, before the
    /// request goes out: an answer taken here from then on is the wait's
    /// (S3 of the review of #431's fix). The wait is gone when the returned
    /// guard is closed or dropped.
    fn register(&self, approval_id: &str) -> Registered<'_> {
        let woken = Arc::new(Notify::new());
        lock(&self.waiting).insert(
            approval_id.to_owned(),
            WaitEntry {
                woken: woken.clone(),
                answered: false,
                storing: 0,
                settled: Arc::new(Notify::new()),
            },
        );
        Registered {
            approver: self,
            approval_id: approval_id.to_owned(),
            woken,
        }
    }

    /// The answer to `ask`: a request is made, the run waits for it, and
    /// the answer is what [`Gate::answer`](callgate_gate::Gate::answer)
    /// decides with. A request that cannot be made or read is
    /// [`Answered::Unavailable`]. A run that can be stored, a script's or
    /// a one-call run (#390), is stored before the request goes out, and
    /// stops ([`Waited::Suspended`]) once the short wait passes; the call
    /// that asked notes it (#431).
    pub(crate) async fn ask(self: &Arc<Self>, ask: Ask<'_>) -> Waited {
        let client = ask.client;
        let waited = self.ask_and_wait(ask).await;
        if let Waited::Suspended { approval_id, .. } = &waited {
            note_stored(client, approval_id);
        }
        waited
    }

    /// [`ask`](Self::ask), before the call notes a stored wait.
    async fn ask_and_wait(self: &Arc<Self>, ask: Ask<'_>) -> Waited {
        // The decision a spend of its approval is kept under (answer (i) on
        // item 2 of #396).
        let decision_id = ask.decision.id.to_string();
        let call = Called {
            run_id: ask.run_id,
            tool: ask.tool,
            arguments: ask.arguments,
            decision: Some(&decision_id),
        };
        if let Some(approval_id) = ask.resume {
            return self.resumed(approval_id, &call, ask.seq, ask.suspend).await;
        }
        let pending = match self.engine.prepare_for(
            ask.run_id,
            Kind::Call,
            vec![asked(&ask)],
            self.engine.now_ms(),
            // What the person gives the assistant once they answer, where
            // the run is stored: what its surface offers (C of the
            // architect's review of #396).
            match &ask.suspend {
                None => ResumeLine::None,
                Some(suspend) if suspend.resume_run => ResumeLine::ResumeRun,
                Some(_) => ResumeLine::SameCall,
            },
        ) {
            Ok(pending) => pending,
            Err(error) => {
                tracing::warn!(run_id = %ask.run_id, error = ?error, "an approval request could not be made");
                return call_not_asked(ask.tool, &error);
            }
        };
        let approval_id = pending.approval_id.clone();
        // A stored run and its request are written together, with its
        // script key, all or none (ruling 4 on #218 and N1 of the re-check
        // of #368): no request exists whose run is not stored, and no stored
        // run lacks its request. A run that cannot be stored asks nothing.
        if let Some(suspend) = &ask.suspend {
            match suspend.store(&approval_id, ask.seq, &pending.row).await {
                Ok(true) => {}
                // Another claim took the run (#435): it asks nothing and
                // stops here, and its end answers from the run's row.
                Ok(false) => return Waited::Lost,
                Err(error) => return Waited::Failed(error),
            }
        } else if let Err(error) = self.engine.insert(&pending).await {
            tracing::warn!(run_id = %ask.run_id, error = ?error, "an approval request could not be stored");
            return call_not_asked(ask.tool, &error);
        }
        if ask.suspend.is_some() {
            self.journal
                .run_state(ask.run_id, RunStateKind::AwaitingCallApproval)
                .await;
        }
        let _paused = ask.pause.map(PauseClock::start);
        let expires_at_ms = pending.row.expires_at_ms;
        // A stored run's `requestState` resumes it (Q3 on #280), on any
        // `serve` of the store.
        let registered = self.register(&approval_id);
        let at_once = ask.suspend.as_ref().is_some_and(Suspend::stores_at_once);
        let (delivery, elicitation) =
            self.send_out(&pending, ask.client, ask.suspend.is_some(), true, at_once);
        self.sent_out().await;
        let live = ask.suspend.as_ref().map(Suspend::live_wait);
        let end = self.waited(&registered, live.as_ref(), ask.client).await;
        let stopping = live.as_ref().is_some_and(LiveWait::stopped);
        drop(live);
        // Another claimer has the run, or the store cannot tell: this wait
        // leaves it stored.
        let suspended = || Waited::Suspended {
            approval_id: approval_id.clone(),
            expires_at_ms,
        };
        match end {
            WaitEnd::ShortWaitOver => {
                // The callback keeps delivering the request while it is
                // pending, after the run gives its worker back. Not once
                // `serve` stops: the run is released then, and this process
                // journals nothing more of it (#383).
                if let Some(delivery) = delivery
                    && !stopping
                {
                    delivery.detach();
                }
                drop(elicitation);
                return suspended();
            }
            // Ended elsewhere, as when another claimer took the run first.
            WaitEnd::Closed => return suspended(),
            _ => {}
        }
        // Its run goes on, whatever the answer, only once it claims its row:
        // a resume elsewhere may have claimed it first, and a request
        // answered later would otherwise run it a second time beside this
        // one (#435, part 2).
        if !matches!(
            goes_on(ask.suspend.as_ref(), &approval_id, ask.client).await,
            Ok(true)
        ) {
            return suspended();
        }
        let waited = match end {
            // The first two returned above.
            WaitEnd::ShortWaitOver | WaitEnd::Closed | WaitEnd::Unavailable => {
                Answered::Unavailable
            }
            WaitEnd::ExpiredHere => Answered::Expired {
                approval_id: approval_id.clone(),
            },
            WaitEnd::Unreadable(request) => {
                self.engine
                    .journal_unreadable(ask.run_id, &approval_id, &request, false)
                    .await;
                unreadable_answer(&approval_id, request.state)
            }
            WaitEnd::Decided(row) => match self.act(&row, &call).await {
                Some(answered) => answered,
                None => return suspended(),
            },
        };
        if ask.suspend.is_some() {
            self.journal
                .run_state(ask.run_id, RunStateKind::Running)
                .await;
        }
        drop(delivery);
        drop(elicitation);
        Waited::Answered(waited)
    }

    /// The answers to `asks`, the asking calls of one batch of a run that
    /// can be stored, when there are two or more (EXE-006, K4 of the review
    /// of #285): each call asks its own request, so each is answered on its
    /// own. The run is stored once, waiting on them all, before any goes
    /// out (ruling 4 on #218), and waits for every answer within one short
    /// wait. If all come, the run claims itself and each call is decided
    /// with its own answer; else it is suspended, waiting on those still
    /// open, and `resume_run` replays it once none is. A request that
    /// cannot be made or stored makes every ask [`Answered::Unavailable`]:
    /// no call is asked about with a request missing, and none of the
    /// requests is stored, since the run and all its requests are stored in
    /// one transaction (F7 of the re-check of #285, N1 of the re-check of
    /// #368).
    pub(crate) async fn ask_each(
        self: &Arc<Self>,
        asks: Vec<Ask<'_>>,
        suspend: Suspend<'_>,
    ) -> EachWaited {
        let client = asks.first().and_then(|ask| ask.client);
        let waited = self.ask_each_and_wait(asks, suspend).await;
        if let EachWaited::Suspended { each, .. } = &waited {
            for (approval_id, _) in each {
                note_stored(client, approval_id);
            }
        }
        waited
    }

    /// [`ask_each`](Self::ask_each), before the call notes a stored wait.
    async fn ask_each_and_wait(
        self: &Arc<Self>,
        asks: Vec<Ask<'_>>,
        suspend: Suspend<'_>,
    ) -> EachWaited {
        let unavailable = || {
            EachWaited::Answered(
                asks.iter()
                    .map(|_| Waited::Answered(Answered::Unavailable))
                    .collect(),
            )
        };
        let Some(first) = asks.first() else {
            return EachWaited::Answered(Vec::new());
        };
        let (run_id, pause, client) = (first.run_id, first.pause, first.client);
        let now = self.engine.now_ms();
        let mut pendings = Vec::with_capacity(asks.len());
        for ask in &asks {
            match self.engine.prepare_for(
                ask.run_id,
                Kind::Call,
                vec![asked(ask)],
                now,
                ResumeLine::ResumeRun,
            ) {
                Ok(pending) => pendings.push(pending),
                Err(error) => {
                    tracing::warn!(run_id = %ask.run_id, error = ?error, "an approval request could not be made");
                    return match call_not_asked(ask.tool, &error) {
                        Waited::Failed(error) => EachWaited::Failed(error),
                        _ => unavailable(),
                    };
                }
            }
        }
        let waits: Vec<Waits> = asks
            .iter()
            .zip(&pendings)
            .map(|(ask, pending)| Waits {
                approval_id: pending.approval_id.clone(),
                sequence: ask.seq,
            })
            .collect();
        // The run, its requests and its script key, all or none (N1 of the
        // re-check of #368): a batch whose run cannot be stored asks nothing.
        let rows: Vec<_> = pendings.iter().map(|pending| pending.row.clone()).collect();
        match suspend.store_all(&waits, &rows).await {
            Ok(true) => {}
            // Another claim took the run (#435), as for one call.
            Ok(false) => return EachWaited::Lost,
            Err(error) => return EachWaited::Failed(error),
        }
        self.journal
            .run_state(run_id, RunStateKind::AwaitingCallApproval)
            .await;
        let _paused = pause.map(PauseClock::start);
        // Sent in `seq` order. A client that holds one request at a time (a
        // 2026-07-28 client's `input_required`) is handed only the first now,
        // and each next one once the one before is answered (below, or by a
        // `requestState` retry): handing it every request, the last first,
        // let it read a later one before the first replaced it (the
        // tester's re-check of #285).
        let registered: Vec<_> = pendings
            .iter()
            .map(|pending| self.register(&pending.approval_id))
            .collect();
        let at_once = suspend.stores_at_once();
        let sent: Vec<_> = pendings
            .iter()
            .enumerate()
            .map(|(index, pending)| self.send_out(pending, client, true, index == 0, at_once))
            .collect();
        self.sent_out().await;
        let live = suspend.live_wait();
        let mut ends = Vec::with_capacity(pendings.len());
        for (index, pending) in pendings.iter().enumerate() {
            // A client that holds one request at a time is handed the next
            // once the one before is answered.
            if index > 0
                && matches!(ends.last(), Some(WaitEnd::Decided(_)))
                && let (Some(_), Some(client)) = (&self.mcp, client)
                && matches!(client.ask(), Some(ClientAsk::InputRequired))
            {
                self.ask_input(pending, client, true, at_once);
            }
            ends.push(self.waited(&registered[index], Some(&live), client).await);
        }
        let stopping = live.stopped();
        drop(live);
        let each: Vec<(String, u64)> = pendings
            .iter()
            .map(|pending| (pending.approval_id.clone(), pending.row.expires_at_ms))
            .collect();
        let open: Vec<Open> = ends
            .iter()
            .zip(&waits)
            .zip(&pendings)
            .filter(|((end, _), _)| matches!(end, WaitEnd::ShortWaitOver))
            .map(|((_, waits), pending)| Open {
                approval_id: waits.approval_id.clone(),
                sequence: waits.sequence,
                expires_at_ms: pending.row.expires_at_ms,
            })
            .collect();
        if !open.is_empty() {
            // The callback keeps delivering each request while it is
            // pending, after the run gives its worker back. Not once `serve`
            // stops (#383), as for one call.
            for (delivery, elicitation) in sent {
                if let Some(delivery) = delivery
                    && !stopping
                {
                    delivery.detach();
                }
                drop(elicitation);
            }
            return EachWaited::Suspended { each, open };
        }
        // Every request is answered: the live run goes on only if it claims
        // the stored run, which a resume elsewhere may have claimed first.
        // Or one of them was closed by another claimer, which ends the run.
        if ends.iter().any(|end| matches!(end, WaitEnd::Closed))
            || !matches!(
                goes_on(Some(&suspend), &waits[0].approval_id, client).await,
                Ok(true)
            )
        {
            let open = waits
                .iter()
                .zip(&each)
                .map(|(waits, (_, expires_at_ms))| Open {
                    approval_id: waits.approval_id.clone(),
                    sequence: waits.sequence,
                    expires_at_ms: *expires_at_ms,
                })
                .collect();
            return EachWaited::Suspended { each, open };
        }
        let mut answers = Vec::with_capacity(asks.len());
        for ((ask, end), (approval_id, _)) in asks.iter().zip(ends).zip(&each) {
            let call = Called {
                run_id,
                tool: ask.tool,
                arguments: ask.arguments,
                decision: None,
            };
            answers.push(match end {
                // Journaled as decided now; spent only at the call's turn
                // (R3 of the re-check of #291).
                WaitEnd::Decided(row) if row.state == ApprovalState::Approved => {
                    self.engine
                        .journal_decided(&row, self.engine.now_ms())
                        .await;
                    Waited::Approved {
                        approval_id: row.approval_id.clone(),
                    }
                }
                WaitEnd::Decided(row) => match self.act(&row, &call).await {
                    Some(answered) => Waited::Answered(answered),
                    None => Waited::Suspended {
                        approval_id: row.approval_id.clone(),
                        expires_at_ms: row.expires_at_ms,
                    },
                },
                WaitEnd::ExpiredHere => Waited::Answered(Answered::Expired {
                    approval_id: approval_id.clone(),
                }),
                WaitEnd::Unreadable(request) => {
                    self.engine
                        .journal_unreadable(run_id, approval_id, &request, false)
                        .await;
                    Waited::Answered(unreadable_answer(approval_id, request.state))
                }
                WaitEnd::Closed | WaitEnd::Unavailable | WaitEnd::ShortWaitOver => {
                    Waited::Answered(Answered::Unavailable)
                }
            });
        }
        self.journal.run_state(run_id, RunStateKind::Running).await;
        drop(sent);
        EachWaited::Answered(answers)
    }

    /// Sends request `pending` out through the channels that push it, each
    /// until its guard drops; a 2026-07-28 client's `requestState` resumes
    /// the run when it is `resumable`. Such a client, which holds one
    /// request at a time, is handed this one now only when `hand` is set,
    /// and told the run waits only once its row is free when `at_once`:
    /// the run is stored with no live wait (#405).
    fn send_out(
        self: &Arc<Self>,
        pending: &Pending,
        client: Option<&CallContext>,
        resumable: bool,
        hand: bool,
        at_once: bool,
    ) -> (Option<AbortOnDrop>, Option<NotifyOnDrop>) {
        // The channels that push the request show the row as it was sealed,
        // never one read back (finding 9 of the review of #273).
        let row = &pending.row;
        // The callback gets the request until it is answered or expires.
        let delivery = self.callback.as_ref().map(|callback| {
            AbortOnDrop(Some(tokio::spawn(callback.clone().deliver(
                self.clone(),
                row.run_id.clone(),
                pending.approval_id.clone(),
                request_body(row),
            ))))
        });
        // The client, when it can answer (the MCP channel): a 2025-era one
        // is sent an elicitation; a 2026-07-28 one gets `input_required`.
        let mut elicitation = None;
        if let (Some(_), Some(client)) = (&self.mcp, client) {
            match client.ask() {
                Some(ClientAsk::Elicit(peer)) => {
                    // The elicitation runs on its own, and is cancelled at
                    // the client once the wait ends without its answer.
                    let decided = Arc::new(Notify::new());
                    tokio::spawn(self.clone().elicit(
                        peer.clone(),
                        row.clone(),
                        decided.clone(),
                        client.ended(),
                    ));
                    elicitation = Some(NotifyOnDrop(decided));
                }
                Some(ClientAsk::InputRequired) if hand => {
                    self.ask_input(pending, client, resumable, at_once);
                }
                Some(ClientAsk::InputRequired) => {}
                None => {}
            }
        }
        (delivery, elicitation)
    }

    /// Hands request `pending` to `client`'s call, a 2026-07-28 client's,
    /// to return as `input_required`. Never waits on the client: a request
    /// no retry took is replaced (finding 1 of the review of #273). When
    /// `at_once`, the run is stored waiting on it with no live wait, and
    /// the call says so first: the channel returns the request only once
    /// the call has ended, its row free (#405).
    fn ask_input(&self, pending: &Pending, client: &CallContext, resumable: bool, at_once: bool) {
        if let (Some(input), Some(asked)) =
            (client.input(), self.input_required(&pending.row, resumable))
        {
            if let Some(mcp) = &self.mcp {
                mcp.handed(&pending.row);
            }
            if at_once && let Some(stored) = client.stored_waits() {
                stored.at_once(&pending.approval_id);
            }
            input.send_replace(Some(asked));
        }
    }

    /// [`waited_here`](Self::waited_here)'s end.
    async fn waited(
        &self,
        registered: &Registered<'_>,
        live: Option<&LiveWait>,
        client: Option<&CallContext>,
    ) -> WaitEnd {
        self.waited_here(registered, live, client).await.0
    }

    /// Waits for `registered`'s request ([`wait`](Self::wait)), and gives
    /// the wait up: its end, and whether the answer was taken in this
    /// process (APP-001).
    ///
    /// An answer taken here while the wait is registered, from before its
    /// request went out, is this wait's: one taken after the wait last read
    /// its request, as it found its short wait over, is read again here, so
    /// the call goes on with it rather than storing its run with the
    /// request decided (#431). Once the wait has given up, an answer
    /// reaches no wait here: the call notes that its run was stored
    /// ([`note_stored`]), and the retry that carried the answer goes on
    /// with the stored run.
    ///
    /// A wait given up for good marks `client`'s call as suspending (#429):
    /// it stores its run and ends, so the retry that drives it waits for
    /// that end for `suspending_wait` at most.
    async fn waited_here(
        &self,
        registered: &Registered<'_>,
        live: Option<&LiveWait>,
        client: Option<&CallContext>,
    ) -> (WaitEnd, bool) {
        let until = live.map(|live| live.until);
        let mut end = self.wait(registered, live, until).await;
        // Once no store of an answer to the request is in flight here
        // (#851), or past the close's bound with one still in flight.
        let closed = registered.close().await;
        // The test stage `wait_closed` (#851): the wait has read its
        // request and given up its registration.
        crate::script::hold_if_asked("wait_closed").await;
        if closed != Closed::NotHere && matches!(end, WaitEnd::ShortWaitOver) {
            // An answer stored here, or a store here still in flight, after
            // the wait's last read: this read finds the request as it is.
            end = self.wait(registered, live, Some(Instant::now())).await;
        }
        // A store here still in flight past the bound: its outcome is not
        // known, and the request's is. Decided on `mcp`, the wait takes it
        // as answered here: the plan is still claimed before anything runs
        // (`claim_plan`), so it runs once, and only approved. If the same
        // answer also reached another `serve`, the first claim runs the plan
        // and the other's client gets `approval_decided` (#851).
        let here = match closed {
            Closed::Here => true,
            Closed::NotHere => false,
            Closed::InFlight => {
                matches!(&end, WaitEnd::Decided(row) if row.channel.as_deref() == Some("mcp"))
            }
        };
        if matches!(end, WaitEnd::ShortWaitOver) {
            // Given up for good: no answer reaches this wait now. The mark
            // comes before the stage, so a retry held behind it is bounded.
            if let Some(waits) = client.and_then(CallContext::stored_waits) {
                waits.suspending();
            }
            crate::script::hold_if_asked("past_wait").await;
        }
        (end, here)
    }

    /// The answer to `ask`, a script's plan (APP-001; gate.md, "Plan
    /// preview", step 4): one request for its sites goes out on every
    /// channel, and the script waits for it before any worker runs it.
    /// When runs can be stored (`ask.suspend`), the run is stored with the
    /// request before it goes out, and waits for it at most the short wait
    /// (#397): past it, [`PlanAnswer::Stored`], and the run's next
    /// continuation goes on with it; an answer within it goes on here once
    /// this wait claims the stored run. Otherwise it waits live until the
    /// answer or `[approvals] timeout`. Once it is decided, the plan is
    /// claimed ([`Approvals::claim_plan`]): a 2026-07-28 client's retry on
    /// another `serve` may have claimed it first, and goes on there
    /// ([`PlanAnswer::Elsewhere`]). The claimer journals the decided
    /// request, once.
    ///
    /// A call whose stored plan's wait ended without the run
    /// ([`PlanAnswer::Stored`], [`PlanAnswer::Elsewhere`]) notes that its
    /// run was stored waiting on the plan's request (#431).
    pub(crate) async fn ask_plan(self: &Arc<Self>, ask: PlanAsk<'_>) -> PlanAnswer {
        let (client, stores) = (ask.client, ask.suspend.is_some());
        let answer = self.ask_plan_and_wait(ask).await;
        if stores
            && let PlanAnswer::Stored { approval_id, .. } | PlanAnswer::Elsewhere { approval_id } =
                &answer
        {
            note_stored(client, approval_id);
        }
        answer
    }

    /// [`ask_plan`](Self::ask_plan), before the call notes a stored wait.
    async fn ask_plan_and_wait(self: &Arc<Self>, ask: PlanAsk<'_>) -> PlanAnswer {
        let now = self.engine.now_ms();
        let pending = match &ask.suspend {
            // A stored run and its plan's request are written together,
            // all or none (ruling 4 on #218, N1 of the re-check of #368).
            Some(suspend) => {
                let pending = match self
                    .engine
                    .plan_request(ask.run_id, ask.items, ask.summary, ask.script, now, true)
                    .await
                {
                    Ok(pending) => pending,
                    Err(error) => return plan_not_asked(ask.run_id, &error),
                };
                match suspend.store_plan(&pending.row).await {
                    Ok(true) => {}
                    // A run waits for its plan before it has a row, so this
                    // is a run another claimer has (#435).
                    Ok(false) => {
                        return PlanAnswer::Elsewhere {
                            approval_id: pending.approval_id,
                        };
                    }
                    Err(error) => return PlanAnswer::Failed(error),
                }
                pending
            }
            None => match self
                .engine
                .request_plan(ask.run_id, ask.items, ask.summary, ask.script, now)
                .await
            {
                Ok(pending) => pending,
                Err(error) => return plan_not_asked(ask.run_id, &error),
            },
        };
        let approval_id = pending.approval_id.clone();
        let expires_at_ms = pending.row.expires_at_ms;
        let registered = self.register(&approval_id);
        let at_once = ask.suspend.as_ref().is_some_and(Suspend::stores_at_once);
        let (delivery, elicitation) = self.send_out(&pending, ask.client, false, true, at_once);
        self.sent_out().await;
        let live = ask.suspend.as_ref().map(Suspend::live_wait);
        let (end, here) = self
            .waited_here(&registered, live.as_ref(), ask.client)
            .await;
        let stopping = live.as_ref().is_some_and(LiveWait::stopped);
        drop(live);
        if matches!(end, WaitEnd::ShortWaitOver) {
            // The callback keeps delivering the request while it is
            // pending, after the call gives up its wait. Not once `serve`
            // stops (#383), as for a call.
            if let Some(delivery) = delivery
                && !stopping
            {
                delivery.detach();
            }
            drop(elicitation);
            return PlanAnswer::Stored {
                approval_id,
                expires_at_ms,
            };
        }
        drop((delivery, elicitation));
        match end {
            // A 2026-07-28 client's retry carried the answer to another
            // `serve`, which runs the script there once it claims the plan
            // (ruling on #288): this wait leaves it to that retry, whose
            // client gets the result.
            WaitEnd::Decided(row) if row.channel.as_deref() == Some("mcp") && !here => {
                PlanAnswer::Elsewhere { approval_id }
            }
            WaitEnd::Decided(row) => {
                // The stored run goes on here only if this wait claims it:
                // a continuation on another `serve` may have claimed it
                // first, and goes on there. A claim the store cannot tell
                // leaves the run stored, as a wait past the short wait
                // does, for its next continuation (D of the review of
                // #419).
                match goes_on(ask.suspend.as_ref(), &approval_id, ask.client).await {
                    Ok(true) => {}
                    Ok(false) => return PlanAnswer::Elsewhere { approval_id },
                    Err(_) => {
                        return PlanAnswer::Stored {
                            approval_id,
                            expires_at_ms,
                        };
                    }
                }
                // A decided plan whose row changed in the store answers
                // nothing (N3 of the re-check of #288): journaled as
                // `approval_invalid`, as a call's is, and no call is made.
                if !self.engine.seals_hold(&row, self.engine.now_ms()).await {
                    return PlanAnswer::Unavailable;
                }
                match self.engine.claim_plan(&approval_id).await {
                    Ok(true) => {}
                    Ok(false) => return PlanAnswer::Elsewhere { approval_id },
                    Err(error) => {
                        tracing::warn!(approval_id, error = %error, "a plan could not be claimed");
                        return PlanAnswer::Unavailable;
                    }
                }
                self.engine
                    .journal_decided(&row, self.engine.now_ms())
                    .await;
                match row.state {
                    ApprovalState::Approved => PlanAnswer::Approved { approval_id },
                    ApprovalState::Denied => PlanAnswer::Denied { approval_id },
                    ApprovalState::Expired => PlanAnswer::Expired { approval_id },
                    // Its run ended elsewhere.
                    ApprovalState::Closed => PlanAnswer::Elsewhere { approval_id },
                    ApprovalState::Pending => PlanAnswer::Unavailable,
                }
            }
            // Expired here, and journaled with it; or its request cannot be
            // read (the ruling 8131433496 on #588). A stored run is ended by
            // whoever claims it: ended with its row still waiting, an answer
            // given later could run it after its end.
            WaitEnd::ExpiredHere | WaitEnd::Unreadable(_) | WaitEnd::Unavailable => {
                match goes_on(ask.suspend.as_ref(), &approval_id, ask.client).await {
                    Ok(true) => {}
                    Ok(false) => return PlanAnswer::Elsewhere { approval_id },
                    Err(_) => {
                        return PlanAnswer::Stored {
                            approval_id,
                            expires_at_ms,
                        };
                    }
                }
                let request = match end {
                    WaitEnd::Unreadable(request) => request,
                    WaitEnd::Unavailable => return PlanAnswer::Unavailable,
                    _ => return PlanAnswer::Expired { approval_id },
                };
                self.engine
                    .journal_unreadable(ask.run_id, &approval_id, &request, false)
                    .await;
                match request.state {
                    ApprovalState::Denied => PlanAnswer::Denied { approval_id },
                    ApprovalState::Expired => PlanAnswer::Expired { approval_id },
                    ApprovalState::Approved | ApprovalState::Pending | ApprovalState::Closed => {
                        PlanAnswer::Unavailable
                    }
                }
            }
            WaitEnd::Closed => PlanAnswer::Elsewhere { approval_id },
            // It returned above.
            WaitEnd::ShortWaitOver => PlanAnswer::Unavailable,
        }
    }

    /// The answer to a resumed run's pending call, from the request it
    /// asked before it was suspended (ruling 6 on #218): its approval
    /// applies only if the gate still asks, which it does by asking again.
    /// The resume claimed the stored run already. A request still pending
    /// stores the run again, waiting on every request it waited on
    /// ([`Suspend::store_again`]).
    async fn resumed(
        &self,
        approval_id: &str,
        call: &Called<'_>,
        seq: u64,
        suspend: Option<Suspend<'_>>,
    ) -> Waited {
        let now = self.engine.now_ms();
        // A decided request's answer goes through `journal_answer_once`, the
        // one way a stored run's request gets its record (the ruling on
        // #503): once for each request, whatever else its claimer journaled.
        let hold = suspend.as_ref().map(|suspend| suspend.stored);
        let found = match self.engine.find(approval_id).await {
            Ok(Some(found)) => found,
            Ok(None) => return Waited::Answered(Answered::Unavailable),
            Err(error) => {
                tracing::warn!(approval_id, error = %error, "an approval request cannot be read");
                return Waited::Answered(Answered::Unavailable);
            }
        };
        // Closed by another claimer, which ends the run: this one stops, as
        // one whose claim was lost.
        let (state, expires_at_ms) = (found.state(), found.expires_at_ms());
        let closed = || Waited::Suspended {
            approval_id: approval_id.to_owned(),
            expires_at_ms,
        };
        if state == ApprovalState::Closed {
            return closed();
        }
        if state == ApprovalState::Pending && now < expires_at_ms {
            if let Some(suspend) = &suspend {
                return match suspend.store_again(approval_id, seq).await {
                    Ok(true) => Waited::Suspended {
                        approval_id: approval_id.to_owned(),
                        expires_at_ms,
                    },
                    // Another claim took the run (#435), as for a first ask.
                    Ok(false) => Waited::Lost,
                    Err(error) => Waited::Failed(error),
                };
            }
            return Waited::Answered(Answered::Unavailable);
        }
        if state == ApprovalState::Pending {
            return match self
                .engine
                .expire_for(call.run_id, approval_id, now, false)
                .await
            {
                Ok(true) => {
                    // Journaled by the expiry itself: no other path of this
                    // claim journals it again.
                    if let Some(hold) = hold {
                        hold.reserve_answer(approval_id);
                    }
                    Waited::Answered(Answered::Expired {
                        approval_id: approval_id.to_owned(),
                    })
                }
                // Answered meanwhile: read as it was decided.
                Ok(false) => match self.engine.find(approval_id).await {
                    Ok(Some(found)) if found.state() == ApprovalState::Closed => closed(),
                    Ok(Some(found)) => {
                        self.journal_answer_once(call.run_id, approval_id, hold, None)
                            .await;
                        self.act_found(approval_id, &found, call)
                            .await
                            .map_or_else(closed, Waited::Answered)
                    }
                    _ => Waited::Answered(Answered::Unavailable),
                },
                Err(error) => {
                    tracing::warn!(approval_id, error = %error, "an approval request could not be expired");
                    Waited::Answered(Answered::Unavailable)
                }
            };
        }
        self.journal_answer_once(call.run_id, approval_id, hold, None)
            .await;
        self.act_found(approval_id, &found, call)
            .await
            .map_or_else(closed, Waited::Answered)
    }

    /// What a decided request, journaled by its claimer already, means for
    /// `call`, whether or not its row can be read (#588).
    async fn act_found(
        &self,
        approval_id: &str,
        found: &Found,
        call: &Called<'_>,
    ) -> Option<Answered> {
        match found {
            Found::Read(row) => self.act_journaling(row, call, false).await,
            Found::Unreadable(request) => Some(unreadable_answer(approval_id, request.state)),
        }
    }

    /// Journals request `approval_id`'s answer in claimed run `run_id`
    /// once, when it is decided: the one way a stored run's request gets
    /// its `approval` record (E of the architect's review of #396; the
    /// ruling on #503). It reserves the request in `hold`, the claim's
    /// requests, first (one reserved already is not this call's), so two
    /// paths of one claim never journal one answer twice without a lock
    /// held over an await; then it reads the run's chain for the request,
    /// for a record an earlier claimer got stored; and journals it unless
    /// the chain holds it. Both are needed: `journal_decided` only queues
    /// its record, so a chain read just after may not hold it, and a later
    /// claimer starts with none reserved. `chain` says whether the chain
    /// already read and verified holds the record (#466); with none it is
    /// read here. `true` when the
    /// answer is settled: journaled, found journaled, reserved before, or
    /// unreadable, which journals nothing here or when the call is decided
    /// again (N11). `false`, and the reservation given back, while the
    /// request is pending, or closed by another claimer (#466), which is no
    /// answer: a pending request past its expiry is expired, and
    /// journaled, by the expiry itself. A second path of one claim that
    /// finds the request reserved returns at once, before the first has
    /// queued the record: the reservation relies on no two paths of one
    /// claim taking one request at the same time, which none does today
    /// (the architect's read of #503 at `cdac0f40`).
    pub(crate) async fn journal_answer_once(
        &self,
        run_id: &str,
        approval_id: &str,
        hold: Option<&RowHold>,
        chain: Option<bool>,
    ) -> bool {
        if let Some(hold) = hold
            && !hold.reserve_answer(approval_id)
        {
            return true;
        }
        let engine = &self.engine;
        // The test stage `answer_journaling`: before the request is read.
        super::terminal::hold_if_asked("answer_journaling").await;
        let request = match engine.find(approval_id).await {
            Ok(Some(request))
                if !matches!(
                    request.state(),
                    ApprovalState::Pending | ApprovalState::Closed
                ) =>
            {
                request
            }
            Ok(_) => {
                if let Some(hold) = hold {
                    hold.release_answer(approval_id);
                }
                return false;
            }
            // A failed read journals nothing, here or when the call is
            // decided again (N11 of the architect's review of #396 at
            // `7f02e192`): an earlier claimer may have stored the record,
            // and a second `approval` record would then be in the chain.
            Err(error) => {
                tracing::warn!(run_id, approval_id, error = %error, "an approval request cannot be read");
                return true;
            }
        };
        let recorded = match chain {
            Some(holds) => holds,
            // Read under the claim (#466's `read_chain`): whether the chain,
            // once it verifies, holds the request's record.
            None => match crate::recorded::read_chain(&self.journal, run_id).await {
                ChainRead::Open(chain) => chain.approvals().contains(approval_id),
                ChainRead::Ended(entries) => {
                    crate::recorded::requests_recorded(&entries).contains(approval_id)
                }
                // A chain that cannot be read or does not verify gets the
                // record all the same: a second record is better than none.
                ChainRead::Unread(error) | ChainRead::Broken { error, .. } => {
                    tracing::warn!(run_id, error = %error, "a run's journal does not verify; its answer is journaled again");
                    false
                }
            },
        };
        let journaled = !recorded;
        match &request {
            Found::Read(request) => {
                crate::script::journal_decided_once(engine, request, engine.now_ms(), recorded)
                    .await;
            }
            // A caller with the claim's requests goes on to decide the call,
            // which counts its refusal; one with none ends a run that does
            // not open, and counts nothing.
            Found::Unreadable(request) if !recorded => {
                engine
                    .journal_unreadable(run_id, approval_id, request, hold.is_none())
                    .await;
            }
            Found::Unreadable(_) => {}
        }
        // The test stage `approval_journaled`, for the claimer that
        // journaled it (C of the review at `d3c445c1`).
        if journaled {
            crate::script::approval_journaled(&self.journal, run_id).await;
        }
        true
    }

    /// The person's refusal of a resumed call, from the request it asked
    /// before its run was suspended: denied, or expired (an unexpired one
    /// past its expiry is expired now). It is final for the call, whatever
    /// the policy says now (A3 of the review of #280), and journaled here,
    /// once, as [`act`](Self::act) journals a decided request. `Open` while
    /// the request is pending and unexpired, or approved, or cannot be
    /// read: the gate's own verdict then decides, and an ask answers from
    /// the request as before. A request another claimer closed (#466) is
    /// `Closed`: no answer, so nothing is journaled or reserved for it.
    /// The refusal's record goes through
    /// [`journal_answer_once`](Self::journal_answer_once) with `hold`, the
    /// claim's requests (the ruling on #503): never twice, and never left
    /// out because another request of the run was journaled.
    pub(crate) async fn refused_before(
        &self,
        run_id: &str,
        approval_id: &str,
        hold: Option<&RowHold>,
    ) -> Before {
        let now = self.engine.now_ms();
        let Ok(Some(mut found)) = self.engine.find(approval_id).await else {
            return Before::Open;
        };
        if found.state() == ApprovalState::Pending && now >= found.expires_at_ms() {
            match self
                .engine
                .expire_for(run_id, approval_id, now, false)
                .await
            {
                // Expired now, and journaled by the expiry itself: no other
                // path of this claim journals it again.
                Ok(true) => {
                    if let Some(hold) = hold {
                        hold.reserve_answer(approval_id);
                    }
                    return Before::Refused(Refused::Expired {
                        approval_id: approval_id.to_owned(),
                    });
                }
                // Answered meanwhile: read as it was decided.
                Ok(false) => match self.engine.find(approval_id).await {
                    Ok(Some(decided)) => found = decided,
                    Ok(None) | Err(_) => return Before::Open,
                },
                Err(_) => return Before::Open,
            }
        }
        let refused = match found.state() {
            ApprovalState::Denied => Refused::Denied {
                approval_id: approval_id.to_owned(),
            },
            ApprovalState::Expired => Refused::Expired {
                approval_id: approval_id.to_owned(),
            },
            ApprovalState::Closed => return Before::Closed,
            ApprovalState::Pending | ApprovalState::Approved => return Before::Open,
        };
        self.journal_answer_once(run_id, approval_id, hold, None)
            .await;
        // The test stage `refusal_journaled`: right after this claim asked
        // for the refusal's record once (`journal_answer_once`), whether or
        // not that journaled it (an earlier claim may have, or the row read
        // failed, N11), and before the refused call's outcome is recorded,
        // so a test can stop this claimer there and let the next claim
        // decide the call again (M2 of #503).
        #[cfg(feature = "test-hooks")]
        {
            if self.journal.flush_run(run_id).await.is_ok() {
                super::terminal::hold_if_asked("refusal_journaled").await;
            }
        }
        Before::Refused(refused)
    }

    /// A resumed call its run ends before acting on it: its request, if a
    /// person approved it, journaled as decided, once, and nothing spent
    /// (R4 of the re-check of #291). A denied or expired one was journaled
    /// when the call was decided ([`refused_before`](Self::refused_before));
    /// a pending one is no answer, and stays as it is. Through
    /// [`journal_answer_once`](Self::journal_answer_once) with `hold`, the
    /// claim's requests (the ruling on #503).
    pub(crate) async fn journal_unacted(
        &self,
        run_id: &str,
        approval_id: &str,
        hold: Option<&RowHold>,
    ) {
        match self.engine.find(approval_id).await {
            Ok(Some(found)) if found.state() == ApprovalState::Approved => {
                self.journal_answer_once(run_id, approval_id, hold, None)
                    .await;
            }
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(approval_id, error = %error, "an approval request cannot be read");
            }
        }
    }

    /// The approval of request `approval_id`, journaled as decided already,
    /// made the permit proof of `call`, its one item, and spent: called when
    /// the batch acts on the call, in `seq` order ([`Waited::Approved`]; R3
    /// of the re-check of #291).
    pub(crate) async fn spend(&self, approval_id: &str, call: &Called<'_>) -> Answered {
        let id = approval_id.to_owned();
        self.permit(&id, 1, call, self.engine.now_ms()).await
    }

    /// Item `item` of approved request `id` made the permit proof of `call`
    /// through the engine, which verifies and spends it.
    async fn permit(&self, id: &String, item: u32, call: &Called<'_>, now: u64) -> Answered {
        match self.engine.permit(id, item, call, now).await {
            Ok(approval) => Answered::Approved(approval),
            Err(PermitError::Expired) => Answered::Expired {
                approval_id: id.clone(),
            },
            Err(error) => {
                // Journaled as `approval_invalid` where the token was
                // refused; the call is not made.
                tracing::warn!(approval_id = %id, item, error = ?error, "an approval permits nothing");
                Answered::Unavailable
            }
        }
    }

    /// What a decided request means for `call`, its one item: see
    /// [`act_each`](Self::act_each).
    async fn act(&self, row: &ApprovalRow, call: &Called<'_>) -> Option<Answered> {
        self.act_journaling(row, call, true).await
    }

    /// [`act`](Self::act), with the request's answer journaled only when
    /// `journal`: a resumed call's claimer may have journaled it already
    /// (E of the review of #396).
    async fn act_journaling(
        &self,
        row: &ApprovalRow,
        call: &Called<'_>,
        journal: bool,
    ) -> Option<Answered> {
        self.act_each(row, std::slice::from_ref(call), journal)
            .await
            .map(|mut answers| answers.pop().unwrap_or(Answered::Unavailable))
    }

    /// What a decided request means for `calls`, its items in order:
    /// journaled once, here (unless `journal` is false: a resumed call's
    /// claimer journaled it already, E of the review of #396), and an
    /// approval made each call's permit proof only through the engine,
    /// which verifies and spends each item on its own. A denial or an
    /// expiry answers every call alike. `None` for a request another
    /// claimer closed: the run ends there, and the calls are neither
    /// answered nor sent.
    async fn act_each(
        &self,
        row: &ApprovalRow,
        calls: &[Called<'_>],
        journal: bool,
    ) -> Option<Vec<Answered>> {
        let now = self.engine.now_ms();
        let id = &row.approval_id;
        let all = |answered: &dyn Fn() -> Answered| calls.iter().map(|_| answered()).collect();
        Some(match row.state {
            ApprovalState::Approved => {
                if journal {
                    self.engine.journal_decided(row, now).await;
                }
                let mut answers = Vec::with_capacity(calls.len());
                for (index, call) in calls.iter().enumerate() {
                    let item = u32::try_from(index + 1).unwrap_or(u32::MAX);
                    answers.push(self.permit(id, item, call, now).await);
                }
                answers
            }
            ApprovalState::Denied => {
                if journal {
                    self.engine.journal_decided(row, now).await;
                }
                all(&|| Answered::Denied {
                    approval_id: id.clone(),
                })
            }
            ApprovalState::Expired => {
                if journal {
                    self.engine.journal_decided(row, now).await;
                }
                all(&|| Answered::Expired {
                    approval_id: id.clone(),
                })
            }
            // No decision, and the run ends elsewhere: no answer, so no
            // record and no denial (item 3 of the architect's read of #466
            // at `1564b28a`). A wait ends before it asks this
            // ([`WaitEnd::Closed`]).
            ApprovalState::Closed => return None,
            ApprovalState::Pending => all(&|| Answered::Unavailable),
        })
    }

    /// Waits for `registered`'s request's answer, or its expiry, or until
    /// `short_wait` when one is given. A stored run's `live` wait also ends
    /// when `serve` stops (#383).
    async fn wait(
        &self,
        registered: &Registered<'_>,
        live: Option<&LiveWait>,
        short_wait: Option<Instant>,
    ) -> WaitEnd {
        let approval_id = registered.approval_id.as_str();
        let mut found_changed = false;
        loop {
            // `serve` stops: the stored run stops waiting, as at the end of
            // its short wait, even if the request was just answered. The
            // next `serve` resumes it with that answer (#383).
            if live.is_some_and(LiveWait::stopped) {
                return WaitEnd::ShortWaitOver;
            }
            let now = self.engine.now_ms();
            // A row that cannot be read is waited for by its columns, as
            // any is (#588).
            let found = match self.engine.find(approval_id).await {
                Ok(Some(found)) => found,
                Ok(None) => return WaitEnd::Unavailable,
                Err(error) => {
                    tracing::warn!(approval_id, error = %error, "an approval request cannot be read");
                    return WaitEnd::Unavailable;
                }
            };
            let expires_at_ms = found.expires_at_ms();
            let mut left = Duration::from_millis(expires_at_ms.saturating_sub(now));
            match (found.state(), found) {
                (ApprovalState::Pending, _) if now >= expires_at_ms => {
                    // Calls no longer kept for a retry go.
                    if let Some(mcp) = &self.mcp {
                        mcp.sweep(now);
                    }
                    // A row that cannot be read is expired by its columns,
                    // `Ok(false)`, and read again as `Unreadable`: its end
                    // is journaled by whoever ends its run, under the claim
                    // when the run is stored (finding 3 on #605).
                    match self.engine.expire(approval_id, now).await {
                        // Expired here, and journaled with it.
                        Ok(true) => return WaitEnd::ExpiredHere,
                        // Answered meanwhile: read it again, at once the
                        // first time. A row that still reads as due waits
                        // for the next poll, so this never goes round with
                        // nothing changed and no wait.
                        Ok(false) if !found_changed => {
                            found_changed = true;
                            continue;
                        }
                        Ok(false) => left = POLL,
                        Err(error) => {
                            tracing::warn!(approval_id, error = %error, "an approval request could not be expired");
                            return WaitEnd::Unavailable;
                        }
                    }
                }
                (ApprovalState::Pending, _) => {}
                (ApprovalState::Closed, _) => return WaitEnd::Closed,
                (_, Found::Read(row)) => return WaitEnd::Decided(row),
                (_, Found::Unreadable(request)) => {
                    // The test stage `expiry_journaling`, here before the
                    // run is claimed: the row is ended by its column, and no
                    // record is queued yet.
                    crate::script::hold_if_asked("expiry_journaling").await;
                    return WaitEnd::Unreadable(request);
                }
            }
            if let Some(until) = short_wait {
                let short = until.saturating_duration_since(Instant::now());
                if short.is_zero() {
                    crate::script::hold_if_asked("wait_over").await;
                    return WaitEnd::ShortWaitOver;
                }
                left = left.min(short);
            }
            tokio::select! {
                () = registered.woken.notified() => {}
                () = tokio::time::sleep(POLL.min(left)) => {}
                () = stops(live) => {}
            }
        }
    }
}

/// Resolves once `serve` stops, for a stored run's `live` wait; never
/// without one.
async fn stops(live: Option<&LiveWait>) {
    match live {
        Some(live) => live.stop().await,
        None => std::future::pending().await,
    }
}

/// A wait for an approval request, registered in this process from before
/// the request goes out ([`Approver::register`]; S3 of the review of #431's
/// fix): an answer taken here finds a wait that is there or one that has
/// given up, never none while the call has yet to read the request. Once
/// closed or dropped, it is gone, so a wait dropped unfinished does not
/// leave answers marked as its own.
struct Registered<'a> {
    approver: &'a Approver,
    approval_id: String,
    woken: Arc<Notify>,
}

impl Registered<'_> {
    /// Gives the wait up once no store of an answer to its request is in
    /// flight in this process (#851, rules 1 and 3): whether an answer was
    /// taken here while it was registered. A store in flight is waited for
    /// until it ends, at most `suspending_wait`, one deadline for the whole
    /// close; past it, [`Closed::InFlight`]. No lock is held across the
    /// wait. Only this wait's own entry goes; a later wait for the same
    /// request keeps its own.
    async fn close(&self) -> Closed {
        let deadline = tokio::time::Instant::now() + self.approver.suspending_wait();
        loop {
            let settled = {
                let mut waiting = lock(&self.approver.waiting);
                let Some(entry) = waiting
                    .get(&self.approval_id)
                    .filter(|entry| Arc::ptr_eq(&entry.woken, &self.woken))
                else {
                    return Closed::NotHere;
                };
                if entry.storing == 0 || tokio::time::Instant::now() >= deadline {
                    let closed = if entry.answered {
                        Closed::Here
                    } else if entry.storing > 0 {
                        Closed::InFlight
                    } else {
                        Closed::NotHere
                    };
                    waiting.remove(&self.approval_id);
                    return closed;
                }
                entry.settled.clone()
            };
            // A store's end calls `notify_one` under the lock, which keeps a
            // permit when nobody waits yet: an end between the read above
            // and this wait wakes it at once, so none is missed.
            let _ = tokio::time::timeout_at(deadline, settled.notified()).await;
        }
    }
}

impl Drop for Registered<'_> {
    /// A wait dropped unfinished goes at once, whatever is in flight, and
    /// its entry with it: it leaves no answer marked as its own (#851,
    /// rule 2), and a store's end that counted on it finds no entry.
    fn drop(&mut self) {
        let mut waiting = lock(&self.approver.waiting);
        if waiting
            .get(&self.approval_id)
            .is_some_and(|entry| Arc::ptr_eq(&entry.woken, &self.woken))
        {
            waiting.remove(&self.approval_id);
        }
    }
}

/// What a wait's close found (#851): an answer taken in this process while
/// it was registered, none, or a store of an answer here still in flight
/// when the close's bound passed, whose outcome is not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Closed {
    Here,
    NotHere,
    InFlight,
}

/// A wait registered in this process ([`Approver::register`]): what was
/// taken for it here, and the stores of an answer to its request in flight
/// here (#851).
#[derive(Debug)]
struct WaitEntry {
    /// Wakes the wait once an answer is taken here; its identity is the
    /// wait's.
    woken: Arc<Notify>,
    /// An answer to the request was taken in this process while the wait
    /// was registered.
    answered: bool,
    /// The stores announced ([`Approver::storing`]) that have not ended.
    storing: usize,
    /// Wakes a close that waits for a store in flight, once one ends.
    settled: Arc<Notify>,
}

/// A store of an answer in flight in this process, announced to the wait
/// for its request ([`Approver::storing`], #851). It ends once: by
/// [`stored`](Self::stored), by [`refused`](Self::refused), or dropped with
/// neither, which marks nothing.
#[derive(Debug)]
pub(crate) struct Storing {
    waiting: Arc<Mutex<HashMap<String, WaitEntry>>>,
    approval_id: String,
    /// The wait it was counted on, by that wait's identity; none when no
    /// wait was registered as the store was announced.
    counted: Option<Arc<Notify>>,
    ended: bool,
}

impl Storing {
    /// The answer was stored. The wait it was counted on, while that wait
    /// is registered, is marked as answered here and woken, under the same
    /// lock as the count drops. One counted on no wait ends as
    /// [`Approver::answered`] does: it marks the wait registered now, if
    /// any.
    pub(crate) fn stored(mut self) {
        self.end(true);
    }

    /// The store was refused (decided by another, expired, unknown,
    /// invalid, or not stored): nothing is marked (#851, rule 2).
    pub(crate) fn refused(mut self) {
        self.end(false);
    }

    fn end(&mut self, stored: bool) {
        if std::mem::replace(&mut self.ended, true) {
            return;
        }
        let mut waiting = lock(&self.waiting);
        let Some(counted) = &self.counted else {
            if stored && let Some(entry) = waiting.get_mut(&self.approval_id) {
                entry.answered = true;
                entry.woken.notify_one();
            }
            return;
        };
        // The wait it counted on, by identity: gone if it was closed or
        // dropped, also when a later wait for the request is registered.
        let Some(entry) = waiting
            .get_mut(&self.approval_id)
            .filter(|entry| Arc::ptr_eq(&entry.woken, counted))
        else {
            return;
        };
        if stored {
            entry.answered = true;
            entry.woken.notify_one();
        }
        entry.storing = entry.storing.saturating_sub(1);
        entry.settled.notify_one();
    }
}

impl Drop for Storing {
    /// Ended with neither outcome (a panic in the store, or the runtime
    /// ending): the count drops, and nothing is marked.
    fn drop(&mut self) {
        self.end(false);
    }
}

/// The test stages of a store of an answer in this process (#851; in
/// `script.rs`, [`hold_if_asked`]), read before the store's task starts:
/// `answer_judging`, before the store, and `answer_stored`, once it is
/// stored and before its end marks the wait.
///
/// [`hold_if_asked`]: crate::script::hold_if_asked
#[derive(Debug, Clone)]
pub(crate) struct StoreStages {
    #[cfg(test)]
    judging: Option<(Arc<Notify>, Arc<Notify>)>,
    #[cfg(test)]
    stored: Option<(Arc<Notify>, Arc<Notify>)>,
}

impl StoreStages {
    /// The stage `answer_judging`: a retry's answer is judged, and its
    /// store has not started.
    pub(crate) async fn judging(&self) {
        crate::script::hold_if_asked("answer_judging").await;
        #[cfg(test)]
        held(self.judging.as_ref()).await;
    }

    /// The stage `answer_stored`: a retry's answer is stored, and no wait
    /// of this process is marked as answered here for it yet.
    pub(crate) async fn stored(&self) {
        crate::script::hold_if_asked("answer_stored").await;
        #[cfg(test)]
        held(self.stored.as_ref()).await;
    }
}

/// A unit test's stage: notifies the first, then waits for the second.
#[cfg(test)]
async fn held(stage: Option<&(Arc<Notify>, Arc<Notify>)>) {
    if let Some((held, release)) = stage {
        held.notify_one();
        release.notified().await;
    }
}

/// Notes on `client`'s call that it gave up waiting for request
/// `approval_id`, its run stored waiting on it (#431): the retry that
/// finds the call kept goes on with the stored run.
fn note_stored(client: Option<&CallContext>, approval_id: &str) {
    if let Some(waits) = client.and_then(CallContext::stored_waits) {
        waits.note(approval_id);
    }
}

/// The request's item for `ask`: the call, the labels it was decided
/// with, and why the run has them.
fn asked(ask: &Ask<'_>) -> Asked {
    let mut labels: Vec<String> = ask
        .decision
        .labels
        .iter()
        .map(|used| used.label.clone())
        .collect();
    labels.sort();
    labels.dedup();
    Asked {
        tool: ask.tool.to_owned(),
        arguments: ask.arguments.clone(),
        labels,
        verdict: "ask".to_owned(),
        rules: ask.decision.rules.clone(),
        asking: ask.asking.clone(),
        scopes: ask.scopes.clone(),
        policy_hash: ask.policy_hash.to_owned(),
        tool_hash: ask.tool_hash.to_owned(),
        rule: ask.decision.rule.clone(),
        reason: ask.decision.reason.clone(),
        why: ask.why.clone(),
        sequence: Some(ask.seq),
    }
}

/// A task that stops when this drops: a delivery, once its request is
/// answered.
struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);

impl AbortOnDrop {
    /// Lets the task run on after this drops: a delivery of a request whose
    /// run was suspended, which still waits for its answer.
    fn detach(mut self) {
        self.0.take();
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}

/// Tells an elicitation, when this drops, that its request is decided: the
/// wait ended, or the call went away (finding 12 of the review of #273).
struct NotifyOnDrop(Arc<Notify>);

impl Drop for NotifyOnDrop {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use callgate_journal::{
        ApprovalStore, EntryKind, Journal, JournalConfig, MemoryStore, SqliteStore,
    };
    use serde_json::json;

    use super::*;

    /// An `Approver` on stores in memory, for #851's rows on a wait's close
    /// and the stores of an answer in flight in this process.
    fn in_memory() -> Approver {
        let journal = Arc::new(Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default(),
        ));
        let keys = crate::approvals::parse_key_ring(&STANDARD.encode([7u8; 32])).expect("a ring");
        let engine = Arc::new(Approvals::new(
            Arc::new(keys),
            Arc::new(MemoryStore::new()),
            journal.clone(),
            Duration::from_secs(60),
        ));
        Approver::new(engine, journal)
    }

    /// A pending request for a call, in `approver`'s store.
    async fn requested(approver: &Approver) -> String {
        let engine = approver.engine();
        engine
            .request(
                "run_1",
                Kind::Call,
                vec![Asked {
                    tool: "svc.refund".to_owned(),
                    arguments: json!({"order": "o-1"}),
                    labels: Vec::new(),
                    verdict: "ask".to_owned(),
                    rules: vec!["refunds".to_owned()],
                    asking: vec!["refunds".to_owned()],
                    scopes: vec!["run".to_owned()],
                    policy_hash: "policy".to_owned(),
                    tool_hash: "tool".to_owned(),
                    rule: Some("refunds".to_owned()),
                    reason: None,
                    why: Vec::new(),
                    sequence: Some(1),
                }],
                engine.now_ms(),
            )
            .await
            .expect("requested")
            .approval_id
    }

    /// #851, rule 1: a wait that closes while a store of an answer to its
    /// request is in flight in this process keeps its registration until
    /// that store ends, and takes the answer it stored as answered here.
    #[tokio::test]
    async fn app_005_851_a_close_waits_for_a_store_in_flight_and_takes_its_answer() {
        let approver = in_memory();
        let registered = approver.register("req-1");
        let storing = approver.storing("req-1");
        let (closed, ()) = tokio::join!(registered.close(), async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(
                approver.waits_for("req-1"),
                "the wait gave up its registration while a store was in flight"
            );
            storing.stored();
        });
        assert_eq!(closed, Closed::Here);
        assert!(!approver.waits_for("req-1"));
    }

    /// #851, point 2 of 8290426360: a close that waits for a store in
    /// flight is woken by the store's end, not left to its bound.
    #[tokio::test]
    async fn app_005_851_a_close_ends_when_its_store_ends_not_at_its_bound() {
        let approver = in_memory();
        let registered = approver.register("req-1");
        let storing = approver.storing("req-1");
        let (closed, ()) = tokio::join!(
            async {
                tokio::time::timeout(Duration::from_secs(2), registered.close())
                    .await
                    .expect("the close did not end within 2 s of its store's end")
            },
            async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                storing.stored();
            }
        );
        assert_eq!(closed, Closed::Here);
    }

    /// #851: a wait that closes, or is dropped, takes its own entry alone.
    /// A later wait for the same request keeps its entry, and what was
    /// taken for it there.
    #[tokio::test]
    async fn app_005_851_a_wait_gone_leaves_a_later_waits_entry_for_the_same_request() {
        let approver = in_memory();
        let closing = approver.register("req-1");
        let later = approver.register("req-1");
        approver.storing("req-1").stored();
        assert_eq!(closing.close().await, Closed::NotHere);
        assert_eq!(later.close().await, Closed::Here);

        let dropped = approver.register("req-2");
        let later = approver.register("req-2");
        approver.storing("req-2").stored();
        drop(dropped);
        assert_eq!(later.close().await, Closed::Here);
    }

    /// #851, rule 2: a store that is refused while the wait's close waits
    /// for it marks nothing: the wait is not answered here.
    #[tokio::test]
    async fn app_005_851_a_close_that_waits_for_a_refused_store_is_not_answered_here() {
        let approver = in_memory();
        let registered = approver.register("req-1");
        let storing = approver.storing("req-1");
        let (closed, ()) = tokio::join!(registered.close(), async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            storing.refused();
        });
        assert_eq!(closed, Closed::NotHere);
    }

    /// #851, rule 2 and the finding of 8290426360: a guard dropped with
    /// neither end (a panic in the store, or the runtime ending) drops its
    /// count and marks nothing. No mark of an outcome this process does not
    /// know stays on the wait's entry, so an answer another process stores
    /// later is not taken as this one's.
    #[tokio::test]
    async fn app_005_851_a_store_guard_dropped_with_neither_end_marks_nothing() {
        let approver = in_memory();
        let registered = approver.register("req-1");
        let storing = approver.storing("req-1");
        let (closed, ()) = tokio::join!(registered.close(), async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(storing);
        });
        assert_eq!(closed, Closed::NotHere);
        let registered = approver.register("req-2");
        drop(approver.storing("req-2"));
        assert_eq!(registered.close().await, Closed::NotHere);
    }

    /// #851, rule 3: nothing waits without a bound. A close waits for a
    /// store in flight at most `suspending_wait`, one deadline for the
    /// whole close, however often it is woken meanwhile.
    #[tokio::test(start_paused = true)]
    async fn app_005_851_a_close_waits_for_a_store_in_flight_at_most_suspending_wait() {
        let approver = in_memory();
        let bound = approver.suspending_wait();
        let registered = approver.register("req-1");
        let _held = approver.storing("req-1");
        let started = tokio::time::Instant::now();
        let (closed, ()) = tokio::join!(registered.close(), async {
            // Other stores start and end meanwhile, each waking the close.
            for _ in 0..5 {
                tokio::time::sleep(bound / 10).await;
                approver.storing("req-1").refused();
            }
        });
        assert_eq!(closed, Closed::InFlight);
        let took = started.elapsed();
        assert!(
            took >= bound && took < bound + Duration::from_secs(1),
            "{took:?}"
        );
        assert!(!approver.waits_for("req-1"));
    }

    /// #851, point 1 of 8290426360: a store that found no wait registered
    /// ends as `answered` does, marking the wait registered at that moment,
    /// if any. One that counted on a wait acts on that wait alone, by
    /// identity: a wait dropped while its store was in flight leaves
    /// nothing marked, and the store's end finds no entry, also when a
    /// later wait for the same request is registered by then.
    #[tokio::test]
    async fn app_005_851_a_stores_end_acts_on_the_wait_it_counted_on() {
        let approver = in_memory();
        let uncounted = approver.storing("req-1");
        let registered = approver.register("req-1");
        uncounted.stored();
        assert_eq!(registered.close().await, Closed::Here);

        approver.storing("req-2").stored();
        assert_eq!(approver.register("req-2").close().await, Closed::NotHere);

        let dropped = approver.register("req-3");
        let storing = approver.storing("req-3");
        drop(dropped);
        assert!(!approver.waits_for("req-3"));
        let later = approver.register("req-3");
        storing.stored();
        assert_eq!(later.close().await, Closed::NotHere);
    }

    /// #851, the bound (8290426360): a store still in flight past it leaves
    /// the wait's conclusion to the request. Decided on `mcp`: answered
    /// here (the plan is still claimed before it runs). Still pending, past
    /// the short wait: as today, given up for now and not answered here.
    #[tokio::test(start_paused = true)]
    async fn app_005_851_a_wait_past_its_bound_for_a_store_here_concludes_by_the_request() {
        for decided in [true, false] {
            let approver = in_memory();
            let id = requested(&approver).await;
            if decided {
                let engine = approver.engine();
                engine
                    .answer(
                        &id,
                        crate::approvals::Answer::Approve,
                        "another serve",
                        "mcp",
                        engine.now_ms(),
                    )
                    .await
                    .expect("stored");
            }
            let suspensions = crate::suspend::Suspensions::new(
                Arc::new(MemoryStore::new()),
                Arc::new(callgate_journal::ResultKey::new([3; 32])),
                approver.journal.clone(),
                Duration::ZERO,
            );
            let live = suspensions.live_wait(Instant::now());
            let registered = approver.register(&id);
            let _held = approver.storing(&id);
            let started = tokio::time::Instant::now();
            let (end, here) = approver.waited_here(&registered, Some(&live), None).await;
            assert!(
                started.elapsed() >= approver.suspending_wait(),
                "decided {decided}: the close did not wait for the store"
            );
            if decided {
                assert!(matches!(end, WaitEnd::Decided(_)), "not ended as decided");
                assert!(here, "decided on mcp past the bound: answered here");
            } else {
                assert!(
                    matches!(end, WaitEnd::ShortWaitOver),
                    "not ended as given up for now"
                );
                assert!(!here, "pending past the bound: not answered here");
            }
        }
    }

    /// #851, the bound: a store here still in flight past it, with the
    /// request decided on another channel, is not this process's answer:
    /// the wait is not answered here. Only an answer on `mcp` is taken as
    /// this process's past the bound.
    #[tokio::test(start_paused = true)]
    async fn app_005_851_a_wait_past_its_bound_decided_on_another_channel_is_not_answered_here() {
        let approver = in_memory();
        let id = requested(&approver).await;
        let engine = approver.engine();
        engine
            .answer(
                &id,
                crate::approvals::Answer::Approve,
                "local",
                "callback",
                engine.now_ms(),
            )
            .await
            .expect("stored");
        let registered = approver.register(&id);
        let _held = approver.storing(&id);
        let (end, here) = approver.waited_here(&registered, None, None).await;
        assert!(matches!(end, WaitEnd::Decided(_)), "not ended as decided");
        assert!(
            !here,
            "decided on the callback past the bound: not answered here"
        );
    }

    /// #851, the bound: a wait whose short wait ended with its request
    /// pending, and whose close passed its bound with a store here still in
    /// flight, reads its request again. Decided on `mcp` meanwhile (as
    /// another process stores an answer), it is answered here; the plan is
    /// still claimed once before it runs.
    #[tokio::test(start_paused = true)]
    async fn app_005_851_a_wait_past_its_bound_reads_its_request_again() {
        let approver = in_memory();
        let id = requested(&approver).await;
        let suspensions = crate::suspend::Suspensions::new(
            Arc::new(MemoryStore::new()),
            Arc::new(callgate_journal::ResultKey::new([3; 32])),
            approver.journal.clone(),
            Duration::ZERO,
        );
        let live = suspensions.live_wait(Instant::now());
        let registered = approver.register(&id);
        let _held = approver.storing(&id);
        let ((end, here), ()) = tokio::join!(
            approver.waited_here(&registered, Some(&live), None),
            async {
                tokio::time::sleep(approver.suspending_wait() / 2).await;
                let engine = approver.engine();
                engine
                    .answer(
                        &id,
                        crate::approvals::Answer::Approve,
                        "another serve",
                        "mcp",
                        engine.now_ms(),
                    )
                    .await
                    .expect("stored");
            }
        );
        assert!(
            matches!(end, WaitEnd::Decided(_)),
            "the request was not read again past the bound"
        );
        assert!(here, "decided on mcp past the bound: answered here");
    }

    /// B of the architect's delta read of #466 at `30ecad76`: a replayed or
    /// a live call can wake on a request that another claimer closed
    /// meanwhile, for a run that ended on another request's missing row.
    /// Nobody decided it and it did not expire, so neither
    /// [`Approver::refused_before`] nor [`Approver::act_each`] says it
    /// expired, which would refuse the call `approval_expired` and count a
    /// denial, and neither journals a record of it. In both stores.
    #[tokio::test]
    async fn app_006_a_call_that_finds_its_request_closed_does_not_read_it_as_expired() {
        for name in ["memory", "sqlite"] {
            let dir = tempfile::tempdir().expect("a directory");
            let store: Arc<dyn ApprovalStore> = if name == "memory" {
                Arc::new(MemoryStore::new())
            } else {
                Arc::new(
                    SqliteStore::open(dir.path().join("journal.db"))
                        .await
                        .expect("a SQLite store"),
                )
            };
            let journal = Arc::new(Journal::new(
                Arc::new(MemoryStore::new()),
                JournalConfig::default(),
            ));
            let keys =
                crate::approvals::parse_key_ring(&STANDARD.encode([7u8; 32])).expect("a ring");
            let engine = Arc::new(Approvals::new(
                Arc::new(keys),
                store,
                journal.clone(),
                Duration::from_secs(60),
            ));
            let approver = Approver::new(engine.clone(), journal.clone());
            let arguments = json!({"order": "o-1"});
            let id = engine
                .request(
                    "run_1",
                    Kind::Call,
                    vec![Asked {
                        tool: "svc.refund".to_owned(),
                        arguments: arguments.clone(),
                        labels: Vec::new(),
                        verdict: "ask".to_owned(),
                        rules: vec!["refunds".to_owned()],
                        asking: vec!["refunds".to_owned()],
                        scopes: vec!["run".to_owned()],
                        policy_hash: "policy".to_owned(),
                        tool_hash: "tool".to_owned(),
                        rule: Some("refunds".to_owned()),
                        reason: None,
                        why: Vec::new(),
                        sequence: Some(1),
                    }],
                    engine.now_ms(),
                )
                .await
                .expect("requested")
                .approval_id;
            assert!(
                engine.close(&id, engine.now_ms()).await.expect("close"),
                "{name}: the request was not closed"
            );
            let replayed = approver.refused_before("run_1", &id, None).await;
            assert!(
                matches!(replayed, Before::Closed),
                "{name}: a replayed call reads the closed request as {replayed:?}"
            );
            let row = engine.row(&id).await.expect("read").expect("the row");
            let call = Called {
                run_id: "run_1",
                tool: "svc.refund",
                arguments: &arguments,
                decision: None,
            };
            // Any answer, an expiry or a denial, would refuse the call, and
            // could count a denial (item 3 of the read at `1564b28a`).
            // `act_each` is asked here past the checks its callers make
            // first.
            let live = approver.act_each(&row, &[call], true).await;
            assert!(
                live.is_none(),
                "{name}: a live call reads the closed request as {live:?}"
            );
            journal.flush().await.expect("flushed");
            let records = journal
                .entries("run_1")
                .await
                .expect("entries")
                .into_iter()
                .filter(|entry| entry.kind == EntryKind::Approval)
                .count();
            assert_eq!(records, 0, "{name}: the closed request has a record");
        }
    }
}
