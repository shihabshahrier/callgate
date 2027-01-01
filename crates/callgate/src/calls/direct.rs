//! One-call runs that wait for a person (#390; gate.md, "Suspension"). A
//! direct call (`call_tool`) or a passthrough call is a run of its own. When
//! it asks a person and nobody answers within `[approvals] short_wait`, the
//! run is stored, as a script's run is, and the call answers
//! `approval_pending`.
//!
//! - **Stored first.** The run and its request are written together, all
//!   or none ([`Suspend::store`]), with the call sealed in its state
//!   ([`StoredCall`]) and found again by the call's key, a MAC over its tool
//!   and its canonical arguments ([`Suspensions::call_mac`]), never the
//!   arguments or an unkeyed hash of them.
//! - **Joined by the same call.** The same tool with the same canonical
//!   arguments, from the same user in the same conversation, joins the
//!   waiting run by the rules a resubmitted script joins by (#368): while
//!   the request is open it is told so again; once approved, the call is
//!   sent once and its result answers; once refused, the refusal answers
//!   the first such call and is gone.
//! - **Resumed with no worker.** `resume_run(run_id)`, the same call or a
//!   `requestState` retry claims the run once and sends its call
//!   ([`Calls::send_claimed`]): decided again with its request, as a
//!   replay's pending call is, so the gate's verdict, the call's budget and
//!   its result's taint are what they would have been had it not waited.
//!   The answer is kept on the run's row for every later resume.

use std::sync::Arc;

use callgate_journal::{Held, RunEnd, SuspendedRow};
use callgate_mcp::{CallContext, error_result};
use callgate_proto::errors::{ErrorCode, ModelError};
use rmcp::model::{CallToolResult, Tool};
use serde_json::{Value, json};

use super::{
    CallEnd, Caller, Calls, ClaimToken, Dispatch, LOCAL_USER, SEQUENCE, dispatch_error, not_listed,
    quarantined_tool, unknown_tool,
};
use crate::listing::Lookup;
use crate::recorded::{Chain, Recorded, Served};
use crate::script::{
    BeforeClaim, HeldRun, RetryWait, RowKind, before_claim, claimed, claimed_chain,
    end_claimed_missing, ended_answer, ending, joined, kept_refusal, let_go, lost_claim,
    missing_request, retried_row, take, take_retried, unread_request, waiting_run,
};
use crate::sizes::Shaped;
use crate::suspend::{
    AtStop, CALL_PRE_SEND_MS, KeptFor, RowHold, Snapshot, StoredCall, Suspend, Suspensions, Taken,
    call_run_gone, pending_call, resuming_call, state_unreadable, store_unavailable,
};

/// What a surface makes of a direct call's result, and how it says a
/// stored one is resumed (#390).
pub(crate) trait Shaper: Send + Sync {
    /// What the model gets for `tool`'s `result`, called as `name` in run
    /// `run_id`, for the call from `from`.
    fn shape(
        &self,
        calls: &Calls,
        run_id: &str,
        name: &str,
        tool: &Tool,
        result: CallToolResult,
        from: &CallContext,
    ) -> Shaped;

    /// Whether the surface offers `resume_run`: a waiting one-call run's
    /// `approval_pending` names it, or else the same call again.
    fn offers_resume_run(&self) -> bool;
}

/// A one-call run's server's request timeout when its server names none:
/// with [`CALL_PRE_SEND_MS`], what a claim's lease is measured by.
const DEFAULT_WALL_MS: u64 = 60_000;

/// The stored-run parts a one-call run is decided with, when runs are kept.
struct Storing<'a> {
    suspensions: &'a Suspensions,
    snapshot: &'a Snapshot,
    /// Whether the run has a row: set once it is stored, or from the start
    /// for a resumed run.
    stored: &'a RowHold,
}

impl Calls {
    /// These calls, storing a direct call that waits for a person past the
    /// short wait in `suspensions` (#390).
    pub(crate) fn storing(mut self, suspensions: std::sync::Arc<Suspensions>) -> Self {
        self.suspensions = Some(suspensions);
        self
    }

    /// The store of runs that wait for a person, when runs are kept.
    pub(crate) fn suspensions(&self) -> Option<&std::sync::Arc<Suspensions>> {
        self.suspensions.as_ref()
    }

    /// This process's run tasks, which `serve`'s stop waits for (#383,
    /// criterion 7): a script's run shares them with the one-call runs.
    pub(crate) fn run_tasks(&self) -> std::sync::Arc<crate::script::RunTasks> {
        self.run_tasks.clone()
    }

    /// Claims one-call run `run_id`, stored waiting for request
    /// `approval_id`, for a `requestState` retry on a surface whose calls
    /// are one-call runs (A of the review of #396): as a script's run is
    /// claimed for one ([`retried_row`]), with no worker. A script's run is
    /// not claimed here ([`Calls::retry_refused`] refused its retry first);
    /// a row that does not open is, and [`send_claimed`](Self::send_claimed)
    /// ends it with `journal_error`.
    ///
    /// Once `serve`'s stop has begun (`stopping`: the retry has no run
    /// task), the row is not taken: the retry is answered as callgate
    /// stopping, with the call its stored run names (item 2 of the
    /// architect's read of #396 at `e838de3c`).
    pub(crate) async fn claim_call(
        &self,
        suspensions: &Suspensions,
        run_id: &str,
        approval_id: &str,
        stopping: bool,
    ) -> Option<Result<Taken, CallToolResult>> {
        // One bound for the retry as a whole.
        let mut time = RetryWait::default();
        let read = retried_row(self, suspensions, run_id, approval_id, &mut time);
        let (row, kind) = match read.await? {
            Ok(found) => found,
            Err(answer) => return Some(Err(answer)),
        };
        if kind == RowKind::Script {
            return None;
        }
        if stopping {
            tracing::info!(
                run_id,
                "callgate is stopping: a retry's one-call run is not claimed"
            );
            let named = suspensions
                .open(&row)
                .ok()
                .and_then(|stored| stored.snapshot.call);
            let error = named.map_or_else(super::stopping_unnamed, |call| {
                super::stopping_servers(&call.name, &call.server)
            });
            return Some(Err(error_result(&error)));
        }
        take_retried(self, suspensions, &row, approval_id, &mut time).await
    }

    /// The refusal of a `requestState` retry whose state names run
    /// `run_id`, before the answer to `approval_id` is taken, as a plan's
    /// state is refused on a call that is not its script (criterion 8b of
    /// #397): the request stays as it was, nothing is journaled, and a
    /// stored run stays stored. A store that cannot be read refuses it with
    /// `journal_error`, nothing taken. `None`, and the retry goes on, for a
    /// run that is not stored or not the caller's, and a row that does not
    /// open.
    ///
    /// A state opens only the call it was issued for, on every surface;
    /// anything else is refused, with the cause `not_the_same_call`:
    ///
    /// - A script's state opens only `execute_code` of that same script,
    ///   matched as a resubmission joins it: by the script's MAC and the
    ///   script itself, both sealed in the stored run (N13 of the
    ///   architect's review of #396 at `34b9457c`). On a surface that does
    ///   not run scripts, a direct tool, nothing matches it (A of the
    ///   review of #396). A run stored with no MAC matches nothing.
    /// - A one-call run's state opens only the stored call: the same tool
    ///   with the same canonical arguments, as a join compares them (N7 of
    ///   the review at `7f02e192`).
    ///
    /// `retried` is what the retry does; `scripts` is whether the surface
    /// runs scripts (code mode and hybrid).
    pub(crate) async fn retry_refused(
        &self,
        run_id: &str,
        approval_id: &str,
        retried: Retried<'_>,
        scripts: bool,
    ) -> Option<CallToolResult> {
        let suspensions = self.suspensions.as_deref()?;
        let row = match suspensions.peek(run_id).await {
            Ok(row) => row?,
            Err(error) => {
                tracing::warn!(run_id, error = %error, "a stored run cannot be read");
                return Some(error_result(&crate::suspend::store_unavailable(run_id)));
            }
        };
        if row.user != LOCAL_USER {
            return None;
        }
        let stored = suspensions.open(&row).ok()?;
        match &stored.snapshot.call {
            None => {
                let same = match retried {
                    Retried::Script(code) if scripts => {
                        let mac = suspensions.script_mac(code);
                        mac.is_some()
                            && stored.snapshot.script_mac == mac
                            && stored.snapshot.code == code
                    }
                    _ => false,
                };
                (!same).then(|| error_result(&not_the_script(run_id, approval_id)))
            }
            Some(call) => {
                let same = match retried {
                    Retried::Call(tool, arguments) => {
                        tool == call.full_name()
                            && callgate_gate::canonical_json(arguments)
                                == callgate_gate::canonical_json(&call.arguments)
                    }
                    Retried::Script(_) | Retried::Other => false,
                };
                (!same).then(|| error_result(&not_the_same_call(run_id, approval_id)))
            }
        }
    }

    /// One call to `server`'s `tool`, as a run of its own (`mode` is
    /// `direct` or `passthrough`). `name` is how the model named it, for
    /// messages; the server's progress for it goes to `progress`, if any;
    /// `shaper` turns the tool's result into what the model gets, given the
    /// run's id, before the result is journaled (DAT-002).
    ///
    /// The same call in the same conversation as a run that waits for a
    /// person joins that run instead (#390). A call that asks is stored
    /// before its request goes out, when runs are kept, and answers
    /// `approval_pending` past the short wait.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn run(
        &self,
        mode: &str,
        name: &str,
        server: &str,
        (tool, listed_at): (&Tool, Option<u64>),
        arguments: Value,
        from: &CallContext,
        progress: Option<&dyn super::ProgressSink>,
        shaper: &dyn Shaper,
    ) -> CallToolResult {
        // The test stage `call_landed`: a call that has reached its run,
        // before it begins its run task and joins a stored run (the tests
        // of item 2 of the architect's read of #396 at `e838de3c`).
        crate::approvals::terminal::hold_if_asked("call_landed").await;
        let call = StoredCall {
            mode: mode.to_owned(),
            name: name.to_owned(),
            server: server.to_owned(),
            tool: tool.name.to_string(),
            arguments,
        };
        // Where runs are kept, a call is a run task until it ends, as a
        // script's call is (#383, criterion 7): `serve`'s stop ends its live
        // wait and waits for it to release the row it stored, so the next
        // `serve` resumes it at once (criterion 8 of #390). Begun before it
        // joins a stored run, which it may resume. A call that begins once
        // the stop has begun goes on as before, untracked: the dispatcher
        // refuses its send with cause `stopping`. It claims no stored run
        // then (item 2 of the architect's read of #396 at `e838de3c`): one
        // it would join is answered as callgate stopping, untaken.
        let task = self
            .suspensions
            .is_some()
            .then(|| self.run_tasks.begin(None))
            .flatten();
        let stopping = self.suspensions.is_some() && task.is_none();
        if let Some(answer) =
            crate::stack::boxed(|| self.join_call(&call, from, progress, shaper, stopping)).await
        {
            return answer;
        }
        let wall = self.dispatcher.timeout(server);
        // Before the run starts, which reads its conversation for the
        // call's decision (#823).
        let arguments = Arc::new(call.arguments.clone());
        let paths = self.read_paths(&arguments).await;
        let run_id = self.start(mode, from, wall).await;
        let run_id = run_id.as_str();
        if let Some(task) = &task {
            task.named(run_id);
        }
        // The live run's own work, whatever this process does for the run
        // beside it: once stored, its records need its own row (#544).
        let runner = self.journal.claimer(run_id);
        let live = async {
            // What a resume needs to send the same call (#390), when runs that
            // ask can be stored: the call itself, sealed, and its key.
            let snapshot = self.suspensions.as_deref().map(|suspensions| {
                // A claim's lease is measured by it: the time before the send,
                // then the send (rule 1 of B of the architect's review of #396).
                let wall_ms = wall
                    .map_or(DEFAULT_WALL_MS, |wall| {
                        u64::try_from(wall.as_millis()).unwrap_or(u64::MAX)
                    })
                    .saturating_add(CALL_PRE_SEND_MS);
                let key = suspensions.call_mac(&call.full_name(), &call.arguments);
                let conversation = self.run_conversation_key(run_id);
                Snapshot::of_call(
                    run_id,
                    LOCAL_USER,
                    conversation.as_deref(),
                    call.clone(),
                    wall_ms,
                )
                .script(key, self.minted(from))
                // Whether its conversation is the run's own, for the
                // `conversation` grant a resumed run offers (APP-004, R8 (d)
                // of the re-check of #289), as a script's snapshot keeps it.
                .own_conversation(self.has_own_conversation(run_id))
            });
            // The run's start took its claim on what this process keeps for it
            // (C of the architect's review of #396 at `d3c445c1`).
            let stored = RowHold::new();
            if let Some(claim) = self.claim_of(run_id) {
                stored.set_claim(claim);
            }
            let storing = match (self.suspensions.as_deref(), &snapshot) {
                (Some(suspensions), Some(snapshot)) => Some(Storing {
                    suspensions,
                    snapshot,
                    stored: &stored,
                }),
                _ => None,
            };
            let dispatch = Dispatch {
                run_id,
                seq: SEQUENCE,
                name,
                server,
                tool,
                listed_at,
                caller: Caller::Direct,
                progress,
                pause: None,
                client: Some(from),
                suspend: storing.as_ref().map(|storing| Suspend {
                    suspensions: storing.suspensions,
                    snapshot: storing.snapshot,
                    stored: storing.stored,
                    waited: &[],
                    floor: &[],
                    resume_run: shaper.offers_resume_run(),
                }),
                resume: None,
                recorded: None,
                paths: Some(paths),
            };
            // Run here from before it is stored to its end or suspension, as a
            // script's run is (N2 of the re-check of #291): no sweep ends it,
            // and no resume or retry claims it, meanwhile.
            let running = self
                .suspensions
                .as_deref()
                .map(|suspensions| suspensions.running_here(run_id));
            let end = crate::stack::boxed(|| {
                self.call(dispatch, arguments, |result| {
                    shaper.shape(self, run_id, name, tool, result, from)
                })
            })
            .await;
            // The live run that claimed its own row, its answer within the
            // short wait, is a claimer too (item 2 of the architect's read of
            // #396 at `0507dcb3`): refused with `stopping` before its send, it
            // gives its spend back, gives the row back and ends nothing, by the
            // path a resume takes; then it stops running here, as any stored
            // run does, so the next `serve` resumes it at once.
            if let (CallEnd::Failed(error), Some(storing)) = (&end, storing.as_ref())
                && super::is_stopping(error)
                && let Some(held) = stored.held()
            {
                let answer = self
                    .given_back_stopping(
                        storing.suspensions,
                        run_id,
                        &held,
                        stored.claim(),
                        error,
                        stored.own_spend(),
                    )
                    .await;
                self.stopped_running(Some(storing.suspensions), run_id, &stored, running)
                    .await;
                return answer;
            }
            let answer = self
                .end_call(run_id, end, name, from, shaper, storing.as_ref())
                .await;
            self.stopped_running(self.suspensions.as_deref(), run_id, &stored, running)
                .await;
            answer
        };
        self.journal.as_runner(&runner, live).await
    }

    /// One-call run `run_id` stopped running here, suspended or ended, as a
    /// script's run does (N2 of the re-check of #291): a row it stored here,
    /// for the first time or again, is marked as run by no process once
    /// every record of the run is stored (#383, criterion 3), then
    /// `running` is dropped, so a sweep or a resume may take it at once; and
    /// the sweep is woken, since its request may have been refused while
    /// the call still waited. A row it only resumed is left as it is: its
    /// claim may have passed to another claimer. A run whose records were
    /// not all stored is left to its deadline.
    async fn stopped_running(
        &self,
        suspensions: Option<&Suspensions>,
        run_id: &str,
        stored: &RowHold,
        running: Option<crate::suspend::Running<'_>>,
    ) {
        let Some(suspensions) = suspensions else {
            return;
        };
        let Some(stored) = stored.stored_here() else {
            return;
        };
        // The test stage `run_teardown`, as a script's run holds it: the
        // call is back, and its row is not yet marked as run by no process
        // (#405).
        crate::approvals::terminal::hold_if_asked("run_teardown").await;
        match self.journal().flush_run(run_id).await {
            Ok(()) => suspensions.not_running(run_id, &stored).await,
            Err(error) => tracing::warn!(
                run_id,
                error = %error,
                "a stored call was not released, as its records were not all stored: it is free at its deadline",
            ),
        }
        drop(running);
        if let Some(approver) = self.approver() {
            approver.engine().refused().notify_one();
        }
    }

    /// The answer to `call` from `from` when a one-call run of the same call
    /// waits in `from`'s own conversation (#390, criterion 2): what
    /// resuming that run gives now, so no run starts and no request is
    /// raised; or the refusal a sweep kept for it. `None` when there is
    /// none, and the call is a new run. A call with no conversation of its
    /// own joins nothing (criterion 3).
    ///
    /// Once `serve`'s stop has begun (`stopping`: the call has no run task),
    /// a run it would claim is not claimed: it is answered as callgate
    /// stopping (`server_unavailable`, cause `stopping`), its row and its
    /// request as they were (item 2 of the architect's read of #396 at
    /// `e838de3c`, the rule's fast path). Only a run that would be claimed
    /// to send is: what reads no claim is given as before, the stop begun
    /// or not, so a run's kept answer, a refusal a sweep kept, or a run
    /// still waiting or denied is still answered (item 5 of the read at
    /// `0507dcb3`). None of those takes the row or sends anything.
    async fn join_call(
        &self,
        call: &StoredCall,
        from: &CallContext,
        progress: Option<&dyn super::ProgressSink>,
        shaper: &dyn Shaper,
        stopping: bool,
    ) -> Option<CallToolResult> {
        // As a resubmitted script joins, whether or not the policy can ask
        // now: a run stored while it asked gets the new verdict (Q4 on
        // #280).
        let suspensions = self.suspensions.as_deref()?;
        let conversation = self.own_conversation_key(from)?;
        let key = suspensions.call_mac(&call.full_name(), &call.arguments)?;
        let canonical = callgate_gate::canonical_json(&call.arguments);
        let matches = |snapshot: &Snapshot| {
            snapshot.call.as_ref().is_some_and(|stored| {
                stored.server == call.server
                    && stored.tool == call.tool
                    && callgate_gate::canonical_json(&stored.arguments) == canonical
            })
        };
        let run_id = match waiting_run(self, suspensions, &conversation, &key, &matches, true).await
        {
            Ok(Some(run_id)) => run_id,
            Ok(None) => {
                return kept_refusal(self, suspensions, &conversation, &key, &matches, from).await;
            }
            Err(answer) => return Some(answer),
        };
        tracing::info!(
            run_id,
            "the same call in its conversation joined its waiting run"
        );
        let before =
            crate::stack::boxed(|| before_claim(self, suspensions, &run_id, from, shaper)).await;
        let answer = match before {
            BeforeClaim::Answer(answer) => answer,
            // Nothing is claimed once the stop began, and the call is not
            // joined to the run: the answer is about the call, not the run.
            BeforeClaim::Claim { .. } if stopping => {
                tracing::info!(
                    run_id,
                    "callgate is stopping: the same call's waiting run is not claimed"
                );
                return Some(error_result(&super::stopping_servers(
                    &call.name,
                    &call.server,
                )));
            }
            BeforeClaim::Claim { row, .. } => match take(self, suspensions, &row, from).await {
                Ok(taken) => {
                    crate::stack::boxed(|| {
                        self.send_claimed(suspensions, taken, from, progress, shaper)
                    })
                    .await
                }
                Err(answer) => answer,
            },
        };
        // The call named no run: one whose row went while the call looked
        // for it gets `unknown_run`'s one-call form (D of the architect's
        // review of #396).
        let answer = if super::answer_code(&answer) == Some("unknown_run") {
            error_result(&call_run_gone())
        } else {
            answer
        };
        // A claimer that gave the run back as callgate stops answered about
        // the call, not as the run: the call is not joined to it.
        if !given_back_as_stopping(&answer) {
            joined(suspensions, &run_id, &conversation, &answer).await;
        }
        Some(answer)
    }

    /// Sends the call of one-call run `row`, claimed for a resume from
    /// `from` (#390): from its sealed state, decided again with the request
    /// it waited on, as a replay decides its pending call (rulings 5 to 8
    /// on #218). Its journal's chain is checked first, and a call it shows
    /// as sent is never sent again. The run ends here, and its answer,
    /// shaped by `shaper`, is kept on its row for every later resume.
    pub(crate) async fn send_claimed(
        &self,
        suspensions: &Suspensions,
        taken: Taken,
        from: &CallContext,
        progress: Option<&dyn super::ProgressSink>,
        shaper: &dyn Shaper,
    ) -> CallToolResult {
        // Its claimer's work to the last record (#544).
        let Taken { row, claimer, .. } = taken;
        let sent = self.send_taken(suspensions, row, from, progress, shaper);
        self.journal.as_runner(&claimer, sent).await
    }

    /// [`send_claimed`](Self::send_claimed), in its claimer's scope.
    async fn send_taken(
        &self,
        suspensions: &Suspensions,
        row: SuspendedRow,
        from: &CallContext,
        progress: Option<&dyn super::ProgressSink>,
        shaper: &dyn Shaper,
    ) -> CallToolResult {
        let run_id = row.run_id.as_str();
        // What this process keeps for the run is this claimer's from now on,
        // taken right after the store gave it the row, so the claims of this
        // process follow the row's (C of the architect's review of #396 at
        // `d3c445c1`).
        let claim = Some(self.take_claim(run_id));
        // The run's chain, before its state is opened and before anything
        // is journaled: a run that ended is answered there, and what was
        // sent is decided from it.
        let chain = match claimed_chain(self, suspensions, HeldRun::of(&row), claim, KeptFor::Every)
            .await
        {
            Ok(chain) => chain,
            Err(Some(answer)) => return answer,
            Err(None) => return lost_claim(self, suspensions, run_id, claim, from).await,
        };
        let stored = match suspensions.open(&row) {
            Ok(stored) => stored,
            Err(error) => {
                tracing::warn!(run_id, error = %error, "a stored call does not open; it is not sent");
                let error = state_unreadable(run_id);
                return self
                    .end_unsent(suspensions, &row, claim, &error, Some(&chain), from)
                    .await;
            }
        };
        let Some(call) = stored.snapshot.call.clone() else {
            tracing::warn!(
                run_id,
                "a stored run claimed as a call is a script's; it is not sent"
            );
            let error = state_unreadable(run_id);
            return self
                .end_unsent(suspensions, &row, claim, &error, Some(&chain), from)
                .await;
        };
        // Its request with no approval row (#462): the run ends with
        // `journal_error`, its call not sent. A request that cannot be read
        // sends nothing and ends nothing: the row goes back (item 4 of the
        // review of #466).
        let waits = stored.waits();
        match missing_request(self, &waits).await {
            Ok(None) => {}
            Ok(Some(missing)) => {
                if !ending(suspensions, &row).await {
                    return lost_claim(self, suspensions, run_id, claim, from).await;
                }
                // The chain is read once there: an end in it is answered
                // first; then a call an earlier claimer sent, with no
                // result, ends the run `unknown_outcome`, not
                // `request_missing`, whose words are about calls not sent
                // (items 7 and 8 of the review of #466; item 2 of its delta
                // read). Nothing is journaled to find out.
                return match end_claimed_missing(
                    self,
                    suspensions,
                    &row,
                    claim,
                    &chain,
                    &waits,
                    &missing,
                    KeptFor::Every,
                    true,
                )
                .await
                {
                    Some(answer) => answer,
                    None => lost_claim(self, suspensions, run_id, claim, from).await,
                };
            }
            Err(error) => {
                return unread_request(self, suspensions, &row, claim, false, &error).await;
            }
        }
        let recorded = Recorded::of(run_id, chain);
        // The request's answer is in the run's chain once before its end,
        // however the run ends from here (E of the architect's review of
        // #396): journaled now, unless an earlier claimer of the run got it
        // stored, which the chain just read says. The call decided again
        // below does not journal it a second time.
        let resumed = RowHold::claimed(&row);
        if let Some(claim) = claim {
            resumed.set_claim(claim);
        }
        self.journal_answer_once(
            run_id,
            &stored.approval_id,
            Some(&resumed),
            Some(recorded.holds_approval(&stored.approval_id)),
        )
        .await;
        // The run goes on here, in the conversation it started in and the
        // resumer's (GAT-005, the ruling on #281), from the floor its stored
        // run kept. It joins them before anything is served from its
        // record, as a script's replay does (H of the architect's review of
        // #396): a stop there is `running` first, ends in both
        // conversations, and returns a stateless request's minted id.
        if let Some(claim) = claim {
            self.resume_here(
                run_id,
                claim,
                from,
                stored.snapshot.conversation.as_deref(),
                stored.snapshot.own_conversation,
                &stored.snapshot.floor,
                &call.mode,
            )
            .await;
        }
        let full = call.full_name();
        match recorded
            .serve(&self.journal, SEQUENCE, &full, &call.arguments)
            .await
        {
            Served::Send => {}
            // A claimer that stopped after the call was sent and before it
            // kept the answer: a one-call run records no result, so the
            // `allow` with none is `unknown_outcome` here, and nothing is
            // sent again. The replay's stops are worded for a script's run;
            // a one-call run's are its own (N6 of the architect's review of
            // #396 at `7f02e192`).
            Served::Stop(error) => {
                let error = match error.code() {
                    ErrorCode::UnknownOutcome => sent_before(run_id, &call.name, &full),
                    ErrorCode::InternalError => call_diverged(run_id, &call.name),
                    _ => error,
                };
                return self
                    .end_unsent(suspensions, &row, claim, &error, None, from)
                    .await;
            }
            // Never reached: a one-call run's dispatch records no result
            // (`recorded: None`), so the journal never holds an outcome to
            // serve. Kept as a guard: should direct results be recorded one
            // day, a call sent before is still not sent again, and its
            // answer is not rebuilt from the record.
            Served::Answer(_) => {
                let error = sent_before(run_id, &call.name, &full);
                return self
                    .end_unsent(suspensions, &row, claim, &error, None, from)
                    .await;
            }
        }
        // The test stage `call_claimed`: a claimer after its claim and its
        // chain's check, before the tool is looked up (B of the architect's
        // review of #396).
        crate::approvals::terminal::hold_if_asked("call_claimed").await;
        // The tool as its server lists it now: the listing the call was
        // decided with went with the process that stored it (Q2 on #275).
        let looked_up = match crate::stack::boxed(|| self.lookup(&call.server, &call.tool)).await {
            Ok(Lookup::Offered(found, epoch)) => Ok((found, epoch)),
            Ok(Lookup::Quarantined(changed)) => {
                Err(quarantined_tool(&call.server, &call.tool, &changed))
            }
            Ok(Lookup::NotListed) => Err(unknown_tool(
                &call.name,
                &not_listed(&call.name, &call.server, &call.tool),
                "Call a tool its server lists now; `search_tools` finds them.",
            )),
            Err(error) => Err(dispatch_error(&call.name, &error)),
        };
        let (found, epoch) = match looked_up {
            Ok(found) => found,
            // Refused because callgate is stopping: nothing was sent, and
            // nothing ends (item 2 of the architect's read of #396).
            Err(error) if super::is_stopping(&error) => {
                return self
                    .given_back_stopping(suspensions, run_id, &row.held(), claim, &error, None)
                    .await;
            }
            Err(error) => {
                if !ending(suspensions, &row).await {
                    return lost_claim(self, suspensions, run_id, claim, from).await;
                }
                let answer = error_result(&error);
                let ended = self
                    .finish_ended(run_id, claim, RunEnd::Failed, &answer)
                    .await;
                if !suspensions
                    .keep_end(run_id, &row.user, &row.held(), &ended.kept)
                    .await
                {
                    return lost_claim(self, suspensions, run_id, claim, from).await;
                }
                return ended.answer;
            }
        };
        // The test stage `call_looked_up`: a claimer after its tool's
        // lookup, before its call is decided (B1 of the architect's review
        // of #396 at `34b9457c`).
        crate::approvals::terminal::hold_if_asked("call_looked_up").await;
        let waits = stored.waits();
        let storing = Storing {
            suspensions,
            snapshot: &stored.snapshot,
            stored: &resumed,
        };
        let dispatch = Dispatch {
            run_id,
            seq: SEQUENCE,
            name: &call.name,
            server: &call.server,
            tool: &found,
            listed_at: Some(epoch),
            caller: Caller::Direct,
            progress,
            pause: None,
            client: Some(from),
            suspend: Some(Suspend {
                suspensions,
                snapshot: &stored.snapshot,
                stored: &resumed,
                waited: &waits,
                floor: &[],
                resume_run: shaper.offers_resume_run(),
            }),
            resume: Some(&stored.approval_id),
            recorded: None,
            paths: None,
        };
        // A claimed run is not marked as running here: its claim's lease
        // keeps every other claimer and sweep off it, and once the lease
        // passed, the next claimer takes it and this one ends nothing (W of
        // the architect's review of #396 at `d3c445c1`). Stored again, its
        // row is cleared of `live_until_ms` once it stops.
        let end = crate::stack::boxed(|| {
            self.call(dispatch, call.arguments.clone(), |result| {
                shaper.shape(self, run_id, &call.name, &found, result, from)
            })
        })
        .await;
        // Not sent because callgate is stopping, found before its decision
        // or refused by the dispatcher (whose `stopping` writes nothing):
        // nothing ends, and the next claimer sends it (item 2 of the
        // architect's read of #396; a refused send's `allow` is read as not
        // sent, by its result's cause).
        // A spend its own decision made is noted only past both checks of
        // the stop before the send, so with one noted this `stopping` is
        // the dispatcher's refusal of its own send, before any byte was
        // written: that spend is given back (answer (i) on item 2 of #396).
        if let CallEnd::Failed(error) = &end
            && super::is_stopping(error)
        {
            return self
                .given_back_stopping(
                    suspensions,
                    run_id,
                    &row.held(),
                    claim,
                    error,
                    resumed.own_spend(),
                )
                .await;
        }
        let answer = self
            .end_call(run_id, end, &call.name, from, shaper, Some(&storing))
            .await;
        self.stopped_running(Some(suspensions), run_id, &resumed, None)
            .await;
        answer
    }

    /// What the runner of one-call run `run_id` that holds its row as
    /// `held` does when its call was not sent because callgate is stopping,
    /// whenever the stop began relative to its claim (item 2 of the
    /// architect's read of #396 at `e838de3c`, as a rule): a resume that
    /// claimed the row, or the live run that claimed its own row when its
    /// answer came within the short wait (item 2 of the read at
    /// `0507dcb3`). The tool's lookup, its listing again before the call is
    /// decided, or the dispatcher's send refused it with cause `stopping`,
    /// or it found the stop begun before its decision or before its answer
    /// was spent. It ends nothing: no run
    /// end, no answer kept on the row, and the request stays `approved`.
    /// What it journaled before (the request's answer, once, and `running`)
    /// stays, and a refused send's `allow` is read as not sent, by its
    /// result's cause. Its records are stored first, so the next claimer,
    /// in any process, reads every one, its refused send's result with
    /// cause `stopping` included. Then, when its own decision spent the
    /// request's item (`spent`, which only it knows) and the dispatcher
    /// refused its own send, it gives that spend back, by compare-and-set
    /// on its decision (answer (i) on item 2 of #396), so the next claimer
    /// spends the item as any call does; a give-back refused or failed
    /// leaves the item spent, and the next claimer gets
    /// `approval_unavailable`, nothing sent. Last it gives the row back
    /// untaken, as the one-call give-back does, and lets go of what this
    /// process keeps for the run under its claim. Records not all stored
    /// leave the spend and the row as they are, the row to its lease; so
    /// does a row give-back refused (the claim is no longer its own, or
    /// the store fails). The answer is `error`, `server_unavailable` with
    /// cause `stopping`.
    async fn given_back_stopping(
        &self,
        suspensions: &Suspensions,
        run_id: &str,
        held: &Held,
        claim: Option<ClaimToken>,
        error: &ModelError,
        spent: Option<crate::suspend::OwnSpend>,
    ) -> CallToolResult {
        let given = match self.journal().flush_run(run_id).await {
            Ok(()) => {
                // The test stage `call_refused_stopping`: its records
                // stored, before its spend and its row are given back.
                crate::approvals::terminal::hold_if_asked("call_refused_stopping").await;
                if let (Some(spent), Some(approver)) = (&spent, self.approver()) {
                    match approver
                        .engine()
                        .give_back_spend(&spent.approval_id, spent.item, &spent.decision_id)
                        .await
                    {
                        Ok(true) => tracing::info!(
                            run_id,
                            approval_id = %spent.approval_id,
                            "callgate is stopping: the refused send's approval is given back"
                        ),
                        Ok(false) => tracing::warn!(
                            run_id,
                            approval_id = %spent.approval_id,
                            "the refused send's approval was not given back: it is not spent by its decision"
                        ),
                        Err(error) => tracing::warn!(
                            run_id,
                            approval_id = %spent.approval_id,
                            error = %error,
                            "the refused send's approval could not be given back"
                        ),
                    }
                }
                suspensions.give_back(run_id, held).await
            }
            Err(error) => {
                tracing::warn!(run_id, error = %error, "a call not sent as callgate stops has records not all stored; its run is left to its lease");
                false
            }
        };
        let_go(self, run_id, claim);
        if given {
            tracing::info!(
                run_id,
                "callgate is stopping: the claimed call was not sent, and its run is given back"
            );
        } else {
            tracing::warn!(
                run_id,
                "callgate is stopping: the claimed call was not sent, and its run is left to its lease"
            );
        }
        error_result(error)
    }

    /// What the model gets when one-call run `run_id`'s call ended with
    /// `end`, called as `name`, for the call from `from`: the run ends,
    /// and a run that has a row keeps its answer there; or, waiting past
    /// the short wait, it stays stored and answers `approval_pending`.
    async fn end_call(
        &self,
        run_id: &str,
        end: CallEnd,
        name: &str,
        from: &CallContext,
        shaper: &dyn Shaper,
        storing: Option<&Storing<'_>>,
    ) -> CallToolResult {
        // Its runner's claim on what this process keeps for the run (C of
        // the architect's review of #396 at `d3c445c1`): a run with no way
        // to be stored has only its start's.
        let claim = match storing {
            Some(storing) => storing.stored.claim(),
            None => self.claim_of(run_id),
        };
        // Another claim took the run, as a refused record of it said (#435,
        // part 3), whatever the call ended with.
        let end = if self.journal.claim_lost(run_id) {
            CallEnd::Lost
        } else {
            end
        };
        let (shown, end) = match end {
            CallEnd::Answered(result, _) => (result, RunEnd::Done),
            CallEnd::Rejected(error) => (error_result(&error), RunEnd::Rejected),
            CallEnd::Denied(error) => (error_result(&error), RunEnd::Denied),
            CallEnd::Failed(error) | CallEnd::Stopped(error) => {
                (error_result(&error), RunEnd::Failed)
            }
            // Its claim had no time left to decide and send it (rule 2 of
            // B of the architect's review of #396): what was journaled for
            // the call is its decision, an `ask` that a resumed call may
            // have journaled again, with the request's answer and the run's
            // `running` state; no allow, no outcome, and nothing kept on
            // the row, so the next claimer decides it again (Z of the
            // review at `d3c445c1`). What this
            // process keeps for the run goes, and the claimer gives the row
            // back, so the next claimer sends the call at once, not once
            // this claim's lease passed (N4 of the review of `7f02e192`).
            //
            // The row goes back first (B1 of the review of `34b9457c`), and
            // the claimer lets go of what it keeps here whatever the row
            // says: only its own claim's, so never what a newer claim of
            // this process holds (C of the review at `d3c445c1`). Not given
            // back, the row is another claim's, or gone.
            CallEnd::Unheld { lease_until_ms } => {
                let Some(storing) = storing else {
                    // Not reached: only a call with a store holds a claim.
                    return error_result(&resuming_call(run_id, 0));
                };
                let suspensions = storing.suspensions;
                let now = suspensions.now_ms();
                let given = match storing.stored.held() {
                    Some(held) => suspensions.give_back(run_id, &held).await,
                    None => false,
                };
                let_go(self, run_id, claim);
                let left = if given {
                    0
                } else {
                    lease_until_ms.saturating_sub(now)
                };
                return error_result(&resuming_call(run_id, left));
            }
            // Another claim took the run while its call was sent (W of the
            // review at `d3c445c1`): nothing was journaled for its result,
            // and it journals no end.
            CallEnd::Lost => {
                let Some(storing) = storing else {
                    // Not reached: only a call with a store holds a claim.
                    return error_result(&resuming_call(run_id, 0));
                };
                return lost_claim(self, storing.suspensions, run_id, claim, from).await;
            }
            CallEnd::Suspended {
                approval_id,
                expires_at_ms,
            } => {
                // Only a call with a way to be stored is ever suspended.
                let Some(storing) = storing else {
                    tracing::warn!(run_id, "a call was suspended with no store");
                    let answer = error_result(&super::internal_error(name));
                    return self.finish(run_id, claim, RunEnd::Failed, &answer).await;
                };
                // Its answer came, and a resume elsewhere claimed the run
                // first: the call goes on there, and nothing is journaled
                // here (A2 of the review of #280). A run a join ended
                // meanwhile is not journaled `suspended` after its end
                // (point 2 of the re-check of #368).
                let suspensions = storing.suspensions;
                // It stops running here, and lets go of what it keeps for the
                // run: its own claim's only, so a claimer of this process
                // keeps its own (F of the architect's review of #396; C of
                // the review at `d3c445c1`).
                // The test stage `run_stopping`: right before the store is
                // asked how the run stopped.
                crate::approvals::terminal::hold_if_asked("run_stopping").await;
                match suspensions.at_stop(run_id).await {
                    AtStop::Claimed(row) => {
                        let_go(self, run_id, claim);
                        return claimed(self, suspensions, &row, suspensions.now_ms(), from).await;
                    }
                    // A join ended it meanwhile: what it ended with, never
                    // `approval_pending` for a run that ended (N10 of the
                    // architect's review of #396 at `7f02e192`).
                    AtStop::Ended => {
                        let_go(self, run_id, claim);
                        return ended_call_answer(self, run_id).await;
                    }
                    // Whether it ended cannot be read: never
                    // `approval_pending` for it.
                    AtStop::Unread => {
                        let_go(self, run_id, claim);
                        return error_result(&store_unavailable(run_id));
                    }
                    AtStop::Broken => {
                        let_go(self, run_id, claim);
                        return error_result(&crate::recorded::unresumable(run_id));
                    }
                    AtStop::Waiting => {}
                }
                let answer = error_result(&pending_call(
                    run_id,
                    &approval_id,
                    expires_at_ms,
                    name,
                    shaper.offers_resume_run(),
                ));
                // Its conversation's taint so far joins now (GAT-005), as a
                // script's does when it is stored, and its span ends (Z of
                // the review at `d3c445c1`).
                return self.suspend_call(run_id, claim, &answer).await;
            }
        };
        // A claimer whose claim another claim took journals no end and keeps
        // nothing (rule 3 of B of the architect's review of #396).
        if let Some(storing) = storing
            && !storing.stored.ending(storing.suspensions, run_id).await
        {
            return lost_claim(self, storing.suspensions, run_id, claim, from).await;
        }
        let rejected = end == RunEnd::Rejected;
        let ended = self.finish_ended(run_id, claim, end, &shown).await;
        if rejected {
            // A call refused before the gate is stored before the model
            // hears of it, as in `reject`: it has no decision record that
            // the gate would have written first.
            if let Err(error) = self.journal.flush_run(run_id).await {
                tracing::warn!(run_id, error = %error, "a rejected call could not be stored");
            }
        }
        // A run that was stored keeps its answer for every later resume, so
        // the same call after it is a new call (an approval permits once,
        // I3).
        if let Some(storing) = storing {
            let kept = storing
                .stored
                .keep_end(
                    storing.suspensions,
                    run_id,
                    &storing.snapshot.user,
                    &ended.kept,
                )
                .await;
            if !kept {
                return lost_claim(self, storing.suspensions, run_id, claim, from).await;
            }
        }
        ended.answer
    }

    /// Journals request `approval_id`'s answer in claimed run `run_id`
    /// once, when it is decided, through the approver's
    /// [`journal_answer_once`](crate::approvals::Approver::journal_answer_once),
    /// the one way a stored run's request gets its record (the ruling on
    /// #503): `hold` is the claim's requests, `chain` whether the chain
    /// already read holds the record (#466). `false` with no approver.
    pub(super) async fn journal_answer_once(
        &self,
        run_id: &str,
        approval_id: &str,
        hold: Option<&RowHold>,
        chain: Option<bool>,
    ) -> bool {
        match self.approver() {
            Some(approver) => {
                approver
                    .journal_answer_once(run_id, approval_id, hold, chain)
                    .await
            }
            None => false,
        }
    }

    /// Ends one-call run `row`, claimed, with `error`, its call not sent:
    /// journaled as failed with `error`'s code, and kept on its row. With
    /// `unopened`, the chain of a run whose state did not open, it ends
    /// before its call; else at its call, with the cause `error` names, such
    /// as `replay_diverged`.
    async fn end_unsent(
        &self,
        suspensions: &Suspensions,
        row: &SuspendedRow,
        claim: Option<ClaimToken>,
        error: &ModelError,
        unopened: Option<&Chain>,
        from: &CallContext,
    ) -> CallToolResult {
        // By this claimer only while its claim holds the row (rule 3 of B
        // of the architect's review of #396).
        if !ending(suspensions, row).await {
            return lost_claim(self, suspensions, &row.run_id, claim, from).await;
        }
        // A run whose state does not open still gets its request's answer,
        // once (E of the architect's review of #396); one ended at its call
        // got it already.
        if let Some(chain) = unopened {
            let recorded = chain.approvals().contains(&row.approval_id);
            self.journal_answer_once(&row.run_id, &row.approval_id, None, Some(recorded))
                .await;
        }
        let answer = error_result(error);
        let cause = error
            .details_value()
            .and_then(|details| details["cause"].as_str())
            .map(str::to_owned);
        let ended = self
            .stop_script(
                &row.run_id,
                claim,
                &answer,
                error.code().as_str(),
                unopened.is_none().then_some((SEQUENCE, cause)),
            )
            .await;
        if !suspensions
            .keep_end(&row.run_id, &row.user, &row.held(), &ended.kept)
            .await
        {
            return lost_claim(self, suspensions, &row.run_id, claim, from).await;
        }
        ended.answer
    }
}

/// What a retry that carries a `requestState` does, to match against the
/// run the state is for ([`Calls::retry_refused`]).
#[derive(Debug, Clone, Copy)]
pub(crate) enum Retried<'a> {
    /// Calls the tool `server.tool` with these arguments: a direct tool, or
    /// code mode's `call_tool`.
    Call(&'a str, &'a Value),
    /// Runs this script: `execute_code`.
    Script(&'a str),
    /// Anything else: another meta-tool, or a call no tool answers.
    Other,
}

/// What a one-call run `run_id` whose wait gave up past the short wait
/// answers when a join ended it meanwhile (N10 of the architect's review of
/// #396 at `7f02e192`): the end it was ended with ([`ended_answer`]), or
/// `call_run_gone` when its journal holds no such end. A seam of its own,
/// so a unit test reaches it without the whole stack (8005971394 on #396).
pub(crate) async fn ended_call_answer(calls: &Calls, run_id: &str) -> CallToolResult {
    ended_answer(calls, run_id)
        .await
        .unwrap_or_else(|| error_result(&call_run_gone()))
}

/// `invalid_answer`: a `requestState` of script run `run_id`'s request
/// `approval_id`, retried on a call that is not `execute_code` of that same
/// script: a direct tool (A of the review of #396), another meta-tool, or
/// another script (N13 of the architect's review of #396 at `34b9457c`).
/// Its answer was not taken.
/// Whether `answer` is a one-call claimer's, or a join's, refusal as
/// callgate stops (`server_unavailable`, cause `stopping`): an answer about
/// the call, not the run's own (item 2 of the architect's read of #396).
fn given_back_as_stopping(answer: &CallToolResult) -> bool {
    super::answer_code(answer) == Some("server_unavailable")
        && answer
            .structured_content
            .as_ref()
            .and_then(|content| content.pointer("/details/cause"))
            .and_then(Value::as_str)
            == Some("stopping")
}

pub(crate) fn not_the_script(run_id: &str, approval_id: &str) -> ModelError {
    ModelError::new(
        ErrorCode::InvalidAnswer,
        "The requestState is for a request of a script's run, and this call is not that \
         script, so its answer was not taken.",
        "A script's request is answered by retrying `execute_code` with that same script.",
        "Retry that `execute_code` with the requestState, or make this call without it.",
    )
    .details(json!({
        "run_id": run_id,
        "approval_id": approval_id,
        "cause": "not_the_same_call",
    }))
}

/// `invalid_answer`: a retry carried one-call run `run_id`'s state, for
/// request `approval_id`, on a call that is not the run's own (N7 of the
/// architect's review of #396 at `7f02e192`): its answer was not taken.
pub(crate) fn not_the_same_call(run_id: &str, approval_id: &str) -> ModelError {
    ModelError::new(
        ErrorCode::InvalidAnswer,
        "The requestState is for a request of another call, so its answer was not taken.",
        "A call's request is answered by retrying that same call: the same tool with the same \
         arguments.",
        "Retry that call with the requestState, or make this call without it.",
    )
    .details(json!({
        "run_id": run_id,
        "approval_id": approval_id,
        "cause": "not_the_same_call",
    }))
}

/// `unknown_outcome`: one-call run `run_id`'s call, to `tool`
/// (`server.tool`), which the model named `name`, was sent by a resume that
/// stopped before it kept the answer, so it is not sent again (#390). Its
/// result may be in the journal: a one-call run's result is journaled, not
/// kept for a replay (N6 of the architect's review of #396 at `7f02e192`).
pub(crate) fn sent_before(run_id: &str, name: &str, tool: &str) -> ModelError {
    let named = if super::quotable(name) {
        format!("`{name}`")
    } else {
        "the tool".to_owned()
    };
    ModelError::new(
        ErrorCode::UnknownOutcome,
        format!(
            "The call to {named} (run {run_id}) was sent before callgate stopped, so it is not \
             sent again."
        ),
        "callgate never sends a call twice; its result, if one came, is in the journal, but \
         this answer does not carry it.",
        format!(
            "Ask the user to check whether the call took effect (`callgate runs show {run_id}`) \
             before you make it again."
        ),
    )
    .details(json!({"run_id": run_id, "seq": SEQUENCE, "tool": tool}))
}

/// `internal_error`, cause `replay_diverged`: one-call run `run_id`'s call,
/// as its sealed state holds it, is not the call its journal recorded, so
/// it is not sent (N6 of the architect's review of #396 at `7f02e192`).
/// The chain is checked first, so only a sealed state and a journal that
/// disagree with no break in either get here.
pub(crate) fn call_diverged(run_id: &str, name: &str) -> ModelError {
    let named = if super::quotable(name) {
        format!("`{name}`")
    } else {
        "the tool".to_owned()
    };
    ModelError::new(
        ErrorCode::InternalError,
        format!(
            "The resumed call to {named} (run {run_id}) is not the call its run recorded, so it \
             was not sent."
        ),
        "A call that waited for approval is sent only as the call that asked.",
        "Tell the user; making the call again starts a new run.",
    )
    .details(json!({"run_id": run_id, "seq": SEQUENCE, "cause": "replay_diverged"}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suspend::errors_md_example;

    const RUN: &str = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";

    /// N6 of the architect's review of #396 at `7f02e192`: a one-call run's
    /// three replay and join texts are its own, as errors.md shows them.
    #[test]
    fn app_002_n6_one_call_texts_are_errors_md_golden() {
        let sent = sent_before(RUN, "svc__refund", "svc.refund");
        eprintln!("GOLDEN unknown_outcome (one call)\n{}", sent.text());
        assert_eq!(sent.text(), errors_md_example("unknown_outcome", 2));
        assert_eq!(
            sent.details_value().expect("details"),
            &json!({"run_id": RUN, "seq": SEQUENCE, "tool": "svc.refund"})
        );
        let diverged = call_diverged(RUN, "svc__refund");
        eprintln!("GOLDEN internal_error (one call)\n{}", diverged.text());
        assert_eq!(diverged.text(), errors_md_example("internal_error", 2));
        assert_eq!(
            diverged.details_value().expect("details")["cause"],
            "replay_diverged"
        );
        let join = crate::script::join_unavailable(true);
        eprintln!("GOLDEN journal_error (one call)\n{}", join.text());
        assert_eq!(join.text(), errors_md_example("journal_error", 3));
        assert!(!join.text().contains("resume_run"), "{}", join.text());
    }

    /// N13 of the architect's review of #396 at `34b9457c`: a script's
    /// `requestState` retried on any call but `execute_code` of that same
    /// script, as errors.md's third `invalid_answer` example shows.
    #[test]
    fn app_002_n13_not_the_script_is_errors_md_golden() {
        let error = not_the_script(RUN, "apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P");
        let text = error.text();
        eprintln!("GOLDEN invalid_answer (not the script)\n{text}");
        assert_eq!(text, errors_md_example("invalid_answer", 3));
        assert_eq!(
            error.details_value().expect("details")["cause"],
            "not_the_same_call"
        );
    }

    /// N7 of the architect's review of #396 at `7f02e192`: a one-call
    /// run's `requestState` on any call but its own answers errors.md's
    /// second `invalid_answer` example, to the byte, with its cause.
    #[test]
    fn app_002_n7_not_the_same_call_is_errors_md_golden() {
        let error = not_the_same_call("run_01", "apr_1");
        eprintln!(
            "GOLDEN invalid_answer (not_the_same_call)\n{}",
            error.text()
        );
        assert_eq!(error.text(), errors_md_example("invalid_answer", 2));
        assert_eq!(
            error.details_value().expect("details")["cause"],
            "not_the_same_call"
        );
    }
}
