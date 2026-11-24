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

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use callgate_gate::approvals::Taint;
use callgate_gate::{Answered, Decision};
use callgate_journal::{ApprovalState, Journal};
use callgate_mcp::{CallContext, ClientAsk};
use serde_json::Value;
use tokio::sync::Notify;

use super::body::request_body;
use super::callback::Callback;
use super::mcp::McpChannel;
use super::{Approvals, Asked, Called, Kind, PermitError};

/// How often a waiting call reads its request again, for an answer another
/// process stored.
pub(crate) const POLL: Duration = Duration::from_millis(100);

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
    /// The run's clock, paused while it waits; `None` for a call that is a
    /// run of its own, which has no wall time.
    pub(crate) pause: Option<&'a PauseClock>,
    /// The call that brought it, and so its client, when one is to be
    /// asked: a direct or passthrough call's, or a script's run's.
    pub(crate) client: Option<&'a CallContext>,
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
    /// The waits in progress, by request: an answer taken in this process
    /// wakes its wait at once.
    waiting: Mutex<HashMap<String, Arc<Notify>>>,
}

impl Approver {
    /// Asks through `engine`'s store, journaling to `journal`.
    pub(crate) fn new(engine: Arc<Approvals>, journal: Arc<Journal>) -> Self {
        Self {
            engine,
            journal,
            callback: None,
            mcp: None,
            waiting: Mutex::new(HashMap::new()),
        }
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
    /// stored in this process.
    pub(crate) fn answered(&self, approval_id: &str) {
        if let Some(woken) = lock(&self.waiting).get(approval_id) {
            woken.notify_one();
        }
    }

    /// The answer to `ask`: a request is made, the run waits for it, and
    /// the answer is what [`Gate::answer`](callgate_gate::Gate::answer)
    /// decides with. A request that cannot be made or read is
    /// [`Answered::Unavailable`].
    pub(crate) async fn ask(self: &Arc<Self>, ask: Ask<'_>) -> Answered {
        self.ask_many(vec![ask])
            .await
            .pop()
            .unwrap_or(Answered::Unavailable)
    }

    /// The answers to `asks`, the asking calls of one run's batch (EXE-006,
    /// ruling 6 on #229): one request lists them all, each item bound on its
    /// own (APP-003), and the run waits for it once. Approving the request
    /// permits each call by its own item, spent on its own; a denial or an
    /// expiry answers every call alike. One answer per ask, in order. A
    /// request that cannot be made or read is [`Answered::Unavailable`] for
    /// each.
    pub(crate) async fn ask_many(self: &Arc<Self>, asks: Vec<Ask<'_>>) -> Vec<Answered> {
        let Some(first) = asks.first() else {
            return Vec::new();
        };
        let (run_id, pause, client) = (first.run_id, first.pause, first.client);
        let unavailable = || {
            asks.iter()
                .map(|_| Answered::Unavailable)
                .collect::<Vec<_>>()
        };
        let items = asks
            .iter()
            .map(|ask| {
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
                    rule: ask.decision.rule.clone(),
                    reason: ask.decision.reason.clone(),
                    // Which call added each label of the run's taint comes
                    // with GAT-004's taint tracking; until then a request
                    // names none.
                    why: Vec::<Taint>::new(),
                    sequence: Some(ask.seq),
                }
            })
            .collect();
        let pending = match self
            .engine
            .request(run_id, Kind::Call, items, now_ms())
            .await
        {
            Ok(pending) => pending,
            Err(error) => {
                tracing::warn!(run_id = %run_id, error = ?error, "an approval request could not be made");
                return unavailable();
            }
        };
        let approval_id = pending.approval_id;
        let _paused = pause.map(PauseClock::start);
        // The channels that push the request show the row as it was sealed,
        // never one read back (finding 9 of the review of #273).
        let row = pending.row;
        // The callback gets the request until it is answered or expires.
        let delivery = self.callback.as_ref().map(|callback| {
            AbortOnDrop(tokio::spawn(callback.clone().deliver(
                self.clone(),
                self.journal.clone(),
                run_id.to_owned(),
                approval_id.clone(),
                request_body(&row),
            )))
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
                    tokio::spawn(
                        self.clone()
                            .elicit(peer.clone(), row.clone(), decided.clone()),
                    );
                    elicitation = Some(NotifyOnDrop(decided));
                }
                Some(ClientAsk::InputRequired) => {
                    // Never waits on the client: a request no retry took is
                    // replaced (finding 1 of the review of #273).
                    if let (Some(input), Some(asked)) = (client.input(), self.input_required(&row))
                    {
                        input.send_replace(Some(asked));
                    }
                }
                None => {}
            }
        }
        let woken = Arc::new(Notify::new());
        lock(&self.waiting).insert(approval_id.clone(), woken.clone());
        let calls: Vec<Called<'_>> = asks
            .iter()
            .map(|ask| Called {
                run_id,
                tool: ask.tool,
                arguments: ask.arguments,
            })
            .collect();
        let answered = self.wait(&approval_id, &calls, &woken).await;
        lock(&self.waiting).remove(&approval_id);
        drop(delivery);
        drop(elicitation);
        answered
    }

    /// Waits for request `approval_id`'s answer, or its expiry: one answer
    /// per call of `calls`, the request's items in order.
    async fn wait(&self, approval_id: &str, calls: &[Called<'_>], woken: &Notify) -> Vec<Answered> {
        let all = |answered: &dyn Fn() -> Answered| calls.iter().map(|_| answered()).collect();
        loop {
            let now = now_ms();
            let row = match self.engine.row(approval_id).await {
                Ok(Some(row)) => row,
                Ok(None) => return all(&|| Answered::Unavailable),
                Err(error) => {
                    tracing::warn!(approval_id, error = %error, "an approval request cannot be read");
                    return all(&|| Answered::Unavailable);
                }
            };
            let id = approval_id.to_owned();
            match row.state {
                ApprovalState::Pending if now >= row.expires_at_ms => {
                    // Calls no longer kept for a retry go.
                    if let Some(mcp) = &self.mcp {
                        mcp.sweep(now);
                    }
                    match self.engine.expire(approval_id, now).await {
                        // Expired here, and journaled with it.
                        Ok(true) => {
                            return all(&|| Answered::Expired {
                                approval_id: id.clone(),
                            });
                        }
                        // Answered meanwhile: read it again.
                        Ok(false) => continue,
                        Err(error) => {
                            tracing::warn!(approval_id, error = %error, "an approval request could not be expired");
                            return all(&|| Answered::Unavailable);
                        }
                    }
                }
                ApprovalState::Pending => {}
                ApprovalState::Approved => {
                    self.engine.journal_decided(&row, now).await;
                    // Each call by its own item, spent on its own.
                    let mut answers = Vec::with_capacity(calls.len());
                    for (index, call) in calls.iter().enumerate() {
                        let item = u32::try_from(index + 1).unwrap_or(u32::MAX);
                        answers.push(match self.engine.permit(approval_id, item, call, now).await {
                            Ok(approval) => Answered::Approved(approval),
                            Err(PermitError::Expired) => Answered::Expired {
                                approval_id: id.clone(),
                            },
                            Err(error) => {
                                // Journaled as `approval_invalid` where the
                                // token was refused; the call is not made.
                                tracing::warn!(approval_id, item, error = ?error, "an approval permits nothing");
                                Answered::Unavailable
                            }
                        });
                    }
                    return answers;
                }
                ApprovalState::Denied => {
                    self.engine.journal_decided(&row, now).await;
                    return all(&|| Answered::Denied {
                        approval_id: id.clone(),
                    });
                }
                ApprovalState::Expired => {
                    self.engine.journal_decided(&row, now).await;
                    return all(&|| Answered::Expired {
                        approval_id: id.clone(),
                    });
                }
            }
            let left = Duration::from_millis(row.expires_at_ms.saturating_sub(now));
            tokio::select! {
                () = woken.notified() => {}
                () = tokio::time::sleep(POLL.min(left)) => {}
            }
        }
    }
}

/// A task that stops when this drops: a delivery, once its request is
/// answered.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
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

/// Milliseconds since 1970, from the host's clock.
pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
