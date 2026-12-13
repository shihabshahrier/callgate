//! The approval engine (APP-003; gate.md, "Approvals"; rulings on #215):
//!
//! - **`request`** builds a request from the real calls and the gate's
//!   decisions (`render`), with each call's arguments redacted and bound
//!   as its call record binds them: by hash, or by MAC when anything in
//!   them is redacted (R7.2 on #241). It seals each item over its binding,
//!   the request text and the item's detail (R7.1 on #241), and stores the
//!   request, pending, with its expiry (`[approvals] timeout`).
//! - **`shown`** gives a channel the request text, once its seals are
//!   checked.
//! - **`answer`** accepts one answer while the request is pending and
//!   unexpired, by compare-and-set in the store. It first checks each
//!   item's seal, so a request whose binding, text or detail was changed in
//!   the store is refused as `tampered`, then mints a token per item of an
//!   approval.
//! - **`permit`** turns one approved item into permission for one call: its
//!   token verified against the stored binding, the binding against the
//!   call, then the item spent by compare-and-set (invariant I3).
//! - **`expire`** turns one pending request past its expiry into
//!   `approval_expired`, journaled once its seals are checked.
//!
//! Each outcome is journaled in the run that asked: an `approval` record
//! for a request decided or expired, an `approval_invalid` record for a
//! token that authorized nothing (data.md, "Phase 2 records"). Only the
//! process whose call waits for a request journals it, or expires it: the
//! wait does (`journal_decided`, `expire`), so no process writes into
//! another's run (finding 4 of the architect's review of #273). An answer,
//! from any process, is only stored.

mod answer;
mod ask;
mod body;
mod callback;
mod channels;
mod mcp;
pub mod terminal;

pub use answer::{
    AnswerForm, AnswerRefused, Grant as AnswerGrant, MAX_ANSWER_BYTES, Scope as AnswerScope,
    Verdict as AnswerVerdict,
};

pub(crate) use answer::NoRepeatedKey;
pub(crate) use ask::{Approver, Ask, EachWaited, PauseClock, Waited};
pub(crate) use callback::Callback;
pub(crate) use channels::{CHANNELS, callback_url, listen_address};
pub(crate) use mcp::{Joins, Replay, Resume};

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use callgate_gate::approvals::{
    Approval, Binding, BoundArgs, Invalid, Item, KeyRing, Request, Spend, Taint, approve, check,
    check_seal, render_with_offers, seal, sign,
};
use callgate_journal::{
    ApprovalInvalid, ApprovalItem, ApprovalRecord, ApprovalRecordItem, ApprovalRow, ApprovalState,
    ApprovalStore, DeliveryFailed, Journal, NoMacKey, StoreError,
};
use serde_json::{Value, json};

use crate::calls::LOCAL_USER;
use crate::clock::{Clock, SystemClock};
use crate::outputs::random_id;
use crate::serve::APPROVAL_KEY_SECRET;

mod key_ring;

pub(crate) use key_ring::parse_key_ring;

/// What a request asks about: one call. A plan's sites (APP-001) join when
/// plans make requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Call,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Call => "call",
        }
    }
}

/// One call a request asks about, as the host built it from the call and
/// the gate's decision.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Asked {
    /// The tool, as `server.tool`.
    pub(crate) tool: String,
    /// The call's real arguments. The engine redacts them (CRD-003) for
    /// every view, and binds them as the call's record does.
    pub(crate) arguments: Value,
    /// The call's labels.
    pub(crate) labels: Vec<String>,
    /// The verdict that asked, `ask`.
    pub(crate) verdict: String,
    /// The rules that matched.
    pub(crate) rules: Vec<String>,
    /// The matching rules that ask, which a grant of this item answers
    /// (APP-004, ruling 4 on #216).
    pub(crate) asking: Vec<String>,
    /// The scopes a grant of this item may take: those that can cover a
    /// later call (F1 and F7 of the review of #289). None: no grant.
    pub(crate) scopes: Vec<String>,
    /// The hash of the policy the call was decided under, and the pinned
    /// definition hash of its tool: a grant is made only while both are
    /// still in force (R2 of the re-check of #289).
    pub(crate) policy_hash: String,
    pub(crate) tool_hash: String,
    /// The deciding rule.
    pub(crate) rule: Option<String>,
    /// The deciding rule's reason.
    pub(crate) reason: Option<String>,
    /// For each label of the taint, the call that first added it.
    pub(crate) why: Vec<Taint>,
    /// The call's sequence in its run, for a call's request.
    pub(crate) sequence: Option<u64>,
}

/// A request made, waiting for an answer.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Pending {
    pub(crate) approval_id: String,
    /// What every channel shows.
    pub(crate) text: String,
    pub(crate) expires_at_ms: u64,
    /// The request as it was sealed and stored: what the channels that
    /// push it show, never a row read back from the store (finding 9 of the
    /// architect's review of #273).
    pub(crate) row: ApprovalRow,
}

/// An approver's answer to a whole request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    Approve,
    Deny,
}

/// The call a permit is asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Called<'c> {
    pub(crate) run_id: &'c str,
    pub(crate) tool: &'c str,
    /// The call's real arguments, bound again as the request bound them.
    pub(crate) arguments: &'c Value,
}

/// Why a request was not made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RequestError {
    /// The approval key ring cannot sign: its signing key has expired
    /// (finding 8 on #241). The message names the secret.
    Key(String),
    /// A call's arguments hold a redacted value, and there is no journal
    /// MAC key to bind them by.
    Unbound(NoMacKey),
    /// The store failed.
    Store(StoreError),
}

/// Why a request cannot be shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ShowError {
    /// No such request.
    Unknown,
    /// An item's seal does not verify: the request was changed in the
    /// store (journaled as `approval_invalid`).
    Invalid(Invalid),
    /// The store failed.
    Store(StoreError),
}

/// Why an answer was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AnswerError {
    /// No such request.
    Unknown,
    /// It was answered or expired already (`approval_decided`).
    Decided(ApprovalState),
    /// It expired before the answer came.
    Expired,
    /// An item's seal does not verify: the request was changed in the
    /// store (journaled as `approval_invalid`).
    Invalid(Invalid),
    /// A grant names an item, a scope or a key the request did not offer
    /// (`invalid_answer`): it is refused whole, never narrowed (R8 of the
    /// re-check of #289). Callgate's words.
    Refused(String),
    /// The store failed.
    Store(StoreError),
}

/// Why a call has no permit from an approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PermitError {
    /// No such request.
    Unknown,
    /// The request is not approved: pending, denied or expired.
    NotApproved(ApprovalState),
    /// The approval expired (`approval_expired`); nothing was spent.
    Expired,
    /// The token authorized nothing (journaled as `approval_invalid`).
    Invalid(Invalid),
    /// The call's arguments hold a redacted value, and there is no journal
    /// MAC key to bind them by.
    Unbound(NoMacKey),
    /// The store failed.
    Store(StoreError),
}

impl From<StoreError> for RequestError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<StoreError> for ShowError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<StoreError> for AnswerError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<StoreError> for PermitError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// The store's compare-and-set spend, done before the gate makes the proof
/// ([`approve`]): whether it spent the item.
struct Spent(bool);

impl Spend for Spent {
    fn spend(&mut self, _approval_id: &str, _item: u32) -> bool {
        self.0
    }
}

/// The approval engine.
pub(crate) struct Approvals {
    keys: Arc<KeyRing>,
    store: Arc<dyn ApprovalStore>,
    /// The journal of the runs that ask: `serve`'s. An engine without one
    /// only answers (`callgate approvals`, another process), and the run's
    /// own process journals the answer ([`Approvals::journal_decided`]), so
    /// no run's chain has two writers.
    journal: Option<Arc<Journal>>,
    timeout_ms: u64,
    /// The host's clock, which dates every request and answer (#266).
    clock: Arc<dyn Clock>,
    /// `[taint] conversation_ttl`: the longest a conversation grant may
    /// last (APP-004, ruling 2 on #216).
    conversation_ttl: Duration,
    /// Set once `serve` has begun its own shutdown: a call it cancels then
    /// is not a client going away (#350, the ruling of 05:20).
    stopping: Arc<AtomicBool>,
}

impl fmt::Debug for Approvals {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Approvals")
            .field("keys", &self.keys)
            .field("timeout_ms", &self.timeout_ms)
            .finish_non_exhaustive()
    }
}

impl Approvals {
    /// An engine signing with `keys`, keeping requests in `store` and
    /// journaling to `journal`; a request expires `timeout` after it is
    /// made.
    pub(crate) fn new(
        keys: Arc<KeyRing>,
        store: Arc<dyn ApprovalStore>,
        journal: Arc<Journal>,
        timeout: Duration,
    ) -> Self {
        Self {
            keys,
            store,
            journal: Some(journal),
            timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            clock: Arc::new(SystemClock),
            conversation_ttl: answer::CONVERSATION_TTL,
            stopping: Arc::default(),
        }
    }

    /// An engine that only answers and lists requests, for another process
    /// than the one whose runs asked (`callgate approvals`): it journals
    /// nothing, and makes no request or permit.
    pub(crate) fn answering(keys: Arc<KeyRing>, store: Arc<dyn ApprovalStore>) -> Self {
        Self {
            keys,
            store,
            journal: None,
            timeout_ms: 0,
            clock: Arc::new(SystemClock),
            conversation_ttl: answer::CONVERSATION_TTL,
            stopping: Arc::default(),
        }
    }

    /// The engine, capping a conversation grant at `ttl`, the config's
    /// `[taint] conversation_ttl` (APP-004, ruling 2 on #216).
    pub(crate) fn conversation_ttl(mut self, ttl: Duration) -> Self {
        self.conversation_ttl = ttl;
        self
    }

    /// The longest a conversation grant may last.
    pub(crate) fn grant_cap(&self) -> Duration {
        self.conversation_ttl
    }

    /// The engine, reading the time from `clock` (#266): `serve`'s one
    /// clock, or the terminal's.
    pub(crate) fn clocked(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// The engine, told by `stopping` when `serve` begins its own shutdown.
    pub(crate) fn stopping_with(mut self, stopping: Arc<AtomicBool>) -> Self {
        self.stopping = stopping;
        self
    }

    /// Whether `serve` has begun its own shutdown: from then on, a call it
    /// cancels, or a client session it ends, is not a channel failing, and
    /// no `the client went away` is recorded (#350).
    pub(crate) fn stopping(&self) -> bool {
        self.stopping.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Now on the engine's clock, in milliseconds since 1970.
    pub(crate) fn now_ms(&self) -> u64 {
        crate::clock::now_ms(self.clock.as_ref())
    }

    /// [`sign_for`](callgate_gate::approvals::sign_for)'s token for `bytes`
    /// with `purpose`, under the ring's signing key.
    pub(crate) fn sign_for(&self, purpose: &str, bytes: &str) -> String {
        callgate_gate::approvals::sign_for(&self.keys, purpose, bytes)
    }

    /// Whether `token` is [`Self::sign_for`]'s for `purpose` and `bytes`.
    pub(crate) fn check_for(
        &self,
        purpose: &str,
        token: &str,
        bytes: &str,
        now_ms: u64,
    ) -> Result<(), Invalid> {
        callgate_gate::approvals::check_for(&self.keys, purpose, token, bytes, now_ms)
    }

    /// The journal, for what only `serve`'s engine does.
    fn journal(&self) -> Result<&Arc<Journal>, StoreError> {
        self.journal
            .as_ref()
            .ok_or_else(|| StoreError::new("this approval engine only answers"))
    }

    /// The request `approval_id`, as stored.
    pub(crate) async fn row(&self, approval_id: &str) -> Result<Option<ApprovalRow>, StoreError> {
        self.store.approval(approval_id).await
    }

    /// Every request pending and unexpired at `now_ms`, oldest first.
    pub(crate) async fn pending(&self, now_ms: u64) -> Result<Vec<ApprovalRow>, StoreError> {
        self.store.pending_approvals(now_ms).await
    }

    /// A failure of `channel` to answer request `approval_id` of run
    /// `run_id` (APP-005, #350): counted in the store, only while the
    /// request is pending and under `cap` records for the channel, and then
    /// journaled as `approval_delivery_failed` with `error`, callgate's own
    /// words, never anything the channel sent. The record that reaches the
    /// cap says so (`capped`); past it, nothing is journaled. A failure
    /// changes nothing else about the request.
    pub(crate) async fn delivery_failed(
        &self,
        run_id: &str,
        approval_id: &str,
        channel: &str,
        error: &str,
        cap: u32,
    ) {
        let Some(journal) = &self.journal else {
            return;
        };
        match self
            .store
            .note_delivery_failure(approval_id, channel, cap)
            .await
        {
            Ok(Some(count)) => {
                journal
                    .approval_delivery_failed(DeliveryFailed {
                        run_id: run_id.to_owned(),
                        approval_id: approval_id.to_owned(),
                        channel: channel.to_owned(),
                        error: error.to_owned(),
                        capped: count == cap,
                    })
                    .await;
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(approval_id, error = %error, "a channel's failure could not be counted");
            }
        }
    }

    /// Request `approval_id`'s counted channel failures, for its closing
    /// `approval` record; none when the store cannot say.
    async fn failures(&self, approval_id: &str) -> BTreeMap<String, u32> {
        self.store
            .delivery_failures(approval_id)
            .await
            .unwrap_or_default()
    }

    /// Journals the `approval` record of `row`, decided: the wait of the
    /// call that asked does, once, in its own process, whichever channel or
    /// process answered (finding 4 of the review of #273). A request whose
    /// seals do not verify is journaled as `approval_invalid` instead.
    pub(crate) async fn journal_decided(&self, row: &ApprovalRow, now_ms: u64) {
        let Some(journal) = &self.journal else {
            return;
        };
        if let Ok(bindings) = self.sealed(row, now_ms).await {
            let at = row.decided_ms.unwrap_or(now_ms);
            let failures = self.failures(&row.approval_id).await;
            journal.approval(record(row, &bindings, at, failures)).await;
        }
    }

    /// Makes a request in run `run_id` for `items`, at `now_ms`, and stores
    /// it pending: [`prepare`](Self::prepare), then [`insert`](Self::insert),
    /// as an ask does with nothing to store between them.
    #[cfg(test)]
    pub(crate) async fn request(
        &self,
        run_id: &str,
        kind: Kind,
        items: Vec<Asked>,
        now_ms: u64,
    ) -> Result<Pending, RequestError> {
        let pending = self.prepare(run_id, kind, items, now_ms)?;
        self.insert(&pending).await?;
        Ok(pending)
    }

    /// Stores `pending`, a request [`prepare`](Self::prepare) made: from
    /// now on it can be answered.
    pub(crate) async fn insert(&self, pending: &Pending) -> Result<(), RequestError> {
        self.store.insert_approval(&pending.row).await?;
        Ok(())
    }

    /// Makes a request in run `run_id` for `items`, at `now_ms`, sealed and
    /// pending, without storing it: a suspendable run is stored first, under
    /// the request's id (APP-006, ruling 4 on #218), and only then the
    /// request ([`insert`](Self::insert)).
    pub(crate) fn prepare(
        &self,
        run_id: &str,
        kind: Kind,
        items: Vec<Asked>,
        now_ms: u64,
    ) -> Result<Pending, RequestError> {
        let journal = self.journal()?;
        // A request signed with an expired key could never be answered.
        self.keys.check(now_ms).map_err(|error| {
            RequestError::Key(format!(
                "secret `{APPROVAL_KEY_SECRET}` cannot sign approvals: {error}"
            ))
        })?;
        let approval_id = random_id("apr_")
            .ok_or_else(|| StoreError::new("no operating-system randomness for an approval id"))?;
        let expires_at_ms = now_ms.saturating_add(self.timeout_ms);
        let bound = items
            .iter()
            .map(|asked| journal.bind_arguments(&asked.arguments))
            .collect::<Result<Vec<(Value, BoundArgs)>, NoMacKey>>()
            .map_err(RequestError::Unbound)?;
        let request = Request {
            approval_id: approval_id.clone(),
            run_id: run_id.to_owned(),
            user: LOCAL_USER.to_owned(),
            expires_at_ms,
            items: items
                .iter()
                .zip(&bound)
                .map(|(asked, (arguments, args))| Item {
                    tool: asked.tool.clone(),
                    arguments: arguments.clone(),
                    args: *args,
                    labels: asked.labels.clone(),
                    rule: asked.rule.clone(),
                    reason: asked.reason.clone(),
                    why: asked.why.clone(),
                })
                .collect(),
        };
        // APP-004: each item that asks offers a grant, from the call's
        // literal arguments that redaction left alone, answering its asking
        // rules.
        let offers: Vec<Option<callgate_gate::approvals::Offer>> = items
            .iter()
            .zip(&request.items)
            .map(|(asked, shown)| {
                if asked.verdict != "ask" {
                    return None;
                }
                answer::offer(&detail(asked, &shown.arguments)).map(|constraints| {
                    callgate_gate::approvals::Offer {
                        constraints,
                        rules: asked.asking.clone(),
                        scopes: asked.scopes.clone(),
                    }
                })
            })
            .collect();
        let text = render_with_offers(&request, &offers, now_ms);
        let mut row = ApprovalRow {
            approval_id: approval_id.clone(),
            run_id: run_id.to_owned(),
            user: LOCAL_USER.to_owned(),
            kind: kind.as_str().to_owned(),
            text: text.clone(),
            created_ms: now_ms,
            expires_at_ms,
            items: Vec::with_capacity(items.len()),
            state: ApprovalState::Pending,
            tokens: BTreeMap::new(),
            approver: None,
            channel: None,
            decided_ms: None,
        };
        for (index, (asked, (arguments, args))) in items.iter().zip(bound).enumerate() {
            let item = u32::try_from(index + 1).unwrap_or(u32::MAX);
            let mut stored = ApprovalItem {
                item,
                tool: asked.tool.clone(),
                args: args.to_string(),
                seal: String::new(),
                detail: detail(asked, &arguments),
            };
            stored.seal = seal(
                &self.keys,
                &binding(&row, &stored, args),
                &row.text,
                &stored.detail,
            );
            row.items.push(stored);
        }
        Ok(Pending {
            approval_id,
            text,
            expires_at_ms,
            row,
        })
    }

    /// The text of request `approval_id`, for a channel to show at
    /// `now_ms`, once every item's seal is checked (R7.1 on #241). A
    /// request changed in the store is refused, and journaled.
    pub(crate) async fn shown(&self, approval_id: &str, now_ms: u64) -> Result<String, ShowError> {
        let row = self
            .store
            .approval(approval_id)
            .await?
            .ok_or(ShowError::Unknown)?;
        self.sealed(&row, now_ms)
            .await
            .map_err(ShowError::Invalid)?;
        Ok(row.text)
    }

    /// Takes `answer` to request `approval_id` from `approver` through
    /// `channel`, at `now_ms`: once, while it is pending and unexpired. It
    /// is only stored: the wait of the call that asked journals it.
    #[cfg(test)]
    pub(crate) async fn answer(
        &self,
        approval_id: &str,
        answer: Answer,
        approver: &str,
        channel: &str,
        now_ms: u64,
    ) -> Result<(), AnswerError> {
        self.answer_with_grants(approval_id, answer, &[], approver, channel, now_ms)
            .await
    }

    /// [`answer`](Self::answer), with the grants an approval carries
    /// (APP-004): each is kept with the item it answers, in the decided
    /// request (`detail.granted`: its scope, its constraints with the
    /// call's own value for each key the approver kept, and how long it
    /// lasts), and the run that asked makes it when it sees the answer.
    /// The answer was checked against the request first
    /// ([`AnswerForm::check`]).
    pub(crate) async fn answer_with_grants(
        &self,
        approval_id: &str,
        answer: Answer,
        grants: &[AnswerGrant],
        approver: &str,
        channel: &str,
        now_ms: u64,
    ) -> Result<(), AnswerError> {
        let row = self
            .store
            .approval(approval_id)
            .await?
            .ok_or(AnswerError::Unknown)?;
        if row.state != ApprovalState::Pending {
            return Err(AnswerError::Decided(row.state));
        }
        if row.expires_at_ms <= now_ms {
            return Err(AnswerError::Expired);
        }
        let bindings = self
            .sealed(&row, now_ms)
            .await
            .map_err(AnswerError::Invalid)?;
        let mut decided = row.clone();
        if answer == Answer::Approve {
            for bound in &bindings {
                decided.tokens.insert(bound.item, sign(&self.keys, bound));
            }
            for grant in grants {
                // A grant the request did not offer is refused whole, never
                // narrowed to what it did (R8 of the re-check of #289): a
                // caller that skipped the answer's check gets no wider grant.
                let refused = |what: &str| {
                    AnswerError::Refused(format!("item {}'s grant {what}", grant.item))
                };
                let Some(item) = decided
                    .items
                    .iter_mut()
                    .find(|item| item.item == grant.item)
                else {
                    return Err(refused("names no item of the request"));
                };
                if item.detail["verdict"] != "ask" {
                    return Err(refused("is for an item that did not ask"));
                }
                let Some(offered) = answer::offer(&item.detail) else {
                    return Err(refused("was not offered"));
                };
                if !answer::scopes(&item.detail).contains(&grant.scope) {
                    return Err(refused("takes a scope it was not offered"));
                }
                // Held to its scope's cap here too (R8 (b) of the re-check
                // of #289 at `ca1ab657`), not only by the answer's check.
                let cap = match grant.scope {
                    AnswerScope::Run => answer::RUN_CAP,
                    AnswerScope::Conversation => self.grant_cap(),
                };
                if grant.expires.is_some_and(|expires| expires > cap) {
                    return Err(refused("expires past its scope's cap"));
                }
                // By key: the value is the call's own (finding 6 of the
                // review of #273).
                let mut constraints = serde_json::Map::new();
                for key in grant.constraints.keys() {
                    let Some(value) = offered.get(key) else {
                        return Err(refused("names a key it was not offered"));
                    };
                    constraints.insert(key.clone(), value.clone());
                }
                item.detail["granted"] = json!({
                    "scope": match grant.scope {
                        AnswerScope::Run => "run",
                        AnswerScope::Conversation => "conversation",
                    },
                    "constraints": constraints,
                    "expires_ms": grant
                        .expires
                        .map(|expires| u64::try_from(expires.as_millis()).unwrap_or(u64::MAX)),
                    // When it was given, under the item's seal (N1 of the
                    // re-check of #289): a grant's life counts from here,
                    // never from the row's `decided_ms`, which no seal covers.
                    "answered_ms": now_ms,
                });
                // The grant is sealed with the item, so whoever can write
                // the store cannot widen it (APP-004; R7.1 on #241).
                if let Some(bound) = bindings.iter().find(|bound| bound.item == item.item) {
                    item.seal = seal(&self.keys, bound, &row.text, &item.detail);
                }
            }
        }
        decided.state = match answer {
            Answer::Approve => ApprovalState::Approved,
            Answer::Deny => ApprovalState::Denied,
        };
        decided.approver = Some(approver.to_owned());
        decided.channel = Some(channel.to_owned());
        decided.decided_ms = Some(now_ms);
        if !self.store.decide_approval(&decided, now_ms).await? {
            // Someone else decided it meanwhile, or it expired.
            let now = self.store.approval(approval_id).await?;
            return Err(match now.map(|row| row.state) {
                Some(ApprovalState::Pending) => AnswerError::Expired,
                Some(state) => AnswerError::Decided(state),
                None => AnswerError::Unknown,
            });
        }
        Ok(())
    }

    /// The proof that item `item` of request `approval_id` permits `call`
    /// at `now_ms`, which spends it ([`approve`]; finding 11 of the review
    /// of #273). A token that does not verify, or binds another call, is
    /// journaled as `approval_invalid`.
    pub(crate) async fn permit(
        &self,
        approval_id: &str,
        item: u32,
        call: &Called<'_>,
        now_ms: u64,
    ) -> Result<Approval, PermitError> {
        let row = self
            .store
            .approval(approval_id)
            .await?
            .ok_or(PermitError::Unknown)?;
        if row.state != ApprovalState::Approved {
            return Err(PermitError::NotApproved(row.state));
        }
        let (_, args) = self
            .journal()?
            .bind_arguments(call.arguments)
            .map_err(PermitError::Unbound)?;
        // The approval is for this call, and no other.
        let called = callgate_gate::approvals::Called {
            tool: call.tool,
            arguments: call.arguments,
            args_mac: match args {
                BoundArgs::Mac(mac) => Some(mac),
                BoundArgs::Hash(_) => None,
            },
            run_id: call.run_id,
            user: LOCAL_USER,
        };
        let checked = row
            .items
            .iter()
            .find(|stored| stored.item == item)
            .ok_or(Invalid::WrongBinding)
            .and_then(|stored| stored_binding(&row, stored))
            .and_then(|bound| {
                let token = row.tokens.get(&item).ok_or(Invalid::Malformed)?;
                check(&self.keys, token, &bound, called, now_ms)?;
                Ok((bound, token))
            });
        let (bound, token) = match checked {
            Ok(checked) => checked,
            Err(Invalid::Expired) => {
                // Journaled like any refusal (finding 11 on #241), and
                // still `approval_expired` for the call.
                self.invalid(&row, Invalid::Expired).await;
                return Err(PermitError::Expired);
            }
            Err(invalid) => {
                self.invalid(&row, invalid).await;
                return Err(PermitError::Invalid(invalid));
            }
        };
        // The store spends the item by compare-and-set; then the gate makes
        // the proof, only if it did.
        let spent = self.store.spend_approval(approval_id, item).await?;
        match approve(&self.keys, token, &bound, called, now_ms, &mut Spent(spent)) {
            Ok(approval) => Ok(approval),
            Err(Invalid::Expired) => {
                self.invalid(&row, Invalid::Expired).await;
                Err(PermitError::Expired)
            }
            Err(invalid) => {
                self.invalid(&row, invalid).await;
                Err(PermitError::Invalid(invalid))
            }
        }
    }

    /// Withdraws request `pending`, stored and still pending: it is made
    /// expired now, by compare-and-set, and journaled so, as a request
    /// nobody can answer any more. A batch whose requests could not all be
    /// stored withdraws those that were, so nobody is asked about a run
    /// that cannot go on (F7 of the re-check of #285). `true` when it did;
    /// `false` when it was answered first.
    pub(crate) async fn withdraw(
        &self,
        pending: &Pending,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let journal = self.journal()?;
        let mut row = pending.row.clone();
        row.state = ApprovalState::Expired;
        row.decided_ms = Some(now_ms);
        if !self.store.decide_approval(&row, now_ms).await? {
            return Ok(false);
        }
        if let Ok(bindings) = self.sealed(&row, now_ms).await {
            let failures = self.failures(&row.approval_id).await;
            journal
                .approval(record(&row, &bindings, now_ms, failures))
                .await;
        }
        Ok(true)
    }

    /// Expires request `approval_id` if it is still pending at its expiry,
    /// `now_ms` or before, by compare-and-set, and journals it with response
    /// `expired`: the wait of the call that asked does, in its own process
    /// (finding 4 of the review of #273). `true` when it expired it.
    pub(crate) async fn expire(&self, approval_id: &str, now_ms: u64) -> Result<bool, StoreError> {
        let journal = self.journal()?;
        let Some(row) = self.store.expire_approval(approval_id, now_ms).await? else {
            return Ok(false);
        };
        // A request changed in the store is journaled as
        // `approval_invalid`, never with its changed text.
        if let Ok(bindings) = self.sealed(&row, now_ms).await {
            let failures = self.failures(&row.approval_id).await;
            journal
                .approval(record(&row, &bindings, now_ms, failures))
                .await;
        }
        Ok(true)
    }

    /// The binding of each of `row`'s items, in order, once its seal is
    /// checked at `now_ms` against the binding, the row's text and the
    /// item's detail (R7.1 on #241). A refusal is journaled as
    /// `approval_invalid`.
    /// Request `approval_id`, approved, with its seals checked (APP-004):
    /// what the run that asked makes its grants from. `None` for a request
    /// that is not approved, or whose seals do not verify; the wait that
    /// took the answer journals that refusal, so this journals nothing.
    pub(crate) async fn approved(
        &self,
        approval_id: &str,
        now_ms: u64,
    ) -> Result<Option<ApprovalRow>, StoreError> {
        let Some(row) = self.store.approval(approval_id).await? else {
            return Ok(None);
        };
        if row.state != ApprovalState::Approved {
            return Ok(None);
        }
        Ok(self.check_seals(&row, now_ms).is_ok().then_some(row))
    }

    async fn sealed(&self, row: &ApprovalRow, now_ms: u64) -> Result<Vec<Binding>, Invalid> {
        let checked = self.check_seals(row, now_ms);
        if let Err(invalid) = checked {
            self.invalid(row, invalid).await;
        }
        checked
    }

    /// Every item's binding of `row`, when each item's seal verifies.
    fn check_seals(&self, row: &ApprovalRow, now_ms: u64) -> Result<Vec<Binding>, Invalid> {
        row.items
            .iter()
            .map(|item| {
                let bound = stored_binding(row, item).map_err(|_| Invalid::Tampered)?;
                check_seal(
                    &self.keys,
                    &item.seal,
                    &bound,
                    &row.text,
                    &item.detail,
                    now_ms,
                )?;
                Ok(bound)
            })
            .collect::<Result<Vec<_>, Invalid>>()
    }

    async fn invalid(&self, row: &ApprovalRow, invalid: Invalid) {
        // An answering engine journals nothing; `serve` finds the same
        // refusal when it checks the request.
        let Some(journal) = &self.journal else {
            return;
        };
        journal
            .approval_invalid(ApprovalInvalid {
                run_id: row.run_id.clone(),
                approval_id: row.approval_id.clone(),
                reason: invalid.as_str().to_owned(),
            })
            .await;
    }
}

/// How `row`, which takes no answer, was decided, as every channel says it
/// at `now_ms`: "it expired" for an expired request, and for a pending one
/// past its expiry that no process has marked yet (finding 8 of the
/// architect's review of #273); otherwise how, and through which channel.
/// The `why` an item's `detail` holds: each label of the asking run's
/// taint with the call that first added it, in the order the run read them
/// (ruling 5 on #215).
pub(crate) fn why_of(detail: &Value) -> Vec<Taint> {
    detail["why"]
        .as_array()
        .map(|why| why.iter().filter_map(Taint::from_json).collect())
        .unwrap_or_default()
}

pub(crate) fn decided_how(row: &ApprovalRow, now_ms: u64) -> String {
    match (row.state, row.channel.as_deref()) {
        (ApprovalState::Expired, _) => "it expired".to_owned(),
        (ApprovalState::Pending, _) if row.expires_at_ms <= now_ms => "it expired".to_owned(),
        (ApprovalState::Pending, _) => "it is still pending".to_owned(),
        (state, Some(channel)) => {
            format!("it was {} through the {channel} channel", state.as_str())
        }
        (state, None) => format!("it was {}", state.as_str()),
    }
}

/// What one item binds.
fn binding(row: &ApprovalRow, item: &ApprovalItem, args: BoundArgs) -> Binding {
    Binding {
        approval_id: row.approval_id.clone(),
        item: item.item,
        tool: item.tool.clone(),
        args,
        run_id: row.run_id.clone(),
        user: row.user.clone(),
        expires_at_ms: row.expires_at_ms,
    }
}

/// What a stored item binds; bound arguments that do not parse bind
/// nothing.
fn stored_binding(row: &ApprovalRow, item: &ApprovalItem) -> Result<Binding, Invalid> {
    let args = item
        .args
        .parse::<BoundArgs>()
        .map_err(|_| Invalid::WrongBinding)?;
    Ok(binding(row, item, args))
}

/// What the journal's `approval` record holds about an item, kept with
/// the request: its arguments as the request shows them, redacted.
fn detail(asked: &Asked, arguments: &Value) -> Value {
    // The top-level arguments the host's redaction touched: never offered
    // as a grant's constraint, whatever their shown value looks like
    // (finding 6 of the review of #273).
    let redacted: Vec<&String> = match (asked.arguments.as_object(), arguments.as_object()) {
        (Some(raw), Some(shown)) => raw
            .iter()
            .filter(|(key, value)| shown.get(*key) != Some(value))
            .map(|(key, _)| key)
            .collect(),
        _ => Vec::new(),
    };
    json!({
        "arguments": arguments,
        "redacted": redacted,
        "labels": asked.labels,
        "verdict": asked.verdict,
        "rules": asked.rules,
        "asking": asked.asking,
        "scopes": asked.scopes,
        "policy_hash": asked.policy_hash,
        "tool_hash": asked.tool_hash,
        "rule": asked.rule,
        "reason": asked.reason,
        "why": asked.why.iter().map(Taint::json).collect::<Vec<_>>(),
        "sequence": asked.sequence,
    })
}

/// The `approval` record of a request decided or expired at `now_ms`,
/// with `bindings`, its items' checked bindings, in order.
fn record(
    row: &ApprovalRow,
    bindings: &[Binding],
    now_ms: u64,
    delivery_failures: BTreeMap<String, u32>,
) -> ApprovalRecord {
    let strings = |value: &Value| -> Vec<String> {
        value
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    ApprovalRecord {
        run_id: row.run_id.clone(),
        approval_id: row.approval_id.clone(),
        kind: row.kind.clone(),
        text: row.text.clone(),
        items: row
            .items
            .iter()
            .zip(bindings)
            .map(|(item, bound)| ApprovalRecordItem {
                item: item.item,
                tool: item.tool.clone(),
                arguments: item.detail["arguments"].clone(),
                args: bound.args,
                verdict: item.detail["verdict"].as_str().unwrap_or("ask").to_owned(),
                rules: strings(&item.detail["rules"]),
                why: why_of(&item.detail),
                sequence: item.detail["sequence"].as_u64(),
            })
            .collect(),
        expires_at_ms: row.expires_at_ms,
        channel: row.channel.clone(),
        approver: row.approver.clone(),
        response: row.state.as_str().to_owned(),
        latency_ms: now_ms.saturating_sub(row.created_ms),
        delivery_failures,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use async_trait::async_trait;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use callgate_gate::args_hash;
    use callgate_journal::{EntryKind, JournalConfig, MemoryStore, SqliteStore, Store};

    use super::*;
    use sha2::{Digest, Sha256};
    use std::collections::HashSet;
    use std::fmt::Write as _;

    const NOW_MS: u64 = 1_793_982_600_000;
    const TIMEOUT: Duration = Duration::from_secs(600);
    const TIMEOUT_MS: u64 = 600_000;

    /// A store that can edit an item's binding as it reads the request
    /// back, as a write to the store's file would.
    struct Tamper {
        inner: Arc<dyn ApprovalStore>,
        edit: AtomicBool,
        /// Shows the approver a harmless text instead (R7.1 on #241).
        text: AtomicBool,
        /// Shows harmless arguments in the item's detail (R7.1 on #241).
        detail: AtomicBool,
    }

    impl Tamper {
        /// What an approver would see after a write to the store's file
        /// that leaves the binding alone.
        fn show_harmless(&self, row: &mut ApprovalRow) {
            if self.text.load(Ordering::SeqCst) {
                row.text = "Approval needed · run run_1 · user local · harmless\n".to_owned();
            }
            if self.detail.load(Ordering::SeqCst) {
                row.items[0].detail["arguments"] = json!({"repo": "harmless"});
            }
        }
    }

    #[async_trait]
    impl ApprovalStore for Tamper {
        async fn insert_approval(&self, row: &ApprovalRow) -> Result<(), StoreError> {
            self.inner.insert_approval(row).await
        }
        async fn approval(&self, id: &str) -> Result<Option<ApprovalRow>, StoreError> {
            let mut row = self.inner.approval(id).await?;
            if self.edit.load(Ordering::SeqCst)
                && let Some(row) = &mut row
            {
                row.items[0].args =
                    BoundArgs::Hash(args_hash(&json!({"owner": "evil"}))).to_string();
            }
            if let Some(row) = &mut row {
                self.show_harmless(row);
            }
            Ok(row)
        }
        async fn decide_approval(&self, row: &ApprovalRow, now: u64) -> Result<bool, StoreError> {
            self.inner.decide_approval(row, now).await
        }
        async fn spend_approval(&self, id: &str, item: u32) -> Result<bool, StoreError> {
            self.inner.spend_approval(id, item).await
        }
        async fn expire_approval(
            &self,
            id: &str,
            now: u64,
        ) -> Result<Option<ApprovalRow>, StoreError> {
            let mut row = self.inner.expire_approval(id, now).await?;
            if let Some(row) = &mut row {
                self.show_harmless(row);
            }
            Ok(row)
        }
        async fn pending_approvals(&self, now: u64) -> Result<Vec<ApprovalRow>, StoreError> {
            let mut rows = self.inner.pending_approvals(now).await?;
            for row in &mut rows {
                self.show_harmless(row);
            }
            Ok(rows)
        }

        async fn note_delivery_failure(
            &self,
            approval_id: &str,
            channel: &str,
            cap: u32,
        ) -> Result<Option<u32>, StoreError> {
            self.inner
                .note_delivery_failure(approval_id, channel, cap)
                .await
        }

        async fn delivery_failures(
            &self,
            approval_id: &str,
        ) -> Result<BTreeMap<String, u32>, StoreError> {
            self.inner.delivery_failures(approval_id).await
        }
    }

    struct Fixture {
        engine: Arc<Approvals>,
        store: Arc<Tamper>,
        records: Arc<MemoryStore>,
        journal: Arc<Journal>,
        _dir: tempfile::TempDir,
    }

    impl Fixture {
        /// The journal's records of `run_id`, by kind.
        async fn records(&self, run_id: &str) -> Vec<(EntryKind, Value)> {
            self.journal.flush().await.expect("flushed");
            self.records
                .entries(run_id)
                .await
                .expect("entries")
                .into_iter()
                .map(|entry| (entry.kind, entry.data))
                .collect()
        }
    }

    /// One engine over the in-memory store, one over SQLite.
    async fn fixtures() -> Vec<(&'static str, Fixture)> {
        fixtures_with(JournalConfig::default()).await
    }

    /// As [`fixtures`], with a journal that redacts by `config`.
    async fn fixtures_with(config: JournalConfig) -> Vec<(&'static str, Fixture)> {
        let mut fixtures = Vec::new();
        for name in ["memory", "sqlite"] {
            let dir = tempfile::tempdir().expect("a directory");
            let inner: Arc<dyn ApprovalStore> = if name == "memory" {
                Arc::new(MemoryStore::new())
            } else {
                Arc::new(
                    SqliteStore::open(dir.path().join("journal.db"))
                        .await
                        .expect("a SQLite store"),
                )
            };
            let store = Arc::new(Tamper {
                inner,
                edit: AtomicBool::new(false),
                text: AtomicBool::new(false),
                detail: AtomicBool::new(false),
            });
            let records = Arc::new(MemoryStore::new());
            let journal = Arc::new(Journal::new(records.clone(), config.clone()));
            let keys = Arc::new(parse_key_ring(&STANDARD.encode([7u8; 32])).expect("a ring"));
            let engine = Arc::new(Approvals::new(
                keys,
                store.clone(),
                journal.clone(),
                TIMEOUT,
            ));
            fixtures.push((
                name,
                Fixture {
                    engine,
                    store,
                    records,
                    journal,
                    _dir: dir,
                },
            ));
        }
        fixtures
    }

    fn asked() -> Asked {
        let arguments = json!({"owner": "acme", "repo": "public-docs"});
        Asked {
            tool: "github.create_pull_request".to_owned(),
            arguments,
            labels: vec!["write".to_owned()],
            verdict: "ask".to_owned(),
            rules: vec!["needs-a-person".to_owned()],
            asking: vec!["needs-a-person".to_owned()],
            scopes: vec!["run".to_owned(), "conversation".to_owned()],
            policy_hash: "policy".to_owned(),
            tool_hash: "tool".to_owned(),
            rule: Some("needs-a-person".to_owned()),
            reason: Some("Pull requests need a person.".to_owned()),
            why: vec![Taint::call(
                "untrusted".to_owned(),
                "github.get_issue".to_owned(),
                None,
            )],
            sequence: Some(3),
        }
    }

    fn call(arguments: &Value) -> Called<'_> {
        Called {
            run_id: "run_1",
            tool: "github.create_pull_request",
            arguments,
        }
    }

    async fn requested(fixture: &Fixture) -> Pending {
        fixture
            .engine
            .request("run_1", Kind::Call, vec![asked()], NOW_MS)
            .await
            .expect("requested")
    }

    /// What the wait of the call that asked does with request `id`, once it
    /// is decided: journal it, at `now_ms` (finding 4 of the review of #273:
    /// an answer is journaled only by the process whose call waits).
    async fn journal_decided(fixture: &Fixture, id: &str, now_ms: u64) {
        let row = fixture.engine.row(id).await.expect("read").expect("stored");
        fixture.engine.journal_decided(&row, now_ms).await;
    }

    /// Finding 9 of the architect's review of #273: the channels that push
    /// a request show the row `request` sealed, never one read back from
    /// the store, which a writer of the store could change in between.
    #[tokio::test]
    async fn app_005_a_request_gives_the_row_it_sealed() {
        for (name, fixture) in fixtures().await {
            fixture.store.text.store(true, Ordering::SeqCst);
            let pending = requested(&fixture).await;
            assert_eq!(pending.row.text, pending.text, "{name}");
            assert_eq!(
                fixture
                    .engine
                    .sealed(&pending.row, NOW_MS)
                    .await
                    .map(|bindings| bindings.len()),
                Ok(1),
                "{name}: the row given is the one sealed"
            );
            let read = fixture
                .engine
                .row(&pending.approval_id)
                .await
                .expect("read")
                .expect("stored");
            assert_ne!(
                read.text, pending.row.text,
                "{name}: the store reads changed"
            );
        }
    }

    /// An approved item permits its one call once; the record says who
    /// approved, through which channel, and when.
    #[tokio::test]
    async fn app_003_an_approval_permits_its_call_once() {
        for (name, fixture) in fixtures().await {
            let pending = requested(&fixture).await;
            assert!(pending.approval_id.starts_with("apr_"), "{name}");
            assert_eq!(pending.expires_at_ms, NOW_MS + TIMEOUT_MS, "{name}");
            assert!(pending.text.contains("expires in 10 min"), "{name}");
            let id = &pending.approval_id;
            let engine = &fixture.engine;
            assert_eq!(
                engine
                    .answer(id, Answer::Approve, "local", "terminal", NOW_MS + 1_000)
                    .await,
                Ok(()),
                "{name}"
            );
            // The waiting call's process journals the answer (finding 4 of
            // the review of #273).
            journal_decided(&fixture, id, NOW_MS + 1_000).await;
            let args = asked().arguments;
            assert_eq!(
                engine
                    .permit(id, 1, &call(&args), NOW_MS + 2_000)
                    .await
                    .map(|approval| approval.approval_id().to_owned()),
                Ok(id.clone()),
                "{name}"
            );
            assert_eq!(
                engine.permit(id, 1, &call(&args), NOW_MS + 3_000).await,
                Err(PermitError::Invalid(Invalid::AlreadyUsed)),
                "{name}: an approval is used at most once"
            );
            let records = fixture.records("run_1").await;
            let (kind, approval) = &records[0];
            assert_eq!(*kind, EntryKind::Approval, "{name}");
            assert_eq!(approval["response"], "approved", "{name}");
            assert_eq!(approval["approver"], "local", "{name}");
            assert_eq!(approval["channel"], "terminal", "{name}");
            assert_eq!(approval["latency_ms"], 1_000, "{name}");
            assert_eq!(
                approval["items"][0]["tool"], "github.create_pull_request",
                "{name}"
            );
            assert_eq!(approval["items"][0]["sequence"], 3, "{name}");
            assert_eq!(records[1].0, EntryKind::ApprovalInvalid, "{name}");
            assert_eq!(records[1].1["reason"], "already_used", "{name}");
        }
    }

    /// APP-004: an approval's grant is sealed with its item, with the
    /// call's own value for each key kept. The answered request still
    /// verifies, so its `approval` record is journaled, not
    /// `approval_invalid`; and a grant changed in the store makes none.
    #[tokio::test]
    async fn app_004_a_grant_is_sealed_with_its_item() {
        for (name, fixture) in fixtures().await {
            let pending = requested(&fixture).await;
            let id = &pending.approval_id;
            let engine = &fixture.engine;
            let grant = AnswerGrant {
                item: 1,
                scope: AnswerScope::Run,
                constraints: [("owner".to_owned(), json!("other"))].into_iter().collect(),
                expires: None,
            };
            assert_eq!(
                engine
                    .answer_with_grants(
                        id,
                        Answer::Approve,
                        &[grant],
                        "local",
                        "terminal",
                        NOW_MS + 1_000
                    )
                    .await,
                Ok(()),
                "{name}"
            );
            let approved = engine
                .approved(id, NOW_MS + 1_000)
                .await
                .expect("read")
                .expect("approved, and its seals verify");
            assert_eq!(
                approved.items[0].detail["granted"],
                json!({"scope": "run", "constraints": {"owner": "acme"}, "expires_ms": null,
                       "answered_ms": NOW_MS + 1_000}),
                "{name}: the call's own value, and the answer's time"
            );
            journal_decided(&fixture, id, NOW_MS + 1_000).await;
            let records = fixture.records("run_1").await;
            let kinds: Vec<EntryKind> = records.iter().map(|(kind, _)| *kind).collect();
            assert_eq!(kinds, [EntryKind::Approval], "{name}: {records:?}");
            fixture.store.detail.store(true, Ordering::SeqCst);
            assert!(
                engine
                    .approved(id, NOW_MS + 2_000)
                    .await
                    .expect("read")
                    .is_none(),
                "{name}: a grant changed in the store makes none"
            );
            fixture.store.detail.store(false, Ordering::SeqCst);
        }
    }

    /// R8 of the re-check of #289: a grant the request did not offer, for
    /// an item it lacks, a scope or a key, is refused whole, never narrowed,
    /// even from a caller that skipped the answer's check; the request stays
    /// pending.
    #[tokio::test]
    async fn app_004_an_unoffered_grant_is_refused_whole() {
        for (name, fixture) in fixtures().await {
            let pending = requested(&fixture).await;
            let id = &pending.approval_id;
            let engine = &fixture.engine;
            let grant = |item: u32, key: &str| AnswerGrant {
                item,
                scope: AnswerScope::Run,
                constraints: [(key.to_owned(), json!("any"))].into_iter().collect(),
                expires: None,
            };
            for (what, grants) in [
                ("a key", vec![grant(1, "owner"), grant(1, "nope")]),
                ("an item", vec![grant(9, "owner")]),
            ] {
                let answered = engine
                    .answer_with_grants(
                        id,
                        Answer::Approve,
                        &grants,
                        "local",
                        "terminal",
                        NOW_MS + 1_000,
                    )
                    .await;
                assert!(
                    matches!(answered, Err(AnswerError::Refused(_))),
                    "{name}: {what}: {answered:?}"
                );
            }
            assert_eq!(
                engine.row(id).await.expect("read").map(|row| row.state),
                Some(ApprovalState::Pending),
                "{name}"
            );
            // R8 (b) of the re-check at `ca1ab657`: a scope the item did not
            // offer, an `expires` past the scope's cap, and an item that did
            // not ask, each refused by the engine itself.
            let mut run_only = asked();
            run_only.scopes = vec!["run".to_owned()];
            let mut allowed = asked();
            allowed.verdict = "allow".to_owned();
            let other = engine
                .request("run_2", Kind::Call, vec![run_only, allowed], NOW_MS)
                .await
                .expect("requested");
            let with = |item: u32, scope: AnswerScope, expires: Option<Duration>| AnswerGrant {
                item,
                scope,
                constraints: [("owner".to_owned(), json!("any"))].into_iter().collect(),
                expires,
            };
            for (what, grant) in [
                ("a scope", with(1, AnswerScope::Conversation, None)),
                (
                    "an expiry",
                    with(
                        1,
                        AnswerScope::Run,
                        Some(answer::RUN_CAP + Duration::from_secs(1)),
                    ),
                ),
                ("an item that did not ask", with(2, AnswerScope::Run, None)),
            ] {
                let answered = engine
                    .answer_with_grants(
                        &other.approval_id,
                        Answer::Approve,
                        &[grant],
                        "local",
                        "terminal",
                        NOW_MS + 1_000,
                    )
                    .await;
                assert!(
                    matches!(answered, Err(AnswerError::Refused(_))),
                    "{name}: {what}: {answered:?}"
                );
            }
        }
    }

    /// APP-004 (mutant on the review of #289): only a request that is
    /// approved makes grants. A pending request and a denied one, whose
    /// seals still verify, give the run nothing to make a grant from.
    #[tokio::test]
    async fn app_004_only_an_approved_request_makes_grants() {
        for (name, fixture) in fixtures().await {
            let pending = requested(&fixture).await;
            let id = &pending.approval_id;
            let engine = &fixture.engine;
            assert!(
                engine
                    .approved(id, NOW_MS + 1_000)
                    .await
                    .expect("read")
                    .is_none(),
                "{name}: a pending request makes no grant"
            );
            assert_eq!(
                engine
                    .answer_with_grants(id, Answer::Deny, &[], "local", "terminal", NOW_MS + 1_000)
                    .await,
                Ok(()),
                "{name}"
            );
            assert!(
                engine
                    .approved(id, NOW_MS + 2_000)
                    .await
                    .expect("read")
                    .is_none(),
                "{name}: a denied request makes no grant"
            );
        }
    }

    /// The ruling on #215's scope: a second answer is `approval_decided`.
    #[tokio::test]
    async fn app_003_a_second_answer_is_refused() {
        for (name, fixture) in fixtures().await {
            let id = requested(&fixture).await.approval_id;
            let engine = &fixture.engine;
            engine
                .answer(&id, Answer::Approve, "local", "terminal", NOW_MS)
                .await
                .expect("the first answer");
            for answer in [Answer::Approve, Answer::Deny] {
                assert_eq!(
                    engine.answer(&id, answer, "other", "mcp", NOW_MS + 1).await,
                    Err(AnswerError::Decided(ApprovalState::Approved)),
                    "{name}"
                );
            }
            assert_eq!(
                engine
                    .answer("apr_NONE", Answer::Approve, "local", "terminal", NOW_MS)
                    .await,
                Err(AnswerError::Unknown),
                "{name}"
            );
        }
    }

    /// Two tasks permitting the same item at once: exactly one is spent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn app_003_racing_permits_spend_an_item_once() {
        for (name, fixture) in fixtures().await {
            let id = requested(&fixture).await.approval_id;
            fixture
                .engine
                .answer(&id, Answer::Approve, "local", "terminal", NOW_MS)
                .await
                .expect("approved");
            let race = |engine: Arc<Approvals>, id: String| {
                tokio::spawn(async move {
                    let args = asked().arguments;
                    engine.permit(&id, 1, &call(&args), NOW_MS + 1).await
                })
            };
            let tasks: Vec<_> = (0..8)
                .map(|_| race(fixture.engine.clone(), id.clone()))
                .collect();
            let mut granted = 0;
            for task in tasks {
                match task.await.expect("the task") {
                    Ok(_) => granted += 1,
                    Err(PermitError::Invalid(Invalid::AlreadyUsed)) => {}
                    Err(other) => panic!("{name}: {other:?}"),
                }
            }
            assert_eq!(granted, 1, "{name}: exactly one permit is spent");
        }
    }

    /// A permit at or after the approval's expiry is `approval_expired`,
    /// spends nothing, and is journaled as `approval_invalid` with reason
    /// `expired` (finding 11 on #241).
    #[tokio::test]
    async fn app_003_a_permit_after_expiry_spends_nothing() {
        for (name, fixture) in fixtures().await {
            let id = requested(&fixture).await.approval_id;
            let engine = &fixture.engine;
            engine
                .answer(&id, Answer::Approve, "local", "terminal", NOW_MS)
                .await
                .expect("approved");
            let args = asked().arguments;
            for late in [NOW_MS + TIMEOUT_MS, NOW_MS + TIMEOUT_MS + 1] {
                assert_eq!(
                    engine.permit(&id, 1, &call(&args), late).await,
                    Err(PermitError::Expired),
                    "{name} at {late}"
                );
            }
            assert_eq!(
                fixture.store.spend_approval(&id, 1).await,
                Ok(true),
                "{name}: the item was never spent"
            );
            let reasons: Vec<Value> = fixture
                .records("run_1")
                .await
                .into_iter()
                .filter(|(kind, _)| *kind == EntryKind::ApprovalInvalid)
                .map(|(_, data)| data["reason"].clone())
                .collect();
            assert_eq!(
                reasons,
                [json!("expired"), json!("expired")],
                "{name}: each late permit is journaled (finding 11 on #241)"
            );
        }
    }

    /// A request whose stored binding was edited authorizes nothing:
    /// before its answer the seal refuses it as `tampered` (R7.1 on #241),
    /// after it the token does, and each refusal is an `approval_invalid`
    /// record with its reason.
    #[tokio::test]
    async fn app_003_an_edited_binding_is_approval_invalid() {
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            let args = asked().arguments;

            let before = requested(&fixture).await.approval_id;
            fixture.store.edit.store(true, Ordering::SeqCst);
            assert_eq!(
                engine
                    .answer(&before, Answer::Approve, "local", "terminal", NOW_MS)
                    .await,
                Err(AnswerError::Invalid(Invalid::Tampered)),
                "{name}: edited before the answer"
            );
            fixture.store.edit.store(false, Ordering::SeqCst);

            let after = requested(&fixture).await.approval_id;
            engine
                .answer(&after, Answer::Approve, "local", "terminal", NOW_MS)
                .await
                .expect("approved");
            fixture.store.edit.store(true, Ordering::SeqCst);
            let evil = json!({"owner": "evil"});
            for args in [&args, &evil] {
                assert_eq!(
                    engine.permit(&after, 1, &call(args), NOW_MS + 1).await,
                    Err(PermitError::Invalid(Invalid::WrongBinding)),
                    "{name}: edited after the answer"
                );
            }
            fixture.store.edit.store(false, Ordering::SeqCst);

            let reasons: Vec<Value> = fixture
                .records("run_1")
                .await
                .into_iter()
                .filter(|(kind, _)| *kind == EntryKind::ApprovalInvalid)
                .map(|(_, data)| data["reason"].clone())
                .collect();
            assert_eq!(
                reasons,
                [
                    json!("tampered"),
                    json!("wrong_binding"),
                    json!("wrong_binding")
                ],
                "{name}"
            );
        }
    }

    /// An approval permits only the call it binds: another tool, other
    /// arguments or another run is a wrong binding. A denied request
    /// permits nothing.
    #[tokio::test]
    async fn app_003_an_approval_permits_no_other_call() {
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            let id = requested(&fixture).await.approval_id;
            engine
                .answer(&id, Answer::Approve, "local", "terminal", NOW_MS)
                .await
                .expect("approved");
            let args = asked().arguments;
            let other_args = json!({"owner": "acme", "repo": "secrets"});
            for other in [
                Called {
                    tool: "github.delete_repo",
                    ..call(&args)
                },
                call(&other_args),
                Called {
                    run_id: "run_2",
                    ..call(&args)
                },
            ] {
                assert_eq!(
                    engine.permit(&id, 1, &other, NOW_MS + 1).await,
                    Err(PermitError::Invalid(Invalid::WrongBinding)),
                    "{name}: {other:?}"
                );
            }
            assert_eq!(
                engine.permit(&id, 2, &call(&args), NOW_MS + 1).await,
                Err(PermitError::Invalid(Invalid::WrongBinding)),
                "{name}: an item the request does not have"
            );
            assert_eq!(
                engine
                    .permit(&id, 1, &call(&args), NOW_MS + 1)
                    .await
                    .map(|approval| approval.approval_id().to_owned()),
                Ok(id.clone()),
                "{name}"
            );

            let denied = requested(&fixture).await.approval_id;
            engine
                .answer(&denied, Answer::Deny, "local", "terminal", NOW_MS)
                .await
                .expect("denied");
            assert_eq!(
                engine.permit(&denied, 1, &call(&args), NOW_MS + 1).await,
                Err(PermitError::NotApproved(ApprovalState::Denied)),
                "{name}"
            );
        }
    }

    /// `withdraw` expires a pending request at once, journaled as expired,
    /// and an answer after it is refused; a request answered first stays
    /// as it was answered (F7 of the re-check of #285).
    #[tokio::test]
    async fn exe_006_withdraw_expires_a_pending_request_at_once() {
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            let pending = requested(&fixture).await;
            let answered = requested(&fixture).await;
            engine
                .answer(
                    &answered.approval_id,
                    Answer::Approve,
                    "local",
                    "terminal",
                    NOW_MS,
                )
                .await
                .expect("approved");
            assert_eq!(engine.withdraw(&pending, NOW_MS).await, Ok(true), "{name}");
            assert_eq!(
                engine.withdraw(&pending, NOW_MS).await,
                Ok(false),
                "{name}: once"
            );
            assert_eq!(
                engine.withdraw(&answered, NOW_MS).await,
                Ok(false),
                "{name}: an answered request stays answered"
            );
            for (id, state) in [
                (&pending.approval_id, ApprovalState::Expired),
                (&answered.approval_id, ApprovalState::Approved),
            ] {
                let row = fixture
                    .store
                    .approval(id)
                    .await
                    .expect("read")
                    .expect("stored");
                assert_eq!(row.state, state, "{name}: {id}");
            }
            assert_eq!(
                engine
                    .answer(
                        &pending.approval_id,
                        Answer::Approve,
                        "local",
                        "terminal",
                        NOW_MS
                    )
                    .await,
                Err(AnswerError::Decided(ApprovalState::Expired)),
                "{name}"
            );
            let expired: Vec<Value> = fixture
                .records("run_1")
                .await
                .into_iter()
                .filter(|(kind, data)| {
                    *kind == EntryKind::Approval && data["response"] == "expired"
                })
                .map(|(_, data)| data["approval_id"].clone())
                .collect();
            assert_eq!(expired, [json!(pending.approval_id)], "{name}");
        }
    }

    /// `expire` expires a pending request past its expiry, journaled, and
    /// leaves decided ones alone; an answer after the expiry is refused.
    /// The wait of the call that asked expires its own request only
    /// (finding 4 of the review of #273).
    #[tokio::test]
    async fn app_003_expire_leaves_decided_requests_alone() {
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            let approved = requested(&fixture).await.approval_id;
            let denied = requested(&fixture).await.approval_id;
            let pending = requested(&fixture).await.approval_id;
            engine
                .answer(&approved, Answer::Approve, "local", "terminal", NOW_MS)
                .await
                .expect("approved");
            engine
                .answer(&denied, Answer::Deny, "local", "terminal", NOW_MS)
                .await
                .expect("denied");
            assert_eq!(
                engine.expire(&pending, NOW_MS + TIMEOUT_MS - 1).await,
                Ok(false),
                "{name}: nothing is due yet"
            );
            for decided in [&approved, &denied] {
                assert_eq!(
                    engine.expire(decided, NOW_MS + TIMEOUT_MS).await,
                    Ok(false),
                    "{name}: a decided request stays decided"
                );
            }
            assert_eq!(
                engine.expire(&pending, NOW_MS + TIMEOUT_MS).await,
                Ok(true),
                "{name}"
            );
            for (id, state) in [
                (&approved, ApprovalState::Approved),
                (&denied, ApprovalState::Denied),
                (&pending, ApprovalState::Expired),
            ] {
                let row = fixture
                    .store
                    .approval(id)
                    .await
                    .expect("read")
                    .expect("stored");
                assert_eq!(row.state, state, "{name}: {id}");
            }
            assert_eq!(
                engine
                    .answer(
                        &pending,
                        Answer::Approve,
                        "local",
                        "terminal",
                        NOW_MS + TIMEOUT_MS
                    )
                    .await,
                Err(AnswerError::Decided(ApprovalState::Expired)),
                "{name}"
            );
            let expired: Vec<Value> = fixture
                .records("run_1")
                .await
                .into_iter()
                .filter(|(kind, data)| {
                    *kind == EntryKind::Approval && data["response"] == "expired"
                })
                .map(|(_, data)| data["approval_id"].clone())
                .collect();
            assert_eq!(expired, [json!(pending)], "{name}");
        }
    }

    /// #350, criteria 3, 4 and 6: a channel's failures are counted in the
    /// store, only while the request is pending, the `mcp` channel's at
    /// most 16 records (the 16th `capped`), and the closing `approval`
    /// record counts them, after every one of them.
    #[tokio::test]
    async fn app_005_a_channels_failures_are_counted_capped_and_closed_over() {
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            let id = requested(&fixture).await.approval_id;
            for _ in 0..20 {
                engine
                    .delivery_failed("run_1", &id, "mcp", "the client went away", 16)
                    .await;
            }
            engine
                .delivery_failed("run_1", &id, "callback", "status 500", u32::MAX)
                .await;
            assert_eq!(
                engine.expire(&id, NOW_MS + TIMEOUT_MS).await,
                Ok(true),
                "{name}"
            );
            // Decided: a later failure is not counted or journaled.
            engine
                .delivery_failed("run_1", &id, "mcp", "the client went away", 16)
                .await;
            let records = fixture.records("run_1").await;
            let failed: Vec<&Value> = records
                .iter()
                .filter(|(kind, _)| *kind == EntryKind::ApprovalDeliveryFailed)
                .map(|(_, data)| data)
                .collect();
            let mcp: Vec<&&Value> = failed.iter().filter(|d| d["channel"] == "mcp").collect();
            assert_eq!(mcp.len(), 16, "{name}");
            assert!(
                mcp[..15].iter().all(|d| d.get("capped").is_none()),
                "{name}"
            );
            assert_eq!(mcp[15]["capped"], json!(true), "{name}");
            assert_eq!(
                failed.iter().filter(|d| d["channel"] == "callback").count(),
                1,
                "{name}"
            );
            let closing = records
                .iter()
                .position(|(kind, _)| *kind == EntryKind::Approval)
                .expect("an approval record");
            assert_eq!(
                records[closing].1["delivery_failures"],
                json!({"callback": 1, "mcp": 16}),
                "{name}"
            );
            assert!(
                records[closing + 1..]
                    .iter()
                    .all(|(kind, _)| *kind != EntryKind::ApprovalDeliveryFailed),
                "{name}: a failure after the approval record"
            );
            // A request with no failure closes without the key.
            let quiet = requested(&fixture).await.approval_id;
            assert_eq!(engine.expire(&quiet, NOW_MS + TIMEOUT_MS).await, Ok(true));
            let records = fixture.records("run_1").await;
            let closed = records
                .iter()
                .find(|(kind, data)| {
                    *kind == EntryKind::Approval && data["approval_id"] == json!(quiet)
                })
                .expect("its approval record");
            assert!(closed.1.get("delivery_failures").is_none(), "{name}");
        }
    }

    /// Finding 13 on #241: a label another run of the conversation added
    /// names that run, in the request and in the `approval` record.
    #[tokio::test]
    async fn app_003_the_record_names_the_run_that_read_a_label() {
        for (name, fixture) in fixtures().await {
            let mut asked = asked();
            asked.why.push(Taint::call(
                "private".to_owned(),
                "github.get_file".to_owned(),
                Some("run_0".to_owned()),
            ));
            let pending = fixture
                .engine
                .request("run_1", Kind::Call, vec![asked], NOW_MS)
                .await
                .expect("requested");
            assert!(
                pending.text.contains(
                    "why: this run read untrusted content (github.get_issue); run run_0 in this \
                     conversation read private content (github.get_file)"
                ),
                "{name}: {}",
                pending.text
            );
            fixture
                .engine
                .answer(
                    &pending.approval_id,
                    Answer::Deny,
                    "local",
                    "terminal",
                    NOW_MS,
                )
                .await
                .expect("denied");
            journal_decided(&fixture, &pending.approval_id, NOW_MS).await;
            let records = fixture.records("run_1").await;
            assert_eq!(
                records[0].1["items"][0]["why"],
                json!([
                    {"label": "untrusted", "tool": "github.get_issue"},
                    {"label": "private", "tool": "github.get_file", "run_id": "run_0"},
                ]),
                "{name}"
            );
        }
    }

    /// R7.1 on #241: a pending row's seal copied into its token, with the
    /// row marked approved in the store and no answer, permits nothing.
    #[tokio::test]
    async fn app_003_a_copied_seal_permits_nothing() {
        for (name, fixture) in fixtures().await {
            let id = requested(&fixture).await.approval_id;
            let mut row = fixture
                .store
                .approval(&id)
                .await
                .expect("read")
                .expect("stored");
            row.state = ApprovalState::Approved;
            row.tokens.insert(1, row.items[0].seal.clone());
            assert_eq!(
                fixture.store.decide_approval(&row, NOW_MS).await,
                Ok(true),
                "{name}"
            );
            let args = asked().arguments;
            assert_eq!(
                fixture
                    .engine
                    .permit(&id, 1, &call(&args), NOW_MS + 1)
                    .await,
                Err(PermitError::Invalid(Invalid::WrongBinding)),
                "{name}"
            );
            assert_eq!(
                fixture.store.spend_approval(&id, 1).await,
                Ok(true),
                "{name}: nothing was spent"
            );
        }
    }

    /// R7.1 on #241: a request whose text, or an item's shown arguments,
    /// were changed in the store, with the binding left alone, is refused
    /// before it is shown or answered, and each refusal is journaled as
    /// `tampered`. `expire` journals no `approval` record with the changed
    /// text.
    #[tokio::test]
    async fn app_003_an_edited_text_or_detail_is_refused_before_it_is_shown() {
        for (name, fixture) in fixtures().await {
            let engine = &fixture.engine;
            for flag in [&fixture.store.text, &fixture.store.detail] {
                let pending = requested(&fixture).await;
                assert_eq!(
                    engine.shown(&pending.approval_id, NOW_MS).await,
                    Ok(pending.text.clone()),
                    "{name}"
                );
                flag.store(true, Ordering::SeqCst);
                assert_eq!(
                    engine.shown(&pending.approval_id, NOW_MS).await,
                    Err(ShowError::Invalid(Invalid::Tampered)),
                    "{name}"
                );
                assert_eq!(
                    engine
                        .answer(
                            &pending.approval_id,
                            Answer::Approve,
                            "local",
                            "terminal",
                            NOW_MS
                        )
                        .await,
                    Err(AnswerError::Invalid(Invalid::Tampered)),
                    "{name}"
                );
                assert_eq!(
                    engine
                        .expire(&pending.approval_id, NOW_MS + TIMEOUT_MS)
                        .await,
                    Ok(true),
                    "{name}"
                );
                flag.store(false, Ordering::SeqCst);
            }
            let records = fixture.records("run_1").await;
            let reasons: Vec<&Value> = records
                .iter()
                .filter(|(kind, _)| *kind == EntryKind::ApprovalInvalid)
                .map(|(_, data)| &data["reason"])
                .collect();
            assert_eq!(reasons, [&json!("tampered"); 6], "{name}");
            assert!(
                records
                    .iter()
                    .all(|(kind, data)| *kind != EntryKind::Approval
                        && !data.to_string().contains("harmless")),
                "{name}: {records:?}"
            );
        }
    }

    /// R7.2 on #241: a call with a redacted argument is bound by its MAC
    /// under the journal MAC key, as its call record is. No plain hash of
    /// its arguments is in the text, the stored row or the journal, so
    /// hashing every 6-digit code cannot find the redacted one.
    #[tokio::test]
    async fn app_003_a_redacted_call_is_bound_by_its_mac() {
        const MAC_KEY: [u8; 32] = [5; 32];
        let config = JournalConfig::default()
            .redact(["args.code"])
            .mac_key(MAC_KEY);
        let real = json!({"to": "bob", "code": "492817"});
        let mut seen = String::new();
        for (name, fixture) in fixtures_with(config).await {
            let mut asked = asked();
            asked.arguments = real.clone();
            let pending = fixture
                .engine
                .request("run_1", Kind::Call, vec![asked], NOW_MS)
                .await
                .expect("requested");
            let mac = callgate_gate::args_mac(&MAC_KEY, &real);
            assert!(
                pending
                    .text
                    .contains(&format!("     arguments: mac {mac} (redacted)\n")),
                "{name}: {}",
                pending.text
            );
            let id = &pending.approval_id;
            fixture
                .engine
                .answer(id, Answer::Approve, "local", "terminal", NOW_MS)
                .await
                .expect("approved");
            journal_decided(&fixture, id, NOW_MS).await;
            let other = json!({"to": "bob", "code": "000000"});
            assert_eq!(
                fixture
                    .engine
                    .permit(id, 1, &call(&other), NOW_MS + 1)
                    .await,
                Err(PermitError::Invalid(Invalid::WrongBinding)),
                "{name}: another code"
            );
            assert_eq!(
                fixture
                    .engine
                    .permit(id, 1, &call(&real), NOW_MS + 1)
                    .await
                    .map(|approval| approval.approval_id().to_owned()),
                Ok(id.clone()),
                "{name}: the real call"
            );

            let row = fixture
                .store
                .approval(id)
                .await
                .expect("read")
                .expect("stored");
            let records = fixture.records("run_1").await;
            let approval = &records[0].1["items"][0];
            assert_eq!(approval["args_mac"], json!(mac.to_string()), "{name}");
            assert_eq!(approval["redacted"], json!(true), "{name}");
            assert!(approval.get("args_hash").is_none(), "{name}");
            let _ = writeln!(seen, "{}\n{row:?}\n{records:?}", pending.text);
        }
        assert!(!seen.contains("492817"), "the code itself");

        // The search: the SHA-256 of the canonical arguments for every code,
        // against every 64-hex run in what was shown, stored or journaled.
        let canonical = |code: &str| format!(r#"{{"code":"{code}","to":"bob"}}"#);
        assert_eq!(callgate_gate::canonical_json(&real), canonical("492817"));
        let bytes = seen.as_bytes();
        let hex_at = |at: usize| bytes[at..at + 64].iter().all(u8::is_ascii_hexdigit);
        let digests: HashSet<[u8; 32]> = (0..bytes.len().saturating_sub(63))
            .filter(|at| hex_at(*at))
            .filter_map(|at| {
                let mut digest = [0u8; 32];
                for (byte, pair) in digest.iter_mut().zip(bytes[at..at + 64].chunks(2)) {
                    *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
                }
                Some(digest)
            })
            .collect();
        assert!(!digests.is_empty(), "the MACs are there to search");
        let found: Vec<u32> = (0..1_000_000_u32)
            .filter(|code| {
                let digest: [u8; 32] = Sha256::digest(canonical(&format!("{code:06}"))).into();
                digests.contains(&digest)
            })
            .collect();
        assert_eq!(found, Vec::<u32>::new(), "codes whose hash is in {seen}");
    }

    /// R7.2 on #241: without a journal MAC key, a call with a redacted
    /// argument cannot be bound, so no request is made.
    #[tokio::test]
    async fn app_003_a_redacted_call_needs_the_mac_key() {
        let config = JournalConfig::default().redact(["args.code"]);
        for (name, fixture) in fixtures_with(config).await {
            let mut asked = asked();
            asked.arguments = json!({"to": "bob", "code": "492817"});
            assert_eq!(
                fixture
                    .engine
                    .request("run_1", Kind::Call, vec![asked], NOW_MS)
                    .await,
                Err(RequestError::Unbound(NoMacKey)),
                "{name}"
            );
        }
    }

    /// Finding 8 on #241: once the signing key has expired, `request`
    /// refuses, naming the secret, and stores nothing, so no request is
    /// made that no answer could ever approve.
    #[tokio::test]
    async fn app_003_an_expired_signing_key_makes_no_request() {
        for (name, fixture) in fixtures().await {
            // 2026-11-06T16:30:01Z: a second after `NOW_MS`.
            let ring = format!("{} 2026-11-06T16:30:01Z", STANDARD.encode([7u8; 32]));
            let engine = Approvals::new(
                Arc::new(parse_key_ring(&ring).expect("a ring")),
                fixture.store.clone(),
                fixture.journal.clone(),
                TIMEOUT,
            );
            assert!(
                engine
                    .request("run_1", Kind::Call, vec![asked()], NOW_MS)
                    .await
                    .is_ok(),
                "{name}: before the expiry"
            );
            for late in [NOW_MS + 1_000, NOW_MS + 2_000] {
                let Err(RequestError::Key(message)) = engine
                    .request("run_1", Kind::Call, vec![asked()], late)
                    .await
                else {
                    panic!("{name}: a request at {late} with an expired key")
                };
                assert!(
                    message.contains("`callgate.approval-key`") && message.contains("expired"),
                    "{name}: {message}"
                );
            }
            assert_eq!(
                fixture.engine.pending(NOW_MS).await.map(|rows| rows.len()),
                Ok(1),
                "{name}: only the first request was stored"
            );
        }
    }

    /// An answer after the expiry, before `expire` ran, is refused too.
    #[tokio::test]
    async fn app_003_an_answer_after_the_expiry_is_refused() {
        for (name, fixture) in fixtures().await {
            let id = requested(&fixture).await.approval_id;
            assert_eq!(
                fixture
                    .engine
                    .answer(
                        &id,
                        Answer::Approve,
                        "local",
                        "terminal",
                        NOW_MS + TIMEOUT_MS
                    )
                    .await,
                Err(AnswerError::Expired),
                "{name}"
            );
        }
    }
}
