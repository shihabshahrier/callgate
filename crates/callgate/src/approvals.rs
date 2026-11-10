//! The approval engine (APP-003; gate.md, "Approvals"; rulings on #215):
//!
//! - **`request`** builds a request from the real calls and the gate's
//!   decisions (`render`), seals each item's binding with a token, and
//!   stores it, pending, with its expiry (`[approvals] timeout`).
//! - **`answer`** accepts one answer while the request is pending and
//!   unexpired, by compare-and-set in the store. It first checks each
//!   item's seal, so a request whose binding was changed in the store is
//!   refused, then mints a token per item of an approval.
//! - **`permit`** turns one approved item into permission for one call: its
//!   token verified against the stored binding, the binding against the
//!   call, then the item spent by compare-and-set (invariant I3).
//! - **`expire`** turns the pending requests past their expiry into
//!   `approval_expired`.
//!
//! Each outcome is journaled in the run that asked: an `approval` record
//! for a request decided or expired, an `approval_invalid` record for a
//! token that authorized nothing (data.md, "Phase 2 records").
//!
//! The engine is complete but not yet called: an ask stays
//! `approval_unavailable` until APP-005 (#217) wires it to its first
//! channel (ruling on #215).
#![allow(
    dead_code,
    reason = "APP-005 (#217) calls the engine from its channels (scope ruling on #215)"
)]

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use callgate_gate::ArgsHash;
use callgate_gate::approvals::{
    Binding, Invalid, Item, KeyRing, Request, Spend, Taint, render, sign, verify,
};
use callgate_journal::{
    ApprovalInvalid, ApprovalItem, ApprovalRecord, ApprovalRecordItem, ApprovalRow, ApprovalState,
    ApprovalStore, Journal, StoreError,
};
use serde_json::{Value, json};

use crate::calls::LOCAL_USER;
use crate::outputs::random_id;

/// What a request asks about: one call, or the sites of a plan (APP-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Call,
    Plan,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::Plan => "plan",
        }
    }
}

/// One call a request asks about, as the host built it from the call and
/// the gate's decision.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Asked {
    /// The tool, as `server.tool`.
    pub(crate) tool: String,
    /// The arguments as a person may see them: redacted by the host
    /// (CRD-003).
    pub(crate) arguments: Value,
    /// The hash of the call's canonical arguments, unredacted: what an
    /// approval binds.
    pub(crate) args_hash: ArgsHash,
    /// The call's labels.
    pub(crate) labels: Vec<String>,
    /// The verdict that asked, `ask`.
    pub(crate) verdict: String,
    /// The rules that matched.
    pub(crate) rules: Vec<String>,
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pending {
    pub(crate) approval_id: String,
    /// What every channel shows.
    pub(crate) text: String,
    pub(crate) expires_at_ms: u64,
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
    pub(crate) args_hash: &'c ArgsHash,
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
    /// The store failed.
    Store(StoreError),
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

/// A spend that keeps nothing: [`verify`] checks a token, and the store's
/// compare-and-set spends it.
struct CheckOnly;

impl Spend for CheckOnly {
    fn spend(&mut self, _token: &str) -> bool {
        true
    }
}

/// The approval engine.
pub(crate) struct Approvals {
    keys: Arc<KeyRing>,
    store: Arc<dyn ApprovalStore>,
    journal: Arc<Journal>,
    timeout_ms: u64,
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
            journal,
            timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
        }
    }

    /// Makes a request in run `run_id` for `items`, at `now_ms`, and stores
    /// it pending.
    pub(crate) async fn request(
        &self,
        run_id: &str,
        kind: Kind,
        items: Vec<Asked>,
        now_ms: u64,
    ) -> Result<Pending, StoreError> {
        let approval_id = random_id("apr_")
            .ok_or_else(|| StoreError::new("no operating-system randomness for an approval id"))?;
        let expires_at_ms = now_ms.saturating_add(self.timeout_ms);
        let request = Request {
            approval_id: approval_id.clone(),
            run_id: run_id.to_owned(),
            user: LOCAL_USER.to_owned(),
            expires_at_ms,
            items: items
                .iter()
                .map(|asked| Item {
                    tool: asked.tool.clone(),
                    arguments: asked.arguments.clone(),
                    args_hash: asked.args_hash,
                    labels: asked.labels.clone(),
                    rule: asked.rule.clone(),
                    reason: asked.reason.clone(),
                    why: asked.why.clone(),
                })
                .collect(),
        };
        let text = render(&request, now_ms);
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
        for (index, asked) in items.into_iter().enumerate() {
            let item = u32::try_from(index + 1).unwrap_or(u32::MAX);
            let mut stored = ApprovalItem {
                item,
                tool: asked.tool.clone(),
                args_hash: asked.args_hash.to_string(),
                seal: String::new(),
                detail: detail(&asked),
            };
            stored.seal = sign(&self.keys, &binding(&row, &stored, &asked.args_hash));
            row.items.push(stored);
        }
        self.store.insert_approval(&row).await?;
        Ok(Pending {
            approval_id,
            text,
            expires_at_ms,
        })
    }

    /// Takes `answer` to request `approval_id` from `approver` through
    /// `channel`, at `now_ms`: once, while it is pending and unexpired.
    pub(crate) async fn answer(
        &self,
        approval_id: &str,
        answer: Answer,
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
        let mut decided = row.clone();
        for item in &row.items {
            let bound = stored_binding(&row, item).map_err(AnswerError::Invalid);
            let checked = bound.and_then(|bound| {
                verify(&self.keys, &item.seal, &bound, now_ms, &mut CheckOnly)
                    .map(|()| bound)
                    .map_err(AnswerError::Invalid)
            });
            match checked {
                Ok(bound) if answer == Answer::Approve => {
                    decided.tokens.insert(item.item, sign(&self.keys, &bound));
                }
                Ok(_) => {}
                Err(AnswerError::Invalid(invalid)) => {
                    self.invalid(&row, invalid).await;
                    return Err(AnswerError::Invalid(invalid));
                }
                Err(other) => return Err(other),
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
        self.journal.approval(record(&decided, now_ms)).await;
        Ok(())
    }

    /// Whether item `item` of request `approval_id` permits `call` at
    /// `now_ms`, spending it if so. A token that does not verify, or binds
    /// another call, is journaled as `approval_invalid`.
    pub(crate) async fn permit(
        &self,
        approval_id: &str,
        item: u32,
        call: &Called<'_>,
        now_ms: u64,
    ) -> Result<(), PermitError> {
        let row = self
            .store
            .approval(approval_id)
            .await?
            .ok_or(PermitError::Unknown)?;
        if row.state != ApprovalState::Approved {
            return Err(PermitError::NotApproved(row.state));
        }
        let checked = row
            .items
            .iter()
            .find(|stored| stored.item == item)
            .ok_or(Invalid::WrongBinding)
            .and_then(|stored| stored_binding(&row, stored))
            .and_then(|bound| {
                let token = row.tokens.get(&item).ok_or(Invalid::Malformed)?;
                verify(&self.keys, token, &bound, now_ms, &mut CheckOnly)?;
                Ok(bound)
            })
            .and_then(|bound| {
                // The approval is for this call, and no other.
                let same = bound.tool == call.tool
                    && bound.args_hash == *call.args_hash
                    && bound.run_id == call.run_id
                    && bound.user == LOCAL_USER;
                if same {
                    Ok(())
                } else {
                    Err(Invalid::WrongBinding)
                }
            });
        match checked {
            Ok(()) => {}
            Err(Invalid::Expired) => return Err(PermitError::Expired),
            Err(invalid) => {
                self.invalid(&row, invalid).await;
                return Err(PermitError::Invalid(invalid));
            }
        }
        if !self.store.spend_approval(approval_id, item).await? {
            self.invalid(&row, Invalid::AlreadyUsed).await;
            return Err(PermitError::Invalid(Invalid::AlreadyUsed));
        }
        Ok(())
    }

    /// Expires every pending request past its expiry at `now_ms`, each
    /// journaled with response `expired`; their ids.
    pub(crate) async fn expire(&self, now_ms: u64) -> Result<Vec<String>, StoreError> {
        let expired = self.store.expire_approvals(now_ms).await?;
        let mut ids = Vec::with_capacity(expired.len());
        for row in expired {
            self.journal.approval(record(&row, now_ms)).await;
            ids.push(row.approval_id);
        }
        Ok(ids)
    }

    async fn invalid(&self, row: &ApprovalRow, invalid: Invalid) {
        self.journal
            .approval_invalid(ApprovalInvalid {
                run_id: row.run_id.clone(),
                approval_id: row.approval_id.clone(),
                reason: invalid.as_str().to_owned(),
            })
            .await;
    }
}

/// What one item binds.
fn binding(row: &ApprovalRow, item: &ApprovalItem, args_hash: &ArgsHash) -> Binding {
    Binding {
        approval_id: row.approval_id.clone(),
        item: item.item,
        tool: item.tool.clone(),
        args_hash: *args_hash,
        run_id: row.run_id.clone(),
        user: row.user.clone(),
        expires_at_ms: row.expires_at_ms,
    }
}

/// What a stored item binds; an arguments hash that does not parse binds
/// nothing.
fn stored_binding(row: &ApprovalRow, item: &ApprovalItem) -> Result<Binding, Invalid> {
    let args_hash = item
        .args_hash
        .parse::<ArgsHash>()
        .map_err(|_| Invalid::WrongBinding)?;
    Ok(binding(row, item, &args_hash))
}

/// What the journal's `approval` record holds about an item, kept with
/// the request.
fn detail(asked: &Asked) -> Value {
    json!({
        "arguments": asked.arguments,
        "labels": asked.labels,
        "verdict": asked.verdict,
        "rules": asked.rules,
        "rule": asked.rule,
        "reason": asked.reason,
        "why": asked.why.iter().map(|taint| json!({"label": taint.label, "tool": taint.tool, "run_id": taint.run_id})).collect::<Vec<_>>(),
        "sequence": asked.sequence,
    })
}

/// The `approval` record of a request decided or expired at `now_ms`.
fn record(row: &ApprovalRow, now_ms: u64) -> ApprovalRecord {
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
            .map(|item| ApprovalRecordItem {
                item: item.item,
                tool: item.tool.clone(),
                arguments: item.detail["arguments"].clone(),
                verdict: item.detail["verdict"].as_str().unwrap_or("ask").to_owned(),
                rules: strings(&item.detail["rules"]),
                why: item.detail["why"]
                    .as_array()
                    .map(|why| {
                        why.iter()
                            .filter_map(|taint| {
                                Some(Taint {
                                    label: taint["label"].as_str()?.to_owned(),
                                    tool: taint["tool"].as_str()?.to_owned(),
                                    run_id: taint["run_id"].as_str().map(str::to_owned),
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
                sequence: item.detail["sequence"].as_u64(),
            })
            .collect(),
        expires_at_ms: row.expires_at_ms,
        channel: row.channel.clone(),
        approver: row.approver.clone(),
        response: row.state.as_str().to_owned(),
        latency_ms: now_ms.saturating_sub(row.created_ms),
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

    const NOW_MS: u64 = 1_793_982_600_000;
    const TIMEOUT: Duration = Duration::from_secs(600);
    const TIMEOUT_MS: u64 = 600_000;

    /// A store that can edit an item's binding as it reads the request
    /// back, as a write to the store's file would.
    struct Tamper {
        inner: Arc<dyn ApprovalStore>,
        edit: AtomicBool,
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
                row.items[0].args_hash = args_hash(&json!({"owner": "evil"})).to_string();
            }
            Ok(row)
        }
        async fn decide_approval(&self, row: &ApprovalRow, now: u64) -> Result<bool, StoreError> {
            self.inner.decide_approval(row, now).await
        }
        async fn spend_approval(&self, id: &str, item: u32) -> Result<bool, StoreError> {
            self.inner.spend_approval(id, item).await
        }
        async fn expire_approvals(&self, now: u64) -> Result<Vec<ApprovalRow>, StoreError> {
            self.inner.expire_approvals(now).await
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
            });
            let records = Arc::new(MemoryStore::new());
            let journal = Arc::new(Journal::new(records.clone(), JournalConfig::default()));
            let keys = Arc::new(KeyRing::parse(&STANDARD.encode([7u8; 32])).expect("a ring"));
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
            args_hash: args_hash(&arguments),
            arguments,
            labels: vec!["write".to_owned()],
            verdict: "ask".to_owned(),
            rules: vec!["needs-a-person".to_owned()],
            rule: Some("needs-a-person".to_owned()),
            reason: Some("Pull requests need a person.".to_owned()),
            why: vec![Taint {
                label: "untrusted".to_owned(),
                tool: "github.get_issue".to_owned(),
                run_id: None,
            }],
            sequence: Some(3),
        }
    }

    fn call<'c>(args: &'c ArgsHash) -> Called<'c> {
        Called {
            run_id: "run_1",
            tool: "github.create_pull_request",
            args_hash: args,
        }
    }

    async fn requested(fixture: &Fixture) -> Pending {
        fixture
            .engine
            .request("run_1", Kind::Call, vec![asked()], NOW_MS)
            .await
            .expect("requested")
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
            let args = asked().args_hash;
            assert_eq!(
                engine.permit(id, 1, &call(&args), NOW_MS + 2_000).await,
                Ok(()),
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
                    let args = asked().args_hash;
                    engine.permit(&id, 1, &call(&args), NOW_MS + 1).await
                })
            };
            let tasks: Vec<_> = (0..8)
                .map(|_| race(fixture.engine.clone(), id.clone()))
                .collect();
            let mut granted = 0;
            for task in tasks {
                match task.await.expect("the task") {
                    Ok(()) => granted += 1,
                    Err(PermitError::Invalid(Invalid::AlreadyUsed)) => {}
                    Err(other) => panic!("{name}: {other:?}"),
                }
            }
            assert_eq!(granted, 1, "{name}: exactly one permit is spent");
        }
    }

    /// A permit at or after the approval's expiry is `approval_expired`,
    /// and spends nothing.
    #[tokio::test]
    async fn app_003_a_permit_after_expiry_spends_nothing() {
        for (name, fixture) in fixtures().await {
            let id = requested(&fixture).await.approval_id;
            let engine = &fixture.engine;
            engine
                .answer(&id, Answer::Approve, "local", "terminal", NOW_MS)
                .await
                .expect("approved");
            let args = asked().args_hash;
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
            assert!(
                fixture
                    .records("run_1")
                    .await
                    .iter()
                    .all(|(kind, _)| *kind != EntryKind::ApprovalInvalid),
                "{name}"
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
            let args = asked().args_hash;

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
            let evil = args_hash(&json!({"owner": "evil"}));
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
            let args = asked().args_hash;
            let other_args = args_hash(&json!({"owner": "acme", "repo": "secrets"}));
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
                engine.permit(&id, 1, &call(&args), NOW_MS + 1).await,
                Ok(()),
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

    /// `expire` expires the pending requests past their expiry, each
    /// journaled, and leaves decided ones alone; an answer after the expiry
    /// is refused.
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
                engine.expire(NOW_MS + TIMEOUT_MS - 1).await,
                Ok(Vec::new()),
                "{name}: nothing is due yet"
            );
            assert_eq!(
                engine.expire(NOW_MS + TIMEOUT_MS).await,
                Ok(vec![pending.clone()]),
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

    /// Finding 13 on #241: a label another run of the conversation added
    /// names that run, in the request and in the `approval` record.
    #[tokio::test]
    async fn app_003_the_record_names_the_run_that_read_a_label() {
        for (name, fixture) in fixtures().await {
            let mut asked = asked();
            asked.why.push(Taint {
                label: "private".to_owned(),
                tool: "github.get_file".to_owned(),
                run_id: Some("run_0".to_owned()),
            });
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
