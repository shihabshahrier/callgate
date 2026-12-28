//! Pending approvals (APP-003; gate.md, "Approvals"; data.md, "Phase 2
//! records"): rows beside the journal, in the same store. A row is decided
//! once, while it is pending and before its expiry, and each approved item
//! is spent once. Both are compare-and-set in the store, so two tasks or
//! two replicas can never both use one approval (invariant I3).
//!
//! The store keeps what the engine (`callgate`'s approvals) tells it and
//! checks nothing about tokens: binding and verifying are the engine's.

use std::collections::{BTreeMap, HashMap, HashSet};

use async_trait::async_trait;
use serde_json::{Map, Value, json};
use sqlx::sqlite::SqliteRow;
use sqlx::{Decode, Row, Sqlite, TypeInfo, ValueRef};

use crate::store::{MemoryStore, SqliteStore, StoreError, sql};

/// Why a stored request's row cannot be read (#588), in the one word every
/// lister prints and the request's `approval_invalid` record gives as its
/// `reason`. The gate's own reasons (`callgate_gate::approvals::Invalid`)
/// are about a row that reads, and none of them is either word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreadable {
    /// Its text is no JSON, nests deeper than JSON is read, or lacks a field
    /// or holds a wrong one.
    Undecodable,
    /// A column holds a value of another type than callgate writes there.
    WrongType,
}

impl Unreadable {
    /// Every reason.
    pub const ALL: [Self; 2] = [Self::Undecodable, Self::WrongType];

    /// `undecodable` or `wrong_type`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Undecodable => "undecodable",
            Self::WrongType => "wrong_type",
        }
    }

    /// The reason `word` names.
    pub fn parse(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|why| why.as_str() == word)
    }
}

/// A stored request whose row cannot be read (#588): what its columns say,
/// and nothing of its text. It has no field of a request a person could be
/// shown, so nobody can take one from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnreadableRequest {
    /// Its id, only when it has an approval id's shape: whoever changed the
    /// row may have changed the id too.
    pub approval_id: Option<String>,
    /// The row's number in the table, which names it whatever its id is.
    pub rowid: i64,
    /// Why it cannot be read.
    pub why: Unreadable,
    /// Its state, from its column. A column that names no state is
    /// [`Pending`](ApprovalState::Pending): no answer is taken for it, and
    /// it expires.
    pub state: ApprovalState,
    /// Its expiry, from its column; 0, long past, when that is no time.
    pub expires_at_ms: u64,
}

/// Whether `id` has the shape of an approval id: `apr_`, then ASCII
/// letters, digits and `_`, at most 64 characters in all.
fn is_approval_id(id: &str) -> bool {
    id.len() <= 64
        && id
            .strip_prefix("apr_")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(is_id_byte))
}

fn is_id_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Where an approval request stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalState {
    /// Waiting for an answer.
    Pending,
    /// Approved: each item's token may be spent once.
    Approved,
    /// Denied.
    Denied,
    /// Expired unanswered.
    Expired,
    /// Closed by [`ApprovalStore::close_approval`], still pending, for a run
    /// that ended with no decision on it (item 1 of the architect's delta
    /// read of #466 at `b757a8dd`; B of its read at `30ecad76`): nobody
    /// decided it and it did not expire. No path journals an `approval`
    /// record for it or counts it as a denial, and whoever finds its own
    /// request closed reads its run as ended elsewhere. Stored as
    /// `closed`; no store from before has one.
    Closed,
}

impl ApprovalState {
    /// `pending`, `approved`, `denied`, `expired` or `closed`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Closed => "closed",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        [
            Self::Pending,
            Self::Approved,
            Self::Denied,
            Self::Expired,
            Self::Closed,
        ]
        .into_iter()
        .find(|state| state.as_str() == text)
    }
}

/// One item of an approval request: what it binds, its seal, and the
/// details the journal records about it.
#[derive(Debug, Clone, PartialEq)]
pub struct ApprovalItem {
    /// From 1, in the request's order.
    pub item: u32,
    /// The tool, as `server.tool`.
    pub tool: String,
    /// What the item binds the call's arguments by, as
    /// `callgate_gate::approvals::BoundArgs` writes it: `sha256 <hex>`, or
    /// `mac <hex>` when anything in them is redacted (R7.2 on #241).
    pub args: String,
    /// The binding token minted when the request was made, so an item
    /// whose binding is changed in the store is refused when answered.
    pub seal: String,
    /// What the journal's `approval` record holds about the item: its
    /// arguments (redacted), labels, verdict, rules and why. Opaque here.
    pub detail: Value,
    /// The expiry of the grant made from this item, sealed when the grant
    /// was first made (APP-004, the ruling on #449): `None` until then, and
    /// for an item that grants nothing. Outside `detail` and its seal,
    /// with a MAC of its own.
    pub grant_expiry: Option<GrantExpiry>,
}

/// A grant's expiry as its request's item keeps it (APP-004, the ruling on
/// #449): written once, when the grant is first made, and every later make
/// of that grant takes it, whatever the configuration says then. Its MAC is
/// the engine's (`callgate`'s approvals, purpose `grant_expiry`): the store
/// keeps it and checks nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantExpiry {
    /// When the grant expires, in milliseconds since 1970.
    pub expires_at_ms: u64,
    /// Its MAC, in a token's form. A field in the store that does not
    /// parse is read with an empty one, which never verifies: it makes
    /// nothing, and is refused as `approval_invalid` like an edited one.
    pub mac: String,
}

impl GrantExpiry {
    fn to_json(&self) -> Value {
        json!({"expires_at_ms": self.expires_at_ms, "mac": self.mac})
    }

    /// The field `sealed` as the store holds it: `None` when it is not
    /// there.
    fn from_json(sealed: &Value) -> Option<Self> {
        if sealed.is_null() {
            return None;
        }
        Some(
            match (sealed["expires_at_ms"].as_u64(), sealed["mac"].as_str()) {
                (Some(expires_at_ms), Some(mac)) => Self {
                    expires_at_ms,
                    mac: mac.to_owned(),
                },
                _ => Self {
                    expires_at_ms: 0,
                    mac: String::new(),
                },
            },
        )
    }
}

/// An approval request as the store keeps it.
#[derive(Debug, Clone, PartialEq)]
pub struct ApprovalRow {
    /// The request's id.
    pub approval_id: String,
    /// The run asking.
    pub run_id: String,
    /// The user the run acts for.
    pub user: String,
    /// `plan` or `call`.
    pub kind: String,
    /// The request as a person sees it.
    pub text: String,
    /// When it was made, in milliseconds since 1970.
    pub created_ms: u64,
    /// When it expires, in milliseconds since 1970.
    pub expires_at_ms: u64,
    /// The items, from 1.
    pub items: Vec<ApprovalItem>,
    /// Where it stands.
    pub state: ApprovalState,
    /// For an approved request, each item's token.
    pub tokens: BTreeMap<u32, String>,
    /// Who answered.
    pub approver: Option<String>,
    /// The channel the answer came through.
    pub channel: Option<String>,
    /// When it was decided, or expired.
    pub decided_ms: Option<u64>,
}

impl ApprovalRow {
    fn to_json(&self) -> String {
        let items: Vec<Value> = self
            .items
            .iter()
            .map(|item| {
                let mut stored = json!({
                    "item": item.item,
                    "tool": item.tool,
                    "args": item.args,
                    "seal": item.seal,
                    "detail": item.detail,
                });
                // Only once sealed: a row written before #449 reads the same.
                if let Some(sealed) = &item.grant_expiry {
                    stored["grant_expiry"] = sealed.to_json();
                }
                stored
            })
            .collect();
        let tokens: Map<String, Value> = self
            .tokens
            .iter()
            .map(|(item, token)| (item.to_string(), json!(token)))
            .collect();
        json!({
            "approval_id": self.approval_id,
            "run_id": self.run_id,
            "user": self.user,
            "kind": self.kind,
            "text": self.text,
            "created_ms": self.created_ms,
            "expires_at_ms": self.expires_at_ms,
            "items": items,
            "state": self.state.as_str(),
            "tokens": tokens,
            "approver": self.approver,
            "channel": self.channel,
            "decided_ms": self.decided_ms,
        })
        .to_string()
    }

    /// The request `text` holds, when all of its fields are there and right.
    /// The columns beside it say its state and expiry ([`stored_request`]),
    /// so this is for that function and [`stored_text`] only.
    fn from_json(text: &str) -> Result<Self, Unreadable> {
        Self::fields(text).ok_or(Unreadable::Undecodable)
    }

    fn fields(text: &str) -> Option<Self> {
        let value: Value = serde_json::from_str(text).ok()?;
        let text_of = |key: &str| value[key].as_str().map(str::to_owned);
        let optional = |key: &str| value[key].as_str().map(str::to_owned);
        let items = value["items"]
            .as_array()?
            .iter()
            .map(|item| {
                Some(ApprovalItem {
                    item: item["item"].as_u64().and_then(|n| u32::try_from(n).ok())?,
                    tool: item["tool"].as_str()?.to_owned(),
                    args: item["args"].as_str()?.to_owned(),
                    seal: item["seal"].as_str()?.to_owned(),
                    detail: item["detail"].clone(),
                    grant_expiry: GrantExpiry::from_json(&item["grant_expiry"]),
                })
            })
            .collect::<Option<Vec<_>>>()?;
        let tokens = value["tokens"]
            .as_object()?
            .iter()
            .map(|(item, token)| Some((item.parse().ok()?, token.as_str()?.to_owned())))
            .collect::<Option<BTreeMap<u32, String>>>()?;
        Some(ApprovalRow {
            approval_id: text_of("approval_id")?,
            run_id: text_of("run_id")?,
            user: text_of("user")?,
            kind: text_of("kind")?,
            text: text_of("text")?,
            created_ms: value["created_ms"].as_u64()?,
            expires_at_ms: value["expires_at_ms"].as_u64()?,
            items,
            state: value["state"].as_str().and_then(ApprovalState::parse)?,
            tokens,
            approver: optional("approver"),
            channel: optional("channel"),
            decided_ms: value["decided_ms"].as_u64(),
        })
    }
}

/// The text both stores write for `row`, at the insert and at every later
/// write of it, checked first (#588): read back, it is the same request. One
/// that would not be is [`StoreError::unstorable`], and the caller writes
/// nothing: neither serde_json's own key for numbers nor a value nested past
/// what it reads gets into a row no read takes back.
fn stored_text(row: &ApprovalRow) -> Result<String, StoreError> {
    let text = row.to_json();
    if ApprovalRow::from_json(&text).as_ref() == Ok(row) {
        Ok(text)
    } else {
        Err(StoreError::unstorable())
    }
}

impl ApprovalRow {
    /// Whether the stores would take this row: what [`stored_text`] checks
    /// at each write, for a request to be refused before anybody is asked.
    pub fn storable(&self) -> bool {
        stored_text(self).is_ok()
    }
}

/// The columns [`stored_request`] reads.
macro_rules! request_columns {
    () => {
        "rowid AS row_number, approval_id, state, expires_at_ms, data"
    };
}

/// No answer and no end is stored for the row: its state is `pending`, or
/// no state at all, which only an edit of the store writes.
macro_rules! undecided {
    () => {
        "state NOT IN ('approved', 'denied', 'expired', 'closed')"
    };
}

/// The row's expiry is at the time `$now` or before. A column that holds no
/// integer is no time ahead, so the row is due.
macro_rules! due {
    ($now:literal) => {
        concat!(
            "(typeof(expires_at_ms) != 'integer' OR expires_at_ms <= ",
            $now,
            ")"
        )
    };
}

/// Column `name` of `row` as text, whatever it holds: never a panic on its
/// type.
fn text_column(row: &SqliteRow, name: &str) -> Result<String, Unreadable> {
    let value = row.try_get_raw(name).map_err(|_| Unreadable::WrongType)?;
    if value.is_null() || value.type_info().name() != "TEXT" {
        return Err(Unreadable::WrongType);
    }
    <String as Decode<Sqlite>>::decode(value).map_err(|_| Unreadable::Undecodable)
}

/// Column `expires_at_ms` of `row`: 0 when it holds no time.
fn expiry_column(row: &SqliteRow) -> u64 {
    let Ok(value) = row.try_get_raw("expires_at_ms") else {
        return 0;
    };
    if value.is_null() || value.type_info().name() != "INTEGER" {
        return 0;
    }
    <i64 as Decode<Sqlite>>::decode(value)
        .ok()
        .and_then(|ms| u64::try_from(ms).ok())
        .unwrap_or(0)
}

/// The request in `row` ([`request_columns!`]), the one way a row of the
/// table is read. Its state and its expiry are its columns', never its
/// text's: the compare-and-set of an answer, an expiry and a close go by the
/// columns, so a text that says otherwise would have a waiter go round on a
/// row nobody can change.
fn stored_request(row: &SqliteRow) -> Result<ApprovalRow, UnreadableRequest> {
    let id = text_column(row, "approval_id");
    let state = text_column(row, "state")
        .and_then(|word| ApprovalState::parse(&word).ok_or(Unreadable::Undecodable));
    let expires_at_ms = expiry_column(row);
    let read = || {
        let (id, state) = (id.as_ref().map_err(|why| *why)?, state?);
        let text = text_column(row, "data")?;
        let mut request = ApprovalRow::from_json(&text)?;
        if request.approval_id != *id {
            return Err(Unreadable::Undecodable);
        }
        request.state = state;
        request.expires_at_ms = expires_at_ms;
        // A text that reads, but not once it is written again (an edit of
        // the store can make one): no end of the request could be written
        // with it, so it is unreadable from its first read.
        if !request.storable() {
            return Err(Unreadable::Undecodable);
        }
        Ok(request)
    };
    read().map_err(|why| UnreadableRequest {
        approval_id: id.ok().filter(|id| is_approval_id(id)),
        rowid: row.try_get("row_number").unwrap_or_default(),
        why,
        state: state.unwrap_or(ApprovalState::Pending),
        expires_at_ms,
    })
}

/// Where approval requests are kept.
#[async_trait]
pub trait ApprovalStore: Send + Sync {
    /// Stores a new request. An id already stored is an error, and so is a
    /// row that would not read back ([`StoreError::is_unstorable`], #588):
    /// every write of a row checks that first, and one refused changes
    /// nothing.
    async fn insert_approval(&self, row: &ApprovalRow) -> Result<(), StoreError>;

    /// The request `approval_id`, if stored, its state and expiry as its
    /// columns say. A row that cannot be read is the error whose
    /// [`unreadable`](StoreError::unreadable) says so, from its columns
    /// alone (#588).
    async fn approval(&self, approval_id: &str) -> Result<Option<ApprovalRow>, StoreError>;

    /// Stores `decided` (the request with its new state and answer) in
    /// place of the stored request, only if that is still pending and
    /// unexpired at `now_ms`: `true` when it did.
    async fn decide_approval(&self, decided: &ApprovalRow, now_ms: u64)
    -> Result<bool, StoreError>;

    /// Marks item `item` of the approved request `approval_id` used, by
    /// the decision `spender` names when it is given: `true` the first
    /// time, `false` when it was used already or the request is not
    /// approved. The spender is kept with the spend, so only it can give
    /// the spend back ([`unspend_approval`](Self::unspend_approval)).
    async fn spend_approval(
        &self,
        approval_id: &str,
        item: u32,
        spender: Option<&str>,
    ) -> Result<bool, StoreError>;

    /// Gives back the spend of item `item` of request `approval_id` that
    /// decision `spender` made, by compare-and-set: `true` when this gave
    /// it back, so the item is unused again. Refused, and nothing changed:
    /// an item spent by another decision or with no spender kept, an
    /// unspent item, and a spend given back already. Only the decision
    /// that spent it gives it back, and only when its own send was refused
    /// with cause `stopping` before any byte was written (the architect's
    /// answer (i) on item 2 of #396); never from a reading of the journal.
    async fn unspend_approval(
        &self,
        approval_id: &str,
        item: u32,
        spender: &str,
    ) -> Result<bool, StoreError>;

    /// Whether item `item` of request `approval_id` was used already
    /// ([`spend_approval`](Self::spend_approval)). Read only: an approved
    /// plan's site that a rule keeps from answering a call is not spent by
    /// it, but the call's decision says whether it was (APP-001).
    async fn approval_spent(&self, approval_id: &str, item: u32) -> Result<bool, StoreError>;

    /// Claims decided request `approval_id` once, as `claim`, by
    /// compare-and-set, whatever its answer: `true` for the first claim, and
    /// `false` for any later one, or while it is pending or once it is
    /// [`Closed`](ApprovalState::Closed) (APP-001: a plan's
    /// run goes on once, where its script waits or for a retry on another
    /// `serve`). A claim is kept beside the spends, under a number no item
    /// has.
    async fn claim_approval(&self, approval_id: &str, claim: u32) -> Result<bool, StoreError>;

    /// Seals `sealed` as the expiry of the grant made from item `item` of
    /// approved request `approval_id` (APP-004, the ruling on #449), by
    /// compare-and-set on "not yet sealed": the item's own field when it has
    /// one, and nothing is written; else `sealed`, written. `None` when the
    /// request is not stored, not approved, or has no such item. It checks
    /// no MAC: the caller verifies what it returns. Two makers at once, in
    /// one process or two, seal one value, and the loser reads the winner's.
    async fn seal_grant_expiry(
        &self,
        approval_id: &str,
        item: u32,
        sealed: &GrantExpiry,
    ) -> Result<Option<GrantExpiry>, StoreError>;

    /// Request `approval_id`, if it is still pending at its expiry, `now_ms`
    /// or before, made expired by compare-and-set and returned as stored
    /// now. A decided request, or one not due yet, is left as it is: `None`.
    /// Only the process whose call waits for the request expires it, so no
    /// process writes into another's run (APP-005). A row that cannot be
    /// read expires by its columns too, its text left as it is, and there is
    /// no request to return: `None`, and [`approval`](Self::approval) then
    /// says `expired` (#588).
    async fn expire_approval(
        &self,
        approval_id: &str,
        now_ms: u64,
    ) -> Result<Option<ApprovalRow>, StoreError>;

    /// Request `approval_id`, if it is still pending, made
    /// [`Closed`](ApprovalState::Closed) at `now_ms` by compare-and-set,
    /// whatever its expiry, and returned as stored now. A decided request is left as it is: `None`. For a run
    /// that ended with no decision on it, under that run's claim (#462): its
    /// other requests can do nothing, so no person is shown them. A row that
    /// cannot be read is closed by its columns, as an expiry is: `None`.
    async fn close_approval(
        &self,
        approval_id: &str,
        now_ms: u64,
    ) -> Result<Option<ApprovalRow>, StoreError>;

    /// Every request pending and unexpired at `now_ms`, oldest first (by
    /// when it was made, then its id): what `callgate approvals list`
    /// shows (APP-005). A row that cannot be read hides no other: it is one
    /// of [`unreadable_approvals`](Self::unreadable_approvals).
    async fn pending_approvals(&self, now_ms: u64) -> Result<Vec<ApprovalRow>, StoreError>;

    /// The rows [`pending_approvals`](Self::pending_approvals) leaves out
    /// because they cannot be read, pending and unexpired at `now_ms` by
    /// their columns, in the table's order (#588). A store that keeps no
    /// text, such as the one in memory, has none.
    async fn unreadable_approvals(
        &self,
        _now_ms: u64,
    ) -> Result<Vec<UnreadableRequest>, StoreError> {
        Ok(Vec::new())
    }

    /// Counts a failure of `channel` for request `approval_id` (APP-005,
    /// #350), at once: only while the request is pending, and while the
    /// channel's count is under `cap`. The new count when it was counted,
    /// so its `approval_delivery_failed` record is written; `None` when it
    /// was not. Kept in the store, beside the request's row, so a restart
    /// does not reset it, and apart from the row, so a decision written
    /// from a copy of the row read earlier does not lose it.
    async fn note_delivery_failure(
        &self,
        approval_id: &str,
        channel: &str,
        cap: u32,
    ) -> Result<Option<u32>, StoreError>;

    /// Request `approval_id`'s counted failures, by channel (empty when
    /// none): the closing `approval` record's `delivery_failures`.
    async fn delivery_failures(
        &self,
        approval_id: &str,
    ) -> Result<BTreeMap<String, u32>, StoreError>;
}

/// The approval rows of a [`MemoryStore`].
#[derive(Debug, Default)]
pub(crate) struct MemoryApprovals {
    pub(crate) rows: HashMap<String, ApprovalRow>,
    /// Each spend (and plan claim), with the decision that made it, when
    /// it is known.
    spent: HashMap<(String, u32), Option<String>>,
    failures: BTreeMap<(String, String), u32>,
    /// The requests whose answer was counted (APP-008; the column
    /// `counted`).
    counted: HashSet<String>,
}

impl MemoryApprovals {
    /// Sets request `approval_id`'s `counted` mark if it is decided and
    /// unmarked: whether this call set it
    /// ([`Conversations::count_plan_answer`](crate::Conversations::count_plan_answer)).
    pub(crate) fn mark_counted(&mut self, approval_id: &str) -> bool {
        let decided = self
            .rows
            .get(approval_id)
            .is_some_and(|row| row.state != ApprovalState::Pending);
        decided && self.counted.insert(approval_id.to_owned())
    }
}

/// Sets request `approval_id`'s `counted` mark in transaction `tx`, by
/// compare-and-set, if it is decided and unmarked: whether this statement
/// set it
/// ([`Conversations::count_plan_answer`](crate::Conversations::count_plan_answer)).
pub(crate) async fn mark_counted_on(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    approval_id: &str,
) -> Result<bool, StoreError> {
    let done = sqlx::query(
        "UPDATE approvals SET counted = 1
         WHERE approval_id = ?1 AND counted = 0 AND state != 'pending'",
    )
    .bind(approval_id)
    .execute(&mut **tx)
    .await
    .map_err(sql)?;
    Ok(done.rows_affected() == 1)
}

#[async_trait]
impl ApprovalStore for MemoryStore {
    async fn insert_approval(&self, row: &ApprovalRow) -> Result<(), StoreError> {
        let mut approvals = self.approvals();
        if approvals.rows.contains_key(&row.approval_id) {
            return Err(StoreError::new(format!(
                "approval `{}` is stored already",
                row.approval_id
            )));
        }
        stored_text(row)?;
        approvals.rows.insert(row.approval_id.clone(), row.clone());
        Ok(())
    }

    async fn approval(&self, approval_id: &str) -> Result<Option<ApprovalRow>, StoreError> {
        Ok(self.approvals().rows.get(approval_id).cloned())
    }

    async fn decide_approval(
        &self,
        decided: &ApprovalRow,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        stored_text(decided)?;
        let mut approvals = self.approvals();
        match approvals.rows.get_mut(&decided.approval_id) {
            Some(row) if row.state == ApprovalState::Pending && row.expires_at_ms > now_ms => {
                *row = decided.clone();
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn spend_approval(
        &self,
        approval_id: &str,
        item: u32,
        spender: Option<&str>,
    ) -> Result<bool, StoreError> {
        let mut approvals = self.approvals();
        let approved = approvals
            .rows
            .get(approval_id)
            .is_some_and(|row| row.state == ApprovalState::Approved);
        let key = (approval_id.to_owned(), item);
        if !approved || approvals.spent.contains_key(&key) {
            return Ok(false);
        }
        approvals.spent.insert(key, spender.map(str::to_owned));
        Ok(true)
    }

    async fn unspend_approval(
        &self,
        approval_id: &str,
        item: u32,
        spender: &str,
    ) -> Result<bool, StoreError> {
        let mut approvals = self.approvals();
        let key = (approval_id.to_owned(), item);
        if approvals.spent.get(&key).and_then(Option::as_deref) != Some(spender) {
            return Ok(false);
        }
        approvals.spent.remove(&key);
        Ok(true)
    }

    async fn approval_spent(&self, approval_id: &str, item: u32) -> Result<bool, StoreError> {
        Ok(self
            .approvals()
            .spent
            .contains_key(&(approval_id.to_owned(), item)))
    }

    async fn claim_approval(&self, approval_id: &str, claim: u32) -> Result<bool, StoreError> {
        let mut approvals = self.approvals();
        let decided = approvals.rows.get(approval_id).is_some_and(|row| {
            matches!(
                row.state,
                ApprovalState::Approved | ApprovalState::Denied | ApprovalState::Expired
            )
        });
        let key = (approval_id.to_owned(), claim);
        if !decided || approvals.spent.contains_key(&key) {
            return Ok(false);
        }
        approvals.spent.insert(key, None);
        Ok(true)
    }

    async fn seal_grant_expiry(
        &self,
        approval_id: &str,
        item: u32,
        sealed: &GrantExpiry,
    ) -> Result<Option<GrantExpiry>, StoreError> {
        // One lock, the approvals', held from the read to the write.
        let mut approvals = self.approvals();
        let Some(row) = approvals
            .rows
            .get_mut(approval_id)
            .filter(|row| row.state == ApprovalState::Approved)
        else {
            return Ok(None);
        };
        let mut changed = row.clone();
        let Some(stored) = changed.items.iter_mut().find(|stored| stored.item == item) else {
            return Ok(None);
        };
        if let Some(earlier) = &stored.grant_expiry {
            return Ok(Some(earlier.clone()));
        }
        stored.grant_expiry = Some(sealed.clone());
        stored_text(&changed)?;
        *row = changed;
        Ok(Some(sealed.clone()))
    }

    async fn expire_approval(
        &self,
        approval_id: &str,
        now_ms: u64,
    ) -> Result<Option<ApprovalRow>, StoreError> {
        let mut approvals = self.approvals();
        Ok(approvals.rows.get_mut(approval_id).and_then(|row| {
            if row.state == ApprovalState::Pending && row.expires_at_ms <= now_ms {
                row.state = ApprovalState::Expired;
                row.decided_ms = Some(now_ms);
                Some(row.clone())
            } else {
                None
            }
        }))
    }

    async fn close_approval(
        &self,
        approval_id: &str,
        now_ms: u64,
    ) -> Result<Option<ApprovalRow>, StoreError> {
        let mut approvals = self.approvals();
        Ok(approvals.rows.get_mut(approval_id).and_then(|row| {
            (row.state == ApprovalState::Pending).then(|| {
                row.state = ApprovalState::Closed;
                row.decided_ms = Some(now_ms);
                row.clone()
            })
        }))
    }

    async fn pending_approvals(&self, now_ms: u64) -> Result<Vec<ApprovalRow>, StoreError> {
        let approvals = self.approvals();
        let mut pending: Vec<ApprovalRow> = approvals
            .rows
            .values()
            .filter(|row| row.state == ApprovalState::Pending && row.expires_at_ms > now_ms)
            .cloned()
            .collect();
        pending.sort_by(|a, b| (a.created_ms, &a.approval_id).cmp(&(b.created_ms, &b.approval_id)));
        Ok(pending)
    }

    async fn note_delivery_failure(
        &self,
        approval_id: &str,
        channel: &str,
        cap: u32,
    ) -> Result<Option<u32>, StoreError> {
        let mut approvals = self.approvals();
        let pending = approvals
            .rows
            .get(approval_id)
            .is_some_and(|row| row.state == ApprovalState::Pending);
        if !pending {
            return Ok(None);
        }
        let count = approvals
            .failures
            .entry((approval_id.to_owned(), channel.to_owned()))
            .or_insert(0);
        if *count >= cap {
            return Ok(None);
        }
        *count += 1;
        Ok(Some(*count))
    }

    async fn delivery_failures(
        &self,
        approval_id: &str,
    ) -> Result<BTreeMap<String, u32>, StoreError> {
        Ok(self
            .approvals()
            .failures
            .iter()
            .filter(|((id, _), _)| id == approval_id)
            .map(|((_, channel), count)| (channel.clone(), *count))
            .collect())
    }
}

/// The approval tables, created with the journal's (`SqliteStore::open`).
/// The columns added to `approval_spends` since it was made, each with the
/// statement that adds it to a table made before them: a spend from then
/// names no decision, so it is never given back (answer (i) on item 2 of
/// #396).
pub(crate) const ADDED: &[(&str, &str)] = &[(
    "decision_id",
    "ALTER TABLE approval_spends ADD COLUMN decision_id TEXT",
)];

/// The columns added to `approvals` since it was made, each with the
/// statement that adds it to a table made before them: `counted`, whether
/// a plan's answer was counted (APP-008; the delta read of #444). A
/// request from then is not counted, and is counted once by the next
/// claimer that finds its record in the run's chain.
pub(crate) const APPROVALS_ADDED: &[(&str, &str)] = &[(
    "counted",
    "ALTER TABLE approvals ADD COLUMN counted INTEGER NOT NULL DEFAULT 0",
)];

pub(crate) const SCHEMA: &[&str] = &[
    // `counted`: 1 once a plan's answer was counted, by the one claimer
    // whose compare-and-set set it (APP-008; the delta read of #444).
    "CREATE TABLE IF NOT EXISTS approvals (
        approval_id   TEXT    NOT NULL PRIMARY KEY,
        state         TEXT    NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        data          TEXT    NOT NULL,
        counted       INTEGER NOT NULL DEFAULT 0
    )",
    // `decision_id`: the decision that spent the item, so that it alone can
    // give the spend back (answer (i) on item 2 of #396); NULL for a plan's
    // claim and for a spend made before the column (never given back).
    "CREATE TABLE IF NOT EXISTS approval_spends (
        approval_id TEXT    NOT NULL,
        item        INTEGER NOT NULL,
        decision_id TEXT,
        PRIMARY KEY (approval_id, item)
    )",
    // A request's channel failures, counted (APP-005, #350): beside its
    // row, so a restart keeps them, and apart from it, so a decision
    // written from an earlier copy of the row does not lose them.
    "CREATE TABLE IF NOT EXISTS approval_failures (
        approval_id TEXT    NOT NULL,
        channel     TEXT    NOT NULL,
        count       INTEGER NOT NULL,
        PRIMARY KEY (approval_id, channel)
    )",
];

/// Inserts request `row` on `connection`, in its transaction when it has
/// one: a stored run's requests go in with the run (N1 of the re-check of
/// #368).
pub(crate) async fn insert_approval_on(
    connection: &mut sqlx::SqliteConnection,
    row: &ApprovalRow,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO approvals (approval_id, state, expires_at_ms, data) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(&row.approval_id)
    .bind(row.state.as_str())
    .bind(millis(row.expires_at_ms)?)
    .bind(stored_text(row)?)
    .execute(&mut *connection)
    .await
    .map_err(sql)?;
    Ok(())
}

fn millis(ms: u64) -> Result<i64, StoreError> {
    i64::try_from(ms).map_err(|_| StoreError::new("a time past what SQLite holds"))
}

impl SqliteStore {
    /// Ends request `approval_id` as `ended`, expired or closed, at
    /// `now_ms`, when `select` (its id at `?1`, the time at `?2`) finds it:
    /// its state's column always, and its text with it when that reads. The
    /// request as stored now, or `None`: not found, or a row that cannot be
    /// read, which its columns alone end (#588).
    async fn end_request(
        &self,
        select: &'static str,
        approval_id: &str,
        ended: ApprovalState,
        now_ms: u64,
    ) -> Result<Option<ApprovalRow>, StoreError> {
        // Before the transaction: an error here leaves none to its drop.
        let now = millis(now_ms)?;
        let _turn = self.write_turn().await?;
        // `BEGIN IMMEDIATE` takes the write lock before the read. A deferred
        // transaction that reads first cannot take it after another
        // connection writes meanwhile (`SQLITE_BUSY`, which the busy
        // timeout does not wait out), so of many requests expiring at once
        // some were left pending (found by #350's 20 sessions). The lock is
        // held to the write, so what was read is what is changed.
        let mut transaction = self
            .pool()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(sql)?;
        let found = sqlx::query(select)
            .bind(approval_id)
            .bind(now)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(sql)?;
        let Some(found) = found else {
            // Ended at once, not left to the drop: the write lock is let go
            // before the turn is (#618).
            transaction.rollback().await.map_err(sql)?;
            return Ok(None);
        };
        let row = match stored_request(&found) {
            Ok(mut row) => {
                row.state = ended;
                row.decided_ms = Some(now_ms);
                sqlx::query("UPDATE approvals SET state = ?1, data = ?2 WHERE approval_id = ?3")
                    .bind(ended.as_str())
                    .bind(stored_text(&row)?)
                    .bind(approval_id)
                    .execute(&mut *transaction)
                    .await
                    .map_err(sql)?;
                Some(row)
            }
            Err(_) => {
                sqlx::query("UPDATE approvals SET state = ?1 WHERE approval_id = ?2")
                    .bind(ended.as_str())
                    .bind(approval_id)
                    .execute(&mut *transaction)
                    .await
                    .map_err(sql)?;
                None
            }
        };
        transaction.commit().await.map_err(sql)?;
        Ok(row)
    }

    /// Every row undecided and not due at `now_ms` by its columns, in the
    /// table's order, each read on its own: one that cannot be read hides no
    /// other.
    async fn open_requests(
        &self,
        now_ms: u64,
    ) -> Result<Vec<Result<ApprovalRow, UnreadableRequest>>, StoreError> {
        let rows = sqlx::query(concat!(
            "SELECT ",
            request_columns!(),
            " FROM approvals WHERE ",
            undecided!(),
            " AND NOT ",
            due!("?1"),
            " ORDER BY rowid"
        ))
        .bind(millis(now_ms)?)
        .fetch_all(self.pool())
        .await
        .map_err(sql)?;
        Ok(rows.iter().map(stored_request).collect())
    }
}

#[async_trait]
impl ApprovalStore for SqliteStore {
    async fn insert_approval(&self, row: &ApprovalRow) -> Result<(), StoreError> {
        let _turn = self.write_turn().await?;
        let mut connection = self.pool().acquire().await.map_err(sql)?;
        insert_approval_on(&mut connection, row).await
    }

    async fn approval(&self, approval_id: &str) -> Result<Option<ApprovalRow>, StoreError> {
        let row = sqlx::query(concat!(
            "SELECT ",
            request_columns!(),
            " FROM approvals WHERE approval_id = ?1"
        ))
        .bind(approval_id)
        .fetch_optional(self.pool())
        .await
        .map_err(sql)?;
        row.map(|row| stored_request(&row).map_err(StoreError::unreadable_request))
            .transpose()
    }

    async fn decide_approval(
        &self,
        decided: &ApprovalRow,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let text = stored_text(decided)?;
        let _turn = self.write_turn().await?;
        let done = sqlx::query(concat!(
            "UPDATE approvals SET state = ?1, data = ?2
             WHERE approval_id = ?3 AND state = 'pending' AND NOT ",
            due!("?4")
        ))
        .bind(decided.state.as_str())
        .bind(text)
        .bind(&decided.approval_id)
        .bind(millis(now_ms)?)
        .execute(self.pool())
        .await
        .map_err(sql)?;
        Ok(done.rows_affected() == 1)
    }

    async fn spend_approval(
        &self,
        approval_id: &str,
        item: u32,
        spender: Option<&str>,
    ) -> Result<bool, StoreError> {
        let _turn = self.write_turn().await?;
        // One statement: the insert happens only for an approved request,
        // and the primary key lets exactly one spend of an item through.
        let done = sqlx::query(
            "INSERT INTO approval_spends (approval_id, item, decision_id)
             SELECT ?1, ?2, ?3 WHERE EXISTS
                 (SELECT 1 FROM approvals WHERE approval_id = ?1 AND state = 'approved')
             ON CONFLICT DO NOTHING",
        )
        .bind(approval_id)
        .bind(i64::from(item))
        .bind(spender)
        .execute(self.pool())
        .await
        .map_err(sql)?;
        Ok(done.rows_affected() == 1)
    }

    async fn unspend_approval(
        &self,
        approval_id: &str,
        item: u32,
        spender: &str,
    ) -> Result<bool, StoreError> {
        let _turn = self.write_turn().await?;
        // One statement, by compare-and-set on the spender: a spend with no
        // spender kept, or another's, is never given back.
        let done = sqlx::query(
            "DELETE FROM approval_spends
             WHERE approval_id = ?1 AND item = ?2 AND decision_id = ?3",
        )
        .bind(approval_id)
        .bind(i64::from(item))
        .bind(spender)
        .execute(self.pool())
        .await
        .map_err(sql)?;
        Ok(done.rows_affected() == 1)
    }

    async fn approval_spent(&self, approval_id: &str, item: u32) -> Result<bool, StoreError> {
        let row = sqlx::query("SELECT 1 FROM approval_spends WHERE approval_id = ?1 AND item = ?2")
            .bind(approval_id)
            .bind(i64::from(item))
            .fetch_optional(self.pool())
            .await
            .map_err(sql)?;
        Ok(row.is_some())
    }

    async fn claim_approval(&self, approval_id: &str, claim: u32) -> Result<bool, StoreError> {
        // A write, so it takes this process's write turn as a spend does
        // (#373): a plan's claim never sleeps in SQLite's busy handler
        // behind another write of this `serve`.
        let _turn = self.write_turn().await?;
        // As a spend, in one statement, for a request that was decided or
        // expired: never a pending one, nor a closed one, which permits
        // nothing.
        let done = sqlx::query(
            "INSERT INTO approval_spends (approval_id, item)
             SELECT ?1, ?2 WHERE EXISTS
                 (SELECT 1 FROM approvals WHERE approval_id = ?1
                  AND state IN ('approved', 'denied', 'expired'))
             ON CONFLICT DO NOTHING",
        )
        .bind(approval_id)
        .bind(i64::from(claim))
        .execute(self.pool())
        .await
        .map_err(sql)?;
        Ok(done.rows_affected() == 1)
    }

    async fn seal_grant_expiry(
        &self,
        approval_id: &str,
        item: u32,
        sealed: &GrantExpiry,
    ) -> Result<Option<GrantExpiry>, StoreError> {
        let _turn = self.write_turn().await?;
        // `BEGIN IMMEDIATE` takes the write lock before the read, as an
        // expiry does, so a maker in another process cannot seal between
        // this read and this write: one value is sealed, and the loser reads
        // it. Returning early ends a transaction that wrote nothing, before
        // the turn is given back (#618).
        let mut transaction = self
            .pool()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(sql)?;
        let found = sqlx::query(concat!(
            "SELECT ",
            request_columns!(),
            " FROM approvals WHERE approval_id = ?1 AND state = 'approved'"
        ))
        .bind(approval_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(sql)?;
        let Some(found) = found else {
            transaction.rollback().await.map_err(sql)?;
            return Ok(None);
        };
        let mut row = stored_request(&found).map_err(StoreError::unreadable_request)?;
        let Some(stored) = row.items.iter_mut().find(|stored| stored.item == item) else {
            transaction.rollback().await.map_err(sql)?;
            return Ok(None);
        };
        if let Some(earlier) = &stored.grant_expiry {
            transaction.rollback().await.map_err(sql)?;
            return Ok(Some(earlier.clone()));
        }
        stored.grant_expiry = Some(sealed.clone());
        sqlx::query("UPDATE approvals SET data = ?1 WHERE approval_id = ?2")
            .bind(stored_text(&row)?)
            .bind(approval_id)
            .execute(&mut *transaction)
            .await
            .map_err(sql)?;
        transaction.commit().await.map_err(sql)?;
        Ok(Some(sealed.clone()))
    }

    async fn expire_approval(
        &self,
        approval_id: &str,
        now_ms: u64,
    ) -> Result<Option<ApprovalRow>, StoreError> {
        self.end_request(
            concat!(
                "SELECT ",
                request_columns!(),
                " FROM approvals WHERE approval_id = ?1 AND ",
                undecided!(),
                " AND ",
                due!("?2")
            ),
            approval_id,
            ApprovalState::Expired,
            now_ms,
        )
        .await
    }

    async fn close_approval(
        &self,
        approval_id: &str,
        now_ms: u64,
    ) -> Result<Option<ApprovalRow>, StoreError> {
        // Whatever its expiry: `?2` is bound and compared with nothing.
        self.end_request(
            concat!(
                "SELECT ",
                request_columns!(),
                " FROM approvals WHERE approval_id = ?1 AND ?2 IS NOT NULL AND ",
                undecided!()
            ),
            approval_id,
            ApprovalState::Closed,
            now_ms,
        )
        .await
    }

    async fn pending_approvals(&self, now_ms: u64) -> Result<Vec<ApprovalRow>, StoreError> {
        let mut pending: Vec<ApprovalRow> = self
            .open_requests(now_ms)
            .await?
            .into_iter()
            .filter_map(Result::ok)
            .collect();
        pending.sort_by(|a, b| (a.created_ms, &a.approval_id).cmp(&(b.created_ms, &b.approval_id)));
        Ok(pending)
    }

    async fn unreadable_approvals(
        &self,
        now_ms: u64,
    ) -> Result<Vec<UnreadableRequest>, StoreError> {
        Ok(self
            .open_requests(now_ms)
            .await?
            .into_iter()
            .filter_map(Result::err)
            .collect())
    }

    async fn note_delivery_failure(
        &self,
        approval_id: &str,
        channel: &str,
        cap: u32,
    ) -> Result<Option<u32>, StoreError> {
        let _turn = self.write_turn().await?;
        // One statement: counted only for a pending request, and only under
        // the cap; a count at the cap is left as it is and nothing returns.
        let counted = sqlx::query(
            "INSERT INTO approval_failures (approval_id, channel, count)
             SELECT ?1, ?2, 1 WHERE ?3 > 0 AND EXISTS
                 (SELECT 1 FROM approvals WHERE approval_id = ?1 AND state = 'pending')
             ON CONFLICT (approval_id, channel) DO UPDATE SET count = count + 1
                 WHERE count < ?3
             RETURNING count",
        )
        .bind(approval_id)
        .bind(channel)
        .bind(i64::from(cap))
        .fetch_optional(self.pool())
        .await
        .map_err(sql)?;
        Ok(counted.map(|row| u32::try_from(row.get::<i64, _>("count")).unwrap_or(u32::MAX)))
    }

    async fn delivery_failures(
        &self,
        approval_id: &str,
    ) -> Result<BTreeMap<String, u32>, StoreError> {
        let rows = sqlx::query(
            "SELECT channel, count FROM approval_failures WHERE approval_id = ?1 ORDER BY channel",
        )
        .bind(approval_id)
        .fetch_all(self.pool())
        .await
        .map_err(sql)?;
        Ok(rows
            .iter()
            .map(|row| {
                (
                    row.get::<String, _>("channel"),
                    u32::try_from(row.get::<i64, _>("count")).unwrap_or(u32::MAX),
                )
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approved(id: &str) -> ApprovalRow {
        ApprovalRow {
            approval_id: id.to_owned(),
            run_id: "run_1".to_owned(),
            user: "local".to_owned(),
            kind: "call".to_owned(),
            text: "Approval needed".to_owned(),
            created_ms: 0,
            expires_at_ms: 10_000,
            items: vec![ApprovalItem {
                item: 1,
                tool: "svc.refund".to_owned(),
                args: String::new(),
                seal: String::new(),
                detail: json!({}),
                grant_expiry: None,
            }],
            state: ApprovalState::Pending,
            tokens: BTreeMap::new(),
            approver: None,
            channel: None,
            decided_ms: None,
        }
    }

    /// Stores request `id`, approved.
    async fn approve(store: &dyn ApprovalStore, id: &str) {
        let row = approved(id);
        store.insert_approval(&row).await.expect("insert");
        let mut decided = row.clone();
        decided.state = ApprovalState::Approved;
        decided.decided_ms = Some(1_000);
        assert!(
            store
                .decide_approval(&decided, 1_000)
                .await
                .expect("decide")
        );
    }

    /// Answer (i) on item 2 of #396, condition 2: a spend is given back by
    /// compare-and-set on the decision that made it, and by no other.
    /// Spent by this decision: given back, the item unused, and the next
    /// decision spends it as any call does. Spent by another decision, an
    /// unspent item and a second give-back: each refused, nothing changed.
    /// A spend that names no decision (a plan's site, a plan's claim) is
    /// never given back.
    async fn a_spend_is_given_back_only_by_its_spender(store: &dyn ApprovalStore, name: &str) {
        // Case 1: spent by this decision.
        approve(store, "apr_1").await;
        assert!(
            store
                .spend_approval("apr_1", 1, Some("dec_a_1"))
                .await
                .expect("spend"),
            "{name}: the first spend"
        );
        assert!(
            store
                .unspend_approval("apr_1", 1, "dec_a_1")
                .await
                .expect("give back"),
            "{name}: case 1, its spender gives it back"
        );
        assert!(
            !store.approval_spent("apr_1", 1).await.expect("read"),
            "{name}: case 1, the item is unused again"
        );
        assert!(
            store
                .spend_approval("apr_1", 1, Some("dec_b_1"))
                .await
                .expect("spend"),
            "{name}: case 1, the next decision spends it"
        );
        assert!(
            !store
                .spend_approval("apr_1", 1, Some("dec_c_1"))
                .await
                .expect("spend"),
            "{name}: case 1, and it is spent once more only"
        );

        // Case 4: a second give-back, with the item spent again by another
        // decision since the first, is refused, and the spend stays.
        assert!(
            !store
                .unspend_approval("apr_1", 1, "dec_a_1")
                .await
                .expect("give back"),
            "{name}: case 4, a second give-back"
        );
        assert!(
            store.approval_spent("apr_1", 1).await.expect("read"),
            "{name}: case 4, the item stays spent"
        );

        // Case 2: spent by another decision. Refused, and that decision's
        // spend is still its own.
        assert!(
            !store
                .unspend_approval("apr_1", 1, "dec_c_1")
                .await
                .expect("give back"),
            "{name}: case 2, another decision's spend"
        );
        assert!(
            store.approval_spent("apr_1", 1).await.expect("read"),
            "{name}: case 2, the item stays spent"
        );
        assert!(
            store
                .unspend_approval("apr_1", 1, "dec_b_1")
                .await
                .expect("give back"),
            "{name}: case 2, the spend is unchanged: its own spender still gives it back"
        );

        // Case 4 again, with the item left unused: a second give-back by
        // its spender is refused, and spends nothing.
        assert!(
            !store
                .unspend_approval("apr_1", 1, "dec_b_1")
                .await
                .expect("give back"),
            "{name}: case 4, a second give-back of an unused item"
        );
        assert!(
            !store.approval_spent("apr_1", 1).await.expect("read"),
            "{name}: case 4, the item stays unused"
        );

        // Case 3: an item never spent, and a request never stored.
        approve(store, "apr_2").await;
        assert!(
            !store
                .unspend_approval("apr_2", 1, "dec_a_1")
                .await
                .expect("give back"),
            "{name}: case 3, an unspent item"
        );
        assert!(
            !store.approval_spent("apr_2", 1).await.expect("read"),
            "{name}: case 3, the item stays unused"
        );
        assert!(
            !store
                .unspend_approval("apr_none", 1, "dec_a_1")
                .await
                .expect("give back"),
            "{name}: case 3, no request"
        );

        // A spend that names no decision, and a plan's claim, are never
        // given back, whatever the decision named.
        assert!(store.spend_approval("apr_2", 1, None).await.expect("spend"));
        assert!(
            store
                .claim_approval("apr_2", u32::MAX)
                .await
                .expect("claim"),
            "{name}: the plan's claim"
        );
        for (item, what) in [(1, "a spend with no spender"), (u32::MAX, "a plan's claim")] {
            assert!(
                !store
                    .unspend_approval("apr_2", item, "dec_a_1")
                    .await
                    .expect("give back"),
                "{name}: {what}"
            );
            assert!(
                store.approval_spent("apr_2", item).await.expect("read"),
                "{name}: {what} stays"
            );
        }
    }

    /// Item 5 of the review of #466: `close_approval` makes a pending
    /// request [`Closed`](ApprovalState::Closed), whatever its expiry, and leaves a decided one, or
    /// one closed already, as it is.
    async fn closes_only_a_pending_request(store: &dyn ApprovalStore, name: &str) {
        let mut pending = approved("apr_open");
        pending.expires_at_ms = 1_000_000;
        store.insert_approval(&pending).await.expect("insert");
        approve(store, "apr_done").await;
        let closed = store
            .close_approval("apr_open", 2_000)
            .await
            .expect("close")
            .unwrap_or_else(|| panic!("{name}: a pending request is closed"));
        assert_eq!(closed.state, ApprovalState::Closed, "{name}");
        assert_eq!(closed.decided_ms, Some(2_000), "{name}");
        let stored = store
            .approval("apr_open")
            .await
            .expect("read")
            .expect("the row");
        assert_eq!(stored.state, ApprovalState::Closed, "{name}: as stored");
        assert!(
            store
                .pending_approvals(2_000)
                .await
                .expect("list")
                .is_empty(),
            "{name}: a closed request is not listed"
        );
        for id in ["apr_open", "apr_done", "apr_none"] {
            assert_eq!(
                store.close_approval(id, 3_000).await.expect("close"),
                None,
                "{name}: {id} is not pending"
            );
        }
        let done = store
            .approval("apr_done")
            .await
            .expect("read")
            .expect("the row");
        assert_eq!(
            done.state,
            ApprovalState::Approved,
            "{name}: stays approved"
        );
    }

    #[tokio::test]
    async fn app_006_close_approval_closes_only_a_pending_request() {
        closes_only_a_pending_request(&MemoryStore::new(), "memory").await;
        let dir = tempfile::tempdir().expect("a directory");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("a SQLite store");
        closes_only_a_pending_request(&store, "sqlite").await;
    }

    /// Item 1 of the architect's delta read of #466 at `b757a8dd`: closing
    /// is a stored fact, a state of its own (B of its read at `30ecad76`). The
    /// request `close_approval` closes is `Closed`, as returned and as
    /// stored; one that expired with nobody answering, one decided, and one
    /// still pending are not.
    async fn closes_only_what_was_closed(store: &dyn ApprovalStore, name: &str) {
        let mut open = approved("apr_open");
        open.expires_at_ms = 1_000_000;
        store.insert_approval(&open).await.expect("insert");
        let mut due = approved("apr_due");
        due.expires_at_ms = 1_000;
        store.insert_approval(&due).await.expect("insert");
        let mut waiting = approved("apr_waiting");
        waiting.expires_at_ms = 1_000_000;
        store.insert_approval(&waiting).await.expect("insert");
        approve(store, "apr_done").await;
        let closed = store
            .close_approval("apr_open", 2_000)
            .await
            .expect("close")
            .unwrap_or_else(|| panic!("{name}: a pending request is closed"));
        assert_eq!(
            closed.state,
            ApprovalState::Closed,
            "{name}: the closed request, as returned"
        );
        let expired = store
            .expire_approval("apr_due", 2_000)
            .await
            .expect("expire")
            .unwrap_or_else(|| panic!("{name}: a request past its expiry expires"));
        assert_eq!(expired.state, ApprovalState::Expired, "{name}");
        for (id, want) in [
            ("apr_open", ApprovalState::Closed),
            ("apr_due", ApprovalState::Expired),
            ("apr_waiting", ApprovalState::Pending),
            ("apr_done", ApprovalState::Approved),
        ] {
            let stored = store
                .approval(id)
                .await
                .expect("read")
                .unwrap_or_else(|| panic!("{name}: no {id}"));
            assert_eq!(stored.state, want, "{name}: {id}, as stored");
        }
    }

    #[tokio::test]
    async fn app_006_only_a_closed_request_is_in_the_closed_state() {
        closes_only_what_was_closed(&MemoryStore::new(), "memory").await;
        let dir = tempfile::tempdir().expect("a directory");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("a SQLite store");
        closes_only_what_was_closed(&store, "sqlite").await;
    }

    /// Item 3 of the architect's read of #466 at `1564b28a`: a closed
    /// request permits nothing, so its plan is not claimed; each decided
    /// state's is, once.
    async fn claims_no_closed_request(store: &dyn ApprovalStore, name: &str) {
        let mut open = approved("apr_open");
        open.expires_at_ms = 1_000_000;
        store.insert_approval(&open).await.expect("insert");
        let claim = || async { store.claim_approval("apr_open", 0).await.expect("claim") };
        assert!(!claim().await, "{name}: a pending request was claimed");
        store
            .close_approval("apr_open", 2_000)
            .await
            .expect("close")
            .unwrap_or_else(|| panic!("{name}: a pending request is closed"));
        assert!(!claim().await, "{name}: a closed request was claimed");
        approve(store, "apr_done").await;
        let done = |claim| async move { store.claim_approval("apr_done", claim).await };
        assert_eq!(done(0).await, Ok(true), "{name}: a decided one");
        assert_eq!(done(0).await, Ok(false), "{name}: a decided one, again");
    }

    #[tokio::test]
    async fn app_001_a_closed_request_is_never_claimed() {
        claims_no_closed_request(&MemoryStore::new(), "memory").await;
        let dir = tempfile::tempdir().expect("a directory");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("a SQLite store");
        claims_no_closed_request(&store, "sqlite").await;
    }

    /// A closed request's row reads back `closed`; a state no version
    /// writes does not parse.
    #[test]
    fn app_006_a_closed_row_reads_back_closed() {
        let mut row = approved("apr_closed");
        row.state = ApprovalState::Closed;
        let mut value: Value = serde_json::from_str(&row.to_json()).expect("json");
        assert_eq!(value["state"], json!("closed"));
        assert_eq!(
            ApprovalRow::from_json(&value.to_string()).expect("parses"),
            row
        );
        value["state"] = json!("shut");
        assert!(ApprovalRow::from_json(&value.to_string()).is_err());
    }

    #[tokio::test]
    async fn app_002_i2_a_spend_is_given_back_only_by_its_spender_in_memory() {
        a_spend_is_given_back_only_by_its_spender(&MemoryStore::new(), "memory").await;
    }

    #[tokio::test]
    async fn app_002_i2_a_spend_is_given_back_only_by_its_spender_in_sqlite() {
        let dir = tempfile::tempdir().expect("a directory");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("a SQLite store");
        a_spend_is_given_back_only_by_its_spender(&store, "sqlite").await;
    }

    /// A store whose `approval_spends` was made before `decision_id`: the
    /// column is added when the store opens, and a spend from then, which
    /// names no decision, is never given back.
    #[tokio::test]
    async fn app_002_i2_a_spend_from_before_the_spender_column_is_never_given_back() {
        let dir = tempfile::tempdir().expect("a directory");
        let path = dir.path().join("journal.db");
        {
            let store = SqliteStore::open(&path).await.expect("a SQLite store");
            approve(&store, "apr_1").await;
            let pool = store.pool();
            sqlx::query("DROP TABLE approval_spends")
                .execute(pool)
                .await
                .expect("drop");
            sqlx::query(
                "CREATE TABLE approval_spends (
                     approval_id TEXT    NOT NULL,
                     item        INTEGER NOT NULL,
                     PRIMARY KEY (approval_id, item)
                 )",
            )
            .execute(pool)
            .await
            .expect("the table as it was");
            sqlx::query("INSERT INTO approval_spends (approval_id, item) VALUES ('apr_1', 1)")
                .execute(pool)
                .await
                .expect("a spend from then");
        }
        let store = SqliteStore::open(&path).await.expect("opened again");
        assert!(store.approval_spent("apr_1", 1).await.expect("read"));
        for spender in ["dec_a_1", ""] {
            assert!(
                !store
                    .unspend_approval("apr_1", 1, spender)
                    .await
                    .expect("give back"),
                "a spend from before the column, given back as `{spender}`"
            );
        }
        assert!(
            store.approval_spent("apr_1", 1).await.expect("read"),
            "the spend from then stays"
        );
        assert!(
            !store
                .spend_approval("apr_1", 1, Some("dec_a_1"))
                .await
                .expect("spend"),
            "and the item is not spent twice"
        );
    }

    /// The ruling on #449, criterion 1, in the store: a grant's expiry is
    /// sealed once, by compare-and-set. The first seal is written and
    /// returned; a second, with another value, writes nothing and returns
    /// the first; the row read back holds it. A pending request, an item
    /// it does not have, and an unknown request seal nothing.
    async fn a_grant_expiry_is_sealed_once(store: &dyn ApprovalStore, name: &str) {
        let first = GrantExpiry {
            expires_at_ms: 61_000,
            mac: "v1.first".to_owned(),
        };
        let later = GrantExpiry {
            expires_at_ms: 3_601_000,
            mac: "v1.later".to_owned(),
        };
        store
            .insert_approval(&approved("apr_pending"))
            .await
            .expect("insert");
        assert_eq!(
            store
                .seal_grant_expiry("apr_pending", 1, &first)
                .await
                .expect("seal"),
            None,
            "{name}: a pending request"
        );
        approve(store, "apr_1").await;
        for (item, id, what) in [(2, "apr_1", "no such item"), (1, "apr_9", "no request")] {
            assert_eq!(
                store
                    .seal_grant_expiry(id, item, &first)
                    .await
                    .expect("seal"),
                None,
                "{name}: {what}"
            );
        }
        assert_eq!(
            store
                .seal_grant_expiry("apr_1", 1, &first)
                .await
                .expect("seal"),
            Some(first.clone()),
            "{name}: the first seal"
        );
        assert_eq!(
            store
                .seal_grant_expiry("apr_1", 1, &later)
                .await
                .expect("seal"),
            Some(first.clone()),
            "{name}: a second seal reads the first"
        );
        let row = store.approval("apr_1").await.expect("read").expect("row");
        assert_eq!(row.items[0].grant_expiry, Some(first), "{name}: kept");
        assert_eq!(row.state, ApprovalState::Approved, "{name}: still approved");
    }

    #[tokio::test]
    async fn app_004_a_grant_expiry_is_sealed_once_in_memory() {
        a_grant_expiry_is_sealed_once(&MemoryStore::new(), "memory").await;
    }

    #[tokio::test]
    async fn app_004_a_grant_expiry_is_sealed_once_in_sqlite() {
        let dir = tempfile::tempdir().expect("a directory");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("a SQLite store");
        a_grant_expiry_is_sealed_once(&store, "sqlite").await;
    }

    /// A row's `grant_expiry` reads back as written, a row without one
    /// reads as before #449, and a field that does not parse reads as one
    /// that never verifies (an empty MAC), not as no seal.
    #[test]
    fn app_004_a_sealed_expiry_reads_back() {
        let mut row = approved("apr_1");
        assert_eq!(
            ApprovalRow::from_json(&row.to_json()).expect("parse"),
            row,
            "with none"
        );
        assert!(
            !row.to_json().contains("grant_expiry"),
            "none is not written"
        );
        row.items[0].grant_expiry = Some(GrantExpiry {
            expires_at_ms: 61_000,
            mac: "v1.mac".to_owned(),
        });
        assert_eq!(
            ApprovalRow::from_json(&row.to_json()).expect("parse"),
            row,
            "with one"
        );
        let mut value: Value = serde_json::from_str(&row.to_json()).expect("JSON");
        value["items"][0]["grant_expiry"]["expires_at_ms"] = json!("later");
        let read = ApprovalRow::from_json(&value.to_string()).expect("parse");
        assert_eq!(
            read.items[0].grant_expiry,
            Some(GrantExpiry {
                expires_at_ms: 0,
                mac: String::new()
            }),
            "a malformed field"
        );
    }

    /// APP-008, the delta read of #444 at `4d07f52c` (8032492977): a
    /// decided request's `counted` mark is set once, by compare-and-set,
    /// and the count it carries is made with it, in the conversation named:
    /// a denial added, or the count reset. A pending request and one the
    /// store does not hold are not marked and count nothing. A request
    /// marked with no conversation counts nowhere, then or later.
    async fn the_counted_mark_is_set_once_with_its_count<S>(store: &S, name: &str)
    where
        S: ApprovalStore + crate::Conversations,
    {
        const MINUTE: i64 = 60_000;
        let denial = crate::PlanCount::Denial("svc.refund".to_owned());
        let count = |now: i64| async move {
            store
                .conversation_denials("c1", now, MINUTE)
                .await
                .expect("read")
                .count
        };
        approve(store, "apr_1").await;
        store
            .insert_approval(&approved("apr_pending"))
            .await
            .expect("insert");
        for id in ["apr_pending", "apr_none"] {
            assert!(
                !store
                    .count_plan_answer(id, Some("c1"), &denial, 1_000, MINUTE)
                    .await
                    .expect("mark"),
                "{name}: {id} was marked"
            );
        }
        assert_eq!(count(1_000).await, 0, "{name}: counted with no mark");
        assert!(
            store
                .count_plan_answer("apr_1", Some("c1"), &denial, 1_000, MINUTE)
                .await
                .expect("mark"),
            "{name}: the first mark was not set"
        );
        for (now, again) in [(1_001, &denial), (1_002, &crate::PlanCount::Reset)] {
            assert!(
                !store
                    .count_plan_answer("apr_1", Some("c1"), again, now, MINUTE)
                    .await
                    .expect("mark"),
                "{name}: marked a second time with {again:?}"
            );
        }
        assert_eq!(
            count(1_003).await,
            1,
            "{name}: not the one count of the mark"
        );
        approve(store, "apr_2").await;
        assert!(
            store
                .count_plan_answer("apr_2", Some("c1"), &crate::PlanCount::Reset, 1_004, MINUTE)
                .await
                .expect("mark"),
            "{name}: the reset's mark was not set"
        );
        assert_eq!(count(1_005).await, 0, "{name}: the reset did not reset");
        approve(store, "apr_3").await;
        assert!(
            store
                .count_plan_answer("apr_3", None, &denial, 1_006, MINUTE)
                .await
                .expect("mark"),
            "{name}: a mark with no conversation was not set"
        );
        assert!(
            !store
                .count_plan_answer("apr_3", Some("c1"), &denial, 1_007, MINUTE)
                .await
                .expect("mark"),
            "{name}: a request marked with no conversation was marked again"
        );
        assert_eq!(count(1_008).await, 0, "{name}: counted past its mark");
    }

    #[tokio::test]
    async fn app_008_the_counted_mark_is_set_once_with_its_count_in_memory() {
        the_counted_mark_is_set_once_with_its_count(&MemoryStore::new(), "memory").await;
    }

    #[tokio::test]
    async fn app_008_the_counted_mark_is_set_once_with_its_count_in_sqlite() {
        let dir = tempfile::tempdir().expect("a directory");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("a SQLite store");
        the_counted_mark_is_set_once_with_its_count(&store, "sqlite").await;
    }

    /// A store whose `approvals` table was made before `counted` (APP-008;
    /// the architect's answer 8040463079 on #444): the column is added when
    /// the store opens, a request from then reads not counted, and a decided
    /// one is counted once. Opening again adds nothing twice.
    #[tokio::test]
    async fn app_008_a_store_from_before_the_counted_column_gets_it_and_counts_once() {
        const MINUTE: i64 = 60_000;
        let dir = tempfile::tempdir().expect("a directory");
        let path = dir.path().join("journal.db");
        {
            let store = SqliteStore::open(&path).await.expect("a SQLite store");
            approve(&store, "apr_1").await;
            // One connection for the four: another connection of the pool
            // may still hold the schema from before the `DROP`, and SQLite
            // checks a new statement against the schema its connection
            // holds, so the rename would find `approvals` there.
            let mut connection = store.pool().acquire().await.expect("a connection");
            for statement in [
                "CREATE TABLE approvals_then (
                     approval_id   TEXT    NOT NULL PRIMARY KEY,
                     state         TEXT    NOT NULL,
                     expires_at_ms INTEGER NOT NULL,
                     data          TEXT    NOT NULL
                 )",
                "INSERT INTO approvals_then
                     SELECT approval_id, state, expires_at_ms, data FROM approvals",
                "DROP TABLE approvals",
                "ALTER TABLE approvals_then RENAME TO approvals",
            ] {
                sqlx::query(statement)
                    .execute(&mut *connection)
                    .await
                    .expect("the table as it was");
            }
            drop(connection);
            crate::Store::close(&store).await;
        }
        let store = SqliteStore::open(&path).await.expect("reopen");
        let counted: i64 =
            sqlx::query_scalar("SELECT counted FROM approvals WHERE approval_id = 'apr_1'")
                .fetch_one(store.pool())
                .await
                .expect("the column, added");
        assert_eq!(
            counted, 0,
            "a request from before the column must read not counted"
        );
        let denial = crate::PlanCount::Denial("svc.refund".to_owned());
        assert!(
            crate::Conversations::count_plan_answer(
                &store,
                "apr_1",
                Some("c1"),
                &denial,
                1_000,
                MINUTE
            )
            .await
            .expect("mark"),
            "the request from then was not marked"
        );
        assert!(
            !crate::Conversations::count_plan_answer(
                &store,
                "apr_1",
                Some("c1"),
                &denial,
                1_001,
                MINUTE
            )
            .await
            .expect("mark"),
            "the request from then was marked twice"
        );
        assert_eq!(
            crate::Conversations::conversation_denials(&store, "c1", 1_002, MINUTE)
                .await
                .expect("read")
                .count,
            1
        );
        crate::Store::close(&store).await;
        SqliteStore::open(&path).await.expect("open again");
    }

    /// APP-008, item 2e of the delta read of #444 at `e1aa31fa`: in SQLite
    /// a request's `counted` mark and the count it carries are one
    /// transaction. A count that fails inside it, here on a conversation
    /// row whose refused tools do not parse, leaves the mark unset and the
    /// count as it was; once the row parses, the next count marks and
    /// counts once. (Mutant: the mark committed, then the count made in a
    /// second transaction, so a failed count leaves the mark set and the
    /// answer never counted.)
    #[tokio::test]
    async fn app_008_a_count_that_fails_in_sqlite_leaves_the_mark_unset() {
        const MINUTE: i64 = 60_000;
        let dir = tempfile::tempdir().expect("a directory");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("a SQLite store");
        approve(&store, "apr_1").await;
        crate::Conversations::add_conversation_denial(&store, "c1", "svc.ping", 1_000, MINUTE)
            .await
            .expect("one denial");
        let refused = |text: &'static str| {
            let store = &store;
            async move {
                sqlx::query("UPDATE conversations SET refused = ?1 WHERE key = 'c1'")
                    .bind(text)
                    .execute(store.pool())
                    .await
                    .expect("the refused tools");
            }
        };
        let counted = || async {
            sqlx::query_scalar::<_, i64>(
                "SELECT counted FROM approvals WHERE approval_id = 'apr_1'",
            )
            .fetch_one(store.pool())
            .await
            .expect("the counted column")
        };
        let denial = crate::PlanCount::Denial("svc.refund".to_owned());
        let count = |now: i64| {
            crate::Conversations::count_plan_answer(
                &store,
                "apr_1",
                Some("c1"),
                &denial,
                now,
                MINUTE,
            )
        };
        refused("not a list").await;
        let failed = count(1_001).await;
        assert!(
            failed.is_err(),
            "a count on a row that does not parse: {failed:?}"
        );
        assert_eq!(
            counted().await,
            0,
            "the mark of a count that failed was set"
        );
        refused("[\"svc.ping\"]").await;
        assert_eq!(
            crate::Conversations::conversation_denials(&store, "c1", 1_002, MINUTE)
                .await
                .expect("read")
                .count,
            1,
            "the count that failed changed the conversation"
        );
        assert!(
            count(1_003).await.expect("count"),
            "the count once the row parses did not mark"
        );
        assert!(
            !count(1_004).await.expect("count"),
            "the request was marked twice"
        );
        assert_eq!(counted().await, 1);
        assert_eq!(
            crate::Conversations::conversation_denials(&store, "c1", 1_005, MINUTE)
                .await
                .expect("read")
                .count,
            2,
            "the answer was not counted once"
        );
    }
}
